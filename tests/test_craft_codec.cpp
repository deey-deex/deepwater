// Standalone Linux build-test of the craft capsule codec.
// Compiles craft.cpp (the only platform-agnostic piece) with a tiny test
// main and links system zlib. Verifies ChaCha20, SHA-256, capsule
// pack/unpack/decrypt round-trip, and PE overlay append/extract.
#include "craft.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace deepwater;

static int failures = 0;
#define CHECK(cond, msg) do { if(!(cond)){ std::printf("FAIL: %s\n", msg); ++failures; } else { std::printf("ok  : %s\n", msg); } } while(0)

// ChaCha20 RFC 8439 test vector (key/nonce/keystream)
static void test_chacha20_keystream() {
    uint8_t key[32] = {0};
    uint8_t nonce[12] = {0};
    // RFC 8439 §2.3.2: key all-zero, nonce all-zero, counter 0 -> first 64 bytes
    // of block 0. We XOR zeros to recover the raw keystream.
    uint8_t zero[64] = {0};
    uint8_t out[64];
    std::memcpy(out, zero, 64);
    chacha20_xor(key, nonce, out, 64);
    // Expected first 4 words of keystream (RFC 8439 §2.3.2):
    // 76 b8 e0 ad a4 f9 d0 76 ...
    static const uint8_t EXPECTED[16] = {
        0x76,0xb8,0xe0,0xad,0xa0,0xf1,0x3d,0x90,
        0x40,0x5d,0x6a,0xe5,0x53,0x86,0xbd,0x28
    };
    CHECK(std::memcmp(out, EXPECTED, 16) == 0, "chacha20 RFC8439 keystream vector");
}

static void test_sha256_empty() {
    uint8_t out[32];
    sha256(nullptr, 0, out);
    // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    static const uint8_t EXPECTED[32] = {
        0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
    };
    CHECK(std::memcmp(out, EXPECTED, 32) == 0, "sha256 empty-string vector");
}

static void test_sha256_abc() {
    const uint8_t in[3] = {'a','b','c'};
    uint8_t out[32];
    sha256(in, 3, out);
    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    static const uint8_t EXPECTED[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    CHECK(std::memcmp(out, EXPECTED, 32) == 0, "sha256 'abc' vector");
}

static void test_capsule_roundtrip(bool deflate) {
    // payload with structure so deflation actually does something
    std::vector<uint8_t> plain;
    for (int i = 0; i < 4096; ++i) plain.push_back((uint8_t)(i % 7 + 'A'));
    CraftOptions opts;
    opts.deflate = deflate;
    opts.deterministic_key = true;
    PackResult pr = pack_capsule(plain, opts);
    CHECK(pr.ok, "pack_capsule ok");
    UnpackResult ur = unpack_capsule(pr.bytes.data(), pr.bytes.size());
    CHECK(ur.ok, "unpack_capsule ok");
    DecryptResult dr = decrypt_capsule(ur.capsule);
    CHECK(dr.ok, "decrypt_capsule ok");
    CHECK(dr.plaintext == plain, "plaintext round-trip equal");
    if (deflate) {
        CHECK(pr.capsule.enc_len < plain.size(), "deflate reduced size");
    }
}

static void test_capsule_tamper() {
    std::vector<uint8_t> plain = {'h','e','l','l','o',' ','w','o','r','l','d'};
    CraftOptions opts; opts.deterministic_key = true; opts.deflate = false;
    PackResult pr = pack_capsule(plain, opts);
    // flip a ciphertext byte
    pr.bytes[kCapsuleHeaderLen] ^= 0xFF;
    UnpackResult ur = unpack_capsule(pr.bytes.data(), pr.bytes.size());
    DecryptResult dr = decrypt_capsule(ur.capsule);
    CHECK(!dr.ok, "tamper detected (SHA mismatch)");
}

static void test_overlay_roundtrip() {
    // fake PE: minimal MZ + PE signature so it isn't "too small"
    std::vector<uint8_t> pe(512, 0xCC);
    pe[0] = 'M'; pe[1] = 'Z';
    // craft a capsule
    std::vector<uint8_t> plain(256, 0x42);
    CraftOptions opts; opts.deterministic_key = true; opts.deflate = true;
    PackResult pr = pack_capsule(plain, opts);
    CHECK(pr.ok, "pack for overlay ok");
    OverlayAppendResult ar = append_overlay(pe, pr.bytes);
    CHECK(ar.ok, "append_overlay ok");
    CHECK(has_overlay(ar.bytes), "has_overlay true after append");
    CHECK(ar.bytes.size() == pe.size() + pr.bytes.size() + kOverlayTrailerLen,
          "overlay size == pe + capsule + trailer");
    OverlayExtractResult er = extract_overlay(ar.bytes);
    CHECK(er.ok, "extract_overlay ok");
    CHECK(er.capsule_bytes == pr.bytes, "extracted capsule == appended");
    // idempotency: appending again must fail
    OverlayAppendResult ar2 = append_overlay(ar.bytes, pr.bytes);
    CHECK(!ar2.ok, "double-append rejected");
    // a bare PE without overlay
    CHECK(!has_overlay(pe), "bare PE has no overlay");
}

int main() {
    test_chacha20_keystream();
    test_sha256_empty();
    test_sha256_abc();
    test_capsule_roundtrip(true);
    test_capsule_roundtrip(false);
    test_capsule_tamper();
    test_overlay_roundtrip();
    std::printf("\n%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
