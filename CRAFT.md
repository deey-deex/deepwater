# craft — encrypted payload overlay (Phase 12)

`deepwater craft` is the deepwater port of the **sideslip** loader idea: an
encrypted, integrity-checked payload carried *outside every PE section* as a
post-section overlay, located at runtime by a 16-byte EOF trailer.

## the technique

A proxy DLL produced by `deepwater proxy` (or a converted DLL from
`deepwater convert`) is a normal, boring PE image. `deepwater craft` bakes a
raw payload into it as a **post-section overlay**:

```
[ normal PE image bytes ............ ]
[ DWCP capsule: header + ciphertext ]   <- after the last section's raw data
[ overlay_offset u64 | 'DWOV' u64   ]   <- 16-byte trailer at EOF
```

The ciphertext lives **outside every PE section**, so section-hash scanners
(which hash `.text` / `.data` / `.rsrc`) never see it. On disk the DLL is the
size of a small library; the overlay is invisible to any tool that walks the
section table.

## the capsule

```
magic    u32   'DWCP'
version  u32   1
flags    u32   bit0 = deflated
orig_len u32   plaintext length before compression
enc_len  u32   ciphertext length
key      32B   ChaCha20 key (freshly random per craft)
nonce    12B   ChaCha20 nonce (freshly random per craft)
sha      32B   SHA-256 of the plaintext (verified before execution)
ciphertext[enc_len]
```

The key + nonce travel inside the capsule — they are useless without the
SHA-256 of the plaintext (also inside), which the loader verifies before
execution. Tamper the ciphertext and the SHA check fails; the loader aborts
and never runs.

- **ChaCha20** (RFC 8439), self-contained — no OpenSSL, no Windows CryptoAPI.
- **SHA-256** (FIPS 180-4), self-contained.
- **deflate** via zlib in the builder; a freestanding `puff.c` raw-inflate in
  the runtime stub (no zlib dependency in the loaded DLL).

## the runtime loader (`runtime/dw_loader.c`)

Link this stub into a generated proxy DLL's `DllMain`. On load it:

1. resolves **ntdll** and **kernel32** by hashing the in-memory module list
   (PEB walk) — no `GetModuleHandle`, no import-table leakage of the
   interesting APIs,
2. reads **itself** off disk, seeks to EOF-16, locates the capsule overlay,
3. **ChaCha20-decrypts**, **inflates** (if flagged), **SHA-256-verifies** the
   plaintext,
4. **module-stomps**: maps a signed system DLL (`wintypes.dll`) as an image
   section, copies the plaintext into its `.text` view, makes it RX, and
   jumps in — the executing pages are backed by a Microsoft-signed file.
   Falls back to a private RX allocation (no RWX ever) if stomp fails.

It runs from `DllMain` on a worker thread (`NtCreateThreadEx`) and returns
`TRUE` immediately so the host keeps running.

## usage

```
deepwater craft <proxy.dll> <payload> [-o <out.dll>] [--no-deflate]
```

- `proxy.dll` — a built proxy/converted DLL that will receive the overlay.
- `payload` — raw payload file (shellcode or a PE).
- `-o` — output path (default: overwrite the proxy DLL in place).
- `--no-deflate` — store the payload uncompressed inside the capsule.

The proxy DLL's own behavior is unchanged — its `DllMain` still runs its own
payload hooks. The overlay is consumed only by `runtime/dw_loader.c`, which
the user compiles into that DLL alongside its exports.

## building the loader into a proxy

The CMake defines a `deepwater_loader` static library (Windows only) from
`runtime/dw_loader.c` + `runtime/puff.c`. To bake the loader into a generated
proxy project, link `dw_loader.obj` + `puff.obj` into the proxy DLL build and
ensure its `DllMain` calls into the stub (the stub provides `DllMain`; the
proxy's own payload hooks move into the worker or are dropped).

## verification

`tests/test_craft_codec.cpp` is platform-agnostic (no `windows.h`) and runs
on Linux CI as well as Windows. It covers:

- ChaCha20 RFC 8439 keystream vector,
- SHA-256 empty-string and `"abc"` vectors,
- capsule pack / unpack / decrypt round-trip (deflate on and off),
- tamper detection (ciphertext bit-flip → SHA mismatch → abort),
- PE overlay append / extract / round-trip, idempotency (double-append
  rejected), and bare-PE detection.

```
deepwater craft codec self-tests: 21 checks, 0 failures
```

## notes / caveats

- The on-disk DLL still carries its own PE structure; only the payload is
  hidden in the overlay. A full scanner that reads past the last section
  will see the trailer.
- Module stomping maps `C:\Windows\System32\wintypes.dll` by default; a more
  evasive build would derive the system directory from the loaded ntdll's
  full path (as sideslip does).
- Indirect syscalls + return-address spoofing (sideslip's signature moves)
  are **not** in this stub — it uses kernel32 file APIs and a plain thread
  spawn. Adding them is a follow-up; the capsule codec and overlay plumbing
  are the foundation.

## security note

This is research tooling for defensive engineers studying loader evasion.
Use only on systems you own or are authorized to test.
