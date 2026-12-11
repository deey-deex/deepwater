// language: C++, file: src/proxy.hpp, target: Windows 11, MSVC (C++17)
// deepwater core: proxy-DLL project generation (Phase 4).
//
// Given a target DLL, emit a compilable project that mirrors its export
// surface exactly (names, ordinals, gaps, mangled + ordinal-only + forwarded),
// hooks DllMain with a payload, clones the RT_VERSION resource, and stomps the
// built file's TimeDateStamp to match the original. Phase 10 adds the evasion
// pack: XOR-encrypted runtime string literals and FNV-1a API hashing of the
// export resolution — both opt-in, so default output stays byte-identical.
// Pure emitters are unit-testable without touching the filesystem;
// write_proxy_project() does IO.
#pragma once

#include "pe.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace deepwater {

enum class PayloadKind { None, MessageBox, Shellcode, Custom, PeFile };

struct ProxyOptions {
    std::string out_dir;     // project directory (CLI fills a default)
    std::string out_name;    // output DLL file name (CLI fills target basename)
    std::string real_path;   // absolute path to the original; empty = runtime
                             // GetSystemDirectoryA() + target basename
    PayloadKind payload = PayloadKind::MessageBox;
    std::vector<uint8_t> shellcode;  // PayloadKind::Shellcode: raw bytes
    std::vector<uint8_t> pe_payload; // PayloadKind::PeFile: raw PE bytes,
                                     // dropped to %TEMP% at load time
    bool pe_is_dll = false;          // PE payload kind: DLL (LoadLibraryW)
                                     // vs EXE (CreateProcessW, detached)
    bool proof_box = false;          // show the deepwater proof MessageBox
                                     // BEFORE running a Shellcode/PeFile
                                     // payload (validate_pair keys its box
                                     // check on this caption)
    std::string payload_source;      // PayloadKind::Custom: run_payload() body
    bool defer = false;              // run payload on a thread-pool worker
    bool clone_version = true;       // clone the RT_VERSION resource
    bool emit_build_bat = true;      // write build.bat
    // Phase 10 — evasion pack (both off by default):
    bool encrypt_strings = false;    // XOR-encrypt runtime string literals in
                                     // the generated source (key = FNV-1a of
                                     // out_name, decrypted on first use)
    bool api_hash = false;           // resolve exports by FNV-1a hash + name
                                     // length over the original's export table
                                     // (forwarders recurse) — no target export
                                     // name appears in the generated source
    std::string deepwater_exe;       // absolute path of this exe (stomp step)
};

struct ProxyProject {
    bool ok = false;
    std::string error;
    std::vector<std::string> files;  // written paths, in write order
    std::string def_text;
    std::string asm_text;
    std::string cpp_text;
    bool version_cloned = false;
    std::string note;      // e.g. why the version resource was skipped
};

// ---- pure emitters (no IO) ----
// .def: LIBRARY + one EXPORTS line per entry. Named exports map onto the
// per-ordinal jump stub (`name = dw_stub_N @ord`), ordinal-only entries use
// `dw_stub_N @ord NONAME`. Names are emitted verbatim: MSVC's .def quoting
// would become part of the export name (observed), so names the format
// cannot represent fail loud instead.
std::string emit_def(const PeImage& img, const ProxyOptions& opts);

// proxy_stub.asm: one `jmp` through the resolution table per export, so the
// original calling convention (args, return, SSE) is preserved exactly.
// x64 -> MASM64 (`[g_table+8*i]`), x86 -> MASM32 (`[_g_table+4*i]`).
std::string emit_asm(const PeImage& img);

// proxy.cpp: extern "C" resolution table, absolute-path LoadLibrary of the
// original, GetProcAddress per export (by name, or MAKEINTRESOURCE for
// ordinal-only — GetProcAddress follows forwarded exports), DllMain payload
// hooks (MessageBox / embedded shellcode runner / custom include) with an
// optional thread-pool deferral.
std::string emit_cpp(const PeImage& img, const ProxyOptions& opts);

// ---- RT_VERSION extraction (in-house resource walker) ----
struct VersionResource {
    bool found = false;
    std::vector<uint8_t> bytes;  // raw VS_VERSIONINFO blob
    uint16_t language = 0;       // e.g. 0x409
    uint32_t resource_id = 0;    // level-2 id (usually 1)
    std::string error;
};
VersionResource extract_version_resource(const PeImage& img);

// proxy.res: the .res file carrying the cloned blob — written directly,
// byte-identical to what rc.exe emits for `LANGUAGE lang` + `1 16`, because
// rc.exe refuses raw file embeds for RT_VERSION (it insists on a full
// VERSIONINFO block). Layout reverse-engineered from rc.exe output: null
// preamble record, then a 32-byte header (DataSize, HeaderSize=0x20, ordinal
// type 16, ordinal name, language DWORD at +22) followed by the data padded
// to DWORD. link.exe consumes .res directly — no rc.exe in the build.
std::vector<uint8_t> emit_res(const VersionResource& vr);

// ---- project on disk ----
// Writes proxy.def / proxy_stub.asm / proxy.cpp / [payload.inc] /
// [proxy.res] / build.bat into opts.out_dir.
ProxyProject write_proxy_project(const PeImage& img, const ProxyOptions& opts);

// Patch TimeDateStamp of a built PE in place (MZ -> PE -> +8). Verifies the
// read-back; fails loud on files that are not PE images.
bool stomp_timestamp(const std::string& path, uint32_t ts, std::string& error);

} // namespace deepwater
