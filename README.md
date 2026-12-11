# deepwater

DLL sideloading research platform: discovery, triage, scoring, proxy-DLL generation, EXE→DLL conversion, end-to-end validation, GUI, evasion pack, encrypted payload overlay (`craft`). Built from scratch — all parsers in-house, zero third-party libraries (zlib is compiled from source, nothing vendored prebuilt).

© 2026 Habblo Picasso. All rights reserved.

## Build (MSVC)

```bat
cmake -S . -B build -G "Visual Studio 18 2026" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

(Generator name follows your installed VS — e.g. `"Visual Studio 17 2022"`.)

## Build (MinGW-w64)

```sh
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

### Build (cross, llvm-mingw) — verified

The whole project (all six targets) also cross-compiles from Linux with a
portable [llvm-mingw](https://github.com/mstorsjo/llvm-mingw) toolchain —
no MSVC and no Windows needed:

```sh
cmake -S . -B build-x -DCMAKE_TOOLCHAIN_FILE=<toolchain.cmake> -DCMAKE_BUILD_TYPE=Release -G "Unix Makefiles"
cmake --build build-x
```

Artifacts: `deepwater.exe` (console CLI), `deepwater_gui.exe` (GUI
subsystem), `deepwater_tests.exe`, `deepwater_host.exe`,
`deepwater_craft_tests.exe`, `libdeepwater_loader.a` — all valid PE32+
x86-64 images. Three mingw-specific accommodations live in `CMakeLists.txt`
(`NTDDI_VERSION=NTDDI_WIN8`, `-municode` for the GUI's `wWinMain`) and in
casted HRESULT case labels (`TRUST_E_*`/`CERT_E_*` in `trust.cpp`,
`catalog.cpp` and peers); all are no-ops for MSVC.

## Usage (current)

```
deepwater info <file> [--full]   full static triage:
                                   headers, sections, imports (incl. delay), exports
                                   protections (ASLR/DEP/CFG/CET/GS, W+X, entry placement)
                                   dynamic-load surface (loader-API imports, string
                                     constants, IAT xrefs, DLL-name strings)
                                   trust: embedded Authenticode + signer/chain detail,
                                     or catalog membership for blobless files
                                   verdict (role HOST/TARGET, tier, scored reasons)
deepwater scan <dir> [--full]    score every PE image in a directory with the
                                 50/30/20 model, cross-referenced against HijackLibs
deepwater triage <file> [-o <report.md>] [--dataset <dir>]
                                 verdict-first single-file assessment: score/bands/
                                 evidence, trust, protections, dynamic surface,
                                 dataset cross-reference; -o writes the full
                                 Markdown report (also via `report`)
deepwater pair <file> [--full]   ranked sideload pairs — a host's plantable target
                                 DLLs (imports, documented first), or a target DLL's
                                 documented vulnerable hosts (path-resolved, scored)
deepwater trace <file.pml|.csv> [--process <name>]
                                 classify loader probes from a Procmon trace:
                                 phantom / denied / resolvable / known + dir write
                                 access; --process narrows to one process's rows
deepwater procmon [--out <pml>] [--procmon <path>] [--process <name>]
              [--no-classify] [--] <exe> [args...]
                                 live loader trace: start Procmon on a backing
                                 file, run the exe, stop, classify the capture
deepwater dirs <dir>...          write access to specific directories
deepwater known [name]           KnownDLLs: list them, or test one name
                                 (a hit means the loader short-circuits it)
deepwater proxy <target.dll>     generate a proxy-DLL project:
 [-o <dir>] [--real <path>]        export mirror (.def + MASM jump stubs, ordinals
                                   verbatim; mangled / ordinal-only / forwarded
                                   handled), DllMain payload (messagebox / shellcode /
                                   custom + --defer thread pool), RT_VERSION clone,
                                   build.bat with timestamp stomp; --evasion
                                   (= --encrypt-strings + --api-hash) XOR-
                                   encrypts runtime string literals and resolves
                                   exports by FNV-1a hash instead of by name
deepwater build <dir> [-o <dll>]  one-button compile of a generated project:
 [--tool auto|msvc|mingw]           vswhere -> vcvars env capture -> cl/ml64/link
 [--arch x64|x86] [--no-stomp]      (or g++/windres for MinGW), then timestamp
                                    stomp; metadata from deepwater.project, with
                                    inference from .def/.asm/build.bat as fallback
deepwater stomp <file> --ts <n>  patch TimeDateStamp (dec or 0x hex)
deepwater convert <exe> -o <dll> EXE -> DLL conversion:
 [--keep-cfg]                      IMAGE_FILE_DLL flag, injected DllMain stub +
                                    OEP export bridge (x86/x64), .dwstub section
                                    appended (existing bytes untouched), PE
                                    checksum recomputed, CFG neutralized by default
                                    (--keep-cfg to A/B it); fail loud on stripped
                                    relocs / existing export dir / header overflow
deepwater craft <proxy.dll> <payload>
 [-o <out.dll>] [--no-deflate]    bake an encrypted payload into a built proxy
                                  DLL as a post-section PE overlay: ChaCha20
                                  (per-build key) + optional deflate + SHA-256
                                  integrity tag, located at runtime by a
                                  16-byte EOF trailer. The ciphertext lives
                                  outside every section, invisible to
                                  section-hash scanners; link
                                  runtime/dw_loader.c into the proxy's DllMain
                                  to decrypt + verify + module-stomp + execute
                                  it from signed-module-backed pages
deepwater test <dll> [--against <target>] [--host <exe>] [--no-load]
                                 validate a built artifact: export/ordinal/module/
                                 timestamp parity vs the original, version-resource
                                 parity through version.dll's own APIs, live
                                 LoadLibrary + GetProcAddress sweep over every
                                 export, host-import pair check; exit 0 only if
                                 every check passes
deepwater validate <host.exe> <proxy.dll>
  [--no-box] [--keep] [--timeout <sec>]
                                 end-to-end execution proof: stage the pair in a
                                 private sandbox, run the host with and without
                                 the plant (the proxy-less run is the control),
                                 prove the payload MessageBox fired inside the
                                 host (caption 'deepwater', auto-dismissed),
                                 read the loaded module's path off the live
                                 process to confirm the planted copy (never
                                 System32) is what loaded, and require crash-free
                                 exit + stdout parity with the control; --no-box
                                 skips the MessageBox/module proof for
                                 payload=none, --keep leaves the sandbox behind
deepwater report <file|dir> -o <out.md>
                                 write the Markdown assessment (single file) or the
                                 directory sweep (scan) to a file
deepwater selftest [file]        parse + sanity checks against this binary
deepwater version                build identity
```

## GUI (Phase 9)

`deepwater_gui.exe [file]` — a pure Win32 + GDI shell over the same core:
window class, tab control, list views and GDI text only, zero third-party
libraries (rule 3). The optional argument preloads the Triage tab. Since
Phase 11 the deep-water backdrop PNG is baked into the exe as an `RCDATA`
resource (`gui.rc.in` + WIC decode at paint time), so the shell ships as a
single self-contained binary with no side files. The About box and every
version surface read `src/version.hpp` (`kVersion`) — currently
**deepwater 0.12.0 (phase 12)**.

| tab | pipeline it drives |
|---|---|
| Triage | `assess_file` — verdict, bands, signature, protections, evidence |
| Scan | `scan_directory` — one row per image, tier-coloured score column |
| Pair | `pair_analyze` — ranked pairs with documented / on disk / blocked flags |
| Validate | `validate_pair` — the full Phase 8 harness (control run, MessageBox proof, module-path check, stdout parity) |

Every operation runs on a worker thread and marshals its result back with
`PostMessage`, so the window never blocks; the dataset is discovered the
same way the CLI finds it (`data/hijacklibs` beside the exe, then parents).

## Evasion pack (Phase 10)

`deepwater proxy <target.dll> --evasion` turns on two opt-in hardenings for
the generated project (defaults are off, so existing output stays
byte-identical):

| flag | what it does |
|---|---|
| `--encrypt-strings` | every runtime string literal in the generated `proxy.cpp` (load path, suffix, MessageBox caption/text) is XOR ciphertext with a per-target key (FNV-1a of the output name), decrypted into stack buffers on first use — the built DLL contains no plaintext path or payload text |
| `--api-hash` | exports are resolved by FNV-1a hash + name length walked over the original's own export table; forwarded exports recurse using the forwarder string stored in the *original* image — no target export name appears in the resolver (the `.def` still carries the public surface, which is the export table itself) |
| `--evasion` | both of the above |

What stays visible on purpose: the import table (`LoadLibraryA`,
`GetProcAddress` for forwarder-by-ordinal) and the proxy's own export names —
those are the loader's interface, not storage. Timestamp stomp and RT_VERSION
cloning were already part of the pack; `convert` keeps the original image's
header TimeDateStamp and resources by construction (the injected section adds
to them, never rewrites them).

Verified end to end: an evasion proxy of `System32\version.dll` builds clean,
`deepwater validate` passes 7/7 with the decrypted MessageBox firing, and
binary greps of the built DLL come back empty for the load path and payload
text — while the same greps on a plain build hit.

## Encrypted overlay (Phase 12 — craft)

`deepwater craft <proxy.dll> <payload>` carries an encrypted, integrity-checked
payload **outside every PE section** as a post-section overlay, located at
runtime by a 16-byte EOF trailer. Capsule: ChaCha20 with a per-build key,
optional deflate, SHA-256 integrity tag. The runtime half ships as
`runtime/dw_loader.c` (link it into the proxy's DllMain): locate the trailer →
SHA-256 verify → ChaCha20 decrypt via module-stomped (signed-module-backed)
pages → execute. Full format spec, worked example and design notes live in
**[CRAFT.md](CRAFT.md)**. Codec self-tests: 21/21, including a real-PE
round-trip (pack → overlay onto a built exe → extract → decrypt → verify).

| primitive | choice |
|---|---|
| cipher | ChaCha20, key derived per build (deterministic-key mode available) |
| compression | zlib deflate, optional (`--no-deflate` for raw) |
| integrity | SHA-256 over header + ciphertext |
| placement | post-section overlay + `DWOV`/offset trailer at EOF |
| runtime | single-file C (`runtime/dw_loader.c`), no CRT dependency |

### Verdict tiers

`Real` ≥ 7.0 · `Likely` 5.0–6.9 · `Theoretical` 1.0–4.9 · `N-A` blocked (e.g. the
name is in KnownDLLs, or relocations are stripped on a DLL). Phase 1 uses explicit
additive weights (printed as `+`/`-`/`!` lines so every point is traceable);
Phase 3 replaces them with the exploitability/impact/confidence model while
keeping the same thresholds.

Roadmap lives in `PLAN.md`. A checked phase means it built clean, tests ran green, and it was demonstrated against a real binary.

## Getting Started

See the newly written **[Beginner Usage Guide](GETTING_STARTED.md)** for a
zero-knowledge step-by-step walkthrough: from the first CMake configure through
the full DLL-sideloading recipe with `where.exe`, including expected output at
each step and troubleshooting tips.

### Signature semantics

`info` reports **embedded** Authenticode only, from two independent signals:

| output | meaning |
|---|---|
| `VALID (embedded)` | cert table present and `WinVerifyTrust` returned `ERROR_SUCCESS` |
| `INVALID (embedded blob present, rejected: …)` | blob exists but fails verification |
| `ABSENT (no embedded blob; may be catalog-signed)` | security directory empty — the file may still be trusted via a `.cat` catalog (common for Windows system binaries); catalog verification lands in Phase 1 |
