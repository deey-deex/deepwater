// language: C++, file: src/kdll.hpp, target: Windows 11, MSVC (C++17)
// KnownDLLs: the loader's hard filter. A DLL name listed here is resolved from
// the KnownDLLs directory (and System32) — application-directory sideloading
// of it is impossible, no matter how writable the app dir is.
#pragma once

#include <string>
#include <vector>

namespace deepwater {

struct KnownDllSet {
    std::vector<std::string> names;  // file names, e.g. "kernel32.dll"
    bool from_registry = false;      // false => bundled approximate fallback
    bool registry32_present = false; // KnownDLLs32 key exists (WOW64 targets)
    bool ok = false;
    std::vector<std::string> notes;  // anything unusual (missing key, fallback...)
};

// Reads HKLM\...\Session Manager\KnownDLLs (+ KnownDLLs32 when present).
KnownDllSet load_known_dlls();

// Case-insensitive; tolerates a path prefix ("C:\x\kernel32.dll") and any
// capitalisation. Empty needle -> false.
bool is_known_dll(const KnownDllSet& set, const std::string& name);

} // namespace deepwater
