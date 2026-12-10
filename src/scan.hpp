// language: C++, file: src/scan.hpp, target: Windows 11, MSVC (C++17)
// Dynamic-load surface: which DLLs can this image load at run time, and where
// are the loader APIs referenced (import table + string constants in the image).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace deepwater {

struct PeImage; // pe.hpp

struct StringHit {
    std::string text;    // the matched string (API name or DLL name)
    uint64_t offset = 0; // file offset of the occurrence
    bool wide = false;   // UTF-16LE vs ASCII
};

struct CallSite {
    std::string api;      // "KERNEL32.dll!LoadLibraryW"
    uint64_t offset = 0;  // file offset of the referencing instruction
    std::string kind;     // "call [iat]", "jmp [iat]", "mov r,[iat]", "abs32"
};

struct DynamicScan {
    // APIs pulled in through the import / delay-import table (mod!name)
    std::vector<std::string> imported;
    bool has_loadlibrary = false;
    bool has_getprocaddress = false;
    bool has_ldr = false; // LdrLoadDll / LdrGetProcedureAddress (ntdll)

    // Literal occurrences of loader API names inside the image (constants used
    // by GetProcAddress-by-name flows and by reflective/indirect loaders).
    std::vector<StringHit> string_hits;

    // DLL-name-like strings ("foo.dll", ASCII and UTF-16) found in the image —
    // the candidate list a dynamic loader would resolve at run time.
    std::vector<StringHit> dll_strings;

    // Code that actually references the IAT slots of loader APIs.
    std::vector<CallSite> callsites;
};

DynamicScan scan_dynamic_loads(const PeImage& img);

} // namespace deepwater
