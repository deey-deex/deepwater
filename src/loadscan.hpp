// language: C++, file: src/loadscan.hpp, target: Windows 11, MSVC (C++17)
// Load classification over a Procmon trace: which image references resolved,
// which were missing (the sideloading surface), which the loader short-circuits.
#pragma once

#include <string>
#include <vector>

namespace deepwater {

struct PmLog;        // procmon.hpp
struct KnownDllSet;  // kdll.hpp

enum class LoadClass {
    Phantom,    // referenced, never found on disk -> plantable name
    Denied,     // exists but the caller could not open it
    Resolvable, // found and opened by the loader
    KnownDll,   // in KnownDLLs: application-directory search never happens
    Unknown,    // seen, but with no conclusive result
};

struct LoadObservation {
    std::string dll;        // base name as seen (first spelling)
    std::string first_path; // first full path observed
    std::string dir;        // directory of first_path
    LoadClass cls = LoadClass::Unknown;
    size_t events = 0;
    size_t success = 0;
    size_t not_found = 0;
    size_t denied = 0;
    std::vector<std::string> processes; // capped, deduplicated
};

struct LoadReport {
    std::vector<LoadObservation> loads; // Phantom -> Denied -> Resolvable -> KnownDll
    size_t rows_considered = 0;
    size_t rows_ignored = 0;
    bool ok = false;
    std::string error;
};

LoadReport classify_loads(const PmLog& log, const KnownDllSet& known);

const char* load_class_str(LoadClass c);

} // namespace deepwater
