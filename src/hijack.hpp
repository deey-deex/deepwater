// language: C++, file: src/hijack.hpp, target: Windows 11, MSVC (C++17)
// HijackLibs dataset loader (Phase 3): walks a directory tree of the
// project's YML files and exposes lookups by DLL name. Parsing is a
// deliberately small YAML subset implemented in-house (src/hijack.cpp);
// no third-party parser is used.
#pragma once

#include <cstddef>
#include <string>
#include <unordered_map>
#include <vector>

namespace deepwater {

// One "VulnerableExecutables" record.
struct HijackVulnExe {
    std::string path;       // as written, env-var form: '%SYSTEM32%\choice.exe'
    std::string type;       // "Sideloading" | "Search Order" | ...
    std::string condition;  // optional free text
    std::vector<std::string> sha256; // optional observed hashes
};

// One YML file == one hijackable DLL.
struct HijackEntry {
    std::string name;    // "version.dll" (original case)
    std::string vendor;  // "Microsoft", "ABBYY", ...
    std::vector<std::string> expected_locations;
    std::vector<HijackVulnExe> vulnerable_executables;
    std::vector<std::string> resources;
    std::string source;  // relative path of the YML file
};

struct HijackDataset {
    std::vector<HijackEntry> entries;
    std::string error;               // set when ok == false
    std::string source_hint;         // directory the dataset was loaded from
    size_t files_seen = 0;
    size_t files_parsed = 0;
    size_t files_failed = 0;
    bool ok = false;

    // Reverse index: every documented vulnerable executable across the
    // dataset, keyed by lowercased basename. Built once after loading.
    struct VulnExeRef {
        std::string exe;           // lowercased basename: "choice.exe"
        std::string dll;           // lowercased DLL name: "version.dll"
        std::string type;          // "Sideloading" | "Search Order" | ...
        size_t entry_index = 0;    // index into entries (stable, no pointers)
    };
    std::vector<VulnExeRef> vuln_exe_index;

    const HijackEntry* find(const std::string& dll_name) const; // case-insensitive
    // First documented vulnerable-executable record for this EXE name, else null.
    const VulnExeRef* find_vulnerable_exe(const std::string& exe_name) const;
    // How many dataset entries document this EXE as a vulnerable host.
    size_t count_vulnerable_exe(const std::string& exe_name) const;
};

// Recursively loads every *.yml / *.yaml under dir. A file that fails to
// parse is counted, not fatal; ok == false only when nothing parsed.
HijackDataset load_hijacklibs(const std::string& dir);

// Minimal YAML-subset node, exposed for tests. Supports: block mappings,
// block sequences ('- ' items, both column-0 and indented styles), plain and
// quoted scalars, '#' comments outside quotes, '---' document markers, and
// literal/folded scalars ('|', '>').
struct YamlNode {
    enum class Kind { Scalar, Map, Seq };
    Kind kind = Kind::Scalar;
    std::string scalar;
    std::vector<std::pair<std::string, YamlNode>> map; // insertion order kept
    std::vector<YamlNode> seq;

    const YamlNode* get(const std::string& key) const; // map lookup, else null
    std::string get_str(const std::string& key) const; // scalar or ""
};

// Parses one YAML document. Returns false + error on structural failure.
bool yaml_parse(const std::string& text, YamlNode& out, std::string& error);

} // namespace deepwater
