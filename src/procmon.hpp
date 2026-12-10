// language: C++, file: src/procmon.hpp, target: Windows 11, MSVC (C++17)
// Procmon CSV import + path helpers for load classification (Phase 2).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace deepwater {

struct PmEvent {
    std::string time;
    std::string process;
    uint64_t pid = 0;
    std::string operation;
    std::string path;
    std::string result;
    std::string detail;
};

struct PmLog {
    std::vector<std::string> columns; // header as read
    std::vector<PmEvent> events;
    size_t rows_total = 0;
    size_t rows_skipped = 0; // rows lacking the required columns
    bool ok = false;
    std::string error;
};

// Header-driven: finds Path/Operation/Result/Process Name/PID columns by name,
// so export column order and extra columns do not matter.
PmLog parse_procmon_csv(const std::string& text);
PmLog parse_procmon_csv_file(const std::string& path);

// Path helpers shared by classification and reporting.
std::string path_base_name(const std::string& p);   // "C:\\a\\b.dll" -> "b.dll"
std::string path_dir_name(const std::string& p);    // "C:\\a\\b.dll" -> "C:\a"
bool has_image_extension(const std::string& p);     // .dll .exe .sys .ocx .cpl .drv .scr

} // namespace deepwater
