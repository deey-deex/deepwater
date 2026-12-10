// language: C++, file: src/pml.hpp, target: Windows 11, MSVC (C++17)
// Native Procmon PML (backing file, version 9) reader for load triage (Phase 2).
// The format is implemented from the published procmon-parser specification
// (docs only, no code vendored). Rows spell operations/results/time exactly
// like Procmon's own CSV export so both inputs classify identically.
#pragma once

#include "procmon.hpp"

namespace deepwater {

// True when the file begins with the PML_ magic (cheap sniff, no full parse).
bool is_pml_file(const std::string& path);

// Reads a PML into a PmLog whose columns mirror Procmon's CSV header
// ("Time of Day","Process Name","PID","Operation","Path","Result","Detail").
// On failure returns a log with ok=false and error set.
// The Detail column is not populated from PML (classification does not use it);
// network/profiling events carry no Path (also not classification-relevant).
PmLog load_procmon_pml(const std::string& path);

} // namespace deepwater
