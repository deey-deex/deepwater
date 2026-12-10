// language: C++, file: src/protect.hpp, target: Windows 11, MSVC (C++17)
// Hardening report: DllCharacteristics, load-config (CFG/CF guards), CET via
// debug-dir type 20, section permissions, relocation state.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace deepwater {

struct PeImage; // pe.hpp

struct ProtectionReport {
    // IMAGE_DLLCHARACTERISTICS
    bool aslr = false;
    bool high_entropy = false;
    bool dep = false;
    bool cfg_dllchar = false;      // IMAGE_DLLCHARACTERISTICS_GUARD_CF
    bool no_seh = false;
    bool no_isolation = false;
    bool no_bind = false;
    bool wdm_driver = false;
    bool terminal_server_aware = false;

    // IMAGE_LOAD_CONFIG_DIRECTORY
    bool load_config_present = false;
    uint32_t load_config_size = 0;
    bool cfg_instrumented = false;       // IMAGE_GUARD_CF_INSTRUMENTED
    bool cfg_function_table = false;     // IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT
    bool cfg_export_suppression = false; // IMAGE_GUARD_CF_ENABLE_EXPORT_SUPPRESSION
    bool return_flow_guard = false;      // IMAGE_GUARD_RF_ENABLE
    bool retpoline = false;              // IMAGE_GUARD_RETPOLINE_PRESENT
    uint64_t security_cookie = 0;
    bool security_cookie_used = true;    // false if guard says "unused" or field zero
    bool seh_table_present = false;
    uint64_t guard_cf_function_count = 0;

    // IMAGE_DLLCHARACTERISTICS_EX via debug directory type 20
    bool ex_chars_present = false;
    uint32_t ex_chars = 0;
    bool cet_compat = false;
    bool cet_strict = false;
    bool hotpatch_compatible = false;
    bool forward_cfi_compat = false;

    // sections / image
    std::vector<std::string> wx_sections; // writable + executable
    bool relocs_present = false;
    bool entry_point_in_exec_section = false;

    std::vector<std::string> notes;
};

ProtectionReport analyze_protections(const PeImage& img);

// One-line rollup, e.g. "ASLR HIGH_ENTROPY DEP CFG CET W+X(1)"
std::string protection_summary(const ProtectionReport& r);

} // namespace deepwater
