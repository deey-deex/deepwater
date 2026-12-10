// language: C++, file: src/protect.cpp, target: Windows 11, MSVC (C++17)
#include "protect.hpp"
#include "pe.hpp"

#include <cstdio>
#include <cstring>

namespace deepwater {
namespace {

// IMAGE_DLLCHARACTERISTICS bits (winnt.h values, restated to stay freestanding)
constexpr uint16_t kDllCharTermServer = 0x8000;
constexpr uint16_t kDllCharWdmDriver  = 0x2000;

// IMAGE_GUARD_* bits
constexpr uint32_t kGuardCfInstrumented          = 0x00000100;
constexpr uint32_t kGuardCfFunctionTablePresent  = 0x00000400;
constexpr uint32_t kGuardSecurityCookieUnused    = 0x00000800;
constexpr uint32_t kGuardCfEnableExportSuppress  = 0x00008000;
constexpr uint32_t kGuardRfEnable                = 0x00040000;
constexpr uint32_t kGuardRetpolinePresent        = 0x00100000;

// IMAGE_DLLCHARACTERISTICS_EX (debug directory type 20)
constexpr uint32_t kExCetCompat        = 0x01;
constexpr uint32_t kExCetStrict        = 0x02;
constexpr uint32_t kExForwardCfiCompat = 0x40;
constexpr uint32_t kExHotpatchCompat   = 0x80;

constexpr uint32_t kDebugTypeExDllChars = 20;

constexpr uint32_t kScnMemExecute = 0x20000000;
constexpr uint32_t kScnMemWrite   = 0x80000000;

template <typename T>
bool read_at(const std::vector<uint8_t>& b, size_t off, T& out) {
    if (off > b.size() || b.size() - off < sizeof(T)) return false;
    std::memcpy(&out, b.data() + off, sizeof(T));
    return true;
}

// Load-config field offsets: [pe32plus][field]
struct LcOff {
    size_t security_cookie;
    size_t seh_table;
    size_t seh_count;
    size_t guard_cf_table;
    size_t guard_cf_count;
    size_t guard_flags;
};

LcOff load_config_offsets(bool pe32_plus) {
    // Verified against IMAGE_LOAD_CONFIG_DIRECTORY32/64 (winnt.h).
    if (pe32_plus) return {88, 96, 104, 128, 136, 144};
    return {60, 64, 68, 80, 84, 88};
}

} // namespace

ProtectionReport analyze_protections(const PeImage& img) {
    ProtectionReport r;

    // ---- DllCharacteristics ----
    r.aslr = img.has_dll_characteristic(kDllCharDynamicBase);
    r.high_entropy = img.has_dll_characteristic(kDllCharHighEntropyVa);
    r.dep = img.has_dll_characteristic(kDllCharNxCompat);
    r.cfg_dllchar = img.has_dll_characteristic(kDllCharGuardCf);
    r.no_seh = img.has_dll_characteristic(kDllCharNoSeh);
    r.no_isolation = img.has_dll_characteristic(kDllCharNoIsolation);
    r.no_bind = img.has_dll_characteristic(kDllCharNoBind);
    r.wdm_driver = (img.dll_characteristics & kDllCharWdmDriver) != 0;
    r.terminal_server_aware = (img.dll_characteristics & kDllCharTermServer) != 0;

    r.relocs_present = !img.relocs_stripped && img.basereloc_dir.rva != 0;

    // ---- load config ----
    if (img.load_config_dir.rva != 0 && img.load_config_dir.size >= 4) {
        const auto off = img.rva_to_offset(img.load_config_dir.rva);
        if (off) {
            uint32_t size = 0;
            if (read_at(img.bytes, *off, size) && size >= 4) {
                r.load_config_present = true;
                r.load_config_size = size;
                const LcOff o = load_config_offsets(img.pe32_plus);

                uint64_t cookie = 0;
                uint64_t seh_table = 0, seh_count = 0, cf_count = 0;
                uint32_t flags = 0;
                if (img.pe32_plus) {
                    read_at(img.bytes, *off + o.security_cookie, cookie);
                    read_at(img.bytes, *off + o.seh_table, seh_table);
                    read_at(img.bytes, *off + o.seh_count, seh_count);
                    read_at(img.bytes, *off + o.guard_cf_count, cf_count);
                    read_at(img.bytes, *off + o.guard_flags, flags);
                } else {
                    uint32_t v = 0;
                    read_at(img.bytes, *off + o.security_cookie, v); cookie = v;
                    read_at(img.bytes, *off + o.seh_table, v);      seh_table = v;
                    read_at(img.bytes, *off + o.seh_count, v);      seh_count = v;
                    read_at(img.bytes, *off + o.guard_cf_count, v); cf_count = v;
                    read_at(img.bytes, *off + o.guard_flags, flags);
                }

                r.security_cookie = cookie;
                r.seh_table_present = (seh_table != 0 && seh_count != 0);
                r.guard_cf_function_count = cf_count;

                r.cfg_instrumented = (flags & kGuardCfInstrumented) != 0;
                r.cfg_function_table = (flags & kGuardCfFunctionTablePresent) != 0;
                r.cfg_export_suppression = (flags & kGuardCfEnableExportSuppress) != 0;
                r.return_flow_guard = (flags & kGuardRfEnable) != 0;
                r.retpoline = (flags & kGuardRetpolinePresent) != 0;
                r.security_cookie_used = (flags & kGuardSecurityCookieUnused) == 0 && cookie != 0;

                if (size < (img.pe32_plus ? 148u : 92u)) {
                    r.notes.push_back("load config smaller than GuardFlags field");
                }
            } else {
                r.notes.push_back("load config present but unreadable");
            }
        } else {
            r.notes.push_back("load config RVA unresolvable");
        }
    }

    // ---- CET / extended characteristics: debug directory entry type 20 ----
    if (img.debug_dir.rva != 0 && img.debug_dir.size >= 28) {
        const auto off = img.rva_to_offset(img.debug_dir.rva);
        if (off) {
            const size_t count = img.debug_dir.size / 28;
            for (size_t i = 0; i < count && i < 64; ++i) {
                const size_t e = *off + i * 28;
                uint32_t type = 0, data_rva = 0;
                if (!read_at(img.bytes, e + 12, type)) break;
                if (type != kDebugTypeExDllChars) continue;
                if (!read_at(img.bytes, e + 20, data_rva)) continue;
                const auto doff = img.rva_to_offset(data_rva);
                if (!doff) continue;
                uint32_t ex = 0;
                if (read_at(img.bytes, *doff, ex)) {
                    r.ex_chars_present = true;
                    r.ex_chars = ex;
                    r.cet_compat = (ex & kExCetCompat) != 0;
                    r.cet_strict = (ex & kExCetStrict) != 0;
                    r.hotpatch_compatible = (ex & kExHotpatchCompat) != 0;
                    r.forward_cfi_compat = (ex & kExForwardCfiCompat) != 0;
                }
                break;
            }
        }
    }

    // ---- section permissions + entry point placement ----
    for (const auto& s : img.sections) {
        const bool wx = (s.characteristics & kScnMemWrite) != 0 &&
                        (s.characteristics & kScnMemExecute) != 0;
        if (wx) r.wx_sections.push_back(s.name.empty() ? "(unnamed)" : s.name);
    }

    if (img.entry_rva != 0) {
        for (const auto& s : img.sections) {
            const uint32_t span = s.virtual_size ? s.virtual_size : s.raw_size;
            if (img.entry_rva >= s.virtual_address &&
                img.entry_rva - s.virtual_address < span) {
                r.entry_point_in_exec_section =
                    (s.characteristics & kScnMemExecute) != 0;
                break;
            }
        }
    }

    if (!r.relocs_present && !img.is_dll) {
        r.notes.push_back("relocations stripped: ASLR ineffective, fixed load address");
    }
    if (!r.aslr) r.notes.push_back("ASLR off");

    return r;
}

std::string protection_summary(const ProtectionReport& r) {
    std::string s;
    auto add = [&](bool on, const char* n) {
        if (on) {
            if (!s.empty()) s += " ";
            s += n;
        }
    };
    add(r.aslr, "ASLR");
    add(r.high_entropy, "HIGH_ENTROPY");
    add(r.dep, "DEP");
    add(r.cfg_dllchar || r.cfg_instrumented, "CFG");
    add(r.return_flow_guard, "RF");
    add(r.cet_compat, "CET");
    add(r.cet_strict, "CET_STRICT");
    add(r.hotpatch_compatible, "HOTPATCH");
    add(r.retpoline, "RETPOLINE");
    add(r.security_cookie_used, "/GS");
    if (!r.wx_sections.empty()) {
        if (!s.empty()) s += " ";
        s += "W+X(" + std::to_string(r.wx_sections.size()) + ")";
    }
    if (r.relocs_present) {
        if (!s.empty()) s += " ";
        s += "RELOCS";
    }
    return s.empty() ? "none" : s;
}

} // namespace deepwater
