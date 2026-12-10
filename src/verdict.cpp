// language: C++, file: src/verdict.cpp, target: Windows 11, MSVC (C++17)
//
// Phase 3 scoring — three additive bands, every point traceable:
//
//   EXPLOITABILITY 0..50   can this asset actually be used?
//     target:  export table present 15 | documented in dataset 10 |
//              trusted signature    10 | own deps resolve beside the host
//              (delay-load or DLL-name strings) 10 | forwarded exports 5
//     host:    runnable image       15 | documented vulnerable exe 10 |
//              trusted signature    10 | dynamic load surface 10 |
//              delay-load imports    5
//     both:    -10 unsigned | -5 W+X section | -2 relocations stripped
//
//   IMPACT        0..30   what does a successful sideload buy?
//     base 15: arbitrary code execution in the host process
//      +8: execution inherits a trusted signature
//      +4: system-directory asset (dataset expects %SYSTEM32%/%WINDIR%,
//          or the host itself lives under System32/SysWOW64)
//      +3: fan-out — used by >= 3 documented executables
//
//   CONFIDENCE    0..20   how well is this evidenced?
//      +8: signature trust verified (embedded or catalog)
//      +7: HijackLibs dataset corroborates the name
//      +5: the load mechanism is visible in the image (target: exports or
//          delay-load; host: dynamic load surface)
//
// total 0..100 -> score = total / 10. Tiers: >=7.0 Real, >=5.0 Likely,
// >=1.0 Theoretical. Blockers (KnownDLLs, unrelocatable DLL) override
// everything -> NotApplicable, score 0.
#include "verdict.hpp"

#include "hijack.hpp"
#include "kdll.hpp"
#include "pe.hpp"
#include "protect.hpp"
#include "scan.hpp"

#include <algorithm>

namespace deepwater {
namespace {

std::string base_name(const std::string& s) {
    const size_t slash = s.find_last_of("\\/");
    return slash == std::string::npos ? s : s.substr(slash + 1);
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool contains_ci(const std::string& hay, const char* needle) {
    return lower(hay).find(needle) != std::string::npos;
}

// Does this file/asset belong in a system directory?
//
// For a Target, that is its own path (or the dataset's ExpectedLocations).
// For a Host, the dataset entry we matched is the *target DLL's* file, so the
// credit reads as "the documented pairing for this host is a system-directory
// attack" — which is what HijackLibs records (its hosts are System32
// binaries). The scanned copy's own path still counts via the path checks.
bool system_location(const std::string& file_name, const HijackDataset* ds,
                     const HijackEntry* entry) {
    if (contains_ci(file_name, "system32") || contains_ci(file_name, "syswow64") ||
        contains_ci(file_name, "\\windows\\") || contains_ci(file_name, "%windir%")) {
        return true;
    }
    if (entry) {
        for (const std::string& loc : entry->expected_locations) {
            const std::string l = lower(loc);
            if (l.find("%system32%") != std::string::npos ||
                l.find("%syswow64%") != std::string::npos ||
                l.find("%windir%") != std::string::npos) {
                return true;
            }
        }
    }
    (void)ds;
    return false;
}

} // namespace

const char* role_str(Role r) {
    switch (r) {
        case Role::Host:   return "HOST";
        case Role::Target: return "TARGET";
        default:           return "unknown";
    }
}

const char* tier_str(Tier t) {
    switch (t) {
        case Tier::Real:          return "Real";
        case Tier::Likely:        return "Likely";
        case Tier::Theoretical:   return "Theoretical";
        case Tier::NotApplicable: return "N-A";
    }
    return "N-A";
}

Verdict judge_candidate(const PeImage& img,
                        const ProtectionReport& prot,
                        const DynamicScan& dyn,
                        const KnownDllSet& known,
                        bool trusted,
                        const std::string& file_name,
                        const HijackDataset* dataset) {
    Verdict v;
    const std::string name = base_name(file_name);

    // ---- role ----
    v.role = img.is_dll ? Role::Target : Role::Host;

    // ---- dataset cross-reference (corroboration, never required) ----
    const HijackEntry* entry = nullptr;
    const HijackDataset::VulnExeRef* vuln_exe = nullptr;
    if (dataset && dataset->ok && !name.empty()) {
        if (v.role == Role::Target) {
            entry = dataset->find(name);
            if (entry) v.documented_vulns = entry->vulnerable_executables.size();
        } else {
            vuln_exe = dataset->find_vulnerable_exe(name);
            if (vuln_exe) {
                v.documented_vulns = dataset->count_vulnerable_exe(name);
                entry = &dataset->entries[vuln_exe->entry_index];
            }
        }
        if (entry) v.documented_vendor = entry->vendor;
    }
    const bool documented = entry != nullptr;

    // ---- blockers: nothing else matters once one trips ----
    if (name.empty()) {
        v.blockers.push_back("no file name to judge against KnownDLLs");
    } else if (is_known_dll(known, name)) {
        v.blockers.push_back("listed in KnownDLLs: the loader short-circuits it, "
                             "application-directory search never happens");
    }
    // API-set DLLs (api-ms-win-*, ext-ms-win-*) are virtual: ntdll resolves
    // them through the ApiSetSchema namespace to a real host DLL, so
    // application-directory search never applies to them either.
    {
        const std::string low = lower(name);
        if (low.rfind("api-ms-win-", 0) == 0 || low.rfind("ext-ms-win-", 0) == 0) {
            v.blockers.push_back("API set schema DLL: resolved through ApiSetSchema "
                                 "to a host DLL, application-directory search never applies");
        }
    }
    if (img.relocs_stripped && img.is_dll) {
        v.blockers.push_back("relocations stripped: cannot be loaded at a random base");
    }

    if (!v.blockers.empty()) {
        v.tier = Tier::NotApplicable;
        v.score = 0.0;
        v.summary = "blocked: " + v.blockers.front();
        return v;
    }

    // ---- shared facts ----
    bool delay = false;
    for (const auto& m : img.imports) {
        if (m.delay) { delay = true; break; }
    }
    const bool load_surface =
        dyn.has_loadlibrary || dyn.has_getprocaddress || dyn.has_ldr ||
        !dyn.dll_strings.empty();
    const bool forwarded = [&] {
        for (const auto& e : img.exports) {
            if (e.forwarded) return true;
        }
        return false;
    }();

    // ================= EXPLOITABILITY (0..50) =================
    double& ex = v.bands.exploitability;
    auto add_ex = [&](double delta, const std::string& why) {
        ex = std::max(0.0, std::min(50.0, ex + delta));
        (delta > 0 ? v.reasons : v.penalties).push_back(why);
    };

    if (v.role == Role::Target) {
        if (!img.exports.empty()) {
            add_ex(15.0, "exports present: proxy-DLL can mirror the surface");
        }
        if (documented) {
            add_ex(10.0, "documented in HijackLibs as a hijackable DLL");
        }
        if (delay || !dyn.dll_strings.empty()) {
            add_ex(10.0, "own dependencies resolve beside the host "
                         "(delay-load imports or DLL-name strings)");
        }
        if (forwarded) {
            add_ex(5.0, "forwarded exports: a system copy exists to proxy to");
        }
    } else {
        add_ex(15.0, "runnable image: its directory becomes a search path");
        if (documented) {
            add_ex(10.0, "documented in HijackLibs as a vulnerable executable");
        }
        if (load_surface) {
            add_ex(10.0, "dynamic load surface (loader APIs or DLL-name strings)");
        }
        if (delay) {
            add_ex(5.0, "delay-load imports: dependencies resolved lazily "
                        "from the application directory");
        }
    }
    if (trusted) {
        add_ex(10.0, "trusted signature: the asset passes policy and reputation checks");
    }
    if (!prot.wx_sections.empty()) {
        add_ex(-5.0, "writable+executable section (W+X) present");
    }
    if (img.relocs_stripped) {
        add_ex(-2.0, "relocations stripped (ASLR ineffective)");
    }

    // ================= IMPACT (0..30) =================
    double& im = v.bands.impact;
    auto add_im = [&](double delta, const std::string& why) {
        im = std::max(0.0, std::min(30.0, im + delta));
        (delta > 0 ? v.reasons : v.penalties).push_back(why);
    };

    add_im(15.0, "code execution in the host process on successful sideload");
    if (trusted) {
        add_im(8.0, "execution inherits a trusted signature");
    }
    if (system_location(file_name, dataset, entry)) {
        add_im(4.0, "system-directory asset");
    }
    if (v.documented_vulns >= 3) {
        add_im(3.0, "fan-out: used by " + std::to_string(v.documented_vulns) +
                    " documented executables");
    }

    // ================= CONFIDENCE (0..20) =================
    // Earned points only: what was NOT earned is listed under penalties as
    // an explanation, never subtracted from a base that never held it.
    double& cf = v.bands.confidence;
    auto add_cf = [&](double delta, const char* why) {
        cf = std::max(0.0, std::min(20.0, cf + delta));
        (delta > 0 ? v.reasons : v.penalties).push_back(why);
    };

    if (trusted) {
        add_cf(8.0, "signature trust verified (embedded or catalog)");
    } else {
        v.penalties.push_back("signature not verified: provenance unknown");
    }
    if (documented) {
        add_cf(7.0, "corroborated by the HijackLibs dataset");
    } else if (dataset && dataset->ok) {
        v.penalties.push_back("absent from the HijackLibs dataset");
    }
    const bool mechanism = (v.role == Role::Target)
                               ? (!img.exports.empty() || delay)
                               : load_surface;
    if (mechanism) {
        add_cf(5.0, "load mechanism visible in the image");
    } else {
        v.penalties.push_back("no load mechanism visible in the image");
    }

    // unsigned is already fully priced (no trust points, -8 confidence);
    // record it once as an exploitability penalty for the report.
    if (!trusted) {
        add_ex(-10.0, "unsigned: no provenance, execution policy may refuse it");
    }

    // ---- total -> score ----
    v.score = std::max(0.0, std::min(10.0, v.bands.total() / 10.0));

    // ---- tier ----
    if (v.score >= 7.0)      v.tier = Tier::Real;
    else if (v.score >= 5.0) v.tier = Tier::Likely;
    else if (v.score >= 1.0) v.tier = Tier::Theoretical;
    else                     v.tier = Tier::NotApplicable;

    // ---- summary ----
    char buf[192];
    std::snprintf(buf, sizeof(buf), "%s %s (%.2f/10) [exploit %.0f/50 impact %.0f/30 conf %.0f/20]",
                  role_str(v.role), tier_str(v.tier), v.score,
                  v.bands.exploitability, v.bands.impact, v.bands.confidence);
    v.summary = buf;
    return v;
}

} // namespace deepwater
