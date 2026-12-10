// language: C++, file: src/verdict.hpp, target: Windows 11, MSVC (C++17)
// Candidate verdict: is this file a plausible sideloading asset, in which
// role, and how strongly does the evidence support that?
//
// Phase 3 model — three bands, every point traceable:
//   exploitability  0..50   can this asset actually be used?
//   impact          0..30   if it works, what do you gain?
//   confidence      0..20   how well is the assessment evidenced?
//   total           0..100  -> score 0..10 (total / 10)
//
// Tiers (on score): Real >= 7.0, Likely >= 5.0, Theoretical >= 1.0.
// Blocking factors (KnownDLLs, unrelocatable DLL) override everything:
// Tier::NotApplicable, score 0.
#pragma once

#include <string>
#include <vector>

namespace deepwater {

struct PeImage;          // pe.hpp
struct ProtectionReport; // protect.hpp
struct DynamicScan;      // scan.hpp
struct KnownDllSet;      // kdll.hpp
struct HijackDataset;    // hijack.hpp

enum class Role {
    Unknown,
    Host,   // an EXE whose directory becomes the search path
    Target, // a DLL to plant beside / replace
};

enum class Tier {
    Real,          // score >= 7.0
    Likely,        // 5.0 - 6.9
    Theoretical,   // 1.0 - 4.9
    NotApplicable, // blocked outright
};

// The three scoring bands, kept separate so a report can show where a
// candidate's strength actually comes from.
struct ScoreBands {
    double exploitability = 0.0; // 0..50
    double impact = 0.0;         // 0..30
    double confidence = 0.0;     // 0..20
    double total() const { return exploitability + impact + confidence; }
};

struct Verdict {
    Role role = Role::Unknown;
    Tier tier = Tier::NotApplicable;
    double score = 0.0; // 0..10 (bands.total() / 10)
    ScoreBands bands;
    std::vector<std::string> reasons;   // what supports the verdict
    std::vector<std::string> penalties; // what counts against it
    std::vector<std::string> blockers;  // what defeats it entirely
    std::string summary;

    // Dataset cross-reference, filled when a HijackDataset was supplied:
    // documented_vulns = vulnerable executables listed for this DLL (Target),
    // or how many dataset entries document this EXE (Host).
    size_t documented_vulns = 0;
    std::string documented_vendor; // dataset vendor, when the name matched
};

// dataset may be null: the model still runs, it just cannot credit
// real-world corroboration (confidence and one exploitability point go unearned).
Verdict judge_candidate(const PeImage& img,
                        const ProtectionReport& prot,
                        const DynamicScan& dyn,
                        const KnownDllSet& known,
                        bool trusted,
                        const std::string& file_name,
                        const HijackDataset* dataset = nullptr);

const char* role_str(Role r);
const char* tier_str(Tier t);

} // namespace deepwater
