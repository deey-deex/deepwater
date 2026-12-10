// language: C++, file: src/workflow.hpp, target: Windows 11, MSVC (C++17)
// deepwater core: end-to-end workflow commands (Phase 7).
//
// The command surface (triage / pair / report / test / procmon) computes its
// answers here so the logic is testable without printf: assess_file() runs
// the full parse -> trust -> protections -> dynamic -> dataset -> verdict
// pipeline once (cmd_info prints from it too), scan_directory() is the sweep
// behind `scan` and directory reports, pair_analyze() turns a file into
// ranked sideload pairs, and the Markdown renderers turn assessments into a
// report file.
#pragma once

#include "catalog.hpp"
#include "hijack.hpp"
#include "kdll.hpp"
#include "pe.hpp"
#include "protect.hpp"
#include "scan.hpp"
#include "trust.hpp"
#include "verdict.hpp"

#include <string>
#include <vector>

namespace deepwater {

// ---------------------------------------------------------------------------
// one file, assessed end to end
// ---------------------------------------------------------------------------

struct Assessment {
    bool ok = false;
    std::string error;
    std::string path;
    std::string file_name;      // base name
    PeImage img;
    TrustResult trust;
    CatalogResult catalog;      // consulted only when there is no blob
    ProtectionReport prot;
    DynamicScan dyn;
    KnownDllSet known;
    Verdict verdict;
    SignerDetail signer;         // filled when an embedded blob exists
    bool dataset_loaded = false; // a usable HijackDataset was supplied
    bool has_blob = false;      // embedded signature present
    bool trusted = false;       // embedded or catalog verified
    bool from_catalog = false;  // trust came from the catalog, not a blob
};

// Full pipeline for one file. Fails loud on unreadable / non-PE input.
// dataset may be null (scores simply lose their cross-reference).
Assessment assess_file(const std::string& path, const HijackDataset* dataset);

// ---------------------------------------------------------------------------
// directory sweep (behind `scan` and directory reports)
// ---------------------------------------------------------------------------

struct ScanRow {
    std::string path;
    std::string name;
    Verdict v;
    bool trusted = false;
};

struct ScanResult {
    bool ok = false;
    std::string error;
    std::string dir;
    std::vector<ScanRow> rows;  // best score first, then path
    size_t files_seen = 0;      // PE-extension files found
    size_t unparsed = 0;        // extension matched but not a PE
    size_t trusted = 0;
    size_t dirs_skipped = 0;    // subtrees that could not be opened (access
                                // denied) — skipped, never fatal
    size_t n_real = 0, n_likely = 0, n_theo = 0, n_na = 0, n_documented = 0;
};

// Recursive, deterministic (sorted) sweep of PE-extension files.
ScanResult scan_directory(const std::string& dir, const HijackDataset* dataset);

bool pe_extension(const std::string& ext);

// ---------------------------------------------------------------------------
// ranked sideload pairs for one file
// ---------------------------------------------------------------------------

struct PairCandidate {
    std::string counterpart;  // target DLL for a host, host EXE for a target
    double score = 0.0;       // of the counterpart, when it could be scored
    Tier tier = Tier::NotApplicable;
    bool on_disk = false;     // counterpart resolves to an existing file
    std::string location;     // where it resolved, when on_disk
    bool documented = false;  // HijackLibs documents this pairing
    std::string detail;       // evidence line (why it is in the list)
};

struct PairResult {
    bool ok = false;
    std::string error;
    std::string subject;
    Role role = Role::Unknown;
    Verdict verdict;                   // the subject's own verdict
    std::vector<PairCandidate> pairs;  // best first
    std::string note;                  // context: no dataset, no imports, ...
    size_t documented_count = 0;
    size_t scored_count = 0;
};

// Host EXE  -> candidate target DLLs: its imported modules, ranked with
//              documented (HijackLibs) pairings first, each scored when the
//              DLL exists where the loader would look.
// Target DLL -> documented vulnerable host executables, each scored when it
//              exists on disk.
// Other roles fail loud ("not a sideloading subject").
PairResult pair_analyze(const std::string& path, const HijackDataset* dataset);

// Resolve a HijackLibs path token: '%SYSTEM32%\x.exe' ->
// 'C:\Windows\System32\x.exe'. SYSTEM32/SYSWOW64/WINDIR are not real
// environment variables, so known tokens are mapped first, then
// ExpandEnvironmentStrings handles the rest. "" when a token survives.
std::string resolve_hijack_path(const std::string& raw);

// ---------------------------------------------------------------------------
// Markdown report rendering
// ---------------------------------------------------------------------------

// Verdict-first single-file report: bands, reasons/penalties/blockers, trust,
// protections, dynamic surface, dataset cross-reference.
std::string render_triage_markdown(const Assessment& a);

// Directory report: header + summary table + per-tier detail sections.
std::string render_scan_markdown(const ScanResult& r, const HijackDataset* dataset);

} // namespace deepwater
