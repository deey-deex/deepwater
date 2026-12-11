// language: C++, file: src/gui.hpp, target: Windows 11, MSVC (C++17)
// deepwater GUI (Phase 9): pure Win32 + GDI shell over the same core.
// No third-party libraries: a window class, a tab control, list views and
// GDI text — rule 3 (no vendored libraries) stays intact.
//
// The presentation helpers live in gui_fmt and are deliberately free of
// Win32 types, so the test suite drives them directly; the shell in
// gui.cpp only marshals their output onto controls.
#pragma once

#include "validate.hpp"
#include "workflow.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace deepwater {

// Guide wizard, step 1 (payload analyze): plain data so the shell stays
// thin and the formatter Win32-free and unit-testable.
struct GuideAnalyze {
    bool ok = false;
    std::string error;
    std::string path;
    bool is_shellcode = false;    // the switch: shellcode vs PE file
    bool is_dll = false;          // PE kind: DLL vs EXE
    size_t size = 0;              // payload byte count
    std::vector<uint8_t> bytes;   // the payload itself
    std::string text;             // pre-rendered report for the output pane
};

// Guide wizard, step 2 helper (suggest a DLL to mirror): one ranked row per
// DLL the host app imports. Plain data so the formatter stays Win32-free.
struct GuideSuggestRow {
    std::string dll;            // import name as written ("version.dll")
    std::string on_disk;        // resolved path, empty = not found locally
    size_t exports = 0;         // export count of the real DLL (0 if unparsed)
    size_t docs = 0;            // HijackLibs documented host-app count
    bool machine_match = false; // architecture matches the host EXE
};

struct GuideSuggest {
    bool ok = false;
    std::string error;
    std::string exe;                   // the app we inspected
    std::vector<GuideSuggestRow> rows; // ranked best-first
    std::string text;                  // pre-rendered report for the output
};

// Guide wizard, step 2 (craft & build proxy): plain data so the formatter
// stays Win32-free and unit-testable.
struct GuideBuildResult {
    bool ok = false;
    std::string target;        // the analyzed target DLL path
    std::string project_dir;   // where the proxy project was generated
    std::string dll_path;      // built proxy DLL (empty on failure)
    std::string error;         // failure reason (ok == false)
    std::string log;           // per-step compiler log
};
namespace gui_fmt {

// Triage tab: the full text block the read-only output pane shows — the
// CLI's verdict-first layout rebuilt from the shared Assessment.
std::string triage_text(const Assessment& a);

// Scan tab: one ListView row — name, score, tier, role, trust, path.
std::vector<std::string> scan_row(const ScanRow& r);

// Pair tab: one ListView row — counterpart, score, flags, evidence.
std::vector<std::string> pair_row(const PairCandidate& c);

// Validate tab: check lines + sandbox + summary, as the CLI prints them.
std::string validate_text(const ValidateResult& r);

// Guide tab: the standing four-step walkthrough shown in the output pane
// (the wizard keeps its instructions on screen at all times).
std::string guide_intro();

// Guide tab: step-2 report — project dir, built proxy path, per-step
// compiler log, and what to do next.
std::string guide_build_text(const GuideBuildResult& r);

// Guide tab: step-2 helper — the "which DLL should I mirror?" report built
// from the host app's import table (rank, on-disk state, dataset counts).
std::string suggest_text(const GuideSuggest& r);

// Tier -> 0x00BBGGRR for row text colouring (Real green, Likely blue,
// Theoretical amber, N-A grey).
uint32_t tier_color(Tier t);

} // namespace gui_fmt

// Create the shell window and run its message loop; returns after the
// window closes. hinstance is HINSTANCE (kept void* so this header stays
// Win32-free). initial, when non-empty, preloads the Triage tab with it.
int run_gui(void* hinstance, const std::string& initial);

} // namespace deepwater
