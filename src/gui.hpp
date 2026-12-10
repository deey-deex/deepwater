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

// Tier -> 0x00BBGGRR for row text colouring (Real green, Likely blue,
// Theoretical amber, N-A grey).
uint32_t tier_color(Tier t);

} // namespace gui_fmt

// Create the shell window and run its message loop; returns after the
// window closes. hinstance is HINSTANCE (kept void* so this header stays
// Win32-free). initial, when non-empty, preloads the Triage tab with it.
int run_gui(void* hinstance, const std::string& initial);

} // namespace deepwater
