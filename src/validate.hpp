// language: C++, file: src/validate.hpp, target: Windows 11, MSVC (C++17)
// deepwater core: end-to-end validation harness (Phase 8).
//
// Proves a generated host+proxy pair works at run time, not just on disk:
// stage the pair in a private sandbox, run the host with and without the
// planted DLL (the proxy-less run is the control), require the payload
// MessageBox to fire inside the host process, read the loaded module's
// path off the live process to confirm it is the planted copy (never the
// system one), and demand exit-code + stdout parity with the control so a
// crash can never pass as success.
#pragma once

#include <string>
#include <vector>

namespace deepwater {

struct ValidateOptions {
    std::string host_path;     // host EXE to spawn
    std::string dll_path;      // proxy DLL to plant beside it
    bool expect_box = true;    // false for payload=none: skip the box proof
    bool keep_sandbox = false; // leave the staging dir on disk for inspection
    int timeout_ms = 30000;    // give up if the host makes no progress for
                               // this long (re-armed after every dismissed box)
};

struct ValidateCheck {
    bool ok = false;
    std::string label;
};

struct ValidateResult {
    bool ok = false;            // every check passed and no fatal error
    std::string error;          // fatal setup problem (fail loud; no run)
    std::vector<ValidateCheck> checks;
    int boxes = 0;              // payload windows shown and dismissed
    std::string sandbox;        // staging directory (removed unless kept)
    std::string observed_module; // full path of the DLL the host loaded
                                 // (empty = never observed)
    bool exited = false;        // host exited on its own (was not killed)
    unsigned long baseline_exit = 0;
    unsigned long proxy_exit = 0;
};

// Stage, run, observe, compare. Never throws: failures land in error or as
// failing checks, whichever kind they are.
ValidateResult validate_pair(const ValidateOptions& opt);

} // namespace deepwater
