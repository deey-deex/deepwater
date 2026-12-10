// language: C++, file: src/toolchain.hpp, target: Windows 11, MSVC (C++17)
// deepwater core: toolchain discovery + one-button project builds (Phase 6).
//
// `deepwater build <dir>` compiles a generated proxy project without the
// user ever touching a developer prompt. MSVC is located through vswhere,
// its environment captured from vcvars64/32.bat (`cmd ... && set` parsed
// into KEY=VALUE pairs), and cl / ml64 / link run as child processes with
// that environment block. MinGW is found through PATH plus well-known
// roots and drives g++ / windres (the cloned .res goes straight in, no rc
// dialect differences). Project metadata comes from the deepwater.project
// manifest the generator writes; for projects predating it, inference
// recovers out-name from proxy.def, the stomp target from build.bat, and
// the arch from proxy_stub.asm.
#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace deepwater {

// ---------------------------------------------------------------------------
// discovery
// ---------------------------------------------------------------------------

struct MsvcToolchain {
    bool found = false;
    std::string error;
    std::string vswhere;  // vswhere.exe actually used
    std::string vs_dir;   // installation root (...\18 BuildTools)
    std::string vcvars;   // absolute path to vcvars64.bat / vcvars32.bat
    bool x64 = true;
    std::string describe() const;
};

struct MingwToolchain {
    bool found = false;
    std::string error;
    std::string bin_dir;    // directory holding gcc.exe
    std::string gcc, gxx;   // absolute paths
    std::string windres;    // absolute path (the .res -> COFF step needs it)
    std::string machine;    // `gcc -dumpmachine` (x86_64-w64-mingw32, ...)
    bool x64 = true;
    std::string describe() const;
};

// vswhere -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64
// -> installation root -> VC\Auxiliary\Build\vcvars64|32.bat. Fails loud with
// the reason (vswhere missing / no VC toolset / no vcvars for that arch).
MsvcToolchain detect_msvc(bool x64);

// PATH scan + well-known roots (msys64 mingw64/ucrt64/mingw32, MinGW-w64,
// TDM, scoop, and a vendored copy under tools/ next to this exe). gcc must
// run (`-dumpmachine` decides the arch) and windres must be present, since
// the version resource ships as a binary .res.
MingwToolchain detect_mingw(bool x64);

// ---------------------------------------------------------------------------
// vcvars environment capture
// ---------------------------------------------------------------------------

// `cmd /c "call <vcvars> >nul 2>&1 && set"` -> KEY=VALUE pairs (the first
// '=' splits; values may contain more). Fails loud when the call fails or
// the result has no VCToolsInstallDir (the vcvars success marker).
bool capture_vcvars_env(
    const std::string& vcvars_bat,
    std::vector<std::pair<std::string, std::string>>& pairs,
    std::string& error);

// UTF-16 double-NUL block, ready for CreateProcessW's lpEnvironment.
std::wstring make_env_block(
    const std::vector<std::pair<std::string, std::string>>& pairs);

// Case-insensitive lookup in captured pairs (empty when absent).
std::string env_get(
    const std::vector<std::pair<std::string, std::string>>& pairs,
    const std::string& key);

// Resolve exe_name against the PATH entry of a captured environment.
// Returns the full path, or empty when it is not there (caller fails loud:
// the parent process deliberately has no developer environment).
std::string find_in_env_path(
    const std::vector<std::pair<std::string, std::string>>& pairs,
    const std::string& exe_name);

// ---------------------------------------------------------------------------
// process execution
// ---------------------------------------------------------------------------

struct RunResult {
    bool started = false;  // the process was created
    uint32_t exit_code = 0;
    std::string output;    // merged stdout+stderr
    std::string error;     // spawn / timeout failure (started stays false)
};

// Runs `exe args` in cwd with the given environment (empty = inherit).
// Child output goes to a temp file with stdin on NUL: a chatty child can
// never deadlock a pipe and can never wait for input. 300 s timeout kills
// the child and fails loud.
RunResult run_cmd(const std::string& exe, const std::string& args,
                  const std::string& cwd,
                  const std::vector<std::pair<std::string, std::string>>& env_pairs);

// ---------------------------------------------------------------------------
// project metadata
// ---------------------------------------------------------------------------

struct ProjectMeta {
    bool found = false;
    std::string out_name;  // e.g. VERSION.dll
    std::string arch;      // "x64" | "x86"
    uint32_t ts = 0;       // TimeDateStamp to stomp the built file to
    bool have_ts = false;
    std::string payload;   // messagebox / none / shellcode / custom
    bool defer = false;
    std::string target;    // original module name (export parity)
    std::string real_path; // --real, when the project pinned one
    std::string source;    // "manifest" | "inferred"
};

// deepwater.project: `key=value` lines written by write_proxy_project.
ProjectMeta read_project_meta(const std::string& dir);

// Fallback for pre-manifest projects: out <- proxy.def `LIBRARY "x"`, ts <-
// build.bat `--ts 0x...`, arch <- proxy_stub.asm (`_g_table` => x86, else
// x64 — the generator's EXTERN line decides). Errors when the directory is
// not a deepwater proxy project at all.
ProjectMeta infer_project(const std::string& dir, std::string& error);

// Manifest when present, inference otherwise.
ProjectMeta load_project(const std::string& dir, std::string& error);

// ---------------------------------------------------------------------------
// one-button build
// ---------------------------------------------------------------------------

struct BuildOptions {
    std::string dir;                 // project directory
    std::string out_name;            // -o override (default: meta)
    std::string tool = "auto";       // auto | msvc | mingw
    std::string arch;                // "" (meta decides) | x64 | x86
    bool no_stomp = false;           // skip the TimeDateStamp patch
    bool verbose = false;            // echo every child's full output
};

struct BuildStep {
    std::string label;     // "cl proxy.cpp"
    std::string command;   // full command line, as executed
    bool started = false;  // the child process was created
    uint32_t exit_code = 0;
    std::string output;
};

struct BuildResult {
    bool ok = false;
    std::string error;
    std::vector<BuildStep> steps;  // in execution order
    std::string dll_path;          // absolute path of the built DLL
    std::string toolchain;         // describe() of what ran
    uint32_t stomped_ts = 0;       // 0 = no stomp happened
    ProjectMeta meta;
};

// Compile a generated proxy project end to end:
//   MSVC:  capture vcvars env -> resolve cl/ml64/link -> compile proxy.cpp,
//          assemble proxy_stub.asm, link /DEF -> stomp
//   MinGW: g++ -c proxy.cpp, g++ -c proxy_stub.S (GAS jump stubs generated
//          from the MASM source), windres proxy.res -> COFF, g++ -shared with
//          the .def -> stomp
// Every failing step stops the build and reports its output.
BuildResult build_project(const BuildOptions& opts);

} // namespace deepwater
