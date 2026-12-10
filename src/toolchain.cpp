// language: C++, file: src/toolchain.cpp, target: Windows 11, MSVC (C++17)
// deepwater core: toolchain discovery + one-button project builds (Phase 6).
// Contract in toolchain.hpp. Everything here is either a discovery probe or
// a child-process driver: no third-party build tool is assumed present, and
// every failure path carries the reason (and the child's output) upward.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "toolchain.hpp"

#include "proxy.hpp"  // stomp_timestamp

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <vector>

namespace deepwater {
namespace fs = std::filesystem;

namespace {

// ---------------------------------------------------------------------------
// small string / path helpers
// ---------------------------------------------------------------------------

std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n'))
        ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' ||
                     s[b - 1] == '\n'))
        --b;
    return s.substr(a, b - a);
}

bool starts_with(const std::string& s, const char* p) {
    const size_t n = std::strlen(p);
    return s.size() >= n && s.compare(0, n, p) == 0;
}

std::vector<std::string> split_char(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == sep) { out.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    out.push_back(cur);
    return out;
}

// KEY=VALUE keys must look like identifiers: `set` output also carries
// drive-cwd pseudo-variables that start with '=' and banner lines that may
// contain '=' — neither belongs in an environment block.
bool is_ident(const std::string& s) {
    if (s.empty()) return false;
    if (!std::isalpha(static_cast<unsigned char>(s[0])) && s[0] != '_')
        return false;
    for (char c : s)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_')
            return false;
    return true;
}

std::string win_error(DWORD e) {
    char buf[512] = {};
    const DWORD n = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e,
        0, buf, static_cast<DWORD>(sizeof buf), nullptr);
    std::string m = n ? std::string(buf, n) : std::to_string(e);
    while (!m.empty() && (m.back() == '\r' || m.back() == '\n' || m.back() == ' '))
        m.pop_back();
    return m;
}

std::string getenv_str(const char* name) {
    char buf[1024] = {};
    const DWORD n = GetEnvironmentVariableA(name, buf, static_cast<DWORD>(sizeof buf));
    if (n == 0 || n >= sizeof buf) return {};
    return std::string(buf, n);
}

std::string module_dir() {
    char mod[MAX_PATH] = {};
    const DWORD n = GetModuleFileNameA(nullptr, mod, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    return fs::path(mod).parent_path().string();
}

std::wstring to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_ACP, 0, s.data(),
                                      static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()),
                        w.data(), n);
    return w;
}

// Inverse of to_wide: UTF-16 -> narrow using the ANSI code page. Round-trips
// with to_wide so an env var captured here and re-emitted by make_env_block
// stays byte-identical (PATH values are system-codepage on Windows).
std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_ACP, 0, w.data(),
                                      static_cast<int>(w.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, 0, w.data(), static_cast<int>(w.size()),
                        s.data(), n, nullptr, nullptr);
    return s;
}

std::string quote(const std::string& s) {
    return "\"" + s + "\"";
}

}  // namespace

// ---------------------------------------------------------------------------
// process execution
// ---------------------------------------------------------------------------

RunResult run_cmd(const std::string& exe, const std::string& args,
                  const std::string& cwd,
                  const std::vector<std::pair<std::string, std::string>>& env_pairs) {
    RunResult r;
    if (exe.empty()) { r.error = "run_cmd: empty executable"; return r; }

    // Child output goes to a temp file, not a pipe: a chatty child can
    // never deadlock us, and stdin on NUL means nothing can block on input.
    wchar_t tdir[MAX_PATH + 1] = {};
    if (GetTempPathW(MAX_PATH, tdir) == 0) {
        r.error = "GetTempPath failed: " + win_error(GetLastError());
        return r;
    }
    static volatile LONG s_counter = 0;
    const LONG nth = InterlockedIncrement(&s_counter);
    wchar_t log[MAX_PATH + 1] = {};
    swprintf_s(log, L"%sdw_%lu_%ld.log", tdir,
               static_cast<unsigned long>(GetCurrentProcessId()), nth);

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    HANDLE hLog = CreateFileW(log, GENERIC_WRITE, FILE_SHARE_READ, &sa,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hLog == INVALID_HANDLE_VALUE) {
        r.error = "cannot create temp log: " + win_error(GetLastError());
        return r;
    }
    HANDLE hNul = CreateFileW(L"nul", GENERIC_READ, FILE_SHARE_READ, &sa,
                              OPEN_EXISTING, 0, nullptr);

    // Quoted exe when it carries a path (spaces live in VS paths); a bare
    // name (cmd.exe) resolves through the standard search order.
    const bool has_path = exe.find('/') != std::string::npos ||
                          exe.find('\\') != std::string::npos;
    std::string cl = has_path ? quote(exe) : exe;
    if (!args.empty()) { cl += " "; cl += args; }
    std::wstring wcl = to_wide(cl);

    std::wstring wapp, wcwd;
    if (has_path) wapp = to_wide(exe);
    if (!cwd.empty()) wcwd = to_wide(cwd);

    std::wstring wenv = make_env_block(env_pairs);
    const bool have_env = !env_pairs.empty();

    STARTUPINFOW si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = (hNul != INVALID_HANDLE_VALUE) ? hNul : nullptr;
    si.hStdOutput = hLog;
    si.hStdError = hLog;
    PROCESS_INFORMATION pi{};

    const DWORD flags = CREATE_NO_WINDOW |
                        (have_env ? CREATE_UNICODE_ENVIRONMENT : 0);
    const BOOL ok = CreateProcessW(
        has_path ? wapp.c_str() : nullptr, wcl.data(), nullptr, nullptr, TRUE,
        flags, have_env ? wenv.data() : nullptr,
        wcwd.empty() ? nullptr : wcwd.c_str(), &si, &pi);

    if (!ok) {
        const DWORD e = GetLastError();
        CloseHandle(hLog);
        if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
        DeleteFileW(log);
        r.error = "cannot start " + exe + ": " + win_error(e);
        return r;
    }

    const DWORD wr = WaitForSingleObject(pi.hProcess, 300000);
    if (wr == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 0xEEEE);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(hLog);
        if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
        DeleteFileW(log);
        r.error = exe + " timed out after 300 s (killed)";
        return r;
    }

    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hLog);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);

    {
        std::ifstream f(fs::path(log), std::ios::binary);
        if (f) {
            constexpr size_t kCap = 4u << 20;  // 4 MB of child output, max
            std::vector<char> buf(1 << 16);
            while (f) {
                f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
                const std::streamsize g = f.gcount();
                if (g <= 0) break;
                if (r.output.size() + static_cast<size_t>(g) > kCap) {
                    r.output.append(buf.data(), kCap - r.output.size());
                    r.output += "\n... [output truncated]";
                    break;
                }
                r.output.append(buf.data(), static_cast<size_t>(g));
            }
        }
    }
    DeleteFileW(log);

    r.started = true;
    r.exit_code = static_cast<uint32_t>(code);
    return r;
}

// ---------------------------------------------------------------------------
// vcvars environment capture
// ---------------------------------------------------------------------------

bool capture_vcvars_env(const std::string& vcvars_bat,
                        std::vector<std::pair<std::string, std::string>>& pairs,
                        std::string& error) {
    pairs.clear();
    std::error_code ec;
    if (vcvars_bat.empty() || !fs::exists(vcvars_bat, ec)) {
        error = "vcvars batch not found: " + vcvars_bat;
        return false;
    }
    // `& set` (not `&&`): a noisy nonzero errorlevel from an otherwise
    // successful vcvars must not swallow the environment. The
    // VCToolsInstallDir marker below is the real success test.
    const std::string args =
        "/c call \"" + vcvars_bat + "\" 2>&1 & set";
    RunResult rr = run_cmd("cmd.exe", args,
                           fs::path(vcvars_bat).parent_path().string(), {});
    if (!rr.started) { error = "cannot run cmd.exe: " + rr.error; return false; }

    std::istringstream is(rr.output);
    std::string line;
    while (std::getline(is, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto eq = line.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        const std::string key = line.substr(0, eq);
        if (!is_ident(key)) continue;
        pairs.emplace_back(key, line.substr(eq + 1));
    }
    if (env_get(pairs, "VCToolsInstallDir").empty()) {
        error = "vcvars produced no VCToolsInstallDir (the call failed):";
        // carry the first lines of what cmd actually said
        std::istringstream ls(rr.output);
        int shown = 0;
        while (shown < 6 && std::getline(ls, line)) {
            if (!trim(line).empty()) { error += "\n  " + trim(line); ++shown; }
        }
        if (shown == 0) error += " (no output captured)";
        return false;
    }
    return true;
}

std::wstring make_env_block(
    const std::vector<std::pair<std::string, std::string>>& pairs) {
    std::wstring blk;
    for (const auto& p : pairs) {
        blk += to_wide(p.first);
        blk += L'=';
        blk += to_wide(p.second);
        blk += L'\0';
    }
    blk += L'\0';
    return blk;
}

// Build a child environment that inherits the parent's variables and prepends
// `extra_dir` to PATH. The MinGW driver needs this: detect_mingw() locates
// gcc/g++ by scanning candidate roots (not via PATH), so the parent PATH
// usually does NOT contain the toolchain's bin dir. g++.exe still launches
// (it is invoked by absolute path), but the cc1plus / as it spawns live in
// libexec and load runtime DLLs (libgcc_s_seh-1.dll, libwinpthread-1.dll,
// ...) from the bin dir via PATH. Without bin on PATH those DLLs fail to
// load at child init: the OS dialog is suppressed by CREATE_NO_WINDOW and
// the process exits 1 with NO captured stderr — the exact "g++ proxy.cpp
// failed (exit 1), empty output" symptom. Prepending bin fixes it.
std::vector<std::pair<std::string, std::string>> env_with_path(
    const std::string& extra_dir) {
    std::vector<std::pair<std::string, std::string>> pairs;
    // Case-insensitive PATH lookup against the captured pairs.
    auto find_path = [&pairs](size_t& idx) -> bool {
        for (size_t i = 0; i < pairs.size(); ++i) {
            const std::string& k = pairs[i].first;
            if (k.size() == 4 &&
                (k[0] == 'P' || k[0] == 'p') && (k[1] == 'A' || k[1] == 'a') &&
                (k[2] == 'T' || k[2] == 't') && (k[3] == 'H' || k[3] == 'h')) {
                idx = i;
                return true;
            }
        }
        return false;
    };

    // Snapshot the parent environment block (KEY=VALUE\0...).
    if (WCHAR* block = GetEnvironmentStringsW()) {
        for (const WCHAR* p = block; *p; p += wcslen(p) + 1) {
            const std::wstring ws(p);
            // Skip weird Windows pseudo-variables ("<" prefix, "=ExitCode" etc).
            if (ws.empty() || ws[0] == L'=' || ws[0] == L'<') continue;
            const size_t eq = ws.find(L'=');
            if (eq == std::wstring::npos || eq == 0) continue;
            pairs.emplace_back(narrow(std::wstring(ws, 0, eq)),
                               narrow(std::wstring(ws, eq + 1)));
        }
        FreeEnvironmentStringsW(block);
    }

    const std::string extra = trim(extra_dir);
    size_t idx = 0;
    if (!extra.empty() && find_path(idx)) {
        std::string& path = pairs[idx].second;
        if (path.find(extra) == std::string::npos) {
            path = extra + ";" + path;
        }
    } else if (!extra.empty()) {
        pairs.emplace_back("PATH", extra);
    }
    return pairs;
}

std::string env_get(
    const std::vector<std::pair<std::string, std::string>>& pairs,
    const std::string& key) {
    for (const auto& p : pairs)
        if (_stricmp(p.first.c_str(), key.c_str()) == 0) return p.second;
    return {};
}

std::string find_in_env_path(
    const std::vector<std::pair<std::string, std::string>>& pairs,
    const std::string& exe_name) {
    const std::string path = env_get(pairs, "PATH");
    for (std::string dir : split_char(path, ';')) {
        dir = trim(dir);
        if (dir.size() >= 2 && dir.front() == '"' && dir.back() == '"')
            dir = dir.substr(1, dir.size() - 2);
        if (dir.empty() || dir.find('%') != std::string::npos) continue;
        std::error_code ec;
        const fs::path cand = fs::path(dir) / exe_name;
        if (fs::exists(cand, ec)) return cand.string();
    }
    return {};
}

// ---------------------------------------------------------------------------
// discovery: MSVC
// ---------------------------------------------------------------------------

MsvcToolchain detect_msvc(bool x64) {
    MsvcToolchain t;
    t.x64 = x64;

    std::vector<std::string> cands;
    const std::string pf86 = getenv_str("ProgramFiles(x86)");
    const std::string pf = getenv_str("ProgramFiles");
    if (!pf86.empty())
        cands.push_back(pf86 + "\\Microsoft Visual Studio\\Installer\\vswhere.exe");
    if (!pf.empty())
        cands.push_back(pf + "\\Microsoft Visual Studio\\Installer\\vswhere.exe");
    std::string vswhere;
    for (const auto& c : cands) {
        std::error_code ec;
        if (fs::exists(c, ec)) { vswhere = c; break; }
    }
    if (vswhere.empty()) {
        t.error = "vswhere.exe not found (install Visual Studio or Build Tools)";
        return t;
    }
    t.vswhere = vswhere;

    RunResult rr = run_cmd(
        vswhere,
        "-latest -products * -requires "
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64 "
        "-property installationPath",
        "", {});
    if (!rr.started) { t.error = "cannot run vswhere: " + rr.error; return t; }
    std::istringstream is(rr.output);
    std::string line;
    while (std::getline(is, line)) {
        line = trim(line);
        if (!line.empty()) { t.vs_dir = line; break; }
    }
    if (t.vs_dir.empty()) {
        t.error = "vswhere found no Visual Studio installation with the C++ toolset";
        return t;
    }

    const std::string vcvars_name = x64 ? "vcvars64.bat" : "vcvars32.bat";
    t.vcvars = t.vs_dir + "\\VC\\Auxiliary\\Build\\" + vcvars_name;
    std::error_code ec;
    if (!fs::exists(t.vcvars, ec)) {
        t.error = vcvars_name + " not found under " + t.vs_dir +
                  " (installation has no C++ tools for this arch?)";
        return t;
    }
    t.found = true;
    return t;
}

std::string MsvcToolchain::describe() const {
    if (!found) return "MSVC: " + error;
    std::string ver;
    std::error_code ec;
    const fs::path root = fs::path(vs_dir) / "VC" / "Tools" / "MSVC";
    for (auto it = fs::directory_iterator(root, ec);
         !ec && it != fs::directory_iterator(); it.increment(ec)) {
        std::error_code ec2;
        if (!it->is_directory(ec2)) continue;
        const std::string n = it->path().filename().string();
        if (n > ver) ver = n;  // versions sort lexicographically
    }
    std::string s = "MSVC " + (ver.empty() ? std::string("?") : ver);
    s += " (" + vs_dir + ")";
    return s;
}

// ---------------------------------------------------------------------------
// discovery: MinGW
// ---------------------------------------------------------------------------

namespace {

// PATH first (an installed toolchain wins), then well-known roots, then a
// vendored copy under tools/ beside this executable (the same convention as
// the HijackLibs dataset and the bundled Procmon).
std::vector<fs::path> mingw_candidate_dirs() {
    std::vector<fs::path> v;
    for (std::string d : split_char(getenv_str("PATH"), ';')) {
        d = trim(d);
        if (d.empty() || d.find('%') != std::string::npos) continue;
        v.push_back(fs::path(d));
    }
    const std::string drive =
        getenv_str("SystemDrive").empty() ? std::string("C:")
                                          : getenv_str("SystemDrive");
    static const char* kFixed[] = {
        "\\msys64\\mingw64\\bin", "\\msys64\\ucrt64\\bin",
        "\\msys64\\mingw32\\bin", "\\msys64\\clang64\\bin",
        "\\msys2\\mingw64\\bin",  "\\MinGW\\bin",
        "\\MinGW-w64\\mingw64\\bin", "\\MinGW-w64\\mingw32\\bin",
        "\\TDM-GCC-64\\bin",
    };
    for (const char* f : kFixed) v.push_back(fs::path(drive + f));
    const std::string pd = getenv_str("ProgramData");
    if (!pd.empty())
        v.push_back(fs::path(pd + "\\chocolatey\\lib\\mingw\\tools\\mingw64\\bin"));

    fs::path md = module_dir();
    for (int up = 0; up < 4 && !md.empty(); ++up, md = md.parent_path()) {
        const fs::path tools = md / "tools";
        std::error_code ec;
        if (!fs::is_directory(tools, ec)) continue;
        for (auto it = fs::directory_iterator(tools, ec);
             !ec && it != fs::directory_iterator(); it.increment(ec)) {
            std::error_code ec2;
            if (!it->is_directory(ec2)) continue;
            v.push_back(it->path() / "bin");
        }
    }
    return v;
}

}  // namespace

MingwToolchain detect_mingw(bool x64) {
    MingwToolchain t;
    t.x64 = x64;

    std::string notes;
    std::set<std::string> seen;
    for (const auto& dir : mingw_candidate_dirs()) {
        if (!seen.insert(dir.string()).second) continue;
        std::error_code ec;
        const fs::path gcc = dir / "gcc.exe";
        if (!fs::exists(gcc, ec)) continue;

        std::string gxx;
        const char* gxx_names[] = {
            "g++.exe",
            x64 ? "x86_64-w64-mingw32-g++.exe" : "i686-w64-mingw32-g++.exe",
        };
        for (const char* n : gxx_names) {
            if (fs::exists(dir / n, ec)) { gxx = (dir / n).string(); break; }
        }
        if (gxx.empty()) {
            notes += "  " + dir.string() + ": gcc.exe without g++.exe\n";
            continue;
        }

        // The compiler proves itself and declares its own arch.
        RunResult rr = run_cmd(gcc.string(), "-dumpmachine", dir.string(), {});
        if (!rr.started || rr.exit_code != 0) {
            notes += "  " + dir.string() + ": gcc.exe does not run\n";
            continue;
        }
        const std::string machine = trim(rr.output);
        const bool is64 = starts_with(machine, "x86_64") ||
                          starts_with(machine, "amd64");
        if (is64 != x64) {
            notes += "  " + dir.string() + ": " + machine + " (project needs " +
                     (x64 ? "x64" : "x86") + ")\n";
            continue;
        }

        t.found = true;
        t.bin_dir = dir.string();
        t.gcc = gcc.string();
        t.gxx = gxx;
        t.machine = machine;
        const fs::path wr = dir / "windres.exe";
        if (fs::exists(wr, ec)) t.windres = wr.string();
        return t;
    }

    if (!notes.empty()) {
        t.error = "MinGW candidates rejected:\n" + notes;
    } else {
        t.error = "no MinGW toolchain found (PATH, msys64, MinGW-w64, TDM, "
                  "tools/) — the MinGW build needs gcc + g++";
    }
    return t;
}

std::string MingwToolchain::describe() const {
    if (!found) return "MinGW: " + error;
    std::string s = "MinGW " + machine + " (" + bin_dir + ")";
    if (windres.empty()) s += " [windres.exe MISSING]";
    return s;
}

// ---------------------------------------------------------------------------
// project metadata
// ---------------------------------------------------------------------------

ProjectMeta read_project_meta(const std::string& dir) {
    ProjectMeta m;
    std::ifstream f(fs::path(dir) / "deepwater.project");
    if (!f) return m;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        line = trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        const auto eq = line.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        const std::string k = line.substr(0, eq);
        const std::string v = line.substr(eq + 1);
        if (k == "out") m.out_name = v;
        else if (k == "arch") m.arch = v;
        else if (k == "ts") {
            char* end = nullptr;
            const unsigned long x = std::strtoul(v.c_str(), &end, 0);
            if (end && *end == '\0' && end != v.c_str()) {
                m.ts = static_cast<uint32_t>(x);
                m.have_ts = true;
            }
        }
        else if (k == "payload") m.payload = v;
        else if (k == "defer") m.defer = (v == "1" || v == "true");
        else if (k == "target") m.target = v;
        else if (k == "real") m.real_path = v;
    }
    m.found = true;
    m.source = "manifest";
    return m;
}

ProjectMeta infer_project(const std::string& dir, std::string& error) {
    ProjectMeta m;
    std::error_code ec;
    const fs::path def = fs::path(dir) / "proxy.def";
    const fs::path asmp = fs::path(dir) / "proxy_stub.asm";
    if (!fs::exists(def, ec) || !fs::exists(asmp, ec)) {
        error = "not a deepwater proxy project: " + dir +
                " has no proxy.def / proxy_stub.asm (run `deepwater proxy` "
                "to generate one)";
        return m;
    }

    // out name <- LIBRARY "x"
    {
        std::ifstream f(def);
        std::string line;
        while (std::getline(f, line)) {
            const std::string t = trim(line);
            if (!starts_with(t, "LIBRARY")) continue;
            std::string v = trim(t.substr(7));
            if (v.size() >= 2 && v.front() == '"' && v.back() == '"')
                v = v.substr(1, v.size() - 2);
            if (!v.empty()) m.out_name = v;
            break;
        }
    }

    // arch <- the generator's EXTERN line: x86 tables are underscored
    {
        std::ifstream f(asmp);
        std::string line;
        bool saw_extern = false;
        while (std::getline(f, line)) {
            const std::string t = trim(line);
            if (!starts_with(t, "EXTERN")) continue;
            saw_extern = true;
            m.arch = t.find("_g_table") != std::string::npos ? "x86" : "x64";
            break;
        }
        if (!saw_extern) {
            error = "proxy_stub.asm has no EXTERN line — cannot infer the arch";
            return ProjectMeta{};
        }
    }

    // stomp target <- build.bat `--ts 0x...`
    {
        std::ifstream f(fs::path(dir) / "build.bat");
        if (f) {
            std::string all((std::istreambuf_iterator<char>(f)),
                            std::istreambuf_iterator<char>());
            const auto p = all.find("--ts ");
            if (p != std::string::npos) {
                char* end = nullptr;
                const unsigned long x =
                    std::strtoul(all.c_str() + p + 5, &end, 0);
                if (end && end != all.c_str() + p + 5) {
                    m.ts = static_cast<uint32_t>(x);
                    m.have_ts = true;
                }
            }
        }
    }

    m.found = true;
    m.source = "inferred";
    return m;
}

ProjectMeta load_project(const std::string& dir, std::string& error) {
    ProjectMeta m = read_project_meta(dir);
    if (m.found) return m;
    return infer_project(dir, error);
}

// ---------------------------------------------------------------------------
// GAS translation of the MASM jump stubs (MinGW path)
// ---------------------------------------------------------------------------

namespace {

// proxy_stub.asm is formulaic (the generator owns its shape): an EXTERN for
// the resolution table and one `<label> PROC / jmp <TYPE> PTR [<table>+N] /
// ENDP` block per export. Translate that into AT&T syntax: the body of a
// numeric-suffixed label is the jump through table+stride*i, anything else
// (the `dw_stub_unused` filler) is a plain ret.
bool emit_gas_from_masm(const std::string& masm, bool x64, std::string& gas,
                        std::string& error) {
    std::string table;
    std::vector<std::string> labels;
    std::istringstream is(masm);
    std::string line;
    while (std::getline(is, line)) {
        const std::string t = trim(line);
        if (starts_with(t, "EXTERN ")) {
            const auto colon = t.find(':');
            if (colon != std::string::npos)
                table = trim(t.substr(7, colon - 7));
            continue;
        }
        std::istringstream ls(t);
        std::string a, b, c;
        // exactly `<label> PROC` — a third token means it is something else
        if ((ls >> a >> b) && b == "PROC" && !(ls >> c))
            labels.push_back(a);
    }
    if (table.empty()) {
        error = "proxy_stub.asm has no EXTERN line — cannot build the GAS stubs";
        return false;
    }

    gas = "# proxy_stub.S - GAS jump stubs generated by deepwater build\n"
          "# (MinGW path), translated from proxy_stub.asm: same table, same\n"
          "# order, one indirect jmp per export - calling convention intact.\n"
          "    .text\n";
    for (const auto& label : labels) {
        gas += "    .globl " + label + "\n";
        gas += label + ":\n";
        // index = digits after the last '_' (dw_stub_12 -> 12); anything
        // else is the unused filler, whose MASM body is `ret`.
        long idx = -1;
        const auto us = label.rfind('_');
        if (us != std::string::npos && us + 1 < label.size()) {
            char* end = nullptr;
            const std::string tail = label.substr(us + 1);
            const long v = std::strtol(tail.c_str(), &end, 10);
            if (end && *end == '\0' && end != tail.c_str()) idx = v;
        }
        if (idx < 0) {
            gas += "    ret\n";
        } else if (x64) {
            gas += "    jmp *" + table +
                   (idx ? "+" + std::to_string(8 * idx) : std::string()) +
                   "(%rip)\n";
        } else {
            gas += "    jmp *" + table +
                   (idx ? "+" + std::to_string(4 * idx) : std::string()) +
                   "\n";
        }
    }
    return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// one-button build
// ---------------------------------------------------------------------------

BuildResult build_project(const BuildOptions& opts) {
    BuildResult r;
    std::error_code ec;

    if (opts.dir.empty()) { r.error = "build: no project directory"; return r; }
    const fs::path dir = fs::absolute(fs::path(opts.dir), ec);
    if (ec || !fs::is_directory(dir, ec)) {
        r.error = "not a directory: " + opts.dir;
        return r;
    }
    const std::string dir_s = dir.string();

    for (const char* need : {"proxy.def", "proxy.cpp", "proxy_stub.asm"}) {
        if (!fs::exists(dir / need, ec)) {
            r.error = std::string("not a deepwater proxy project: missing ") +
                      need + " in " + dir_s;
            return r;
        }
    }

    std::string perr;
    r.meta = load_project(dir_s, perr);
    if (!r.meta.found) { r.error = perr; return r; }

    const std::string out =
        !opts.out_name.empty() ? opts.out_name : r.meta.out_name;
    if (out.empty()) {
        r.error = "cannot determine the output name (no `out=` in the "
                  "manifest, no LIBRARY in proxy.def) — pass -o";
        return r;
    }
    const std::string arch = !opts.arch.empty() ? opts.arch : r.meta.arch;
    if (arch != "x64" && arch != "x86") {
        r.error = "unknown arch '" + arch + "' (use --arch x64|x86)";
        return r;
    }
    const bool x64 = arch == "x64";

    if (opts.tool != "auto" && opts.tool != "msvc" && opts.tool != "mingw") {
        r.error = "unknown --tool '" + opts.tool + "' (auto|msvc|mingw)";
        return r;
    }

    // ---- toolchain selection ----
    MsvcToolchain msvc;
    MingwToolchain mingw;
    bool use_msvc = false;
    if (opts.tool == "msvc" || opts.tool == "auto") {
        msvc = detect_msvc(x64);
        if (msvc.found) use_msvc = true;
    }
    if (!use_msvc) mingw = detect_mingw(x64);
    if (opts.tool == "msvc" && !msvc.found) {
        r.error = "MSVC not available: " + msvc.error;
        return r;
    }
    if (opts.tool == "mingw" && !mingw.found) {
        r.error = "MinGW not available: " + mingw.error;
        return r;
    }
    if (opts.tool == "auto" && !use_msvc && !mingw.found) {
        r.error = "no toolchain found — MSVC: " + msvc.error +
                  "\n           MinGW: " + mingw.error;
        return r;
    }

    // ---- one step = one child process; failure stops the build ----
    auto step = [&](const std::string& label, const std::string& exe,
                    const std::string& args,
                    const std::vector<std::pair<std::string, std::string>>& env)
        -> bool {
        RunResult rr = run_cmd(exe, args, dir_s, env);
        BuildStep st;
        st.label = label;
        st.command = (exe.find('\\') != std::string::npos ||
                      exe.find('/') != std::string::npos)
                         ? quote(exe) + " " + args
                         : exe + " " + args;
        st.started = rr.started;
        st.exit_code = rr.exit_code;
        st.output = rr.output;
        r.steps.push_back(std::move(st));
        if (!rr.started) {
            r.error = label + ": " + rr.error;
            return false;
        }
        if (rr.exit_code != 0) {
            r.error = label + " failed (exit " +
                      std::to_string(rr.exit_code) + ")";
            return false;
        }
        return true;
    };

    const std::string out_dll = (dir / out).string();

    if (use_msvc) {
        // ---- MSVC: capture the vcvars environment, resolve the tools in
        // it (the parent deliberately has no developer environment), and
        // run the exact recipe build.bat encodes. ----
        r.toolchain = msvc.describe();
        std::vector<std::pair<std::string, std::string>> env;
        std::string cerr;
        if (!capture_vcvars_env(msvc.vcvars, env, cerr)) {
            r.error = cerr;
            return r;
        }
        const std::string cl = find_in_env_path(env, "cl.exe");
        const std::string asmtool =
            find_in_env_path(env, x64 ? "ml64.exe" : "ml.exe");
        const std::string lnk = find_in_env_path(env, "link.exe");
        if (cl.empty() || asmtool.empty() || lnk.empty()) {
            r.error = std::string("vcvars environment lacks ") +
                      (cl.empty() ? "cl.exe " : "") +
                      (asmtool.empty() ? (x64 ? "ml64.exe " : "ml.exe ") : "") +
                      (lnk.empty() ? "link.exe" : "") +
                      " (PATH capture incomplete?)";
            return r;
        }

        if (!step("cl proxy.cpp", cl,
                  "/nologo /c /O2 /MT /EHsc /utf-8 /W3 proxy.cpp", env))
            return r;
        if (!step(std::string(x64 ? "ml64" : "ml") + " proxy_stub.asm",
                  asmtool, "/nologo /c proxy_stub.asm", env))
            return r;

        std::string largs =
            "/nologo /DLL /DEF:proxy.def proxy.obj proxy_stub.obj";
        if (fs::exists(dir / "proxy.res", ec)) largs += " proxy.res";
        largs += " /OUT:" + quote(out);
        if (!step("link " + out, lnk, largs, env)) return r;

    } else {
        // ---- MinGW: GAS stubs generated from the MASM source, the cloned
        // .res converted straight to COFF by windres, g++ drives the link.
        // ----
        r.toolchain = mingw.describe();
        if (fs::exists(dir / "proxy.res", ec) && mingw.windres.empty()) {
            r.error = "windres.exe is missing next to " + mingw.gcc +
                      " — it is required to compile proxy.res (the cloned "
                      "RT_VERSION resource) for MinGW";
            return r;
        }

        std::ifstream af(dir / "proxy_stub.asm");
        if (!af) { r.error = "cannot read proxy_stub.asm"; return r; }
        const std::string masm((std::istreambuf_iterator<char>(af)),
                               std::istreambuf_iterator<char>());
        std::string gas, gerr;
        if (!emit_gas_from_masm(masm, x64, gas, gerr)) {
            r.error = gerr;
            return r;
        }
        {
            std::ofstream gf(dir / "proxy_stub.S", std::ios::binary | std::ios::trunc);
            if (!gf) { r.error = "cannot write proxy_stub.S"; return r; }
            gf << gas;
        }

        const std::string m32 = x64 ? std::string() : " -m32";
        // Prepend the toolchain's bin dir to PATH so the cc1plus/as/ld that
        // g++ spawns can load their runtime DLLs (libgcc_s_seh-1.dll etc.)
        // from that dir. detect_mingw() found gcc by scanning candidate
        // roots, so the parent PATH does not contain it; without this the
        // children exit 1 at DLL-load time with no captured stderr.
        const auto mingw_env = env_with_path(mingw.bin_dir);
        if (!step("g++ proxy.cpp", mingw.gxx,
                  "-c -O2" + m32 + " -o proxy.o proxy.cpp", mingw_env))
            return r;
        if (!step("g++ proxy_stub.S", mingw.gxx,
                  "-c" + m32 + " -o proxy_stub.o proxy_stub.S", mingw_env))
            return r;

        const bool have_res = fs::exists(dir / "proxy.res", ec);
        if (have_res) {
            if (!step("windres proxy.res", mingw.windres,
                      "-i proxy.res -O coff -o proxy_res.o", mingw_env))
                return r;
        }

        std::string largs = "-shared" + m32 + " -o " + quote(out) +
                            " proxy.o proxy_stub.o";
        if (have_res) largs += " proxy_res.o";
        // the .def drives the export surface — without it mingw ld falls
        // back to auto-exporting every global symbol under its own name
        // and assigning ordinals alphabetically (observed).
        largs += " proxy.def";
        // -luser32: the MessageBox payload's #pragma comment is MSVC-only;
        // static runtimes keep the DLL free of libgcc/libstdc++ DLL deps.
        largs += " -luser32 -static-libgcc -static-libstdc++";
        if (!step("g++ -shared " + out, mingw.gxx, largs, mingw_env)) return r;
    }

    // ---- verify, stomp ----
    if (!fs::exists(out_dll, ec)) {
        r.error = "link reported success but " + out_dll + " is missing";
        return r;
    }
    if (r.meta.have_ts && !opts.no_stomp) {
        std::string serr;
        if (!stomp_timestamp(out_dll, r.meta.ts, serr)) {
            r.error = "timestamp stomp failed: " + serr;
            return r;
        }
        r.stomped_ts = r.meta.ts;
    }

    r.dll_path = out_dll;
    r.ok = true;
    return r;
}

}  // namespace deepwater
