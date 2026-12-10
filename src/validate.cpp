// language: C++, file: src/validate.cpp, target: Windows 11, MSVC (C++17)
// deepwater core: end-to-end validation harness (Phase 8).
//
// Two runs of the same staged host make the evidence honest:
//
//   baseline  sandbox with only the host  -> loads the system DLL, exit N
//   proxy run sandbox with the plant      -> must load OUR copy, show the
//                                            payload MessageBox, exit N and
//                                            print the same stdout
//
// The MessageBox is not decoration: it is fired from DllMain while the host
// is parked inside LoadLibrary, which is the one moment the planted module
// is guaranteed to sit in the host's module list — so the Toolhelp snapshot
// taken at that instant proves WHICH file loaded (planted path vs
// System32), and dismissing it lets the host run to a comparable exit.
//
// Box count note: the payload fires exactly ONCE per host run even when the
// host loads the DLL by name several times. resolve() loads the original by
// absolute path, and from then on every bare-name LoadLibrary short-circuits
// to that already-loaded original (the loader matches loaded modules by base
// name before searching directories), so the proxy's DllMain never runs a
// second time. `boxes >= 1` is therefore the correct expectation, not 2.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>

#include "validate.hpp"

#include "pe.hpp"
#include "scan.hpp"
#include "trust.hpp"

#include <cwchar>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace deepwater {
namespace {

namespace fs = std::filesystem;

// The payload MessageBox caption, verbatim from proxy.cpp emit_cpp —
// paired with dialog class "#32770" this identifies our box unambiguously
// even if some other window in the host happens to be titled "deepwater".
constexpr wchar_t kPayloadCaption[] = L"deepwater";

std::string lower_copy(const std::string& s) {
    std::string r = s;
    for (char& c : r)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return r;
}

std::string leaf_name(const std::string& p) {
    const size_t s = p.find_last_of("\\/");
    return s == std::string::npos ? p : p.substr(s + 1);
}

std::string narrow_acp(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(),
                                      static_cast<int>(w.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string r(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), static_cast<int>(w.size()),
                        r.data(), n, nullptr, nullptr);
    return r;
}

// ---- child-process spawn with stdout+stderr captured ----

struct Child {
    bool ok = false;
    std::string error;
    HANDLE proc = nullptr;
    DWORD pid = 0;
};

// CreateProcessW with std handles redirected to out_file and no console
// window of its own (the payload MessageBox is a top-level window of the
// process, so it still shows). The host is run with cwd = its staging
// directory, which is exactly the application-directory search the
// sideload abuses.
Child spawn_capture(const std::string& exe, const std::string& cwd,
                    const std::string& out_file) {
    Child c;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hOut = CreateFileW(widen(out_file).c_str(), GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hOut == INVALID_HANDLE_VALUE) {
        c.error = "cannot create capture file " + out_file + " (error " +
                  std::to_string(GetLastError()) + ")";
        return c;
    }
    HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hOut;
    si.hStdError = hOut;
    si.hStdInput = (hNul == INVALID_HANDLE_VALUE) ? nullptr : hNul;

    std::wstring cmd = L"\"" + widen(exe) + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(L'\0');

    PROCESS_INFORMATION pi{};
    const BOOL created =
        CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE,
                       CREATE_NO_WINDOW, nullptr, widen(cwd).c_str(), &si, &pi);
    const DWORD err = created ? 0 : GetLastError();
    CloseHandle(hOut);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
    if (!created) {
        c.error = "CreateProcessW failed for " + exe + " (error " +
                  std::to_string(err) + ")";
        return c;
    }
    CloseHandle(pi.hThread);
    c.ok = true;
    c.proc = pi.hProcess;
    c.pid = pi.dwProcessId;
    return c;
}

// ---- payload-window discovery and dismissal ----

struct BoxSearch {
    DWORD pid = 0;
    HWND found = nullptr;
};

BOOL CALLBACK box_enum_cb(HWND w, LPARAM lp) {
    auto* s = reinterpret_cast<BoxSearch*>(lp);
    DWORD wpid = 0;
    GetWindowThreadProcessId(w, &wpid);
    if (wpid != s->pid) return TRUE;
    wchar_t cls[32] = {};
    if (GetClassNameW(w, cls, 32) == 0 || std::wcscmp(cls, L"#32770") != 0)
        return TRUE;
    wchar_t title[128] = {};
    GetWindowTextW(w, title, 128);
    if (std::wcscmp(title, kPayloadCaption) != 0) return TRUE;
    s->found = w;
    return FALSE;
}

HWND find_payload_box(DWORD pid) {
    BoxSearch s;
    s.pid = pid;
    EnumWindows(box_enum_cb, reinterpret_cast<LPARAM>(&s));
    return s.found;
}

// Dismiss the modal box the way a user would: BM_CLICK on its single OK
// button, WM_CLOSE as the fallback. Returns true once the dialog is gone.
bool dismiss_payload_box(HWND w) {
    if (!IsWindow(w)) return true;
    bool sent = false;
    HWND btn = FindWindowExW(w, nullptr, L"Button", nullptr);
    if (btn) {
        DWORD_PTR r = 0;
        sent = SendMessageTimeoutW(btn, BM_CLICK, 0, 0,
                                   SMTO_ABORTIFHUNG | SMTO_NORMAL, 3000,
                                   &r) != 0;
    }
    if (!sent) PostMessageW(w, WM_CLOSE, 0, 0);
    for (int i = 0; i < 60 && IsWindow(w); ++i) Sleep(50);
    return !IsWindow(w);
}

// ---- live module snapshot ----

// Full path of the host's loaded module whose file name matches want_leaf
// (case-insensitive), or "" when it is not loaded right now. Toolhelp reads
// the target's PEB in place — no remote thread is injected, so this is safe
// to call while the host is parked inside DllMain behind the MessageBox.
std::wstring module_path_of(DWORD pid, const std::wstring& want_leaf) {
    HANDLE snap =
        CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return {};
    std::wstring found;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, want_leaf.c_str()) == 0) {
                found = me.szExePath;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

// ---- output comparison ----

std::string read_text_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    std::string s = ss.str();
    constexpr size_t kCap = 4u << 20; // 4 MB of child output, max
    if (s.size() > kCap) s.resize(kCap);
    return s;
}

// Collapse digit runs to '#' so timing/counter lines cannot break parity
// between the two runs.
std::string normalize_digits(const std::string& s) {
    std::string r;
    r.reserve(s.size());
    bool in_num = false;
    for (char c : s) {
        const bool digit = c >= '0' && c <= '9';
        if (digit) {
            if (!in_num) {
                r.push_back('#');
                in_num = true;
            }
        } else {
            r.push_back(c);
            in_num = false;
        }
    }
    return r;
}

// 1-based line number and text of the first line that differs (for the
// failure label); {0, ""} when the texts are identical.
std::pair<size_t, std::string> first_diff_line(const std::string& a,
                                               const std::string& b) {
    std::istringstream ia(a), ib(b);
    std::string la, lb;
    size_t n = 0;
    while (true) {
        const bool ga = static_cast<bool>(std::getline(ia, la));
        const bool gb = static_cast<bool>(std::getline(ib, lb));
        if (!ga && !gb) return {0, {}};
        ++n;
        if (ga && gb && la == lb) continue;
        return {n, ga ? la : lb};
    }
}

// NTSTATUS-style failure codes (0xCxxxxxxx) are how a crashed host reports.
bool is_crash_exit(unsigned long code) {
    return (code & 0xF0000000ul) == 0xC0000000ul;
}

// The plant only works if the host actually asks for this file: a static
// import, or a dynamic LoadLibrary string (ASCII or UTF-16) — the same
// surface Phase 2/3 scan for loadable candidates.
bool host_references(const PeImage& host, const std::string& leaf) {
    const std::string want = lower_copy(leaf);
    for (const auto& m : host.imports)
        if (lower_copy(m.dll) == want) return true;
    const DynamicScan dyn = scan_dynamic_loads(host);
    for (const auto& h : dyn.dll_strings) {
        const std::string t = lower_copy(h.text);
        if (t == want || lower_copy(leaf_name(t)) == want) return true;
    }
    return false;
}

} // namespace

ValidateResult validate_pair(const ValidateOptions& opt) {
    ValidateResult r;

    if (opt.host_path.empty() || opt.dll_path.empty()) {
        r.error = "validate needs both a host EXE and a DLL";
        return r;
    }

    // ---- inputs: fail loud before anything is staged ----
    const PeImage host = parse_pe_file(opt.host_path);
    if (!host.valid) {
        r.error = "host: " + host.error;
        return r;
    }
    if (host.is_dll) {
        r.error = "host " + leaf_name(opt.host_path) +
                  " is a DLL, expected an EXE";
        return r;
    }
    const PeImage dll = parse_pe_file(opt.dll_path);
    if (!dll.valid) {
        r.error = "dll: " + dll.error;
        return r;
    }
    if (!dll.is_dll) {
        r.error = "dll " + leaf_name(opt.dll_path) +
                  " is an EXE, expected a DLL";
        return r;
    }
    const std::string leaf = leaf_name(opt.dll_path);
    if (!host_references(host, leaf)) {
        r.error = "host never references " + leaf +
                  " (no import, no loader string) — nothing to plant; "
                  "see `deepwater pair` for a host that does";
        return r;
    }

    // ---- sandbox: a private application directory nobody else touches ----
    std::error_code ec;
    wchar_t tmp[MAX_PATH] = {};
    if (GetTempPathW(MAX_PATH, tmp) == 0) {
        r.error = "GetTempPathW failed (error " +
                  std::to_string(GetLastError()) + ")";
        return r;
    }
    const fs::path sandbox =
        fs::path(tmp) / ("deepwater_validate_" +
                         std::to_string(GetCurrentProcessId()) + "_" +
                         std::to_string(GetTickCount64()));
    fs::create_directories(sandbox, ec);
    if (ec) {
        r.error = "cannot create sandbox " + sandbox.string() + ": " +
                  ec.message();
        return r;
    }
    r.sandbox = sandbox.string();
    auto cleanup = [&]() {
        if (!opt.keep_sandbox) {
            std::error_code e2;
            fs::remove_all(sandbox, e2);
        }
    };

    const fs::path host_dst = sandbox / leaf_name(opt.host_path);
    fs::copy_file(opt.host_path, host_dst,
                  fs::copy_options::overwrite_existing, ec);
    if (ec) {
        r.error = "staging the host failed: " + ec.message();
        cleanup();
        return r;
    }

    // ---- control run: the same host, no DLL planted ----
    Child base =
        spawn_capture(host_dst.string(), r.sandbox,
                      (sandbox / "baseline.out").string());
    if (!base.ok) {
        r.error = "baseline run: " + base.error;
        cleanup();
        return r;
    }
    if (WaitForSingleObject(base.proc,
                            static_cast<DWORD>(opt.timeout_ms)) !=
        WAIT_OBJECT_0) {
        TerminateProcess(base.proc, 0xE0E1);
        WaitForSingleObject(base.proc, 5000);
        CloseHandle(base.proc);
        r.error = "baseline host did not exit within " +
                  std::to_string(opt.timeout_ms) +
                  " ms — no control run to compare against";
        cleanup();
        return r;
    }
    GetExitCodeProcess(base.proc, &r.baseline_exit);
    CloseHandle(base.proc);
    if (is_crash_exit(r.baseline_exit)) {
        r.error = "baseline host crashed (exit " +
                  hex32(r.baseline_exit) +
                  ") — cannot establish a control run";
        cleanup();
        return r;
    }
    r.checks.push_back({true, "baseline run: host without the plant exits " +
                                  std::to_string(r.baseline_exit)});

    // ---- plant the DLL, run again ----
    const fs::path dll_dst = sandbox / leaf;
    fs::copy_file(opt.dll_path, dll_dst,
                  fs::copy_options::overwrite_existing, ec);
    if (ec) {
        r.error = "staging the DLL failed: " + ec.message();
        cleanup();
        return r;
    }

    Child px = spawn_capture(host_dst.string(), r.sandbox,
                             (sandbox / "proxy.out").string());
    if (!px.ok) {
        r.error = "proxy run: " + px.error;
        cleanup();
        return r;
    }

    const std::wstring leaf_w = widen(leaf);
    const std::wstring expect_w = widen(dll_dst.string());
    std::string kill_reason;
    DWORD t0 = GetTickCount(); // progress clock: re-armed per dismissed box

    for (;;) {
        if (WaitForSingleObject(px.proc, 0) == WAIT_OBJECT_0) break;
        if (GetTickCount() - t0 > static_cast<DWORD>(opt.timeout_ms)) {
            kill_reason = "no progress for " + std::to_string(opt.timeout_ms) +
                          " ms";
            break;
        }
        if (opt.expect_box) {
            const HWND w = find_payload_box(px.pid);
            if (w != nullptr) {
                if (r.boxes == 0) {
                    // the module is loaded and parked behind the box: the
                    // one instant its path can be read with certainty
                    r.observed_module =
                        narrow_acp(module_path_of(px.pid, leaf_w));
                }
                if (!dismiss_payload_box(w)) {
                    kill_reason = "payload window could not be dismissed";
                    break;
                }
                ++r.boxes;
                t0 = GetTickCount();
            }
        } else if (r.observed_module.empty()) {
            // no hold to snapshot under: poll opportunistically
            r.observed_module = narrow_acp(module_path_of(px.pid, leaf_w));
        }
        Sleep(50);
    }
    const bool killed = !kill_reason.empty();
    if (killed) {
        TerminateProcess(px.proc, 0xE0E2);
        WaitForSingleObject(px.proc, 5000);
    }
    r.exited = WaitForSingleObject(px.proc, 0) == WAIT_OBJECT_0;
    if (r.exited) GetExitCodeProcess(px.proc, &r.proxy_exit);
    CloseHandle(px.proc);

    // ---- evidence ----
    if (opt.expect_box) {
        const bool shown = r.boxes > 0;
        r.checks.push_back(
            {shown,
             shown ? "payload MessageBox shown inside the host (caption "
                     "'deepwater', " +
                       std::to_string(r.boxes) + " dismissed)"
                   : "payload MessageBox never appeared in the host "
                     "(payload missing or DLL never loaded)"});
    }

    if (!r.observed_module.empty()) {
        const bool planted =
            _wcsicmp(widen(r.observed_module).c_str(), expect_w.c_str()) == 0;
        r.checks.push_back(
            {planted,
             planted ? "module path: host loaded the planted copy (" +
                           r.observed_module + ")"
                     : "module path: host loaded " + r.observed_module +
                           " instead of " + dll_dst.string()});
    } else if (opt.expect_box) {
        r.checks.push_back(
            {false, "module path: planted module never observed in the host"});
    }

    if (killed) {
        r.checks.push_back(
            {false, "host did not finish on its own (" + kill_reason + ")"});
    } else {
        r.checks.push_back({true, "host exited cleanly (code " +
                                      std::to_string(r.proxy_exit) + ")"});
    }

    const bool exited_ok = r.exited && !killed;
    const bool parity =
        exited_ok && r.proxy_exit == r.baseline_exit;
    r.checks.push_back(
        {parity,
         parity ? "crash-free: exit " + std::to_string(r.proxy_exit) +
                      " matches the baseline"
                : "exit mismatch: proxy " +
                      (r.exited ? std::to_string(r.proxy_exit)
                                : std::string("killed")) +
                      " vs baseline " + std::to_string(r.baseline_exit)});

    if (r.exited) {
        const bool nc = !is_crash_exit(r.proxy_exit);
        r.checks.push_back(
            {nc,
             nc ? "exit " + hex32(r.proxy_exit) +
                      " is a normal code, not a crash NTSTATUS"
                : "exit " + hex32(r.proxy_exit) + " is a crash NTSTATUS"});
    } else {
        r.checks.push_back({false, "exit code unavailable (host was killed)"});
    }

    const std::string out_b =
        normalize_digits(read_text_file(sandbox / "baseline.out"));
    const std::string out_p =
        normalize_digits(read_text_file(sandbox / "proxy.out"));
    const bool same = out_p == out_b;
    std::string out_label;
    if (same) {
        out_label = out_b.empty()
                        ? "stdout matches the baseline (no output in either run)"
                        : "stdout identical to the baseline (counters masked)";
    } else {
        const auto d = first_diff_line(out_b, out_p);
        out_label = "stdout differs from the baseline at line " +
                    std::to_string(d.first) + ": '" + d.second + "'";
    }
    r.checks.push_back({same, out_label});

    r.ok = r.error.empty();
    for (const auto& c : r.checks)
        if (!c.ok) r.ok = false;

    cleanup();
    return r;
}

} // namespace deepwater
