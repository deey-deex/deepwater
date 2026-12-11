// language: C++, file: src/gui.cpp, target: Windows 11, MSVC (C++17)
// deepwater GUI (Phase 9): the Win32 shell. Four tabs over the same core
// the CLI uses — Triage (assess_file), Scan (scan_directory), Pair
// (pair_analyze), Validate (validate_pair) — every long operation on a
// worker thread that marshals its result back with PostMessage, so the
// window never blocks (the Validate tab's payload MessageBox belongs to
// the spawned host process, not to us).
//
// Zero third-party dependencies: window class + SysTabControl + list
// views + GDI text, exactly like the rest of the project.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shlobj.h>
#include <objbase.h>
#include <shlwapi.h>
#include <wincodec.h>
#include <strsafe.h>

#include "gui.hpp"

#include "convert.hpp"
#include "hijack.hpp"
#include "proxy.hpp"
#include "toolchain.hpp"
#include "version.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace deepwater {
namespace gui_fmt {
namespace {

// ---- pure presentation helpers (no Win32; tested directly) ----

std::string fmt_score(double s) {
    char b[32];
    std::snprintf(b, sizeof b, "%.2f", s);
    return b;
}

std::string sig_line(const Assessment& a) {
    if (a.trust.valid) return "VALID (embedded)";
    if (a.has_blob)
        return "INVALID (blob present, rejected: " + a.trust.status_text + ")";
    if (a.catalog.verified) {
        const size_t slash = a.catalog.catalog_path.find_last_of("\\/");
        return "ABSENT, catalog VALID (" +
               (slash == std::string::npos ? a.catalog.catalog_path
                                           : a.catalog.catalog_path.substr(slash + 1)) +
               ")";
    }
    if (a.catalog.member)
        return "ABSENT, catalog INVALID (" + a.catalog.status_text + ")";
    return a.catalog.checked ? "ABSENT (unsigned)"
                             : "ABSENT (catalog not checked)";
}

std::string trust_line(const Assessment& a) {
    if (a.trusted)
        return std::string("holds") + (a.from_catalog ? " (catalog)" : " (embedded)");
    return "does NOT hold";
}

} // namespace

std::string triage_text(const Assessment& a) {
    if (!a.ok) return "error: " + a.error + "\n";

    std::string o;
    char buf[320];
    const Verdict& v = a.verdict;

    o += "file    : " + a.path + "\n";
    std::snprintf(buf, sizeof buf, "%s %s %.2f  (E %.0f / I %.0f / C %.0f)\n",
                  role_str(v.role), tier_str(v.tier), v.score,
                  v.bands.exploitability, v.bands.impact, v.bands.confidence);
    o += "score   : ";
    o += buf;
    o += "summary : " + v.summary + "\n";
    o += "trust   : " + trust_line(a) + "\n";
    o += "sign    : " + sig_line(a) + "\n";
    if (a.signer.present && !a.signer.signer.subject.empty())
        o += "signer  : " + a.signer.signer.subject + "\n";

    std::snprintf(buf, sizeof buf, "%s %s, %zu exports, ts 0x%08X\n",
                  machine_str(a.img.machine), a.img.is_dll ? "DLL" : "EXE",
                  a.img.exports.size(), a.img.timestamp);
    o += "image   : ";
    o += buf;

    o += "protect : " + protection_summary(a.prot) + "\n";

    std::snprintf(buf, sizeof buf,
                  "%zu loader API imports, %zu DLL-name strings, %zu call sites\n",
                  a.dyn.imported.size(), a.dyn.dll_strings.size(),
                  a.dyn.callsites.size());
    o += "dynamic : ";
    o += buf;

    o += std::string("dataset : ") + (a.dataset_loaded ? "loaded" : "not loaded");
    o += "\n";
    if (v.documented_vulns > 0) {
        o += "documented: " + std::to_string(v.documented_vulns) +
             " dataset entries";
        if (!v.documented_vendor.empty()) o += " (" + v.documented_vendor + ")";
        o += "\n";
    }

    if (!v.reasons.empty() || !v.penalties.empty() || !v.blockers.empty()) {
        o += "evidence:\n";
        for (const auto& s : v.reasons) o += "  + " + s + "\n";
        for (const auto& s : v.penalties) o += "  - " + s + "\n";
        for (const auto& s : v.blockers) o += "  ! " + s + "\n";
    }
    return o;
}

std::vector<std::string> scan_row(const ScanRow& r) {
    return {r.name, fmt_score(r.v.score), tier_str(r.v.tier),
            role_str(r.v.role), r.trusted ? "yes" : "-", r.path};
}

std::vector<std::string> pair_row(const PairCandidate& c) {
    std::string flags;
    if (c.documented) flags = "documented";
    if (c.on_disk) flags += flags.empty() ? "on disk" : " / on disk";
    if (c.tier == Tier::NotApplicable)
        flags += flags.empty() ? "blocked" : " / blocked";
    if (flags.empty()) flags = "-";
    return {c.counterpart, fmt_score(c.score), flags, c.detail};
}

std::string validate_text(const ValidateResult& r) {
    std::string o;
    if (!r.error.empty()) {
        o += "[FAIL] setup: " + r.error + "\n";
        o += "result : FAIL (1 checks, 1 failed)\n";
        return o;
    }
    size_t failed = 0;
    for (const auto& c : r.checks) {
        o += c.ok ? "[ok  ] " : "[FAIL] ";
        o += c.label;
        o += "\n";
        if (!c.ok) ++failed;
    }
    if (!r.sandbox.empty()) o += "sandbox: " + r.sandbox + "\n";
    o += "result : ";
    o += failed == 0 ? "PASS" : "FAIL";
    o += " (" + std::to_string(r.checks.size()) + " checks, " +
         std::to_string(failed) + " failed)\n";
    return o;
}

uint32_t tier_color(Tier t) {
    constexpr auto rgb = [](uint8_t rr, uint8_t gg, uint8_t bb) -> uint32_t {
        return static_cast<uint32_t>(rr) | (static_cast<uint32_t>(gg) << 8) |
               (static_cast<uint32_t>(bb) << 16);
    };
    switch (t) {
        case Tier::Real:          return rgb(0x1B, 0x6F, 0x3A); // green
        case Tier::Likely:        return rgb(0x15, 0x65, 0xC0); // blue
        case Tier::Theoretical:   return rgb(0xBF, 0x7F, 0x00); // amber
        case Tier::NotApplicable: break;
    }
    return rgb(0x70, 0x70, 0x70); // grey
}

std::string guide_intro() {
    return
"== deepwater guided sideload ==\n"
"\n"
"Four steps, in order. YOUR payload comes first; the next button\n"
"unlocks as soon as you can use it. Everything stays on this tab - the\n"
"other tabs are the advanced versions of the same steps.\n"
"\n"
"Step 1 - pick YOUR payload (the thing you want to run)\n"
"  First flip the switch: \"PE file\" (your .exe or .dll) or \"Shellcode\"\n"
"  (raw bytes, e.g. a .bin dump). Then click Browse, choose your file,\n"
"  and click \"1. Analyze payload\". Expected: for a PE, its score and\n"
"  exports; for shellcode, its byte size. If the shellcode file starts\n"
"  with MZ it is really a PE - flip the switch and analyze again.\n"
"\n"
"Step 2 - pick the DLL to hide behind, then build\n"
"  Don't know which DLL? Click \"Suggest DLLs...\" and pick the app EXE\n"
"  you want to sideload into: deepwater lists every DLL that app loads,\n"
"  ranked by how proven each one is, and double-clicking a row fills the\n"
"  target box. Prefer the classic proven choices (version.dll, winmm.dll,\n"
"  dinput8.dll, winhttp.dll, dbghelp.dll) or any DLL the app imports.\n"
"  Or click Browse next to the target box and choose the REAL DLL an app\n"
"  would normally load (for example C:\\Windows\\System32\\version.dll),\n"
"  then click \"2. Craft && build proxy\". deepwater builds a proxy of\n"
"  that DLL with YOUR payload inside: on load it shows the deepwater\n"
"  proof MessageBox first (so you SEE it fired), then runs your payload\n"
"  (PE: dropped to %TEMP% and started; shellcode: executed in memory).\n"
"  No compiler setup needed - the bundled MinGW is used without Visual\n"
"  Studio. Expected: \"build OK\" plus the proxy DLL path.\n"
"\n"
"Step 3 - find apps that load it\n"
"  Click \"3. Find apps that load it\". deepwater lists the applications\n"
"  the HijackLibs dataset documents for this DLL, best candidates first\n"
"  (scored, \"documented / on disk\" flags). Double-click a row to choose\n"
"  the app to test; its path lands in the Host EXE box.\n"
"\n"
"Step 4 - test end to end\n"
"  Click \"4. Test end to end\". deepwater plants the proxy next to the\n"
"  chosen app inside a sandbox folder and launches that app.\n"
"  Expected: PASS 7/7 checks and the MessageBox proof popping up - that\n"
"  is the app loading YOUR proxy instead of the real DLL.\n"
"\n"
"Done - real deployment: copy the proxy DLL (path from step 2) next to\n"
"the app's EXE in a folder you can write, and start the app normally.\n"
"Delete the proxy to restore stock behavior. Test only on systems you\n"
"are authorized to test.\n"
"\n"
"Note: want your EXE to BE the sideloaded module directly (no proxy)?\n"
"Use the Convert tab: it turns an EXE into a loadable DLL.\n";
}

std::string guide_build_text(const GuideBuildResult& r) {
    std::string o = "step 2 - craft & build proxy\n";
    if (!r.error.empty()) {
        o += "FAILED: " + r.error + "\n";
        if (!r.log.empty()) o += r.log;
        o += "fix the reason above and click \"2. Craft && build proxy\" again.\n";
        return o;
    }
    o += "project : " + r.project_dir + "\n";
    o += "proxy   : " + r.dll_path + "\n";
    o += r.log;
    o += "result  : build OK - the proxy mirrors the target's export surface\n"
         "next    : click \"3. Find apps that load it\"\n";
    return o;
}

std::string suggest_text(const GuideSuggest& r) {
    std::string o = "step 2 - suggest a DLL to mirror\n";
    if (!r.error.empty()) {
        o += "FAILED: " + r.error + "\n";
        return o;
    }
    o += "host app: " + r.exe + "\n\n";
    o += "How to read this: every DLL below is one the app ACTUALLY imports,\n"
         "so mirroring any of them targets this app. Ranked by:\n"
         "  documented = how often the HijackLibs dataset documents real\n"
         "    apps being sideloaded through this DLL (more = proven vector)\n"
         "  exports    = the proxy must mirror all of them, so a healthy\n"
         "    export surface means a safer, more compatible proxy\n"
         "  on disk    = found locally (System32 / the app folder), so the\n"
         "    proxy can be built and tested right now\n\n";
    if (r.rows.empty()) {
        o += "no usable imports found - pick a DLL manually with Browse\n"
             "(classic choices: version.dll, winmm.dll, dinput8.dll)\n";
        return o;
    }
    char line[256];
    o += "rank DLL                    exports  documented  on disk\n";
    for (size_t i = 0; i < r.rows.size(); ++i) {
        const GuideSuggestRow& w = r.rows[i];
        std::snprintf(line, sizeof line, "%4zu  %-22s %7zu  %10zu  %s\n",
                      i + 1, w.dll.c_str(), w.exports, w.docs,
                      w.on_disk.empty() ? "NOT FOUND" : w.on_disk.c_str());
        o += line;
    }
    o += "\ndouble-click a row above to put that DLL in the target box,\n"
         "then click \"2. Craft && build proxy\".\n";
    return o;
}

} // namespace gui_fmt

// ---------------------------------------------------------------------------
// the shell
// ---------------------------------------------------------------------------

namespace {

namespace fs = std::filesystem;

// control ids
enum : int {
    IDC_TABS = 101,
    IDC_STATUS = 102,
    IDC_TRI_PATH = 110, IDC_TRI_BROWSE, IDC_TRI_RUN, IDC_TRI_OUT,
    IDC_SCAN_DIR = 120, IDC_SCAN_BROWSE, IDC_SCAN_RUN, IDC_SCAN_LIST,
    IDC_PAIR_PATH = 130, IDC_PAIR_BROWSE, IDC_PAIR_RUN, IDC_PAIR_LIST,
    IDC_VAL_HOST = 140, IDC_VAL_HOSTB, IDC_VAL_DLL, IDC_VAL_DLLB,
    IDC_VAL_RUN, IDC_VAL_KEEP, IDC_VAL_OUT,
    IDC_CONVERT_PATH = 150, IDC_CONVERT_BROWSE, IDC_CONVERT_RUN, IDC_CONVERT_OUT,
    IDC_GUIDE_PATH = 170, IDC_GUIDE_BROWSE, IDC_GUIDE_KIND_PE,
    IDC_GUIDE_KIND_SC, IDC_GUIDE_ANALYZE, IDC_GUIDE_TGT, IDC_GUIDE_TGTB,
    IDC_GUIDE_SUGG, IDC_GUIDE_BUILD, IDC_GUIDE_HOST, IDC_GUIDE_HOSTB,
    IDC_GUIDE_FIND, IDC_GUIDE_TEST, IDC_GUIDE_LIST, IDC_GUIDE_OUT,
    IDC_NOTE_TRI = 160, IDC_NOTE_SCAN, IDC_NOTE_PAIR, IDC_NOTE_VAL, IDC_NOTE_CONV,
    IDC_NOTE_GUIDE = 166,
    IDM_OPEN = 9001, IDM_EXIT, IDM_ABOUT,
};

// worker -> UI thread
constexpr UINT WM_APP_TRIAGE = WM_APP + 1;
constexpr UINT WM_APP_SCAN = WM_APP + 2;
constexpr UINT WM_APP_PAIR = WM_APP + 3;
constexpr UINT WM_APP_VALIDATE = WM_APP + 4;
constexpr UINT WM_APP_GUIDE_ANALYZE = WM_APP + 5;
constexpr UINT WM_APP_GUIDE_BUILD = WM_APP + 6;
constexpr UINT WM_APP_GUIDE_HOSTS = WM_APP + 7;
constexpr UINT WM_APP_GUIDE_TEST = WM_APP + 8;
constexpr UINT WM_APP_GUIDE_SUGG = WM_APP + 9;

constexpr int kM = 8;      // margin
constexpr int kRowH = 24;  // input-row control height
constexpr int kBw = 84;    // browse button width
constexpr int kRw = 92;    // run button width
constexpr int kKeepW = 148; // "keep sandbox" checkbox width

struct AppState {
    HINSTANCE inst = nullptr;
    HWND hwnd = nullptr;
    HWND tabs = nullptr;
    HWND status = nullptr;

    HWND tri_path = nullptr, tri_browse = nullptr, tri_run = nullptr,
         tri_out = nullptr;
    HWND note_tri = nullptr;
    HWND scan_dir = nullptr, scan_browse = nullptr, scan_run = nullptr,
         scan_list = nullptr;
    HWND note_scan = nullptr;
    HWND pair_path = nullptr, pair_browse = nullptr, pair_run = nullptr,
         pair_list = nullptr;
    HWND note_pair = nullptr;
    HWND val_host = nullptr, val_hostb = nullptr, val_dll = nullptr,
         val_dllb = nullptr, val_run = nullptr, val_keep = nullptr,
         val_out = nullptr;
    HWND note_val = nullptr;
    HWND conv_path = nullptr, conv_browse = nullptr, conv_run = nullptr,
         conv_out = nullptr;
    HWND note_conv = nullptr;

    // Guide wizard (tab 0): payload first, then the DLL to hide behind.
    HWND g_path = nullptr, g_browse = nullptr, g_kind_pe = nullptr,
         g_kind_sc = nullptr, g_analyze = nullptr, g_tgt = nullptr,
         g_tgtb = nullptr, g_sugg = nullptr, g_build = nullptr,
         g_host = nullptr, g_hostb = nullptr, g_find = nullptr,
         g_test = nullptr, g_list = nullptr, g_out = nullptr;
    HWND note_guide = nullptr;
    std::string guide_proxy_dll;     // built proxy (step 2)
    std::vector<PairCandidate> guide_pairs;  // step 3 rows, for click-choose
    // The candidate list is shared: host-app picking (step 3) and DLL
    // suggestions (step 2 helper) take turns, driven by double-clicks.
    int guide_list_mode = 0;         // 0 = host apps, 1 = DLL suggestions
    std::vector<GuideSuggestRow> guide_suggs;

    // step-1 payload state (bytes live here, the build worker copies them)
    bool guide_payload_ok = false;
    bool guide_payload_is_sc = false;   // switch: shellcode vs PE file
    bool guide_payload_is_dll = false;  // PE payload: DLL vs EXE
    std::vector<uint8_t> guide_payload;

    int tab = 0;
    bool busy = false;
    HFONT mono = nullptr;

    HBITMAP bg = nullptr;       // embedded deep-water backdrop (gui.rc)
    HBRUSH bg_brush = nullptr;  // tiled pattern for the output panes
    int bg_w = 0, bg_h = 0;

    HijackDataset store;               // lives with the window
    const HijackDataset* ds = nullptr; // &store when it loaded

    // the window's own reference: workers clone it so the dataset (and
    // this struct) outlives any in-flight operation even if the user
    // closes the window mid-run. Broken at WM_NCDESTROY.
    std::shared_ptr<AppState> self;
};

// ---- small helpers ----

std::string to_str(const wchar_t* w) {
    if (!w || !*w) return {};
    const int n = WideCharToMultiByte(CP_ACP, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string r(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, 0, w, -1, r.data(), n, nullptr, nullptr);
    r.resize(static_cast<size_t>(n - 1)); // drop the counted terminator
    return r;
}

std::string get_text(HWND h) {
    wchar_t buf[4096] = {};
    GetWindowTextW(h, buf, 4096);
    return to_str(buf);
}

// Set a multiline pane: core text uses \n, the EDIT control wants \r\n.
void set_multiline(HWND h, const std::string& text) {
    const std::wstring w = widen(text);
    std::wstring cr;
    cr.reserve(w.size() + 32);
    for (wchar_t c : w) {
        if (c == L'\n') cr.push_back(L'\r');
        cr.push_back(c);
    }
    SetWindowTextW(h, cr.c_str());
}

// ---- deep-water backdrop (Phase 11): PNG baked into the exe as RCDATA,
//      decoded once with WIC into a top-down 32bpp DIB section ----

void load_bg(AppState* s, HINSTANCE inst) {
    // RT_RCDATA without UNICODE defined resolves to the A variant; explicit W
    // like everywhere else in this project (resource type 10 = RT_RCDATA)
    const HRSRC res =
        FindResourceW(inst, L"IDR_BG", MAKEINTRESOURCEW(10));
    if (res == nullptr) return;
    const HGLOBAL mem = LoadResource(inst, res);
    if (mem == nullptr) return;
    const auto* data = static_cast<const BYTE*>(LockResource(mem));
    const DWORD size = SizeofResource(inst, res);
    if (data == nullptr || size == 0) return;

    IWICImagingFactory* f = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr,
                                CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&f))))
        return;
    IWICStream* stream = nullptr;
    IWICBitmapDecoder* dec = nullptr;
    IWICBitmapFrameDecode* frame = nullptr;
    IWICFormatConverter* conv = nullptr;
    HBITMAP out = nullptr;
    do {
        if (FAILED(f->CreateStream(&stream)) ||
            FAILED(stream->InitializeFromMemory(const_cast<BYTE*>(data),
                                                size)) ||
            FAILED(f->CreateDecoderFromStream(
                stream, nullptr, WICDecodeMetadataCacheOnLoad, &dec)) ||
            FAILED(dec->GetFrame(0, &frame)))
            break;
        UINT w = 0, h = 0;
        if (FAILED(frame->GetSize(&w, &h)) || w == 0 || h == 0) break;
        if (FAILED(f->CreateFormatConverter(&conv)) ||
            FAILED(conv->Initialize(frame, GUID_WICPixelFormat32bppPBGRA,
                                    WICBitmapDitherTypeNone, nullptr, 0.0,
                                    WICBitmapPaletteTypeCustom)))
            break;
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = static_cast<LONG>(w);
        bmi.bmiHeader.biHeight = -static_cast<LONG>(h); // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void* bits = nullptr;
        out = CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &bits, nullptr,
                               0);
        if (out == nullptr || bits == nullptr) {
            if (out != nullptr) DeleteObject(out);
            out = nullptr;
            break;
        }
        const UINT stride = w * 4;
        if (FAILED(conv->CopyPixels(nullptr, stride, stride * h,
                                    static_cast<BYTE*>(bits)))) {
            DeleteObject(out);
            out = nullptr;
            break;
        }
        s->bg_w = static_cast<int>(w);
        s->bg_h = static_cast<int>(h);
    } while (false);
    if (conv != nullptr) conv->Release();
    if (frame != nullptr) frame->Release();
    if (dec != nullptr) dec->Release();
    if (stream != nullptr) stream->Release();
    f->Release();
    if (out != nullptr) s->bg = out;
}

void paint_bg(const AppState* s, HDC hdc, RECT rc) {
    if (s == nullptr || s->bg == nullptr || hdc == nullptr) return;
    const int w = rc.right - rc.left, h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) return;
    HDC mem = CreateCompatibleDC(hdc);
    if (mem == nullptr) return;
    const auto old = static_cast<HBITMAP>(SelectObject(mem, s->bg));
    SetStretchBltMode(hdc, HALFTONE);
    SetBrushOrgEx(hdc, 0, 0, nullptr);
    StretchBlt(hdc, rc.left, rc.top, w, h, mem, 0, 0, s->bg_w, s->bg_h,
               SRCCOPY);
    SelectObject(mem, old);
    DeleteDC(mem);
}

// The tab control paints its own page area opaque; redraw the backdrop into
// the display rectangle right after the native paint (WM_PAINT via GetDC,
// WM_PRINT via the caller's DC so PrintWindow captures stay truthful).
LRESULT CALLBACK tab_sub(HWND h, UINT msg, WPARAM wp, LPARAM lp,
                         UINT_PTR /*sub_id*/, DWORD_PTR data) {
    auto* s = reinterpret_cast<AppState*>(data);
    const LRESULT r = DefSubclassProc(h, msg, wp, lp);
    if (s != nullptr && s->bg != nullptr &&
        (msg == WM_PAINT || msg == WM_PRINT)) {
        RECT rc;
        GetClientRect(h, &rc);
        SendMessageW(h, TCM_ADJUSTRECT, FALSE, reinterpret_cast<LPARAM>(&rc));
        if (msg == WM_PAINT) {
            HDC hdc = GetDC(h);
            if (hdc != nullptr) {
                paint_bg(s, hdc, rc);
                ReleaseDC(h, hdc);
            }
        } else if (wp != 0) {
            paint_bg(s, reinterpret_cast<HDC>(wp), rc);
        }
    }
    return r;
}

HWND mk(HWND parent, DWORD ex, const wchar_t* cls, const wchar_t* title,
        DWORD style, int x, int y, int w, int hgt, int id, HINSTANCE inst,
        HFONT font) {
    HWND h = CreateWindowExW(ex, cls, title, style, x, y, w, hgt, parent,
                             reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                             inst, nullptr);
    if (h != nullptr && font != nullptr)
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    return h;
}

void set_status(AppState* s, const std::string& text) {
    // the status bar renders part text, not window text: SetWindowTextW is
    // ignored after creation, so drive part 0 with SB_SETTEXTW
    const std::wstring w = widen(text);
    SendMessageW(s->status, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(w.c_str()));
}

void guide_refresh(AppState* s); // defined below (progress gating)

void set_busy(AppState* s, bool busy, const std::string& status) {
    s->busy = busy;
    for (HWND h : {s->tri_run, s->scan_run, s->pair_run, s->val_run, s->conv_run})
        EnableWindow(h, busy ? FALSE : TRUE);
    for (HWND h : {s->g_analyze, s->g_sugg, s->g_build, s->g_find, s->g_test})
        EnableWindow(h, busy ? FALSE : TRUE);
    if (!status.empty()) set_status(s, status);
    if (!busy) guide_refresh(s); // wizard buttons are progress-gated
}
// Enable the wizard's step buttons according to what has been achieved so
// far: step 1 always available, later steps unlock as their inputs exist.
void guide_refresh(AppState* s) {
    if (s->busy) return;
    EnableWindow(s->g_analyze, TRUE);
    EnableWindow(s->g_sugg, TRUE); // always available: opens its own browse
    EnableWindow(s->g_build,
                 (s->guide_payload_ok &&
                  !get_text(s->g_tgt).empty()) ? TRUE : FALSE);
    EnableWindow(s->g_find, !get_text(s->g_tgt).empty() ? TRUE : FALSE);
    EnableWindow(s->g_test,
                 (!s->guide_proxy_dll.empty() &&
                  !get_text(s->g_host).empty()) ? TRUE : FALSE);
}

void add_col(HWND lv, int idx, const wchar_t* text, int width) {
    LVCOLUMNW c{};
    c.mask = LVCF_WIDTH | LVCF_TEXT;
    c.pszText = const_cast<wchar_t*>(text);
    c.cx = width;
    // explicit W messages: the ListView_* macros resolve to the A variants
    // when UNICODE is not defined, and this project uses explicit W APIs
    SendMessageW(lv, LVM_INSERTCOLUMNW, static_cast<WPARAM>(idx),
                 reinterpret_cast<LPARAM>(&c));
}

void add_row(HWND lv, int item, const std::vector<std::string>& cols,
             LPARAM param) {
    LVITEMW it{};
    it.mask = LVIF_TEXT | LVIF_PARAM;
    it.iItem = item;
    it.lParam = param;
    std::wstring w0 = widen(cols.empty() ? std::string() : cols[0]);
    it.pszText = w0.data();
    SendMessageW(lv, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&it));
    for (size_t i = 1; i < cols.size(); ++i) {
        LVITEMW sub{};
        sub.iSubItem = static_cast<int>(i);
        std::wstring wi = widen(cols[i]);
        sub.pszText = wi.data();
        SendMessageW(lv, LVM_SETITEMTEXTW, static_cast<WPARAM>(item),
                     reinterpret_cast<LPARAM>(&sub));
    }
}

// Keep the last column filling the visible width after a resize.
void reflow_last_col(HWND lv, int ncols, int fixed_sum) {
    RECT rc;
    GetClientRect(lv, &rc);
    int w = rc.right - fixed_sum - GetSystemMetrics(SM_CXVSCROLL) - 6;
    if (w < 60) w = 60;
    SendMessageW(lv, LVM_SETCOLUMNWIDTH, static_cast<WPARAM>(ncols - 1),
                 MAKELPARAM(w, 0));
}

// ---- pickers ----

std::string browse_file(HWND owner) {
    wchar_t file[MAX_PATH] = L"";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter =
        L"Executables and DLLs (*.exe;*.dll)\0*.exe;*.dll\0"
        L"All files (*.*)\0*.*\0";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return {};
    return to_str(file);
}

std::string browse_dir(HWND owner) {
    BROWSEINFOW bi{};
    bi.hwndOwner = owner;
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    bi.lpszTitle = L"Select a directory";
    const PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (pidl == nullptr) return {};
    wchar_t p[MAX_PATH] = {};
    std::string out;
    if (SHGetPathFromIDListW(pidl, p)) out = to_str(p);
    CoTaskMemFree(pidl);
    return out;
}

// ---- dataset discovery (mirrors the CLI's find_dataset_dir) ----

std::string find_dataset_dir() {
    std::vector<fs::path> roots;
    char mod[MAX_PATH] = {};
    const DWORD n = GetModuleFileNameA(nullptr, mod, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        fs::path exe_dir = fs::path(mod).parent_path();
        for (int up = 0; up < 4 && !exe_dir.empty(); ++up) {
            roots.push_back(exe_dir);
            exe_dir = exe_dir.parent_path();
        }
    }
    roots.emplace_back(fs::current_path());

    std::error_code ec;
    for (const fs::path& r : roots) {
        const fs::path cand = r / "data" / "hijacklibs";
        if (fs::is_directory(cand, ec)) return cand.string();
    }
    return {};
}

// ---- layout ----

void place(HWND h, int x, int y, int w, int hgt) {
    if (h != nullptr)
        SetWindowPos(h, nullptr, x, y, w, hgt,
                     SWP_NOZORDER | SWP_NOACTIVATE);
}

void layout(AppState* s) {
    if (s->tabs == nullptr || s->status == nullptr) return; // WM_SIZE during create
    SendMessageW(s->status, WM_SIZE, 0, 0);

    RECT rc;
    GetClientRect(s->hwnd, &rc);
    RECT sr;
    GetWindowRect(s->status, &sr);
    const int status_h = sr.bottom - sr.top;

    place(s->tabs, kM, kM, rc.right - 2 * kM,
          rc.bottom - status_h - 2 * kM);

    RECT trc;
    GetWindowRect(s->tabs, &trc);
    MapWindowPoints(nullptr, s->hwnd, reinterpret_cast<POINT*>(&trc), 2);
    RECT disp = trc;
    SendMessageW(s->tabs, TCM_ADJUSTRECT, FALSE,
                 reinterpret_cast<LPARAM>(&disp));

    const int L = disp.left + kM;
    const int R = disp.right - kM;
    const int W = R - L;
    const int y1 = disp.top + kM;
    const int y2 = y1 + kRowH + kM;
    const int y3 = y2 + kRowH + kM;

    // guide: [payload][Browse][PE][SC][1. Analyze] / [target][Browse][2. Build]
    //        / [host][Browse][3. Find][4. Test] / candidate list / output
    {
        const int rbw = 92, scw = 118, aw = 150;
        const int ax = R - aw;
        const int scx = ax - kM - scw;
        const int rbx = scx - kM - rbw;
        const int bx1 = rbx - kM - kBw;
        place(s->g_path, L, y1, bx1 - kM - L, kRowH);
        place(s->g_browse, bx1, y1, kBw, kRowH);
        place(s->g_kind_pe, rbx, y1 + 3, rbw, 18);
        place(s->g_kind_sc, scx, y1 + 3, scw, 18);
        place(s->g_analyze, ax, y1, aw, kRowH);

        const int bw2 = 170, sw2 = 118;
        const int bx2 = R - bw2;
        const int sx2 = bx2 - kM - sw2;
        const int tbx = sx2 - kM - kBw;
        place(s->g_tgt, L, y2, tbx - kM - L, kRowH);
        place(s->g_tgtb, tbx, y2, kBw, kRowH);
        place(s->g_sugg, sx2, y2, sw2, kRowH);
        place(s->g_build, bx2, y2, bw2, kRowH);

        const int fw = 168, tw = 140;
        const int tx = R - tw;
        const int fx = tx - kM - fw;
        const int hbx = fx - kM - kBw;
        place(s->g_host, L, y3, hbx - kM - L, kRowH);
        place(s->g_hostb, hbx, y3, kBw, kRowH);
        place(s->g_find, fx, y3, fw, kRowH);
        place(s->g_test, tx, y3, tw, kRowH);

        const int y4 = y3 + kRowH + kM;
        const int total = disp.bottom - kM - y4;
        const int listh = total * 35 / 100;
        place(s->g_list, L, y4, W, listh);
        place(s->g_out, L, y4 + listh + kM, W, total - listh - kM);
        reflow_last_col(s->g_list, 4, 240 + 70 + 180);
    }
    // convert: [exe][Browse][Convert] / output
    {
        const int runx = R - kRw;
        const int bx = runx - kM - kBw;
        place(s->conv_path, L, y1, bx - kM - L, kRowH);
        place(s->conv_browse, bx, y1, kBw, kRowH);
        place(s->conv_run, runx, y1, kRw, kRowH);
        place(s->conv_out, L, y2, W, disp.bottom - kM - y2);
    }
    // triage: [path][Browse][Assess] / output
    {
        const int runx = R - kRw;
        const int bx = runx - kM - kBw;
        place(s->tri_path, L, y1, bx - kM - L, kRowH);
        place(s->tri_browse, bx, y1, kBw, kRowH);
        place(s->tri_run, runx, y1, kRw, kRowH);
        place(s->tri_out, L, y2, W, disp.bottom - kM - y2);
    }
    // scan: [dir][Browse][Scan] / list
    {
        const int runx = R - kRw;
        const int bx = runx - kM - kBw;
        place(s->scan_dir, L, y1, bx - kM - L, kRowH);
        place(s->scan_browse, bx, y1, kBw, kRowH);
        place(s->scan_run, runx, y1, kRw, kRowH);
        place(s->scan_list, L, y2, W, disp.bottom - kM - y2);
        reflow_last_col(s->scan_list, 6, 210 + 70 + 90 + 70 + 70);
    }
    // pair: [file][Browse][Analyze] / list
    {
        const int runx = R - kRw;
        const int bx = runx - kM - kBw;
        place(s->pair_path, L, y1, bx - kM - L, kRowH);
        place(s->pair_browse, bx, y1, kBw, kRowH);
        place(s->pair_run, runx, y1, kRw, kRowH);
        place(s->pair_list, L, y2, W, disp.bottom - kM - y2);
        reflow_last_col(s->pair_list, 4, 240 + 70 + 180);
    }
    // validate: [host][Browse] / [dll][Browse][keep][Validate] / output
    {
        const int bx1 = R - kBw;
        place(s->val_host, L, y1, bx1 - kM - L, kRowH);
        place(s->val_hostb, bx1, y1, kBw, kRowH);

        const int runx = R - kRw;
        const int keepx = runx - kM - kKeepW;
        const int bx2 = keepx - kM - kBw;
        place(s->val_dll, L, y2, bx2 - kM - L, kRowH);
        place(s->val_dllb, bx2, y2, kBw, kRowH);
        place(s->val_keep, keepx, y2 + 3, kKeepW, 18);
        place(s->val_run, runx, y2, kRw, kRowH);
        place(s->val_out, L, y3, W, disp.bottom - kM - y3);
    }

    // Repaint pass: the status bar repositions itself from inside our WM_SIZE
    // handler, and without an explicit invalidation its new area is left
    // unpainted after a resize (the display visibly breaks). Invalidate the
    // window and all children once per size; paints coalesce naturally.
    RedrawWindow(s->hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void show_tab(AppState* s, int idx) {
    if (idx < 0 || idx > 5) idx = 0;
    s->tab = idx;
    SendMessageW(s->tabs, TCM_SETCURSEL, static_cast<WPARAM>(idx), 0);

    // Tab order: 0 Guide, 1 Convert, 2 Triage, 3 Scan, 4 Pair, 5 Validate.
    HWND gd[] = {s->g_path, s->g_browse, s->g_kind_pe, s->g_kind_sc,
                 s->g_analyze, s->g_tgt, s->g_tgtb, s->g_sugg, s->g_build,
                 s->g_host, s->g_hostb, s->g_find, s->g_test, s->g_list,
                 s->g_out};
    HWND cnv[] = {s->conv_path, s->conv_browse, s->conv_run, s->conv_out};
    HWND tri[] = {s->tri_path, s->tri_browse, s->tri_run, s->tri_out};
    HWND scn[] = {s->scan_dir, s->scan_browse, s->scan_run, s->scan_list};
    HWND pr[] = {s->pair_path, s->pair_browse, s->pair_run, s->pair_list};
    HWND val[] = {s->val_host, s->val_hostb, s->val_dll, s->val_dllb,
                  s->val_run, s->val_keep, s->val_out};
    auto set_vis = [](HWND* arr, size_t n, bool vis) {
        for (size_t i = 0; i < n; ++i)
            ShowWindow(arr[i], vis ? SW_SHOW : SW_HIDE);
    };
    set_vis(gd, 15, idx == 0);
    set_vis(cnv, 4, idx == 1);
    set_vis(tri, 4, idx == 2);
    set_vis(scn, 4, idx == 3);
    set_vis(pr, 4, idx == 4);
    set_vis(val, 7, idx == 5);

    // Set note text for the selected tab (index matches the tab order above)
    const wchar_t* note_texts[] = {
        L"Guide: the four-step sideload wizard. Step 1 picks YOUR payload "
        "(PE or shellcode switch), step 2 builds the proxy that hides it "
        "behind a real DLL, step 3 finds apps that load it, step 4 tests "
        "end to end. Full instructions are in the output pane on this tab.",
        L"Convert: Convert an EXE to a DLL for sideloading. The converter changes "
        "the PE from EXE to DLL subsystem, injects a stub, builds an export "
        "directory, and neutralizes CFG. Expected: converted DLL at the output "
        "path with notes on CFG neutralization, TLS, checksum. Plant the DLL "
        "next to a catalog-signed host EXE (e.g., where.exe) and run the host "
        "to see the payload proof. Next: use Triage or Validate with the converted DLL.",
        L"Triage: Select an EXE file to assess. Analyzes imports, protections, "
        L"signature, and dataset matches. Expected: score, tier (Real/Likely/"
        L"Theoretical), trust info (VALID/INVALID/ABSENT), signer. Next: use Scan "
        L"or Validate tabs.",
        L"Scan: Select a directory to scan for hijackable imports. Expected: list "
        L"of files with scores and tiers (9.20 Real HOST, 7.10 Real HOST, etc.). "
        L"Click rows for details. Next: use Pair or Validate tabs.",
        L"Pair: Select a PE file to analyze for pair relationships. Expected: list "
        L"of counterpart hosts ranked documented-first. Shows documented hosts "
        L"(certutil/mstsc 10.00) and blocked-at-0.00 counterparts. Next: use "
        L"Validate to test the pair end-to-end.",
        L"Validate: Enter the host EXE path and the proxy DLL path. Click Validate "
        L"to run the end-to-end test. Expected: PASS 7/7 checks with MessageBox "
        L"proof, module-path confirmation, exit 0, stdout parity. Next: use Convert "
        L"to create a new proxy DLL for a different host."
    };
    // Hide all notes first
    ShowWindow(s->note_guide, SW_HIDE);
    ShowWindow(s->note_conv, SW_HIDE);
    ShowWindow(s->note_tri, SW_HIDE);
    ShowWindow(s->note_scan, SW_HIDE);
    ShowWindow(s->note_pair, SW_HIDE);
    ShowWindow(s->note_val, SW_HIDE);
    // Show the note for the selected tab
    switch (idx) {
    case 0: SetWindowTextW(s->note_guide, note_texts[0]); ShowWindow(s->note_guide, SW_SHOW); break;
    case 1: SetWindowTextW(s->note_conv, note_texts[1]); ShowWindow(s->note_conv, SW_SHOW); break;
    case 2: SetWindowTextW(s->note_tri, note_texts[2]); ShowWindow(s->note_tri, SW_SHOW); break;
    case 3: SetWindowTextW(s->note_scan, note_texts[3]); ShowWindow(s->note_scan, SW_SHOW); break;
    case 4: SetWindowTextW(s->note_pair, note_texts[4]); ShowWindow(s->note_pair, SW_SHOW); break;
    case 5: SetWindowTextW(s->note_val, note_texts[5]); ShowWindow(s->note_val, SW_SHOW); break;
    }
}

// ---- workers (each clones AppState::self, so the dataset can never be
//      freed under an in-flight run) ----

void start_triage(AppState* s) {
    if (s->busy) return;
    const std::string path = get_text(s->tri_path);
    if (path.empty()) {
        MessageBoxW(s->hwnd, L"Enter a file path first.", L"deepwater",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    set_busy(s, true, "assessing " + path + " ...");
    std::thread([sp = s->self, path]() {
        auto* p = new Assessment(assess_file(path, sp->ds));
        if (!PostMessageW(sp->hwnd, WM_APP_TRIAGE, 0,
                          reinterpret_cast<LPARAM>(p)))
            delete p;
    }).detach();
}

void start_scan(AppState* s) {
    if (s->busy) return;
    const std::string dir = get_text(s->scan_dir);
    if (dir.empty()) {
        MessageBoxW(s->hwnd, L"Enter a directory first.", L"deepwater",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    set_busy(s, true, "scanning " + dir + " ...");
    std::thread([sp = s->self, dir]() {
        auto* p = new ScanResult(scan_directory(dir, sp->ds));
        if (!PostMessageW(sp->hwnd, WM_APP_SCAN, 0, reinterpret_cast<LPARAM>(p)))
            delete p;
    }).detach();
}

void start_pair(AppState* s) {
    if (s->busy) return;
    const std::string path = get_text(s->pair_path);
    if (path.empty()) {
        MessageBoxW(s->hwnd, L"Enter a file path first.", L"deepwater",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    set_busy(s, true, "analyzing pairs for " + path + " ...");
    std::thread([sp = s->self, path]() {
        auto* p = new PairResult(pair_analyze(path, sp->ds));
        if (!PostMessageW(sp->hwnd, WM_APP_PAIR, 0, reinterpret_cast<LPARAM>(p)))
            delete p;
    }).detach();
}

void start_validate(AppState* s) {
    if (s->busy) return;
    const std::string host = get_text(s->val_host);
    const std::string dll = get_text(s->val_dll);
    if (host.empty() || dll.empty()) {
        MessageBoxW(s->hwnd,
                    L"Enter both the host EXE and the proxy DLL path.",
                    L"deepwater", MB_OK | MB_ICONINFORMATION);
        return;
    }
    ValidateOptions vo;
    vo.host_path = host;
    vo.dll_path = dll;
    // the checkbox is the MessageBox proof: unchecked runs the --no-box
    // variant (payload=none proxies), where no window can ever appear
    vo.expect_box =
        SendMessageW(s->val_keep, BM_GETCHECK, 0, 0) == BST_CHECKED;
    set_busy(s, true, "validating " + host + " + " + dll + " ...");
    std::thread([sp = s->self, vo]() {
        auto* p = new ValidateResult(validate_pair(vo));
        if (!PostMessageW(sp->hwnd, WM_APP_VALIDATE, 0,
                          reinterpret_cast<LPARAM>(p)))
            delete p;
    }).detach();
}

void start_convert(AppState* s) {
    if (s->busy) return;
    const std::string in_path = get_text(s->conv_path);
    if (in_path.empty()) {
        MessageBoxW(s->hwnd, L"Enter an EXE file path first.", L"deepwater",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (!::PathFileExistsW(widen(in_path).c_str())) {
        MessageBoxW(s->hwnd, L"EXE file not found.", L"deepwater",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    // Derive an output DLL path: swap the extension, fall back to appending.
    std::string out_path = in_path;
    const size_t dot = out_path.rfind('.');
    const size_t sep = out_path.find_last_of("/\\");
    const size_t leaf_dot = (dot == std::string::npos || (sep != std::string::npos && dot < sep))
                                ? std::string::npos : dot;
    if (leaf_dot != std::string::npos) out_path.replace(leaf_dot, std::string::npos, ".dll");
    else out_path += ".dll";
    if (::PathFileExistsW(widen(out_path).c_str())) {
        if (MessageBoxW(s->hwnd,
                        L"Output path already exists. Overwrite?",
                        L"deepwater", MB_YESNO | MB_ICONWARNING) == IDNO) {
            const std::string picked = browse_file(s->hwnd);
            if (picked.empty()) { set_busy(s, false, "convert cancelled"); return; }
            out_path = picked;
        }
    }
    set_busy(s, true, "converting " + in_path + " ...");
    // Parse the PE and convert
    deepwater::PeImage img = deepwater::parse_pe_file(in_path);
    if (!img.valid) {
        MessageBoxW(s->hwnd,
            (widen(img.error) + L"\n\nInput: " + widen(in_path)).c_str(),
            L"deepwater", MB_OK | MB_ICONERROR);
        set_busy(s, false, "convert cancelled");
        return;
    }
    deepwater::ConvertOptions co;
    co.in_path = in_path;
    co.out_path = out_path;
    co.keep_cfg = false;
    deepwater::ConvertResult cr = deepwater::convert_exe_to_dll(img, co);
    if (!cr.ok) {
        MessageBoxW(s->hwnd,
            (widen(cr.error) + L"\n\nInput: " + widen(in_path)).c_str(),
            L"deepwater", MB_OK | MB_ICONERROR);
        set_busy(s, false, "convert failed");
        return;
    }
    // Write the converted DLL to disk
    {
        std::ofstream f(out_path, std::ios::binary | std::ios::trunc);
        if (!f) {
            MessageBoxW(s->hwnd, L"Failed to write output file.", L"deepwater",
                        MB_OK | MB_ICONERROR);
            set_busy(s, false, "convert failed");
            return;
        }
        f.write(reinterpret_cast<const char*>(img.bytes.data()),
                static_cast<std::streamsize>(img.bytes.size()));
    }
    // Show results in the output pane
    std::string notes;
    for (size_t i = 0; i < cr.notes.size(); ++i) {
        notes += cr.notes[i];
        if (i + 1 < cr.notes.size()) notes += "\n";
    }
    const bool tls_present = !notes.empty()
        ? notes.find("TLS directory present") != std::string::npos
        : false;
    wchar_t buf[768];
    StringCchPrintfW(buf, _countof(buf),
        L"Convert OK\r\n\r\n"
        L"Input: %s\r\n"
        L"Output: %s\r\n"
        L"Old checksum: 0x%08X\r\n"
        L"New checksum: 0x%08X\r\n"
        L"OEP RVA: 0x%08X\r\n"
        L"Entry RVA: 0x%08X\r\n"
        L"Section RVA: 0x%08X\r\n"
        L"CFG neutralized: %s\r\n"
        L"TLS present: %s\r\n\r\n"
        L"%s",
        widen(in_path).c_str(), widen(out_path).c_str(),
        cr.old_checksum, cr.new_checksum, cr.oep_rva,
        cr.entry_rva, cr.section_rva,
        cr.cfg_neutralized ? L"yes" : L"no",
        tls_present ? L"yes" : L"no",
        widen(notes).c_str());
    SetWindowTextW(s->conv_out, buf);
    set_busy(s, false, "convert complete");
}

// ---- guide wizard workers ----

std::vector<uint8_t> read_bytes(const std::string& path, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "cannot open " + path; return {}; }
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(f)),
                              std::istreambuf_iterator<char>());
    return data;
}

void start_guide_analyze(AppState* s) {
    if (s->busy) return;
    const std::string path = get_text(s->g_path);
    if (path.empty()) {
        MessageBoxW(s->hwnd,
                    L"Pick your payload first (Browse), then click "
                    L"1. Analyze payload.",
                    L"deepwater", MB_OK | MB_ICONINFORMATION);
        return;
    }
    const bool is_sc =
        SendMessageW(s->g_kind_sc, BM_GETCHECK, 0, 0) == BST_CHECKED;
    set_busy(s, true, "guide: analyzing payload " + path + " ...");
    std::thread([sp = s->self, path, is_sc]() {
        auto* r = new GuideAnalyze();
        r->path = path;
        r->is_shellcode = is_sc;
        std::string err;
        r->bytes = read_bytes(path, err);
        if (!err.empty()) {
            r->error = err;
        } else if (r->bytes.empty()) {
            r->error = "payload file is empty";
        } else if (is_sc) {
            r->ok = true;
            r->size = r->bytes.size();
            char buf[192];
            std::snprintf(buf, sizeof buf,
                          "step 1 - analyze payload\n"
                          "kind    : shellcode (raw bytes)\n"
                          "file    : %s\n"
                          "size    : %zu bytes\n",
                          path.c_str(), r->bytes.size());
            r->text = buf;
            if (r->bytes.size() >= 2 && r->bytes[0] == 'M' && r->bytes[1] == 'Z')
                r->text += "warning : file starts with MZ - this looks like a "
                            "PE, not shellcode. Flip the switch to \"PE file\" "
                            "and analyze again.\n";
        } else {
            PeImage pimg = parse_pe_file(path);
            if (!pimg.valid) {
                r->error = pimg.error;
            } else {
                r->ok = true;
                r->is_dll = pimg.is_dll;
                r->size = r->bytes.size();
                const Assessment a = assess_file(path, sp->ds);
                r->text = "step 1 - analyze payload\n" +
                          (a.ok ? gui_fmt::triage_text(a)
                                : "assessment: " + a.error + "\n") +
                          (pimg.is_dll
                               ? std::string("payload kind: PE (DLL) - the "
                                              "proxy will drop it to %%TEMP%% "
                                              "and LoadLibrary it\n")
                               : std::string("payload kind: PE (EXE) - the "
                                              "proxy will drop it to %%TEMP%% "
                                              "and launch it detached\n"));
            }
        }
        if (!PostMessageW(sp->hwnd, WM_APP_GUIDE_ANALYZE, 0,
                          reinterpret_cast<LPARAM>(r)))
            delete r;
    }).detach();
}

void start_guide_build(AppState* s) {
    if (s->busy) return;
    const std::string target = get_text(s->g_tgt);
    if (!s->guide_payload_ok || target.empty()) return;
    const bool is_sc = s->guide_payload_is_sc;
    const bool pe_is_dll = s->guide_payload_is_dll;
    const std::vector<uint8_t> payload = s->guide_payload; // copied for worker
    set_busy(s, true, "guide: generating + building the proxy ...");
    std::thread([sp = s->self, target, is_sc, pe_is_dll, payload]() {
        auto* r = new GuideBuildResult();
        r->target = target;
        do {
            PeImage img = parse_pe_file(target);
            if (!img.valid) { r->error = img.error; break; }
            const fs::path t(target);
            ProxyOptions po;
            po.out_dir = (t.parent_path() /
                          ("deepwater_proxy_" + t.stem().string())).string();
            po.out_name = t.filename().string();
            po.proof_box = true; // validate's box check keys on this caption
            if (is_sc) {
                po.payload = PayloadKind::Shellcode;
                po.shellcode = payload;
            } else {
                po.payload = PayloadKind::PeFile;
                po.pe_payload = payload;
                po.pe_is_dll = pe_is_dll;
            }
            char self_exe[MAX_PATH] = {};
            if (GetModuleFileNameA(nullptr, self_exe, MAX_PATH) > 0)
                po.deepwater_exe = self_exe;
            ProxyProject pr = write_proxy_project(img, po);
            if (!pr.ok) { r->error = pr.error; break; }
            r->project_dir = po.out_dir;
            BuildOptions bo;
            bo.dir = po.out_dir;
            const BuildResult br = build_project(bo);
            for (const auto& stp : br.steps)
                r->log += "  " + stp.label + " -> " +
                          (stp.exit_code == 0 && stp.started
                               ? std::string("ok")
                               : "FAILED (exit " +
                                     std::to_string(stp.exit_code) + ")") +
                          "\n";
            if (!br.ok) { r->error = br.error; break; }
            r->ok = true;
            r->dll_path = br.dll_path;
        } while (false);
        if (!PostMessageW(sp->hwnd, WM_APP_GUIDE_BUILD, 0,
                          reinterpret_cast<LPARAM>(r)))
            delete r;
    }).detach();
}

// Find a DLL the host app imports on this machine: app folder first (that
// is where the proxy will live), then System32, then the current directory.
std::string locate_import(const std::string& name, const std::string& app_dir) {
    char sys[MAX_PATH] = {};
    UINT sn = GetSystemDirectoryA(sys, MAX_PATH);
    std::vector<fs::path> dirs;
    if (!app_dir.empty()) dirs.emplace_back(app_dir);
    if (sn > 0 && sn < MAX_PATH) dirs.emplace_back(sys);
    dirs.emplace_back(fs::current_path());
    std::error_code ec;
    for (const fs::path& d : dirs) {
        const fs::path p = d / name;
        if (fs::is_regular_file(p, ec)) return p.string();
    }
    return {};
}

void start_guide_suggest(AppState* s) {
    if (s->busy) return;
    std::string exe = get_text(s->g_host);
    if (exe.empty()) {
        exe = browse_file(s->hwnd);
        if (exe.empty()) {
            MessageBoxW(s->hwnd,
                        L"Pick the app EXE you want to sideload into (or "
                        L"type its path in the Host EXE box first).",
                        L"deepwater", MB_OK | MB_ICONINFORMATION);
            return;
        }
        SetWindowTextW(s->g_host, widen(exe).c_str());
        guide_refresh(s);
    }
    set_busy(s, true, "guide: inspecting imports of " + exe + " ...");
    std::thread([sp = s->self, exe]() {
        auto* r = new GuideSuggest();
        r->exe = exe;
        do {
            PeImage host = parse_pe_file(exe);
            if (!host.valid) { r->error = host.error; break; }
            const std::string app_dir =
                fs::path(exe).parent_path().string();
            std::map<std::string, bool> seen; // lowercased name -> seen
            for (const ImportModule& m : host.imports) {
                std::string low = m.dll;
                for (char& c : low)
                    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                if (low.rfind("api-ms-win-", 0) == 0 || low.rfind("ext-ms-", 0) == 0)
                    continue; // API sets: virtual, never proxy targets
                if (!seen.emplace(low, true).second) continue;
                GuideSuggestRow w;
                w.dll = m.dll;
                const HijackEntry* he =
                    sp->ds ? sp->ds->find(m.dll) : nullptr;
                if (he) w.docs = he->vulnerable_executables.size();
                w.on_disk = locate_import(m.dll, app_dir);
                if (!w.on_disk.empty()) {
                    PeImage dll = parse_pe_file(w.on_disk);
                    if (dll.valid && dll.is_dll) {
                        w.exports = dll.exports.size();
                        w.machine_match = dll.machine == host.machine;
                    }
                }
                // a row earns its place when it is loadable or documented
                if (w.on_disk.empty() && w.docs == 0) continue;
                r->rows.push_back(std::move(w));
            }
            std::sort(r->rows.begin(), r->rows.end(),
                      [](const GuideSuggestRow& a, const GuideSuggestRow& b) {
                          if (a.docs != b.docs) return a.docs > b.docs;
                          if (a.machine_match != b.machine_match)
                              return a.machine_match > b.machine_match;
                          if (a.exports != b.exports)
                              return a.exports > b.exports;
                          return a.dll < b.dll;
                      });
            r->ok = true;
        } while (false);
        r->text = gui_fmt::suggest_text(*r);
        if (!PostMessageW(sp->hwnd, WM_APP_GUIDE_SUGG, 0,
                          reinterpret_cast<LPARAM>(r)))
            delete r;
    }).detach();
}

void start_guide_find(AppState* s) {
    if (s->busy) return;
    const std::string path = get_text(s->g_tgt);
    if (path.empty()) return;
    set_busy(s, true, "guide: finding apps that load " + path + " ...");
    std::thread([sp = s->self, path]() {
        auto* p = new PairResult(pair_analyze(path, sp->ds));
        if (!PostMessageW(sp->hwnd, WM_APP_GUIDE_HOSTS, 0,
                          reinterpret_cast<LPARAM>(p)))
            delete p;
    }).detach();
}

void start_guide_test(AppState* s) {
    if (s->busy || s->guide_proxy_dll.empty()) return;
    const std::string host = get_text(s->g_host);
    const std::string dll = s->guide_proxy_dll;
    if (host.empty()) {
        MessageBoxW(s->hwnd,
                    L"Pick a host app first: double-click a row from step 3 "
                    L"(or type its full path in the Host EXE box).",
                    L"deepwater", MB_OK | MB_ICONINFORMATION);
        return;
    }
    ValidateOptions vo;
    vo.host_path = host;
    vo.dll_path = dll;
    vo.expect_box = true; // the MessageBox payload is the proof
    set_busy(s, true, "guide: testing " + host + " + proxy ...");
    std::thread([sp = s->self, vo]() {
        auto* p = new ValidateResult(validate_pair(vo));
        if (!PostMessageW(sp->hwnd, WM_APP_GUIDE_TEST, 0,
                          reinterpret_cast<LPARAM>(p)))
            delete p;
    }).detach();
}

// Double-click on the guide list: choose that row's app as the step-4 host.
// Switch the shared candidate list between its two roles: host-app picking
// (step 3) and DLL suggestions (step 2 helper). Different columns; both are
// driven by double-clicking a row.
void set_guide_list_mode(AppState* s, int mode) {
    s->guide_list_mode = mode;
    SendMessageW(s->g_list, LVM_DELETEALLITEMS, 0, 0);
    while (SendMessageW(s->g_list, LVM_DELETECOLUMN, 0, 0))
        ; // drop the previous role's headers
    if (mode == 1) {
        add_col(s->g_list, 0, L"DLL", 220);
        add_col(s->g_list, 1, L"Exports", 80);
        add_col(s->g_list, 2, L"Documented", 110);
        add_col(s->g_list, 3, L"On disk", 420);
    } else {
        add_col(s->g_list, 0, L"App (host EXE)", 240);
        add_col(s->g_list, 1, L"Score", 70);
        add_col(s->g_list, 2, L"Flags", 180);
        add_col(s->g_list, 3, L"Evidence", 300);
    }
}

void guide_pick_host(AppState* s) {
    const int sel = static_cast<int>(SendMessageW(
        s->g_list, LVM_GETNEXTITEM, static_cast<WPARAM>(-1),
        MAKELPARAM(LVNI_SELECTED, 0)));
    if (sel < 0) return;
    if (s->guide_list_mode == 1) {
        // suggest mode: the chosen DLL becomes the step-2 target
        if (sel >= static_cast<int>(s->guide_suggs.size())) return;
        const GuideSuggestRow& w = s->guide_suggs[static_cast<size_t>(sel)];
        if (w.on_disk.empty()) {
            set_status(s, "guide: " + w.dll + " is not on this machine - "
                          "pick another row");
            return;
        }
        SetWindowTextW(s->g_tgt, widen(w.on_disk).c_str());
        guide_refresh(s);
        set_status(s, "guide: target DLL chosen - click \"2. Craft && build "
                      "proxy\"");
        return;
    }
    if (sel >= static_cast<int>(s->guide_pairs.size())) return;
    const PairCandidate& c = s->guide_pairs[static_cast<size_t>(sel)];
    std::string host = c.on_disk && !c.location.empty() ? c.location
                                                       : c.counterpart;
    if (!fs::exists(fs::path(host))) {
        const std::string resolved = resolve_hijack_path(host);
        if (!resolved.empty()) host = resolved;
    }
    SetWindowTextW(s->g_host, widen(host).c_str());
    guide_refresh(s);
    set_status(s, "guide: host chosen - click \"4. Test end to end\"");
}

// ---- window procedure ----

LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* s = reinterpret_cast<AppState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            s = static_cast<AppState*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA,
                              reinterpret_cast<LONG_PTR>(s));
            return 0;
        }

        case WM_SIZE:
            if (s != nullptr) layout(s);
            return 0;

        case WM_PAINT: {
            if (s == nullptr || s->bg == nullptr)
                return DefWindowProcW(hwnd, msg, wParam, lParam);
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc;
            GetClientRect(hwnd, &rc);
            paint_bg(s, hdc, rc);
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_PRINT: {
            const LRESULT r = DefWindowProcW(hwnd, msg, wParam, lParam);
            if (s != nullptr && s->bg != nullptr && wParam != 0) {
                RECT rc;
                GetClientRect(hwnd, &rc);
                paint_bg(s, reinterpret_cast<HDC>(wParam), rc);
            }
            return r;
        }

        case WM_CTLCOLOREDIT: {
            // the two output panes float on the deep-water backdrop; input
            // edits keep the native white so typed text stays conventional
            if (s != nullptr && s->bg != nullptr && s->bg_brush != nullptr) {
                const HWND ctl = reinterpret_cast<HWND>(lParam);
                if (ctl == s->tri_out || ctl == s->val_out || ctl == s->g_out) {
                    const HDC hdc = reinterpret_cast<HDC>(wParam);
                    SetTextColor(hdc, RGB(214, 234, 244));
                    SetBkColor(hdc, RGB(6, 16, 22));
                    return reinterpret_cast<LRESULT>(s->bg_brush);
                }
            }
            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }

        case WM_GETMINMAXINFO: {
            auto* mi = reinterpret_cast<MINMAXINFO*>(lParam);
            mi->ptMinTrackSize.x = 780;
            mi->ptMinTrackSize.y = 540;
            return 0;
        }

        case WM_COMMAND: {
            if (s == nullptr) return 0;
            const int id = LOWORD(wParam);
            if (id == IDC_TRI_RUN) {
                start_triage(s);
                return 0;
            }
            if (id == IDM_OPEN) {
                const std::string p = browse_file(hwnd);
                if (p.empty()) return 0;
                // Default the open command to the Triage tab (idx 1).
                SetWindowTextW(s->tri_path, widen(p).c_str());
                show_tab(s, 1);
                start_triage(s);
                return 0;
            }
            if (id == IDC_SCAN_BROWSE) {
                const std::string d = browse_dir(hwnd);
                if (!d.empty()) SetWindowTextW(s->scan_dir, widen(d).c_str());
                return 0;
            }
            if (id == IDC_SCAN_RUN) { start_scan(s); return 0; }
            if (id == IDC_PAIR_BROWSE) {
                const std::string p = browse_file(hwnd);
                if (!p.empty()) SetWindowTextW(s->pair_path, widen(p).c_str());
                return 0;
            }
            if (id == IDC_PAIR_RUN) { start_pair(s); return 0; }
            if (id == IDC_TRI_BROWSE) {
                const std::string p = browse_file(hwnd);
                if (!p.empty()) SetWindowTextW(s->tri_path, widen(p).c_str());
                return 0;
            }
            if (id == IDC_VAL_HOSTB) {
                const std::string p = browse_file(hwnd);
                if (!p.empty()) SetWindowTextW(s->val_host, widen(p).c_str());
                return 0;
            }
            if (id == IDC_VAL_DLLB) {
                const std::string p = browse_file(hwnd);
                if (!p.empty()) SetWindowTextW(s->val_dll, widen(p).c_str());
                return 0;
            }
            if (id == IDC_VAL_RUN) { start_validate(s); return 0; }
            if (id == IDC_CONVERT_BROWSE) {
                const std::string p = browse_file(hwnd);
                if (!p.empty()) SetWindowTextW(s->conv_path, widen(p).c_str());
                return 0;
            }
            if (id == IDC_CONVERT_RUN) { start_convert(s); return 0; }
            if (id == IDC_GUIDE_BROWSE) {
                const std::string p = browse_file(hwnd);
                if (!p.empty()) SetWindowTextW(s->g_path, widen(p).c_str());
                return 0;
            }
            if (id == IDC_GUIDE_TGTB) {
                const std::string p = browse_file(hwnd);
                if (!p.empty()) {
                    SetWindowTextW(s->g_tgt, widen(p).c_str());
                    guide_refresh(s);
                }
                return 0;
            }
            if ((id == IDC_GUIDE_KIND_PE || id == IDC_GUIDE_KIND_SC) &&
                HIWORD(wParam) == BN_CLICKED) {
                guide_refresh(s);
                return 0;
            }
            if ((id == IDC_GUIDE_TGT || id == IDC_GUIDE_HOST) &&
                HIWORD(wParam) == EN_CHANGE) {
                guide_refresh(s);
                return 0;
            }
            if (id == IDC_GUIDE_SUGG) { start_guide_suggest(s); return 0; }
            if (id == IDC_GUIDE_ANALYZE) { start_guide_analyze(s); return 0; }
            if (id == IDC_GUIDE_BUILD) { start_guide_build(s); return 0; }
            if (id == IDC_GUIDE_FIND) { start_guide_find(s); return 0; }
            if (id == IDC_GUIDE_TEST) { start_guide_test(s); return 0; }
            if (id == IDC_GUIDE_HOSTB) {
                const std::string p = browse_file(hwnd);
                if (!p.empty()) {
                    SetWindowTextW(s->g_host, widen(p).c_str());
                    guide_refresh(s);
                }
                return 0;
            }
            if (id == IDM_EXIT) { DestroyWindow(hwnd); return 0; }
            if (id == IDM_ABOUT) {
                MessageBoxW(hwnd,
                            (widen(std::string(kVersion)) +
                             L"\n"
                             L"Pure Win32 shell over the deepwater core.\n"
                             L"Zero third-party dependencies.\n"
                             L"\n\u00a9 2026 Habblo Picasso. All rights "
                             L"reserved.").c_str(),
                            L"About deepwater", MB_OK | MB_ICONINFORMATION);
                return 0;
            }
            return 0;
        }

        case WM_NOTIFY: {
            if (s == nullptr) return 0;
            const auto* hdr = reinterpret_cast<const NMHDR*>(lParam);
            if (hdr->code == TCN_SELCHANGE && hdr->idFrom == IDC_TABS) {
                const int sel = static_cast<int>(SendMessageW(
                    s->tabs, TCM_GETCURSEL, 0, 0));
                show_tab(s, sel);
                return 0;
            }
            if (hdr->code == NM_CUSTOMDRAW &&
                (hdr->idFrom == IDC_SCAN_LIST || hdr->idFrom == IDC_PAIR_LIST ||
                 hdr->idFrom == IDC_GUIDE_LIST)) {
                auto* cd = reinterpret_cast<NMLVCUSTOMDRAW*>(lParam);
                switch (cd->nmcd.dwDrawStage) {
                    case CDDS_PREPAINT:
                        return CDRF_NOTIFYITEMDRAW;
                    case CDDS_ITEMPREPAINT:
                        cd->clrText = gui_fmt::tier_color(
                            static_cast<Tier>(cd->nmcd.lItemlParam));
                        return CDRF_DODEFAULT;
                    default:
                        return CDRF_DODEFAULT;
                }
            }
            if (hdr->code == NM_DBLCLK && hdr->idFrom == IDC_GUIDE_LIST) {
                guide_pick_host(s);
                return 0;
            }
            return 0;
        }

        case WM_APP_TRIAGE: {
            auto* p = reinterpret_cast<Assessment*>(lParam);
            set_multiline(s->tri_out, gui_fmt::triage_text(*p));
            set_busy(s, false,
                     p->ok ? "assessed: " + p->verdict.summary
                           : "failed: " + p->error);
            delete p;
            return 0;
        }

        case WM_APP_SCAN: {
            auto* p = reinterpret_cast<ScanResult*>(lParam);
            SendMessageW(s->scan_list, LVM_DELETEALLITEMS, 0, 0);
            if (p->ok) {
                for (size_t i = 0; i < p->rows.size(); ++i) {
                    add_row(s->scan_list, static_cast<int>(i),
                            gui_fmt::scan_row(p->rows[i]),
                            static_cast<LPARAM>(p->rows[i].v.tier));
                }
            }
            char buf[224];
            if (p->ok) {
                std::snprintf(buf, sizeof buf,
                              "%zu images (%zu seen, %zu unparsed, %zu trusted): "
                              "%zu real / %zu likely / %zu theoretical / %zu n-a%s",
                              p->rows.size(), p->files_seen, p->unparsed,
                              p->trusted, p->n_real, p->n_likely, p->n_theo,
                              p->n_na,
                              p->rows.empty() ? " - no PE images found" : "");
            } else {
                std::snprintf(buf, sizeof buf, "scan failed: %s",
                              p->error.c_str());
            }
            set_busy(s, false, buf);
            delete p;
            return 0;
        }

        case WM_APP_PAIR: {
            auto* p = reinterpret_cast<PairResult*>(lParam);
            SendMessageW(s->pair_list, LVM_DELETEALLITEMS, 0, 0);
            if (p->ok) {
                for (size_t i = 0; i < p->pairs.size(); ++i) {
                    add_row(s->pair_list, static_cast<int>(i),
                            gui_fmt::pair_row(p->pairs[i]),
                            static_cast<LPARAM>(p->pairs[i].tier));
                }
            }
            char buf[256];
            if (p->ok) {
                std::snprintf(buf, sizeof buf,
                              "%s: %zu pairs (%zu documented)%s%s",
                              role_str(p->role), p->pairs.size(),
                              p->documented_count,
                              p->note.empty() ? "" : " - ", p->note.c_str());
            } else {
                std::snprintf(buf, sizeof buf, "pair failed: %s",
                              p->error.c_str());
            }
            set_busy(s, false, buf);
            delete p;
            return 0;
        }

        case WM_APP_VALIDATE: {
            auto* p = reinterpret_cast<ValidateResult*>(lParam);
            set_multiline(s->val_out, gui_fmt::validate_text(*p));
            char buf[160];
            if (!p->error.empty()) {
                std::snprintf(buf, sizeof buf, "validate failed: %s",
                              p->error.c_str());
            } else {
                size_t failed = 0;
                for (const auto& c : p->checks)
                    if (!c.ok) ++failed;
                std::snprintf(buf, sizeof buf, "%s (%zu checks, %zu failed, %d boxes)",
                              failed == 0 ? "validate PASS" : "validate FAIL",
                              p->checks.size(), failed, p->boxes);
            }
            set_busy(s, false, buf);
            delete p;
            return 0;
        }

        case WM_APP_GUIDE_ANALYZE: {
            auto* p = reinterpret_cast<GuideAnalyze*>(lParam);
            std::string text;
            if (!p->ok) {
                text = "step 1 - analyze payload\nFAILED: " + p->error +
                       "\ncheck the switch (PE file / shellcode) and the "
                       "path, then click \"1. Analyze payload\" again.\n";
                s->guide_payload_ok = false;
            } else {
                s->guide_payload_ok = true;
                s->guide_payload_is_sc = p->is_shellcode;
                s->guide_payload_is_dll = p->is_dll;
                s->guide_payload = std::move(p->bytes);
                text = p->text +
                       "\nstep 1 done - payload locked in (" +
                       std::to_string(s->guide_payload.size()) +
                       " bytes).\nNext: pick the DLL to hide behind in the "
                       "target box (or click \"Suggest DLLs...\" if you are "
                       "not sure which one) and click \"2. Craft && build "
                       "proxy\".\n";
            }
            set_multiline(s->g_out, text);
            set_busy(s, false,
                     p->ok ? "guide step 1 done: payload ready (" +
                                 std::to_string(p->size) + " bytes)"
                           : "guide step 1 failed - see the output pane");
            delete p;
            return 0;
        }

        case WM_APP_GUIDE_BUILD: {
            auto* p = reinterpret_cast<GuideBuildResult*>(lParam);
            if (p->ok) s->guide_proxy_dll = p->dll_path;
            set_multiline(s->g_out, gui_fmt::guide_build_text(*p));
            set_busy(s, false,
                     p->ok ? "guide step 2 done: proxy built at " + p->dll_path
                           : "guide step 2 failed - see the output pane");
            delete p;
            return 0;
        }

        case WM_APP_GUIDE_SUGG: {
            auto* p = reinterpret_cast<GuideSuggest*>(lParam);
            set_guide_list_mode(s, 1);
            s->guide_suggs.clear();
            if (p->ok) {
                s->guide_suggs = p->rows;
                for (size_t i = 0; i < p->rows.size(); ++i) {
                    const GuideSuggestRow& w = p->rows[i];
                    add_row(s->g_list, static_cast<int>(i),
                            {w.dll, std::to_string(w.exports),
                             std::to_string(w.docs),
                             w.on_disk.empty() ? std::string("NOT FOUND")
                                               : w.on_disk},
                            0);
                }
            }
            set_multiline(s->g_out, p->text);
            set_busy(s, false,
                     p->ok ? "guide step 2 helper done: " +
                                 std::to_string(p->rows.size()) +
                                 " candidate DLLs - double-click one to pick"
                           : "guide step 2 helper failed - see the output pane");
            delete p;
            return 0;
        }

        case WM_APP_GUIDE_HOSTS: {
            auto* p = reinterpret_cast<PairResult*>(lParam);
            set_guide_list_mode(s, 0);
            s->guide_pairs.clear();
            std::string text = "step 3 - find apps that load it\n";
            if (p->ok) {
                s->guide_pairs = p->pairs;
                for (size_t i = 0; i < p->pairs.size(); ++i) {
                    add_row(s->g_list, static_cast<int>(i),
                            gui_fmt::pair_row(p->pairs[i]),
                            static_cast<LPARAM>(p->pairs[i].tier));
                }
                text += "found " + std::to_string(p->pairs.size()) +
                        " candidate apps (" + std::to_string(p->documented_count) +
                        " documented by the HijackLibs dataset).\n";
                // pre-select the best documented, on-disk host
                for (const auto& c : p->pairs) {
                    if (c.documented && c.on_disk && !c.location.empty()) {
                        SetWindowTextW(s->g_host, widen(c.location).c_str());
                        text += "pre-selected: " + c.location + "\n";
                        break;
                    }
                }
                text += p->pairs.empty()
                            ? "no candidates on this machine - try another "
                              "DLL in step 1, or pick a host EXE manually in "
                              "the Host EXE box.\n"
                            : "double-click a row to choose the app to test, "
                              "then click \"4. Test end to end\".\n";
            } else {
                text += "FAILED: " + p->error + "\n";
            }
            set_multiline(s->g_out, text);
            set_busy(s, false,
                     p->ok ? "guide step 3 done: " +
                                 std::to_string(p->pairs.size()) + " apps found"
                           : "guide step 3 failed - see the output pane");
            delete p;
            return 0;
        }

        case WM_APP_GUIDE_TEST: {
            auto* p = reinterpret_cast<ValidateResult*>(lParam);
            std::string text = "step 4 - test end to end\n" +
                               gui_fmt::validate_text(*p);
            size_t failed = 0;
            for (const auto& c : p->checks)
                if (!c.ok) ++failed;
            if (p->error.empty() && failed == 0) {
                text +=
                    "\nDONE. The app loaded your proxy: the MessageBox proof "
                    "fired and all checks passed.\n"
                    "Real deployment: copy the proxy DLL (path from step 2) "
                    "next to the app's EXE, start the app, delete the proxy "
                    "to restore. Authorized systems only.\n";
            } else {
                text += "\nnot passed yet - read the check lines above, fix "
                        "the cause, and click \"4. Test end to end\" again.\n";
            }
            set_multiline(s->g_out, text);
            char buf[160];
            std::snprintf(buf, sizeof buf, "%s (%zu checks, %zu failed, %d boxes)",
                          failed == 0 && p->error.empty() ? "guide step 4 PASS"
                                                          : "guide step 4 FAIL",
                          p->checks.size(), failed, p->boxes);
            set_busy(s, false, buf);
            delete p;
            return 0;
        }

        case WM_DESTROY:
            if (s != nullptr && s->mono != nullptr) {
                DeleteObject(s->mono);
                s->mono = nullptr;
            }
            if (s != nullptr && s->bg_brush != nullptr) {
                DeleteObject(s->bg_brush);
                s->bg_brush = nullptr;
            }
            if (s != nullptr && s->bg != nullptr) {
                DeleteObject(s->bg);
                s->bg = nullptr;
            }
            PostQuitMessage(0);
            return 0;

        case WM_NCDESTROY:
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if (s != nullptr) s->self.reset(); // last window reference
            return 0;

        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

} // namespace

int run_gui(void* hinstance_void, const std::string& initial) {
    HINSTANCE inst = static_cast<HINSTANCE>(hinstance_void);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icc);

    // SHBrowseForFolder's modern style wants COM on this thread
    const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    const wchar_t kClass[] = L"deepwaterGui";
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)); // IDC_ARROW
    wc.hbrBackground = reinterpret_cast<HBRUSH>(
        static_cast<INT_PTR>(COLOR_WINDOW + 1));
    wc.lpszClassName = kClass;
    wc.hIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(32512)); // IDI_APPLICATION
    wc.hIconSm = wc.hIcon;
    RegisterClassExW(&wc);

    auto s = std::make_shared<AppState>();
    s->self = s; // window's own reference (broken at WM_NCDESTROY)
    s->inst = inst;
    load_bg(s.get(), inst); // embedded deep-water backdrop
    if (s->bg != nullptr) s->bg_brush = CreatePatternBrush(s->bg);

    // dataset, exactly as the CLI discovers it
    {
        const std::string dir = find_dataset_dir();
        if (!dir.empty()) {
            s->store = load_hijacklibs(dir);
            if (s->store.ok) s->ds = &s->store;
        }
    }

    HMENU menu = CreateMenu();
    HMENU file_m = CreatePopupMenu();
    AppendMenuW(file_m, MF_STRING, IDM_OPEN, L"&Open file...\tCtrl+O");
    AppendMenuW(file_m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(file_m, MF_STRING, IDM_EXIT, L"E&xit");
    AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(file_m), L"&File");
    HMENU help_m = CreatePopupMenu();
    AppendMenuW(help_m, MF_STRING, IDM_ABOUT, L"&About");
    AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(help_m), L"&Help");

    RECT scr;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &scr, 0);
    const int win_w = 1120, win_h = 760;
    const int win_x = scr.left + ((scr.right - scr.left) - win_w) / 2;
    const int win_y = scr.top + ((scr.bottom - scr.top) - win_h) / 2;

    s->hwnd = CreateWindowExW(
        0, kClass, L"deepwater \u2014 sideloading research platform",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, win_x, win_y, win_w, win_h,
        nullptr, menu, inst, s.get());
    if (s->hwnd == nullptr) {
        if (SUCCEEDED(co)) CoUninitialize();
        return 1;
    }

    const HFONT ui_font =
        reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
    s->mono = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                          DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                          CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY,
                          FIXED_PITCH | FF_MODERN, L"Consolas");

    s->tabs = mk(s->hwnd, 0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE |
                       WS_CLIPSIBLINGS, 0, 0, 100, 100, IDC_TABS, inst,
                 ui_font);
    SetWindowSubclass(s->tabs, tab_sub, 1,
                      reinterpret_cast<DWORD_PTR>(s.get()));

    // status bar (the only control whose z-order sits below the tabs)
    s->status = CreateWindowExW(0, STATUSCLASSNAMEW, L"",
                                WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0,
                                0, 0, s->hwnd,
                                reinterpret_cast<HMENU>(
                                    static_cast<INT_PTR>(IDC_STATUS)),
                                inst, nullptr);

    // Note static controls (one per tab, text changed in show_tab).
    // Order matches the tab order: Guide, Convert, Triage, Scan, Pair, Validate.
    s->note_guide = CreateWindowW(L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE, kM, 40, 300, 80,
        s->hwnd, reinterpret_cast<HMENU>(IDC_NOTE_GUIDE), inst, nullptr);
    s->note_conv = CreateWindowW(L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE, kM, 40, 300, 80,
        s->hwnd, reinterpret_cast<HMENU>(IDC_NOTE_CONV), inst, nullptr);
    s->note_tri = CreateWindowW(L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE, kM, 40, 300, 80,
        s->hwnd, reinterpret_cast<HMENU>(IDC_NOTE_TRI), inst, nullptr);
    s->note_scan = CreateWindowW(L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE, kM, 40, 300, 80,
        s->hwnd, reinterpret_cast<HMENU>(IDC_NOTE_SCAN), inst, nullptr);
    s->note_pair = CreateWindowW(L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE, kM, 40, 300, 80,
        s->hwnd, reinterpret_cast<HMENU>(IDC_NOTE_PAIR), inst, nullptr);
    s->note_val = CreateWindowW(L"STATIC", L"",
        WS_CHILD | WS_VISIBLE | SS_CENTERIMAGE, kM, 40, 300, 80,
        s->hwnd, reinterpret_cast<HMENU>(IDC_NOTE_VAL), inst, nullptr);

    const DWORD edit_s = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER |
                         ES_AUTOHSCROLL;
    const DWORD mono_s = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL |
                         ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY;
    const DWORD btn_s = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON;
    const DWORD list_s = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER |
                         LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS;

    // guide (wizard, first tab): payload row / target row / test row
    s->g_path = mk(s->hwnd, 0, L"EDIT", L"", edit_s, 0, 0, 100, kRowH,
                   IDC_GUIDE_PATH, inst, ui_font);
    s->g_browse = mk(s->hwnd, 0, L"BUTTON", L"Browse...", btn_s, 0, 0, kBw,
                     kRowH, IDC_GUIDE_BROWSE, inst, ui_font);
    s->g_kind_pe = mk(s->hwnd, 0, L"BUTTON", L"PE file",
                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON |
                          WS_GROUP,
                      0, 0, 92, 18, IDC_GUIDE_KIND_PE, inst, ui_font);
    s->g_kind_sc = mk(s->hwnd, 0, L"BUTTON", L"Shellcode",
                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON,
                      0, 0, 118, 18, IDC_GUIDE_KIND_SC, inst, ui_font);
    SendMessageW(s->g_kind_pe, BM_SETCHECK, BST_CHECKED, 0);
    s->g_analyze = mk(s->hwnd, 0, L"BUTTON", L"1. Analyze payload", btn_s, 0,
                      0, 150, kRowH, IDC_GUIDE_ANALYZE, inst, ui_font);
    s->g_tgt = mk(s->hwnd, 0, L"EDIT", L"", edit_s, 0, 0, 100, kRowH,
                  IDC_GUIDE_TGT, inst, ui_font);
    s->g_tgtb = mk(s->hwnd, 0, L"BUTTON", L"Browse...", btn_s, 0, 0, kBw,
                   kRowH, IDC_GUIDE_TGTB, inst, ui_font);
    s->g_sugg = mk(s->hwnd, 0, L"BUTTON", L"Suggest DLLs...", btn_s, 0, 0,
                   118, kRowH, IDC_GUIDE_SUGG, inst, ui_font);
    s->g_build = mk(s->hwnd, 0, L"BUTTON", L"2. Craft && build proxy", btn_s,
                    0, 0, 170, kRowH, IDC_GUIDE_BUILD, inst, ui_font);
    s->g_host = mk(s->hwnd, 0, L"EDIT", L"", edit_s, 0, 0, 100, kRowH,
                   IDC_GUIDE_HOST, inst, ui_font);
    s->g_hostb = mk(s->hwnd, 0, L"BUTTON", L"Browse...", btn_s, 0, 0, kBw,
                    kRowH, IDC_GUIDE_HOSTB, inst, ui_font);
    s->g_find = mk(s->hwnd, 0, L"BUTTON", L"3. Find apps that load it", btn_s,
                   0, 0, 168, kRowH, IDC_GUIDE_FIND, inst, ui_font);
    s->g_test = mk(s->hwnd, 0, L"BUTTON", L"4. Test end to end", btn_s, 0, 0,
                   140, kRowH, IDC_GUIDE_TEST, inst, ui_font);
    s->g_list = mk(s->hwnd, 0, WC_LISTVIEWW, L"", list_s, 0, 0, 100, 100,
                   IDC_GUIDE_LIST, inst, ui_font);
    SendMessageW(s->g_list, LVM_SETEXTENDEDLISTVIEWSTYLE, 0,
                 LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
    set_guide_list_mode(s.get(), 0);
    s->g_out = mk(s->hwnd, 0, L"EDIT", L"", mono_s, 0, 0, 100, 100,
                  IDC_GUIDE_OUT, inst, s->mono);

    // triage
    s->tri_path = mk(s->hwnd, 0, L"EDIT", L"", edit_s, 0, 0, 100, kRowH,
                     IDC_TRI_PATH, inst, ui_font);
    s->tri_browse = mk(s->hwnd, 0, L"BUTTON", L"Browse...", btn_s, 0, 0,
                       kBw, kRowH, IDC_TRI_BROWSE, inst, ui_font);
    s->tri_run = mk(s->hwnd, 0, L"BUTTON", L"Assess", btn_s, 0, 0, kRw,
                    kRowH, IDC_TRI_RUN, inst, ui_font);
    s->tri_out = mk(s->hwnd, 0, L"EDIT", L"", mono_s, 0, 0, 100, 100,
                    IDC_TRI_OUT, inst, s->mono);

    // scan
    s->scan_dir = mk(s->hwnd, 0, L"EDIT", L"", edit_s, 0, 0, 100, kRowH,
                     IDC_SCAN_DIR, inst, ui_font);
    s->scan_browse = mk(s->hwnd, 0, L"BUTTON", L"Browse...", btn_s, 0, 0,
                        kBw, kRowH, IDC_SCAN_BROWSE, inst, ui_font);
    s->scan_run = mk(s->hwnd, 0, L"BUTTON", L"Scan", btn_s, 0, 0, kRw, kRowH,
                     IDC_SCAN_RUN, inst, ui_font);
    s->scan_list = mk(s->hwnd, 0, WC_LISTVIEWW, L"", list_s, 0, 0, 100, 100,
                      IDC_SCAN_LIST, inst, ui_font);
    SendMessageW(s->scan_list, LVM_SETEXTENDEDLISTVIEWSTYLE, 0,
                 LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
    add_col(s->scan_list, 0, L"File", 210);
    add_col(s->scan_list, 1, L"Score", 70);
    add_col(s->scan_list, 2, L"Tier", 90);
    add_col(s->scan_list, 3, L"Role", 70);
    add_col(s->scan_list, 4, L"Trust", 70);
    add_col(s->scan_list, 5, L"Path", 300);

    // pair
    s->pair_path = mk(s->hwnd, 0, L"EDIT", L"", edit_s, 0, 0, 100, kRowH,
                      IDC_PAIR_PATH, inst, ui_font);
    s->pair_browse = mk(s->hwnd, 0, L"BUTTON", L"Browse...", btn_s, 0, 0,
                        kBw, kRowH, IDC_PAIR_BROWSE, inst, ui_font);
    s->pair_run = mk(s->hwnd, 0, L"BUTTON", L"Analyze", btn_s, 0, 0, kRw,
                     kRowH, IDC_PAIR_RUN, inst, ui_font);
    s->pair_list = mk(s->hwnd, 0, WC_LISTVIEWW, L"", list_s, 0, 0, 100, 100,
                      IDC_PAIR_LIST, inst, ui_font);
    SendMessageW(s->pair_list, LVM_SETEXTENDEDLISTVIEWSTYLE, 0,
                 LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
    add_col(s->pair_list, 0, L"Counterpart", 240);
    add_col(s->pair_list, 1, L"Score", 70);
    add_col(s->pair_list, 2, L"Flags", 180);
    add_col(s->pair_list, 3, L"Evidence", 300);

    // validate
    s->val_host = mk(s->hwnd, 0, L"EDIT", L"", edit_s, 0, 0, 100, kRowH,
                     IDC_VAL_HOST, inst, ui_font);
    s->val_hostb = mk(s->hwnd, 0, L"BUTTON", L"Browse...", btn_s, 0, 0, kBw,
                      kRowH, IDC_VAL_HOSTB, inst, ui_font);
    s->val_dll = mk(s->hwnd, 0, L"EDIT", L"", edit_s, 0, 0, 100, kRowH,
                    IDC_VAL_DLL, inst, ui_font);
    s->val_dllb = mk(s->hwnd, 0, L"BUTTON", L"Browse...", btn_s, 0, 0, kBw,
                     kRowH, IDC_VAL_DLLB, inst, ui_font);
    s->val_keep = mk(s->hwnd, 0, L"BUTTON", L"expect MessageBox proof",
                     WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 0,
                     0, kKeepW, 18, IDC_VAL_KEEP, inst, ui_font);
    SendMessageW(s->val_keep, BM_SETCHECK, BST_CHECKED, 0);
    s->val_run = mk(s->hwnd, 0, L"BUTTON", L"Validate", btn_s, 0, 0, kRw,
                    kRowH, IDC_VAL_RUN, inst, ui_font);
    s->val_out = mk(s->hwnd, 0, L"EDIT", L"", mono_s, 0, 0, 100, 100,
                    IDC_VAL_OUT, inst, s->mono);

    // Convert tab controls
    s->conv_path = mk(s->hwnd, 0, L"EDIT", L"", edit_s, 0, 0, 100, kRowH,
                      IDC_CONVERT_PATH, inst, ui_font);
    s->conv_browse = mk(s->hwnd, 0, L"BUTTON", L"Browse...", btn_s, 0, 0,
                        kBw, kRowH, IDC_CONVERT_BROWSE, inst, ui_font);
    s->conv_run = mk(s->hwnd, 0, L"BUTTON", L"Convert", btn_s, 0, 0, kRw, kRowH,
                     IDC_CONVERT_RUN, inst, ui_font);
    s->conv_out = mk(s->hwnd, 0, L"EDIT", L"", mono_s, 0, 0, 100, 150,
                     IDC_CONVERT_OUT, inst, s->mono);

    // Tab order: the Guide wizard first (it is the entry point), then the
    // advanced per-step tabs.
    const wchar_t* tab_names[] = {L"Guide", L"Convert", L"Triage", L"Scan",
                                  L"Pair", L"Validate"};
    for (int i = 0; i < 6; ++i) {
        TCITEMW ti{};
        ti.mask = TCIF_TEXT;
        ti.pszText = const_cast<wchar_t*>(tab_names[i]);
        SendMessageW(s->tabs, TCM_INSERTITEMW, static_cast<WPARAM>(i),
                     reinterpret_cast<LPARAM>(&ti));
    }

    // The Guide wizard opens first; its standing instructions live in the
    // output pane so the user never has to hunt for them.
    set_multiline(s->g_out, gui_fmt::guide_intro());
    show_tab(s.get(), 0);
    layout(s.get());

    ShowWindow(s->hwnd, SW_MAXIMIZE);
    UpdateWindow(s->hwnd);

    if (!initial.empty()) {
        // A file passed on the command line is a triage subject; jump to the
        // Triage tab (idx 1) and run it.
        SetWindowTextW(s->tri_path, widen(initial).c_str());
        show_tab(s.get(), 1);
        start_triage(s.get());
    }

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    s->self.reset();
    if (SUCCEEDED(co)) CoUninitialize();
    return static_cast<int>(msg.wParam);
}

} // namespace deepwater
