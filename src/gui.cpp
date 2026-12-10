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
#include "version.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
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
    IDC_NOTE_TRI = 160, IDC_NOTE_SCAN, IDC_NOTE_PAIR, IDC_NOTE_VAL, IDC_NOTE_CONV,
    IDM_OPEN = 9001, IDM_EXIT, IDM_ABOUT,
};

// worker -> UI thread
constexpr UINT WM_APP_TRIAGE = WM_APP + 1;
constexpr UINT WM_APP_SCAN = WM_APP + 2;
constexpr UINT WM_APP_PAIR = WM_APP + 3;
constexpr UINT WM_APP_VALIDATE = WM_APP + 4;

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

void set_busy(AppState* s, bool busy, const std::string& status) {
    s->busy = busy;
    for (HWND h : {s->tri_run, s->scan_run, s->pair_run, s->val_run, s->conv_run})
        EnableWindow(h, busy ? FALSE : TRUE);
    if (!status.empty()) set_status(s, status);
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
    if (idx < 0 || idx > 4) idx = 0;
    s->tab = idx;
    SendMessageW(s->tabs, TCM_SETCURSEL, static_cast<WPARAM>(idx), 0);

    // Tab order: 0 Convert, 1 Triage, 2 Scan, 3 Pair, 4 Validate.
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
    set_vis(cnv, 4, idx == 0);
    set_vis(tri, 4, idx == 1);
    set_vis(scn, 4, idx == 2);
    set_vis(pr, 4, idx == 3);
    set_vis(val, 7, idx == 4);

    // Set note text for the selected tab (index matches the tab order above)
    const wchar_t* note_texts[] = {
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
    ShowWindow(s->note_conv, SW_HIDE);
    ShowWindow(s->note_tri, SW_HIDE);
    ShowWindow(s->note_scan, SW_HIDE);
    ShowWindow(s->note_pair, SW_HIDE);
    ShowWindow(s->note_val, SW_HIDE);
    // Show the note for the selected tab
    switch (idx) {
    case 0: SetWindowTextW(s->note_conv, note_texts[0]); ShowWindow(s->note_conv, SW_SHOW); break;
    case 1: SetWindowTextW(s->note_tri, note_texts[1]); ShowWindow(s->note_tri, SW_SHOW); break;
    case 2: SetWindowTextW(s->note_scan, note_texts[2]); ShowWindow(s->note_scan, SW_SHOW); break;
    case 3: SetWindowTextW(s->note_pair, note_texts[3]); ShowWindow(s->note_pair, SW_SHOW); break;
    case 4: SetWindowTextW(s->note_val, note_texts[4]); ShowWindow(s->note_val, SW_SHOW); break;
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
                if (ctl == s->tri_out || ctl == s->val_out) {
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
                (hdr->idFrom == IDC_SCAN_LIST || hdr->idFrom == IDC_PAIR_LIST)) {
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
    // Order matches the tab order: Convert, Triage, Scan, Pair, Validate.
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

    // Tab order: Convert is first (it is the entry step of the pipeline).
    const wchar_t* tab_names[] = {L"Convert", L"Triage", L"Scan", L"Pair", L"Validate"};
    for (int i = 0; i < 5; ++i) {
        TCITEMW ti{};
        ti.mask = TCIF_TEXT;
        ti.pszText = const_cast<wchar_t*>(tab_names[i]);
        SendMessageW(s->tabs, TCM_INSERTITEMW, static_cast<WPARAM>(i),
                     reinterpret_cast<LPARAM>(&ti));
    }

    // Show Convert tab controls first; show_tab manages visibility per tab.
    // (the Convert tab is idx 0, shown by default as the first step)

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
