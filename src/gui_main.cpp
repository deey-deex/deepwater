// language: C++, file: src/gui_main.cpp, target: Windows 11, MSVC (C++17)
// deepwater_gui entry point (Phase 9): WINDOWS-subsystem wrapper around
// run_gui(). argv[1], when present, preloads the Triage tab with it.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>

#include "gui.hpp"

#include <string>

namespace {

std::string narrow_acp(const wchar_t* w) {
    if (w == nullptr || *w == L'\0') return {};
    const int n =
        WideCharToMultiByte(CP_ACP, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string r(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, 0, w, -1, r.data(), n, nullptr, nullptr);
    r.resize(static_cast<size_t>(n - 1));
    return r;
}

} // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR cmd_line, int) {
    (void)cmd_line; // the real argv comes from CommandLineToArgvW below
    std::string initial;
    int argc = 0;
    if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
        if (argc > 1) initial = narrow_acp(argv[1]);
        LocalFree(argv);
    }
    return deepwater::run_gui(inst, initial);
}
