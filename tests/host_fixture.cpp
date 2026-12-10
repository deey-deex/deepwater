// language: C++, file: tests/host_fixture.cpp, target: Windows 11, MSVC (C++17)
//
// Controlled sideloading host. It performs the exact loader probes a real
// application makes for optional components, so the dynamic-triage pipeline
// can be demonstrated against a capture whose outcome we already know:
//
//   version.dll                -> present in System32      -> Resolvable
//   deepwater_missing_probe.dll -> never exists anywhere    -> Phantom
//   KERNEL32.dll                -> in KnownDLLs             -> short-circuited
//   dbghelp.dll                 -> optional, usually there  -> Resolvable
//
// The executable deliberately lives next to the deepwater tools, so its
// application directory is one we can prove is (or is not) writable.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdio>

int main() {
    const wchar_t* probes[] = {
        L"version.dll",
        L"deepwater_missing_probe.dll",
        L"KERNEL32.dll",
        L"dbghelp.dll",
    };

    for (const wchar_t* p : probes) {
        HMODULE mod = LoadLibraryW(p);
        std::printf("%-32ls -> %s\n", p, mod ? "LOADED" : "FAILED");
        if (mod) FreeLibrary(mod);
    }

    // Resolve one export by name: the GetProcAddress half of the surface.
    HMODULE v = LoadLibraryW(L"version.dll");
    if (v) {
        const auto fn = reinterpret_cast<FARPROC>(GetProcAddress(v, "GetFileVersionInfoW"));
        std::printf("GetProcAddress(GetFileVersionInfoW) -> %s\n", fn ? "ok" : "null");
        FreeLibrary(v);
    }
    return 0;
}
