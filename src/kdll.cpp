// language: C++, file: src/kdll.cpp, target: Windows 11, MSVC (C++17)
// KnownDLLs reader: registry primary, small bundled list as last resort.
#include "kdll.hpp"

#include <windows.h>

#include <algorithm>
#include <cwctype>

namespace deepwater {
namespace {

std::string narrow(const wchar_t* w, size_t n) {
    if (n == 0) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, w, static_cast<int>(n), nullptr, 0,
                                         nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, static_cast<int>(n), out.data(), need, nullptr, nullptr);
    return out;
}

std::string narrow(const std::wstring& w) { return narrow(w.c_str(), w.size()); }

// Bundled snapshot used ONLY when the registry key cannot be read.
// Approximate by nature (OS builds differ); the note in KnownDllSet says so.
// Deliberately excludes sideloading targets such as version.dll — this list is
// "what the loader usually short-circuits", not a target list.
const char* kBundledFallback[] = {
    "kernel32.dll", "advapi32.dll", "clbcatq.dll", "combase.dll", "comdlg32.dll",
    "coml2.dll", "gdi32.dll", "gdiplus.dll", "imagehlp.dll", "imm32.dll",
    "msctf.dll", "msvcrt.dll", "normaliz.dll", "nsi.dll", "ole32.dll",
    "oleaut32.dll", "psapi.dll", "rpcrt4.dll", "sechost.dll", "setupapi.dll",
    "shcore.dll", "shell32.dll", "shlwapi.dll", "user32.dll", "wldap32.dll",
    "ws2_32.dll",
};

void read_key(const wchar_t* subkey, KnownDllSet& out, bool& present) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        present = false;
        return;
    }
    present = true;

    DWORD index = 0;
    wchar_t value_name[256];
    for (;;) {
        DWORD name_len = 256;
        const LSTATUS vn = RegEnumValueW(key, index, value_name, &name_len, nullptr, nullptr,
                                         nullptr, nullptr);
        if (vn == ERROR_NO_MORE_ITEMS) break;
        if (vn == ERROR_SUCCESS) {
            wchar_t data[512];
            DWORD data_len = sizeof(data) / sizeof(data[0]);
            DWORD type = 0;
            if (RegQueryValueExW(key, value_name, nullptr, &type,
                                 reinterpret_cast<LPBYTE>(data), &data_len) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
                const size_t chars = data_len / sizeof(wchar_t);
                size_t end = 0;
                while (end < chars && data[end] != L'\0') ++end;
                std::string s = narrow(data, end);
                // Skip path-valued entries (e.g. KnownDLLPath) and empties.
                if (!s.empty() && s.find('\\') == std::string::npos) {
                    out.names.push_back(s);
                }
            }
        }
        ++index;
        if (index > 4096) break; // sanity: no registry key holds more
    }
    RegCloseKey(key);
}

std::string base_name(const std::string& s) {
    const size_t slash = s.find_last_of("\\/");
    return slash == std::string::npos ? s : s.substr(slash + 1);
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

} // namespace

KnownDllSet load_known_dlls() {
    KnownDllSet out;

    bool main_present = false;
    read_key(L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs", out, main_present);

    bool wow_present = false;
    KnownDllSet wow;
    read_key(L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs32", wow, wow_present);
    out.names.insert(out.names.end(), wow.names.begin(), wow.names.end());
    out.registry32_present = wow_present;

    if (!main_present) {
        // Registry unreadable -> bundled snapshot, clearly flagged as approximate.
        for (const char* n : kBundledFallback) out.names.push_back(n);
        out.notes.push_back("registry unreadable: using bundled approximate snapshot");
        std::sort(out.names.begin(), out.names.end());
        out.names.erase(std::unique(out.names.begin(), out.names.end()), out.names.end());
        out.from_registry = false;
        out.ok = true;
        return out;
    }

    std::sort(out.names.begin(), out.names.end());
    out.names.erase(std::unique(out.names.begin(), out.names.end()), out.names.end());
    out.from_registry = true;
    out.ok = true;

    if (out.names.empty()) out.notes.push_back("KnownDLLs key present but held no string values");
    if (!wow_present) out.notes.push_back("no KnownDLLs32 key (native 64-bit process)");
    return out;
}

bool is_known_dll(const KnownDllSet& set, const std::string& name) {
    if (!set.ok || name.empty()) return false;
    const std::string needle = lower(base_name(name));
    if (needle.empty()) return false;
    for (const auto& candidate : set.names) {
        if (lower(base_name(candidate)) == needle) return true;
    }
    return false;
}

} // namespace deepwater
