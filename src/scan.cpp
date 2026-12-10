// language: C++, file: src/scan.cpp, target: Windows 11, MSVC (C++17)
#include "scan.hpp"
#include "pe.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <utility>

namespace deepwater {
namespace {

constexpr size_t kMaxHitsPerApi = 16;
constexpr size_t kMaxDllStrings = 256;

// Loader APIs worth tracking for sideloading analysis.
const char* kLoaderApis[] = {
    "LoadLibraryA",   "LoadLibraryW",    "LoadLibraryExA",  "LoadLibraryExW",
    "LoadLibraryEx",  "GetProcAddress",  "LdrLoadDll",      "LdrGetProcedureAddress",
    "LoadPackagedLibrary", "GetModuleHandleA", "GetModuleHandleW", "GetModuleHandleExA",
    "GetModuleHandleExW",
};

bool is_loader_import(const std::string& name) {
    for (const char* api : kLoaderApis) {
        if (name == api) return true;
    }
    return false;
}

std::vector<uint8_t> to_wide(const std::string& s) {
    std::vector<uint8_t> w;
    w.reserve(s.size() * 2);
    for (unsigned char c : s) {
        w.push_back(c);
        w.push_back(0);
    }
    return w;
}

void find_pattern(const std::vector<uint8_t>& haystack, const std::vector<uint8_t>& needle,
                  bool wide, const std::string& label, std::vector<StringHit>& out) {
    if (needle.empty() || haystack.size() < needle.size()) return;
    size_t hits = 0;
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        if (haystack[i] != needle[0]) continue;
        bool match = true;
        for (size_t j = 1; j < needle.size(); ++j) {
            if (haystack[i + j] != needle[j]) { match = false; break; }
        }
        if (!match) continue;
        out.push_back(StringHit{label, static_cast<uint64_t>(i), wide});
        if (++hits >= kMaxHitsPerApi) return;
    }
}

bool ends_with_ci(const std::string& s, const char* suffix) {
    const size_t n = std::char_traits<char>::length(suffix);
    if (s.size() < n) return false;
    for (size_t i = 0; i < n; ++i) {
        const char a = static_cast<char>(std::tolower(static_cast<unsigned char>(s[s.size() - n + i])));
        const char b = static_cast<char>(std::tolower(static_cast<unsigned char>(suffix[i])));
        if (a != b) return false;
    }
    return true;
}

bool plausible_dll_name(const std::string& s) {
    if (s.size() < 5 || s.size() > 128) return false;
    if (!ends_with_ci(s, ".dll")) return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c > 0x7E) return false;
        if (c == ' ' || c == '"' || c == '\'') return false;
    }
    // must have something before the extension and at least one dot total
    return s.front() != '.' && s.find('.') != std::string::npos;
}

// Collect printable ASCII runs that look like file names.
void collect_dll_strings(const std::vector<uint8_t>& b, std::vector<StringHit>& out) {
    std::string run;
    size_t run_start = 0;
    auto flush = [&]() {
        if (plausible_dll_name(run)) {
            out.push_back(StringHit{run, static_cast<uint64_t>(run_start), false});
        }
        run.clear();
    };
    for (size_t i = 0; i < b.size(); ++i) {
        const uint8_t c = b[i];
        if (c >= 0x20 && c < 0x7F) {
            if (run.empty()) run_start = i;
            run.push_back(static_cast<char>(c));
            if (run.size() > 128) flush();
        } else {
            flush();
        }
        if (out.size() >= kMaxDllStrings) return;
    }
    flush();
}

// Same, over UTF-16LE runs.
void collect_dll_strings_wide(const std::vector<uint8_t>& b, std::vector<StringHit>& out) {
    std::string run;
    size_t run_start = 0;
    auto flush = [&]() {
        if (plausible_dll_name(run)) {
            out.push_back(StringHit{run, static_cast<uint64_t>(run_start), true});
        }
        run.clear();
    };
    for (size_t i = 0; i + 1 < b.size(); i += 2) {
        const uint8_t lo = b[i], hi = b[i + 1];
        if (hi == 0 && lo >= 0x20 && lo < 0x7F) {
            if (run.empty()) run_start = i;
            run.push_back(static_cast<char>(lo));
            if (run.size() > 128) flush();
        } else {
            flush();
        }
        if (out.size() >= kMaxDllStrings) return;
    }
    flush();
}

} // namespace

namespace {

constexpr uint32_t kScnExecutable = 0x20000000;
constexpr size_t kMaxCallsPerApi = 8;

struct IatTarget {
    uint32_t iat_rva;
    std::string label;
};

// Find code that references the IAT slot of a loader API.
// RIP-relative: FF 15/25 disp32 (call/jmp [rip+d]) and 48/4C 8B modrm disp32.
// x86 fixed-base images: the absolute 4-byte slot address appears literally.
void find_callsites(const PeImage& img, std::vector<CallSite>& out) {
    std::vector<IatTarget> targets;
    for (const auto& m : img.imports) {
        for (const auto& f : m.functions) {
            if (f.by_ordinal || f.iat_rva == 0) continue;
            if (!is_loader_import(f.name)) continue;
            targets.push_back({f.iat_rva, m.dll + "!" + f.name});
        }
    }
    if (targets.empty()) return;

    std::vector<std::pair<std::string, size_t>> per_api; // label -> hits recorded

    auto note = [&](const std::string& label, uint64_t off, const char* kind) {
        for (auto& e : per_api) {
            if (e.first != label) continue;
            if (e.second >= kMaxCallsPerApi) return;
            ++e.second;
            out.push_back(CallSite{label, off, kind});
            return;
        }
        per_api.push_back({label, 1});
        out.push_back(CallSite{label, off, kind});
    };

    auto read_i32 = [](const std::vector<uint8_t>& b, size_t off) -> int32_t {
        if (off > b.size() || b.size() - off < 4) return 0;
        uint32_t v = 0;
        std::memcpy(&v, b.data() + off, 4);
        return static_cast<int32_t>(v);
    };

    for (const auto& s : img.sections) {
        if ((s.characteristics & kScnExecutable) == 0) continue;
        if (s.raw_offset >= img.bytes.size() || s.raw_size == 0) continue;
        const size_t start = s.raw_offset;
        const size_t end = std::min(img.bytes.size(), start + static_cast<size_t>(s.raw_size));
        if (end < start || end < start + 8) continue;

        for (size_t i = start; i + 8 <= end; ++i) {
            const uint32_t rva_i = s.virtual_address + static_cast<uint32_t>(i - start);

            // RIP-relative call/jmp [iat]
            if (img.bytes[i] == 0xFF && (img.bytes[i + 1] == 0x15 || img.bytes[i + 1] == 0x25)) {
                const int64_t tgt = static_cast<int64_t>(rva_i + 6) + read_i32(img.bytes, i + 2);
                const char* kind = (img.bytes[i + 1] == 0x15) ? "call [iat]" : "jmp [iat]";
                for (const auto& t : targets) {
                    if (tgt == static_cast<int64_t>(t.iat_rva)) note(t.label, i, kind);
                }
            }

            // REX.W + 8B with [rip+disp32] modrm (length 7)
            if ((img.bytes[i] == 0x48 || img.bytes[i] == 0x4C) && img.bytes[i + 1] == 0x8B &&
                (img.bytes[i + 2] & 0xC7) == 0x05) {
                const int64_t tgt = static_cast<int64_t>(rva_i + 7) + read_i32(img.bytes, i + 3);
                for (const auto& t : targets) {
                    if (tgt == static_cast<int64_t>(t.iat_rva)) note(t.label, i, "mov r,[iat]");
                }
            }

            // x86: 8B modrm [rip+disp32] (length 6)
            if (img.bytes[i] == 0x8B && (img.bytes[i + 1] & 0xC7) == 0x05) {
                const int64_t tgt = static_cast<int64_t>(rva_i + 6) + read_i32(img.bytes, i + 2);
                for (const auto& t : targets) {
                    if (tgt == static_cast<int64_t>(t.iat_rva)) note(t.label, i, "mov r,[iat]");
                }
            }

            // x86 fixed-base: absolute slot address embedded in code
            if (!img.pe32_plus && i + 4 <= end) {
                for (const auto& t : targets) {
                    const uint32_t slot = static_cast<uint32_t>(img.image_base + t.iat_rva);
                    if (slot == 0) continue;
                    uint32_t v = 0;
                    std::memcpy(&v, img.bytes.data() + i, 4);
                    if (v == slot) note(t.label, i, "abs32");
                }
            }
        }
    }
}

} // namespace

DynamicScan scan_dynamic_loads(const PeImage& img) {
    DynamicScan d;

    // ---- import-table side ----
    for (const auto& m : img.imports) {
        for (const auto& f : m.functions) {
            if (f.by_ordinal) continue;
            if (!is_loader_import(f.name)) continue;
            d.imported.push_back(m.dll + "!" + f.name);
            if (f.name.rfind("LoadLibrary", 0) == 0 || f.name.rfind("LoadPackaged", 0) == 0) {
                d.has_loadlibrary = true;
            }
            if (f.name == "GetProcAddress") d.has_getprocaddress = true;
            if (f.name.rfind("Ldr", 0) == 0) d.has_ldr = true;
        }
    }

    // ---- string side: API names as ASCII and UTF-16LE constants ----
    for (const char* api : kLoaderApis) {
        const std::string name(api);
        find_pattern(img.bytes, std::vector<uint8_t>(name.begin(), name.end()), false, name,
                     d.string_hits);
        find_pattern(img.bytes, to_wide(name), true, name, d.string_hits);
    }

    // ---- candidate DLL names carried by the image ----
    collect_dll_strings(img.bytes, d.dll_strings);
    collect_dll_strings_wide(img.bytes, d.dll_strings);

    // ---- code references to the loader APIs' IAT slots ----
    find_callsites(img, d.callsites);

    std::sort(d.dll_strings.begin(), d.dll_strings.end(),
              [](const StringHit& a, const StringHit& b) { return a.text < b.text; });
    d.dll_strings.erase(std::unique(d.dll_strings.begin(), d.dll_strings.end(),
                                    [](const StringHit& a, const StringHit& b) {
                                        return a.text == b.text;
                                    }),
                        d.dll_strings.end());

    return d;
}

} // namespace deepwater
