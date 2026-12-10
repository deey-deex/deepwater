// language: C++, file: src/pe.cpp, target: Windows 11, MSVC (C++17)
// deepwater PE reader: headers, sections, imports (incl. delay), exports.
// Every read bounds-checked; malformed input yields valid=false + error, never a crash.
#include "pe.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>

namespace deepwater {
namespace {

constexpr size_t kFileHeaderSize       = 20;
constexpr size_t kSectionHeaderSize    = 40;
constexpr size_t kImportDescriptorSize = 20;
constexpr size_t kDelayDescriptorSize  = 32;
constexpr size_t kExportDirSize        = 40;
constexpr uint16_t kMaxSections        = 96;
constexpr size_t kMaxDescriptors       = 4096;
constexpr size_t kMaxThunks            = 0x10000;
constexpr size_t kMaxExports           = 0x10000;
constexpr uint32_t kMaxRva             = 0x10000000; // 256 MB — anything past this is garbage

template <typename T>
bool read_at(const std::vector<uint8_t>& b, size_t off, T& out) {
    if (off > b.size() || b.size() - off < sizeof(T)) return false;
    std::memcpy(&out, b.data() + off, sizeof(T));
    return true;
}

std::string read_str(const std::vector<uint8_t>& b, size_t off, size_t max_len) {
    std::string s;
    if (off >= b.size()) return s;
    const size_t end = std::min(b.size(), off + max_len);
    for (size_t i = off; i < end; ++i) {
        const uint8_t c = b[i];
        if (c == 0) break;
        s.push_back((c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '.');
    }
    return s;
}

// Walk a thunk list (INT for imports / delay-INT for delay imports) and record
// each resolved name or ordinal, tagging every entry with its IAT slot RVA.
void parse_thunk_list(const PeImage& img, uint32_t table_rva, uint32_t iat_base_rva,
                      std::vector<ImportFunction>& out) {
    const size_t entry = img.pe32_plus ? 8 : 4;
    const uint64_t ord_flag = img.pe32_plus ? 0x8000000000000000ULL : 0x80000000ULL;

    for (size_t i = 0; i < kMaxThunks; ++i) {
        const uint64_t slot_rva = static_cast<uint64_t>(table_rva) + i * entry;
        if (slot_rva > kMaxRva) break;
        const auto off = img.rva_to_offset(static_cast<uint32_t>(slot_rva));
        if (!off) break;

        uint64_t raw = 0;
        if (img.pe32_plus) {
            if (!read_at(img.bytes, *off, raw)) break;
        } else {
            uint32_t v32 = 0;
            if (!read_at(img.bytes, *off, v32)) break;
            raw = v32;
        }
        if (raw == 0) break; // null terminator

        ImportFunction f;
        const uint64_t iat_slot = static_cast<uint64_t>(iat_base_rva) + i * entry;
        f.iat_rva = (iat_slot <= kMaxRva) ? static_cast<uint32_t>(iat_slot) : 0;

        if (raw & ord_flag) {
            f.by_ordinal = true;
            f.ordinal = static_cast<uint16_t>(raw & 0xFFFF);
        } else {
            const uint32_t name_rva = img.pe32_plus
                ? static_cast<uint32_t>(raw & 0xFFFFFFFFULL)
                : static_cast<uint32_t>(raw & 0x7FFFFFFFULL);
            const auto noff = img.rva_to_offset(name_rva);
            if (!noff) {
                f.name = "?";
            } else {
                f.name = read_str(img.bytes, *noff + 2, 512); // skip WORD hint
            }
        }
        out.push_back(std::move(f));
    }
}

void parse_import_descriptors(PeImage& img, uint32_t dir_rva, bool delay) {
    if (dir_rva == 0 || dir_rva > kMaxRva) return;
    const size_t desc_size = delay ? kDelayDescriptorSize : kImportDescriptorSize;

    for (size_t d = 0; d < kMaxDescriptors; ++d) {
        const uint64_t desc_rva64 = static_cast<uint64_t>(dir_rva) + d * desc_size;
        if (desc_rva64 > kMaxRva) break;
        const auto off = img.rva_to_offset(static_cast<uint32_t>(desc_rva64));
        if (!off) break;

        uint32_t f0 = 0, f1 = 0, f2 = 0, f3 = 0, f4 = 0;
        if (!read_at(img.bytes, *off, f0) || !read_at(img.bytes, *off + 4, f1) ||
            !read_at(img.bytes, *off + 8, f2) || !read_at(img.bytes, *off + 12, f3) ||
            !read_at(img.bytes, *off + 16, f4)) break;

        if (delay) {
            // layout: attrs, DllName, ModuleHandle, IAT, INT, BoundIAT, Unload, TimeDateStamp
            if (f0 == 0 && f1 == 0 && f2 == 0 && f3 == 0 && f4 == 0) break; // terminator
            const bool rva_based = (f0 & 1) != 0;
            auto to_rva = [&](uint32_t v) -> uint32_t {
                if (rva_based) return v;
                if (static_cast<uint64_t>(v) < img.image_base) return 0;
                return static_cast<uint32_t>(v - img.image_base);
            };
            const uint32_t name_rva = to_rva(f1);
            const uint32_t iat_rva = to_rva(f3);
            const uint32_t int_rva = to_rva(f4);
            if (name_rva == 0 || (int_rva == 0 && iat_rva == 0)) continue;

            ImportModule m;
            m.delay = true;
            m.dll = img.read_ascii(name_rva);
            if (m.dll.empty()) m.dll = "?";
            parse_thunk_list(img, int_rva ? int_rva : iat_rva, iat_rva, m.functions);
            img.imports.push_back(std::move(m));
        } else {
            // layout: OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk
            if (f3 == 0 && f4 == 0) break; // terminator: Name == 0 && FirstThunk == 0
            const uint32_t name_rva = f3;
            const uint32_t iat_rva = f4;
            const uint32_t int_rva = f0 ? f0 : f4; // INT falls back to IAT when OFT absent
            if (iat_rva == 0) break;

            ImportModule m;
            m.dll = img.read_ascii(name_rva);
            if (m.dll.empty()) m.dll = "?";
            parse_thunk_list(img, int_rva, iat_rva, m.functions);
            img.imports.push_back(std::move(m));
        }
    }
}

void parse_exports(PeImage& img, uint32_t dir_rva, uint32_t dir_size) {
    if (dir_rva == 0 || dir_rva > kMaxRva) return;
    const auto off = img.rva_to_offset(dir_rva);
    if (!off) { img.warnings.push_back("export directory RVA unresolvable"); return; }

    uint32_t name_rva = 0, base = 0, nfuncs = 0, nnames = 0;
    uint32_t addr_funcs = 0, addr_names = 0, addr_ords = 0;
    if (!read_at(img.bytes, *off + 12, name_rva) || !read_at(img.bytes, *off + 16, base) ||
        !read_at(img.bytes, *off + 20, nfuncs) || !read_at(img.bytes, *off + 24, nnames) ||
        !read_at(img.bytes, *off + 28, addr_funcs) || !read_at(img.bytes, *off + 32, addr_names) ||
        !read_at(img.bytes, *off + 36, addr_ords)) {
        img.warnings.push_back("export directory truncated");
        return;
    }
    if (nfuncs > kMaxExports || nnames > nfuncs) {
        img.warnings.push_back("export directory counts out of range");
        return;
    }

    img.export_module = img.read_ascii(name_rva);
    img.export_ordinal_base = base;
    img.export_function_count = nfuncs;
    img.export_name_count = nnames;

    // function RVAs
    std::vector<uint32_t> funcs(nfuncs, 0);
    const auto foff = img.rva_to_offset(addr_funcs);
    if (foff) {
        for (uint32_t i = 0; i < nfuncs; ++i) {
            if (!read_at(img.bytes, *foff + static_cast<size_t>(i) * 4, funcs[i])) {
                funcs[i] = 0;
            }
        }
    }

    std::vector<bool> named(nfuncs, false);

    // named exports
    const auto noff = img.rva_to_offset(addr_names);
    const auto ooff = img.rva_to_offset(addr_ords);
    if (noff && ooff) {
        for (uint32_t i = 0; i < nnames; ++i) {
            uint32_t nrva = 0;
            uint16_t idx = 0;
            if (!read_at(img.bytes, *noff + static_cast<size_t>(i) * 4, nrva)) continue;
            if (!read_at(img.bytes, *ooff + static_cast<size_t>(i) * 2, idx)) continue;
            if (idx >= nfuncs) continue;

            ExportEntry e;
            e.name = img.read_ascii(nrva);
            e.ordinal = static_cast<uint16_t>(base + idx);
            e.rva = funcs[idx];
            if (e.rva >= dir_rva && static_cast<uint64_t>(e.rva) < static_cast<uint64_t>(dir_rva) + dir_size) {
                e.forwarded = true;
                e.forward = img.read_ascii(e.rva);
            }
            img.exports.push_back(std::move(e));
            named[idx] = true;
        }
    }

    // ordinal-only exports
    for (uint32_t i = 0; i < nfuncs; ++i) {
        if (named[i] || funcs[i] == 0) continue;
        ExportEntry e;
        e.ordinal = static_cast<uint16_t>(base + i);
        e.rva = funcs[i];
        if (e.rva >= dir_rva && static_cast<uint64_t>(e.rva) < static_cast<uint64_t>(dir_rva) + dir_size) {
            e.forwarded = true;
            e.forward = img.read_ascii(e.rva);
        }
        img.exports.push_back(std::move(e));
    }

    std::sort(img.exports.begin(), img.exports.end(),
              [](const ExportEntry& x, const ExportEntry& y) { return x.ordinal < y.ordinal; });
}

} // namespace

std::optional<uint32_t> PeImage::rva_to_offset(uint32_t rva) const {
    if (rva < size_of_headers) {
        if (rva < bytes.size()) return rva;
        return std::nullopt;
    }
    for (const auto& s : sections) {
        const uint32_t span = s.virtual_size ? s.virtual_size : s.raw_size;
        if (rva >= s.virtual_address && rva - s.virtual_address < span) {
            const uint32_t delta = rva - s.virtual_address;
            if (delta >= s.raw_size) return std::nullopt; // in virtual image, not in file
            const uint64_t off = static_cast<uint64_t>(s.raw_offset) + delta;
            if (off >= bytes.size()) return std::nullopt;
            return static_cast<uint32_t>(off);
        }
    }
    return std::nullopt;
}

std::string PeImage::read_ascii(uint32_t rva, size_t max_len) const {
    const auto off = rva_to_offset(rva);
    if (!off) return {};
    return read_str(bytes, *off, max_len);
}

PeImage parse_pe(std::vector<uint8_t> bytes) {
    PeImage img;
    img.bytes = std::move(bytes);
    const auto& b = img.bytes;

    // ---- DOS header ----
    uint16_t mz = 0;
    if (!read_at(b, 0, mz) || mz != 0x5A4D) {
        img.error = "missing MZ signature";
        return img;
    }
    uint32_t e_lfanew = 0;
    if (!read_at(b, 0x3C, e_lfanew)) {
        img.error = "truncated DOS header";
        return img;
    }
    if (static_cast<uint64_t>(e_lfanew) + 4 + kFileHeaderSize > b.size()) {
        img.error = "e_lfanew out of range";
        return img;
    }

    // ---- NT headers ----
    uint32_t sig = 0;
    if (!read_at(b, e_lfanew, sig) || sig != 0x00004550) {
        img.error = "missing PE signature";
        return img;
    }

    const size_t fh = static_cast<size_t>(e_lfanew) + 4;
    uint16_t nsections = 0, opt_size = 0;
    read_at(b, fh + 0, img.machine);
    read_at(b, fh + 2, nsections);
    read_at(b, fh + 4, img.timestamp);
    read_at(b, fh + 16, opt_size);
    read_at(b, fh + 18, img.characteristics);

    if (nsections == 0 || nsections > kMaxSections) {
        img.error = "unreasonable section count";
        return img;
    }

    // ---- optional header ----
    const size_t oh = fh + kFileHeaderSize;
    if (static_cast<uint64_t>(oh) + opt_size > b.size()) {
        img.error = "optional header exceeds file";
        return img;
    }
    if (opt_size < 96) {
        img.error = "optional header too small";
        return img;
    }

    uint16_t magic = 0;
    if (!read_at(b, oh, magic)) {
        img.error = "truncated optional header";
        return img;
    }
    if (magic == kImageNtOptionalHdr64Magic) img.pe32_plus = true;
    else if (magic == kImageNtOptionalHdr32Magic) img.pe32_plus = false;
    else {
        img.error = "unknown optional header magic";
        return img;
    }

    // field offsets differ only at ImageBase and the trailing sizes
    // PE32: NumberOfRvaAndSizes@92, DataDirectory@96. PE32+: @108, @112.
    const size_t base_field = img.pe32_plus ? 24 : 28;
    const size_t num_rva_off = img.pe32_plus ? 108 : 92;
    const size_t dirs_off = img.pe32_plus ? 112 : 96;

    if (img.pe32_plus) {
        uint64_t ib = 0;
        read_at(b, oh + base_field, ib);
        img.image_base = ib;
    } else {
        uint32_t ib = 0;
        read_at(b, oh + base_field, ib);
        img.image_base = ib;
    }
    read_at(b, oh + 16, img.entry_rva);
    read_at(b, oh + 32, img.section_alignment);
    read_at(b, oh + 36, img.file_alignment);
    read_at(b, oh + 56, img.size_of_image);
    read_at(b, oh + 60, img.size_of_headers);
    read_at(b, oh + 64, img.checksum);
    read_at(b, oh + 68, img.subsystem);
    read_at(b, oh + 70, img.dll_characteristics);

    img.is_dll = img.has_characteristic(kImageFileDll);
    img.relocs_stripped = img.has_characteristic(kImageFileRelocsStripped);

    // data directories
    uint32_t num_rva = 0;
    read_at(b, oh + num_rva_off, num_rva);
    size_t dirs_available = 0;
    if (dirs_off <= opt_size) {
        dirs_available = (opt_size - dirs_off) / 8;
    }
    dirs_available = std::min<size_t>(std::min<size_t>(dirs_available, num_rva), 16);

    struct { PeImage::Dir PeImage::*field; size_t index; } map[] = {
        { &PeImage::export_dir, 0 },
        { &PeImage::import_dir, 1 },
        { &PeImage::resource_dir, 2 },
        { &PeImage::exception_dir, 3 },
        { &PeImage::security_dir, 4 },
        { &PeImage::basereloc_dir, 5 },
        { &PeImage::debug_dir, 6 },
        { &PeImage::bound_import_dir, 11 },
        { &PeImage::tls_dir, 9 },
        { &PeImage::load_config_dir, 10 },
        { &PeImage::iat_dir, 12 },
        { &PeImage::delay_import_dir, 13 },
    };

    img.dirs.assign(dirs_available, PeImage::Dir{});
    for (size_t i = 0; i < dirs_available; ++i) {
        PeImage::Dir dir;
        read_at(b, oh + dirs_off + i * 8, dir.rva);
        read_at(b, oh + dirs_off + i * 8 + 4, dir.size);
        img.dirs[i] = dir;
        for (const auto& m : map) {
            if (m.index == i) {
                img.*(m.field) = dir;
                break;
            }
        }
    }

    // ---- section table ----
    const size_t sec_table = oh + opt_size;
    if (static_cast<uint64_t>(sec_table) + static_cast<uint64_t>(nsections) * kSectionHeaderSize > b.size()) {
        img.error = "section table exceeds file";
        return img;
    }
    for (uint16_t i = 0; i < nsections; ++i) {
        const size_t sh = sec_table + static_cast<size_t>(i) * kSectionHeaderSize;
        Section s;
        char raw_name[8] = {};
        for (int j = 0; j < 8; ++j) {
            uint8_t c = 0;
            read_at(b, sh + static_cast<size_t>(j), c);
            raw_name[j] = (c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : 0;
        }
        s.name.assign(raw_name, strnlen(raw_name, 8));
        read_at(b, sh + 8, s.virtual_size);
        read_at(b, sh + 12, s.virtual_address);
        read_at(b, sh + 16, s.raw_size);
        read_at(b, sh + 20, s.raw_offset);
        read_at(b, sh + 36, s.characteristics);
        img.sections.push_back(std::move(s));
    }

    // ---- tables ----
    parse_import_descriptors(img, img.import_dir.rva, false);
    parse_import_descriptors(img, img.delay_import_dir.rva, true);
    parse_exports(img, img.export_dir.rva, img.export_dir.size);

    if (img.bound_import_dir.rva) img.warnings.push_back("bound imports present");
    if (img.tls_dir.rva) img.warnings.push_back("TLS directory present (conversion-relevant)");

    img.valid = true;
    return img;
}

PeImage parse_pe_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        PeImage img;
        img.error = "cannot open file";
        return img;
    }
    const auto sz = f.tellg();
    if (sz <= 0 || sz > (static_cast<std::streamoff>(1) << 30)) {
        PeImage img;
        img.error = "unreasonable file size";
        return img;
    }
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> bytes(static_cast<size_t>(sz));
    if (!f.read(reinterpret_cast<char*>(bytes.data()), sz)) {
        PeImage img;
        img.error = "read failed";
        return img;
    }
    return parse_pe(std::move(bytes));
}

// ---- field formatting (declared in pe.hpp; shared by CLI + reports) ----

std::string hex32(uint32_t v) {
    char b[16];
    std::snprintf(b, sizeof(b), "0x%08X", v);
    return b;
}

std::string hex64(uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof(b), "0x%llX", static_cast<unsigned long long>(v));
    return b;
}

std::string iso_utc(uint32_t ts) {
    if (ts == 0) return "0";
    const time_t t = static_cast<time_t>(ts);
    tm lt{};
    if (gmtime_s(&lt, &t) != 0) return "?";
    char b[32];
    if (strftime(b, sizeof(b), "%Y-%m-%d %H:%M:%SZ", &lt) == 0) return "?";
    return b;
}

const char* machine_str(uint16_t m) {
    switch (m) {
        case 0x014C: return "x86";
        case 0x8664: return "x64";
        case 0xAA64: return "arm64";
        case 0x01C4: return "arm";
        default:     return "unknown";
    }
}

const char* subsystem_str(uint16_t s) {
    switch (s) {
        case 1:  return "native";
        case kImageSubsystemWindowsGui: return "GUI";
        case kImageSubsystemWindowsCui: return "CUI";
        case 5:  return "OS/2";
        case 7:  return "POSIX";
        case 9:  return "EFI application";
        case 10: return "EFI boot driver";
        case 14: return "EFI ROM";
        case 16: return "Xbox";
        default: return "other";
    }
}

} // namespace deepwater
