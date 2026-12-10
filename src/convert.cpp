// language: C++, file: src/convert.cpp, target: Windows 11, MSVC (C++17)
// deepwater EXE -> DLL conversion: validations, injected stub + bridge +
// export directory builder, CFG neutralization, PE checksum. Every edit is
// bounds-checked against the parsed image; failures return ConvertResult
// with ok=false and a message, never a crash.
#include "convert.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace deepwater {
namespace {

constexpr uint16_t kMachineI386  = 0x014C;
constexpr uint16_t kMachineAmd64 = 0x8664;
// kDllCharGuardCf comes from pe.hpp

constexpr uint32_t kScnCntCode       = 0x00000020;
constexpr uint32_t kScnCntInitData    = 0x00000040;
constexpr uint32_t kScnMemExecute     = 0x20000000;
constexpr uint32_t kScnMemRead        = 0x40000000;
constexpr uint32_t kStubSectionChars  = kScnCntCode | kScnCntInitData |
                                        kScnMemExecute | kScnMemRead;

constexpr size_t kSectionHeaderSize = 40;
constexpr size_t kExportDirSize     = 40;
constexpr uint32_t kMaxSections     = 96;

// GuardFlags field offsets inside IMAGE_LOAD_CONFIG_DIRECTORY (verified in
// protect.cpp against winnt.h and real binaries).
constexpr size_t kGuardFlagsOff64 = 144;
constexpr size_t kGuardFlagsOff32 = 88;

uint32_t align_up(uint64_t v, uint32_t a) {
    if (a == 0) return static_cast<uint32_t>(v);
    return static_cast<uint32_t>(((v + a - 1) / a) * a);
}

void put16(std::vector<uint8_t>& v, size_t off, uint16_t x) {
    v[off]     = static_cast<uint8_t>(x);
    v[off + 1] = static_cast<uint8_t>(x >> 8);
}

void put32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
    v[off]     = static_cast<uint8_t>(x);
    v[off + 1] = static_cast<uint8_t>(x >> 8);
    v[off + 2] = static_cast<uint8_t>(x >> 16);
    v[off + 3] = static_cast<uint8_t>(x >> 24);
}

uint16_t get16(const std::vector<uint8_t>& v, size_t off) {
    return static_cast<uint16_t>(v[off] | (v[off + 1] << 8));
}

uint32_t get32(const std::vector<uint8_t>& v, size_t off) {
    return static_cast<uint32_t>(v[off]) |
           (static_cast<uint32_t>(v[off + 1]) << 8) |
           (static_cast<uint32_t>(v[off + 2]) << 16) |
           (static_cast<uint32_t>(v[off + 3]) << 24);
}

// NT-header byte offsets, recomputed the same way parse_pe does (PeImage
// does not carry them).
struct NtOffsets {
    bool ok = false;
    size_t file_header = 0;   // COFF header (machine, characteristics, ...)
    size_t optional = 0;      // optional header
    size_t section_table = 0; // first section header
    uint16_t nsections = 0;
    uint16_t opt_size = 0;
};

NtOffsets nt_offsets(const std::vector<uint8_t>& b) {
    NtOffsets n;
    if (b.size() < 0x40 + 4) return n;
    const uint32_t lf = get32(b, 0x3C);
    if (static_cast<uint64_t>(lf) + 4 + 20 > b.size()) return n;
    if (get32(b, lf) != 0x00004550) return n;
    n.file_header   = static_cast<size_t>(lf) + 4;
    n.optional      = n.file_header + 20;
    n.nsections     = get16(b, n.file_header + 2);
    n.opt_size      = get16(b, n.file_header + 16);
    n.section_table = n.optional + n.opt_size;
    n.ok = static_cast<uint64_t>(n.section_table) +
               static_cast<uint64_t>(n.nsections) * kSectionHeaderSize <=
           b.size();
    return n;
}

std::string base_name(const std::string& p) {
    const size_t s = p.find_last_of("/\\");
    const std::string leaf = (s == std::string::npos) ? p : p.substr(s + 1);
    return leaf.empty() ? std::string("module.dll") : leaf;
}

std::string lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

} // namespace

bool build_stub_content(bool pe32_plus, uint16_t machine,
                        uint32_t section_rva, uint32_t oep_rva,
                        uint32_t timestamp, const std::string& module_name,
                        std::vector<uint8_t>& out, StubLayout& l,
                        std::string& error) {
    (void)pe32_plus;
    out.clear();
    l = StubLayout{};

    // ---- entry stub: DllMain(hinst, reason, reserved) -> return TRUE ----
    // x64 caller cleans; x86 stdcall callee cleans 12 bytes. The OEP is
    // deliberately NOT called here: it has process-entry semantics (its CRT
    // startup ends in ExitProcess) and calling it under the loader lock
    // would deadlock any LoadLibrary it performs. It is reachable through
    // the export instead.
    std::vector<uint8_t> entry;
    std::vector<uint8_t> bridge;
    if (machine == kMachineAmd64) {
        entry  = {0xB8, 0x01, 0x00, 0x00, 0x00,        // mov eax, 1
                  0xC3};                               // ret
        bridge = {0x48, 0x83, 0xEC, 0x08,              // sub rsp, 8
                  0xE8, 0x00, 0x00, 0x00, 0x00,        // call OEP (rel32)
                  0x48, 0x83, 0xC4, 0x08,              // add rsp, 8
                  0xC3};                               // ret
    } else if (machine == kMachineI386) {
        entry  = {0xB8, 0x01, 0x00, 0x00, 0x00,        // mov eax, 1
                  0xC2, 0x0C, 0x00};                   // ret 12
        bridge = {0xE8, 0x00, 0x00, 0x00, 0x00,        // call OEP (rel32)
                  0xC2, 0x10, 0x00};                   // ret 16 (rundll32 stdcall)
    } else {
        char m[16];
        std::snprintf(m, sizeof m, "0x%04X", machine);
        error = std::string("unsupported machine ") + m +
                ": stubs exist for x86/x64 only";
        return false;
    }

    l.entry_off = 0;
    size_t off = entry.size();
    off = (off + 3) & ~size_t{3};
    l.bridge_off = static_cast<uint32_t>(off);

    // rel32: both addresses are image-relative, so the displacement is a
    // link-time constant — position independent (ASLR-safe) and a direct
    // branch (invisible to CFG, which only guards indirect calls).
    const int64_t rel = static_cast<int64_t>(oep_rva) -
                        static_cast<int64_t>(section_rva + l.bridge_off + 5 +
                                             (machine == kMachineAmd64 ? 4 : 0));
    if (rel < INT32_MIN || rel > INT32_MAX) {
        error = "OEP out of rel32 range of the injected section";
        return false;
    }
    const size_t rel_off = (machine == kMachineAmd64) ? 5 : 1;  // after E8
    put32(bridge, rel_off, static_cast<uint32_t>(static_cast<int32_t>(rel)));
    off += bridge.size();
    off = (off + 7) & ~size_t{7};

    // ---- export directory ----
    l.table_off = static_cast<uint32_t>(off);
    l.eat_off   = l.table_off + static_cast<uint32_t>(kExportDirSize);
    l.names_off = l.eat_off + 4;
    l.ords_off  = l.names_off + 4;
    off = l.ords_off + 2;
    off = (off + 3) & ~size_t{3};
    l.dllname_off = static_cast<uint32_t>(off);
    off += module_name.size() + 1;
    l.expname_off = static_cast<uint32_t>(off);
    off += 4;  // "OEP\0"
    l.size = static_cast<uint32_t>(off);

    out.assign(l.size, uint8_t{0});
    std::copy(entry.begin(), entry.end(), out.begin() + l.entry_off);
    std::copy(bridge.begin(), bridge.end(), out.begin() + l.bridge_off);

    // IMAGE_EXPORT_DIRECTORY
    put32(out, l.table_off + 0, 0);                        // Characteristics
    put32(out, l.table_off + 4, timestamp);                // TimeDateStamp
    put16(out, l.table_off + 8, 0);                        // MajorVersion
    put16(out, l.table_off + 10, 0);                       // MinorVersion
    put32(out, l.table_off + 12, section_rva + l.dllname_off);  // Name
    put32(out, l.table_off + 16, 1);                       // OrdinalBase
    put32(out, l.table_off + 20, 1);                       // NumberOfFunctions
    put32(out, l.table_off + 24, 1);                       // NumberOfNames
    put32(out, l.table_off + 28, section_rva + l.eat_off); // AddressOfFunctions
    put32(out, l.table_off + 32, section_rva + l.names_off);   // AddressOfNames
    put32(out, l.table_off + 36, section_rva + l.ords_off);    // NameOrdinals

    put32(out, l.eat_off, section_rva + l.bridge_off);     // EAT -> bridge
    put32(out, l.names_off, section_rva + l.expname_off);  // name -> "OEP"
    put16(out, l.ords_off, 0);                             // ordinal index 0

    std::memcpy(out.data() + l.dllname_off, module_name.c_str(),
                module_name.size() + 1);
    std::memcpy(out.data() + l.expname_off, "OEP", 4);
    return true;
}

uint32_t pe_checksum(const std::vector<uint8_t>& bytes, size_t checksum_field_off) {
    uint32_t sum = 0;
    const size_t len = bytes.size();
    for (size_t i = 0; i + 1 < len; i += 2) {
        const uint16_t w = (i >= checksum_field_off && i < checksum_field_off + 4)
                               ? 0
                               : static_cast<uint16_t>(bytes[i] | (bytes[i + 1] << 8));
        sum += w;
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    if (len % 2 != 0) {
        const size_t i = len - 1;
        const uint16_t w = (i >= checksum_field_off && i < checksum_field_off + 4)
                               ? 0
                               : static_cast<uint16_t>(bytes[i]);
        sum += w;
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return sum + static_cast<uint32_t>(len);
}

ConvertResult convert_exe_to_dll(PeImage& img, const ConvertOptions& opts) {
    ConvertResult r;

    auto fail = [&r](const std::string& e) {
        r.ok = false;
        r.error = e;
        return r;
    };

    // ---- validations (fail loud, in dependency order) ----
    if (!img.valid) return fail("invalid PE image: " + img.error);
    if (opts.out_path.empty()) return fail("output path is required (-o)");
    if (!opts.in_path.empty() && !opts.out_path.empty() &&
        lower(opts.in_path) == lower(opts.out_path)) {
        return fail("refusing to overwrite the input file: " + opts.in_path);
    }
    if (img.is_dll) {
        return fail("input is already a DLL (IMAGE_FILE_DLL is set); "
                    "EXE->DLL conversion applies to executables only");
    }
    if (img.machine != kMachineAmd64 && img.machine != kMachineI386) {
        char m[16];
        std::snprintf(m, sizeof m, "0x%04X", img.machine);
        return fail(std::string("unsupported machine ") + m +
                    ": injected stubs exist for x86/x64 only");
    }
    if (img.relocs_stripped || img.basereloc_dir.rva == 0 ||
        img.basereloc_dir.size == 0) {
        return fail("relocations are stripped or absent: a DLL loaded away "
                    "from its preferred base needs them (the loader would "
                    "refuse or crash) — refusing to convert");
    }
    if (img.export_dir.rva != 0 || img.export_dir.size != 0) {
        return fail("input already has an export directory; merging a second "
                    "one is not supported");
    }
    if (img.sections.empty()) return fail("image has no sections");
    if (img.sections.size() >= kMaxSections) {
        return fail("section table is full (96); no room for the stub section");
    }
    if (img.section_alignment == 0 || img.file_alignment == 0) {
        return fail("unreasonable section/file alignment in the header");
    }

    const auto& b = img.bytes;
    const NtOffsets nt = nt_offsets(b);
    if (!nt.ok) return fail("cannot locate the NT headers");

    // room in the optional header for data directory 0 (the export dir)
    const size_t dirs_off = nt.optional + (img.pe32_plus ? 112 : 96);
    if (nt.opt_size < (dirs_off - nt.optional) + 8) {
        return fail("optional header too small to hold an export data directory");
    }

    // ---- header slack: room for one more section header ----
    uint32_t min_raw = 0xFFFFFFFFu;
    for (const auto& s : img.sections) {
        if (s.raw_size != 0 && s.raw_offset != 0) {
            min_raw = std::min(min_raw, s.raw_offset);
        }
    }
    const uint64_t need = static_cast<uint64_t>(nt.section_table) +
                          (static_cast<uint64_t>(nt.nsections) + 1) *
                              kSectionHeaderSize;
    const uint64_t room = std::min<uint64_t>(img.size_of_headers, min_raw);
    if (need > room) {
        return fail("no header slack for an extra section header "
                    "(need " + std::to_string(need) + " bytes, room " +
                    std::to_string(room) + ")");
    }

    // ---- placement: new section after everything that exists ----
    uint64_t last_v_end = 0, last_raw_end = 0;
    for (const auto& s : img.sections) {
        last_v_end = std::max<uint64_t>(
            last_v_end, static_cast<uint64_t>(s.virtual_address) +
                            std::max(s.virtual_size, s.raw_size));
        last_raw_end = std::max<uint64_t>(
            last_raw_end, static_cast<uint64_t>(s.raw_offset) + s.raw_size);
    }
    const uint32_t sa = img.section_alignment;
    const uint32_t fa = img.file_alignment;
    const uint32_t new_rva = align_up(
        std::max<uint64_t>(last_v_end, img.size_of_image), sa);
    const uint32_t new_raw = align_up(
        std::max<uint64_t>(last_raw_end, b.size()), fa);

    // ---- build the section content (needs its own RVA up front) ----
    std::vector<uint8_t> content;
    StubLayout sl;
    std::string err;
    if (!build_stub_content(img.pe32_plus, img.machine, new_rva, img.entry_rva,
                            img.timestamp, base_name(opts.out_path), content,
                            sl, err)) {
        return fail(err);
    }
    const uint32_t raw_size = align_up(content.size(), fa);
    const uint32_t new_image_size =
        align_up(static_cast<uint64_t>(new_rva) + content.size(), sa);

    // ---- grow the file, then patch (checksum last: it covers the rest) ----
    std::vector<uint8_t>& out = img.bytes;
    out.resize(static_cast<size_t>(new_raw) + raw_size, uint8_t{0});
    std::copy(content.begin(), content.end(), out.begin() + new_raw);

    // file header: keep EXECUTABLE_IMAGE, add DLL, account for .dwstub
    const uint16_t chars = get16(out, nt.file_header + 18);
    put16(out, nt.file_header + 18,
          static_cast<uint16_t>(chars | kImageFileDll));
    put16(out, nt.file_header + 2,
          static_cast<uint16_t>(nt.nsections + 1));

    const size_t oh = nt.optional;
    put32(out, oh + 16, new_rva);                 // AddressOfEntryPoint
    put32(out, oh + 4, get32(out, oh + 4) + raw_size);      // SizeOfCode
    put32(out, oh + 8, get32(out, oh + 8) + raw_size);      // SizeOfInitializedData
    put32(out, oh + 56, new_image_size);          // SizeOfImage

    // data directory 0: the export directory lives in the new section
    put32(out, dirs_off + 0, new_rva + sl.table_off);
    put32(out, dirs_off + 4, sl.size - sl.table_off);

    // section header for .dwstub
    const size_t sh = nt.section_table +
                      static_cast<size_t>(nt.nsections) * kSectionHeaderSize;
    std::fill(out.begin() + static_cast<std::ptrdiff_t>(sh),
              out.begin() + static_cast<std::ptrdiff_t>(sh + kSectionHeaderSize),
              uint8_t{0});
    static const char kName[8] = {'.', 'd', 'w', 's', 't', 'u', 'b', 0};
    std::memcpy(out.data() + sh, kName, 8);
    put32(out, sh + 8,  static_cast<uint32_t>(content.size()));  // VirtualSize
    put32(out, sh + 12, new_rva);                               // VirtualAddress
    put32(out, sh + 16, raw_size);                              // SizeOfRawData
    put32(out, sh + 20, new_raw);                               // PointerToRawData
    put32(out, sh + 36, kStubSectionChars);                     // Characteristics

    // CFG: the injected code lies outside the guard bitmap, so any indirect
    // call into it from a CFG-checked caller would fast-fail. Mark the
    // module as not-instrumented (dllchar bit + GuardFlags) — both levers,
    // because the loader may consult either.
    r.cfg_neutralized = false;
    if (!opts.keep_cfg) {
        const uint16_t dc = get16(out, oh + 70);
        put16(out, oh + 70, static_cast<uint16_t>(dc & ~kDllCharGuardCf));
        bool flags_cleared = false;
        if (img.load_config_dir.rva != 0) {
            const auto lc_off = img.rva_to_offset(img.load_config_dir.rva);
            const size_t gfo = img.pe32_plus ? kGuardFlagsOff64 : kGuardFlagsOff32;
            if (lc_off && img.load_config_dir.size >= gfo + 4 &&
                static_cast<uint64_t>(*lc_off) + gfo + 4 <= out.size()) {
                put32(out, *lc_off + gfo, 0);   // GuardFlags = 0
                flags_cleared = true;
            }
        }
        r.cfg_neutralized = true;
        r.notes.push_back(flags_cleared
            ? "CFG neutralized: GuardCF dllchar bit and load-config GuardFlags "
              "cleared (injected code is outside the guard bitmap)"
            : "CFG neutralized: GuardCF dllchar bit cleared (no load-config "
              "GuardFlags field to clear)");
    } else {
        r.notes.push_back(
            "CFG left enabled (--keep-cfg): the injected stub/bridge/export "
            "are outside the guard bitmap — CFG-checked indirect calls to "
            "them will fail fast");
    }

    // TLS: original callbacks still run at load, now with DLL semantics.
    if (img.tls_dir.rva != 0) {
        r.notes.push_back(
            "TLS directory present: the original callbacks run at load time "
            "with DLL semantics (DLL_PROCESS_ATTACH)");
    }

    // checksum covers every patch above (the field itself counts as zero)
    r.old_checksum = img.checksum;
    const size_t csum_off = oh + 64;
    const uint32_t sum = pe_checksum(out, csum_off);
    put32(out, csum_off, sum);
    r.new_checksum = sum;

    // ---- fill the result from the mutated image ----
    r.ok            = true;
    r.oep_rva       = img.entry_rva;
    r.entry_rva     = new_rva + sl.entry_off;
    r.section_rva   = new_rva;
    img.is_dll      = true;
    img.characteristics =
        static_cast<uint16_t>(img.characteristics | kImageFileDll);
    img.entry_rva   = r.entry_rva;
    img.size_of_image = new_image_size;
    img.checksum    = sum;
    img.section_count = static_cast<uint16_t>(nt.nsections + 1);
    Section ns;
    ns.name             = ".dwstub";
    ns.virtual_size     = static_cast<uint32_t>(content.size());
    ns.virtual_address  = new_rva;
    ns.raw_size         = raw_size;
    ns.raw_offset       = new_raw;
    ns.characteristics  = kStubSectionChars;
    img.sections.push_back(std::move(ns));
    img.export_dir.rva  = new_rva + sl.table_off;
    img.export_dir.size = sl.size - sl.table_off;
    return r;
}

} // namespace deepwater
