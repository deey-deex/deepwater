// language: C++, file: src/pe.hpp, target: Windows 11, MSVC (C++17)
// deepwater core: freestanding, bounds-checked PE reader. No winnt.h, no deps.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace deepwater {

// ---- COFF / optional-header constants (PE format spec) ----
inline constexpr uint16_t kImageFileRelocsStripped   = 0x0001;
inline constexpr uint16_t kImageFileExecutableImage  = 0x0002;
inline constexpr uint16_t kImageFileDll              = 0x2000;
inline constexpr uint16_t kImageNtOptionalHdr32Magic = 0x10B;
inline constexpr uint16_t kImageNtOptionalHdr64Magic = 0x20B;
inline constexpr uint16_t kImageSubsystemWindowsGui  = 2;
inline constexpr uint16_t kImageSubsystemWindowsCui  = 3;

inline constexpr uint16_t kDllCharHighEntropyVa = 0x0020;
inline constexpr uint16_t kDllCharDynamicBase   = 0x0040;
inline constexpr uint16_t kDllCharNxCompat      = 0x0100;
inline constexpr uint16_t kDllCharNoIsolation   = 0x0400;
inline constexpr uint16_t kDllCharNoSeh         = 0x0800;
inline constexpr uint16_t kDllCharNoBind        = 0x1000;
inline constexpr uint16_t kDllCharGuardCf       = 0x4000;

struct Section {
    std::string name;
    uint32_t virtual_size    = 0;
    uint32_t virtual_address = 0;
    uint32_t raw_size        = 0;
    uint32_t raw_offset      = 0;
    uint32_t characteristics = 0;
};

struct ImportFunction {
    std::string name;     // empty when resolved by ordinal
    uint16_t ordinal = 0; // valid when by_ordinal
    bool by_ordinal  = false;
    uint32_t iat_rva = 0; // IAT slot RVA (delay imports: delay-IAT slot)
};

struct ImportModule {
    std::string dll;
    bool delay = false;
    std::vector<ImportFunction> functions;
};

struct ExportEntry {
    std::string name;     // empty for ordinal-only exports
    uint16_t ordinal = 0;
    uint32_t rva     = 0;
    bool forwarded   = false;
    std::string forward;  // "MODULE.Func" when forwarded
};

struct PeImage {
    std::vector<uint8_t> bytes;

    bool valid = false;
    std::string error;
    std::vector<std::string> warnings;

    // file header
    bool pe32_plus         = false;
    uint16_t machine       = 0;
    uint16_t characteristics = 0;
    uint32_t timestamp     = 0;
    uint16_t section_count = 0;

    // optional header (core fields)
    uint64_t image_base          = 0;
    uint32_t entry_rva           = 0;
    uint32_t section_alignment   = 0;
    uint32_t file_alignment      = 0;
    uint32_t size_of_image       = 0;
    uint32_t size_of_headers     = 0;
    uint32_t checksum            = 0;
    uint16_t subsystem           = 0;
    uint16_t dll_characteristics = 0;

    bool is_dll          = false;
    bool relocs_stripped = false;

    // data directories (raw). Security dir (4) is a FILE offset, not an RVA.
    struct Dir { uint32_t rva = 0; uint32_t size = 0; };
    Dir export_dir;
    Dir import_dir;
    Dir resource_dir;
    Dir exception_dir;
    Dir security_dir;      // file offset + size
    Dir basereloc_dir;
    Dir debug_dir;
    Dir bound_import_dir;
    Dir tls_dir;           // matters for EXE->DLL conversion
    Dir load_config_dir;   // CFG/CET detail lives here
    Dir iat_dir;
    Dir delay_import_dir;
    std::vector<Dir> dirs; // all, in order (max 16)

    std::vector<Section> sections;
    std::vector<ImportModule> imports;
    std::vector<ExportEntry> exports;
    std::string export_module;
    uint32_t export_ordinal_base   = 1;
    uint32_t export_function_count = 0;
    uint32_t export_name_count     = 0;

    // ---- queries ----
    std::optional<uint32_t> rva_to_offset(uint32_t rva) const;
    std::string read_ascii(uint32_t rva, size_t max_len = 512) const;

    bool has_characteristic(uint16_t bit) const { return (characteristics & bit) != 0; }
    bool has_dll_characteristic(uint16_t bit) const { return (dll_characteristics & bit) != 0; }
};

PeImage parse_pe(std::vector<uint8_t> bytes);
PeImage parse_pe_file(const std::string& path);

// ---- field formatting (shared by the CLI printers and report renderers) ----
std::string hex32(uint32_t v);            // 0x00000000
std::string hex64(uint64_t v);            // 0x0000000000000000
std::string iso_utc(uint32_t ts);         // "2024-01-01 00:00:00Z" (0 -> "0")
const char* machine_str(uint16_t m);       // x86 / x64 / arm64 / arm
const char* subsystem_str(uint16_t s);     // GUI / CUI / ...

} // namespace deepwater
