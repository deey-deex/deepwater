// language: C++, file: src/convert.hpp, target: Windows 11, MSVC (C++17)
// deepwater core: EXE -> DLL conversion (Phase 5).
//
// Surgical in-place edit of the PE image: set IMAGE_FILE_DLL, point the entry
// at an injected DllMain-shaped stub, append a new section carrying that stub,
// a rundll32-shaped bridge to the original entry point (OEP) and a freshly
// built export directory exposing the bridge as `OEP`. Relocations are
// verified (a DLL without them cannot be rebased — fail loud), CFG is
// neutralized (the injected code lies outside the guard bitmap) and the PE
// checksum is recomputed. Pure builders are unit-testable;
// convert_exe_to_dll() mutates the image bytes in memory.
#pragma once

#include "pe.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace deepwater {

struct ConvertOptions {
    std::string in_path;     // input path (for the overwrite-the-input guard)
    std::string out_path;    // required; must differ from in_path
    bool keep_cfg = false;   // leave GuardCF alone (A/B experiment only)
};

struct ConvertResult {
    bool ok = false;
    std::string error;
    std::vector<std::string> notes;  // TLS note, CFG note, informational
    uint32_t oep_rva = 0;            // original entry, preserved + exported
    uint32_t entry_rva = 0;          // new stub entry point
    uint32_t section_rva = 0;
    uint32_t old_checksum = 0;
    uint32_t new_checksum = 0;
    bool cfg_neutralized = false;
};

// Layout of the injected section content.
struct StubLayout {
    uint32_t entry_off = 0;    // DllMain-shaped stub (becomes the entry point)
    uint32_t bridge_off = 0;   // rundll32-shaped call-through to the OEP
    uint32_t table_off = 0;    // IMAGE_EXPORT_DIRECTORY
    uint32_t eat_off = 0;      // AddressOfFunctions  (1 entry -> bridge)
    uint32_t names_off = 0;    // AddressOfNames      (1 entry -> "OEP")
    uint32_t ords_off = 0;     // AddressOfNameOrdinals (1 entry -> 0)
    uint32_t dllname_off = 0;  // module name string
    uint32_t expname_off = 0;  // "OEP"
    uint32_t size = 0;         // total content bytes
};

// Builds the section content: entry stub + bridge + export directory.
// section_rva must be known so RVAs and the bridge's rel32 can be baked in.
// x64 entry: `mov eax,1; ret`
// x64 bridge: `sub rsp,8; call OEP; add rsp,8; ret` — the x64 ABI wants
//   RSP 16-byte aligned *at the call site*; on entry RSP is 8 mod 16, so
//   without the adjustment the OEP would be entered misaligned by 8 and
//   its aligned stack locals (movaps) would fault.
// x86 entry: `mov eax,1; ret 12`      bridge: `call OEP; ret 16`
// (stdcall DllMain cleans 3 args; rundll32's export call carries 4).
bool build_stub_content(bool pe32_plus, uint16_t machine,
                        uint32_t section_rva, uint32_t oep_rva,
                        uint32_t timestamp, const std::string& module_name,
                        std::vector<uint8_t>& out, StubLayout& layout,
                        std::string& error);

// PE checksum: sum of every 16-bit word (the 4-byte checksum field at
// checksum_field_off counted as zero) folded after each add, final fold,
// plus the file length. Calibrated against 7 real system binaries.
uint32_t pe_checksum(const std::vector<uint8_t>& bytes, size_t checksum_field_off);

// Mutates img.bytes (and the header fields) from EXE into DLL. Fail-loud:
// invalid image, already a DLL, unsupported machine, stripped/absent
// relocations, pre-existing export directory, no header slack for the new
// section header, refusing to overwrite the input path.
ConvertResult convert_exe_to_dll(PeImage& img, const ConvertOptions& opts);

} // namespace deepwater
