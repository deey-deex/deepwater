// language: C++, file: tests/test_pe.cpp, target: Windows 11, MSVC (C++17)
// deepwater PE core tests: real-binary parse, synthetic export fixture, negative cases.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "pe.hpp"
#include "trust.hpp"
#include "kdll.hpp"
#include "protect.hpp"
#include "scan.hpp"
#include "catalog.hpp"
#include "verdict.hpp"
#include "procmon.hpp"
#include "pml.hpp"
#include "loadscan.hpp"
#include "acl.hpp"
#include "hijack.hpp"
#include "proxy.hpp"
#include "convert.hpp"
#include "toolchain.hpp"
#include "workflow.hpp"
#include "validate.hpp"
#include "gui.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool cond, const char* what) {
    ++g_checks;
    if (!cond) {
        std::printf("FAIL  %s\n", what);
        ++g_failures;
    }
}

// Existence probe for optional system-file assertions (tests stay green on
// machines where these binaries are absent or redirected).
bool exists_system(const char* p) {
    std::FILE* f = nullptr;
    if (fopen_s(&f, p, "rb") != 0) return false;
    std::fclose(f);
    return true;
}

// Locate the committed HijackLibs fixture tree. ctest passes the source dir
// as argv[1]; when the exe is run by hand there is no argv[1], so also walk
// up from the exe's directory (repo layout: <root>/tests/fixtures/hijacklibs,
// the exe may sit in <root> itself or deeper, e.g. tools/w64devkit scenarios).
// Returns "" when nothing is found — callers print a note and skip.
std::string find_hijacklibs_root(int argc, char** argv) {
    namespace fs = std::filesystem;
    const std::string rel = "tests/fixtures/hijacklibs";
    const auto found = [](const fs::path& p) {
        std::error_code ec;
        return fs::is_directory(p / "apphelp.yml", ec) ||
               fs::is_directory(p, ec); // presence of the dir is enough
    };
    if (argc > 1) {
        const fs::path cand = fs::path(argv[1]) / rel;
        if (found(cand)) return cand.string();
    }
    std::error_code ec;
    fs::path md = fs::path(argv[0]).parent_path();
    for (int up = 0; up < 6 && !md.empty(); ++up, md = md.parent_path()) {
        const fs::path cand = md / rel;
        if (found(cand)) return cand.string();
        // fixture tree may also be beside the exe in a flat download
        const fs::path flat = md / "fixtures/hijacklibs";
        if (found(flat)) return flat.string();
    }
    return "";
}

template <typename T>
void put(std::vector<uint8_t>& b, size_t off, T v) {
    if (b.size() < off + sizeof(T)) b.resize(off + sizeof(T), 0);
    std::memcpy(b.data() + off, &v, sizeof(T));
}

void put_bytes(std::vector<uint8_t>& b, size_t off, const void* p, size_t n) {
    if (b.size() < off + n) b.resize(off + n, 0);
    std::memcpy(b.data() + off, p, n);
}

void put_str(std::vector<uint8_t>& b, size_t off, const char* s) {
    put_bytes(b, off, s, std::strlen(s) + 1);
}

// Minimal PE32+ DLL with a synthetic export directory:
//   ordinal 1: "TestExport" -> 0x1100 (normal)
//   ordinal 2: ordinal-only  -> 0x1040 (inside export dir -> forwarded "OTHER.Dummy")
std::vector<uint8_t> build_synthetic_dll() {
    std::vector<uint8_t> b(0x400, 0);

    // DOS header
    b[0] = 'M';
    b[1] = 'Z';
    put<uint32_t>(b, 0x3C, 0x80);

    // NT headers @0x80
    put<uint32_t>(b, 0x80, 0x00004550);
    const size_t fh = 0x84;
    put<uint16_t>(b, fh + 0, 0x8664);   // machine x64
    put<uint16_t>(b, fh + 2, 1);        // 1 section
    put<uint16_t>(b, fh + 16, 0xF0);    // SizeOfOptionalHeader
    put<uint16_t>(b, fh + 18, 0x2022);  // EXECUTABLE | DLL | LARGE_ADDRESS_AWARE

    // Optional header (PE32+) @0x98
    const size_t oh = 0x98;
    put<uint16_t>(b, oh + 0, 0x20B);              // magic PE32+
    put<uint32_t>(b, oh + 16, 0x1000);            // entry point
    put<uint64_t>(b, oh + 24, 0x140000000ULL);    // image base
    put<uint32_t>(b, oh + 32, 0x1000);            // section alignment
    put<uint32_t>(b, oh + 36, 0x200);             // file alignment
    put<uint32_t>(b, oh + 56, 0x2000);            // size of image
    put<uint32_t>(b, oh + 60, 0x200);             // size of headers
    put<uint16_t>(b, oh + 68, 3);                 // subsystem CUI
    put<uint16_t>(b, oh + 70, 0x0040 | 0x0100);   // ASLR | DEP
    put<uint32_t>(b, oh + 108, 16);               // NumberOfRvaAndSizes
    // data directory 0: export {0x1000, 0x80}
    put<uint32_t>(b, oh + 112, 0x1000);
    put<uint32_t>(b, oh + 116, 0x80);

    // section header @oh+0xF0 = 0x188
    const size_t sh = oh + 0xF0;
    put_bytes(b, sh, ".edata", 6);
    put<uint32_t>(b, sh + 8, 0x200);       // virtual size
    put<uint32_t>(b, sh + 12, 0x1000);     // virtual address
    put<uint32_t>(b, sh + 16, 0x200);      // raw size
    put<uint32_t>(b, sh + 20, 0x200);      // raw pointer
    put<uint32_t>(b, sh + 36, 0x40000040); // INIT_DATA | READ

    // export directory @file 0x200 (= RVA 0x1000)
    const size_t ed = 0x200;
    put<uint32_t>(b, ed + 12, 0x1068);   // Name -> "test.dll"
    put<uint32_t>(b, ed + 16, 1);        // ordinal base
    put<uint32_t>(b, ed + 20, 2);        // NumberOfFunctions
    put<uint32_t>(b, ed + 24, 1);        // NumberOfNames
    put<uint32_t>(b, ed + 28, 0x1030);   // AddressOfFunctions
    put<uint32_t>(b, ed + 32, 0x1050);   // AddressOfNames
    put<uint32_t>(b, ed + 36, 0x1054);   // AddressOfNameOrdinals

    // function RVAs @0x1030 -> file 0x230
    put<uint32_t>(b, 0x230, 0x1100);     // normal export
    put<uint32_t>(b, 0x234, 0x1040);     // inside export dir -> forwarded
    // forwarder string @0x1040 -> file 0x240
    put_str(b, 0x240, "OTHER.Dummy");
    // name RVA array @0x1050 -> file 0x250
    put<uint32_t>(b, 0x250, 0x1058);
    // ordinal array @0x1054 -> file 0x254
    put<uint16_t>(b, 0x254, 0);
    // export name @0x1058 -> file 0x258
    put_str(b, 0x258, "TestExport");
    // module name @0x1068 -> file 0x268
    put_str(b, 0x268, "test.dll");

    return b;
}

} // namespace

int main(int argc, char** argv) {
    using namespace deepwater;
    (void)argc;

    // 1. real binary — the test executable itself
    {
        PeImage img = parse_pe_file(argv[0]);
        check(img.valid, "self binary parses");
        if (img.valid) {
            check(!img.sections.empty(), "self has sections");
            check(img.machine == 0x8664 || img.machine == 0x014C, "self machine known");
            check(img.section_alignment >= img.file_alignment, "alignment sane");
            check(!img.imports.empty(), "self has imports");
            check(img.size_of_image >= img.size_of_headers, "image >= headers");
            if (!img.sections.empty()) {
                const auto off = img.rva_to_offset(img.sections[0].virtual_address);
                check(off.has_value(), "section VA resolves to offset");
                if (off) check(*off < img.bytes.size(), "offset within file");
            }
        }
    }

    // 2. synthetic export fixture
    {
        PeImage img = parse_pe(build_synthetic_dll());
        check(img.valid, "synthetic parses");
        check(img.is_dll, "synthetic flagged DLL");
        check(img.pe32_plus, "synthetic PE32+");
        check(img.machine == 0x8664, "synthetic machine");
        check(img.image_base == 0x140000000ULL, "synthetic image base");
        check(img.has_dll_characteristic(kDllCharDynamicBase), "synthetic ASLR");
        check(img.has_dll_characteristic(kDllCharNxCompat), "synthetic DEP");
        check(img.export_module == "test.dll", "export module name");
        check(img.export_ordinal_base == 1, "ordinal base");
        check(img.export_function_count == 2, "function count");
        check(img.export_name_count == 1, "name count");
        check(img.exports.size() == 2, "two export entries");

        if (img.exports.size() == 2) {
            const auto& e1 = img.exports[0];
            const auto& e2 = img.exports[1];
            check(e1.ordinal == 1, "export1 ordinal");
            check(e1.name == "TestExport", "export1 name");
            check(e1.rva == 0x1100, "export1 rva");
            check(!e1.forwarded, "export1 not forwarded");
            check(e2.ordinal == 2, "export2 ordinal");
            check(e2.name.empty(), "export2 ordinal-only");
            check(e2.forwarded, "export2 forwarded");
            check(e2.forward == "OTHER.Dummy", "export2 forward target");
        }

        check(img.rva_to_offset(0x1000) == uint32_t(0x200), "rva 0x1000 -> 0x200");
        check(img.rva_to_offset(0x1100) == uint32_t(0x300), "rva 0x1100 -> 0x300");
        check(!img.rva_to_offset(0x500).has_value(), "unmapped rva rejected");
    }

    // 3. negatives — refuse, never crash
    {
        std::vector<uint8_t> empty;
        check(!parse_pe(std::move(empty)).valid, "reject empty input");
    }
    {
        std::vector<uint8_t> mz = { 'M', 'Z' };
        check(!parse_pe(std::move(mz)).valid, "reject truncated MZ");
    }
    {
        std::vector<uint8_t> b(0x100, 0x41);
        b[0] = 'M';
        b[1] = 'Z';
        uint32_t bad = 0xFFFFFF00;
        std::memcpy(&b[0x3C], &bad, 4);
        check(!parse_pe(std::move(b)).valid, "reject e_lfanew out of range");
    }
    {
        std::vector<uint8_t> b(0x200, 0);
        b[0] = 'M';
        b[1] = 'Z';
        uint32_t lfanew = 0x80;
        std::memcpy(&b[0x3C], &lfanew, 4);
        check(!parse_pe(std::move(b)).valid, "reject missing PE signature");
    }
    {
        PeImage miss = parse_pe_file("Z:\\nonexistent\\deepwater\\missing.exe");
        check(!miss.valid, "reject missing file");
        check(!miss.error.empty(), "missing file carries error text");
    }

    // 4. trust: refuse bad input, never crash, and agree with reality on real files.
    //    Ground truth established on this bench via Get-AuthenticodeSignature:
    //      System32\version.dll  -> embedded blob, Valid
    //      SysWOW64\where.exe    -> NO blob (catalog-signed only) -> must NOT verify here
    {
        const char* tmp = "deepwater_trust_probe.bin";
        std::FILE* f = nullptr;
        if (fopen_s(&f, tmp, "wb") != 0) f = nullptr;
        check(f != nullptr, "probe file created");
        if (f) {
            const unsigned char junk[] = { 'M', 'Z', 0x90, 0x00, 0x03, 0x00 };
            std::fwrite(junk, 1, sizeof(junk), f);
            std::fclose(f);

            const TrustResult r = verify_trust(widen(tmp));
            check(!r.valid, "non-PE probe rejected");
            check(r.status != 0, "non-PE probe carries nonzero status");
            check(!r.status_text.empty(), "non-PE probe carries status text");
            std::remove(tmp);
        }

        const TrustResult miss = verify_trust(widen("Z:\\nonexistent\\deepwater\\missing.exe"));
        check(!miss.valid, "missing file rejected by trust");
        check(!miss.status_text.empty(), "missing file carries status text");

        auto exists = [](const char* p) {
            std::FILE* f = nullptr;
            if (fopen_s(&f, p, "rb") != 0) return false;
            std::fclose(f);
            return true;
        };
        if (exists("C:\\Windows\\System32\\version.dll")) {
            const TrustResult r = verify_trust(widen("C:\\Windows\\System32\\version.dll"));
            check(r.valid, "embedded-signed system DLL verifies");
        }
        if (exists("C:\\Windows\\SysWOW64\\where.exe")) {
            const TrustResult r = verify_trust(widen("C:\\Windows\\SysWOW64\\where.exe"));
            check(!r.valid, "catalog-only file has no embedded signature");
            check(r.status_text == "not signed", "catalog-only file reports not signed");
        }
    }

    // 5. signer detail: crypt32 must agree with the blob reality established above
    {
        auto exists = [](const char* p) {
            std::FILE* f = nullptr;
            if (fopen_s(&f, p, "rb") != 0) return false;
            std::fclose(f);
            return true;
        };

        if (exists("C:\\Windows\\System32\\version.dll")) {
            const SignerDetail s = describe_signer(widen("C:\\Windows\\System32\\version.dll"));
            check(s.present, "embedded signer found on version.dll");
            check(s.signer.subject.find("Microsoft") != std::string::npos,
                  "signer subject names Microsoft");
            check(!s.signer.issuer.empty(), "signer issuer present");
            check(!s.signer.not_before.empty() && !s.signer.not_after.empty(),
                  "validity window parsed");
            check(s.signer.serial_hex.size() >= 16 && s.signer.serial_hex.size() % 2 == 0,
                  "serial parsed as even-length hex (MSB-first)");
            check(s.thumbprint_sha256.size() == 64, "sha256 thumbprint is 64 hex chars");
            check(!s.chain.empty(), "chain built");
            // CERT_TRUST_IS_NOT_TIME_VALID (0x1) alone is legitimate: Windows binaries
            // are signed with short-lived certs whose signature is timestamped, so the
            // leaf is expired by wall clock yet WinVerifyTrust still accepts it.
            constexpr unsigned long kNotTimeValid = 0x00000001UL;
            if (!s.chain_ok && s.chain_status != kNotTimeValid) {
                std::printf("  (chain status 0x%08lX, %zu elements):\n",
                            static_cast<unsigned long>(s.chain_status), s.chain.size());
                for (const auto& subject : s.chain) std::printf("    - %s\n", subject.c_str());
            }
            check(s.chain_ok || s.chain_status == kNotTimeValid,
                  "chain clean or leaf-expired-only (timestamped)");
            if (!s.chain.empty()) {
                check(s.chain.back().find("Microsoft") != std::string::npos,
                      "root is Microsoft-owned");
            }
            check(!chain_status_text(s.chain_status).empty(), "chain status decodes");
            if (!s.chain.empty()) {
                check(s.chain.front().find("Microsoft") != std::string::npos,
                      "leaf is Microsoft-issued");
            }
        }

        if (exists("C:\\Windows\\SysWOW64\\where.exe")) {
            const SignerDetail s = describe_signer(widen("C:\\Windows\\SysWOW64\\where.exe"));
            check(!s.present, "catalog-only file exposes no embedded signer");
            check(!s.error.empty(), "catalog-only file explains why");
        }

        const SignerDetail miss = describe_signer(widen("Z:\\nonexistent\\deepwater\\missing.exe"));
        check(!miss.present, "missing file yields no signer");
    }

    // 6. KnownDLLs: registry truth + case-insensitive lookup semantics
    {
        const KnownDllSet set = load_known_dlls();
        check(set.ok, "KnownDLLs load succeeds on Windows");
        if (set.ok) {
            check(set.from_registry, "KnownDLLs came from the registry");
            check(set.names.size() >= 20, "KnownDLLs has a plausible count");
            check(is_known_dll(set, "kernel32.dll"), "kernel32.dll is known");
            check(is_known_dll(set, "KERNEL32.DLL"), "lookup is case-insensitive");
            check(is_known_dll(set, "C:\\Windows\\System32\\KeRnEl32.DLL"),
                  "lookup tolerates a path");
            // Canonical sideloading targets must NOT be short-circuited by the loader.
            check(!is_known_dll(set, "version.dll"), "version.dll is sideloadable");
            check(!is_known_dll(set, "dwmapi.dll"), "dwmapi.dll is sideloadable");
            check(!is_known_dll(set, "definitely_not_a_dll.dll"), "unknown name rejected");
            check(!is_known_dll(set, ""), "empty name rejected");
        }
        KnownDllSet empty;
        check(!is_known_dll(empty, "kernel32.dll"), "unset set rejects everything");
    }

    // 7. protections report
    {
        PeImage self = parse_pe_file(argv[0]);
        check(self.valid, "self parses for protection analysis");
        if (self.valid) {
            const ProtectionReport p = analyze_protections(self);
            check(p.aslr, "self built with ASLR");
            check(p.dep, "self built with DEP");
            check(p.wx_sections.empty(), "self has no W+X section");
            check(p.entry_point_in_exec_section, "self entry point is executable");
            check(!protection_summary(p).empty(), "summary produced");
            check(p.relocs_present, "self has relocations");
            // /GS is on by default on MSVC -> a load config with a live
            // security cookie must exist. mingw/clang builds have no MSVC
            // load-config cookie (they use -fstack-protector instead), so
            // these two checks are MSVC-only.
#ifdef _MSC_VER
            check(p.load_config_present, "self has a load config");
            check(p.security_cookie != 0, "self security cookie present");
            check(p.security_cookie_used, "self actually uses /GS");
#else
            std::printf("note: mingw/clang build has no MSVC /GS cookie, "
                        "skipping cookie checks\n");
#endif
        }

        if (exists_system("C:\\Windows\\System32\\version.dll")) {
            PeImage v = parse_pe_file("C:\\Windows\\System32\\version.dll");
            check(v.valid, "version.dll parses");
            if (v.valid) {
                const ProtectionReport p = analyze_protections(v);
                check(p.cfg_dllchar || p.cfg_instrumented, "version.dll has CFG");
                check(p.aslr && p.dep, "version.dll has ASLR+DEP");
                check(p.wx_sections.empty(), "version.dll has no W+X section");
                check(p.load_config_present, "version.dll has a load config");
            }
        }
    }

    // 8. dynamic-load scan
    {
        // synthetic image carrying loader API names and a DLL-name string
        std::vector<uint8_t> b = build_synthetic_dll();
        put_str(b, 0x300, "GetProcAddress");           // ASCII API constant
        const char* wide_api = "L\0o\0a\0d\0L\0i\0b\0r\0a\0r\0y\0W\0"; // LoadLibraryW utf16
        put_bytes(b, 0x320, wide_api, 24);
        put_str(b, 0x340, "helper.dll");               // candidate DLL name

        PeImage syn = parse_pe(std::move(b));
        check(syn.valid, "synthetic parses for scan");
        if (syn.valid) {
            const DynamicScan d = scan_dynamic_loads(syn);
            bool api_ascii = false, api_wide = false, dll_found = false;
            for (const auto& h : d.string_hits) {
                if (h.text == "GetProcAddress" && !h.wide) api_ascii = true;
                if (h.text == "LoadLibraryW" && h.wide) api_wide = true;
            }
            for (const auto& h : d.dll_strings) {
                if (h.text == "helper.dll") dll_found = true;
            }
            check(api_ascii, "ASCII API constant found");
            check(api_wide, "UTF-16 API constant found");
            check(dll_found, "DLL-name string found");
            check(!d.has_loadlibrary && !d.has_getprocaddress,
                  "synthetic has no loader imports (nothing invented)");
        }

        PeImage self = parse_pe_file(argv[0]);
        if (self.valid) {
            const DynamicScan d = scan_dynamic_loads(self);
            check(!d.dll_strings.empty(), "self image carries DLL-name strings");
            check(!d.imported.empty(), "self imports something");
        }

        if (exists_system("C:\\Windows\\System32\\version.dll")) {
            PeImage v = parse_pe_file("C:\\Windows\\System32\\version.dll");
            if (v.valid) {
                const DynamicScan d = scan_dynamic_loads(v);
                check(d.has_loadlibrary, "version.dll imports LoadLibraryW");
                check(d.has_getprocaddress, "version.dll imports GetProcAddress");
                check(!d.string_hits.empty(), "version.dll carries API name strings");
                check(!d.callsites.empty(), "version.dll has IAT xrefs to loader APIs");
                bool saw_kind = false;
                for (const auto& cs : d.callsites) {
                    if (cs.kind == "call [iat]" || cs.kind == "mov r,[iat]") saw_kind = true;
                    check(cs.offset < v.bytes.size(), "callsite offset inside file");
                }
                check(saw_kind, "callsite kinds decoded");
            }
        }
    }

    // 9. catalog membership — the trust path for blobless files
    {
        if (exists_system("C:\\Windows\\SysWOW64\\where.exe")) {
            const CatalogResult c = verify_catalog(widen("C:\\Windows\\SysWOW64\\where.exe"));
            check(c.checked, "catalog check runs to completion");
            check(c.member, "where.exe is a catalog member");
            check(c.verified, "where.exe catalog membership verifies");
            check(c.hash_algo == "SHA-256" || c.hash_algo == "SHA-1", "hash algorithm named");
            check(c.hash_hex.size() >= 40, "member hash computed");
            check(!c.catalog_path.empty(), "catalog path recorded");
            check(c.status_text == "valid", "catalog status text is 'valid'");
        }
        const CatalogResult miss =
            verify_catalog(widen("Z:\\nonexistent\\deepwater\\missing.exe"));
        check(!miss.checked, "missing file is not checked");
        check(!miss.error.empty(), "missing file explains why");
    }

    // 10. verdict engine
    {
        const KnownDllSet known = load_known_dlls();
        PeImage self = parse_pe_file(argv[0]);
        check(self.valid, "self parses for verdict");
        if (self.valid) {
            const ProtectionReport p = analyze_protections(self);
            const DynamicScan d = scan_dynamic_loads(self);
            const Verdict v = judge_candidate(self, p, d, known, false, argv[0]);
            check(v.role == Role::Host, "CLI judged as HOST");
            check(v.tier != Tier::NotApplicable, "unsigned CLI is not blocked");
            check(v.score >= 0.0 && v.score <= 10.0, "score inside 0..10");
            check(!v.summary.empty(), "summary produced");
            check(!v.penalties.empty(), "unsigned penalty recorded");
            check(!v.reasons.empty() || v.score < 7.0, "score tracks its reasons");
        }

        // A KnownDLL name must beat every positive factor.
        if (self.valid) {
            const ProtectionReport p = analyze_protections(self);
            const DynamicScan d = scan_dynamic_loads(self);
            const Verdict v = judge_candidate(self, p, d, known, true, "C:\\x\\KERNEL32.DLL");
            check(v.tier == Tier::NotApplicable, "KnownDLL name -> N-A");
            check(v.score == 0.0, "KnownDLL name -> zero score");
            check(!v.blockers.empty(), "KnownDLL blocker recorded");
            check(std::string(role_str(v.role)) == "HOST", "role still reported");
        }

        // Trusted, export-bearing DLL -> the asset we actually want.
        if (exists_system("C:\\Windows\\System32\\version.dll")) {
            PeImage vimg = parse_pe_file("C:\\Windows\\System32\\version.dll");
            if (vimg.valid) {
                const ProtectionReport p = analyze_protections(vimg);
                const DynamicScan d = scan_dynamic_loads(vimg);
                const Verdict v = judge_candidate(vimg, p, d, known, true, "version.dll");
                check(v.role == Role::Target, "DLL judged as TARGET");
                check(v.tier == Tier::Likely || v.tier == Tier::Real,
                      "trusted export-bearing DLL reaches Likely or Real");
                check(v.score >= 7.0, "trusted target scores >= 7.0");
                bool has_export_reason = false;
                for (const auto& s : v.reasons) {
                    if (s.find("exports present") != std::string::npos) has_export_reason = true;
                }
                check(has_export_reason, "export factor credited");
            }
        }
    }

    // 11. Procmon CSV importer
    {
        std::string csv;
        csv.push_back(static_cast<char>(0xEF)); // UTF-8 BOM
        csv.push_back(static_cast<char>(0xBB));
        csv.push_back(static_cast<char>(0xBF));
        csv += "\"Path\",\"Operation\",\"Result\",\"Process Name\",\"PID\",\"Detail\"\r\n";
        csv += "\"C:\\app\\foo.dll\",\"CreateFile\",\"NAME NOT FOUND\",\"app.exe\",\"4242\","
               "\"Desired Access: Read, Write\"\r\n";
        csv += "\"C:\\app\\bar.dll\",\"Load Image\",\"SUCCESS\",\"app.exe\",\"4242\","
               "\"Image loaded: yes\"\r\n";
        csv += "\"C:\\app\\x.dll\",\"CreateFile\",\"SUCCESS\",\"a\"\"b.exe\",\"7\",\"q\"\r\n";

        const PmLog log = parse_procmon_csv(csv);
        check(log.ok, "csv parses");
        check(log.columns.size() == 6, "header columns captured");
        check(log.events.size() == 3, "three data rows");
        if (log.events.size() == 3) {
            check(log.events[0].path == "C:\\app\\foo.dll", "path column located");
            check(log.events[0].operation == "CreateFile", "operation column located");
            check(log.events[0].result == "NAME NOT FOUND", "result column located");
            check(log.events[0].process == "app.exe", "process column located");
            check(log.events[0].pid == 4242, "pid parsed as integer");
            check(log.events[0].detail.find("Read, Write") != std::string::npos,
                  "quoted embedded comma preserved");
            check(log.events[2].process == "a\"b.exe", "doubled quote unescaped");
            check(log.events[1].operation == "Load Image", "second row intact");
        }

        // reordered / minimal header, missing optional columns tolerated
        const PmLog l2 = parse_procmon_csv("Operation,Path\nCreateFile,C:\\y\\z.dll\n");
        check(l2.ok, "minimal two-column header works");
        check(l2.events.size() == 1, "one row read");
        if (l2.events.size() == 1) {
            check(l2.events[0].path == "C:\\y\\z.dll", "path found in any order");
            check(l2.events[0].result.empty(), "absent result column tolerated");
        }

        const PmLog bad = parse_procmon_csv("A,B\n1,2\n");
        check(!bad.ok, "non-Procmon csv rejected");
        check(!bad.error.empty(), "rejection carries a reason");

        const PmLog empty = parse_procmon_csv("");
        check(!empty.ok, "empty input rejected");

        const PmLog nofile = parse_procmon_csv_file("Z:\\no\\such\\file.csv");
        check(!nofile.ok, "missing file rejected");
        check(!nofile.error.empty(), "missing file carries a reason");

        check(path_base_name("C:\\a\\b.dll") == "b.dll", "base name");
        check(path_dir_name("C:\\a\\b.dll") == "C:\\a", "dir name");
        check(path_dir_name("C:\\b.dll") == "C:\\", "drive-root dir name");
        check(has_image_extension("X.DLL"), "image extension is case-insensitive");
        check(!has_image_extension("x.txt"), "non-image extension rejected");
        check(!has_image_extension("nodd"), "extensionless name rejected");
    }

    // 12. load classification over a synthetic-but-shaped Procmon trace
    {
        std::string csv = "\"Time of Day\",\"Process Name\",\"PID\",\"Operation\",\"Path\",\"Result\",\"Detail\"\n";
        csv += "\"1\",\"host.exe\",\"100\",\"CreateFile\",\"C:\\app\\KERNEL32.dll\",\"SUCCESS\",\"probe\"\n";
        csv += "\"2\",\"host.exe\",\"100\",\"CreateFile\",\"C:\\app\\deepwater_phantom.dll\","
               "\"NAME NOT FOUND\",\"probe\"\n";
        csv += "\"3\",\"host.exe\",\"100\",\"Load Image\",\"C:\\app\\deepwater_phantom.dll\","
               "\"NAME NOT FOUND\",\"probe\"\n";
        csv += "\"4\",\"host.exe\",\"100\",\"CreateFile\",\"C:\\app\\helper.dll\",\"SUCCESS\",\"probe\"\n";
        csv += "\"5\",\"host.exe\",\"100\",\"CreateFile\",\"C:\\app\\locked.dll\",\"ACCESS DENIED\",\"probe\"\n";
        csv += "\"6\",\"host.exe\",\"100\",\"CreateFile\",\"C:\\app\\notes.txt\",\"SUCCESS\",\"not an image\"\n";
        csv += "\"7\",\"host.exe\",\"100\",\"RegOpenKey\",\"HKLM\\\\Software\",\"SUCCESS\",\"registry\"\n";

        const PmLog log = parse_procmon_csv(csv);
        check(log.ok, "trace csv parses");
        const KnownDllSet known = load_known_dlls();
        const LoadReport rep = classify_loads(log, known);
        check(rep.ok, "classification runs");
        check(rep.rows_considered == 5, "five image-path probe rows considered");
        check(rep.rows_ignored == 2, "text + registry rows ignored");

        auto find_cls = [&](const char* name) -> LoadClass {
            for (const auto& o : rep.loads) {
                if (_stricmp(o.dll.c_str(), name) == 0) return o.cls;
            }
            return LoadClass::Unknown;
        };
        check(find_cls("KERNEL32.dll") == LoadClass::KnownDll, "KnownDLL classified");
        check(find_cls("deepwater_phantom.dll") == LoadClass::Phantom, "phantom classified");
        check(find_cls("helper.dll") == LoadClass::Resolvable, "resolvable classified");
        check(find_cls("locked.dll") == LoadClass::Denied, "denied classified");
        check(!rep.loads.empty() && rep.loads.front().cls == LoadClass::Phantom,
              "phantoms sort first");

        // phantom observation carries both probes and the process name
        for (const auto& o : rep.loads) {
            if (o.cls == LoadClass::Phantom) {
                check(o.events == 2, "phantom has two probe events");
                check(!o.processes.empty() && o.processes[0] == "host.exe",
                      "phantom records the process");
                check(o.dir == "C:\\app", "phantom directory extracted");
            }
        }

        // classification refuses a bad log
        PmLog bad;
        const LoadReport rep2 = classify_loads(bad, known);
        check(!rep2.ok, "classification refuses an unloaded trace");
    }

    // 13. directory ACL checks (results cross-checked against icacls)
    {
        const DirPermission sys = check_directory("C:\\Windows\\System32");
        check(sys.exists, "System32 exists");
        check(sys.readable_acl, "System32 ACL readable");
        check(!sys.detail.empty(), "System32 explanation present");
        check(!sys.writable_by_users, "System32: Users hold RX only, no write");
        check(sys.writable_by_group.empty(), "System32: no standard-user grantor");
        check(!sys.deny_ace_for_users, "System32: no deny ACE in front");

        const DirPermission pf = check_directory("C:\\Program Files");
        if (pf.exists) {
            check(!pf.writable_by_users, "Program Files: Users hold RX only");
        }

        // Public grants write to INTERACTIVE, not to BUILTIN\Users: the walk
        // must track every standard-user SID, not just the Users group.
        const DirPermission pub = check_directory("C:\\Users\\Public");
        if (pub.exists) {
            check(pub.writable_by_users, "Public: a standard-user SID holds write");
            check(pub.writable_by_group.find("INTERACTIVE") != std::string::npos ||
                      pub.writable_by_group.find("Users") != std::string::npos,
                  "Public: grantor named");
            check(!pub.writable_by_everyone, "Public: Everyone specifically holds nothing");
        }

        const DirPermission missing = check_directory("C:\\no\\such\\deepwater\\dir");
        check(!missing.exists, "missing dir reported as missing");
        check(!missing.writable_by_me, "missing dir not writable");
        check(!missing.writable_by_users, "missing dir not writable by users");
        check(missing.detail == "path does not exist", "missing dir reason exact");

        wchar_t tmp[MAX_PATH];
        const DWORD n = GetTempPathW(MAX_PATH, tmp);
        check(n > 0, "temp path available");
        if (n > 0) {
            std::string t;
            for (DWORD i = 0; i < n; ++i) t.push_back(static_cast<char>(tmp[i]));
            while (!t.empty() && (t.back() == '\\' || t.back() == '/')) t.pop_back();
            const DirPermission me = check_directory(t);
            check(me.exists, "temp dir exists");
            check(me.writable_by_me, "temp dir writable by current user");
        }

        const std::vector<std::string> dirs = {"C:\\Windows\\System32",
                                               "c:\\windows\\system32", "C:\\Windows\\System32"};
        const auto deduped = check_directories(dirs);
        check(deduped.size() == 1, "duplicate dirs deduplicated case-insensitively");
    }

    // 14. end-to-end trace classification over a real capture fixture.
    //     tests/fixtures/loader_trace.csv was produced by tools/shape_etl.ps1
    //     from an ETW recording of tests/host_fixture.cpp, whose probes are
    //     known by construction: three names that resolve (one of them a
    //     KnownDLL) and one name that exists nowhere.
    {
        std::string fixture;
        if (argc >= 2) {
            fixture = std::string(argv[1]) + "/tests/fixtures/loader_trace.csv";
        }
        std::FILE* f = nullptr;
        const bool have = !fixture.empty() && fopen_s(&f, fixture.c_str(), "rb") == 0;
        if (f) std::fclose(f);

        if (!have) {
            std::printf("note: loader_trace.csv fixture not found, skipping trace test\n");
        } else {
            const PmLog log = parse_procmon_csv_file(fixture);
            check(log.ok, "capture fixture parses");
            check(log.columns.size() == 7, "procmon-shaped header");
            check(log.rows_total > 500, "capture fixture has real volume");

            const KnownDllSet known = load_known_dlls();
            const LoadReport rep = classify_loads(log, known);
            check(rep.ok, "capture fixture classifies");

            const LoadObservation* phantom = nullptr;
            const LoadObservation* version = nullptr;
            const LoadObservation* kernel32 = nullptr;
            for (const auto& o : rep.loads) {
                if (_stricmp(o.dll.c_str(), "deepwater_missing_probe.dll") == 0) phantom = &o;
                if (_stricmp(o.dll.c_str(), "version.dll") == 0) version = &o;
                if (_stricmp(o.dll.c_str(), "kernel32.dll") == 0) kernel32 = &o;
            }

            // the planted miss: probed along the whole search order, never found
            check(phantom != nullptr, "fixture phantom present in trace");
            if (phantom) {
                check(phantom->cls == LoadClass::Phantom, "fixture phantom classified Phantom");
                check(phantom->events >= 10, "phantom probed along the whole search order");
                bool saw_host = false;
                for (const auto& p : phantom->processes) {
                    if (p == "deepwater_host.exe") saw_host = true;
                }
                check(saw_host, "phantom attributed to the fixture host");
            }

            // the names that do resolve
            check(version != nullptr, "version.dll present in trace");
            if (version) {
                check(version->cls == LoadClass::Resolvable, "version.dll classified Resolvable");
                check(version->success > 0, "version.dll has successful opens");
            }

            // KnownDLLs are decided by name, before any result is examined
            check(kernel32 != nullptr, "kernel32.dll present in trace");
            if (kernel32) {
                check(kernel32->cls == LoadClass::KnownDll, "kernel32.dll classified KnownDll");
            }

            // nothing may be invented: every class must come from observed rows
            size_t classified = 0;
            for (const auto& o : rep.loads) {
                if (o.cls != LoadClass::Unknown) ++classified;
                check(o.events > 0, "observation has events");
            }
            check(classified == rep.loads.size(), "every observation classified");
            check(rep.rows_considered + rep.rows_ignored == log.rows_total,
                  "every row accounted for");
        }
    }

    // 15. native PML reader vs Procmon's own CSV export of the same capture.
    //     loader_capture.pml is a Procmon recording of tests/host_fixture.cpp;
    //     loader_capture_truth.csv is Procmon's /SaveAs export of that exact
    //     file. Every row must agree on time, process, pid, operation, result
    //     and (for rows the PML reader fills) path. Network and profiling rows
    //     carry no path from PML by design (not classification-relevant) and
    //     are exempt from the path comparison only.
    {
        std::string pml_path, csv_path;
        if (argc >= 2) {
            pml_path = std::string(argv[1]) + "/tests/fixtures/loader_capture.pml";
            csv_path = std::string(argv[1]) + "/tests/fixtures/loader_capture_truth.csv";
        }
        auto present = [](const std::string& p) {
            std::FILE* f = nullptr;
            const bool ok = !p.empty() && fopen_s(&f, p.c_str(), "rb") == 0;
            if (f) std::fclose(f);
            return ok;
        };
        if (!present(pml_path) || !present(csv_path)) {
            std::printf("note: PML capture fixtures not found, skipping PML parity test\n");
        } else {
            const PmLog pl = load_procmon_pml(pml_path);
            check(pl.ok, "PML capture parses");
            if (!pl.ok) std::printf("      pml error: %s\n", pl.error.c_str());
            const PmLog cl = parse_procmon_csv_file(csv_path);
            check(cl.ok, "truth CSV parses");
            if (!cl.ok) std::printf("      csv error: %s\n", cl.error.c_str());

            check(pl.events.size() == cl.events.size(), "PML and CSV row counts match");
            if (pl.ok && cl.ok && pl.events.size() == cl.events.size()) {
                auto pathless = [](const std::string& op) {
                    return op.rfind("TCP ", 0) == 0 || op.rfind("UDP ", 0) == 0 ||
                           op == "Thread Profiling" || op == "Process Profiling" ||
                           op == "Debug Output Profiling";
                };
                size_t bad = 0, bad_time = 0, bad_proc = 0, bad_pid = 0, bad_op = 0,
                       bad_res = 0, bad_path = 0;
                std::string first;
                for (size_t i = 0; i < pl.events.size(); ++i) {
                    const PmEvent& x = pl.events[i];
                    const PmEvent& y = cl.events[i];
                    std::string field;
                    if (x.time != y.time) {
                        ++bad_time;
                        field = "time '" + x.time + "' != '" + y.time + "'";
                    } else if (x.process != y.process) {
                        ++bad_proc;
                        field = "process '" + x.process + "' != '" + y.process + "'";
                    } else if (x.pid != y.pid) {
                        ++bad_pid;
                        field = "pid " + std::to_string(x.pid) + " != " + std::to_string(y.pid);
                    } else if (x.operation != y.operation) {
                        ++bad_op;
                        field = "operation '" + x.operation + "' != '" + y.operation + "'";
                    } else if (x.result != y.result) {
                        ++bad_res;
                        field = "result '" + x.result + "' != '" + y.result + "'";
                    } else if (!pathless(x.operation) && x.path != y.path) {
                        // Known export artifact: Procmon's CSV export sanitizes
                        // control characters in fields (0x0A -> ';') to keep one
                        // row per line; the PML holds the raw captured bytes.
                        // Normalise control bytes on both sides and re-compare —
                        // anything still different is a real mismatch.
                        std::string a = x.path, b = y.path;
                        for (char& c : a) if (static_cast<unsigned char>(c) < 0x20) c = ';';
                        for (char& c : b) if (static_cast<unsigned char>(c) < 0x20) c = ';';
                        if (a != b) {
                            ++bad_path;
                            field = "path '" + x.path + "' != '" + y.path + "'";
                        }
                    }
                    if (!field.empty()) {
                        ++bad;
                        if (first.empty()) {
                            first = "row " + std::to_string(i) + " [" + x.process + " " +
                                    x.operation + "]: " + field;
                        }
                    }
                }
                if (!first.empty()) std::printf("      first mismatch: %s\n", first.c_str());
                if (bad > 0) {
                    std::printf("      mismatches: time=%zu process=%zu pid=%zu op=%zu result=%zu path=%zu\n",
                                bad_time, bad_proc, bad_pid, bad_op, bad_res, bad_path);
                }
                check(bad == 0, "every PML row matches Procmon's CSV export");
            }
        }
    }

    // 16. HijackLibs dataset loader (Phase 3): the in-house YAML-subset
    // parser must handle both indentation styles in the committed fixtures.
    {
        const std::string root = find_hijacklibs_root(argc, argv);
        if (root.empty()) {
            std::printf("note: HijackLibs fixtures not found (run under ctest "
                        "or from inside the repo), skipping dataset tests\n");
        }
        HijackDataset ds = load_hijacklibs(root.empty() ? std::string(".")
                                                        : root);
        if (!root.empty()) check(ds.ok, "hijacklibs fixtures load");
        if (ds.ok) {
            check(ds.files_parsed == 3, "all three fixture files parse");
            check(ds.files_failed == 0, "no fixture fails");

            const HijackEntry* ver = ds.find("VERSION.DLL");
            check(ver != nullptr, "version.dll entry found (case-insensitive)");
            if (ver) {
                check(ver->vendor == "Microsoft", "version.dll vendor");
                check(!ver->vulnerable_executables.empty(),
                      "version.dll has vulnerable executables");
                // version.yml uses column-0 sequence items (microsoft style);
                // every VulnerableExecutables entry is Type: Sideloading.
                size_t sideload = 0, other = 0;
                for (const auto& v : ver->vulnerable_executables) {
                    if (v.type == "Sideloading") ++sideload;
                    else                         ++other;
                }
                check(sideload > 0, "version.dll lists Sideloading exes");
                check(other == 0, "version.dll lists no other vuln-exe types");
                check(!ver->expected_locations.empty(),
                      "version.dll has expected locations");
            }

            const HijackEntry* app = ds.find("apphelp.dll");
            check(app != nullptr, "apphelp entry found");
            if (app) {
                check(app->vendor == "Microsoft", "apphelp vendor");
                check(app->vulnerable_executables.size() == 3,
                      "apphelp lists 3 vulnerable executables");
                bool cat = false;
                for (const auto& loc : app->expected_locations)
                    if (loc == "%SYSTEM32%") cat = true;
                check(cat, "apphelp expects %SYSTEM32%");
            }

            // 3rd-party file uses the indented '- ' sequence style
            const HijackEntry* ktc = ds.find("kerneltracecontrol.dll");
            check(ktc != nullptr, "kerneltracecontrol entry found");
            if (ktc) {
                check(ktc->vendor == "ABBYY", "kerneltracecontrol vendor");
                check(ktc->vulnerable_executables.size() == 1,
                      "kerneltracecontrol lists 1 vulnerable executable");
                if (!ktc->vulnerable_executables.empty()) {
                    check(ktc->vulnerable_executables[0].type == "Sideloading",
                          "kerneltracecontrol exe type Sideloading");
                    check(!ktc->vulnerable_executables[0].sha256.empty(),
                          "kerneltracecontrol exe has SHA256");
                }
            }

            check(ds.find("no_such_dll.dll") == nullptr, "unknown lookup null");
        }
    }

    // 17. Phase 3 scoring: band caps, API-set blocker, dataset corroboration.
    {
        const KnownDllSet known = load_known_dlls();
        const std::string root =
            find_hijacklibs_root(argc, argv);
        HijackDataset ds = load_hijacklibs(root.empty() ? std::string(".")
                                                        : root);
        if (!root.empty()) check(ds.ok, "dataset loads for scoring");

        // reverse index: apphelp.yml documents compmgmtlauncher.exe etc.
        if (ds.ok) {
            const auto* ref = ds.find_vulnerable_exe("C:\\Windows\\System32\\sdbinst.exe");
            check(ref != nullptr, "sdbinst.exe indexed as vulnerable host");
            if (ref) {
                check(ref->dll == "apphelp.dll", "sdbinst maps to apphelp.dll");
                check(ref->type == "Sideloading", "sdbinst type Sideloading");
                check(ref->entry_index < ds.entries.size(), "entry index in range");
            }
            check(ds.count_vulnerable_exe("SDBINST.EXE") >= 1,
                  "count_vulnerable_exe is case-insensitive");
            check(ds.find_vulnerable_exe("not_a_host.exe") == nullptr,
                  "unknown host lookup null");

            // apphelp lists 3 executables -> fan-out credit available
            const HijackEntry* app = ds.find("apphelp.dll");
            check(app != nullptr && app->vulnerable_executables.size() == 3,
                  "apphelp fan-out = 3");
        }

        PeImage self = parse_pe_file(argv[0]);
        check(self.valid, "self parses for band checks");
        if (self.valid) {
            const ProtectionReport p = analyze_protections(self);
            const DynamicScan d = scan_dynamic_loads(self);

            // band caps hold on a real image with the dataset attached
            const Verdict v = judge_candidate(self, p, d, known, true, argv[0], ds.ok ? &ds : nullptr);
            check(v.bands.exploitability >= 0.0 && v.bands.exploitability <= 50.0,
                  "exploitability inside 0..50");
            check(v.bands.impact >= 0.0 && v.bands.impact <= 30.0,
                  "impact inside 0..30");
            check(v.bands.confidence >= 0.0 && v.bands.confidence <= 20.0,
                  "confidence inside 0..20");
            const double recomputed = v.bands.total() / 10.0;
            check(v.score == recomputed || (v.tier == Tier::NotApplicable && v.score == 0.0),
                  "score equals bands total / 10");
            check(v.score >= 0.0 && v.score <= 10.0, "score inside 0..10");
            // confidence never subtracts what it did not earn
            check(v.bands.confidence >= 8.0, "trusted image earns confidence >= 8");
        }

        // API-set DLLs are blocked regardless of how good everything else looks.
        if (self.valid) {
            const ProtectionReport p = analyze_protections(self);
            const DynamicScan d = scan_dynamic_loads(self);
            for (const char* name : {"C:\\x\\api-ms-win-core-file-l1-1-0.dll",
                                     "api-ms-win-core-file-l1-1-0.dll",
                                     "EXT-MS-WIN-UI-WINDOWSCOLORSYSTEM-L1-1-0.dll"}) {
                const Verdict v = judge_candidate(self, p, d, known, true, name, nullptr);
                check(v.tier == Tier::NotApplicable, "API-set DLL -> N-A");
                check(v.score == 0.0, "API-set DLL -> zero score");
                check(!v.blockers.empty() &&
                          v.blockers.front().find("API set") != std::string::npos,
                      "API-set blocker recorded");
            }
            // an ordinary DLL name must NOT trip the API-set blocker
            const Verdict ok = judge_candidate(self, p, d, known, true,
                                               "C:\\x\\version.dll", ds.ok ? &ds : nullptr);
            check(ok.tier != Tier::NotApplicable, "version.dll not API-set blocked");
        }

        // a documented target must outscore the same target undocumented
        // (dataset-dependent: skipped when the fixtures are absent)
        if (exists_system("C:\\Windows\\System32\\version.dll") && ds.ok) {
            PeImage vimg = parse_pe_file("C:\\Windows\\System32\\version.dll");
            if (vimg.valid) {
                const ProtectionReport p = analyze_protections(vimg);
                const DynamicScan d = scan_dynamic_loads(vimg);
                const Verdict with =
                    judge_candidate(vimg, p, d, known, true, "C:\\Windows\\System32\\version.dll",
                                    ds.ok ? &ds : nullptr);
                const Verdict without =
                    judge_candidate(vimg, p, d, known, true, "C:\\Windows\\System32\\version.dll",
                                    nullptr);
                check(with.documented_vulns > 0, "version.dll documented in dataset");
                check(with.score > without.score,
                      "dataset corroboration raises the score");
                check(with.bands.confidence >= without.bands.confidence,
                      "dataset corroboration raises confidence");
                check(with.tier == Tier::Real, "documented trusted target is Real");
            }
        }
    }

    // 18. Proxy generation (Phase 4): the emitters must mirror every export
    // shape (named, mangled, ordinal-only, forwarded, ordinal gaps), the
    // resource walker must lift RT_VERSION from a real binary, and the stomp
    // must patch TimeDateStamp in place without touching anything else.
    {
        PeImage img;
        img.valid = true;
        img.machine = 0x8664;
        img.is_dll = true;
        img.export_module = "fixture.dll";
        img.export_ordinal_base = 1;
        img.exports = {
            {"named1", 1, 0x1000, false, ""},
            {"?Mangled@@YAXXZ", 2, 0x1010, false, ""},
            {"", 5, 0x1020, false, ""},          // ordinal-only; gaps at 3, 4, 6
            {"fwd7", 7, 0, true, "KERNEL32.Sleep"},
        };

        ProxyOptions o;
        o.out_name = "fixture.dll";

        // ---- .def ----
        const std::string def = emit_def(img, o);
        check(def.find("LIBRARY \"fixture.dll\"") != std::string::npos,
              "def carries LIBRARY line");
        check(def.find("named1 = dw_stub_0 @1") != std::string::npos,
              "named export mapped with its ordinal");
        check(def.find("?Mangled@@YAXXZ = dw_stub_1 @2") != std::string::npos,
              "mangled name emitted verbatim");
        check(def.find("\"?Mangled") == std::string::npos,
              "mangled name never quoted (quotes become literal)");
        check(def.find("dw_stub_2 @5 NONAME") != std::string::npos,
              "ordinal-only export via NONAME");
        check(def.find("fwd7 = dw_stub_3 @7") != std::string::npos,
              "forwarded export mirrored by name + ordinal");
        check(def.find(" @3") == std::string::npos &&
              def.find(" @4") == std::string::npos &&
              def.find(" @6") == std::string::npos,
              "ordinal gaps are not invented");

        // ---- MASM stubs ----
        const std::string asmx = emit_asm(img);
        check(asmx.find("EXTERN g_table:QWORD") != std::string::npos,
              "x64 table extern");
        check(asmx.find("jmp QWORD PTR [g_table]") != std::string::npos,
              "stub 0 jumps through the table");
        check(asmx.find("jmp QWORD PTR [g_table+8]") != std::string::npos,
              "stub 1 offset 8");
        check(asmx.find("jmp QWORD PTR [g_table+24]") != std::string::npos,
              "stub 3 offset 24");

        PeImage img86 = img;
        img86.machine = 0x014C;
        const std::string asmn = emit_asm(img86);
        check(asmn.find("EXTERN _g_table:DWORD") != std::string::npos,
              "x86 table extern");
        check(asmn.find("jmp DWORD PTR [_g_table+12]") != std::string::npos,
              "x86 stub 3 offset 12");
        check(asmn.find("_dw_stub_0 PROC") != std::string::npos,
              "x86 labels carry the C underscore");

        // ---- resolver / payload variants ----
        o.payload = PayloadKind::MessageBox;
        const std::string cpp_mb = emit_cpp(img, o);
        check(cpp_mb.find("BOOL APIENTRY DllMain") != std::string::npos,
              "DllMain emitted");
        check(cpp_mb.find("GetProcAddress(g_real, \"named1\")") != std::string::npos,
              "named export resolved by name");
        check(cpp_mb.find("MAKEINTRESOURCE(5)") != std::string::npos,
              "ordinal-only export resolved by ordinal");
        check(cpp_mb.find("MessageBoxW") != std::string::npos,
              "MessageBox payload emitted");
        check(cpp_mb.find("#pragma comment(lib, \"user32.lib\")") != std::string::npos,
              "MessageBox payload pulls in user32.lib");
        check(cpp_mb.find("GetSystemDirectoryA") != std::string::npos,
              "System32 default load path");
        check(cpp_mb.find("return FALSE") != std::string::npos,
              "resolve failure fails loud");

        o.payload = PayloadKind::Shellcode;
        o.shellcode = {0x90, 0xC3};
        const std::string cpp_sc = emit_cpp(img, o);
        check(cpp_sc.find("VirtualAlloc") != std::string::npos,
              "shellcode runner allocates");
        check(cpp_sc.find("0x90, 0xC3") != std::string::npos,
              "shellcode bytes embedded");
        check(cpp_sc.find("VirtualProtect") != std::string::npos,
              "shellcode runner flips to executable");
        check(cpp_sc.find("user32.lib") == std::string::npos,
              "shellcode payload does not pull user32");

        // ---- PE payload kind + proof box (guide wizard modes) ----
        {
            ProxyOptions pe = o;
            pe.payload = PayloadKind::PeFile;
            pe.pe_payload = {0x4D, 0x5A, 0x90, 0x00};
            pe.pe_is_dll = false;
            const std::string cpp_pe = emit_cpp(img, pe);
            check(cpp_pe.find("kPePayload") != std::string::npos,
                  "PE payload bytes embedded");
            check(cpp_pe.find("GetTempPathW") != std::string::npos &&
                      cpp_pe.find("GetTempFileNameW") != std::string::npos,
                  "PE payload drops to %TEMP%");
            check(cpp_pe.find("CreateProcessW") != std::string::npos &&
                      cpp_pe.find("LoadLibraryW") == std::string::npos,
                  "EXE payload launches detached");
            pe.pe_is_dll = true;
            const std::string cpp_pedll = emit_cpp(img, pe);
            check(cpp_pedll.find("LoadLibraryW") != std::string::npos,
                  "DLL payload uses LoadLibrary");

            ProxyOptions pb = o;
            pb.payload = PayloadKind::Shellcode;
            pb.shellcode = {0x90, 0xC3};
            pb.proof_box = true;
            const std::string cpp_pb = emit_cpp(img, pb);
            check(cpp_pb.find("MessageBoxW") != std::string::npos &&
                      cpp_pb.find("L\"deepwater\"") != std::string::npos,
                  "proof box emitted before a non-MessageBox payload");
            check(cpp_pb.find("VirtualAlloc") != std::string::npos,
                  "payload still runs after the proof box");
            check(cpp_pb.find("user32.lib") != std::string::npos,
                  "proof box pulls user32");

            ProxyOptions nb = o;
            nb.payload = PayloadKind::Shellcode;
            nb.shellcode = {0x90, 0xC3};
            nb.proof_box = false;
            const std::string cpp_nb = emit_cpp(img, nb);
            check(cpp_nb.find("MessageBoxW") == std::string::npos,
                  "no proof box when disabled (default unchanged)");
        }

        o.payload = PayloadKind::Custom;
        o.payload_source = "int fired = 1; (void)fired;";
        check(emit_cpp(img, o).find("#include \"payload.inc\"") != std::string::npos,
              "custom payload includes payload.inc");

        o.payload = PayloadKind::MessageBox;
        o.defer = true;
        check(emit_cpp(img, o).find("CreateThreadpoolWork") != std::string::npos,
              "thread-pool deferral emitted");
        o.defer = false;
        check(emit_cpp(img, o).find("CreateThreadpoolWork") == std::string::npos,
              "no thread pool when payload is direct");

        o.real_path = "C:\\x\\orig.dll";
        check(emit_cpp(img, o).find("C:\\\\x\\\\orig.dll") != std::string::npos,
              "--real path is C-string escaped");
        o.real_path.clear();

        o.payload = PayloadKind::None;
        check(emit_cpp(img, o).find("MessageBoxW") == std::string::npos,
              "payload none emits no payload code");

        // ---- .res writer (layout reverse-engineered from rc.exe output) ----
        VersionResource vr;
        vr.found = true;
        vr.language = 0x409;
        vr.resource_id = 1;
        vr.bytes.assign(16, 0);
        const std::vector<uint8_t> res = emit_res(vr);
        check(res.size() == 32 + 32 + 16, "res = preamble + header + data");
        check(res[4] == 0x20, "preamble HeaderSize 0x20");
        check(res[36] == 0x20 && res[37] == 0 && res[38] == 0 && res[39] == 0,
              "record HeaderSize 0x20");
        check(res[40] == 0xFF && res[41] == 0xFF && res[42] == 16,
              "type ordinal 16 (RT_VERSION)");
        check(res[44] == 0xFF && res[45] == 0xFF && res[46] == 1,
              "name ordinal 1");
        check(res[52] == 0x30 && res[53] == 0x00,
              "constant word at +20 as rc.exe writes it");
        check(res[54] == 0x09 && res[55] == 0x04,
              "language 0x409 at header +22");
        check(res[64] == 0 && res[79] == 0, "data roundtrips after the header");
        {
            VersionResource odd;
            odd.found = true;
            odd.language = 0x409;
            odd.bytes.assign(65, 0x41);
            const std::vector<uint8_t> rodd = emit_res(odd);
            check(rodd.size() == 32 + 32 + 68, "odd data padded to DWORD");
            check(rodd[32] == 65 && rodd[33] == 0, "DataSize is the unpadded size");
            check(rodd.back() == 0, "pad bytes are zero");
        }

        // ---- project write from the synthetic image: ordinal-only exports
        // must pass validation (empty name is legal, it means NONAME) ----
        {
            namespace fsx = std::filesystem;
            std::error_code ec;
            const fsx::path out = fsx::temp_directory_path(ec) / "deepwater_proxy_synth";
            if (!ec) {
                ProxyOptions po;
                po.out_dir = out.string();
                po.out_name = "fixture.dll";
                po.payload = PayloadKind::None;
                po.clone_version = false;
                ProxyProject proj = write_proxy_project(img, po);
                check(proj.ok, "synthetic project with ordinal-only export writes");
                if (proj.ok) {
                    check(proj.def_text.find("NONAME") != std::string::npos,
                          "project .def keeps the NONAME entry");
                    check(!proj.version_cloned, "no version resource: clone reports false");
                }
                fsx::remove_all(out, ec);
            }
        }

        // ---- resource walk against the real system binary ----
        if (exists_system("C:\\Windows\\System32\\version.dll")) {
            PeImage v = parse_pe_file("C:\\Windows\\System32\\version.dll");
            check(v.valid, "version.dll parses for the resource walk");
            if (v.valid) {
                VersionResource rv = extract_version_resource(v);
                check(rv.found, "RT_VERSION extracted from version.dll");
                if (rv.found) {
                    check(rv.bytes.size() > 100, "version blob is non-trivial");
                    std::string u16;
                    for (char c : std::string("VS_VERSION_INFO")) {
                        u16 += c;
                        u16 += '\0';
                    }
                    check(std::search(rv.bytes.begin(), rv.bytes.end(),
                                      u16.begin(), u16.end()) != rv.bytes.end(),
                          "blob carries the VS_VERSION_INFO key");
                    check(rv.language == 0x409, "version.dll language is en-US");
                }
            }
        }
        // negative: an image with no resource directory reports absence
        {
            PeImage self = parse_pe_file(argv[0]);
            if (self.valid && self.resource_dir.rva == 0) {
                VersionResource none = extract_version_resource(self);
                check(!none.found && !none.error.empty(),
                      "no-resource image reports absence");
            }
        }

        // ---- timestamp stomp round-trip on a temp copy ----
        {
            namespace fsx = std::filesystem;
            const char* src = exists_system("C:\\Windows\\System32\\version.dll")
                                  ? "C:\\Windows\\System32\\version.dll"
                                  : argv[0];
            std::error_code ec;
            const fsx::path tmp = fsx::temp_directory_path(ec) / "deepwater_stomp_test.dll";
            if (!ec) {
                fsx::copy_file(src, tmp, fsx::copy_options::overwrite_existing, ec);
                if (!ec) {
                    const PeImage before = parse_pe_file(tmp.string());
                    check(before.valid, "temp copy parses");
                    std::string err;
                    check(stomp_timestamp(tmp.string(), 0xDEADBEEF, err) && err.empty(),
                          "stomp succeeds on a PE file");
                    const PeImage after = parse_pe_file(tmp.string());
                    check(after.valid && after.timestamp == 0xDEADBEEF,
                          "TimeDateStamp patched to the requested value");
                    check(before.bytes.size() == after.bytes.size(),
                          "stomp does not resize the file");
                    const PeImage orig = parse_pe_file(src);
                    check(orig.valid && orig.timestamp == before.timestamp,
                          "source file untouched by stomp");

                    std::string e1;
                    check(!stomp_timestamp("Z:\\no\\such\\file.dll", 1, e1) &&
                              !e1.empty(),
                          "stomp fails loud on a missing file");
                    const fsx::path txt =
                        fsx::temp_directory_path(ec) / "deepwater_stomp_notpe.txt";
                    {
                        std::ofstream tf(txt);
                        tf << "hello";
                    }
                    std::string e2;
                    check(!stomp_timestamp(txt.string(), 1, e2) && !e2.empty(),
                          "stomp rejects non-PE files");
                    fsx::remove(tmp, ec);
                    fsx::remove(txt, ec);
                }
            }
        }

        // ---- full project write against the real binary ----
        if (exists_system("C:\\Windows\\System32\\version.dll")) {
            PeImage v = parse_pe_file("C:\\Windows\\System32\\version.dll");
            if (v.valid) {
                namespace fsx = std::filesystem;
                std::error_code ec;
                const fsx::path out = fsx::temp_directory_path(ec) / "deepwater_proxy_test";
                if (!ec) {
                    ProxyOptions po;
                    po.out_dir = out.string();
                    po.out_name = "version.dll";
                    po.payload = PayloadKind::Custom;
                    po.payload_source = "int fired = 1; (void)fired;\n";
                    po.deepwater_exe = argv[0];
                    ProxyProject proj = write_proxy_project(v, po);
                    check(proj.ok, "proxy project writes to disk");
                    if (proj.ok) {
                        check(proj.version_cloned, "version resource cloned");
                        check(proj.files.size() >= 6, "def+asm+cpp+inc+res+bat written");
                        check(fsx::exists(out / "proxy.res"),
                              "proxy.res written directly (no rc.exe)");
                        check(!fsx::exists(out / "proxy.rc") &&
                                  !fsx::exists(out / "version.bin"),
                              "no .rc/.bin leftovers from the old pipeline");
                        std::ifstream df(out / "proxy.def");
                        std::string def_txt((std::istreambuf_iterator<char>(df)),
                                            std::istreambuf_iterator<char>());
                        check(def_txt == proj.def_text, "on-disk .def matches emitter");
                        std::ifstream bf(out / "build.bat");
                        std::string bat((std::istreambuf_iterator<char>(bf)),
                                        std::istreambuf_iterator<char>());
                        char tss[16];
                        std::snprintf(tss, sizeof tss, "0x%08X", v.timestamp);
                        check(bat.find("stomp") != std::string::npos,
                              "build.bat carries the stomp step");
                        check(bat.find(tss) != std::string::npos,
                              "build.bat embeds the original timestamp");
                        check(bat.find("vcvars64.bat") != std::string::npos,
                              "x64 target builds through vcvars64");
                        check(bat.find("ml64") != std::string::npos,
                              "x64 target assembles with ml64");

                        ProxyOptions bad = po;
                        bad.payload = PayloadKind::Shellcode;  // no bytes
                        ProxyProject bp = write_proxy_project(v, bad);
                        check(!bp.ok && !bp.error.empty(),
                              "shellcode without bytes fails loud");

                        ProxyOptions bn = po;
                        bn.out_name = "sub\\x.dll";
                        ProxyProject np = write_proxy_project(v, bn);
                        check(!np.ok && !np.error.empty(),
                              "path-separating out_name rejected");
                    }
                    fsx::remove_all(out, ec);
                }
            }
        }
    }

    // 19. EXE->DLL conversion (Phase 5): the stub/bridge bytes must match
    // the documented instruction sequences for both machines, the export
    // directory must be self-consistent, the checksum algorithm must
    // reproduce a real binary's stored value, and the full conversion must
    // round-trip through the parser with every invariant intact.
    {
        auto rd32 = [](const std::vector<uint8_t>& v, size_t off) {
            uint32_t x = 0;
            std::memcpy(&x, v.data() + off, 4);
            return x;
        };
        auto rd16 = [](const std::vector<uint8_t>& v, size_t off) {
            uint16_t x = 0;
            std::memcpy(&x, v.data() + off, 2);
            return x;
        };
        auto cstr = [](const std::vector<uint8_t>& v, size_t off) {
            std::string s;
            while (off < v.size() && v[off] != 0) s.push_back(static_cast<char>(v[off++]));
            return s;
        };
        auto guard_flags = [](const PeImage& im) -> uint32_t {
            if (im.load_config_dir.rva == 0) return 0xFFFFFFFFu;
            const auto off = im.rva_to_offset(im.load_config_dir.rva);
            if (!off) return 0xFFFFFFFFu;
            const size_t gfo = im.pe32_plus ? 144 : 88;
            if (static_cast<uint64_t>(*off) + gfo + 4 > im.bytes.size())
                return 0xFFFFFFFFu;
            uint32_t v = 0;
            std::memcpy(&v, im.bytes.data() + *off + gfo, 4);
            return v;
        };
        auto checksum_off = [](const std::vector<uint8_t>& b) -> size_t {
            uint32_t lf = 0;
            std::memcpy(&lf, b.data() + 0x3C, 4);
            return static_cast<size_t>(lf) + 4 + 20 + 64;
        };

        // ---- pure: x64 stub content ----
        std::vector<uint8_t> c64;
        StubLayout l64;
        std::string err;
        const bool ok64 = build_stub_content(true, 0x8664, 0xF000, 0x7E10,
                                             0x39FF239A, "where.dll", c64,
                                             l64, err);
        check(ok64, "x64 stub content builds");
        if (ok64) {
            check(c64.size() == l64.size, "layout size matches content");
            check(c64[l64.entry_off] == 0xB8 && c64[l64.entry_off + 1] == 0x01 &&
                      c64[l64.entry_off + 5] == 0xC3,
                  "x64 entry: mov eax,1; ret");
            check(c64[l64.bridge_off] == 0x48 && c64[l64.bridge_off + 1] == 0x83 &&
                      c64[l64.bridge_off + 2] == 0xEC && c64[l64.bridge_off + 3] == 0x08,
                  "x64 bridge aligns the stack (sub rsp,8)");
            check(c64[l64.bridge_off + 4] == 0xE8, "x64 bridge calls OEP");
            const int32_t rel = static_cast<int32_t>(
                static_cast<int64_t>(0x7E10) -
                static_cast<int64_t>(0xF000 + l64.bridge_off + 9));
            int32_t got = 0;
            std::memcpy(&got, c64.data() + l64.bridge_off + 5, 4);
            check(got == rel, "x64 bridge rel32 targets the OEP");
            check(c64[l64.bridge_off + 9] == 0x48 &&
                      c64[l64.bridge_off + 10] == 0x83 &&
                      c64[l64.bridge_off + 11] == 0xC4 &&
                      c64[l64.bridge_off + 12] == 0x08,
                  "x64 bridge restores the stack");
            check(c64[l64.bridge_off + 13] == 0xC3, "x64 bridge returns");

            // export directory self-consistency
            check(rd32(c64, l64.table_off + 4) == 0x39FF239A,
                  "export TimeDateStamp mirrors the file's");
            check(rd32(c64, l64.table_off + 16) == 1 &&
                      rd32(c64, l64.table_off + 20) == 1 &&
                      rd32(c64, l64.table_off + 24) == 1,
                  "single export, ordinal base 1");
            check(cstr(c64, l64.dllname_off) == "where.dll",
                  "export module name carried");
            check(cstr(c64, l64.expname_off) == "OEP", "export name is OEP");
            check(rd32(c64, l64.table_off + 12) == 0xF000 + l64.dllname_off,
                  "Name RVA points at the module string");
            check(rd32(c64, l64.eat_off) == 0xF000 + l64.bridge_off,
                  "EAT points at the bridge");
            check(rd32(c64, l64.names_off) == 0xF000 + l64.expname_off,
                  "name pointer points at OEP");
            check(rd16(c64, l64.ords_off) == 0, "ordinal index 0");
        }

        // ---- pure: x86 stub content ----
        std::vector<uint8_t> c86;
        StubLayout l86;
        const bool ok86 = build_stub_content(false, 0x014C, 0xC000, 0x6BF0,
                                             0xE012818A, "w.dll", c86, l86, err);
        check(ok86, "x86 stub content builds");
        if (ok86) {
            check(c86[l86.entry_off] == 0xB8 && c86[l86.entry_off + 1] == 0x01 &&
                      c86[l86.entry_off + 5] == 0xC2 && c86[l86.entry_off + 6] == 0x0C &&
                      c86[l86.entry_off + 7] == 0x00,
                  "x86 entry: mov eax,1; ret 12 (stdcall DllMain)");
            check(c86[l86.bridge_off] == 0xE8, "x86 bridge calls OEP");
            const int32_t rel86 = static_cast<int32_t>(
                static_cast<int64_t>(0x6BF0) -
                static_cast<int64_t>(0xC000 + l86.bridge_off + 5));
            int32_t got86 = 0;
            std::memcpy(&got86, c86.data() + l86.bridge_off + 1, 4);
            check(got86 == rel86, "x86 bridge rel32 targets the OEP");
            check(c86[l86.bridge_off + 5] == 0xC2 && c86[l86.bridge_off + 6] == 0x10 &&
                      c86[l86.bridge_off + 7] == 0x00,
                  "x86 bridge ret 16 (rundll32 stdcall)");
            check(rd32(c86, l86.eat_off) == 0xC000 + l86.bridge_off,
                  "x86 EAT points at the bridge");
        }

        // unsupported machine fails loud
        std::vector<uint8_t> cx;
        StubLayout lx;
        check(!build_stub_content(true, 0xAA64, 0x1000, 0x2000, 0, "x.dll",
                                  cx, lx, err) &&
                  !err.empty(),
              "unsupported machine fails loud");

        // ---- checksum calibration on real binaries ----
        if (exists_system(argv[0])) {
            const PeImage self = parse_pe_file(argv[0]);
            if (self.valid && self.checksum != 0) {
                check(pe_checksum(self.bytes, checksum_off(self.bytes)) ==
                          self.checksum,
                      "checksum algorithm reproduces this binary's stored value");
            }
        }
        if (exists_system("C:\\Windows\\System32\\where.exe")) {
            const PeImage w = parse_pe_file("C:\\Windows\\System32\\where.exe");
            check(w.valid && pe_checksum(w.bytes, checksum_off(w.bytes)) == w.checksum,
                  "checksum calibrated against where.exe");
        }

        // ---- full conversion on the real binary ----
        if (exists_system("C:\\Windows\\System32\\where.exe")) {
            namespace fsx = std::filesystem;
            std::error_code ec;
            const fsx::path out =
                fsx::temp_directory_path(ec) / "deepwater_convert_test.dll";
            if (!ec) {
                fsx::remove(out, ec);
                const PeImage orig = parse_pe_file("C:\\Windows\\System32\\where.exe");
                check(orig.valid, "where.exe parses for conversion");
                const bool had_cfg =
                    orig.has_dll_characteristic(kDllCharGuardCf);
                const uint32_t orig_gf = guard_flags(orig);

                ConvertOptions co;
                co.in_path  = "C:\\Windows\\System32\\where.exe";
                co.out_path = out.string();
                PeImage work = orig;
                const ConvertResult cr = convert_exe_to_dll(work, co);
                if (!cr.ok) std::printf("      convert error: %s\n", cr.error.c_str());
                check(cr.ok, "conversion succeeds");
                if (cr.ok) {
                    bool cfg_note = false, tls_note = false;
                    for (const auto& n : cr.notes) {
                        if (n.find("CFG neutralized") != std::string::npos)
                            cfg_note = true;
                        if (n.find("TLS") != std::string::npos) tls_note = true;
                    }
                    check(cfg_note, "CFG neutralization is reported");
                    check(!tls_note, "no TLS note when there is no TLS");
                    check(cr.cfg_neutralized, "cfg_neutralized flag set");
                    check(cr.oep_rva == orig.entry_rva, "OEP preserved");

                    // write the artifact and reparse it
                    {
                        std::ofstream f(out, std::ios::binary | std::ios::trunc);
                        f.write(reinterpret_cast<const char*>(work.bytes.data()),
                                static_cast<std::streamsize>(work.bytes.size()));
                    }
                    const PeImage back = parse_pe_file(out.string());
                    check(back.valid, "converted DLL parses");
                    if (back.valid) {
                        check(back.is_dll &&
                                  back.has_characteristic(kImageFileDll),
                              "IMAGE_FILE_DLL set");
                        check(back.has_characteristic(kImageFileExecutableImage),
                              "EXECUTABLE_IMAGE kept");
                        check(back.entry_rva == cr.entry_rva &&
                                  cr.entry_rva == cr.section_rva,
                              "entry points at the injected stub");
                        check(back.timestamp == orig.timestamp,
                              "TimeDateStamp preserved (in-place edit)");
                        check(back.basereloc_dir.rva == orig.basereloc_dir.rva,
                              "relocations kept");

                        const Section* stub = nullptr;
                        for (const auto& s : back.sections) {
                            if (s.name == ".dwstub") stub = &s;
                        }
                        check(stub != nullptr, ".dwstub section present");
                        if (stub) {
                            check(stub->characteristics == 0x60000060,
                                  "stub section is code+data, R-X");
                            check(stub->virtual_address == cr.section_rva,
                                  "stub section RVA matches the result");
                            check(back.size_of_image >=
                                      stub->virtual_address + stub->virtual_size,
                                  "SizeOfImage covers the new section");
                        }

                        check(back.exports.size() == 1, "exactly one export");
                        if (!back.exports.empty()) {
                            const ExportEntry& e = back.exports[0];
                            check(e.name == "OEP" && e.ordinal == 1 &&
                                      !e.forwarded,
                                  "export is OEP @1, not a forwarder");
                            if (stub) {
                                check(e.rva >= stub->virtual_address &&
                                          e.rva < stub->virtual_address +
                                                      stub->virtual_size,
                                      "export RVA lands inside .dwstub");
                            }
                        }

                        check(pe_checksum(back.bytes, checksum_off(back.bytes)) ==
                                  back.checksum,
                              "stored checksum matches a fresh computation");
                        check(back.checksum != orig.checksum,
                              "checksum changed with the content");

                        check(!back.has_dll_characteristic(kDllCharGuardCf) ||
                                  !had_cfg,
                              "GuardCF dllchar bit cleared");
                        const uint32_t gf_now = guard_flags(back);
                        check(gf_now == 0,
                              "load-config GuardFlags zeroed");

                        // original file untouched; first section bytes intact
                        const PeImage reread =
                            parse_pe_file("C:\\Windows\\System32\\where.exe");
                        check(reread.valid &&
                                  reread.timestamp == orig.timestamp &&
                                  reread.bytes.size() == orig.bytes.size(),
                              "input file untouched by conversion");
                        if (!orig.sections.empty() && !back.sections.empty()) {
                            const Section& s0 = orig.sections[0];
                            const Section& b0 = back.sections[0];
                            check(s0.raw_offset == b0.raw_offset &&
                                      std::memcmp(orig.bytes.data() + s0.raw_offset,
                                                  back.bytes.data() + b0.raw_offset,
                                                  64) == 0,
                                  "section data outside the headers is byte-identical");
                        }
                        check(back.bytes.size() > orig.bytes.size(),
                              "file grew by the stub section");
                    }
                }

                // ---- keep-cfg variant ----
                fsx::remove(out, ec);
                ConvertOptions kc = co;
                kc.keep_cfg = true;
                PeImage work2 = orig;
                const ConvertResult cr2 = convert_exe_to_dll(work2, kc);
                check(cr2.ok && !cr2.cfg_neutralized,
                      "keep-cfg conversion succeeds without neutralizing");
                if (cr2.ok) {
                    check(work2.has_dll_characteristic(kDllCharGuardCf),
                          "keep-cfg leaves the GuardCF dllchar bit set");
                    // GuardFlags untouched: still the original value
                    PeImage probe = orig;
                    ConvertOptions noop = kc;
                    noop.keep_cfg = true;
                    (void)convert_exe_to_dll(probe, noop);
                    check(guard_flags(probe) == orig_gf,
                          "keep-cfg leaves load-config GuardFlags untouched");
                }

                // ---- validation failures (fail loud) ----
                {
                    PeImage dll = parse_pe_file("C:\\Windows\\System32\\version.dll");
                    ConvertOptions vco;
                    vco.in_path = "C:\\Windows\\System32\\version.dll";
                    vco.out_path = out.string();
                    const ConvertResult r1 = convert_exe_to_dll(dll, vco);
                    check(!r1.ok && r1.error.find("already a DLL") != std::string::npos,
                          "already-a-DLL input refused");
                }
                {
                    PeImage nr = parse_pe_file("C:\\Windows\\System32\\where.exe");
                    nr.relocs_stripped = true;
                    nr.basereloc_dir = PeImage::Dir{};
                    ConvertOptions nco;
                    nco.in_path = "x.exe";
                    nco.out_path = out.string();
                    const ConvertResult r2 = convert_exe_to_dll(nr, nco);
                    check(!r2.ok && r2.error.find("relocation") != std::string::npos,
                          "stripped relocations refused (fail loud)");
                }
                {
                    PeImage ex = parse_pe_file("C:\\Windows\\System32\\where.exe");
                    ex.export_dir = PeImage::Dir{1, 1};
                    ConvertOptions eco;
                    eco.in_path = "x.exe";
                    eco.out_path = out.string();
                    const ConvertResult r3 = convert_exe_to_dll(ex, eco);
                    check(!r3.ok &&
                              r3.error.find("export directory") != std::string::npos,
                          "pre-existing export directory refused");
                }
                {
                    PeImage mc = parse_pe_file("C:\\Windows\\System32\\where.exe");
                    mc.machine = 0xAA64;
                    ConvertOptions mco;
                    mco.in_path = "x.exe";
                    mco.out_path = out.string();
                    const ConvertResult r4 = convert_exe_to_dll(mc, mco);
                    check(!r4.ok &&
                              r4.error.find("unsupported machine") != std::string::npos,
                          "unsupported machine refused");
                }
                {
                    PeImage sl = parse_pe_file("C:\\Windows\\System32\\where.exe");
                    ConvertOptions sco;
                    sco.in_path = out.string();
                    sco.out_path = out.string();
                    const ConvertResult r5 = convert_exe_to_dll(sl, sco);
                    check(!r5.ok &&
                              r5.error.find("overwrite the input") != std::string::npos,
                          "refuses to overwrite the input path");
                }
                {
                    PeImage hd = parse_pe_file("C:\\Windows\\System32\\where.exe");
                    ConvertOptions hco;
                    hco.in_path = "x.exe";
                    hco.out_path = "";
                    const ConvertResult r6 = convert_exe_to_dll(hd, hco);
                    check(!r6.ok && r6.error.find("output path") != std::string::npos,
                          "missing output path refused");
                }
                {
                    PeImage sh = parse_pe_file("C:\\Windows\\System32\\where.exe");
                    sh.size_of_headers = 600;  // below the section-table end
                    ConvertOptions sho;
                    sho.in_path = "x.exe";
                    sho.out_path = out.string();
                    const ConvertResult r7 = convert_exe_to_dll(sh, sho);
                    check(!r7.ok &&
                              r7.error.find("slack") != std::string::npos,
                          "no header slack refused");
                }
                {
                    PeImage tls = parse_pe_file("C:\\Windows\\System32\\where.exe");
                    tls.tls_dir = PeImage::Dir{0x1000, 40};
                    ConvertOptions tco;
                    tco.in_path = "x.exe";
                    tco.out_path = out.string();
                    const ConvertResult r8 = convert_exe_to_dll(tls, tco);
                    bool has_tls_note = false;
                    for (const auto& n : r8.notes) {
                        if (n.find("TLS directory present") != std::string::npos)
                            has_tls_note = true;
                    }
                    check(r8.ok && has_tls_note,
                          "TLS directory produces the documented note");
                }
                fsx::remove(out, ec);
            }
        }
    }

    // 20. build orchestration (Phase 6): toolchain discovery, vcvars
    // environment capture, child-process execution, project metadata
    // (manifest + inference fallback), and full one-button builds of a
    // generated proxy project — the artifact must come back a valid DLL
    // with the mirrored export surface and the stomped timestamp.
    {
        // ---- MSVC discovery ----
        const MsvcToolchain msvc = detect_msvc(true);
        check(msvc.found, "MSVC discovered via vswhere");
        if (msvc.found) {
            check(!msvc.vswhere.empty() && exists_system(msvc.vswhere.c_str()),
                  "vswhere path recorded and real");
            check(exists_system(msvc.vcvars.c_str()), "vcvars64.bat present");
            check(msvc.describe().find("MSVC") != std::string::npos,
                  "describe() names the toolset");
        }
        const MsvcToolchain msvc32 = detect_msvc(false);
        check(msvc32.found && exists_system(msvc32.vcvars.c_str()),
              "vcvars32.bat present for x86 projects");

        // ---- MinGW discovery: either every piece is real, or the absence
        // carries a reason (this host may have neither) ----
        {
            const MingwToolchain g = detect_mingw(true);
            if (g.found) {
                check(exists_system(g.gcc.c_str()) && exists_system(g.gxx.c_str()),
                      "MinGW gcc+g++ paths are real");
                check(g.x64 && g.machine.find("x86_64") != std::string::npos,
                      "requested x64 toolchain reports x86_64");
                check(g.describe().find("MinGW") != std::string::npos,
                      "describe() names the toolchain");
            } else {
                check(!g.error.empty(), "MinGW absence carries a reason");
            }
        }

        // ---- vcvars environment capture ----
        if (msvc.found) {
            std::vector<std::pair<std::string, std::string>> env;
            std::string err;
            check(capture_vcvars_env(msvc.vcvars, env, err),
                  "vcvars environment captured");
            check(!env_get(env, "VCToolsInstallDir").empty(),
                  "VCToolsInstallDir marker present");
            check(!env_get(env, "PATH").empty() && !env_get(env, "INCLUDE").empty(),
                  "PATH and INCLUDE present in the capture");
            check(!find_in_env_path(env, "cl.exe").empty(),
                  "cl.exe resolvable from the captured PATH");
            check(!find_in_env_path(env, "link.exe").empty(),
                  "link.exe resolvable from the captured PATH");

            std::vector<std::pair<std::string, std::string>> env2;
            check(!capture_vcvars_env("Z:\\no\\such\\vcvars64.bat", env2, err) &&
                      !err.empty(),
                  "bogus vcvars path fails loud");

            const std::wstring blk = make_env_block(env);
            check(blk.size() > 2 && blk[blk.size() - 1] == L'\0' &&
                      blk[blk.size() - 2] == L'\0',
                  "environment block is double-NUL terminated");
        }

        // ---- run_cmd: exit codes, output capture, spawn failure ----
        {
            const RunResult r1 =
                run_cmd("cmd.exe", "/c \"echo hello& exit /b 7\"", ".", {});
            check(r1.started && r1.exit_code == 7,
                  "run_cmd captures the child's exit code");
            check(r1.output.find("hello") != std::string::npos,
                  "run_cmd captures merged stdout+stderr");
            const RunResult r2 = run_cmd("Z:\\no\\such\\tool.exe", "", ".", {});
            check(!r2.started && !r2.error.empty(),
                  "run_cmd fails loud on a missing executable");
        }

        // ---- project metadata + one-button build ----
        if (exists_system("C:\\Windows\\System32\\version.dll")) {
            PeImage v = parse_pe_file("C:\\Windows\\System32\\version.dll");
            if (v.valid) {
                namespace fsx = std::filesystem;
                std::error_code ec;
                const fsx::path out =
                    fsx::temp_directory_path(ec) / "deepwater_build_test";
                if (!ec) {
                    fsx::remove_all(out, ec);
                    ProxyOptions po;
                    po.out_dir = out.string();
                    po.out_name = "version.dll";
                    po.payload = PayloadKind::None;
                    po.deepwater_exe = argv[0];
                    const ProxyProject proj = write_proxy_project(v, po);
                    check(proj.ok, "project writes for the build");
                    if (proj.ok) {
                        // manifest round-trip
                        const ProjectMeta m = read_project_meta(out.string());
                        check(m.found && m.source == "manifest",
                              "manifest discovered");
                        check(m.out_name == "version.dll", "manifest out= carried");
                        check(m.arch == "x64", "manifest arch= carried");
                        check(m.have_ts && m.ts == v.timestamp,
                              "manifest ts= matches the target");
                        check(m.payload == "none", "manifest payload= carried");

                        // inference when the manifest is gone (pre-Phase-6
                        // projects) — out from the .def, arch from the asm,
                        // ts from build.bat
                        fsx::remove(out / "deepwater.project", ec);
                        std::string ierr;
                        const ProjectMeta inf = infer_project(out.string(), ierr);
                        check(inf.found && inf.source == "inferred",
                              "inference kicks in without a manifest");
                        check(inf.out_name == "VERSION.dll",
                              "inferred out <- def LIBRARY (module case kept)");
                        check(inf.arch == "x64", "inferred arch <- asm EXTERN");
                        check(inf.have_ts && inf.ts == v.timestamp,
                              "inferred ts <- build.bat");

                        // a directory that is not a project fails loud
                        const fsx::path emptyd = out / "notaproject";
                        fsx::create_directories(emptyd, ec);
                        std::string e2;
                        const ProjectMeta none =
                            infer_project(emptyd.string(), e2);
                        check(!none.found &&
                                  e2.find("not a deepwater proxy project") !=
                                      std::string::npos,
                              "inference refuses a non-project directory");

                        // regenerate so the build runs the manifest path
                        const ProxyProject again = write_proxy_project(v, po);
                        check(again.ok, "project regenerates with the manifest");

                        const MsvcToolchain ms = detect_msvc(true);
                        if (ms.found) {
                            // --no-stomp first: link's own timestamp must
                            // survive (proves the flag is wired)
                            BuildOptions ns;
                            ns.dir = out.string();
                            ns.no_stomp = true;
                            const BuildResult nr = build_project(ns);
                            if (!nr.ok)
                                std::printf("      no-stomp build error: %s\n",
                                            nr.error.c_str());
                            check(nr.ok, "--no-stomp build succeeds");
                            if (nr.ok) {
                                const PeImage nb = parse_pe_file(nr.dll_path);
                                check(nb.valid && nb.timestamp != v.timestamp,
                                      "no-stomp leaves the linker's timestamp");
                            }

                            // the real build: stomp on
                            BuildOptions bo;
                            bo.dir = out.string();
                            const BuildResult br = build_project(bo);
                            if (!br.ok) {
                                std::printf("      build error: %s\n",
                                            br.error.c_str());
                                if (!br.steps.empty())
                                    std::printf("      last step: %s\n%s\n",
                                                br.steps.back().label.c_str(),
                                                br.steps.back().output.c_str());
                            }
                            check(br.ok, "one-button build succeeds");
                            check(br.toolchain.find("MSVC") != std::string::npos,
                                  "toolchain reported");
                            if (br.ok) {
                                check(br.steps.size() == 3,
                                      "three child steps (cl / ml64 / link)");
                                bool all_ok = true;
                                for (const auto& s : br.steps)
                                    if (!s.started || s.exit_code != 0)
                                        all_ok = false;
                                check(all_ok, "every step started and exited 0");
                                check(br.stomped_ts == v.timestamp,
                                      "stomp applied from the manifest ts");
                                const PeImage b = parse_pe_file(br.dll_path);
                                check(b.valid && b.is_dll,
                                      "built artifact parses as a DLL");
                                if (b.valid) {
                                    check(b.exports.size() == v.exports.size(),
                                          "export surface mirrored by the build");
                                    check(b.timestamp == v.timestamp,
                                          "timestamp stomped on disk");
                                    check(b.export_module == v.export_module,
                                          "module name parity kept");
                                }
                            }

                            // MinGW path when a toolchain exists (guarded:
                            // hosts without one skip this). The .def must
                            // drive the export surface — without it mingw ld
                            // auto-exports the raw stub symbols (observed).
                            const MingwToolchain g = detect_mingw(true);
                            if (g.found) {
                                BuildOptions mo;
                                mo.dir = out.string();
                                mo.tool = "mingw";
                                const BuildResult mr = build_project(mo);
                                if (!mr.ok) {
                                    std::printf("      mingw build error: %s\n",
                                                mr.error.c_str());
                                    for (const auto& s : mr.steps)
                                        std::printf("      step '%s' exit=%d\n"
                                                    "      command: %s\n"
                                                    "      output: %s\n",
                                                    s.label.c_str(),
                                                    s.exit_code,
                                                    s.command.c_str(),
                                                    s.output.c_str());
                                    std::printf("      toolchain: %s\n",
                                                mr.toolchain.c_str());
                                }
                                check(mr.ok, "MinGW one-button build succeeds");
                                if (mr.ok) {
                                    check(mr.toolchain.find("MinGW") !=
                                              std::string::npos,
                                          "MinGW toolchain reported");
                                    const PeImage mb = parse_pe_file(mr.dll_path);
                                    check(mb.valid && mb.is_dll,
                                          "MinGW artifact parses as a DLL");
                                    if (mb.valid) {
                                        check(mb.exports.size() ==
                                                  v.exports.size(),
                                              "MinGW export surface mirrored");
                                        bool names_ok = true;
                                        for (size_t i = 0;
                                             i < mb.exports.size() &&
                                             i < v.exports.size(); ++i) {
                                            if (mb.exports[i].name !=
                                                    v.exports[i].name ||
                                                mb.exports[i].ordinal !=
                                                    v.exports[i].ordinal)
                                                names_ok = false;
                                        }
                                        check(names_ok,
                                              "MinGW names+ordinals byte-match "
                                              "the target (.def applied)");
                                        check(mb.timestamp == v.timestamp,
                                              "MinGW timestamp stomped");
                                    }
                                }
                            }
                        }
                    }
                    fsx::remove_all(out, ec);
                }
            }
        }
    }

    // 21. workflow core (Phase 7): the single assessment pipeline behind
    // info/triage, the directory sweep behind scan/report, ranked sideload
    // pairs, HijackLibs path-token resolution, and the Markdown renderers.
    {
        const std::string dsroot =
            (argc > 1 ? std::string(argv[1]) : std::string(".")) +
            "/data/hijacklibs";
        HijackDataset ds = load_hijacklibs(dsroot);
        const HijackDataset* ds_ptr = ds.ok ? &ds : nullptr;

        // ---- assess_file: one file through the whole pipeline ----
        if (exists_system("C:\\Windows\\System32\\version.dll")) {
            const Assessment a =
                assess_file("C:\\Windows\\System32\\version.dll", ds_ptr);
            check(a.ok, "assess_file parses a real DLL");
            if (a.ok) {
                check(a.file_name == "version.dll", "file_name extracted");
                check(a.has_blob && a.trust.valid, "embedded signature verifies");
                check(a.trusted && !a.from_catalog,
                      "trust came from the blob, not a catalog");
                check(a.signer.present && !a.signer.signer.subject.empty(),
                      "signer detail filled for a blobbed file");
                check(a.verdict.role == Role::Target, "role Target");
                check(a.verdict.tier == Tier::Real, "version.dll scores Real");
                check(!a.prot.aslr ? !a.prot.notes.empty() : true,
                      "protections computed");
                check(a.dyn.has_loadlibrary || !a.dyn.dll_strings.empty() ||
                          !a.dyn.imported.empty(),
                      "dynamic surface computed");
                check(a.dataset_loaded == ds.ok, "dataset_loaded mirrors the input");

                const std::string md = render_triage_markdown(a);
                check(md.rfind("# deepwater triage", 0) == 0, "triage MD title");
                check(md.find("## Verdict") != std::string::npos &&
                          md.find("## File") != std::string::npos &&
                          md.find("## Signature") != std::string::npos &&
                          md.find("## Dynamic load surface") != std::string::npos &&
                          md.find("## Dataset cross-reference") != std::string::npos,
                      "triage MD has every section");
                check(md.find("| score | tier | role |") != std::string::npos,
                      "triage MD verdict table");
                check(md.find("version.dll") != std::string::npos,
                      "triage MD names the file");
            }

            // no dataset supplied -> the renderer says so instead of lying
            const Assessment nod = assess_file(
                "C:\\Windows\\System32\\version.dll", nullptr);
            check(nod.ok && !nod.dataset_loaded,
                  "assess_file without a dataset flags it");
        }

        // ---- fail loud on non-PE / missing input ----
        {
            namespace fsx = std::filesystem;
            std::error_code ec;
            const fsx::path txt =
                fsx::temp_directory_path(ec) / "deepwater_wf_notpe.txt";
            {
                std::ofstream tf(txt);
                tf << "hello";
            }
            const Assessment bad = assess_file(txt.string(), ds_ptr);
            check(!bad.ok && !bad.error.empty(), "assess_file rejects non-PE input");
            const std::string md = render_triage_markdown(bad);
            check(md.find("**Assessment failed:**") != std::string::npos,
                  "triage MD reports a failed assessment");
            const Assessment missing =
                assess_file("Z:\\no\\such\\file.dll", ds_ptr);
            check(!missing.ok && !missing.error.empty(),
                  "assess_file fails loud on a missing file");
            const PairResult badp = pair_analyze(txt.string(), ds_ptr);
            check(!badp.ok && !badp.error.empty(),
                  "pair_analyze fails loud on non-PE input");
            fsx::remove(txt, ec);
        }

        // ---- pe_extension ----
        check(pe_extension(".dll") && pe_extension(".EXE") && pe_extension(".scr"),
              "pe_extension accepts known extensions");
        check(!pe_extension(".txt") && !pe_extension(".dat"),
              "pe_extension rejects others");

        // ---- resolve_hijack_path: directory tokens are not env vars ----
        {
            const std::string p = resolve_hijack_path("%SYSTEM32%\\where.exe");
            check(!p.empty() && exists_system(p.c_str()),
                  "%SYSTEM32% token resolves to a real file");
            check(!resolve_hijack_path("%WINDIR%\\notepad.exe").empty(),
                  "%WINDIR% resolves");
            check(resolve_hijack_path("%TOTALLY_UNKNOWN_VAR%\\x.dll").empty(),
                  "unknown token fails loud (empty)");
            check(resolve_hijack_path("").empty(), "empty input stays empty");
        }

        // ---- scan_directory: sweep, counts, ordering, renderer ----
        if (exists_system("C:\\Windows\\System32\\version.dll") &&
            exists_system("C:\\Windows\\System32\\where.exe")) {
            namespace fsx = std::filesystem;
            std::error_code ec;
            const fsx::path dir =
                fsx::temp_directory_path(ec) / "deepwater_wf_scan";
            fsx::create_directories(dir, ec);
            fsx::copy_file("C:\\Windows\\System32\\version.dll",
                           dir / "version.dll",
                           fsx::copy_options::overwrite_existing, ec);
            fsx::copy_file("C:\\Windows\\System32\\where.exe", dir / "where.exe",
                           fsx::copy_options::overwrite_existing, ec);
            {
                std::ofstream tf(dir / "junk.dll");
                tf << "not a pe";
            }

            const ScanResult r = scan_directory(dir.string(), ds_ptr);
            check(r.ok, "scan_directory sweeps a temp dir");
            if (r.ok) {
                check(r.files_seen == 3, "3 PE-extension files seen");
                check(r.rows.size() == 2 && r.unparsed == 1,
                      "junk.dll counted as unparsed, PEs as rows");
                bool sorted = true;
                for (size_t i = 1; i < r.rows.size(); ++i)
                    if (r.rows[i].v.score > r.rows[i - 1].v.score) sorted = false;
                check(sorted, "rows ordered best score first");
                check(r.n_real + r.n_likely + r.n_theo + r.n_na == r.rows.size(),
                      "tier counts add up to the row count");
                check(r.trusted <= r.rows.size(), "trusted count bounded by rows");

                const std::string md = render_scan_markdown(r, ds_ptr);
                check(md.rfind("# deepwater scan", 0) == 0, "scan MD title");
                check(md.find("## Summary") != std::string::npos &&
                          md.find("## Candidates") != std::string::npos,
                      "scan MD sections");
                check(md.find("| # | score | tier | role |") != std::string::npos,
                      "scan MD candidate table");
                check(md.find("version.dll") != std::string::npos,
                      "scan MD lists the swept files");
                if (ds.ok) {
                    check(render_scan_markdown(r, nullptr)
                              .find("dataset, not loaded") != std::string::npos ||
                              render_scan_markdown(r, nullptr)
                                  .find("not loaded") != std::string::npos,
                          "scan MD notes a missing dataset");
                }
            }
            fsx::remove_all(dir, ec);
        }

        // ---- pair_analyze: both roles, ordering, fail-loud ----
        if (ds.ok && exists_system("C:\\Windows\\System32\\version.dll")) {
            const PairResult pr =
                pair_analyze("C:\\Windows\\System32\\version.dll", ds_ptr);
            check(pr.ok, "pair: target side analyzes");
            if (pr.ok) {
                check(pr.role == Role::Target, "pair role Target");
                check(!pr.pairs.empty(), "documented hosts listed");
                check(pr.documented_count == pr.pairs.size(),
                      "every target-side pair is documented");
                bool ranked = true;
                for (size_t i = 1; i < pr.pairs.size(); ++i)
                    if (pr.pairs[i].score > pr.pairs[i - 1].score) ranked = false;
                check(ranked, "target pairs ranked by score");
                size_t on_disk = 0;
                for (const auto& c : pr.pairs)
                    if (c.on_disk) ++on_disk;
                check(on_disk > 0, "at least one documented host exists on disk");
            }

            // without a dataset the target side must say so, not invent pairs
            const PairResult nod =
                pair_analyze("C:\\Windows\\System32\\version.dll", nullptr);
            check(nod.ok && nod.pairs.empty() &&
                      nod.note.find("dataset not loaded") != std::string::npos,
                  "pair without dataset: note explains, no pairs");
        }
        if (ds.ok && exists_system("C:\\Windows\\System32\\where.exe")) {
            const PairResult pr = pair_analyze("C:\\Windows\\System32\\where.exe", ds_ptr);
            check(pr.ok, "pair: host side analyzes");
            if (pr.ok) {
                check(pr.role == Role::Host, "pair role Host");
                check(!pr.pairs.empty(), "imported modules listed");
                bool doc_first = true, seen_undoc = false;
                for (const auto& c : pr.pairs) {
                    if (!c.documented) seen_undoc = true;
                    else if (seen_undoc) doc_first = false;
                }
                check(doc_first, "documented pairs ranked first");
                bool has_blocked = false;
                for (const auto& c : pr.pairs)
                    if (!c.documented && c.on_disk && c.score == 0.0)
                        has_blocked = true;
                check(has_blocked, "KnownDLL imports show as blocked (score 0)");
                bool apisets_skipped = true;
                for (const auto& c : pr.pairs) {
                    const std::string n = c.counterpart;
                    if (n.size() > 7 &&
                        (n.compare(0, 7, "api-ms-") == 0 ||
                         n.compare(0, 7, "ext-ms-") == 0))
                        apisets_skipped = false;
                }
                check(apisets_skipped, "ApiSet contracts never become pairs");
            }
        }
    }

    // 22. validation harness (Phase 8): fail-loud pairing, the negative
    // control (a payload-less DLL proves nothing), and the full positive
    // run — stage host+proxy in a sandbox, prove the payload MessageBox
    // fired inside the host, read the planted module's path off the live
    // process, and require output + exit parity with a proxy-less baseline.
    {
        namespace fsx = std::filesystem;
        std::error_code ec;

        char self[MAX_PATH] = {};
        GetModuleFileNameA(nullptr, self, MAX_PATH);
        const fsx::path host_exe =
            fsx::path(self).parent_path() / "deepwater_host.exe";
        const bool have_host = fsx::exists(host_exe);

        // ---- fail loud before anything is staged ----
        {
            ValidateOptions vo;
            vo.host_path = "Z:\\no\\such\\host.exe";
            vo.dll_path = "Z:\\no\\such\\dll.dll";
            const ValidateResult r = validate_pair(vo);
            check(!r.ok && !r.error.empty() && r.checks.empty(),
                  "validate: missing files fail loud");
        }
        if (exists_system("C:\\Windows\\System32\\version.dll")) {
            ValidateOptions vo;
            vo.host_path = "C:\\Windows\\System32\\version.dll";
            vo.dll_path = "C:\\Windows\\System32\\dbghelp.dll";
            check(validate_pair(vo).error.find("expected an EXE") !=
                      std::string::npos,
                  "validate: a DLL as host fails loud");

            vo.host_path = "C:\\Windows\\System32\\where.exe";
            vo.dll_path = "C:\\Windows\\System32\\where.exe";
            check(validate_pair(vo).error.find("expected a DLL") !=
                      std::string::npos,
                  "validate: an EXE as DLL fails loud");

            // nothing to plant: the host never asks for this file
            vo.host_path = "C:\\Windows\\System32\\where.exe";
            vo.dll_path = "C:\\Windows\\System32\\setupapi.dll";
            const ValidateResult nr = validate_pair(vo);
            check(nr.error.find("never references") != std::string::npos,
                  "validate: unreferenced DLL fails loud");
        }

        // ---- negative control: the original (payload-less) DLL ----
        // Staged beside the host it loads fine and behaves identically —
        // but it can produce no proof, so the harness must come back FAIL.
        if (have_host && exists_system("C:\\Windows\\System32\\version.dll")) {
            ValidateOptions vo;
            vo.host_path = host_exe.string();
            vo.dll_path = "C:\\Windows\\System32\\version.dll";
            vo.timeout_ms = 10000;
            const ValidateResult r = validate_pair(vo);
            check(r.error.empty(), "negative control: setup succeeds");
            check(!r.ok && r.boxes == 0,
                  "negative control: payload-less DLL proves nothing");
            bool box_failed = false;
            for (const auto& c : r.checks)
                if (!c.ok && c.label.find("MessageBox") != std::string::npos)
                    box_failed = true;
            check(box_failed, "negative control: box check is what failed");
            check(r.exited && r.proxy_exit == r.baseline_exit,
                  "negative control: host still exits cleanly (parity holds)");
        }

        // ---- full positive run: a real MessageBox-payload proxy ----
        if (have_host && exists_system("C:\\Windows\\System32\\version.dll")) {
            const PeImage v = parse_pe_file("C:\\Windows\\System32\\version.dll");
            const MsvcToolchain ms = detect_msvc(true);
            check(v.valid && ms.found,
                  "positive run: target parses and MSVC is available");
            if (v.valid && ms.found) {
                const fsx::path proj =
                    fsx::temp_directory_path(ec) / "deepwater_validate_proj";
                fsx::remove_all(proj, ec);
                ProxyOptions po;
                po.out_dir = proj.string();
                po.out_name = "version.dll";
                po.payload = PayloadKind::MessageBox; // the proof payload
                po.deepwater_exe = argv[0];
                const ProxyProject pp = write_proxy_project(v, po);
                check(pp.ok, "positive run: MessageBox proxy project writes");
                if (pp.ok) {
                    BuildOptions bo;
                    bo.dir = proj.string();
                    const BuildResult br = build_project(bo);
                    if (!br.ok)
                        std::printf("      build error: %s\n",
                                    br.error.c_str());
                    check(br.ok, "positive run: proxy builds");
                    if (br.ok) {
                        ValidateOptions vo;
                        vo.host_path = host_exe.string();
                        vo.dll_path = br.dll_path;
                        vo.timeout_ms = 30000;
                        const ValidateResult r = validate_pair(vo);
                        if (!r.error.empty())
                            std::printf("      validate setup: %s\n",
                                        r.error.c_str());
                        check(r.error.empty(), "positive run: setup clean");
                        for (const auto& c : r.checks) {
                            if (!c.ok)
                                std::printf("      [FAIL] %s\n",
                                            c.label.c_str());
                            const std::string lbl =
                                "positive run: " + c.label;
                            check(c.ok, lbl.c_str());
                        }
                        check(r.ok, "positive run: full validation PASS");
                        const std::string box_lbl =
                            "positive run: payload box shown (" +
                            std::to_string(r.boxes) + ")";
                        check(r.boxes >= 1, box_lbl.c_str());
                        check(!r.observed_module.empty(),
                              "positive run: planted module path observed");
                        check(r.exited && r.proxy_exit == 0 &&
                                  r.baseline_exit == 0,
                              "positive run: both runs exit 0");
                    }
                }
                fsx::remove_all(proj, ec);
            }
        }
    }

    // 23. GUI presentation layer (Phase 9): the pure formatters the Win32
    // shell renders (gui_fmt). The window itself is exercised by hand —
    // four tabs driven against real binaries (version.dll triage, a
    // directory scan, a 42-pair analysis, a 7/7 validate PASS) — so these
    // tests pin the strings, rows and tier colours the shell displays
    // and a regression fails without needing a message loop.
    {
        // ---- triage_text: verdict-first block from a real assessment ----
        if (exists_system("C:\\Windows\\System32\\version.dll")) {
            const Assessment a =
                assess_file("C:\\Windows\\System32\\version.dll", nullptr);
            const std::string t = gui_fmt::triage_text(a);
            check(a.ok && t.find("file    : C:\\Windows\\System32\\version.dll") !=
                              std::string::npos,
                  "gui: triage_text carries the path");
            check(t.find("score   : ") != std::string::npos &&
                      t.find("evidence:") != std::string::npos,
                  "gui: triage_text has score and evidence");
            check(t.find("VALID (embedded)") != std::string::npos,
                  "gui: triage_text shows the signature verdict");
            check(t.find("protect : ") != std::string::npos &&
                      t.find("dynamic : ") != std::string::npos,
                  "gui: triage_text has protections and dynamic surface");
        }
        // fail-loud input renders the error line first, nothing else
        const Assessment bad = assess_file("Z:\\no\\such\\file.exe", nullptr);
        const std::string tb = gui_fmt::triage_text(bad);
        check(!bad.ok && tb.rfind("error: ", 0) == 0,
              "gui: triage_text renders errors first");

        // ---- scan_row: six columns in display order ----
        {
            ScanRow r;
            r.path = "C:\\x\\host.exe";
            r.name = "host.exe";
            r.v.score = 9.5;
            r.v.tier = Tier::Real;
            r.v.role = Role::Host;
            r.trusted = true;
            const std::vector<std::string> row = gui_fmt::scan_row(r);
            check(row.size() == 6 && row[0] == "host.exe" &&
                      row[1] == "9.50" && row[2] == "Real" &&
                      row[3] == "HOST" && row[4] == "yes" && row[5] == r.path,
                  "gui: scan_row columns in order");
        }

        // ---- pair_row: the flag vocabulary ----
        {
            PairCandidate c;
            c.counterpart = "%SYSTEM32%\\choice.exe";
            c.score = 9.2;
            c.tier = Tier::Real;
            c.detail = "HOST Real (9.20/10)";
            c.documented = true;
            c.on_disk = true;
            std::vector<std::string> row = gui_fmt::pair_row(c);
            check(row.size() == 4 && row[0] == c.counterpart &&
                      row[1] == "9.20" &&
                      row[2] == "documented / on disk" && row[3] == c.detail,
                  "gui: pair_row documented+on-disk flags");

            c.tier = Tier::NotApplicable;
            row = gui_fmt::pair_row(c);
            check(row[2] == "documented / on disk / blocked",
                  "gui: pair_row blocked flag appended");

            c.documented = false;
            c.on_disk = false;
            c.tier = Tier::Real; // not blocked either
            row = gui_fmt::pair_row(c);
            check(row[2] == "-", "gui: pair_row empty flags are a dash");
        }

        // ---- validate_text: check lines, sandbox, summary ----
        {
            ValidateResult r;
            r.checks.push_back({true, "baseline run: host exits 0"});
            r.checks.push_back({false, "payload MessageBox shown"});
            r.sandbox = "C:\\temp\\sandbox";
            const std::string t = gui_fmt::validate_text(r);
            check(t.find("[ok  ] baseline run: host exits 0") !=
                      std::string::npos &&
                  t.find("[FAIL] payload MessageBox shown") !=
                      std::string::npos,
                  "gui: validate_text renders check lines");
            check(t.find("sandbox: C:\\temp\\sandbox") != std::string::npos &&
                  t.find("result : FAIL (2 checks, 1 failed)") !=
                      std::string::npos,
                  "gui: validate_text renders sandbox and FAIL summary");

            ValidateResult e;
            e.error = "host missing";
            const std::string te = gui_fmt::validate_text(e);
            check(te.rfind("[FAIL] setup: host missing", 0) == 0,
                  "gui: validate_text renders setup errors first");
        }

        // ---- tier colours: distinct, stable COLORREFs ----
        {
            const uint32_t real = gui_fmt::tier_color(Tier::Real);
            const uint32_t likely = gui_fmt::tier_color(Tier::Likely);
            const uint32_t theo = gui_fmt::tier_color(Tier::Theoretical);
            const uint32_t na = gui_fmt::tier_color(Tier::NotApplicable);
            check(real == 0x003A6F1B && likely == 0x00C06515 &&
                      theo == 0x00007FBF && na == 0x00707070,
                  "gui: tier colours are the documented COLORREFs");
            check(real != likely && likely != theo && theo != na &&
                      real != na,
                  "gui: tier colours are distinct");
        }

        // ---- guide wizard: standing instructions + build report ----
        {
            const std::string gi = gui_fmt::guide_intro();
            check(gi.find("Step 1") != std::string::npos &&
                      gi.find("Step 2") != std::string::npos &&
                      gi.find("Step 3") != std::string::npos &&
                      gi.find("Step 4") != std::string::npos,
                  "gui: guide intro lists all four steps");
            check(gi.find("MessageBox") != std::string::npos,
                  "gui: guide intro names the payload proof");
            check(gi.find("authorized") != std::string::npos,
                  "gui: guide intro carries the authorization note");

            GuideBuildResult gb;
            gb.ok = true;
            gb.project_dir = "C:\\t\\deepwater_proxy_version.dll";
            gb.dll_path = "C:\\t\\deepwater_proxy_version.dll\\VERSION.dll";
            gb.log = "  g++ proxy.cpp -> ok\n";
            const std::string ok_t = gui_fmt::guide_build_text(gb);
            check(ok_t.find("build OK") != std::string::npos &&
                      ok_t.find("VERSION.dll") != std::string::npos &&
                      ok_t.find("g++ proxy.cpp") != std::string::npos,
                  "gui: guide build text renders success with the log");
            gb.ok = false;
            gb.error = "compiler missing";
            const std::string bad_t = gui_fmt::guide_build_text(gb);

            // ---- step-2 helper: suggest_text renders the ranked table ----
            {
                GuideSuggest sg;
                sg.exe = "C:\\apps\\tool.exe";
                sg.rows.push_back({"version.dll", "C:\\Windows\\System32\\"
                                                   "version.dll",
                                   17, 41, true});
                sg.rows.push_back({"winmm.dll", "", 0, 12, false});
                const std::string st = gui_fmt::suggest_text(sg);
                check(st.find("host app: C:\\apps\\tool.exe") !=
                          std::string::npos,
                      "gui: suggest text names the host app");
                check(st.find("version.dll") != std::string::npos &&
                          st.find("41") != std::string::npos &&
                          st.find("System32") != std::string::npos,
                      "gui: suggest text renders the best row");
                check(st.find("NOT FOUND") != std::string::npos &&
                          st.find("double-click") != std::string::npos,
                      "gui: suggest text flags missing DLLs and next step");
                GuideSuggest empty;
                empty.exe = "x.exe";
                check(gui_fmt::suggest_text(empty).find("no usable imports") !=
                          std::string::npos,
                      "gui: suggest text handles an import-less host");
            }
            check(bad_t.find("FAILED: compiler missing") != std::string::npos,
                  "gui: guide build text renders failure");
        }
    }

    // 24. Evasion pack (Phase 10): string encryption + API hashing in the
    // generated proxy source, a full build+validate of an evasion proxy
    // against a real target, and convert's identity preservation (header
    // TimeDateStamp + resources survive EXE->DLL). Flags-off emission must
    // remain byte-identical to the Phase 4 output.
    {
        namespace fsx = std::filesystem;

        PeImage img;
        img.valid = true;
        img.machine = 0x8664;
        img.is_dll = true;
        img.export_module = "fixture.dll";
        img.export_ordinal_base = 1;
        img.exports = {
            {"named1", 1, 0x1000, false, ""},
            {"?Mangled@@YAXXZ", 2, 0x1010, false, ""},
            {"", 5, 0x1020, false, ""},          // ordinal-only; gaps at 3, 4, 6
            {"fwd7", 7, 0, true, "KERNEL32.Sleep"},
        };

        ProxyOptions o;
        o.out_name = "fixture.dll";
        o.payload = PayloadKind::MessageBox;

        // independent FNV-1a: the test must not share the generator's code
        auto fnv = [](const std::string& s) -> uint32_t {
            uint32_t h = 2166136261u;
            for (unsigned char c : s) {
                h ^= c;
                h *= 16777619u;
            }
            return h;
        };
        // pull every 0x token out of a `name[] = { ... }` initializer
        auto extract = [](const std::string& src, const char* name,
                          std::vector<uint32_t>& out) -> bool {
            const std::string marker = std::string(name) + "[] = {";
            size_t p = src.find(marker);
            if (p == std::string::npos) return false;
            p += marker.size();
            const size_t end = src.find('}', p);
            if (end == std::string::npos) return false;
            auto hv = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            for (size_t i = p; i < end; ) {
                if (i + 1 < end && src[i] == '0' && src[i + 1] == 'x') {
                    uint32_t v = 0;
                    size_t j = i + 2;
                    int digits = 0;
                    while (j < end && hv(src[j]) >= 0) {
                        v = v * 16 + static_cast<uint32_t>(hv(src[j]));
                        ++j;
                        ++digits;
                    }
                    if (digits > 0) { out.push_back(v); i = j; } else { ++i; }
                } else {
                    ++i;
                }
            }
            return !out.empty();
        };
        // decryptors written from the emitted semantics, not shared code
        auto dec_bytes = [](const std::vector<uint32_t>& ct, uint32_t key) {
            std::string s;
            for (size_t i = 0; i < ct.size(); ++i)
                s += static_cast<char>(
                    ct[i] ^ static_cast<uint8_t>(key >> ((i & 3) * 8)));
            return s;
        };
        auto dec_words = [](const std::vector<uint32_t>& ct, uint32_t key) {
            std::string s;
            for (size_t i = 0; i < ct.size(); ++i)
                s += static_cast<char>(
                    ct[i] ^ static_cast<uint16_t>(key >> ((i & 1) * 16)));
            return s;
        };

        // ---- flags off: no evasion machinery, Phase 4 text intact ----
        const std::string plain = emit_cpp(img, o);
        check(plain.find("dw_hash") == std::string::npos &&
                  plain.find("dw_dec") == std::string::npos,
              "p10: no evasion machinery when flags are off");
        check(plain.find("GetProcAddress(g_real, \"named1\")") !=
                  std::string::npos,
              "p10: default resolves exports by name");
        check(plain.find("L\"fixture.dll proxy active.") != std::string::npos,
              "p10: default payload text is a plaintext literal");
        check(plain.find("\\\\fixture.dll") != std::string::npos,
              "p10: default load suffix is a plaintext literal");

        // ---- string encryption ----
        o.encrypt_strings = true;
        const std::string enc = emit_cpp(img, o);
        check(enc.find("dw_dec(") != std::string::npos,
              "p10: decryption helper emitted");
        check(enc.find("proxy active") == std::string::npos,
              "p10: payload text is not plaintext");
        check(enc.find("\\\\fixture.dll") == std::string::npos,
              "p10: load suffix is not plaintext");
        {
            uint32_t key = 0;
            const size_t kp = enc.find("kKey = 0x");
            check(kp != std::string::npos, "p10: encryption key emitted");
            if (kp != std::string::npos) {
                for (size_t i = kp + 9; i < kp + 17; ++i) {
                    const char c = enc[i];
                    key = key * 16 + static_cast<uint32_t>(
                                         c <= '9' ? c - '0' : c - 'A' + 10);
                }
                check(key == fnv("fixture.dll"),
                      "p10: key is FNV-1a of the output name");
            }
            std::vector<uint32_t> ct;
            check(extract(enc, "kEncSuf", ct) &&
                      dec_bytes(ct, key) ==
                          std::string("\\fixture.dll") + '\0',
                  "p10: kEncSuf decrypts to the System32 load suffix");
            ct.clear();
            check(extract(enc, "kEncCap", ct) &&
                      dec_words(ct, key) == std::string("deepwater") + '\0',
                  "p10: kEncCap decrypts to the box caption");
            ct.clear();
            check(extract(enc, "kEncTxt", ct) &&
                      dec_words(ct, key) ==
                          std::string("fixture.dll proxy active.\n"
                                      "Payload ran inside DllMain.") + '\0',
                  "p10: kEncTxt decrypts to the box text");
        }
        // --real: the absolute path itself becomes ciphertext
        o.real_path = "C:\\x\\orig.dll";
        const std::string enc2 = emit_cpp(img, o);
        check(enc2.find("C:\\\\x\\\\orig.dll") == std::string::npos,
              "p10: --real path is not plaintext when encrypted");
        {
            const std::vector<uint32_t> ct = [&] {
                std::vector<uint32_t> v;
                extract(enc2, "kEncPath", v);
                return v;
            }();
            check(!ct.empty() &&
                      dec_bytes(ct, fnv("fixture.dll")) ==
                          std::string("C:\\x\\orig.dll") + '\0',
                  "p10: kEncPath decrypts to the --real path");
        }
        o.real_path.clear();
        o.encrypt_strings = false;

        // ---- API hashing ----
        o.api_hash = true;
        const std::string ah = emit_cpp(img, o);
        check(ah.find("dw_hash(") != std::string::npos &&
                  ah.find("dw_find(") != std::string::npos,
              "p10: hash resolver emitted");
        check(ah.find("GetProcAddress(g_real") == std::string::npos,
              "p10: no by-name GetProcAddress against the target");
        check(ah.find("MAKEINTRESOURCE(5)") == std::string::npos,
              "p10: ordinal-only export no longer goes through GetProcAddress");
        check(ah.find("dw_ord(ex, 5)") != std::string::npos,
              "p10: ordinal-only export resolved by ordinal");
        check(ah.find("MODULE.#123") != std::string::npos,
              "p10: forwarder recursion handles ordinal forwarders");
        check(ah.find("if (!g_table[i]) return false") != std::string::npos,
              "p10: fail-loud loop kept under hashing");
        for (const char* name : {"named1", "?Mangled@@YAXXZ", "fwd7"}) {
            const std::string nm = name;
            char hb[16];
            std::snprintf(hb, sizeof hb, "%08X", fnv(nm));
            const std::string needle = std::string("0x") + hb + ", " +
                                       std::to_string(nm.size()) + ")";
            const std::string lbl = "p10: hash+length constant for " + nm;
            check(ah.find(needle) != std::string::npos, lbl.c_str());
        }

        // ---- both together, then flags off again must be byte-identical ----
        o.encrypt_strings = true;
        const std::string both = emit_cpp(img, o);
        check(both.find("dw_dec(") != std::string::npos &&
                  both.find("dw_find(ex") != std::string::npos,
              "p10: string encryption and API hashing compose");
        o.encrypt_strings = false;
        o.api_hash = false;
        check(emit_cpp(img, o) == plain,
              "p10: default emission byte-identical after the flag round-trip");

        // ---- convert keeps the image's identity: header TimeDateStamp and
        // resource directory survive EXE->DLL (evasion by construction) ----
        if (exists_system("C:\\Windows\\System32\\where.exe")) {
            std::error_code ec;
            const fsx::path out =
                fsx::temp_directory_path(ec) / "deepwater_p10_convert.dll";
            if (!ec) {
                fsx::remove(out, ec);
                const PeImage orig =
                    parse_pe_file("C:\\Windows\\System32\\where.exe");
                check(orig.valid, "p10: where.exe parses for conversion");
                if (orig.valid) {
                    auto u32 = [](const std::vector<uint8_t>& b,
                                  size_t off) -> uint32_t {
                        if (off + 4 > b.size()) return 0;
                        return static_cast<uint32_t>(b[off]) |
                               (static_cast<uint32_t>(b[off + 1]) << 8) |
                               (static_cast<uint32_t>(b[off + 2]) << 16) |
                               (static_cast<uint32_t>(b[off + 3]) << 24);
                    };
                    auto hdr_ts = [&](const std::vector<uint8_t>& b) {
                        if (b.size() < 0x40) return 0u;
                        const uint32_t lfanew = u32(b, 0x3C);
                        if (lfanew == 0 || static_cast<size_t>(lfanew) + 12 > b.size())
                            return 0u;
                        return u32(b, lfanew + 8);   // FileHeader.TimeDateStamp
                    };
                    ConvertOptions co;
                    co.in_path = "C:\\Windows\\System32\\where.exe";
                    co.out_path = out.string();
                    PeImage work = orig;
                    const ConvertResult cr = convert_exe_to_dll(work, co);
                    if (!cr.ok)
                        std::printf("      convert error: %s\n",
                                    cr.error.c_str());
                    check(cr.ok, "p10: conversion succeeds");
                    if (cr.ok) {
                        check(hdr_ts(work.bytes) != 0 &&
                                  hdr_ts(work.bytes) == hdr_ts(orig.bytes),
                              "p10: converted image keeps the original TimeDateStamp");
                        check(work.resource_dir.rva == orig.resource_dir.rva &&
                                  work.resource_dir.size == orig.resource_dir.size,
                              "p10: converted image keeps its resources untouched");
                    }
                }
                fsx::remove(out, ec);
            }
        }

        // ---- full positive run with the evasion pack: build a real proxy
        // with encrypted strings + API hashing, then validate it end to end.
        // If hashing or decryption were wrong, resolve() would fail loud,
        // DllMain would refuse the load, and the host could not come up
        // clean - so PASS here is the runtime proof of both features. ----
        {
            char self[MAX_PATH] = {};
            GetModuleFileNameA(nullptr, self, MAX_PATH);
            const fsx::path host_exe =
                fsx::path(self).parent_path() / "deepwater_host.exe";
            if (fsx::exists(host_exe) &&
                exists_system("C:\\Windows\\System32\\version.dll")) {
                const PeImage v =
                    parse_pe_file("C:\\Windows\\System32\\version.dll");
                const MsvcToolchain ms = detect_msvc(true);
                check(v.valid && ms.found,
                      "p10 positive: target parses and MSVC is available");
                if (v.valid && ms.found) {
                    std::error_code ec;
                    const fsx::path proj =
                        fsx::temp_directory_path(ec) / "deepwater_p10_evasion";
                    fsx::remove_all(proj, ec);
                    ProxyOptions po;
                    po.out_dir = proj.string();
                    po.out_name = "version.dll";
                    po.payload = PayloadKind::MessageBox;
                    po.encrypt_strings = true;
                    po.api_hash = true;
                    po.deepwater_exe = argv[0];
                    const ProxyProject pp = write_proxy_project(v, po);
                    check(pp.ok, "p10 positive: evasion proxy project writes");
                    if (pp.ok) {
                        BuildOptions bo;
                        bo.dir = proj.string();
                        const BuildResult br = build_project(bo);
                        if (!br.ok)
                            std::printf("      build error: %s\n",
                                        br.error.c_str());
                        check(br.ok, "p10 positive: evasion proxy builds");
                        if (br.ok) {
                            check(br.stomped_ts == v.timestamp,
                                  "p10 positive: built proxy carries the original timestamp");
                            ValidateOptions vo;
                            vo.host_path = host_exe.string();
                            vo.dll_path = br.dll_path;
                            vo.timeout_ms = 30000;
                            const ValidateResult r = validate_pair(vo);
                            if (!r.error.empty())
                                std::printf("      validate setup: %s\n",
                                            r.error.c_str());
                            check(r.error.empty(), "p10 positive: setup clean");
                            for (const auto& c : r.checks) {
                                if (!c.ok)
                                    std::printf("      [FAIL] %s\n",
                                                c.label.c_str());
                                const std::string lbl =
                                    "p10 positive: " + c.label;
                                check(c.ok, lbl.c_str());
                            }
                            check(r.ok, "p10 positive: full validation PASS");
                            check(r.boxes >= 1,
                                  "p10 positive: decrypted payload box shown");

                            // the built image itself must carry no plaintext
                            // load path and no plaintext payload text
                            const PeImage built = parse_pe_file(br.dll_path);
                            check(built.valid, "p10 positive: built proxy parses");
                            if (built.valid) {
                                const std::string ascii(built.bytes.begin(),
                                                        built.bytes.end());
                                check(ascii.find("C:\\Windows\\System32\\version.dll") ==
                                          std::string::npos,
                                      "p10 positive: built DLL has no plaintext load path");
                                const char* needle = "proxy active";
                                bool found = false;
                                for (size_t i = 0;
                                     !found && i + 24 < built.bytes.size(); ++i) {
                                    bool hit = true;
                                    for (int k = 0; k < 12; ++k) {
                                        if (built.bytes[i + 2 * k] !=
                                                static_cast<uint8_t>(needle[k]) ||
                                            built.bytes[i + 2 * k + 1] != 0) {
                                            hit = false;
                                            break;
                                        }
                                    }
                                    if (hit) found = true;
                                }
                                check(!found,
                                      "p10 positive: built DLL has no plaintext payload text");
                            }
                        }
                    }
                    fsx::remove_all(proj, ec);
                }
            }
        }
    }

    if (g_failures == 0) {
        std::printf("deepwater tests: PASS (%d checks)\n", g_checks);
        return 0;
    }
    std::printf("deepwater tests: %d FAILURES (%d checks)\n", g_failures, g_checks);
    return 1;
}
