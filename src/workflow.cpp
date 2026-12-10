// language: C++, file: src/workflow.cpp, target: Windows 11, MSVC (C++17)
// deepwater core: end-to-end workflow implementation (Phase 7).
//
// One pipeline (assess_image) feeds every command: `info` and `triage`
// print a single assessment, `scan` and `report` sweep a directory through
// it, `pair` runs it on counterparts, and the Markdown renderers turn the
// same structures into files. No command re-implements the parse -> trust ->
// protections -> dynamic -> verdict sequence.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "workflow.hpp"

#include "catalog.hpp"
#include "kdll.hpp"
#include "protect.hpp"
#include "scan.hpp"
#include "trust.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <sstream>

namespace deepwater {
namespace {

namespace fs = std::filesystem;

std::string base_name(const std::string& s) {
    const size_t slash = s.find_last_of("\\/");
    return slash == std::string::npos ? s : s.substr(slash + 1);
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), static_cast<int>(w.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), static_cast<int>(w.size()),
                        s.data(), n, nullptr, nullptr);
    return s;
}

std::string now_iso_utc() {
    const std::time_t t = std::time(nullptr);
    std::tm lt{};
    if (gmtime_s(&lt, &t) != 0) return "?";
    char b[32];
    if (std::strftime(b, sizeof(b), "%Y-%m-%d %H:%M:%SZ", &lt) == 0) return "?";
    return b;
}

// Markdown table cell: a '|' or newline in a path must not split the row.
std::string md_cell(std::string s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '|') out += "\\|";
        else if (c == '\n' || c == '\r') out += ' ';
        else out += c;
    }
    return out;
}

std::string fmt_score(double v) {
    char b[32];
    std::snprintf(b, sizeof(b), "%.2f", v);
    return b;
}

std::string fmt_bands(const ScoreBands& b) {
    char s[48];
    std::snprintf(s, sizeof(s), "%.0f/%.0f/%.0f", b.exploitability, b.impact, b.confidence);
    return s;
}

// ---------------------------------------------------------------------------
// the shared pipeline
// ---------------------------------------------------------------------------

// Image already parsed. Fills everything except the signer (crypt32 chain
// work the directory sweep has no use for) and img itself (the caller owns
// it — scanning would otherwise copy every image twice).
void assess_image(const PeImage& img, const std::string& path,
                  const KnownDllSet& known, const HijackDataset* dataset,
                  Assessment& a) {
    a.path = path;
    a.file_name = base_name(path);
    a.dataset_loaded = dataset != nullptr && dataset->ok;

    a.trust = verify_trust(widen(path));
    a.has_blob = img.security_dir.rva != 0 && img.security_dir.size != 0;
    if (!a.has_blob) a.catalog = verify_catalog(widen(path)); // embedded wins; else catalogs
    a.trusted = a.trust.valid || a.catalog.verified;
    a.from_catalog = !a.has_blob && a.catalog.verified;

    a.prot = analyze_protections(img);
    a.dyn = scan_dynamic_loads(img);
    a.known = known;
    // full path in: system_location() needs System32/SysWOW64 membership;
    // judge_candidate derives the base name itself for KnownDLLs/dataset.
    a.verdict = judge_candidate(img, a.prot, a.dyn, a.known, a.trusted, path, dataset);
    a.ok = true;
}

// ApiSet contracts (api-ms-win-*, ext-ms-win-*) are resolved by the loader
// from ApiSetSchema — they never exist as plantable files on disk.
bool is_apiset(const std::string& name) {
    const std::string l = lower(name);
    return l.rfind("api-ms-", 0) == 0 || l.rfind("ext-ms-", 0) == 0;
}

// Where the loader would look for `name` starting from app_dir: the
// application directory first (the sideload spot), then System32, SysWOW64
// and the Windows directory. PATH is deliberately not walked — it is the
// loader's last resort and costs seconds per module.
bool find_module(const std::string& name, const std::string& app_dir,
                 std::string& out) {
    std::error_code ec;
    if (!app_dir.empty()) {
        const fs::path p = fs::path(app_dir) / name;
        if (fs::is_regular_file(p, ec)) { out = p.string(); return true; }
    }
    wchar_t buf[MAX_PATH];
    UINT n = GetSystemDirectoryW(buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        const fs::path p = fs::path(narrow(std::wstring(buf, n))) / name;
        if (fs::is_regular_file(p, ec)) { out = p.string(); return true; }
    }
    n = GetSystemWow64DirectoryW(buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        const fs::path p = fs::path(narrow(std::wstring(buf, n))) / name;
        if (fs::is_regular_file(p, ec)) { out = p.string(); return true; }
    }
    n = GetWindowsDirectoryW(buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        const fs::path p = fs::path(narrow(std::wstring(buf, n))) / name;
        if (fs::is_regular_file(p, ec)) { out = p.string(); return true; }
    }
    return false;
}

// Score a counterpart through the same pipeline (no signer: pairs need the
// verdict, not the certificate chain).
void score_file(const std::string& path, const KnownDllSet& known,
                const HijackDataset* dataset, PairCandidate& c) {
    PeImage img = parse_pe_file(path);
    if (!img.valid) {
        c.detail = "found but not parseable: " + img.error;
        return;
    }
    Assessment ca;
    assess_image(img, path, known, dataset, ca);
    c.score = ca.verdict.score;
    c.tier = ca.verdict.tier;
    c.detail = ca.verdict.summary;
}

bool pair_order(const PairCandidate& a, const PairCandidate& b) {
    if (a.documented != b.documented) return a.documented > b.documented;
    if (a.score != b.score) return a.score > b.score;
    return lower(a.counterpart) < lower(b.counterpart);
}

// ---------------------------------------------------------------------------
// Markdown rendering helpers
// ---------------------------------------------------------------------------

using Rows = std::vector<std::pair<std::string, std::string>>;

void table(std::ostringstream& o, const Rows& rows) {
    o << "| field | value |\n|---|---|\n";
    for (const auto& kv : rows)
        o << "| " << md_cell(kv.first) << " | " << md_cell(kv.second) << " |\n";
    o << "\n";
}

} // namespace

// ---------------------------------------------------------------------------
// one file, assessed end to end
// ---------------------------------------------------------------------------

Assessment assess_file(const std::string& path, const HijackDataset* dataset) {
    Assessment a;
    a.path = path;
    a.file_name = base_name(path);

    a.img = parse_pe_file(path);
    if (!a.img.valid) {
        a.error = a.img.error.empty() ? std::string("not a PE image") : a.img.error;
        return a;
    }

    const KnownDllSet known = load_known_dlls();
    assess_image(a.img, path, known, dataset, a);
    if (a.has_blob) a.signer = describe_signer(widen(path));
    return a;
}

// ---------------------------------------------------------------------------
// directory sweep
// ---------------------------------------------------------------------------

bool pe_extension(const std::string& ext) {
    static const char* kExt[] = {".exe", ".dll", ".sys", ".cpl", ".ocx",
                                 ".scr", ".drv", ".mui", ".bpl"};
    const std::string e = lower(ext);
    for (const char* k : kExt) {
        if (e == k) return true;
    }
    return false;
}

ScanResult scan_directory(const std::string& dir, const HijackDataset* dataset) {
    ScanResult r;
    r.dir = dir;

    std::error_code ec;
    if (!fs::is_directory(dir, ec)) {
        r.error = "not a directory";
        return r;
    }

    // Collect PE-extension files (recursive, deterministic order). This walks
    // the tree manually instead of via recursive_directory_iterator so that
    // one unreadable subtree — C:\Program Files, WinSxS, and friends all
    // contain access-denied children — is skipped and counted rather than
    // aborting the whole sweep. Directory symlinks are not recursed into,
    // matching the iterator's default behavior; junctions are (they are not
    // symlinks).
    std::vector<std::string> files;
    std::vector<std::string> pending{dir};
    while (!pending.empty()) {
        const std::string cur = std::move(pending.back());
        pending.pop_back();

        std::error_code dec;
        fs::directory_iterator dit(cur, dec), dlast;
        if (dec) {
            ++r.dirs_skipped;  // cannot even open this dir: skip the subtree
            continue;
        }
        while (dit != dlast) {
            std::error_code eec;
            if (dit->is_directory(eec)) {
                std::error_code sec;
                if (!dit->is_symlink(sec)) pending.push_back(dit->path().string());
            } else {
                std::error_code fec;
                if (dit->is_regular_file(fec) &&
                    pe_extension(dit->path().extension().string()))
                    files.push_back(dit->path().string());
            }
            dit.increment(eec);
            if (eec) {  // listing broke mid-directory: take what we have
                ++r.dirs_skipped;
                break;
            }
        }
    }
    std::sort(files.begin(), files.end());
    r.files_seen = files.size();

    const KnownDllSet known = load_known_dlls();
    for (const std::string& f : files) {
        PeImage img = parse_pe_file(f);
        if (!img.valid) { ++r.unparsed; continue; }

        Assessment a;
        assess_image(img, f, known, dataset, a);
        if (a.trusted) ++r.trusted;

        ScanRow row;
        row.path = f;
        row.name = a.file_name;
        row.trusted = a.trusted;
        row.v = a.verdict;
        r.rows.push_back(std::move(row));
    }

    std::sort(r.rows.begin(), r.rows.end(), [](const ScanRow& x, const ScanRow& y) {
        if (x.v.score != y.v.score) return x.v.score > y.v.score;
        return x.path < y.path;
    });

    for (const ScanRow& row : r.rows) {
        switch (row.v.tier) {
            case Tier::Real:          ++r.n_real; break;
            case Tier::Likely:        ++r.n_likely; break;
            case Tier::Theoretical:   ++r.n_theo; break;
            case Tier::NotApplicable: ++r.n_na; break;
        }
        if (row.v.documented_vulns > 0) ++r.n_documented;
    }

    r.ok = true;
    return r;
}

// ---------------------------------------------------------------------------
// ranked sideload pairs
// ---------------------------------------------------------------------------

std::string resolve_hijack_path(const std::string& raw) {
    if (raw.empty()) return {};
    std::string s = raw;

    // HijackLibs writes %SYSTEM32% etc., which are directory tokens, not
    // real environment variables — map the known ones first.
    auto replace_ci = [&s](const std::string& token, const std::string& value) {
        const std::string t = lower(token);
        size_t pos = 0;
        while (pos < s.size()) {
            const std::string tail = lower(s.substr(pos));
            const size_t found = tail.find(t);
            if (found == std::string::npos) break;
            const size_t at = pos + found;
            s.replace(at, token.size(), value);
            pos = at + value.size();
        }
    };

    wchar_t buf[MAX_PATH];
    UINT n = GetSystemDirectoryW(buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) replace_ci("%SYSTEM32%", narrow(std::wstring(buf, n)));
    n = GetSystemWow64DirectoryW(buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) replace_ci("%SYSWOW64%", narrow(std::wstring(buf, n)));
    n = GetWindowsDirectoryW(buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        const std::string windir = narrow(std::wstring(buf, n));
        replace_ci("%WINDIR%", windir);
        replace_ci("%windir%", windir);
    }

    // expand whatever real environment variables remain
    const std::wstring in = widen(s);
    const DWORD need = ExpandEnvironmentStringsW(in.c_str(), nullptr, 0);
    if (need == 0) return {};
    std::wstring out(need, L'\0');
    const DWORD got = ExpandEnvironmentStringsW(in.c_str(), out.data(), need);
    if (got == 0 || got > need) return {};
    out.resize(got - 1); // the API writes a trailing NUL into the buffer

    const std::string result = narrow(out);

    // a surviving %NAME% means the token is unknown to this machine —
    // never pretend the path resolved
    for (size_t i = 0; i < result.size(); ++i) {
        if (result[i] != '%') continue;
        size_t j = i + 1;
        while (j < result.size() &&
               (std::isalnum(static_cast<unsigned char>(result[j])) || result[j] == '_'))
            ++j;
        if (j > i + 1 && j < result.size() && result[j] == '%') return {};
    }
    return result;
}

PairResult pair_analyze(const std::string& path, const HijackDataset* dataset) {
    PairResult pr;
    pr.subject = path;

    PeImage img = parse_pe_file(path);
    if (!img.valid) {
        pr.error = img.error.empty() ? "not a PE image" : img.error;
        return pr;
    }

    const KnownDllSet known = load_known_dlls();
    Assessment subj;
    assess_image(img, path, known, dataset, subj);
    pr.verdict = subj.verdict;
    pr.role = subj.verdict.role;

    const std::string fname = base_name(path);
    const size_t slash = path.find_last_of("\\/");
    const std::string app_dir = slash == std::string::npos ? std::string()
                                                           : path.substr(0, slash);

    if (pr.role == Role::Host) {
        // candidate targets: the modules this EXE imports
        std::vector<std::string> seen;
        for (const auto& m : img.imports) {
            if (m.dll.empty() || is_apiset(m.dll)) continue;
            const std::string key = lower(m.dll);
            if (std::find(seen.begin(), seen.end(), key) != seen.end()) continue;
            seen.push_back(key);

            PairCandidate c;
            c.counterpart = m.dll;
            c.documented = dataset != nullptr && dataset->ok &&
                           dataset->find(m.dll) != nullptr;
            std::string loc;
            if (find_module(m.dll, app_dir, loc)) {
                c.on_disk = true;
                c.location = loc;
                score_file(loc, known, dataset, c);
            } else {
                c.detail = "not found on this machine (loader searches the "
                           "application directory first)";
            }
            pr.pairs.push_back(std::move(c));
        }
        if (pr.pairs.empty())
            pr.note = "no plantable imported modules (everything is an "
                      "ApiSet contract or the import table is empty)";
        else if (dataset == nullptr || !dataset->ok)
            pr.note = "dataset not loaded — pairings are import-derived only";
    } else if (pr.role == Role::Target) {
        // documented vulnerable host executables for this DLL
        const HijackEntry* e =
            (dataset != nullptr && dataset->ok) ? dataset->find(fname) : nullptr;
        if (dataset == nullptr || !dataset->ok) {
            pr.note = "dataset not loaded — no documented hosts to list";
        } else if (e == nullptr) {
            pr.note = "not documented in HijackLibs — no known vulnerable hosts";
        } else {
            for (const auto& ve : e->vulnerable_executables) {
                PairCandidate c;
                c.counterpart = ve.path; // raw token form, as documented
                c.documented = true;
                const std::string resolved = resolve_hijack_path(ve.path);
                std::error_code fec;
                if (resolved.empty()) {
                    c.detail = "path token could not be resolved on this machine";
                } else if (!fs::is_regular_file(resolved, fec)) {
                    c.detail = "not installed here: " + resolved;
                } else {
                    c.on_disk = true;
                    c.location = resolved;
                    score_file(resolved, known, dataset, c);
                }
                pr.pairs.push_back(std::move(c));
            }
            if (pr.pairs.empty())
                pr.note = "documented, but the entry lists no vulnerable executables";
        }
    } else {
        pr.error = "not a sideloading subject";
        return pr;
    }

    std::sort(pr.pairs.begin(), pr.pairs.end(), pair_order);
    for (const PairCandidate& c : pr.pairs) {
        if (c.documented) ++pr.documented_count;
        if (c.score > 0.0) ++pr.scored_count;
    }
    pr.ok = true;
    return pr;
}

// ---------------------------------------------------------------------------
// Markdown report rendering
// ---------------------------------------------------------------------------

std::string render_triage_markdown(const Assessment& a) {
    std::ostringstream o;
    o << "# deepwater triage — " << md_cell(a.file_name) << "\n\n";
    o << "Generated " << now_iso_utc() << " by deepwater.\n\n";

    if (!a.ok) {
        o << "**Assessment failed:** " << md_cell(a.error) << "\n";
        return o.str();
    }

    const Verdict& v = a.verdict;
    const PeImage& img = a.img;

    o << "## Verdict\n\n**" << md_cell(v.summary) << "**\n\n";
    o << "| score | tier | role | exploitability | impact | confidence |\n";
    o << "|---|---|---|---|---|---|\n";
    o << "| " << fmt_score(v.score) << " | " << tier_str(v.tier) << " | "
      << role_str(v.role) << " | " << fmt_score(v.bands.exploitability) << " | "
      << fmt_score(v.bands.impact) << " | " << fmt_score(v.bands.confidence)
      << " |\n\n";

    o << "### Evidence\n\n";
    if (v.reasons.empty() && v.penalties.empty() && v.blockers.empty())
        o << "_No notable evidence._\n";
    for (const auto& s : v.reasons)   o << "- **+** " << md_cell(s) << "\n";
    for (const auto& s : v.penalties) o << "- **-** " << md_cell(s) << "\n";
    for (const auto& s : v.blockers)  o << "- **!** " << md_cell(s) << "\n";
    o << "\n";

    size_t total_funcs = 0;
    for (const auto& m : img.imports) total_funcs += m.functions.size();

    Rows f;
    f.emplace_back("path", a.path);
    f.emplace_back("size", std::to_string(img.bytes.size()) + " bytes");
    f.emplace_back("format", std::string(img.pe32_plus ? "PE32+" : "PE32") +
                                 (img.is_dll ? " (DLL)" : " (EXE)"));
    f.emplace_back("machine", std::string(machine_str(img.machine)) + " (" +
                                  hex32(img.machine) + ")");
    f.emplace_back("subsystem", subsystem_str(img.subsystem));
    f.emplace_back("image base", hex64(img.image_base));
    f.emplace_back("entry point", hex32(img.entry_rva));
    f.emplace_back("timestamp", hex32(img.timestamp) + " (" +
                                    iso_utc(img.timestamp) + ")");
    f.emplace_back("sections", std::to_string(img.sections.size()));
    f.emplace_back("imports", std::to_string(img.imports.size()) + " modules, " +
                                  std::to_string(total_funcs) + " functions");
    f.emplace_back("exports", std::to_string(img.exports.size()) +
                                  (img.export_module.empty()
                                       ? std::string()
                                       : " (module " + img.export_module + ")"));
    f.emplace_back("relocations", img.relocs_stripped ? "STRIPPED" : "present");
    f.emplace_back("protections", protection_summary(a.prot));
    o << "## File\n\n";
    table(o, f);

    Rows s;
    if (a.trust.valid) {
        s.emplace_back("embedded", "VALID (WinVerifyTrust)");
    } else if (a.has_blob) {
        s.emplace_back("embedded", "INVALID — " + a.trust.status_text);
    } else {
        s.emplace_back("embedded", "absent (no blob)");
    }
    if (!a.has_blob) {
        if (!a.catalog.checked) {
            s.emplace_back("catalog", "not checked — " + a.catalog.error);
        } else if (!a.catalog.member) {
            s.emplace_back("catalog", "no membership — file is UNSIGNED");
        } else {
            const size_t slash = a.catalog.catalog_path.find_last_of("\\/");
            const std::string base = slash == std::string::npos
                ? a.catalog.catalog_path
                : a.catalog.catalog_path.substr(slash + 1);
            s.emplace_back("catalog", std::string(a.catalog.verified ? "VALID" : "INVALID") +
                                          " — " + base + " [" + a.catalog.hash_algo +
                                          ", " + a.catalog.status_text + "]");
        }
    }
    s.emplace_back("trusted", a.trusted ? "yes" : "no");
    if (a.signer.present) {
        s.emplace_back("signer", a.signer.signer.subject);
        s.emplace_back("issuer", a.signer.signer.issuer);
        s.emplace_back("validity", a.signer.signer.not_before + " .. " +
                                       a.signer.signer.not_after +
                                       (a.signer.signer.time_valid
                                            ? " (in window)"
                                            : " (OUT OF WINDOW)"));
        s.emplace_back("sha256", a.signer.thumbprint_sha256);
        s.emplace_back("chain", std::to_string(a.signer.chain.size()) + " certs, status " +
                                    chain_status_text(
                                        static_cast<unsigned long>(a.signer.chain_status)));
    }
    o << "## Signature\n\n";
    table(o, s);

    o << "## Dynamic load surface\n\n";
    o << "- loader APIs imported: " << a.dyn.imported.size() << "\n";
    for (const auto& imp : a.dyn.imported) o << "  - `" + md_cell(imp) + "`\n";
    o << "- LoadLibrary referenced: " << (a.dyn.has_loadlibrary ? "yes" : "no")
      << ", GetProcAddress: " << (a.dyn.has_getprocaddress ? "yes" : "no")
      << ", LdrLoadDll: " << (a.dyn.has_ldr ? "yes" : "no") << "\n";
    o << "- string hits: " << a.dyn.string_hits.size()
      << ", DLL strings: " << a.dyn.dll_strings.size()
      << ", IAT xrefs: " << a.dyn.callsites.size() << "\n";
    if (!a.dyn.dll_strings.empty()) {
        o << "- DLL name strings in the image:\n";
        const size_t cap = std::min<size_t>(a.dyn.dll_strings.size(), 20);
        for (size_t i = 0; i < cap; ++i)
            o << "  - `" + md_cell(a.dyn.dll_strings[i].text) + "`\n";
        if (cap < a.dyn.dll_strings.size())
            o << "  - ... (+" << (a.dyn.dll_strings.size() - cap) << " more)\n";
    }
    o << "\n";

    o << "## Dataset cross-reference\n\n";
    if (!a.dataset_loaded) {
        o << "- dataset not loaded (HijackLibs cross-reference unavailable)\n";
    } else if (v.documented_vulns == 0) {
        o << "- not documented in HijackLibs\n";
    } else if (v.role == Role::Target) {
        o << "- documented by " << md_cell(v.documented_vendor.empty() ? "unknown vendor"
                                                                      : v.documented_vendor)
          << ": " << v.documented_vulns << " vulnerable executable(s)\n";
    } else {
        o << "- documented by " << md_cell(v.documented_vendor.empty() ? "unknown vendor"
                                                                      : v.documented_vendor)
          << ": vulnerable host for " << v.documented_vulns << " DLL entry(ies)\n";
    }
    o << "\n";

    if (!img.warnings.empty() || !a.prot.notes.empty()) {
        o << "## Notes\n\n";
        for (const auto& n : img.warnings) o << "- " << md_cell(n) << "\n";
        for (const auto& n : a.prot.notes)  o << "- " << md_cell(n) << "\n";
        o << "\n";
    }

    return o.str();
}

std::string render_scan_markdown(const ScanResult& r, const HijackDataset* dataset) {
    std::ostringstream o;
    o << "# deepwater scan — " << md_cell(r.dir) << "\n\n";
    o << "Generated " << now_iso_utc() << " by deepwater.\n\n";

    if (!r.ok) {
        o << "**Scan failed:** " << md_cell(r.error) << "\n";
        return o.str();
    }

    Rows f;
    f.emplace_back("PE-extension files", std::to_string(r.files_seen) + " (parsed " +
                                             std::to_string(r.rows.size()) +
                                             ", not PE " + std::to_string(r.unparsed) + ")");
    f.emplace_back("trusted", std::to_string(r.trusted));
    f.emplace_back("tiers", std::to_string(r.n_real) + " Real, " +
                                std::to_string(r.n_likely) + " Likely, " +
                                std::to_string(r.n_theo) + " Theoretical, " +
                                std::to_string(r.n_na) + " N-A");
    f.emplace_back("documented", std::to_string(r.n_documented));
    if (dataset != nullptr && dataset->ok) {
        f.emplace_back("dataset", std::to_string(dataset->entries.size()) +
                                      " entries (" +
                                      (dataset->source_hint.empty()
                                           ? std::string("loaded")
                                           : dataset->source_hint) +
                                      ")");
    } else {
        f.emplace_back("dataset", "not loaded — scores lack HijackLibs corroboration");
    }
    o << "## Summary\n\n";
    table(o, f);

    o << "## Candidates\n\n";
    o << "| # | score | tier | role | E/I/C | trust | documented | file |\n";
    o << "|---|---|---|---|---|---|---|---|\n";
    const size_t cap = 200;
    for (size_t i = 0; i < r.rows.size() && i < cap; ++i) {
        const ScanRow& row = r.rows[i];
        o << "| " << (i + 1) << " | " << fmt_score(row.v.score) << " | "
          << tier_str(row.v.tier) << " | " << role_str(row.v.role) << " | "
          << fmt_bands(row.v.bands) << " | " << (row.trusted ? "yes" : "no") << " | "
          << (row.v.documented_vulns > 0 ? "yes" : "-") << " | "
          << md_cell(row.path) << " |\n";
    }
    if (r.rows.size() > cap)
        o << "\n_... (+" << (r.rows.size() - cap) << " more rows not shown)_\n";
    o << "\n";

    o << "## Real and Likely — evidence\n\n";
    bool any = false;
    for (const ScanRow& row : r.rows) {
        if (row.v.tier != Tier::Real && row.v.tier != Tier::Likely) continue;
        any = true;
        o << "### " << md_cell(row.path) << " — " << fmt_score(row.v.score) << " "
          << tier_str(row.v.tier) << "\n\n";
        for (const auto& s : row.v.reasons)   o << "- **+** " << md_cell(s) << "\n";
        for (const auto& s : row.v.penalties) o << "- **-** " << md_cell(s) << "\n";
        for (const auto& s : row.v.blockers)  o << "- **!** " << md_cell(s) << "\n";
        o << "\n";
    }
    if (!any) o << "_None in this sweep._\n\n";

    size_t blocked = 0;
    for (const ScanRow& row : r.rows)
        if (row.v.tier == Tier::NotApplicable && !row.v.blockers.empty()) ++blocked;
    if (blocked > 0) {
        o << "## Blocked (N-A)\n\n";
        size_t shown = 0;
        for (const ScanRow& row : r.rows) {
            if (row.v.tier != Tier::NotApplicable || row.v.blockers.empty()) continue;
            if (shown >= 20) break;
            ++shown;
            o << "- " << md_cell(row.path) << "\n";
            for (const auto& s : row.v.blockers) o << "  - " << md_cell(s) << "\n";
        }
        if (blocked > shown) o << "- ... (+" << (blocked - shown) << " more)\n";
        o << "\n";
    }

    return o.str();
}

} // namespace deepwater
