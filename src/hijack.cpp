// language: C++, file: src/hijack.cpp, target: Windows 11, MSVC (C++17)
// In-house YAML-subset reader for the HijackLibs dataset (Phase 3).
//
// Supported subset (everything the dataset uses):
//   - '---' document markers, '#' comments outside quotes
//   - block mappings  key: value   /   key:  + nested block
//   - block sequences '- scalar', '- key: value' (+ indented continuations),
//     at column 0 (microsoft/built-in style) or indented (3rd_party style)
//   - plain, single-quoted ('' escape) and double-quoted (\n \t \" \\) scalars
//   - literal '|' and folded '>' scalars
// Anything else is tolerated as a plain scalar; structurally broken files are
// counted, never fatal.
#include "hijack.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <system_error>

namespace deepwater {
namespace {

namespace fs = std::filesystem;

std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
    return s.substr(a, b - a);
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string base_name(const std::string& s) {
    const size_t slash = s.find_last_of("\\/");
    return slash == std::string::npos ? s : s.substr(slash + 1);
}

// Remove a trailing comment, honouring quotes ('' escape inside '...').
std::string strip_comment(const std::string& s) {
    bool in_s = false, in_d = false;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '\'' && !in_d) {
            if (in_s && i + 1 < s.size() && s[i + 1] == '\'') { ++i; continue; }
            in_s = !in_s;
        } else if (c == '"' && !in_s) {
            in_d = !in_d;
        } else if (c == '#' && !in_s && !in_d &&
                   (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t')) {
            return s.substr(0, i);
        }
    }
    return s;
}

// Strip one layer of quoting.
std::string unquote(const std::string& s) {
    if (s.size() >= 2 && s.front() == '\'' && s.back() == '\'') {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 1; i + 1 < s.size(); ++i) {
            if (s[i] == '\'' && i + 2 < s.size() && s[i + 1] == '\'') {
                out.push_back('\'');
                ++i;
            } else {
                out.push_back(s[i]);
            }
        }
        return out;
    }
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 1; i + 1 < s.size(); ++i) {
            if (s[i] == '\\' && i + 2 < s.size()) {
                const char n = s[i + 1];
                if (n == 'n') { out.push_back('\n'); ++i; continue; }
                if (n == 't') { out.push_back('\t'); ++i; continue; }
                if (n == '"' || n == '\\') { out.push_back(n); ++i; continue; }
            }
            out.push_back(s[i]);
        }
        return out;
    }
    return s;
}

bool is_item(const std::string& text) {
    return text == "-" || (text.size() >= 2 && text[0] == '-' && text[1] == ' ');
}

// Split "key: value" on the first ': ' outside quotes. A plain scalar that
// merely contains a colon (URLs) will not match: ':' must be followed by
// whitespace or end of line.
bool split_key_value(const std::string& s, std::string& key, std::string& value) {
    bool in_s = false, in_d = false;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '\'' && !in_d) {
            if (in_s && i + 1 < s.size() && s[i + 1] == '\'') { ++i; continue; }
            in_s = !in_s;
        } else if (c == '"' && !in_s) {
            in_d = !in_d;
        } else if (c == ':' && !in_s && !in_d &&
                   (i + 1 == s.size() || s[i + 1] == ' ' || s[i + 1] == '\t')) {
            key = trim(s.substr(0, i));
            value = trim(s.substr(i + 1));
            return !key.empty();
        }
    }
    return false;
}

struct Line {
    size_t indent = 0;
    std::string text; // trimmed, comment-stripped
};

struct Parser {
    std::vector<Line> lines;
    size_t idx = 0;
    bool failed = false;
    std::string error;

    void fail(const std::string& msg) {
        if (!failed) {
            failed = true;
            error = msg + " (line " + std::to_string(idx + 1) + ")";
        }
    }

    bool more() const { return idx < lines.size(); }

    // Parse the block starting at lines[idx] with the given indent.
    void parse_block(size_t indent, YamlNode& node) {
        if (!more() || lines[idx].indent != indent) {
            fail("expected block");
            return;
        }
        if (is_item(lines[idx].text)) parse_seq(indent, node);
        else                          parse_map(indent, node);
    }

    void parse_literal(size_t key_indent, const std::string& marker, std::string& out) {
        // Collect deeper-indented lines; '|' keeps newlines, '>' folds them.
        const bool fold = marker[0] == '>';
        bool first = true;
        size_t block_indent = 0;
        while (more() && lines[idx].indent > key_indent) {
            if (block_indent == 0) block_indent = lines[idx].indent;
            const std::string piece = lines[idx].text;
            ++idx;
            if (piece.empty()) { out.push_back('\n'); continue; }
            if (!first) out.push_back(fold ? ' ' : '\n');
            out += piece;
            first = false;
        }
        (void)block_indent;
    }

    // value handling shared by map entries and inline item pairs.
    void take_value(size_t key_indent, const std::string& raw, YamlNode& out) {
        if (raw.empty()) {
            if (more() && lines[idx].indent > key_indent) {
                parse_block(lines[idx].indent, out);
            } else if (more() && lines[idx].indent == key_indent && is_item(lines[idx].text)) {
                // YAML allows a sequence at the same indent as its key.
                parse_seq(key_indent, out);
            } else {
                out.kind = YamlNode::Kind::Scalar;
                out.scalar.clear();
            }
            return;
        }
        out.kind = YamlNode::Kind::Scalar;
        if (raw == "|" || raw == ">" || raw == "|-" || raw == ">-" || raw == "|+" || raw == ">+") {
            out.scalar.clear();
            parse_literal(key_indent, raw, out.scalar);
            return;
        }
        out.scalar = unquote(raw);
    }

    void parse_map(size_t indent, YamlNode& node) {
        node.kind = YamlNode::Kind::Map;
        while (more() && lines[idx].indent == indent && !is_item(lines[idx].text)) {
            std::string key, value;
            if (!split_key_value(lines[idx].text, key, value)) {
                fail("expected 'key: value'");
                return;
            }
            ++idx;
            YamlNode child;
            take_value(indent, value, child);
            node.map.emplace_back(std::move(key), std::move(child));
            if (failed) return;
        }
    }

    void parse_seq(size_t indent, YamlNode& node) {
        node.kind = YamlNode::Kind::Seq;
        while (more() && lines[idx].indent == indent && is_item(lines[idx].text)) {
            std::string rest = lines[idx].text == "-"
                                 ? std::string()
                                 : trim(lines[idx].text.substr(2));
            ++idx;
            YamlNode item;
            if (rest.empty()) {
                // nested block item
                if (more() && lines[idx].indent > indent) parse_block(lines[idx].indent, item);
                else { item.kind = YamlNode::Kind::Scalar; }
            } else {
                std::string key, value;
                if (split_key_value(rest, key, value)) {
                    // map item starting on the '- ' line; its content indent is
                    // two columns right of the dash.
                    const size_t cindent = indent + 2;
                    item.kind = YamlNode::Kind::Map;
                    YamlNode first;
                    take_value(cindent, value, first);
                    item.map.emplace_back(std::move(key), std::move(first));
                    if (failed) return;
                    // sibling entries of this item
                    while (more() && lines[idx].indent == cindent &&
                           !is_item(lines[idx].text)) {
                        std::string k2, v2;
                        if (!split_key_value(lines[idx].text, k2, v2)) {
                            fail("expected 'key: value' in sequence item");
                            return;
                        }
                        ++idx;
                        YamlNode c2;
                        take_value(cindent, v2, c2);
                        item.map.emplace_back(std::move(k2), std::move(c2));
                        if (failed) return;
                    }
                } else {
                    item.kind = YamlNode::Kind::Scalar;
                    item.scalar = unquote(rest);
                }
            }
            node.seq.push_back(std::move(item));
        }
    }
};

bool read_file(const std::string& path, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::ios_base::end);
    const std::streamoff end = f.tellg();
    if (end < 0 || end > (16 << 20)) return false; // no YML file is 16 MB
    f.seekg(0);
    out.resize(static_cast<size_t>(end));
    if (end > 0 && !f.read(&out[0], end)) return false;
    return true;
}

// Extract a scalar-or-sequence-of-scalars list under key.
void collect_strings(const YamlNode& map, const char* key, std::vector<std::string>& out) {
    const YamlNode* n = map.get(key);
    if (!n) return;
    if (n->kind == YamlNode::Kind::Scalar) {
        if (!n->scalar.empty()) out.push_back(n->scalar);
    } else if (n->kind == YamlNode::Kind::Seq) {
        for (const YamlNode& c : n->seq) {
            if (c.kind == YamlNode::Kind::Scalar && !c.scalar.empty()) out.push_back(c.scalar);
        }
    }
}

} // namespace

// ---------------------------------------------------------------- YamlNode

const YamlNode* YamlNode::get(const std::string& key) const {
    if (kind != Kind::Map) return nullptr;
    for (const auto& kv : map) {
        if (kv.first == key) return &kv.second;
    }
    return nullptr;
}

std::string YamlNode::get_str(const std::string& key) const {
    const YamlNode* n = get(key);
    return (n && n->kind == Kind::Scalar) ? n->scalar : std::string();
}

// ---------------------------------------------------------------- yaml_parse

bool yaml_parse(const std::string& text, YamlNode& out, std::string& error) {
    std::string body = text;
    if (body.size() >= 3 && static_cast<unsigned char>(body[0]) == 0xEF &&
        static_cast<unsigned char>(body[1]) == 0xBB &&
        static_cast<unsigned char>(body[2]) == 0xBF) {
        body.erase(0, 3);
    }

    Parser p;
    size_t pos = 0;
    while (pos <= body.size()) {
        const size_t nl = body.find('\n', pos);
        const size_t end = (nl == std::string::npos) ? body.size() : nl;
        std::string raw = body.substr(pos, end - pos);
        pos = end + 1;
        if (!raw.empty() && raw.back() == '\r') raw.pop_back();

        std::string t = trim(strip_comment(raw));
        if (t.empty() || t == "---" || t == "...") continue;

        size_t indent = 0;
        while (indent < raw.size() && (raw[indent] == ' ' || raw[indent] == '\t')) ++indent;
        // re-derive text without leading whitespace (trim already did, but the
        // comment strip ran on the raw line: strip again on the trimmed form)
        t = trim(strip_comment(raw.substr(indent)));
        if (t.empty()) continue;
        p.lines.push_back({indent, t});
        if (pos > body.size()) break;
    }

    if (p.lines.empty()) {
        out.kind = YamlNode::Kind::Scalar;
        out.scalar.clear();
        return true;
    }

    // Skip a document-level sequence at indent 0? Not used by the dataset —
    // parse whatever the first line starts.
    p.parse_block(p.lines[0].indent, out);
    if (p.failed) {
        error = p.error;
        return false;
    }
    // trailing junk at lower indent than the root block: tolerate
    return true;
}

// ---------------------------------------------------------------- HijackDataset

const HijackEntry* HijackDataset::find(const std::string& dll_name) const {
    const std::string key = lower(dll_name);
    for (const HijackEntry& e : entries) {
        if (lower(e.name) == key) return &e;
    }
    return nullptr;
}

const HijackDataset::VulnExeRef* HijackDataset::find_vulnerable_exe(
    const std::string& exe_name) const {
    const std::string key = lower(base_name(exe_name));
    for (const VulnExeRef& r : vuln_exe_index) {
        if (r.exe == key) return &r;
    }
    return nullptr;
}

size_t HijackDataset::count_vulnerable_exe(const std::string& exe_name) const {
    const std::string key = lower(base_name(exe_name));
    size_t n = 0;
    for (const VulnExeRef& r : vuln_exe_index) {
        if (r.exe == key) ++n;
    }
    return n;
}

HijackDataset load_hijacklibs(const std::string& dir) {
    HijackDataset ds;

    std::error_code ec;
    if (!fs::is_directory(dir, ec)) {
        ds.error = "not a directory: " + dir;
        return ds;
    }

    std::vector<fs::path> files;
    for (fs::recursive_directory_iterator it(dir, ec), last;
         it != last && !ec; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const std::string ext = lower(it->path().extension().string());
        if (ext == ".yml" || ext == ".yaml") files.push_back(it->path());
    }
    std::sort(files.begin(), files.end()); // deterministic order

    for (const fs::path& fp : files) {
        ++ds.files_seen;
        std::string text;
        if (!read_file(fp.string(), text)) {
            ++ds.files_failed;
            continue;
        }
        YamlNode root;
        std::string err;
        if (!yaml_parse(text, root, err) || root.kind != YamlNode::Kind::Map) {
            ++ds.files_failed;
            continue;
        }
        HijackEntry e;
        e.name = root.get_str("Name");
        if (e.name.empty()) {
            ++ds.files_failed;
            continue;
        }
        e.vendor = root.get_str("Vendor");
        collect_strings(root, "ExpectedLocations", e.expected_locations);
        collect_strings(root, "Resources", e.resources);

        const YamlNode* vulns = root.get("VulnerableExecutables");
        if (vulns && vulns->kind == YamlNode::Kind::Seq) {
            for (const YamlNode& item : vulns->seq) {
                if (item.kind != YamlNode::Kind::Map) continue;
                HijackVulnExe v;
                v.path = item.get_str("Path");
                v.type = item.get_str("Type");
                v.condition = item.get_str("Condition");
                collect_strings(item, "SHA256", v.sha256);
                if (!v.path.empty()) e.vulnerable_executables.push_back(std::move(v));
            }
        }

        std::error_code rec;
        const fs::path rel = fs::relative(fp, fs::path(dir), rec);
        e.source = rec ? fp.filename().generic_string() : rel.generic_string();

        ds.entries.push_back(std::move(e));
        ++ds.files_parsed;
    }

    if (ds.entries.empty()) {
        ds.error = ds.files_seen == 0 ? "no yml files found under " + dir
                                      : "no parseable entries (" +
                                        std::to_string(ds.files_failed) + " failed)";
        return ds;
    }

    // Reverse index: every documented vulnerable executable, so a sweep can
    // ask "is this EXE a known vulnerable host?" without re-walking entries.
    for (size_t i = 0; i < ds.entries.size(); ++i) {
        for (const HijackVulnExe& v : ds.entries[i].vulnerable_executables) {
            HijackDataset::VulnExeRef r;
            r.exe = lower(base_name(v.path));
            r.dll = lower(ds.entries[i].name);
            r.type = v.type;
            r.entry_index = i;
            if (!r.exe.empty()) ds.vuln_exe_index.push_back(std::move(r));
        }
    }

    ds.ok = true;
    ds.source_hint = dir;
    return ds;
}

} // namespace deepwater
