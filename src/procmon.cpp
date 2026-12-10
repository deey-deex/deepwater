// language: C++, file: src/procmon.cpp, target: Windows 11, MSVC (C++17)
// Header-driven Procmon CSV importer. No assumptions about column order or
// about which optional columns the export included.
#include "procmon.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>

namespace deepwater {
namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
    return s.substr(a, b - a);
}

// Split one CSV record into fields: quotes, doubled quotes, embedded commas.
std::vector<std::string> split_csv_line(const std::string& line) {
    std::vector<std::string> out;
    std::string field;
    bool in_quotes = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (in_quotes) {
            if (c == '"') {
                if (i + 1 < line.size() && line[i + 1] == '"') {
                    field.push_back('"');
                    ++i;
                } else {
                    in_quotes = false;
                }
            } else {
                field.push_back(c);
            }
        } else if (c == '"') {
            in_quotes = true;
        } else if (c == ',') {
            out.push_back(field);
            field.clear();
        } else {
            field.push_back(c);
        }
    }
    out.push_back(field);
    return out;
}

// Split the whole file into records, honouring newlines inside quotes.
std::vector<std::string> split_records(const std::string& text) {
    std::vector<std::string> recs;
    std::string cur;
    bool in_quotes = false;
    for (char c : text) {
        if (c == '"') {
            in_quotes = !in_quotes;
            cur.push_back(c);
        } else if (c == '\n' && !in_quotes) {
            recs.push_back(cur);
            cur.clear();
        } else if (c == '\r') {
            continue; // strip CR everywhere it cannot be meaningful
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) recs.push_back(cur);
    return recs;
}

int find_col(const std::vector<std::string>& cols, std::initializer_list<const char*> names) {
    for (size_t i = 0; i < cols.size(); ++i) {
        const std::string c = lower(trim(cols[i]));
        for (const char* n : names) {
            if (c == n) return static_cast<int>(i);
        }
    }
    return -1;
}

} // namespace

PmLog parse_procmon_csv(const std::string& text) {
    PmLog log;

    std::string body = text;
    // UTF-8 BOM
    if (body.size() >= 3 && static_cast<unsigned char>(body[0]) == 0xEF &&
        static_cast<unsigned char>(body[1]) == 0xBB &&
        static_cast<unsigned char>(body[2]) == 0xBF) {
        body.erase(0, 3);
    }

    const std::vector<std::string> records = split_records(body);
    if (records.empty()) {
        log.error = "empty input";
        return log;
    }

    log.columns = split_csv_line(records[0]);
    for (auto& c : log.columns) c = trim(c);

    const int col_path = find_col(log.columns, {"path", "file name", "image"});
    const int col_op = find_col(log.columns, {"operation", "operation name"});
    if (col_path < 0 || col_op < 0) {
        log.error = "not a Procmon CSV: no Path/Operation column (found " +
                    std::to_string(log.columns.size()) + " columns)";
        return log;
    }
    const int col_result = find_col(log.columns, {"result", "result name"});
    const int col_proc = find_col(log.columns, {"process name", "process"});
    const int col_pid = find_col(log.columns, {"pid"});
    const int col_detail = find_col(log.columns, {"detail"});
    const int col_time = find_col(log.columns, {"time of day", "time", "timestamp"});

    for (size_t r = 1; r < records.size(); ++r) {
        if (trim(records[r]).empty()) continue;
        ++log.rows_total;
        const std::vector<std::string> f = split_csv_line(records[r]);
        if (static_cast<int>(f.size()) <= std::max(col_path, col_op)) {
            ++log.rows_skipped;
            continue;
        }
        PmEvent e;
        e.path = f[static_cast<size_t>(col_path)];
        e.operation = f[static_cast<size_t>(col_op)];
        if (col_result >= 0 && static_cast<int>(f.size()) > col_result) e.result = f[static_cast<size_t>(col_result)];
        if (col_proc >= 0 && static_cast<int>(f.size()) > col_proc) e.process = f[static_cast<size_t>(col_proc)];
        if (col_detail >= 0 && static_cast<int>(f.size()) > col_detail) e.detail = f[static_cast<size_t>(col_detail)];
        if (col_time >= 0 && static_cast<int>(f.size()) > col_time) e.time = f[static_cast<size_t>(col_time)];
        if (col_pid >= 0 && static_cast<int>(f.size()) > col_pid) {
            e.pid = std::strtoull(f[static_cast<size_t>(col_pid)].c_str(), nullptr, 10);
        }
        if (e.path.empty() && e.operation.empty()) {
            ++log.rows_skipped;
            continue;
        }
        log.events.push_back(std::move(e));
    }

    if (log.events.empty()) {
        log.error = "header read but no usable rows";
        return log;
    }
    log.ok = true;
    return log;
}

PmLog parse_procmon_csv_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        PmLog log;
        log.error = "cannot open file";
        return log;
    }
    const auto sz = f.tellg();
    if (sz <= 0 || sz > (static_cast<std::streamoff>(1) << 30)) {
        PmLog log;
        log.error = "unreasonable file size";
        return log;
    }
    f.seekg(0, std::ios::beg);
    std::string text(static_cast<size_t>(sz), '\0');
    if (!f.read(text.data(), sz)) {
        PmLog log;
        log.error = "read failed";
        return log;
    }
    return parse_procmon_csv(text);
}

std::string path_base_name(const std::string& p) {
    const size_t slash = p.find_last_of("\\/");
    if (slash == std::string::npos) return p;
    return p.substr(slash + 1);
}

std::string path_dir_name(const std::string& p) {
    const size_t slash = p.find_last_of("\\/");
    if (slash == std::string::npos) return {};
    if (slash == 2 && p.size() > 2 && p[1] == ':') return p.substr(0, 3); // "C:\"
    return p.substr(0, slash);
}

bool has_image_extension(const std::string& p) {
    const std::string b = lower(path_base_name(p));
    static const char* kExt[] = {".dll", ".exe", ".sys", ".ocx", ".cpl", ".drv", ".scr", ".mui"};
    for (const char* e : kExt) {
        const size_t n = std::char_traits<char>::length(e);
        if (b.size() > n && b.compare(b.size() - n, n, e) == 0) return true;
    }
    return false;
}

} // namespace deepwater
