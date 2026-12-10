// language: C++, file: src/loadscan.cpp, target: Windows 11, MSVC (C++17)
#include "loadscan.hpp"

#include "kdll.hpp"
#include "procmon.hpp"

#include <algorithm>
#include <cctype>

namespace deepwater {
namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool is_probe_operation(const std::string& op) {
    const std::string o = lower(op);
    return o == "createfile" || o == "load image" || o == "createfilemapping";
}

// Procmon Result values we care about.
enum class Res { Success, NotFound, Denied, Other };

Res classify_result(const std::string& r) {
    const std::string s = lower(r);
    if (s.empty()) return Res::Other;
    if (s.find("success") != std::string::npos) return Res::Success;
    if (s.find("name not found") != std::string::npos ||
        s.find("path not found") != std::string::npos ||
        s.find("object name not found") != std::string::npos) {
        return Res::NotFound;
    }
    if (s.find("access denied") != std::string::npos ||
        s.find("sharing violation") != std::string::npos) {
        return Res::Denied;
    }
    return Res::Other;
}

int class_rank(LoadClass c) {
    switch (c) {
        case LoadClass::Phantom:    return 0;
        case LoadClass::Denied:     return 1;
        case LoadClass::Resolvable: return 2;
        case LoadClass::KnownDll:   return 3;
        default:                    return 4;
    }
}

constexpr size_t kMaxProcesses = 8;

} // namespace

const char* load_class_str(LoadClass c) {
    switch (c) {
        case LoadClass::Phantom:    return "Phantom";
        case LoadClass::Denied:     return "Denied";
        case LoadClass::Resolvable: return "Resolvable";
        case LoadClass::KnownDll:   return "KnownDll";
        default:                    return "Unknown";
    }
}

LoadReport classify_loads(const PmLog& log, const KnownDllSet& known) {
    LoadReport rep;
    if (!log.ok) {
        rep.error = log.error.empty() ? "no trace loaded" : log.error;
        return rep;
    }

    // base name (lower) -> observation
    std::vector<LoadObservation> obs;
    auto find = [&](const std::string& key) -> LoadObservation* {
        for (auto& o : obs) {
            if (lower(o.dll) == key) return &o;
        }
        return nullptr;
    };

    for (const auto& e : log.events) {
        if (!has_image_extension(e.path)) { ++rep.rows_ignored; continue; }
        if (!is_probe_operation(e.operation)) { ++rep.rows_ignored; continue; }
        ++rep.rows_considered;

        const std::string base = path_base_name(e.path);
        if (base.empty()) continue;
        const std::string key = lower(base);

        LoadObservation* o = find(key);
        if (!o) {
            LoadObservation fresh;
            fresh.dll = base;
            fresh.first_path = e.path;
            fresh.dir = path_dir_name(e.path);
            obs.push_back(fresh);
            o = &obs.back();
        }
        ++o->events;

        switch (classify_result(e.result)) {
            case Res::Success: ++o->success; break;
            case Res::NotFound: ++o->not_found; break;
            case Res::Denied: ++o->denied; break;
            case Res::Other: break;
        }

        if (!e.process.empty() &&
            std::find(o->processes.begin(), o->processes.end(), e.process) ==
                o->processes.end() &&
            o->processes.size() < kMaxProcesses) {
            o->processes.push_back(e.process);
        }
    }

    if (obs.empty()) {
        rep.error = "no image paths in the trace";
        return rep;
    }

    for (auto& o : obs) {
        if (known.ok && is_known_dll(known, o.dll)) {
            o.cls = LoadClass::KnownDll;
        } else if (o.success > 0) {
            o.cls = LoadClass::Resolvable;
        } else if (o.denied > 0 && o.not_found == 0) {
            o.cls = LoadClass::Denied;
        } else if (o.not_found > 0) {
            o.cls = LoadClass::Phantom;
        } else {
            o.cls = LoadClass::Unknown;
        }
    }

    std::sort(obs.begin(), obs.end(), [](const LoadObservation& a, const LoadObservation& b) {
        const int ra = class_rank(a.cls), rb = class_rank(b.cls);
        if (ra != rb) return ra < rb;
        return lower(a.dll) < lower(b.dll);
    });

    rep.loads = std::move(obs);
    rep.ok = true;
    return rep;
}

} // namespace deepwater
