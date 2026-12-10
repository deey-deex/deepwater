// language: C++, file: src/acl.cpp, target: Windows 11, MSVC (C++17)
// ACL checks: AccessCheck() answers "can the current user write here"; a DACL
// walk answers "could a standard user (Users/Everyone) write here".
#include "acl.hpp"

#include <windows.h>
#include <aclapi.h>

#include <cstdio>
#include <vector>

namespace deepwater {
namespace {

std::wstring widen_local(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()),
                                      nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

// Write-ish rights that would let someone plant a file in the directory.
constexpr DWORD kWriteMask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES |
                             DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE;

bool sid_equals(const PSID a, const PSID b) {
    if (!a || !b) return false;
    const DWORD sa = GetLengthSid(a);
    const DWORD sb = GetLengthSid(b);
    if (sa != sb || sa == 0) return false;
    return EqualSid(a, b) != FALSE;
}

PSID make_well_known(WELL_KNOWN_SID_TYPE type, std::vector<uint8_t>& storage) {
    DWORD size = SECURITY_MAX_SID_SIZE;
    storage.resize(size);
    if (!CreateWellKnownSid(type, nullptr, storage.data(), &size)) {
        storage.clear();
        return nullptr;
    }
    storage.resize(size);
    return storage.data();
}

} // namespace

DirPermission check_directory(const std::string& dir) {
    DirPermission d;
    d.dir = dir;
    if (dir.empty()) {
        d.detail = "empty path";
        return d;
    }

    const std::wstring wdir = widen_local(dir);
    PACL dacl = nullptr;
    PSID owner = nullptr, group = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD st = GetNamedSecurityInfoW(wdir.c_str(), SE_FILE_OBJECT,
                                           DACL_SECURITY_INFORMATION |
                                               OWNER_SECURITY_INFORMATION |
                                               GROUP_SECURITY_INFORMATION,
                                           &owner, &group, &dacl, nullptr, &sd);
    if (st != ERROR_SUCCESS) {
        d.detail = (st == ERROR_FILE_NOT_FOUND || st == ERROR_PATH_NOT_FOUND)
            ? "path does not exist"
            : "ACL unreadable (0x" + [&] {
                  char b[16];
                  std::snprintf(b, sizeof(b), "%08lX", static_cast<unsigned long>(st));
                  return std::string(b);
              }() + ")";
        if (st == ERROR_FILE_NOT_FOUND || st == ERROR_PATH_NOT_FOUND) d.exists = false;
        if (sd) LocalFree(sd);
        return d;
    }
    d.exists = true;
    d.readable_acl = true;

    // ---- can the current user write here? ----
    HANDLE token = nullptr;
    HANDLE imp = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &token)) {
        if (DuplicateTokenEx(token, TOKEN_ALL_ACCESS, nullptr, SecurityImpersonation,
                             TokenImpersonation, &imp)) {
            GENERIC_MAPPING map{};
            map.GenericRead = FILE_GENERIC_READ;
            map.GenericWrite = FILE_GENERIC_WRITE;
            map.GenericExecute = FILE_GENERIC_EXECUTE;
            map.GenericAll = FILE_ALL_ACCESS;

            DWORD desired = GENERIC_WRITE;
            MapGenericMask(&desired, &map);

            PRIVILEGE_SET privs{};
            DWORD priv_len = sizeof(privs);
            DWORD granted = 0;
            BOOL access = FALSE;
            if (AccessCheck(sd, imp, desired, &map, &privs, &priv_len, &granted, &access)) {
                d.writable_by_me = access != FALSE;
            } else {
                d.detail = "AccessCheck failed";
            }
            CloseHandle(imp);
        }
        CloseHandle(token);
    } else {
        d.detail = "cannot open process token";
    }

    // ---- could a standard user write here? (ordered DACL walk) ----
    // Groups that represent "some ordinary user", in the order Windows
    // evaluates them. C:\Users\Public, for example, grants write to
    // INTERACTIVE rather than to BUILTIN\Users, so tracking only Users
    // would report a plantable directory as safe.
    if (dacl) {
        struct GroupProbe {
            std::vector<uint8_t> storage;
            PSID sid = nullptr;
            WELL_KNOWN_SID_TYPE type{};
            const char* name = nullptr;
            bool decisive = false; // first ACE touching this group wins
            bool allowed = false;
        };
        std::vector<GroupProbe> probes;
        auto add_probe = [&](WELL_KNOWN_SID_TYPE t, const char* name) {
            GroupProbe p;
            p.type = t;
            p.name = name;
            probes.push_back(std::move(p));
        };
        add_probe(WinBuiltinUsersSid, "BUILTIN\\Users");
        add_probe(WinWorldSid, "Everyone");
        add_probe(WinInteractiveSid, "NT AUTHORITY\\INTERACTIVE");
        add_probe(WinAuthenticatedUserSid, "NT AUTHORITY\\AUTHENTICATED USERS");
        for (auto& p : probes) {
            if (make_well_known(p.type, p.storage)) p.sid = p.storage.data();
        }

        for (WORD i = 0; i < dacl->AceCount; ++i) {
            LPVOID ace = nullptr;
            if (!GetAce(dacl, i, &ace) || !ace) continue;
            const auto* hdr = static_cast<const ACE_HEADER*>(ace);

            // mask + subject SID for the ACE kinds that carry a plain SID
            DWORD mask = 0;
            PSID sid = nullptr;
            bool is_deny = false;
            switch (hdr->AceType) {
                case ACCESS_ALLOWED_ACE_TYPE:
                case ACCESS_DENIED_ACE_TYPE: {
                    const auto* a = static_cast<const ACCESS_ALLOWED_ACE*>(ace);
                    mask = a->Mask;
                    sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&a->SidStart));
                    is_deny = (hdr->AceType == ACCESS_DENIED_ACE_TYPE);
                    break;
                }
                case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
                case ACCESS_DENIED_OBJECT_ACE_TYPE: {
                    const auto* a = static_cast<const ACCESS_ALLOWED_OBJECT_ACE*>(ace);
                    mask = a->Mask;
                    sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&a->SidStart));
                    is_deny = (hdr->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE);
                    break;
                }
                default:
                    continue; // audit/system/resource ACEs grant nothing here
            }

            if (mask == 0 || (mask & kWriteMask) == 0) continue;
            if ((hdr->AceFlags & INHERIT_ONLY_ACE) != 0) continue; // applies to children only
            if (!sid || !IsValidSid(sid)) continue;

            for (auto& p : probes) {
                if (p.decisive || !p.sid) continue;
                if (!sid_equals(sid, p.sid)) continue;
                p.decisive = true;
                p.allowed = !is_deny;
            }
        }

        for (const auto& p : probes) {
            if (!p.decisive) continue;
            if (p.allowed) {
                d.writable_by_users = true;
                if (!d.writable_by_group.empty()) d.writable_by_group += ", ";
                d.writable_by_group += p.name;
                if (std::string(p.name) == "Everyone") d.writable_by_everyone = true;
            } else {
                d.deny_ace_for_users = true;
            }
        }
    }

    if (d.detail.empty()) {
        if (d.writable_by_me && d.writable_by_users) {
            d.detail = "writable by you and by standard users (" + d.writable_by_group + ")";
        } else if (d.writable_by_me) {
            d.detail = "writable by current user only (no standard-user write)";
        } else if (d.writable_by_users) {
            d.detail = "not writable by you; standard-user write via " + d.writable_by_group;
        } else {
            d.detail = "not writable by standard users";
        }
    }

    if (sd) LocalFree(sd);
    return d;
}

std::vector<DirPermission> check_directories(const std::vector<std::string>& dirs) {
    std::vector<DirPermission> out;
    out.reserve(dirs.size());
    for (const auto& d : dirs) {
        if (d.empty()) continue;
        bool seen = false;
        for (const auto& e : out) {
            if (_stricmp(e.dir.c_str(), d.c_str()) == 0) { seen = true; break; }
        }
        if (seen) continue;
        out.push_back(check_directory(d));
    }
    return out;
}

} // namespace deepwater
