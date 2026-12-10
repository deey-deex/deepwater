// language: C++, file: src/acl.hpp, target: Windows 11, MSVC (C++17)
// Per-directory write permission, as the loader's search directories need it:
// can the current user plant a DLL here, and could any standard user?
#pragma once

#include <string>
#include <vector>

namespace deepwater {

struct DirPermission {
    std::string dir;
    bool exists = false;
    bool readable_acl = false;
    bool writable_by_me = false;         // AccessCheck with an impersonation token
    bool writable_by_users = false;      // a standard-user SID holds write (below)
    bool writable_by_everyone = false;   // Everyone specifically holds write
    bool deny_ace_for_users = false;     // an explicit deny for a user SID is in front
    std::string writable_by_group;       // which SID granted it ("BUILTIN\Users", ...)
    std::string detail;                  // human-readable explanation
};

DirPermission check_directory(const std::string& dir);
std::vector<DirPermission> check_directories(const std::vector<std::string>& dirs);

} // namespace deepwater
