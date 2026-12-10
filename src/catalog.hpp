// language: C++, file: src/catalog.hpp, target: Windows 11, MSVC (C++17)
// Catalog-signature verification: many Windows binaries carry no embedded
// Authenticode blob and are trusted only through a .cat membership instead.
// This closes the gap between our report and Get-AuthenticodeSignature.
#pragma once

#include <string>

namespace deepwater {

struct CatalogResult {
    bool checked = false;   // the check ran to completion
    bool member = false;    // some catalog lists this file's hash
    bool verified = false;  // WinVerifyTrust accepted the catalog membership
    std::string hash_algo;  // "SHA-256" (or "SHA-1" fallback)
    std::string hash_hex;
    std::string catalog_path;
    long status = 0;        // raw WinVerifyTrust status for the catalog check
    std::string status_text;
    std::string error;      // why it could not be checked
};

CatalogResult verify_catalog(const std::wstring& path);

} // namespace deepwater
