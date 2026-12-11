// language: C++, file: src/catalog.cpp, target: Windows 11, MSVC (C++17)
// CryptCATAdmin* + WinVerifyTrust(WTD_CHOICE_CATALOG).
#include "catalog.hpp"

#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <cstdio>
#include <vector>

namespace deepwater {
namespace {

std::string hex_upper(const BYTE* p, DWORD n) {
    static const char* kD = "0123456789ABCDEF";
    std::string s;
    s.reserve(static_cast<size_t>(n) * 2);
    for (DWORD i = 0; i < n; ++i) {
        s.push_back(kD[p[i] >> 4]);
        s.push_back(kD[p[i] & 0x0F]);
    }
    return s;
}

std::string narrow(const wchar_t* w) {
    if (!w || !*w) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (need <= 1) return {};
    std::string out(static_cast<size_t>(need - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out.data(), need, nullptr, nullptr);
    return out;
}

std::wstring widen_str(const std::string& s) {
    if (s.empty()) return {};
    const int need = MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()),
                                         nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), out.data(), need);
    return out;
}

// Mirrors the status_text() table in trust.cpp; kept local so catalog.cpp
// stays independent of WinVerifyTrust's UI/policy path.
std::string trust_text(long st) {
    switch (static_cast<DWORD>(st)) {
        case ERROR_SUCCESS:              return "valid";
        case (DWORD)TRUST_E_NOSIGNATURE:        return "not signed";
        case (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN: return "subject form unknown (not a PE)";
        case (DWORD)TRUST_E_EXPLICIT_DISTRUST:  return "explicitly distrusted";
        case (DWORD)CERT_E_UNTRUSTEDROOT:       return "untrusted root";
        case (DWORD)CERT_E_REVOKED:             return "certificate revoked";
        case (DWORD)CERT_E_CHAINING:            return "chain error";
        case (DWORD)CRYPT_E_SECURITY_SETTINGS:  return "blocked by security policy";
        default: {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(st));
            return buf;
        }
    }
}

} // namespace

CatalogResult verify_catalog(const std::wstring& path) {
    CatalogResult r;

    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        r.error = "cannot open file for hashing";
        return r;
    }

    HCATADMIN admin = nullptr;
    bool sha256 = CryptCATAdminAcquireContext2(&admin, nullptr, L"SHA256", nullptr, 0) != FALSE;
    if (!sha256) {
        // Older platforms: fall back to the SHA-1 default context.
        if (!CryptCATAdminAcquireContext(&admin, nullptr, 0)) {
            CloseHandle(file);
            r.error = "CryptCATAdminAcquireContext failed";
            return r;
        }
    }
    r.hash_algo = sha256 ? "SHA-256" : "SHA-1";

    std::vector<BYTE> hash(64);
    DWORD hash_len = static_cast<DWORD>(hash.size());
    BOOL hashed = sha256
        ? CryptCATAdminCalcHashFromFileHandle2(admin, file, &hash_len, hash.data(), 0)
        : CryptCATAdminCalcHashFromFileHandle(file, &hash_len, hash.data(), 0);
    if (!hashed) {
        // retry with the size the API asked for
        if (hash_len > hash.size()) {
            hash.resize(hash_len);
            hashed = sha256
                ? CryptCATAdminCalcHashFromFileHandle2(admin, file, &hash_len, hash.data(), 0)
                : CryptCATAdminCalcHashFromFileHandle(file, &hash_len, hash.data(), 0);
        }
    }
    if (!hashed || hash_len == 0) {
        CryptCATAdminReleaseContext(admin, 0);
        CloseHandle(file);
        r.error = "hash calculation failed";
        return r;
    }
    hash.resize(hash_len);
    r.hash_hex = hex_upper(hash.data(), hash_len);

    // First catalog that carries this hash. We stop after one on purpose:
    // terminating the enum early means WE own the context and must release it.
    HCATINFO prev = nullptr;
    HCATINFO cat = CryptCATAdminEnumCatalogFromHash(admin, hash.data(), hash_len, 0, &prev);
    if (!cat) {
        r.checked = true;
        r.member = false;
        r.error = "file is not a member of any installed catalog";
        CryptCATAdminReleaseContext(admin, 0);
        CloseHandle(file);
        return r;
    }

    CATALOG_INFO ci{};
    ci.cbStruct = sizeof(ci);
    if (!CryptCATCatalogInfoFromContext(cat, &ci, 0)) {
        CryptCATAdminReleaseCatalogContext(admin, cat, 0);
        CryptCATAdminReleaseContext(admin, 0);
        CloseHandle(file);
        r.error = "catalog path unreadable";
        return r;
    }
    r.member = true;
    r.catalog_path = narrow(ci.wszCatalogFile);

    // ---- verify the membership ----
    const std::wstring tag = widen_str(r.hash_hex); // member tag == hash, uppercase hex

    WINTRUST_CATALOG_INFO cat_info{};
    cat_info.cbStruct = sizeof(cat_info);
    cat_info.dwCatalogVersion = 0;
    cat_info.pcwszCatalogFilePath = ci.wszCatalogFile;
    cat_info.pcwszMemberTag = tag.c_str();
    cat_info.pcwszMemberFilePath = path.c_str();
    cat_info.hMemberFile = file;
    cat_info.pbCalculatedFileHash = hash.data();
    cat_info.cbCalculatedFileHash = hash_len;
    cat_info.hCatAdmin = admin;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE; // deterministic offline
    data.dwUnionChoice = WTD_CHOICE_CATALOG;
    data.pCatalog = &cat_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    const LONG st = WinVerifyTrust(nullptr, &policy, &data);
    r.status = st;
    r.verified = (st == ERROR_SUCCESS);
    r.status_text = trust_text(st);
    r.checked = true;

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &data);

    CryptCATAdminReleaseCatalogContext(admin, cat, 0);
    CryptCATAdminReleaseContext(admin, 0);
    CloseHandle(file);
    return r;
}

} // namespace deepwater
