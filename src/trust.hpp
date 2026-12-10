// language: C++, file: src/trust.hpp, target: Windows 11, MSVC (C++17)
// Authenticode verification surface: WinVerifyTrust status + crypt32 signer detail.
#pragma once

#include <string>
#include <vector>

namespace deepwater {

struct TrustResult {
    bool valid = false;   // WinVerifyTrust == ERROR_SUCCESS (embedded signature verifies)
    bool signed_blob = false; // false => TRUST_E_NOSIGNATURE specifically; other crypto
                              // failures set this true. Cert-table presence in the PE
                              // is the authoritative "blob exists" signal (see pe.hpp).
    long status = 0;      // raw HRESULT
    std::string status_text;
};

struct CertInfo {
    bool present = false;
    std::string subject;
    std::string issuer;
    std::string not_before;  // ISO UTC
    std::string not_after;   // ISO UTC
    std::string serial_hex;  // MSB-first display order
    bool time_valid = false; // now inside [not_before, not_after]
};

struct SignerDetail {
    bool present = false;    // an embedded PKCS#7 signer was found
    CertInfo signer;         // leaf (signing) certificate
    std::string thumbprint_sha256;
    std::vector<std::string> chain; // subjects, leaf -> root
    bool chain_ok = false;   // CERT_TRUST_NO_ERROR
    unsigned long chain_status = 0; // raw CERT_TRUST_* bitmask (dwErrorStatus)
    std::string error;       // why absent/failed
};

TrustResult verify_trust(const std::wstring& path);
SignerDetail describe_signer(const std::wstring& path);
std::string chain_status_text(unsigned long status); // CERT_TRUST_* bitmask -> "A|B|C"
std::wstring widen(const std::string& s);

} // namespace deepwater
