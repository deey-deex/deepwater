// language: C++, file: src/trust.cpp, target: Windows 11, MSVC (C++17)
// WinVerifyTrust wrapper: WTD_UI_NONE, no network revocation (deterministic on bench).
#include "trust.hpp"

#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>

#include <cstdint>
#include <cstdio>
#include <ctime>

namespace deepwater {

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

namespace {

std::string status_text(long st) {
    switch (static_cast<DWORD>(st)) {
        case ERROR_SUCCESS:              return "valid";
        case (DWORD)TRUST_E_NOSIGNATURE:        return "not signed";
        case (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN: return "subject form unknown (not a PE)";
        case (DWORD)TRUST_E_EXPLICIT_DISTRUST:  return "explicitly distrusted";
        case (DWORD)CERT_E_EXPIRED:             return "certificate expired";
        case (DWORD)CERT_E_UNTRUSTEDROOT:       return "untrusted root";
        case (DWORD)CERT_E_REVOKED:             return "certificate revoked";
        case (DWORD)CERT_E_CHAINING:            return "chain error";
        case (DWORD)CERT_E_WRONG_USAGE:         return "wrong usage";
        case (DWORD)CERT_E_PATHLENCONST:        return "path length constraint";
        case (DWORD)CERT_E_CRITICAL:            return "critical extension error";
        case (DWORD)CERT_E_MALFORMED:           return "malformed certificate";
        case (DWORD)CRYPT_E_SECURITY_SETTINGS:  return "blocked by security policy";
        case (DWORD)CERT_E_PURPOSE:             return "wrong certificate purpose";
        default: {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(st));
            return buf;
        }
    }
}

std::string filetime_iso(const FILETIME& ft) {
    ULARGE_INTEGER u{};
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    if (u.QuadPart == 0) return "?";
    constexpr uint64_t kEpoch = 116444736000000000ULL; // 1601 -> 1970, in 100ns
    if (u.QuadPart < kEpoch) return "pre-1970";
    const time_t t = static_cast<time_t>((u.QuadPart - kEpoch) / 10000000ULL);
    tm lt{};
    if (gmtime_s(&lt, &t) != 0) return "?";
    char buf[32];
    if (strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%SZ", &lt) == 0) return "?";
    return buf;
}

bool filetime_now_valid(const FILETIME& nb, const FILETIME& na) {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    ULARGE_INTEGER a{}, b{}, c{};
    a.LowPart = nb.dwLowDateTime;  a.HighPart = nb.dwHighDateTime;
    b.LowPart = na.dwLowDateTime;  b.HighPart = na.dwHighDateTime;
    c.LowPart = now.dwLowDateTime; c.HighPart = now.dwHighDateTime;
    return c.QuadPart >= a.QuadPart && c.QuadPart <= b.QuadPart;
}

std::string hex_of(const uint8_t* p, size_t n) {
    static const char* kDigits = "0123456789ABCDEF";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(kDigits[p[i] >> 4]);
        s.push_back(kDigits[p[i] & 0x0F]);
    }
    return s;
}

std::string cert_name(PCERT_NAME_BLOB blob) {
    if (!blob || blob->cbData == 0) return {};
    char buf[1024];
    // X500 + reverse => "CN=leaf, O=..., C=US" (leaf first, comma separated).
    const DWORD n = CertNameToStrA(X509_ASN_ENCODING, blob,
                                   CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                                   buf, sizeof(buf));
    if (n == 0 || n > sizeof(buf)) return {};
    return std::string(buf, n - 1); // n includes the terminator
}

} // namespace

std::string chain_status_text(unsigned long status) {
    if (status == 0) return "ok";
    struct Bit { unsigned long mask; const char* name; };
    static const Bit kBits[] = {
        {CERT_TRUST_IS_NOT_TIME_VALID,            "NOT_TIME_VALID"},
        {CERT_TRUST_IS_NOT_TIME_NESTED,           "NOT_TIME_NESTED"},
        {CERT_TRUST_IS_REVOKED,                   "REVOKED"},
        {CERT_TRUST_IS_NOT_SIGNATURE_VALID,       "NOT_SIGNATURE_VALID"},
        {CERT_TRUST_IS_NOT_VALID_FOR_USAGE,       "NOT_VALID_FOR_USAGE"},
        {CERT_TRUST_IS_UNTRUSTED_ROOT,            "UNTRUSTED_ROOT"},
        {CERT_TRUST_REVOCATION_STATUS_UNKNOWN,    "REVOCATION_UNKNOWN"},
        {CERT_TRUST_IS_CYCLIC,                    "CYCLIC"},
        {CERT_TRUST_INVALID_EXTENSION,            "INVALID_EXTENSION"},
        {CERT_TRUST_INVALID_POLICY_CONSTRAINTS,   "INVALID_POLICY_CONSTRAINTS"},
        {CERT_TRUST_INVALID_BASIC_CONSTRAINTS,    "INVALID_BASIC_CONSTRAINTS"},
        {CERT_TRUST_INVALID_NAME_CONSTRAINTS,     "INVALID_NAME_CONSTRAINTS"},
        {CERT_TRUST_IS_PARTIAL_CHAIN,             "PARTIAL_CHAIN"},
        {CERT_TRUST_IS_OFFLINE_REVOCATION,        "OFFLINE_REVOCATION"},
        {CERT_TRUST_IS_EXPLICIT_DISTRUST,         "EXPLICIT_DISTRUST"},
        {CERT_TRUST_HAS_WEAK_SIGNATURE,           "WEAK_SIGNATURE"},
        {CERT_TRUST_NO_ISSUANCE_CHAIN_POLICY,     "NO_CHAIN_POLICY"},
    };
    std::string out;
    for (const auto& b : kBits) {
        if (status & b.mask) {
            if (!out.empty()) out += "|";
            out += b.name;
        }
    }
    if (out.empty()) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "0x%08lX", status);
        return buf;
    }
    return out;
}

SignerDetail describe_signer(const std::wstring& path) {
    SignerDetail d;

    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    DWORD encoding = 0, content = 0, format = 0;

    // Fails with no embedded PKCS#7 (catalog-signed or unsigned) -> present stays false.
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
                          CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                          CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                          &encoding, &content, &format, &store, &msg, nullptr)) {
        d.error = "no embedded PKCS#7 (catalog-signed or unsigned)";
        return d;
    }

    auto cleanup = [&]() {
        if (msg) CryptMsgClose(msg);
        if (store) CertCloseStore(store, 0);
    };

    // ---- signer info ----
    DWORD signer_size = 0;
    if (!CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signer_size) ||
        signer_size == 0) {
        d.error = "signer info unreadable";
        cleanup();
        return d;
    }
    std::vector<uint8_t> signer_buf(signer_size);
    if (!CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, signer_buf.data(), &signer_size)) {
        d.error = "signer info read failed";
        cleanup();
        return d;
    }
    const auto* si = reinterpret_cast<const CMSG_SIGNER_INFO*>(signer_buf.data());

    // ---- leaf cert: match issuer + serial from signer info ----
    CERT_INFO look{};
    look.Issuer = si->Issuer;
    look.SerialNumber = si->SerialNumber;
    PCCERT_CONTEXT cert = CertFindCertificateInStore(
        store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &look, nullptr);
    if (!cert) {
        d.error = "signer certificate not found in blob";
        cleanup();
        return d;
    }

    d.present = true;
    d.signer.present = true;
    d.signer.subject = cert_name(&cert->pCertInfo->Subject);
    d.signer.issuer = cert_name(&cert->pCertInfo->Issuer);
    d.signer.not_before = filetime_iso(cert->pCertInfo->NotBefore);
    d.signer.not_after = filetime_iso(cert->pCertInfo->NotAfter);
    d.signer.time_valid = filetime_now_valid(cert->pCertInfo->NotBefore, cert->pCertInfo->NotAfter);
    // CRYPT_INTEGER_BLOB stores the serial little-endian; display is MSB-first
    // (matches how every other tool prints it, e.g. PS SerialNumber).
    const auto& sn = cert->pCertInfo->SerialNumber;
    d.signer.serial_hex.clear();
    d.signer.serial_hex.reserve(sn.cbData * 2);
    for (DWORD i = sn.cbData; i > 0; --i) {
        d.signer.serial_hex += hex_of(&sn.pbData[i - 1], 1);
    }

    // ---- SHA-256 thumbprint over the DER ----
    DWORD hash_size = 0;
    if (CryptHashCertificate2(L"SHA256", 0, nullptr, cert->pbCertEncoded, cert->cbCertEncoded,
                              nullptr, &hash_size) &&
        hash_size > 0 && hash_size <= 64) {
        std::vector<uint8_t> hash(hash_size);
        if (CryptHashCertificate2(L"SHA256", 0, nullptr, cert->pbCertEncoded, cert->cbCertEncoded,
                                  hash.data(), &hash_size)) {
            d.thumbprint_sha256 = hex_of(hash.data(), hash_size);
        }
    }

    // ---- chain: intermediates live in the same blob store ----
    CERT_CHAIN_PARA para{};
    para.cbSize = sizeof(para);
    // RequestedUsage left zeroed -> any purpose; WinVerifyTrust already applied policy.
    PCCERT_CHAIN_CONTEXT cc = nullptr;
    if (CertGetCertificateChain(nullptr, cert, nullptr, store, &para,
                                CERT_CHAIN_CACHE_END_CERT, nullptr, &cc) && cc) {
        d.chain_status = cc->TrustStatus.dwErrorStatus;
        d.chain_ok = (cc->TrustStatus.dwErrorStatus == CERT_TRUST_NO_ERROR);
        if (cc->cChain > 0 && cc->rgpChain[0] != nullptr) {
            const PCERT_SIMPLE_CHAIN simple = cc->rgpChain[0];
            for (DWORD i = 0; i < simple->cElement; ++i) {
                const PCCERT_CONTEXT el = simple->rgpElement[i]->pCertContext;
                if (el) d.chain.push_back(cert_name(&el->pCertInfo->Subject));
            }
        }
        CertFreeCertificateChain(cc);
    } else {
        d.chain_ok = false;
        d.chain_status = 0xFFFFFFFFUL; // chain could not be built at all
    }

    CertFreeCertificateContext(cert);
    cleanup();
    return d;
}

TrustResult verify_trust(const std::wstring& path) {
    TrustResult r;

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE; // no network: deterministic results on bench
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &fileInfo;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    const LONG st = WinVerifyTrust(nullptr, &policy, &data);
    r.status = st;
    r.valid = (st == ERROR_SUCCESS);
    r.signed_blob = (static_cast<DWORD>(st) != TRUST_E_NOSIGNATURE);
    r.status_text = status_text(st);

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &data);

    return r;
}

} // namespace deepwater
