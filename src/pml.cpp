// language: C++, file: src/pml.cpp, target: Windows 11, MSVC (C++17)
// Native Procmon PML reader. Layout implemented from the published
// procmon-parser format specification (docs only, no vendored code):
//   header (0x3A8) -> strings table -> process table -> event offsets array
//   -> event records (common struct + stack frames + detail blob).
// Validation is empirical: rows are compared against Procmon's own CSV
// export of the same capture (tests/fixtures/loader_capture_truth.csv).
#include "pml.hpp"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace deepwater {
namespace {

// ---------------------------------------------------------------- Reader

// Random-access reader over the whole file with bounds checking.
struct Reader {
    std::ifstream f;
    uint64_t size = 0;
    bool bad = false;

    explicit Reader(const std::string& path) : f(path, std::ios::binary) {
        if (!f) { bad = true; return; }
        f.seekg(0, std::ios::ios_base::end);
        const std::streamoff end = f.tellg();
        if (end <= 0) { bad = true; return; }
        size = static_cast<uint64_t>(end);
        f.seekg(0);
        if (!f) bad = true;
    }

    uint64_t tell() {
        if (bad) return 0;
        const std::streamoff p = f.tellg();
        if (p < 0) { bad = true; return 0; }
        return static_cast<uint64_t>(p);
    }

    bool seek(uint64_t at) {
        if (bad) return false;
        if (at > size) { bad = true; return false; }
        f.seekg(static_cast<std::streamoff>(at));
        if (!f) { bad = true; return false; }
        return true;
    }

    bool read(void* dst, uint64_t n) {
        if (bad) return false;
        const uint64_t at = tell();
        if (at + n > size) { bad = true; return false; }
        f.read(static_cast<char*>(dst), static_cast<std::streamsize>(n));
        if (static_cast<uint64_t>(f.gcount()) != n) { bad = true; return false; }
        return true;
    }

    bool skip(uint64_t n) { return seek(tell() + n); }

    uint8_t  u8()  { uint8_t v = 0;  read(&v, 1); return v; }
    uint16_t u16() { uint16_t v = 0; read(&v, 2); return v; }
    uint32_t u32() { uint32_t v = 0; read(&v, 4); return v; }
    uint64_t u64() { uint64_t v = 0; read(&v, 8); return v; }
};

// Bounds-checked cursor over one event's detail blob.
struct Buf {
    const char* p = nullptr;
    uint64_t n = 0;
    uint64_t at = 0;
    bool bad = false;

    bool need(uint64_t k) {
        if (bad || at + k > n) { bad = true; return false; }
        return true;
    }
    bool skip(uint64_t k) { return need(k) && ((at += k), true); }
    uint8_t u8()  { if (!need(1)) return 0;  return static_cast<uint8_t>(p[at++]); }
    uint16_t u16() {
        if (!need(2)) return 0;
        const uint16_t v = static_cast<uint8_t>(p[at]) |
                           static_cast<uint16_t>(static_cast<uint8_t>(p[at + 1])) << 8;
        at += 2;
        return v;
    }
    uint32_t u32() {
        if (!need(4)) return 0;
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(static_cast<uint8_t>(p[at + i])) << (8 * i);
        at += 4;
        return v;
    }
};

// ---------------------------------------------------------------- helpers

std::string utf16le_to_utf8(const char* p, uint64_t bytes) {
    const uint64_t nchars = bytes / 2;
    std::wstring w;
    w.reserve(static_cast<size_t>(nchars));
    for (uint64_t i = 0; i < nchars; ++i) {
        const wchar_t c = static_cast<wchar_t>(
            static_cast<uint8_t>(p[2 * i]) |
            (static_cast<uint16_t>(static_cast<uint8_t>(p[2 * i + 1])) << 8));
        if (c == 0) break; // read_utf16 stops at the first NUL
        w.push_back(c);
    }
    if (w.empty()) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, w.data(),
                                         static_cast<int>(w.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string s(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        s.data(), need, nullptr, nullptr);
    return s;
}

// Decode a detail string given its u16 info (bit15 = ascii, low15 = char count).
std::string decode_detail_string(Buf& b, uint16_t info) {
    const bool ascii = (info & 0x8000u) != 0;
    const uint64_t count = info & 0x7FFFu;
    if (ascii) {
        if (!b.need(count)) return {};
        std::string s(b.p + b.at, static_cast<size_t>(count));
        b.at += count;
        return s;
    }
    if (!b.need(count * 2)) return {};
    const std::string s = utf16le_to_utf8(b.p + b.at, count * 2);
    b.at += count * 2;
    return s;
}

// A detail string: u16 info, u16 pad, then the bytes (filesystem / Load Image).
std::string read_detail_string(Buf& b) {
    const uint16_t info = b.u16();
    if (b.bad) return {};
    b.skip(2); // padding between info and string
    if (b.bad) return {};
    return decode_detail_string(b, info);
}

// "h:mm:ss.fffffff AM/PM" — Procmon's Time of Day column (local time).
std::string format_filetime(uint64_t ft) {
    FILETIME ftf;
    ftf.dwLowDateTime = static_cast<DWORD>(ft & 0xFFFFFFFFu);
    ftf.dwHighDateTime = static_cast<DWORD>(ft >> 32);
    FILETIME lft;
    if (!FileTimeToLocalFileTime(&ftf, &lft)) return {};
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&lft, &st)) return {};
    const uint64_t local = static_cast<uint64_t>(lft.dwHighDateTime) << 32 | lft.dwLowDateTime;
    const uint32_t frac = static_cast<uint32_t>(local % 10000000ULL); // 100ns units -> 7 digits
    int h = st.wHour % 12;
    if (h == 0) h = 12;
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%d:%02u:%02u.%07u %s", h, st.wMinute, st.wSecond,
                  frac, st.wHour < 12 ? "AM" : "PM");
    return buf;
}

// ---------------------------------------------------------------- name tables

struct NameEntry { uint32_t v; const char* name; };

// Event classes (rendered names only used for lookup keys here).
constexpr uint32_t kClassProcess = 1;
constexpr uint32_t kClassRegistry = 2;
constexpr uint32_t kClassFile = 3;
constexpr uint32_t kClassProfiling = 4;
constexpr uint32_t kClassNetwork = 5;
constexpr uint32_t kClassIpc = 6;

// ProcessOperation — SpacedOperation (underscores render as spaces).
const NameEntry kProcessOps[] = {
    {0, "Process Defined"},   {1, "Process Create"}, {2, "Process Exit"},
    {3, "Thread Create"},     {4, "Thread Exit"},    {5, "Load Image"},
    {6, "Thread Profile"},    {7, "Process Start"},  {8, "Process Statistics"},
    {9, "System Statistics"},
};

// RegistryOperation — verbatim.
const NameEntry kRegistryOps[] = {
    {0, "RegOpenKey"},   {1, "RegCreateKey"},          {2, "RegCloseKey"},
    {3, "RegQueryKey"},  {4, "RegSetValue"},           {5, "RegQueryValue"},
    {6, "RegEnumValue"}, {7, "RegEnumKey"},            {8, "RegSetInfoKey"},
    {9, "RegDeleteKey"}, {10, "RegDeleteValue"},       {11, "RegFlushKey"},
    {12, "RegLoadKey"},  {13, "RegUnloadKey"},         {14, "RegRenameKey"},
    {15, "RegQueryMultipleValueKey"}, {16, "RegSetKeySecurity"}, {17, "RegQueryKeySecurity"},
};

// FilesystemOperation — verbatim (also used by the IPC class).
const NameEntry kFilesystemOps[] = {
    {0, "VolumeDismount"}, {1, "VolumeMount"},
    {2, "FASTIO_MDL_WRITE_COMPLETE"}, {3, "WriteFile2"},
    {4, "FASTIO_MDL_READ_COMPLETE"},  {5, "ReadFile2"},
    {6, "QueryOpen"}, {7, "FASTIO_CHECK_IF_POSSIBLE"},
    {8, "IRP_MJ_12"}, {9, "IRP_MJ_11"}, {10, "IRP_MJ_10"}, {11, "IRP_MJ_9"}, {12, "IRP_MJ_8"},
    {13, "FASTIO_NOTIFY_STREAM_FO_CREATION"},
    {14, "FASTIO_RELEASE_FOR_CC_FLUSH"}, {15, "FASTIO_ACQUIRE_FOR_CC_FLUSH"},
    {16, "FASTIO_RELEASE_FOR_MOD_WRITE"}, {17, "FASTIO_ACQUIRE_FOR_MOD_WRITE"},
    {18, "FASTIO_RELEASE_FOR_SECTION_SYNCHRONIZATION"},
    {19, "CreateFileMapping"}, {20, "CreateFile"}, {21, "CreatePipe"},
    {22, "IRP_MJ_CLOSE"}, {23, "ReadFile"}, {24, "WriteFile"},
    {25, "QueryInformationFile"}, {26, "SetInformationFile"},
    {27, "QueryEAFile"}, {28, "SetEAFile"}, {29, "FlushBuffersFile"},
    {30, "QueryVolumeInformation"}, {31, "SetVolumeInformation"},
    {32, "DirectoryControl"}, {33, "FileSystemControl"},
    {34, "DeviceIoControl"}, {35, "InternalDeviceIoControl"},
    {36, "Shutdown"}, {37, "LockUnlockFile"}, {38, "CloseFile"},
    {39, "CreateMailSlot"}, {40, "QuerySecurityFile"}, {41, "SetSecurityFile"},
    {42, "Power"}, {43, "SystemControl"}, {44, "DeviceChange"},
    {45, "QueryFileQuota"}, {46, "SetFileQuota"}, {47, "PlugAndPlay"},
};

// ProfilingOperation — SpacedOperation.
const NameEntry kProfilingOps[] = {
    {0, "Thread Profiling"}, {1, "Process Profiling"}, {2, "Debug Output Profiling"},
};

// NetworkOperation — verbatim; the CSV prefixes the protocol ("TCP Connect").
const NameEntry kNetworkOps[] = {
    {0, "Unknown"}, {1, "Other"}, {2, "Send"}, {3, "Receive"}, {4, "Accept"},
    {5, "Connect"}, {6, "Disconnect"}, {7, "Reconnect"}, {8, "Retransmit"},
    {9, "TCPCopy"},
};

// Filesystem sub-operations (rendered when the detail's sub-op byte != 0 and
// the base operation has a sub-op table; unknown sub-op value -> "<Unknown>").
const NameEntry kSubQueryVol[] = { // base 30
    {1, "QueryInformationVolume"}, {2, "QueryLabelInformationVolume"},
    {3, "QuerySizeInformationVolume"}, {4, "QueryDeviceInformationVolume"},
    {5, "QueryAttributeInformationVolume"}, {6, "QueryControlInformationVolume"},
    {7, "QueryFullSizeInformationVolume"}, {8, "QueryObjectIdInformationVolume"},
};
const NameEntry kSubSetVol[] = { // base 31
    {1, "SetControlInformationVolume"}, {2, "SetLabelInformationVolume"},
    {8, "SetObjectIdInformationVolume"},
};
const NameEntry kSubQueryInfo[] = { // base 25
    {0x04, "QueryBasicInformationFile"}, {0x05, "QueryStandardInformationFile"},
    {0x06, "QueryFileInternalInformationFile"}, {0x07, "QueryEaInformationFile"},
    {0x09, "QueryNameInformationFile"}, {0x0e, "QueryPositionInformationFile"},
    {0x12, "QueryAllInformationFile"}, {0x14, "QueryEndOfFile"},
    {0x16, "QueryStreamInformationFile"}, {0x1c, "QueryCompressionInformationFile"},
    {0x1d, "QueryId"}, {0x1f, "QueryMoveClusterInformationFile"},
    {0x22, "QueryNetworkOpenInformationFile"}, {0x23, "QueryAttributeTagFile"},
    {0x25, "QueryIdBothDirectory"}, {0x27, "QueryValidDataLength"},
    {0x28, "QueryShortNameInformationFile"}, {0x2b, "QueryIoPiorityHint"},
    {0x2e, "QueryLinks"}, {0x30, "QueryNormalizedNameInformationFile"},
    {0x31, "QueryNetworkPhysicalNameInformationFile"},
    {0x32, "QueryIdGlobalTxDirectoryInformation"},
    {0x33, "QueryIsRemoteDeviceInformation"}, {0x34, "QueryAttributeCacheInformation"},
    {0x35, "QueryNumaNodeInformation"}, {0x36, "QueryStandardLinkInformation"},
    {0x37, "QueryRemoteProtocolInformation"},
    {0x38, "QueryRenameInformationBypassAccessCheck"},
    {0x39, "QueryLinkInformationBypassAccessCheck"},
    {0x3a, "QueryVolumeNameInformation"}, {0x3b, "QueryIdInformation"},
    {0x3c, "QueryIdExtdDirectoryInformation"}, {0x3e, "QueryHardLinkFullIdInformation"},
    {0x3f, "QueryIdExtdBothDirectoryInformation"},
    {0x43, "QueryDesiredStorageClassInformation"}, {0x44, "QueryStatInformation"},
    {0x45, "QueryMemoryPartitionInformation"}, {0x46, "QuerySatLxInformation"},
    {0x47, "QueryCaseSensitiveInformation"}, {0x48, "QueryLinkInformationEx"},
    {0x49, "QueryLinkInfomraitonBypassAccessCheck"},
    {0x4a, "QueryStorageReservedIdInformation"},
    {0x4b, "QueryCaseSensitiveInformationForceAccessCheck"},
};
const NameEntry kSubSetInfo[] = { // base 26
    {0x04, "SetBasicInformationFile"}, {0x0a, "SetRenameInformationFile"},
    {0x0b, "SetLinkInformationFile"}, {0x0d, "SetDispositionInformationFile"},
    {0x0e, "SetPositionInformationFile"}, {0x13, "SetAllocationInformationFile"},
    {0x14, "SetEndOfFileInformationFile"}, {0x16, "SetFileStreamInformation"},
    {0x17, "SetPipeInformation"}, {0x27, "SetValidDataLengthInformationFile"},
    {0x28, "SetShortNameInformation"}, {0x3d, "SetReplaceCompletionInformation"},
    {0x40, "SetDispositionInformationEx"}, {0x41, "SetRenameInformationEx"},
    {0x42, "SetRenameInformationExBypassAccessCheck"},
    {0x4a, "SetStorageReservedIdInformation"},
};
const NameEntry kSubDirCtrl[] = { // base 32
    {1, "QueryDirectory"}, {2, "NotifyChangeDirectory"},
};
const NameEntry kSubPnp[] = { // base 47
    {0x00, "StartDevice"}, {0x01, "QueryRemoveDevice"}, {0x02, "RemoveDevice"},
    {0x03, "CancelRemoveDevice"}, {0x04, "StopDevice"}, {0x05, "QueryStopDevice"},
    {0x06, "CancelStopDevice"}, {0x07, "QueryDeviceRelations"}, {0x08, "QueryInterface"},
    {0x09, "QueryCapabilities"}, {0x0a, "QueryResources"}, {0x0b, "QueryResourceRequirements"},
    {0x0c, "QueryDeviceText"}, {0x0d, "FilterResourceRequirements"}, {0x0f, "ReadConfig"},
    {0x10, "WriteConfig"}, {0x11, "Eject"}, {0x12, "SetLock"}, {0x13, "QueryId2"},
    {0x14, "QueryPnpDeviceState"}, {0x15, "QueryBusInformation"},
    {0x16, "DeviceUsageNotification"}, {0x17, "SurpriseRemoval"},
    {0x18, "QueryLegacyBusInformation"},
};
const NameEntry kSubLock[] = { // base 37
    {1, "LockFile"}, {2, "UnlockFileSingle"}, {3, "UnlockFileAll"}, {4, "UnlockFileByKey"},
};

template <size_t N>
const char* lookup(const NameEntry (&t)[N], uint32_t v) {
    for (size_t i = 0; i < N; ++i) {
        if (t[i].v == v) return t[i].name;
    }
    return nullptr;
}

const char* sub_table(uint32_t base, const NameEntry** tbl, size_t* count) {
    switch (base) {
        case 30: *tbl = kSubQueryVol; *count = sizeof(kSubQueryVol) / sizeof(NameEntry); return "ok";
        case 31: *tbl = kSubSetVol;   *count = sizeof(kSubSetVol) / sizeof(NameEntry);   return "ok";
        case 25: *tbl = kSubQueryInfo; *count = sizeof(kSubQueryInfo) / sizeof(NameEntry); return "ok";
        case 26: *tbl = kSubSetInfo;  *count = sizeof(kSubSetInfo) / sizeof(NameEntry);  return "ok";
        case 32: *tbl = kSubDirCtrl;  *count = sizeof(kSubDirCtrl) / sizeof(NameEntry);  return "ok";
        case 47: *tbl = kSubPnp;      *count = sizeof(kSubPnp) / sizeof(NameEntry);      return "ok";
        case 37: *tbl = kSubLock;     *count = sizeof(kSubLock) / sizeof(NameEntry);     return "ok";
        default: *tbl = nullptr; *count = 0; return "none";
    }
}

const char* lookup_n(const NameEntry* t, size_t n, uint32_t v) {
    for (size_t i = 0; i < n; ++i) {
        if (t[i].v == v) return t[i].name;
    }
    return nullptr;
}

// ---------------------------------------------------------------- result table

struct ResultEntry { uint32_t code; const char* text; };

// Procmon's _ErrorCodeMessages (155 entries); unknown codes -> "0x%X".
const ResultEntry kResults[] = {
    {0u, "SUCCESS"},
    {0x103u, ""},
    {0x104u, "REPARSE"},
    {0x105u, "MORE ENTRIES"},
    {0x108u, "OPLOCK BREAK IN PROGRESS"},
    {0x10bu, "NOTIFY CLEANUP"},
    {0x10cu, "NOTIFY ENUM DIR"},
    {0x12au, "FILE LOCKED WITH ONLY READERS"},
    {0x12bu, "FILE LOCKED WITH WRITERS"},
    {0x215u, "OPLOCK SWITCHED TO NEW HANDLE"},
    {0x216u, "OPLOCK HANDLE CLOSED"},
    {0x367u, "WAIT FOR OPLOCK"},
    {0x368u, "REPARSE GLOBAL"},
    {0x40000016u, "PREDEFINED HANDLE"},
    {0xc0000001u, "UNSUCCESSFUL"},
    {0x80000015u, "INVALID EA FLAG"},
    {0x80000002u, "DATATYPE MISALIGNMENT"},
    {0x80000005u, "BUFFER OVERFLOW"},
    {0x80000006u, "NO MORE FILES"},
    {0x8000001au, "NO MORE ENTRIES"},
    {0x80090322u, "E_WRONG_PRINCIPAL"},
    {0xc0000101u, "NOT EMPTY"},
    {0xc0000002u, "NOT IMPLEMENTED"},
    {0xc0000003u, "INVALID INFO CLASS"},
    {0xc0000004u, "INFO LENGTH MISMATCH"},
    {0xc0000005u, "ACCESS VIOLATION"},
    {0xc0000006u, "IN PAGE ERROR"},
    {0xc0000008u, "INVALID HANDLE"},
    {0xc000000du, "INVALID PARAMETER"},
    {0xc000000eu, "NO SUCH DEVICE"},
    {0xc000000fu, "NO SUCH FILE"},
    {0xc0000010u, "INVALID DEVICE REQUEST"},
    {0xc0000011u, "END OF FILE"},
    {0xc0000012u, "WRONG VOLUME"},
    {0xc0000013u, "NO MEDIA"},
    {0xc0000015u, "NONEXISTENT SECTOR"},
    {0xc0000017u, "NO MEMORY"},
    {0xc0000021u, "ALREADY COMMITTED"},
    {0xc0000022u, "ACCESS DENIED"},
    {0xc0000023u, "BUFFER TOO SMALL"},
    {0xc0000024u, "OBJECT TYPE MISMATCH"},
    {0xc0000032u, "DISK CORRUPT"},
    {0xc0000033u, "NAME INVALID"},
    {0xc0000034u, "NAME NOT FOUND"},
    {0xc0000035u, "NAME COLLISION"},
    {0xc0000039u, "OBJECT PATH INVALID"},
    {0xc000003au, "PATH NOT FOUND"},
    {0xc000003bu, "PATH SYNTAX BAD"},
    {0xc000003cu, "DATA OVERRUN"},
    {0xc000003fu, "CRC ERROR"},
    {0xc0000043u, "SHARING VIOLATION"},
    {0xc0000044u, "QUOTA EXCEEDED"},
    {0xc000004fu, "EAS NOT SUPPORTED"},
    {0xc0000050u, "EA TOO LARGE"},
    {0xc0000051u, "NONEXISTENT EA ENTRY"},
    {0xc0000052u, "NO EAS ON FILE"},
    {0xc0000053u, "EA CORRUPT ERROR"},
    {0xc0000054u, "FILE LOCK CONFLICT"},
    {0xc0000055u, "NOT GRANTED"},
    {0xc0000056u, "DELETE PENDING"},
    {0xc000005au, "INVALID OWNER"},
    {0xc0000061u, "PRIVILEGE NOT HELD"},
    {0xc000006du, "LOGON FAILURE"},
    {0xc000007eu, "RANGE NOT LOCKED"},
    {0xc000007fu, "DISK FULL"},
    {0xc0000098u, "FILE INVALID"},
    {0xc000009au, "INSUFFICIENT RESOURCES"},
    {0xc000009cu, "DEVICE DATA ERROR"},
    {0xc000009du, "DEVICE NOT CONNECTED"},
    {0xc00000a2u, "MEDIA WRITE PROTECTED"},
    {0xc00000a5u, "BAD IMPERSONATION"},
    {0xc00000abu, "INSTANCE NOT AVAILABLE"},
    {0xc00000acu, "PIPE NOT AVAILABLE"},
    {0xc00000adu, "INVALID PIPE STATE"},
    {0xc00000aeu, "PIPE BUSY"},
    {0xc00000b0u, "PIPE DISCONNECTED"},
    {0xc00000b1u, "PIPE CLOSING"},
    {0xc00000b2u, "PIPE CONNECTED"},
    {0xc00000b3u, "PIPE LISTENING"},
    {0xc00000b4u, "INVALID READ MODE"},
    {0xc00000b5u, "IO TIMEOUT"},
    {0xc00000bau, "IS DIRECTORY"},
    {0xc00000bbu, "NOT SUPPORTED"},
    {0xc00000bdu, "DUPLICATE NAME"},
    {0xc00000beu, "BAD NETWORK PATH"},
    {0xc00000c1u, "TOO MANY COMMANDS"},
    {0xc00000c3u, "INVALID NETWORK RESPONSE"},
    {0xc00000c4u, "NETWORK ERROR"},
    {0xc00000ccu, "BAD NETWORK NAME"},
    {0xc00000d4u, "NOT SAME DEVICE"},
    {0xc00000d8u, "CANT WAIT"},
    {0xc00000d9u, "PIPE EMPTY"},
    {0xc00000dbu, "CSC OBJECT PATH NOT FOUND"},
    {0xc00000e2u, "OPLOCK NOT GRANTED"},
    {0xc00000efu, "INVALID PARAMETER 1"},
    {0xc00000f0u, "INVALID PARAMETER 2"},
    {0xc00000f1u, "INVALID PARAMETER 3"},
    {0xc00000f2u, "INVALID PARAMETER 4"},
    {0xc00000fbu, "REDIRECTOR NOT STARTED"},
    {0xc0000102u, "FILE CORRUPT"},
    {0xc0000103u, "NOT A DIRECTORY"},
    {0xc0000107u, "FILES OPEN"},
    {0xc000010du, "CANNOT IMPERSONATE"},
    {0xc0000120u, "CANCELLED"},
    {0xc0000121u, "CANNOT DELETE"},
    {0xc0000123u, "FILE DELETED"},
    {0xc0000128u, "FILE CLOSED"},
    {0xc000012au, "THREAD NOT IN PROCESS"},
    {0xc0000148u, "INVALID LEVEL"},
    {0xc000014bu, "PIPE BROKEN"},
    {0xc000014cu, "REGISTRY CORRUPT"},
    {0xc000014du, "IO FAILED"},
    {0xc000017cu, "KEY DELETED"},
    {0xc0000181u, "CHILD MUST BE VOLATILE"},
    {0xc0000184u, "INVALID DEVICE STATE"},
    {0xc0000185u, "IO DEVICE ERROR"},
    {0xc0000188u, "LOG FILE FULL"},
    {0xc000019cu, "FS DRIVER REQUIRED"},
    {0xc0000203u, "USER SESSION DELETED"},
    {0xc0000205u, "INSUFFICIENT SERVER RESOURCES"},
    {0xc0000207u, "INVALID ADDRESS COMPONENT"},
    {0xc000020cu, "DISCONNECTED"},
    {0xc0000225u, "NOT FOUND"},
    {0xc0000243u, "USER MAPPED FILE"},
    {0xc0000248u, "LOGIN WKSTA RESTRICTION"},
    {0xc0000257u, "PATH NOT COVERED"},
    {0xc000026du, "DFS UNAVAILABLE"},
    {0xc0000273u, "NO MORE MATCHES"},
    {0xc0000275u, "NOT REPARSE POINT"},
    {0xc00002eau, "CANNOT MAKE"},
    {0xc00002f0u, "OBJECTID NOT FOUND"},
    {0xc0000388u, "DOWNGRADE DETECTED"},
    {0xc0000425u, "HIVE UNLOADED"},
    {0xc0000427u, "FILE SYSTEM LIMITATION"},
    {0xc0000463u, "DEVICE FEATURE NOT SUPPORTED"},
    {0xc000046du, "OBJECT NOT EXTERNALLY BACKED"},
    {0xc00004adu, "STORAGE RESERVE ID INVALID"},
    {0xc00004aeu, "STORAGE RESERVE DOES NOT EXIST"},
    {0xc00004afu, "STORAGE RESERVE ALREADY EXISTS"},
    {0xc00004b0u, "STORAGE RESERVE NOT EMPTY"},
    {0xc00004b1u, "NOT A DAX VOLUME"},
    {0xc0000909u, "CANNOT BREAK OPLOCK"},
    {0xc000a2a1u, "STATUS_OFFLOAD_READ_FLT_NOT_SUPPORTED"},
    {0xc000a2a2u, "STATUS_OFFLOAD_WRITE_FLT_NOT_SUPPORTED"},
    {0xc000a2a3u, "OFFLOAD READ FILE NOT SUPPORTED"},
    {0xc000a2a4u, "OFFLOAD READ FILE NOT SUPPORTED"},
    {0xc0190001u, "TRANSACTIONAL CONFLICT"},
    {0xc0190002u, "INVALID TRANSACTION"},
    {0xc0190003u, "TRANSACTION_NOT_ACTIVE"},
    {0xc019003eu, "EFS NOT ALLOWED IN TRANSACTION"},
    {0xc019003fu, "TRANSACTIONAL OPEN NOT ALLOWED"},
    {0xc0190040u, "TRANSACTED MAPPING UNSUPPORTED REMOTE"},
    {0xc0190044u, "CANNOT EXECUTE FILE IN TRANSACTION"},
    {0xc0190049u, "SPARSE NOT ALLOWED IN TRANSACTION"},
    {0xc01c0004u, "FAST IO DISALLOWED"},
};

const char* result_text(uint32_t code) {
    static const std::unordered_map<uint32_t, const char*> map = [] {
        std::unordered_map<uint32_t, const char*> m;
        for (const ResultEntry& e : kResults) m.emplace(e.code, e.text);
        return m;
    }();
    const auto it = map.find(code);
    if (it != map.end()) return it->second;
    static thread_local char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%X", code);
    return buf;
}

// ---------------------------------------------------------------- event detail

// Resolve operation + path for one event from its class, operation value and
// detail blob. Mirrors procmon-parser's ClassEventDetailsHandler behaviour.
void parse_event(uint32_t cls, uint16_t op16, const std::string& detail,
                 uint64_t pvoid_size, std::string& out_op, std::string& out_path) {
    const uint32_t op = op16;
    out_path.clear();
    Buf b;
    b.p = detail.data();
    b.n = detail.size();

    switch (cls) {
    case kClassProcess: {
        const char* nm = lookup(kProcessOps, op);
        out_op = nm ? nm : "<Unknown>";
        if (op == 5) { // Load Image: pvoid base + u32 size + path_info + pad + path
            if (b.skip(pvoid_size) && b.skip(4)) out_path = read_detail_string(b);
        } else if (op == 1) { // Process Create: pad4 + pid + pad0x24 + sizes + infos + pad + path
            if (b.skip(4) && b.skip(4) && b.skip(0x24)) {
                const uint8_t s1 = b.u8();
                const uint8_t s2 = b.u8();
                const uint16_t path_info = b.u16();
                b.u16(); // command line info (not needed)
                b.skip(2u + s1 + s2);
                if (!b.bad) out_path = decode_detail_string(b, path_info);
            }
        }
        break;
    }
    case kClassRegistry: {
        const char* nm = lookup(kRegistryOps, op);
        out_op = nm ? nm : "<Unknown>";
        const uint16_t info = b.u16();
        switch (op) {
            case 12: case 14: b.skip(2); break;                 // LoadKey/RenameKey: new_path_info
            case 0: case 1:   b.skip(6); break;                 // Open/Create: pad2 + access
            case 3: case 5:   b.skip(10); break;                // Query*: pad2 + length + class
            case 6: case 7:   b.skip(14); break;                // Enum*: pad2 + length + index + class
            case 8:           b.skip(14); break;                // SetInfoKey: pad2 + class + pad4 + len16 + pad2
            case 4:           b.skip(14); break;                // SetValue: pad2 + type + length + data_len
            default: break;
        }
        if (!b.bad) out_path = decode_detail_string(b, info);
        break;
    }
    case kClassFile:
    case kClassIpc: {
        const char* nm = lookup(kFilesystemOps, op);
        out_op = nm ? nm : "<Unknown>";
        const uint8_t sub = b.u8();
        b.skip(3);
        if (sub != 0) {
            const NameEntry* tbl = nullptr;
            size_t tn = 0;
            sub_table(op, &tbl, &tn);
            if (tbl != nullptr) {
                const char* sn = lookup_n(tbl, tn, sub);
                out_op = sn ? sn : "<Unknown>";
            }
        }
        if (b.skip(0x3C)) out_path = read_detail_string(b);
        // QueryDirectory: a filter string follows the path and extends it
        // ("C:\" + "Users" -> "C:\Users"); this string has no pad after info.
        if (op == 32 && sub == 1 && !b.bad) {
            const uint16_t filter_info = b.u16();
            if (!b.bad) {
                const std::string filter = decode_detail_string(b, filter_info);
                if (!filter.empty()) {
                    if (!out_path.empty() && out_path.back() == '\\') out_path += filter;
                    else out_path += "\\" + filter;
                }
            }
        }
        break;
    }
    case kClassProfiling: {
        const char* nm = lookup(kProfilingOps, op);
        out_op = nm ? nm : "<Unknown>";
        break;
    }
    case kClassNetwork: {
        const char* nm = lookup(kNetworkOps, op);
        out_op = nm ? nm : "<Unknown>";
        const uint16_t flags = b.u16();
        if (!b.bad) {
            out_op = std::string((flags & 4u) ? "TCP " : "UDP ") + out_op;
        }
        break;
    }
    default:
        out_op = "<Unknown>";
        break;
    }
}

struct ProcInfo {
    uint32_t pid = 0;
    std::string name;
};

} // namespace

// ---------------------------------------------------------------- public

bool is_pml_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    char sig[4] = {};
    f.read(sig, 4);
    return f.gcount() == 4 && std::memcmp(sig, "PML_", 4) == 0;
}

PmLog load_procmon_pml(const std::string& path) {
    PmLog log;
    log.columns = {"Time of Day", "Process Name", "PID", "Operation",
                   "Path", "Result", "Detail"};

    Reader r(path);
    if (r.bad) {
        log.error = "cannot open file";
        return log;
    }

    // ---- header (0x3A8) ----
    char sig[4] = {};
    if (!r.seek(0) || !r.read(sig, 4) || std::memcmp(sig, "PML_", 4) != 0) {
        log.error = "not a PML file (signature missing)";
        return log;
    }
    const uint32_t version = r.u32();
    if (r.bad) { log.error = "truncated header"; return log; }
    if (version != 9) {
        log.error = "unsupported PML version " + std::to_string(version);
        return log;
    }
    const uint32_t is64 = r.u32();
    const uint64_t pvoid_size = is64 ? 8 : 4;

    if (!r.seek(0x234)) { log.error = "truncated header"; return log; }
    const uint64_t n_events = r.u32();
    if (!r.seek(0x240)) { log.error = "truncated header"; return log; }
    const uint64_t events_off = r.u64();
    const uint64_t ev_index_off = r.u64();
    const uint64_t proc_off = r.u64();
    const uint64_t strings_off = r.u64();
    const uint64_t icon_off = r.u64();
    if (!r.seek(0x398)) { log.error = "truncated header"; return log; }
    const uint64_t header_size = r.u64();
    const uint64_t hosts_off = r.u64();

    if (r.bad) { log.error = "truncated header"; return log; }
    if (header_size != 0x3A8) { log.error = "bad header size"; return log; }
    if (events_off == 0 || ev_index_off == 0 || proc_off == 0 ||
        strings_off == 0 || icon_off == 0 || hosts_off == 0) {
        log.error = "PML not closed cleanly (zero section offset)";
        return log;
    }
    if (!(events_off < ev_index_off && ev_index_off < proc_off &&
          proc_off < strings_off && strings_off <= r.size)) {
        log.error = "section offsets out of order";
        return log;
    }
    if (n_events == 0 || n_events > 100000000ull) {
        log.error = "unreasonable event count";
        return log;
    }

    // ---- strings table ----
    if (!r.seek(strings_off)) { log.error = "strings table out of bounds"; return log; }
    const uint32_t n_strings = r.u32();
    if (r.bad || n_strings > 20000000u) {
        log.error = "bad strings table count";
        return log;
    }
    std::vector<uint32_t> str_offsets(n_strings);
    for (uint32_t i = 0; i < n_strings; ++i) str_offsets[i] = r.u32();
    if (r.bad) { log.error = "truncated strings table"; return log; }

    std::vector<std::string> strings(n_strings);
    for (uint32_t i = 0; i < n_strings; ++i) {
        if (!r.seek(strings_off + str_offsets[i])) {
            log.error = "strings offset out of bounds";
            return log;
        }
        const uint32_t byte_len = r.u32();
        if (r.bad || byte_len > (1u << 21)) { // no legit string is > 2 MB
            log.error = "bad string size";
            return log;
        }
        std::string raw(byte_len, '\0');
        if (byte_len > 0 && !r.read(&raw[0], byte_len)) {
            log.error = "truncated string";
            return log;
        }
        strings[i] = utf16le_to_utf8(raw.data(), byte_len);
    }

    // ---- process table (offsets relative to table start) ----
    if (!r.seek(proc_off)) { log.error = "process table out of bounds"; return log; }
    const uint32_t n_procs = r.u32();
    if (r.bad || n_procs == 0 || n_procs > 1000000u) {
        log.error = "bad process table count";
        return log;
    }
    r.skip(static_cast<uint64_t>(n_procs) * 4); // index array (values live in the structs)
    std::vector<uint32_t> proc_offsets(n_procs);
    for (uint32_t i = 0; i < n_procs; ++i) proc_offsets[i] = r.u32();
    if (r.bad) { log.error = "truncated process table"; return log; }

    std::unordered_map<uint32_t, ProcInfo> procs;
    procs.reserve(n_procs);
    auto string_at = [&](uint32_t idx) -> std::string {
        return idx < n_strings ? strings[idx] : std::string();
    };
    for (uint32_t i = 0; i < n_procs; ++i) {
        if (!r.seek(proc_off + proc_offsets[i])) {
            log.error = "process offset out of bounds";
            return log;
        }
        const uint32_t pindex = r.u32();
        ProcInfo pi;
        pi.pid = r.u32();
        // ppid(4) pad(4) auth(8) session(4) pad(4) start(8) end(8) virt(4) is64(4)
        r.skip(48);
        r.skip(8); // integrity + user string indexes
        const uint32_t name_idx = r.u32();
        if (r.bad) { log.error = "truncated process struct"; return log; }
        pi.name = string_at(name_idx);
        procs.emplace(pindex, std::move(pi));
    }

    // ---- event offsets array (absolute file offsets, u32 + flags u8) ----
    if (ev_index_off + static_cast<uint64_t>(n_events) * 5 > r.size) {
        log.error = "event offsets array exceeds file";
        return log;
    }
    if (!r.seek(ev_index_off)) { log.error = "event offsets out of bounds"; return log; }
    std::vector<uint32_t> ev_offsets(static_cast<size_t>(n_events));
    for (uint64_t i = 0; i < n_events; ++i) {
        ev_offsets[static_cast<size_t>(i)] = r.u32();
        r.u8(); // flags
    }
    if (r.bad) { log.error = "truncated event offsets"; return log; }

    // ---- events ----
    log.events.reserve(static_cast<size_t>(n_events));
    for (uint64_t i = 0; i < n_events; ++i) {
        const uint64_t at = ev_offsets[static_cast<size_t>(i)];
        if (at + 0x34 > r.size) {
            log.error = "event " + std::to_string(i) + " offset out of bounds";
            return log;
        }
        if (!r.seek(at)) {
            log.error = "seek to event " + std::to_string(i) + " failed";
            return log;
        }
        const uint32_t proc_idx = r.u32();
        r.u32(); // tid
        const uint32_t cls = r.u32();
        const uint16_t op = r.u16();
        r.u16(); // pad
        r.u32(); // unknown field
        r.u64(); // duration
        const uint64_t ft = r.u64();
        const uint32_t result = r.u32();
        const uint16_t depth = r.u16();
        r.u16(); // pad
        const uint32_t detail_size = r.u32();
        r.u32(); // extra detail offset (not needed for classification)
        if (r.bad) {
            log.error = "truncated event " + std::to_string(i);
            return log;
        }
        const uint64_t stack_bytes = static_cast<uint64_t>(depth) * pvoid_size;
        if (at + 0x34 + stack_bytes + detail_size > r.size) {
            log.error = "event " + std::to_string(i) + " overruns file";
            return log;
        }
        if (!r.skip(stack_bytes)) {
            log.error = "stack skip failed at event " + std::to_string(i);
            return log;
        }
        std::string detail(detail_size, '\0');
        if (detail_size > 0 && !r.read(&detail[0], detail_size)) {
            log.error = "truncated detail at event " + std::to_string(i);
            return log;
        }

        PmEvent e;
        e.time = format_filetime(ft);
        const auto it = procs.find(proc_idx);
        if (it != procs.end()) {
            e.process = it->second.name;
            e.pid = it->second.pid;
        }
        e.result = result_text(result);
        parse_event(cls, op, detail, pvoid_size, e.operation, e.path);
        log.events.push_back(std::move(e));
    }

    log.rows_total = log.events.size();
    log.ok = true;
    return log;
}

} // namespace deepwater
