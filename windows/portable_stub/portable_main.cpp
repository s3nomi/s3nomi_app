#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <compressapi.h>
#include <knownfolders.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "portable_format.h"

namespace {

class ScopedHandle {
 public:
  explicit ScopedHandle(HANDLE h = INVALID_HANDLE_VALUE) : h_(h) {}
  ~ScopedHandle() { reset(); }
  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;
  ScopedHandle(ScopedHandle&& other) noexcept : h_(other.h_) {
    other.h_ = INVALID_HANDLE_VALUE;
  }
  ScopedHandle& operator=(ScopedHandle&& other) noexcept {
    if (this != &other) {
      reset(other.h_);
      other.h_ = INVALID_HANDLE_VALUE;
    }
    return *this;
  }

  HANDLE get() const { return h_; }
  bool valid() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }
  void reset(HANDLE next = INVALID_HANDLE_VALUE) {
    if (valid()) {
      ::CloseHandle(h_);
    }
    h_ = next;
  }

 private:
  HANDLE h_;
};

void PrintError(const wchar_t* msg, DWORD code = 0) {
  if (code != 0) {
    std::fwprintf(stderr, L"s3nomi portable error: %ls (code=%lu)\n", msg, code);
  } else {
    std::fwprintf(stderr, L"s3nomi portable error: %ls\n", msg);
  }
  std::fflush(stderr);
}

bool HardenSelfProcess() {
  if (!::SetDllDirectoryW(L"")) {
    PrintError(L"SetDllDirectoryW failed", ::GetLastError());
    return false;
  }
  if (!::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) {
    PrintError(L"SetDefaultDllDirectories failed", ::GetLastError());
    return false;
  }
  PROCESS_MITIGATION_IMAGE_LOAD_POLICY policy{};
  policy.NoRemoteImages = 1;
  policy.NoLowMandatoryLabelImages = 1;
  policy.PreferSystem32Images = 1;
  if (!::SetProcessMitigationPolicy(ProcessImageLoadPolicy, &policy,
                                    sizeof(policy))) {
    PrintError(L"SetProcessMitigationPolicy failed", ::GetLastError());
    return false;
  }
  return true;
}

bool ComputeSha256Bytes(const std::uint8_t* data, std::size_t size,
                        std::uint8_t out_hash[s3nomi_portable::kSha256Len]) {
  BCRYPT_ALG_HANDLE alg = nullptr;
  NTSTATUS st = ::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM,
                                              nullptr, 0);
  if (st < 0 || alg == nullptr) {
    return false;
  }
  DWORD hash_obj_len = 0;
  DWORD cb_data = 0;
  st = ::BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                           reinterpret_cast<PUCHAR>(&hash_obj_len),
                           sizeof(hash_obj_len), &cb_data, 0);
  if (st < 0 || hash_obj_len == 0) {
    ::BCryptCloseAlgorithmProvider(alg, 0);
    return false;
  }
  std::vector<std::uint8_t> hash_obj(hash_obj_len);
  BCRYPT_HASH_HANDLE hash = nullptr;
  st = ::BCryptCreateHash(alg, &hash, hash_obj.data(),
                          static_cast<ULONG>(hash_obj.size()), nullptr, 0, 0);
  if (st < 0 || hash == nullptr) {
    ::BCryptCloseAlgorithmProvider(alg, 0);
    return false;
  }
  bool ok = true;
  std::size_t offset = 0;
  constexpr std::size_t kChunk = 64u * 1024u * 1024u;
  while (offset < size) {
    const std::size_t take =
        (size - offset) > kChunk ? kChunk : (size - offset);
    st = ::BCryptHashData(hash, const_cast<PUCHAR>(data + offset),
                          static_cast<ULONG>(take), 0);
    if (st < 0) {
      ok = false;
      break;
    }
    offset += take;
  }
  if (ok) {
    st = ::BCryptFinishHash(hash, out_hash, s3nomi_portable::kSha256Len, 0);
    ok = (st >= 0);
  }
  ::BCryptDestroyHash(hash);
  ::BCryptCloseAlgorithmProvider(alg, 0);
  return ok;
}

bool ComputeSha256OfLockedFile(
    HANDLE h, std::uint64_t expected_size,
    std::uint8_t out_hash[s3nomi_portable::kSha256Len]) {
  LARGE_INTEGER zero{};
  if (!::SetFilePointerEx(h, zero, nullptr, FILE_BEGIN)) {
    return false;
  }
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) <
      0) {
    return false;
  }
  DWORD hash_obj_len = 0;
  DWORD cb_data = 0;
  if (::BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&hash_obj_len),
                          sizeof(hash_obj_len), &cb_data, 0) < 0 ||
      hash_obj_len == 0) {
    ::BCryptCloseAlgorithmProvider(alg, 0);
    return false;
  }
  std::vector<std::uint8_t> hash_obj(hash_obj_len);
  BCRYPT_HASH_HANDLE hash = nullptr;
  if (::BCryptCreateHash(alg, &hash, hash_obj.data(),
                         static_cast<ULONG>(hash_obj.size()), nullptr, 0,
                         0) < 0) {
    ::BCryptCloseAlgorithmProvider(alg, 0);
    return false;
  }
  std::vector<std::uint8_t> buf(64u * 1024u);
  std::uint64_t total = 0;
  bool ok = true;
  for (;;) {
    DWORD got = 0;
    if (!::ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got,
                    nullptr)) {
      ok = false;
      break;
    }
    if (got == 0) {
      break;
    }
    total += got;
    if (total > expected_size) {
      ok = false;
      break;
    }
    if (::BCryptHashData(hash, buf.data(), got, 0) < 0) {
      ok = false;
      break;
    }
  }
  if (ok && total == expected_size) {
    ok = (::BCryptFinishHash(hash, out_hash, s3nomi_portable::kSha256Len, 0) >=
          0);
  } else {
    ok = false;
  }
  ::BCryptDestroyHash(hash);
  ::BCryptCloseAlgorithmProvider(alg, 0);
  return ok;
}

bool LoadEmbeddedResource(std::uint16_t res_id, const std::uint8_t** out_ptr,
                          std::size_t* out_size) {
  HRSRC info = ::FindResourceW(nullptr, MAKEINTRESOURCEW(res_id), RT_RCDATA);
  if (info == nullptr) {
    return false;
  }
  const DWORD sz = ::SizeofResource(nullptr, info);
  if (sz == 0) {
    return false;
  }
  HGLOBAL loaded = ::LoadResource(nullptr, info);
  if (loaded == nullptr) {
    return false;
  }
  const void* ptr = ::LockResource(loaded);
  if (ptr == nullptr) {
    return false;
  }
  *out_ptr = static_cast<const std::uint8_t*>(ptr);
  *out_size = static_cast<std::size_t>(sz);
  return true;
}

bool DecompressLzms(const std::uint8_t* compressed, std::size_t comp_size,
                    std::vector<std::uint8_t>* out_raw) {
  DECOMPRESSOR_HANDLE dec = nullptr;
  if (!::CreateDecompressor(COMPRESS_ALGORITHM_LZMS, nullptr, &dec)) {
    return false;
  }
  SIZE_T raw_size = 0;
  (void)::Decompress(dec, compressed, comp_size, nullptr, 0, &raw_size);
  if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER || raw_size == 0 ||
      raw_size > s3nomi_portable::kMaxTotalPayloadBytes +
                     (64ULL * 1024ULL * 1024ULL)) {
    ::CloseDecompressor(dec);
    return false;
  }
  out_raw->resize(raw_size);
  SIZE_T produced = 0;
  const BOOL ok = ::Decompress(dec, compressed, comp_size, out_raw->data(),
                               out_raw->size(), &produced);
  ::CloseDecompressor(dec);
  if (!ok || produced == 0 || produced > out_raw->size()) {
    out_raw->clear();
    return false;
  }
  out_raw->resize(produced);
  return true;
}

bool ResolveExecutablePath(std::wstring* out_path) {
  std::vector<wchar_t> buf(MAX_PATH, L'\0');
  for (;;) {
    const DWORD len = ::GetModuleFileNameW(
        nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    if (len == 0) {
      return false;
    }
    if (static_cast<std::size_t>(len) < buf.size() - 1) {
      out_path->assign(buf.data(), static_cast<std::size_t>(len));
      return true;
    }
    if (buf.size() >= 32768) {
      return false;
    }
    buf.resize(buf.size() * 2, L'\0');
  }
}

bool Utf8ToWide(const std::string& utf8, std::wstring* out_wide) {
  if (utf8.empty()) {
    out_wide->clear();
    return true;
  }
  const int needed = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
      static_cast<int>(utf8.size()), nullptr, 0);
  if (needed <= 0) {
    return false;
  }
  out_wide->resize(static_cast<std::size_t>(needed));
  const int written = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
      static_cast<int>(utf8.size()), out_wide->data(), needed);
  if (written != needed) {
    out_wide->clear();
    return false;
  }
  return true;
}

bool WideToUpperOrdinalKey(const std::wstring& s, std::wstring* out_upper) {
  if (s.empty()) {
    out_upper->clear();
    return true;
  }
  const int needed = ::LCMapStringEx(
      LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, s.data(),
      static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr, 0);
  if (needed <= 0) {
    return false;
  }
  out_upper->resize(static_cast<std::size_t>(needed));
  const int written = ::LCMapStringEx(
      LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, s.data(),
      static_cast<int>(s.size()), out_upper->data(), needed, nullptr, nullptr,
      0);
  if (written != needed) {
    out_upper->clear();
    return false;
  }
  return true;
}

bool CheckDirNotReparsePoint(const std::wstring& dir_path) {
  ScopedHandle h(::CreateFileW(
      dir_path.c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!h.valid()) {
    return false;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(h.get(), &info)) {
    return false;
  }
  if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
    return false;
  }
  if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return false;
  }
  return true;
}

bool IsAsciiLetter(wchar_t ch) {
  return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

bool StripLocalDosDevicePrefix(const std::wstring& path, std::wstring* out) {
  if (path.rfind(L"\\\\?\\UNC\\", 0) == 0 ||
      path.rfind(L"\\\\.\\UNC\\", 0) == 0) {
    return false;
  }
  if ((path.rfind(L"\\\\?\\", 0) == 0 || path.rfind(L"\\\\.\\", 0) == 0) &&
      path.size() >= 7 && IsAsciiLetter(path[4]) && path[5] == L':' &&
      path[6] == L'\\') {
    *out = path.substr(4);
    return true;
  }
  if (path.size() >= 3 && IsAsciiLetter(path[0]) && path[1] == L':' &&
      path[2] == L'\\') {
    *out = path;
    return true;
  }
  return false;
}

bool IsExplicitLocalDrivePath(const std::wstring& path) {
  if (path.size() < 4 || !IsAsciiLetter(path[0]) || path[1] != L':' ||
      path[2] != L'\\') {
    return false;
  }
  const wchar_t root[4] = {path[0], L':', L'\\', L'\0'};
  const UINT dtype = ::GetDriveTypeW(root);
  if (dtype == DRIVE_REMOTE || dtype == DRIVE_UNKNOWN ||
      dtype == DRIVE_NO_ROOT_DIR) {
    return false;
  }
  return true;
}

bool CheckLocalFileAncestorsNoReparse(const std::wstring& path) {
  if (!IsExplicitLocalDrivePath(path)) {
    return false;
  }
  const std::size_t last_sep = path.find_last_of(L"\\/");
  if (last_sep == std::wstring::npos || last_sep < 2) {
    return false;
  }
  std::size_t pos = 3;
  while (pos <= last_sep) {
    while (pos <= last_sep && (path[pos] == L'\\' || path[pos] == L'/')) {
      ++pos;
    }
    if (pos > last_sep) {
      break;
    }
    std::size_t end = path.find_first_of(L"\\/", pos);
    if (end == std::wstring::npos || end > last_sep) {
      end = last_sep;
    }
    const std::wstring prefix = path.substr(0, end);
    if (!CheckDirNotReparsePoint(prefix)) {
      return false;
    }
    pos = end + 1;
  }
  return true;
}

bool CanonicalizeHandleDosPath(HANDLE h, std::wstring* out_path) {
  const DWORD needed = ::GetFinalPathNameByHandleW(
      h, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  if (needed == 0 || needed >= 32768) {
    return false;
  }
  std::wstring buf(needed, L'\0');
  const DWORD got = ::GetFinalPathNameByHandleW(
      h, buf.data(), needed, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  if (got == 0 || got >= needed) {
    return false;
  }
  buf.resize(got);
  return StripLocalDosDevicePrefix(buf, out_path);
}



void RegisterPortableHostUriScheme(const std::wstring& self_exe_path) {
  if (!IsExplicitLocalDrivePath(self_exe_path) ||
      !CheckLocalFileAncestorsNoReparse(self_exe_path)) {
    return;
  }
  ScopedHandle self_h(::CreateFileW(
      self_exe_path.c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!self_h.valid()) {
    return;
  }
  BY_HANDLE_FILE_INFORMATION self_info{};
  if (!::GetFileInformationByHandle(self_h.get(), &self_info) ||
      (self_info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    return;
  }
  std::wstring canon_self;
  if (!CanonicalizeHandleDosPath(self_h.get(), &canon_self) ||
      !IsExplicitLocalDrivePath(canon_self)) {
    return;
  }
  self_h.reset();

  HKEY hkey = nullptr;
  if (::RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\s3nomi", 0,
                        nullptr, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE,
                        nullptr, &hkey, nullptr) != ERROR_SUCCESS) {
    return;
  }
  const wchar_t* desc = L"URL:s3nomi Protocol";
  (void)::RegSetValueExW(
      hkey, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(desc),
      static_cast<DWORD>((std::wcslen(desc) + 1) * sizeof(wchar_t)));
  const wchar_t* empty = L"";
  (void)::RegSetValueExW(hkey, L"URL Protocol", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(empty),
                         static_cast<DWORD>(sizeof(wchar_t)));
  ::RegCloseKey(hkey);

  HKEY cmd_key = nullptr;
  if (::RegCreateKeyExW(HKEY_CURRENT_USER,
                        L"Software\\Classes\\s3nomi\\shell\\open\\command", 0,
                        nullptr, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE,
                        nullptr, &cmd_key, nullptr) == ERROR_SUCCESS) {
    std::wstring cmd = L"\"";
    cmd += canon_self;
    cmd += L"\" \"%1\"";
    (void)::RegSetValueExW(cmd_key, nullptr, 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(cmd.c_str()),
                           static_cast<DWORD>((cmd.size() + 1) *
                                              sizeof(wchar_t)));
    ::RegCloseKey(cmd_key);
  }
}

bool VerifyAncestorsNoReparse(const std::wstring& path) {
  if (!IsExplicitLocalDrivePath(path)) {
    return false;
  }
  std::size_t pos = 3;
  while (pos < path.size()) {
    while (pos < path.size() && (path[pos] == L'\\' || path[pos] == L'/')) {
      ++pos;
    }
    if (pos >= path.size()) {
      break;
    }
    std::size_t end = path.find_first_of(L"\\/", pos);
    if (end == std::wstring::npos) {
      end = path.size();
    }
    const std::wstring prefix = path.substr(0, end);
    if (!CheckDirNotReparsePoint(prefix)) {
      return false;
    }
    pos = end + 1;
  }
  return true;
}

// Applies a Protected Owner-Only NTFS DACL and NOT_CONTENT_INDEXED attribute
// directly on an open non-reparse directory handle (zero path-based TOCTOU).
bool ApplyProtectedOwnerOnlyDaclOnHandle(HANDLE h_dir) {
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(h_dir, &info)) {
    return false;
  }
  if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return false;
  }

  HANDLE raw_tok = nullptr;
  if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_tok)) {
    return false;
  }
  ScopedHandle token(raw_tok);

  DWORD tok_len = 0;
  (void)::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &tok_len);
  if (tok_len == 0) {
    return false;
  }
  std::vector<std::uint8_t> tok_buf(tok_len);
  if (!::GetTokenInformation(token.get(), TokenUser, tok_buf.data(), tok_len,
                            &tok_len)) {
    return false;
  }
  const auto* token_user = reinterpret_cast<const TOKEN_USER*>(tok_buf.data());

  std::uint8_t system_sid_buf[SECURITY_MAX_SID_SIZE] = {};
  DWORD system_sid_len = sizeof(system_sid_buf);
  if (!::CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid_buf,
                            &system_sid_len)) {
    return false;
  }

  std::uint8_t admin_sid_buf[SECURITY_MAX_SID_SIZE] = {};
  DWORD admin_sid_len = sizeof(admin_sid_buf);
  if (!::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin_sid_buf,
                            &admin_sid_len)) {
    return false;
  }

  EXPLICIT_ACCESSW ea[3] = {};
  const DWORD kInherit = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
  ea[0].grfAccessPermissions = GENERIC_ALL;
  ea[0].grfAccessMode = SET_ACCESS;
  ea[0].grfInheritance = kInherit;
  ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
  ea[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
  ea[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(token_user->User.Sid);

  ea[1].grfAccessPermissions = GENERIC_ALL;
  ea[1].grfAccessMode = SET_ACCESS;
  ea[1].grfInheritance = kInherit;
  ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
  ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
  ea[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(system_sid_buf);

  ea[2].grfAccessPermissions = GENERIC_ALL;
  ea[2].grfAccessMode = SET_ACCESS;
  ea[2].grfInheritance = kInherit;
  ea[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
  ea[2].Trustee.TrusteeType = TRUSTEE_IS_ALIAS;
  ea[2].Trustee.ptstrName = reinterpret_cast<LPWSTR>(admin_sid_buf);

  PACL new_acl = nullptr;
  if (::SetEntriesInAclW(3, ea, nullptr, &new_acl) != ERROR_SUCCESS ||
      new_acl == nullptr) {
    return false;
  }
  const DWORD sec_rc = ::SetSecurityInfo(
      h_dir, SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
      nullptr, new_acl, nullptr);
  ::LocalFree(new_acl);
  if (sec_rc != ERROR_SUCCESS) {
    return false;
  }

  FILE_BASIC_INFO basic_info{};
  if (::GetFileInformationByHandleEx(h_dir, FileBasicInfo, &basic_info,
                                     sizeof(basic_info))) {
    basic_info.FileAttributes |= FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
    (void)::SetFileInformationByHandle(h_dir, FileBasicInfo, &basic_info,
                                       sizeof(basic_info));
  }
  return true;
}

bool QueryCurrentUserTokenSid(std::vector<std::uint8_t>* out_tok_buf,
                              PSID* out_sid) {
  HANDLE raw_tok = nullptr;
  if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_tok)) {
    return false;
  }
  ScopedHandle token(raw_tok);
  DWORD tok_len = 0;
  (void)::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &tok_len);
  if (tok_len == 0) {
    return false;
  }
  out_tok_buf->resize(tok_len);
  if (!::GetTokenInformation(token.get(), TokenUser, out_tok_buf->data(),
                            tok_len, &tok_len)) {
    out_tok_buf->clear();
    return false;
  }
  *out_sid = reinterpret_cast<const TOKEN_USER*>(out_tok_buf->data())->User.Sid;
  return *out_sid != nullptr;
}

bool QueryCurrentUserSidString(std::wstring* out_sid_str) {
  std::vector<std::uint8_t> tok_buf;
  PSID user_sid = nullptr;
  if (!QueryCurrentUserTokenSid(&tok_buf, &user_sid)) {
    return false;
  }
  LPWSTR sid_raw = nullptr;
  if (!::ConvertSidToStringSidW(user_sid, &sid_raw) || sid_raw == nullptr) {
    return false;
  }
  out_sid_str->assign(sid_raw);
  ::LocalFree(sid_raw);
  return !out_sid_str->empty();
}

bool VerifyDirectoryOwnerTrustedOnHandle(HANDLE h_dir) {
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(h_dir, &info) ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return false;
  }
  std::vector<std::uint8_t> tok_buf;
  PSID user_sid = nullptr;
  if (!QueryCurrentUserTokenSid(&tok_buf, &user_sid)) {
    return false;
  }
  PSID owner_sid = nullptr;
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (::GetSecurityInfo(h_dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                        &owner_sid, nullptr, nullptr, nullptr,
                        &sd) != ERROR_SUCCESS ||
      sd == nullptr || owner_sid == nullptr) {
    if (sd != nullptr) {
      ::LocalFree(sd);
    }
    return false;
  }
  const bool trusted =
      ::EqualSid(owner_sid, user_sid) != 0 ||
      ::IsWellKnownSid(owner_sid, WinLocalSystemSid) != 0 ||
      ::IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid) != 0;
  ::LocalFree(sd);
  return trusted;
}

bool VerifyDirectoryOwnerTrustedPath(const std::wstring& dir_path) {
  ScopedHandle h_dir(::CreateFileW(
      dir_path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!h_dir.valid()) {
    return false;
  }
  return VerifyDirectoryOwnerTrustedOnHandle(h_dir.get());
}

bool EnsureSecureDirectory(const std::wstring& dir_path) {
  bool created_new = true;
  if (!::CreateDirectoryW(dir_path.c_str(), nullptr)) {
    if (::GetLastError() != ERROR_ALREADY_EXISTS) {
      return false;
    }
    created_new = false;
  }
  const DWORD access = created_new
                           ? (READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES |
                              FILE_WRITE_ATTRIBUTES)
                           : (READ_CONTROL | FILE_READ_ATTRIBUTES);
  ScopedHandle h_dir(::CreateFileW(
      dir_path.c_str(), access,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!h_dir.valid()) {
    return false;
  }
  if (!VerifyDirectoryOwnerTrustedOnHandle(h_dir.get())) {
    return false;
  }
  if (!created_new) {
    return true;
  }
  return ApplyProtectedOwnerOnlyDaclOnHandle(h_dir.get());
}

bool MarkHandleDeleteNoFollow(HANDLE h, DWORD attrs) {
  if ((attrs & FILE_ATTRIBUTE_READONLY) != 0) {
    FILE_BASIC_INFO basic{};
    if (::GetFileInformationByHandleEx(h, FileBasicInfo, &basic,
                                       sizeof(basic))) {
      basic.FileAttributes &= ~FILE_ATTRIBUTE_READONLY;
      (void)::SetFileInformationByHandle(h, FileBasicInfo, &basic,
                                         sizeof(basic));
    }
  }
  FILE_DISPOSITION_INFO disp{};
  disp.DeleteFile = TRUE;
  return ::SetFileInformationByHandle(h, FileDispositionInfo, &disp,
                                      sizeof(disp)) != 0;
}

bool RemoveDirectoryTreeNoFollow(const std::wstring& dir_path, int depth = 0) {
  if (depth > 32) {
    return false;
  }
  ScopedHandle h(::CreateFileW(
      dir_path.c_str(),
      DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!h.valid()) {
    const DWORD err = ::GetLastError();
    return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(h.get(), &info)) {
    return false;
  }
  // Regular files, file symlinks, and directory junctions/reparse points are
  // removed directly on the handle without recursing or following links.
  if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return MarkHandleDeleteNoFollow(h.get(), info.dwFileAttributes);
  }
  h.reset();

  WIN32_FIND_DATAW fd{};
  HANDLE find = ::FindFirstFileW((dir_path + L"\\*").c_str(), &fd);
  bool all_ok = true;
  if (find != INVALID_HANDLE_VALUE) {
    do {
      if (std::wcscmp(fd.cFileName, L".") == 0 ||
          std::wcscmp(fd.cFileName, L"..") == 0) {
        continue;
      }
      const std::wstring child = dir_path + L"\\" + fd.cFileName;
      if (!RemoveDirectoryTreeNoFollow(child, depth + 1)) {
        all_ok = false;
      }
    } while (::FindNextFileW(find, &fd));
    if (all_ok && ::GetLastError() != ERROR_NO_MORE_FILES) {
      all_ok = false;
    }
    ::FindClose(find);
  }

  ScopedHandle del_dir(::CreateFileW(
      dir_path.c_str(),
      DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!del_dir.valid()) {
    const DWORD err = ::GetLastError();
    return all_ok &&
           (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND);
  }
  BY_HANDLE_FILE_INFORMATION del_info{};
  if (!::GetFileInformationByHandle(del_dir.get(), &del_info) ||
      (del_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (del_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return false;
  }
  if (!MarkHandleDeleteNoFollow(del_dir.get(), del_info.dwFileAttributes)) {
    all_ok = false;
  }
  return all_ok;
}

bool CheckPathNotReparseIfExists(const std::wstring& path) {
  ScopedHandle h(::CreateFileW(
      path.c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
      nullptr));
  if (!h.valid()) {
    const DWORD err = ::GetLastError();
    return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(h.get(), &info)) {
    return false;
  }
  if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    return false;
  }
  return true;
}

bool WriteFileAtomic(const std::wstring& target_path,
                     const std::uint8_t* data, std::uint64_t size) {
  if (!CheckPathNotReparseIfExists(target_path)) {
    return false;
  }
  const std::wstring tmp_path = target_path + L".tmp";
  if (!CheckPathNotReparseIfExists(tmp_path)) {
    return false;
  }
  (void)::DeleteFileW(tmp_path.c_str());

  ScopedHandle fh(::CreateFileW(
      tmp_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED |
          FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!fh.valid()) {
    return false;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(fh.get(), &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    fh.reset();
    (void)::DeleteFileW(tmp_path.c_str());
    return false;
  }
  std::uint64_t offset = 0;
  constexpr std::uint64_t kWriteChunk = 4ULL * 1024ULL * 1024ULL;
  while (offset < size) {
    const DWORD want = static_cast<DWORD>(
        (size - offset) > kWriteChunk ? kWriteChunk : (size - offset));
    DWORD written = 0;
    if (!::WriteFile(fh.get(), data + offset, want, &written, nullptr) ||
        written != want) {
      fh.reset();
      (void)::DeleteFileW(tmp_path.c_str());
      return false;
    }
    offset += written;
  }
  if (!::FlushFileBuffers(fh.get())) {
    fh.reset();
    (void)::DeleteFileW(tmp_path.c_str());
    return false;
  }
  fh.reset();
  if (!CheckPathNotReparseIfExists(target_path)) {
    (void)::DeleteFileW(tmp_path.c_str());
    return false;
  }
  if (!::MoveFileExW(tmp_path.c_str(), target_path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    (void)::DeleteFileW(tmp_path.c_str());
    return false;
  }
  return true;
}

bool EnsureAndAcquireActiveLock(const std::wstring& bundle_dir,
                                ScopedHandle* out_lock) {
  const std::wstring lock_path = bundle_dir + L"\\.active.lock";
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = FALSE;

  // Try opening an existing lock file read-shared first so concurrent
  // same-version launches never hit ERROR_SHARING_VIOLATION.
  ScopedHandle shared(::CreateFileW(
      lock_path.c_str(), GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!shared.valid()) {
    const DWORD open_err = ::GetLastError();
    if (open_err != ERROR_FILE_NOT_FOUND) {
      return false;
    }
    ScopedHandle init(::CreateFileW(
        lock_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED |
            FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!init.valid()) {
      const DWORD create_err = ::GetLastError();
      if (create_err != ERROR_FILE_EXISTS) {
        return false;
      }
    } else {
      BY_HANDLE_FILE_INFORMATION init_info{};
      if (!::GetFileInformationByHandle(init.get(), &init_info) ||
          (init_info.dwFileAttributes &
           (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        return false;
      }
      init.reset();
    }
    shared.reset(::CreateFileW(
        lock_path.c_str(), GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!shared.valid()) {
      return false;
    }
  }

  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(shared.get(), &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    return false;
  }
  *out_lock = std::move(shared);
  return true;
}

bool TryParseStaleStagingPid(const std::wstring& dir_name, DWORD* out_pid) {
  // Format: ".staging.<64-lower-hex>.<pid>"
  constexpr std::size_t kPrefixLen = 9;  // L".staging."
  if (dir_name.size() <= kPrefixLen + 64 + 1 ||
      dir_name.compare(0, kPrefixLen, L".staging.") != 0 ||
      dir_name[kPrefixLen + 64] != L'.') {
    return false;
  }
  if (!s3nomi_portable::IsLowerHex64W(dir_name.substr(kPrefixLen, 64))) {
    return false;
  }
  const std::wstring pid_str = dir_name.substr(kPrefixLen + 65);
  if (pid_str.empty() || pid_str.size() > 10) {
    return false;
  }
  std::uint64_t val = 0;
  for (wchar_t ch : pid_str) {
    if (ch < L'0' || ch > L'9') {
      return false;
    }
    val = val * 10u + static_cast<std::uint64_t>(ch - L'0');
    if (val > 0xFFFFFFFFULL) {
      return false;
    }
  }
  if (val == 0) {
    return false;
  }
  *out_pid = static_cast<DWORD>(val);
  return true;
}

void SweepOlderRuntimeDirs(const std::wstring& runtime_parent,
                           const std::wstring& active_dir_name) {
  WIN32_FIND_DATAW fd{};
  HANDLE find = ::FindFirstFileW((runtime_parent + L"\\*").c_str(), &fd);
  if (find == INVALID_HANDLE_VALUE) {
    return;
  }
  do {
    if (std::wcscmp(fd.cFileName, L".") == 0 ||
        std::wcscmp(fd.cFileName, L"..") == 0) {
      continue;
    }
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
      continue;
    }
    const std::wstring name(fd.cFileName);
    const std::wstring sibling_dir = runtime_parent + L"\\" + name;

    // Never follow directory junctions/reparse points during sweeps.
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      (void)::RemoveDirectoryW(sibling_dir.c_str());
      continue;
    }

    DWORD staging_pid = 0;
    if (TryParseStaleStagingPid(name, &staging_pid)) {
      if (staging_pid == ::GetCurrentProcessId()) {
        continue;
      }
      HANDLE proc = ::OpenProcess(SYNCHRONIZE, FALSE, staging_pid);
      if (proc != nullptr) {
        ::CloseHandle(proc);
        continue;
      }
      if (::GetLastError() == ERROR_INVALID_PARAMETER) {
        (void)RemoveDirectoryTreeNoFollow(sibling_dir);
      }
      continue;
    }

    if (!s3nomi_portable::IsLowerHex64W(name)) {
      continue;
    }
    if (_wcsicmp(name.c_str(), active_dir_name.c_str()) == 0) {
      continue;
    }

    const std::wstring sibling_lock = sibling_dir + L"\\.active.lock";
    ScopedHandle probe(::CreateFileW(
        sibling_lock.c_str(), GENERIC_READ, 0 /* exclusive probe */, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!probe.valid()) {
      const DWORD err = ::GetLastError();
      if (err == ERROR_SHARING_VIOLATION || err != ERROR_FILE_NOT_FOUND) {
        continue;
      }
    }
    probe.reset();

    // Unconditionally probe s3nomi_app.exe for exclusive write so an active
    // child image section is never deleted even if a prior host stub crashed
    // and left .active.lock unlocked.
    const std::wstring sibling_exe = sibling_dir + L"\\s3nomi_app.exe";
    ScopedHandle exe_probe(::CreateFileW(
        sibling_exe.c_str(), GENERIC_WRITE, 0 /* exclusive probe */, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!exe_probe.valid()) {
      const DWORD exe_err = ::GetLastError();
      if (exe_err == ERROR_SHARING_VIOLATION ||
          exe_err != ERROR_FILE_NOT_FOUND) {
        continue;
      }
    }
    exe_probe.reset();
    (void)RemoveDirectoryTreeNoFollow(sibling_dir);
  } while (::FindNextFileW(find, &fd));
  (void)(::GetLastError() == ERROR_NO_MORE_FILES);
  ::FindClose(find);
}

struct ArchiveEntryView {
  std::string rel_utf8;
  std::wstring rel_wide;
  std::uint64_t size = 0;
  std::uint8_t flags = 0;
  std::uint8_t sha256[s3nomi_portable::kSha256Len] = {};
  const std::uint8_t* data = nullptr;
};

bool ParseArchive(const std::vector<std::uint8_t>& raw,
                  std::vector<ArchiveEntryView>* out_entries) {
  if (raw.size() < 20) {
    return false;
  }
  if (std::memcmp(raw.data(), s3nomi_portable::kArchiveMagic,
                  sizeof(s3nomi_portable::kArchiveMagic)) != 0) {
    return false;
  }
  const std::uint32_t count = s3nomi_portable::ReadU32LE(raw.data() + 8);
  const std::uint64_t declared_total =
      s3nomi_portable::ReadU64LE(raw.data() + 12);
  if (count == 0 || count > s3nomi_portable::kMaxArchiveEntries ||
      declared_total > s3nomi_portable::kMaxTotalPayloadBytes) {
    return false;
  }
  out_entries->clear();
  out_entries->reserve(count);

  std::unordered_map<std::wstring, std::vector<std::wstring>> seen_folded;
  std::size_t pos = 20;
  std::uint64_t sum_bytes = 0;
  for (std::uint32_t i = 0; i < count; ++i) {
    constexpr std::size_t kEntryHeaderFixed =
        2u + 8u + s3nomi_portable::kSha256Len + 1u;
    if (pos + kEntryHeaderFixed > raw.size()) {
      return false;
    }
    const std::uint16_t path_len = s3nomi_portable::ReadU16LE(raw.data() + pos);
    pos += 2;
    const std::uint64_t file_size =
        s3nomi_portable::ReadU64LE(raw.data() + pos);
    pos += 8;
    ArchiveEntryView entry;
    std::memcpy(entry.sha256, raw.data() + pos, s3nomi_portable::kSha256Len);
    pos += s3nomi_portable::kSha256Len;
    entry.flags = raw[pos++];
    if ((entry.flags & ~s3nomi_portable::kEntryFlagCriticalHash) != 0) {
      return false;
    }
    entry.size = file_size;

    if (path_len == 0 || path_len > s3nomi_portable::kMaxRelativePathBytes ||
        file_size > s3nomi_portable::kMaxSingleFileBytes) {
      return false;
    }
    if (pos + path_len > raw.size()) {
      return false;
    }
    entry.rel_utf8.assign(reinterpret_cast<const char*>(raw.data() + pos),
                          path_len);
    pos += path_len;
    if (!s3nomi_portable::ValidateArchiveRelativePathUtf8(entry.rel_utf8)) {
      return false;
    }
    if (file_size > raw.size() - pos) {
      return false;
    }
    entry.data = raw.data() + pos;
    pos += static_cast<std::size_t>(file_size);

    sum_bytes += file_size;
    if (sum_bytes > declared_total ||
        sum_bytes > s3nomi_portable::kMaxTotalPayloadBytes) {
      return false;
    }

    if (!Utf8ToWide(entry.rel_utf8, &entry.rel_wide)) {
      return false;
    }
    for (wchar_t& ch : entry.rel_wide) {
      if (ch == L'/') {
        ch = L'\\';
      }
    }

    std::wstring folded;
    if (!WideToUpperOrdinalKey(entry.rel_wide, &folded)) {
      return false;
    }
    auto& bucket = seen_folded[folded];
    for (const std::wstring& prev : bucket) {
      if (::CompareStringOrdinal(
              prev.c_str(), static_cast<int>(prev.size()),
              entry.rel_wide.c_str(),
              static_cast<int>(entry.rel_wide.size()), TRUE) == CSTR_EQUAL) {
        return false;
      }
    }
    bucket.push_back(entry.rel_wide);

    out_entries->push_back(std::move(entry));
  }
  return pos == raw.size() && sum_bytes == declared_total;
}

bool CollectExistingFilesNoReparse(
    const std::wstring& root_dir, const std::wstring& rel_prefix, int depth,
    std::vector<std::wstring>* out_rel_files) {
  if (depth > 32) {
    return false;
  }
  const std::wstring cur_dir =
      rel_prefix.empty() ? root_dir : (root_dir + L"\\" + rel_prefix);
  if (!CheckDirNotReparsePoint(cur_dir)) {
    return false;
  }
  WIN32_FIND_DATAW fd{};
  HANDLE find = ::FindFirstFileW((cur_dir + L"\\*").c_str(), &fd);
  if (find == INVALID_HANDLE_VALUE) {
    return false;
  }
  bool ok = true;
  do {
    if (std::wcscmp(fd.cFileName, L".") == 0 ||
        std::wcscmp(fd.cFileName, L"..") == 0) {
      continue;
    }
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      ok = false;
      break;
    }
    const std::wstring rel =
        rel_prefix.empty() ? std::wstring(fd.cFileName)
                           : (rel_prefix + L"\\" + fd.cFileName);
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      if (!CollectExistingFilesNoReparse(root_dir, rel, depth + 1,
                                         out_rel_files)) {
        ok = false;
        break;
      }
    } else {
      out_rel_files->push_back(rel);
      if (out_rel_files->size() > s3nomi_portable::kMaxArchiveEntries + 2u) {
        ok = false;
        break;
      }
    }
  } while (::FindNextFileW(find, &fd));
  if (ok && ::GetLastError() != ERROR_NO_MORE_FILES) {
    ok = false;
  }
  ::FindClose(find);
  return ok;
}

bool VerifyExtractedTree(const std::wstring& bundle_dir,
                         const std::vector<ArchiveEntryView>& entries,
                         const std::uint8_t bundle_sha256[32]) {
  const std::wstring ready_path = bundle_dir + L"\\.ready";
  ScopedHandle ready_h(::CreateFileW(
      ready_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!ready_h.valid()) {
    return false;
  }
  BY_HANDLE_FILE_INFORMATION ready_info{};
  if (!::GetFileInformationByHandle(ready_h.get(), &ready_info) ||
      (ready_info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
      ready_info.nFileSizeHigh != 0 ||
      ready_info.nFileSizeLow != s3nomi_portable::kSha256Len) {
    return false;
  }
  std::uint8_t ready_bytes[s3nomi_portable::kSha256Len] = {};
  DWORD got = 0;
  if (!::ReadFile(ready_h.get(), ready_bytes, sizeof(ready_bytes), &got,
                  nullptr) ||
      got != sizeof(ready_bytes) ||
      !s3nomi_portable::ConstantTimeEqual32(ready_bytes, bundle_sha256)) {
    return false;
  }
  ready_h.reset();

  // Verify the exact file inventory on disk (rejecting any planted extra file/DLL).
  std::unordered_set<std::wstring> expected_folded;
  expected_folded.reserve(entries.size() + 2);
  for (const ArchiveEntryView& entry : entries) {
    std::wstring folded;
    if (!WideToUpperOrdinalKey(entry.rel_wide, &folded)) {
      return false;
    }
    expected_folded.insert(std::move(folded));
  }
  std::vector<std::wstring> actual_files;
  if (!CollectExistingFilesNoReparse(bundle_dir, L"", 0, &actual_files)) {
    return false;
  }
  std::size_t matched_entries = 0;
  for (const std::wstring& actual_rel : actual_files) {
    if (::CompareStringOrdinal(actual_rel.c_str(),
                               static_cast<int>(actual_rel.size()), L".ready",
                               6, TRUE) == CSTR_EQUAL ||
        ::CompareStringOrdinal(actual_rel.c_str(),
                               static_cast<int>(actual_rel.size()),
                               L".active.lock", 12, TRUE) == CSTR_EQUAL) {
      continue;
    }
    std::wstring folded;
    if (!WideToUpperOrdinalKey(actual_rel, &folded) ||
        expected_folded.find(folded) == expected_folded.end()) {
      return false;
    }
    ++matched_entries;
  }
  if (matched_entries != entries.size()) {
    return false;
  }

  // Verify exact byte size and CNG SHA-256 digest for EVERY archive entry.
  for (const ArchiveEntryView& entry : entries) {
    const std::wstring full_path = bundle_dir + L"\\" + entry.rel_wide;
    ScopedHandle fh(::CreateFileW(
        full_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!fh.valid()) {
      return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(fh.get(), &info)) {
      return false;
    }
    if ((info.dwFileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
      return false;
    }
    const std::uint64_t actual_size =
        (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) |
        static_cast<std::uint64_t>(info.nFileSizeLow);
    if (actual_size != entry.size) {
      return false;
    }
    std::uint8_t actual_sha[s3nomi_portable::kSha256Len] = {};
    if (!ComputeSha256OfLockedFile(fh.get(), entry.size, actual_sha) ||
        !s3nomi_portable::ConstantTimeEqual32(actual_sha, entry.sha256)) {
      return false;
    }
  }
  return true;
}

bool EnsureParentDirsSecure(const std::wstring& root_dir,
                            const std::wstring& rel_wide) {
  std::size_t pos = 0;
  std::wstring cur = root_dir;
  for (;;) {
    const std::size_t sep = rel_wide.find(L'\\', pos);
    if (sep == std::wstring::npos) {
      break;
    }
    cur += L"\\";
    cur += rel_wide.substr(pos, sep - pos);
    if (!EnsureSecureDirectory(cur)) {
      return false;
    }
    pos = sep + 1;
  }
  return true;
}

bool ExtractFreshBundleAtomic(const std::wstring& runtime_parent,
                              const std::wstring& bundle_hex,
                              const std::wstring& bundle_dir,
                              const std::vector<ArchiveEntryView>& entries,
                              const std::uint8_t bundle_sha256[32]) {
  const std::wstring staging_dir =
      runtime_parent + L"\\.staging." + bundle_hex + L"." +
      std::to_wstring(::GetCurrentProcessId());
  if (!RemoveDirectoryTreeNoFollow(staging_dir)) {
    return false;
  }
  if (!EnsureSecureDirectory(staging_dir)) {
    return false;
  }
  for (const ArchiveEntryView& entry : entries) {
    std::uint8_t actual_sha[s3nomi_portable::kSha256Len] = {};
    if (!ComputeSha256Bytes(entry.data, static_cast<std::size_t>(entry.size),
                            actual_sha) ||
        !s3nomi_portable::ConstantTimeEqual32(actual_sha, entry.sha256)) {
      (void)RemoveDirectoryTreeNoFollow(staging_dir);
      return false;
    }
    if (!EnsureParentDirsSecure(staging_dir, entry.rel_wide)) {
      (void)RemoveDirectoryTreeNoFollow(staging_dir);
      return false;
    }
    const std::wstring full_path = staging_dir + L"\\" + entry.rel_wide;
    if (!WriteFileAtomic(full_path, entry.data, entry.size)) {
      (void)RemoveDirectoryTreeNoFollow(staging_dir);
      return false;
    }
  }
  if (!WriteFileAtomic(staging_dir + L"\\.ready", bundle_sha256,
                       s3nomi_portable::kSha256Len)) {
    (void)RemoveDirectoryTreeNoFollow(staging_dir);
    return false;
  }
  if (!RemoveDirectoryTreeNoFollow(bundle_dir)) {
    (void)RemoveDirectoryTreeNoFollow(staging_dir);
    return false;
  }
  if (!::MoveFileExW(staging_dir.c_str(), bundle_dir.c_str(),
                     MOVEFILE_WRITE_THROUGH)) {
    (void)RemoveDirectoryTreeNoFollow(staging_dir);
    return false;
  }
  return EnsureSecureDirectory(bundle_dir);
}

constexpr std::size_t kMaxDeepLinkBytes = 4096;
constexpr wchar_t kDeepLinkHandleEnv[] = L"S3NOMI_DEEP_LINK_HANDLE";

void ScrubStdString(std::string* s) {
  if (s == nullptr) {
    return;
  }
  if (!s->empty()) {
    ::SecureZeroMemory(s->data(), s->size());
  }
  s->clear();
}

void ScrubStdWString(std::wstring* s) {
  if (s == nullptr) {
    return;
  }
  if (!s->empty()) {
    ::SecureZeroMemory(s->data(), s->size() * sizeof(wchar_t));
  }
  s->clear();
}

bool IsS3nomiSchemeW(const wchar_t* s, std::size_t len) {
  if (s == nullptr || len < 9) {
    return false;
  }
  return _wcsnicmp(s, L"s3nomi://", 9) == 0;
}

bool IsS3nomiSchemeA(const char* s, std::size_t len) {
  static constexpr char kScheme[] = "s3nomi://";
  if (s == nullptr || len < 9) {
    return false;
  }
  for (std::size_t i = 0; i < 9; ++i) {
    const unsigned char ch = static_cast<unsigned char>(s[i]);
    const unsigned char lower =
        (ch >= 'A' && ch <= 'Z') ? static_cast<unsigned char>(ch + ('a' - 'A')) : ch;
    if (lower != static_cast<unsigned char>(kScheme[i])) {
      return false;
    }
  }
  return true;
}

bool IsValidDeepLinkUtf8(const std::string& uri) {
  if (uri.empty() || uri.size() > kMaxDeepLinkBytes) {
    return false;
  }
  if (!IsS3nomiSchemeA(uri.data(), uri.size())) {
    return false;
  }
  for (std::size_t i = 0; i < uri.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(uri[i]);
    if (ch < 0x20 || ch == 0x7f) {
      return false;
    }
  }
  return true;
}

bool ConvertWideToUtf8Checked(const std::wstring& wide, std::string* out_utf8) {
  if (out_utf8 == nullptr) {
    return false;
  }
  ScrubStdString(out_utf8);
  if (wide.empty()) {
    return true;
  }
  if (wide.size() > 32767) {
    return false;
  }
  const int needed = ::WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()),
      nullptr, 0, nullptr, nullptr);
  if (needed <= 0) {
    return false;
  }
  out_utf8->resize(static_cast<std::size_t>(needed));
  const int written = ::WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()),
      out_utf8->data(), needed, nullptr, nullptr);
  if (written != needed) {
    ScrubStdString(out_utf8);
    return false;
  }
  return true;
}

struct PortableCommandLine {
  bool self_test = false;
  std::string deep_link_utf8;
  std::wstring clean_tail;
};

// Extracts the first valid s3nomi:// URI (<= 4096 UTF-8 bytes) from mutable
// ::GetCommandLineW(), immediately zero-overwrites every matching s3nomi://
// argument span in-place with SecureZeroMemory, and builds clean_tail strictly
// excluding all s3nomi:// arguments so the child command line and parent heap
// never retain secret fragments.
void ParseAndScrubPortableCommandLine(PortableCommandLine* out) {
  if (out == nullptr) {
    return;
  }
  wchar_t* cmd = ::GetCommandLineW();
  if (cmd == nullptr) {
    return;
  }
  wchar_t* p = cmd;
  bool is_argv0 = true;
  while (*p != L'\0') {
    while (*p == L' ' || *p == L'\t') {
      ++p;
    }
    if (*p == L'\0') {
      break;
    }
    wchar_t* tok_start = p;
    std::wstring value;
    bool in_quotes = false;
    while (*p != L'\0' && (in_quotes || (*p != L' ' && *p != L'\t'))) {
      std::size_t backslashes = 0;
      while (*p == L'\\') {
        ++backslashes;
        ++p;
      }
      if (*p == L'"') {
        if ((backslashes % 2) == 0) {
          value.append(backslashes / 2, L'\\');
          if (in_quotes && p[1] == L'"') {
            value.push_back(L'"');
            p += 2;
          } else {
            in_quotes = !in_quotes;
            ++p;
          }
        } else {
          value.append(backslashes / 2, L'\\');
          value.push_back(L'"');
          ++p;
        }
      } else {
        value.append(backslashes, L'\\');
        if (*p != L'\0' && (in_quotes || (*p != L' ' && *p != L'\t'))) {
          value.push_back(*p);
          ++p;
        }
      }
    }
    wchar_t* tok_end = p;

    if (is_argv0) {
      is_argv0 = false;
      ScrubStdWString(&value);
      continue;
    }

    if (IsS3nomiSchemeW(value.data(), value.size())) {
      std::string utf8_candidate;
      if (out->deep_link_utf8.empty() &&
          ConvertWideToUtf8Checked(value, &utf8_candidate) &&
          IsValidDeepLinkUtf8(utf8_candidate)) {
        out->deep_link_utf8 = std::move(utf8_candidate);
      }
      ScrubStdString(&utf8_candidate);
      if (tok_end > tok_start) {
        ::SecureZeroMemory(
            tok_start,
            static_cast<std::size_t>(tok_end - tok_start) * sizeof(wchar_t));
      }
      ScrubStdWString(&value);
      continue;
    }

    if (value == L"--s3nomi-self-test") {
      out->self_test = true;
    }
    if (tok_end > tok_start) {
      if (!out->clean_tail.empty()) {
        out->clean_tail.push_back(L' ');
      }
      out->clean_tail.append(tok_start, tok_end);
    }
    ScrubStdWString(&value);
  }
}

bool CreateDeepLinkHandoffPipeWin32(std::string* uri,
                                    ScopedHandle* out_read_pipe) {
  if (uri == nullptr || uri->empty() || out_read_pipe == nullptr) {
    return false;
  }
  if (!IsValidDeepLinkUtf8(*uri)) {
    ScrubStdString(uri);
    return false;
  }
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  HANDLE raw_read = INVALID_HANDLE_VALUE;
  HANDLE raw_write = INVALID_HANDLE_VALUE;
  if (!::CreatePipe(&raw_read, &raw_write, &sa, 8192)) {
    ScrubStdString(uri);
    return false;
  }
  ScopedHandle read_pipe(raw_read);
  ScopedHandle write_pipe(raw_write);
  // Ensure only the read end is inheritable by the child process.
  (void)::SetHandleInformation(write_pipe.get(), HANDLE_FLAG_INHERIT, 0);

  std::size_t written = 0;
  bool ok = true;
  while (written < uri->size()) {
    DWORD chunk = 0;
    if (!::WriteFile(write_pipe.get(), uri->data() + written,
                     static_cast<DWORD>(uri->size() - written), &chunk,
                     nullptr) ||
        chunk == 0) {
      ok = false;
      break;
    }
    written += static_cast<std::size_t>(chunk);
  }
  write_pipe.reset();
  ScrubStdString(uri);
  if (!ok) {
    return false;
  }
  *out_read_pipe = std::move(read_pipe);
  return true;
}

void AppendUniqueInheritableHandle(std::vector<HANDLE>* list, HANDLE h) {
  if (list == nullptr || h == nullptr || h == INVALID_HANDLE_VALUE) {
    return;
  }
  for (HANDLE existing : *list) {
    if (existing == h) {
      return;
    }
  }
  list->push_back(h);
}

bool IsUsableStdHandle(HANDLE h) {
  return h != nullptr && h != INVALID_HANDLE_VALUE &&
         ::GetFileType(h) != FILE_TYPE_UNKNOWN;
}

HANDLE PrepareInheritableStdHandle(HANDLE original, DWORD desired_access,
                                   ScopedHandle* owned_nul) {
  if (IsUsableStdHandle(original)) {
    (void)::SetHandleInformation(original, HANDLE_FLAG_INHERIT,
                                 HANDLE_FLAG_INHERIT);
    return original;
  }
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  HANDLE nul = ::CreateFileW(L"NUL", desired_access,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (nul != INVALID_HANDLE_VALUE) {
    owned_nul->reset(nul);
    return nul;
  }
  return nullptr;
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE, _In_opt_ HINSTANCE, _In_ wchar_t*,
                      _In_ int) {
  PortableCommandLine parsed_cmd;
  struct ScopedPortableCmdScrub {
    PortableCommandLine* cmd;
    ~ScopedPortableCmdScrub() {
      if (cmd != nullptr) {
        ScrubStdString(&cmd->deep_link_utf8);
        ScrubStdWString(&cmd->clean_tail);
      }
    }
  } cmd_scrub_guard{&parsed_cmd};
  ParseAndScrubPortableCommandLine(&parsed_cmd);

  if (!HardenSelfProcess()) {
    return EXIT_FAILURE;
  }

  std::wstring self_exe_path;
  if (!ResolveExecutablePath(&self_exe_path)) {
    PrintError(L"failed resolving portable host executable path");
    return EXIT_FAILURE;
  }

  const std::uint8_t* comp_ptr = nullptr;
  std::size_t comp_size = 0;
  const std::uint8_t* digest_ptr = nullptr;
  std::size_t digest_size = 0;
  if (!LoadEmbeddedResource(s3nomi_portable::kPortablePayloadResourceId,
                            &comp_ptr, &comp_size) ||
      !LoadEmbeddedResource(s3nomi_portable::kPortableDigestResourceId,
                            &digest_ptr, &digest_size) ||
      digest_size != s3nomi_portable::kSha256Len) {
    PrintError(L"missing or invalid embedded portable runtime resources");
    return EXIT_FAILURE;
  }

  std::uint8_t actual_bundle_sha[s3nomi_portable::kSha256Len] = {};
  if (!ComputeSha256Bytes(comp_ptr, comp_size, actual_bundle_sha) ||
      !s3nomi_portable::ConstantTimeEqual32(actual_bundle_sha, digest_ptr)) {
    PrintError(L"embedded portable bundle SHA-256 verification failed");
    return EXIT_FAILURE;
  }

  std::vector<std::uint8_t> raw_archive;
  if (!DecompressLzms(comp_ptr, comp_size, &raw_archive)) {
    PrintError(L"LZMS decompression failed");
    return EXIT_FAILURE;
  }

  std::vector<ArchiveEntryView> entries;
  if (!ParseArchive(raw_archive, &entries)) {
    PrintError(L"embedded S3NP archive validation failed");
    return EXIT_FAILURE;
  }

  PWSTR local_app_data_raw = nullptr;
  if (FAILED(::SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE,
                                    nullptr, &local_app_data_raw)) ||
      local_app_data_raw == nullptr) {
    PrintError(L"SHGetKnownFolderPath(FOLDERID_LocalAppData) failed");
    return EXIT_FAILURE;
  }
  const std::wstring local_app_data(local_app_data_raw);
  ::CoTaskMemFree(local_app_data_raw);

  if (!VerifyAncestorsNoReparse(local_app_data)) {
    PrintError(L"refusing NTFS reparse point in LocalAppData path");
    return EXIT_FAILURE;
  }

  const std::wstring s3nomi_root = local_app_data + L"\\s3nomi";
  const std::wstring runtime_parent = s3nomi_root + L"\\portable-runtime";
  const std::wstring bundle_hex = s3nomi_portable::BytesToLowerHexW(
      actual_bundle_sha, s3nomi_portable::kSha256Len);
  const std::wstring bundle_dir = runtime_parent + L"\\" + bundle_hex;

  std::wstring user_sid_str;
  if (!QueryCurrentUserSidString(&user_sid_str)) {
    PrintError(L"failed resolving current user SID");
    return EXIT_FAILURE;
  }
  const std::wstring global_mutex_name =
      L"Local\\S3nomiPortableRuntimeGlobal_" + user_sid_str;
  ScopedHandle global_mutex(
      ::CreateMutexW(nullptr, FALSE, global_mutex_name.c_str()));
  if (!global_mutex.valid()) {
    PrintError(L"CreateMutexW failed", ::GetLastError());
    return EXIT_FAILURE;
  }
  const DWORD wait_rc = ::WaitForSingleObject(global_mutex.get(), 120000);
  if (wait_rc != WAIT_OBJECT_0 && wait_rc != WAIT_ABANDONED) {
    PrintError(L"timed out waiting for global portable runtime lock");
    return EXIT_FAILURE;
  }

  if (!EnsureSecureDirectory(s3nomi_root) ||
      !EnsureSecureDirectory(runtime_parent)) {
    (void)::ReleaseMutex(global_mutex.get());
    PrintError(L"failed creating protected owner-only runtime directory");
    return EXIT_FAILURE;
  }

  bool runtime_ready = false;
  if (VerifyDirectoryOwnerTrustedPath(bundle_dir) &&
      VerifyExtractedTree(bundle_dir, entries, actual_bundle_sha)) {
    // Warm-cache hit: owner verified on handle without rewriting ACLs across
    // concurrently mapped executables/DLLs.
    runtime_ready = true;
  }
  if (!runtime_ready) {
    runtime_ready =
        ExtractFreshBundleAtomic(runtime_parent, bundle_hex, bundle_dir,
                                 entries, actual_bundle_sha) &&
        VerifyExtractedTree(bundle_dir, entries, actual_bundle_sha);
  }

  ScopedHandle active_lock;
  if (runtime_ready) {
    runtime_ready = EnsureAndAcquireActiveLock(bundle_dir, &active_lock);
  }

  SweepOlderRuntimeDirs(runtime_parent, bundle_hex);
  (void)::ReleaseMutex(global_mutex.get());

  if (!runtime_ready) {
    PrintError(L"failed materializing and verifying portable runtime bundle");
    return EXIT_FAILURE;
  }

  if (!parsed_cmd.self_test) {
    RegisterPortableHostUriScheme(self_exe_path);
  }

  ScopedHandle deep_link_read_pipe;
  wchar_t handle_env_buf[64] = {};
  if (!parsed_cmd.deep_link_utf8.empty()) {
    if (CreateDeepLinkHandoffPipeWin32(&parsed_cmd.deep_link_utf8,
                                       &deep_link_read_pipe)) {
      std::swprintf(
          handle_env_buf, sizeof(handle_env_buf) / sizeof(handle_env_buf[0]),
          L"%llu",
          static_cast<unsigned long long>(
              reinterpret_cast<std::uintptr_t>(deep_link_read_pipe.get())));
      (void)::SetEnvironmentVariableW(kDeepLinkHandleEnv, handle_env_buf);
      ::SecureZeroMemory(handle_env_buf, sizeof(handle_env_buf));
    }
  }
  ScrubStdString(&parsed_cmd.deep_link_utf8);

  const std::wstring child_exe = bundle_dir + L"\\s3nomi_app.exe";
  std::wstring child_cmdline = L"\"" + child_exe + L"\"";
  if (!parsed_cmd.clean_tail.empty()) {
    child_cmdline += L" ";
    child_cmdline += parsed_cmd.clean_tail;
  }
  ScrubStdWString(&parsed_cmd.clean_tail);
  std::vector<wchar_t> mutable_cmdline(child_cmdline.begin(),
                                       child_cmdline.end());
  mutable_cmdline.push_back(L'\0');
  ScrubStdWString(&child_cmdline);

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};

  const HANDLE orig_in = ::GetStdHandle(STD_INPUT_HANDLE);
  const HANDLE orig_out = ::GetStdHandle(STD_OUTPUT_HANDLE);
  const HANDLE orig_err = ::GetStdHandle(STD_ERROR_HANDLE);
  const bool inherit_stdio = IsUsableStdHandle(orig_in) ||
                             IsUsableStdHandle(orig_out) ||
                             IsUsableStdHandle(orig_err);
  ScopedHandle nul_in;
  ScopedHandle nul_out;
  ScopedHandle nul_err;
  std::vector<HANDLE> inherit_list;
  if (inherit_stdio) {
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdInput = PrepareInheritableStdHandle(orig_in, GENERIC_READ, &nul_in);
    si.hStdOutput =
        PrepareInheritableStdHandle(orig_out, GENERIC_WRITE, &nul_out);
    si.hStdError =
        PrepareInheritableStdHandle(orig_err, GENERIC_WRITE, &nul_err);
    AppendUniqueInheritableHandle(&inherit_list, si.hStdInput);
    AppendUniqueInheritableHandle(&inherit_list, si.hStdOutput);
    AppendUniqueInheritableHandle(&inherit_list, si.hStdError);
  }
  if (deep_link_read_pipe.valid()) {
    AppendUniqueInheritableHandle(&inherit_list, deep_link_read_pipe.get());
  }

  const bool inherit_any = !inherit_list.empty();
  BOOL created = FALSE;
  if (inherit_any) {
    SIZE_T attr_size = 0;
    (void)::InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
    std::vector<std::uint8_t> attr_buf(attr_size, 0);
    LPPROC_THREAD_ATTRIBUTE_LIST attr_list =
        reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());
    if (attr_size > 0 &&
        ::InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size) &&
        ::UpdateProcThreadAttribute(
            attr_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherit_list.data(), inherit_list.size() * sizeof(HANDLE), nullptr,
            nullptr)) {
      STARTUPINFOEXW siex{};
      siex.StartupInfo = si;
      siex.StartupInfo.cb = sizeof(siex);
      siex.lpAttributeList = attr_list;
      created = ::CreateProcessW(
          child_exe.c_str(), mutable_cmdline.data(), nullptr, nullptr, TRUE,
          EXTENDED_STARTUPINFO_PRESENT, nullptr, bundle_dir.c_str(),
          &siex.StartupInfo, &pi);
      ::DeleteProcThreadAttributeList(attr_list);
    } else {
      // Fail closed instead of calling CreateProcessW with bInheritHandles=TRUE
      // without PROC_THREAD_ATTRIBUTE_HANDLE_LIST, which could leak arbitrary
      // inheritable parent handles into the child.
      (void)::SetEnvironmentVariableW(kDeepLinkHandleEnv, nullptr);
      deep_link_read_pipe.reset();
      if (!mutable_cmdline.empty()) {
        ::SecureZeroMemory(mutable_cmdline.data(),
                           mutable_cmdline.size() * sizeof(wchar_t));
        mutable_cmdline.clear();
      }
      PrintError(L"failed restricting inherited handles for child launch",
                 ::GetLastError());
      return EXIT_FAILURE;
    }
  } else {
    created = ::CreateProcessW(child_exe.c_str(), mutable_cmdline.data(),
                               nullptr, nullptr, FALSE, 0, nullptr,
                               bundle_dir.c_str(), &si, &pi);
  }

  // Immediately clear the env handle var, close parent copy of read pipe, and
  // zero-scrub command-line buffers before WaitForSingleObject.
  (void)::SetEnvironmentVariableW(kDeepLinkHandleEnv, nullptr);
  deep_link_read_pipe.reset();
  if (!mutable_cmdline.empty()) {
    ::SecureZeroMemory(mutable_cmdline.data(),
                       mutable_cmdline.size() * sizeof(wchar_t));
    mutable_cmdline.clear();
  }

  if (!created) {
    PrintError(L"failed launching bundled s3nomi_app.exe", ::GetLastError());
    return EXIT_FAILURE;
  }
  ScopedHandle proc(pi.hProcess);
  ScopedHandle thread(pi.hThread);
  (void)::WaitForSingleObject(proc.get(), INFINITE);

  DWORD exit_code = EXIT_FAILURE;
  if (!::GetExitCodeProcess(proc.get(), &exit_code)) {
    exit_code = EXIT_FAILURE;
  }
  return static_cast<int>(exit_code);
}
