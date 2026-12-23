#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>
#include <knownfolders.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wintrust.h>
#include <softpub.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>

#include "flutter_window.h"
#include "utils.h"

extern "C" {
std::int32_t s3nomi_verify_detached_lib_handle(std::intptr_t lib_handle,
                                               std::intptr_t sig_handle);
}

namespace {

bool IsWin32EnvTruthy(const wchar_t* name) {
  wchar_t buf[32] = {};
  const DWORD len = ::GetEnvironmentVariableW(
      name, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
  if (len == 0 || len >= (sizeof(buf) / sizeof(buf[0]))) {
    return false;
  }
  std::wstring normalized;
  for (DWORD i = 0; i < len; ++i) {
    const wchar_t ch = buf[i];
    if (std::iswspace(ch) != 0) {
      continue;
    }
    normalized.push_back(static_cast<wchar_t>(std::towlower(ch)));
  }
  return normalized == L"1" || normalized == L"true" || normalized == L"yes";
}

class ScopedWinHandle {
 public:
  explicit ScopedWinHandle(HANDLE h = INVALID_HANDLE_VALUE) : h_(h) {}
  ~ScopedWinHandle() { reset(); }
  ScopedWinHandle(const ScopedWinHandle&) = delete;
  ScopedWinHandle& operator=(const ScopedWinHandle&) = delete;

  HANDLE get() const { return h_; }
  bool valid() const { return h_ != INVALID_HANDLE_VALUE && h_ != nullptr; }
  void reset(HANDLE next = INVALID_HANDLE_VALUE) {
    if (valid()) {
      ::CloseHandle(h_);
    }
    h_ = next;
  }

 private:
  HANDLE h_;
};

bool HardenProcessDllLoading(DWORD* out_failed_error,
                             const wchar_t** out_failed_step) {
  // Remove CWD from DLL search order and restrict default DLL search directories
  // to System32 and the application directory before loading any DLLs (`39.2`).
  if (!::SetDllDirectoryW(L"")) {
    if (out_failed_error != nullptr) {
      *out_failed_error = ::GetLastError();
    }
    if (out_failed_step != nullptr) {
      *out_failed_step = L"SetDllDirectoryW";
    }
    return false;
  }
  if (!::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 |
                                  LOAD_LIBRARY_SEARCH_APPLICATION_DIR)) {
    if (out_failed_error != nullptr) {
      *out_failed_error = ::GetLastError();
    }
    if (out_failed_step != nullptr) {
      *out_failed_step = L"SetDefaultDllDirectories";
    }
    return false;
  }

  PROCESS_MITIGATION_IMAGE_LOAD_POLICY image_load_policy{};
  image_load_policy.NoRemoteImages = 1;
  image_load_policy.NoLowMandatoryLabelImages = 1;
  image_load_policy.PreferSystem32Images = 1;
  if (!::SetProcessMitigationPolicy(ProcessImageLoadPolicy,
                                    &image_load_policy,
                                    sizeof(image_load_policy))) {
    if (out_failed_error != nullptr) {
      *out_failed_error = ::GetLastError();
    }
    if (out_failed_step != nullptr) {
      *out_failed_step = L"SetProcessMitigationPolicy(ProcessImageLoadPolicy)";
    }
    return false;
  }

  return true;
}

bool VerifyActiveProcessMitigations(const wchar_t** out_failed_check,
                                    DWORD* out_failed_error) {
  wchar_t dll_dir_buf[8] = {L'X'};
  const DWORD dll_dir_len = ::GetDllDirectoryW(
      static_cast<DWORD>(sizeof(dll_dir_buf) / sizeof(dll_dir_buf[0])),
      dll_dir_buf);
  if (dll_dir_len != 0 || dll_dir_buf[0] != L'\0') {
    if (out_failed_check != nullptr) {
      *out_failed_check = L"GetDllDirectoryW(expected empty CWD override)";
    }
    if (out_failed_error != nullptr) {
      *out_failed_error = ::GetLastError();
    }
    return false;
  }

  PROCESS_MITIGATION_IMAGE_LOAD_POLICY queried_image_policy{};
  if (!::GetProcessMitigationPolicy(::GetCurrentProcess(),
                                    ProcessImageLoadPolicy,
                                    &queried_image_policy,
                                    sizeof(queried_image_policy))) {
    if (out_failed_check != nullptr) {
      *out_failed_check = L"GetProcessMitigationPolicy(ProcessImageLoadPolicy)";
    }
    if (out_failed_error != nullptr) {
      *out_failed_error = ::GetLastError();
    }
    return false;
  }
  if (queried_image_policy.NoRemoteImages != 1 ||
      queried_image_policy.NoLowMandatoryLabelImages != 1 ||
      queried_image_policy.PreferSystem32Images != 1) {
    if (out_failed_check != nullptr) {
      *out_failed_check =
          L"ProcessImageLoadPolicy(NoRemoteImages/NoLowMandatoryLabelImages/PreferSystem32Images)";
    }
    if (out_failed_error != nullptr) {
      *out_failed_error = ERROR_INVALID_STATE;
    }
    return false;
  }

  return true;
}

bool VerifyDllAuthenticodeWithLockedHandle(const std::wstring& dll_path,
                                           HANDLE locked_file_handle,
                                           bool require_authenticode,
                                           LONG* out_trust_status) {
  WINTRUST_FILE_INFO file_info{};
  file_info.cbStruct = sizeof(file_info);
  file_info.pcwszFilePath = dll_path.c_str();
  file_info.hFile = locked_file_handle;
  file_info.pgKnownSubject = nullptr;

  WINTRUST_DATA trust_data{};
  trust_data.cbStruct = sizeof(trust_data);
  trust_data.pPolicyCallbackData = nullptr;
  trust_data.pSIPClientData = nullptr;
  trust_data.dwUIChoice = WTD_UI_NONE;
  trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
  trust_data.dwUnionChoice = WTD_CHOICE_FILE;
  trust_data.pFile = &file_info;
  trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
  trust_data.hWVTStateData = nullptr;
  trust_data.pwszURLReference = nullptr;
  trust_data.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;

  GUID policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  const LONG status = ::WinVerifyTrust(
      static_cast<HWND>(INVALID_HANDLE_VALUE), &policy_guid, &trust_data);

  trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
  (void)::WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy_guid,
                         &trust_data);

  if (out_trust_status != nullptr) {
    *out_trust_status = status;
  }
  if (status == ERROR_SUCCESS) {
    return true;
  }
  if (!require_authenticode && status == TRUST_E_NOSIGNATURE) {
    return true;
  }
  return false;
}

bool HasCommandLineFlag(const wchar_t* flag) {
  int argc = 0;
  wchar_t** argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc);
  if (argv == nullptr) {
    return false;
  }
  bool found = false;
  for (int i = 1; i < argc; ++i) {
    if (argv[i] != nullptr && std::wcscmp(argv[i], flag) == 0) {
      found = true;
      break;
    }
  }
  ::LocalFree(argv);
  return found;
}

bool ResolveExecutablePath(std::wstring* out_path) {
  std::vector<wchar_t> buf(MAX_PATH, L'\0');
  for (;;) {
    const DWORD len = ::GetModuleFileNameW(
        nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    if (len == 0) {
      std::fwprintf(stderr,
                    L"s3nomi self-test failed: GetModuleFileNameW error %lu\n",
                    ::GetLastError());
      return false;
    }
    if (static_cast<std::size_t>(len) < buf.size() - 1) {
      out_path->assign(buf.data(), static_cast<std::size_t>(len));
      return true;
    }
    if (buf.size() >= 32768) {
      std::fwprintf(stderr,
                    L"s3nomi self-test failed: executable path exceeds limit\n");
      return false;
    }
    buf.resize(buf.size() * 2, L'\0');
  }
}

// Opens `rust_lib_s3nomi_app.dll` (and optional/required `rust_lib_s3nomi_app.dll.sig`)
// with `FILE_SHARE_READ | FILE_FLAG_OPEN_REPARSE_POINT` (rejecting NTFS symlinks/junctions
// and holding kernel write-deny share locks across 2-of-2 Ed25519 + ML-DSA-65 verification,
// optional Authenticode verification, and `LoadLibraryExW`), verifies `frb_get_rust_content_hash`,
// and either keeps the module pinned in memory for Dart FFI (`keep_loaded = true`) or
// unloads cleanly for `--s3nomi-self-test` (`keep_loaded = false`).
bool LoadAndVerifyBundledRustDll(bool keep_loaded,
                                 std::wstring* out_dll_path,
                                 std::int32_t* out_content_hash) {
  std::wstring exe_path;
  if (!ResolveExecutablePath(&exe_path)) {
    return false;
  }
  const std::size_t slash = exe_path.find_last_of(L"\\/");
  if (slash == std::wstring::npos) {
    std::fwprintf(stderr,
                  L"s3nomi loader failed: invalid executable path '%ls'\n",
                  exe_path.c_str());
    return false;
  }
  const std::wstring exe_dir = exe_path.substr(0, slash);
  const std::wstring dll_path = exe_dir + L"\\rust_lib_s3nomi_app.dll";

  ScopedWinHandle locked_dll(::CreateFileW(
      dll_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!locked_dll.valid()) {
    std::fwprintf(
        stderr,
        L"s3nomi loader failed: CreateFileW('%ls') error %lu\n",
        dll_path.c_str(), ::GetLastError());
    return false;
  }

  BY_HANDLE_FILE_INFORMATION file_info{};
  if (!::GetFileInformationByHandle(locked_dll.get(), &file_info)) {
    std::fwprintf(
        stderr,
        L"s3nomi loader failed: GetFileInformationByHandle('%ls') error %lu\n",
        dll_path.c_str(), ::GetLastError());
    return false;
  }
  if ((file_info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    std::fwprintf(
        stderr,
        L"s3nomi loader failed: '%ls' is a directory or NTFS reparse point (attrs=0x%lx)\n",
        dll_path.c_str(), file_info.dwFileAttributes);
    return false;
  }
  if (file_info.nFileSizeHigh == 0 && file_info.nFileSizeLow == 0) {
    std::fwprintf(stderr,
                  L"s3nomi loader failed: '%ls' is empty\n",
                  dll_path.c_str());
    return false;
  }

#ifndef S3NOMI_OFFICIAL_SIGNED_RELEASE
#define S3NOMI_OFFICIAL_SIGNED_RELEASE 0
#endif

  const std::wstring sig_path = dll_path + L".sig";
  constexpr bool kOfficialSignedRelease = (S3NOMI_OFFICIAL_SIGNED_RELEASE != 0);
  const bool env_require_signed_libs =
      IsWin32EnvTruthy(L"S3NOMI_REQUIRE_SIGNED_LIBS") ||
      IsWin32EnvTruthy(L"S3NOMI_WIN32_REQUIRE_SIGNED_DLLS");
  const bool require_detached_pq_sig =
      kOfficialSignedRelease || env_require_signed_libs;
  ScopedWinHandle locked_sig(::CreateFileW(
      sig_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!locked_sig.valid()) {
    const DWORD sig_err = ::GetLastError();
    if (require_detached_pq_sig && sig_err == ERROR_FILE_NOT_FOUND) {
      std::fwprintf(
          stderr,
          L"s3nomi loader failed: mandatory detached PQ signature enforcement "
          L"is active (official_release=%d, env_required=%d) but '%ls' is missing (error %lu)\n",
          kOfficialSignedRelease ? 1 : 0, env_require_signed_libs ? 1 : 0,
          sig_path.c_str(), sig_err);
      return false;
    }
    if (sig_err != ERROR_FILE_NOT_FOUND) {
      std::fwprintf(
          stderr,
          L"s3nomi loader failed: CreateFileW('%ls') error %lu\n",
          sig_path.c_str(), sig_err);
      return false;
    }
  } else {
    BY_HANDLE_FILE_INFORMATION sig_info{};
    if (!::GetFileInformationByHandle(locked_sig.get(), &sig_info)) {
      std::fwprintf(
          stderr,
          L"s3nomi loader failed: GetFileInformationByHandle('%ls') error %lu\n",
          sig_path.c_str(), ::GetLastError());
      return false;
    }
    if ((sig_info.dwFileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
      std::fwprintf(
          stderr,
          L"s3nomi loader failed: '%ls' is a directory or NTFS reparse point (attrs=0x%lx)\n",
          sig_path.c_str(), sig_info.dwFileAttributes);
      return false;
    }
    if (sig_info.nFileSizeHigh == 0 && sig_info.nFileSizeLow == 0) {
      std::fwprintf(stderr,
                    L"s3nomi loader failed: '%ls' is empty\n",
                    sig_path.c_str());
      return false;
    }
    const std::int32_t verify_rc = s3nomi_verify_detached_lib_handle(
        reinterpret_cast<std::intptr_t>(locked_dll.get()),
        reinterpret_cast<std::intptr_t>(locked_sig.get()));
    if (verify_rc != 0) {
      std::fwprintf(
          stderr,
          L"s3nomi loader failed: 2-of-2 detached signature verification failed for '%ls' (code=%d)\n",
          dll_path.c_str(), static_cast<int>(verify_rc));
      return false;
    }
  }

  if (IsWin32EnvTruthy(L"S3NOMI_WIN32_REQUIRE_AUTHENTICODE")) {
    LONG trust_status = ERROR_SUCCESS;
    if (!VerifyDllAuthenticodeWithLockedHandle(
            dll_path, locked_dll.get(), true, &trust_status)) {
      std::fwprintf(
          stderr,
          L"s3nomi loader failed: Authenticode verification rejected '%ls' (status=0x%08lx)\n",
          dll_path.c_str(), static_cast<unsigned long>(trust_status));
      return false;
    }
  }

  HMODULE module = ::LoadLibraryExW(
      dll_path.c_str(), nullptr,
      LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  // Safe to release the explicit file locks once mapped into the process address space.
  locked_dll.reset();
  locked_sig.reset();
  if (module == nullptr) {
    std::fwprintf(
        stderr,
        L"s3nomi loader failed: LoadLibraryExW('%ls') error %lu\n",
        dll_path.c_str(), ::GetLastError());
    return false;
  }

  FARPROC proc = ::GetProcAddress(module, "frb_get_rust_content_hash");
  if (proc == nullptr) {
    std::fwprintf(
        stderr,
        L"s3nomi loader failed: missing frb_get_rust_content_hash in '%ls' (error %lu)\n",
        dll_path.c_str(), ::GetLastError());
    ::FreeLibrary(module);
    return false;
  }

  using FrbContentHashFn = std::int32_t (*)();
  static_assert(sizeof(FrbContentHashFn) == sizeof(proc),
                "Function pointer size mismatch");
  FrbContentHashFn content_hash_fn = nullptr;
  std::memcpy(&content_hash_fn, &proc, sizeof(content_hash_fn));
  const std::int32_t content_hash = content_hash_fn();

  if (!keep_loaded) {
    if (!::FreeLibrary(module)) {
      std::fwprintf(stderr,
                    L"s3nomi self-test failed: FreeLibrary('%ls') error %lu\n",
                    dll_path.c_str(), ::GetLastError());
      return false;
    }
  }

  if (out_dll_path != nullptr) {
    *out_dll_path = dll_path;
  }
  if (out_content_hash != nullptr) {
    *out_content_hash = content_hash;
  }
  return true;
}

int RunHeadlessSelfTest(bool dll_hardening_ok,
                        const wchar_t* hardening_failed_step,
                        DWORD hardening_failed_error) {
  const HANDLE stdout_handle = ::GetStdHandle(STD_OUTPUT_HANDLE);
  const HANDLE stderr_handle = ::GetStdHandle(STD_ERROR_HANDLE);
  const bool need_stdout =
      (stdout_handle == nullptr || stdout_handle == INVALID_HANDLE_VALUE);
  const bool need_stderr =
      (stderr_handle == nullptr || stderr_handle == INVALID_HANDLE_VALUE);
  if ((need_stdout || need_stderr) && ::AttachConsole(ATTACH_PARENT_PROCESS)) {
    if (need_stdout) {
      FILE* unused_stdout = nullptr;
      (void)::freopen_s(&unused_stdout, "CONOUT$", "w", stdout);
    }
    if (need_stderr) {
      FILE* unused_stderr = nullptr;
      (void)::freopen_s(&unused_stderr, "CONOUT$", "w", stderr);
    }
  }

  auto flush_and_return = [](int code) {
    std::fflush(stdout);
    std::fflush(stderr);
    return code;
  };

  if (!dll_hardening_ok) {
    std::fwprintf(
        stderr,
        L"s3nomi self-test failed: %ls failed (%lu)\n",
        hardening_failed_step != nullptr ? hardening_failed_step : L"hardening",
        hardening_failed_error);
    return flush_and_return(EXIT_FAILURE);
  }

  const wchar_t* failed_check = nullptr;
  DWORD failed_check_err = ERROR_SUCCESS;
  if (!VerifyActiveProcessMitigations(&failed_check, &failed_check_err)) {
    std::fwprintf(
        stderr,
        L"s3nomi self-test failed: mitigation check %ls failed (%lu)\n",
        failed_check != nullptr ? failed_check : L"unknown",
        failed_check_err);
    return flush_and_return(EXIT_FAILURE);
  }

  std::wstring dll_path;
  std::int32_t content_hash = 0;
  if (!LoadAndVerifyBundledRustDll(false, &dll_path, &content_hash)) {
    return flush_and_return(EXIT_FAILURE);
  }

  std::fwprintf(
      stdout,
      L"s3nomi self-test ok: %ls (frb_hash=%d, mitigations=ok, image_load_policy=strict)\n",
      dll_path.c_str(), static_cast<int>(content_hash));
  return flush_and_return(EXIT_SUCCESS);
}

bool IsAsciiLetter(wchar_t ch) {
  return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

bool IsLowerHex64(const std::wstring& s) {
  if (s.size() != 64) {
    return false;
  }
  for (wchar_t ch : s) {
    if (!((ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f'))) {
      return false;
    }
  }
  return true;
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

bool CheckLocalAncestorsNoReparse(const std::wstring& path) {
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
    ScopedWinHandle dir_h(::CreateFileW(
        prefix.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!dir_h.valid()) {
      return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(dir_h.get(), &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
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

bool IsRunningFromPortableRuntimeCache(const std::wstring& self_exe) {
  ScopedWinHandle self_h(::CreateFileW(
      self_exe.c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!self_h.valid()) {
    return false;
  }
  BY_HANDLE_FILE_INFORMATION self_info{};
  if (!::GetFileInformationByHandle(self_h.get(), &self_info) ||
      (self_info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    return false;
  }
  std::wstring canon_self;
  if (!CanonicalizeHandleDosPath(self_h.get(), &canon_self)) {
    return false;
  }
  self_h.reset();

  PWSTR local_app_data_raw = nullptr;
  if (FAILED(::SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr,
                                    &local_app_data_raw)) ||
      local_app_data_raw == nullptr) {
    return false;
  }
  const std::wstring runtime_base =
      std::wstring(local_app_data_raw) + L"\\s3nomi\\portable-runtime";
  ::CoTaskMemFree(local_app_data_raw);

  ScopedWinHandle base_h(::CreateFileW(
      runtime_base.c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
  if (!base_h.valid()) {
    return false;
  }
  BY_HANDLE_FILE_INFORMATION base_info{};
  if (!::GetFileInformationByHandle(base_h.get(), &base_info) ||
      (base_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (base_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return false;
  }
  std::wstring canon_base;
  if (!CanonicalizeHandleDosPath(base_h.get(), &canon_base)) {
    return false;
  }
  base_h.reset();

  if (!canon_base.empty() && canon_base.back() != L'\\') {
    canon_base.push_back(L'\\');
  }
  if (canon_self.size() <= canon_base.size() ||
      _wcsnicmp(canon_self.c_str(), canon_base.c_str(), canon_base.size()) !=
          0) {
    return false;
  }
  const std::wstring remainder = canon_self.substr(canon_base.size());
  const std::size_t sep = remainder.find(L'\\');
  if (sep != 64 || remainder.find(L'\\', sep + 1) != std::wstring::npos) {
    return false;
  }
  const std::wstring hash_dir = remainder.substr(0, sep);
  const std::wstring exe_name = remainder.substr(sep + 1);
  return IsLowerHex64(hash_dir) &&
         _wcsicmp(exe_name.c_str(), L"s3nomi_app.exe") == 0;
}

bool CanonicalizeVerifiedLocalExePath(const std::wstring& exe_path,
                                      std::wstring* out_canon_exe) {
  if (!IsExplicitLocalDrivePath(exe_path) ||
      !CheckLocalAncestorsNoReparse(exe_path)) {
    return false;
  }
  ScopedWinHandle exe_h(::CreateFileW(
      exe_path.c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr));
  if (!exe_h.valid()) {
    return false;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!::GetFileInformationByHandle(exe_h.get(), &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    return false;
  }
  std::wstring canon;
  if (!CanonicalizeHandleDosPath(exe_h.get(), &canon) ||
      !IsExplicitLocalDrivePath(canon)) {
    return false;
  }
  *out_canon_exe = std::move(canon);
  return true;
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  DWORD hardening_failed_error = ERROR_SUCCESS;
  const wchar_t* hardening_failed_step = nullptr;
  const bool dll_hardening_ok =
      HardenProcessDllLoading(&hardening_failed_error, &hardening_failed_step);

  if (HasCommandLineFlag(L"--s3nomi-self-test")) {
    return RunHeadlessSelfTest(dll_hardening_ok, hardening_failed_step,
                               hardening_failed_error);
  }

  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  if (!dll_hardening_ok) {
    std::fwprintf(
        stderr,
        L"s3nomi security error: %ls failed (%lu)\n",
        hardening_failed_step != nullptr ? hardening_failed_step : L"hardening",
        hardening_failed_error);
    return EXIT_FAILURE;
  }

  if (!LoadAndVerifyBundledRustDll(true, nullptr, nullptr)) {
    return EXIT_FAILURE;
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  // Register per-user s3nomi:// custom URI scheme handler idempotently (HKCU only).
  // When launched from the portable runtime cache, the portable host stub owns
  // scheme registration so the cache path never overwrites the single-file .exe.
  {
    std::wstring self_exe_path;
    std::wstring handler_exe_path;
    if (ResolveExecutablePath(&self_exe_path) &&
        !IsRunningFromPortableRuntimeCache(self_exe_path)) {
      (void)CanonicalizeVerifiedLocalExePath(self_exe_path, &handler_exe_path);
    }
    if (!handler_exe_path.empty()) {
      HKEY hkey = nullptr;
      if (::RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\s3nomi", 0,
                            nullptr, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE,
                            nullptr, &hkey, nullptr) == ERROR_SUCCESS) {
        const wchar_t* desc = L"URL:s3nomi Protocol";
        ::RegSetValueExW(
            hkey, nullptr, 0, REG_SZ,
            reinterpret_cast<const BYTE*>(desc),
            static_cast<DWORD>((std::wcslen(desc) + 1) * sizeof(wchar_t)));
        const wchar_t* empty = L"";
        ::RegSetValueExW(hkey, L"URL Protocol", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(empty),
                         static_cast<DWORD>(sizeof(wchar_t)));
        ::RegCloseKey(hkey);

        HKEY cmd_key = nullptr;
        if (::RegCreateKeyExW(
                HKEY_CURRENT_USER,
                L"Software\\Classes\\s3nomi\\shell\\open\\command", 0, nullptr,
                REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &cmd_key,
                nullptr) == ERROR_SUCCESS) {
          std::wstring cmd = L"\"";
          cmd += handler_exe_path;
          cmd += L"\" \"%1\"";
          ::RegSetValueExW(
              cmd_key, nullptr, 0, REG_SZ,
              reinterpret_cast<const BYTE*>(cmd.c_str()),
              static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t)));
          ::RegCloseKey(cmd_key);
        }
      }
    }
  }

  flutter::DartProject project(L"data");

  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(1280, 720);
  if (!window.Create(L"s3nomi", origin, size)) {
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  ::CoUninitialize();
  return EXIT_SUCCESS;
}
