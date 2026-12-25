#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>
#include <aclapi.h>
#include <knownfolders.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wintrust.h>
#include <softpub.h>

#pragma comment(lib, "advapi32.lib")

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <deque>
#include <string>
#include <vector>

#include "flutter_window.h"
#include "utils.h"

extern "C" {
std::int32_t s3nomi_verify_detached_lib_handle(std::intptr_t lib_handle,
                                               std::intptr_t sig_handle);
}

namespace {

constexpr std::size_t kMaxDeepLinkBytes = 4096;
constexpr wchar_t kDeepLinkHandleEnv[] = L"S3NOMI_DEEP_LINK_HANDLE";
constexpr wchar_t kIpcPipeNameEnv[] = L"S3NOMI_IPC_PIPE_NAME";
constexpr UINT kDeepLinkWmMessage = WM_APP + 0x41;
constexpr UINT kFocusWmMessage = WM_APP + 0x42;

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

struct ParsedCommandLine {
  bool self_test = false;
  bool multi_instance = false;
  std::string deep_link_utf8;
  std::vector<std::string> clean_args;
};

// Parses mutable ::GetCommandLineW() following Win32 quoting/backslash rules,
// extracts the first valid s3nomi:// URI (<= 4096 UTF-8 bytes), immediately
// overwrites every matching s3nomi:// argument span in-place with
// SecureZeroMemory, and returns clean non-secret arguments for Dart.
void ParseAndScrubCommandLine(ParsedCommandLine* out) {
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
      // Zero-overwrite the raw s3nomi:// substring in mutable PEB buffer.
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
    } else if (value == L"--multi-instance") {
      out->multi_instance = true;
    }
    if (!value.empty()) {
      std::string utf8_arg;
      if (ConvertWideToUtf8Checked(value, &utf8_arg) && !utf8_arg.empty() &&
          !IsS3nomiSchemeA(utf8_arg.data(), utf8_arg.size())) {
        out->clean_args.push_back(std::move(utf8_arg));
      } else {
        ScrubStdString(&utf8_arg);
      }
    }
    ScrubStdWString(&value);
  }
}

void ConsumeDeepLinkFromEnvHandle(std::string* out_utf8) {
  wchar_t handle_buf[64] = {};
  const DWORD len = ::GetEnvironmentVariableW(
      kDeepLinkHandleEnv, handle_buf,
      static_cast<DWORD>(sizeof(handle_buf) / sizeof(handle_buf[0])));
  // Always clear immediately so child processes/diagnostics never see it.
  (void)::SetEnvironmentVariableW(kDeepLinkHandleEnv, nullptr);
  if (len == 0 || len >= (sizeof(handle_buf) / sizeof(handle_buf[0]))) {
    ::SecureZeroMemory(handle_buf, sizeof(handle_buf));
    return;
  }

  std::uintptr_t handle_val = 0;
  for (DWORD i = 0; i < len; ++i) {
    const wchar_t ch = handle_buf[i];
    if (ch < L'0' || ch > L'9') {
      ::SecureZeroMemory(handle_buf, sizeof(handle_buf));
      return;
    }
    const std::uintptr_t digit = static_cast<std::uintptr_t>(ch - L'0');
    if (handle_val > (static_cast<std::uintptr_t>(-1) - digit) / 10) {
      ::SecureZeroMemory(handle_buf, sizeof(handle_buf));
      return;
    }
    handle_val = handle_val * 10 + digit;
  }
  ::SecureZeroMemory(handle_buf, sizeof(handle_buf));
  if (handle_val == 0) {
    return;
  }

  HANDLE h = reinterpret_cast<HANDLE>(handle_val);
  if (h == INVALID_HANDLE_VALUE || ::GetFileType(h) != FILE_TYPE_PIPE) {
    if (h != INVALID_HANDLE_VALUE && h != nullptr) {
      ::CloseHandle(h);
    }
    return;
  }

  char buf[kMaxDeepLinkBytes + 1] = {};
  std::size_t total = 0;
  while (total < sizeof(buf)) {
    DWORD chunk_read = 0;
    const BOOL ok = ::ReadFile(
        h, buf + total, static_cast<DWORD>(sizeof(buf) - total), &chunk_read,
        nullptr);
    if (!ok) {
      const DWORD err = ::GetLastError();
      if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) {
        break;
      }
      break;
    }
    if (chunk_read == 0) {
      break;
    }
    total += static_cast<std::size_t>(chunk_read);
  }
  ::CloseHandle(h);

  if (total > 0 && total <= kMaxDeepLinkBytes) {
    std::string candidate(buf, total);
    if (IsValidDeepLinkUtf8(candidate) && out_utf8 != nullptr &&
        out_utf8->empty()) {
      *out_utf8 = std::move(candidate);
    }
    ScrubStdString(&candidate);
  }
  ::SecureZeroMemory(buf, sizeof(buf));
}

bool QueryCurrentUserSidBytesAndString(std::vector<std::uint8_t>* out_sid_buf,
                                       std::wstring* out_sid_str) {
  HANDLE token = nullptr;
  if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return false;
  }
  DWORD needed = 0;
  (void)::GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
  if (needed == 0 || needed > 65536) {
    ::CloseHandle(token);
    return false;
  }
  std::vector<std::uint8_t> info_buf(needed, 0);
  if (!::GetTokenInformation(token, TokenUser, info_buf.data(), needed,
                              &needed)) {
    ::CloseHandle(token);
    return false;
  }
  ::CloseHandle(token);

  TOKEN_USER* tu = reinterpret_cast<TOKEN_USER*>(info_buf.data());
  if (tu->User.Sid == nullptr || !::IsValidSid(tu->User.Sid)) {
    return false;
  }
  const DWORD sid_len = ::GetLengthSid(tu->User.Sid);
  if (out_sid_buf != nullptr) {
    out_sid_buf->assign(
        reinterpret_cast<const std::uint8_t*>(tu->User.Sid),
        reinterpret_cast<const std::uint8_t*>(tu->User.Sid) + sid_len);
  }
  if (out_sid_str != nullptr) {
    LPWSTR sid_w = nullptr;
    if (!::ConvertSidToStringSidW(tu->User.Sid, &sid_w) || sid_w == nullptr) {
      return false;
    }
    out_sid_str->assign(sid_w);
    ::LocalFree(sid_w);
  }
  return true;
}

bool ResolveIpcPipeName(const std::wstring& user_sid_str,
                        std::wstring* out_pipe_name) {
  wchar_t override_buf[256] = {};
  const DWORD len = ::GetEnvironmentVariableW(
      kIpcPipeNameEnv, override_buf,
      static_cast<DWORD>(sizeof(override_buf) / sizeof(override_buf[0])));
  if (len > 0 && len < (sizeof(override_buf) / sizeof(override_buf[0]))) {
    std::wstring candidate(override_buf, len);
    if (candidate.size() > 9 &&
        _wcsnicmp(candidate.c_str(), L"\\\\.\\pipe\\", 9) == 0 &&
        candidate.find(L'\\', 9) == std::wstring::npos) {
      *out_pipe_name = std::move(candidate);
      return true;
    }
    return false;
  }
  if (user_sid_str.empty()) {
    return false;
  }
  *out_pipe_name = L"\\\\.\\pipe\\s3nomi-ipc-" + user_sid_str;
  return true;
}

bool VerifyPipeServerOwnerMatchesUser(HANDLE pipe_handle, PSID user_sid) {
  PSID owner_sid = nullptr;
  PSECURITY_DESCRIPTOR sd = nullptr;
  const DWORD rc = ::GetSecurityInfo(pipe_handle, SE_KERNEL_OBJECT,
                                     OWNER_SECURITY_INFORMATION, &owner_sid,
                                     nullptr, nullptr, nullptr, &sd);
  if (rc != ERROR_SUCCESS || sd == nullptr) {
    if (sd != nullptr) {
      ::LocalFree(sd);
    }
    return false;
  }
  const bool match = owner_sid != nullptr && ::IsValidSid(owner_sid) &&
                     ::EqualSid(owner_sid, user_sid) != FALSE;
  ::LocalFree(sd);
  return match;
}

bool VerifyConnectedClientMatchesUser(HANDLE pipe_handle, PSID user_sid) {
  if (!::ImpersonateNamedPipeClient(pipe_handle)) {
    return false;
  }
  HANDLE thread_token = nullptr;
  const BOOL opened =
      ::OpenThreadToken(::GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token);
  (void)::RevertToSelf();
  if (!opened || thread_token == nullptr) {
    return false;
  }
  DWORD needed = 0;
  (void)::GetTokenInformation(thread_token, TokenUser, nullptr, 0, &needed);
  bool match = false;
  if (needed > 0 && needed <= 65536) {
    std::vector<std::uint8_t> buf(needed, 0);
    if (::GetTokenInformation(thread_token, TokenUser, buf.data(), needed,
                              &needed)) {
      TOKEN_USER* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
      match = tu->User.Sid != nullptr && ::IsValidSid(tu->User.Sid) &&
              ::EqualSid(tu->User.Sid, user_sid) != FALSE;
    }
  }
  ::CloseHandle(thread_token);
  return match;
}

bool WriteAllPipeBytes(HANDLE pipe, const char* data, std::size_t len) {
  std::size_t written = 0;
  while (written < len) {
    DWORD chunk = 0;
    const BOOL ok = ::WriteFile(
        pipe, data + written, static_cast<DWORD>(len - written), &chunk,
        nullptr);
    if (!ok || chunk == 0) {
      return false;
    }
    written += static_cast<std::size_t>(chunk);
  }
  return true;
}

enum class PipeForwardResult {
  kNoPrimary,
  kForwarded,
  kRejected,
  kError,
};

PipeForwardResult TryForwardToPrimaryPipe(const std::wstring& pipe_name,
                                          PSID current_user_sid,
                                          const std::string& uri) {
  HANDLE raw_pipe = INVALID_HANDLE_VALUE;
  for (int attempt = 0; attempt < 2; ++attempt) {
    raw_pipe = ::CreateFileW(
        pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0,
        nullptr, OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    if (raw_pipe != INVALID_HANDLE_VALUE) {
      break;
    }
    const DWORD err = ::GetLastError();
    if (err == ERROR_FILE_NOT_FOUND) {
      return PipeForwardResult::kNoPrimary;
    }
    if (err == ERROR_PIPE_BUSY && attempt == 0) {
      (void)::WaitNamedPipeW(pipe_name.c_str(), 1000);
      continue;
    }
    return PipeForwardResult::kError;
  }
  if (raw_pipe == INVALID_HANDLE_VALUE) {
    return PipeForwardResult::kError;
  }

  // Verify the pipe server owner SID BEFORE writing any secret URI bytes.
  if (!VerifyPipeServerOwnerMatchesUser(raw_pipe, current_user_sid)) {
    ::CloseHandle(raw_pipe);
    return PipeForwardResult::kRejected;
  }

  bool write_ok = false;
  if (!uri.empty()) {
    if (!IsValidDeepLinkUtf8(uri)) {
      ::CloseHandle(raw_pipe);
      return PipeForwardResult::kError;
    }
    write_ok = WriteAllPipeBytes(raw_pipe, uri.data(), uri.size());
  } else {
    static constexpr char kFocusPing[] = "FOCUS";
    write_ok = WriteAllPipeBytes(raw_pipe, kFocusPing, sizeof(kFocusPing) - 1);
  }
  if (!write_ok) {
    ::CloseHandle(raw_pipe);
    return PipeForwardResult::kError;
  }
  (void)::FlushFileBuffers(raw_pipe);

  char ack = 0;
  DWORD read_n = 0;
  const BOOL ack_ok = ::ReadFile(raw_pipe, &ack, 1, &read_n, nullptr);
  ::CloseHandle(raw_pipe);
  if (ack_ok && read_n == 1 && ack == 'K') {
    return PipeForwardResult::kForwarded;
  }
  return PipeForwardResult::kError;
}

SRWLOCK g_ipc_queue_lock = SRWLOCK_INIT;
std::deque<std::string> g_pending_deep_links;
HWND g_target_hwnd = nullptr;
HANDLE g_primary_pipe = INVALID_HANDLE_VALUE;
HANDLE g_ipc_thread = nullptr;
std::wstring g_primary_pipe_name;
std::vector<std::uint8_t> g_primary_user_sid;
volatile LONG g_ipc_stopping = 0;

void PushPendingDeepLinkLocked(const std::string& uri) {
  ::AcquireSRWLockExclusive(&g_ipc_queue_lock);
  g_pending_deep_links.push_back(uri);
  HWND target = g_target_hwnd;
  ::ReleaseSRWLockExclusive(&g_ipc_queue_lock);
  if (target != nullptr) {
    (void)::PostMessageW(target, kDeepLinkWmMessage, 0, 0);
  }
}

void NotifyFocusWindow() {
  ::AcquireSRWLockShared(&g_ipc_queue_lock);
  HWND target = g_target_hwnd;
  ::ReleaseSRWLockShared(&g_ipc_queue_lock);
  if (target != nullptr) {
    (void)::PostMessageW(target, kFocusWmMessage, 0, 0);
  }
}

void ScrubPendingQueue() {
  ::AcquireSRWLockExclusive(&g_ipc_queue_lock);
  for (std::string& item : g_pending_deep_links) {
    ScrubStdString(&item);
  }
  g_pending_deep_links.clear();
  ::ReleaseSRWLockExclusive(&g_ipc_queue_lock);
}

HANDLE CreateProtectedOwnerOnlyFirstPipe(const std::wstring& pipe_name,
                                         const std::wstring& user_sid_str) {
  const std::wstring sddl = L"D:P(A;;GA;;;" + user_sid_str + L")";
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
    return INVALID_HANDLE_VALUE;
  }
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = sd;
  sa.bInheritHandle = FALSE;

  HANDLE pipe = ::CreateNamedPipeW(
      pipe_name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
          PIPE_REJECT_REMOTE_CLIENTS,
      1, static_cast<DWORD>(kMaxDeepLinkBytes + 16),
      static_cast<DWORD>(kMaxDeepLinkBytes + 16), 0, &sa);
  ::LocalFree(sd);
  return pipe;
}

DWORD WINAPI PrimaryPipeServerThreadProc(LPVOID /*param*/) {
  while (::InterlockedCompareExchange(&g_ipc_stopping, 0, 0) == 0) {
    const BOOL connected = ::ConnectNamedPipe(g_primary_pipe, nullptr);
    if (!connected && ::GetLastError() != ERROR_PIPE_CONNECTED) {
      if (::InterlockedCompareExchange(&g_ipc_stopping, 0, 0) != 0) {
        break;
      }
      continue;
    }
    if (::InterlockedCompareExchange(&g_ipc_stopping, 0, 0) != 0) {
      (void)::DisconnectNamedPipe(g_primary_pipe);
      break;
    }

    char buf[kMaxDeepLinkBytes + 1] = {};
    std::size_t total = 0;
    bool client_verified = false;
    bool client_allowed = false;
    while (total < sizeof(buf)) {
      DWORD to_read = static_cast<DWORD>(sizeof(buf) - total);
      if (total > 0) {
        // Avoid blocking indefinitely after the first chunk on a duplex
        // byte-mode pipe where the client is waiting for our 1-byte ack; drain
        // any additional bytes already buffered by the OS.
        DWORD avail = 0;
        if (!::PeekNamedPipe(g_primary_pipe, nullptr, 0, nullptr, &avail,
                             nullptr) ||
            avail == 0) {
          break;
        }
        if (avail < to_read) {
          to_read = avail;
        }
      }
      DWORD chunk_read = 0;
      const BOOL read_ok =
          ::ReadFile(g_primary_pipe, buf + total, to_read, &chunk_read, nullptr);
      if (!read_ok) {
        const DWORD err = ::GetLastError();
        if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) {
          break;
        }
        total = 0;
        break;
      }
      if (chunk_read == 0) {
        break;
      }
      total += static_cast<std::size_t>(chunk_read);
      if (!client_verified) {
        // Win32 ImpersonateNamedPipeClient requires reading from the pipe first.
        client_verified = true;
        client_allowed = VerifyConnectedClientMatchesUser(
            g_primary_pipe, g_primary_user_sid.data());
        if (!client_allowed) {
          ::SecureZeroMemory(buf, sizeof(buf));
          break;
        }
      }
    }
    if (!client_allowed) {
      ::SecureZeroMemory(buf, sizeof(buf));
      (void)::DisconnectNamedPipe(g_primary_pipe);
      continue;
    }
    char ack = 'R';
    if (total > 0 && total <= kMaxDeepLinkBytes) {
      std::string payload(buf, total);
      if (payload == "FOCUS") {
        ack = 'K';
        NotifyFocusWindow();
      } else if (IsValidDeepLinkUtf8(payload)) {
        ack = 'K';
        PushPendingDeepLinkLocked(payload);
      }
      ScrubStdString(&payload);
    }
    ::SecureZeroMemory(buf, sizeof(buf));
    (void)WriteAllPipeBytes(g_primary_pipe, &ack, 1);
    (void)::FlushFileBuffers(g_primary_pipe);
    (void)::DisconnectNamedPipe(g_primary_pipe);
  }
  return 0;
}

void StartPrimaryIpcThread() {
  if (g_primary_pipe == INVALID_HANDLE_VALUE || g_ipc_thread != nullptr) {
    return;
  }
  ::InterlockedExchange(&g_ipc_stopping, 0);
  g_ipc_thread = ::CreateThread(nullptr, 0, PrimaryPipeServerThreadProc,
                                nullptr, 0, nullptr);
}

void StopPrimaryIpcThread() {
  ::InterlockedExchange(&g_ipc_stopping, 1);
  if (g_ipc_thread != nullptr) {
    if (!g_primary_pipe_name.empty()) {
      HANDLE wake = ::CreateFileW(g_primary_pipe_name.c_str(),
                                  GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                  OPEN_EXISTING, 0, nullptr);
      if (wake != INVALID_HANDLE_VALUE) {
        ::CloseHandle(wake);
      }
    }
    (void)::WaitForSingleObject(g_ipc_thread, 2000);
    ::CloseHandle(g_ipc_thread);
    g_ipc_thread = nullptr;
  }
  if (g_primary_pipe != INVALID_HANDLE_VALUE) {
    ::CloseHandle(g_primary_pipe);
    g_primary_pipe = INVALID_HANDLE_VALUE;
  }
  ScrubPendingQueue();
}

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

void S3nomiIpcSetTargetHwnd(HWND hwnd) {
  ::AcquireSRWLockExclusive(&g_ipc_queue_lock);
  g_target_hwnd = hwnd;
  ::ReleaseSRWLockExclusive(&g_ipc_queue_lock);
}

bool S3nomiIpcPopPendingDeepLink(std::string* out_uri) {
  if (out_uri == nullptr) {
    return false;
  }
  ScrubStdString(out_uri);
  bool found = false;
  ::AcquireSRWLockExclusive(&g_ipc_queue_lock);
  if (!g_pending_deep_links.empty()) {
    *out_uri = std::move(g_pending_deep_links.front());
    g_pending_deep_links.pop_front();
    found = true;
  }
  ::ReleaseSRWLockExclusive(&g_ipc_queue_lock);
  return found;
}

void S3nomiIpcRebufferDeepLink(const std::string& uri) {
  if (!IsValidDeepLinkUtf8(uri)) {
    return;
  }
  ::AcquireSRWLockExclusive(&g_ipc_queue_lock);
  g_pending_deep_links.push_front(uri);
  ::ReleaseSRWLockExclusive(&g_ipc_queue_lock);
}

void S3nomiIpcScrubString(std::string* s) { ScrubStdString(s); }

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  ParsedCommandLine parsed_cmd;
  ParseAndScrubCommandLine(&parsed_cmd);
  ConsumeDeepLinkFromEnvHandle(&parsed_cmd.deep_link_utf8);

  DWORD hardening_failed_error = ERROR_SUCCESS;
  const wchar_t* hardening_failed_step = nullptr;
  const bool dll_hardening_ok =
      HardenProcessDllLoading(&hardening_failed_error, &hardening_failed_step);

  if (parsed_cmd.self_test) {
    ScrubStdString(&parsed_cmd.deep_link_utf8);
    return RunHeadlessSelfTest(dll_hardening_ok, hardening_failed_step,
                               hardening_failed_error);
  }

  if (!parsed_cmd.multi_instance) {
    std::vector<std::uint8_t> user_sid_buf;
    std::wstring user_sid_str;
    std::wstring pipe_name;
    if (QueryCurrentUserSidBytesAndString(&user_sid_buf, &user_sid_str) &&
        ResolveIpcPipeName(user_sid_str, &pipe_name)) {
      const PipeForwardResult fwd = TryForwardToPrimaryPipe(
          pipe_name, user_sid_buf.data(), parsed_cmd.deep_link_utf8);
      if (fwd == PipeForwardResult::kForwarded) {
        ScrubStdString(&parsed_cmd.deep_link_utf8);
        return EXIT_SUCCESS;
      }
      if (fwd != PipeForwardResult::kRejected) {
        HANDLE first_pipe =
            CreateProtectedOwnerOnlyFirstPipe(pipe_name, user_sid_str);
        if (first_pipe != INVALID_HANDLE_VALUE) {
          g_primary_pipe = first_pipe;
          g_primary_pipe_name = pipe_name;
          g_primary_user_sid = std::move(user_sid_buf);
        } else {
          // Handle narrow race where another primary instance created the pipe
          // between our connect attempt and CreateNamedPipeW.
          const PipeForwardResult retry_fwd = TryForwardToPrimaryPipe(
              pipe_name, user_sid_buf.data(), parsed_cmd.deep_link_utf8);
          if (retry_fwd == PipeForwardResult::kForwarded) {
            ScrubStdString(&parsed_cmd.deep_link_utf8);
            return EXIT_SUCCESS;
          }
        }
      }
    }
  }

  if (!parsed_cmd.deep_link_utf8.empty()) {
    PushPendingDeepLinkLocked(parsed_cmd.deep_link_utf8);
    ScrubStdString(&parsed_cmd.deep_link_utf8);
  }

  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  if (!dll_hardening_ok) {
    StopPrimaryIpcThread();
    std::fwprintf(
        stderr,
        L"s3nomi security error: %ls failed (%lu)\n",
        hardening_failed_step != nullptr ? hardening_failed_step : L"hardening",
        hardening_failed_error);
    return EXIT_FAILURE;
  }

  if (!LoadAndVerifyBundledRustDll(true, nullptr, nullptr)) {
    StopPrimaryIpcThread();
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

  // Pass pre-filtered arguments with all s3nomi:// URIs stripped so Dart VM
  // List<String> args never receive secret #fragment keys.
  project.set_dart_entrypoint_arguments(std::move(parsed_cmd.clean_args));

  FlutterWindow window(project);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(1280, 720);
  if (!window.Create(L"s3nomi", origin, size)) {
    StopPrimaryIpcThread();
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);
  StartPrimaryIpcThread();

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  StopPrimaryIpcThread();
  ::CoUninitialize();
  return EXIT_SUCCESS;
}
