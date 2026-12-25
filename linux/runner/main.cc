#ifndef S3NOMI_DEEP_LINK_UNIT_TEST
#include "my_application.h"
#include "xdg_scheme_registration.h"
#include <dlfcn.h>
#include <gdk/gdk.h>
#endif

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#ifndef S3NOMI_DEEP_LINK_UNIT_TEST
extern "C" {
std::int32_t s3nomi_verify_detached_lib_fd(std::int32_t lib_fd,
                                           std::int32_t sig_fd);
}
#endif

namespace s3nomi_ipc {

constexpr std::size_t kMaxDeepLinkBytes = 4096;

enum class ForwardResult {
  kNoPrimary,
  kForwarded,
  kPeerRejected,
  kError,
};

void VolatileZero(void* ptr, std::size_t len) {
  if (ptr == nullptr || len == 0) {
    return;
  }
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
  ::explicit_bzero(ptr, len);
#endif
  volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
  for (std::size_t i = 0; i < len; ++i) {
    p[i] = 0;
  }
}

void ScrubString(std::string* s) {
  if (s == nullptr) {
    return;
  }
  if (!s->empty()) {
    VolatileZero(&(*s)[0], s->size());
  }
  s->clear();
}

bool IsS3nomiScheme(const char* s, std::size_t len) {
  static constexpr char kScheme[] = "s3nomi://";
  static constexpr std::size_t kSchemeLen = 9;
  if (s == nullptr || len < kSchemeLen) {
    return false;
  }
  for (std::size_t i = 0; i < kSchemeLen; ++i) {
    if (std::tolower(static_cast<unsigned char>(s[i])) !=
        static_cast<unsigned char>(kScheme[i])) {
      return false;
    }
  }
  return true;
}

bool IsValidDeepLinkUri(const std::string& uri) {
  if (uri.empty() || uri.size() > kMaxDeepLinkBytes) {
    return false;
  }
  if (!IsS3nomiScheme(uri.data(), uri.size())) {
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

namespace {

int CloseNoIntr(int fd) {
  int rc = 0;
  do {
    rc = ::close(fd);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

int OpenNoIntrLocal(const char* path, int flags) {
  for (;;) {
    const int fd = ::open(path, flags);
    if (fd >= 0 || errno != EINTR) {
      return fd;
    }
  }
}

int FstatNoIntrLocal(int fd, struct stat* st) {
  for (;;) {
    const int rc = ::fstat(fd, st);
    if (rc == 0 || errno != EINTR) {
      return rc;
    }
  }
}

std::string StripTrailingSlashes(const std::string& path) {
  std::string out = path;
  while (out.size() > 1 && out.back() == '/') {
    out.pop_back();
  }
  return out;
}

bool EnsureSecureIpcDir(const std::string& raw_dir, int* out_dir_fd,
                        std::string* out_clean_dir) {
  const std::string dir = StripTrailingSlashes(raw_dir);
  if (dir.empty() || dir[0] != '/') {
    return false;
  }
  if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
    return false;
  }
  struct stat lst {};
  if (::lstat(dir.c_str(), &lst) != 0 || !S_ISDIR(lst.st_mode)) {
    return false;
  }
  if (lst.st_uid != ::geteuid()) {
    return false;
  }
  const int dir_fd =
      OpenNoIntrLocal(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dir_fd < 0) {
    return false;
  }
  struct stat st {};
  if (FstatNoIntrLocal(dir_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
      st.st_uid != ::geteuid()) {
    CloseNoIntr(dir_fd);
    return false;
  }
  if ((st.st_mode & 0077) != 0) {
    if (::fchmod(dir_fd, 0700) != 0) {
      CloseNoIntr(dir_fd);
      return false;
    }
    if (FstatNoIntrLocal(dir_fd, &st) != 0 || (st.st_mode & 0777) != 0700) {
      CloseNoIntr(dir_fd);
      return false;
    }
  }
  if (out_dir_fd != nullptr) {
    *out_dir_fd = dir_fd;
  } else {
    CloseNoIntr(dir_fd);
  }
  if (out_clean_dir != nullptr) {
    *out_clean_dir = dir;
  }
  return true;
}

bool WriteAllNoSigPipe(int fd, const char* data, std::size_t len) {
  std::size_t written = 0;
  while (written < len) {
    const ssize_t n = ::send(fd, data + written, len - written, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int prc = ::poll(&pfd, 1, 200);
        if (prc <= 0) {
          return false;
        }
        continue;
      }
      return false;
    }
    written += static_cast<std::size_t>(n);
  }
  return true;
}

bool ReadAckByte(int fd, char* out_ack) {
  struct pollfd pfd {};
  pfd.fd = fd;
  pfd.events = POLLIN;
  for (;;) {
    const int prc = ::poll(&pfd, 1, 500);
    if (prc < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (prc == 0) {
      return false;
    }
    char ch = 0;
    const ssize_t n = ::recv(fd, &ch, 1, 0);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n == 1) {
      *out_ack = ch;
      return true;
    }
    return false;
  }
}

bool TryUnlinkStaleSocket(int dir_fd, const char* sock_name) {
  struct stat st {};
  if (::fstatat(dir_fd, sock_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
    return errno == ENOENT;
  }
  if (!S_ISSOCK(st.st_mode) || st.st_uid != ::geteuid()) {
    return false;
  }
  if (::unlinkat(dir_fd, sock_name, 0) != 0 && errno != ENOENT) {
    return false;
  }
  return true;
}

int g_primary_dir_fd = -1;
int g_primary_listen_fd = -1;
dev_t g_primary_sock_dev = 0;
ino_t g_primary_sock_ino = 0;
std::string g_startup_deep_link;

}  // namespace

void ExtractAndScrubDeepLinkArgs(int argc, char** argv, std::string* out_uri) {
  if (argv == nullptr) {
    return;
  }
  for (int i = 1; i < argc; ++i) {
    if (argv[i] == nullptr) {
      continue;
    }
    const std::size_t len = std::strlen(argv[i]);
    if (!IsS3nomiScheme(argv[i], len)) {
      continue;
    }
    if (out_uri != nullptr && out_uri->empty() && len <= kMaxDeepLinkBytes) {
      std::string candidate(argv[i], len);
      if (IsValidDeepLinkUri(candidate)) {
        *out_uri = candidate;
      }
      ScrubString(&candidate);
    }
    VolatileZero(argv[i], len);
  }
}

void ConsumeDeepLinkFromEnvPipe(std::string* out_uri) {
  const char* raw_env = std::getenv("S3NOMI_DEEP_LINK_FD");
  if (raw_env == nullptr) {
    return;
  }
  std::string fd_text(raw_env);
  (void)::unsetenv("S3NOMI_DEEP_LINK_FD");
  if (fd_text.empty() || fd_text.size() > 10) {
    ScrubString(&fd_text);
    return;
  }
  long long parsed = 0;
  for (std::size_t i = 0; i < fd_text.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(fd_text[i]);
    if (ch < '0' || ch > '9') {
      ScrubString(&fd_text);
      return;
    }
    parsed = parsed * 10 + (ch - '0');
    if (parsed > 1048576) {
      ScrubString(&fd_text);
      return;
    }
  }
  ScrubString(&fd_text);
  const int fd = static_cast<int>(parsed);
  if (fd < 3) {
    return;
  }
  struct stat st {};
  if (FstatNoIntrLocal(fd, &st) != 0 ||
      (!S_ISFIFO(st.st_mode) && !S_ISREG(st.st_mode))) {
    CloseNoIntr(fd);
    return;
  }
  char buf[kMaxDeepLinkBytes + 1];
  std::size_t total = 0;
  while (total < sizeof(buf)) {
    const ssize_t n = ::read(fd, buf + total, sizeof(buf) - total);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (n == 0) {
      break;
    }
    total += static_cast<std::size_t>(n);
  }
  CloseNoIntr(fd);
  if (total > 0 && total <= kMaxDeepLinkBytes) {
    std::string candidate(buf, total);
    if (IsValidDeepLinkUri(candidate) && out_uri != nullptr &&
        out_uri->empty()) {
      *out_uri = candidate;
    }
    ScrubString(&candidate);
  }
  VolatileZero(buf, sizeof(buf));
}

bool ResolveAndVerifyIpcSocketPath(std::string* out_dir,
                                   std::string* out_sock_path,
                                   int* out_dir_fd) {
  std::string candidate_dir;
  const char* override_dir = std::getenv("S3NOMI_IPC_DIR");
  if (override_dir != nullptr && override_dir[0] != '\0') {
    candidate_dir = override_dir;
  } else {
    const char* xdg_runtime = std::getenv("XDG_RUNTIME_DIR");
    if (xdg_runtime != nullptr && xdg_runtime[0] == '/') {
      candidate_dir = StripTrailingSlashes(xdg_runtime) + "/s3nomi";
    } else {
      char fallback[128];
      std::snprintf(fallback, sizeof(fallback), "/tmp/s3nomi-uid-%lu",
                    static_cast<unsigned long>(::geteuid()));
      candidate_dir = fallback;
    }
  }

  int dir_fd = -1;
  std::string clean_dir;
  if (!EnsureSecureIpcDir(candidate_dir, &dir_fd, &clean_dir)) {
    return false;
  }
  const std::string sock_path = clean_dir + "/ipc.sock";
  struct sockaddr_un probe {};
  if (sock_path.size() >= sizeof(probe.sun_path)) {
    CloseNoIntr(dir_fd);
    return false;
  }
  if (out_dir != nullptr) {
    *out_dir = clean_dir;
  }
  if (out_sock_path != nullptr) {
    *out_sock_path = sock_path;
  }
  if (out_dir_fd != nullptr) {
    *out_dir_fd = dir_fd;
  } else {
    CloseNoIntr(dir_fd);
  }
  return true;
}

bool VerifyPeerUid(int fd) {
  struct ucred cred {};
  socklen_t cred_len = sizeof(cred);
  if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0) {
    return false;
  }
  return cred_len == sizeof(cred) && cred.uid == ::geteuid();
}

ForwardResult TryForwardToPrimary(const std::string& sock_path,
                                  const std::string& uri) {
  struct sockaddr_un addr {};
  if (sock_path.empty() || sock_path.size() >= sizeof(addr.sun_path)) {
    return ForwardResult::kError;
  }
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);

  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return ForwardResult::kError;
  }
  int rc = 0;
  do {
    rc = ::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
  } while (rc < 0 && errno == EINTR);
  if (rc != 0) {
    const int err = errno;
    CloseNoIntr(fd);
    if (err == ENOENT || err == ECONNREFUSED) {
      return ForwardResult::kNoPrimary;
    }
    return ForwardResult::kError;
  }

  // Verify the peer UID BEFORE transmitting any deep link bytes.
  if (!VerifyPeerUid(fd)) {
    CloseNoIntr(fd);
    return ForwardResult::kPeerRejected;
  }

  if (!uri.empty()) {
    if (!IsValidDeepLinkUri(uri)) {
      CloseNoIntr(fd);
      return ForwardResult::kError;
    }
    if (!WriteAllNoSigPipe(fd, uri.data(), uri.size())) {
      CloseNoIntr(fd);
      return ForwardResult::kError;
    }
  } else {
    static constexpr char kFocusPing[] = "FOCUS";
    if (!WriteAllNoSigPipe(fd, kFocusPing, sizeof(kFocusPing) - 1)) {
      CloseNoIntr(fd);
      return ForwardResult::kError;
    }
  }
  (void)::shutdown(fd, SHUT_WR);

  char ack = 0;
  const bool got_ack = ReadAckByte(fd, &ack);
  CloseNoIntr(fd);
  if (got_ack && ack == 'K') {
    return ForwardResult::kForwarded;
  }
  return ForwardResult::kError;
}

bool BindIpcListener(int dir_fd, const std::string& sock_path,
                     int* out_listen_fd, dev_t* out_dev, ino_t* out_ino) {
  struct sockaddr_un addr {};
  if (dir_fd < 0 || sock_path.empty() ||
      sock_path.size() >= sizeof(addr.sun_path)) {
    return false;
  }
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);

  for (int attempt = 0; attempt < 2; ++attempt) {
    const int fd =
        ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      return false;
    }
    const mode_t old_umask = ::umask(0177);
    const int bind_rc =
        ::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    const int bind_err = errno;
    ::umask(old_umask);
    if (bind_rc != 0) {
      CloseNoIntr(fd);
      if (bind_err == EADDRINUSE && attempt == 0) {
        if (!TryUnlinkStaleSocket(dir_fd, "ipc.sock")) {
          return false;
        }
        continue;
      }
      return false;
    }

    struct stat sock_st {};
    if (::fstatat(dir_fd, "ipc.sock", &sock_st, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISSOCK(sock_st.st_mode) || sock_st.st_uid != ::geteuid()) {
      CloseNoIntr(fd);
      return false;
    }
    if ((sock_st.st_mode & 0077) != 0) {
      (void)::chmod(sock_path.c_str(), 0600);
    }
    if (::listen(fd, 16) != 0) {
      (void)::unlinkat(dir_fd, "ipc.sock", 0);
      CloseNoIntr(fd);
      return false;
    }
    if (out_listen_fd != nullptr) {
      *out_listen_fd = fd;
    } else {
      CloseNoIntr(fd);
    }
    if (out_dev != nullptr) {
      *out_dev = sock_st.st_dev;
    }
    if (out_ino != nullptr) {
      *out_ino = sock_st.st_ino;
    }
    return true;
  }
  return false;
}

bool ReadBoundedClientPayload(int client_fd, std::string* out_payload) {
  if (out_payload == nullptr) {
    return false;
  }
  ScrubString(out_payload);

  char buf[kMaxDeepLinkBytes + 1];
  std::size_t total = 0;
  int idle_waits = 0;
  while (total < sizeof(buf)) {
    const ssize_t n = ::recv(client_fd, buf + total, sizeof(buf) - total, 0);
    if (n > 0) {
      total += static_cast<std::size_t>(n);
      idle_waits = 0;
      continue;
    }
    if (n == 0) {
      break;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      if (total > 0 && idle_waits >= 1) {
        break;
      }
      struct pollfd pfd {};
      pfd.fd = client_fd;
      pfd.events = POLLIN;
      const int prc = ::poll(&pfd, 1, total > 0 ? 50 : 200);
      if (prc > 0) {
        ++idle_waits;
        continue;
      }
      if (prc == 0) {
        break;
      }
      if (errno == EINTR) {
        continue;
      }
      VolatileZero(buf, sizeof(buf));
      return false;
    }
    VolatileZero(buf, sizeof(buf));
    return false;
  }

  if (total == 0 || total > kMaxDeepLinkBytes) {
    VolatileZero(buf, sizeof(buf));
    return false;
  }
  out_payload->assign(buf, total);
  VolatileZero(buf, sizeof(buf));
  return true;
}

bool WriteAllAck(int client_fd, char ack) {
  return WriteAllNoSigPipe(client_fd, &ack, 1);
}

void CleanupOwnedSocket(int dir_fd, dev_t expected_dev, ino_t expected_ino) {
  if (dir_fd < 0) {
    return;
  }
  struct stat st {};
  if (::fstatat(dir_fd, "ipc.sock", &st, AT_SYMLINK_NOFOLLOW) == 0 &&
      S_ISSOCK(st.st_mode) && st.st_uid == ::geteuid() &&
      st.st_dev == expected_dev && st.st_ino == expected_ino) {
    (void)::unlinkat(dir_fd, "ipc.sock", 0);
  }
}

bool HasPrimaryIpcListener() { return g_primary_listen_fd >= 0; }

int GetPrimaryIpcListenerFd() { return g_primary_listen_fd; }

bool TakePendingStartupDeepLink(std::string* out_uri) {
  if (out_uri == nullptr || g_startup_deep_link.empty()) {
    return false;
  }
  *out_uri = g_startup_deep_link;
  ScrubString(&g_startup_deep_link);
  return true;
}

void ShutdownPrimaryIpcListener() {
  ScrubString(&g_startup_deep_link);
  if (g_primary_listen_fd >= 0) {
    CloseNoIntr(g_primary_listen_fd);
    g_primary_listen_fd = -1;
  }
  if (g_primary_dir_fd >= 0) {
    CleanupOwnedSocket(g_primary_dir_fd, g_primary_sock_dev,
                       g_primary_sock_ino);
    CloseNoIntr(g_primary_dir_fd);
    g_primary_dir_fd = -1;
  }
  g_primary_sock_dev = 0;
  g_primary_sock_ino = 0;
}

}  // namespace s3nomi_ipc

#ifndef S3NOMI_DEEP_LINK_UNIT_TEST

namespace {

class ScopedFd {
 public:
  explicit ScopedFd(int fd = -1) : fd_(fd) {}
  ~ScopedFd() { reset(); }
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;

  int get() const { return fd_; }
  bool valid() const { return fd_ >= 0; }
  void reset(int new_fd = -1) {
    if (fd_ >= 0) {
      int rc = 0;
      do {
        rc = ::close(fd_);
      } while (rc < 0 && errno == EINTR);
    }
    fd_ = new_fd;
  }

 private:
  int fd_;
};

int OpenNoIntr(const char* path, int flags) {
  for (;;) {
    const int fd = ::open(path, flags);
    if (fd >= 0 || errno != EINTR) {
      return fd;
    }
  }
}

int OpenAtNoIntr(int dirfd, const char* name, int flags) {
  for (;;) {
    const int fd = ::openat(dirfd, name, flags);
    if (fd >= 0 || errno != EINTR) {
      return fd;
    }
  }
}

int FstatNoIntr(int fd, struct stat* st) {
  for (;;) {
    const int rc = ::fstat(fd, st);
    if (rc == 0 || errno != EINTR) {
      return rc;
    }
  }
}

bool ClearNonBlockFlag(int fd) {
  int flags = 0;
  for (;;) {
    flags = ::fcntl(fd, F_GETFL);
    if (flags >= 0 || errno != EINTR) {
      break;
    }
  }
  if (flags < 0) {
    return false;
  }
  if ((flags & O_NONBLOCK) == 0) {
    return true;
  }
  for (;;) {
    const int rc = ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    if (rc == 0) {
      return true;
    }
    if (errno != EINTR) {
      return false;
    }
  }
}

bool HasFlag(int argc, char** argv, const char* flag) {
  if (argv == nullptr || flag == nullptr) {
    return false;
  }
  for (int i = 1; i < argc; ++i) {
    if (argv[i] != nullptr && std::strcmp(argv[i], flag) == 0) {
      return true;
    }
  }
  return false;
}

bool IsEnvTruthy(const char* name) {
  const char* raw = std::getenv(name);
  if (raw == nullptr || raw[0] == '\0') {
    return false;
  }
  std::string normalized;
  for (const char* p = raw; *p != '\0'; ++p) {
    const unsigned char ch = static_cast<unsigned char>(*p);
    if (std::isspace(ch) != 0) {
      continue;
    }
    normalized.push_back(static_cast<char>(std::tolower(ch)));
  }
  return normalized == "1" || normalized == "true" || normalized == "yes";
}

bool IsSessionDefaultWaylandX11Backend(const char* raw) {
  if (raw == nullptr || raw[0] == '\0') {
    return true;
  }
  std::string normalized;
  for (const char* p = raw; *p != '\0'; ++p) {
    const unsigned char ch = static_cast<unsigned char>(*p);
    if (std::isspace(ch) != 0) {
      continue;
    }
    normalized.push_back(static_cast<char>(std::tolower(ch)));
  }
  return normalized.empty() || normalized == "wayland,x11";
}

bool ResolveExecutablePath(std::string* out_path) {
  std::string buf(4096, '\0');
  for (;;) {
    const ssize_t n = ::readlink("/proc/self/exe", &buf[0], buf.size());
    if (n < 0) {
      std::fprintf(stderr, "s3nomi loader failed: readlink(/proc/self/exe): %s\n",
                   std::strerror(errno));
      return false;
    }
    if (static_cast<std::size_t>(n) < buf.size()) {
      buf.resize(static_cast<std::size_t>(n));
      *out_path = buf;
      return true;
    }
    if (buf.size() >= 65536) {
      std::fprintf(stderr,
                   "s3nomi loader failed: /proc/self/exe path exceeds 64 KiB\n");
      return false;
    }
    buf.resize(buf.size() * 2);
  }
}

// Opens `<exe_dir>/lib` and `librust_lib_s3nomi_app.so` via O_NOFOLLOW fds,
// verifies mode/type and optional/mandatory 2-of-2 detached signature before
// `dlopen("/proc/self/fd/<N>", RTLD_NOW | RTLD_GLOBAL | RTLD_NODELETE)`, and
// confirms `DT_SONAME` registration via `RTLD_NOLOAD` (`39.2`).
int LoadAndVerifyBundledRustLibrary(bool self_test_mode) {
  std::string exe_path;
  if (!ResolveExecutablePath(&exe_path)) {
    return 1;
  }
  const std::size_t slash = exe_path.find_last_of('/');
  if (slash == std::string::npos) {
    std::fprintf(stderr,
                 "s3nomi loader failed: invalid executable path '%s'\n",
                 exe_path.c_str());
    return 1;
  }
  const std::string exe_dir = slash == 0 ? "/" : exe_path.substr(0, slash);
  const std::string lib_dir = (exe_dir == "/" ? "" : exe_dir) + "/lib";

  ScopedFd lib_dirfd(OpenNoIntr(
      lib_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!lib_dirfd.valid()) {
    std::fprintf(stderr,
                 "s3nomi loader failed: open('%s') rejected: %s\n",
                 lib_dir.c_str(), std::strerror(errno));
    return 1;
  }

  struct stat dir_st {};
  if (FstatNoIntr(lib_dirfd.get(), &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
    std::fprintf(stderr,
                 "s3nomi loader failed: fstat('%s') did not yield a directory\n",
                 lib_dir.c_str());
    return 1;
  }
  if ((dir_st.st_mode & 0022) != 0) {
    std::fprintf(
        stderr,
        "s3nomi loader failed: library directory '%s' has unsafe writable mode %04o "
        "(hint: on umask 0002 systems after `cp -r`, run `chmod -R go-w '%s'` or copy with `cp -a`)\n",
        lib_dir.c_str(), static_cast<unsigned int>(dir_st.st_mode & 0777),
        lib_dir.c_str());
    return 1;
  }

  // Pass O_NONBLOCK so a hostile FIFO/device swap never hangs `openat` before `fstat` `!S_ISREG`.
  ScopedFd so_fd(OpenAtNoIntr(lib_dirfd.get(), "librust_lib_s3nomi_app.so",
                              O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
  if (!so_fd.valid()) {
    std::fprintf(stderr,
                 "s3nomi loader failed: openat('%s/librust_lib_s3nomi_app.so') rejected: %s\n",
                 lib_dir.c_str(), std::strerror(errno));
    return 1;
  }

  struct stat so_st {};
  if (FstatNoIntr(so_fd.get(), &so_st) != 0 || !S_ISREG(so_st.st_mode)) {
    std::fprintf(stderr,
                 "s3nomi loader failed: '%s/librust_lib_s3nomi_app.so' is not a regular file\n",
                 lib_dir.c_str());
    return 1;
  }
  if (!ClearNonBlockFlag(so_fd.get())) {
    std::fprintf(stderr,
                 "s3nomi loader failed: fcntl('%s/librust_lib_s3nomi_app.so') failed: %s\n",
                 lib_dir.c_str(), std::strerror(errno));
    return 1;
  }
  if ((so_st.st_mode & 0022) != 0) {
    std::fprintf(
        stderr,
        "s3nomi loader failed: '%s/librust_lib_s3nomi_app.so' has unsafe writable mode %04o "
        "(hint: on umask 0002 systems after `cp -r`, run `chmod -R go-w '%s'` or copy with `cp -a`)\n",
        lib_dir.c_str(), static_cast<unsigned int>(so_st.st_mode & 0777),
        lib_dir.c_str());
    return 1;
  }
  if (so_st.st_size <= 0) {
    std::fprintf(stderr,
                 "s3nomi loader failed: '%s/librust_lib_s3nomi_app.so' is empty\n",
                 lib_dir.c_str());
    return 1;
  }

#ifndef S3NOMI_OFFICIAL_SIGNED_RELEASE
#define S3NOMI_OFFICIAL_SIGNED_RELEASE 0
#endif

  constexpr bool kOfficialSignedRelease = (S3NOMI_OFFICIAL_SIGNED_RELEASE != 0);
  const bool env_require_signed_libs = IsEnvTruthy("S3NOMI_REQUIRE_SIGNED_LIBS");
  const bool require_signed_libs =
      kOfficialSignedRelease || env_require_signed_libs;
  errno = 0;
  ScopedFd sig_fd(OpenAtNoIntr(lib_dirfd.get(), "librust_lib_s3nomi_app.so.sig",
                               O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
  if (!sig_fd.valid()) {
    const int sig_err = errno;
    if (sig_err != ENOENT) {
      std::fprintf(
          stderr,
          "s3nomi loader failed: openat('%s/librust_lib_s3nomi_app.so.sig') rejected: %s\n",
          lib_dir.c_str(), std::strerror(sig_err));
      return 1;
    }
    if (require_signed_libs) {
      std::fprintf(
          stderr,
          "s3nomi loader failed: mandatory detached PQ signature enforcement "
          "is active (official_release=%d, S3NOMI_REQUIRE_SIGNED_LIBS=%d) but "
          "'%s/librust_lib_s3nomi_app.so.sig' is missing\n",
          kOfficialSignedRelease ? 1 : 0, env_require_signed_libs ? 1 : 0,
          lib_dir.c_str());
      return 1;
    }
  } else {
    struct stat sig_st {};
    if (FstatNoIntr(sig_fd.get(), &sig_st) != 0 || !S_ISREG(sig_st.st_mode)) {
      std::fprintf(
          stderr,
          "s3nomi loader failed: '%s/librust_lib_s3nomi_app.so.sig' is not a regular file\n",
          lib_dir.c_str());
      return 1;
    }
    if (!ClearNonBlockFlag(sig_fd.get())) {
      std::fprintf(
          stderr,
          "s3nomi loader failed: fcntl('%s/librust_lib_s3nomi_app.so.sig') failed: %s\n",
          lib_dir.c_str(), std::strerror(errno));
      return 1;
    }
    if ((sig_st.st_mode & 0022) != 0) {
      std::fprintf(
          stderr,
          "s3nomi loader failed: '%s/librust_lib_s3nomi_app.so.sig' has unsafe writable mode %04o "
          "(hint: on umask 0002 systems after `cp -r`, run `chmod -R go-w '%s'` or copy with `cp -a`)\n",
          lib_dir.c_str(), static_cast<unsigned int>(sig_st.st_mode & 0777),
          lib_dir.c_str());
      return 1;
    }
    if (sig_st.st_size <= 0) {
      std::fprintf(stderr,
                   "s3nomi loader failed: '%s/librust_lib_s3nomi_app.so.sig' is empty\n",
                   lib_dir.c_str());
      return 1;
    }
    const std::int32_t verify_rc = s3nomi_verify_detached_lib_fd(
        static_cast<std::int32_t>(so_fd.get()),
        static_cast<std::int32_t>(sig_fd.get()));
    if (verify_rc != 0) {
      std::fprintf(
          stderr,
          "s3nomi loader failed: 2-of-2 detached signature verification failed for '%s/librust_lib_s3nomi_app.so' (code=%d)\n",
          lib_dir.c_str(), static_cast<int>(verify_rc));
      return 1;
    }
    sig_fd.reset();
  }

  char proc_fd_path[64];
  const int path_n = std::snprintf(proc_fd_path, sizeof(proc_fd_path),
                                   "/proc/self/fd/%d", so_fd.get());
  if (path_n <= 0 ||
      static_cast<std::size_t>(path_n) >= sizeof(proc_fd_path)) {
    std::fprintf(stderr, "s3nomi loader failed: invalid /proc/self/fd path\n");
    return 1;
  }

  (void)::dlerror();
  void* handle =
      ::dlopen(proc_fd_path, RTLD_NOW | RTLD_GLOBAL | RTLD_NODELETE);
  if (handle == nullptr) {
    const char* err = ::dlerror();
    std::fprintf(stderr, "s3nomi loader failed: dlopen('%s'): %s\n",
                 proc_fd_path, err != nullptr ? err : "unknown error");
    return 1;
  }

  // Close the directory and shared-object FDs immediately once mapped into memory.
  so_fd.reset();
  lib_dirfd.reset();

  (void)::dlerror();
  void* sym = ::dlsym(handle, "frb_get_rust_content_hash");
  const char* sym_err = ::dlerror();
  if (sym == nullptr || sym_err != nullptr) {
    std::fprintf(
        stderr,
        "s3nomi loader failed: missing symbol frb_get_rust_content_hash in '%s/librust_lib_s3nomi_app.so': %s\n",
        lib_dir.c_str(), sym_err != nullptr ? sym_err : "null symbol");
    (void)::dlclose(handle);
    return 1;
  }

  using FrbContentHashFn = std::int32_t (*)();
  static_assert(sizeof(FrbContentHashFn) == sizeof(sym),
                "Function pointer size mismatch");
  FrbContentHashFn content_hash_fn = nullptr;
  std::memcpy(&content_hash_fn, &sym, sizeof(content_hash_fn));
  const std::int32_t content_hash = content_hash_fn();

  // Prove DT_SONAME registered `librust_lib_s3nomi_app.so` in ld-linux.so's in-memory
  // link map so Dart `DynamicLibrary.open('librust_lib_s3nomi_app.so')` and worker
  // isolates resolve in O(1) without touching disk again.
  (void)::dlerror();
  void* soname_handle =
      ::dlopen("librust_lib_s3nomi_app.so", RTLD_NOW | RTLD_NOLOAD);
  if (soname_handle == nullptr) {
    const char* noload_err = ::dlerror();
    std::fprintf(
        stderr,
        "s3nomi loader failed: DT_SONAME RTLD_NOLOAD check failed for librust_lib_s3nomi_app.so: %s\n",
        noload_err != nullptr ? noload_err : "not in link map");
    (void)::dlclose(handle);
    return 1;
  }
  (void)::dlclose(soname_handle);

  if (self_test_mode) {
    if (::dlclose(handle) != 0) {
      const char* close_err = ::dlerror();
      std::fprintf(stderr,
                   "s3nomi self-test failed: dlclose('%s/librust_lib_s3nomi_app.so'): %s\n",
                   lib_dir.c_str(),
                   close_err != nullptr ? close_err : "unknown error");
      return 1;
    }
    std::fprintf(
        stdout,
        "s3nomi self-test ok: %s/librust_lib_s3nomi_app.so (frb_hash=%d, soname_noload=ok)\n",
        lib_dir.c_str(), static_cast<int>(content_hash));
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  std::string deep_link_uri;
  s3nomi_ipc::ExtractAndScrubDeepLinkArgs(argc, argv, &deep_link_uri);
  s3nomi_ipc::ConsumeDeepLinkFromEnvPipe(&deep_link_uri);

  if (HasFlag(argc, argv, "--s3nomi-self-test")) {
    s3nomi_ipc::ScrubString(&deep_link_uri);
    return LoadAndVerifyBundledRustLibrary(true);
  }

  const bool multi_instance = HasFlag(argc, argv, "--multi-instance");
  if (!multi_instance) {
    std::string ipc_dir;
    std::string ipc_sock_path;
    int ipc_dir_fd = -1;
    if (s3nomi_ipc::ResolveAndVerifyIpcSocketPath(&ipc_dir, &ipc_sock_path,
                                                   &ipc_dir_fd)) {
      const s3nomi_ipc::ForwardResult fwd =
          s3nomi_ipc::TryForwardToPrimary(ipc_sock_path, deep_link_uri);
      if (fwd == s3nomi_ipc::ForwardResult::kForwarded) {
        s3nomi_ipc::ScrubString(&deep_link_uri);
        if (ipc_dir_fd >= 0) {
          ::close(ipc_dir_fd);
        }
        return 0;
      }
      int listen_fd = -1;
      dev_t sock_dev = 0;
      ino_t sock_ino = 0;
      if (fwd != s3nomi_ipc::ForwardResult::kPeerRejected &&
          s3nomi_ipc::BindIpcListener(ipc_dir_fd, ipc_sock_path, &listen_fd,
                                      &sock_dev, &sock_ino)) {
        s3nomi_ipc::g_primary_dir_fd = ipc_dir_fd;
        s3nomi_ipc::g_primary_listen_fd = listen_fd;
        s3nomi_ipc::g_primary_sock_dev = sock_dev;
        s3nomi_ipc::g_primary_sock_ino = sock_ino;
        ipc_dir_fd = -1;
      } else {
        // Handle narrow race where another instance bound ipc.sock right
        // between our connect() and bind(), without retrying a rejected peer.
        if (fwd != s3nomi_ipc::ForwardResult::kPeerRejected) {
          const s3nomi_ipc::ForwardResult retry_fwd =
              s3nomi_ipc::TryForwardToPrimary(ipc_sock_path, deep_link_uri);
          if (retry_fwd == s3nomi_ipc::ForwardResult::kForwarded) {
            s3nomi_ipc::ScrubString(&deep_link_uri);
            if (ipc_dir_fd >= 0) {
              ::close(ipc_dir_fd);
            }
            return 0;
          }
        }
        if (ipc_dir_fd >= 0) {
          ::close(ipc_dir_fd);
        }
      }
    }
  }

  if (!deep_link_uri.empty()) {
    s3nomi_ipc::g_startup_deep_link = deep_link_uri;
    s3nomi_ipc::ScrubString(&deep_link_uri);
  }

  if (LoadAndVerifyBundledRustLibrary(false) != 0) {
    s3nomi_ipc::ShutdownPrimaryIpcListener();
    return 1;
  }

  (void)s3nomi_xdg::RegisterLinuxUriSchemeHandler();

  // Honor explicit single-backend user GDK_BACKEND overrides (e.g. `GDK_BACKEND=wayland`,
  // `GDK_BACKEND=x11`, or `S3NOMI_FORCE_GDK_BACKEND=1`) without restricting
  // gdk_set_allowed_backends(). When GDK_BACKEND is unset/empty OR set to a desktop
  // session's dual-backend default `wayland,x11` (exported globally by Pop!_OS
  // `cosmic-session`), prefer `"x11,wayland"` whenever `DISPLAY` is present to avoid
  // Mesa/Impeller Wayland EGL main-thread futex deadlocks while still falling back
  // cleanly to `"wayland"` on pure-Wayland sessions without XWayland.
  const char* user_backend = std::getenv("GDK_BACKEND");
  if (!IsEnvTruthy("S3NOMI_FORCE_GDK_BACKEND") &&
      IsSessionDefaultWaylandX11Backend(user_backend)) {
    const char* display = std::getenv("DISPLAY");
    const bool has_display = display != nullptr && display[0] != '\0';
    const char* target_backend = has_display ? "x11,wayland" : "wayland";
    if (user_backend != nullptr) {
      unsetenv("GDK_BACKEND");
    }
    setenv("GDK_BACKEND", target_backend, 0);
    gdk_set_allowed_backends(target_backend);
  }

  std::vector<char*> clean_argv;
  if (argc > 0 && argv != nullptr) {
    clean_argv.push_back(argv[0]);
    for (int i = 1; i < argc; ++i) {
      if (argv[i] == nullptr || argv[i][0] == '\0') {
        continue;
      }
      if (s3nomi_ipc::IsS3nomiScheme(argv[i], std::strlen(argv[i]))) {
        continue;
      }
      clean_argv.push_back(argv[i]);
    }
  }
  clean_argv.push_back(nullptr);

  g_autoptr(MyApplication) app = my_application_new();
  const int rc = g_application_run(
      G_APPLICATION(app), static_cast<int>(clean_argv.size()) - 1,
      clean_argv.data());
  s3nomi_ipc::ShutdownPrimaryIpcListener();
  return rc;
}
#endif  // S3NOMI_DEEP_LINK_UNIT_TEST
