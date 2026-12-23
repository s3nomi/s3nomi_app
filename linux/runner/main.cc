#include "my_application.h"
#include "xdg_scheme_registration.h"

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <gdk/gdk.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {
std::int32_t s3nomi_verify_detached_lib_fd(std::int32_t lib_fd,
                                           std::int32_t sig_fd);
}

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
  if (HasFlag(argc, argv, "--s3nomi-self-test")) {
    return LoadAndVerifyBundledRustLibrary(true);
  }

  if (LoadAndVerifyBundledRustLibrary(false) != 0) {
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

  g_autoptr(MyApplication) app = my_application_new();
  return g_application_run(G_APPLICATION(app), argc, argv);
}
