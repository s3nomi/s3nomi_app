#include "my_application.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <gdk/gdk.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {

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

bool ResolveExecutablePath(std::string* out_path) {
  std::string buf(4096, '\0');
  for (;;) {
    const ssize_t n = ::readlink("/proc/self/exe", &buf[0], buf.size());
    if (n < 0) {
      std::fprintf(stderr, "s3nomi self-test failed: readlink(/proc/self/exe): %s\n",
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
                   "s3nomi self-test failed: /proc/self/exe path exceeds 64 KiB\n");
      return false;
    }
    buf.resize(buf.size() * 2);
  }
}

// Verifies the bundled Rust FFI library loads and resolves a core FRB symbol
// without touching GTK, X11, or Wayland display connections.
int RunHeadlessSelfTest() {
  std::string exe_path;
  if (!ResolveExecutablePath(&exe_path)) {
    return 1;
  }
  const std::size_t slash = exe_path.find_last_of('/');
  if (slash == std::string::npos) {
    std::fprintf(stderr,
                 "s3nomi self-test failed: invalid executable path '%s'\n",
                 exe_path.c_str());
    return 1;
  }
  const std::string exe_dir = slash == 0 ? "/" : exe_path.substr(0, slash);
  const std::string lib_path =
      (exe_dir == "/" ? "" : exe_dir) + "/lib/librust_lib_s3nomi_app.so";

  struct stat st {};
  if (::stat(lib_path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
    std::fprintf(stderr,
                 "s3nomi self-test failed: missing bundled Rust FFI library at '%s'\n",
                 lib_path.c_str());
    return 1;
  }

  (void)::dlerror();
  void* handle = ::dlopen(lib_path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (handle == nullptr) {
    const char* err = ::dlerror();
    std::fprintf(stderr, "s3nomi self-test failed: dlopen('%s'): %s\n",
                 lib_path.c_str(), err != nullptr ? err : "unknown error");
    return 1;
  }

  (void)::dlerror();
  void* sym = ::dlsym(handle, "frb_get_rust_content_hash");
  const char* sym_err = ::dlerror();
  if (sym == nullptr || sym_err != nullptr) {
    std::fprintf(
        stderr,
        "s3nomi self-test failed: missing symbol frb_get_rust_content_hash in '%s': %s\n",
        lib_path.c_str(), sym_err != nullptr ? sym_err : "null symbol");
    (void)::dlclose(handle);
    return 1;
  }

  using FrbContentHashFn = std::int32_t (*)();
  static_assert(sizeof(FrbContentHashFn) == sizeof(sym),
                "Function pointer size mismatch");
  FrbContentHashFn content_hash_fn = nullptr;
  std::memcpy(&content_hash_fn, &sym, sizeof(content_hash_fn));
  const std::int32_t content_hash = content_hash_fn();

  if (::dlclose(handle) != 0) {
    const char* close_err = ::dlerror();
    std::fprintf(stderr, "s3nomi self-test failed: dlclose('%s'): %s\n",
                 lib_path.c_str(),
                 close_err != nullptr ? close_err : "unknown error");
    return 1;
  }

  std::fprintf(stdout, "s3nomi self-test ok: %s (frb_hash=%d)\n",
               lib_path.c_str(), static_cast<int>(content_hash));
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (HasFlag(argc, argv, "--s3nomi-self-test")) {
    return RunHeadlessSelfTest();
  }

  // Honor any explicit non-empty user GDK_BACKEND override without restricting
  // gdk_set_allowed_backends(). Otherwise, prefer X11 (via XWayland) when DISPLAY
  // is present (avoiding VirtIO/COSMIC Mesa Wayland EGL deadlocks) while allowing
  // fallback to native Wayland when XWayland is absent or DISPLAY is unset.
  const char* user_backend = std::getenv("GDK_BACKEND");
  if (user_backend == nullptr || user_backend[0] == '\0') {
    const char* display = std::getenv("DISPLAY");
    const bool has_display = display != nullptr && display[0] != '\0';
    const char* target_backend = has_display ? "x11,wayland" : "wayland";
    setenv("GDK_BACKEND", target_backend, 0);
    gdk_set_allowed_backends(target_backend);
  }

  g_autoptr(MyApplication) app = my_application_new();
  return g_application_run(G_APPLICATION(app), argc, argv);
}
