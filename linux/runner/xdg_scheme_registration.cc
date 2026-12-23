#include "xdg_scheme_registration.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace s3nomi_xdg {
namespace {

constexpr size_t kMaxDesktopFileBytes = 64 * 1024;
constexpr size_t kMaxMimeAppsBytes = 1024 * 1024;
constexpr size_t kMaxIconBytes = 4 * 1024 * 1024;
constexpr int kSubprocessTimeoutMs = 2000;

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

bool IsEnvTruthy(const char* name) {
  const char* raw = std::getenv(name);
  if (raw == nullptr || raw[0] == '\0') {
    return false;
  }
  std::string val(raw);
  std::transform(val.begin(), val.end(), val.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return val == "1" || val == "true" || val == "yes" || val == "on";
}

bool HasControlChars(const std::string& value) {
  for (unsigned char c : value) {
    if (c < 0x20 || c == 0x7f) {
      return true;
    }
  }
  return false;
}

bool IsAbsoluteSafePath(const std::string& path) {
  return !path.empty() && path[0] == '/' && !HasControlChars(path);
}

std::string TrimWhitespace(const std::string& input) {
  size_t start = 0;
  while (start < input.size() &&
         std::isspace(static_cast<unsigned char>(input[start]))) {
    ++start;
  }
  size_t end = input.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(input[end - 1]))) {
    --end;
  }
  return input.substr(start, end - start);
}

std::vector<std::string> SplitLines(const std::string& content) {
  std::vector<std::string> lines;
  size_t pos = 0;
  while (pos < content.size()) {
    const size_t nl = content.find('\n', pos);
    if (nl == std::string::npos) {
      lines.push_back(content.substr(pos));
      break;
    }
    lines.push_back(content.substr(pos, nl - pos));
    pos = nl + 1;
  }
  return lines;
}

std::string StripTrailingCr(std::string line) {
  if (!line.empty() && line.back() == '\r') {
    line.pop_back();
  }
  return line;
}

int OpenAtNoIntr(int dirfd, const char* name, int flags, mode_t mode = 0) {
  for (;;) {
    const int fd =
        (flags & O_CREAT) ? ::openat(dirfd, name, flags, mode)
                          : ::openat(dirfd, name, flags);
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

bool WriteAllFd(int fd, const std::string& data) {
  size_t offset = 0;
  while (offset < data.size()) {
    const ssize_t n =
        ::write(fd, data.data() + offset, data.size() - offset);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    offset += static_cast<size_t>(n);
  }
  return true;
}

bool FsyncNoIntr(int fd) {
  for (;;) {
    if (::fsync(fd) == 0) {
      return true;
    }
    if (errno != EINTR) {
      return false;
    }
  }
}

bool ReadFileAtBounded(int dirfd,
                       const char* name,
                       size_t max_bytes,
                       std::string* out_content,
                       bool* out_not_found = nullptr) {
  if (out_not_found != nullptr) {
    *out_not_found = false;
  }
  const int raw_fd = OpenAtNoIntr(dirfd, name,
                                  O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (raw_fd < 0) {
    if (errno == ENOENT && out_not_found != nullptr) {
      *out_not_found = true;
    }
    return false;
  }
  ScopedFd fd(raw_fd);
  struct stat st{};
  if (FstatNoIntr(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
    return false;
  }
  if (st.st_size < 0 || static_cast<size_t>(st.st_size) > max_bytes) {
    return false;
  }
  std::string buf;
  buf.reserve(static_cast<size_t>(st.st_size));
  char chunk[8192];
  for (;;) {
    const ssize_t n = ::read(fd.get(), chunk, sizeof(chunk));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (n == 0) {
      break;
    }
    if (buf.size() + static_cast<size_t>(n) > max_bytes) {
      return false;
    }
    buf.append(chunk, static_cast<size_t>(n));
  }
  *out_content = std::move(buf);
  return true;
}

bool ReadAbsoluteFileBounded(const std::string& path,
                             size_t max_bytes,
                             std::string* out_content) {
  if (!IsAbsoluteSafePath(path)) {
    return false;
  }
  int raw_fd = -1;
  for (;;) {
    raw_fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (raw_fd >= 0 || errno != EINTR) {
      break;
    }
  }
  if (raw_fd < 0) {
    return false;
  }
  ScopedFd fd(raw_fd);
  struct stat st{};
  if (FstatNoIntr(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
    return false;
  }
  if (st.st_size < 0 || static_cast<size_t>(st.st_size) > max_bytes) {
    return false;
  }
  std::string buf;
  buf.reserve(static_cast<size_t>(st.st_size));
  char chunk[8192];
  for (;;) {
    const ssize_t n = ::read(fd.get(), chunk, sizeof(chunk));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (n == 0) {
      break;
    }
    if (buf.size() + static_cast<size_t>(n) > max_bytes) {
      return false;
    }
    buf.append(chunk, static_cast<size_t>(n));
  }
  *out_content = std::move(buf);
  return true;
}

int OpenSubdirNoFollow(const std::string& base_dir,
                       const std::vector<std::string>& components,
                       bool create_missing) {
  if (!IsAbsoluteSafePath(base_dir)) {
    return -1;
  }
  if (create_missing) {
    struct stat base_st{};
    if (::lstat(base_dir.c_str(), &base_st) != 0 && errno == ENOENT) {
      const size_t slash = base_dir.rfind('/');
      if (slash != std::string::npos && slash > 0) {
        const std::string parent = base_dir.substr(0, slash);
        struct stat parent_st{};
        if (::lstat(parent.c_str(), &parent_st) != 0 && errno == ENOENT) {
          if (::mkdir(parent.c_str(), 0700) != 0 && errno != EEXIST) {
            return -1;
          }
        }
      }
      if (::mkdir(base_dir.c_str(), 0700) != 0 && errno != EEXIST) {
        return -1;
      }
    }
  }

  int cur = -1;
  for (;;) {
    cur = ::open(base_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cur >= 0 || errno != EINTR) {
      break;
    }
  }
  if (cur < 0) {
    return -1;
  }

  for (const std::string& comp : components) {
    if (comp.empty() || comp == "." || comp == ".." ||
        comp.find('/') != std::string::npos || HasControlChars(comp)) {
      ::close(cur);
      return -1;
    }
    if (create_missing) {
      if (::mkdirat(cur, comp.c_str(), 0755) != 0 && errno != EEXIST) {
        ::close(cur);
        return -1;
      }
    }
    const int next_fd =
        OpenAtNoIntr(cur, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    ::close(cur);
    if (next_fd < 0) {
      return -1;
    }
    cur = next_fd;
  }
  return cur;
}

bool AtomicWriteRegularFileAt(int dirfd,
                              const char* target_name,
                              const std::string& content,
                              mode_t mode) {
  struct stat existing_st{};
  if (::fstatat(dirfd, target_name, &existing_st, AT_SYMLINK_NOFOLLOW) == 0) {
    if (!S_ISREG(existing_st.st_mode)) {
      return false;
    }
  } else if (errno != ENOENT) {
    return false;
  }

  const std::string tmp_name =
      std::string(".") + target_name + ".tmp." + std::to_string(::getpid());
  const int raw_tmp = OpenAtNoIntr(
      dirfd, tmp_name.c_str(),
      O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode);
  if (raw_tmp < 0) {
    return false;
  }
  ScopedFd tmp_fd(raw_tmp);

  bool ok = WriteAllFd(tmp_fd.get(), content) && FsyncNoIntr(tmp_fd.get());
  tmp_fd.reset();
  if (!ok) {
    (void)::unlinkat(dirfd, tmp_name.c_str(), 0);
    return false;
  }
  if (::renameat(dirfd, tmp_name.c_str(), dirfd, target_name) != 0) {
    (void)::unlinkat(dirfd, tmp_name.c_str(), 0);
    return false;
  }
  (void)FsyncNoIntr(dirfd);
  return true;
}

std::string FindExecutable(const std::vector<const char*>& candidates) {
  for (const char* candidate : candidates) {
    struct stat st{};
    if (::stat(candidate, &st) == 0 && S_ISREG(st.st_mode) &&
        (st.st_mode & 0111) != 0) {
      return candidate;
    }
  }
  return {};
}

bool RunHelperBounded(const std::string& exe_path,
                      const std::vector<std::string>& args) {
  if (exe_path.empty() || !IsAbsoluteSafePath(exe_path)) {
    return false;
  }
  std::vector<char*> argv;
  argv.reserve(args.size() + 2);
  argv.push_back(const_cast<char*>(exe_path.c_str()));
  for (const std::string& arg : args) {
    argv.push_back(const_cast<char*>(arg.c_str()));
  }
  argv.push_back(nullptr);

  const pid_t pid = ::fork();
  if (pid < 0) {
    return false;
  }
  if (pid == 0) {
    const int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull >= 0) {
      (void)::dup2(devnull, STDIN_FILENO);
      (void)::dup2(devnull, STDOUT_FILENO);
      (void)::dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO) {
        ::close(devnull);
      }
    }
    ::execv(exe_path.c_str(), argv.data());
    ::_exit(127);
  }

  int status = 0;
  int waited_ms = 0;
  constexpr int kPollStepMs = 20;
  while (waited_ms < kSubprocessTimeoutMs) {
    const pid_t rc = ::waitpid(pid, &status, WNOHANG);
    if (rc == pid) {
      return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    struct timespec ts{};
    ts.tv_sec = 0;
    ts.tv_nsec = static_cast<long>(kPollStepMs) * 1000000L;
    (void)::nanosleep(&ts, nullptr);
    waited_ms += kPollStepMs;
  }

  (void)::kill(pid, SIGKILL);
  for (;;) {
    const pid_t rc = ::waitpid(pid, &status, 0);
    if (rc >= 0 || errno != EINTR) {
      break;
    }
  }
  return false;
}

std::string ResolveXdgDir(const char* xdg_env, const char* home_suffix) {
  const char* raw_xdg = std::getenv(xdg_env);
  if (raw_xdg != nullptr && raw_xdg[0] == '/') {
    std::string dir(raw_xdg);
    while (dir.size() > 1 && dir.back() == '/') {
      dir.pop_back();
    }
    if (!HasControlChars(dir)) {
      return dir;
    }
  }
  const char* raw_home = std::getenv("HOME");
  if (raw_home != nullptr && raw_home[0] == '/') {
    std::string home(raw_home);
    while (home.size() > 1 && home.back() == '/') {
      home.pop_back();
    }
    std::string dir = home + home_suffix;
    if (!HasControlChars(dir)) {
      return dir;
    }
  }
  return {};
}

std::string RealpathRegularExecutable(const char* raw_path) {
  if (raw_path == nullptr || raw_path[0] == '\0') {
    return {};
  }
  char resolved[PATH_MAX];
  if (::realpath(raw_path, resolved) == nullptr) {
    return {};
  }
  std::string path(resolved);
  if (!IsAbsoluteSafePath(path)) {
    return {};
  }
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) ||
      (st.st_mode & 0111) == 0) {
    return {};
  }
  return path;
}

std::string DirName(const std::string& path) {
  const size_t slash = path.rfind('/');
  if (slash == std::string::npos) {
    return {};
  }
  if (slash == 0) {
    return "/";
  }
  return path.substr(0, slash);
}

void BestEffortInstallIcon(const std::string& icon_src_path,
                           const std::string& data_home) {
  std::string src_bytes;
  if (!ReadAbsoluteFileBounded(icon_src_path, kMaxIconBytes, &src_bytes)) {
    return;
  }
  const std::vector<std::string> icon_components = {
      "icons", "hicolor", "256x256", "apps"};
  ScopedFd icon_dir_fd(OpenSubdirNoFollow(data_home, icon_components, false));
  if (icon_dir_fd.valid()) {
    std::string existing_bytes;
    bool not_found = false;
    if (ReadFileAtBounded(icon_dir_fd.get(), kIconFileName, kMaxIconBytes,
                          &existing_bytes, &not_found) &&
        existing_bytes == src_bytes) {
      return;
    }
  }
  icon_dir_fd.reset(OpenSubdirNoFollow(data_home, icon_components, true));
  if (!icon_dir_fd.valid()) {
    return;
  }
  (void)AtomicWriteRegularFileAt(icon_dir_fd.get(), kIconFileName, src_bytes, 0644);
}

}  // namespace

std::string EscapeDesktopExecPath(const std::string& handler_exe_path) {
  if (!IsAbsoluteSafePath(handler_exe_path)) {
    return {};
  }
  std::string out;
  out.reserve(handler_exe_path.size() + 8);
  out.push_back('"');
  for (char ch : handler_exe_path) {
    if (ch == '%') {
      out.append("%%");
    } else if (ch == '\\') {
      out.append("\\\\\\\\");
    } else if (ch == '"') {
      out.append("\\\\\"");
    } else if (ch == '`') {
      out.append("\\\\`");
    } else if (ch == '$') {
      out.append("\\\\$");
    } else {
      out.push_back(ch);
    }
  }
  out.append("\" %u");
  return out;
}

std::string BuildDesktopEntryContent(const std::string& handler_exe_path) {
  const std::string exec_value = EscapeDesktopExecPath(handler_exe_path);
  if (exec_value.empty()) {
    return {};
  }
  return std::string(
             "[Desktop Entry]\n"
             "Version=1.5\n"
             "Type=Application\n"
             "Name=S3nomi\n"
             "GenericName=Zero-Knowledge Cloud Storage Client\n"
             "Comment=Zero-knowledge encrypted S3 client for the decentralized Autonomi storage network\n"
             "Exec=") +
         exec_value +
         "\n"
         "Icon=com.s3nomi.app\n"
         "Terminal=false\n"
         "Categories=Network;FileTransfer;Security;Utility;\n"
         "MimeType=x-scheme-handler/s3nomi;\n"
         "Keywords=S3;S3nomi;Storage;Encryption;Zero-Knowledge;Vault;\n"
         "StartupNotify=true\n"
         "StartupWMClass=com.s3nomi.app\n";
}

bool IsEphemeralAppImageMountOrCache(const std::string& path) {
  return path.find("/tmp/.mount_") != std::string::npos ||
         path.find("/s3nomi-appimage-") != std::string::npos ||
         path.find("/appimage-runtime/") != std::string::npos;
}

bool IsDevBuildOrTempPath(const std::string& path) {
  return path.rfind("/tmp/", 0) == 0 ||
         path.rfind("/var/tmp/", 0) == 0 ||
         path.find("/build/linux/") != std::string::npos;
}

bool MimeAppsMapsSchemeToDesktop(const std::string& content,
                                 const std::string& scheme_key,
                                 const std::string& desktop_id) {
  const std::vector<std::string> lines = SplitLines(content);
  bool in_default_apps = false;
  for (const std::string& raw_line : lines) {
    const std::string trimmed = TrimWhitespace(StripTrailingCr(raw_line));
    if (trimmed.empty() || trimmed[0] == '#') {
      continue;
    }
    if (trimmed.front() == '[' && trimmed.back() == ']') {
      in_default_apps = (trimmed == "[Default Applications]");
      continue;
    }
    if (!in_default_apps) {
      continue;
    }
    const size_t eq = trimmed.find('=');
    if (eq == std::string::npos) {
      continue;
    }
    const std::string key = TrimWhitespace(trimmed.substr(0, eq));
    if (key != scheme_key) {
      continue;
    }
    const std::string value = TrimWhitespace(trimmed.substr(eq + 1));
    const size_t semi = value.find(';');
    const std::string first_entry =
        TrimWhitespace(semi == std::string::npos ? value : value.substr(0, semi));
    if (first_entry == desktop_id) {
      return true;
    }
    return false;
  }
  return false;
}

std::string UpsertMimeAppsDefault(const std::string& existing_content,
                                  const std::string& scheme_key,
                                  const std::string& desktop_id) {
  const std::string desired_line = scheme_key + "=" + desktop_id;
  const std::vector<std::string> lines = SplitLines(existing_content);
  std::vector<std::string> out;
  out.reserve(lines.size() + 3);

  bool saw_section = false;
  bool in_default_apps = false;
  bool wrote_entry = false;

  for (const std::string& raw_line : lines) {
    const std::string line = StripTrailingCr(raw_line);
    const std::string trimmed = TrimWhitespace(line);

    if (!trimmed.empty() && trimmed.front() == '[' && trimmed.back() == ']') {
      if (in_default_apps && !wrote_entry) {
        out.push_back(desired_line);
        wrote_entry = true;
      }
      if (trimmed == "[Default Applications]") {
        saw_section = true;
        in_default_apps = true;
      } else {
        in_default_apps = false;
      }
      out.push_back(line);
      continue;
    }

    if (in_default_apps && !trimmed.empty() && trimmed[0] != '#') {
      const size_t eq = trimmed.find('=');
      if (eq != std::string::npos &&
          TrimWhitespace(trimmed.substr(0, eq)) == scheme_key) {
        if (!wrote_entry) {
          out.push_back(desired_line);
          wrote_entry = true;
        }
        continue;
      }
    }

    out.push_back(line);
  }

  if (in_default_apps && !wrote_entry) {
    out.push_back(desired_line);
    wrote_entry = true;
  }

  if (!saw_section) {
    if (!out.empty() && !TrimWhitespace(out.back()).empty()) {
      out.push_back("");
    }
    out.push_back("[Default Applications]");
    out.push_back(desired_line);
  }

  std::string result;
  for (const std::string& line : out) {
    result.append(line);
    result.push_back('\n');
  }
  return result;
}

bool RegisterLinuxUriSchemeHandlerWithPaths(
    const std::string& handler_exe_path,
    const std::string& icon_src_path,
    const std::string& data_home,
    const std::string& config_home,
    bool run_external_tools) {
  if (!IsAbsoluteSafePath(handler_exe_path) ||
      !IsAbsoluteSafePath(data_home) ||
      !IsAbsoluteSafePath(config_home)) {
    return false;
  }
  const std::string desktop_content = BuildDesktopEntryContent(handler_exe_path);
  if (desktop_content.empty()) {
    return false;
  }

  if (!icon_src_path.empty()) {
    BestEffortInstallIcon(icon_src_path, data_home);
  }

  // Fast-path check: zero writes and zero subprocesses when both files already
  // match the desired configuration.
  bool desktop_up_to_date = false;
  {
    ScopedFd apps_dir_ro(OpenSubdirNoFollow(data_home, {"applications"}, false));
    if (apps_dir_ro.valid()) {
      std::string existing_desktop;
      if (ReadFileAtBounded(apps_dir_ro.get(), kDesktopFileId,
                            kMaxDesktopFileBytes, &existing_desktop) &&
          existing_desktop == desktop_content) {
        desktop_up_to_date = true;
      }
    }
  }

  bool mimeapps_up_to_date = false;
  {
    ScopedFd cfg_dir_ro(OpenSubdirNoFollow(config_home, {}, false));
    if (cfg_dir_ro.valid()) {
      std::string existing_mimeapps;
      if (ReadFileAtBounded(cfg_dir_ro.get(), "mimeapps.list",
                            kMaxMimeAppsBytes, &existing_mimeapps) &&
          MimeAppsMapsSchemeToDesktop(existing_mimeapps, kSchemeMimeType,
                                      kDesktopFileId)) {
        mimeapps_up_to_date = true;
      }
    }
  }

  if (desktop_up_to_date && mimeapps_up_to_date) {
    return true;
  }

  ScopedFd apps_dir_fd(OpenSubdirNoFollow(data_home, {"applications"}, true));
  if (!apps_dir_fd.valid()) {
    return false;
  }
  if (!desktop_up_to_date) {
    if (!AtomicWriteRegularFileAt(apps_dir_fd.get(), kDesktopFileId,
                                  desktop_content, 0644)) {
      return false;
    }
  }

  if (run_external_tools) {
    const std::string xdg_mime =
        FindExecutable({"/usr/bin/xdg-mime", "/bin/xdg-mime"});
    if (!xdg_mime.empty()) {
      (void)RunHelperBounded(
          xdg_mime, {"default", kDesktopFileId, kSchemeMimeType});
    }
  }

  // Fallback / verify mimeapps.list directly so GIO/GTK/Chromium/Firefox still
  // resolve s3nomi:// on minimal distros without xdg-utils or when xdg-mime
  // cannot update the target XDG_CONFIG_HOME.
  ScopedFd cfg_dir_fd(OpenSubdirNoFollow(config_home, {}, true));
  if (!cfg_dir_fd.valid()) {
    return false;
  }
  std::string current_mimeapps;
  bool mimeapps_not_found = false;
  const bool mimeapps_read_ok = ReadFileAtBounded(
      cfg_dir_fd.get(), "mimeapps.list", kMaxMimeAppsBytes, &current_mimeapps,
      &mimeapps_not_found);
  if (!mimeapps_read_ok && !mimeapps_not_found) {
    // Refuse to overwrite a symlink or unreadable/oversized mimeapps.list.
    return false;
  }
  if (!MimeAppsMapsSchemeToDesktop(current_mimeapps, kSchemeMimeType,
                                   kDesktopFileId)) {
    const std::string updated = UpsertMimeAppsDefault(
        current_mimeapps, kSchemeMimeType, kDesktopFileId);
    if (!AtomicWriteRegularFileAt(cfg_dir_fd.get(), "mimeapps.list", updated,
                                  0644)) {
      return false;
    }
  }

  if (run_external_tools) {
    const std::string update_db = FindExecutable(
        {"/usr/bin/update-desktop-database", "/bin/update-desktop-database"});
    if (!update_db.empty()) {
      const std::string apps_dir_path = data_home + "/applications";
      (void)RunHelperBounded(update_db, {apps_dir_path});
    }
  }
  return true;
}

bool RegisterLinuxUriSchemeHandler(bool run_external_tools) {
  if (::geteuid() == 0 ||
      IsEnvTruthy("S3NOMI_SKIP_DESKTOP_INTEGRATION") ||
      IsEnvTruthy("FLUTTER_TEST")) {
    return false;
  }

  const std::string real_self_exe = RealpathRegularExecutable("/proc/self/exe");
  std::string handler_exe_path;
  const char* appimage_env = std::getenv("APPIMAGE");
  if (appimage_env != nullptr && appimage_env[0] != '\0') {
    handler_exe_path = RealpathRegularExecutable(appimage_env);
    if (handler_exe_path.empty() ||
        IsEphemeralAppImageMountOrCache(handler_exe_path)) {
      return false;
    }
    if (!IsEnvTruthy("S3NOMI_FORCE_DESKTOP_INTEGRATION") &&
        IsDevBuildOrTempPath(handler_exe_path)) {
      return false;
    }
  } else {
    handler_exe_path = real_self_exe;
    if (handler_exe_path.empty() ||
        IsEphemeralAppImageMountOrCache(handler_exe_path)) {
      return false;
    }
    if (!IsEnvTruthy("S3NOMI_FORCE_DESKTOP_INTEGRATION") &&
        IsDevBuildOrTempPath(handler_exe_path)) {
      return false;
    }
  }

  const std::string data_home = ResolveXdgDir("XDG_DATA_HOME", "/.local/share");
  const std::string config_home = ResolveXdgDir("XDG_CONFIG_HOME", "/.config");
  if (data_home.empty() || config_home.empty()) {
    return false;
  }

  std::string icon_src_path;
  if (!real_self_exe.empty()) {
    icon_src_path = DirName(real_self_exe) + "/data/" + kIconFileName;
  }
  return RegisterLinuxUriSchemeHandlerWithPaths(
      handler_exe_path, icon_src_path, data_home, config_home,
      run_external_tools);
}

}  // namespace s3nomi_xdg
