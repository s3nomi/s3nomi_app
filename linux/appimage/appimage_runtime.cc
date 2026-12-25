// Self-contained Type-2 AppImage runtime for s3nomi on Linux.
//
// Features:
//   - Embedded FIPS 180-4 SHA-256 verification of the SquashFS 4.0 payload before
//     extraction or mounting.
//   - Built-in FUSE-less SquashFS 4.0 + zstd reader (works without libfuse on
//     Ubuntu 24.04/26.04, Fedora, Docker, WSL2, and headless CI) with overflow-
//     checked metadata/data bounds.
//   - Atomic locked cache materialization (flock LOCK_EX + staging dir + fsync
//     + atomic rename) eliminating concurrent extraction races.
//   - FD-based openat/fstat/fchmod permission, owner-UID, go-w, and symlink-
//     confinement checks across the extracted bundle.
//   - Optional squashfuse mounting strictly from root-owned /usr/bin or /bin
//     helpers via inherited /proc/self/fd/<N> (zero path re-open TOCTOU).

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zstd.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <string>
#include <strings.h>
#include <vector>

namespace {

constexpr std::size_t kMaxDeepLinkBytes = 4096;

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
  for (unsigned char ch : uri) {
    if (ch < 0x20 || ch == 0x7f) {
      return false;
    }
  }
  return true;
}

void ExtractAndScrubDeepLinkArgs(int argc, char* argv[], std::string* out_uri) {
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

bool CreateDeepLinkHandoffPipe(const std::string& uri, int* out_read_fd) {
  if (out_read_fd == nullptr) {
    return false;
  }
  *out_read_fd = -1;
  if (uri.empty() || !IsValidDeepLinkUri(uri)) {
    return false;
  }
  int fds[2] = {-1, -1};
  if (::pipe2(fds, O_CLOEXEC) != 0) {
    return false;
  }
  std::size_t written = 0;
  while (written < uri.size()) {
    const ssize_t n = ::write(fds[1], uri.data() + written, uri.size() - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      (void)::close(fds[0]);
      (void)::close(fds[1]);
      return false;
    }
    written += static_cast<std::size_t>(n);
  }
  (void)::close(fds[1]);
  *out_read_fd = fds[0];
  return true;
}

void ExposeDeepLinkPipeForExec(int read_fd) {
  if (read_fd < 0) {
    return;
  }
  const int flags = ::fcntl(read_fd, F_GETFD);
  if (flags >= 0 && (flags & FD_CLOEXEC) != 0) {
    (void)::fcntl(read_fd, F_SETFD, flags & ~FD_CLOEXEC);
  }
  char fd_buf[32];
  std::snprintf(fd_buf, sizeof(fd_buf), "%d", read_fd);
  ::setenv("S3NOMI_DEEP_LINK_FD", fd_buf, 1);
  VolatileZero(fd_buf, sizeof(fd_buf));
}

void AppendCleanChildArgs(int start, int argc, char* argv[],
                          std::vector<char*>* cargs) {
  for (int i = start; i < argc; ++i) {
    if (argv[i] == nullptr || argv[i][0] == '\0') {
      continue;
    }
    if (IsS3nomiScheme(argv[i], std::strlen(argv[i]))) {
      continue;
    }
    cargs->push_back(argv[i]);
  }
}

constexpr int kMaxWalkDepth = 32;
constexpr uint64_t kMaxExtractEntries = 65536;
constexpr int kMaxSymlinkHops = 16;
constexpr int kMaxSymlinkSteps = 4096;

volatile sig_atomic_t g_fuse_child_pid = -1;
volatile sig_atomic_t g_received_signal = 0;

void FuseForwardSignalHandler(int sig) {
  g_received_signal = sig;
  const pid_t child = static_cast<pid_t>(g_fuse_child_pid);
  if (child > 0) {
    (void)::kill(child, sig);
  }
}

// Patched deterministically by tool/package_linux_appimage.py.
struct __attribute__((packed)) S3nomiAppImageMeta {
  uint8_t magic[16];
  uint64_t squashfs_offset;
  uint64_t squashfs_size;
  uint8_t squashfs_sha256[32];
};

alignas(8) __attribute__((used)) const S3nomiAppImageMeta kEmbeddedMeta = {
    {'S', '3', 'A', 'I', '2', 'M', 'E', 'T', 'A', '_', 'V', '1', 0x53, 0x33,
     0x4E, 0x02},
    0,
    0,
    {0},
};

const volatile S3nomiAppImageMeta* GetMeta() { return &kEmbeddedMeta; }

// Minimal self-contained FIPS 180-4 SHA-256 implementation.
class Sha256 {
 public:
  Sha256() { Reset(); }

  void Reset() {
    state_[0] = 0x6a09e667u;
    state_[1] = 0xbb67ae85u;
    state_[2] = 0x3c6ef372u;
    state_[3] = 0xa54ff53au;
    state_[4] = 0x510e527fu;
    state_[5] = 0x9b05688cu;
    state_[6] = 0x1f83d9abu;
    state_[7] = 0x5be0cd19u;
    bit_len_ = 0;
    buf_len_ = 0;
  }

  void Update(const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
      buf_[buf_len_++] = data[i];
      if (buf_len_ == 64) {
        Transform(buf_);
        bit_len_ += 512;
        buf_len_ = 0;
      }
    }
  }

  void Finalize(uint8_t out[32]) {
    const uint64_t total_bits = bit_len_ + static_cast<uint64_t>(buf_len_) * 8u;
    buf_[buf_len_++] = 0x80u;
    if (buf_len_ > 56) {
      while (buf_len_ < 64) buf_[buf_len_++] = 0;
      Transform(buf_);
      buf_len_ = 0;
    }
    while (buf_len_ < 56) buf_[buf_len_++] = 0;
    for (int i = 7; i >= 0; --i) {
      buf_[buf_len_++] = static_cast<uint8_t>((total_bits >> (i * 8)) & 0xFFu);
    }
    Transform(buf_);
    for (int i = 0; i < 8; ++i) {
      out[i * 4 + 0] = static_cast<uint8_t>((state_[i] >> 24) & 0xFFu);
      out[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xFFu);
      out[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xFFu);
      out[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xFFu);
    }
  }

 private:
  static inline uint32_t Rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
  }

  void Transform(const uint8_t block[64]) {
    static constexpr uint32_t kK[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
        0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
        0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
        0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
        0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
        0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
        0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
        0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
        0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
             (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
             static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      const uint32_t s0 =
          Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 =
          Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state_[0];
    uint32_t b = state_[1];
    uint32_t c = state_[2];
    uint32_t d = state_[3];
    uint32_t e = state_[4];
    uint32_t f = state_[5];
    uint32_t g = state_[6];
    uint32_t h = state_[7];
    for (int i = 0; i < 64; ++i) {
      const uint32_t s1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t temp1 = h + s1 + ch + kK[i] + w[i];
      const uint32_t s0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = s0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }
    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
  }

  uint32_t state_[8]{};
  uint64_t bit_len_ = 0;
  uint8_t buf_[64]{};
  size_t buf_len_ = 0;
};

bool ConstantTimeEqual32(const uint8_t a[32], const uint8_t b[32]) {
  uint8_t diff = 0;
  for (int i = 0; i < 32; ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

std::string BytesToHex(const uint8_t* data, size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(kHex[(data[i] >> 4) & 0xFu]);
    out.push_back(kHex[data[i] & 0xFu]);
  }
  return out;
}

inline uint16_t Le16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0]) |
         static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t Le32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t Le64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= static_cast<uint64_t>(p[i]) << (8 * i);
  }
  return v;
}

class ScopedFd {
 public:
  explicit ScopedFd(int fd = -1) : fd_(fd) {}
  ~ScopedFd() { reset(); }
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;
  int get() const { return fd_; }
  bool valid() const { return fd_ >= 0; }
  int release() {
    const int old = fd_;
    fd_ = -1;
    return old;
  }
  void reset(int next = -1) {
    if (fd_ >= 0) ::close(fd_);
    fd_ = next;
  }

 private:
  int fd_;
};

bool PreadExact(int fd, uint64_t offset, void* out, size_t len) {
  uint8_t* dst = static_cast<uint8_t*>(out);
  size_t done = 0;
  while (done < len) {
    if (offset > static_cast<uint64_t>(INT64_MAX) - done) return false;
    const ssize_t n = ::pread(
        fd, dst + done, len - done, static_cast<off_t>(offset + done));
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    done += static_cast<size_t>(n);
  }
  return true;
}

bool WriteExact(int fd, const void* data, size_t len) {
  const uint8_t* src = static_cast<const uint8_t*>(data);
  size_t done = 0;
  while (done < len) {
    const ssize_t n = ::write(fd, src + done, len - done);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    done += static_cast<size_t>(n);
  }
  return true;
}

bool FsyncNoIntr(int fd) {
  for (;;) {
    if (::fsync(fd) == 0) return true;
    if (errno == EINTR) continue;
    return false;
  }
}

std::string ResolveSelfExe() {
  std::vector<char> buf(4096, '\0');
  for (;;) {
    const ssize_t n = ::readlink("/proc/self/exe", buf.data(), buf.size());
    if (n < 0) return "";
    if (static_cast<size_t>(n) < buf.size()) {
      return std::string(buf.data(), static_cast<size_t>(n));
    }
    if (buf.size() >= 65536) return "";
    buf.resize(buf.size() * 2, '\0');
  }
}

bool ReadMetaChecked(int exe_fd, uint64_t* out_offset, uint64_t* out_size,
                     uint8_t out_sha[32]) {
  struct stat st {};
  if (::fstat(exe_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 96) {
    return false;
  }
  const uint64_t file_size = static_cast<uint64_t>(st.st_size);
  const volatile S3nomiAppImageMeta* meta = GetMeta();
  const uint64_t off = meta->squashfs_offset;
  const uint64_t sz = meta->squashfs_size;
  for (int i = 0; i < 32; ++i) {
    out_sha[i] = meta->squashfs_sha256[i];
  }
  if (off == 0 || off > file_size || sz < 96 || sz > file_size - off) {
    return false;
  }
  *out_offset = off;
  *out_size = sz;
  return true;
}

bool VerifySquashfsDigest(int exe_fd, uint64_t offset, uint64_t size,
                          const uint8_t expected[32]) {
  Sha256 hasher;
  std::vector<uint8_t> buf(64 * 1024);
  uint64_t pos = 0;
  while (pos < size) {
    const size_t want = static_cast<size_t>(
        std::min<uint64_t>(buf.size(), size - pos));
    if (!PreadExact(exe_fd, offset + pos, buf.data(), want)) {
      return false;
    }
    hasher.Update(buf.data(), want);
    pos += want;
  }
  uint8_t actual[32]{};
  hasher.Finalize(actual);
  return ConstantTimeEqual32(actual, expected);
}

bool IsSafeEntryName(const std::string& name) {
  if (name.empty() || name == "." || name == "..") return false;
  if (name == ".s3nomi_ready" || name == ".s3nomi_extract.lock") return false;
  for (char ch : name) {
    if (ch == '/' || ch == '\0' || ch == '\n' || ch == '\r' || ch == '\t') {
      return false;
    }
  }
  return true;
}

bool IsSafeManifestValue(const std::string& s) {
  for (char ch : s) {
    if (ch == '\0' || ch == '\n' || ch == '\r' || ch == '\t') return false;
  }
  return true;
}

bool HexToBytes32(const std::string& hex, uint8_t out[32]) {
  if (hex.size() != 64) return false;
  auto nibble = [](char ch) -> int {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    return -1;
  };
  for (size_t i = 0; i < 32; ++i) {
    const int hi = nibble(hex[i * 2]);
    const int lo = nibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

struct BundleManifest {
  std::map<std::string, std::string> files;     // rel_path -> 64-hex sha256
  std::map<std::string, bool> dirs;             // rel_path -> true
  std::map<std::string, std::string> symlinks;  // rel_path -> target
};

// Split a relative path on '/' skipping empty and '.' segments.
void SplitPathSegments(const std::string& path,
                       std::vector<std::string>* out) {
  size_t pos = 0;
  while (pos < path.size()) {
    size_t sep = path.find('/', pos);
    const std::string seg =
        (sep == std::string::npos) ? path.substr(pos)
                                   : path.substr(pos, sep - pos);
    if (!seg.empty() && seg != ".") {
      out->push_back(seg);
    }
    if (sep == std::string::npos) break;
    pos = sep + 1;
  }
}

std::string JoinPathSegments(const std::vector<std::string>& segs) {
  std::string out;
  for (size_t i = 0; i < segs.size(); ++i) {
    if (i > 0) out.push_back('/');
    out += segs[i];
  }
  return out;
}

// Proves mathematically that no single or chained relative symlink inside the
// bundle can escape the bundle root, loop, or exceed kMaxSymlinkHops.
bool ValidateAllSymlinksConfined(
    const std::map<std::string, std::string>& symlinks) {
  for (const auto& kv : symlinks) {
    const std::string& link_rel = kv.first;
    const std::string& raw_target = kv.second;
    if (raw_target.empty() || raw_target[0] == '/' ||
        raw_target.size() > PATH_MAX ||
        raw_target.find('\0') != std::string::npos) {
      return false;
    }

    std::vector<std::string> stack;
    SplitPathSegments(link_rel, &stack);
    if (stack.empty()) return false;
    stack.pop_back();  // parent directory of the symlink

    std::vector<std::string> pending;
    SplitPathSegments(raw_target, &pending);
    int hops = 0;
    int steps = 0;
    while (!pending.empty()) {
      if (++steps > kMaxSymlinkSteps) return false;
      const std::string seg = pending.front();
      pending.erase(pending.begin());
      if (seg == "..") {
        if (stack.empty()) {
          return false;  // Escapes bundle root!
        }
        stack.pop_back();
        continue;
      }
      stack.push_back(seg);
      const std::string cur_virtual = JoinPathSegments(stack);
      auto it = symlinks.find(cur_virtual);
      if (it != symlinks.end()) {
        if (++hops > kMaxSymlinkHops) {
          return false;  // Loop or excessive symlink chain!
        }
        const std::string& next_target = it->second;
        if (next_target.empty() || next_target[0] == '/' ||
            next_target.size() > PATH_MAX ||
            next_target.find('\0') != std::string::npos) {
          return false;
        }
        stack.pop_back();
        std::vector<std::string> next_segs;
        SplitPathSegments(next_target, &next_segs);
        pending.insert(pending.begin(), next_segs.begin(), next_segs.end());
      }
    }
  }
  return true;
}

bool EnsureChildDirFd(int parent_fd, const char* name, mode_t mode,
                      bool fail_on_exists, ScopedFd* out_fd) {
  if (::mkdirat(parent_fd, name, mode) != 0) {
    if (fail_on_exists || errno != EEXIST) {
      return false;
    }
  }
  ScopedFd dfd(::openat(parent_fd, name,
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!dfd.valid()) return false;
  struct stat st {};
  if (::fstat(dfd.get(), &st) != 0 || !S_ISDIR(st.st_mode) ||
      st.st_uid != ::geteuid()) {
    return false;
  }
  if (::fchmod(dfd.get(), mode & 0755) != 0) return false;
  out_fd->reset(dfd.release());
  return true;
}

// Opens an existing directory or creates it fresh with mode 0700 without
// mutating permissions on pre-existing user directories (e.g. ~/.cache).
bool OpenOrCreateUserDirNoChmod(int parent_fd, const char* name,
                                ScopedFd* out_fd) {
  if (::mkdirat(parent_fd, name, 0700) != 0 && errno != EEXIST) {
    return false;
  }
  ScopedFd dfd(::openat(parent_fd, name,
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!dfd.valid()) return false;
  struct stat st {};
  if (::fstat(dfd.get(), &st) != 0 || !S_ISDIR(st.st_mode) ||
      st.st_uid != ::geteuid()) {
    return false;
  }
  out_fd->reset(dfd.release());
  return true;
}

// SquashFS 4.0 reader supporting zstd-compressed data blocks and both
// uncompressed and zstd-compressed metadata blocks, with strict overflow checks
// and fd-relative extraction.
class SquashfsReader {
 public:
  SquashfsReader(int fd, uint64_t base_offset, uint64_t image_size)
      : fd_(fd), base_offset_(base_offset), image_size_(image_size) {}

  bool Init() {
    uint8_t sb[96]{};
    if (image_size_ < sizeof(sb) || !PreadExact(fd_, base_offset_, sb, 96)) {
      fprintf(stderr, "s3nomi appimage: failed reading SquashFS superblock\n");
      return false;
    }
    const uint32_t magic = Le32(sb + 0);
    if (magic != 0x73717368u) {
      fprintf(stderr, "s3nomi appimage: invalid SquashFS magic 0x%08x\n", magic);
      return false;
    }
    block_size_ = Le32(sb + 12);
    compression_ = Le16(sb + 20);
    const uint16_t major = Le16(sb + 28);
    const uint16_t minor = Le16(sb + 30);
    root_inode_ = Le64(sb + 32);
    bytes_used_ = Le64(sb + 40);
    inode_table_start_ = Le64(sb + 64);
    dir_table_start_ = Le64(sb + 72);
    if (major != 4 || minor != 0) {
      fprintf(stderr, "s3nomi appimage: unsupported SquashFS version %u.%u\n",
              major, minor);
      return false;
    }
    if (compression_ != 6u) {
      fprintf(stderr,
              "s3nomi appimage: expected zstd compression (6), got %u\n",
              compression_);
      return false;
    }
    if (block_size_ < 4096u || block_size_ > (1024u * 1024u) ||
        (block_size_ & (block_size_ - 1u)) != 0u) {
      fprintf(stderr, "s3nomi appimage: invalid SquashFS block_size %u\n",
              block_size_);
      return false;
    }
    if (bytes_used_ < 96u || bytes_used_ > image_size_ ||
        inode_table_start_ < 96u || inode_table_start_ >= bytes_used_ ||
        dir_table_start_ < 96u || dir_table_start_ >= bytes_used_) {
      fprintf(stderr, "s3nomi appimage: SquashFS offsets out of bounds\n");
      return false;
    }
    return true;
  }

  bool ExtractAllIntoDirFd(int root_dir_fd) {
    manifest_ = BundleManifest{};
    if (!ExtractInode(root_inode_, root_dir_fd, nullptr, "", true, 0)) {
      return false;
    }
    if (!ValidateAllSymlinksConfined(manifest_.symlinks)) {
      fprintf(stderr,
              "s3nomi appimage: escaping or cyclic symlink chain rejected\n");
      return false;
    }
    return FsyncNoIntr(root_dir_fd);
  }

  const BundleManifest& manifest() const { return manifest_; }

 private:
  static constexpr size_t kMetadataBlockSize = 8192;
  static constexpr uint16_t kDirType = 1;
  static constexpr uint16_t kFileType = 2;
  static constexpr uint16_t kSymlinkType = 3;
  static constexpr uint16_t kLDirType = 8;
  static constexpr uint16_t kLRegType = 9;
  static constexpr uint16_t kLSymlinkType = 10;

  static constexpr uint64_t kMaxExtractBytes = 1024ULL * 1024ULL * 1024ULL;

  bool ReadMetadataBlock(uint64_t table_start, uint64_t block_rel_offset,
                         std::vector<uint8_t>* out_data,
                         uint64_t* out_next_rel_offset) {
    if (table_start > bytes_used_ ||
        block_rel_offset > bytes_used_ - table_start) {
      return false;
    }
    const uint64_t key = table_start + block_rel_offset;
    auto it = meta_cache_.find(key);
    if (it != meta_cache_.end()) {
      if (it->second.raw_span > bytes_used_ - key) return false;
      *out_data = it->second.data;
      *out_next_rel_offset = block_rel_offset + it->second.raw_span;
      return true;
    }
    if (key > bytes_used_ - 2u) return false;
    if (base_offset_ > UINT64_MAX - key) return false;
    const uint64_t abs_off = base_offset_ + key;
    uint8_t hdr[2]{};
    if (!PreadExact(fd_, abs_off, hdr, 2)) return false;
    const uint16_t raw_hdr = Le16(hdr);
    const bool uncompressed = (raw_hdr & 0x8000u) != 0;
    const uint16_t payload_len = static_cast<uint16_t>(raw_hdr & 0x7FFFu);
    if (payload_len == 0 || payload_len > bytes_used_ - (key + 2u)) {
      return false;
    }
    std::vector<uint8_t> raw(payload_len);
    if (!PreadExact(fd_, abs_off + 2u, raw.data(), payload_len)) return false;

    std::vector<uint8_t> decoded;
    if (uncompressed) {
      if (payload_len > kMetadataBlockSize) return false;
      decoded = std::move(raw);
    } else {
      decoded.resize(kMetadataBlockSize);
      const size_t res = ZSTD_decompress(
          decoded.data(), decoded.size(), raw.data(), raw.size());
      if (ZSTD_isError(res) || res > kMetadataBlockSize) {
        return false;
      }
      decoded.resize(res);
    }
    const uint64_t span = 2u + static_cast<uint64_t>(payload_len);
    if (meta_cache_.size() > 256) {
      meta_cache_.clear();
    }
    meta_cache_[key] = MetaEntry{decoded, span};
    *out_data = std::move(decoded);
    *out_next_rel_offset = block_rel_offset + span;
    return true;
  }

  bool ReadMetadataBytes(uint64_t table_start, uint64_t block_rel_offset,
                         uint32_t byte_offset, size_t len, uint8_t* out,
                         uint64_t* out_end_block, uint32_t* out_end_offset) {
    uint64_t cur_block = block_rel_offset;
    uint32_t cur_off = byte_offset;
    size_t done = 0;
    while (done < len) {
      std::vector<uint8_t> blk;
      uint64_t next_block = 0;
      if (!ReadMetadataBlock(table_start, cur_block, &blk, &next_block)) {
        return false;
      }
      if (cur_off >= blk.size()) {
        return false;
      }
      const size_t avail = blk.size() - cur_off;
      const size_t take = std::min(avail, len - done);
      std::memcpy(out + done, blk.data() + cur_off, take);
      done += take;
      cur_off += static_cast<uint32_t>(take);
      if (cur_off >= blk.size()) {
        cur_block = next_block;
        cur_off = 0;
      }
    }
    if (out_end_block != nullptr) *out_end_block = cur_block;
    if (out_end_offset != nullptr) *out_end_offset = cur_off;
    return true;
  }

  bool ExtractRegularFile(int parent_fd, const char* name,
                          const std::string& rel_path, mode_t mode,
                          uint64_t blocks_start, uint64_t file_size,
                          uint32_t fragment, uint64_t inode_block,
                          uint32_t inode_off_after_fixed) {
    if (fragment != 0xFFFFFFFFu) {
      fprintf(stderr,
              "s3nomi appimage: fragmented SquashFS files are unsupported\n");
      return false;
    }
    if (file_size > kMaxExtractBytes ||
        extracted_bytes_ > kMaxExtractBytes - file_size) {
      fprintf(stderr, "s3nomi appimage: extracted size exceeds safety limit\n");
      return false;
    }
    extracted_bytes_ += file_size;

    const uint64_t num_blocks =
        (file_size / block_size_) + ((file_size % block_size_) != 0u ? 1u : 0u);
    if (num_blocks > (kMaxExtractBytes / block_size_) + 1u) {
      return false;
    }
    std::vector<uint32_t> block_sizes(static_cast<size_t>(num_blocks));
    if (num_blocks > 0) {
      if (num_blocks > (SIZE_MAX / 4u)) return false;
      std::vector<uint8_t> raw_sizes(static_cast<size_t>(num_blocks) * 4u);
      if (!ReadMetadataBytes(inode_table_start_, inode_block,
                             inode_off_after_fixed, raw_sizes.size(),
                             raw_sizes.data(), nullptr, nullptr)) {
        return false;
      }
      for (uint64_t i = 0; i < num_blocks; ++i) {
        block_sizes[static_cast<size_t>(i)] = Le32(raw_sizes.data() + i * 4u);
      }
    }

    const mode_t safe_mode = (mode & 0111) != 0 ? 0755 : 0644;
    // Fail closed on duplicate SquashFS entry names instead of unlinking.
    ScopedFd out_fd(::openat(
        parent_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        safe_mode));
    if (!out_fd.valid()) {
      return false;
    }

    Sha256 file_hasher;
    std::vector<uint8_t> comp_buf;
    std::vector<uint8_t> dec_buf(block_size_);
    uint64_t cur_off = blocks_start;
    uint64_t remaining = file_size;
    for (uint64_t i = 0; i < num_blocks; ++i) {
      const uint32_t entry = block_sizes[static_cast<size_t>(i)];
      const uint32_t expected_plain =
          static_cast<uint32_t>(std::min<uint64_t>(block_size_, remaining));
      if (entry == 0u) {
        std::memset(dec_buf.data(), 0, expected_plain);
        file_hasher.Update(dec_buf.data(), expected_plain);
        if (!WriteExact(out_fd.get(), dec_buf.data(), expected_plain)) {
          return false;
        }
      } else {
        const bool is_uncompressed = (entry & 0x01000000u) != 0;
        const uint32_t disk_len = entry & 0x00FFFFFFu;
        if (disk_len == 0u || cur_off > bytes_used_ ||
            disk_len > bytes_used_ - cur_off ||
            base_offset_ > UINT64_MAX - cur_off) {
          return false;
        }
        if (is_uncompressed) {
          if (disk_len != expected_plain) return false;
          comp_buf.resize(disk_len);
          if (!PreadExact(fd_, base_offset_ + cur_off, comp_buf.data(),
                          disk_len)) {
            return false;
          }
          file_hasher.Update(comp_buf.data(), disk_len);
          if (!WriteExact(out_fd.get(), comp_buf.data(), disk_len)) {
            return false;
          }
        } else {
          comp_buf.resize(disk_len);
          if (!PreadExact(fd_, base_offset_ + cur_off, comp_buf.data(),
                          disk_len)) {
            return false;
          }
          const size_t got = ZSTD_decompress(
              dec_buf.data(), expected_plain, comp_buf.data(), disk_len);
          if (ZSTD_isError(got) || got != expected_plain) {
            return false;
          }
          file_hasher.Update(dec_buf.data(), got);
          if (!WriteExact(out_fd.get(), dec_buf.data(), got)) {
            return false;
          }
        }
        cur_off += disk_len;
      }
      remaining -= expected_plain;
    }
    if (::fchmod(out_fd.get(), safe_mode) != 0) {
      return false;
    }
    if (!FsyncNoIntr(out_fd.get())) {
      return false;
    }
    uint8_t digest[32]{};
    file_hasher.Finalize(digest);
    manifest_.files[rel_path] = BytesToHex(digest, 32);
    return true;
  }

  bool ExtractDirectory(int parent_fd, const char* name,
                        const std::string& rel_path, bool is_root,
                        uint32_t start_block, uint16_t start_offset,
                        uint32_t raw_file_size, int depth) {
    if (depth > kMaxWalkDepth) return false;
    if (raw_file_size < 3u) return false;
    const uint32_t dir_bytes_len = raw_file_size - 3u;

    ScopedFd owned_dir_fd;
    int target_dir_fd = parent_fd;
    if (!is_root) {
      if (!EnsureChildDirFd(parent_fd, name, 0755, true, &owned_dir_fd)) {
        return false;
      }
      manifest_.dirs[rel_path] = true;
      target_dir_fd = owned_dir_fd.get();
    }
    if (dir_bytes_len == 0u) {
      return is_root ? true : FsyncNoIntr(target_dir_fd);
    }

    if (dir_bytes_len > (64u * 1024u * 1024u)) return false;
    std::vector<uint8_t> dir_buf(dir_bytes_len);
    if (!ReadMetadataBytes(dir_table_start_, start_block, start_offset,
                           dir_bytes_len, dir_buf.data(), nullptr, nullptr)) {
      return false;
    }

    size_t pos = 0;
    while (pos < dir_buf.size()) {
      if (dir_buf.size() - pos < 12u) return false;
      const uint32_t raw_count = Le32(dir_buf.data() + pos + 0);
      if (raw_count >= 256u) return false;
      const uint32_t count = raw_count + 1u;
      const uint32_t inode_block = Le32(dir_buf.data() + pos + 4);
      pos += 12u;
      for (uint32_t i = 0; i < count; ++i) {
        if (dir_buf.size() - pos < 8u) return false;
        const uint16_t ent_off = Le16(dir_buf.data() + pos + 0);
        const uint32_t name_len =
            static_cast<uint32_t>(Le16(dir_buf.data() + pos + 6)) + 1u;
        pos += 8u;
        if (dir_buf.size() - pos < name_len) return false;
        std::string child_name(
            reinterpret_cast<const char*>(dir_buf.data() + pos), name_len);
        pos += name_len;
        if (!IsSafeEntryName(child_name)) {
          fprintf(stderr,
                  "s3nomi appimage: unsafe SquashFS entry name rejected\n");
          return false;
        }
        const std::string child_rel =
            rel_path.empty() ? child_name : (rel_path + "/" + child_name);
        const uint64_t child_inode_ref =
            (static_cast<uint64_t>(inode_block) << 16) | ent_off;
        if (!ExtractInode(child_inode_ref, target_dir_fd, child_name.c_str(),
                          child_rel, false, depth + 1)) {
          return false;
        }
      }
    }
    return is_root ? true : FsyncNoIntr(target_dir_fd);
  }

  bool ExtractInode(uint64_t inode_ref, int parent_fd, const char* name,
                    const std::string& rel_path, bool is_root, int depth) {
    if (depth > kMaxWalkDepth) return false;
    if (++extracted_entries_ > kMaxExtractEntries) {
      fprintf(stderr, "s3nomi appimage: SquashFS entry count exceeds limit\n");
      return false;
    }
    const uint64_t inode_block = inode_ref >> 16;
    const uint32_t inode_off = static_cast<uint32_t>(inode_ref & 0xFFFFu);

    uint8_t base[16]{};
    uint64_t after_base_blk = 0;
    uint32_t after_base_off = 0;
    if (!ReadMetadataBytes(inode_table_start_, inode_block, inode_off,
                           sizeof(base), base, &after_base_blk,
                           &after_base_off)) {
      return false;
    }
    const uint16_t inode_type = Le16(base + 0);
    const uint16_t mode = Le16(base + 2);

    if (inode_type == kDirType) {
      uint8_t extra[16]{};
      if (!ReadMetadataBytes(inode_table_start_, after_base_blk, after_base_off,
                             sizeof(extra), extra, nullptr, nullptr)) {
        return false;
      }
      const uint32_t start_block = Le32(extra + 0);
      const uint16_t file_size = Le16(extra + 8);
      const uint16_t offset = Le16(extra + 10);
      return ExtractDirectory(parent_fd, name, rel_path, is_root, start_block,
                              offset, file_size, depth);
    }
    if (inode_type == kLDirType) {
      uint8_t extra[24]{};
      if (!ReadMetadataBytes(inode_table_start_, after_base_blk, after_base_off,
                             sizeof(extra), extra, nullptr, nullptr)) {
        return false;
      }
      const uint32_t file_size = Le32(extra + 4);
      const uint32_t start_block = Le32(extra + 8);
      const uint16_t offset = Le16(extra + 18);
      return ExtractDirectory(parent_fd, name, rel_path, is_root, start_block,
                              offset, file_size, depth);
    }
    if (is_root || name == nullptr) {
      return false;
    }
    if (inode_type == kFileType) {
      uint8_t extra[16]{};
      uint64_t blocks_blk = 0;
      uint32_t blocks_off = 0;
      if (!ReadMetadataBytes(inode_table_start_, after_base_blk, after_base_off,
                             sizeof(extra), extra, &blocks_blk, &blocks_off)) {
        return false;
      }
      const uint32_t blocks_start = Le32(extra + 0);
      const uint32_t fragment = Le32(extra + 4);
      const uint32_t file_size = Le32(extra + 12);
      return ExtractRegularFile(parent_fd, name, rel_path, mode, blocks_start,
                                file_size, fragment, blocks_blk, blocks_off);
    }
    if (inode_type == kLRegType) {
      uint8_t extra[40]{};
      uint64_t blocks_blk = 0;
      uint32_t blocks_off = 0;
      if (!ReadMetadataBytes(inode_table_start_, after_base_blk, after_base_off,
                             sizeof(extra), extra, &blocks_blk, &blocks_off)) {
        return false;
      }
      const uint64_t blocks_start = Le64(extra + 0);
      const uint64_t file_size = Le64(extra + 8);
      const uint32_t fragment = Le32(extra + 28);
      return ExtractRegularFile(parent_fd, name, rel_path, mode, blocks_start,
                                file_size, fragment, blocks_blk, blocks_off);
    }
    if (inode_type == kSymlinkType || inode_type == kLSymlinkType) {
      uint8_t extra[8]{};
      uint64_t tgt_blk = 0;
      uint32_t tgt_off = 0;
      if (!ReadMetadataBytes(inode_table_start_, after_base_blk, after_base_off,
                             sizeof(extra), extra, &tgt_blk, &tgt_off)) {
        return false;
      }
      const uint32_t symlink_size = Le32(extra + 4);
      if (symlink_size == 0u || symlink_size > PATH_MAX) return false;
      std::string target(symlink_size, '\0');
      if (!ReadMetadataBytes(inode_table_start_, tgt_blk, tgt_off, symlink_size,
                             reinterpret_cast<uint8_t*>(target.data()), nullptr,
                             nullptr)) {
        return false;
      }
      if (target.empty() || target[0] == '/' ||
          !IsSafeManifestValue(target)) {
        fprintf(stderr, "s3nomi appimage: unsafe symlink target rejected\n");
        return false;
      }
      // Fail closed on duplicate SquashFS entry names instead of unlinking.
      if (::symlinkat(target.c_str(), parent_fd, name) != 0) {
        return false;
      }
      manifest_.symlinks[rel_path] = target;
      return true;
    }

    fprintf(stderr, "s3nomi appimage: unsupported SquashFS inode type %u\n",
            inode_type);
    return false;
  }

  struct MetaEntry {
    std::vector<uint8_t> data;
    uint64_t raw_span = 0;
  };

  int fd_;
  uint64_t base_offset_;
  uint64_t image_size_;
  uint32_t block_size_ = 0;
  uint16_t compression_ = 0;
  uint64_t root_inode_ = 0;
  uint64_t bytes_used_ = 0;
  uint64_t inode_table_start_ = 0;
  uint64_t dir_table_start_ = 0;
  uint64_t extracted_bytes_ = 0;
  uint64_t extracted_entries_ = 0;
  BundleManifest manifest_;
  std::map<uint64_t, MetaEntry> meta_cache_;
};

bool RemoveTreeNoFollowAt(int parent_fd, const char* name, int depth) {
  if (depth > kMaxWalkDepth) return false;
  struct stat st {};
  if (::fstatat(parent_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
    return errno == ENOENT;
  }
  if (!S_ISDIR(st.st_mode)) {
    return ::unlinkat(parent_fd, name, 0) == 0 || errno == ENOENT;
  }
  ScopedFd dfd(::openat(parent_fd, name,
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!dfd.valid()) return false;
  ScopedFd dup_for_dir(::dup(dfd.get()));
  if (!dup_for_dir.valid()) return false;
  DIR* dir = ::fdopendir(dup_for_dir.get());
  if (dir == nullptr) return false;
  (void)dup_for_dir.release();  // owned by closedir(dir)
  bool ok = true;
  while (struct dirent* ent = ::readdir(dir)) {
    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
      continue;
    }
    if (!RemoveTreeNoFollowAt(dfd.get(), ent->d_name, depth + 1)) {
      ok = false;
    }
  }
  ::closedir(dir);
  if (::unlinkat(parent_fd, name, AT_REMOVEDIR) != 0 && errno != ENOENT) {
    ok = false;
  }
  return ok;
}

bool RemoveTreeNoFollowPath(const std::string& path) {
  struct stat st {};
  if (::lstat(path.c_str(), &st) != 0) {
    return errno == ENOENT;
  }
  if (!S_ISDIR(st.st_mode)) {
    return ::unlink(path.c_str()) == 0 || errno == ENOENT;
  }
  const size_t slash = path.find_last_of('/');
  if (slash == std::string::npos) {
    ScopedFd cwd(::open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!cwd.valid()) return false;
    return RemoveTreeNoFollowAt(cwd.get(), path.c_str(), 0);
  }
  const std::string parent = slash == 0 ? "/" : path.substr(0, slash);
  const std::string leaf = path.substr(slash + 1);
  if (leaf.empty()) return false;
  ScopedFd pfd(::open(parent.c_str(),
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!pfd.valid()) return false;
  return RemoveTreeNoFollowAt(pfd.get(), leaf.c_str(), 0);
}

bool EnsurePrivateCacheDirFromFd(int base_fd, const std::string& base_path,
                                 const std::vector<std::string>& subdirs,
                                 std::string* out_path) {
  struct stat base_st {};
  if (::fstat(base_fd, &base_st) != 0 || !S_ISDIR(base_st.st_mode)) {
    return false;
  }
  ScopedFd cur_fd(::dup(base_fd));
  if (!cur_fd.valid()) return false;

  std::string cur = base_path;
  for (const std::string& sub : subdirs) {
    ScopedFd next_fd;
    if (!EnsureChildDirFd(cur_fd.get(), sub.c_str(), 0700, false, &next_fd)) {
      return false;
    }
    if (!cur.empty() && cur.back() != '/') cur += '/';
    cur += sub;
    cur_fd.reset(next_fd.release());
  }
  *out_path = cur;
  return true;
}

bool EnsurePrivateCacheDir(const std::string& root_base,
                           const std::vector<std::string>& subdirs,
                           bool require_caller_uid,
                           std::string* out_path) {
  ScopedFd cur_fd(::open(root_base.c_str(),
                         O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!cur_fd.valid()) return false;
  if (require_caller_uid) {
    struct stat st {};
    if (::fstat(cur_fd.get(), &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != ::geteuid()) {
      return false;
    }
  }
  return EnsurePrivateCacheDirFromFd(cur_fd.get(), root_base, subdirs, out_path);
}

bool CollectAndHardenBundlePermsFd(
    int dir_fd, const std::string& rel_prefix, int depth,
    std::map<std::string, std::string>* out_symlinks) {
  if (depth > kMaxWalkDepth) return false;
  const uid_t my_uid = ::geteuid();
  struct stat st {};
  if (::fstat(dir_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
      st.st_uid != my_uid) {
    return false;
  }
  if ((st.st_mode & 07022) != 0) {
    if (::fchmod(dir_fd, st.st_mode & 0755) != 0) return false;
    struct stat check_st {};
    if (::fstat(dir_fd, &check_st) != 0 || (check_st.st_mode & 07022) != 0) {
      return false;
    }
  }
  ScopedFd dup_for_dir(::dup(dir_fd));
  if (!dup_for_dir.valid()) return false;
  DIR* d = ::fdopendir(dup_for_dir.get());
  if (d == nullptr) return false;
  (void)dup_for_dir.release();  // owned by closedir(d)

  bool ok = true;
  while (struct dirent* ent = ::readdir(d)) {
    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
      continue;
    }
    struct stat cst {};
    if (::fstatat(dir_fd, ent->d_name, &cst, AT_SYMLINK_NOFOLLOW) != 0) {
      ok = false;
      break;
    }
    if (cst.st_uid != my_uid) {
      ok = false;
      break;
    }
    const std::string child_rel =
        rel_prefix.empty() ? std::string(ent->d_name)
                           : (rel_prefix + "/" + ent->d_name);
    if (S_ISLNK(cst.st_mode)) {
      std::vector<char> lbuf(PATH_MAX + 1, '\0');
      const ssize_t n =
          ::readlinkat(dir_fd, ent->d_name, lbuf.data(), PATH_MAX);
      if (n <= 0 || n > PATH_MAX) {
        ok = false;
        break;
      }
      const std::string target(lbuf.data(), static_cast<size_t>(n));
      if (target.empty() || target[0] == '/' ||
          target.find('\0') != std::string::npos) {
        ok = false;
        break;
      }
      (*out_symlinks)[child_rel] = target;
      continue;
    }
    if (S_ISDIR(cst.st_mode)) {
      ScopedFd sub_fd(::openat(dir_fd, ent->d_name,
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
      if (!sub_fd.valid() ||
          !CollectAndHardenBundlePermsFd(sub_fd.get(), child_rel, depth + 1,
                                          out_symlinks)) {
        ok = false;
        break;
      }
    } else if (S_ISREG(cst.st_mode)) {
      ScopedFd reg_fd(::openat(dir_fd, ent->d_name,
                               O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
      if (!reg_fd.valid()) {
        ok = false;
        break;
      }
      struct stat fst {};
      if (::fstat(reg_fd.get(), &fst) != 0 || !S_ISREG(fst.st_mode) ||
          fst.st_uid != my_uid) {
        ok = false;
        break;
      }
      if ((fst.st_mode & 07022) != 0) {
        if (::fchmod(reg_fd.get(), fst.st_mode & 0755) != 0) {
          ok = false;
          break;
        }
        struct stat check_st {};
        if (::fstat(reg_fd.get(), &check_st) != 0 ||
            (check_st.st_mode & 07022) != 0) {
          ok = false;
          break;
        }
      }
    } else {
      ok = false;
      break;
    }
  }
  ::closedir(d);
  return ok;
}

bool VerifyAndHardenBundlePermsFd(int root_dir_fd) {
  std::map<std::string, std::string> symlinks;
  if (!CollectAndHardenBundlePermsFd(root_dir_fd, "", 0, &symlinks)) {
    return false;
  }
  return ValidateAllSymlinksConfined(symlinks);
}

bool ResolveCacheParentDir(std::string* out_parent) {
  const uid_t uid = ::geteuid();
  if (const char* xdg = ::getenv("XDG_CACHE_HOME");
      xdg != nullptr && xdg[0] == '/') {
    if (EnsurePrivateCacheDir(xdg, {"s3nomi", "appimage-runtime"}, true,
                              out_parent)) {
      return true;
    }
  }
  if (const char* home = ::getenv("HOME"); home != nullptr && home[0] == '/') {
    ScopedFd home_fd(::open(home, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    ScopedFd cache_fd;
    if (home_fd.valid() &&
        OpenOrCreateUserDirNoChmod(home_fd.get(), ".cache", &cache_fd)) {
      const std::string cache_base = std::string(home) + "/.cache";
      if (EnsurePrivateCacheDirFromFd(
              cache_fd.get(), cache_base, {"s3nomi", "appimage-runtime"},
              out_parent)) {
        return true;
      }
    }
  }
  return EnsurePrivateCacheDir(
      "/tmp", {"s3nomi-appimage-" + std::to_string(uid)}, false, out_parent);
}

bool ComputeFdSha256(int fd, uint8_t out[32]) {
  if (::lseek(fd, 0, SEEK_SET) != 0) return false;
  Sha256 hasher;
  std::vector<uint8_t> buf(64 * 1024);
  for (;;) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) break;
    hasher.Update(buf.data(), static_cast<size_t>(n));
  }
  hasher.Finalize(out);
  return true;
}

bool WriteReadySentinelAt(int dir_fd, const std::string& sha_hex,
                          const BundleManifest& manifest) {
  std::string body = "s3nomi-ready-v2:" + sha_hex + "\n";
  for (const auto& kv : manifest.dirs) {
    if (!IsSafeManifestValue(kv.first)) return false;
    body += "D\t" + kv.first + "\n";
  }
  for (const auto& kv : manifest.files) {
    if (!IsSafeManifestValue(kv.first) || kv.second.size() != 64) return false;
    body += "F\t" + kv.second + "\t" + kv.first + "\n";
  }
  for (const auto& kv : manifest.symlinks) {
    if (!IsSafeManifestValue(kv.first) || !IsSafeManifestValue(kv.second)) {
      return false;
    }
    body += "L\t" + kv.first + "\t" + kv.second + "\n";
  }

  // Strictly O_CREAT | O_EXCL with zero pre-unlink.
  ScopedFd fd(::openat(dir_fd, ".s3nomi_ready",
                       O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                       0600));
  if (!fd.valid()) return false;
  if (!WriteExact(fd.get(), body.data(), body.size())) return false;
  return FsyncNoIntr(fd.get());
}

bool ParseReadyManifest(const std::string& text, const std::string& sha_hex,
                        BundleManifest* out) {
  const std::string expected_header = "s3nomi-ready-v2:" + sha_hex;
  size_t pos = 0;
  const size_t first_nl = text.find('\n');
  if (first_nl == std::string::npos) return false;
  if (text.substr(0, first_nl) != expected_header) return false;
  pos = first_nl + 1;

  *out = BundleManifest{};
  while (pos < text.size()) {
    const size_t nl = text.find('\n', pos);
    if (nl == std::string::npos) return false;
    const std::string line = text.substr(pos, nl - pos);
    pos = nl + 1;
    if (line.size() < 3 || line[1] != '\t') return false;
    const char kind = line[0];
    if (kind == 'D') {
      const std::string rel = line.substr(2);
      if (rel.empty() || !out->dirs.emplace(rel, true).second) return false;
    } else if (kind == 'F') {
      const size_t tab2 = line.find('\t', 2);
      if (tab2 == std::string::npos) return false;
      const std::string digest = line.substr(2, tab2 - 2);
      const std::string rel = line.substr(tab2 + 1);
      uint8_t dummy[32]{};
      if (!HexToBytes32(digest, dummy) || rel.empty() ||
          !out->files.emplace(rel, digest).second) {
        return false;
      }
    } else if (kind == 'L') {
      const size_t tab2 = line.find('\t', 2);
      if (tab2 == std::string::npos) return false;
      const std::string rel = line.substr(2, tab2 - 2);
      const std::string tgt = line.substr(tab2 + 1);
      if (rel.empty() || tgt.empty() || tgt[0] == '/' ||
          !out->symlinks.emplace(rel, tgt).second) {
        return false;
      }
    } else {
      return false;
    }
  }
  return true;
}

bool VerifyCacheTreeMatchesManifestFd(int dir_fd, const std::string& rel_prefix,
                                      int depth, const BundleManifest& manifest,
                                      size_t* seen_dirs, size_t* seen_files,
                                      size_t* seen_symlinks) {
  if (depth > kMaxWalkDepth) return false;
  const uid_t my_uid = ::geteuid();
  struct stat st {};
  if (::fstat(dir_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
      st.st_uid != my_uid) {
    return false;
  }
  if ((st.st_mode & 07022) != 0) {
    if (::fchmod(dir_fd, st.st_mode & 0755) != 0) return false;
    struct stat check_st {};
    if (::fstat(dir_fd, &check_st) != 0 || (check_st.st_mode & 07022) != 0) {
      return false;
    }
  }

  ScopedFd dup_for_dir(::dup(dir_fd));
  if (!dup_for_dir.valid()) return false;
  DIR* d = ::fdopendir(dup_for_dir.get());
  if (d == nullptr) return false;
  (void)dup_for_dir.release();

  bool ok = true;
  while (struct dirent* ent = ::readdir(d)) {
    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
      continue;
    }
    if (depth == 0 && strcmp(ent->d_name, ".s3nomi_ready") == 0) {
      continue;
    }
    struct stat cst {};
    if (::fstatat(dir_fd, ent->d_name, &cst, AT_SYMLINK_NOFOLLOW) != 0 ||
        cst.st_uid != my_uid) {
      ok = false;
      break;
    }
    const std::string child_rel =
        rel_prefix.empty() ? std::string(ent->d_name)
                           : (rel_prefix + "/" + ent->d_name);
    if (S_ISLNK(cst.st_mode)) {
      auto it = manifest.symlinks.find(child_rel);
      if (it == manifest.symlinks.end()) {
        ok = false;
        break;
      }
      std::vector<char> lbuf(PATH_MAX + 1, '\0');
      const ssize_t n =
          ::readlinkat(dir_fd, ent->d_name, lbuf.data(), PATH_MAX);
      if (n <= 0 || n > PATH_MAX ||
          std::string(lbuf.data(), static_cast<size_t>(n)) != it->second) {
        ok = false;
        break;
      }
      ++(*seen_symlinks);
    } else if (S_ISDIR(cst.st_mode)) {
      if (manifest.dirs.find(child_rel) == manifest.dirs.end()) {
        ok = false;
        break;
      }
      ++(*seen_dirs);
      ScopedFd sub_fd(::openat(dir_fd, ent->d_name,
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
      if (!sub_fd.valid() ||
          !VerifyCacheTreeMatchesManifestFd(sub_fd.get(), child_rel, depth + 1,
                                            manifest, seen_dirs, seen_files,
                                            seen_symlinks)) {
        ok = false;
        break;
      }
    } else if (S_ISREG(cst.st_mode)) {
      auto it = manifest.files.find(child_rel);
      if (it == manifest.files.end()) {
        ok = false;
        break;
      }
      ScopedFd reg_fd(::openat(dir_fd, ent->d_name,
                               O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
      if (!reg_fd.valid()) {
        ok = false;
        break;
      }
      struct stat fst {};
      if (::fstat(reg_fd.get(), &fst) != 0 || !S_ISREG(fst.st_mode) ||
          fst.st_uid != my_uid) {
        ok = false;
        break;
      }
      if ((fst.st_mode & 07022) != 0) {
        if (::fchmod(reg_fd.get(), fst.st_mode & 0755) != 0) {
          ok = false;
          break;
        }
        struct stat check_st {};
        if (::fstat(reg_fd.get(), &check_st) != 0 ||
            (check_st.st_mode & 07022) != 0) {
          ok = false;
          break;
        }
      }
      uint8_t expected[32]{};
      uint8_t actual[32]{};
      if (!HexToBytes32(it->second, expected) ||
          !ComputeFdSha256(reg_fd.get(), actual) ||
          !ConstantTimeEqual32(actual, expected)) {
        ok = false;
        break;
      }
      ++(*seen_files);
    } else {
      ok = false;
      break;
    }
  }
  ::closedir(d);
  return ok;
}

bool CheckReadySentinelAt(int parent_fd, const char* dir_name,
                          const std::string& sha_hex) {
  ScopedFd dir_fd(::openat(parent_fd, dir_name,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!dir_fd.valid()) return false;
  const uid_t my_uid = ::geteuid();
  struct stat dst {};
  if (::fstat(dir_fd.get(), &dst) != 0 || !S_ISDIR(dst.st_mode) ||
      dst.st_uid != my_uid || (dst.st_mode & 07022) != 0) {
    return false;
  }

  ScopedFd ready_fd(::openat(dir_fd.get(), ".s3nomi_ready",
                             O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
  if (!ready_fd.valid()) return false;
  struct stat rst {};
  constexpr uint64_t kMaxReadyManifestBytes = 16ULL * 1024ULL * 1024ULL;
  if (::fstat(ready_fd.get(), &rst) != 0 || !S_ISREG(rst.st_mode) ||
      rst.st_uid != my_uid || rst.st_size <= 0 ||
      static_cast<uint64_t>(rst.st_size) > kMaxReadyManifestBytes) {
    return false;
  }
  std::string raw_manifest(static_cast<size_t>(rst.st_size), '\0');
  if (!PreadExact(ready_fd.get(), 0, raw_manifest.data(), raw_manifest.size())) {
    return false;
  }
  BundleManifest manifest;
  if (!ParseReadyManifest(raw_manifest, sha_hex, &manifest)) {
    return false;
  }
  if (!ValidateAllSymlinksConfined(manifest.symlinks)) {
    return false;
  }

  ScopedFd apprun_fd(::openat(dir_fd.get(), "AppRun",
                              O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
  if (!apprun_fd.valid()) return false;
  struct stat ast {};
  if (::fstat(apprun_fd.get(), &ast) != 0 || !S_ISREG(ast.st_mode) ||
      ast.st_uid != my_uid || (ast.st_mode & 07022) != 0 ||
      (ast.st_mode & 0100) == 0) {
    return false;
  }

  size_t seen_dirs = 0;
  size_t seen_files = 0;
  size_t seen_symlinks = 0;
  if (!VerifyCacheTreeMatchesManifestFd(dir_fd.get(), "", 0, manifest,
                                        &seen_dirs, &seen_files,
                                        &seen_symlinks)) {
    return false;
  }
  return seen_dirs == manifest.dirs.size() &&
         seen_files == manifest.files.size() &&
         seen_symlinks == manifest.symlinks.size();
}

bool TryParseStaleStagingPidLinux(const char* name, pid_t* out_pid) {
  // Format: ".staging.<64-lower-hex>.<pid>"
  constexpr size_t kPrefixLen = 9;
  const std::string s(name);
  if (s.size() <= kPrefixLen + 64 + 1 ||
      s.compare(0, kPrefixLen, ".staging.") != 0 ||
      s[kPrefixLen + 64] != '.') {
    return false;
  }
  for (size_t i = 0; i < 64; ++i) {
    const char ch = s[kPrefixLen + i];
    if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
  }
  const std::string pid_str = s.substr(kPrefixLen + 65);
  if (pid_str.empty() || pid_str.size() > 10) return false;
  uint64_t val = 0;
  for (char ch : pid_str) {
    if (ch < '0' || ch > '9') return false;
    val = val * 10u + static_cast<uint64_t>(ch - '0');
    if (val > static_cast<uint64_t>(INT32_MAX)) return false;
  }
  if (val == 0) return false;
  *out_pid = static_cast<pid_t>(val);
  return true;
}

void SweepStaleStagingDirsLocked(int parent_fd) {
  ScopedFd dup_fd(::dup(parent_fd));
  if (!dup_fd.valid()) return;
  DIR* d = ::fdopendir(dup_fd.get());
  if (d == nullptr) return;
  (void)dup_fd.release();
  while (struct dirent* ent = ::readdir(d)) {
    pid_t pid = -1;
    if (!TryParseStaleStagingPidLinux(ent->d_name, &pid)) continue;
    if (pid == ::getpid()) continue;
    if (::kill(pid, 0) == -1 && errno == ESRCH) {
      (void)RemoveTreeNoFollowAt(parent_fd, ent->d_name, 0);
    }
  }
  ::closedir(d);
}

bool MaterializeCacheLocked(int exe_fd, uint64_t sq_offset, uint64_t sq_size,
                            const std::string& cache_parent,
                            const std::string& sha_hex,
                            std::string* out_cache_dir) {
  ScopedFd parent_fd(::open(cache_parent.c_str(),
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!parent_fd.valid()) return false;
  struct stat pst {};
  if (::fstat(parent_fd.get(), &pst) != 0 || !S_ISDIR(pst.st_mode) ||
      pst.st_uid != ::geteuid()) {
    return false;
  }

  ScopedFd lock_fd(::openat(parent_fd.get(), ".s3nomi_extract.lock",
                            O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600));
  if (!lock_fd.valid()) return false;
  struct stat lst {};
  if (::fstat(lock_fd.get(), &lst) != 0 || !S_ISREG(lst.st_mode) ||
      lst.st_uid != ::geteuid()) {
    return false;
  }
  while (::flock(lock_fd.get(), LOCK_EX) != 0) {
    if (errno != EINTR) return false;
  }

  SweepStaleStagingDirsLocked(parent_fd.get());

  const std::string cache_dir = cache_parent + "/" + sha_hex;
  bool ok = CheckReadySentinelAt(parent_fd.get(), sha_hex.c_str(), sha_hex);
  if (!ok) {
    const std::string tmp_name =
        ".staging." + sha_hex + "." + std::to_string(::getpid());
    (void)RemoveTreeNoFollowAt(parent_fd.get(), tmp_name.c_str(), 0);
    ScopedFd tmp_fd;
    if (EnsureChildDirFd(parent_fd.get(), tmp_name.c_str(), 0700, true, &tmp_fd)) {
      SquashfsReader reader(exe_fd, sq_offset, sq_size);
      if (reader.Init() && reader.ExtractAllIntoDirFd(tmp_fd.get()) &&
          WriteReadySentinelAt(tmp_fd.get(), sha_hex, reader.manifest()) &&
          VerifyAndHardenBundlePermsFd(tmp_fd.get()) &&
          FsyncNoIntr(tmp_fd.get())) {
        tmp_fd.reset();
        // Remove any incomplete or corrupted target directory under LOCK_EX.
        (void)RemoveTreeNoFollowAt(parent_fd.get(), sha_hex.c_str(), 0);
        if (::renameat(parent_fd.get(), tmp_name.c_str(), parent_fd.get(),
                       sha_hex.c_str()) == 0 &&
            FsyncNoIntr(parent_fd.get())) {
          ok = CheckReadySentinelAt(parent_fd.get(), sha_hex.c_str(), sha_hex);
        }
      }
      if (!ok) {
        tmp_fd.reset();
        (void)RemoveTreeNoFollowAt(parent_fd.get(), tmp_name.c_str(), 0);
      }
    }
  }

  (void)::flock(lock_fd.get(), LOCK_UN);
  if (!ok) return false;
  *out_cache_dir = cache_dir;
  return true;
}

// Resolves FUSE helpers strictly from root-owned /usr/bin or /bin (never PATH).
std::string FindTrustedSystemHelper(const char* name) {
  static constexpr const char* kTrustedDirs[] = {"/usr/bin", "/bin"};
  for (const char* dir : kTrustedDirs) {
    const std::string cand = std::string(dir) + "/" + name;
    struct stat st {};
    if (::stat(cand.c_str(), &st) != 0) continue;
    if (!S_ISREG(st.st_mode)) continue;
    if (st.st_uid != 0) continue;
    if ((st.st_mode & 0022) != 0) continue;
    if (::access(cand.c_str(), X_OK) != 0) continue;
    return cand;
  }
  return "";
}

bool TryRunViaFuse(int exe_fd, const std::string& self_exe, uint64_t offset,
                    const std::string& sha_hex, int argc, char* argv[],
                    std::string* deep_link_uri, int* out_exit_code) {
  if (::access("/dev/fuse", R_OK | W_OK) != 0) return false;
  const std::string squashfuse = FindTrustedSystemHelper("squashfuse");
  if (squashfuse.empty()) return false;
  std::string fusermount = FindTrustedSystemHelper("fusermount3");
  if (fusermount.empty()) fusermount = FindTrustedSystemHelper("fusermount");
  if (fusermount.empty()) return false;

  std::string mount_parent;
  if (!EnsurePrivateCacheDir(
          "/tmp",
          {"s3nomi-appimage-" + std::to_string(::geteuid()), "mounts"},
          false,
          &mount_parent)) {
    return false;
  }
  std::string mount_tmpl =
      mount_parent + "/" + sha_hex.substr(0, 12) + "-XXXXXX";
  std::vector<char> tmpl(mount_tmpl.begin(), mount_tmpl.end());
  tmpl.push_back('\0');
  if (::mkdtemp(tmpl.data()) == nullptr) return false;
  const std::string mount_dir(tmpl.data());
  (void)::chmod(mount_dir.c_str(), 0700);

  // Duplicate exe_fd without O_CLOEXEC only for the squashfuse child process.
  const std::string opt = "offset=" + std::to_string(offset);
  pid_t mpid = ::fork();
  if (mpid < 0) {
    (void)::rmdir(mount_dir.c_str());
    return false;
  }
  if (mpid == 0) {
    // Duplicate exe_fd to >= 3 BEFORE redirecting stdout/stderr so that if
    // exe_fd itself was assigned fd 1 or 2 on a closed-stdio GUI launch,
    // dup2(devnull, 1/2) cannot overwrite the SquashFS descriptor.
    const int inherited_fd = ::fcntl(exe_fd, F_DUPFD, 3);
    if (inherited_fd < 3) ::_exit(127);
    int devnull = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (devnull >= 0) {
      ::dup2(devnull, STDOUT_FILENO);
      ::dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO && devnull != inherited_fd) {
        ::close(devnull);
      }
    }
    const std::string fd_path = "/proc/self/fd/" + std::to_string(inherited_fd);
    char* margs[] = {const_cast<char*>(squashfuse.c_str()),
                     const_cast<char*>("-o"),
                     const_cast<char*>(opt.c_str()),
                     const_cast<char*>(fd_path.c_str()),
                     const_cast<char*>(mount_dir.c_str()),
                     nullptr};
    ::execv(squashfuse.c_str(), margs);
    ::_exit(127);
  }
  int mstatus = 0;
  if (::waitpid(mpid, &mstatus, 0) < 0 || !WIFEXITED(mstatus) ||
      WEXITSTATUS(mstatus) != 0) {
    (void)::rmdir(mount_dir.c_str());
    return false;
  }

  // Install SIGINT/SIGTERM handlers right after mount succeeds so there is zero
  // post-mount window where a signal leaves mount_dir unmounted.
  g_received_signal = 0;
  g_fuse_child_pid = -1;
  struct sigaction sa_new {};
  sa_new.sa_handler = FuseForwardSignalHandler;
  sigemptyset(&sa_new.sa_mask);
  sa_new.sa_flags = 0;
  struct sigaction old_int {};
  struct sigaction old_term {};
  (void)::sigaction(SIGINT, &sa_new, &old_int);
  (void)::sigaction(SIGTERM, &sa_new, &old_term);

  const std::string apprun = mount_dir + "/AppRun";
  char owd[PATH_MAX]{};
  const char* owd_ptr = ::getcwd(owd, sizeof(owd));

  int handoff_read_fd = -1;
  if (deep_link_uri != nullptr && !deep_link_uri->empty()) {
    (void)CreateDeepLinkHandoffPipe(*deep_link_uri, &handoff_read_fd);
  }

  pid_t cpid = ::fork();
  if (cpid < 0) {
    if (handoff_read_fd >= 0) {
      (void)::close(handoff_read_fd);
      handoff_read_fd = -1;
    }
    (void)::sigaction(SIGINT, &old_int, nullptr);
    (void)::sigaction(SIGTERM, &old_term, nullptr);
    pid_t upid = ::fork();
    if (upid == 0) {
      char* uargs[] = {const_cast<char*>(fusermount.c_str()),
                       const_cast<char*>("-uz"),
                       const_cast<char*>(mount_dir.c_str()),
                       nullptr};
      ::execv(fusermount.c_str(), uargs);
      ::_exit(127);
    }
    if (upid > 0) ::waitpid(upid, nullptr, 0);
    (void)::rmdir(mount_dir.c_str());
    return false;
  }
  if (cpid == 0) {
    ::signal(SIGINT, SIG_DFL);
    ::signal(SIGTERM, SIG_DFL);
    if (handoff_read_fd >= 0) {
      ExposeDeepLinkPipeForExec(handoff_read_fd);
    }
    ScrubString(deep_link_uri);
    ::setenv("APPIMAGE", self_exe.c_str(), 1);
    ::setenv("APPDIR", mount_dir.c_str(), 1);
    if (owd_ptr != nullptr) ::setenv("OWD", owd_ptr, 1);
    if (argc > 0 && argv[0] != nullptr) ::setenv("ARGV0", argv[0], 1);
    std::vector<char*> cargs;
    cargs.push_back(const_cast<char*>(apprun.c_str()));
    AppendCleanChildArgs(1, argc, argv, &cargs);
    cargs.push_back(nullptr);
    ::execv(apprun.c_str(), cargs.data());
    ::_exit(127);
  }
  if (handoff_read_fd >= 0) {
    (void)::close(handoff_read_fd);
    handoff_read_fd = -1;
  }
  ScrubString(deep_link_uri);
  g_fuse_child_pid = cpid;
  if (g_received_signal != 0) {
    (void)::kill(cpid, static_cast<int>(g_received_signal));
  }

  int cstatus = 0;
  while (::waitpid(cpid, &cstatus, 0) < 0 && errno == EINTR) {}

  g_fuse_child_pid = -1;
  (void)::sigaction(SIGINT, &old_int, nullptr);
  (void)::sigaction(SIGTERM, &old_term, nullptr);

  pid_t upid = ::fork();
  if (upid == 0) {
    char* uargs[] = {const_cast<char*>(fusermount.c_str()),
                     const_cast<char*>("-uz"),
                     const_cast<char*>(mount_dir.c_str()),
                     nullptr};
    ::execv(fusermount.c_str(), uargs);
    ::_exit(127);
  }
  if (upid > 0) {
    while (::waitpid(upid, nullptr, 0) < 0 && errno == EINTR) {}
  }
  (void)::rmdir(mount_dir.c_str());

  if (g_received_signal != 0) {
    *out_exit_code = 128 + static_cast<int>(g_received_signal);
  } else if (WIFEXITED(cstatus)) {
    *out_exit_code = WEXITSTATUS(cstatus);
  } else if (WIFSIGNALED(cstatus)) {
    *out_exit_code = 128 + WTERMSIG(cstatus);
  } else {
    *out_exit_code = 1;
  }
  return true;
}

void PrintHelp() {
  puts(
      "s3nomi Type-2 AppImage runtime\n"
      "Supported options:\n"
      "  --appimage-help              Show this help text\n"
      "  --appimage-version           Print runtime identifier\n"
      "  --appimage-offset            Print embedded SquashFS byte offset\n"
      "  --appimage-extract           Extract payload into ./squashfs-root\n"
      "  --appimage-extract-and-run   Bypass FUSE and execute extracted bundle\n");
}

}  // namespace

#ifndef S3NOMI_APPIMAGE_UNIT_TEST
int main(int argc, char* argv[]) {
  std::string deep_link_uri;
  struct ScopedStringScrub {
    std::string* target;
    ~ScopedStringScrub() { ScrubString(target); }
  } deep_link_guard{&deep_link_uri};
  ExtractAndScrubDeepLinkArgs(argc, argv, &deep_link_uri);

  bool force_extract_and_run = false;
  if (const char* env = ::getenv("APPIMAGE_EXTRACT_AND_RUN");
      env != nullptr && (strcmp(env, "1") == 0 || strcmp(env, "true") == 0)) {
    force_extract_and_run = true;
  }

  int app_arg_start = 1;
  if (argc >= 2 && argv[1] != nullptr) {
    if (strcmp(argv[1], "--appimage-help") == 0) {
      PrintHelp();
      return 0;
    }
    if (strcmp(argv[1], "--appimage-version") == 0) {
      puts("s3nomi-type2-runtime");
      return 0;
    }
    if (strcmp(argv[1], "--appimage-extract-and-run") == 0) {
      force_extract_and_run = true;
      app_arg_start = 2;
    }
  }

  const std::string self_exe = ResolveSelfExe();
  if (self_exe.empty()) {
    fprintf(stderr, "s3nomi appimage: failed resolving /proc/self/exe\n");
    return 1;
  }
  ScopedFd exe_fd(::open(self_exe.c_str(), O_RDONLY | O_CLOEXEC));
  if (!exe_fd.valid()) {
    fprintf(stderr, "s3nomi appimage: failed opening /proc/self/exe: %s\n",
            strerror(errno));
    return 1;
  }

  uint64_t sq_offset = 0;
  uint64_t sq_size = 0;
  uint8_t sq_sha256[32]{};
  if (!ReadMetaChecked(exe_fd.get(), &sq_offset, &sq_size, sq_sha256)) {
    fprintf(stderr,
            "s3nomi appimage: invalid or out-of-bounds embedded SquashFS metadata\n");
    return 1;
  }

  if (argc >= 2 && argv[1] != nullptr &&
      strcmp(argv[1], "--appimage-offset") == 0) {
    printf("%llu\n", static_cast<unsigned long long>(sq_offset));
    return 0;
  }

  if (!VerifySquashfsDigest(exe_fd.get(), sq_offset, sq_size, sq_sha256)) {
    fprintf(stderr,
            "s3nomi appimage: embedded SquashFS SHA-256 verification failed\n");
    return 1;
  }

  if (argc >= 2 && argv[1] != nullptr &&
      strcmp(argv[1], "--appimage-extract") == 0) {
    if (!RemoveTreeNoFollowPath("squashfs-root")) {
      fprintf(stderr, "s3nomi appimage: failed removing existing squashfs-root\n");
      return 1;
    }
    ScopedFd cwd_fd(::open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    ScopedFd out_fd;
    if (!cwd_fd.valid() ||
        !EnsureChildDirFd(cwd_fd.get(), "squashfs-root", 0755, true, &out_fd)) {
      fprintf(stderr, "s3nomi appimage: failed creating squashfs-root\n");
      return 1;
    }
    SquashfsReader reader(exe_fd.get(), sq_offset, sq_size);
    if (!reader.Init() || !reader.ExtractAllIntoDirFd(out_fd.get())) {
      out_fd.reset();
      (void)RemoveTreeNoFollowPath("squashfs-root");
      fprintf(stderr, "s3nomi appimage: extraction failed\n");
      return 1;
    }
    return 0;
  }

  const std::string sha_hex = BytesToHex(sq_sha256, 32);

  if (!force_extract_and_run) {
    int fuse_rc = 0;
    if (TryRunViaFuse(exe_fd.get(), self_exe, sq_offset, sha_hex, argc, argv,
                      &deep_link_uri, &fuse_rc)) {
      ScrubString(&deep_link_uri);
      return fuse_rc;
    }
  }

  std::string cache_parent;
  if (!ResolveCacheParentDir(&cache_parent)) {
    fprintf(stderr,
            "s3nomi appimage: failed creating safe runtime cache directory\n");
    return 1;
  }

  std::string cache_dir;
  if (!MaterializeCacheLocked(exe_fd.get(), sq_offset, sq_size, cache_parent,
                              sha_hex, &cache_dir)) {
    fprintf(stderr, "s3nomi appimage: failed extracting runtime bundle\n");
    return 1;
  }

  char owd[PATH_MAX]{};
  const char* owd_ptr = ::getcwd(owd, sizeof(owd));
  ::setenv("APPIMAGE", self_exe.c_str(), 1);
  ::setenv("APPDIR", cache_dir.c_str(), 1);
  if (owd_ptr != nullptr) ::setenv("OWD", owd_ptr, 1);
  if (argc > 0 && argv[0] != nullptr) ::setenv("ARGV0", argv[0], 1);

  int handoff_read_fd = -1;
  if (!deep_link_uri.empty()) {
    (void)CreateDeepLinkHandoffPipe(deep_link_uri, &handoff_read_fd);
    ExposeDeepLinkPipeForExec(handoff_read_fd);
    ScrubString(&deep_link_uri);
  }

  const std::string apprun = cache_dir + "/AppRun";
  std::vector<char*> cargs;
  cargs.push_back(const_cast<char*>(apprun.c_str()));
  AppendCleanChildArgs(app_arg_start, argc, argv, &cargs);
  cargs.push_back(nullptr);
  ::execv(apprun.c_str(), cargs.data());
  if (handoff_read_fd >= 0) {
    (void)::close(handoff_read_fd);
  }
  fprintf(stderr, "s3nomi appimage: execv('%s') failed: %s\n",
          apprun.c_str(), strerror(errno));
  return 127;
}
#endif  // S3NOMI_APPIMAGE_UNIT_TEST
