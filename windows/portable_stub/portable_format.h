#ifndef S3NOMI_PORTABLE_FORMAT_H_
#define S3NOMI_PORTABLE_FORMAT_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace s3nomi_portable {

// Win32 PE RT_RCDATA resource identifiers embedded into the portable host stub.
inline constexpr std::uint16_t kPortablePayloadResourceId = 101;
inline constexpr std::uint16_t kPortableDigestResourceId = 102;

// Archive magic header: "S3NP\x01" + 3 reserved zero bytes.
inline constexpr std::uint8_t kArchiveMagic[8] = {
    'S', '3', 'N', 'P', 0x01, 0x00, 0x00, 0x00};

inline constexpr std::uint8_t kEntryFlagCriticalHash = 0x01;
inline constexpr std::size_t kSha256Len = 32;

// Hard safety limits preventing malformed or hostile embedded archives.
inline constexpr std::uint32_t kMaxArchiveEntries = 4096;
inline constexpr std::uint64_t kMaxSingleFileBytes = 512ULL * 1024ULL * 1024ULL;
inline constexpr std::uint64_t kMaxTotalPayloadBytes = 1024ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t kMaxRelativePathBytes = 512;

inline void AppendU16LE(std::string* out, std::uint16_t v) {
  out->push_back(static_cast<char>(v & 0xFFu));
  out->push_back(static_cast<char>((v >> 8) & 0xFFu));
}

inline void AppendU32LE(std::string* out, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) {
    out->push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
  }
}

inline void AppendU64LE(std::string* out, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    out->push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
  }
}

inline std::uint16_t ReadU16LE(const std::uint8_t* p) {
  return static_cast<std::uint16_t>(p[0]) |
         static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[1]) << 8);
}

inline std::uint32_t ReadU32LE(const std::uint8_t* p) {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::uint64_t ReadU64LE(const std::uint8_t* p) {
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= static_cast<std::uint64_t>(p[i]) << (8 * i);
  }
  return v;
}

inline bool AsciiEndsWithInsensitive(const std::string& s, const char* suffix) {
  std::size_t slen = 0;
  while (suffix[slen] != '\0') {
    ++slen;
  }
  if (s.size() < slen) {
    return false;
  }
  const std::size_t offset = s.size() - slen;
  for (std::size_t i = 0; i < slen; ++i) {
    char a = s[offset + i];
    char b = suffix[i];
    if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + ('a' - 'A'));
    if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + ('a' - 'A'));
    if (a != b) {
      return false;
    }
  }
  return true;
}

inline bool AsciiEqualsInsensitive(const std::string& a, const char* b) {
  std::size_t i = 0;
  while (i < a.size() && b[i] != '\0') {
    char ca = a[i];
    char cb = b[i];
    if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca + ('a' - 'A'));
    if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb + ('a' - 'A'));
    if (ca != cb) {
      return false;
    }
    ++i;
  }
  return i == a.size() && b[i] == '\0';
}

inline bool IsCriticalBinaryFilename(const std::string& rel_utf8) {
  return AsciiEndsWithInsensitive(rel_utf8, ".exe") ||
         AsciiEndsWithInsensitive(rel_utf8, ".dll") ||
         AsciiEndsWithInsensitive(rel_utf8, ".sig");
}

inline bool IsReservedWindowsDosDeviceName(const std::string& segment) {
  // Trim any trailing dots/spaces and inspect the base name before the first '.'.
  std::size_t end = segment.size();
  while (end > 0 && (segment[end - 1] == '.' || segment[end - 1] == ' ')) {
    --end;
  }
  if (end == 0) {
    return true;
  }
  std::size_t dot = 0;
  while (dot < end && segment[dot] != '.') {
    ++dot;
  }
  std::string stem = segment.substr(0, dot);
  while (!stem.empty() && stem.back() == ' ') {
    stem.pop_back();
  }
  if (stem.empty()) {
    return true;
  }

  for (char& ch : stem) {
    if (ch >= 'a' && ch <= 'z') {
      ch = static_cast<char>(ch - ('a' - 'A'));
    }
  }
  if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL") {
    return true;
  }
  if (stem.size() == 4 &&
      (stem.compare(0, 3, "COM") == 0 || stem.compare(0, 3, "LPT") == 0)) {
    const char d = stem[3];
    if (d >= '1' && d <= '9') {
      return true;
    }
  }
  // Superscript digits ¹ (C2 B9), ² (C2 B2), ³ (C2 B3) in UTF-8 are also DOS-reserved on NTFS.
  if (stem.size() == 5 &&
      (stem.compare(0, 3, "COM") == 0 || stem.compare(0, 3, "LPT") == 0)) {
    const auto b0 = static_cast<std::uint8_t>(stem[3]);
    const auto b1 = static_cast<std::uint8_t>(stem[4]);
    if (b0 == 0xC2u && (b1 == 0xB2u || b1 == 0xB3u || b1 == 0xB9u)) {
      return true;
    }
  }
  return false;
}

inline bool ValidateArchiveRelativePathUtf8(const std::string& rel) {
  if (rel.empty() || rel.size() > kMaxRelativePathBytes) {
    return false;
  }
  if (rel[0] == '/' || rel[0] == '\\' || rel.back() == '/') {
    return false;
  }
  std::size_t seg_start = 0;
  for (std::size_t i = 0; i <= rel.size(); ++i) {
    const bool at_end = (i == rel.size());
    const char ch = at_end ? '/' : rel[i];
    if (!at_end) {
      const auto u = static_cast<unsigned char>(ch);
      if (u < 0x20u || ch == '\\' || ch == ':' || ch == '*' || ch == '?' ||
          ch == '"' || ch == '<' || ch == '>' || ch == '|') {
        return false;
      }
    }
    if (ch == '/') {
      const std::size_t seg_len = i - seg_start;
      if (seg_len == 0) {
        return false;
      }
      if ((seg_len == 1 && rel[seg_start] == '.') ||
          (seg_len == 2 && rel[seg_start] == '.' &&
           rel[seg_start + 1] == '.')) {
        return false;
      }
      const char last_ch = rel[i - 1];
      if (last_ch == '.' || last_ch == ' ') {
        return false;
      }
      const std::string seg = rel.substr(seg_start, seg_len);
      if (IsReservedWindowsDosDeviceName(seg)) {
        return false;
      }
      seg_start = i + 1;
    }
  }
  // Reserve root sentinel files managed exclusively by the portable host stub.
  if (AsciiEqualsInsensitive(rel, ".ready") ||
      AsciiEqualsInsensitive(rel, ".active.lock")) {
    return false;
  }
  return true;
}

inline bool ConstantTimeEqual32(const std::uint8_t a[kSha256Len],
                                const std::uint8_t b[kSha256Len]) {
  std::uint8_t diff = 0;
  for (std::size_t i = 0; i < kSha256Len; ++i) {
    diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

inline bool IsLowerHex64W(const std::wstring& s) {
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

inline std::wstring BytesToLowerHexW(const std::uint8_t* data,
                                     std::size_t len) {
  static constexpr wchar_t kHex[] = L"0123456789abcdef";
  std::wstring out;
  out.reserve(len * 2);
  for (std::size_t i = 0; i < len; ++i) {
    out.push_back(kHex[(data[i] >> 4) & 0xFu]);
    out.push_back(kHex[data[i] & 0xFu]);
  }
  return out;
}

}  // namespace s3nomi_portable

#endif  // S3NOMI_PORTABLE_FORMAT_H_
