#include <windows.h>
#include <bcrypt.h>
#include <compressapi.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>

#include "portable_format.h"

namespace {

struct CollectedFile {
  std::string rel_utf8;
  std::wstring full_path;
  std::uint64_t size = 0;
  std::uint8_t flags = 0;
};

bool WideToUtf8(const std::wstring& wide, std::string* out_utf8) {
  if (wide.empty()) {
    out_utf8->clear();
    return true;
  }
  const int needed = ::WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(),
      static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
  if (needed <= 0) {
    return false;
  }
  out_utf8->resize(static_cast<std::size_t>(needed));
  const int written = ::WideCharToMultiByte(
      CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(),
      static_cast<int>(wide.size()), out_utf8->data(), needed, nullptr,
      nullptr);
  return written == needed;
}

bool ComputeSha256(const std::uint8_t* data, std::size_t size,
                   std::uint8_t out_hash[s3nomi_portable::kSha256Len]) {
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) <
      0) {
    return false;
  }
  DWORD obj_len = 0;
  DWORD cb = 0;
  if (::BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len),
                          &cb, 0) < 0 ||
      obj_len == 0) {
    ::BCryptCloseAlgorithmProvider(alg, 0);
    return false;
  }
  std::vector<std::uint8_t> obj(obj_len);
  BCRYPT_HASH_HANDLE hash = nullptr;
  if (::BCryptCreateHash(alg, &hash, obj.data(), static_cast<ULONG>(obj.size()),
                         nullptr, 0, 0) < 0) {
    ::BCryptCloseAlgorithmProvider(alg, 0);
    return false;
  }
  bool ok = true;
  std::size_t off = 0;
  constexpr std::size_t kChunk = 64u * 1024u * 1024u;
  while (off < size) {
    const std::size_t take = (size - off) > kChunk ? kChunk : (size - off);
    if (::BCryptHashData(hash, const_cast<PUCHAR>(data + off),
                         static_cast<ULONG>(take), 0) < 0) {
      ok = false;
      break;
    }
    off += take;
  }
  if (ok) {
    ok = (::BCryptFinishHash(hash, out_hash, s3nomi_portable::kSha256Len, 0) >=
          0);
  }
  ::BCryptDestroyHash(hash);
  ::BCryptCloseAlgorithmProvider(alg, 0);
  return ok;
}

bool ShouldSkipFilename(const std::string& rel_utf8) {
  if (s3nomi_portable::AsciiEndsWithInsensitive(rel_utf8, ".pdb") ||
      s3nomi_portable::AsciiEndsWithInsensitive(rel_utf8, ".exp") ||
      s3nomi_portable::AsciiEndsWithInsensitive(rel_utf8, ".lib") ||
      s3nomi_portable::AsciiEndsWithInsensitive(rel_utf8, ".tmp")) {
    return true;
  }
  const std::size_t slash = rel_utf8.find_last_of('/');
  const std::string base =
      (slash == std::string::npos) ? rel_utf8 : rel_utf8.substr(slash + 1);
  if (_stricmp(base.c_str(), "s3nomi_portable_stub.exe") == 0 ||
      _stricmp(base.c_str(), "s3nomi_pack_portable_exe.exe") == 0) {
    return true;
  }
  return false;
}

bool NormalizeFullPathLower(const std::wstring& path, std::wstring* out) {
  DWORD needed = ::GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
  if (needed == 0) {
    return false;
  }
  std::wstring buf(needed, L'\0');
  DWORD got = ::GetFullPathNameW(path.c_str(), needed, buf.data(), nullptr);
  if (got == 0 || got >= needed) {
    return false;
  }
  buf.resize(got);
  for (wchar_t& ch : buf) {
    ch = static_cast<wchar_t>(std::towlower(ch));
  }
  *out = std::move(buf);
  return true;
}

bool WalkBundleDir(const std::wstring& cur_dir, const std::string& rel_prefix,
                   const std::wstring& skip_output_full_lower,
                   std::vector<CollectedFile>* out_files) {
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
    std::string name_utf8;
    if (!WideToUtf8(fd.cFileName, &name_utf8)) {
      ok = false;
      break;
    }
    const std::string rel =
        rel_prefix.empty() ? name_utf8 : (rel_prefix + "/" + name_utf8);
    const std::wstring full = cur_dir + L"\\" + fd.cFileName;

    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      std::fwprintf(stderr, L"Skipping reparse point: %ls\n", full.c_str());
      continue;
    }
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      if (!WalkBundleDir(full, rel, skip_output_full_lower, out_files)) {
        ok = false;
        break;
      }
      continue;
    }
    if (ShouldSkipFilename(rel)) {
      continue;
    }
    std::wstring norm_full;
    if (NormalizeFullPathLower(full, &norm_full) &&
        norm_full == skip_output_full_lower) {
      continue;
    }
    if (!s3nomi_portable::ValidateArchiveRelativePathUtf8(rel)) {
      std::fwprintf(stderr, L"Invalid relative path in bundle: %hs\n",
                    rel.c_str());
      ok = false;
      break;
    }
    const std::uint64_t fsize =
        (static_cast<std::uint64_t>(fd.nFileSizeHigh) << 32) |
        static_cast<std::uint64_t>(fd.nFileSizeLow);
    if (fsize > s3nomi_portable::kMaxSingleFileBytes) {
      std::fwprintf(stderr, L"Bundle file too large: %ls\n", full.c_str());
      ok = false;
      break;
    }
    CollectedFile entry;
    entry.rel_utf8 = rel;
    entry.full_path = full;
    entry.size = fsize;
    entry.flags = s3nomi_portable::IsCriticalBinaryFilename(rel)
                      ? s3nomi_portable::kEntryFlagCriticalHash
                      : 0;
    out_files->push_back(std::move(entry));
  } while (::FindNextFileW(find, &fd));
  if (ok && ::GetLastError() != ERROR_NO_MORE_FILES) {
    ok = false;
  }
  ::FindClose(find);
  return ok;
}

bool ReadWholeFile(const std::wstring& path, std::uint64_t expected_size,
                   std::vector<std::uint8_t>* out) {
  HANDLE h = ::CreateFileW(
      path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    return false;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  LARGE_INTEGER li_size{};
  if (!::GetFileInformationByHandle(h, &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
      !::GetFileSizeEx(h, &li_size) || li_size.QuadPart < 0 ||
      static_cast<std::uint64_t>(li_size.QuadPart) != expected_size) {
    ::CloseHandle(h);
    return false;
  }
  out->resize(static_cast<std::size_t>(expected_size));
  std::uint64_t offset = 0;
  constexpr std::uint64_t kChunk = 4ULL * 1024ULL * 1024ULL;
  bool ok = true;
  while (offset < expected_size) {
    const DWORD want = static_cast<DWORD>(
        (expected_size - offset) > kChunk ? kChunk : (expected_size - offset));
    DWORD got = 0;
    if (!::ReadFile(h, out->data() + offset, want, &got, nullptr) ||
        got != want) {
      ok = false;
      break;
    }
    offset += got;
  }
  if (ok) {
    std::uint8_t extra = 0;
    DWORD extra_got = 0;
    if (!::ReadFile(h, &extra, 1, &extra_got, nullptr) || extra_got != 0) {
      ok = false;
    }
  }
  ::CloseHandle(h);
  return ok;
}

bool CompressLzms(const std::uint8_t* raw, std::size_t raw_size,
                  std::vector<std::uint8_t>* out_comp) {
  COMPRESSOR_HANDLE comp = nullptr;
  if (!::CreateCompressor(COMPRESS_ALGORITHM_LZMS, nullptr, &comp)) {
    return false;
  }
  SIZE_T needed = 0;
  (void)::Compress(comp, raw, raw_size, nullptr, 0, &needed);
  if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed == 0) {
    ::CloseCompressor(comp);
    return false;
  }
  out_comp->resize(needed);
  SIZE_T produced = 0;
  const BOOL ok = ::Compress(comp, raw, raw_size, out_comp->data(),
                             out_comp->size(), &produced);
  ::CloseCompressor(comp);
  if (!ok || produced == 0) {
    return false;
  }
  out_comp->resize(produced);
  return true;
}

bool EnsureParentDirExists(const std::wstring& file_path) {
  const std::size_t sep = file_path.find_last_of(L"\\/");
  if (sep == std::wstring::npos) {
    return true;
  }
  const std::wstring parent = file_path.substr(0, sep);
  std::size_t pos = 0;
  if (parent.size() >= 3 && parent[1] == L':' &&
      (parent[2] == L'\\' || parent[2] == L'/')) {
    pos = 3;
  }
  while (pos < parent.size()) {
    const std::size_t next = parent.find_first_of(L"\\/", pos);
    const std::wstring prefix =
        (next == std::wstring::npos) ? parent : parent.substr(0, next);
    if (!prefix.empty()) {
      const DWORD attrs = ::GetFileAttributesW(prefix.c_str());
      if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (!::CreateDirectoryW(prefix.c_str(), nullptr) &&
            ::GetLastError() != ERROR_ALREADY_EXISTS) {
          return false;
        }
      }
    }
    if (next == std::wstring::npos) {
      break;
    }
    pos = next + 1;
  }
  return true;
}

bool HasRequiredEntry(const std::vector<CollectedFile>& files,
                      const char* required_rel) {
  for (const CollectedFile& f : files) {
    if (f.rel_utf8 == required_rel) {
      return true;
    }
  }
  return false;
}

}  // namespace

int wmain(int argc, wchar_t* argv[]) {
  if (argc != 4) {
    std::fwprintf(
        stderr,
        L"Usage: s3nomi_pack_portable_exe <release_bundle_dir> <stub_exe_path> <output_single_exe_path>\n");
    return EXIT_FAILURE;
  }
  const std::wstring bundle_dir = argv[1];
  const std::wstring stub_exe = argv[2];
  const std::wstring output_exe = argv[3];

  std::wstring norm_output_lower;
  if (!NormalizeFullPathLower(output_exe, &norm_output_lower)) {
    std::fwprintf(stderr, L"Failed resolving output path: %ls\n",
                  output_exe.c_str());
    return EXIT_FAILURE;
  }

  std::vector<CollectedFile> files;
  if (!WalkBundleDir(bundle_dir, "", norm_output_lower, &files)) {
    std::fwprintf(stderr, L"Failed enumerating bundle directory: %ls\n",
                  bundle_dir.c_str());
    return EXIT_FAILURE;
  }

  std::sort(files.begin(), files.end(),
            [](const CollectedFile& a, const CollectedFile& b) {
              return a.rel_utf8 < b.rel_utf8;
            });

  for (const char* req : {"s3nomi_app.exe", "rust_lib_s3nomi_app.dll",
                          "flutter_windows.dll", "data/icudtl.dat"}) {
    if (!HasRequiredEntry(files, req)) {
      std::fwprintf(stderr, L"Required bundle file missing: %hs\n", req);
      return EXIT_FAILURE;
    }
  }

  if (files.size() > s3nomi_portable::kMaxArchiveEntries) {
    std::fwprintf(stderr, L"Bundle exceeds max entry count (%zu)\n",
                  files.size());
    return EXIT_FAILURE;
  }

  std::uint64_t total_payload = 0;
  for (const CollectedFile& f : files) {
    total_payload += f.size;
    if (total_payload > s3nomi_portable::kMaxTotalPayloadBytes) {
      std::fwprintf(stderr, L"Bundle exceeds max total payload size\n");
      return EXIT_FAILURE;
    }
  }

  std::string archive;
  archive.append(reinterpret_cast<const char*>(s3nomi_portable::kArchiveMagic),
                 sizeof(s3nomi_portable::kArchiveMagic));
  s3nomi_portable::AppendU32LE(&archive,
                               static_cast<std::uint32_t>(files.size()));
  s3nomi_portable::AppendU64LE(&archive, total_payload);

  for (const CollectedFile& f : files) {
    std::vector<std::uint8_t> content;
    if (!ReadWholeFile(f.full_path, f.size, &content)) {
      std::fwprintf(stderr, L"Failed reading bundle file: %ls\n",
                    f.full_path.c_str());
      return EXIT_FAILURE;
    }
    std::uint8_t sha[s3nomi_portable::kSha256Len] = {};
    if (!ComputeSha256(content.data(), content.size(), sha)) {
      std::fwprintf(stderr, L"SHA-256 failed for: %ls\n", f.full_path.c_str());
      return EXIT_FAILURE;
    }
    s3nomi_portable::AppendU16LE(
        &archive, static_cast<std::uint16_t>(f.rel_utf8.size()));
    s3nomi_portable::AppendU64LE(&archive, f.size);
    archive.append(reinterpret_cast<const char*>(sha), sizeof(sha));
    archive.push_back(static_cast<char>(f.flags));
    archive.append(f.rel_utf8);
    if (!content.empty()) {
      archive.append(reinterpret_cast<const char*>(content.data()),
                     content.size());
    }
  }

  std::vector<std::uint8_t> compressed;
  if (!CompressLzms(reinterpret_cast<const std::uint8_t*>(archive.data()),
                    archive.size(), &compressed)) {
    std::fwprintf(stderr, L"LZMS compression failed (err=%lu)\n",
                  ::GetLastError());
    return EXIT_FAILURE;
  }

  std::uint8_t outer_sha[s3nomi_portable::kSha256Len] = {};
  if (!ComputeSha256(compressed.data(), compressed.size(), outer_sha)) {
    std::fwprintf(stderr, L"Failed hashing compressed portable archive\n");
    return EXIT_FAILURE;
  }

  if (!EnsureParentDirExists(output_exe)) {
    std::fwprintf(stderr, L"Failed creating output directory for: %ls\n",
                  output_exe.c_str());
    return EXIT_FAILURE;
  }
  if (!::CopyFileW(stub_exe.c_str(), output_exe.c_str(), FALSE)) {
    std::fwprintf(stderr, L"Failed copying stub '%ls' to '%ls' (err=%lu)\n",
                  stub_exe.c_str(), output_exe.c_str(), ::GetLastError());
    return EXIT_FAILURE;
  }

  HANDLE upd = ::BeginUpdateResourceW(output_exe.c_str(), FALSE);
  if (upd == nullptr) {
    std::fwprintf(stderr, L"BeginUpdateResourceW failed (err=%lu)\n",
                  ::GetLastError());
    (void)::DeleteFileW(output_exe.c_str());
    return EXIT_FAILURE;
  }
  const WORD lang_id = MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL);
  if (!::UpdateResourceW(
          upd, RT_RCDATA,
          MAKEINTRESOURCEW(s3nomi_portable::kPortablePayloadResourceId), lang_id,
          compressed.data(), static_cast<DWORD>(compressed.size())) ||
      !::UpdateResourceW(
          upd, RT_RCDATA,
          MAKEINTRESOURCEW(s3nomi_portable::kPortableDigestResourceId), lang_id,
          outer_sha, static_cast<DWORD>(sizeof(outer_sha)))) {
    std::fwprintf(stderr, L"UpdateResourceW failed (err=%lu)\n",
                  ::GetLastError());
    (void)::EndUpdateResourceW(upd, TRUE);
    (void)::DeleteFileW(output_exe.c_str());
    return EXIT_FAILURE;
  }
  if (!::EndUpdateResourceW(upd, FALSE)) {
    std::fwprintf(stderr, L"EndUpdateResourceW failed (err=%lu)\n",
                  ::GetLastError());
    (void)::DeleteFileW(output_exe.c_str());
    return EXIT_FAILURE;
  }

  const std::wstring sha_hex =
      s3nomi_portable::BytesToLowerHexW(outer_sha, sizeof(outer_sha));
  std::wprintf(
      L"Packed %zu files (%llu raw bytes -> %zu LZMS bytes, sha256=%ls) into %ls\n",
      files.size(), static_cast<unsigned long long>(total_payload),
      compressed.size(), sha_hex.c_str(), output_exe.c_str());
  return EXIT_SUCCESS;
}
