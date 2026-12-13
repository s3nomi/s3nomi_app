#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>
#include <shellapi.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#include "flutter_window.h"
#include "utils.h"

namespace {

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

// Verifies the bundled Rust FFI DLL loads from the runner directory and exports
// a core FRB symbol before initializing COM or creating any Win32 window.
int RunHeadlessSelfTest() {
  std::wstring exe_path;
  if (!ResolveExecutablePath(&exe_path)) {
    return EXIT_FAILURE;
  }
  const std::size_t slash = exe_path.find_last_of(L"\\/");
  if (slash == std::wstring::npos) {
    std::fwprintf(stderr,
                  L"s3nomi self-test failed: invalid executable path '%ls'\n",
                  exe_path.c_str());
    return EXIT_FAILURE;
  }
  const std::wstring exe_dir = exe_path.substr(0, slash);
  const std::wstring dll_path = exe_dir + L"\\rust_lib_s3nomi_app.dll";

  const DWORD attrs = ::GetFileAttributesW(dll_path.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES ||
      (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    std::fwprintf(
        stderr,
        L"s3nomi self-test failed: missing bundled Rust FFI DLL at '%ls'\n",
        dll_path.c_str());
    return EXIT_FAILURE;
  }

  HMODULE module = ::LoadLibraryExW(
      dll_path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
  if (module == nullptr) {
    std::fwprintf(
        stderr,
        L"s3nomi self-test failed: LoadLibraryExW('%ls') error %lu\n",
        dll_path.c_str(), ::GetLastError());
    return EXIT_FAILURE;
  }

  FARPROC proc = ::GetProcAddress(module, "frb_get_rust_content_hash");
  if (proc == nullptr) {
    std::fwprintf(
        stderr,
        L"s3nomi self-test failed: missing frb_get_rust_content_hash in '%ls' (error %lu)\n",
        dll_path.c_str(), ::GetLastError());
    ::FreeLibrary(module);
    return EXIT_FAILURE;
  }

  using FrbContentHashFn = std::int32_t (*)();
  static_assert(sizeof(FrbContentHashFn) == sizeof(proc),
                "Function pointer size mismatch");
  FrbContentHashFn content_hash_fn = nullptr;
  std::memcpy(&content_hash_fn, &proc, sizeof(content_hash_fn));
  const std::int32_t content_hash = content_hash_fn();

  if (!::FreeLibrary(module)) {
    std::fwprintf(stderr,
                  L"s3nomi self-test failed: FreeLibrary('%ls') error %lu\n",
                  dll_path.c_str(), ::GetLastError());
    return EXIT_FAILURE;
  }

  std::fwprintf(stdout, L"s3nomi self-test ok: %ls (frb_hash=%d)\n",
                dll_path.c_str(), static_cast<int>(content_hash));
  return EXIT_SUCCESS;
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  if (HasCommandLineFlag(L"--s3nomi-self-test")) {
    return RunHeadlessSelfTest();
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  flutter::DartProject project(L"data");

  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(1280, 720);
  if (!window.Create(L"S3nomi", origin, size)) {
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
