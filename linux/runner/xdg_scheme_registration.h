#ifndef RUNNER_XDG_SCHEME_REGISTRATION_H_
#define RUNNER_XDG_SCHEME_REGISTRATION_H_

#include <string>

namespace s3nomi_xdg {

constexpr const char* kDesktopFileId = "com.s3nomi.app.desktop";
constexpr const char* kIconFileName = "com.s3nomi.app.png";
constexpr const char* kSchemeMimeType = "x-scheme-handler/s3nomi";

// Formats a Freedesktop Desktop Entry v1.5 Exec= value for `handler_exe_path`
// with a trailing unquoted `%u` argument placeholder. Returns an empty string
// if the path is empty, relative, or contains control characters.
std::string EscapeDesktopExecPath(const std::string& handler_exe_path);

// Builds the full com.s3nomi.app.desktop content pointing Exec= to
// `handler_exe_path`. Returns an empty string if `handler_exe_path` is invalid.
std::string BuildDesktopEntryContent(const std::string& handler_exe_path);

// Returns true when `path` points inside an ephemeral AppImage FUSE mount or
// extraction cache directory.
bool IsEphemeralAppImageMountOrCache(const std::string& path);

// Returns true when `path` appears to be a temporary or local dev build path.
bool IsDevBuildOrTempPath(const std::string& path);

// Returns true when `content` maps `scheme_key` to `desktop_id` as the default
// handler under the `[Default Applications]` section of mimeapps.list.
bool MimeAppsMapsSchemeToDesktop(const std::string& content,
                                 const std::string& scheme_key,
                                 const std::string& desktop_id);

// Returns updated mimeapps.list content with `scheme_key=desktop_id` set under
// `[Default Applications]`, preserving all other sections and entries.
std::string UpsertMimeAppsDefault(const std::string& existing_content,
                                  const std::string& scheme_key,
                                  const std::string& desktop_id);

// Registers the current executable/AppImage for `x-scheme-handler/s3nomi`
// inside the explicit `data_home` and `config_home` directories.
// Idempotent: performs zero writes and spawns zero subprocesses when already
// up to date. Refuses symlinks along XDG-owned paths and rejects control chars.
bool RegisterLinuxUriSchemeHandlerWithPaths(
    const std::string& handler_exe_path,
    const std::string& icon_src_path,
    const std::string& data_home,
    const std::string& config_home,
    bool run_external_tools);

// Startup entrypoint invoked from main() after bundled Rust library checks.
// Skips safely when running as root, under tests/opt-out env vars, or from an
// ephemeral/dev build path.
bool RegisterLinuxUriSchemeHandler(bool run_external_tools = true);

}  // namespace s3nomi_xdg

#endif  // RUNNER_XDG_SCHEME_REGISTRATION_H_
