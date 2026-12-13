# The Flutter tooling requires that developers have a version of Visual Studio
# installed that includes CMake 3.14 or later. You should not increase this
# version, as doing so will cause the plugin to fail to compile for some
# customers of the plugin.
cmake_minimum_required(VERSION 3.14)
cmake_policy(SET CMP0079 NEW)

# Project-level configuration.
set(PROJECT_NAME "rust_lib_s3nomi_app")
project(${PROJECT_NAME} LANGUAGES CXX)

# Resolve the workspace `rust/` crate deterministically across unresolved
# `.plugin_symlinks/rust_lib_s3nomi_app/windows` junctions, canonicalized plugin
# paths, and top-level `windows/CMakeLists.txt` builds.
if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.19")
  file(REAL_PATH "${CMAKE_CURRENT_LIST_DIR}" _s3nomi_plugin_win_dir)
else()
  get_filename_component(_s3nomi_plugin_win_dir "${CMAKE_CURRENT_LIST_DIR}" REALPATH)
endif()
if(EXISTS "${_s3nomi_plugin_win_dir}/../../rust/Cargo.toml")
  set(S3NOMI_RUST_MANIFEST_DIR "${_s3nomi_plugin_win_dir}/../../rust")
elseif(EXISTS "${CMAKE_SOURCE_DIR}/../rust/Cargo.toml")
  set(S3NOMI_RUST_MANIFEST_DIR "${CMAKE_SOURCE_DIR}/../rust")
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../rust/Cargo.toml")
  set(S3NOMI_RUST_MANIFEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../rust")
else()
  set(S3NOMI_RUST_MANIFEST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../rust")
endif()

include("../cargokit/cmake/cargokit.cmake")
apply_cargokit(${PROJECT_NAME} "${S3NOMI_RUST_MANIFEST_DIR}" rust_lib_s3nomi_app "")

# Build and statically link the standalone 2-of-2 (Ed25519 + ML-DSA-65) detached-library
# verifier (`s3nomi_loader_verify.lib`) directly into `${BINARY_NAME}` so `s3nomi_app.exe`
# verifies `rust_lib_s3nomi_app.dll` against `rust_lib_s3nomi_app.dll.sig` via locked Win32
# handles before `LoadLibraryExW` (`42.1`).
set(S3NOMI_LOADER_VERIFY_TARGET_DIR "${CMAKE_CURRENT_BINARY_DIR}/loader_verify_target")
if(CMAKE_CONFIGURATION_TYPES)
  set(S3NOMI_LOADER_VERIFY_ARCHIVE
    "${S3NOMI_LOADER_VERIFY_TARGET_DIR}/$<IF:$<CONFIG:Debug>,debug,release>/s3nomi_loader_verify.lib"
  )
  set(_s3nomi_lv_cargo_flags "$<$<NOT:$<CONFIG:Debug>>:--release>")
else()
  if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    set(_s3nomi_lv_profile "debug")
    set(_s3nomi_lv_cargo_flags)
  else()
    set(_s3nomi_lv_profile "release")
    set(_s3nomi_lv_cargo_flags "--release")
  endif()
  set(S3NOMI_LOADER_VERIFY_ARCHIVE
    "${S3NOMI_LOADER_VERIFY_TARGET_DIR}/${_s3nomi_lv_profile}/s3nomi_loader_verify.lib"
  )
endif()

add_custom_command(
  OUTPUT
    "${S3NOMI_LOADER_VERIFY_ARCHIVE}"
    "${CMAKE_CURRENT_BINARY_DIR}/_s3nomi_loader_verify_phony_"
  COMMAND cargo build --locked
    --manifest-path "${S3NOMI_RUST_MANIFEST_DIR}/Cargo.toml"
    -p s3nomi_loader_verify
    --target-dir "${S3NOMI_LOADER_VERIFY_TARGET_DIR}"
    ${_s3nomi_lv_cargo_flags}
  WORKING_DIRECTORY "${S3NOMI_RUST_MANIFEST_DIR}"
  COMMENT "Building s3nomi_loader_verify staticlib"
  COMMAND_EXPAND_LISTS
  VERBATIM
)
set_source_files_properties(
  "${CMAKE_CURRENT_BINARY_DIR}/_s3nomi_loader_verify_phony_"
  PROPERTIES SYMBOLIC TRUE
)
add_custom_target("${PROJECT_NAME}_loader_verify"
  DEPENDS "${S3NOMI_LOADER_VERIFY_ARCHIVE}"
)
add_dependencies("${BINARY_NAME}" "${PROJECT_NAME}_loader_verify")

target_link_libraries(${BINARY_NAME} PRIVATE
  "${S3NOMI_LOADER_VERIFY_ARCHIVE}"
  "ws2_32.lib"
  "userenv.lib"
  "advapi32.lib"
  "bcrypt.lib"
  "ntdll.lib"
)

# List of absolute paths to libraries that should be bundled with the plugin.
# This list could contain prebuilt libraries, or libraries created by an
# external build triggered from this build file.
set(rust_lib_s3nomi_app_bundled_libraries
  "${${PROJECT_NAME}_cargokit_lib}"
  PARENT_SCOPE
)
