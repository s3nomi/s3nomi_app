# The Flutter tooling requires that developers have a version of Visual Studio
# installed that includes CMake 3.14 or later. You should not increase this
# version, as doing so will cause the plugin to fail to compile for some
# customers of the plugin.
cmake_minimum_required(VERSION 3.14)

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

# List of absolute paths to libraries that should be bundled with the plugin.
# This list could contain prebuilt libraries, or libraries created by an
# external build triggered from this build file.
set(rust_lib_s3nomi_app_bundled_libraries
  "${${PROJECT_NAME}_cargokit_lib}"
  PARENT_SCOPE
)
