cmake_minimum_required(VERSION 3.14)
project(s3nomi_portable_stub LANGUAGES CXX)

add_executable(s3nomi_portable_stub WIN32
  "portable_main.cpp"
  "${CMAKE_SOURCE_DIR}/runner/Runner.rc"
  "${CMAKE_SOURCE_DIR}/runner/runner.exe.manifest"
)
apply_standard_settings(s3nomi_portable_stub)
target_compile_definitions(s3nomi_portable_stub PRIVATE "NOMINMAX")
if(DEFINED FLUTTER_VERSION AND NOT "${FLUTTER_VERSION}" STREQUAL "")
  target_compile_definitions(s3nomi_portable_stub PRIVATE "FLUTTER_VERSION=\"${FLUTTER_VERSION}\"")
endif()
if(DEFINED FLUTTER_VERSION_MAJOR AND NOT "${FLUTTER_VERSION_MAJOR}" STREQUAL "" AND
   DEFINED FLUTTER_VERSION_MINOR AND NOT "${FLUTTER_VERSION_MINOR}" STREQUAL "" AND
   DEFINED FLUTTER_VERSION_PATCH AND NOT "${FLUTTER_VERSION_PATCH}" STREQUAL "" AND
   DEFINED FLUTTER_VERSION_BUILD AND NOT "${FLUTTER_VERSION_BUILD}" STREQUAL "")
  target_compile_definitions(s3nomi_portable_stub PRIVATE
    "FLUTTER_VERSION_MAJOR=${FLUTTER_VERSION_MAJOR}"
    "FLUTTER_VERSION_MINOR=${FLUTTER_VERSION_MINOR}"
    "FLUTTER_VERSION_PATCH=${FLUTTER_VERSION_PATCH}"
    "FLUTTER_VERSION_BUILD=${FLUTTER_VERSION_BUILD}"
  )
endif()
target_include_directories(s3nomi_portable_stub PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CMAKE_SOURCE_DIR}/runner"
)
target_link_libraries(s3nomi_portable_stub PRIVATE
  "advapi32.lib"
  "bcrypt.lib"
  "cabinet.lib"
  "ole32.lib"
  "shell32.lib"
)

add_executable(s3nomi_pack_portable_exe
  "pack_portable_exe.cpp"
)
apply_standard_settings(s3nomi_pack_portable_exe)
target_compile_definitions(s3nomi_pack_portable_exe PRIVATE "NOMINMAX")
target_include_directories(s3nomi_pack_portable_exe PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}"
)
target_link_libraries(s3nomi_pack_portable_exe PRIVATE
  "bcrypt.lib"
  "cabinet.lib"
)

set_target_properties(s3nomi_portable_stub s3nomi_pack_portable_exe PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/runner/$<CONFIG>"
)
