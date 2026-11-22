SET(cargokit_cmake_root "${CMAKE_CURRENT_LIST_DIR}/..")

# Workaround for https://github.com/dart-lang/pub/issues/4010
if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.19")
    file(REAL_PATH "${cargokit_cmake_root}" cargokit_cmake_root)
else()
    get_filename_component(cargokit_cmake_root "${cargokit_cmake_root}" REALPATH)
    if(WIN32)
        # REALPATH prior to CMake 3.19 does not properly resolve symlinks on Windows
        execute_process(
            COMMAND powershell -NoProfile -ExecutionPolicy Bypass -File "${CMAKE_CURRENT_LIST_DIR}/resolve_symlinks.ps1" "${cargokit_cmake_root}"
            RESULT_VARIABLE _cargokit_ps_res
            OUTPUT_VARIABLE _cargokit_ps_out
            OUTPUT_STRIP_TRAILING_WHITESPACE
        )
        if(_cargokit_ps_res EQUAL 0 AND NOT "${_cargokit_ps_out}" STREQUAL "")
            set(cargokit_cmake_root "${_cargokit_ps_out}")
        endif()
    endif()
endif()

# Arguments
# - target: CMAKE target to which rust library is linked
# - manifest_dir: relative path from current folder to directory containing cargo manifest
# - lib_name: cargo package name
# - any_symbol_name: name of any exported symbol from the library.
#                    used on windows to force linking with library.
function(apply_cargokit target manifest_dir lib_name any_symbol_name)

    set(CARGOKIT_LIB_NAME "${lib_name}")
    set(CARGOKIT_LIB_FULL_NAME "${CMAKE_SHARED_MODULE_PREFIX}${CARGOKIT_LIB_NAME}${CMAKE_SHARED_MODULE_SUFFIX}")
    if (CMAKE_CONFIGURATION_TYPES)
        set(CARGOKIT_OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>")
        set(OUTPUT_LIB "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>/${CARGOKIT_LIB_FULL_NAME}")
    else()
        set(CARGOKIT_OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}")
        set(OUTPUT_LIB "${CMAKE_CURRENT_BINARY_DIR}/${CARGOKIT_LIB_FULL_NAME}")
    endif()
    set(CARGOKIT_TEMP_DIR "${CMAKE_CURRENT_BINARY_DIR}/cargokit_build")

    if (FLUTTER_TARGET_PLATFORM)
        set(CARGOKIT_TARGET_PLATFORM "${FLUTTER_TARGET_PLATFORM}")
    elseif (WIN32)
        if (CMAKE_VS_PLATFORM_NAME MATCHES "^(ARM64|arm64)$" OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|aarch64|arm64)$")
            set(CARGOKIT_TARGET_PLATFORM "windows-arm64")
        else()
            set(CARGOKIT_TARGET_PLATFORM "windows-x64")
        endif()
    elseif (UNIX AND NOT APPLE)
        if (CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
            set(CARGOKIT_TARGET_PLATFORM "linux-arm64")
        elseif (CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv64")
            set(CARGOKIT_TARGET_PLATFORM "linux-riscv64")
        else()
            set(CARGOKIT_TARGET_PLATFORM "linux-x64")
        endif()
    else()
        set(CARGOKIT_TARGET_PLATFORM "windows-x64")
    endif()
    set(CARGOKIT_OHOS_SDK_HOME $ENV{OHOS_SDK_HOME})

    if (IS_ABSOLUTE "${manifest_dir}")
        set(CARGOKIT_MANIFEST_PATH "${manifest_dir}")
    else()
        set(CARGOKIT_MANIFEST_PATH "${CMAKE_CURRENT_SOURCE_DIR}/${manifest_dir}")
    endif()

    set(CARGOKIT_ENV
        "CARGOKIT_CMAKE=${CMAKE_COMMAND}"
        "CARGOKIT_CONFIGURATION=$<CONFIG>"
        "CARGOKIT_MANIFEST_DIR=${CARGOKIT_MANIFEST_PATH}"
        "CARGOKIT_TARGET_TEMP_DIR=${CARGOKIT_TEMP_DIR}"
        "CARGOKIT_OUTPUT_DIR=${CARGOKIT_OUTPUT_DIR}"
        "CARGOKIT_TARGET_PLATFORM=${CARGOKIT_TARGET_PLATFORM}"
        "CARGOKIT_TOOL_TEMP_DIR=${CARGOKIT_TEMP_DIR}/tool"
        "CARGOKIT_ROOT_PROJECT_DIR=${CMAKE_SOURCE_DIR}"
        "CARGOKIT_OHOS_SDK_HOME=${CARGOKIT_OHOS_SDK_HOME}"
    )

    if (WIN32)
        set(SCRIPT_EXTENSION ".cmd")
        set(IMPORT_LIB_EXTENSION ".lib")
    elseif (CARGOKIT_TARGET_PLATFORM STREQUAL "ohos-arm64"
         OR CARGOKIT_TARGET_PLATFORM STREQUAL "ohos-arm"
         OR CARGOKIT_TARGET_PLATFORM STREQUAL "ohos-x64")
                if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Windows")
                    set(SCRIPT_EXTENSION ".cmd")
                else()
                    set(SCRIPT_EXTENSION ".sh")
                    execute_process(COMMAND chmod +x "${cargokit_cmake_root}/run_build_tool${SCRIPT_EXTENSION}")
                endif()
                set(IMPORT_LIB_EXTENSION "")
    else()
        set(SCRIPT_EXTENSION ".sh")
        set(IMPORT_LIB_EXTENSION "")
        execute_process(COMMAND chmod +x "${cargokit_cmake_root}/run_build_tool${SCRIPT_EXTENSION}")
    endif()

    # Using generators in custom command is only supported in CMake 3.20+
    if (CMAKE_CONFIGURATION_TYPES AND ${CMAKE_VERSION} VERSION_LESS "3.20.0")
        foreach(CONFIG IN LISTS CMAKE_CONFIGURATION_TYPES)
            add_custom_command(
                OUTPUT
                "${CMAKE_CURRENT_BINARY_DIR}/${CONFIG}/${CARGOKIT_LIB_FULL_NAME}"
                "${CMAKE_CURRENT_BINARY_DIR}/_phony_"
                COMMAND ${CMAKE_COMMAND} -E env ${CARGOKIT_ENV}
                "${cargokit_cmake_root}/run_build_tool${SCRIPT_EXTENSION}" build-cmake
                VERBATIM
            )
        endforeach()
    elseif (CARGOKIT_TARGET_PLATFORM STREQUAL "ohos-arm64"
             OR CARGOKIT_TARGET_PLATFORM STREQUAL "ohos-arm"
             OR CARGOKIT_TARGET_PLATFORM STREQUAL "ohos-x64")
             set(SOURCE_LIB "../../ohos/.cxx/default/default/debug/${OHOS_ARCH}/lib${PROJECT_NAME}.so")
             set(DEST_LIB "${TARGET_LIB_DIR}/lib${PROJECT_NAME}.so")
             add_custom_command(
                 OUTPUT
                 ${OUTPUT_LIB}
                 "${CMAKE_CURRENT_BINARY_DIR}/_phony_"
                 COMMAND ${CMAKE_COMMAND} -E env ${CARGOKIT_ENV}
                 "${cargokit_cmake_root}/run_build_tool${SCRIPT_EXTENSION}" build-cmake
                 COMMAND ${CMAKE_COMMAND} -E copy ${OUTPUT_LIB} ${DEST_LIB}
                 COMMENT "Building and copying ${OUTPUT_LIB} to ${DEST_LIB}"
                 VERBATIM
               )
    else()
        add_custom_command(
            OUTPUT
            ${OUTPUT_LIB}
            "${CMAKE_CURRENT_BINARY_DIR}/_phony_"
            COMMAND ${CMAKE_COMMAND} -E env ${CARGOKIT_ENV}
            "${cargokit_cmake_root}/run_build_tool${SCRIPT_EXTENSION}" build-cmake
            VERBATIM
        )
    endif()


    set_source_files_properties("${CMAKE_CURRENT_BINARY_DIR}/_phony_" PROPERTIES SYMBOLIC TRUE)

    if (TARGET ${target})
        # If we have actual cmake target provided create target and make existing
        # target depend on it
        add_custom_target("${target}_cargokit" DEPENDS ${OUTPUT_LIB})
        add_dependencies("${target}" "${target}_cargokit")
        target_link_libraries("${target}" PRIVATE "${OUTPUT_LIB}${IMPORT_LIB_EXTENSION}")
        if(WIN32)
            target_link_options(${target} PRIVATE "/INCLUDE:${any_symbol_name}")
        endif()
    else()
        # Otherwise (FFI) just use ALL to force building always
        add_custom_target("${target}_cargokit" ALL DEPENDS ${OUTPUT_LIB})
    endif()

    # Allow adding the output library to plugin bundled libraries
    set("${target}_cargokit_lib" ${OUTPUT_LIB} PARENT_SCOPE)

endfunction()
