@echo off
setlocal ENABLEDELAYEDEXPANSION

SET "BASEDIR=%~dp0"

if not exist "%CARGOKIT_TOOL_TEMP_DIR%" (
    mkdir "%CARGOKIT_TOOL_TEMP_DIR%"
    if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!
)
cd /D "%CARGOKIT_TOOL_TEMP_DIR%"
if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!

SET "BUILD_TOOL_PKG_DIR=%BASEDIR%build_tool"
if "%FLUTTER_ROOT%"=="" (
    SET "DART=dart"
) else if exist "%FLUTTER_ROOT%\bin\cache\dart-sdk\bin\dart.exe" (
    SET "DART=%FLUTTER_ROOT%\bin\cache\dart-sdk\bin\dart.exe"
) else (
    SET "DART=%FLUTTER_ROOT%\bin\cache\dart-sdk\bin\dart"
)

set "BUILD_TOOL_PKG_DIR_POSIX=%BUILD_TOOL_PKG_DIR:\=/%"
set "BUILD_TOOL_PKG_DIR_YAML=!BUILD_TOOL_PKG_DIR_POSIX:'=''!"

>pubspec.yaml echo name: build_tool_runner
>>pubspec.yaml echo version: 1.0.0
>>pubspec.yaml echo publish_to: none
>>pubspec.yaml echo.
>>pubspec.yaml echo environment:
>>pubspec.yaml echo   sdk: '^>=3.0.0 ^<4.0.0'
>>pubspec.yaml echo.
>>pubspec.yaml echo dependencies:
>>pubspec.yaml echo   build_tool:
>>pubspec.yaml echo     path: '!BUILD_TOOL_PKG_DIR_YAML!'

if not exist "bin" (
    mkdir "bin"
)
if not exist ".dart_tool" (
    mkdir ".dart_tool"
)

>bin\build_tool_runner.dart echo import 'package:build_tool/build_tool.dart' as build_tool;
>>bin\build_tool_runner.dart echo void main(List^<String^> args) {
>>bin\build_tool_runner.dart echo   build_tool.runMain(args);
>>bin\build_tool_runner.dart echo }

SET "PRECOMPILED=bin\build_tool_runner.dill"

REM To detect changes in package we compare output of DIR /s (recursive),
REM stripping the trailing free-disk-space summary line.
set "PREV_PACKAGE_INFO=.dart_tool\package_info.prev"
set "CUR_PACKAGE_INFO=.dart_tool\package_info.cur"

DIR "%BUILD_TOOL_PKG_DIR%" /s > "%CUR_PACKAGE_INFO%_orig"
findstr /V /C:" bytes free" "%CUR_PACKAGE_INFO%_orig" > "%CUR_PACKAGE_INFO%"
DEL "%CUR_PACKAGE_INFO%_orig" > nul 2>&1

FC /B "%CUR_PACKAGE_INFO%" "%PREV_PACKAGE_INFO%" > nul 2>&1
If !ERRORLEVEL! neq 0 (
    if exist "%PREV_PACKAGE_INFO%" (
        DEL "%PREV_PACKAGE_INFO%"
    )
    MOVE /Y "%CUR_PACKAGE_INFO%" "%PREV_PACKAGE_INFO%" > nul
    if exist "%PRECOMPILED%" (
        DEL "%PRECOMPILED%"
    )
) else (
    if exist "%CUR_PACKAGE_INFO%" (
        DEL "%CUR_PACKAGE_INFO%"
    )
)

if not exist "%PRECOMPILED%" (
    echo Running pub get in "%cd%"
    "%DART%" pub get --no-precompile
    if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!
    "%DART%" compile kernel bin/build_tool_runner.dart
    if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!
)

"%DART%" "%PRECOMPILED%" %*
set "EXIT_CODE=!ERRORLEVEL!"

REM 253 means invalid snapshot version.
If !EXIT_CODE! equ 253 (
    "%DART%" pub get --no-precompile
    if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!
    "%DART%" compile kernel bin/build_tool_runner.dart
    if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!
    "%DART%" "%PRECOMPILED%" %*
    set "EXIT_CODE=!ERRORLEVEL!"
)

exit /b !EXIT_CODE!
