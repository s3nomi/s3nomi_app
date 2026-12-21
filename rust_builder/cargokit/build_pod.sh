#!/bin/sh
set -e

BASEDIR=$(dirname "$0")

# Workaround for https://github.com/dart-lang/pub/issues/4010
BASEDIR=$(cd "$BASEDIR" && pwd -P)

# Remove Xcode SDK from PATH; otherwise Dart tool kernel compilation can pick up Xcode's toolchains.
NEW_PATH=$(printf '%s' "$PATH" | tr ":" "\n" | grep -v "Contents/Developer/" | tr "\n" ":")
export PATH="${NEW_PATH%:}"

# Platform name (macosx, iphoneos, iphonesimulator)
export CARGOKIT_DARWIN_PLATFORM_NAME="$PLATFORM_NAME"

# Active architectures (arm64, x86_64), space separated.
export CARGOKIT_DARWIN_ARCHS="$ARCHS"

# Forward minimum OS deployment targets so Rust C/sys crates link cleanly without SDK mismatch warnings.
if [ "$PLATFORM_NAME" = "macosx" ]; then
  export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-12.0}"
elif [ "$PLATFORM_NAME" = "iphoneos" ] || [ "$PLATFORM_NAME" = "iphonesimulator" ]; then
  export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"
fi

# Current build configuration (Debug, Profile, Release)
export CARGOKIT_CONFIGURATION="$CONFIGURATION"

# Path to directory containing Cargo.toml.
export CARGOKIT_MANIFEST_DIR="$PODS_TARGET_SRCROOT/$1"

# Temporary directory for build artifacts.
export CARGOKIT_TARGET_TEMP_DIR="$TARGET_TEMP_DIR"

# Output directory for final artifacts.
export CARGOKIT_OUTPUT_DIR="$PODS_CONFIGURATION_BUILD_DIR/$PRODUCT_NAME"

# Directory to store built tool artifacts.
export CARGOKIT_TOOL_TEMP_DIR="$TARGET_TEMP_DIR/build_tool"

# Directory inside root project. Not necessarily the top level directory of root project.
export CARGOKIT_ROOT_PROJECT_DIR="$SRCROOT"

for path in \
  "$PODS_ROOT/../Flutter/ephemeral/flutter_export_environment.sh" \
  "$PODS_ROOT/../Flutter/flutter_export_environment.sh"
do
  if [ -f "$path" ]; then
    . "$path"
  fi
done

# Clear Xcode's exported SDKROOT so host proc-macro/build.rs compilation links against the macOS SDK
# while target crates resolve macosx/iphoneos/iphonesimulator SDKs cleanly via xcrun.
unset SDKROOT

sh "$BASEDIR/run_build_tool.sh" build-pod "$@" || {
  rc=$?
  echo "error: Cargokit build_pod.sh failed (exit $rc) for ${PLATFORM_NAME:-darwin} (${ARCHS:-unknown})" >&2
  exit "$rc"
}

# Make a symlink from built framework to phony file, which will be used as input to
# build script. This should force rebuild (podspec currently doesn't support alwaysOutOfDate
# attribute on custom build phase)
ln -fs "$OBJROOT/XCBuildData/build.db" "${BUILT_PRODUCTS_DIR}/cargokit_phony"
ln -fs "${BUILT_PRODUCTS_DIR}/${EXECUTABLE_PATH}" "${BUILT_PRODUCTS_DIR}/cargokit_phony_out"
