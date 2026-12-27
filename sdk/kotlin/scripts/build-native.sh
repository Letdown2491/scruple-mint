#!/usr/bin/env bash
set -euo pipefail

# Build Rust `scruple-cash-ffi` native libraries and regenerate UniFFI Kotlin bindings.
#
# Usage:
#   ./sdk/kotlin/scripts/build-native.sh [jvm|android|bindings|all] [--debug|--release] [--abis arm64-v8a,armeabi-v7a,x86_64,x86] [--api 24]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$SDK_DIR/../.." && pwd)"

MODE="${1:-all}"
if [[ $# -gt 0 ]]; then shift; fi

PROFILE="release"
CARGO_PROFILE_FLAG="--release"
ANDROID_ABIS="arm64-v8a,armeabi-v7a,x86_64"
ANDROID_API="24"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug)
      PROFILE="debug"
      CARGO_PROFILE_FLAG=""
      shift
      ;;
    --release)
      PROFILE="release"
      CARGO_PROFILE_FLAG="--release"
      shift
      ;;
    --abis)
      ANDROID_ABIS="$2"
      shift 2
      ;;
    --api)
      ANDROID_API="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

GENERATED_DIR="$SDK_DIR/scruple-cash-core/src/generated/kotlin"
JNI_LIBS_DIR="$SDK_DIR/scruple-cash-android/src/main/jniLibs"
JVM_RESOURCES_DIR="$SDK_DIR/scruple-cash-core/src/main/resources"
UNIFFI_CONFIG="$REPO_ROOT/crates/scruple-cash-ffi/uniffi.toml"

detect_host_lib() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      HOST_LIB_NAME="libscruple_cash_ffi.so"
      case "$arch" in
        x86_64)  JNA_PREFIX="linux-x86-64" ;;
        aarch64) JNA_PREFIX="linux-aarch64" ;;
        *)       JNA_PREFIX="linux-$arch" ;;
      esac
      NDK_HOST_TAG="linux-x86_64"
      ;;
    Darwin)
      HOST_LIB_NAME="libscruple_cash_ffi.dylib"
      case "$arch" in
        arm64)   JNA_PREFIX="darwin-aarch64" ;;
        x86_64)  JNA_PREFIX="darwin-x86-64" ;;
        *)       JNA_PREFIX="darwin-$arch" ;;
      esac
      NDK_HOST_TAG="darwin-x86_64"
      ;;
    *)
      HOST_LIB_NAME="scruple_cash_ffi.dll"
      JNA_PREFIX="win32-x86-64"
      NDK_HOST_TAG="windows-x86_64"
      ;;
  esac
}

detect_ndk() {
  if [[ -n "${ANDROID_NDK_HOME:-}" && -d "$ANDROID_NDK_HOME" ]]; then
    echo "$ANDROID_NDK_HOME"
    return
  fi
  if [[ -n "${ANDROID_NDK_ROOT:-}" && -d "$ANDROID_NDK_ROOT" ]]; then
    echo "$ANDROID_NDK_ROOT"
    return
  fi
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
  if [[ -d "$sdk/ndk" ]]; then
    local latest
    latest="$(ls -1 "$sdk/ndk" | sort -V | tail -n 1)"
    if [[ -n "$latest" && -d "$sdk/ndk/$latest" ]]; then
      echo "$sdk/ndk/$latest"
      return
    fi
  fi
  echo ""
}

build_jvm() {
  echo "==> Building host JVM native library ($PROFILE)..."
  (cd "$REPO_ROOT" && cargo build -p scruple-cash-ffi $CARGO_PROFILE_FLAG)
  local src="$REPO_ROOT/target/$PROFILE/$HOST_LIB_NAME"
  mkdir -p "$JVM_RESOURCES_DIR/$JNA_PREFIX"
  cp "$src" "$JVM_RESOURCES_DIR/$JNA_PREFIX/$HOST_LIB_NAME"
  echo "    Copied -> $JVM_RESOURCES_DIR/$JNA_PREFIX/$HOST_LIB_NAME"
}

generate_bindings() {
  local lib_path="$1"
  echo "==> Generating UniFFI Kotlin bindings from $lib_path..."
  rm -rf "$GENERATED_DIR"
  mkdir -p "$GENERATED_DIR"
  (cd "$REPO_ROOT" && cargo run -p scruple-cash-ffi --features bindgen --bin uniffi-bindgen -- \
    generate \
    --library "$lib_path" \
    --language kotlin \
    --config "$UNIFFI_CONFIG" \
    --no-format \
    --out-dir "$GENERATED_DIR")
  echo "    Generated -> $GENERATED_DIR"
}

build_android() {
  local ndk_dir
  ndk_dir="$(detect_ndk)"
  if [[ -z "$ndk_dir" ]]; then
    echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME or install NDK via Android Studio." >&2
    exit 1
  fi
  local toolchain="$ndk_dir/toolchains/llvm/prebuilt/$NDK_HOST_TAG/bin"
  echo "==> Using Android NDK: $ndk_dir (API $ANDROID_API, profile $PROFILE)"

  IFS=',' read -ra ABIS <<< "$ANDROID_ABIS"
  for abi in "${ABIS[@]}"; do
    local rust_target clang_prefix cargo_env_target
    case "$abi" in
      arm64-v8a)
        rust_target="aarch64-linux-android"
        clang_prefix="aarch64-linux-android${ANDROID_API}"
        cargo_env_target="AARCH64_LINUX_ANDROID"
        ;;
      armeabi-v7a)
        rust_target="armv7-linux-androideabi"
        clang_prefix="armv7a-linux-androideabi${ANDROID_API}"
        cargo_env_target="ARMV7_LINUX_ANDROIDEABI"
        ;;
      x86_64)
        rust_target="x86_64-linux-android"
        clang_prefix="x86_64-linux-android${ANDROID_API}"
        cargo_env_target="X86_64_LINUX_ANDROID"
        ;;
      x86)
        rust_target="i686-linux-android"
        clang_prefix="i686-linux-android${ANDROID_API}"
        cargo_env_target="I686_LINUX_ANDROID"
        ;;
      *)
        echo "ERROR: Unsupported Android ABI: $abi" >&2
        exit 1
        ;;
    esac

    local linker="$toolchain/${clang_prefix}-clang"
    local ar="$toolchain/llvm-ar"
    if [[ ! -x "$linker" ]]; then
      echo "ERROR: NDK linker not found: $linker" >&2
      exit 1
    fi

    echo "==> Cross-compiling scruple-cash-ffi for $abi ($rust_target)..."
    (
      cd "$REPO_ROOT"
      export "CARGO_TARGET_${cargo_env_target}_LINKER=$linker"
      export "CC_${rust_target//-/_}=$linker"
      export "AR_${rust_target//-/_}=$ar"
      # Preserve 16 KiB ELF page alignment required by Android 15+ devices.
      export "RUSTFLAGS=${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384"
      cargo build -p scruple-cash-ffi --target "$rust_target" $CARGO_PROFILE_FLAG
    )

    mkdir -p "$JNI_LIBS_DIR/$abi"
    cp "$REPO_ROOT/target/$rust_target/$PROFILE/libscruple_cash_ffi.so" \
       "$JNI_LIBS_DIR/$abi/libscruple_cash_ffi.so"
    echo "    Copied -> $JNI_LIBS_DIR/$abi/libscruple_cash_ffi.so"
  done
}

detect_host_lib

case "$MODE" in
  jvm)
    build_jvm
    generate_bindings "$REPO_ROOT/target/$PROFILE/$HOST_LIB_NAME"
    ;;
  bindings)
    if [[ ! -f "$REPO_ROOT/target/$PROFILE/$HOST_LIB_NAME" ]]; then
      build_jvm
    fi
    generate_bindings "$REPO_ROOT/target/$PROFILE/$HOST_LIB_NAME"
    ;;
  android)
    build_android
    if [[ -f "$REPO_ROOT/target/$PROFILE/$HOST_LIB_NAME" ]]; then
      generate_bindings "$REPO_ROOT/target/$PROFILE/$HOST_LIB_NAME"
    else
      first_abi="${ANDROID_ABIS%%,*}"
      generate_bindings "$JNI_LIBS_DIR/$first_abi/libscruple_cash_ffi.so"
    fi
    ;;
  all)
    build_jvm
    build_android
    generate_bindings "$REPO_ROOT/target/$PROFILE/$HOST_LIB_NAME"
    ;;
  *)
    echo "Usage: $0 [jvm|android|bindings|all] [--debug|--release] [--abis ...] [--api 24]" >&2
    exit 1
    ;;
esac

echo "==> Done!"
