#!/usr/bin/env bash
# Build 16 KB page-aligned Android JNI shared libraries (libpapz_jni.so) for arm64-v8a and x86_64
# and verify ELF alignment with `papz-mobile apk-audit --ai`.
# Preserves Cargo incremental build caches (never runs `cargo clean`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ANDROID_API_LEVEL="${ANDROID_API_LEVEL:-26}"
JNI_LIBS_ROOT="${REPO_ROOT}/android/app/src/main/jniLibs"

# 1. Resolve Android NDK from ANDROID_NDK_HOME or highest installed version under ANDROID_HOME/ndk/*.
resolve_ndk() {
    if [[ -n "${ANDROID_NDK_HOME:-}" && -d "${ANDROID_NDK_HOME}" ]]; then
        printf '%s\n' "${ANDROID_NDK_HOME}"
        return 0
    fi

    local sdk_root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${HOME}/Android/Sdk}}"
    if [[ -d "${sdk_root}/ndk" ]]; then
        local highest=""
        highest="$(find "${sdk_root}/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1 || true)"
        if [[ -n "${highest}" && -d "${highest}" ]]; then
            printf '%s\n' "${highest}"
            return 0
        fi
    fi

    echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME or install NDK under \${ANDROID_HOME}/ndk/." >&2
    return 1
}

NDK_HOME="$(resolve_ndk)"

# 2. Detect NDK LLVM host prebuilt toolchain directory (Linux / macOS).
PREBUILT_ROOT="${NDK_HOME}/toolchains/llvm/prebuilt"
HOST_TAG=""
for candidate in linux-x86_64 darwin-arm64 darwin-x86_64; do
    if [[ -d "${PREBUILT_ROOT}/${candidate}/bin" ]]; then
        HOST_TAG="${candidate}"
        break
    fi
done
if [[ -z "${HOST_TAG}" ]]; then
    echo "ERROR: Could not find LLVM prebuilt toolchain under ${PREBUILT_ROOT}" >&2
    exit 1
fi
TOOLCHAIN_BIN="${PREBUILT_ROOT}/${HOST_TAG}/bin"

# 3. Locate `papz-mobile` CLI for mandatory 16 KB ELF compliance verification.
PAPZ_AUDIT_CMD=()
if command -v papz-mobile >/dev/null 2>&1; then
    PAPZ_AUDIT_CMD=(papz-mobile)
elif [[ -x "${REPO_ROOT}/target/release/papz-mobile" ]]; then
    PAPZ_AUDIT_CMD=("${REPO_ROOT}/target/release/papz-mobile")
else
    PAPZ_AUDIT_CMD=(cargo run --quiet --manifest-path "${REPO_ROOT}/Cargo.toml" -p papz-mobile --)
fi

echo "==> NDK: ${NDK_HOME} (toolchain: ${HOST_TAG}, API ${ANDROID_API_LEVEL})"

PAGE_ALIGN_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"

build_target() {
    local rust_target="$1"
    local abi="$2"
    local cc_target_triple="$3"
    local target_env_lower="${rust_target//-/_}"
    local target_env_upper="${target_env_lower^^}"

    local cc="${TOOLCHAIN_BIN}/${cc_target_triple}${ANDROID_API_LEVEL}-clang"
    local cxx="${TOOLCHAIN_BIN}/${cc_target_triple}${ANDROID_API_LEVEL}-clang++"
    local ar="${TOOLCHAIN_BIN}/llvm-ar"
    local ranlib="${TOOLCHAIN_BIN}/llvm-ranlib"

    if [[ ! -x "${cc}" ]]; then
        echo "ERROR: Missing NDK clang compiler: ${cc}" >&2
        exit 1
    fi

    echo "==> Building papz-mobile-jni (${rust_target} -> ${abi})..."
    env \
        "CC_${target_env_lower}=${cc}" \
        "CXX_${target_env_lower}=${cxx}" \
        "AR_${target_env_lower}=${ar}" \
        "RANLIB_${target_env_lower}=${ranlib}" \
        "CARGO_TARGET_${target_env_upper}_LINKER=${cc}" \
        "CARGO_TARGET_${target_env_upper}_RUSTFLAGS=${PAGE_ALIGN_RUSTFLAGS}" \
        cargo build \
            --manifest-path "${REPO_ROOT}/Cargo.toml" \
            -p papz-mobile-jni \
            --target "${rust_target}" \
            --release

    local built_so="${REPO_ROOT}/target/${rust_target}/release/libpapz_jni.so"
    if [[ ! -f "${built_so}" ]]; then
        echo "ERROR: Expected compiled library missing: ${built_so}" >&2
        exit 1
    fi

    local out_dir="${JNI_LIBS_ROOT}/${abi}"
    mkdir -p "${out_dir}"
    cp -f "${built_so}" "${out_dir}/libpapz_jni.so"

    local size_bytes
    size_bytes="$(wc -c < "${out_dir}/libpapz_jni.so" | tr -d '[:space:]')"
    echo "==> Installed ${out_dir}/libpapz_jni.so (${size_bytes} bytes)"

    echo "==> Auditing 16 KB ELF alignment (${abi})..."
    local audit_out
    audit_out="$("${PAPZ_AUDIT_CMD[@]}" apk-audit --ai "${out_dir}/libpapz_jni.so")"
    printf '%s\n' "${audit_out}"
    if ! printf '%s\n' "${audit_out}" | grep -q 'compliant_16kb=true'; then
        echo "ERROR: 16 KB alignment check failed for ${out_dir}/libpapz_jni.so" >&2
        exit 1
    fi
}

build_target "aarch64-linux-android" "arm64-v8a" "aarch64-linux-android"
build_target "x86_64-linux-android" "x86_64" "x86_64-linux-android"

echo "==> All Android JNI libraries built and verified 16 KB compliant."
