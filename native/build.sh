#!/usr/bin/env bash
#
# Builds the tp_sshd_crypto C shim into a shared library for dart:ffi.
#
# Usage: ./build.sh [output-dir]   (default: the native/ directory itself)
#
# Requires a C compiler and OpenSSL/LibreSSL dev headers (<openssl/evp.h>):
#   Debian/Ubuntu: apt install build-essential libssl-dev
#   macOS: headers ship with the OS toolchain (LibreSSL).
#
# The artifact is named for the platform it is built FOR — the name
# lib/src/utils/native_crypto.dart resolves and the prebuilt matrix ships:
#   libtp_sshd_crypto.so     Linux, Android
#   libtp_sshd_crypto.dylib  macOS
#   tp_sshd_crypto.dll       Windows (no lib prefix)
# A host build takes the name from the host; cross builds (only the prebuild
# matrix, native/ci-build-all.sh) pass LIB_NAME explicitly.
#
# Environment (all optional — a local/test build passes none of them):
#   CC       compiler (default: cc)
#   CFLAGS   extra compiler flags, e.g. "-arch arm64 -arch x86_64" for a
#            macOS universal binary or "-I$OPENSSL_ROOT_DIR/include" for a
#            cross build
#   LDFLAGS  extra linker flags, e.g. "-L$OPENSSL_ROOT_DIR/lib". Library
#            search paths (-L..., -Wl,...) are placed before -lcrypto and
#            library flags (-l...) after it, so a static libcrypto's OS-library
#            dependencies (e.g. ws2_32 on MinGW) resolve.
#   LIB_NAME output file name (default: per the host platform above)
#
# The plain `./build.sh` (Linux/macOS local build, one `cc -O2 -shared -fPIC`
# invocation) is what `dart test` and the examples use; the prebuild matrix
# is the only consumer of CC/CFLAGS/LDFLAGS/LIB_NAME.

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out_dir="${1:-$script_dir}"
mkdir -p "$out_dir"

case "$(uname -s)" in
  Darwin) default_lib_name="libtp_sshd_crypto.dylib" ;;
  MINGW* | MSYS* | CYGWIN*) default_lib_name="tp_sshd_crypto.dll" ;;
  *) default_lib_name="libtp_sshd_crypto.so" ;;
esac
lib_name="${LIB_NAME:-$default_lib_name}"

out="$out_dir/$lib_name"

# Split LDFLAGS so library search paths (-L..., -Wl,...) come *before*
# -lcrypto while library flags (-l...) trail it. A static libcrypto references
# OS libraries (for example ws2_32/crypt32 on MinGW), and the linker only pulls
# those archive members in when they appear after the libcrypto that needs them.
ldflags_paths=""
ldflags_libs=""
for flag in ${LDFLAGS:-}; do
  case "$flag" in
    -L* | -Wl,*) ldflags_paths="$ldflags_paths $flag" ;;
    *) ldflags_libs="$ldflags_libs $flag" ;;
  esac
done

# shellcheck disable=SC2086  # CFLAGS / split LDFLAGS are deliberately word-split.
"${CC:-cc}" -O2 -shared -fPIC ${CFLAGS:-} \
  "$script_dir/tp_sshd_crypto.c" -o "$out" \
  $ldflags_paths -lcrypto $ldflags_libs

echo "$out"
