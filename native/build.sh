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
# The same command works on Linux and macOS (both directions of the build
# matrix use plain `cc -O2 -shared -fPIC ... -lcrypto`). Only the CI prebuild
# matrix (ci-build-all.sh) adds `-arch arm64 -arch x86_64` for a macOS
# universal binary — never needed for local/test builds.

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out_dir="${1:-$script_dir}"
mkdir -p "$out_dir"

out="$out_dir/libtp_sshd_crypto.so"
cc -O2 -shared -fPIC "$script_dir/tp_sshd_crypto.c" -o "$out" -lcrypto

echo "$out"
