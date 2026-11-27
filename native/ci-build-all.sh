#!/usr/bin/env bash
#
# ci-build-all.sh — prebuild matrix driver for the tp_sshd_crypto shim
# (tp_sshd_crypto.c), the hard FFI dependency of lib/src/utils/native_crypto.dart.
#
# One lane = one target platform/arch. Each lane builds the shim, installs it
# into native/prebuilt/<platform>/<arch>/, and validates it: the C
# known-answer selftest (native/selftest.c) is compiled against the installed
# artifact and executed on hosts that can run it; on hosts that cannot, the
# artifact gets size + file(1) format + exported-symbol checks.
#
# Usage:
#   native/ci-build-all.sh                     # every lane this host can build
#   native/ci-build-all.sh --list              # lanes, prerequisites, status
#   native/ci-build-all.sh --all               # every lane; fail on a missing
#                                              # prerequisite instead of
#                                              # skipping
#   native/ci-build-all.sh linux-x64 macos-universal
#
# Lanes, toolchains, and where they run
# -------------------------------------
#   linux-x64          cc + OpenSSL dev headers (Debian/Ubuntu: libssl-dev)
#                      runs on an x86_64 Linux host / runner
#   linux-arm64        cc + OpenSSL dev headers
#                      runs on an arm64 Linux host / runner; from an x86_64
#                      host it needs CC=aarch64-linux-gnu-gcc plus an arm64
#                      openssl prefix in OPENSSL_ROOT_DIR (the stock x86_64
#                      runners cannot apt-get the arm64 libssl-dev)
#   macos-universal    cc with "-arch arm64 -arch x86_64" (clang emits the
#                      universal dylib itself; the lane verifies with
#                      file(1)). The SDK's LibreSSL headers cover every EVP
#                      API the shim uses. Runs on a macOS host / runner.
#   windows-x64        x86_64-w64-mingw32-gcc + vcpkg OpenSSL, exact triplet
#                      `x64-mingw-static` (static libcrypto, so the shipped
#                      DLL carries its crypto and needs no libcrypto-3-x64.dll
#                      beside it):
#                        vcpkg install openssl:x64-mingw-static
#                        export OPENSSL_ROOT_DIR=$VCPKG_ROOT/installed/x64-mingw-static
#                      MinGW's ld exports a DLL's symbols by default, so
#                      DynamicLibrary.lookupFunction finds the C names.
#                      Runs on a Windows host / runner with MinGW on PATH.
#   android-arm64-v8a  NDK clang (aarch64-linux-android$ANDROID_API-clang,
#                      i.e. clang --target=aarch64-linux-android$ANDROID_API)
#                      + a *static* OpenSSL built for Android, so the shipped
#                      .so needs nothing but the platform's libc/libdl.
#                      Build-only lane: never executed here (build + format +
#                      export smoke).
#   android-x86_64     the same for x86_64-linux-android$ANDROID_API.
#
# Android OpenSSL (the NDK ships no libcrypto, and an app must not link
# Android's private libcrypto.so; one-off per arch):
#   git clone --depth 1 -b openssl-3.5.5 https://github.com/openssl/openssl
#   cd openssl
#   ./Configure android-arm64 no-shared no-tests -D__ANDROID_API__=$ANDROID_API \
#       --prefix="$PWD/out/arm64" && make -j && make install_dev
#   export OPENSSL_ROOT_DIR=$PWD/out/arm64      # then the arm64-v8a lane
#   ./Configure android-x86_64 no-shared no-tests -D__ANDROID_API__=$ANDROID_API \
#       --prefix="$PWD/out/x86_64" && make -j && make install_dev
#   export OPENSSL_ROOT_DIR=$PWD/out/x86_64     # then the x86_64 lane
# `no-shared` is what makes the installed artifact self-contained; with the
# default (shared) OpenSSL the .so links libcrypto.so, which is not on a
# device and is not the app's to ship. The static link makes the artifact
# several MB per ABI — trimming that is a packaging-time concern.
#
# Environment
# -----------
#   CC                compiler for the linux lanes (default: cc)
#   OPENSSL_ROOT_DIR  prefix with include/openssl + lib/libcrypto, for the
#                     cross lanes (windows, android) and for a linux-arm64
#                     cross build; the host-native linux-x64 and macos lanes
#                     link the system libcrypto
#   ANDROID_NDK_ROOT  NDK root (default: $ANDROID_NDK_HOME, else the newest
#                     ~/Android/Sdk/ndk/*, else the newest $ANDROID_HOME/ndk/*)
#   ANDROID_API       NDK API level for the android lanes (default: 24)
#   MINGW_GCC         MinGW compiler for the windows lane
#                     (default: x86_64-w64-mingw32-gcc)
#
# Committed artifacts
# -------------------
# native/prebuilt/ is committed (the flutter_pty_new prebuilt policy): CI runs
# this script and uploads the tree, and a maintainer commits it. The loader
# resolves exactly the installed paths (native/prebuilt/<platform>/<arch>/),
# recorded in native/prebuilt/README.md.

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
prebuilt_root="$script_dir/prebuilt"

lanes=(
  linux-x64
  linux-arm64
  macos-universal
  windows-x64
  android-arm64-v8a
  android-x86_64
)

host_os="$(uname -s)"
host_arch="$(uname -m)"

log() { printf '==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

# <platform> <arch> <artifact file name> for a lane. The platform/arch pair
# is the install directory under native/prebuilt/ and the file name is what
# lib/src/utils/native_crypto.dart resolves and native/build.sh produces.
lane_spec() {
  case "$1" in
    linux-x64) echo 'linux x64 libtp_sshd_crypto.so' ;;
    linux-arm64) echo 'linux arm64 libtp_sshd_crypto.so' ;;
    macos-universal) echo 'macos universal libtp_sshd_crypto.dylib' ;;
    windows-x64) echo 'windows x64 tp_sshd_crypto.dll' ;;
    android-arm64-v8a) echo 'android arm64-v8a libtp_sshd_crypto.so' ;;
    android-x86_64) echo 'android x86_64 libtp_sshd_crypto.so' ;;
    *) return 1 ;;
  esac
}

openssl_headers_available() {
  if [[ -n "${OPENSSL_ROOT_DIR:-}" ]]; then
    [[ -f "$OPENSSL_ROOT_DIR/include/openssl/evp.h" ]]
  else
    [[ -f /usr/include/openssl/evp.h || -f /usr/local/include/openssl/evp.h ]]
  fi
}

android_ndk_root() {
  if [[ -n "${ANDROID_NDK_ROOT:-}" ]]; then
    echo "$ANDROID_NDK_ROOT"
    return
  fi
  if [[ -n "${ANDROID_NDK_HOME:-}" ]]; then
    echo "$ANDROID_NDK_HOME"
    return
  fi
  local candidates=() base dir
  for base in "$HOME/Android/Sdk/ndk" "${ANDROID_HOME:-}/ndk" \
    "${ANDROID_SDK_ROOT:-}/ndk"; do
    [[ -d "$base" ]] || continue
    while IFS= read -r dir; do candidates+=("$dir"); done \
      < <(ls -d "$base"/*/ 2>/dev/null)
  done
  ((${#candidates[@]})) || return 1
  printf '%s\n' "${candidates[@]}" | sort -V | tail -1
}

# <ndk clang wrapper path> for a target triplet (aarch64 / x86_64).
android_clang() {
  local ndk clang
  ndk="$(android_ndk_root)" || return 1
  clang="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/$1-linux-android${ANDROID_API:-24}-clang"
  [[ -x "$clang" ]] || return 1
  echo "$clang"
}

mingw_gcc() {
  command -v "${MINGW_GCC:-x86_64-w64-mingw32-gcc}"
}

# Can this host build the lane? Prints why not when it cannot.
lane_buildable() {
  local lane="$1"
  case "$lane" in
    linux-x64)
      command -v "${CC:-cc}" >/dev/null 2>&1 ||
        { echo "no compiler (${CC:-cc})"; return 1; }
      openssl_headers_available ||
        { echo "no OpenSSL headers (apt install libssl-dev, or set OPENSSL_ROOT_DIR)"; return 1; }
      ;;
    linux-arm64)
      command -v "${CC:-cc}" >/dev/null 2>&1 ||
        { echo "no compiler (${CC:-cc}; set CC=aarch64-linux-gnu-gcc to cross-build)"; return 1; }
      [[ "$host_arch" == aarch64 || -n "${CC:-}" ]] ||
        { echo "host is $host_arch; run on an arm64 runner or set CC"; return 1; }
      openssl_headers_available ||
        { echo "no OpenSSL headers for the target (set OPENSSL_ROOT_DIR)"; return 1; }
      ;;
    macos-universal)
      [[ "$host_os" == Darwin ]] ||
        { echo "macOS toolchain required (host is $host_os)"; return 1; }
      command -v cc >/dev/null 2>&1 || { echo "no compiler (cc)"; return 1; }
      ;;
    windows-x64)
      mingw_gcc >/dev/null ||
        { echo "no MinGW compiler (${MINGW_GCC:-x86_64-w64-mingw32-gcc})"; return 1; }
      [[ -n "${OPENSSL_ROOT_DIR:-}" ]] ||
        { echo "set OPENSSL_ROOT_DIR to a MinGW OpenSSL prefix (vcpkg openssl:x64-mingw-static)"; return 1; }
      openssl_headers_available ||
        { echo "OPENSSL_ROOT_DIR has no include/openssl/evp.h"; return 1; }
      ;;
    android-arm64-v8a | android-x86_64)
      if [[ "$lane" == android-arm64-v8a ]]; then
        android_clang aarch64 >/dev/null
      else
        android_clang x86_64 >/dev/null
      fi ||
        { echo "no NDK clang wrapper (set ANDROID_NDK_ROOT)"; return 1; }
      [[ -n "${OPENSSL_ROOT_DIR:-}" ]] ||
        { echo "set OPENSSL_ROOT_DIR to an Android OpenSSL prefix (see the header)"; return 1; }
      openssl_headers_available ||
        { echo "OPENSSL_ROOT_DIR has no include/openssl/evp.h"; return 1; }
      ;;
    *)
      echo "unknown lane $lane"
      return 1
      ;;
  esac
}

# True when the host can execute the lane's artifact (same OS, and the same
# architecture except macOS, whose lane is a universal binary).
lane_runnable() {
  case "$1" in
    linux-x64) [[ "$host_os" == Linux && "$host_arch" == x86_64 ]] ;;
    linux-arm64) [[ "$host_os" == Linux && "$host_arch" == aarch64 ]] ;;
    macos-universal) [[ "$host_os" == Darwin ]] ;;
    windows-x64) [[ "$host_os" == MINGW* || "$host_os" == MSYS* || "$host_os" == CYGWIN* ]] ;;
    *) return 1 ;;
  esac
}

# The file(1) description the artifact must match.
lane_file_pattern() {
  case "$1" in
    linux-x64 | android-x86_64) echo 'ELF 64-bit.*x86-64' ;;
    linux-arm64 | android-arm64-v8a) echo 'ELF 64-bit.*aarch64' ;;
    macos-universal) echo 'Mach-O universal binary' ;;
    windows-x64) echo 'PE32\+.*x86-64' ;;
  esac
}

# nm/objdump commands that can read this lane's export table, one per line,
# most preferred first.
lane_symbol_tools() {
  case "$1" in
    linux-x64 | linux-arm64 | android-arm64-v8a | android-x86_64)
      printf '%s\n' 'nm -D --defined-only' 'llvm-nm -D --defined-only'
      ;;
    macos-universal) printf '%s\n' 'nm -g' 'llvm-nm -g' ;;
    windows-x64)
      printf '%s\n' 'x86_64-w64-mingw32-objdump -p' 'llvm-objdump -p' 'objdump -p'
      ;;
  esac
}

# Best-effort export check: fails when a tool reads the artifact but the entry
# symbol is absent (a DLL with no export table passes file/size and still
# fails DynamicLibrary.lookupFunction), skips with a note when no tool on this
# host understands the format.
check_symbols() {
  local lane="$1" artifact="$2" nm_cmd out
  while IFS= read -r nm_cmd; do
    [[ -n "$nm_cmd" ]] || continue
    command -v "${nm_cmd%% *}" >/dev/null 2>&1 || continue
    # shellcheck disable=SC2086  # nm_cmd is a command plus its flags.
    if ! out=$($nm_cmd "$artifact" 2>/dev/null); then
      continue # this tool cannot read the format
    fi
    if grep -q 'tp_chacha20poly1305_encrypt' <<<"$out"; then
      note "exports: tp_chacha20poly1305_encrypt present (${nm_cmd%% *})"
      return 0
    fi
    die "$artifact has no tp_chacha20poly1305_encrypt export (checked with ${nm_cmd%% *})"
  done < <(lane_symbol_tools "$lane")
  note "exports: skipped (no nm/objdump on this host that reads this format)"
}

# Copies the artifact into a scratch dir and runs the C known-answer selftest
# against that copy: it validates the installed artifact rather than a rebuild
# and never writes into native/prebuilt/.
run_selftest() {
  local lane="$1" cc="$2" cflags="$3" artifact="$4" lib_name="$5"
  local link_name="${lib_name#lib}"
  link_name="${link_name%.*}"
  local scratch
  scratch="$(mktemp -d)"
  # shellcheck disable=SC2064  # expand $scratch now, not when the trap fires
  trap "rm -rf '$scratch'" EXIT
  cp "$artifact" "$scratch/"

  if [[ "$lib_name" == *.dll ]]; then
    # Windows finds the DLL next to the executable.
    # shellcheck disable=SC2086  # cflags is a flag list.
    $cc -O2 ${cflags:-} "$script_dir/selftest.c" -o "$scratch/selftest" \
      "$scratch/$lib_name"
  else
    # shellcheck disable=SC2086  # cflags is a flag list.
    $cc -O2 ${cflags:-} "$script_dir/selftest.c" -o "$scratch/selftest" \
      -L"$scratch" -l"$link_name" -Wl,-rpath,"$scratch"
  fi
  "$scratch/selftest"
  log "lane $lane: selftest passed against $lib_name"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

build_lane() {
  local lane="$1" reason=""
  local platform arch lib_name
  read -r platform arch lib_name <<<"$(lane_spec "$lane")"

  if ! reason="$(lane_buildable "$lane")"; then
    # A lane nobody asked for is skipped with a note; a lane this invocation
    # named (or --all) must build, or the caller would see a green run that
    # produced nothing.
    [[ "$require_all" == yes ]] && die "lane $lane is not buildable here: $reason"
    log "lane $lane: skipped ($reason)"
    return 0
  fi

  # Lane toolchain: the host-native linux-x64 and macos lanes link the system
  # libcrypto, the cross lanes take headers and libraries from
  # OPENSSL_ROOT_DIR.
  local cc cflags="" ldflags="" libs=""
  case "$lane" in
    linux-x64 | linux-arm64)
      cc="${CC:-cc}"
      if [[ -n "${OPENSSL_ROOT_DIR:-}" ]]; then
        cflags="-I$OPENSSL_ROOT_DIR/include"
        ldflags="-L$OPENSSL_ROOT_DIR/lib"
      fi
      ;;
    macos-universal)
      cc=cc
      cflags="-arch arm64 -arch x86_64"
      ;;
    windows-x64)
      cc="$(mingw_gcc)"
      cflags="-I$OPENSSL_ROOT_DIR/include"
      ldflags="-L$OPENSSL_ROOT_DIR/lib"
      libs="-lws2_32 -lcrypt32 -lbcrypt -lgdi32 -luser32"
      ;;
    android-arm64-v8a | android-x86_64)
      if [[ "$lane" == android-arm64-v8a ]]; then
        cc="$(android_clang aarch64)"
      else
        cc="$(android_clang x86_64)"
      fi
      cflags="-I$OPENSSL_ROOT_DIR/include"
      ldflags="-L$OPENSSL_ROOT_DIR/lib"
      ;;
  esac

  local out_dir="$prebuilt_root/$platform/$arch" artifact
  mkdir -p "$out_dir"
  log "lane $lane: building $platform/$arch with $cc"
  artifact="$(LIB_NAME="$lib_name" CC="$cc" CFLAGS="$cflags" LDFLAGS="$ldflags" \
    LIBS="$libs" "$script_dir/build.sh" "$out_dir")"
  [[ "$(basename "$artifact")" == "$lib_name" ]] ||
    die "build.sh produced $artifact, expected .../$lib_name"

  # Format + size: what a host that cannot execute the artifact can still
  # prove about it.
  local size
  size="$(wc -c <"$artifact" | tr -d ' ')"
  ((size >= 4096)) || die "$artifact is only $size bytes — not a real build"
  if command -v file >/dev/null 2>&1; then
    local description pattern
    description="$(file -b "$artifact")"
    pattern="$(lane_file_pattern "$lane")"
    grep -qE "$pattern" <<<"$description" ||
      die "$artifact is not the expected format ($pattern): $description"
    note "file: $description"
  else
    note "file: skipped (no file(1) on this host)"
  fi
  note "size: $size bytes"
  check_symbols "$lane" "$artifact"

  if lane_runnable "$lane"; then
    run_selftest "$lane" "$cc" "$cflags" "$artifact" "$lib_name"
  else
    note "selftest: skipped (this host cannot execute $platform/$arch)"
  fi

  note "installed: $artifact"
  note "sha256: $(sha256_of "$artifact")"
}

list_lanes() {
  printf '%-20s %-18s %-14s %s\n' LANE TARGET HOST-RUNS STATUS
  local lane platform arch reason status runs
  for lane in "${lanes[@]}"; do
    read -r platform arch _ <<<"$(lane_spec "$lane")"
    if reason="$(lane_buildable "$lane")"; then
      status=buildable
    else
      status="skipped: $reason"
    fi
    if lane_runnable "$lane"; then runs=yes; else runs=no; fi
    printf '%-20s %-18s %-14s %s\n' "$lane" "$platform/$arch" "$runs" "$status"
  done
}

usage() {
  cat <<'EOF'
Usage: native/ci-build-all.sh [--list | --all | <lane> ...]

  (no arguments)  build every lane this host can build, skip the rest
  --list          print every lane, its prerequisites, and this host's status
  --all           build every lane, failing on a missing prerequisite
  -h, --help      this message

Named lanes also fail on a missing prerequisite (a CI job that asked for a
lane must not pass without producing it). Lanes: linux-x64 linux-arm64
macos-universal windows-x64 android-arm64-v8a android-x86_64
EOF
}

require_all=no
selected=()
while (($#)); do
  case "$1" in
    --list)
      list_lanes
      exit 0
      ;;
    --all) require_all=yes ;;
    -h | --help)
      usage
      exit 0
      ;;
    -*)
      die "unknown option $1 (see --help)"
      ;;
    *)
      lane_spec "$1" >/dev/null || die "unknown lane $1 (see --list)"
      selected+=("$1")
      ;;
  esac
  shift
done

if ((${#selected[@]} == 0)); then
  selected=("${lanes[@]}")
else
  require_all=yes
fi

for lane in "${selected[@]}"; do
  build_lane "$lane"
done

log "matrix done: ${selected[*]}"
