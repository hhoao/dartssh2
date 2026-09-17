# Prebuilt tp_sshd_crypto shims

Shared libraries of the FFI shim (`native/tp_sshd_crypto.c`), committed so a
checkout of this fork can load the SSH packet ciphers without a compiler and
so the app packaging flow has something to bundle. One directory per lane:

| Path | Lane | Produced by | Committed here |
|------|------|-------------|----------------|
| `linux/x64/libtp_sshd_crypto.so` | linux-x64 | this repo (any Linux x64 machine) | **yes** |
| `linux/arm64/libtp_sshd_crypto.so` | linux-arm64 | CI (arm64 Linux runner) | no — CI output |
| `macos/universal/libtp_sshd_crypto.dylib` | macos-universal | CI (macOS runner) | no — CI output |
| `windows/x64/tp_sshd_crypto.dll` | windows-x64 | CI (Windows runner, vcpkg OpenSSL) | no — CI output |
| `android/arm64-v8a/libtp_sshd_crypto.so` | android-arm64-v8a | CI (NDK + OpenSSL for Android) | no — CI output |
| `android/x86_64/libtp_sshd_crypto.so` | android-x86_64 | CI (NDK + OpenSSL for Android) | no — CI output |

The path and the file name are the loader's contract:
`lib/src/utils/native_crypto.dart` resolves
`native/prebuilt/<platform>/<arch>/<file>` — `<platform>/<arch>` is the
directory above, and the file name is the platform's shared-library name
(`libtp_sshd_crypto.so`, `libtp_sshd_crypto.dylib`, `tp_sshd_crypto.dll`).
`native/ci-build-all.sh --list` prints the same table from the script.

Linking follows the shim's design (a translation-only layer over the system
libcrypto): the linux and macOS artifacts link that platform's libcrypto,
while the windows and android ones are static, since neither platform offers
an app a libcrypto it may link against.

**Runtime floor of the linked lanes.** The committed `linux/x64` artifact has
`DT_NEEDED libcrypto.so.3`, i.e. it needs **OpenSSL 3** at load time — it was
built against OpenSSL 3.5.5, and OpenSSL 1.1 hosts fail the load, not the
KAT:

```bash
objdump -p native/prebuilt/linux/x64/libtp_sshd_crypto.so | grep NEEDED
#   NEEDED               libcrypto.so.3
```

A `dlopen` failure saying so (`libcrypto.so.3: cannot open shared object
file`, or the loader's equivalent) is the shim's dependency missing rather than
the shim missing; the loader's failure message names that distinction. The
macOS lane links the libcrypto of the runner's SDK.

## Regenerating

```bash
cd client/packages/dartssh2
./native/ci-build-all.sh                # every lane this host can build
./native/ci-build-all.sh linux-x64      # one lane
```

Each lane builds the shim, validates it (the C known-answer selftest runs
where the host can execute the artifact; elsewhere size + `file(1)` format +
exported-symbol checks), and installs it into the directory above. The script
header documents every lane's toolchain and prerequisites.

CI runs the lanes each runner can build and uploads `native/prebuilt/` as a
build artifact; a maintainer copies the tree in and commits it. That is the
same policy as the neighboring `flutter_pty_new` package: the binaries live
in git, the sources and the build script are the source of truth.

`dart test` and `dart run` do **not** need these prebuilts: the loader asks the
OS loader for the bare library name first (nothing on a dev machine's search
path), then resolves the `native/build.sh` output, and the prebuilt is the
fallback for a tree that has no local build.

Packaging for Flutter app builds is now wired for **linux, windows and macos**
by the `tp_sshd_crypto_flutter` package (client/packages/), whose platform
lanes compile the shim from source into the app's library directory — so on
those platforms a packaged build loads a shim it built, and `prebuilt/` serves
the non-Flutter consumers and the test path rather than the app bundle.

Still unwired: **android** (the NDK ships neither OpenSSL headers nor a
linkable libcrypto — see the plugin's README for the finding and what the lane
needs) and **iOS** (no `ios/` directory in this repo). There the shim has to be
bundled as an app library (jniLibs / Frameworks) and loaded by soname, which
the loader's directory walk cannot reach; those lanes are build-only until the
packaging work lands, and no runtime path consumes them yet.

**The app-level consequence, stated plainly.** The loader's first attempt is
the bare library name, so a bundle that *does* ship the shim will load it. But
nothing ships it: there is no gradle `jniLibs` rule, no iOS `Frameworks` phase,
no CMake install rule anywhere in this repository, and wiring one is separate
work that is not done. A **packaged** build — Android, where SSH is always
used, iOS, or a desktop release bundle — therefore still cannot load the shim,
and this fork's gitlink must not reach an app release build until the bundling
lands. On an unpackaged tree (`dart test`, `dart run`, the examples) the local
build is the resolution and none of this applies.
