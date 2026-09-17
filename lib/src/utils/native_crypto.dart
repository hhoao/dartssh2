import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:meta/meta.dart';

/// Hard loader + bindings for the tp_sshd_crypto shim
/// (native/tp_sshd_crypto.c, built locally by native/build.sh and for
/// distribution by the native/ci-build-all.sh matrix).
///
/// The library is a hard dependency: opening it is a late-bound static
/// final, and the first use throws a descriptive [StateError] naming every
/// attempt made and the `native/build.sh` remedy when it cannot be opened.
/// There is no pure-Dart fallback and no probing beyond the documented
/// resolution order (see [_open]).
///
/// **Packaging: partially wired.** The loader asks the OS loader for the
/// bare library name first, which is what a packaged app satisfies. The
/// `tp_sshd_crypto_flutter` package (client/packages/) now produces that
/// bundled library for Flutter app builds on **linux, windows and macos**
/// — its platform lanes compile this shim into the app's library directory,
/// so a desktop release bundle loads it by soname (verified on Linux; see
/// the package's README for the verification recipe).
///
/// Still unwired: **android** (the NDK ships neither OpenSSL headers nor a
/// linkable libcrypto, so the lane needs a vendored libcrypto first — the
/// plugin's README documents the finding) and **iOS** (no `ios/` directory
/// in this repo). On those platforms a packaged build still cannot load the
/// shim, so this package's gitlink must not reach an android/ios app release
/// build until their lanes land. See native/prebuilt/README.md and
/// docs/DEVELOPMENT.md.
///
/// Auth-failure contract: the C functions return -1 on tag mismatch and this
/// class maps that to [ArgumentError] (per the plan's loader contract).
/// The transport layer maps that to pointycastle's
/// `InvalidCipherTextException` where the historical contract requires it
/// (`SSHTransport._processAead` and
/// `OpenSSHChaCha20Poly1305.decryptPacket`); there is no pure-Dart cipher
/// path anymore to produce it directly.
///
/// The buffer contract mirrors native/tp_sshd_crypto.h: the shim never
/// allocates, output buffers are caller-owned, tags are appended on seal and
/// expected as the last 16 bytes on open, and on failure nothing is written
/// to the output buffers.
class NativeCrypto {
  NativeCrypto._();

  /// The shim path of the local build (`native/build.sh`) relative to a
  /// search root: the first candidate in the resolution order.
  static final String _libraryPath =
      'native/${_libraryFileName(Platform.operatingSystem)}';

  /// The shim path of the shipped prebuilt for this host relative to a
  /// dartssh2 package root, or null when this host ABI has no prebuilt lane.
  static final String? _prebuiltPath =
      prebuiltLibraryRelativePath(Platform.operatingSystem, Abi.current());

  /// The shim's bare file name on this host — the first load attempt, and
  /// the only one a packaged app can satisfy: the OS loader resolves it out
  /// of the app bundle (Android jniLibs, iOS Frameworks, a desktop bundle's
  /// lib directory) or the process's library search path
  /// (`LD_LIBRARY_PATH` / `DYLD_LIBRARY_PATH` / `PATH`).
  static final String _soname = _libraryFileName(Platform.operatingSystem);

  /// The remedy carried by the load-failure [StateError].
  static const String _buildCommand =
      'cd client/packages/dartssh2 && ./native/build.sh';

  /// Throws [StateError] naming the searched paths and the native/build.sh
  /// remedy if the library cannot be opened (hard dependency — no fallback).
  static final DynamicLibrary _lib = _open();

  // --------------------------------------------------------------------
  // C ABI (native/tp_sshd_crypto.h — bound verbatim, do not change).
  // size_t is bound as UintPtr (pointer-sized unsigned, identical layout).
  // --------------------------------------------------------------------

  // int tp_chacha20poly1305_encrypt(
  //     const uint8_t key[64], const uint8_t nonce[12],
  //     const uint8_t *aad, size_t aad_len,
  //     const uint8_t *plaintext, size_t plaintext_len,
  //     uint8_t *ciphertext_and_tag_out);
  static final int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
          Pointer<Uint8>, int, Pointer<Uint8>) _chachaEncryptNative =
      _lib.lookupFunction<
          Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>,
              UintPtr, Pointer<Uint8>, UintPtr, Pointer<Uint8>),
          int Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              int,
              Pointer<Uint8>,
              int,
              Pointer<Uint8>)>('tp_chacha20poly1305_encrypt');

  // int tp_chacha20poly1305_decrypt(
  //     const uint8_t key[64], const uint8_t nonce[12],
  //     const uint8_t *aad, size_t aad_len,
  //     const uint8_t *ciphertext_and_tag, size_t ciphertext_and_tag_len,
  //     uint8_t *plaintext_out, size_t *plaintext_len_out);
  static final int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
          Pointer<Uint8>, int, Pointer<Uint8>, Pointer<UintPtr>)
      _chachaDecryptNative = _lib.lookupFunction<
          Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              UintPtr,
              Pointer<Uint8>,
              UintPtr,
              Pointer<Uint8>,
              Pointer<UintPtr>),
          int Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              int,
              Pointer<Uint8>,
              int,
              Pointer<Uint8>,
              Pointer<UintPtr>)>('tp_chacha20poly1305_decrypt');

  // int tp_chacha20poly1305_crypt_length(
  //     const uint8_t key[64], const uint8_t nonce[12],
  //     const uint8_t length_in[4], uint8_t length_out[4]);
  static final int Function(
          Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>)
      _chachaCryptLengthNative = _lib.lookupFunction<
          Int32 Function(
              Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>),
          int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>,
              Pointer<Uint8>)>('tp_chacha20poly1305_crypt_length');

  // int tp_aes256gcm_seal(
  //     const uint8_t key[32], const uint8_t iv[12],
  //     const uint8_t *aad, size_t aad_len,
  //     const uint8_t *plaintext, size_t plaintext_len,
  //     uint8_t *ciphertext_and_tag_out);
  static final int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
          Pointer<Uint8>, int, Pointer<Uint8>) _aesGcmSealNative =
      _lib.lookupFunction<
          Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>,
              UintPtr, Pointer<Uint8>, UintPtr, Pointer<Uint8>),
          int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
              Pointer<Uint8>, int, Pointer<Uint8>)>('tp_aes256gcm_seal');

  // int tp_aes256gcm_open(
  //     const uint8_t key[32], const uint8_t iv[12],
  //     const uint8_t *aad, size_t aad_len,
  //     const uint8_t *ciphertext_and_tag, size_t ciphertext_and_tag_len,
  //     uint8_t *plaintext_out, size_t *plaintext_len_out);
  static final int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
          Pointer<Uint8>, int, Pointer<Uint8>, Pointer<UintPtr>)
      _aesGcmOpenNative = _lib.lookupFunction<
          Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              UintPtr,
              Pointer<Uint8>,
              UintPtr,
              Pointer<Uint8>,
              Pointer<UintPtr>),
          int Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              int,
              Pointer<Uint8>,
              int,
              Pointer<Uint8>,
              Pointer<UintPtr>)>('tp_aes256gcm_open');

  // int tp_aes128gcm_seal(
  //     const uint8_t key[16], const uint8_t iv[12],
  //     const uint8_t *aad, size_t aad_len,
  //     const uint8_t *plaintext, size_t plaintext_len,
  //     uint8_t *ciphertext_and_tag_out);
  static final int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
          Pointer<Uint8>, int, Pointer<Uint8>) _aesGcm128SealNative =
      _lib.lookupFunction<
          Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>,
              UintPtr, Pointer<Uint8>, UintPtr, Pointer<Uint8>),
          int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
              Pointer<Uint8>, int, Pointer<Uint8>)>('tp_aes128gcm_seal');

  // int tp_aes128gcm_open(
  //     const uint8_t key[16], const uint8_t iv[12],
  //     const uint8_t *aad, size_t aad_len,
  //     const uint8_t *ciphertext_and_tag, size_t ciphertext_and_tag_len,
  //     uint8_t *plaintext_out, size_t *plaintext_len_out);
  static final int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
          Pointer<Uint8>, int, Pointer<Uint8>, Pointer<UintPtr>)
      _aesGcm128OpenNative = _lib.lookupFunction<
          Int32 Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              UintPtr,
              Pointer<Uint8>,
              UintPtr,
              Pointer<Uint8>,
              Pointer<UintPtr>),
          int Function(
              Pointer<Uint8>,
              Pointer<Uint8>,
              Pointer<Uint8>,
              int,
              Pointer<Uint8>,
              int,
              Pointer<Uint8>,
              Pointer<UintPtr>)>('tp_aes128gcm_open');

  // --------------------------------------------------------------------
  // Public API (the exact signatures plan tasks 3-4 call).
  // --------------------------------------------------------------------

  /// OpenSSH EtM chacha20-poly1305. [key] is 64 bytes (K_2 || K_1: payload
  /// key first, length key second, per PROTOCOL.chacha20poly1305) and
  /// [nonce] is 12 bytes (4 zero bytes + the sequence number big-endian),
  /// both built Dart-side per PROTOCOL.chacha20poly1305.
  ///
  /// The tag is appended to the returned buffer, whose length is
  /// `plaintext.length + 16`. [aad] is fed to Poly1305 continuously before
  /// the ciphertext (no inter-section padding) — the OpenSSH construction.
  static Uint8List chachaEncrypt(
      Uint8List key, Uint8List nonce, Uint8List aad, Uint8List plaintext) {
    return _seal(
      algorithm: 'chacha20-poly1305',
      seal: _chachaEncryptNative,
      key: key,
      keyLength: 64,
      iv: nonce,
      ivLength: 12,
      aad: aad,
      plaintext: plaintext,
    );
  }

  /// Verifies the tag (the last 16 bytes of [ciphertextAndTag]) and only
  /// then decrypts. Throws [ArgumentError] on tag mismatch (see the class
  /// doc comment for how that relates to the pure-Dart
  /// `InvalidCipherTextException` path).
  static Uint8List chachaDecrypt(Uint8List key, Uint8List nonce, Uint8List aad,
      Uint8List ciphertextAndTag) {
    return _unseal(
      algorithm: 'chacha20-poly1305',
      unseal: _chachaDecryptNative,
      key: key,
      keyLength: 64,
      iv: nonce,
      ivLength: 12,
      aad: aad,
      ciphertextAndTag: ciphertextAndTag,
    );
  }

  /// Encrypts/decrypts (chacha20 is symmetric — the same call serves both
  /// directions) the 4-byte OpenSSH packet-length field with K_1 (key bytes
  /// 32..63) at counter 0. This is the unauthenticated EtM length step the
  /// transport needs before the rest of the packet arrives.
  static Uint8List chachaCryptLength(
      Uint8List key, Uint8List nonce, Uint8List lengthBytes) {
    _requireLength(key, 64, 'key', 'chacha20-poly1305');
    _requireLength(nonce, 12, 'nonce', 'chacha20-poly1305');
    _requireLength(lengthBytes, 4, 'lengthBytes', 'chacha20-poly1305');
    final keyPointer = _dup(key);
    final noncePointer = _dup(nonce);
    final input = _dup(lengthBytes);
    final output = malloc<Uint8>(4);
    try {
      final rv =
          _chachaCryptLengthNative(keyPointer, noncePointer, input, output);
      if (rv != 0) {
        throw StateError(
            'chacha20-poly1305: tp_chacha20poly1305_crypt_length failed '
            '(return code $rv)');
      }
      return Uint8List.fromList(output.asTypedList(4));
    } finally {
      malloc
        ..free(keyPointer)
        ..free(noncePointer)
        ..free(input)
        ..free(output);
    }
  }

  /// AES-256-GCM. [key] is 32 bytes, [iv] is 12 bytes (the SSH construction
  /// `iv || seq` is built Dart-side). The tag is appended to the returned
  /// buffer, whose length is `plaintext.length + 16`.
  static Uint8List aesGcmSeal(
      Uint8List key, Uint8List iv, Uint8List aad, Uint8List plaintext) {
    return _seal(
      algorithm: 'AES-256-GCM',
      seal: _aesGcmSealNative,
      key: key,
      keyLength: 32,
      iv: iv,
      ivLength: 12,
      aad: aad,
      plaintext: plaintext,
    );
  }

  /// Verifies the GCM tag (the last 16 bytes of [ciphertextAndTag]) and
  /// decrypts. Throws [ArgumentError] on tag mismatch (see the class doc
  /// comment).
  static Uint8List aesGcmOpen(
      Uint8List key, Uint8List iv, Uint8List aad, Uint8List ciphertextAndTag) {
    return _unseal(
      algorithm: 'AES-256-GCM',
      unseal: _aesGcmOpenNative,
      key: key,
      keyLength: 32,
      iv: iv,
      ivLength: 12,
      aad: aad,
      ciphertextAndTag: ciphertextAndTag,
    );
  }

  /// AES-128-GCM. [key] is 16 bytes, [iv] is 12 bytes (the SSH construction
  /// `iv || seq` is built Dart-side). The tag is appended to the returned
  /// buffer, whose length is `plaintext.length + 16`.
  static Uint8List aesGcm128Seal(
      Uint8List key, Uint8List iv, Uint8List aad, Uint8List plaintext) {
    return _seal(
      algorithm: 'AES-128-GCM',
      seal: _aesGcm128SealNative,
      key: key,
      keyLength: 16,
      iv: iv,
      ivLength: 12,
      aad: aad,
      plaintext: plaintext,
    );
  }

  /// Verifies the GCM tag (the last 16 bytes of [ciphertextAndTag]) and
  /// decrypts. Throws [ArgumentError] on tag mismatch (see the class doc
  /// comment).
  static Uint8List aesGcm128Open(
      Uint8List key, Uint8List iv, Uint8List aad, Uint8List ciphertextAndTag) {
    return _unseal(
      algorithm: 'AES-128-GCM',
      unseal: _aesGcm128OpenNative,
      key: key,
      keyLength: 16,
      iv: iv,
      ivLength: 12,
      aad: aad,
      ciphertextAndTag: ciphertextAndTag,
    );
  }

  // --------------------------------------------------------------------
  // Loader
  // --------------------------------------------------------------------

  /// Opens the shim at the documented location. Resolution order (hard,
  /// no probing beyond this):
  /// 1. The bare library name (`_soname`) — what the OS loader resolves out
  ///    of a packaged app: Android's jniLibs, an iOS Frameworks directory, a
  ///    desktop bundle's lib directory, or the process's library search path.
  ///    Nothing the directory walk below can reach exists in those layouts,
  ///    so this attempt is the one that succeeds there and it comes first.
  ///    It is a no-op failure on a checkout that has not bundled the shim,
  ///    where the file candidates are the whole resolution.
  /// 2. `native/<shim file>` — the `native/build.sh` output — found by
  ///    walking up from the current directory and from the running script's
  ///    directory (when [Platform.script] is a real file URL; under
  ///    `dart test` the script URL is compiled kernel in a temp directory,
  ///    so the working-directory walk is what finds the library).
  /// 3. `native/prebuilt/<platform>/<arch>/<shim file>` — the shipped
  ///    prebuilt, the distribution layout (produced by
  ///    native/ci-build-all.sh, committed per native/prebuilt/README.md) —
  ///    in the same walk, right after the local build of that directory, so
  ///    a freshly built shim always wins over a stale prebuilt. Null on
  ///    platforms with no prebuilt lane (see
  ///    [prebuiltLibraryRelativePath]).
  /// 4. Along the same walk, every `.dart_tool/package_config.json` names
  ///    the dartssh2 package root: the shim inside it is a candidate. This
  ///    serves `dart run` of entrypoints in *other* packages that depend on
  ///    dartssh2 (e.g. tp_sshd's `dart run example/demo_sshd.dart`) —
  ///    `dart run` does NOT set [Platform.packageConfig], but the config it
  ///    resolved sits in the `.dart_tool` directory of that package.
  /// 5. The dartssh2 package root recorded in [Platform.packageConfig]
  ///    (what `dart test` and `dart --packages` set). This serves test
  ///    suites of dependent packages (e.g. tp_sshd's `dart test`).
  ///
  /// The shim lives inside the dartssh2 package directory, which no upward
  /// path walk from a sibling package can reach — hence the package-config
  /// strategies on top of the walk.
  ///
  /// Every attempt is made before failing, and the two failure modes are
  /// reported apart: nothing found anywhere (the shim is missing) versus a
  /// candidate that is present but the loader refuses it (a dlopen failure —
  /// typically a missing libcrypto at runtime).
  ///
  /// Assumption: direct runs of this package's own tests and tools start
  /// from a directory at or below the dartssh2 package root (the fork's own
  /// `dart test` gate always runs from `client/packages/dartssh2`), and
  /// dependent packages resolve through their own package config.
  static DynamicLibrary _open() {
    // Insertion-ordered: the same path is reached by several strategies (the
    // walk, the package configs), and a failure report that repeats it is
    // noise.
    final searched = <String>{};

    searched.add(_soname);
    try {
      return DynamicLibrary.open(_soname);
    } on Object {
      // No shim on the loader's search path, which is every checkout that
      // has not bundled one. The file candidates below are the resolution
      // for those; a packaged app returns from here.
    }

    final unloadable = <String>{};
    for (final candidate in _candidatePaths()) {
      searched.add(candidate);
      if (!File(candidate).existsSync()) continue;
      try {
        return DynamicLibrary.open(candidate);
      } on Object catch (error) {
        // The file is there and the loader refused it — a load failure
        // rather than a missing shim. Remember it and keep walking: another
        // candidate (the shipped prebuilt behind a stale local build) may
        // still load, and only the reported failure should name them all.
        unloadable.add('$candidate ($error)');
      }
    }
    if (unloadable.isNotEmpty) {
      throw StateError(
          '$_libraryPath could not be loaded (hard dependency, no fallback). '
          'Found but not loadable: ${unloadable.join('; ')}. '
          'Searched: ${searched.join(', ')}. '
          'A dlopen failure on a file that exists is usually a missing '
          'runtime dependency, not a missing shim (the linux/x64 prebuilt '
          'needs OpenSSL 3\'s libcrypto.so.3). Rebuild it with: $_buildCommand');
    }
    throw StateError('$_libraryPath not found (hard dependency, no fallback). '
        'Searched: ${searched.join(', ')}. '
        'Build it with: $_buildCommand');
  }

  /// Every candidate path, in the documented resolution order.
  static Iterable<String> _candidatePaths() sync* {
    for (final root in _searchRoots()) {
      var dir = root;
      while (true) {
        yield* _shimPathsInDirectory(dir.uri);
        yield* _dartssh2ShimFromPackageConfigAt(dir);
        if (dir.parent.path == dir.path) break;
        dir = dir.parent;
      }
    }
    yield* _packageConfigCandidates();
  }

  /// The candidate paths the loader searches, in resolution order, for this
  /// host. Exposed so the resolution order (the local `native/build.sh`
  /// output first, the shipped prebuilt directly after it) is pinned by
  /// test/src/native_crypto_loader_test.dart without filesystem setup.
  @visibleForTesting
  static List<String> candidatePathsForTesting() => _candidatePaths().toList();

  /// Every load attempt [DynamicLibrary.open] is given, in resolution order:
  /// the bare library name the OS loader resolves first (the packaged
  /// build's layout), then [candidatePathsForTesting]. Exposed for the same
  /// reason, so that ordering is pinned without filesystem setup.
  @visibleForTesting
  static List<String> loadAttemptsForTesting() =>
      [_soname, ..._candidatePaths()];

  /// The shim candidates inside [directoryUri], in order: the local build
  /// output, then the shipped prebuilt.
  static Iterable<String> _shimPathsInDirectory(Uri directoryUri) sync* {
    yield directoryUri.resolve(_libraryPath).toFilePath();
    final prebuilt = _prebuiltPath;
    if (prebuilt != null) {
      yield directoryUri.resolve(prebuilt).toFilePath();
    }
  }

  /// The prebuilt path (`native/prebuilt/<lane>/<shim file>`) for
  /// [operatingSystem] (a [Platform.operatingSystem] value) and [abi],
  /// relative to a dartssh2 package root, or null when the prebuild matrix
  /// (native/ci-build-all.sh) has no lane for that pair.
  ///
  /// The lane names the directory the matrix writes into, so they must stay
  /// in sync with native/ci-build-all.sh and native/prebuilt/README.md.
  /// Android and iOS are deliberately absent: on device the shim has to come
  /// out of the app bundle (jniLibs / Frameworks) and be loaded by soname,
  /// which this directory walk cannot reach. Bundling it there is packaging
  /// work that is not wired yet, so those lanes are build-only for now.
  @visibleForTesting
  static String? prebuiltLibraryRelativePath(String operatingSystem, Abi abi) {
    final lane = _prebuiltLane(operatingSystem, abi);
    if (lane == null) return null;
    return 'native/prebuilt/$lane/${_libraryFileName(operatingSystem)}';
  }

  /// The prebuild matrix lane (`<platform>/<arch>`) for [operatingSystem]
  /// and [abi], or null when the matrix builds nothing for that pair.
  static String? _prebuiltLane(String operatingSystem, Abi abi) {
    if (operatingSystem == 'macos') {
      // One universal binary covers both macOS architectures.
      return 'macos/universal';
    }
    if (operatingSystem == 'windows') {
      return abi == Abi.windowsX64 ? 'windows/x64' : null;
    }
    if (operatingSystem == 'linux') {
      if (abi == Abi.linuxX64) return 'linux/x64';
      if (abi == Abi.linuxArm64) return 'linux/arm64';
    }
    return null;
  }

  /// The shim's file name on [operatingSystem] (a
  /// [Platform.operatingSystem] value), which is also the name
  /// native/build.sh and the prebuild matrix give the artifact there.
  static String _libraryFileName(String operatingSystem) {
    if (operatingSystem == 'macos') return 'libtp_sshd_crypto.dylib';
    if (operatingSystem == 'windows') return 'tp_sshd_crypto.dll';
    return 'libtp_sshd_crypto.so';
  }

  /// The shim path inside the dartssh2 package named by the
  /// `.dart_tool/package_config.json` of [packageDirectory], if such a
  /// config exists there and lists dartssh2.
  static Iterable<String> _dartssh2ShimFromPackageConfigAt(
      Directory packageDirectory) sync* {
    final configUri =
        packageDirectory.uri.resolve('.dart_tool/package_config.json');
    yield* _dartssh2ShimFromConfig(configUri);
  }

  /// The shim path inside the dartssh2 package this isolate resolved
  /// `package:dartssh2/...` imports from, if a package config says.
  static Iterable<String> _packageConfigCandidates() sync* {
    // Platform.packageConfig is the --packages path the VM was started with
    // (dart test / dart --packages set it; dart run does not); it is null
    // in AOT snapshots and dart-run isolates, where the strategies above
    // are the resolution path.
    final configPath = Platform.packageConfig;
    if (configPath == null) return;
    yield* _dartssh2ShimFromConfig(Uri.parse(configPath));
  }

  /// Resolves the dartssh2 package root out of the package config at
  /// [configUri] and yields the shim candidates inside it (the local build
  /// output, then the prebuilt). A missing, unreadable, or malformed config
  /// yields nothing — it only removes this resolution strategy, the path
  /// walks are unchanged.
  static Iterable<String> _dartssh2ShimFromConfig(Uri configUri) sync* {
    try {
      final configFile = File.fromUri(configUri);
      if (!configFile.existsSync()) return;
      final config =
          jsonDecode(configFile.readAsStringSync()) as Map<String, dynamic>;
      final packages = config['packages'];
      if (packages is! List) return;
      for (final package in packages) {
        if (package is Map<String, dynamic> && package['name'] == 'dartssh2') {
          // Directory semantics for the package root: Uri.resolve replaces
          // the last path segment of its base, so without the trailing
          // slash '.../dartssh2' + 'native/...' would drop the package
          // directory itself.
          var root =
              configUri.resolveUri(Uri.parse(package['rootUri'] as String));
          if (!root.path.endsWith('/')) {
            root = root.replace(path: '${root.path}/');
          }
          yield* _shimPathsInDirectory(root);
          return;
        }
      }
    } on Object {
      // An unreadable or malformed package config only removes this
      // resolution strategy; the path walk above is unchanged.
    }
  }

  static List<Directory> _searchRoots() {
    final roots = <Directory>[Directory.current];
    final script = Platform.script;
    if (script.isScheme('file')) {
      final scriptDirectory = File.fromUri(script).parent;
      if (!roots.contains(scriptDirectory)) {
        roots.add(scriptDirectory);
      }
    }
    return roots;
  }

  // --------------------------------------------------------------------
  // Buffer plumbing
  // --------------------------------------------------------------------

  static Uint8List _seal({
    required String algorithm,
    required int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
            Pointer<Uint8>, int, Pointer<Uint8>)
        seal,
    required Uint8List key,
    required int keyLength,
    required Uint8List iv,
    required int ivLength,
    required Uint8List aad,
    required Uint8List plaintext,
  }) {
    _requireLength(key, keyLength, 'key', algorithm);
    _requireLength(iv, ivLength, 'iv', algorithm);
    final outputLength = plaintext.length + 16;
    final keyPointer = _dup(key);
    final ivPointer = _dup(iv);
    final aadPointer = _dup(aad);
    final plaintextPointer = _dup(plaintext);
    final output = malloc<Uint8>(outputLength);
    try {
      final rv = seal(keyPointer, ivPointer, aadPointer, aad.length,
          plaintextPointer, plaintext.length, output);
      if (rv != 0) {
        throw StateError('$algorithm: native seal failed (return code $rv)');
      }
      return Uint8List.fromList(output.asTypedList(outputLength));
    } finally {
      malloc
        ..free(keyPointer)
        ..free(ivPointer)
        ..free(aadPointer)
        ..free(plaintextPointer)
        ..free(output);
    }
  }

  static Uint8List _unseal({
    required String algorithm,
    required int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int,
            Pointer<Uint8>, int, Pointer<Uint8>, Pointer<UintPtr>)
        unseal,
    required Uint8List key,
    required int keyLength,
    required Uint8List iv,
    required int ivLength,
    required Uint8List aad,
    required Uint8List ciphertextAndTag,
  }) {
    _requireLength(key, keyLength, 'key', algorithm);
    _requireLength(iv, ivLength, 'iv', algorithm);
    if (ciphertextAndTag.length < 16) {
      throw ArgumentError.value(
          ciphertextAndTag.length,
          'ciphertextAndTag.length',
          '$algorithm: input must be at least 16 bytes (the tag alone)');
    }
    final outputLength = ciphertextAndTag.length - 16;
    final keyPointer = _dup(key);
    final ivPointer = _dup(iv);
    final aadPointer = _dup(aad);
    final ciphertextPointer = _dup(ciphertextAndTag);
    // The shim rejects a NULL output pointer even when the plaintext is
    // empty, so always allocate at least one byte.
    final output = malloc<Uint8>(outputLength == 0 ? 1 : outputLength);
    final outputLengthOut = malloc<UintPtr>();
    try {
      final rv = unseal(keyPointer, ivPointer, aadPointer, aad.length,
          ciphertextPointer, ciphertextAndTag.length, output, outputLengthOut);
      if (rv != 0) {
        // The shim returns -1 only on tag mismatch / verification failure.
        throw ArgumentError('$algorithm authentication failed');
      }
      final actualLength = outputLengthOut.value;
      if (actualLength != outputLength) {
        throw StateError('$algorithm: native open returned length '
            '$actualLength, expected $outputLength');
      }
      if (outputLength == 0) return Uint8List(0);
      return Uint8List.fromList(output.asTypedList(outputLength));
    } finally {
      malloc
        ..free(keyPointer)
        ..free(ivPointer)
        ..free(aadPointer)
        ..free(ciphertextPointer)
        ..free(output)
        ..free(outputLengthOut);
    }
  }

  /// Copies [bytes] to the native heap. Empty inputs map to `nullptr` with
  /// a zero length, matching the shim's buffer contract.
  static Pointer<Uint8> _dup(Uint8List bytes) {
    if (bytes.isEmpty) return nullptr;
    final pointer = malloc<Uint8>(bytes.length);
    pointer.asTypedList(bytes.length).setAll(0, bytes);
    return pointer;
  }

  static void _requireLength(
      Uint8List bytes, int expected, String name, String algorithm) {
    if (bytes.length != expected) {
      throw ArgumentError.value(bytes.length, '$name.length',
          '$algorithm requires $name to be exactly $expected bytes');
    }
  }
}
