// Loader resolution tests for the tp_sshd_crypto shim
// (lib/src/utils/native_crypto.dart, native/tp_sshd_crypto.c).
//
// The loader searches the native/build.sh output inside each search root
// first and the shipped prebuilt (`native/prebuilt/<lane>/<file>`, produced
// by native/ci-build-all.sh and committed per native/prebuilt/README.md)
// second. The lane mapping is a pure function of the platform operating
// system and ABI, so every lane is checked from any host; the last test pins
// that the lanes this repository commits actually exist at the path the
// loader resolves.
@TestOn('vm')
library;

import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:dartssh2/src/utils/native_crypto.dart';
import 'package:test/test.dart';

/// The prebuilt artifacts committed to this repository (not CI outputs).
/// Same content model as flutter_pty_new's prebuilts: binaries in git.
const _committedLanes = <String>[
  'native/prebuilt/linux/x64/libtp_sshd_crypto.so',
];

void main() {
  group('prebuiltLibraryRelativePath', () {
    test('linux: one .so per architecture', () {
      expect(
        NativeCrypto.prebuiltLibraryRelativePath('linux', Abi.linuxX64),
        'native/prebuilt/linux/x64/libtp_sshd_crypto.so',
      );
      expect(
        NativeCrypto.prebuiltLibraryRelativePath('linux', Abi.linuxArm64),
        'native/prebuilt/linux/arm64/libtp_sshd_crypto.so',
      );
    });

    test('macos: one universal .dylib for both architectures', () {
      expect(
        NativeCrypto.prebuiltLibraryRelativePath('macos', Abi.macosArm64),
        'native/prebuilt/macos/universal/libtp_sshd_crypto.dylib',
      );
      expect(
        NativeCrypto.prebuiltLibraryRelativePath('macos', Abi.macosX64),
        'native/prebuilt/macos/universal/libtp_sshd_crypto.dylib',
      );
    });

    test('windows: .dll without the lib prefix, x64 lane only', () {
      expect(
        NativeCrypto.prebuiltLibraryRelativePath('windows', Abi.windowsX64),
        'native/prebuilt/windows/x64/tp_sshd_crypto.dll',
      );
      expect(
        NativeCrypto.prebuiltLibraryRelativePath('windows', Abi.windowsArm64),
        isNull,
      );
    });

    test('no lane where the matrix builds nothing', () {
      // Android/iOS get the shim from the app packaging flow (jniLibs,
      // Frameworks), not from the loader's directory walk, and the matrix
      // has no 32-bit, RISC-V, or Fuchsia lane.
      const absent = <(String, Abi)>[
        ('android', Abi.androidArm64),
        ('android', Abi.androidX64),
        ('ios', Abi.iosArm64),
        ('fuchsia', Abi.fuchsiaX64),
        ('linux', Abi.linuxIA32),
        ('linux', Abi.linuxRiscv64),
      ];
      for (final (os, abi) in absent) {
        expect(NativeCrypto.prebuiltLibraryRelativePath(os, abi), isNull,
            reason: '$os/$abi has no prebuilt lane');
      }
    });
  });

  test('the loader searches the prebuilt right after the local build', () {
    final lane = NativeCrypto.prebuiltLibraryRelativePath(
        Platform.operatingSystem, Abi.current());
    if (lane == null) {
      // This host ABI has no prebuilt lane; the local build.sh output is the
      // only candidate, so there is no order to pin.
      return;
    }
    final fileName = lane.split('/').last;
    final paths = NativeCrypto.candidatePathsForTesting();
    // dart test runs with the package root as the working directory, which
    // is the loader's first search root.
    final local =
        Directory.current.uri.resolve('native/$fileName').toFilePath();
    final prebuilt = Directory.current.uri.resolve(lane).toFilePath();
    expect(paths, contains(local));
    expect(paths, contains(prebuilt));
    expect(paths.indexOf(prebuilt), paths.indexOf(local) + 1,
        reason: 'the prebuilt must come directly after the local build in '
            'the same search root: $paths');
  });

  test('the committed prebuilt lanes exist at the resolved paths', () async {
    // Resolve the dartssh2 package root without depending on the working
    // directory: the loader's prebuilt candidates are package-relative.
    final resolved = await Isolate.resolvePackageUri(
        Uri.parse('package:dartssh2/src/utils/native_crypto.dart'));
    expect(resolved, isNotNull);
    final packageRoot = File.fromUri(resolved!)
        .parent // lib/src/utils
        .parent // lib/src
        .parent // lib
        .parent; // dartssh2
    for (final lane in _committedLanes) {
      expect(File.fromUri(packageRoot.uri.resolve(lane)).existsSync(), isTrue,
          reason: 'the prebuilt the loader resolves for its committed lanes '
              'is missing: $lane');
    }
  });
}
