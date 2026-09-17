// Loader resolution tests for the tp_sshd_crypto shim
// (lib/src/utils/native_crypto.dart, native/tp_sshd_crypto.c).
//
// The loader asks the OS loader for the bare soname first — the packaged
// build's layout (jniLibs / Frameworks / a bundle lib directory on the
// loader's search path), where nothing the directory walk can reach exists.
// Then it searches the native/build.sh output inside each search root and the
// shipped prebuilt (`native/prebuilt/<lane>/<file>`, produced by
// native/ci-build-all.sh and committed per native/prebuilt/README.md) second.
// The lane mapping is a pure function of the platform operating system and
// ABI, so every lane is checked from any host; one test pins that the lanes
// this repository commits actually exist at the path the loader resolves, and
// one proves the soname attempt against the platform loader itself.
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

/// The file name of the shim on this host — the name the OS loader is asked
/// for by bare soname in a packaged build. Spelled out here rather than read
/// back from the loader so the expectation is independent of it.
final _hostSoname = Platform.isMacOS
    ? 'libtp_sshd_crypto.dylib'
    : Platform.isWindows
        ? 'tp_sshd_crypto.dll'
        : 'libtp_sshd_crypto.so';

/// The prebuilt lane for this host ABI, or null when the matrix builds none.
final _hostLane = NativeCrypto.prebuiltLibraryRelativePath(
    Platform.operatingSystem, Abi.current());

/// Why the soname probe cannot run on this host, or null when it can.
///
/// The probe steers the child process's library search path and needs a
/// shim on this host to find, so it is limited to the lanes this repository
/// commits and the platforms whose loader reads that variable.
final _sonameProbeSkipReason = Platform.isWindows
    ? 'the Windows loader searches the child PATH, which the probe does not '
        'set up'
    : _hostLane == null
        ? 'the prebuild matrix has no lane for this host ABI'
        : !File(Directory.current.uri.resolve(_hostLane!).toFilePath())
                .existsSync()
            ? 'the prebuilt for this host is not checked out: $_hostLane'
            : null;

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

  group('bare soname (packaged builds)', () {
    test('the soname is the first load attempt', () {
      final attempts = NativeCrypto.loadAttemptsForTesting();
      expect(attempts.first, _hostSoname,
          reason: 'a packaged build (Android jniLibs, iOS Frameworks, a '
              'desktop bundle) is only reachable by name, so the soname must '
              'be tried before any path: $attempts');
      expect(attempts.first, isNot(contains(Platform.pathSeparator)),
          reason: 'the soname is a bare name, not a path: $attempts');
      expect(attempts.skip(1).toList(), NativeCrypto.candidatePathsForTesting(),
          reason: 'the file candidates must keep their documented order '
              'behind the soname attempt');
    });

    test('the platform loader resolves the shim by that soname', () async {
      // The mechanism the soname attempt exists for: with the shim's
      // directory on the loader's search path — the shape of a bundled app —
      // nothing the directory walk can reach is needed. LD_LIBRARY_PATH can
      // only steer a process at start, hence the child.
      final prebuiltDirectory =
          Directory.current.uri.resolve(_hostLane!).resolve('.').toFilePath();
      final temp = Directory.systemTemp.createTempSync('tp_sshd_soname');
      addTearDown(() => temp.deleteSync(recursive: true));
      final probe = File('${temp.path}/soname_probe.dart')
        ..writeAsStringSync('''
import 'dart:ffi';

void main() {
  final library = DynamicLibrary.open('$_hostSoname');
  library.lookup<NativeFunction<Int32 Function()>>('tp_aes128gcm_seal');
  print('resolved $_hostSoname');
}
''');
      final result = await Process.run(
        Platform.resolvedExecutable,
        ['run', probe.path],
        environment: {
          if (Platform.isMacOS)
            'DYLD_LIBRARY_PATH': prebuiltDirectory
          else
            'LD_LIBRARY_PATH': prebuiltDirectory,
        },
      );
      expect(result.exitCode, 0,
          reason: 'stdout: ${result.stdout}\nstderr: ${result.stderr}');
      expect(result.stdout, contains('resolved $_hostSoname'));
    }, skip: _sonameProbeSkipReason);
  });
}
