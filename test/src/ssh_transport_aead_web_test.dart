// A web-runnable AEAD test.
//
// ssh_transport_aead_test.dart exercises SSHTransport's private AES-GCM/
// ChaCha20-Poly1305 machinery directly via dart:mirrors, which is VM-only —
// and the AEAD cipher paths themselves are FFI-only since the libcrypto
// swap (dart:ffi has no web compilation), so there is no web AEAD *cipher*
// coverage to keep. What is still web-relevant is the nonce arithmetic:
// SSHTransport._nonceForSequence derives an AEAD nonce from an IV and a
// packet sequence number via ByteData.addToUint64Split (see
// lib/src/utils/int.dart, added for W-01: ByteData.getUint64/setUint64
// throw when compiled to JavaScript), and the VM/FFI path still runs that
// exact code. This file mirrors _nonceForSequence at the function level and
// checks it behaves correctly when compiled to JS.

import 'dart:typed_data';

import 'package:dartssh2/src/utils/int.dart';
import 'package:test/test.dart';

/// Mirrors SSHTransport._nonceForSequence.
Uint8List _nonceForSequence(Uint8List iv, int sequence) {
  final nonce = Uint8List.fromList(iv);
  ByteData.sublistView(nonce).addToUint64Split(4, sequence);
  return nonce;
}

void main() {
  group('AES-GCM nonce derivation (RFC 5647 invocation counter)', () {
    test('increments the low word of the counter for consecutive packets', () {
      // Fixed 4-byte field + all-zero invocation counter.
      final iv = Uint8List.fromList([1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0]);

      expect(
        _nonceForSequence(iv, 0),
        [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0],
      );
      expect(
        _nonceForSequence(iv, 1),
        [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 1],
      );
      expect(
        _nonceForSequence(iv, 0x100),
        [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 1, 0],
      );
    });

    test(
        'carries into the high word of the counter without ever combining '
        'it into a single int', () {
      final iv = Uint8List.fromList(
        [9, 9, 9, 9, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF],
      );

      final nonce = _nonceForSequence(iv, 1);
      expect(nonce, [9, 9, 9, 9, 0, 0, 0, 1, 0, 0, 0, 0]);
    });

    test(
        'is exact when the counter is derived from key material and has '
        'its top bit set -- the case that would need >53 bits if combined '
        'into a single int', () {
      final iv = Uint8List.fromList(
        [0, 0, 0, 0, 0x80, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF],
      );

      final nonce = _nonceForSequence(iv, 1);
      expect(nonce, [0, 0, 0, 0, 0x80, 0, 0, 1, 0, 0, 0, 0]);
    });

    test('the IV itself is not mutated', () {
      final iv = Uint8List.fromList([1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0]);
      final original = Uint8List.fromList(iv);
      _nonceForSequence(iv, 42);
      expect(iv, original);
    });
  });
}
