// Known-answer tests for the FFI bindings to the tp_sshd_crypto shim
// (native/tp_sshd_crypto.c, built by native/build.sh).
//
// dart:ffi is VM-only, so this suite stays off the web CI job; the web
// coverage for the AEAD ciphers keeps running the pure-Dart path (see
// ssh_transport_aead_web_test.dart).
//
// Vectors (sources cited at each site):
//   - RFC 8439 section 2.8.2 AEAD_CHACHA20_POLY1305
//   - OpenSSH construction: pinned from this fork's pure-Dart
//     OpenSSHChaCha20Poly1305 (encryptPacket, seq = 1), cross-checked
//     against two independent oracles in native/selftest.c
//   - McGrew-Viega GCM test case 16 (AES-256; NIST SP 800-38D / GCM spec)
@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/src/utils/native_crypto.dart';
import 'package:test/test.dart';

void main() {
  group('chachaEncrypt/chachaDecrypt', () {
    // RFC 8439 section 2.8.2. To exercise the shim with this AEAD vector,
    // the 12-byte AAD must be padded to a 16-byte multiple per section
    // 2.8.1 — the shim feeds aad || ciphertext to Poly1305 continuously
    // (the OpenSSH construction), so the published RFC 8439 AEAD tag
    // (1ae10b59..., which covers pad16(aad) || ct || len(aad) || len(ct))
    // is intentionally NOT what it produces. The expected tag below is the
    // OpenSSH construction over the same inputs, triple-oracle verified in
    // native/selftest.c (pure-Dart, independent reference implementation,
    // and `openssl mac Poly1305`).
    final key = Uint8List(64)
      ..setRange(0, 32, hex.decode(
          '808182838485868788898a8b8c8d8e8f'
          '909192939495969798999a9b9c9d9e9f'))
      ..setRange(32, 64, Uint8List(32)); // K_2 unused for the AEAD vector
    final nonce =
        Uint8List.fromList(hex.decode('070000004041424344454647'));
    final paddedAad = Uint8List.fromList(hex.decode(
        '50515253c0c1c2c3c4c5c6c701000000'));
    final plaintext = Uint8List.fromList(
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        'only one tip for the future, sunscreen would be it.'
            .codeUnits);
    final expectedCiphertext = hex.decode(
        'd31a8d34648e60db7b86afbc53ef7ec2'
        'a4aded51296e08fea9e2b5a736ee62d6'
        '3dbea45e8ca9671282fafb69da92728b'
        '1a71de0a9e060b2905d6a5b67ecd3b36'
        '92ddbd7f2d778b8c9803aee328091b58'
        'fab324e4fad675945585808b4831d7bc'
        '3ff4def08e4b7a9de576d26586cec64b'
        '6116');
    final expectedTag =
        Uint8List.fromList(hex.decode('bb3d8a63b627b6a2a50a44bc2262e649'));

    test('RFC 8439 2.8.2 AEAD round trip', () {
      expect(plaintext.length, 114);
      final sealed =
          NativeCrypto.chachaEncrypt(key, nonce, paddedAad, plaintext);
      expect(sealed.length, plaintext.length + 16);
      expect(sealed.sublist(0, 114), expectedCiphertext);
      expect(sealed.sublist(114), expectedTag);
      final opened = NativeCrypto.chachaDecrypt(key, nonce, paddedAad, sealed);
      expect(opened, plaintext);
    });

    test('throws ArgumentError when the tag does not verify', () {
      final sealed =
          NativeCrypto.chachaEncrypt(key, nonce, paddedAad, plaintext);
      sealed[sealed.length - 1] ^= 0x01;
      expect(
        () => NativeCrypto.chachaDecrypt(key, nonce, paddedAad, sealed),
        throwsArgumentError,
      );
    });

    test('empty AAD and empty plaintext edges', () {
      // No AAD, no plaintext: the output is exactly the 16-byte tag.
      final tagOnly = NativeCrypto.chachaEncrypt(key, nonce, Uint8List(0),
          Uint8List(0));
      expect(tagOnly.length, 16);
      expect(
        NativeCrypto.chachaDecrypt(key, nonce, Uint8List(0), tagOnly),
        isEmpty,
      );

      // No AAD, nonempty plaintext (RFC 8439 A.3 test 3 shape).
      final noAad = NativeCrypto.chachaEncrypt(key, nonce, Uint8List(0),
          plaintext);
      expect(noAad.length, plaintext.length + 16);
      expect(
        NativeCrypto.chachaDecrypt(key, nonce, Uint8List(0), noAad),
        plaintext,
      );

      // Nonempty AAD, empty plaintext.
      final noPlaintext = NativeCrypto.chachaEncrypt(key, nonce, paddedAad,
          Uint8List(0));
      expect(noPlaintext.length, 16);
      expect(
        NativeCrypto.chachaDecrypt(key, nonce, paddedAad, noPlaintext),
        isEmpty,
      );
    });
  });

  group('chachaCryptLength + OpenSSH construction', () {
    // Pinned from the fork's pure-Dart OpenSSHChaCha20Poly1305:
    // encryptPacket(packet, seq = 1) with key = 0x00..0x3f (see
    // native/selftest.c for the oracle cross-checks).
    final key = Uint8List.fromList(List<int>.generate(64, (i) => i));
    final nonce =
        Uint8List.fromList(hex.decode('000000000000000000000001'));
    final packet = Uint8List.fromList(hex.decode(
        '00000018' // packet_length = 24
        '07' // padding_length
        '74705f73736864207368696d2070696e' // 'tp_sshd shim pin'
        'aabbccddee1122')); // padding
    final sealed = hex.decode(
        'c922a7bd' // encrypted length (K_2, counter 0)
        '6e280c864279d01e0d021646de34677b'
        '7e5b848c135fed571404c40e1beb2f2b'
        'f88824800e1d69bd'); // last 16 bytes = poly1305 tag

    test('matches the pinned pure-Dart vector (seq 1)', () {
      final encryptedLength = NativeCrypto.chachaCryptLength(
          key, nonce, Uint8List.sublistView(packet, 0, 4));
      expect(encryptedLength, sealed.sublist(0, 4));

      final encryptedBodyAndTag = NativeCrypto.chachaEncrypt(
        key,
        nonce,
        Uint8List.fromList(sealed.sublist(0, 4)),
        Uint8List.sublistView(packet, 4),
      );
      expect(encryptedBodyAndTag.length, packet.length - 4 + 16);
      expect(encryptedBodyAndTag, sealed.sublist(4));

      final openedBody = NativeCrypto.chachaDecrypt(
        key,
        nonce,
        Uint8List.fromList(sealed.sublist(0, 4)),
        Uint8List.fromList(sealed.sublist(4)),
      );
      expect(openedBody, Uint8List.sublistView(packet, 4));

      // chacha20 is symmetric: the same call decrypts the length back.
      final decryptedLength = NativeCrypto.chachaCryptLength(
          key, nonce, Uint8List.fromList(sealed.sublist(0, 4)));
      expect(decryptedLength, Uint8List.sublistView(packet, 0, 4));
    });
  });

  group('aesGcmSeal/aesGcmOpen', () {
    // McGrew-Viega GCM test case 16 (AES-256, 20-byte AAD, 60-byte
    // plaintext). Note the plaintext ends ...e657ba637b39 (57, not 5b —
    // see native/selftest.c for the transcription-slip warning).
    final key = Uint8List.fromList(hex.decode(
        'feffe9928665731c6d6a8f9467308308'
        'feffe9928665731c6d6a8f9467308308'));
    final iv = Uint8List.fromList(hex.decode('cafebabefacedbaddecaf888'));
    final aad = Uint8List.fromList(hex.decode(
        'feedfacedeadbeeffeedfacedeadbeefabaddad2'));
    final plaintext = Uint8List.fromList(hex.decode(
        'd9313225f88406e5a55909c5aff5269a'
        '86a7a9531534f7da2e4c303d8a318a72'
        '1c3c0c95956809532fcf0e2449a6b525'
        'b16aedf5aa0de657ba637b39'));
    final expectedCiphertext = hex.decode(
        '522dc1f099567d07f47f37a32a84427d'
        '643a8cdcbfe5c0c97598a2bd2555d1aa'
        '8cb08e48590dbb3da7b08b1056828838'
        'c5f61e6393ba7a0abcc9f662');
    final expectedTag =
        Uint8List.fromList(hex.decode('76fc6ece0f4e1768cddf8853bb2d551b'));

    test('NIST GCM test case 16 (AES-256)', () {
      final sealed = NativeCrypto.aesGcmSeal(key, iv, aad, plaintext);
      expect(sealed.length, plaintext.length + 16);
      expect(sealed.sublist(0, 60), expectedCiphertext);
      expect(sealed.sublist(60), expectedTag);
      final opened = NativeCrypto.aesGcmOpen(key, iv, aad, sealed);
      expect(opened, plaintext);
    });

    test('throws ArgumentError when the tag does not verify', () {
      final sealed = NativeCrypto.aesGcmSeal(key, iv, aad, plaintext);
      sealed[sealed.length - 1] ^= 0x01;
      expect(
        () => NativeCrypto.aesGcmOpen(key, iv, aad, sealed),
        throwsArgumentError,
      );
    });

    test('throws ArgumentError when the ciphertext is tampered', () {
      final sealed = NativeCrypto.aesGcmSeal(key, iv, aad, plaintext);
      sealed[10] ^= 0x01;
      expect(
        () => NativeCrypto.aesGcmOpen(key, iv, aad, sealed),
        throwsArgumentError,
      );
    });

    test('empty AAD and empty plaintext edges', () {
      // No AAD, no plaintext: the output is exactly the 16-byte tag.
      final tagOnly =
          NativeCrypto.aesGcmSeal(key, iv, Uint8List(0), Uint8List(0));
      expect(tagOnly.length, 16);
      expect(NativeCrypto.aesGcmOpen(key, iv, Uint8List(0), tagOnly), isEmpty);

      // No AAD, nonempty plaintext.
      final noAad = NativeCrypto.aesGcmSeal(key, iv, Uint8List(0), plaintext);
      expect(noAad.length, plaintext.length + 16);
      expect(NativeCrypto.aesGcmOpen(key, iv, Uint8List(0), noAad), plaintext);

      // Nonempty AAD, empty plaintext.
      final noPlaintext = NativeCrypto.aesGcmSeal(key, iv, aad, Uint8List(0));
      expect(noPlaintext.length, 16);
      expect(NativeCrypto.aesGcmOpen(key, iv, aad, noPlaintext), isEmpty);
    });
  });
}
