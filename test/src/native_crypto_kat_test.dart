// Known-answer tests for the FFI bindings to the tp_sshd_crypto shim
// (native/tp_sshd_crypto.c, built by native/build.sh).
//
// dart:ffi is VM-only, so this suite stays off the web CI job. The AEAD
// cipher paths are FFI-only (no pure-Dart fallback remains);
// ssh_transport_aead_web_test.dart covers only the JS-safety of the AEAD
// nonce arithmetic that the VM path still uses.
//
// Vectors (sources cited at each site):
//   - RFC 8439 section 2.8.2 AEAD_CHACHA20_POLY1305
//   - OpenSSH construction: pinned from this fork's pure-Dart
//     OpenSSHChaCha20Poly1305 (encryptPacket, seq = 1), cross-checked
//     against two independent oracles in native/selftest.c
//   - openSSHConstructionPinnedVectors: class-level (encryptPacket) pins
//     from the pre-FFI pure-Dart implementation — the byte-identical
//     equivalence oracle for the FFI swap
//   - McGrew-Viega GCM test case 16 (AES-256; NIST SP 800-38D / GCM spec)
//   - McGrew-Viega GCM test case 4 (AES-128; the 20-byte-AAD counterpart
//     of case 16)
@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/src/utils/native_crypto.dart';
import 'package:dartssh2/src/utils/openssh_chacha20_poly1305.dart';
import 'package:pointycastle/export.dart';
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
      ..setRange(
          0,
          32,
          hex.decode('808182838485868788898a8b8c8d8e8f'
              '909192939495969798999a9b9c9d9e9f'))
      ..setRange(32, 64, Uint8List(32)); // K_2 unused for the AEAD vector
    final nonce = Uint8List.fromList(hex.decode('070000004041424344454647'));
    final paddedAad =
        Uint8List.fromList(hex.decode('50515253c0c1c2c3c4c5c6c701000000'));
    final plaintext = Uint8List.fromList(
        "Ladies and Gentlemen of the class of '99: If I could offer you "
                'only one tip for the future, sunscreen would be it.'
            .codeUnits);
    final expectedCiphertext = hex.decode('d31a8d34648e60db7b86afbc53ef7ec2'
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
      final tagOnly =
          NativeCrypto.chachaEncrypt(key, nonce, Uint8List(0), Uint8List(0));
      expect(tagOnly.length, 16);
      expect(
        NativeCrypto.chachaDecrypt(key, nonce, Uint8List(0), tagOnly),
        isEmpty,
      );

      // No AAD, nonempty plaintext (RFC 8439 A.3 test 3 shape).
      final noAad =
          NativeCrypto.chachaEncrypt(key, nonce, Uint8List(0), plaintext);
      expect(noAad.length, plaintext.length + 16);
      expect(
        NativeCrypto.chachaDecrypt(key, nonce, Uint8List(0), noAad),
        plaintext,
      );

      // Nonempty AAD, empty plaintext.
      final noPlaintext =
          NativeCrypto.chachaEncrypt(key, nonce, paddedAad, Uint8List(0));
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
    final nonce = Uint8List.fromList(hex.decode('000000000000000000000001'));
    final packet =
        Uint8List.fromList(hex.decode('00000018' // packet_length = 24
            '07' // padding_length
            '74705f73736864207368696d2070696e' // 'tp_sshd shim pin'
            'aabbccddee1122')); // padding
    final sealed = hex.decode('c922a7bd' // encrypted length (K_2, counter 0)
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

  group('openSSHConstructionPinnedVectors', () {
    // Pinned from the fork's pure-Dart (PointyCastle) implementation of
    // OpenSSHChaCha20Poly1305 BEFORE the FFI swap: encryptPacket output for
    // three representative packet sizes, generated by a scratch tool and
    // round-trip-checked at pin time. The FFI-backed class must produce
    // byte-identical bytes (the large case is pinned as a SHA-256 digest plus
    // its first/last 16 bytes to keep this file readable). Key and small
    // packet are the same vector as the loader group above and
    // native/selftest.c.
    final key = Uint8List.fromList(List<int>.generate(64, (i) => i));

    Uint8List packetOfSize(int totalLength) {
      final packet = Uint8List(totalLength);
      ByteData.sublistView(packet).setUint32(0, totalLength - 4);
      for (var i = 4; i < totalLength; i++) {
        packet[i] = (i * 7 + 13) & 0xff;
      }
      packet[4] = 8; // padding_length
      return packet;
    }

    test('small packet (the selftest vector, seq 1)', () {
      final cipher = OpenSSHChaCha20Poly1305(key);
      final packet = Uint8List.fromList(hex.decode('00000018'
          '07'
          '74705f73736864207368696d2070696e'
          'aabbccddee1122'));

      final sealed = cipher.encryptPacket(packet, 1);
      expect(
          sealed,
          hex.decode('c922a7bd'
              '6e280c864279d01e0d021646de34677b'
              '7e5b848c135fed571404c40e1beb2f2b'
              'f88824800e1d69bd'));
      expect(cipher.decryptPacket(sealed, 1), packet);
      expect(cipher.decryptPacketLength(sealed, 1), 24);
    });

    test('mid-size packet (~1 KiB, seq 42)', () {
      final cipher = OpenSSHChaCha20Poly1305(key);
      final packet = packetOfSize(1028);

      final sealed = cipher.encryptPacket(packet, 42);
      expect(
          sealed,
          hex.decode(
              '08ce9c17f6619cb43f7e1ea44c08111c7075235d92e6b5d6ad7e3008a73feb11'
              '7f189257498198eeadae1b37162110779e3fb5f731cdb9509def664269e18da1'
              '724a7d9a6572e23ddfd784f5f79cfa6600dd35aeb5769bd3f419033206c07567'
              '64f955fa24ca3ecebd822ceb5ea2b32dfa1dd7c02bcf84a0d83155bb25e7bcf7'
              '019bcd3edadd31dbfb62ab5473f3ef419bc8d6cf8960db388199d1406aada562'
              'd13e76019d49c52853fd403e242565a91d7222ea81bcaa40fc8e815aa51aac8a'
              '4300a29a30042d2e1e5243a64db28a643b3be001d0b6fe88c31131c71c414565'
              '7cf281b93b300bcc6de1b45c6b086b8f1799c3beb324a2eb888dab15847de129'
              'b49b5e245c1f6fa81690deb04b13d2689d332dc38068c2dd3b69c78b199a6553'
              'e98fffbc14f5d7925923119c60d6b0897b0b6fbdb6df79034fc3c827f4857ed0'
              '64354ef16f981ebd383a8f39e4015b2c454f4417e66a2eb90254296ade7d3457'
              '59a5cbaed6afbc706256fc2fd655ab7bd0b7607a7e8f12825105995a5b045aa7'
              'ac72ea3037e513aa3b8282ec9e7cc3fc17bbbde00c011906d196e47a5afe4920'
              '07f4e492db447ee1eca51cc4715e445564f3d30c190b46c6e8eeae3600a22163'
              'f46b44d3dcc37b5338ef4361517f1a118076112ea8731cb3bba93afc1f772634'
              '64bb9485528c6c06c8ca8e62c647419402f84efe86f8cabe1c9f2093a35b5ca8'
              '73c47fd4709ba4b4c145d2ca524899b3dd45bcdbb479c126a09dde119310a8bd'
              '63d8499c6254c1ae289479355d0f3bed4dc60cfecf605512ec5ee2d03199bb33'
              '349f3081665d3b72451521d1b8605d5f8bb3721a9f23734893c482f58df872be'
              '30ff774ccd721d81f5abed2c8ec66518f9630fd1d898f8fe69dd85a5a31f7725'
              'd054ac543809ddcd3e9f563668907b3d05b792ce6bd24d63fd4ded5fb9cef30b'
              '747022c9786b6f36e4657426e9f7e2427c8b4a9af31f755e28b04deb3a285f34'
              '41ef06ca7ed569d2f99a875cfd00cb5daa95ee5f59da8d10bd2d3f053eed0586'
              '2e8fa38a1da7898527c476160db0c8a01d14c6220a7965e6ec13a05a1f554516'
              '345423db58e9252f1d5aacff02e3f6b9b76be408e2424aa797bb24fc66fc23b1'
              '67fecc0e7dfa85f7183f6a37596ccb2ac4517e926b925a6b5c0b10d0ddd73c93'
              'c74904c92b55d900c46d0d34435cd635a0f1695bb70a18e1ef0319deb4414d49'
              'f04c252999ccaa856c6cbb3d3ec4113258cf558b4c8b173e5fe100caa57deada'
              'ed496a859955603ce607d08432e2c1073e2cc9473b00177596d04250b2bd20bb'
              '6696a0869ac0b443bc6e1c41d7991d44dd0e8644944a7424a2c77bc68cce64af'
              'c8d9a4ff6aae84f65263012114e321ce59e5db29a5ea82e99c49a6b2568eb85a'
              'f10e8c05955f4f3ac5cf2a2a7db9ed4c84f184d060779d3e9a39484196d840c9'
              'be832ba09a8e7ba1d0e8c090a59963b6c5d6f316'));
      expect(sealed.length, 1028 + 16);
      expect(cipher.decryptPacket(sealed, 42), packet);
    });

    test('large packet (~32 KiB, seq 0x12345678)', () {
      final cipher = OpenSSHChaCha20Poly1305(key);
      final packet = packetOfSize(32772);

      final sealed = cipher.encryptPacket(packet, 0x12345678);
      expect(sealed.length, 32772 + 16);
      expect(sealed.sublist(0, 16),
          hex.decode('3b090b8ca2b04e69da0d2008711ae545'));
      expect(sealed.sublist(sealed.length - 16),
          hex.decode('c7ffb4262efd39a2157cc358b21cbc8a'));
      expect(hex.encode(SHA256Digest().process(sealed)),
          'f44da7ae7befe71082be3bb5e25250c98c954c3fe5366bd69833183e61c7d9c8');
      expect(cipher.decryptPacket(sealed, 0x12345678), packet);
    });
  });

  group('aesGcmSeal/aesGcmOpen', () {
    // McGrew-Viega GCM test case 16 (AES-256, 20-byte AAD, 60-byte
    // plaintext). Note the plaintext ends ...e657ba637b39 (57, not 5b —
    // see native/selftest.c for the transcription-slip warning).
    final key = Uint8List.fromList(hex.decode('feffe9928665731c6d6a8f9467308308'
        'feffe9928665731c6d6a8f9467308308'));
    final iv = Uint8List.fromList(hex.decode('cafebabefacedbaddecaf888'));
    final aad = Uint8List.fromList(
        hex.decode('feedfacedeadbeeffeedfacedeadbeefabaddad2'));
    final plaintext =
        Uint8List.fromList(hex.decode('d9313225f88406e5a55909c5aff5269a'
            '86a7a9531534f7da2e4c303d8a318a72'
            '1c3c0c95956809532fcf0e2449a6b525'
            'b16aedf5aa0de657ba637b39'));
    final expectedCiphertext = hex.decode('522dc1f099567d07f47f37a32a84427d'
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

    // The pre-FFI _processAead (ssh_transport.dart) was exactly this
    // pointycastle expression with the nonce built by _nonceForSequence:
    // these mirrors pin the transport swap's equivalence without touching
    // the private method, and pin the failure shape the swap's error
    // mapping has to preserve.
    test('matches the pointycastle GCMBlockCipher on the same vector', () {
      Uint8List referenceProcess(bool forEncryption, Uint8List input) {
        final cipher = GCMBlockCipher(AESEngine());
        cipher.init(
          forEncryption,
          AEADParameters(KeyParameter(key), 128, iv, aad),
        );
        return cipher.process(input);
      }

      final sealed = NativeCrypto.aesGcmSeal(key, iv, aad, plaintext);
      expect(sealed, referenceProcess(true, plaintext));
      expect(
        NativeCrypto.aesGcmOpen(key, iv, aad, sealed),
        referenceProcess(false, sealed),
      );
    });

    test(
        'pointycastle GCMBlockCipher throws InvalidCipherTextException on '
        'tamper', () {
      final sealed = NativeCrypto.aesGcmSeal(key, iv, aad, plaintext);
      sealed[sealed.length - 1] ^= 0x01;
      final cipher = GCMBlockCipher(AESEngine());
      cipher.init(
        false,
        AEADParameters(KeyParameter(key), 128, iv, aad),
      );
      expect(
        () => cipher.process(sealed),
        throwsA(isA<InvalidCipherTextException>()),
      );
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

  group('aesGcm128Seal/aesGcm128Open', () {
    // McGrew-Viega GCM test case 4 (AES-128, 20-byte AAD, 60-byte
    // plaintext): the AES-128 counterpart of the case-16 vector above (same
    // IV, AAD, and plaintext, half-length key). Cross-checked
    // byte-for-byte against OpenSSL's own crypto/evp/evptests.txt entry for
    // this vector.
    final key =
        Uint8List.fromList(hex.decode('feffe9928665731c6d6a8f9467308308'));
    final iv = Uint8List.fromList(hex.decode('cafebabefacedbaddecaf888'));
    final aad = Uint8List.fromList(
        hex.decode('feedfacedeadbeeffeedfacedeadbeefabaddad2'));
    final plaintext =
        Uint8List.fromList(hex.decode('d9313225f88406e5a55909c5aff5269a'
            '86a7a9531534f7da2e4c303d8a318a72'
            '1c3c0c95956809532fcf0e2449a6b525'
            'b16aedf5aa0de657ba637b39'));
    final expectedCiphertext = hex.decode('42831ec2217774244b7221b784d0d49c'
        'e3aa212f2c02a4e035c17e2329aca12e'
        '21d514b25466931c7d8f6a5aac84aa05'
        '1ba30b396a0aac973d58e091');
    final expectedTag =
        Uint8List.fromList(hex.decode('5bc94fbc3221a5db94fae95ae7121a47'));

    test('McGrew-Viega GCM test case 4 (AES-128)', () {
      final sealed = NativeCrypto.aesGcm128Seal(key, iv, aad, plaintext);
      expect(sealed.length, plaintext.length + 16);
      expect(sealed.sublist(0, 60), expectedCiphertext);
      expect(sealed.sublist(60), expectedTag);
      final opened = NativeCrypto.aesGcm128Open(key, iv, aad, sealed);
      expect(opened, plaintext);
    });

    // The pre-FFI _processAead (ssh_transport.dart) dispatched aes128gcm to
    // exactly this pointycastle expression with the nonce built by
    // _nonceForSequence: this mirror pins the transport swap's equivalence.
    test('matches the pointycastle GCMBlockCipher on the same vector', () {
      Uint8List referenceProcess(bool forEncryption, Uint8List input) {
        final cipher = GCMBlockCipher(AESEngine());
        cipher.init(
          forEncryption,
          AEADParameters(KeyParameter(key), 128, iv, aad),
        );
        return cipher.process(input);
      }

      final sealed = NativeCrypto.aesGcm128Seal(key, iv, aad, plaintext);
      expect(sealed, referenceProcess(true, plaintext));
      expect(
        NativeCrypto.aesGcm128Open(key, iv, aad, sealed),
        referenceProcess(false, sealed),
      );
    });

    test('throws ArgumentError when the tag does not verify', () {
      final sealed = NativeCrypto.aesGcm128Seal(key, iv, aad, plaintext);
      sealed[sealed.length - 1] ^= 0x01;
      expect(
        () => NativeCrypto.aesGcm128Open(key, iv, aad, sealed),
        throwsArgumentError,
      );
    });

    test('throws ArgumentError when the ciphertext is tampered', () {
      final sealed = NativeCrypto.aesGcm128Seal(key, iv, aad, plaintext);
      sealed[10] ^= 0x01;
      expect(
        () => NativeCrypto.aesGcm128Open(key, iv, aad, sealed),
        throwsArgumentError,
      );
    });

    test('rejects a key of the wrong length', () {
      final tooLong = Uint8List(32);
      expect(
        () => NativeCrypto.aesGcm128Seal(tooLong, iv, aad, plaintext),
        throwsArgumentError,
      );
    });
  });
}
