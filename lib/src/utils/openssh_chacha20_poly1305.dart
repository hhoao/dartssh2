import 'dart:typed_data';

import 'package:dartssh2/src/utils/int.dart';
import 'package:dartssh2/src/utils/native_crypto.dart';
import 'package:pointycastle/api.dart' show InvalidCipherTextException;

/// The packet cipher defined by `chacha20-poly1305@openssh.com`.
///
/// This is not the RFC 8439 AEAD construction. OpenSSH uses two independent
/// ChaCha20 keys, encrypts the packet length separately, and authenticates the
/// raw encrypted length and body with Poly1305.
///
/// All cryptography is delegated to the libcrypto shim loaded by
/// [NativeCrypto] (native/tp_sshd_crypto.c via FFI); this class only builds
/// the OpenSSH packet construction around it:
///
///   - the 12-byte nonce is 4 zero bytes + the sequence number big-endian;
///   - the 4-byte length is crypted with K_1 (key bytes 32..63) at counter 0,
///     unauthenticated (encrypt-then-MAC);
///   - the body is encrypted with K_2 (key bytes 0..31) at counter 1, with
///     the ENCRYPTED length as the AEAD associated data, so the Poly1305 tag
///     covers `encrypted_length || encrypted_body`.
class OpenSSHChaCha20Poly1305 {
  static const keySize = 64;
  static const ivSize = 0;
  static const blockSize = 8;
  static const tagSize = 16;
  static const encryptedLengthSize = 4;

  OpenSSHChaCha20Poly1305(Uint8List keyMaterial) {
    if (keyMaterial.length != keySize) {
      throw ArgumentError.value(
        keyMaterial.length,
        'keyMaterial.length',
        'OpenSSH ChaCha20-Poly1305 requires exactly $keySize bytes',
      );
    }

    // PROTOCOL.chacha20poly1305: the first 256 bits are K_2 (payload), the
    // second 256 bits K_1 (length). The shim takes the whole 64-byte key
    // and splits it the same way.
    _key = Uint8List.fromList(keyMaterial);
  }

  late final Uint8List _key;

  /// Encrypts `packet_length || padding_length || payload || padding`.
  Uint8List encryptPacket(Uint8List packet, int sequenceNumber) {
    if (packet.length < encryptedLengthSize) {
      throw ArgumentError.value(
        packet,
        'packet',
        'Packet must include a four-byte length field',
      );
    }

    final nonce = _nonce(sequenceNumber);
    final encryptedLength = NativeCrypto.chachaCryptLength(
      _key,
      nonce,
      Uint8List.sublistView(packet, 0, encryptedLengthSize),
    );

    // The shim encrypts the body with K_2 at counter 1 and appends the
    // Poly1305 tag over `aad || ciphertext` — with the encrypted length as
    // AAD, that is exactly OpenSSH's `encrypted_length || encrypted_body`.
    final encryptedBodyAndTag = NativeCrypto.chachaEncrypt(
      _key,
      nonce,
      encryptedLength,
      Uint8List.sublistView(packet, encryptedLengthSize),
    );

    return Uint8List(packet.length + tagSize)
      ..setRange(0, encryptedLengthSize, encryptedLength)
      ..setRange(
        encryptedLengthSize,
        packet.length + tagSize,
        encryptedBodyAndTag,
      );
  }

  /// Decrypts the encrypted four-byte packet length without authenticating it.
  ///
  /// SSH needs this value to determine how many bytes belong to the packet.
  /// Call [decryptPacket] before using any packet contents.
  int decryptPacketLength(Uint8List encryptedLength, int sequenceNumber) {
    if (encryptedLength.length < encryptedLengthSize) {
      throw ArgumentError.value(
        encryptedLength,
        'encryptedLength',
        'Encrypted packet length must contain at least four bytes',
      );
    }

    final plaintext = NativeCrypto.chachaCryptLength(
      _key,
      _nonce(sequenceNumber),
      Uint8List.sublistView(encryptedLength, 0, encryptedLengthSize),
    );
    return ByteData.sublistView(plaintext).getUint32(0);
  }

  /// Authenticates and decrypts a complete OpenSSH ChaCha20-Poly1305 packet.
  ///
  /// The returned bytes include the decrypted four-byte packet length. No
  /// plaintext is returned unless the Poly1305 tag is valid.
  Uint8List decryptPacket(Uint8List packet, int sequenceNumber) {
    const minimumPacketSize = encryptedLengthSize + tagSize;
    if (packet.length < minimumPacketSize) {
      throw ArgumentError.value(
        packet,
        'packet',
        'Encrypted packet is too short',
      );
    }

    final nonce = _nonce(sequenceNumber);
    final encryptedLength = Uint8List.sublistView(
      packet,
      0,
      encryptedLengthSize,
    );
    final encryptedBodyAndTag = Uint8List.sublistView(
      packet,
      encryptedLengthSize,
    );

    final Uint8List plaintextBody;
    try {
      // The shim verifies the tag in constant time before decrypting and
      // throws ArgumentError on mismatch (NativeCrypto's contract).
      plaintextBody = NativeCrypto.chachaDecrypt(
        _key,
        nonce,
        encryptedLength,
        encryptedBodyAndTag,
      );
    } on ArgumentError {
      // The transport layer has always seen pointycastle's
      // InvalidCipherTextException on auth failure — keep that contract.
      throw InvalidCipherTextException(
        'OpenSSH ChaCha20-Poly1305 authentication failed',
      );
    }

    final plaintextLength = NativeCrypto.chachaCryptLength(
      _key,
      nonce,
      encryptedLength,
    );

    return Uint8List(packet.length - tagSize)
      ..setRange(0, encryptedLengthSize, plaintextLength)
      ..setRange(
        encryptedLengthSize,
        packet.length - tagSize,
        plaintextBody,
      );
  }

  /// The 12-byte nonce the shim expects: 4 zero bytes followed by the
  /// sequence number as a big-endian 64-bit integer.
  Uint8List _nonce(int sequenceNumber) {
    if (sequenceNumber < 0 || sequenceNumber > 0xffffffff) {
      throw RangeError.range(
        sequenceNumber,
        0,
        0xffffffff,
        'sequenceNumber',
      );
    }

    final nonce = Uint8List(12);
    // Two 32-bit writes rather than setUint64, which throws when compiled
    // to JavaScript: see utils/int.dart. sequenceNumber is checked above to
    // fit in 32 bits, so this is always exact.
    ByteData.sublistView(nonce).setUint64Split(4, sequenceNumber);
    return nonce;
  }
}
