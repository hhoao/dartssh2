/*
 * tp_sshd_crypto.h — C shim over libcrypto for the SSH packet-cipher
 * families used by dartssh2/tp_sshd: OpenSSH EtM chacha20-poly1305,
 * AES-128-GCM, and AES-256-GCM.
 *
 * This shim is TRANSLATION-ONLY: it contains no crypto of its own except a
 * public-domain Poly1305 (see tp_sshd_crypto.c for the rationale). All
 * cipher and MAC strength comes from the system libcrypto (OpenSSL/LibreSSL
 * EVP API, <openssl/evp.h>). Tasks 2-4 of the FFI crypto plan bind to the
 * declarations below VERBATIM via dart:ffi — do not change signatures.
 *
 * Buffer contract (all functions): the shim NEVER allocates. All output
 * buffers are caller-owned. All functions return 0 on success and -1 on any
 * failure, with no output buffer left in a success-looking state (the exact
 * failure behavior per function is documented on it).
 */

#ifndef TP_SSHD_CRYPTO_H
#define TP_SSHD_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * OpenSSH EtM chacha20-poly1305 (PROTOCOL.chacha20poly1305).
 *
 * key is 64 bytes: K_2 (payload, bytes 0..31) and K_1 (length, bytes
 * 32..63) — PROTOCOL.chacha20poly1305 names the SECOND 256 bits K_1.
 * nonce is 12 bytes: 4 zero bytes + sequence number big-endian (the OpenSSH
 * construction; the Dart side builds it today — the shim takes it pre-built).
 *
 * The OpenSSH variant is NOT the RFC 8439 AEAD construction and therefore
 * cannot use EVP_chacha20_poly1305 directly. Each call below is the raw
 * AEAD-shaped core of the construction:
 *
 *   - the Poly1305 one-time key is the first 32 bytes of chacha20(K_2,
 *     nonce, counter = 0);
 *   - the whole plaintext is encrypted with chacha20(K_2, nonce, counter = 1);
 *   - the 16-byte tag is Poly1305 over the byte stream `aad || ciphertext`
 *     fed CONTINUOUSLY (no padding is inserted between aad and ciphertext;
 *     the final partial block gets the standard Poly1305 0x01 padding).
 *
 * OpenSSH packets map onto this exactly: the caller encrypts the 4-byte
 * packet length separately with tp_chacha20poly1305_crypt_length() (K_1,
 * counter 0) and passes the ENCRYPTED length as `aad` with the packet body
 * (everything after the length field) as `plaintext`. The resulting tag is
 * then byte-identical to OpenSSH's Poly1305 over encrypted_length ||
 * encrypted_body.
 *
 * Callers wanting the RFC 8439 AEAD tag instead (e.g. for the section 2.8.2
 * known-answer vector) must pass `aad` already padded to a 16-byte multiple
 * per RFC 8439 section 2.8.1 (pad16); the shim adds no inter-section padding.
 *
 * Returns 0 on success, -1 on failure (nothing written to the output buffer).
 * ciphertext_and_tag_out must be caller-owned and >= plaintext_len + 16;
 * the tag is appended after the ciphertext.
 */
int tp_chacha20poly1305_encrypt(
    const uint8_t key[64], const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext_and_tag_out);

/*
 * Verifies the tag (last 16 bytes of ciphertext_and_tag) in constant time,
 * and only then decrypts the body. Returns 0 on success (plaintext written
 * to plaintext_out, its length stored through plaintext_len_out), or -1 on
 * tag mismatch / failure — on -1 nothing is written to plaintext_out or
 * plaintext_len_out.
 *
 * plaintext_out must be caller-owned and >= ciphertext_and_tag_len - 16.
 * ciphertext_and_tag_len must be >= 16.
 */
int tp_chacha20poly1305_decrypt(
    const uint8_t key[64], const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext_and_tag, size_t ciphertext_and_tag_len,
    uint8_t *plaintext_out, size_t *plaintext_len_out);

/*
 * Encrypts/decrypts (chacha20 is symmetric: the same call serves both
 * directions) the 4-byte OpenSSH packet-length field with K_1 (key bytes
 * 32..63) at counter 0. This is the EtM step the transport needs BEFORE the
 * rest of the packet arrives: it decrypts the length to learn how many more
 * bytes to read, without authentication.
 *
 * Returns 0 on success, -1 on failure (nothing written).
 */
int tp_chacha20poly1305_crypt_length(
    const uint8_t key[64], const uint8_t nonce[12],
    const uint8_t length_in[4], uint8_t length_out[4]);

/*
 * AES-256-GCM: 32-byte key, 12-byte IV (SSH construction: iv || seq with
 * carry, built Dart-side), 16-byte tag appended on seal / expected on open.
 * AAD is passed through to GCM as-is. Returns 0 on success, -1 on failure
 * (nothing written to the output buffer).
 *
 * ciphertext_and_tag_out must be caller-owned and >= plaintext_len + 16.
 */
int tp_aes256gcm_seal(
    const uint8_t key[32], const uint8_t iv[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext_and_tag_out);

/*
 * Verifies the GCM tag (last 16 bytes) and decrypts. Returns 0 on success
 * (plaintext written, length stored through plaintext_len_out), -1 on tag
 * mismatch / failure — on -1 nothing is written to plaintext_out or
 * plaintext_len_out, exactly like the chacha functions. (EVP GCM verifies
 * the tag only in EVP_DecryptFinal_ex, after DecryptUpdate has already
 * produced plaintext, so the shim runs a verify pass into a stack scratch
 * buffer FIRST and only decrypts into the caller's buffer once the tag is
 * known good; each packet is therefore decrypted twice, which AES-NI /
 * ARMv8 makes negligible.)
 *
 * plaintext_out must be caller-owned and >= ciphertext_and_tag_len - 16.
 * ciphertext_and_tag_len must be >= 16.
 */
int tp_aes256gcm_open(
    const uint8_t key[32], const uint8_t iv[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext_and_tag, size_t ciphertext_and_tag_len,
    uint8_t *plaintext_out, size_t *plaintext_len_out);

/*
 * AES-128-GCM: the same construction, buffer contract, and failure
 * behavior as the tp_aes256gcm functions above, with a 16-byte key
 * (the aes128-gcm SSH cipher). Returns 0 on success, -1 on failure
 * (nothing written to the output buffer).
 */
int tp_aes128gcm_seal(
    const uint8_t key[16], const uint8_t iv[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext_and_tag_out);

int tp_aes128gcm_open(
    const uint8_t key[16], const uint8_t iv[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext_and_tag, size_t ciphertext_and_tag_len,
    uint8_t *plaintext_out, size_t *plaintext_len_out);

#ifdef __cplusplus
}
#endif

#endif /* TP_SSHD_CRYPTO_H */
