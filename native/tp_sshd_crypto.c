/*
 * tp_sshd_crypto.c — libcrypto EVP implementation of the tp_sshd_crypto shim.
 *
 * Translation-only policy: every cryptographic operation except Poly1305 is
 * delegated to the system libcrypto via the EVP API. All functions honor the
 * buffer contract in tp_sshd_crypto.h: no allocation, caller-owned output
 * buffers, 0 on success, -1 on failure.
 *
 * Poly1305 decision (documented per the task brief): OpenSSL 3.x exposes
 * Poly1305 as an EVP_MAC through the provider layer, but the CI prebuild
 * matrix (plan task 6) also builds this shim on macOS against LibreSSL,
 * which has no EVP_MAC provider. Rather than two code paths with different
 * KAT coverage, the shim carries one ~100-line public-domain Poly1305 (the
 * 26-bit-limb design of poly1305-donna by Andrew Moon — the implementation
 * RFC 8439 section 3 cites as its reference — implementing the arithmetic
 * specified normatively in RFC 8439 section 2.5). It is validated by two
 * tag known-answer checks in native/selftest.c on every platform the
 * matrix builds for: the OpenSSH-construction tag over the RFC 8439
 * section 2.8.2 inputs (pinned from an independent reference
 * implementation) and the fork's pure-Dart-pinned OpenSSH packet vector.
 *
 * ChaCha20 IV layout (empirically confirmed against the RFC 8439 section
 * 2.8.2 vector): EVP_chacha20 takes a 16-byte IV of
 *   32-bit little-endian block counter || 96-bit nonce
 * which reproduces the PointyCastle 8-byte-IV stream the previous pure-Dart
 * implementation used, for the counters (0 and 1) this construction needs.
 */

#include "tp_sshd_crypto.h"

#include <limits.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

/* --------------------------------------------------------------------- */
/* ChaCha20 stream (EVP)                                                  */
/* --------------------------------------------------------------------- */

/*
 * Encrypts `len` bytes with ChaCha20 under `key` / `nonce` starting at block
 * `counter`. Returns 0 on success, -1 on failure (output untouched).
 */
static int tp_chacha20_stream(
    const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
    const uint8_t *in, uint8_t *out, size_t len) {
  if (len == 0) return 0;
  if (len > (size_t)INT_MAX) return -1;

  uint8_t iv[16];
  iv[0] = (uint8_t)(counter);
  iv[1] = (uint8_t)(counter >> 8);
  iv[2] = (uint8_t)(counter >> 16);
  iv[3] = (uint8_t)(counter >> 24);
  memcpy(iv + 4, nonce, 12);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) return -1;

  int outl = 0;
  int ok = EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, key, iv) == 1 &&
           EVP_EncryptUpdate(ctx, out, &outl, in, (int)len) == 1 &&
           (size_t)outl == len;
  EVP_CIPHER_CTX_free(ctx);
  return ok ? 0 : -1;
}

/* --------------------------------------------------------------------- */
/* Poly1305 (public domain, poly1305-donna 26-bit-limb design)            */
/* --------------------------------------------------------------------- */

typedef struct {
  uint32_t r[5];
  uint32_t h[5];
  uint32_t pad[4];
  uint32_t s[4]; /* r[1..4] * 5, for the 2^130-5 reduction */
  size_t leftover;
  uint8_t buffer[16];
} tp_poly1305_state;

static uint32_t tp_u8to32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void tp_u32to8(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v);
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static void tp_poly1305_init(tp_poly1305_state *st, const uint8_t key[32]) {
  /* r &= 0x0ffffffc0ffffffc0ffffffc0fffffff (RFC 8439 section 2.5 clamp) */
  st->r[0] = (tp_u8to32(&key[0]) & 0x3ffffff);
  st->r[1] = ((tp_u8to32(&key[3]) >> 2) & 0x3ffff03);
  st->r[2] = ((tp_u8to32(&key[6]) >> 4) & 0x3ffc0ff);
  st->r[3] = ((tp_u8to32(&key[9]) >> 6) & 0x3f03fff);
  st->r[4] = ((tp_u8to32(&key[12]) >> 8) & 0x00fffff);

  st->s[0] = st->r[1] * 5;
  st->s[1] = st->r[2] * 5;
  st->s[2] = st->r[3] * 5;
  st->s[3] = st->r[4] * 5;

  st->h[0] = 0;
  st->h[1] = 0;
  st->h[2] = 0;
  st->h[3] = 0;
  st->h[4] = 0;

  st->pad[0] = tp_u8to32(&key[16]);
  st->pad[1] = tp_u8to32(&key[20]);
  st->pad[2] = tp_u8to32(&key[24]);
  st->pad[3] = tp_u8to32(&key[28]);

  st->leftover = 0;
}

static void tp_poly1305_blocks(
    tp_poly1305_state *st, const uint8_t *m, size_t bytes, uint32_t hibit) {
  const uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3],
                 r4 = st->r[4];
  const uint32_t s1 = st->s[0], s2 = st->s[1], s3 = st->s[2], s4 = st->s[3];
  uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3],
           h4 = st->h[4];
  uint64_t d0, d1, d2, d3, d4;
  uint32_t c;

  while (bytes >= 16) {
    /* h += m[i] */
    h0 += (tp_u8to32(m + 0)) & 0x3ffffff;
    h1 += (tp_u8to32(m + 3) >> 2) & 0x3ffffff;
    h2 += (tp_u8to32(m + 6) >> 4) & 0x3ffffff;
    h3 += (tp_u8to32(m + 9) >> 6) & 0x3ffffff;
    h4 += (tp_u8to32(m + 12) >> 8) | hibit;

    /* h *= r */
    d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
         (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
         (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
         (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
         (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
         (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

    /* (partial) h %= 2^130 - 5 */
    c = (uint32_t)(d0 >> 26);
    h0 = (uint32_t)d0 & 0x3ffffff;
    d1 += c;
    c = (uint32_t)(d1 >> 26);
    h1 = (uint32_t)d1 & 0x3ffffff;
    d2 += c;
    c = (uint32_t)(d2 >> 26);
    h2 = (uint32_t)d2 & 0x3ffffff;
    d3 += c;
    c = (uint32_t)(d3 >> 26);
    h3 = (uint32_t)d3 & 0x3ffffff;
    d4 += c;
    c = (uint32_t)(d4 >> 26);
    h4 = (uint32_t)d4 & 0x3ffffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += c;

    m += 16;
    bytes -= 16;
  }

  st->h[0] = h0;
  st->h[1] = h1;
  st->h[2] = h2;
  st->h[3] = h3;
  st->h[4] = h4;
}

static void tp_poly1305_update(tp_poly1305_state *st, const uint8_t *m,
                               size_t bytes) {
  const uint32_t hibit = 1u << 24; /* 1 << 128, for every full block */

  /* fill the buffer with leftover bytes first */
  if (st->leftover) {
    size_t want = 16 - st->leftover;
    if (want > bytes) want = bytes;
    memcpy(st->buffer + st->leftover, m, want);
    st->leftover += want;
    m += want;
    bytes -= want;
    if (st->leftover < 16) return;
    tp_poly1305_blocks(st, st->buffer, 16, hibit);
    st->leftover = 0;
  }

  /* full blocks straight from the input */
  size_t full = bytes & ~(size_t)15;
  if (full != 0) tp_poly1305_blocks(st, m, full, hibit);
  m += full;
  bytes -= full;

  /* stash the tail */
  if (bytes != 0) {
    memcpy(st->buffer, m, bytes);
    st->leftover = bytes;
  }
}

static void tp_poly1305_finish(tp_poly1305_state *st, uint8_t mac[16]) {
  uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3],
           h4 = st->h[4];
  uint32_t g0, g1, g2, g3, g4, c, mask;
  uint64_t f;

  /* process the final partial block: append 0x01, then zero-pad */
  if (st->leftover) {
    size_t i = st->leftover;
    st->buffer[i++] = 1;
    while (i < 16) st->buffer[i++] = 0;
    tp_poly1305_blocks(st, st->buffer, 16, 0);
    h0 = st->h[0];
    h1 = st->h[1];
    h2 = st->h[2];
    h3 = st->h[3];
    h4 = st->h[4];
  }

  /* fully carry h */
  c = h1 >> 26;
  h1 &= 0x3ffffff;
  h2 += c;
  c = h2 >> 26;
  h2 &= 0x3ffffff;
  h3 += c;
  c = h3 >> 26;
  h3 &= 0x3ffffff;
  h4 += c;
  c = h4 >> 26;
  h4 &= 0x3ffffff;
  h0 += c * 5;
  c = h0 >> 26;
  h0 &= 0x3ffffff;
  h1 += c;

  /* compute h + -p */
  g0 = h0 + 5;
  c = g0 >> 26;
  g0 &= 0x3ffffff;
  g1 = h1 + c;
  c = g1 >> 26;
  g1 &= 0x3ffffff;
  g2 = h2 + c;
  c = g2 >> 26;
  g2 &= 0x3ffffff;
  g3 = h3 + c;
  c = g3 >> 26;
  g3 &= 0x3ffffff;
  g4 = h4 + c - (1u << 26);

  /* select h if h < p, or h + -p if h >= p */
  mask = (g4 >> 31) - 1;
  g0 &= mask;
  g1 &= mask;
  g2 &= mask;
  g3 &= mask;
  g4 &= mask;
  h0 = (h0 & ~mask) | g0;
  h1 = (h1 & ~mask) | g1;
  h2 = (h2 & ~mask) | g2;
  h3 = (h3 & ~mask) | g3;
  h4 = (h4 & ~mask) | g4;

  /* pack h to 128 bits */
  h0 = (h0 | (h1 << 26));
  h1 = ((h1 >> 6) | (h2 << 20));
  h2 = ((h2 >> 12) | (h3 << 14));
  h3 = ((h3 >> 18) | (h4 << 8));

  /* mac = (h + pad) % 2^128 */
  f = (uint64_t)h0 + st->pad[0];
  h0 = (uint32_t)f;
  f = (uint64_t)h1 + st->pad[1] + (f >> 32);
  h1 = (uint32_t)f;
  f = (uint64_t)h2 + st->pad[2] + (f >> 32);
  h2 = (uint32_t)f;
  f = (uint64_t)h3 + st->pad[3] + (f >> 32);
  h3 = (uint32_t)f;

  tp_u32to8(mac + 0, h0);
  tp_u32to8(mac + 4, h1);
  tp_u32to8(mac + 8, h2);
  tp_u32to8(mac + 12, h3);

  /* zero the state */
  memset(st, 0, sizeof(*st));
}

/* --------------------------------------------------------------------- */
/* OpenSSH chacha20-poly1305                                              */
/* --------------------------------------------------------------------- */

static int tp_args_valid(const uint8_t *aad, size_t aad_len) {
  if (aad == NULL && aad_len != 0) return -1;
  if (aad_len > (size_t)INT_MAX) return -1;
  return 0;
}

/*
 * Derives the Poly1305 one-time key: the first 32 bytes of the ChaCha20
 * keystream under K_2 at counter 0 (PROTOCOL.chacha20poly1305).
 */
static int tp_poly1305_key_derive(
    const uint8_t k2[32], const uint8_t nonce[12], uint8_t poly_key[32]) {
  static const uint8_t zeros[32] = {0};
  return tp_chacha20_stream(k2, nonce, 0, zeros, poly_key, 32);
}

int tp_chacha20poly1305_encrypt(
    const uint8_t key[64], const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext_and_tag_out) {
  if (key == NULL || nonce == NULL || ciphertext_and_tag_out == NULL) return -1;
  if (plaintext == NULL && plaintext_len != 0) return -1;
  if (tp_args_valid(aad, aad_len) != 0) return -1;
  if (plaintext_len > (size_t)INT_MAX) return -1;

  const uint8_t *k2 = key; /* payload key: bytes 0..31 */

  uint8_t poly_key[32];
  if (tp_poly1305_key_derive(k2, nonce, poly_key) != 0) return -1;

  if (tp_chacha20_stream(k2, nonce, 1, plaintext, ciphertext_and_tag_out,
                         plaintext_len) != 0) {
    return -1;
  }

  tp_poly1305_state st;
  tp_poly1305_init(&st, poly_key);
  if (aad_len != 0) tp_poly1305_update(&st, aad, aad_len);
  tp_poly1305_update(&st, ciphertext_and_tag_out, plaintext_len);
  tp_poly1305_finish(&st, ciphertext_and_tag_out + plaintext_len);
  return 0;
}

int tp_chacha20poly1305_decrypt(
    const uint8_t key[64], const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext_and_tag, size_t ciphertext_and_tag_len,
    uint8_t *plaintext_out, size_t *plaintext_len_out) {
  if (key == NULL || nonce == NULL || plaintext_out == NULL ||
      plaintext_len_out == NULL) {
    return -1;
  }
  if (ciphertext_and_tag == NULL) return -1;
  if (tp_args_valid(aad, aad_len) != 0) return -1;
  if (ciphertext_and_tag_len < 16) return -1;

  const size_t ct_len = ciphertext_and_tag_len - 16;
  const uint8_t *tag = ciphertext_and_tag + ct_len;
  const uint8_t *k2 = key;

  uint8_t poly_key[32];
  if (tp_poly1305_key_derive(k2, nonce, poly_key) != 0) return -1;

  /* Verify first: constant-time tag comparison, then decrypt. */
  uint8_t expected_tag[16];
  tp_poly1305_state st;
  tp_poly1305_init(&st, poly_key);
  if (aad_len != 0) tp_poly1305_update(&st, aad, aad_len);
  tp_poly1305_update(&st, ciphertext_and_tag, ct_len);
  tp_poly1305_finish(&st, expected_tag);

  if (CRYPTO_memcmp(expected_tag, tag, 16) != 0) return -1;

  if (tp_chacha20_stream(k2, nonce, 1, ciphertext_and_tag, plaintext_out,
                         ct_len) != 0) {
    return -1;
  }
  *plaintext_len_out = ct_len;
  return 0;
}

int tp_chacha20poly1305_crypt_length(
    const uint8_t key[64], const uint8_t nonce[12],
    const uint8_t length_in[4], uint8_t length_out[4]) {
  if (key == NULL || nonce == NULL || length_in == NULL || length_out == NULL) {
    return -1;
  }
  const uint8_t *k1 = key + 32; /* length key: bytes 32..63 */
  return tp_chacha20_stream(k1, nonce, 0, length_in, length_out, 4);
}

/* --------------------------------------------------------------------- */
/* AES-256-GCM                                                            */
/* --------------------------------------------------------------------- */

int tp_aes256gcm_seal(
    const uint8_t key[32], const uint8_t iv[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext_and_tag_out) {
  if (key == NULL || iv == NULL || ciphertext_and_tag_out == NULL) return -1;
  if (plaintext == NULL && plaintext_len != 0) return -1;
  if (tp_args_valid(aad, aad_len) != 0) return -1;
  if (plaintext_len > (size_t)INT_MAX) return -1;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) return -1;

  int outl = 0;
  int total = 0;
  int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
           EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
           (aad_len == 0 ||
            EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) == 1) &&
           (plaintext_len == 0 ||
            (EVP_EncryptUpdate(ctx, ciphertext_and_tag_out, &outl, plaintext,
                               (int)plaintext_len) == 1 &&
             (total = outl) == (int)plaintext_len)) &&
           EVP_EncryptFinal_ex(ctx, ciphertext_and_tag_out + total, &outl) ==
               1 &&
           outl == 0 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16,
                               ciphertext_and_tag_out + total) == 1;

  EVP_CIPHER_CTX_free(ctx);
  return ok ? 0 : -1;
}

/*
 * Creates an AES-GCM EVP decrypt context for `cipher` initialized for
 * `key`/`iv` (12-byte IV) with `aad` fed as authenticated-only data,
 * ready for EVP_DecryptUpdate of the ciphertext. Returns NULL on failure.
 */
static EVP_CIPHER_CTX *tp_gcm_decrypt_ctx(
    const EVP_CIPHER *cipher, const uint8_t *key, const uint8_t iv[12],
    const uint8_t *aad, size_t aad_len) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) return NULL;

  int outl = 0;
  int ok = EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
           EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
           (aad_len == 0 ||
            EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) == 1);
  if (!ok) {
    EVP_CIPHER_CTX_free(ctx);
    return NULL;
  }
  return ctx;
}

int tp_aes256gcm_open(
    const uint8_t key[32], const uint8_t iv[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext_and_tag, size_t ciphertext_and_tag_len,
    uint8_t *plaintext_out, size_t *plaintext_len_out) {
  if (key == NULL || iv == NULL || plaintext_out == NULL ||
      plaintext_len_out == NULL || ciphertext_and_tag == NULL) {
    return -1;
  }
  if (tp_args_valid(aad, aad_len) != 0) return -1;
  if (ciphertext_and_tag_len < 16) return -1;

  const size_t ct_len = ciphertext_and_tag_len - 16;
  if (ct_len > (size_t)INT_MAX) return -1;
  const uint8_t *tag = ciphertext_and_tag + ct_len;

  /*
   * EVP GCM verifies the tag only in EVP_DecryptFinal_ex, after
   * EVP_DecryptUpdate has already written the plaintext — a single pass
   * cannot honor the "no output written on -1" buffer contract. So the
   * tag is verified FIRST (pass 1): the ciphertext is run through a
   * throwaway context whose output goes to a fixed stack scratch buffer
   * (EVP_DecryptUpdate is streaming, so it is fed in chunks), then
   * SET_TAG + Final gives the constant-time verify. Only when the tag is
   * known good is the packet decrypted again (pass 2) into the caller's
   * buffer. On any failure of pass 1, neither plaintext_out nor
   * plaintext_len_out is touched. The cost is decrypting each packet
   * twice; GCM under AES-NI / ARMv8 crypto extensions makes that
   * negligible next to the FFI crossing the caller saves.
   */
  EVP_CIPHER_CTX *ctx = tp_gcm_decrypt_ctx(EVP_aes_256_gcm(), key, iv, aad,
                                           aad_len);
  if (ctx == NULL) return -1;

  int outl = 0;
  int ok = 1;
  uint8_t scratch[512];
  size_t done = 0;
  while (done < ct_len) {
    size_t n = ct_len - done;
    if (n > sizeof scratch) n = sizeof scratch;
    if (EVP_DecryptUpdate(ctx, scratch, &outl, ciphertext_and_tag + done,
                          (int)n) != 1 ||
        (size_t)outl != n) {
      ok = 0;
      break;
    }
    done += n;
  }
  if (ok) {
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                             (void *)tag) == 1 &&
         EVP_DecryptFinal_ex(ctx, scratch, &outl) == 1;
  }
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) return -1; /* tag mismatch: nothing written to the caller */

  /* Pass 2: the tag is known good; deliver the plaintext. Every step here
   * mirrors the just-succeeded pass 1 with a fresh context, so a failure
   * is not reachable from attacker-controlled input — if libcrypto fails
   * anyway, the contract is still guarded by cleansing the output. */
  ctx = tp_gcm_decrypt_ctx(EVP_aes_256_gcm(), key, iv, aad, aad_len);
  if (ctx == NULL) return -1;

  ok = (ct_len == 0 ||
        (EVP_DecryptUpdate(ctx, plaintext_out, &outl, ciphertext_and_tag,
                           (int)ct_len) == 1 &&
         (size_t)outl == ct_len)) &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) == 1 &&
       EVP_DecryptFinal_ex(ctx, plaintext_out + ct_len, &outl) == 1;

  EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    OPENSSL_cleanse(plaintext_out, ct_len);
    return -1;
  }
  *plaintext_len_out = ct_len;
  return 0;
}

/* --------------------------------------------------------------------- */
/* AES-128-GCM                                                            */
/* --------------------------------------------------------------------- */

/*
 * Identical to tp_aes256gcm_seal with the cipher and key length swapped
 * (the controller ruling for the aes128gcm transport swap: thin wrappers
 * over EVP_aes_128_gcm, no new construction).
 */
int tp_aes128gcm_seal(
    const uint8_t key[16], const uint8_t iv[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext_and_tag_out) {
  if (key == NULL || iv == NULL || ciphertext_and_tag_out == NULL) return -1;
  if (plaintext == NULL && plaintext_len != 0) return -1;
  if (tp_args_valid(aad, aad_len) != 0) return -1;
  if (plaintext_len > (size_t)INT_MAX) return -1;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) return -1;

  int outl = 0;
  int total = 0;
  int ok = EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
           EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
           (aad_len == 0 ||
            EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) == 1) &&
           (plaintext_len == 0 ||
            (EVP_EncryptUpdate(ctx, ciphertext_and_tag_out, &outl, plaintext,
                               (int)plaintext_len) == 1 &&
             (total = outl) == (int)plaintext_len)) &&
           EVP_EncryptFinal_ex(ctx, ciphertext_and_tag_out + total, &outl) ==
               1 &&
           outl == 0 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16,
                               ciphertext_and_tag_out + total) == 1;

  EVP_CIPHER_CTX_free(ctx);
  return ok ? 0 : -1;
}

/* Identical to tp_aes256gcm_open with the cipher and key length swapped;
 * see the verify-first comment there for why the packet is decrypted
 * twice. */
int tp_aes128gcm_open(
    const uint8_t key[16], const uint8_t iv[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext_and_tag, size_t ciphertext_and_tag_len,
    uint8_t *plaintext_out, size_t *plaintext_len_out) {
  if (key == NULL || iv == NULL || plaintext_out == NULL ||
      plaintext_len_out == NULL || ciphertext_and_tag == NULL) {
    return -1;
  }
  if (tp_args_valid(aad, aad_len) != 0) return -1;
  if (ciphertext_and_tag_len < 16) return -1;

  const size_t ct_len = ciphertext_and_tag_len - 16;
  if (ct_len > (size_t)INT_MAX) return -1;
  const uint8_t *tag = ciphertext_and_tag + ct_len;

  EVP_CIPHER_CTX *ctx = tp_gcm_decrypt_ctx(EVP_aes_128_gcm(), key, iv, aad,
                                           aad_len);
  if (ctx == NULL) return -1;

  int outl = 0;
  int ok = 1;
  uint8_t scratch[512];
  size_t done = 0;
  while (done < ct_len) {
    size_t n = ct_len - done;
    if (n > sizeof scratch) n = sizeof scratch;
    if (EVP_DecryptUpdate(ctx, scratch, &outl, ciphertext_and_tag + done,
                          (int)n) != 1 ||
        (size_t)outl != n) {
      ok = 0;
      break;
    }
    done += n;
  }
  if (ok) {
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                             (void *)tag) == 1 &&
         EVP_DecryptFinal_ex(ctx, scratch, &outl) == 1;
  }
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) return -1; /* tag mismatch: nothing written to the caller */

  ctx = tp_gcm_decrypt_ctx(EVP_aes_128_gcm(), key, iv, aad, aad_len);
  if (ctx == NULL) return -1;

  ok = (ct_len == 0 ||
        (EVP_DecryptUpdate(ctx, plaintext_out, &outl, ciphertext_and_tag,
                           (int)ct_len) == 1 &&
         (size_t)outl == ct_len)) &&
       EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) == 1 &&
       EVP_DecryptFinal_ex(ctx, plaintext_out + ct_len, &outl) == 1;

  EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    OPENSSL_cleanse(plaintext_out, ct_len);
    return -1;
  }
  *plaintext_len_out = ct_len;
  return 0;
}
