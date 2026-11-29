/* Universal hashing for post-processing (port of qkdpp/crypto.py).
 *
 * polyhash      : polynomial hash over GF(p), p = 2^127 - 1 (error verification + Wegman-Carter auth).
 * toeplitz_hash : privacy amplification, k = T x mod 2, via a double-precision FFT convolution.
 */
#ifndef QKD_CRYPTO_H
#define QKD_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

#define P127 ((((u128)1) << 127) - 1)
#define TAG_BYTES 16

u128 mod_p(u128 x);
u128 add_p(u128 a, u128 b);           /* a, b < p */
u128 mul_p(u128 a, u128 b);           /* a, b < p */

u128 u128_from_le(const uint8_t *b, size_t n);   /* n <= 16 */
void u128_to_le(u128 x, uint8_t out[16]);
void u128_to_dec(u128 x, char out[48]);
u128 u128_from_dec(const char *s);
void u128_to_hex(u128 x, char out[40]);

/* h_key(M) = sum c_i key^(L+2-i) mod p, c_i = 64-bit LE words of M (zero padded), last word = len(M) */
u128 polyhash(u128 key, const uint8_t *data, size_t n);

/* seed: n + ell - 1 bits, x: n bits, out: ell bits (0/1 bytes). Returns max rounding error. */
double toeplitz_hash(const uint8_t *seed, const uint8_t *x, size_t n, size_t ell, uint8_t *out);
void toeplitz_hash_direct(const uint8_t *seed, const uint8_t *x, size_t n, size_t ell, uint8_t *out);

#endif
