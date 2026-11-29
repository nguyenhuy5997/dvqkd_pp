/* Common helpers: growable buffer, numpy-compatible bit pack/unpack, zlib, OS RNG, clock, files. */
#ifndef QKD_UTIL_H
#define QKD_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef unsigned __int128 u128;

void die(const char *fmt, ...);
void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);

/* growable byte buffer */
typedef struct {
    uint8_t *d;
    size_t len, cap;
} Buf;
void buf_reserve(Buf *b, size_t extra);
void buf_put(Buf *b, const void *src, size_t n);
void buf_free(Buf *b);

/* np.packbits / np.unpackbits: first bit goes to the MSB of the first byte, last byte zero-padded */
size_t packed_len(size_t nbits);
void pack_bits(const uint8_t *bits, size_t n, uint8_t *out);         /* out: packed_len(n) bytes */
void unpack_bits(const uint8_t *buf, size_t buflen, size_t n, uint8_t *out);

/* zlib.compress(arr.tobytes(), 6) / zlib.decompress */
void zpack(const void *src, size_t n, Buf *out);
uint8_t *zunpack(const uint8_t *src, size_t n, size_t *out_len);   /* returns newly allocated memory (caller frees) */

/* OS RNG (replace with the hardware QRNG on the real device) */
void os_random(void *out, size_t n);
uint64_t random_u64(void);

double now_s(void);   /* monotonic clock, seconds */

uint8_t *read_file(const char *path, size_t *len);
void path_join(char *out, size_t cap, const char *dir, const char *name);
void make_dir(const char *path);

#endif
