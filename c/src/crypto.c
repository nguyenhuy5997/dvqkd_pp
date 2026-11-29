#include "crypto.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* ---------- arithmetic mod p = 2^127 - 1 ---------- */

u128 mod_p(u128 x) {
    x = (x & P127) + (x >> 127);
    if (x >= P127) x -= P127;
    return x;
}

u128 add_p(u128 a, u128 b) { return mod_p(a + b); }   /* a + b < 2^128 */

u128 mul_p(u128 a, u128 b) {
    uint64_t a0 = (uint64_t)a, a1 = (uint64_t)(a >> 64);
    uint64_t b0 = (uint64_t)b, b1 = (uint64_t)(b >> 64);
    u128 p00 = (u128)a0 * b0, p01 = (u128)a0 * b1, p10 = (u128)a1 * b0, p11 = (u128)a1 * b1;
    /* 256-bit product = hi * 2^128 + lo */
    u128 mid = (p00 >> 64) + (uint64_t)p01 + (uint64_t)p10;
    u128 lo = ((u128)(uint64_t)mid << 64) | (uint64_t)p00;
    u128 hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    /* 2^128 = 2 (mod p); hi < 2^126 since a, b < 2^127 */
    u128 l = (lo & P127) + (lo >> 127);    /* <= p + 1 */
    return mod_p((hi << 1) + l);           /* < 2^128 */
}

u128 u128_from_le(const uint8_t *b, size_t n) {
    u128 x = 0;
    for (size_t i = n; i-- > 0;) x = (x << 8) | b[i];
    return x;
}

void u128_to_le(u128 x, uint8_t out[16]) {
    for (int i = 0; i < 16; i++, x >>= 8) out[i] = (uint8_t)x;
}

void u128_to_dec(u128 x, char out[48]) {
    char t[48];
    int n = 0;
    do {
        t[n++] = (char)('0' + (int)(x % 10));
        x /= 10;
    } while (x);
    for (int i = 0; i < n; i++) out[i] = t[n - 1 - i];
    out[n] = 0;
}

u128 u128_from_dec(const char *s) {
    u128 x = 0;
    if (!*s) die("empty decimal integer");
    for (; *s; s++) {
        if (*s < '0' || *s > '9') die("invalid decimal integer");
        u128 nx = x * 10 + (unsigned)(*s - '0');
        if (nx / 10 != x) die("decimal integer exceeds 128 bits");
        x = nx;
    }
    return x;
}

void u128_to_hex(u128 x, char out[40]) {
    snprintf(out, 40, "0x%016llx%016llx", (unsigned long long)(x >> 64), (unsigned long long)x);
}

u128 polyhash(u128 key, const uint8_t *data, size_t n) {
    if (key == 0 || key >= P127) die("hash key must be in [1, p)");
    u128 t = 0;
    size_t full = n / 8;
    for (size_t i = 0; i < full; i++) {
        uint64_t w = (uint64_t)u128_from_le(data + 8 * i, 8);
        t = mul_p(add_p(t, w), key);
    }
    if (n % 8) {
        uint8_t last[8] = {0};
        memcpy(last, data + 8 * full, n % 8);
        t = mul_p(add_p(t, (uint64_t)u128_from_le(last, 8)), key);
    }
    return mul_p(add_p(t, (u128)n), key);   /* mix in the length: zero-padded inputs of different length never collide */
}

/* ---------- Toeplitz via FFT ---------- */

typedef struct {
    double re, im;
} cpx;

static void fft(cpx *a, size_t N, const cpx *w, int inverse) {
    for (size_t i = 1, j = 0; i < N; i++) {   /* bit reversal */
        size_t bit = N >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) {
            cpx t = a[i];
            a[i] = a[j];
            a[j] = t;
        }
    }
    for (size_t len = 2; len <= N; len <<= 1) {
        size_t half = len >> 1, step = N / len;
        for (size_t i = 0; i < N; i += len) {
            for (size_t k = 0; k < half; k++) {
                cpx tw = w[k * step];
                if (inverse) tw.im = -tw.im;
                cpx u = a[i + k], v = a[i + k + half];
                cpx t = {v.re * tw.re - v.im * tw.im, v.re * tw.im + v.im * tw.re};
                a[i + k].re = u.re + t.re;
                a[i + k].im = u.im + t.im;
                a[i + k + half].re = u.re - t.re;
                a[i + k + half].im = u.im - t.im;
            }
        }
    }
}

double toeplitz_hash(const uint8_t *seed, const uint8_t *x, size_t n, size_t ell, uint8_t *out) {
    if (ell == 0) return 0.0;
    /* Only outputs n-1 .. n+ell-2 are needed; for those a circular convolution of length N >= n+ell-1 has no
     * wrap-around terms (they would need x[j] with j >= n), so N can be half of the full linear length. */
    size_t ls = n + ell - 1, N = 1;
    while (N < ls) N <<= 1;
    cpx *z = xcalloc(N, sizeof *z);
    cpx *w = xmalloc((N / 2 + 1) * sizeof *w);
    const double PI = 3.14159265358979323846;
    for (size_t k = 0; k <= N / 2; k++) {
        double ang = -2.0 * PI * (double)k / (double)N;
        w[k].re = cos(ang);
        w[k].im = sin(ang);
    }
    /* pack both real sequences into one complex FFT: z = seed + i x */
    for (size_t t = 0; t < ls; t++) z[t].re = seed[t];
    for (size_t t = 0; t < n; t++) z[t].im = x[t];
    fft(z, N, w, 0);
    for (size_t k = 0; k <= N / 2; k++) {
        size_t j = (N - k) & (N - 1);
        cpx zk = z[k], zj = z[j];
        cpx A = {(zk.re + zj.re) * 0.5, (zk.im - zj.im) * 0.5};    /* (Zk + conj Zj) / 2  */
        cpx B = {(zk.im + zj.im) * 0.5, -(zk.re - zj.re) * 0.5};   /* (Zk - conj Zj) / 2i */
        cpx C = {A.re * B.re - A.im * B.im, A.re * B.im + A.im * B.re};
        z[k] = C;
        z[j].re = C.re;
        z[j].im = -C.im;
    }
    fft(z, N, w, 1);
    double err = 0.0, inv = 1.0 / (double)N;
    for (size_t i = 0; i < ell; i++) {
        double c = z[n - 1 + i].re * inv, r = nearbyint(c), e = fabs(c - r);
        if (e > err) err = e;
        out[i] = (uint8_t)((int64_t)r & 1);
    }
    free(z);
    free(w);
    if (err > 0.25) die("FFT rounding error too large (%g), result cannot be trusted", err);
    return err;
}

void toeplitz_hash_direct(const uint8_t *seed, const uint8_t *x, size_t n, size_t ell, uint8_t *out) {
    for (size_t i = 0; i < ell; i++) {   /* T[i, j] = seed[i - j + n - 1] */
        unsigned acc = 0;
        for (size_t j = 0; j < n; j++) acc ^= seed[i + n - 1 - j] & x[j];
        out[i] = (uint8_t)acc;
    }
}
