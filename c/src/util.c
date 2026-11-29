#include "util.h"

#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#include <direct.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("ERROR: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(1);
}

void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) die("out of memory (%zu bytes)", n);
    return p;
}

void *xcalloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) die("out of memory (%zu x %zu bytes)", n, sz);
    return p;
}

void *xrealloc(void *p, size_t n) {
    p = realloc(p, n ? n : 1);
    if (!p) die("out of memory (%zu bytes)", n);
    return p;
}

void buf_reserve(Buf *b, size_t extra) {
    if (b->len + extra <= b->cap) return;
    size_t c = b->cap ? b->cap : 64;
    while (c < b->len + extra) c *= 2;
    b->d = xrealloc(b->d, c);
    b->cap = c;
}

void buf_put(Buf *b, const void *src, size_t n) {
    buf_reserve(b, n);
    if (n) memcpy(b->d + b->len, src, n);
    b->len += n;
}

void buf_free(Buf *b) {
    free(b->d);
    b->d = NULL;
    b->len = b->cap = 0;
}

size_t packed_len(size_t nbits) { return (nbits + 7) / 8; }

void pack_bits(const uint8_t *bits, size_t n, uint8_t *out) {
    size_t nb = packed_len(n);
    memset(out, 0, nb);
    for (size_t i = 0; i < n; i++)
        if (bits[i]) out[i >> 3] |= (uint8_t)(0x80u >> (i & 7));
}

void unpack_bits(const uint8_t *buf, size_t buflen, size_t n, uint8_t *out) {
    if (packed_len(n) > buflen) die("unpack: need %zu bits but only %zu bytes", n, buflen);
    for (size_t i = 0; i < n; i++) out[i] = (buf[i >> 3] >> (7 - (i & 7))) & 1;
}

void zpack(const void *src, size_t n, Buf *out) {
    uLongf cap = compressBound((uLong)n);
    out->len = 0;
    buf_reserve(out, cap);
    if (compress2(out->d, &cap, src, (uLong)n, 6) != Z_OK) die("zlib compress failed");
    out->len = cap;
}

uint8_t *zunpack(const uint8_t *src, size_t n, size_t *out_len) {
    z_stream s;
    memset(&s, 0, sizeof s);
    if (inflateInit(&s) != Z_OK) die("zlib inflateInit failed");
    size_t cap = n * 4 + 1024, len = 0;
    uint8_t *out = xmalloc(cap);
    s.next_in = (Bytef *)src;
    s.avail_in = (uInt)n;
    int rc;
    do {
        if (len == cap) {
            cap *= 2;
            out = xrealloc(out, cap);
        }
        s.next_out = out + len;
        s.avail_out = (uInt)(cap - len);
        rc = inflate(&s, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) die("zlib inflate failed (%d)", rc);
        len = cap - s.avail_out;
    } while (rc != Z_STREAM_END);
    inflateEnd(&s);
    *out_len = len;
    return out;
}

void os_random(void *out, size_t n) {
#ifdef _WIN32
    if (BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) die("BCryptGenRandom failed");
#else
    uint8_t *p = out;
#if defined(__linux__)
    while (n) {
        ssize_t r = getrandom(p, n, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        p += r;
        n -= (size_t)r;
    }
    if (!n) return;
#endif
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) die("cannot open /dev/urandom");
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) die("read /dev/urandom failed");
        p += r;
        n -= (size_t)r;
    }
    close(fd);
#endif
}

uint64_t random_u64(void) {
    uint64_t v;
    os_random(&v, sizeof v);
    return v;
}

double now_s(void) {
#ifdef _WIN32
    static LARGE_INTEGER f;
    LARGE_INTEGER c;
    if (!f.QuadPart) QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec * 1e-9;
#endif
}

uint8_t *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) die("cannot open %s", path);
#ifdef _WIN32
    _fseeki64(f, 0, SEEK_END);
    long long sz = _ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
#else
    fseeko(f, 0, SEEK_END);
    long long sz = (long long)ftello(f);
    fseeko(f, 0, SEEK_SET);
#endif
    if (sz < 0) die("cannot get size of %s", path);
    uint8_t *d = xmalloc((size_t)sz);
    if (fread(d, 1, (size_t)sz, f) != (size_t)sz) die("short read on %s", path);
    fclose(f);
    *len = (size_t)sz;
    return d;
}

void path_join(char *out, size_t cap, const char *dir, const char *name) {
    if (snprintf(out, cap, "%s/%s", dir, name) >= (int)cap) die("path too long");
}

void make_dir(const char *path) {
#ifdef _WIN32
    _mkdir(path);
#else
    mkdir(path, 0755);
#endif
}
