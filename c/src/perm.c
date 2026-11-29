#include "perm.h"

#include "util.h"

#define INIT_A 0x43b0d7e5u
#define MULT_A 0x931e8875u
#define INIT_B 0x8b51f9ddu
#define MULT_B 0x58f38dedu
#define MIX_MULT_L 0xca01f9ddu
#define MIX_MULT_R 0x4973f715u
#define POOL 4

static uint32_t hashmix(uint32_t v, uint32_t *hc) {
    v ^= *hc;
    *hc *= MULT_A;
    v *= *hc;
    v ^= v >> 16;
    return v;
}

static uint32_t mix(uint32_t x, uint32_t y) {
    uint32_t r = MIX_MULT_L * x - MIX_MULT_R * y;
    r ^= r >> 16;
    return r;
}

/* numpy _int_to_uint32_array: little-endian 32-bit words, at least one word */
static size_t int_words(uint64_t v, uint32_t *out) {
    size_t n = 0;
    if (v == 0) out[n++] = 0;
    while (v) {
        out[n++] = (uint32_t)v;
        v >>= 32;
    }
    return n;
}

static void seedseq_generate(uint64_t seed, uint64_t p, uint64_t out[4]) {
    uint32_t ent[4];
    size_t ne = int_words(seed, ent);
    ne += int_words(p, ent + ne);
    uint32_t pool[POOL], hc = INIT_A;
    for (size_t i = 0; i < POOL; i++) pool[i] = hashmix(i < ne ? ent[i] : 0, &hc);
    for (size_t s = 0; s < POOL; s++)
        for (size_t d = 0; d < POOL; d++)
            if (s != d) pool[d] = mix(pool[d], hashmix(pool[s], &hc));
    for (size_t s = POOL; s < ne; s++)
        for (size_t d = 0; d < POOL; d++) pool[d] = mix(pool[d], hashmix(ent[s], &hc));
    uint32_t w[8], h = INIT_B;
    for (size_t i = 0; i < 8; i++) {
        uint32_t v = pool[i % POOL] ^ h;
        h *= MULT_B;
        v *= h;
        v ^= v >> 16;
        w[i] = v;
    }
    for (size_t i = 0; i < 4; i++) out[i] = (uint64_t)w[2 * i] | ((uint64_t)w[2 * i + 1] << 32);
}

typedef struct {
    u128 state, inc;
    int has32;
    uint32_t u32;
} Pcg64;

#define PCG_MULT ((((u128)0x2360ED051FC65DA4ull) << 64) | 0x4385DF649FCCF645ull)

static void pcg_step(Pcg64 *g) { g->state = g->state * PCG_MULT + g->inc; }

static void pcg_seed(Pcg64 *g, const uint64_t st[4]) {
    u128 initstate = ((u128)st[0] << 64) | st[1];
    u128 initseq = ((u128)st[2] << 64) | st[3];
    g->inc = (initseq << 1) | 1;
    g->state = 0;
    pcg_step(g);
    g->state += initstate;
    pcg_step(g);
    g->has32 = 0;
}

static uint64_t pcg_next64(Pcg64 *g) {
    pcg_step(g);
    uint64_t x = (uint64_t)(g->state >> 64) ^ (uint64_t)g->state;
    unsigned r = (unsigned)(g->state >> 122);
    return (x >> r) | (x << ((64 - r) & 63));
}

static uint32_t pcg_next32(Pcg64 *g) {
    if (g->has32) {
        g->has32 = 0;
        return g->u32;
    }
    uint64_t v = pcg_next64(g);
    g->has32 = 1;
    g->u32 = (uint32_t)(v >> 32);
    return (uint32_t)v;
}

static uint64_t random_interval(Pcg64 *g, uint64_t max) {
    if (max == 0) return 0;
    uint64_t mask = max, v;
    for (int s = 1; s <= 32; s <<= 1) mask |= mask >> s;
    if (max <= 0xffffffffull) {
        while ((v = (pcg_next32(g) & mask)) > max) {}
    } else {
        while ((v = (pcg_next64(g) & mask)) > max) {}
    }
    return v;
}

void make_perm(uint64_t seed, uint64_t p, int64_t *out, size_t n) {
    uint64_t st[4];
    seedseq_generate(seed, p, st);
    Pcg64 g;
    pcg_seed(&g, st);
    for (size_t i = 0; i < n; i++) out[i] = (int64_t)i;
    for (size_t i = n; i-- > 1;) {
        size_t j = (size_t)random_interval(&g, i);
        int64_t t = out[i];
        out[i] = out[j];
        out[j] = t;
    }
}
