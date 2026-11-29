/* Cascade error correction, "parallel per round" variant (port of qkdpp/cascade.py).
 * Each round Bob batches ALL running binary searches into one QUERY; Alice answers with one PARITY.
 * Pass p uses permutation perm_p (from the public seed) and block size k_p = k0 * 2^p.
 * Bob SETS a bit to Alice's value at the end of a search (never blind-flips), so no new errors appear.
 */
#ifndef QKD_CASCADE_H
#define QKD_CASCADE_H

#include <stddef.h>
#include <stdint.h>

#define CASCADE_MAX_PASSES 16

int choose_k0(double qber_est);

typedef struct {
    const uint8_t *x;
    size_t n;
    uint64_t seed;
    int64_t k0;
    uint8_t *prefix[CASCADE_MAX_PASSES];   /* prefix parity of permuted string, n + 1 entries */
    int64_t leak;
} CascadeAlice;

void ca_init(CascadeAlice *a, const uint8_t *x, size_t n, uint64_t seed, int64_t k0);
size_t ca_top_parities(CascadeAlice *a, int p, uint8_t *out);   /* returns number of blocks */
void ca_answer(CascadeAlice *a, const int64_t *passes, const int64_t *starts, const int64_t *ends, size_t m,
               uint8_t *out);
void ca_free(CascadeAlice *a);

typedef struct {
    int64_t p, s, e;
    uint8_t apar;   /* Alice's parity of segment [s, e) */
} CTask;

typedef struct {
    uint8_t *y;
    size_t n;
    uint64_t seed;
    int64_t k0;
    int npass;
    int64_t *perm[CASCADE_MAX_PASSES];
    int64_t *inv[CASCADE_MAX_PASSES];      /* inverse permutation: original index -> position in pass */
    uint8_t *bobpar[CASCADE_MAX_PASSES];   /* Bob's current top-level block parities, kept incrementally */
    uint8_t *alice_top[CASCADE_MAX_PASSES];
    size_t nblk[CASCADE_MAX_PASSES];
    CTask *tasks;
    size_t ntasks, cap;
    int64_t *pending;    /* mids of the outstanding query */
    int64_t leak, flips, rounds;
} CascadeBob;

void cb_init(CascadeBob *b, const uint8_t *y, size_t n, uint64_t seed, int64_t k0);
size_t cb_block_count(const CascadeBob *b, int p);
void cb_start_pass(CascadeBob *b, int p, const uint8_t *alice_top);
size_t cb_count_mismatch(CascadeBob *b, int p);
/* Builds the next query; returns its size (0 = current pass is done). Arrays stay valid until next call. */
size_t cb_make_queries(CascadeBob *b, int64_t **passes, int64_t **starts, int64_t **mids);
void cb_apply_answers(CascadeBob *b, const uint8_t *a_left, size_t m);
void cb_free(CascadeBob *b);

#endif
