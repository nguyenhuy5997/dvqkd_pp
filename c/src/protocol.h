/* Shared by Alice and Bob: config, raw data files, timers, auth key refill (port of qkdpp/protocol.py). */
#ifndef QKD_PROTOCOL_H
#define QKD_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#include "channel.h"

#define VERIFY_TAG_BITS (TAG_BYTES * 8)

typedef struct {
    double mu[3], p_mu[3];
    double eps_sec, eps_cor;
    int cascade_passes;
    int sim_n_blocks;   /* simulation.n_blocks, 0 if absent */
} Protocol;

void load_protocol(const char *path, Protocol *P);

/* Raw data files written by tools/npz2bin.py (all little-endian):
 *   alice_raw_{b}.bin : "QKDALC01" | u64 n | bit[n] | basis[n] | intensity[n]        (one entry per pulse)
 *   bob_raw_{b}.bin   : "QKDBOB01" | u64 n | idx int64[n] | basis[n] | bit[n]        (one entry per click)
 * basis: 0 = Z, 1 = X; intensity: 0 = mu1, 1 = mu2, 2 = mu3.
 */
typedef struct {
    uint8_t *mem;
    size_t n;
    const uint8_t *bit, *basis, *intensity;
} AliceRaw;

typedef struct {
    uint8_t *mem;
    size_t n;
    int64_t *idx;
    const uint8_t *basis, *bit;
} BobRaw;

void load_alice_raw(const char *dir, int block, AliceRaw *r);
void load_bob_raw(const char *dir, int block, BobRaw *r);

/* per-step wall-clock accumulators, keys as in the Python report */
enum { T_SIFT, T_PE, T_EC, T_VERIFY, T_PA, T_N };
extern const char *TIMER_NAME[T_N];
typedef struct {
    double t[T_N];
    int cur;
    double t0;
} Timer;
void timer_start(Timer *t, int step);
void timer_stop(Timer *t);

void counts3(const uint8_t *intensity, const uint8_t *mask, size_t n, int64_t out[3]);

/* Refill each auth pool with exactly the bytes consumed during this block (same on both sides).
 * Returns the remaining key bytes for the application in *out (malloc'd). */
void refill_auth(AuthState *a, const int64_t used_before[2], const uint8_t *key_bits, size_t ell,
                 int64_t refilled[2], uint8_t **out, size_t *out_len);

/* random bits for the Toeplitz seed: replace with the hardware QRNG on the real device */
void qrng_bits(uint8_t *out, size_t n);

/* ---- JSON report (same fields as alice_report.json / bob_report.json from Python) ---- */
#include "estimation.h"
void rep_begin(Buf *r, int block);
void rep_int(Buf *r, const char *key, int64_t v);
void rep_dbl(Buf *r, const char *key, double v);
void rep_str(Buf *r, const char *key, const char *v);
void rep_int3(Buf *r, const char *key, const int64_t v[3]);
void rep_dirs(Buf *r, const char *key, const int64_t v[2]);
void rep_bounds(Buf *r, const Bounds *b);
void rep_end(Buf *r);
void write_summary(const char *path, Buf *blocks, int nblocks, const Timer *T, const Channel *ch);

#endif
