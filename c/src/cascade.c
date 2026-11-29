#include "cascade.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "perm.h"
#include "util.h"

static int64_t block_size(int64_t k0, int p) { return k0 << p; }

int choose_k0(double q) {
    double d = q < 1e-3 ? 1e-3 : q;
    double r = nearbyint(0.73 / d);   /* round-half-even, like Python round() */
    return r > 8 ? (int)r : 8;
}

/* ---------------- Alice ---------------- */

void ca_init(CascadeAlice *a, const uint8_t *x, size_t n, uint64_t seed, int64_t k0) {
    memset(a, 0, sizeof *a);
    a->x = x;
    a->n = n;
    a->seed = seed;
    a->k0 = k0;
}

static const uint8_t *ca_prefix(CascadeAlice *a, int p) {
    if (p < 0 || p >= CASCADE_MAX_PASSES) die("cascade: invalid pass %d", p);
    if (!a->prefix[p]) {
        int64_t *perm = xmalloc(a->n * sizeof *perm);
        make_perm(a->seed, (uint64_t)p, perm, a->n);
        uint8_t *pre = xmalloc(a->n + 1);
        pre[0] = 0;
        for (size_t i = 0; i < a->n; i++) pre[i + 1] = pre[i] ^ a->x[perm[i]];
        free(perm);
        a->prefix[p] = pre;
    }
    return a->prefix[p];
}

size_t ca_top_parities(CascadeAlice *a, int p, uint8_t *out) {
    const uint8_t *pre = ca_prefix(a, p);
    size_t k = (size_t)block_size(a->k0, p), m = 0;
    for (size_t s = 0; s < a->n; s += k) {
        size_t e = s + k < a->n ? s + k : a->n;
        out[m++] = pre[e] ^ pre[s];
    }
    a->leak += (int64_t)m;
    return m;
}

void ca_answer(CascadeAlice *a, const int64_t *passes, const int64_t *starts, const int64_t *ends, size_t m,
               uint8_t *out) {
    for (size_t i = 0; i < m; i++) {
        if (starts[i] < 0 || ends[i] < starts[i] || (size_t)ends[i] > a->n) die("cascade: query out of range");
        const uint8_t *pre = ca_prefix(a, (int)passes[i]);
        out[i] = pre[ends[i]] ^ pre[starts[i]];
    }
    a->leak += (int64_t)m;
}

void ca_free(CascadeAlice *a) {
    for (int p = 0; p < CASCADE_MAX_PASSES; p++) free(a->prefix[p]);
    memset(a, 0, sizeof *a);
}

/* ---------------- Bob ---------------- */

void cb_init(CascadeBob *b, const uint8_t *y, size_t n, uint64_t seed, int64_t k0) {
    memset(b, 0, sizeof *b);
    b->y = xmalloc(n ? n : 1);
    memcpy(b->y, y, n);
    b->n = n;
    b->seed = seed;
    b->k0 = k0;
}

size_t cb_block_count(const CascadeBob *b, int p) {
    size_t k = (size_t)block_size(b->k0, p);
    return (b->n + k - 1) / k;
}

static int cb_par(const CascadeBob *b, int64_t p, int64_t s, int64_t e) {
    const int64_t *perm = b->perm[p];
    unsigned acc = 0;
    for (int64_t i = s; i < e; i++) acc ^= b->y[perm[i]];
    return (int)acc;
}

static void cb_set_bit(CascadeBob *b, int64_t p, int64_t pos, uint8_t abit) {
    int64_t idx = b->perm[p][pos];
    if (b->y[idx] != abit) {
        b->y[idx] = abit;
        b->flips++;
        for (int q = 0; q < b->npass; q++) b->bobpar[q][b->inv[q][idx] / block_size(b->k0, q)] ^= 1;
    }
}

static void push_task(CascadeBob *b, CTask t) {
    if (b->ntasks == b->cap) {
        b->cap = b->cap ? b->cap * 2 : 1024;
        b->tasks = xrealloc(b->tasks, b->cap * sizeof *b->tasks);
    }
    b->tasks[b->ntasks++] = t;
}

void cb_start_pass(CascadeBob *b, int p, const uint8_t *alice_top) {
    if (p != b->npass || p >= CASCADE_MAX_PASSES) die("cascade: passes must start in order (got %d)", p);
    size_t m = cb_block_count(b, p);
    b->perm[p] = xmalloc(b->n * sizeof(int64_t));
    make_perm(b->seed, (uint64_t)p, b->perm[p], b->n);
    b->alice_top[p] = xmalloc(m ? m : 1);
    memcpy(b->alice_top[p], alice_top, m);
    b->nblk[p] = m;
    b->inv[p] = xmalloc(b->n * sizeof(int64_t));
    for (size_t i = 0; i < b->n; i++) b->inv[p][b->perm[p][i]] = (int64_t)i;
    b->bobpar[p] = xcalloc(m ? m : 1, 1);
    size_t k = (size_t)block_size(b->k0, p);
    for (size_t i = 0; i < b->n; i++) b->bobpar[p][i / k] ^= b->y[b->perm[p][i]];
    b->npass++;
    b->leak += (int64_t)m;
}

/* parity of Bob's block blk in pass q */
static int bob_top(const CascadeBob *b, int q, size_t blk) { return b->bobpar[q][blk]; }

size_t cb_count_mismatch(CascadeBob *b, int p) {
    size_t c = 0;
    for (size_t blk = 0; blk < b->nblk[p]; blk++) c += bob_top(b, p, blk) != b->alice_top[p][blk];
    return c;
}

static void refresh(CascadeBob *b) {
    uint8_t *active[CASCADE_MAX_PASSES] = {0};
    for (int q = 0; q < b->npass; q++) active[q] = xmalloc(b->nblk[q] ? b->nblk[q] : 1);
    for (;;) {
        /* drop searches whose segment parity now agrees with Alice's */
        size_t j = 0;
        for (size_t i = 0; i < b->ntasks; i++) {
            CTask t = b->tasks[i];
            if (cb_par(b, t.p, t.s, t.e) != t.apar) b->tasks[j++] = t;
        }
        b->ntasks = j;
        for (int q = 0; q < b->npass; q++) memset(active[q], 0, b->nblk[q]);
        for (size_t i = 0; i < b->ntasks; i++) {
            CTask t = b->tasks[i];
            active[t.p][t.s / block_size(b->k0, (int)t.p)] = 1;
        }
        /* open a search for every mismatching top-level block not already being searched (cascade effect) */
        for (int q = 0; q < b->npass; q++) {
            int64_t k = block_size(b->k0, q);
            for (size_t blk = 0; blk < b->nblk[q]; blk++) {
                if (active[q][blk] || bob_top(b, q, blk) == b->alice_top[q][blk]) continue;
                int64_t s = (int64_t)blk * k, e = s + k < (int64_t)b->n ? s + k : (int64_t)b->n;
                push_task(b, (CTask){q, s, e, b->alice_top[q][blk]});
            }
        }
        /* searches that already reached one bit: that bit equals Alice's known parity */
        int any = 0;
        for (size_t i = 0; i < b->ntasks; i++) {
            CTask t = b->tasks[i];
            if (t.e - t.s == 1) {
                cb_set_bit(b, t.p, t.s, t.apar);
                any = 1;
            }
        }
        if (!any) break;
        j = 0;
        for (size_t i = 0; i < b->ntasks; i++)
            if (b->tasks[i].e - b->tasks[i].s > 1) b->tasks[j++] = b->tasks[i];
        b->ntasks = j;
    }
    for (int q = 0; q < b->npass; q++) free(active[q]);
}

static int64_t *qbuf_p, *qbuf_s;
static size_t qbuf_cap;

size_t cb_make_queries(CascadeBob *b, int64_t **passes, int64_t **starts, int64_t **mids) {
    refresh(b);
    size_t m = b->ntasks;
    if (!m) return 0;
    if (m > qbuf_cap) {
        qbuf_cap = m;
        qbuf_p = xrealloc(qbuf_p, m * sizeof(int64_t));
        qbuf_s = xrealloc(qbuf_s, m * sizeof(int64_t));
    }
    b->pending = xrealloc(b->pending, m * sizeof(int64_t));
    for (size_t i = 0; i < m; i++) {
        qbuf_p[i] = b->tasks[i].p;
        qbuf_s[i] = b->tasks[i].s;
        b->pending[i] = (b->tasks[i].s + b->tasks[i].e) / 2;
    }
    *passes = qbuf_p;
    *starts = qbuf_s;
    *mids = b->pending;
    return m;
}

void cb_apply_answers(CascadeBob *b, const uint8_t *a_left, size_t m) {
    if (m != b->ntasks) die("cascade: got %zu answers for %zu queries", m, b->ntasks);
    b->leak += (int64_t)m;
    b->rounds++;
    /* 1) decide on one snapshot of y */
    CTask *sets = xmalloc((m ? m : 1) * sizeof *sets);
    size_t nsets = 0, j = 0;
    for (size_t i = 0; i < m; i++) {
        CTask t = b->tasks[i];
        int64_t mid = b->pending[i];
        uint8_t al = a_left[i];
        CTask u;
        if (cb_par(b, t.p, t.s, mid) != al) u = (CTask){t.p, t.s, mid, al};
        else u = (CTask){t.p, mid, t.e, (uint8_t)(t.apar ^ al)};
        if (u.e - u.s == 1) sets[nsets++] = u;
        else b->tasks[j++] = u;
    }
    b->ntasks = j;
    /* 2) apply the corrections */
    for (size_t i = 0; i < nsets; i++) cb_set_bit(b, sets[i].p, sets[i].s, sets[i].apar);
    free(sets);
}

void cb_free(CascadeBob *b) {
    for (int p = 0; p < CASCADE_MAX_PASSES; p++) {
        free(b->perm[p]);
        free(b->inv[p]);
        free(b->bobpar[p]);
        free(b->alice_top[p]);
    }
    free(b->y);
    free(b->tasks);
    free(b->pending);
    memset(b, 0, sizeof *b);
}
