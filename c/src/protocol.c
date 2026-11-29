#include "protocol.h"

#include <stdlib.h>
#include <string.h>

#include "json.h"

const char *TIMER_NAME[T_N] = {"1_sifting", "2_param_est", "3_error_corr", "4_verify", "5_privacy_amp"};

static void read3(const JVal *a, double out[3], const char *name) {
    if (!a || a->t != J_ARR || a->n != 3) die("config: \"%s\" must be a list of 3 numbers", name);
    for (int k = 0; k < 3; k++) out[k] = jnum(a->v[k]);
}

void load_protocol(const char *path, Protocol *P) {
    size_t n;
    uint8_t *txt = read_file(path, &n);
    JVal *root = json_parse((const char *)txt, n);
    JVal *pr = jreq(root, "protocol");
    memset(P, 0, sizeof *P);
    read3(jreq(pr, "mu"), P->mu, "mu");
    read3(jreq(pr, "p_mu"), P->p_mu, "p_mu");
    P->eps_sec = jnum(jreq(pr, "eps_sec"));
    P->eps_cor = jnum(jreq(pr, "eps_cor"));
    P->cascade_passes = (int)jint(jreq(pr, "cascade_passes"));
    JVal *sim = jget(root, "simulation");
    JVal *nb = sim ? jget(sim, "n_blocks") : NULL;
    P->sim_n_blocks = nb ? (int)jint(nb) : 0;
    json_free(root);
    free(txt);
}

static uint64_t le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static uint8_t *load_raw(const char *dir, const char *fmt, int block, const char *magic, size_t entry_bytes,
                         size_t *n_out) {
    char name[64], path[1024];
    snprintf(name, sizeof name, fmt, block);
    path_join(path, sizeof path, dir, name);
    size_t len;
    uint8_t *mem = read_file(path, &len);
    if (len < 16 || memcmp(mem, magic, 8)) die("%s: bad magic (convert with tools/npz2bin.py)", path);
    uint64_t n = le64(mem + 8);
    if (len != 16 + n * entry_bytes) die("%s: size mismatch (n = %llu)", path, (unsigned long long)n);
    *n_out = (size_t)n;
    return mem;
}

void load_alice_raw(const char *dir, int block, AliceRaw *r) {
    r->mem = load_raw(dir, "alice_raw_%d.bin", block, "QKDALC01", 3, &r->n);
    r->bit = r->mem + 16;
    r->basis = r->bit + r->n;
    r->intensity = r->basis + r->n;
}

void load_bob_raw(const char *dir, int block, BobRaw *r) {
    r->mem = load_raw(dir, "bob_raw_%d.bin", block, "QKDBOB01", 10, &r->n);
    /* copy idx to an aligned buffer (file layout is only byte-aligned after the header) */
    r->idx = xmalloc(r->n * sizeof(int64_t));
    memcpy(r->idx, r->mem + 16, r->n * sizeof(int64_t));
    r->basis = r->mem + 16 + r->n * 8;
    r->bit = r->basis + r->n;
}

void timer_start(Timer *t, int step) {
    timer_stop(t);
    t->cur = step + 1;
    t->t0 = now_s();
}

void timer_stop(Timer *t) {
    if (t->cur) {
        t->t[t->cur - 1] += now_s() - t->t0;
        t->cur = 0;
    }
}

void counts3(const uint8_t *intensity, const uint8_t *mask, size_t n, int64_t out[3]) {
    out[0] = out[1] = out[2] = 0;
    for (size_t i = 0; i < n; i++)
        if ((!mask || mask[i]) && intensity[i] < 3) out[intensity[i]]++;
}

void refill_auth(AuthState *a, const int64_t used_before[2], const uint8_t *key_bits, size_t ell,
                 int64_t refilled[2], uint8_t **out, size_t *out_len) {
    size_t nbytes = ell / 8;
    uint8_t *kb = xmalloc(nbytes ? nbytes : 1);
    pack_bits(key_bits, nbytes * 8, kb);
    size_t pos = 0;
    for (int d = 0; d < 2; d++) {
        size_t need = (size_t)(a->used_total[d] - used_before[d]);
        size_t take = pos + need <= nbytes ? need : nbytes - pos;
        auth_refill(a, d, kb + pos, take);
        refilled[d] = (int64_t)take;
        pos += take;
    }
    *out_len = nbytes - pos;
    *out = xmalloc(*out_len ? *out_len : 1);
    memcpy(*out, kb + pos, *out_len);
    free(kb);
}

void qrng_bits(uint8_t *out, size_t n) {
    size_t nb = packed_len(n);
    uint8_t *tmp = xmalloc(nb ? nb : 1);
    os_random(tmp, nb);
    unpack_bits(tmp, nb, n, out);
    free(tmp);
}

void rep_begin(Buf *r, int block) {
    r->len = 0;
    sb_printf(r, "{\"block\": %d", block);
}

void rep_int(Buf *r, const char *key, int64_t v) { sb_printf(r, ", \"%s\": %lld", key, (long long)v); }

void rep_dbl(Buf *r, const char *key, double v) {
    sb_printf(r, ", \"%s\": ", key);
    sb_double(r, v);
}

void rep_str(Buf *r, const char *key, const char *v) {
    sb_printf(r, ", \"%s\": ", key);
    sb_str(r, v);
}

void rep_int3(Buf *r, const char *key, const int64_t v[3]) {
    sb_printf(r, ", \"%s\": [%lld, %lld, %lld]", key, (long long)v[0], (long long)v[1], (long long)v[2]);
}

void rep_dirs(Buf *r, const char *key, const int64_t v[2]) {
    sb_printf(r, ", \"%s\": {\"A2B\": %lld, \"B2A\": %lld}", key, (long long)v[0], (long long)v[1]);
}

void rep_bounds(Buf *r, const Bounds *b) {
    sb_printf(r, ", \"estimation\": {\"sZ0_L\": ");
    sb_double(r, b->sZ0_L);
    sb_printf(r, ", \"sZ1_L\": ");
    sb_double(r, b->sZ1_L);
    sb_printf(r, ", \"sX1_L\": ");
    sb_double(r, b->sX1_L);
    sb_printf(r, ", \"vX1_U\": ");
    sb_double(r, b->vX1_U);
    sb_printf(r, ", \"phiZ_U\": ");
    sb_double(r, b->phiZ_U);
    sb_printf(r, ", \"tau0\": ");
    sb_double(r, b->tau0);
    sb_printf(r, ", \"tau1\": ");
    sb_double(r, b->tau1);
    sb_printf(r, ", \"ok\": %s}", b->ok ? "true" : "false");
}

void rep_end(Buf *r) { sb_printf(r, "}"); }

void write_summary(const char *path, Buf *blocks, int nblocks, const Timer *T, const Channel *ch) {
    Buf s = {0};
    sb_printf(&s, "{\n \"blocks\": [");
    for (int i = 0; i < nblocks; i++) sb_printf(&s, "%s\n  %s", i ? "," : "", sb_cstr(&blocks[i]));
    sb_printf(&s, "\n ],\n \"time_s\": {");
    for (int k = 0; k < T_N; k++) {
        sb_printf(&s, "%s\"%s\": ", k ? ", " : "", TIMER_NAME[k]);
        sb_double(&s, T->t[k]);
    }
    sb_printf(&s, "},\n \"wait_net_s\": ");
    sb_double(&s, ch->wait_s);
    sb_printf(&s, ",\n \"messages\": {");
    for (int i = 0; i < ch->nstats; i++)
        sb_printf(&s, "%s\"%s\": {\"msgs\": %lld, \"bytes\": %lld}", i ? ", " : "", ch->stats[i].type,
                  (long long)ch->stats[i].msgs, (long long)ch->stats[i].bytes);
    sb_printf(&s, "},\n \"auth_remaining\": {\"A2B\": %zu, \"B2A\": %zu},\n \"implementation\": \"c\"\n}\n",
              auth_remaining(ch->auth, A2B), auth_remaining(ch->auth, B2A));
    FILE *f = fopen(path, "wb");
    if (!f) die("cannot write %s", path);
    fwrite(s.d, 1, s.len, f);
    fclose(f);
    buf_free(&s);
}
