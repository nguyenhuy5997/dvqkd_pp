/* BOB process: connects to Alice and runs Bob's half of the post-processing (port of bob.py).
 *
 *   qkd_bob --host 127.0.0.1 --port 50555 --data data --out out --config config.json [--blocks N]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cascade.h"
#include "channel.h"
#include "crypto.h"
#include "estimation.h"
#include "protocol.h"

static int run_block(Channel *ch, int b, const BobRaw *raw, const Protocol *P, Timer *T, Buf *rep, uint8_t **key,
                     size_t *key_len) {
    int64_t used_before[2] = {ch->auth->used_total[0], ch->auth->used_total[1]};
    Buf meta = {0}, z1 = {0}, z2 = {0}, z3 = {0};
    Msg m;
    int ok = 0;
    size_t n = raw->n;
    rep_begin(rep, b);

    /* ---- 1. Sifting ---- */
    timer_start(T, T_SIFT);
    uint8_t *didx = xmalloc(4 * n), *basis_p = xmalloc(packed_len(n));
    int64_t prev = 0;
    for (size_t i = 0; i < n; i++) {
        int64_t d = raw->idx[i] - prev;
        if (d < 0 || d > 0xFFFFFFFFLL) die("click indices must be increasing with gaps < 2^32");
        for (int k = 0; k < 4; k++) didx[4 * i + k] = (uint8_t)((uint64_t)d >> (8 * k));
        prev = raw->idx[i];
    }
    zpack(didx, 4 * n, &z1);
    pack_bits(raw->basis, n, basis_p);
    sb_printf(&meta, "{\"n\":%zu}", n);
    Blob clicks[2] = {{"didx", z1.d, z1.len}, {"basis", basis_p, packed_len(n)}};
    ch_send(ch, "CLICKS", b, sb_cstr(&meta), clicks, 2);
    free(didx), free(basis_p);

    ch_recv(ch, "SIFT", &m);
    uint8_t *match = xmalloc(n);
    const Blob *bm = msg_blob(&m, "match"), *bi = msg_blob(&m, "inten");
    unpack_bits(bm->data, bm->len, n, match);
    size_t ilen;
    uint8_t *inten = zunpack(bi->data, bi->len, &ilen);
    msg_free(&m);
    if (ilen != n) die("SIFT: got %zu intensity labels for %zu clicks", ilen, n);
    size_t ny = 0, nt = 0;
    uint8_t *y = xmalloc(n), *int_Z = xmalloc(n), *y_test = xmalloc(n), *int_X = xmalloc(n);
    for (size_t i = 0; i < n; i++) {
        if (!match[i]) continue;
        if (raw->basis[i] == 0) {
            y[ny] = raw->bit[i];
            int_Z[ny++] = inten[i];
        } else {
            y_test[nt] = raw->bit[i];
            int_X[nt++] = inten[i];
        }
    }
    free(match), free(inten);

    /* ---- 2. Parameter estimation ---- */
    timer_start(T, T_PE);
    uint8_t *yt_p = xmalloc(packed_len(nt) ? packed_len(nt) : 1);
    pack_bits(y_test, nt, yt_p);
    Blob xb = {"bits", yt_p, packed_len(nt)};
    ch_send(ch, "XBITS", b, NULL, &xb, 1);
    free(yt_p), free(y_test);
    ch_recv(ch, "PE", &m);
    JVal *jm = jreq(m.meta, "mX");
    if (jm->t != J_ARR || jm->n != 3) die("PE: mX must have 3 entries");
    int64_t mX[3] = {jint(jm->v[0]), jint(jm->v[1]), jint(jm->v[2])}, nZ[3], nX[3];
    int abort_pe = jbool(jreq(m.meta, "abort"));
    uint64_t seed = 0;
    int64_t k0 = 0;
    if (!abort_pe) {
        seed = (uint64_t)jint(jreq(m.meta, "cascade_seed"));
        k0 = jint(jreq(m.meta, "k0"));
    }
    msg_free(&m);
    counts3(int_Z, NULL, ny, nZ);
    counts3(int_X, NULL, nt, nX);
    free(int_Z), free(int_X);
    Bounds est;
    if (!decoy_bounds(nZ, nX, mX, P->mu, P->p_mu, P->eps_sec, &est))
        die("intensities must satisfy mu1 > mu2 + mu3, mu2 > mu3 >= 0");
    rep_int3(rep, "nZ", nZ);
    rep_int3(rep, "nX", nX);
    rep_int3(rep, "mX", mX);
    rep_bounds(rep, &est);
    if (abort_pe || !est.ok) {
        rep_str(rep, "result", "abort: invalid parameter estimate");
        goto done;
    }

    /* ---- 3. Error correction (Cascade) ---- */
    timer_start(T, T_EC);
    CascadeBob B;
    cb_init(&B, y, ny, seed, k0);
    for (int p = 0; p < P->cascade_passes; p++) {
        ch_recv(ch, "TOPPAR", &m);
        size_t nblk = cb_block_count(&B, p);
        uint8_t *top = xmalloc(nblk ? nblk : 1);
        const Blob *tp = msg_blob(&m, "par");
        unpack_bits(tp->data, tp->len, nblk, top);
        msg_free(&m);
        cb_start_pass(&B, p, top);
        free(top);
        int64_t *qp, *qs, *qm;
        size_t mq;
        while ((mq = cb_make_queries(&B, &qp, &qs, &qm)) > 0) {
            zpack(qp, mq * 8, &z1);
            zpack(qs, mq * 8, &z2);
            zpack(qm, mq * 8, &z3);
            Blob qb[3] = {{"p", z1.d, z1.len}, {"s", z2.d, z2.len}, {"e", z3.d, z3.len}};
            ch_send(ch, "QUERY", b, "{\"done\":false}", qb, 3);
            ch_recv(ch, "PARITY", &m);
            uint8_t *ans = xmalloc(mq);
            const Blob *pb = msg_blob(&m, "par");
            unpack_bits(pb->data, pb->len, mq, ans);
            msg_free(&m);
            cb_apply_answers(&B, ans, mq);
            free(ans);
        }
        ch_send(ch, "QUERY", b, "{\"done\":true}", NULL, 0);
    }
    rep_int(rep, "leak_EC", B.leak);
    rep_int(rep, "cascade_rounds", B.rounds);
    rep_int(rep, "bits_corrected", B.flips);
    rep_dbl(rep, "qber_Z_actual", (double)B.flips / (double)(ny > 0 ? ny : 1));

    /* ---- 4. Verification ---- */
    timer_start(T, T_VERIFY);
    ch_recv(ch, "VERIFY", &m);
    u128 vkey = u128_from_dec(jstr(jreq(m.meta, "key"))), tag_a = u128_from_dec(jstr(jreq(m.meta, "tag")));
    msg_free(&m);
    size_t kp = packed_len(ny);
    uint8_t *vbuf = xmalloc(kp + 8);
    pack_bits(B.y, ny, vbuf);
    for (int i = 0; i < 8; i++) vbuf[kp + i] = (uint8_t)((uint64_t)ny >> (8 * i));
    int vok = polyhash(vkey, vbuf, kp + 8) == tag_a;
    free(vbuf);
    ch_send(ch, "VERIFY_RES", b, vok ? "{\"ok\":true}" : "{\"ok\":false}", NULL, 0);
    if (!vok) {
        rep_str(rep, "result", "abort: verification failed");
        cb_free(&B);
        goto done;
    }

    /* ---- 5. Privacy amplification ---- */
    timer_start(T, T_PA);
    int64_t leak = B.leak + VERIFY_TAG_BITS;
    int64_t ell = key_length(&est, leak, P->eps_sec, P->eps_cor);
    ch_recv(ch, "PA", &m);
    rep_int(rep, "leak_total", leak);
    rep_int(rep, "ell", ell);
    if (jbool(jreq(m.meta, "abort"))) {
        msg_free(&m);
        cb_free(&B);
        rep_str(rep, "result", "abort: ell <= 0");
        goto done;
    }
    int same = jint(jreq(m.meta, "ell")) == ell;
    uint8_t *kbits = NULL;
    if (same) {
        size_t ls = ny + (size_t)ell - 1;
        uint8_t *tseed = xmalloc(ls);
        const Blob *sb = msg_blob(&m, "seed");
        unpack_bits(sb->data, sb->len, ls, tseed);
        kbits = xmalloc((size_t)ell);
        toeplitz_hash(tseed, B.y, ny, (size_t)ell, kbits);
        free(tseed);
    }
    msg_free(&m);
    cb_free(&B);
    meta.len = 0;
    sb_printf(&meta, "{\"ok\":%s,\"ell\":%lld}", same ? "true" : "false", (long long)ell);
    ch_send(ch, "CONFIRM", b, sb_cstr(&meta), NULL, 0);
    if (!same) {
        rep_str(rep, "result", "abort: ell mismatch between Alice and Bob");
        goto done;
    }

    timer_stop(T);
    int64_t refilled[2], used[2];
    refill_auth(ch->auth, used_before, kbits, (size_t)ell, refilled, key, key_len);
    free(kbits);
    for (int d = 0; d < 2; d++) used[d] = ch->auth->used_total[d] - used_before[d];
    rep_dirs(rep, "auth_used", used);
    rep_dirs(rep, "auth_refilled", refilled);
    rep_int(rep, "key_out_bytes", (int64_t)*key_len);
    rep_str(rep, "result", "ok");
    ok = 1;
done:
    timer_stop(T);
    rep_end(rep);
    free(y);
    buf_free(&meta), buf_free(&z1), buf_free(&z2), buf_free(&z3);
    return ok;
}

static void usage(void) {
    fprintf(stderr, "usage: qkd_bob [--host H] [--port N] [--data DIR] [--out DIR] [--config FILE] [--blocks N]\n");
    exit(2);
}

int main(int argc, char **argv) {
    const char *host = "127.0.0.1", *data = "data", *out = "out", *config = "config.json";
    int port = 50555, n_blocks = 0;
    for (int i = 1; i < argc; i++) {
        if (i + 1 >= argc) usage();
        if (!strcmp(argv[i], "--host")) host = argv[++i];
        else if (!strcmp(argv[i], "--port")) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--data")) data = argv[++i];
        else if (!strcmp(argv[i], "--out")) out = argv[++i];
        else if (!strcmp(argv[i], "--config")) config = argv[++i];
        else if (!strcmp(argv[i], "--blocks")) n_blocks = atoi(argv[++i]);
        else usage();
    }
    Protocol P;
    load_protocol(config, &P);
    if (!n_blocks) n_blocks = P.sim_n_blocks;
    if (n_blocks <= 0) die("number of blocks unknown: pass --blocks N");
    make_dir(out);
    char path[1024];
    size_t sl;
    path_join(path, sizeof path, data, "auth_seed.bin");
    uint8_t *seed = read_file(path, &sl);
    AuthState auth;
    auth_init(&auth, seed, sl);
    free(seed);

    net_init();
    intptr_t sock = net_connect_retry(host, port, 100, 0.1);
    Channel ch;
    ch_init(&ch, sock, 'B', &auth);
    char hello[48];
    snprintf(hello, sizeof hello, "{\"n_blocks\":%d}", n_blocks);
    ch_send(&ch, "HELLO", -1, hello, NULL, 0);

    Buf *reports = xcalloc((size_t)n_blocks, sizeof(Buf));
    Timer T = {0};
    path_join(path, sizeof path, out, "bob_key.bin");
    FILE *fkey = fopen(path, "wb");
    if (!fkey) die("cannot write %s", path);
    for (int b = 0; b < n_blocks; b++) {
        BobRaw raw;
        load_bob_raw(data, b, &raw);
        uint8_t *key = NULL;
        size_t klen = 0;
        int ok = run_block(&ch, b, &raw, &P, &T, &reports[b], &key, &klen);
        if (ok && klen) fwrite(key, 1, klen, fkey);
        free(key);
        free(raw.idx);
        free(raw.mem);
        const char *res = strstr(sb_cstr(&reports[b]), "\"result\": \"");
        const char *ellp = strstr(sb_cstr(&reports[b]), "\"ell\": ");
        printf("[Bob]   block %d: %.*s, ell = %lld\n", b, res ? (int)strcspn(res + 11, "\"") : 1, res ? res + 11 : "?",
               ellp ? atoll(ellp + 7) : -1LL);
        fflush(stdout);
    }
    fclose(fkey);
    path_join(path, sizeof path, out, "bob_report.json");
    write_summary(path, reports, n_blocks, &T, &ch);
    net_close(sock);
    return 0;
}
