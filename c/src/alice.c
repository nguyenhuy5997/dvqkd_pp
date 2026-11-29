/* ALICE process: TCP server, runs Alice's half of the post-processing for every block (port of alice.py).
 *
 *   qkd_alice --port 50555 --data data --out out --config config.json [--bind 0.0.0.0]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cascade.h"
#include "channel.h"
#include "crypto.h"
#include "estimation.h"
#include "protocol.h"

static void meta_mx(Buf *m, const int64_t mX[3]) {
    sb_printf(m, "\"mX\":[%lld,%lld,%lld]", (long long)mX[0], (long long)mX[1], (long long)mX[2]);
}

/* returns 1 if the block produced key material (*key / *key_len), 0 on abort */
static int run_block(Channel *ch, int b, const AliceRaw *raw, const Protocol *P, Timer *T, Buf *rep, uint8_t **key,
                     size_t *key_len) {
    int64_t used_before[2] = {ch->auth->used_total[0], ch->auth->used_total[1]};
    Buf meta = {0}, zb = {0};
    Msg m;
    rep_begin(rep, b);
    rep_int(rep, "pulses", (int64_t)raw->n);

    /* ---- 1. Sifting ---- */
    timer_start(T, T_SIFT);
    ch_recv(ch, "CLICKS", &m);
    size_t n = (size_t)jint(jreq(m.meta, "n")), dlen;
    const Blob *bd = msg_blob(&m, "didx");
    uint8_t *draw = zunpack(bd->data, bd->len, &dlen);
    if (dlen != 4 * n) die("CLICKS: didx has %zu bytes, expected %zu", dlen, 4 * n);
    int64_t *idx = xmalloc(n * sizeof *idx);
    int64_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc += (int64_t)((uint32_t)draw[4 * i] | (uint32_t)draw[4 * i + 1] << 8 | (uint32_t)draw[4 * i + 2] << 16 |
                         (uint32_t)draw[4 * i + 3] << 24);
        if (acc < 0 || (size_t)acc >= raw->n) die("CLICKS: pulse index %lld out of range", (long long)acc);
        idx[i] = acc;
    }
    free(draw);
    uint8_t *b_basis = xmalloc(n), *match = xmalloc(n), *inten = xmalloc(n), *a_basis = xmalloc(n);
    const Blob *bb = msg_blob(&m, "basis");
    unpack_bits(bb->data, bb->len, n, b_basis);
    msg_free(&m);
    for (size_t i = 0; i < n; i++) {
        a_basis[i] = raw->basis[idx[i]];
        match[i] = a_basis[i] == b_basis[i];
        inten[i] = raw->intensity[idx[i]];
    }
    uint8_t *match_p = xmalloc(packed_len(n));
    pack_bits(match, n, match_p);
    zpack(inten, n, &zb);
    meta.len = 0;
    sb_printf(&meta, "{\"n\":%zu}", n);
    Blob sift[2] = {{"match", match_p, packed_len(n)}, {"inten", zb.d, zb.len}};
    ch_send(ch, "SIFT", b, sb_cstr(&meta), sift, 2);
    free(match_p);

    size_t nk = 0, nt = 0;
    uint8_t *x_key = xmalloc(n), *int_Z = xmalloc(n), *x_test = xmalloc(n), *int_X = xmalloc(n);
    for (size_t i = 0; i < n; i++) {
        if (!match[i]) continue;
        uint8_t bit = raw->bit[idx[i]];
        if (a_basis[i] == 0) {
            x_key[nk] = bit;
            int_Z[nk++] = inten[i];
        } else {
            x_test[nt] = bit;
            int_X[nt++] = inten[i];
        }
    }
    free(idx), free(b_basis), free(match), free(inten), free(a_basis);
    rep_int(rep, "clicks", (int64_t)n);
    rep_int(rep, "sifted_Z", (int64_t)nk);
    rep_int(rep, "sifted_X", (int64_t)nt);

    /* ---- 2. Parameter estimation ---- */
    timer_start(T, T_PE);
    ch_recv(ch, "XBITS", &m);
    uint8_t *bob_x = xmalloc(nt), *err = xmalloc(nt);
    const Blob *bx = msg_blob(&m, "bits");
    unpack_bits(bx->data, bx->len, nt, bob_x);
    msg_free(&m);
    int64_t nerr = 0;
    for (size_t i = 0; i < nt; i++) nerr += err[i] = x_test[i] != bob_x[i];
    int64_t nZ[3], nX[3], mX[3];
    counts3(int_Z, NULL, nk, nZ);
    counts3(int_X, NULL, nt, nX);
    counts3(int_X, err, nt, mX);
    free(bob_x), free(err), free(x_test), free(int_X), free(int_Z);
    Bounds est;
    if (!decoy_bounds(nZ, nX, mX, P->mu, P->p_mu, P->eps_sec, &est))
        die("intensities must satisfy mu1 > mu2 + mu3, mu2 > mu3 >= 0");
    double qber_X = nt ? (double)nerr / (double)nt : 1.0;
    rep_int3(rep, "nZ", nZ);
    rep_int3(rep, "nX", nX);
    rep_int3(rep, "mX", mX);
    rep_dbl(rep, "qber_X", qber_X);
    rep_bounds(rep, &est);
    int ok = 0;
    if (!est.ok) {
        meta.len = 0;
        sb_printf(&meta, "{\"abort\":true,");
        meta_mx(&meta, mX);
        sb_printf(&meta, "}");
        ch_send(ch, "PE", b, sb_cstr(&meta), NULL, 0);
        rep_str(rep, "result", "abort: invalid parameter estimate");
        goto done;
    }
    uint64_t seed = random_u64() >> 1;   /* 63 bits, like secrets.randbits(63) */
    int k0 = choose_k0(qber_X);
    meta.len = 0;
    sb_printf(&meta, "{\"abort\":false,");
    meta_mx(&meta, mX);
    sb_printf(&meta, ",\"cascade_seed\":%llu,\"k0\":%d}", (unsigned long long)seed, k0);
    ch_send(ch, "PE", b, sb_cstr(&meta), NULL, 0);

    /* ---- 3. Error correction (Cascade) ---- */
    timer_start(T, T_EC);
    CascadeAlice A;
    ca_init(&A, x_key, nk, seed, k0);
    uint8_t *par = xmalloc(nk + 1), *parp = xmalloc(packed_len(nk + 1));
    for (int p = 0; p < P->cascade_passes; p++) {
        size_t nb = ca_top_parities(&A, p, par);
        pack_bits(par, nb, parp);
        meta.len = 0;
        sb_printf(&meta, "{\"p\":%d}", p);
        Blob tp = {"par", parp, packed_len(nb)};
        ch_send(ch, "TOPPAR", b, sb_cstr(&meta), &tp, 1);
        for (;;) {
            ch_recv(ch, "QUERY", &m);
            if (jbool(jreq(m.meta, "done"))) {
                msg_free(&m);
                break;
            }
            size_t lp, ls, le;
            const Blob *q0 = msg_blob(&m, "p"), *q1 = msg_blob(&m, "s"), *q2 = msg_blob(&m, "e");
            int64_t *qp = (int64_t *)zunpack(q0->data, q0->len, &lp);
            int64_t *qs = (int64_t *)zunpack(q1->data, q1->len, &ls);
            int64_t *qe = (int64_t *)zunpack(q2->data, q2->len, &le);
            msg_free(&m);
            if (lp != ls || lp != le || lp % 8) die("QUERY: inconsistent array lengths");
            size_t mq = lp / 8;
            uint8_t *ans = xmalloc(mq ? mq : 1), *ansp = xmalloc(packed_len(mq) ? packed_len(mq) : 1);
            ca_answer(&A, qp, qs, qe, mq, ans);
            pack_bits(ans, mq, ansp);
            Blob pb = {"par", ansp, packed_len(mq)};
            ch_send(ch, "PARITY", b, NULL, &pb, 1);
            free(qp), free(qs), free(qe), free(ans), free(ansp);
        }
    }
    free(par), free(parp);
    rep_int(rep, "leak_EC", A.leak);

    /* ---- 4. Verification ---- */
    timer_start(T, T_VERIFY);
    u128 vkey;
    do {   /* uniform in [1, p - 1], like secrets.randbelow(p - 1) + 1 */
        uint8_t r[16];
        os_random(r, 16);
        vkey = u128_from_le(r, 16) & P127;
    } while (vkey >= P127 - 1);
    vkey += 1;
    size_t kp = packed_len(nk);
    uint8_t *vbuf = xmalloc(kp + 8);
    pack_bits(x_key, nk, vbuf);
    for (int i = 0; i < 8; i++) vbuf[kp + i] = (uint8_t)((uint64_t)nk >> (8 * i));
    u128 tag = polyhash(vkey, vbuf, kp + 8);
    free(vbuf);
    char dk[48], dt[48];
    u128_to_dec(vkey, dk);
    u128_to_dec(tag, dt);
    meta.len = 0;
    sb_printf(&meta, "{\"key\":\"%s\",\"tag\":\"%s\"}", dk, dt);
    ch_send(ch, "VERIFY", b, sb_cstr(&meta), NULL, 0);
    ch_recv(ch, "VERIFY_RES", &m);
    int vok = jbool(jreq(m.meta, "ok"));
    msg_free(&m);
    if (!vok) {
        rep_str(rep, "result", "abort: verification failed");
        ca_free(&A);
        goto done;
    }

    /* ---- 5. Privacy amplification ---- */
    timer_start(T, T_PA);
    int64_t leak = A.leak + VERIFY_TAG_BITS;
    int64_t ell = key_length(&est, leak, P->eps_sec, P->eps_cor);
    ca_free(&A);
    rep_int(rep, "leak_total", leak);
    rep_int(rep, "ell", ell);
    if (ell <= 0) {
        ch_send(ch, "PA", b, "{\"abort\":true,\"ell\":0}", NULL, 0);
        rep_str(rep, "result", "abort: ell <= 0");
        goto done;
    }
    size_t ls = nk + (size_t)ell - 1;
    uint8_t *tseed = xmalloc(ls), *tsp = xmalloc(packed_len(ls)), *kbits = xmalloc((size_t)ell);
    qrng_bits(tseed, ls);
    pack_bits(tseed, ls, tsp);
    meta.len = 0;
    sb_printf(&meta, "{\"abort\":false,\"ell\":%lld}", (long long)ell);
    Blob sb = {"seed", tsp, packed_len(ls)};
    ch_send(ch, "PA", b, sb_cstr(&meta), &sb, 1);
    free(tsp);
    toeplitz_hash(tseed, x_key, nk, (size_t)ell, kbits);
    free(tseed);
    ch_recv(ch, "CONFIRM", &m);
    int cok = jbool(jreq(m.meta, "ok"));
    msg_free(&m);
    if (!cok) {
        free(kbits);
        rep_str(rep, "result", "abort: Bob rejected (ell mismatch)");
        goto done;
    }

    /* ---- Refill the auth key pools, hand the rest to the application ---- */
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
    free(x_key);
    buf_free(&meta);
    buf_free(&zb);
    return ok;
}

static void usage(void) {
    fprintf(stderr, "usage: qkd_alice [--port N] [--bind ADDR] [--data DIR] [--out DIR] [--config FILE]\n");
    exit(2);
}

int main(int argc, char **argv) {
    const char *data = "data", *out = "out", *config = "config.json", *bind_host = "127.0.0.1";
    int port = 50555;
    for (int i = 1; i < argc; i++) {
        if (i + 1 >= argc) usage();
        if (!strcmp(argv[i], "--port")) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--bind")) bind_host = argv[++i];
        else if (!strcmp(argv[i], "--data")) data = argv[++i];
        else if (!strcmp(argv[i], "--out")) out = argv[++i];
        else if (!strcmp(argv[i], "--config")) config = argv[++i];
        else usage();
    }
    Protocol P;
    load_protocol(config, &P);
    make_dir(out);
    char path[1024];
    size_t sl;
    path_join(path, sizeof path, data, "auth_seed.bin");
    uint8_t *seed = read_file(path, &sl);
    AuthState auth;
    auth_init(&auth, seed, sl);
    free(seed);

    net_init();
    printf("[Alice] waiting for Bob on %s:%d\n", bind_host, port);
    fflush(stdout);
    intptr_t sock = net_listen_accept(bind_host, port);
    Channel ch;
    ch_init(&ch, sock, 'A', &auth);

    Msg m;
    ch_recv(&ch, "HELLO", &m);
    int n_blocks = (int)jint(jreq(m.meta, "n_blocks"));
    msg_free(&m);

    Buf *reports = xcalloc((size_t)(n_blocks > 0 ? n_blocks : 1), sizeof(Buf));
    Timer T = {0};
    path_join(path, sizeof path, out, "alice_key.bin");
    FILE *fkey = fopen(path, "wb");
    if (!fkey) die("cannot write %s", path);
    for (int b = 0; b < n_blocks; b++) {
        AliceRaw raw;
        load_alice_raw(data, b, &raw);
        uint8_t *key = NULL;
        size_t klen = 0;
        int ok = run_block(&ch, b, &raw, &P, &T, &reports[b], &key, &klen);
        if (ok && klen) fwrite(key, 1, klen, fkey);
        free(key);
        free(raw.mem);
        const char *res = strstr(sb_cstr(&reports[b]), "\"result\": \"");
        const char *ellp = strstr(sb_cstr(&reports[b]), "\"ell\": ");
        printf("[Alice] block %d: %.*s, ell = %lld\n", b, res ? (int)strcspn(res + 11, "\"") : 1, res ? res + 11 : "?",
               ellp ? atoll(ellp + 7) : -1LL);
        fflush(stdout);
    }
    fclose(fkey);
    path_join(path, sizeof path, out, "alice_report.json");
    write_summary(path, reports, n_blocks, &T, &ch);
    net_close(sock);
    return 0;
}
