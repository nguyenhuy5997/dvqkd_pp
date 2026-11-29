/* Unit tests for the C port. Reference values come from the Python golden model (qkdpp/, numpy 2.4.4). */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cascade.h"
#include "crypto.h"
#include "estimation.h"
#include "perm.h"
#include "protocol.h"

static int fails = 0;
#define CHECK(cond, ...)                         \
    do {                                         \
        if (!(cond)) {                           \
            printf("  FAIL: " __VA_ARGS__);      \
            printf("\n");                        \
            fails++;                             \
        }                                        \
    } while (0)

static void bits_from_str(const char *s, uint8_t *out) {
    for (size_t i = 0; s[i]; i++) out[i] = (uint8_t)(s[i] - '0');
}

static void test_perm(void) {
    int64_t p[12];
    const int64_t a[10] = {1, 9, 4, 3, 7, 5, 0, 2, 6, 8};
    make_perm(9220355701045197350ull, 0, p, 10);
    CHECK(!memcmp(p, a, sizeof a), "perm(9220355701045197350, 0, 10)");
    const int64_t b[12] = {5, 7, 4, 1, 2, 8, 10, 11, 9, 6, 0, 3};
    make_perm(123456789012345ull, 2, p, 12);
    CHECK(!memcmp(p, b, sizeof b), "perm(123456789012345, 2, 12)");
    make_perm(5, 1, p, 1);
    CHECK(p[0] == 0, "perm(5, 1, 1)");
    printf("OK test_perm (numpy-compatible permutation)\n");
}

static u128 hex128(const char *h) {
    u128 x = 0;
    for (h += 2; *h; h++) x = (x << 4) | (u128)(*h <= '9' ? *h - '0' : (*h | 32) - 'a' + 10);
    return x;
}

static void test_polyhash(void) {
    uint8_t d40[40], ff[17];
    for (int i = 0; i < 40; i++) d40[i] = (uint8_t)i;
    memset(ff, 0xff, sizeof ff);
    CHECK(polyhash(1, NULL, 0) == 0, "polyhash(1, '')");
    CHECK(polyhash(12345, (const uint8_t *)"abc", 3) == hex128("0x386c6ad2d81bc"), "polyhash(12345, 'abc')");
    CHECK(polyhash(P127 - 2, d40, 40) == hex128("0xf4c89c704417eb70"), "polyhash(p-2, range(40))");
    CHECK(polyhash(hex128("0x1234567890abcdef1234567890abcdef") % P127, ff, 17) ==
              hex128("0x4331f8f49d1d975adcc9b7258a387e65"),
          "polyhash(.., ff*17)");
    char dec[48];
    u128 big = P127 - 12345;
    u128_to_dec(big, dec);
    CHECK(u128_from_dec(dec) == big, "decimal round trip");
    /* mul_p against a slow reference: a * b mod p via repeated doubling */
    u128 a = hex128("0x7fffffffffffffffffffffffffff1234"), b = hex128("0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a") % P127,
         r = 0, t = a;
    for (u128 e = b; e; e >>= 1) {
        if (e & 1) r = add_p(r, t);
        t = add_p(t, t);
    }
    CHECK(mul_p(a, b) == r, "mul_p reference");
    printf("OK test_polyhash\n");
}

static void test_toeplitz(void) {
    const char *seed_s =
        "1111110111100011110000110001000010110010100010001001011010101010110010001100101100100101010101001100010011"
        "000001000000111001010100101100";
    const char *x_s = "0111110000010101011101101111010111010100101011010110000000100111010010111000110010011001000110010100";
    const char *k_s = "1101011001011011110001011111010001010";
    uint8_t seed[136], x[100], k[37], ref[37];
    bits_from_str(seed_s, seed);
    bits_from_str(x_s, x);
    bits_from_str(k_s, ref);
    toeplitz_hash(seed, x, 100, 37, k);
    CHECK(!memcmp(k, ref, 37), "toeplitz vector from Python");
    /* larger random case: FFT vs direct */
    size_t n = 4000, ell = 1500;
    uint8_t *s = xmalloc(n + ell - 1), *xx = xmalloc(n), *k1 = xmalloc(ell), *k2 = xmalloc(ell);
    srand(7);
    for (size_t i = 0; i < n + ell - 1; i++) s[i] = rand() & 1;
    for (size_t i = 0; i < n; i++) xx[i] = rand() & 1;
    double err = toeplitz_hash(s, xx, n, ell, k1);
    toeplitz_hash_direct(s, xx, n, ell, k2);
    CHECK(!memcmp(k1, k2, ell), "toeplitz FFT vs direct");
    free(s), free(xx), free(k1), free(k2);
    printf("OK test_toeplitz (max rounding error %.2e)\n", err);
}

static int close_rel(double a, double b) { return fabs(a - b) <= 1e-12 * fabs(b) + 1e-12; }

static void test_estimation(void) {
    const int64_t nZ[3] = {874497, 106455, 219}, nX[3] = {97039, 11965, 18}, mX[3] = {1482, 187, 3};
    const double mu[3] = {0.5, 0.1, 0.0002}, p[3] = {0.5, 0.3, 0.2};
    Bounds b;
    CHECK(decoy_bounds(nZ, nX, mX, mu, p, 1e-9, &b), "decoy_bounds accepts mu");
    CHECK(b.sZ0_L == 0.0, "sZ0_L");
    CHECK(close_rel(b.sZ1_L, 550400.4091032199), "sZ1_L = %.17g", b.sZ1_L);
    CHECK(close_rel(b.sX1_L, 47400.1470219159), "sX1_L = %.17g", b.sX1_L);
    CHECK(close_rel(b.vX1_U, 3400.9697922230894), "vX1_U = %.17g", b.vX1_U);
    CHECK(close_rel(b.phiZ_U, 0.082960053507129), "phiZ_U = %.17g", b.phiZ_U);
    CHECK(close_rel(b.tau0, 0.7746765592668379), "tau0");
    CHECK(close_rel(b.tau1, 0.1788177794700371), "tau1");
    CHECK(b.ok, "ok");
    CHECK(key_length(&b, 128765, 1e-9, 1e-15) == 194325, "ell = %lld", (long long)key_length(&b, 128765, 1e-9, 1e-15));
    int k0s[5] = {choose_k0(0.0153), choose_k0(0.0001), choose_k0(0.73 / 47.5), choose_k0(0.73 / 48.5),
                  choose_k0(0.05)};
    const int k0r[5] = {48, 730, 48, 48, 15};
    CHECK(!memcmp(k0s, k0r, sizeof k0r), "choose_k0");
    printf("OK test_estimation (sZ1_L = %.10g, ell = 194325)\n", b.sZ1_L);
}

static uint64_t lcg = 88172645463325252ull;
static double urand(void) {
    lcg ^= lcg << 13, lcg ^= lcg >> 7, lcg ^= lcg << 17;
    return (double)(lcg >> 11) / 9007199254740992.0;
}

static void test_cascade(void) {
    const double qbers[3] = {0.01, 0.03, 0.06};
    for (int t = 0; t < 3; t++) {
        size_t n = 200000;
        uint8_t *x = xmalloc(n), *y = xmalloc(n);
        int64_t nerr = 0;
        for (size_t i = 0; i < n; i++) {
            x[i] = urand() < 0.5;
            uint8_t e = urand() < qbers[t];
            y[i] = x[i] ^ e;
            nerr += e;
        }
        int k0 = choose_k0(qbers[t]);
        CascadeAlice A;
        CascadeBob B;
        ca_init(&A, x, n, 7, k0);
        cb_init(&B, y, n, 7, k0);
        uint8_t *top = xmalloc(n + 1), *ans = NULL;
        for (int p = 0; p < 4; p++) {
            ca_top_parities(&A, p, top);
            cb_start_pass(&B, p, top);
            int64_t *qp, *qs, *qm;
            size_t m;
            while ((m = cb_make_queries(&B, &qp, &qs, &qm)) > 0) {
                ans = xrealloc(ans, m);
                ca_answer(&A, qp, qs, qm, m, ans);
                cb_apply_answers(&B, ans, m);
            }
        }
        CHECK(!memcmp(x, B.y, n), "cascade leaves errors at QBER %.2f", qbers[t]);
        CHECK(A.leak == B.leak, "leak differs");
        CHECK(B.flips == nerr, "flips %lld != errors %lld", (long long)B.flips, (long long)nerr);
        printf("  Cascade QBER=%.2f: errors=%lld, leak=%lld, f=%.3f, rounds=%lld\n", qbers[t], (long long)nerr,
               (long long)A.leak, (double)A.leak / (n * h2((double)nerr / n)), (long long)B.rounds);
        ca_free(&A);
        cb_free(&B);
        free(x), free(y), free(top), free(ans);
    }
    printf("OK test_cascade\n");
}

static void test_auth(void) {
    uint8_t seed[16 + 64];
    for (int i = 0; i < 80; i++) seed[i] = (uint8_t)(i * 7 + 1);
    AuthState a;
    auth_init(&a, seed, sizeof seed);
    CHECK(auth_remaining(&a, A2B) == 32 && auth_remaining(&a, B2A) == 32, "pool sizes");
    auth_take(&a, A2B);
    CHECK(auth_remaining(&a, A2B) == 16 && a.used_total[A2B] == 16, "take");
    int64_t before[2] = {0, 0};
    uint8_t key[128], *out;
    size_t olen;
    int64_t ref[2];
    memset(key, 1, sizeof key);
    refill_auth(&a, before, key, 128, ref, &out, &olen);
    CHECK(ref[0] == 16 && ref[1] == 0 && olen == 0, "refill A2B=%lld B2A=%lld out=%zu", (long long)ref[0],
          (long long)ref[1], olen);
    free(out);
    printf("OK test_auth\n");
}

int main(void) {
    test_perm();
    test_polyhash();
    test_toeplitz();
    test_estimation();
    test_cascade();
    test_auth();
    if (fails) {
        printf("%d check(s) FAILED\n", fails);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
