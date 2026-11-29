#include "estimation.h"

#include <math.h>

double h2(double x) {
    if (x <= 0 || x >= 1) return 0.0;
    return -x * log2(x) - (1 - x) * log2(1 - x);
}

static double gamma_fn(double a, double b, double c, double d) {
    if (!(0 < b && b < 1) || c <= 0 || d <= 0) return INFINITY;
    double inner = (c + d) / (c * d * (1 - b) * b) * 441.0 / pow(a, 2.0);
    return sqrt((c + d) * (1 - b) * b / (c * d * log(2.0)) * log2(inner));
}

typedef struct {
    const double *mu, *p_mu;
    double log_term;
} Ctx;

static void pm(const Ctx *x, const int64_t c[3], double lo[3], double hi[3]) {
    int64_t tot = c[0] + c[1] + c[2];
    double d = sqrt((double)tot / 2 * x->log_term);
    for (int k = 0; k < 3; k++) {
        lo[k] = exp(x->mu[k]) / x->p_mu[k] * ((double)c[k] - d);
        hi[k] = exp(x->mu[k]) / x->p_mu[k] * ((double)c[k] + d);
    }
}

static void s0_s1(const Ctx *x, const int64_t c[3], double tau0, double tau1, double *s0, double *s1) {
    double mu1 = x->mu[0], mu2 = x->mu[1], mu3 = x->mu[2], lo[3], hi[3];
    pm(x, c, lo, hi);
    double v = tau0 * (mu2 * lo[2] - mu3 * hi[1]) / (mu2 - mu3);
    *s0 = v > 0.0 ? v : 0.0;
    *s1 = tau1 * mu1 * (lo[1] - hi[2] - (pow(mu2, 2.0) - pow(mu3, 2.0)) / pow(mu1, 2.0) * (hi[0] - *s0 / tau0)) /
          (mu1 * (mu2 - mu3) - pow(mu2, 2.0) + pow(mu3, 2.0));
}

int decoy_bounds(const int64_t nZ[3], const int64_t nX[3], const int64_t mX[3], const double mu[3],
                 const double p_mu[3], double eps_sec, Bounds *o) {
    double mu1 = mu[0], mu2 = mu[1], mu3 = mu[2];
    if (!(mu1 > mu2 + mu3 && mu2 > mu3 && mu3 >= 0)) return 0;
    Ctx x = {mu, p_mu, log(21 / eps_sec)};
    double tau0 = 0, tau1 = 0;
    for (int k = 0; k < 3; k++) tau0 = tau0 + p_mu[k] * exp(-mu[k]);
    for (int k = 0; k < 3; k++) tau1 = tau1 + p_mu[k] * exp(-mu[k]) * mu[k];
    double sZ0, sZ1, sX0, sX1, mlo[3], mhi[3];
    s0_s1(&x, nZ, tau0, tau1, &sZ0, &sZ1);
    s0_s1(&x, nX, tau0, tau1, &sX0, &sX1);
    pm(&x, mX, mlo, mhi);
    double vX1 = tau1 * (mhi[1] - mlo[2]) / (mu2 - mu3);
    int ok = sZ1 > 0 && sX1 > 0 && vX1 >= 0;
    double phi = NAN;
    if (ok) {
        double b = vX1 / sX1, v = b + gamma_fn(eps_sec, b, sX1, sZ1);
        phi = v < 0.5 ? v : 0.5;
        ok = phi < 0.5;
    }
    *o = (Bounds){sZ0, sZ1, sX1, vX1, phi, tau0, tau1, ok};
    return 1;
}

int64_t key_length(const Bounds *b, int64_t leak_bits, double eps_sec, double eps_cor) {
    if (!b->ok) return 0;
    double val = b->sZ0_L + b->sZ1_L * (1 - h2(b->phiZ_U)) - (double)leak_bits - 6 * log2(21 / eps_sec) -
                 log2(2 / eps_cor);
    double f = floor(val);
    return f > 0 ? (int64_t)f : 0;
}
