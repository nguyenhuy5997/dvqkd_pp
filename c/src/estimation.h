/* Finite-key decoy estimation and key length (port of qkdpp/estimation.py; Lim et al., PRA 89, 022307, 2014).
 * Naming follows the course convention: key from Z, test with X (swapped w.r.t. the paper).
 * Floating-point operation order mirrors the Python code so both sides compute the same ell.
 */
#ifndef QKD_ESTIMATION_H
#define QKD_ESTIMATION_H

#include <stdint.h>

typedef struct {
    double sZ0_L, sZ1_L, sX1_L, vX1_U, phiZ_U, tau0, tau1;
    int ok;
} Bounds;

double h2(double x);
int decoy_bounds(const int64_t nZ[3], const int64_t nX[3], const int64_t mX[3], const double mu[3],
                 const double p_mu[3], double eps_sec, Bounds *out);   /* returns 0 if mu is invalid */
int64_t key_length(const Bounds *b, int64_t leak_bits, double eps_sec, double eps_cor);

#endif
