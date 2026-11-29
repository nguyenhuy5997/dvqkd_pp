/* Bit-exact port of numpy: np.random.default_rng([seed, p]).permutation(n)
 * (SeedSequence -> PCG64 -> Generator.shuffle with masked rejection sampling).
 * Verified against numpy 2.4.4; this is what makes C <-> Python Cascade interoperable.
 */
#ifndef QKD_PERM_H
#define QKD_PERM_H

#include <stddef.h>
#include <stdint.h>

void make_perm(uint64_t seed, uint64_t p, int64_t *out, size_t n);

#endif
