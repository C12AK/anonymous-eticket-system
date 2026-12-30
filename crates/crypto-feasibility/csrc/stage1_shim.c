/*
 * Thin references into blst's public C API. Keeping these calls in a C object
 * makes the static-linker dependencies visible when blst is built for WASM.
 */
#include "blst.h"
#include <stddef.h>

int stage1_scalar_from_be_bytes(blst_scalar *out, const unsigned char *input,
                                size_t length)
{   return blst_scalar_from_be_bytes(out, input, length);
}

void stage1_fr_from_scalar(blst_fr *out, const blst_scalar *scalar)
{   blst_fr_from_scalar(out, scalar);
}

void stage1_scalar_from_fr(blst_scalar *out, const blst_fr *scalar)
{   blst_scalar_from_fr(out, scalar);
}

void stage1_bendian_from_scalar(unsigned char out[32],
                                const blst_scalar *scalar)
{   blst_bendian_from_scalar(out, scalar);
}

void stage1_fr_mul(blst_fr *out, const blst_fr *a, const blst_fr *b)
{   blst_fr_mul(out, a, b);
}

void stage1_fr_inverse(blst_fr *out, const blst_fr *input)
{   blst_fr_inverse(out, input);
}

void stage1_keygen(blst_scalar *out, const unsigned char *ikm, size_t ikm_len,
                   const unsigned char *info, size_t info_len)
{   blst_keygen(out, ikm, ikm_len, info, info_len);
}

const blst_p1 *stage1_p1_generator(void)
{   return blst_p1_generator();
}

void stage1_p1_mult(blst_p1 *out, const blst_p1 *point,
                    const unsigned char *scalar, size_t bits)
{   blst_p1_mult(out, point, scalar, bits);
}

void stage1_p1_compress(unsigned char out[48], const blst_p1 *point)
{   blst_p1_compress(out, point);
}

int stage1_p1_uncompress(blst_p1_affine *out, const unsigned char input[48])
{   return (int)blst_p1_uncompress(out, input);
}

void stage1_p1_from_affine(blst_p1 *out, const blst_p1_affine *input)
{   blst_p1_from_affine(out, input);
}

int stage1_p1_in_g1(const blst_p1 *point)
{   return blst_p1_in_g1(point);
}

int stage1_p1_is_inf(const blst_p1 *point)
{   return blst_p1_is_inf(point);
}

void stage1_hash_to_g1(blst_p1 *out, const unsigned char *message,
                       size_t message_len, const unsigned char *dst,
                       size_t dst_len)
{   blst_hash_to_g1(out, message, message_len, dst, dst_len, NULL, 0);
}

const blst_p2 *stage1_p2_generator(void)
{   return blst_p2_generator();
}

void stage1_p2_mult(blst_p2 *out, const blst_p2 *point,
                    const unsigned char *scalar, size_t bits)
{   blst_p2_mult(out, point, scalar, bits);
}

void stage1_p2_compress(unsigned char out[96], const blst_p2 *point)
{   blst_p2_compress(out, point);
}
