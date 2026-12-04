#ifndef PASSWORD_PERMUTATION_H
#define PASSWORD_PERMUTATION_H

#include <stddef.h>
#include <stdint.h>

/*
 * Generate a deterministic permutation of the bit positions [0, length).
 * The password is used as the key for the HMAC-SHA-256 pseudorandom stream.
 */
int password_permutation(uint32_t *permutation, size_t length,
                         const uint8_t *password, size_t password_len);
void apply_password_permutation(const uint32_t *permutation, size_t length,
                                const uint8_t *input, uint8_t *output);

#endif
