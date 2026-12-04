#ifndef HMAC_H
#define HMAC_H

#include <stddef.h>
#include <stdint.h>

#define HMAC_SHA256_BYTES 32

void hmac_sha256(uint8_t out[HMAC_SHA256_BYTES],
                 const uint8_t *password, size_t password_len,
                 const uint8_t *message, size_t message_len);
void hmac_sha256_expand(uint8_t *out, size_t out_len,
                        const uint8_t *password, size_t password_len,
                        const uint8_t *message, size_t message_len);

#endif
