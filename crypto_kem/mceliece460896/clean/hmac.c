#include "hmac.h"

#include "../../../common/sha2.h"

#include <string.h>

#define SHA256_BLOCK_BYTES 64

void hmac_sha256(uint8_t out[HMAC_SHA256_BYTES],
                 const uint8_t *password, size_t password_len,
                 const uint8_t *message, size_t message_len) {
    uint8_t key[SHA256_BLOCK_BYTES] = {0};
    uint8_t ipad[SHA256_BLOCK_BYTES];
    uint8_t opad[SHA256_BLOCK_BYTES];
    uint8_t inner_digest[HMAC_SHA256_BYTES];
    sha256ctx ctx;
    size_t i;

    if (password_len > SHA256_BLOCK_BYTES) {
        sha256(key, password, password_len);
    } else {
        memcpy(key, password, password_len);
    }

    for (i = 0; i < SHA256_BLOCK_BYTES; i++) {
        ipad[i] = key[i] ^ 0x36;
        opad[i] = key[i] ^ 0x5c;
    }

    sha256_inc_init(&ctx);
    sha256_inc_blocks(&ctx, ipad, 1);
    sha256_inc_finalize(inner_digest, &ctx, message, message_len);

    sha256_inc_init(&ctx);
    sha256_inc_blocks(&ctx, opad, 1);
    sha256_inc_finalize(out, &ctx, inner_digest, HMAC_SHA256_BYTES);

    memset(key, 0, sizeof(key));
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
    memset(inner_digest, 0, sizeof(inner_digest));
}

void hmac_sha256_expand(uint8_t *out, size_t out_len,
                        const uint8_t *password, size_t password_len,
                        const uint8_t *message, size_t message_len) {
    uint32_t counter;
    size_t offset = 0;
    uint8_t block_message[1024];
    uint8_t digest[HMAC_SHA256_BYTES];

    if (message_len > sizeof(block_message) - 4) {
        return;
    }

    memcpy(block_message, message, message_len);

    for (counter = 1; offset < out_len; counter++) {
        size_t copy_len =
            out_len - offset < HMAC_SHA256_BYTES
                ? out_len - offset
                : HMAC_SHA256_BYTES;

        block_message[message_len] = (uint8_t)counter;
        block_message[message_len + 1] = (uint8_t)(counter >> 8);
        block_message[message_len + 2] = (uint8_t)(counter >> 16);
        block_message[message_len + 3] = (uint8_t)(counter >> 24);

        hmac_sha256(digest, password, password_len,
                    block_message, message_len + 4);
        memcpy(out + offset, digest, copy_len);
        offset += copy_len;
    }

    memset(block_message, 0, sizeof(block_message));
    memset(digest, 0, sizeof(digest));
}
