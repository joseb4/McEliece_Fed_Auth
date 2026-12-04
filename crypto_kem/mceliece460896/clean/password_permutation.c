#include "password_permutation.h"

#include "hmac.h"

#include <limits.h>
#include <string.h>

#define PERMUTATION_DOMAIN 0x5045524Du

static void store32_le(uint8_t out[4], uint32_t value) {
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
    out[2] = (uint8_t)(value >> 16);
    out[3] = (uint8_t)(value >> 24);
}

static uint32_t load32_le(const uint8_t in[4]) {
    return (uint32_t)in[0] |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

static int next_random32(uint32_t *value, const uint8_t *password,
                         size_t password_len, uint32_t length,
                         uint32_t *counter) {
    uint8_t input[12];
    uint8_t digest[HMAC_SHA256_BYTES];

    store32_le(input, PERMUTATION_DOMAIN);
    store32_le(input + 4, length);

    for (;;) {
        if (*counter == UINT32_MAX) {
            return -1;
        }

        store32_le(input + 8, *counter);
        (*counter)++;
        hmac_sha256(digest, password, password_len, input, sizeof(input));

        *value = load32_le(digest);
        return 0;
    }
}

int password_permutation(uint32_t *permutation, size_t length,
                         const uint8_t *password, size_t password_len) {
    size_t i;
    uint32_t counter = 0;

    if (permutation == NULL || password == NULL || length > UINT32_MAX) {
        return -1;
    }

    for (i = 0; i < length; i++) {
        permutation[i] = (uint32_t)i;
    }

    for (i = length; i > 1; i--) {
        uint32_t range = (uint32_t)i;
        uint32_t threshold = (uint32_t)(-range) % range;
        uint32_t random_value;
        uint32_t selected;

        do {
            if (next_random32(&random_value, password, password_len,
                              (uint32_t)length, &counter) != 0) {
                return -1;
            }
        } while (random_value < threshold);

        selected = random_value % range;

        {
            uint32_t temporary = permutation[i - 1];
            permutation[i - 1] = permutation[selected];
            permutation[selected] = temporary;
        }
    }

    return 0;
}

void apply_password_permutation(const uint32_t *permutation, size_t length,
                                const uint8_t *input, uint8_t *output) {
    size_t i;
    uint8_t bit;

    memset(output, 0, (length + 7) / 8);

    for (i = 0; i < length; i++) {
        bit = (input[i / 8] >> (i % 8)) & 1;
        output[permutation[i] / 8] |= bit << (permutation[i] % 8);
    }
}
