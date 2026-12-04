#define _POSIX_C_SOURCE 200809L

#include "api.h"

#include <x86intrin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/*
make -C PQClean/crypto_kem/mceliece6688128/avx2 clean >/dev/null &&
make -C PQClean/crypto_kem/mceliece6688128/avx2 demonstrator >/dev/null &&
PQClean/crypto_kem/mceliece6688128/avx2/demonstrator [warmup] [iterations]
*/

static unsigned long long tsc_now(void) {
    unsigned int auxiliary = 0;
    return __rdtscp(&auxiliary);
}

static int compare_u64(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

int main(int argc, char **argv) {
    uint8_t *pk = malloc(PQCLEAN_MCELIECE6688128_AVX2_CRYPTO_PUBLICKEYBYTES);
    uint8_t *sk = malloc(PQCLEAN_MCELIECE6688128_AVX2_CRYPTO_SECRETKEYBYTES);
    uint8_t ciphertext[PQCLEAN_MCELIECE6688128_AVX2_CRYPTO_CIPHERTEXTBYTES];
    uint8_t encrypted_key[PQCLEAN_MCELIECE6688128_AVX2_CRYPTO_BYTES];
    uint8_t decrypted_key[PQCLEAN_MCELIECE6688128_AVX2_CRYPTO_BYTES];
    unsigned long long start;
    unsigned long long end;
    unsigned long warmup = 100;
    unsigned long iterations = 1000;
    unsigned long i;
    char *endptr;
    uint64_t *measurements;
    uint64_t sum = 0;
    uint64_t median;
    int result;

    if (argc > 1) {
        errno = 0;
        warmup = strtoul(argv[1], &endptr, 10);
        if (errno != 0 || endptr == argv[1] || *endptr != '\0') {
            fprintf(stderr, "invalid warmup count\n");
            return 1;
        }
    }
    if (argc > 2) {
        errno = 0;
        iterations = strtoul(argv[2], &endptr, 10);
        if (errno != 0 || endptr == argv[2] || *endptr != '\0' ||
            iterations == 0) {
            fprintf(stderr, "invalid iteration count\n");
            return 1;
        }
    }

    measurements = malloc(iterations * sizeof(*measurements));
    if (measurements == NULL) {
        fprintf(stderr, "measurement allocation failed\n");
        return 1;
    }

    if (pk == NULL || sk == NULL) {
        fprintf(stderr, "memory allocation failed\n");
        free(pk);
        free(sk);
        return 1;
    }

    result = PQCLEAN_MCELIECE6688128_AVX2_crypto_kem_keypair(pk, sk);
    if (result != 0) {
        fprintf(stderr, "keypair generation failed\n");
        free(pk);
        free(sk);
        return 1;
    }

    /* Encapsulation: generate a ciphertext and shared secret. */
    result = PQCLEAN_MCELIECE6688128_AVX2_crypto_kem_enc(
        ciphertext, encrypted_key, pk);
    if (result != 0) {
        fprintf(stderr, "encapsulation failed\n");
        free(pk);
        free(sk);
        return 1;
    }

    /* Warm the instruction/data caches and CPU path before measuring. */
    for (i = 0; i < warmup; i++) {
        result = PQCLEAN_MCELIECE6688128_AVX2_crypto_kem_dec(
            decrypted_key, ciphertext, sk);
        if (result != 0) {
            fprintf(stderr, "decapsulation failed during warm-up\n");
            free(measurements);
            free(pk);
            free(sk);
            return 1;
        }
    }

    for (i = 0; i < iterations; i++) {
        start = tsc_now();
        result = PQCLEAN_MCELIECE6688128_AVX2_crypto_kem_dec(
            decrypted_key, ciphertext, sk);
        end = tsc_now();
        measurements[i] = end - start;
        sum += measurements[i];

        if (result != 0) {
            fprintf(stderr, "decapsulation failed\n");
            free(measurements);
            free(pk);
            free(sk);
            return 1;
        }
    }

    if (memcmp(encrypted_key, decrypted_key,
               PQCLEAN_MCELIECE6688128_AVX2_CRYPTO_BYTES) != 0) {
        fprintf(stderr, "decrypted key does not match encrypted key\n");
        free(measurements);
        free(pk);
        free(sk);
        return 1;
    }

    qsort(measurements, iterations, sizeof(*measurements), compare_u64);
    median = iterations % 2
        ? measurements[iterations / 2]
        : (measurements[iterations / 2 - 1] +
           measurements[iterations / 2]) / 2;

    printf("mceliece6688128/avx2\n");
    printf("warm-up runs: %lu\n", warmup);
    printf("measured runs: %lu\n", iterations);
    printf("average clock cycles decapsulating: %.2f\n",
           (double)sum / (double)iterations);
    printf("median clock cycles decapsulating: %llu\n",
           (unsigned long long)median);
    printf("round trip: success\n");

    free(measurements);
    free(pk);
    free(sk);
    return 0;
}
