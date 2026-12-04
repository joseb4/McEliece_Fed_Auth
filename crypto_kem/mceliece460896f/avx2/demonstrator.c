/* Demonstrator for password-derived noise and McEliece decoding. */
#define _POSIX_C_SOURCE 200809L

#include "api.h"
#include "decrypt.h"
#include "encrypt.h"
#include "hmac.h"
#include "params.h"
#include "password_permutation.h"
#include "randombytes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <math.h>
#include <time.h>
#include <x86intrin.h>

/*
make -C PQClean/crypto_kem/mceliece460896f/avx2 clean
make -C PQClean/crypto_kem/mceliece460896f/avx2 demonstrator
taskset -c 2 PQClean/crypto_kem/mceliece460896f/avx2/demonstrator 'test password' 1000 10000
*/

typedef struct timespec clock_time;

static clock_time clock_now(void) {
    clock_time now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now;
}

static long long clock_elapsed_ns(clock_time start, clock_time end) {
    return (end.tv_sec - start.tv_sec) * 1000000000LL +
           (end.tv_nsec - start.tv_nsec);
}

static unsigned long long tsc_now(void) {
    unsigned int aux;
    _mm_lfence();
    return __rdtscp(&aux);
}

static int compare_u64(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static int random_unit_vector(double *vector, size_t length) {
    size_t i;
    double norm_squared = 0.0;

    for (i = 0; i < length; i += 2) {
        uint64_t random_values[2];
        double u1;
        double u2;
        double radius;
        double angle;

        if (randombytes((uint8_t *)random_values, sizeof(random_values)) != 0) {
            return -1;
        }

        u1 = ((double)(random_values[0] >> 11) + 0.5) /
             9007199254740992.0;
        u2 = ((double)(random_values[1] >> 11) + 0.5) /
             9007199254740992.0;
        radius = sqrt(-2.0 * log(u1));
        angle = 6.28318530717958647692 * u2;
        vector[i] = radius * cos(angle);
        vector[i + 1] = radius * sin(angle);
        norm_squared += vector[i] * vector[i] +
                        vector[i + 1] * vector[i + 1];
    }

    if (norm_squared == 0.0) {
        return -1;
    }

    {
        double inverse_norm = 1.0 / sqrt(norm_squared);
        for (i = 0; i < length; i++) {
            vector[i] *= inverse_norm;
        }
    }

    return 0;
}

static void binarize(unsigned char *binary, const double *vector,
                     size_t length) {
    size_t i;

    memset(binary, 0, (length + 7) / 8);
    for (i = 0; i < length; i++) {
        if (vector[i] >= -0.009) {
            binary[i / 8] |= (unsigned char)(1U << (i % 8));
        }
    }
}

static void print_cycle_timing(const char *label, long long elapsed_ns,
                               unsigned long long elapsed_cycles) {
    printf("%s: %llu cycles, %lld ns (%.3f us)\n",
           label, elapsed_cycles, elapsed_ns, elapsed_ns / 1000.0);
}

static void print_hex(const char *label, const unsigned char *value,
                      size_t length) {
    size_t i;

    printf("%s (%zu bytes):\n", label, length);
    for (i = 0; i < length; i++) {
        printf("%02x", value[i]);
        if ((i + 1) % 32 == 0) {
            putchar('\n');
        }
    }
    if (length % 32 != 0) {
        putchar('\n');
    }
}

static void flip_random_bits(unsigned char *value, size_t bit_length,
                             size_t changes) {
    uint16_t selected[96];
    size_t changed = 0;

    while (changed < changes) {
        unsigned char bytes[2];
        uint16_t position;
        size_t i;

        randombytes(bytes, sizeof(bytes));
        position = (uint16_t)(((uint16_t)bytes[0] |
                               ((uint16_t)bytes[1] << 8)) % bit_length);

        for (i = 0; i < changed; i++) {
            if (selected[i] == position) {
                break;
            }
        }
        if (i != changed) {
            continue;
        }

        selected[changed++] = position;
    }

    for (size_t i = 0; i < changed; i++) {
        value[selected[i] / 8] ^= 1 << (selected[i] % 8);
    }
}

int main(int argc, char **argv) {
    const char *password = argc > 1 ? argv[1] : "demo-password";
    unsigned long warmup = argc > 2 ? strtoul(argv[2], NULL, 10) : 100;
    unsigned long iterations = argc > 3 ? strtoul(argv[3], NULL, 10) : 1000;
    unsigned long benchmark_i;
    uint64_t *helperdata_samples = NULL;
    long long *helperdata_ns_samples = NULL;
    uint64_t helperdata_sum = 0;
    uint64_t helperdata_median = 0;
    uint64_t helperdata_q1 = 0;
    uint64_t helperdata_q3 = 0;
    unsigned long long helperdata_ns_sum = 0;
    unsigned long long helperdata_ns_median = 0;
    unsigned long long helperdata_ns_q1 = 0;
    unsigned long long helperdata_ns_q3 = 0;
    unsigned char *pk = NULL;
    unsigned char *sk = NULL;
    unsigned char *secret = NULL;
    unsigned char w_bio[512 / 8];
    unsigned char w_bio_noisy[512 / 8];
    double random_embedding[512];
    unsigned char base[SYS_N / 8];
    unsigned char base_noisy[SYS_N / 8];
    unsigned char h[SYS_N / 8];
    unsigned char w[SYS_N / 8];
    unsigned char w_noisy[SYS_N / 8];
    unsigned char encoded_codeword[SYS_N / 8];
    unsigned char ciphertext[SYS_N / 8];
    unsigned char candidate[SYS_N / 8];
    unsigned char recovered_codeword[SYS_N / 8];
    unsigned char recovered_error[SYS_N / 8];
    unsigned char candidate_syndrome[SYND_BYTES];
    unsigned char codeword_syndrome[SYND_BYTES];
    unsigned char extracted_secret[PK_NCOLS / 8];
    uint32_t permutation[SYS_N];
    int result;
    int i;
    clock_time timing_start;
    clock_time timing_end;
	long long step1_ns = 0;
    long long step2_ns = 0;
    long long step3_ns = 0;
    long long step4_ns = 0;
    long long steps6_to9_ns = 0;
    long long candidate_syndrome_ns = 0;
    long long helperdata_ns = 0;
    long long validation_ns = 0;
    unsigned long long step1_cycles = 0;
	unsigned long long step2_cycles = 0;
    unsigned long long step3_cycles = 0;
    unsigned long long step4_cycles = 0;
    unsigned long long steps6_to9_cycles = 0;
    unsigned long long candidate_syndrome_cycles = 0;
    unsigned long long helperdata_cycles = 0;
    unsigned long long validation_cycles = 0;
    unsigned long long timing_cycles_start;
    unsigned long long timing_cycles_end;

    pk = malloc(PQCLEAN_MCELIECE460896F_AVX2_CRYPTO_PUBLICKEYBYTES);
    sk = malloc(PQCLEAN_MCELIECE460896F_AVX2_CRYPTO_SECRETKEYBYTES);
    secret = malloc(PK_NCOLS / 8);
    if (pk == NULL || sk == NULL || secret == NULL) {
        fprintf(stderr, "memory allocation failed\n");
        free(pk);
        free(sk);
        free(secret);
        return 1;
    }

    /* 1. Generate the McEliece public/private key pair. */
    fprintf(stderr, "generating key pair...\n");
    fflush(stderr);

	timing_start = clock_now();
    timing_cycles_start = tsc_now();
    result = PQCLEAN_MCELIECE460896F_AVX2_crypto_kem_keypair(pk, sk);
	timing_cycles_end = tsc_now();
    timing_end = clock_now();
    step1_ns = clock_elapsed_ns(timing_start, timing_end);
    step1_cycles = timing_cycles_end - timing_cycles_start;
    if (result != 0) {
        fprintf(stderr, "key generation failed\n");
        goto cleanup;
    }

    /* 2. Generate a random 3360-bit secret z and h = HMAC(z). */
    timing_start = clock_now();
    timing_cycles_start = tsc_now();
    randombytes(secret, PK_NCOLS / 8);
    codeword(encoded_codeword, pk, secret);
    hmac_sha256_expand(h, sizeof(h),
                       (const unsigned char *)password, strlen(password),
                       secret, PK_NCOLS / 8);
    timing_cycles_end = tsc_now();
    timing_end = clock_now();
    step2_ns = clock_elapsed_ns(timing_start, timing_end);
    step2_cycles = timing_cycles_end - timing_cycles_start;

    /* Generate the password-dependent permutation. */
    result = password_permutation(permutation, SYS_N,
                                  (const unsigned char *)password,
                                  strlen(password));
    if (result != 0) {
        fprintf(stderr, "permutation generation failed\n");
        goto cleanup;
    }

    /* 3. Generate w_bio and enrollment noise w. */
    if (random_unit_vector(random_embedding, 512) != 0) {
        fprintf(stderr, "random embedding generation failed\n");
        goto cleanup;
    }
	binarize(w_bio, random_embedding, 512);
	memset(base, 0, sizeof(base));
	memcpy(base, w_bio, sizeof(w_bio));
	for (i = 0; i < SYS_N / 8; i++) {
		base[i] ^= h[i];
	}
	apply_password_permutation(permutation, SYS_N, base, w);

	helperdata_samples = malloc(iterations * sizeof(*helperdata_samples));
    helperdata_ns_samples = malloc(iterations * sizeof(*helperdata_ns_samples));
    if (helperdata_samples == NULL || helperdata_ns_samples == NULL) {
        fprintf(stderr, "benchmark allocation failed\n");
        goto cleanup;
    }
    for (benchmark_i = 0; benchmark_i < warmup; benchmark_i++) {
		codeword(encoded_codeword, pk, secret);
		for (i = 0; i < SYS_N / 8; i++) {
        	ciphertext[i] = encoded_codeword[i] ^ w[i];
    	}

        if (result != 0) {
            fprintf(stderr, "decoding failed during warm-up\n");
            goto cleanup;
        }
    }
    for (benchmark_i = 0; benchmark_i < iterations; benchmark_i++) {
        clock_time helperdata_ns_start = clock_now();
        unsigned long long phase_cycles_start = tsc_now();

		codeword(encoded_codeword, pk, secret);
		for (i = 0; i < SYS_N / 8; i++) {
        	ciphertext[i] = encoded_codeword[i] ^ w[i];
    	}

		helperdata_samples[benchmark_i] = tsc_now() - phase_cycles_start;
        helperdata_ns_samples[benchmark_i] =
		clock_elapsed_ns(helperdata_ns_start, clock_now());
        helperdata_ns_sum += (unsigned long long)helperdata_ns_samples[benchmark_i];
        helperdata_sum += helperdata_samples[benchmark_i];
        if (result != 0) {
            fprintf(stderr, "decoding failed during benchmark\n");
            goto cleanup;
        }
    }
    qsort(helperdata_samples, iterations, sizeof(*helperdata_samples),
          compare_u64);
    helperdata_median = iterations % 2
        ? helperdata_samples[iterations / 2]
        : (helperdata_samples[iterations / 2 - 1] +
           helperdata_samples[iterations / 2]) / 2;
    helperdata_q1 = helperdata_samples[iterations / 4];
    helperdata_q3 = helperdata_samples[(3 * iterations) / 4];
    qsort(helperdata_ns_samples, iterations,
          sizeof(*helperdata_ns_samples), compare_u64);
    helperdata_ns_median = iterations % 2
        ? (unsigned long long)helperdata_ns_samples[iterations / 2]
        : ((unsigned long long)helperdata_ns_samples[iterations / 2 - 1] +
           (unsigned long long)helperdata_ns_samples[iterations / 2]) / 2;
    helperdata_ns_q1 = (unsigned long long)helperdata_ns_samples[iterations / 4];
    helperdata_ns_q3 =
        (unsigned long long)helperdata_ns_samples[(3 * iterations) / 4];
    helperdata_cycles = helperdata_median;
    helperdata_ns = (long long)helperdata_ns_median;
    if (result != 0) {
        fprintf(stderr, "decoding failed\n");
        goto cleanup;
    }
	
    step3_ns = clock_elapsed_ns(timing_start, timing_end);
    step3_cycles = timing_cycles_end - timing_cycles_start;

    /* 4. Ciphertext v = zG XOR w. */
    timing_start = clock_now();
    timing_cycles_start = tsc_now();
    for (i = 0; i < SYS_N / 8; i++) {
        ciphertext[i] = encoded_codeword[i] ^ w[i];
    }
    timing_cycles_end = tsc_now();
    timing_end = clock_now();
    step4_ns = clock_elapsed_ns(timing_start, timing_end);
    step4_cycles = timing_cycles_end - timing_cycles_start;

    syndrome(codeword_syndrome, pk, encoded_codeword);
    for (i = 0; i < SYND_BYTES; i++) {
        if (codeword_syndrome[i] != 0) {
            fprintf(stderr, "generated codeword has a nonzero syndrome\n");
            goto cleanup;
        }
    }

    /* 5. Generate w'_bio with 32 of the 512 bits changed. */
    memcpy(w_bio_noisy, w_bio, sizeof(w_bio));
    flip_random_bits(w_bio_noisy, 512, 96);
    memset(base_noisy, 0, sizeof(base_noisy));
    memcpy(base_noisy, w_bio_noisy, sizeof(w_bio_noisy));
    for (i = 0; i < SYS_N / 8; i++) {
        base_noisy[i] ^= h[i];
    }
    apply_password_permutation(permutation, SYS_N, base_noisy, w_noisy);

    /* 6. Candidate r = v XOR w'. */
    timing_start = clock_now();
    timing_cycles_start = tsc_now();
    for (i = 0; i < SYS_N / 8; i++) {
        candidate[i] = ciphertext[i] ^ w_noisy[i];
    }

    /* 7. Decode r as a received codeword containing at most 32 errors. */
    {
        clock_time phase_start = clock_now();
        unsigned long long phase_cycles_start = tsc_now();

        syndrome(candidate_syndrome, pk, candidate);

        candidate_syndrome_ns =
            clock_elapsed_ns(phase_start, clock_now());
        candidate_syndrome_cycles = tsc_now() - phase_cycles_start;
    }

    fprintf(stderr, "decrypting syndrome...\n");
    fflush(stderr);
/////////////////////////////////////
        result = decrypt(recovered_error, sk + 40, candidate_syndrome);
		    for (i = 0; i < SYS_N / 8; i++) {
        recovered_codeword[i] = candidate[i] ^ recovered_error[i];
    }
    syndrome(codeword_syndrome, pk, recovered_codeword);
    for (i = 0; i < SYND_BYTES; i++) {
        if (codeword_syndrome[i] != 0) {
            fprintf(stderr, "recovered word is not a codeword\n");
            goto cleanup;
        }
    }
        
    /* 8. zG = r XOR e, and verify the resulting zero syndrome. */
    {
        clock_time phase_start = clock_now();
        unsigned long long phase_cycles_start = tsc_now();

    for (i = 0; i < SYS_N / 8; i++) {
        recovered_codeword[i] = candidate[i] ^ recovered_error[i];
    }
    syndrome(codeword_syndrome, pk, recovered_codeword);
    for (i = 0; i < SYND_BYTES; i++) {
        if (codeword_syndrome[i] != 0) {
            fprintf(stderr, "recovered word is not a codeword\n");
            goto cleanup;
        }
    }

    /* 9. Extract z from the last PK_NCOLS bits of the systematic codeword. */
    memcpy(extracted_secret,
           recovered_codeword + PK_NROWS / 8,
           PK_NCOLS / 8);
        validation_ns = clock_elapsed_ns(phase_start, clock_now());
        validation_cycles = tsc_now() - phase_cycles_start;
    }

    timing_end = clock_now();
    timing_cycles_end = tsc_now();
    steps6_to9_ns = clock_elapsed_ns(timing_start, timing_end);
    steps6_to9_cycles = timing_cycles_end - timing_cycles_start;

    if (memcmp(extracted_secret, secret, PK_NCOLS / 8) != 0) {
        fprintf(stderr, "extracted secret does not match z\n");
        goto cleanup;
    }

    printf("warm-up runs: %lu\n", warmup);
    printf("measured runs: %lu\n", iterations);
    printf("average helperdata() clock cycles: %.2f\n",
           (double)helperdata_sum / (double)iterations);
    printf("median helperdata() clock cycles: %llu\n",
           (unsigned long long)helperdata_median);
    printf("Q1 helperdata() clock cycles: %llu\n",
           (unsigned long long)helperdata_q1);
    printf("Q3 helperdata() clock cycles: %llu\n",
           (unsigned long long)helperdata_q3);
    printf("average helperdata() time: %.3f us\n",
           (double)helperdata_ns_sum / (double)iterations / 1000.0);
    printf("median helperdata() time: %.3f us\n",
           helperdata_ns_median / 1000.0);
    printf("Q1 helperdata() time: %.3f us\n",
           helperdata_ns_q1 / 1000.0);
    printf("Q3 helperdata() time: %.3f us\n",
           helperdata_ns_q3 / 1000.0);



    printf("password: %s\n", password);
    printf("biometric changes: %d\n", SYS_T);
    print_hex("secret z", secret, sizeof(extracted_secret));
    print_hex("w_bio", w_bio, sizeof(w_bio));
    print_hex("w'_bio", w_bio_noisy, sizeof(w_bio_noisy));
    print_hex("expanded HMAC h", h, sizeof(h));
    print_hex("noise w", w, sizeof(w));
    print_hex("noise w'", w_noisy, sizeof(w_noisy));
    print_hex("ciphertext v", ciphertext, sizeof(ciphertext));
    print_hex("candidate v XOR w'", candidate, sizeof(candidate));
    print_hex("decoded error e", recovered_error, sizeof(recovered_error));
    print_hex("recovered codeword zG", recovered_codeword,
              sizeof(recovered_codeword));
    print_hex("extracted secret z", extracted_secret,
              sizeof(extracted_secret));
    printf("round trip: success\n");

	print_cycle_timing("Feature Extractor (lines 123-128)",
                       step3_ns, step3_cycles);
	print_cycle_timing("Goppa code generation time, cycles",
                       step1_ns ,
                       step1_cycles);
    print_cycle_timing("Helper data generation (step 3 excluded)",
                       step2_ns + step4_ns,
                       step2_cycles + step4_cycles);
    print_cycle_timing("Secret recovery (steps 6-9)",
                       steps6_to9_ns, steps6_to9_cycles);
	print_cycle_timing("candidate syndrome",
                       candidate_syndrome_ns, candidate_syndrome_cycles);
    print_cycle_timing("decrypt() only", helperdata_ns, helperdata_cycles);
    print_cycle_timing("post-decode validation",
                       validation_ns, validation_cycles);
    print_cycle_timing("steps 6-9 total",
                       steps6_to9_ns, steps6_to9_cycles);


    result = 0;

cleanup:
    free(helperdata_ns_samples);
    free(helperdata_samples);
    free(pk);
    free(sk);
    free(secret);
    return result;
}
