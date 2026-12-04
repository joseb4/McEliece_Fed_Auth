#ifndef ENCRYPT_H
#define ENCRYPT_H
/*
  This file is for Niederreiter encryption
*/

#include <stdint.h>
#include "namespace.h"

#define encrypt CRYPTO_NAMESPACE(encrypt)
#define gen_e CRYPTO_NAMESPACE(gen_e)
#define codeword CRYPTO_NAMESPACE(codeword)
#define syndrome CRYPTO_NAMESPACE(syndrome)

void encrypt(unsigned char *s, const unsigned char *pk, unsigned char *e);
void gen_e(unsigned char *e, uint16_t weight);
void codeword(unsigned char *c, const unsigned char *pk, const unsigned char *z);
void syndrome(unsigned char *s, const unsigned char *pk,
              const unsigned char *e);

#endif
