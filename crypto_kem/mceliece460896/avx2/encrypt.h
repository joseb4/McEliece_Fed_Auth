#ifndef ENCRYPT_H
#define ENCRYPT_H
/*
  This file is for Niederreiter encryption
*/

#include "namespace.h"

#define encrypt CRYPTO_NAMESPACE(encrypt)
#define codeword CRYPTO_NAMESPACE(codeword)
#define syndrome CRYPTO_NAMESPACE(syndrome)

void encrypt(unsigned char *s, const unsigned char *pk, unsigned char *e);
void codeword(unsigned char *c, const unsigned char *pk,
              const unsigned char *z);
void syndrome(unsigned char *s, const unsigned char *pk,
              const unsigned char *e);

#endif
