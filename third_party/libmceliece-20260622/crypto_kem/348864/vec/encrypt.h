/*
  This file is for Niederreiter encryption
*/
// 20230102 djb: rename encrypt() as pke_encrypt()

#ifndef ENCRYPT_H
#define ENCRYPT_H
#define pke_encrypt CRYPTO_NAMESPACE(pke_encrypt)

#include "mceliece_random.h"

int pke_encrypt(unsigned char *, const unsigned char *, unsigned char *,
                savedata_mceliece_random_fn, void *);

#endif
