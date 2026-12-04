#ifndef OPERATIONS_H
#define OPERATIONS_H

#include "mceliece_random.h"

#define operation_keypair CRYPTO_NAMESPACE(operation_keypair)
#define operation_enc CRYPTO_NAMESPACE(operation_enc)
#define operation_dec CRYPTO_NAMESPACE(operation_dec)

int operation_enc(
       unsigned char *c,
       unsigned char *key,
       const unsigned char *pk,
       savedata_mceliece_random_fn random, void *context
);

int operation_dec(
       unsigned char *key,
       const unsigned char *c,
       const unsigned char *sk
);

int operation_keypair
(
       unsigned char *pk,
       unsigned char *sk,
       savedata_mceliece_random_fn random, void *context
);

#endif
