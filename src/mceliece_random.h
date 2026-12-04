#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*savedata_mceliece_random_fn)(void* context, unsigned char* output, size_t size);

int savedata_mceliece_operation_keypair(unsigned char* public_key, unsigned char* secret_key,
                                        savedata_mceliece_random_fn random, void* context);
int savedata_mceliece_operation_enc(unsigned char* ciphertext, unsigned char* shared_secret,
                                    const unsigned char* public_key,
                                    savedata_mceliece_random_fn random, void* context);
int savedata_mceliece_operation_dec(unsigned char* shared_secret, const unsigned char* ciphertext,
                                    const unsigned char* secret_key);

#ifdef __cplusplus
}
#endif
