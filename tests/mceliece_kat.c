/*
 * Known-answer checksum for 348864 from libmceliece 20260622's
 * command/mceliece-test.c and api. The Salsa20 checksum and mutation stream
 * below are from that public-domain test. Monocypher supplies the same
 * original ChaCha20 block stream used by the upstream test RNG.
 * The deterministic RNG and checksum are for this test executable only.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mceliece_random.h"
#include "mceliece_sizes.h"
#include "monocypher.h"

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

#define FOR(i, n) for (i = 0; i < n; ++i)

static u32 L32(u32 x, int c) { return (x << c) | ((x & 0xffffffff) >> (32 - c)); }

static u32 ld32(const u8* x) {
    u32 u = x[3];
    u = (u << 8) | x[2];
    u = (u << 8) | x[1];
    return (u << 8) | x[0];
}

static void st32(u8* x, u32 u) {
    int i;
    FOR(i, 4) {
        x[i] = u;
        u >>= 8;
    }
}

static const u8 sigma[17] = "expand 32-byte k";

static void core_salsa(u8* out, const u8* in, const u8* k) {
    u32 w[16], x[16], y[16], t[4];
    int i, j, m;

    FOR(i, 4) {
        x[5 * i] = ld32(sigma + 4 * i);
        x[1 + i] = ld32(k + 4 * i);
        x[6 + i] = ld32(in + 4 * i);
        x[11 + i] = ld32(k + 16 + 4 * i);
    }

    FOR(i, 16) y[i] = x[i];

    FOR(i, 20) {
        FOR(j, 4) {
            FOR(m, 4) t[m] = x[(5 * j + 4 * m) % 16];
            t[1] ^= L32(t[0] + t[3], 7);
            t[2] ^= L32(t[1] + t[0], 9);
            t[3] ^= L32(t[2] + t[1], 13);
            t[0] ^= L32(t[3] + t[2], 18);
            FOR(m, 4) w[4 * j + (j + m) % 4] = t[m];
        }
        FOR(m, 16) x[m] = w[m];
    }

    FOR(i, 16) st32(out + 4 * i, x[i] + y[i]);
}

static void salsa20(u8* c, u64 b, const u8* n, const u8* k) {
    u8 z[16], x[64];
    u32 u, i;
    if (!b) return;
    FOR(i, 16) z[i] = 0;
    FOR(i, 8) z[i] = n[i];
    while (b >= 64) {
        core_salsa(x, z, k);
        FOR(i, 64) c[i] = x[i];
        u = 1;
        for (i = 8; i < 16; ++i) {
            u += (u32)z[i];
            z[i] = u;
            u >>= 8;
        }
        b -= 64;
        c += 64;
    }
    if (b) {
        core_salsa(x, z, k);
        FOR(i, b) c[i] = x[i];
    }
}

static void increment(u8* n) {
    if (!++n[0])
        if (!++n[1])
            if (!++n[2])
                if (!++n[3])
                    if (!++n[4])
                        if (!++n[5])
                            if (!++n[6])
                                if (!++n[7])
                                    ;
}

static unsigned char testvector_n[8];

static void testvector_clear(void) { memset(testvector_n, 0, sizeof testvector_n); }

static void testvector(unsigned char* x, unsigned long long xlen) {
    const static unsigned char testvector_k[33] = "generate inputs for test vectors";
    salsa20(x, xlen, testvector_n, testvector_k);
    increment(testvector_n);
}

static unsigned long long myrandom(void) {
    unsigned char x[8];
    unsigned long long result;
    testvector(x, 8);
    result = x[7];
    result = (result << 8) | x[6];
    result = (result << 8) | x[5];
    result = (result << 8) | x[4];
    result = (result << 8) | x[3];
    result = (result << 8) | x[2];
    result = (result << 8) | x[1];
    result = (result << 8) | x[0];
    return result;
}

static unsigned char checksum_state[64];

static void checksum(const unsigned char* x, unsigned long long xlen) {
    u8 block[16];
    int i;
    while (xlen >= 16) {
        core_salsa(checksum_state, x, checksum_state);
        x += 16;
        xlen -= 16;
    }
    FOR(i, 16) block[i] = 0;
    FOR(i, xlen) block[i] = x[i];
    block[xlen] = 1;
    checksum_state[0] ^= 1;
    core_salsa(checksum_state, block, checksum_state);
}

struct TestRandom {
    unsigned char key[32];
    unsigned char bytes[736];
    size_t position;
};

static int fill(void* context, unsigned char* output, size_t size) {
    struct TestRandom* random = context;
    static const unsigned char nonce[8] = {0};
    while (size-- > 0) {
        if (random->position == sizeof random->bytes) {
            unsigned char block[32 + sizeof random->bytes];
            crypto_chacha20_djb(block, NULL, sizeof block, random->key, nonce, 0);
            memcpy(random->key, block, 32);
            memcpy(random->bytes, block + 32, sizeof random->bytes);
            random->position = 0;
        }
        *output++ = random->bytes[random->position++];
    }
    return 0;
}

static int verify(int loops, const char* expected) {
    static unsigned char pk[crypto_kem_348864_PUBLICKEYBYTES];
    unsigned char sk[crypto_kem_348864_SECRETKEYBYTES];
    unsigned char ct[crypto_kem_348864_CIPHERTEXTBYTES];
    unsigned char sender[crypto_kem_348864_BYTES];
    unsigned char recipient[crypto_kem_348864_BYTES];
    struct TestRandom random = {{0}, {0}, 736};

    memset(checksum_state, 0, sizeof checksum_state);
    testvector_clear();
    for (int i = 0; i < loops; ++i) {
        if (savedata_mceliece_operation_keypair(pk, sk, fill, &random) != 0) return 1;
        checksum(pk, sizeof pk);
        checksum(sk, sizeof sk);
        if (savedata_mceliece_operation_enc(ct, sender, pk, fill, &random) != 0) return 1;
        checksum(ct, sizeof ct);
        checksum(sender, sizeof sender);
        if (savedata_mceliece_operation_dec(recipient, ct, sk) != 0 ||
            memcmp(recipient, sender, sizeof sender) != 0)
            return 1;
        checksum(recipient, sizeof recipient);

        for (int mutation = 0; mutation < 3; ++mutation) {
            const size_t delta = 1 + (myrandom() % 255);
            const size_t offset = myrandom() % sizeof ct;
            ct[offset] = (unsigned char)(ct[offset] + delta);
            if (savedata_mceliece_operation_dec(recipient, ct, sk) == 0)
                checksum(recipient, sizeof recipient);
            else
                checksum(ct, sizeof ct);
        }
    }
    char hex[65];
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i) {
        hex[2 * i] = digits[checksum_state[i] >> 4];
        hex[2 * i + 1] = digits[checksum_state[i] & 15];
    }
    hex[64] = 0;
    if (strcmp(hex, expected) == 0) return 0;
    fprintf(stderr, "Classic McEliece KAT (%d cases): %s expected %s\n", loops, hex, expected);
    return 1;
}

int main(void) {
    return verify(8, "2f36e1825115c5accc9a6ea609dec708f83be85e7fe448637bd502de50a1dd91") ||
           verify(64, "df7965299cab8d4669eb29ebe87a2f61a539aa016a8dcda268a8cd595bf6d8da");
}
