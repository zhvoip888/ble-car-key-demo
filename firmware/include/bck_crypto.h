/* SPDX-License-Identifier: MIT */
#ifndef BCK_CRYPTO_H_
#define BCK_CRYPTO_H_

#include "bck_core.h"

#define BCK_PRIV_LEN 32

int bck_crypto_init(void);
int bck_crypto_generate(uint8_t priv[BCK_PRIV_LEN]);
/* Load the car's private key and return its public key. */
int bck_crypto_load(const uint8_t priv[BCK_PRIV_LEN], uint8_t pub[BCK_PUB_LEN]);

int bck_crypto_random(uint8_t *out, size_t len);
int bck_crypto_sha256(const uint8_t *in, size_t len, uint8_t out[BCK_HASH_LEN]);
int bck_crypto_sign(const uint8_t *msg, size_t len, uint8_t sig[BCK_SIG_LEN]);
int bck_crypto_verify(const uint8_t pub[BCK_PUB_LEN], const uint8_t *msg, size_t len,
		      const uint8_t sig[BCK_SIG_LEN]);

#endif /* BCK_CRYPTO_H_ */
