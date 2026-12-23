/* SPDX-License-Identifier: MIT */
#include "bck_crypto.h"

#include <errno.h>
#include <psa/crypto.h>

#define SIGN_ALG PSA_ALG_ECDSA(PSA_ALG_SHA_256)
#define KEY_PAIR PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)
#define KEY_PUB  PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1)

static psa_key_id_t car_key;

static int to_errno(psa_status_t status)
{
	return status == PSA_SUCCESS ? 0 : -EIO;
}

int bck_crypto_init(void)
{
	return to_errno(psa_crypto_init());
}

int bck_crypto_generate(uint8_t priv[BCK_PRIV_LEN])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key;
	psa_status_t status;
	size_t len;

	psa_set_key_type(&attr, KEY_PAIR);
	psa_set_key_bits(&attr, 256);
	psa_set_key_algorithm(&attr, SIGN_ALG);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);

	status = psa_generate_key(&attr, &key);
	if (status != PSA_SUCCESS) {
		return to_errno(status);
	}
	status = psa_export_key(key, priv, BCK_PRIV_LEN, &len);
	(void)psa_destroy_key(key);
	return to_errno(status);
}

int bck_crypto_load(const uint8_t priv[BCK_PRIV_LEN], uint8_t pub[BCK_PUB_LEN])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_status_t status;
	size_t len;

	if (car_key != 0) {
		(void)psa_destroy_key(car_key);
		car_key = 0;
	}
	psa_set_key_type(&attr, KEY_PAIR);
	psa_set_key_bits(&attr, 256);
	psa_set_key_algorithm(&attr, SIGN_ALG);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);

	status = psa_import_key(&attr, priv, BCK_PRIV_LEN, &car_key);
	if (status == PSA_SUCCESS) {
		status = psa_export_public_key(car_key, pub, BCK_PUB_LEN, &len);
	}
	return to_errno(status);
}

int bck_crypto_random(uint8_t *out, size_t len)
{
	return to_errno(psa_generate_random(out, len));
}

int bck_crypto_sha256(const uint8_t *in, size_t len, uint8_t out[BCK_HASH_LEN])
{
	size_t out_len;

	return to_errno(psa_hash_compute(PSA_ALG_SHA_256, in, len, out, BCK_HASH_LEN, &out_len));
}

int bck_crypto_sign(const uint8_t *msg, size_t len, uint8_t sig[BCK_SIG_LEN])
{
	size_t sig_len;

	return to_errno(psa_sign_message(car_key, SIGN_ALG, msg, len, sig, BCK_SIG_LEN, &sig_len));
}

int bck_crypto_verify(const uint8_t pub[BCK_PUB_LEN], const uint8_t *msg, size_t len,
		      const uint8_t sig[BCK_SIG_LEN])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key;
	psa_status_t status;

	psa_set_key_type(&attr, KEY_PUB);
	psa_set_key_bits(&attr, 256);
	psa_set_key_algorithm(&attr, SIGN_ALG);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);

	/* Import also rejects points that are not on the curve. */
	status = psa_import_key(&attr, pub, BCK_PUB_LEN, &key);
	if (status != PSA_SUCCESS) {
		return to_errno(status);
	}
	status = psa_verify_message(key, SIGN_ALG, msg, len, sig, BCK_SIG_LEN);
	(void)psa_destroy_key(key);
	return to_errno(status);
}
