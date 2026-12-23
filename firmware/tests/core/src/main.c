/* SPDX-License-Identifier: MIT */
/* Protocol core tests with real P-256 cryptography and a scripted phone. */
#include <errno.h>
#include <string.h>

#include <psa/crypto.h>
#include <zephyr/ztest.h>

#include "bck_core.h"
#include "bck_crypto.h"

#define T0 1000

static struct bck_core core;
static uint8_t car_pub[BCK_PUB_LEN];
static uint8_t phone_pub[BCK_PUB_LEN];
static uint8_t phone_id[BCK_ID_LEN];
static psa_key_id_t phone_key;

static uint8_t tx[BCK_MAX_FRAME];
static size_t tx_len;
static bool doors_locked;
static uint32_t shown_code;
static bool stored;
static uint8_t stored_id[BCK_ID_LEN];
static uint8_t stored_pub[BCK_PUB_LEN];
static int add_result;

static int fake_find(const uint8_t id[BCK_ID_LEN], uint8_t pub[BCK_PUB_LEN])
{
	if (!stored || memcmp(id, stored_id, BCK_ID_LEN) != 0) {
		return -ENOENT;
	}
	memcpy(pub, stored_pub, BCK_PUB_LEN);
	return 0;
}

static int fake_add(const uint8_t id[BCK_ID_LEN], const uint8_t pub[BCK_PUB_LEN])
{
	if (add_result == 0) {
		memcpy(stored_id, id, BCK_ID_LEN);
		memcpy(stored_pub, pub, BCK_PUB_LEN);
		stored = true;
	}
	return add_result;
}

static int fake_send(const uint8_t *frame, size_t len)
{
	memcpy(tx, frame, len);
	tx_len = len;
	return 0;
}

static void fake_lock(bool locked)
{
	doors_locked = locked;
}

static void fake_code(uint32_t code)
{
	shown_code = code;
}

static const struct bck_ops ops = {
	.random = bck_crypto_random,
	.sha256 = bck_crypto_sha256,
	.sign = bck_crypto_sign,
	.verify = bck_crypto_verify,
	.key_find = fake_find,
	.key_add = fake_add,
	.send = fake_send,
	.lock_changed = fake_lock,
	.show_code = fake_code,
};

static void rx(uint8_t type, const uint8_t *payload, size_t len, int64_t now)
{
	uint8_t frame[BCK_MAX_FRAME] = {BCK_VERSION, type, 0, (uint8_t)len};

	memcpy(&frame[BCK_HEADER_LEN], payload, len);
	tx_len = 0;
	bck_core_on_frame(&core, frame, BCK_HEADER_LEN + len, now);
}

static void expect_status(uint8_t type, uint8_t status)
{
	zassert_true(tx_len > BCK_HEADER_LEN, "no reply");
	zassert_equal(tx[1], type, "reply type 0x%02x", tx[1]);
	zassert_equal(tx[BCK_HEADER_LEN], status, "status 0x%02x", tx[BCK_HEADER_LEN]);
}

static void hello(uint8_t nonce_fill, int64_t now)
{
	uint8_t payload[BCK_ID_LEN + BCK_NONCE_LEN];

	memcpy(payload, phone_id, BCK_ID_LEN);
	memset(&payload[BCK_ID_LEN], nonce_fill, BCK_NONCE_LEN);
	rx(BCK_HELLO, payload, sizeof(payload), now);
}

/* Build a COMMAND payload for the challenge in tx. */
static void make_command(uint8_t action, uint8_t nonce_fill, uint8_t out[1 + BCK_SIG_LEN])
{
	uint8_t msg[8 + 1 + 2 * BCK_ID_LEN + 2 * BCK_NONCE_LEN];
	uint8_t *p = msg;
	size_t sig_len;

	memcpy(p, "BCK1-cmd", 8);
	p += 8;
	*p++ = action;
	memcpy(p, phone_id, BCK_ID_LEN);
	p += BCK_ID_LEN;
	memcpy(p, core.car_id, BCK_ID_LEN);
	p += BCK_ID_LEN;
	memset(p, nonce_fill, BCK_NONCE_LEN);
	p += BCK_NONCE_LEN;
	memcpy(p, &tx[BCK_HEADER_LEN], BCK_NONCE_LEN);

	out[0] = action;
	zassert_equal(psa_sign_message(phone_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), msg, sizeof(msg),
				       &out[1], BCK_SIG_LEN, &sig_len),
		      PSA_SUCCESS);
}

static void *suite_setup(void)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t priv[BCK_PRIV_LEN];
	size_t len;

	zassert_ok(bck_crypto_init());
	zassert_ok(bck_crypto_generate(priv));
	zassert_ok(bck_crypto_load(priv, car_pub));

	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attr, 256);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
	zassert_equal(psa_generate_key(&attr, &phone_key), PSA_SUCCESS);
	zassert_equal(psa_export_public_key(phone_key, phone_pub, sizeof(phone_pub), &len),
		      PSA_SUCCESS);
	zassert_ok(bck_key_id(&ops, phone_pub, phone_id));
	return NULL;
}

static void before_each(void *fixture)
{
	zassert_ok(bck_core_init(&core, &ops, car_pub));
	memcpy(stored_id, phone_id, BCK_ID_LEN);
	memcpy(stored_pub, phone_pub, BCK_PUB_LEN);
	stored = true;
	add_result = 0;
	doors_locked = true;
	shown_code = UINT32_MAX;
	tx_len = 0;
}

ZTEST_SUITE(bck_core, NULL, suite_setup, before_each, NULL, NULL);

/* Same values as docs/vectors.json and the Kotlin tests. */
ZTEST(bck_core, test_known_answers)
{
	static const uint8_t want_id[] = {0x61, 0xe0, 0x21, 0x90, 0xf4, 0x55, 0x4a, 0xb4};
	static const uint8_t want_commitment[] = {
		0x7d, 0x3d, 0x33, 0xc0, 0x01, 0x83, 0x72, 0xd0, 0x93, 0xf7, 0x5d,
		0xee, 0xca, 0x75, 0xbe, 0xb1, 0x1e, 0x58, 0xd9, 0x0c, 0x5c, 0xf9,
		0xde, 0x2f, 0xfb, 0x64, 0x28, 0xbf, 0xb4, 0x2b, 0xca, 0x53};
	uint8_t pp[BCK_PUB_LEN] = {4}, cp[BCK_PUB_LEN] = {4};
	uint8_t pn[BCK_NONCE_LEN], cn[BCK_NONCE_LEN];
	uint8_t id[BCK_ID_LEN], commitment[BCK_HASH_LEN];
	uint32_t code;

	for (int i = 0; i < 64; i++) {
		pp[i + 1] = 0x10 + i;
		cp[i + 1] = 0x80 + i;
	}
	for (int i = 0; i < BCK_NONCE_LEN; i++) {
		pn[i] = i;
		cn[i] = 0xf0 + i;
	}
	zassert_ok(bck_key_id(&ops, pp, id));
	zassert_mem_equal(id, want_id, sizeof(id));
	zassert_ok(bck_commitment(&ops, pp, pn, commitment));
	zassert_mem_equal(commitment, want_commitment, sizeof(commitment));
	zassert_ok(bck_pairing_code(&ops, pp, cp, pn, cn, &code));
	zassert_equal(code, 572346);
}

ZTEST(bck_core, test_challenge_is_signed_by_car)
{
	uint8_t msg[8 + BCK_ID_LEN + 2 * BCK_NONCE_LEN];

	hello(0xAA, T0);
	zassert_equal(tx[1], BCK_CHALLENGE);

	memcpy(msg, "BCK1-car", 8);
	memcpy(&msg[8], phone_id, BCK_ID_LEN);
	memset(&msg[8 + BCK_ID_LEN], 0xAA, BCK_NONCE_LEN);
	memcpy(&msg[8 + BCK_ID_LEN + BCK_NONCE_LEN], &tx[BCK_HEADER_LEN], BCK_NONCE_LEN);
	zassert_ok(bck_crypto_verify(car_pub, msg, sizeof(msg),
				     &tx[BCK_HEADER_LEN + BCK_NONCE_LEN]));
}

ZTEST(bck_core, test_unlock_then_lock)
{
	uint8_t command[1 + BCK_SIG_LEN];

	hello(1, T0);
	make_command(BCK_ACTION_UNLOCK, 1, command);
	rx(BCK_COMMAND, command, sizeof(command), T0 + 1);
	expect_status(BCK_RESULT, BCK_OK);
	zassert_false(doors_locked);

	hello(2, T0 + 2);
	make_command(BCK_ACTION_LOCK, 2, command);
	rx(BCK_COMMAND, command, sizeof(command), T0 + 3);
	expect_status(BCK_RESULT, BCK_OK);
	zassert_true(doors_locked);
}

ZTEST(bck_core, test_replay_is_rejected)
{
	uint8_t command[1 + BCK_SIG_LEN];

	hello(1, T0);
	make_command(BCK_ACTION_UNLOCK, 1, command);
	rx(BCK_COMMAND, command, sizeof(command), T0);
	expect_status(BCK_RESULT, BCK_OK);
	doors_locked = true;

	/* Same bytes again: the challenge is used up. */
	rx(BCK_COMMAND, command, sizeof(command), T0);
	expect_status(BCK_RESULT, BCK_ERR_NO_CHALLENGE);

	/* Same bytes for a new challenge, even with the same phone nonce. */
	hello(1, T0);
	rx(BCK_COMMAND, command, sizeof(command), T0);
	expect_status(BCK_RESULT, BCK_ERR_AUTH);
	zassert_true(doors_locked);
}

ZTEST(bck_core, test_failed_command_uses_up_challenge)
{
	uint8_t good[1 + BCK_SIG_LEN], bad[1 + BCK_SIG_LEN];

	hello(1, T0);
	make_command(BCK_ACTION_LOCK, 1, good);
	memcpy(bad, good, sizeof(bad));
	bad[0] = BCK_ACTION_UNLOCK; /* change the action, keep the signature */

	rx(BCK_COMMAND, bad, sizeof(bad), T0);
	expect_status(BCK_RESULT, BCK_ERR_AUTH);
	rx(BCK_COMMAND, good, sizeof(good), T0);
	expect_status(BCK_RESULT, BCK_ERR_NO_CHALLENGE);
	zassert_true(doors_locked);
}

ZTEST(bck_core, test_challenge_expires)
{
	uint8_t command[1 + BCK_SIG_LEN];

	hello(1, T0);
	make_command(BCK_ACTION_UNLOCK, 1, command);
	rx(BCK_COMMAND, command, sizeof(command), T0 + BCK_CHALLENGE_TTL_MS);
	expect_status(BCK_RESULT, BCK_ERR_EXPIRED);
	zassert_true(doors_locked);
}

ZTEST(bck_core, test_disconnect_drops_challenge)
{
	uint8_t command[1 + BCK_SIG_LEN];

	hello(1, T0);
	make_command(BCK_ACTION_UNLOCK, 1, command);
	bck_core_on_disconnect(&core);
	rx(BCK_COMMAND, command, sizeof(command), T0);
	expect_status(BCK_RESULT, BCK_ERR_NO_CHALLENGE);
}

ZTEST(bck_core, test_unknown_key)
{
	stored = false;
	hello(1, T0);
	expect_status(BCK_ERROR, BCK_ERR_UNKNOWN_KEY);
}

ZTEST(bck_core, test_malformed_frames)
{
	static const uint8_t cases[][5] = {
		{0x02, BCK_HELLO, 0, 1, 0},       /* wrong version */
		{BCK_VERSION, BCK_HELLO, 0, 9, 0}, /* length does not match */
		{BCK_VERSION, BCK_HELLO, 0, 1, 0}, /* payload too short for the type */
		{BCK_VERSION, 0x55, 0, 1, 0},      /* unknown type */
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		bck_core_on_frame(&core, cases[i], sizeof(cases[i]), T0);
		expect_status(BCK_ERROR, BCK_ERR_FRAME);
	}
	bck_core_on_frame(&core, cases[0], 1, T0);
	expect_status(BCK_ERROR, BCK_ERR_FRAME);
}

static void pair_until_code(int64_t now)
{
	uint8_t commitment[BCK_HASH_LEN];
	uint8_t reveal[BCK_PUB_LEN + BCK_NONCE_LEN];
	uint32_t code;

	memcpy(reveal, phone_pub, BCK_PUB_LEN);
	memset(&reveal[BCK_PUB_LEN], 0x33, BCK_NONCE_LEN);
	zassert_ok(bck_commitment(&ops, phone_pub, &reveal[BCK_PUB_LEN], commitment));

	rx(BCK_PAIR_COMMIT, commitment, sizeof(commitment), now);
	zassert_equal(tx[1], BCK_PAIR_CAR);
	zassert_mem_equal(&tx[BCK_HEADER_LEN], car_pub, BCK_PUB_LEN);
	zassert_ok(bck_pairing_code(&ops, phone_pub, car_pub, &reveal[BCK_PUB_LEN],
				    &tx[BCK_HEADER_LEN + BCK_PUB_LEN], &code));

	rx(BCK_PAIR_REVEAL, reveal, sizeof(reveal), now);
	zassert_equal(tx_len, 0, "the car must wait for the button");
	zassert_equal(shown_code, code);
}

ZTEST(bck_core, test_pairing)
{
	stored = false;
	bck_core_on_pair_button(&core, T0);
	pair_until_code(T0);
	zassert_false(stored, "stored before the user confirmed");

	bck_core_on_pair_button(&core, T0 + 5);
	expect_status(BCK_PAIR_RESULT, BCK_OK);
	zassert_true(stored);
	zassert_mem_equal(stored_pub, phone_pub, BCK_PUB_LEN);
}

ZTEST(bck_core, test_pairing_needs_button)
{
	uint8_t commitment[BCK_HASH_LEN] = {0};

	rx(BCK_PAIR_COMMIT, commitment, sizeof(commitment), T0);
	expect_status(BCK_ERROR, BCK_ERR_PAIRING_CLOSED);

	bck_core_on_pair_button(&core, T0);
	rx(BCK_PAIR_COMMIT, commitment, sizeof(commitment), T0 + BCK_PAIRING_TTL_MS);
	expect_status(BCK_ERROR, BCK_ERR_PAIRING_CLOSED);
}

ZTEST(bck_core, test_pairing_rejects_changed_key)
{
	uint8_t commitment[BCK_HASH_LEN] = {0};
	uint8_t reveal[BCK_PUB_LEN + BCK_NONCE_LEN] = {4};

	bck_core_on_pair_button(&core, T0);
	rx(BCK_PAIR_COMMIT, commitment, sizeof(commitment), T0);
	rx(BCK_PAIR_REVEAL, reveal, sizeof(reveal), T0);
	expect_status(BCK_PAIR_RESULT, BCK_ERR_AUTH);

	/* One attempt per button press. */
	rx(BCK_PAIR_COMMIT, commitment, sizeof(commitment), T0);
	expect_status(BCK_ERROR, BCK_ERR_PAIRING_CLOSED);
}

ZTEST(bck_core, test_pairing_confirm_too_late)
{
	stored = false;
	bck_core_on_pair_button(&core, T0);
	pair_until_code(T0);
	bck_core_on_pair_button(&core, T0 + BCK_PAIRING_TTL_MS);
	expect_status(BCK_PAIR_RESULT, BCK_ERR_EXPIRED);
	zassert_false(stored);
}

ZTEST(bck_core, test_pairing_store_full)
{
	stored = false;
	add_result = -ENOSPC;
	bck_core_on_pair_button(&core, T0);
	pair_until_code(T0);
	bck_core_on_pair_button(&core, T0);
	expect_status(BCK_PAIR_RESULT, BCK_ERR_FULL);
}
