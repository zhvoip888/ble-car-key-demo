/* SPDX-License-Identifier: MIT */
#include "bck_core.h"

#include <string.h>

#define LABEL_LEN 8 /* "BCK1-car", "BCK1-cmd" and "BCK1-sas" */

static uint8_t *put(uint8_t *p, const void *src, size_t len)
{
	memcpy(p, src, len);
	return p + len;
}

int bck_key_id(const struct bck_ops *ops, const uint8_t pub[BCK_PUB_LEN], uint8_t id[BCK_ID_LEN])
{
	uint8_t hash[BCK_HASH_LEN];
	int err = ops->sha256(pub, BCK_PUB_LEN, hash);

	if (err == 0) {
		memcpy(id, hash, BCK_ID_LEN);
	}
	return err;
}

int bck_commitment(const struct bck_ops *ops, const uint8_t phone_pub[BCK_PUB_LEN],
		   const uint8_t phone_nonce[BCK_NONCE_LEN], uint8_t out[BCK_HASH_LEN])
{
	static const char label[] = "BCK1-commit";
	uint8_t msg[sizeof(label) - 1 + BCK_PUB_LEN + BCK_NONCE_LEN];
	uint8_t *p = msg;

	p = put(p, label, sizeof(label) - 1);
	p = put(p, phone_pub, BCK_PUB_LEN);
	p = put(p, phone_nonce, BCK_NONCE_LEN);
	return ops->sha256(msg, (size_t)(p - msg), out);
}

int bck_pairing_code(const struct bck_ops *ops, const uint8_t phone_pub[BCK_PUB_LEN],
		     const uint8_t car_pub[BCK_PUB_LEN], const uint8_t phone_nonce[BCK_NONCE_LEN],
		     const uint8_t car_nonce[BCK_NONCE_LEN], uint32_t *code)
{
	uint8_t msg[LABEL_LEN + 2 * BCK_PUB_LEN + 2 * BCK_NONCE_LEN];
	uint8_t hash[BCK_HASH_LEN];
	uint8_t *p = msg;
	int err;

	p = put(p, "BCK1-sas", LABEL_LEN);
	p = put(p, phone_pub, BCK_PUB_LEN);
	p = put(p, car_pub, BCK_PUB_LEN);
	p = put(p, phone_nonce, BCK_NONCE_LEN);
	p = put(p, car_nonce, BCK_NONCE_LEN);

	err = ops->sha256(msg, (size_t)(p - msg), hash);
	if (err == 0) {
		*code = (((uint32_t)hash[0] << 24) | ((uint32_t)hash[1] << 16) |
			 ((uint32_t)hash[2] << 8) | hash[3]) % 1000000U;
	}
	return err;
}

static void send_frame(struct bck_core *core, uint8_t type, const uint8_t *payload, size_t len)
{
	uint8_t frame[BCK_MAX_FRAME];

	frame[0] = BCK_VERSION;
	frame[1] = type;
	frame[2] = (uint8_t)(len >> 8);
	frame[3] = (uint8_t)len;
	memcpy(&frame[BCK_HEADER_LEN], payload, len);

	/* A failed send means the link is going down; the disconnect event resets the session. */
	(void)core->ops->send(frame, BCK_HEADER_LEN + len);
}

static void send_error(struct bck_core *core, enum bck_status status)
{
	uint8_t payload = (uint8_t)status;

	send_frame(core, BCK_ERROR, &payload, 1);
}

static void send_result(struct bck_core *core, enum bck_status status)
{
	uint8_t payload[2] = {(uint8_t)status, core->locked ? 1 : 0};

	send_frame(core, BCK_RESULT, payload, sizeof(payload));
}

static void send_pair_result(struct bck_core *core, enum bck_status status)
{
	uint8_t payload[1 + BCK_ID_LEN] = {(uint8_t)status};

	if (status == BCK_OK) {
		memcpy(&payload[1], core->key_id, BCK_ID_LEN);
	}
	send_frame(core, BCK_PAIR_RESULT, payload, sizeof(payload));
}

static void handle_hello(struct bck_core *core, const uint8_t *payload, int64_t now_ms)
{
	uint8_t msg[LABEL_LEN + BCK_ID_LEN + 2 * BCK_NONCE_LEN];
	uint8_t reply[BCK_NONCE_LEN + BCK_SIG_LEN];
	uint8_t *p = msg;

	core->state = BCK_IDLE;

	if (core->ops->key_find(payload, core->phone_pub) != 0) {
		send_error(core, BCK_ERR_UNKNOWN_KEY);
		return;
	}
	memcpy(core->key_id, payload, BCK_ID_LEN);
	memcpy(core->phone_nonce, payload + BCK_ID_LEN, BCK_NONCE_LEN);

	if (core->ops->random(core->car_nonce, BCK_NONCE_LEN) != 0) {
		send_error(core, BCK_ERR_INTERNAL);
		return;
	}

	p = put(p, "BCK1-car", LABEL_LEN);
	p = put(p, core->key_id, BCK_ID_LEN);
	p = put(p, core->phone_nonce, BCK_NONCE_LEN);
	p = put(p, core->car_nonce, BCK_NONCE_LEN);

	memcpy(reply, core->car_nonce, BCK_NONCE_LEN);
	if (core->ops->sign(msg, (size_t)(p - msg), &reply[BCK_NONCE_LEN]) != 0) {
		send_error(core, BCK_ERR_INTERNAL);
		return;
	}

	core->state = BCK_CHALLENGED;
	core->challenge_deadline = now_ms + BCK_CHALLENGE_TTL_MS;
	send_frame(core, BCK_CHALLENGE, reply, sizeof(reply));
}

static void handle_command(struct bck_core *core, const uint8_t *payload, int64_t now_ms)
{
	uint8_t msg[LABEL_LEN + 1 + 2 * BCK_ID_LEN + 2 * BCK_NONCE_LEN];
	uint8_t action = payload[0];
	uint8_t *p = msg;

	if (core->state != BCK_CHALLENGED) {
		send_result(core, BCK_ERR_NO_CHALLENGE);
		return;
	}

	/* Use up the challenge before any check, so it can never be tried twice. */
	core->state = BCK_IDLE;

	if (now_ms >= core->challenge_deadline) {
		send_result(core, BCK_ERR_EXPIRED);
		return;
	}

	p = put(p, "BCK1-cmd", LABEL_LEN);
	p = put(p, &action, 1);
	p = put(p, core->key_id, BCK_ID_LEN);
	p = put(p, core->car_id, BCK_ID_LEN);
	p = put(p, core->phone_nonce, BCK_NONCE_LEN);
	p = put(p, core->car_nonce, BCK_NONCE_LEN);

	if (core->ops->verify(core->phone_pub, msg, (size_t)(p - msg), payload + 1) != 0) {
		send_result(core, BCK_ERR_AUTH);
		return;
	}
	if (action != BCK_ACTION_UNLOCK && action != BCK_ACTION_LOCK) {
		send_result(core, BCK_ERR_FRAME);
		return;
	}

	core->locked = (action == BCK_ACTION_LOCK);
	core->ops->lock_changed(core->locked);
	send_result(core, BCK_OK);
}

static void handle_pair_commit(struct bck_core *core, const uint8_t *payload, int64_t now_ms)
{
	uint8_t reply[BCK_PUB_LEN + BCK_NONCE_LEN];

	core->state = BCK_IDLE;

	if (!bck_core_pairing_active(core, now_ms)) {
		send_error(core, BCK_ERR_PAIRING_CLOSED);
		return;
	}
	/* One attempt per button press. */
	core->pairing_open = false;

	if (core->ops->random(core->car_nonce, BCK_NONCE_LEN) != 0) {
		send_error(core, BCK_ERR_INTERNAL);
		return;
	}
	memcpy(core->commitment, payload, BCK_HASH_LEN);
	memcpy(reply, core->car_pub, BCK_PUB_LEN);
	memcpy(&reply[BCK_PUB_LEN], core->car_nonce, BCK_NONCE_LEN);

	core->state = BCK_WAIT_REVEAL;
	send_frame(core, BCK_PAIR_CAR, reply, sizeof(reply));
}

static void handle_pair_reveal(struct bck_core *core, const uint8_t *payload, int64_t now_ms)
{
	uint8_t expected[BCK_HASH_LEN];
	uint32_t code;

	if (core->state != BCK_WAIT_REVEAL) {
		send_error(core, BCK_ERR_FRAME);
		return;
	}
	core->state = BCK_IDLE;

	if (now_ms >= core->pairing_deadline) {
		send_pair_result(core, BCK_ERR_EXPIRED);
		return;
	}

	memcpy(core->phone_pub, payload, BCK_PUB_LEN);
	memcpy(core->phone_nonce, payload + BCK_PUB_LEN, BCK_NONCE_LEN);

	if (bck_commitment(core->ops, core->phone_pub, core->phone_nonce, expected) != 0) {
		send_pair_result(core, BCK_ERR_INTERNAL);
		return;
	}
	/* Both values are public, so a constant-time comparison is not needed. */
	if (memcmp(expected, core->commitment, BCK_HASH_LEN) != 0) {
		send_pair_result(core, BCK_ERR_AUTH);
		return;
	}
	if (bck_key_id(core->ops, core->phone_pub, core->key_id) != 0 ||
	    bck_pairing_code(core->ops, core->phone_pub, core->car_pub, core->phone_nonce,
			     core->car_nonce, &code) != 0) {
		send_pair_result(core, BCK_ERR_INTERNAL);
		return;
	}

	core->state = BCK_WAIT_CONFIRM;
	core->ops->show_code(code);
}

int bck_core_init(struct bck_core *core, const struct bck_ops *ops,
		  const uint8_t car_pub[BCK_PUB_LEN])
{
	memset(core, 0, sizeof(*core));
	core->ops = ops;
	core->locked = true;
	memcpy(core->car_pub, car_pub, BCK_PUB_LEN);
	return bck_key_id(ops, car_pub, core->car_id);
}

void bck_core_on_frame(struct bck_core *core, const uint8_t *frame, size_t len, int64_t now_ms)
{
	const uint8_t *payload = frame + BCK_HEADER_LEN;
	size_t payload_len;

	if (len < BCK_HEADER_LEN || frame[0] != BCK_VERSION) {
		send_error(core, BCK_ERR_FRAME);
		return;
	}
	payload_len = ((size_t)frame[2] << 8) | frame[3];
	if (payload_len != len - BCK_HEADER_LEN) {
		send_error(core, BCK_ERR_FRAME);
		return;
	}

	if (frame[1] == BCK_HELLO && payload_len == BCK_ID_LEN + BCK_NONCE_LEN) {
		handle_hello(core, payload, now_ms);
	} else if (frame[1] == BCK_COMMAND && payload_len == 1 + BCK_SIG_LEN) {
		handle_command(core, payload, now_ms);
	} else if (frame[1] == BCK_PAIR_COMMIT && payload_len == BCK_HASH_LEN) {
		handle_pair_commit(core, payload, now_ms);
	} else if (frame[1] == BCK_PAIR_REVEAL && payload_len == BCK_PUB_LEN + BCK_NONCE_LEN) {
		handle_pair_reveal(core, payload, now_ms);
	} else {
		send_error(core, BCK_ERR_FRAME);
	}
}

void bck_core_on_disconnect(struct bck_core *core)
{
	core->state = BCK_IDLE;
}

void bck_core_on_pair_button(struct bck_core *core, int64_t now_ms)
{
	int err;

	if (core->state != BCK_WAIT_CONFIRM) {
		core->pairing_open = true;
		core->pairing_deadline = now_ms + BCK_PAIRING_TTL_MS;
		return;
	}
	core->state = BCK_IDLE;

	if (now_ms >= core->pairing_deadline) {
		send_pair_result(core, BCK_ERR_EXPIRED);
		return;
	}
	err = core->ops->key_add(core->key_id, core->phone_pub);
	send_pair_result(core, err == 0 ? BCK_OK : BCK_ERR_FULL);
}

bool bck_core_pairing_active(struct bck_core *core, int64_t now_ms)
{
	if (core->pairing_open && now_ms >= core->pairing_deadline) {
		core->pairing_open = false;
	}
	return core->pairing_open;
}
