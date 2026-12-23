/* SPDX-License-Identifier: MIT */
/*
 * Car-side protocol state machine. See docs/protocol.md.
 *
 * No dependency on Zephyr or Bluetooth: crypto, storage, time and I/O are injected.
 * Not thread safe; call every function from the same thread.
 */
#ifndef BCK_CORE_H_
#define BCK_CORE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BCK_VERSION     0x01
#define BCK_HEADER_LEN  4
#define BCK_MAX_PAYLOAD 124
#define BCK_MAX_FRAME   (BCK_HEADER_LEN + BCK_MAX_PAYLOAD)

#define BCK_PUB_LEN    65
#define BCK_SIG_LEN    64
#define BCK_NONCE_LEN  16
#define BCK_ID_LEN     8
#define BCK_HASH_LEN   32

#define BCK_CHALLENGE_TTL_MS 30000
#define BCK_PAIRING_TTL_MS   60000

enum bck_type {
	BCK_PAIR_COMMIT = 0x01,
	BCK_PAIR_CAR = 0x02,
	BCK_PAIR_REVEAL = 0x03,
	BCK_PAIR_RESULT = 0x04,
	BCK_HELLO = 0x10,
	BCK_CHALLENGE = 0x11,
	BCK_COMMAND = 0x12,
	BCK_RESULT = 0x13,
	BCK_ERROR = 0x7F,
};

enum bck_action {
	BCK_ACTION_UNLOCK = 0x01,
	BCK_ACTION_LOCK = 0x02,
};

enum bck_status {
	BCK_OK = 0x00,
	BCK_ERR_FRAME = 0x01,
	BCK_ERR_PAIRING_CLOSED = 0x02,
	BCK_ERR_UNKNOWN_KEY = 0x03,
	BCK_ERR_NO_CHALLENGE = 0x04,
	BCK_ERR_AUTH = 0x05,
	BCK_ERR_EXPIRED = 0x06,
	BCK_ERR_FULL = 0x07,
	BCK_ERR_INTERNAL = 0x08,
};

/* Functions returning int use 0 for success and a negative value for failure. */
struct bck_ops {
	int (*random)(uint8_t *out, size_t len);
	int (*sha256)(const uint8_t *in, size_t len, uint8_t out[BCK_HASH_LEN]);
	/* Sign with the car's private key. */
	int (*sign)(const uint8_t *msg, size_t len, uint8_t sig[BCK_SIG_LEN]);
	int (*verify)(const uint8_t pub[BCK_PUB_LEN], const uint8_t *msg, size_t len,
		      const uint8_t sig[BCK_SIG_LEN]);
	int (*key_find)(const uint8_t id[BCK_ID_LEN], uint8_t pub[BCK_PUB_LEN]);
	/* Adding a key that is already stored succeeds. */
	int (*key_add)(const uint8_t id[BCK_ID_LEN], const uint8_t pub[BCK_PUB_LEN]);
	int (*send)(const uint8_t *frame, size_t len);
	void (*lock_changed)(bool locked);
	void (*show_code)(uint32_t code);
};

enum bck_state {
	BCK_IDLE,
	BCK_CHALLENGED,
	BCK_WAIT_REVEAL,
	BCK_WAIT_CONFIRM,
};

struct bck_core {
	const struct bck_ops *ops;
	uint8_t car_pub[BCK_PUB_LEN];
	uint8_t car_id[BCK_ID_LEN];

	enum bck_state state;
	bool locked;
	bool pairing_open;
	int64_t pairing_deadline;
	int64_t challenge_deadline;

	uint8_t key_id[BCK_ID_LEN];
	uint8_t phone_pub[BCK_PUB_LEN];
	uint8_t phone_nonce[BCK_NONCE_LEN];
	uint8_t car_nonce[BCK_NONCE_LEN];
	uint8_t commitment[BCK_HASH_LEN];
};

int bck_core_init(struct bck_core *core, const struct bck_ops *ops,
		  const uint8_t car_pub[BCK_PUB_LEN]);

/* Handle one complete frame received from the phone. */
void bck_core_on_frame(struct bck_core *core, const uint8_t *frame, size_t len, int64_t now_ms);

/* Drop the session. An open pairing window stays open. */
void bck_core_on_disconnect(struct bck_core *core);

/* The pairing button: opens the window, or confirms the code when one is shown. */
void bck_core_on_pair_button(struct bck_core *core, int64_t now_ms);

/* Close the pairing window if it has expired. Returns true while pairing is open. */
bool bck_core_pairing_active(struct bck_core *core, int64_t now_ms);

/* Exposed for the known-answer tests. */
int bck_key_id(const struct bck_ops *ops, const uint8_t pub[BCK_PUB_LEN], uint8_t id[BCK_ID_LEN]);
int bck_commitment(const struct bck_ops *ops, const uint8_t phone_pub[BCK_PUB_LEN],
		   const uint8_t phone_nonce[BCK_NONCE_LEN], uint8_t out[BCK_HASH_LEN]);
int bck_pairing_code(const struct bck_ops *ops, const uint8_t phone_pub[BCK_PUB_LEN],
		     const uint8_t car_pub[BCK_PUB_LEN], const uint8_t phone_nonce[BCK_NONCE_LEN],
		     const uint8_t car_nonce[BCK_NONCE_LEN], uint32_t *code);

#endif /* BCK_CORE_H_ */
