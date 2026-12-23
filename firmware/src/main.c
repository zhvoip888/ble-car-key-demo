/* SPDX-License-Identifier: MIT */
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

#include "app.h"
#include "bck_crypto.h"

LOG_MODULE_REGISTER(car, LOG_LEVEL_INF);

enum event_type {
	EVENT_FRAME,
	EVENT_DISCONNECT,
	EVENT_PAIR_BUTTON,
	EVENT_ERASE_BUTTON,
};

struct event {
	uint8_t type;
	uint8_t len;
	uint8_t data[BCK_MAX_FRAME];
};

K_MSGQ_DEFINE(events, sizeof(struct event), 8, 4);

static void post(const struct event *event)
{
	if (k_msgq_put(&events, event, K_NO_WAIT) != 0) {
		LOG_WRN("Event queue full, dropped event %u", event->type);
	}
}

void app_post_frame(const uint8_t *data, size_t len)
{
	struct event event = {.type = EVENT_FRAME};

	if (len > sizeof(event.data)) {
		LOG_WRN("Dropped oversized frame (%zu bytes)", len);
		return;
	}
	event.len = (uint8_t)len;
	memcpy(event.data, data, len);
	post(&event);
}

void app_post_disconnect(void)
{
	post(&(struct event){.type = EVENT_DISCONNECT});
}

void app_post_pair_button(void)
{
	post(&(struct event){.type = EVENT_PAIR_BUTTON});
}

void app_post_erase_button(void)
{
	post(&(struct event){.type = EVENT_ERASE_BUTTON});
}

static int send_logged(const uint8_t *frame, size_t len)
{
	LOG_HEXDUMP_INF(frame, len, "car -> phone");
	return ble_send(frame, len);
}

static void lock_changed(bool locked)
{
	LOG_INF("Doors %s", locked ? "LOCKED" : "UNLOCKED");
	board_ui_unlocked(!locked);
}

static void show_code(uint32_t code)
{
	LOG_INF("Pairing code: %06u", code);
	LOG_INF("If the phone shows the same code, press button 1 to accept");
}

static const struct bck_ops ops = {
	.random = bck_crypto_random,
	.sha256 = bck_crypto_sha256,
	.sign = bck_crypto_sign,
	.verify = bck_crypto_verify,
	.key_find = key_store_find,
	.key_add = key_store_add,
	.send = send_logged,
	.lock_changed = lock_changed,
	.show_code = show_code,
};

int main(void)
{
	static struct bck_core core;
	static struct event event;
	uint8_t car_pub[BCK_PUB_LEN];
	int err;

	err = board_ui_init();
	if (err != 0) {
		LOG_ERR("Board init failed: %d", err);
		return err;
	}
	err = bck_crypto_init();
	if (err != 0) {
		LOG_ERR("Crypto init failed: %d", err);
		return err;
	}
	err = key_store_init(car_pub);
	if (err != 0) {
		LOG_ERR("Key store init failed: %d", err);
		return err;
	}
	err = bck_core_init(&core, &ops, car_pub);
	if (err != 0) {
		LOG_ERR("Protocol init failed: %d", err);
		return err;
	}
	err = ble_start();
	if (err != 0) {
		LOG_ERR("Bluetooth start failed: %d", err);
		return err;
	}
	LOG_INF("Car ready, doors LOCKED");

	/* Only this thread touches the protocol state. */
	while (true) {
		if (k_msgq_get(&events, &event, K_MSEC(500)) == 0) {
			switch (event.type) {
			case EVENT_FRAME:
				LOG_HEXDUMP_INF(event.data, event.len, "phone -> car");
				bck_core_on_frame(&core, event.data, event.len, k_uptime_get());
				break;
			case EVENT_DISCONNECT:
				bck_core_on_disconnect(&core);
				break;
			case EVENT_PAIR_BUTTON:
				bck_core_on_pair_button(&core, k_uptime_get());
				break;
			case EVENT_ERASE_BUTTON:
				key_store_erase_phones();
				bck_core_on_disconnect(&core);
				LOG_INF("All paired phones erased");
				break;
			default:
				break;
			}
		}
		board_ui_pairing(bck_core_pairing_active(&core, k_uptime_get()));
	}
	return 0;
}
