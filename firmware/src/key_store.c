/* SPDX-License-Identifier: MIT */
/*
 * Keys in flash through the settings subsystem:
 *   bck/car       the car's private key
 *   bck/phone/<n> public key of a paired phone
 *
 * The private key is stored unprotected. See "Known gaps" in docs/security.md.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>

#include "app.h"
#include "bck_crypto.h"

LOG_MODULE_REGISTER(key_store, LOG_LEVEL_INF);

#define MAX_PHONES 4

struct phone {
	bool used;
	uint8_t id[BCK_ID_LEN];
	uint8_t pub[BCK_PUB_LEN];
};

static struct phone phones[MAX_PHONES];
static uint8_t car_priv[BCK_PRIV_LEN];
static bool have_car_priv;

static int on_load(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	const char *next;

	if (settings_name_steq(name, "car", &next) && next == NULL) {
		if (len != sizeof(car_priv) ||
		    read_cb(cb_arg, car_priv, sizeof(car_priv)) != (ssize_t)sizeof(car_priv)) {
			return -EINVAL;
		}
		have_car_priv = true;
		return 0;
	}
	if (settings_name_steq(name, "phone", &next) && next != NULL) {
		int slot = atoi(next);

		if (slot < 0 || slot >= MAX_PHONES || len != BCK_PUB_LEN ||
		    read_cb(cb_arg, phones[slot].pub, BCK_PUB_LEN) != BCK_PUB_LEN) {
			return -EINVAL;
		}
		phones[slot].used = true;
		return 0;
	}
	return -ENOENT;
}

SETTINGS_STATIC_HANDLER_DEFINE(bck, "bck", NULL, on_load, NULL, NULL);

static void slot_name(char *out, size_t size, int slot)
{
	(void)snprintf(out, size, "bck/phone/%d", slot);
}

static int hash_id(const uint8_t pub[BCK_PUB_LEN], uint8_t id[BCK_ID_LEN])
{
	uint8_t hash[BCK_HASH_LEN];
	int err = bck_crypto_sha256(pub, BCK_PUB_LEN, hash);

	memcpy(id, hash, BCK_ID_LEN);
	return err;
}

int key_store_init(uint8_t car_pub[BCK_PUB_LEN])
{
	int count = 0;
	int err = settings_subsys_init();

	if (err != 0) {
		return err;
	}
	err = settings_load_subtree("bck");
	if (err != 0) {
		return err;
	}

	if (!have_car_priv) {
		err = bck_crypto_generate(car_priv);
		if (err != 0) {
			return err;
		}
		err = settings_save_one("bck/car", car_priv, sizeof(car_priv));
		if (err != 0) {
			return err;
		}
		LOG_INF("Created a new car key");
	}
	err = bck_crypto_load(car_priv, car_pub);
	memset(car_priv, 0, sizeof(car_priv));
	if (err != 0) {
		return err;
	}

	for (int i = 0; i < MAX_PHONES; i++) {
		if (phones[i].used) {
			err = hash_id(phones[i].pub, phones[i].id);
			if (err != 0) {
				return err;
			}
			count++;
		}
	}
	LOG_INF("%d paired phone(s)", count);
	return 0;
}

int key_store_find(const uint8_t id[BCK_ID_LEN], uint8_t pub[BCK_PUB_LEN])
{
	for (int i = 0; i < MAX_PHONES; i++) {
		if (phones[i].used && memcmp(phones[i].id, id, BCK_ID_LEN) == 0) {
			memcpy(pub, phones[i].pub, BCK_PUB_LEN);
			return 0;
		}
	}
	return -ENOENT;
}

int key_store_add(const uint8_t id[BCK_ID_LEN], const uint8_t pub[BCK_PUB_LEN])
{
	uint8_t existing[BCK_PUB_LEN];
	char name[24];

	if (key_store_find(id, existing) == 0) {
		return 0;
	}
	for (int i = 0; i < MAX_PHONES; i++) {
		if (!phones[i].used) {
			int err;

			slot_name(name, sizeof(name), i);
			err = settings_save_one(name, pub, BCK_PUB_LEN);
			if (err != 0) {
				return err;
			}
			memcpy(phones[i].id, id, BCK_ID_LEN);
			memcpy(phones[i].pub, pub, BCK_PUB_LEN);
			phones[i].used = true;
			LOG_INF("Phone stored in slot %d", i);
			return 0;
		}
	}
	return -ENOSPC;
}

void key_store_erase_phones(void)
{
	char name[24];

	for (int i = 0; i < MAX_PHONES; i++) {
		if (phones[i].used) {
			int err;

			slot_name(name, sizeof(name), i);
			err = settings_delete(name);
			if (err != 0) {
				LOG_ERR("Could not delete slot %d from flash: %d", i, err);
			}
			memset(&phones[i], 0, sizeof(phones[i]));
		}
	}
}
