/* SPDX-License-Identifier: MIT */
#ifndef APP_H_
#define APP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bck_core.h"

/* main.c: hand events to the protocol thread. Safe from callbacks and interrupts. */
void app_post_frame(const uint8_t *data, size_t len);
void app_post_disconnect(void);
void app_post_pair_button(void);
void app_post_erase_button(void);

/* ble.c */
int ble_start(void);
int ble_send(const uint8_t *frame, size_t len);

/* board_ui.c */
int board_ui_init(void);
void board_ui_connected(bool on);
void board_ui_unlocked(bool on);
void board_ui_pairing(bool on);

/* key_store.c */
int key_store_init(uint8_t car_pub[BCK_PUB_LEN]);
int key_store_find(const uint8_t id[BCK_ID_LEN], uint8_t pub[BCK_PUB_LEN]);
int key_store_add(const uint8_t id[BCK_ID_LEN], const uint8_t pub[BCK_PUB_LEN]);
void key_store_erase_phones(void);

#endif /* APP_H_ */
