/* SPDX-License-Identifier: MIT */
#include <zephyr/drivers/gpio.h>
#include <zephyr/kernel.h>

#include "app.h"

#define DEBOUNCE_MS 300

static const struct gpio_dt_spec led_connected = GPIO_DT_SPEC_GET(DT_ALIAS(led0), gpios);
static const struct gpio_dt_spec led_unlocked = GPIO_DT_SPEC_GET(DT_ALIAS(led1), gpios);
static const struct gpio_dt_spec led_pairing = GPIO_DT_SPEC_GET(DT_ALIAS(led2), gpios);
static const struct gpio_dt_spec button_pair = GPIO_DT_SPEC_GET(DT_ALIAS(sw0), gpios);
static const struct gpio_dt_spec button_erase = GPIO_DT_SPEC_GET(DT_ALIAS(sw3), gpios);

static struct gpio_callback pair_callback;
static struct gpio_callback erase_callback;

static bool debounced(int64_t *last)
{
	int64_t now = k_uptime_get();

	if (*last != 0 && now - *last < DEBOUNCE_MS) {
		return false;
	}
	*last = now;
	return true;
}

static void on_pair(const struct device *port, struct gpio_callback *cb, gpio_port_pins_t pins)
{
	static int64_t last;

	if (debounced(&last)) {
		app_post_pair_button();
	}
}

static void on_erase(const struct device *port, struct gpio_callback *cb, gpio_port_pins_t pins)
{
	static int64_t last;

	if (debounced(&last)) {
		app_post_erase_button();
	}
}

static int init_button(const struct gpio_dt_spec *button, struct gpio_callback *callback,
		       gpio_callback_handler_t handler)
{
	int err = gpio_pin_configure_dt(button, GPIO_INPUT);

	if (err != 0) {
		return err;
	}
	gpio_init_callback(callback, handler, BIT(button->pin));
	err = gpio_add_callback(button->port, callback);
	if (err != 0) {
		return err;
	}
	return gpio_pin_interrupt_configure_dt(button, GPIO_INT_EDGE_TO_ACTIVE);
}

int board_ui_init(void)
{
	const struct gpio_dt_spec *leds[] = {&led_connected, &led_unlocked, &led_pairing};
	int err;

	for (size_t i = 0; i < ARRAY_SIZE(leds); i++) {
		err = gpio_pin_configure_dt(leds[i], GPIO_OUTPUT_INACTIVE);
		if (err != 0) {
			return err;
		}
	}
	err = init_button(&button_pair, &pair_callback, on_pair);
	if (err != 0) {
		return err;
	}
	return init_button(&button_erase, &erase_callback, on_erase);
}

void board_ui_connected(bool on)
{
	(void)gpio_pin_set_dt(&led_connected, on);
}

void board_ui_unlocked(bool on)
{
	(void)gpio_pin_set_dt(&led_unlocked, on);
}

void board_ui_pairing(bool on)
{
	(void)gpio_pin_set_dt(&led_pairing, on);
}
