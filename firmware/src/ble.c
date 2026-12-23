/* SPDX-License-Identifier: MIT */
#include <string.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/l2cap.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>

#include "app.h"

LOG_MODULE_REGISTER(ble, LOG_LEVEL_INF);

#define UUID_SERVICE_VAL BT_UUID_128_ENCODE(0x7a1c0001, 0x5b7e, 0x4c0a, 0x9d53, 0x2f6e8b9a4c10)
#define UUID_PSM_VAL     BT_UUID_128_ENCODE(0x7a1c0002, 0x5b7e, 0x4c0a, 0x9d53, 0x2f6e8b9a4c10)

static const struct bt_uuid_128 uuid_service = BT_UUID_INIT_128(UUID_SERVICE_VAL);
static const struct bt_uuid_128 uuid_psm = BT_UUID_INIT_128(UUID_PSM_VAL);

NET_BUF_POOL_DEFINE(tx_pool, 4, BT_L2CAP_SDU_BUF_SIZE(BCK_MAX_FRAME), CONFIG_BT_CONN_TX_USER_DATA_SIZE,
		    NULL);

static void channel_connected(struct bt_l2cap_chan *chan)
{
	LOG_INF("Message channel open");
}

static void channel_disconnected(struct bt_l2cap_chan *chan)
{
	LOG_INF("Message channel closed");
	app_post_disconnect();
}

static int channel_recv(struct bt_l2cap_chan *chan, struct net_buf *buf)
{
	/* Runs on the Bluetooth RX thread: copy and return, no crypto here. */
	app_post_frame(buf->data, buf->len);
	return 0;
}

static const struct bt_l2cap_chan_ops channel_ops = {
	.connected = channel_connected,
	.disconnected = channel_disconnected,
	.recv = channel_recv,
};

static struct bt_l2cap_le_chan channel;

static int channel_accept(struct bt_conn *conn, struct bt_l2cap_server *server,
			  struct bt_l2cap_chan **chan)
{
	if (channel.chan.conn != NULL) {
		return -ENOMEM;
	}
	memset(&channel, 0, sizeof(channel));
	channel.chan.ops = &channel_ops;
	/* Keep every SDU within one PDU, so no reassembly buffer is needed. */
	channel.rx.mtu = BT_L2CAP_SDU_RX_MTU;
	*chan = &channel.chan;
	return 0;
}

/* The link is not encrypted; the application protocol authenticates both sides. */
static struct bt_l2cap_server server = {
	.psm = 0, /* let the stack pick a free one */
	.sec_level = BT_SECURITY_L1,
	.accept = channel_accept,
};

static ssize_t read_psm(struct bt_conn *conn, const struct bt_gatt_attr *attr, void *buf,
			uint16_t len, uint16_t offset)
{
	uint16_t psm = sys_cpu_to_le16(server.psm);

	return bt_gatt_attr_read(conn, attr, buf, len, offset, &psm, sizeof(psm));
}

BT_GATT_SERVICE_DEFINE(car_service,
	BT_GATT_PRIMARY_SERVICE(&uuid_service),
	BT_GATT_CHARACTERISTIC(&uuid_psm.uuid, BT_GATT_CHRC_READ, BT_GATT_PERM_READ, read_psm,
			       NULL, NULL));

static const struct bt_data ad[] = {
	BT_DATA_BYTES(BT_DATA_FLAGS, (BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR)),
	BT_DATA_BYTES(BT_DATA_UUID128_ALL, UUID_SERVICE_VAL),
};

static const struct bt_data sd[] = {
	BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME, sizeof(CONFIG_BT_DEVICE_NAME) - 1),
};

static int advertise(void)
{
	return bt_le_adv_start(BT_LE_ADV_CONN_FAST_1, ad, ARRAY_SIZE(ad), sd, ARRAY_SIZE(sd));
}

static void connected(struct bt_conn *conn, uint8_t err)
{
	if (err != 0) {
		LOG_WRN("Connection failed: 0x%02x", err);
		return;
	}
	LOG_INF("Phone connected");
	board_ui_connected(true);
}

static void disconnected(struct bt_conn *conn, uint8_t reason)
{
	LOG_INF("Phone disconnected: 0x%02x", reason);
	board_ui_connected(false);
}

/* The connection object is free again, so advertising can restart. */
static void recycled(void)
{
	int err = advertise();

	if (err != 0) {
		LOG_ERR("Advertising restart failed: %d", err);
	}
}

BT_CONN_CB_DEFINE(conn_callbacks) = {
	.connected = connected,
	.disconnected = disconnected,
	.recycled = recycled,
};

int ble_start(void)
{
	int err = bt_enable(NULL);

	if (err != 0) {
		return err;
	}
	err = bt_l2cap_server_register(&server);
	if (err != 0) {
		return err;
	}
	LOG_INF("Listening on PSM 0x%04x", server.psm);
	return advertise();
}

int ble_send(const uint8_t *frame, size_t len)
{
	struct net_buf *buf = net_buf_alloc(&tx_pool, K_SECONDS(1));
	int err;

	if (buf == NULL) {
		return -ENOBUFS;
	}
	net_buf_reserve(buf, BT_L2CAP_SDU_CHAN_SEND_RESERVE);
	net_buf_add_mem(buf, frame, len);

	err = bt_l2cap_chan_send(&channel.chan, buf);
	if (err < 0) {
		LOG_WRN("Send failed: %d", err);
		net_buf_unref(buf);
		return err;
	}
	return 0;
}
