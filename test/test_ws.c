// SPDX-License-Identifier: GPL-3.0-only
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <event2/event.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/thread.h>
#include <json-c/json.h>

char *program_argv0 = "test_ws";

/* Include the real ws_thread.c implementation directly so static helpers
 * (ws_receive, ws_read_cb, ws_tx_drain_cb, process_ws_msg, create_ws_bufferevent)
 * are exercised without modifying production visibility. */
#include "../src/ws_thread.c"

static int g_failures = 0;

#define EXPECT_TRUE(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, msg); \
		g_failures++; \
	} \
} while (0)

#define EXPECT_EQ_INT(a, b, msg) do { \
	long long _a = (long long)(a); \
	long long _b = (long long)(b); \
	if (_a != _b) { \
		fprintf(stderr, "FAIL %s:%d: %s (got %lld expected %lld)\n", \
			__FILE__, __LINE__, msg, _a, _b); \
		g_failures++; \
	} \
} while (0)

static void
append_server_frame(struct evbuffer *buf, uint8_t fin, uint8_t opcode,
		    const void *payload, size_t len)
{
	uint8_t b1 = (uint8_t)(((fin ? 1U : 0U) << 7) | (opcode & 0x0FU));
	uint8_t b2 = 0;
	evbuffer_add(buf, &b1, 1);
	if (len < 126) {
		b2 = (uint8_t)len;
		evbuffer_add(buf, &b2, 1);
	} else if (len < 65536) {
		uint16_t len16 = htons((uint16_t)len);
		b2 = 126;
		evbuffer_add(buf, &b2, 1);
		evbuffer_add(buf, &len16, sizeof(len16));
	} else {
		uint64_t len64 = htonll((uint64_t)len);
		b2 = 127;
		evbuffer_add(buf, &b2, 1);
		evbuffer_add(buf, &len64, sizeof(len64));
	}
	if (payload && len > 0) {
		evbuffer_add(buf, payload, len);
	}
}

typedef struct {
	uint8_t opcode;
	bool masked;
	size_t hlen;
	size_t mask_off;
	uint64_t plen;
} ws_frame_hdr_t;

static int
parse_ws_frame_header(struct evbuffer *buf, ws_frame_hdr_t *fh)
{
	size_t avail = evbuffer_get_length(buf);
	if (avail < 2) return 0;

	unsigned char hdr[14];
	size_t peek = avail < sizeof(hdr) ? avail : sizeof(hdr);
	evbuffer_copyout(buf, hdr, peek);

	fh->opcode = hdr[0] & 0x0F;
	fh->masked = !!(hdr[1] & 0x80);
	fh->plen = hdr[1] & 0x7F;
	fh->hlen = 2 + (fh->masked ? 4 : 0);
	fh->mask_off = 2;

	if (fh->plen == 126) {
		fh->hlen += 2;
		fh->mask_off += 2;
		if (avail < fh->hlen) return 0;
		uint16_t l16 = 0;
		memcpy(&l16, hdr + 2, 2);
		fh->plen = ntohs(l16);
	} else if (fh->plen == 127) {
		fh->hlen += 8;
		fh->mask_off += 8;
		if (avail < fh->hlen) return 0;
		uint64_t l64 = 0;
		memcpy(&l64, hdr + 2, 8);
		fh->plen = ntohll(l64);
	}
	return avail >= fh->hlen + fh->plen;
}

static size_t
append_ws_text_payload(const unsigned char *frame, const ws_frame_hdr_t *fh,
                       char *out, size_t out_pos, size_t out_sz)
{
	const unsigned char *mask = fh->masked ? (frame + fh->mask_off) : NULL;
	for (size_t i = 0; i < fh->plen && out_pos + 2 < out_sz; i++) {
		unsigned char c = frame[fh->hlen + i];
		if (mask) c ^= mask[i % 4];
		out[out_pos++] = (char)c;
	}
	if (out_pos + 1 < out_sz) out[out_pos++] = '\n';
	return out_pos;
}

static size_t
decode_client_text_frames(struct evbuffer *buf, char *out, size_t out_sz, size_t *out_count)
{
	size_t count = 0;
	size_t out_pos = 0;
	ws_frame_hdr_t fh;

	while (parse_ws_frame_header(buf, &fh)) {
		unsigned char *frame = malloc(fh.hlen + fh.plen);
		if (!frame) break;
		evbuffer_remove(buf, frame, fh.hlen + fh.plen);

		if (fh.opcode == TEXT_FRAME && fh.plen > 0) {
			out_pos = append_ws_text_payload(frame, &fh, out, out_pos, out_sz);
			count++;
		}
		free(frame);
	}
	out[out_pos] = '\0';
	if (out_count) *out_count = count;
	return out_pos;
}

typedef struct {
	int thread_id;
	int count;
	int ok;
} publish_worker_arg_t;

static void *
publish_worker_fn(void *arg)
{
	publish_worker_arg_t *w = arg;
	w->ok = 0;
	for (int i = 0; i < w->count; i++) {
		char msg[128];
		snprintf(msg, sizeof(msg), "{\"worker\":%d,\"seq\":%d}", w->thread_id, i);
		if (ws_publish_text(msg) == 0) {
			w->ok++;
		}
	}
	return NULL;
}

static void
test_ws_framing_overflow_and_publish(void)
{
	EXPECT_EQ_INT(evthread_use_pthreads(), 0, "evthread_use_pthreads succeeds");

	struct event_base *base = event_base_new();
	EXPECT_TRUE(base != NULL, "event_base_new succeeds");

	struct bufferevent *pair[2] = {NULL, NULL};
	EXPECT_EQ_INT(bufferevent_pair_new(base, BEV_OPT_DEFER_CALLBACKS | BEV_OPT_CLOSE_ON_FREE, pair),
		      0, "bufferevent_pair_new succeeds");

	ws_state.base = base;
	ws_state.current_bev = pair[0];
	ws_state.upgraded = false;
	ws_is_upgraded = 0;
	ws_reconnect_requested = 0;
	ws_state.tx_ev = event_new(base, -1, 0, ws_tx_drain_cb, NULL);
	EXPECT_TRUE(ws_state.tx_ev != NULL, "tx_ev created");

	generate_sec_websocket_key(WS_KEY, sizeof(WS_KEY));
	generate_sec_websocket_accept(WS_KEY, WS_ACCEPT, sizeof(WS_ACCEPT));

	bufferevent_setcb(pair[0], ws_read_cb, NULL, NULL, NULL);
	bufferevent_enable(pair[0], EV_READ | EV_WRITE);
	bufferevent_enable(pair[1], EV_READ | EV_WRITE);

	/* 1. Feed HTTP 101 upgrade + TWO back-to-back WS frames (>1KB total!) in a single buffer */
	struct evbuffer *server_out = bufferevent_get_output(pair[1]);
	evbuffer_add_printf(server_out,
		"HTTP/1.1 101 Switching Protocols\r\n"
		"Upgrade: websocket\r\n"
		"Connection: Upgrade\r\n"
		"Sec-WebSocket-Accept: %s\r\n\r\n", WS_ACCEPT);

	/* Build >1.5KB JSON TEXT_FRAME with missing req_id/unknown op to exercise process_ws_msg + leak check */
	char big_pad[1500];
	memset(big_pad, 'A', sizeof(big_pad) - 1);
	big_pad[sizeof(big_pad) - 1] = '\0';
	char big_json[1700];
	int blen = snprintf(big_json, sizeof(big_json),
			    "{\"op\":\"nonexistent_big_op\",\"pad\":\"%s\"}", big_pad);
	append_server_frame(server_out, 1, TEXT_FRAME, big_json, (size_t)blen);

	/* Second back-to-back frame in same buffer + continuation frame */
	const char *frag2 = "cont_ignored";
	const char *second_json = "{\"op\":\"no_such_second_op\"}";
	append_server_frame(server_out, 1, TEXT_FRAME, second_json, strlen(second_json));
	append_server_frame(server_out, 1, 0x00, frag2, strlen(frag2));

	/* Also PING frame -> should trigger PONG */
	append_server_frame(server_out, 1, PING_FRAME, "hi", 2);

	for (int i = 0; i < 6; i++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
		usleep(2000);
	}

	EXPECT_TRUE(ws_state.upgraded, "ws upgraded dynamically from HTTP 101");
	EXPECT_EQ_INT(ws_is_upgraded, 1, "ws_is_upgraded set");
	EXPECT_EQ_INT(ws_reconnect_requested, 0, ">1KB and multi-frame buffer handled cleanly without reconnect");

	/* Drain any connect/pong frames emitted by client */
	struct evbuffer *server_in = bufferevent_get_input(pair[1]);
	evbuffer_drain(server_in, evbuffer_get_length(server_in));

	/* 2. Concurrent multi-thread ws_publish_text() queue + event wakeup */
	pthread_t tids[4];
	publish_worker_arg_t args[4];
	for (int t = 0; t < 4; t++) {
		args[t].thread_id = t;
		args[t].count = 10;
		args[t].ok = 0;
		pthread_create(&tids[t], NULL, publish_worker_fn, &args[t]);
	}
	for (int i = 0; i < 12; i++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
		usleep(3000);
	}
	for (int t = 0; t < 4; t++) {
		pthread_join(tids[t], NULL);
		EXPECT_EQ_INT(args[t].ok, 10, "worker queued all 10 ws_publish_text messages");
	}
	for (int i = 0; i < 10; i++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
		usleep(2000);
	}

	char decoded[8192];
	size_t frame_count = 0;
	decode_client_text_frames(server_in, decoded, sizeof(decoded), &frame_count);
	EXPECT_EQ_INT((long long)frame_count, 40, "all 40 cross-thread ws_publish_text messages sent cleanly");
	EXPECT_TRUE(strstr(decoded, "\"worker\":3,\"seq\":9") != NULL, "published payload intact");

	/* 2b. Downlink message without 'op' (e.g. legacy 'type'-only) MUST return 400 error */
	process_ws_msg(pair[0], "{\"type\":\"get_status\",\"req_id\":99}");
	for (int i = 0; i < 4; i++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
	}
	char err_decoded[2048];
	size_t err_frames = 0;
	decode_client_text_frames(server_in, err_decoded, sizeof(err_decoded), &err_frames);
	EXPECT_EQ_INT((long long)err_frames, 1, "missing-op downlink message emits 1 error frame");
	EXPECT_TRUE(strstr(err_decoded, "Missing 'op' field") != NULL &&
		    strstr(err_decoded, "400") != NULL,
		    "missing-op downlink message returns code 400 error");

	/* 3. RFC 6455: Control frame with payload length 126 MUST be rejected with 1002 + reconnect */
	ws_reconnect_requested = 0;
	unsigned char bad_ctrl[2 + 2] = { 0x89, 126, 0x00, 0x7E }; /* PING with len=126 */
	evbuffer_add(server_out, bad_ctrl, sizeof(bad_ctrl));
	for (int i = 0; i < 4; i++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
		usleep(2000);
	}
	EXPECT_EQ_INT(ws_reconnect_requested, 1, "control frame >125 rejected");

	/* 4. Overflow-safe 64-bit frame length check (MSB set / 0xFFFFFFFFFFFFFFFF) in ws_receive & ws_read_cb */
	ws_reconnect_requested = 0;
	unsigned char huge_hdr[10] = { 0x81, 127, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
	ssize_t rx = ws_receive(pair[0], huge_hdr, sizeof(huge_hdr));
	EXPECT_EQ_INT(rx, -1, "ws_receive rejects 0xFFFFFFFFFFFFFFFF frame length without overflow");

	ws_reconnect_requested = 0;
	evbuffer_add(server_out, huge_hdr, sizeof(huge_hdr));
	for (int i = 0; i < 4; i++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
		usleep(2000);
	}
	EXPECT_EQ_INT(ws_reconnect_requested, 1, "ws_read_cb rejects MSB-set 64-bit frame length");

	/* 5. Length exceeding WS_MAX_FRAME_PAYLOAD (e.g. 2MB) rejected cleanly without huge malloc */
	ws_reconnect_requested = 0;
	unsigned char overmax_hdr[10] = { 0x81, 127, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00 };
	rx = ws_receive(pair[0], overmax_hdr, sizeof(overmax_hdr));
	EXPECT_EQ_INT(rx, -1, "ws_receive rejects frame > WS_MAX_FRAME_PAYLOAD");

	/* Clean teardown for LSan */
	bufferevent_free(pair[1]);
	cleanup_ws_connection(); /* frees ws_state.current_bev (pair[0]), timers, tx queue */
	if (ws_state.tx_ev) {
		event_free(ws_state.tx_ev);
		ws_state.tx_ev = NULL;
	}
	if (ws_state.control_ev) {
		event_free(ws_state.control_ev);
		ws_state.control_ev = NULL;
	}
	event_base_free(base);
	ws_state.base = NULL;
}

int
main(void)
{
	config_init();
	debugconf.debuglevel = LOG_CRIT;
	debugconf.log_stderr = 0;
	debugconf.log_syslog = 0;
	client_list_init();
	offline_client_list_init();

	test_ws_framing_overflow_and_publish();

	if (g_failures > 0) {
		fprintf(stderr, "test_ws FAILED (%d failures)\n", g_failures);
		return 1;
	}
	printf("test_ws passed\n");
	return 0;
}
