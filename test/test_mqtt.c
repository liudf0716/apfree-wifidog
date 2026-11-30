// SPDX-License-Identifier: GPL-3.0-only
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include <mosquitto.h>
#include <json-c/json.h>

char *program_argv0 = "test_mqtt";

#include "../src/mqtt_thread.c"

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

static char g_last_pub_payload[2048];
static int g_pub_count = 0;
static int g_tls_set_calls = 0;
static char g_last_cafile[256];
static int g_tls_insecure_calls = 0;
static bool g_last_tls_insecure = true;

int __wrap_mosquitto_publish(struct mosquitto *mosq, int *mid, const char *topic,
			     int payloadlen, const void *payload, int qos, bool retain);
int __wrap_mosquitto_tls_set(struct mosquitto *mosq, const char *cafile, const char *capath,
			     const char *certfile, const char *keyfile,
			     int (*pw_callback)(char *, int, int, void *));
int __wrap_mosquitto_tls_insecure_set(struct mosquitto *mosq, bool value);
int __wrap_mosquitto_connect_async(struct mosquitto *mosq, const char *host, int port, int keepalive);
int __wrap_mosquitto_loop_start(struct mosquitto *mosq);
int __wrap_mosquitto_loop_forever(struct mosquitto *mosq, int timeout, int max_packets);

int
__wrap_mosquitto_publish(struct mosquitto *mosq, int *mid, const char *topic,
			 int payloadlen, const void *payload, int qos, bool retain)
{
	(void)mosq; (void)mid; (void)topic; (void)qos; (void)retain;
	g_pub_count++;
	size_t n = (payloadlen > 0) ? (size_t)payloadlen : 0;
	if (n >= sizeof(g_last_pub_payload))
		n = sizeof(g_last_pub_payload) - 1;
	if (payload && n > 0)
		memcpy(g_last_pub_payload, payload, n);
	g_last_pub_payload[n] = '\0';
	return MOSQ_ERR_SUCCESS;
}

int
__wrap_mosquitto_tls_set(struct mosquitto *mosq, const char *cafile, const char *capath,
			 const char *certfile, const char *keyfile,
			 int (*pw_callback)(char *, int, int, void *))
{
	(void)mosq; (void)capath; (void)certfile; (void)keyfile; (void)pw_callback;
	g_tls_set_calls++;
	snprintf(g_last_cafile, sizeof(g_last_cafile), "%s", cafile ? cafile : "");
	return MOSQ_ERR_SUCCESS;
}

int
__wrap_mosquitto_tls_insecure_set(struct mosquitto *mosq, bool value)
{
	(void)mosq;
	g_tls_insecure_calls++;
	g_last_tls_insecure = value;
	return MOSQ_ERR_SUCCESS;
}

int
__wrap_mosquitto_connect_async(struct mosquitto *mosq, const char *host, int port, int keepalive)
{
	(void)mosq; (void)host; (void)port; (void)keepalive;
	return MOSQ_ERR_SUCCESS;
}

int
__wrap_mosquitto_loop_start(struct mosquitto *mosq)
{
	(void)mosq;
	/* Force fallback to mosquitto_loop_forever which returns immediately in test */
	return MOSQ_ERR_ERRNO;
}

int
__wrap_mosquitto_loop_forever(struct mosquitto *mosq, int timeout, int max_packets)
{
	(void)mosq; (void)timeout; (void)max_packets;
	return MOSQ_ERR_SUCCESS;
}

static void
test_mqtt_uaf_and_leaks(void)
{
	s_config *cfg = config_get_config();
	cfg->device_id = safe_strdup("test-dev-01");

	/* Invalid JSON */
	g_pub_count = 0;
	process_mqtt_request((struct mosquitto *)(uintptr_t)0x1, "{not valid json", cfg);
	EXPECT_EQ_INT(g_pub_count, 1, "invalid JSON triggers error response");
	EXPECT_TRUE(strstr(g_last_pub_payload, "Invalid JSON request") != NULL, "error msg present");

	/* Missing req_id */
	g_pub_count = 0;
	process_mqtt_request((struct mosquitto *)(uintptr_t)0x1, "{\"op\":\"unknown\"}", cfg);
	EXPECT_EQ_INT(g_pub_count, 1, "missing req_id triggers error response");
	EXPECT_TRUE(strstr(g_last_pub_payload, "Missing req_id") != NULL, "missing req_id msg");

	/* Valid req_id + missing op -> previously freed json_request before jo_req_id if UAF */
	g_pub_count = 0;
	memset(g_last_pub_payload, 0, sizeof(g_last_pub_payload));
	process_mqtt_request((struct mosquitto *)(uintptr_t)0x1, "{\"req_id\":\"req-42\"}", cfg);
	EXPECT_EQ_INT(g_pub_count, 1, "missing op sends error response");
	EXPECT_TRUE(strstr(g_last_pub_payload, "\"req_id\"") != NULL &&
		    strstr(g_last_pub_payload, "req-42") != NULL,
		    "jo_req_id valid without UAF in missing op");

	/* Valid req_id + non-string op */
	g_pub_count = 0;
	memset(g_last_pub_payload, 0, sizeof(g_last_pub_payload));
	process_mqtt_request((struct mosquitto *)(uintptr_t)0x1, "{\"req_id\":99,\"op\":123}", cfg);
	EXPECT_EQ_INT(g_pub_count, 1, "invalid op sends error response");
	EXPECT_TRUE(strstr(g_last_pub_payload, "99") != NULL, "numeric req_id preserved");

	/* Unknown operation -> MUST send error response BEFORE freeing json_request (jo_req_id UAF fix) */
	g_pub_count = 0;
	memset(g_last_pub_payload, 0, sizeof(g_last_pub_payload));
	process_mqtt_request((struct mosquitto *)(uintptr_t)0x1,
			     "{\"req_id\":\"uaf-check-777\",\"op\":\"completely_unknown_op\"}", cfg);
	EXPECT_EQ_INT(g_pub_count, 1, "unknown op sends error response");
	EXPECT_TRUE(strstr(g_last_pub_payload, "uaf-check-777") != NULL &&
		    strstr(g_last_pub_payload, "completely_unknown_op") != NULL,
		    "jo_req_id intact and no UAF on unknown operation");

	/* Valid req_id + numeric test directly through send_mqtt_error_response (zero json_object_put leak) */
	json_object *rid = json_object_new_string("direct-err-1");
	g_pub_count = 0;
	send_mqtt_error_response((struct mosquitto *)(uintptr_t)0x1, rid, 400, "Bad", "test_op");
	EXPECT_EQ_INT(g_pub_count, 1, "direct send_mqtt_error_response publishes once");
	json_object_put(rid);

	free(cfg->device_id);
	cfg->device_id = NULL;
}

static void
test_mqtt_tls_verification_config(void)
{
	s_config *cfg = config_get_config();
	t_mqtt_server srv;
	memset(&srv, 0, sizeof(srv));
	srv.hostname = "127.0.0.1";
	srv.port = 8883;
	srv.use_ssl = 1;
	srv.cafile = "/etc/ssl/certs/ca-certificates.crt";
	cfg->mqtt_server = &srv;
	cfg->device_id = safe_strdup("mqtt-tls-dev");

	/* Default tls_insecure = 0 -> verified */
	cfg->tls_insecure = 0;
	g_tls_set_calls = 0;
	g_tls_insecure_calls = 0;
	g_last_tls_insecure = true;
	thread_mqtt(cfg);
	EXPECT_EQ_INT(g_tls_set_calls, 1, "mosquitto_tls_set called for MQTTS");
	EXPECT_EQ_INT(g_tls_insecure_calls, 1, "mosquitto_tls_insecure_set called");
	EXPECT_TRUE(g_last_tls_insecure == false, "MQTTS enforces certificate verification by default (insecure=false)");

	/* Explicit tls_insecure = 1 -> compat bypass */
	cfg->tls_insecure = 1;
	g_tls_set_calls = 0;
	g_tls_insecure_calls = 0;
	g_last_tls_insecure = false;
	thread_mqtt(cfg);
	EXPECT_EQ_INT(g_tls_set_calls, 1, "mosquitto_tls_set called with tls_insecure=1");
	EXPECT_TRUE(g_last_tls_insecure == true, "MQTTS propagates tls_insecure=1");

	cfg->tls_insecure = 0;
	cfg->mqtt_server = NULL;
	free(cfg->device_id);
	cfg->device_id = NULL;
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

	test_mqtt_uaf_and_leaks();
	test_mqtt_tls_verification_config();

	if (g_failures > 0) {
		fprintf(stderr, "test_mqtt FAILED (%d failures)\n", g_failures);
		return 1;
	}
	printf("test_mqtt passed\n");
	return 0;
}
