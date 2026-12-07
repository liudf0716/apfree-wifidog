// SPDX-License-Identifier: GPL-3.0-only
/*
 * test_protocol_contracts.c - Mechanical contract tests for API routing/ACL,
 * downlink/uplink JSON envelopes, counters_v2 t_authcode semantics,
 * portal_ticket / auth / shell / firmware_upgrade security gates, and
 * captive_domain_map DNS wire encoding.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nf_tables.h>
#include <libmnl/libmnl.h>
#include <json-c/json.h>

#include "../src/common.h"
#include "../src/conf.h"
#include "../src/debug.h"
#include "../src/safe.h"
#include "../src/util.h"
#include "../src/wd_util.h"
#include "../src/auth.h"
#include "../src/centralserver.h"
#include "../src/client_list.h"
#include "../src/firewall.h"
#include "../src/fw_nft.h"
#include "../src/long_conn.h"
#include "../src/portal_ticket.h"
#include "../src/api_handlers.h"
#include "../src/api_handlers_internal.h"
#include "../src/dns_snoop.h"
#include "../src/uci_helper.h"
#include "../src/wdctlx_thread.h"
#include "aw_bpf_compat.h"

#ifdef HAVE_LIBBPF
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#else
#define BPF_ANY   0
#define BPF_EXIST 2
#endif

char *program_argv0 = "test_protocol_contracts";

static int g_failures = 0;

#define EXPECT_TRUE(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
		g_failures++; \
	} \
} while (0)

#define EXPECT_EQ_INT(a, b, msg) do { \
	long long _a = (long long)(a); \
	long long _b = (long long)(b); \
	if (_a != _b) { \
		fprintf(stderr, "FAIL %s:%d: %s (got %lld expected %lld)\n", \
			__FILE__, __LINE__, (msg), _a, _b); \
		g_failures++; \
	} \
} while (0)

#define EXPECT_STREQ(a, b, msg) do { \
	const char *_sa = (a); \
	const char *_sb = (b); \
	if (!_sa || !_sb || strcmp(_sa, _sb) != 0) { \
		fprintf(stderr, "FAIL %s:%d: %s (got '%s' expected '%s')\n", \
			__FILE__, __LINE__, (msg), _sa ? _sa : "(null)", _sb ? _sb : "(null)"); \
		g_failures++; \
	} \
} while (0)

/* ============================================================================
 * Host-isolation --wrap stubs (nft, aw-bpfctl, uci, netlink mnl, bpf maps)
 * ============================================================================ */

extern int __real_execvp(const char *file, char *const argv[]);
extern FILE *__real_popen(const char *command, const char *type);
extern FILE *__real_fopen(const char *pathname, const char *mode);
extern void __real_termination_handler(int s);

int __wrap_execvp(const char *file, char *const argv[]);
FILE *__wrap_popen(const char *command, const char *type);
FILE *__wrap_fopen(const char *pathname, const char *mode);
void __wrap_termination_handler(int s);

int __wrap_uci_open_package(const char *p, struct uci_context **ctx_out, struct uci_package **pkg_out);
void __wrap_uci_close_package(struct uci_context *c, struct uci_package *p);
int __wrap_uci_set_config_path_staged(const char *c, const char *v);
int __wrap_uci_commit_package_by_name(const char *p);
int __wrap_uci_get_value(const char *p, const char *s, const char *o, char *v, int len);
int __wrap_uci_set_value(const char *p, const char *s, const char *o, const char *v);
int __wrap_uci_del_value(const char *p, const char *s, const char *o);
int __wrap_uci_add_list_value(const char *p, const char *s, const char *o, const char *v);
int __wrap_uci_del_list_option(const char *p, const char *s, const char *o);

struct mnl_socket *__wrap_mnl_socket_open(int bus);
int __wrap_mnl_socket_bind(struct mnl_socket *nl, unsigned int groups, pid_t pid);
ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *req, size_t siz);
ssize_t __wrap_mnl_socket_recvfrom(const struct mnl_socket *nl, void *buf, size_t siz);
int __wrap_mnl_socket_close(struct mnl_socket *nl);

static uint32_t g_last_nlh_seq = 0;
static char g_nft_capture_path[256] = {0};

static int g_uci_race_check_enabled = 0;
static int g_uci_active_writers = 0;
static int g_uci_max_concurrent = 0;
static pthread_mutex_t g_mock_uci_state_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_mock_uci_trusted_macs[64][24];
static size_t g_mock_uci_trusted_macs_count = 0;

static void
uci_mock_enter_writer(void)
{
	if (!g_uci_race_check_enabled)
		return;
	int cur = __atomic_add_fetch(&g_uci_active_writers, 1, __ATOMIC_SEQ_CST);
	int prev_max = __atomic_load_n(&g_uci_max_concurrent, __ATOMIC_SEQ_CST);
	while (cur > prev_max &&
	       !__atomic_compare_exchange_n(&g_uci_max_concurrent, &prev_max, cur,
					    false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
	}
	usleep(100);
}

static void
uci_mock_leave_writer(void)
{
	if (!g_uci_race_check_enabled)
		return;
	__atomic_sub_fetch(&g_uci_active_writers, 1, __ATOMIC_SEQ_CST);
}

int
__wrap_execvp(const char *file, char *const argv[])
{
	if (!file)
		_exit(127);
	if (strcmp(file, "nft") == 0) {
		if (g_nft_capture_path[0] != '\0') {
			FILE *fp = __real_fopen(g_nft_capture_path, "a");
			if (fp) {
				if (argv && argv[1] && strcmp(argv[1], "-f") == 0 &&
				    argv[2] && strcmp(argv[2], "-") != 0) {
					FILE *in = __real_fopen(argv[2], "r");
					if (in) {
						char buf[512];
						size_t n;
						while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
							fwrite(buf, 1, n, fp);
						fclose(in);
					}
				} else {
					char buf[512];
					ssize_t n;
					while ((n = read(STDIN_FILENO, buf, sizeof(buf))) > 0)
						fwrite(buf, 1, (size_t)n, fp);
				}
				fwrite("\n---NFT_BATCH_END---\n", 1, 21, fp);
				fclose(fp);
			}
		} else {
			char sink[512];
			while (read(STDIN_FILENO, sink, sizeof(sink)) > 0) {
			}
		}
		_exit(0);
	}
	if (strcmp(file, "aw-bpfctl") == 0 || strcmp(file, "uci") == 0) {
		char sink[512];
		while (read(STDIN_FILENO, sink, sizeof(sink)) > 0) {
		}
		_exit(0);
	}
	if (strcmp(file, "/bin/sh") == 0 || strcmp(file, "sh") == 0 ||
	    strcmp(file, "/bin/true") == 0 || strcmp(file, "true") == 0) {
		return __real_execvp(file, argv);
	}
	_exit(126);
}

FILE *
__wrap_popen(const char *command, const char *type)
{
	(void)type;
	if (command && strncmp(command, "nft -j ", 7) == 0) {
		static const char empty_nft[] = "{\"nftables\":[]}";
		return fmemopen((void *)empty_nft, strlen(empty_nft), "r");
	}
	return NULL;
}

FILE *
__wrap_fopen(const char *pathname, const char *mode)
{
	if (pathname && strcmp(pathname, "/etc/openwrt_version") == 0 && mode && mode[0] == 'r') {
		static const char ver[] = "23.05.0\n";
		return fmemopen((void *)ver, strlen(ver), "r");
	}
	if (pathname && strncmp(pathname, "/etc/client_snapshot", 20) == 0) {
		return NULL;
	}
	return __real_fopen(pathname, mode);
}

void
__wrap_termination_handler(int s)
{
	(void)s;
	fprintf(stderr, "FATAL: unexpected termination_handler() call\n");
	abort();
}

int __wrap_uci_open_package(const char *p, struct uci_context **ctx_out, struct uci_package **pkg_out)
{
	(void)p;
	if (ctx_out) *ctx_out = NULL;
	if (pkg_out) *pkg_out = NULL;
	return -1;
}
void __wrap_uci_close_package(struct uci_context *c, struct uci_package *p) { (void)c; (void)p; }
int __wrap_uci_set_config_path_staged(const char *c, const char *v) { (void)c; (void)v; return 0; }
int __wrap_uci_commit_package_by_name(const char *p) { (void)p; return 0; }
int __wrap_uci_get_value(const char *p, const char *s, const char *o, char *v, int len)
{
	(void)p; (void)s; (void)o; (void)v; (void)len;
	return -1;
}
int __wrap_uci_set_value(const char *p, const char *s, const char *o, const char *v)
{
	(void)p; (void)s; (void)o; (void)v;
	uci_mock_enter_writer();
	uci_mock_leave_writer();
	return 0;
}
int __wrap_uci_del_value(const char *p, const char *s, const char *o)
{
	(void)p; (void)s; (void)o;
	uci_mock_enter_writer();
	uci_mock_leave_writer();
	return 0;
}
int __wrap_uci_add_list_value(const char *p, const char *s, const char *o, const char *v)
{
	(void)p; (void)s;
	uci_mock_enter_writer();
	if (o && strcmp(o, "trusted_macs") == 0 && v) {
		pthread_mutex_lock(&g_mock_uci_state_lock);
		if (g_mock_uci_trusted_macs_count < 64) {
			snprintf(g_mock_uci_trusted_macs[g_mock_uci_trusted_macs_count],
				 sizeof(g_mock_uci_trusted_macs[0]), "%s", v);
			g_mock_uci_trusted_macs_count++;
		}
		pthread_mutex_unlock(&g_mock_uci_state_lock);
	}
	uci_mock_leave_writer();
	return 0;
}
int __wrap_uci_del_list_option(const char *p, const char *s, const char *o)
{
	(void)p; (void)s;
	uci_mock_enter_writer();
	if (o && strcmp(o, "trusted_macs") == 0) {
		pthread_mutex_lock(&g_mock_uci_state_lock);
		g_mock_uci_trusted_macs_count = 0;
		pthread_mutex_unlock(&g_mock_uci_state_lock);
	}
	uci_mock_leave_writer();
	return 0;
}

struct mnl_socket *
__wrap_mnl_socket_open(int bus)
{
	(void)bus;
	return (struct mnl_socket *)(uintptr_t)0xCAFE;
}
int
__wrap_mnl_socket_bind(struct mnl_socket *nl, unsigned int groups, pid_t pid)
{
	(void)nl; (void)groups; (void)pid;
	return 0;
}
ssize_t
__wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *req, size_t siz)
{
	(void)nl;
	if (req && siz >= sizeof(struct nlmsghdr)) {
		const struct nlmsghdr *nlh = req;
		g_last_nlh_seq = nlh->nlmsg_seq;
	}
	return (ssize_t)siz;
}
ssize_t
__wrap_mnl_socket_recvfrom(const struct mnl_socket *nl, void *buf, size_t siz)
{
	(void)nl;
	struct nlmsghdr *nlh = buf;
	memset(nlh, 0, sizeof(*nlh));
	nlh->nlmsg_len = NLMSG_HDRLEN;
	nlh->nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE;
	nlh->nlmsg_seq = g_last_nlh_seq;
	return (ssize_t)(siz > nlh->nlmsg_len ? nlh->nlmsg_len : siz);
}
int
__wrap_mnl_socket_close(struct mnl_socket *nl)
{
	(void)nl;
	return 0;
}

#ifdef HAVE_LIBBPF
static int g_bpf_captive_mock = 0;
static char g_last_captive_key[64];
static uint32_t g_last_captive_ip = 0;
static uint8_t g_last_captive_learned = 0;
static __u64 g_last_captive_flags = 0;

int __wrap_bpf_obj_get(const char *pathname);
int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags);
int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value);
int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next_key);
int __wrap_libbpf_num_possible_cpus(void);

int
__wrap_bpf_obj_get(const char *pathname)
{
	if (g_bpf_captive_mock && pathname && strstr(pathname, "captive_domain_map")) {
		return open("/dev/null", O_RDONLY);
	}
	errno = ENOENT;
	return -1;
}

int
__wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
	if (!g_bpf_captive_mock || fd < 0) {
		errno = ENOENT;
		return -1;
	}
	if (key) {
		memcpy(g_last_captive_key, key, sizeof(g_last_captive_key));
	}
	if (value) {
		memcpy(&g_last_captive_ip, value, sizeof(uint32_t));
		memcpy(&g_last_captive_learned, (const unsigned char *)value + 4, sizeof(uint8_t));
	}
	g_last_captive_flags = flags;
	return 0;
}

int
__wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	(void)fd; (void)key; (void)value;
	errno = ENOENT;
	return -1;
}

int
__wrap_bpf_map_get_next_key(int fd, const void *key, void *next_key)
{
	(void)fd; (void)key; (void)next_key;
	errno = ENOENT;
	return -1;
}

int
__wrap_libbpf_num_possible_cpus(void)
{
	return 2;
}
#endif

/* ============================================================================
 * Mock API transport helper
 * ============================================================================ */

static char g_resp_buf[16384];

static int
capture_send_cb(api_transport_context_t *transport, const char *message, size_t length)
{
	(void)transport;
	size_t n = length < sizeof(g_resp_buf) - 1 ? length : sizeof(g_resp_buf) - 1;
	memcpy(g_resp_buf, message, n);
	g_resp_buf[n] = '\0';
	return 0;
}

static void
init_mock_transport(api_transport_context_t *t, json_object *req_id)
{
	memset(t, 0, sizeof(*t));
	t->send_response = capture_send_cb;
	t->protocol_name = "test";
	t->req_id = req_id ? json_object_get(req_id) : NULL;
	g_resp_buf[0] = '\0';
}

static void
reset_mock_transport(api_transport_context_t *t)
{
	if (t->req_id) {
		json_object_put(t->req_id);
		t->req_id = NULL;
	}
}

/* ============================================================================
 * 1. General API Route & ACL Invariant Audit (extensible for new routes)
 * ============================================================================ */

static bool
route_requires_privileged_acl(const char *name)
{
	if (!name)
		return false;

	/* set_privileged_ops is the secret-authenticated gatekeeper itself */
	if (strcmp(name, "set_privileged_ops") == 0)
		return false;

	/* Portal domain lists are synced dynamically by cloud portal controller */
	if (strcmp(name, "sync_trusted_domain") == 0 ||
	    strcmp(name, "sync_trusted_wildcard_domains") == 0)
		return false;

	/* Read-only BPF telemetry queries */
	if (strcmp(name, "bpf_json") == 0)
		return false;

	if (strncmp(name, "set_", 4) == 0 ||
	    strncmp(name, "delete_", 7) == 0 ||
	    strncmp(name, "unset_", 6) == 0 ||
	    strncmp(name, "update_", 7) == 0 ||
	    strncmp(name, "generate_", 9) == 0 ||
	    strncmp(name, "reboot", 6) == 0 ||
	    strncmp(name, "lock_", 5) == 0 ||
	    strncmp(name, "bpf_", 4) == 0 ||
	    strncmp(name, "qos_monitor_", 12) == 0 ||
	    strncmp(name, "qos_rule_update_", 16) == 0 ||
	    strncmp(name, "qos_update_all_", 15) == 0 ||
	    strncmp(name, "sync_", 5) == 0 ||
	    strcmp(name, "firmware_upgrade") == 0 ||
	    strcmp(name, "ota") == 0 ||
	    strcmp(name, "shell") == 0 ||
	    strcmp(name, "tmp_pass") == 0) {
		return true;
	}

	return false;
}

static bool
route_must_be_normal_acl(const char *name)
{
	if (!name)
		return false;
	return strncmp(name, "get_", 4) == 0 ||
	       strncmp(name, "qos_get_", 8) == 0 ||
	       strcmp(name, "scan_wifi") == 0 ||
	       strcmp(name, "set_privileged_ops") == 0 ||
	       strcmp(name, "auth") == 0 ||
	       strcmp(name, "kickoff") == 0 ||
	       strcmp(name, "gateway_heartbeat") == 0;
}

static void
test_route_table_and_acl_contracts(void)
{
	const api_route_entry_t *routes = api_get_routes();
	EXPECT_TRUE(routes != NULL, "api_get_routes() non-NULL");
	if (!routes)
		return;

	size_t count = 0;
	for (const api_route_entry_t *r = routes; r->name != NULL; r++) {
		EXPECT_TRUE(r->name[0] != '\0', "route name non-empty");
		EXPECT_TRUE(r->handler != NULL, "route handler non-NULL");

		for (const api_route_entry_t *prev = routes; prev < r; prev++) {
			if (strcmp(prev->name, r->name) == 0) {
				fprintf(stderr, "FAIL: duplicate API route '%s'\n", r->name);
				g_failures++;
			}
		}

		if (route_requires_privileged_acl(r->name) && r->acl != API_ACL_PRIVILEGED) {
			fprintf(stderr, "FAIL: mutating route '%s' must have API_ACL_PRIVILEGED\n", r->name);
			g_failures++;
		}
		if (route_must_be_normal_acl(r->name) && r->acl != API_ACL_NORMAL) {
			fprintf(stderr, "FAIL: query/normal route '%s' must have API_ACL_NORMAL\n", r->name);
			g_failures++;
		}
		count++;
	}

	/* Minimum baseline without hardcoding exact count so new routes may be added */
	EXPECT_TRUE(count >= 50, "api_routes contains at least baseline route set");
}

/* ============================================================================
 * 2. Downlink ACL Gate, Envelope, set_privileged_ops, and Uplink Report Schema
 * ============================================================================ */

static void
setup_test_gateway_config(void)
{
	s_config *cfg = config_get_config();
	free(cfg->device_id);
	cfg->device_id = safe_strdup("DEV-CONTRACT-01");
	free(cfg->arp_table_path);
	cfg->arp_table_path = safe_strdup("/nonexistent/proc_net_arp");
	cfg->checkinterval = 60;
	cfg->clienttimeout = 5;
	cfg->enable_privileged_ops = 0;
	cfg->enable_remote_shell = 0;
	cfg->disable_portal_auth = 0;
	cfg->auth_server_mode = AUTH_MODE_CLOUD;

	if (!cfg->gateway_settings) {
		t_gateway_setting *gw = safe_malloc(sizeof(t_gateway_setting));
		memset(gw, 0, sizeof(*gw));
		gw->gw_id = safe_strdup("gw0");
		gw->gw_interface = safe_strdup("br-lan");
		gw->gw_address_v4 = safe_strdup("192.168.1.1");
		gw->gw_channel = safe_strdup("apfree");
		gw->auth_mode = 1;
		cfg->gateway_settings = gw;
	}
	if (!cfg->auth_servers) {
		t_auth_serv *as = safe_malloc(sizeof(t_auth_serv));
		memset(as, 0, sizeof(*as));
		as->authserv_hostname = safe_strdup("auth.example.test");
		as->authserv_path = safe_strdup("/wifidog/");
		as->authserv_http_port = 80;
		as->authserv_ssl_port = 443;
		cfg->auth_servers = as;
	}
}

static void
test_envelopes_and_privileged_ops_gate(void)
{
	s_config *cfg = config_get_config();
	api_transport_context_t t;
	json_object *rid = json_object_new_int(4242);

	/* Unknown op returns false */
	init_mock_transport(&t, rid);
	json_object *empty_req = json_object_new_object();
	EXPECT_TRUE(!api_dispatch_request("unknown_nonexistent_op", empty_req, &t),
		    "unknown op returns false");
	reset_mock_transport(&t);

	/* Privileged route blocked when enable_privileged_ops == 0 */
	cfg->enable_privileged_ops = 0;
	init_mock_transport(&t, rid);
	EXPECT_TRUE(api_dispatch_request("reboot_device", empty_req, &t),
		    "privileged op matched and intercepted by ACL gate");
	json_object *env = json_tokener_parse(g_resp_buf);
	EXPECT_TRUE(env != NULL, "ACL rejection emits valid JSON envelope");
	if (env) {
		json_object *j_rid = NULL, *j_resp = NULL, *j_data = NULL, *j_type = NULL, *j_code = NULL;
		EXPECT_TRUE(json_object_object_get_ex(env, "req_id", &j_rid) &&
			    json_object_get_int(j_rid) == 4242, "req_id echoed on ACL rejection");
		EXPECT_TRUE(json_object_object_get_ex(env, "response", &j_resp) &&
			    strcmp(json_object_get_string(j_resp), "200") == 0,
			    "outer envelope response is '200'");
		EXPECT_TRUE(json_object_object_get_ex(env, "data", &j_data), "outer envelope has data");
		if (j_data) {
			EXPECT_TRUE(json_object_object_get_ex(j_data, "type", &j_type) &&
				    strcmp(json_object_get_string(j_type), "acl_denied") == 0,
				    "inner data.type == acl_denied");
			EXPECT_TRUE(json_object_object_get_ex(j_data, "code", &j_code) &&
				    json_object_get_int(j_code) == 1003,
				    "inner data.code == 1003");
		}
		json_object_put(env);
	}
	reset_mock_transport(&t);
	json_object_put(empty_req);

	/* set_privileged_ops requires matching PrivilegedOpsSecret to enable */
	free(cfg->privileged_ops_secret);
	cfg->privileged_ops_secret = safe_strdup("topsecret-local-key");

	json_object *bad_priv = json_tokener_parse("{\"enable\":true,\"secret\":\"wrong\"}");
	init_mock_transport(&t, rid);
	EXPECT_TRUE(api_dispatch_request("set_privileged_ops", bad_priv, &t), "dispatch set_privileged_ops");
	EXPECT_EQ_INT(cfg->enable_privileged_ops, 0, "wrong secret keeps enable_privileged_ops == 0");
	reset_mock_transport(&t);
	json_object_put(bad_priv);

	json_object *good_priv = json_tokener_parse("{\"enable\":true,\"secret\":\"topsecret-local-key\"}");
	init_mock_transport(&t, rid);
	EXPECT_TRUE(api_dispatch_request("set_privileged_ops", good_priv, &t), "dispatch set_privileged_ops valid");
	EXPECT_EQ_INT(cfg->enable_privileged_ops, 1, "matching secret enables enable_privileged_ops == 1");
	reset_mock_transport(&t);
	json_object_put(good_priv);

	json_object *off_priv = json_tokener_parse("{\"enable\":false}");
	init_mock_transport(&t, rid);
	EXPECT_TRUE(api_dispatch_request("set_privileged_ops", off_priv, &t), "dispatch disable privileged_ops");
	EXPECT_EQ_INT(cfg->enable_privileged_ops, 0, "disable without secret succeeds");
	reset_mock_transport(&t);
	json_object_put(off_priv);
	json_object_put(rid);

	/* Uplink connect & heartbeat report envelopes */
	json_object *j_conn = build_gateway_report_message("connect");
	EXPECT_TRUE(j_conn != NULL, "build_gateway_report_message(connect)");
	if (j_conn) {
		json_object *f = NULL;
		EXPECT_TRUE(json_object_object_get_ex(j_conn, "op", &f) &&
			    strcmp(json_object_get_string(f), "connect") == 0, "connect.op");
		EXPECT_TRUE(json_object_object_get_ex(j_conn, "device_id", &f) &&
			    strcmp(json_object_get_string(f), "DEV-CONTRACT-01") == 0, "connect.device_id");
		EXPECT_TRUE(json_object_object_get_ex(j_conn, "mode", &f) &&
			    json_object_get_int(f) == AUTH_MODE_CLOUD, "connect.mode == 0");
		EXPECT_TRUE(json_object_object_get_ex(j_conn, "gateway", &f) &&
			    json_object_is_type(f, json_type_array) &&
			    json_object_array_length(f) >= 1, "connect.gateway non-empty array");
		EXPECT_TRUE(!json_object_object_get_ex(j_conn, "sys_info", &f),
			    "connect omits sys_info");
		json_object_put(j_conn);
	}

	json_object *j_hb = build_gateway_report_message("heartbeat");
	EXPECT_TRUE(j_hb != NULL, "build_gateway_report_message(heartbeat)");
	if (j_hb) {
		json_object *f = NULL;
		EXPECT_TRUE(json_object_object_get_ex(j_hb, "op", &f) &&
			    strcmp(json_object_get_string(f), "heartbeat") == 0, "heartbeat.op");
		EXPECT_TRUE(json_object_object_get_ex(j_hb, "sys_info", &f) &&
			    json_object_is_type(f, json_type_object), "heartbeat includes sys_info object");
		json_object_put(j_hb);
	}
}

/* ============================================================================
 * 3. counters_v2 Payload & t_authcode Server Response Wire Semantics
 * ============================================================================ */

static void
clear_all_clients(void)
{
	LOCK_CLIENT_LIST();
	while (client_get_first_client()) {
		client_list_delete(client_get_first_client());
	}
	UNLOCK_CLIENT_LIST();
}

static void
test_counters_v2_and_authcode_contracts(void)
{
	clear_all_clients();
	t_gateway_setting *gw = get_gateway_settings();
	EXPECT_TRUE(gw != NULL, "gateway_settings initialized");
	if (!gw)
		return;

	time_t now = time(NULL);
	unsigned long long id_allow = 0, id_deny = 0, id_valfail = 0;

	LOCK_CLIENT_LIST();
	t_client *c1 = client_list_add("192.168.1.10", "aa:bb:cc:00:00:01", "tok-allow", gw);
	t_client *c2 = client_list_add("192.168.1.11", "aa:bb:cc:00:00:02", "tok-deny", gw);
	t_client *c3 = client_list_add("192.168.1.12", "aa:bb:cc:00:00:03", "tok-valfail", gw);
	if (c1 && c2 && c3) {
		c1->is_online = 1; c1->fw_connection_state = FW_MARK_PROBATION; c1->counters.last_updated = now;
		c2->is_online = 1; c2->fw_connection_state = FW_MARK_KNOWN;     c2->counters.last_updated = now;
		c3->is_online = 1; c3->fw_connection_state = FW_MARK_PROBATION; c3->counters.last_updated = now;
		id_allow = c1->id;
		id_deny = c2->id;
		id_valfail = c3->id;
	}
	UNLOCK_CLIENT_LIST();

	char *body = fw_build_counter_v2_payload();
	EXPECT_TRUE(body != NULL, "fw_build_counter_v2_payload returns JSON string");
	if (body) {
		json_object *j_cnt = json_tokener_parse(body);
		EXPECT_TRUE(j_cnt != NULL, "counters_v2 JSON parses");
		if (j_cnt) {
			json_object *j_dev = NULL, *j_gws = NULL;
			EXPECT_TRUE(json_object_object_get_ex(j_cnt, "device_id", &j_dev) &&
				    strcmp(json_object_get_string(j_dev), "DEV-CONTRACT-01") == 0,
				    "counters_v2 device_id");
			EXPECT_TRUE(json_object_object_get_ex(j_cnt, "gateway", &j_gws) &&
				    json_object_is_type(j_gws, json_type_array) &&
				    json_object_array_length(j_gws) == 1,
				    "counters_v2 gateway array length == 1");
			if (j_gws && json_object_array_length(j_gws) == 1) {
				json_object *g0 = json_object_array_get_idx(j_gws, 0);
				json_object *j_clients = NULL;
				EXPECT_TRUE(json_object_object_get_ex(g0, "clients", &j_clients) &&
					    json_object_array_length(j_clients) == 3,
					    "counters_v2 lists all 3 online clients");
			}
			json_object_put(j_cnt);
		}
		free(body);
	}

	char resp_json[512];
	snprintf(resp_json, sizeof(resp_json),
		 "{\"response\":\"200\",\"data\":{\"type\":\"counters_response\","
		 "\"result\":[{\"gw_id\":\"gw0\",\"auth_op\":["
		 "{\"id\":%llu,\"auth_code\":%d},"
		 "{\"id\":%llu,\"auth_code\":%d},"
		 "{\"id\":%llu,\"auth_code\":%d}"
		 "]}]}}",
		 id_allow, AUTH_ALLOWED,
		 id_deny, AUTH_DENIED,
		 id_valfail, AUTH_VALIDATION_FAILED);

	json_object *j_srv = json_tokener_parse(resp_json);
	EXPECT_TRUE(j_srv != NULL, "counters_response JSON valid");
	long_conn_handle_server_response(j_srv);
	json_object_put(j_srv);

	LOCK_CLIENT_LIST();
	t_client *kept = client_list_find_by_mac("aa:bb:cc:00:00:01");
	t_client *gone_deny = client_list_find_by_mac("aa:bb:cc:00:00:02");
	t_client *gone_valfail = client_list_find_by_mac("aa:bb:cc:00:00:03");
	EXPECT_TRUE(kept != NULL, "AUTH_ALLOWED (1) keeps client in client_list");
	if (kept) {
		EXPECT_EQ_INT(kept->fw_connection_state, FW_MARK_KNOWN,
			      "AUTH_ALLOWED transitions client to FW_MARK_KNOWN");
	}
	EXPECT_TRUE(gone_deny == NULL, "AUTH_DENIED (0) evicts client from client_list");
	EXPECT_TRUE(gone_valfail == NULL, "AUTH_VALIDATION_FAILED (6) evicts client from client_list");
	UNLOCK_CLIENT_LIST();

	clear_all_clients();
}

/* ============================================================================
 * 4. Portal Ticket, Auth Dual-Track, Shell Gate, and Firmware URL Safety
 * ============================================================================ */

static void
test_portal_ticket_and_security_gates(void)
{
	s_config *cfg = config_get_config();
	portal_ticket_cleanup();

	free(cfg->portal_ticket_secret);
	cfg->portal_ticket_secret = safe_strdup("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
	cfg->portal_ticket_ttl = 100;
	cfg->portal_ticket_store_max = 16;
	cfg->portal_ticket_strict_ip = 0;
	cfg->portal_ticket_required = 1;
	portal_ticket_init();

	/* Issue, verify, tamper, device_id mismatch, single-use consume */
	char *blob = portal_ticket_issue("DEV-CONTRACT-01", "gw0", "AA-BB-CC-11-22-33", "192.168.1.50");
	EXPECT_TRUE(blob != NULL, "portal_ticket_issue succeeds");
	if (blob) {
		portal_ticket_payload_t p;
		EXPECT_EQ_INT(portal_ticket_verify(blob, &p), 0, "portal_ticket_verify accepts valid ticket");
		EXPECT_STREQ(p.mac, "aa:bb:cc:11:22:33", "MAC normalized to lowercase colon format");

		/* Signature tamper check */
		char *tampered = safe_strdup(blob);
		size_t tlen = strlen(tampered);
		tampered[tlen - 1] = (tampered[tlen - 1] == 'A') ? 'B' : 'A';
		portal_ticket_payload_t p_bad;
		EXPECT_EQ_INT(portal_ticket_verify(tampered, &p_bad), -1,
			      "portal_ticket_verify rejects tampered HMAC");
		free(tampered);

		/* Single-use anti-replay */
		EXPECT_EQ_INT(portal_ticket_consume(p.tid), 0, "first portal_ticket_consume succeeds");
		EXPECT_EQ_INT(portal_ticket_consume(p.tid), -1, "second portal_ticket_consume rejected");
		EXPECT_EQ_INT(portal_ticket_verify(blob, &p_bad), -1,
			      "consumed ticket rejected by portal_ticket_verify");
		free(blob);
	}

	char *wrong_dev = portal_ticket_issue("OTHER-DEVICE-ID", "gw0", "aa:bb:cc:11:22:34", "192.168.1.51");
	if (wrong_dev) {
		portal_ticket_payload_t p_wrong;
		EXPECT_EQ_INT(portal_ticket_verify(wrong_dev, &p_wrong), -1,
			      "ticket for wrong device_id rejected");
		free(wrong_dev);
	}

	/* Store eviction at portal_ticket_store_max == 16 (FIFO: oldest ticket evicted on overflow) */
	portal_ticket_cleanup();
	portal_ticket_init();
	char *t_oldest = NULL;
	char *t_prev_newest = NULL;
	for (int i = 0; i < 16; i++) {
		char mac[24], ip[32];
		snprintf(mac, sizeof(mac), "aa:bb:cc:22:00:%02x", i);
		snprintf(ip, sizeof(ip), "192.168.1.%d", 100 + i);
		char *issued = portal_ticket_issue("DEV-CONTRACT-01", "gw0", mac, ip);
		if (i == 0) {
			t_oldest = issued;
		} else {
			free(t_prev_newest);
			t_prev_newest = issued;
		}
	}
	char *newest = portal_ticket_issue("DEV-CONTRACT-01", "gw0", "aa:bb:cc:22:00:ff", "192.168.1.200");
	if (t_oldest && t_prev_newest && newest) {
		portal_ticket_payload_t p_ev;
		EXPECT_EQ_INT(portal_ticket_verify(t_oldest, &p_ev), -1,
			      "oldest ticket evicted (FIFO) when PortalTicketStoreMax (16) exceeded");
		EXPECT_EQ_INT(portal_ticket_verify(t_prev_newest, &p_ev), 0,
			      "previous newest ticket remains valid under FIFO eviction");
		EXPECT_EQ_INT(portal_ticket_verify(newest, &p_ev), 0,
			      "newest ticket remains valid in store");
	}
	free(t_oldest);
	free(t_prev_newest);
	free(newest);

	/* handle_auth_request with portal_ticket_required == 1 */
	api_transport_context_t t;
	init_mock_transport(&t, NULL);
	json_object *bare_auth = json_tokener_parse(
		"{\"token\":\"tok1\",\"gw_id\":\"gw0\",\"once_auth\":false,"
		"\"client_ip\":\"192.168.1.60\",\"client_mac\":\"aa:bb:cc:33:44:55\"}");
	handle_auth_request(bare_auth, &t);
	EXPECT_TRUE(strstr(g_resp_buf, "\"code\": 1000") != NULL || strstr(g_resp_buf, "\"code\":1000") != NULL,
		    "bare auth rejected when PortalTicketRequired=1");
	json_object_put(bare_auth);
	reset_mock_transport(&t);

	/* Valid ticket authenticates ticket's IP/MAC and ignores spoofed bare client_ip/client_mac */
	clear_all_clients();
	char *auth_tkt = portal_ticket_issue("DEV-CONTRACT-01", "gw0", "aa:bb:cc:44:55:66", "192.168.1.66");
	EXPECT_TRUE(auth_tkt != NULL, "issue ticket for handle_auth_request");
	if (auth_tkt) {
		json_object *j_auth = json_object_new_object();
		json_object_object_add(j_auth, "token", json_object_new_string("tok-66"));
		json_object_object_add(j_auth, "gw_id", json_object_new_string("gw0"));
		json_object_object_add(j_auth, "once_auth", json_object_new_boolean(false));
		json_object_object_add(j_auth, "portal_ticket", json_object_new_string(auth_tkt));
		json_object_object_add(j_auth, "client_ip", json_object_new_string("10.254.254.9"));
		json_object_object_add(j_auth, "client_mac", json_object_new_string("de:ad:be:ef:00:09"));

		init_mock_transport(&t, NULL);
		handle_auth_request(j_auth, &t);
		EXPECT_TRUE(strstr(g_resp_buf, "\"code\": 0") != NULL || strstr(g_resp_buf, "\"code\":0") != NULL,
			    "handle_auth_request accepts valid portal_ticket");
		reset_mock_transport(&t);

		LOCK_CLIENT_LIST();
		EXPECT_TRUE(client_list_find("192.168.1.66", "aa:bb:cc:44:55:66") != NULL,
			    "client bound to ticket IP/MAC, not spoofed bare fields");
		EXPECT_TRUE(client_list_find_by_mac("de:ad:be:ef:00:09") == NULL,
			    "spoofed bare MAC ignored when portal_ticket present");
		UNLOCK_CLIENT_LIST();

		clear_all_clients();

		/* Replay of consumed ticket must fail with 1001 */
		init_mock_transport(&t, NULL);
		handle_auth_request(j_auth, &t);
		EXPECT_TRUE(strstr(g_resp_buf, "1001") != NULL,
			    "replayed portal_ticket rejected with code 1001");
		reset_mock_transport(&t);

		json_object_put(j_auth);
		free(auth_tkt);
	}

	/* once_auth == true sets gw->auth_mode = 0 */
	t_gateway_setting *gw = get_gateway_settings();
	gw->auth_mode = 1;
	char *once_tkt = portal_ticket_issue("DEV-CONTRACT-01", "gw0", "aa:bb:cc:77:88:99", "192.168.1.77");
	json_object *j_once = json_object_new_object();
	json_object_object_add(j_once, "token", json_object_new_string("tok-once"));
	json_object_object_add(j_once, "gw_id", json_object_new_string("gw0"));
	json_object_object_add(j_once, "once_auth", json_object_new_boolean(true));
	if (once_tkt)
		json_object_object_add(j_once, "portal_ticket", json_object_new_string(once_tkt));
	init_mock_transport(&t, NULL);
	handle_auth_request(j_once, &t);
	EXPECT_EQ_INT(gw->auth_mode, 0, "once_auth=true sets gateway auth_mode to 0");
	gw->auth_mode = 1;
	reset_mock_transport(&t);
	json_object_put(j_once);
	free(once_tkt);

	/* Remote shell default disabled (code 1003) */
	cfg->enable_remote_shell = 0;
	json_object *j_sh = json_tokener_parse("{\"command\":\"id\"}");
	init_mock_transport(&t, NULL);
	handle_shell_request(j_sh, &t);
	EXPECT_TRUE(strstr(g_resp_buf, "1003") != NULL,
		    "handle_shell_request returns 1003 when disabled");
	reset_mock_transport(&t);
	json_object_put(j_sh);

	/* Firmware upgrade URL safety check (code 1002 on non-HTTP or shell metacharacters) */
	const char *bad_urls[] = {
		"ftp://example.com/fw.bin",
		"http://example.com/fw.bin;reboot",
		"https://example.com/$(id).bin",
		"file:///etc/passwd"
	};
	for (size_t i = 0; i < sizeof(bad_urls) / sizeof(bad_urls[0]); i++) {
		json_object *j_fw = json_object_new_object();
		json_object_object_add(j_fw, "url", json_object_new_string(bad_urls[i]));
		init_mock_transport(&t, NULL);
		handle_firmware_upgrade_request(j_fw, &t);
		EXPECT_TRUE(strstr(g_resp_buf, "1002") != NULL,
			    "unsafe firmware_upgrade URL rejected with code 1002");
		reset_mock_transport(&t);
		json_object_put(j_fw);
	}

	portal_ticket_cleanup();
}

/* ============================================================================
 * 5. Captive Domain BPF Map DNS Wire Key Encoding Contract
 * ============================================================================ */

static void
test_captive_domain_wire_key(void)
{
#ifdef HAVE_LIBBPF
	g_bpf_captive_mock = 1;
	memset(g_last_captive_key, 0xFF, sizeof(g_last_captive_key));

	EXPECT_EQ_INT(captive_domain_map_set("WwW.MsFtConnectTest.CoM", "192.168.1.1"), 0,
		      "captive_domain_map_set mixed-case domain succeeds");

	static const char expected_prefix[] = "\x03www\x0fmsftconnecttest\x03" "com";
	EXPECT_TRUE(memcmp(g_last_captive_key, expected_prefix, sizeof(expected_prefix)) == 0,
		    "captive_domain_map wire key is lowercase DNS label-encoded + NUL terminated");
	EXPECT_EQ_INT(g_last_captive_learned, 0, "seed entry sets learned == 0");
	EXPECT_EQ_INT(g_last_captive_flags, BPF_ANY, "seed entry uses BPF_ANY");

	char key_seed_copy[64];
	memcpy(key_seed_copy, g_last_captive_key, sizeof(key_seed_copy));

	EXPECT_EQ_INT(captive_domain_map_learn("www.msftconnecttest.com", "13.107.42.16"), 0,
		      "captive_domain_map_learn lowercase domain succeeds");
	EXPECT_TRUE(memcmp(g_last_captive_key, key_seed_copy, sizeof(key_seed_copy)) == 0,
		    "mixed-case and lowercase produce identical 64-byte BPF map key");
	EXPECT_EQ_INT(g_last_captive_learned, 1, "learned entry sets learned == 1");
	EXPECT_EQ_INT(g_last_captive_flags, BPF_EXIST, "learned entry uses BPF_EXIST");

	EXPECT_EQ_INT(captive_domain_map_set("", "192.168.1.1"), -1,
		      "empty domain rejected");
	EXPECT_EQ_INT(captive_domain_map_set(
		"label1234567890.label1234567890.label1234567890.label1234567890.com",
		"192.168.1.1"), -1,
		"domain >= CAPTIVE_DOMAIN_KEY_LEN (64B) rejected");
	g_bpf_captive_mock = 0;
#endif
}

/* ============================================================================
 * 6. P4-AW-1: Strict sync_* Missing/Non-Array Field Rejection Without Clearing
 * ============================================================================ */

static void
test_sync_handlers_strict_validation(void)
{
	s_config *cfg = config_get_config();
	api_transport_context_t t;

	clear_trusted_domains();
	clear_trusted_wildcard_domains();
	clear_trusted_mac_list();
	clear_untrusted_mac_list();

	parse_user_trusted_domain_string("keep.example.com");
	parse_trusted_wildcard_domain_string(".keepwild.example.com");
	parse_trusted_mac_list("aa:bb:cc:dd:ee:01");
	parse_untrusted_mac_list("aa:bb:cc:dd:ee:02");

	const char *bad_domain_payloads[] = {
		"{}",
		"{\"domains\":\"keep.example.com\"}",
		"{\"domains\":123}",
		"{\"domains\":[\"bad space.example.com\"]}"
	};
	for (size_t i = 0; i < sizeof(bad_domain_payloads) / sizeof(bad_domain_payloads[0]); i++) {
		json_object *req = json_tokener_parse(bad_domain_payloads[i]);
		init_mock_transport(&t, NULL);
		handle_sync_trusted_domain_request(req, &t);
		EXPECT_TRUE(strstr(g_resp_buf, "\"code\": 400") != NULL ||
			    strstr(g_resp_buf, "\"code\":400") != NULL,
			    "sync_trusted_domain rejects missing/invalid domains array with 400");
		reset_mock_transport(&t);

		init_mock_transport(&t, NULL);
		handle_sync_trusted_wildcard_domains_request(req, &t);
		EXPECT_TRUE(strstr(g_resp_buf, "\"code\": 400") != NULL ||
			    strstr(g_resp_buf, "\"code\":400") != NULL,
			    "sync_trusted_wildcard_domains rejects missing/invalid domains array with 400");
		reset_mock_transport(&t);
		json_object_put(req);
	}

	LOCK_DOMAIN();
	EXPECT_TRUE(get_trusted_domains() != NULL &&
		    strcmp(get_trusted_domains()->domain, "keep.example.com") == 0,
		    "sync_trusted_domain preserves existing list on validation error");
	EXPECT_TRUE(get_trusted_wildcard_domains() != NULL &&
		    strcmp(get_trusted_wildcard_domains()->domain, ".keepwild.example.com") == 0,
		    "sync_trusted_wildcard_domains preserves existing list on validation error");
	UNLOCK_DOMAIN();

	const char *bad_mac_payloads[] = {
		"{}",
		"{\"macs\":\"aa:bb:cc:dd:ee:99\"}",
		"{\"macs\":null}",
		"{\"values\":42}"
	};
	for (size_t i = 0; i < sizeof(bad_mac_payloads) / sizeof(bad_mac_payloads[0]); i++) {
		json_object *req = json_tokener_parse(bad_mac_payloads[i]);
		init_mock_transport(&t, NULL);
		handle_sync_trusted_mac_request(req, &t);
		EXPECT_TRUE(strstr(g_resp_buf, "\"code\": 400") != NULL ||
			    strstr(g_resp_buf, "\"code\":400") != NULL,
			    "sync_trusted_mac rejects missing/non-array macs with 400");
		reset_mock_transport(&t);

		init_mock_transport(&t, NULL);
		handle_sync_untrusted_mac_request(req, &t);
		EXPECT_TRUE(strstr(g_resp_buf, "\"code\": 400") != NULL ||
			    strstr(g_resp_buf, "\"code\":400") != NULL,
			    "sync_untrusted_mac rejects missing/non-array macs with 400");
		reset_mock_transport(&t);
		json_object_put(req);
	}

	LOCK_CONFIG();
	EXPECT_TRUE(cfg->trustedmaclist != NULL &&
		    strcmp(cfg->trustedmaclist->mac, "aa:bb:cc:dd:ee:01") == 0,
		    "sync_trusted_mac preserves existing MACs on validation error");
	EXPECT_TRUE(cfg->mac_blacklist != NULL &&
		    strcmp(cfg->mac_blacklist->mac, "aa:bb:cc:dd:ee:02") == 0,
		    "sync_untrusted_mac preserves existing MACs on validation error");
	UNLOCK_CONFIG();

	/* Explicit empty arrays remain valid and clear the lists cleanly */
	json_object *empty_doms = json_tokener_parse("{\"domains\":[]}");
	init_mock_transport(&t, NULL);
	handle_sync_trusted_domain_request(empty_doms, &t);
	EXPECT_TRUE(strstr(g_resp_buf, "\"code\": 0") != NULL || strstr(g_resp_buf, "\"code\":0") != NULL,
		    "explicit empty domains[] clears trusted_domains");
	reset_mock_transport(&t);
	init_mock_transport(&t, NULL);
	handle_sync_trusted_wildcard_domains_request(empty_doms, &t);
	reset_mock_transport(&t);
	json_object_put(empty_doms);

	json_object *empty_macs = json_tokener_parse("{\"macs\":[]}");
	init_mock_transport(&t, NULL);
	handle_sync_trusted_mac_request(empty_macs, &t);
	EXPECT_TRUE(strstr(g_resp_buf, "\"code\": 0") != NULL || strstr(g_resp_buf, "\"code\":0") != NULL,
		    "explicit empty macs[] clears trusted_macs");
	reset_mock_transport(&t);
	init_mock_transport(&t, NULL);
	handle_sync_untrusted_mac_request(empty_macs, &t);
	reset_mock_transport(&t);
	json_object_put(empty_macs);

	LOCK_CONFIG();
	EXPECT_TRUE(cfg->trustedmaclist == NULL && cfg->mac_blacklist == NULL,
		    "explicit empty macs[] cleared both MAC lists");
	UNLOCK_CONFIG();
}

/* ============================================================================
 * 7. P4-AW-2: Concurrent API + wdctlx CLI UCI Persistence Serialization Test
 * ============================================================================ */

static int
noop_send_cb(api_transport_context_t *transport, const char *message, size_t length)
{
	(void)transport; (void)message; (void)length;
	return 0;
}

static void *
uci_api_race_worker(void *arg)
{
	int tid = *(int *)arg;
	api_transport_context_t tr;
	memset(&tr, 0, sizeof(tr));
	tr.send_response = noop_send_cb;
	tr.protocol_name = "race";

	for (int i = 0; i < 12; i++) {
		char json_buf[160];
		snprintf(json_buf, sizeof(json_buf),
			 "{\"macs\":[\"aa:bb:cc:10:%02x:%02x\",\"aa:bb:cc:20:%02x:%02x\"]}",
			 tid, i, tid, i + 1);
		json_object *req = json_tokener_parse(json_buf);
		handle_sync_trusted_mac_request(req, &tr);
		json_object_put(req);
	}
	return NULL;
}

static void *
uci_cli_race_worker(void *arg)
{
	int tid = *(int *)arg;
	for (int i = 0; i < 12; i++) {
		char mac_arg[64];
		snprintf(mac_arg, sizeof(mac_arg), "aa:bb:cc:30:%02x:%02x", tid, i);
		add_trusted_maclist(mac_arg);
		if (i % 4 == 3) {
			del_trusted_maclist(mac_arg);
		}
	}
	return NULL;
}

static void
test_uci_persistence_concurrency(void)
{
	clear_trusted_mac_list();
	pthread_mutex_lock(&g_mock_uci_state_lock);
	g_mock_uci_trusted_macs_count = 0;
	pthread_mutex_unlock(&g_mock_uci_state_lock);

	__atomic_store_n(&g_uci_active_writers, 0, __ATOMIC_SEQ_CST);
	__atomic_store_n(&g_uci_max_concurrent, 0, __ATOMIC_SEQ_CST);
	g_uci_race_check_enabled = 1;

	pthread_t threads[4];
	int tids[4] = {1, 2, 3, 4};
	pthread_create(&threads[0], NULL, uci_api_race_worker, &tids[0]);
	pthread_create(&threads[1], NULL, uci_cli_race_worker, &tids[1]);
	pthread_create(&threads[2], NULL, uci_api_race_worker, &tids[2]);
	pthread_create(&threads[3], NULL, uci_cli_race_worker, &tids[3]);

	for (int i = 0; i < 4; i++) {
		pthread_join(threads[i], NULL);
	}
	g_uci_race_check_enabled = 0;

	int max_conc = __atomic_load_n(&g_uci_max_concurrent, __ATOMIC_SEQ_CST);
	EXPECT_EQ_INT(max_conc, 1, "UCI persistence strictly serialized across concurrent API + CLI threads");

	/* Final persisted UCI trusted_macs list must match in-memory config->trustedmaclist 1:1 */
	LOCK_CONFIG();
	s_config *cfg = config_get_config();
	size_t mem_count = 0;
	for (t_trusted_mac *m = cfg->trustedmaclist; m; m = m->next) {
		if (m->mac && m->mac[0]) {
			EXPECT_TRUE(mem_count < g_mock_uci_trusted_macs_count &&
				    strcmp(m->mac, g_mock_uci_trusted_macs[mem_count]) == 0,
				    "persisted UCI trusted_macs entry matches final in-memory state");
			mem_count++;
		}
	}
	EXPECT_EQ_INT(mem_count, g_mock_uci_trusted_macs_count,
		      "persisted UCI trusted_macs count matches final in-memory list length");
	UNLOCK_CONFIG();

	clear_trusted_mac_list();
}

/* ============================================================================
 * 8. P4-AW-3: Interval auto-merge & Single-Batch Bypass Refresh Contract
 * ============================================================================ */

extern const char *nft_wifidogx_init_script[];

static void
test_nft_interval_automerge_and_single_batch(void)
{
	/* Verify compiled-in bypass interval sets declare auto-merge; */
	int found_v4 = 0, found_v6 = 0;
	for (size_t i = 0; i < 40 && nft_wifidogx_init_script[i] != NULL; i++) {
		const char *rule = nft_wifidogx_init_script[i];
		if (strstr(rule, "add set inet wifidogx") && strstr(rule, "flags interval")) {
			EXPECT_TRUE(strstr(rule, "auto-merge;") != NULL,
				    "interval set in nft_wifidogx_init_script declares auto-merge;");
			if (strstr(rule, "set_wifidogx_bypass_clients "))
				found_v4 = 1;
			if (strstr(rule, "set_wifidogx_bypass_clients_v6 "))
				found_v6 = 1;
		}
	}
	EXPECT_TRUE(found_v4 && found_v6, "both v4 and v6 bypass interval sets audited");

	/* Verify nft_fw_refresh_bypass_clients emits ext-iface IP + overlapping CIDRs in 1 batch */
	s_config *cfg = config_get_config();
	free(cfg->external_interface);
	cfg->external_interface = safe_strdup("lo");

	snprintf(g_nft_capture_path, sizeof(g_nft_capture_path),
		 "/tmp/aw_contract_nft_%d.log", (int)getpid());
	unlink(g_nft_capture_path);

	const char *overlapping_entries[] = {
		"10.0.0.0/8",
		"10.1.0.0/16",
		"192.168.0.0/16",
		"192.168.1.25",
		"2001:db8::/32",
		"2001:db8:1::/48"
	};
	nft_fw_refresh_bypass_clients(overlapping_entries,
				      sizeof(overlapping_entries) / sizeof(overlapping_entries[0]));

	FILE *fp = __real_fopen(g_nft_capture_path, "r");
	EXPECT_TRUE(fp != NULL, "nft_fw_refresh_bypass_clients invoked nft");
	if (fp) {
		char buf[4096];
		size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
		buf[n] = '\0';
		fclose(fp);

		size_t batches = 0;
		const char *p = buf;
		while ((p = strstr(p, "---NFT_BATCH_END---")) != NULL) {
			batches++;
			p += strlen("---NFT_BATCH_END---");
		}
		EXPECT_EQ_INT(batches, 1, "bypass refresh executes in a single atomic nft batch");
		EXPECT_TRUE(strstr(buf, "flush set inet wifidogx set_wifidogx_bypass_clients\n") != NULL,
			    "batch flushes v4 bypass set");
		EXPECT_TRUE(strstr(buf, "flush set inet wifidogx set_wifidogx_bypass_clients_v6\n") != NULL,
			    "batch flushes v6 bypass set");
		EXPECT_TRUE(strstr(buf, "{ 127.0.0.1 }") != NULL,
			    "external-interface IP emitted inside the same atomic batch");
		EXPECT_TRUE(strstr(buf, "{ 10.0.0.0/8 }") != NULL &&
			    strstr(buf, "{ 10.1.0.0/16 }") != NULL &&
			    strstr(buf, "{ 2001:db8::/32 }") != NULL &&
			    strstr(buf, "{ 2001:db8:1::/48 }") != NULL,
			    "overlapping v4 and v6 CIDR intervals emitted in batch");
	}
	unlink(g_nft_capture_path);
	g_nft_capture_path[0] = '\0';
	free(cfg->external_interface);
	cfg->external_interface = NULL;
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
	setup_test_gateway_config();

	test_route_table_and_acl_contracts();
	test_envelopes_and_privileged_ops_gate();
	test_counters_v2_and_authcode_contracts();
	test_portal_ticket_and_security_gates();
	test_captive_domain_wire_key();
	test_sync_handlers_strict_validation();
	test_uci_persistence_concurrency();
	test_nft_interval_automerge_and_single_batch();

	clear_all_clients();
	clear_trusted_domains();
	clear_trusted_wildcard_domains();
	clear_trusted_mac_list();
	clear_untrusted_mac_list();
	s_config *cfg = config_get_config();
	if (cfg) {
		free_gateway_settings_list(cfg->gateway_settings);
		cfg->gateway_settings = NULL;
		free_auth_servers_list(cfg->auth_servers);
		cfg->auth_servers = NULL;
		free(cfg->device_id);
		cfg->device_id = NULL;
		free(cfg->arp_table_path);
		cfg->arp_table_path = NULL;
		free(cfg->privileged_ops_secret);
		cfg->privileged_ops_secret = NULL;
		free(cfg->portal_ticket_secret);
		cfg->portal_ticket_secret = NULL;
	}

	if (g_failures > 0) {
		fprintf(stderr, "test_protocol_contracts FAILED (%d failures)\n", g_failures);
		return 1;
	}
	printf("test_protocol_contracts passed\n");
	return 0;
}
