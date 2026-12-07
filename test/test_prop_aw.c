// SPDX-License-Identifier: GPL-3.0-only
/*
 * test_prop_aw.c - Bug-derived universally quantified property tests for apfree-wifidog.
 *
 * Covers visible bug-fix commits across:
 *   1. Wildcard/apex domain matching & trusted-domain/config parsing (conf.c, firewall.c)
 *   2. DNS snoop RFC1035 parser bounds, compression loop safety & wire key ABI (dns_snoop.c)
 *   3. Portal ticket issuance/verify/consume/capacity/payload bounds (portal_ticket.c)
 *   4. client_list state machine & hash-index parity vs linear scan (client_list.c)
 *   5. HTTP 302 redirect, XSS/CRLF URL escaping, placeholder & endpoint security (http.c, wd_client.c)
 *   6. fw_nft input validation & once_auth reload, bpf_qos ABI & 0/0 preservation,
 *      ws_thread/mqtt_thread/auth/api_dispatch input validation (fw_nft.c, bpf_qos.c, ws_thread.c, auth.c)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stdbool.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#include <event2/event.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/http.h>
#include <event2/thread.h>
#include <event2/util.h>
#include <json-c/json.h>
#include <libmnl/libmnl.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nf_tables.h>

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
#include "../src/http.h"
#include "../src/wd_client.h"
#include "../src/portal_ticket.h"
#include "../src/portal_cache.h"
#include "../src/api_handlers.h"
#include "../src/api_handlers_internal.h"
#include "../src/long_conn.h"
#include "../src/mqtt_thread.h"
#include "../src/bpf_qos.h"
#include "../src/uci_helper.h"
#include "aw_bpf_compat.h"

#ifdef HAVE_LIBBPF
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#else
#define BPF_ANY   0
#define BPF_EXIST 2
#endif

char *program_argv0 = "test_prop_aw";

/* Include dns_snoop.c and ws_thread.c directly (excluded from src_test_prop_aw in CMakeLists.txt)
 * so static RFC1035 DNS parser and WebSocket frame parser helpers can be fuzz-tested directly. */
#include "../src/dns_snoop.c"
#include "../src/ws_thread.c"

/* ============================================================================
 * Deterministic PRNG & Test Assertions
 * ============================================================================ */

static uint64_t g_rng_state = 0x5eed2026cafe1234ULL;
static int g_failures = 0;

static uint64_t
rng_next(void)
{
	uint64_t x = g_rng_state;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	g_rng_state = x;
	return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t
rng_u32(uint32_t bound)
{
	if (bound == 0)
		return 0;
	return (uint32_t)(rng_next() % bound);
}

static int
rng_range(int lo, int hi)
{
	if (hi <= lo)
		return lo;
	return lo + (int)(rng_next() % (uint64_t)(hi - lo + 1));
}

#define PROP_ASSERT(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "PROP FAIL %s:%d (seed=0x%llx): %s\n", \
			__FILE__, __LINE__, (unsigned long long)g_rng_state, (msg)); \
		g_failures++; \
		return; \
	} \
} while (0)

#define PROP_ASSERT_LOOP(cond, trial, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "PROP FAIL %s:%d trial=%d (seed=0x%llx): %s\n", \
			__FILE__, __LINE__, (int)(trial), (unsigned long long)g_rng_state, (msg)); \
		g_failures++; \
		return; \
	} \
} while (0)

/* ============================================================================
 * Linker --wrap mocks (${_test_wrap_flags})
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

#ifdef HAVE_LIBBPF
int __wrap_bpf_obj_get(const char *pathname);
int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags);
int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value);
int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next_key);
int __wrap_libbpf_num_possible_cpus(void);
#endif

static char g_nft_capture_path[256] = {0};
static int g_nft_exec_count = 0;
static int g_conntrack_exec_count = 0;
static const char *g_virtual_conf_buf = NULL;
static size_t g_virtual_conf_len = 0;

int
__wrap_execvp(const char *file, char *const argv[])
{
	if (!file)
		_exit(127);

	if (strcmp(file, "nft") == 0) {
		__atomic_add_fetch(&g_nft_exec_count, 1, __ATOMIC_SEQ_CST);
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
				fwrite("\n---END---\n", 1, 11, fp);
				fclose(fp);
			}
		} else {
			char sink[512];
			while (read(STDIN_FILENO, sink, sizeof(sink)) > 0) {
			}
		}
		_exit(0);
	}
	if (strcmp(file, "conntrack") == 0) {
		__atomic_add_fetch(&g_conntrack_exec_count, 1, __ATOMIC_SEQ_CST);
		_exit(0);
	}
	if (strcmp(file, "aw-bpfctl") == 0 || strcmp(file, "uci") == 0) {
		char sink[512];
		while (read(STDIN_FILENO, sink, sizeof(sink)) > 0) {
		}
		_exit(0);
	}
	if (strcmp(file, "/bin/sh") == 0 || strcmp(file, "sh") == 0 ||
	    strcmp(file, "/bin/true") == 0 || strcmp(file, "true") == 0 ||
	    strcmp(file, "/bin/false") == 0 || strcmp(file, "false") == 0) {
		return __real_execvp(file, argv);
	}
	_exit(126);
}

FILE *
__wrap_popen(const char *command, const char *type)
{
	(void)type;
	if (!command)
		return NULL;
	if (strncmp(command, "nft -j ", 7) == 0) {
		static const char empty_nft[] = "{\"nftables\":[]}";
		return fmemopen((void *)empty_nft, strlen(empty_nft), "r");
	}
	return NULL;
}

FILE *
__wrap_fopen(const char *pathname, const char *mode)
{
	if (pathname && strcmp(pathname, "/tmp/prop_virtual_wifidogx.conf") == 0 &&
	    g_virtual_conf_buf && mode && mode[0] == 'r') {
		return fmemopen((void *)g_virtual_conf_buf, g_virtual_conf_len, "r");
	}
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
	return 0;
}
int __wrap_uci_del_value(const char *p, const char *s, const char *o) { (void)p; (void)s; (void)o; return 0; }
int __wrap_uci_add_list_value(const char *p, const char *s, const char *o, const char *v)
{
	(void)p; (void)s; (void)o; (void)v;
	return 0;
}
int __wrap_uci_del_list_option(const char *p, const char *s, const char *o) { (void)p; (void)s; (void)o; return 0; }

struct mnl_socket *__wrap_mnl_socket_open(int bus) { (void)bus; return (struct mnl_socket *)(uintptr_t)0xCAFE; }
int __wrap_mnl_socket_bind(struct mnl_socket *nl, unsigned int groups, pid_t pid) { (void)nl; (void)groups; (void)pid; return 0; }
ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *req, size_t siz) { (void)nl; (void)req; return (ssize_t)siz; }
ssize_t __wrap_mnl_socket_recvfrom(const struct mnl_socket *nl, void *buf, size_t siz)
{
	(void)nl;
	struct nlmsghdr *nlh = buf;
	if (!buf || siz < NLMSG_HDRLEN) return -1;
	memset(nlh, 0, NLMSG_HDRLEN);
	nlh->nlmsg_len = NLMSG_HDRLEN;
	nlh->nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE;
	return (ssize_t)NLMSG_HDRLEN;
}
int __wrap_mnl_socket_close(struct mnl_socket *nl) { (void)nl; return 0; }

#ifdef HAVE_LIBBPF
enum mock_bpf_kind {
	MOCK_BPF_NONE = 0,
	MOCK_BPF_CAPTIVE,
	MOCK_BPF_QOS_V4,
	MOCK_BPF_QOS_V6,
	MOCK_BPF_STATS_V4,
	MOCK_BPF_STATS_V6
};

static int g_mock_bpf_active = 0;
static int g_mock_bpf_ebadf_inject = 0;
static int g_mock_bpf_obj_get_calls = 0;
static enum mock_bpf_kind g_mock_fd_kind[1024];

static bool g_mock_captive_present = false;
static char g_mock_captive_key[CAPTIVE_DOMAIN_KEY_LEN];
static struct captive_domain_value g_mock_captive_val;

static bool g_mock_qos_present = false;
static struct qos_limit_cfg g_mock_qos_val;

static bool g_mock_stats_present = false;
static struct traffic_stats g_mock_stats_vals[2];

static void
mock_bpf_reset(void)
{
	g_mock_captive_present = false;
	memset(g_mock_captive_key, 0, sizeof(g_mock_captive_key));
	memset(&g_mock_captive_val, 0, sizeof(g_mock_captive_val));
	g_mock_qos_present = false;
	memset(&g_mock_qos_val, 0, sizeof(g_mock_qos_val));
	g_mock_stats_present = false;
	memset(g_mock_stats_vals, 0, sizeof(g_mock_stats_vals));
	g_mock_bpf_ebadf_inject = 0;
	g_mock_bpf_obj_get_calls = 0;
}

int
__wrap_bpf_obj_get(const char *pathname)
{
	if (!g_mock_bpf_active || !pathname) {
		errno = ENOENT;
		return -1;
	}
	int fd = open("/dev/null", O_RDONLY);
	if (fd < 0)
		return -1;
	g_mock_bpf_obj_get_calls++;
	if (fd < (int)(sizeof(g_mock_fd_kind) / sizeof(g_mock_fd_kind[0]))) {
		if (strstr(pathname, "captive_domain_map"))
			g_mock_fd_kind[fd] = MOCK_BPF_CAPTIVE;
		else if (strstr(pathname, "ipv4_qos_map"))
			g_mock_fd_kind[fd] = MOCK_BPF_QOS_V4;
		else if (strstr(pathname, "ipv6_qos_map"))
			g_mock_fd_kind[fd] = MOCK_BPF_QOS_V6;
		else if (strstr(pathname, "ipv4_map"))
			g_mock_fd_kind[fd] = MOCK_BPF_STATS_V4;
		else if (strstr(pathname, "ipv6_map"))
			g_mock_fd_kind[fd] = MOCK_BPF_STATS_V6;
		else
			g_mock_fd_kind[fd] = MOCK_BPF_NONE;
	}
	return fd;
}

int
__wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
	if (!g_mock_bpf_active) {
		errno = ENOENT;
		return -1;
	}
	if (fd < 0 || fcntl(fd, F_GETFD) < 0) {
		errno = EBADF;
		return -1;
	}
	if (g_mock_bpf_ebadf_inject > 0) {
		g_mock_bpf_ebadf_inject--;
		errno = EBADF;
		return -1;
	}
	enum mock_bpf_kind k = (fd < 1024) ? g_mock_fd_kind[fd] : MOCK_BPF_NONE;
	if (k == MOCK_BPF_CAPTIVE && key && value) {
		if (flags == BPF_EXIST &&
		    (!g_mock_captive_present || memcmp(g_mock_captive_key, key, CAPTIVE_DOMAIN_KEY_LEN) != 0)) {
			errno = ENOENT;
			return -1;
		}
		memcpy(g_mock_captive_key, key, CAPTIVE_DOMAIN_KEY_LEN);
		memcpy(&g_mock_captive_val, value, sizeof(g_mock_captive_val));
		g_mock_captive_present = true;
		return 0;
	}
	if ((k == MOCK_BPF_QOS_V4 || k == MOCK_BPF_QOS_V6) && value) {
		memcpy(&g_mock_qos_val, value, sizeof(g_mock_qos_val));
		g_mock_qos_present = true;
		return 0;
	}
	if ((k == MOCK_BPF_STATS_V4 || k == MOCK_BPF_STATS_V6) && value) {
		memcpy(g_mock_stats_vals, value, sizeof(g_mock_stats_vals));
		g_mock_stats_present = true;
		return 0;
	}
	return 0;
}

int
__wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	if (!g_mock_bpf_active) {
		errno = ENOENT;
		return -1;
	}
	if (fd < 0 || fcntl(fd, F_GETFD) < 0) {
		errno = EBADF;
		return -1;
	}
	if (g_mock_bpf_ebadf_inject > 0) {
		g_mock_bpf_ebadf_inject--;
		errno = EBADF;
		return -1;
	}
	enum mock_bpf_kind k = (fd < 1024) ? g_mock_fd_kind[fd] : MOCK_BPF_NONE;
	if (k == MOCK_BPF_CAPTIVE && key && value) {
		if (!g_mock_captive_present || memcmp(g_mock_captive_key, key, CAPTIVE_DOMAIN_KEY_LEN) != 0) {
			errno = ENOENT;
			return -1;
		}
		memcpy(value, &g_mock_captive_val, sizeof(g_mock_captive_val));
		return 0;
	}
	if ((k == MOCK_BPF_QOS_V4 || k == MOCK_BPF_QOS_V6) && value) {
		if (!g_mock_qos_present) {
			errno = ENOENT;
			return -1;
		}
		memcpy(value, &g_mock_qos_val, sizeof(g_mock_qos_val));
		return 0;
	}
	if ((k == MOCK_BPF_STATS_V4 || k == MOCK_BPF_STATS_V6) && value) {
		if (!g_mock_stats_present) {
			errno = ENOENT;
			return -1;
		}
		memcpy(value, g_mock_stats_vals, sizeof(g_mock_stats_vals));
		return 0;
	}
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
 * Random Generators
 * ============================================================================ */

static void
gen_alpha_label(char *buf, size_t min_len, size_t max_len, int mix_case)
{
	static const char lower[] = "abcdefghijklmnopqrstuvwxyz0123456789";
	size_t len = (size_t)rng_range((int)min_len, (int)max_len);
	for (size_t i = 0; i < len; i++) {
		char c = lower[rng_u32((i == 0) ? 26U : (uint32_t)(sizeof(lower) - 1))];
		if (mix_case && c >= 'a' && c <= 'z' && (rng_u32(2) == 1))
			c = (char)(c - 'a' + 'A');
		buf[i] = c;
	}
	buf[len] = '\0';
}

static void
gen_domain_name(char *buf, size_t buf_sz, int num_labels, int mix_case)
{
	size_t pos = 0;
	for (int i = 0; i < num_labels; i++) {
		char lbl[32];
		gen_alpha_label(lbl, 2, 10, mix_case);
		size_t llen = strlen(lbl);
		if (pos + llen + 2 >= buf_sz)
			break;
		if (pos > 0)
			buf[pos++] = '.';
		memcpy(buf + pos, lbl, llen);
		pos += llen;
	}
	buf[pos] = '\0';
}

static void
gen_random_mac(char *buf, size_t sz, int allow_upper, int allow_dash)
{
	char sep = (allow_dash && rng_u32(2)) ? '-' : ':';
	const char *hex = (allow_upper && rng_u32(2)) ? "0123456789ABCDEF" : "0123456789abcdef";
	if (sz < 18) return;
	for (int i = 0; i < 6; i++) {
		buf[i * 3] = hex[rng_u32(16)];
		buf[i * 3 + 1] = hex[rng_u32(16)];
		if (i < 5)
			buf[i * 3 + 2] = sep;
	}
	buf[17] = '\0';
}

static void
gen_random_ipv4(char *buf, size_t sz)
{
	snprintf(buf, sz, "%u.%u.%u.%u",
		 10U + rng_u32(200), rng_u32(255), rng_u32(255), 1U + rng_u32(254));
}

static void
gen_random_ipv6(char *buf, size_t sz)
{
	snprintf(buf, sz, "2001:db8:%x:%x::%x",
		 1U + rng_u32(0xffff), rng_u32(0xffff), 1U + rng_u32(0xfffe));
}

static void
setup_base_test_config(void)
{
	s_config *cfg = config_get_config();
	if (!cfg->gateway_settings) {
		t_gateway_setting *gw = calloc(1, sizeof(*gw));
		gw->gw_id = safe_strdup("prop-gw1");
		gw->gw_interface = safe_strdup("lo");
		gw->gw_address_v4 = safe_strdup("127.0.0.1");
		gw->gw_address_v6 = safe_strdup("::1");
		gw->gw_channel = safe_strdup("prop-ch1");
		gw->ip_v4 = 0x7f000001U; /* 127.0.0.1 in host byte order */
		gw->mask_v4 = 0xff000000U;
		gw->auth_mode = 1;
		cfg->gateway_settings = gw;
	}
	if (!cfg->auth_servers) {
		t_auth_serv *as = calloc(1, sizeof(*as));
		as->authserv_hostname = safe_strdup("auth.prop.test");
		as->authserv_path = safe_strdup("/wifidog/");
		as->authserv_login_script_path_fragment = safe_strdup("login/?");
		as->authserv_portal_script_path_fragment = safe_strdup("portal/?");
		as->authserv_msg_script_path_fragment = safe_strdup("gw_message?");
		as->authserv_ping_script_path_fragment = safe_strdup("ping/?");
		as->authserv_auth_script_path_fragment = safe_strdup("auth/?");
		as->authserv_ws_script_path_fragment = safe_strdup("/ws/wifidogx");
		as->authserv_http_port = 80;
		as->authserv_ssl_port = 443;
		cfg->auth_servers = as;
	}
	if (!cfg->device_id)
		cfg->device_id = safe_strdup("prop-dev-01");
}

static void
teardown_base_test_config(void)
{
	clear_trusted_domains();
	clear_trusted_wildcard_domains();
	clear_trusted_mac_list();
	clear_untrusted_mac_list();
	clear_trusted_ip_list();
	config_cleanup();

	s_config *cfg = config_get_config();
	free(cfg->configfile); cfg->configfile = NULL;
	free(cfg->external_interface); cfg->external_interface = NULL;
	free(cfg->wdctl_sock); cfg->wdctl_sock = NULL;
	free(cfg->internal_sock); cfg->internal_sock = NULL;
	free(cfg->arp_table_path); cfg->arp_table_path = NULL;
	free(cfg->htmlredirfile); cfg->htmlredirfile = NULL;
	free(cfg->internet_offline_file); cfg->internet_offline_file = NULL;
	free(cfg->authserver_offline_file); cfg->authserver_offline_file = NULL;
	free(cfg->local_portal); cfg->local_portal = NULL;
	free(cfg->dns_timeout); cfg->dns_timeout = NULL;
	free(cfg->ttl_values); cfg->ttl_values = NULL;
	free(cfg->anti_nat_permit_macs); cfg->anti_nat_permit_macs = NULL;
	free(cfg->device_id); cfg->device_id = NULL;
	free(cfg->venue_id); cfg->venue_id = NULL;
	free(cfg->privileged_ops_secret); cfg->privileged_ops_secret = NULL;
	free(cfg->portal_ticket_secret); cfg->portal_ticket_secret = NULL;
	free(cfg->pidfile); cfg->pidfile = NULL;
}

/* ============================================================================
 * P1 & P2: Wildcard/Apex Domain Matching & Config Parsing (conf.c, firewall.c)
 * Commits: 3a3841d, 8fda12c, 061c440, 3587c85, 2853911, 0d57738, 1d27dcf
 * ============================================================================ */

static void
prop_wildcard_domain_matching_and_apex(int trials)
{
	for (int t = 0; t < trials; t++) {
		clear_trusted_wildcard_domains();
		clear_trusted_domains();

		char base_dom[96];
		gen_domain_name(base_dom, sizeof(base_dom), rng_range(2, 3), 1);

		/* Randomly choose "*." or "." prefix style */
		char pattern[112];
		if (rng_u32(2) == 0)
			snprintf(pattern, sizeof(pattern), "*.%s", base_dom);
		else
			snprintf(pattern, sizeof(pattern), ".%s", base_dom);

		parse_trusted_wildcard_domain_string(pattern);
		t_domain_trusted *wd = get_trusted_wildcard_domains();
		PROP_ASSERT_LOOP(wd != NULL && strcmp(wd->domain, pattern) == 0,
				 t, "wildcard domain registered");

		/* 1. Subdomain match (case-insensitive) */
		char sub_lbl[24], sub_query[140];
		gen_alpha_label(sub_lbl, 2, 10, 1);
		snprintf(sub_query, sizeof(sub_query), "%s.%s", sub_lbl, base_dom);
		for (size_t i = 0; sub_query[i]; i++) {
			if (isalpha((unsigned char)sub_query[i]) && rng_u32(2))
				sub_query[i] = (char)(isupper((unsigned char)sub_query[i]) ?
						      tolower((unsigned char)sub_query[i]) :
						      toupper((unsigned char)sub_query[i]));
		}
		char ip1[32], ip2[32];
		gen_random_ipv4(ip1, sizeof(ip1));
		gen_random_ipv6(ip2, sizeof(ip2));

		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(sub_query, ip1) == 1,
				 t, "subdomain matches wildcard case-insensitively on 1st add");
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(sub_query, ip1) == 0,
				 t, "duplicate IP on wildcard returns 0 (idempotent)");

		/* 2. Apex domain match (3a3841d): base_dom itself matches *.base_dom / .base_dom */
		char apex_query[96];
		snprintf(apex_query, sizeof(apex_query), "%s", base_dom);
		for (size_t i = 0; apex_query[i]; i++) {
			if (isalpha((unsigned char)apex_query[i]))
				apex_query[i] = (char)(rng_u32(2) ? toupper((unsigned char)apex_query[i])
								  : tolower((unsigned char)apex_query[i]));
		}
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(apex_query, ip2) == 1,
				 t, "apex domain matches wildcard case-insensitively");

		/* 3. Fake prefix and unrelated suffix MUST NOT match */
		char fake_prefix[128], fake_suffix[128], ip_bad[32];
		gen_random_ipv4(ip_bad, sizeof(ip_bad));
		snprintf(fake_prefix, sizeof(fake_prefix), "evil-%s", base_dom);
		snprintf(fake_suffix, sizeof(fake_suffix), "%s.evil.test", base_dom);
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(fake_prefix, ip_bad) == 0,
				 t, "fake prefix domain must not match wildcard");
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(fake_suffix, ip_bad) == 0,
				 t, "fake suffix domain must not match wildcard");

		/* 4. Add/del comma-separated trusted & wildcard strings (8fda12c) */
		char d_extra1[64], d_extra2[64], combined[192];
		gen_domain_name(d_extra1, sizeof(d_extra1), 2, 0);
		gen_domain_name(d_extra2, sizeof(d_extra2), 2, 0);
		snprintf(combined, sizeof(combined), " , %s , , %s ", d_extra1, d_extra2);
		parse_user_trusted_domain_string(combined);
		parse_trusted_wildcard_domain_string(combined);

		parse_del_trusted_domain_string(d_extra1);
		parse_del_trusted_wildcard_domain_string(pattern);
		parse_del_trusted_wildcard_domain_string(NULL);
		parse_user_trusted_domain_string(NULL);

		/* After deleting pattern, base_dom must no longer match */
		if (strcasecmp(d_extra2, base_dom) != 0 && strcasecmp(d_extra1, base_dom) != 0) {
			char ip3[32];
			gen_random_ipv4(ip3, sizeof(ip3));
			PROP_ASSERT_LOOP(add_wildcard_resolved_ip(sub_query, ip3) == 0,
					 t, "deleted wildcard pattern no longer matches");
		}
	}
	clear_trusted_wildcard_domains();
	clear_trusted_domains();
	printf("PASS prop_wildcard_domain_matching_and_apex (%d trials)\n", trials);
}

static void
prop_config_deprecated_and_security_defaults(int trials)
{
	for (int t = 0; t < trials; t++) {
		teardown_base_test_config();
		config_init();

		s_config *cfg = config_get_config();
		PROP_ASSERT_LOOP(cfg->privileged_ops_secret == NULL,
				 t, "config_init leaves privileged_ops_secret NULL");
		PROP_ASSERT_LOOP(cfg->tls_insecure == 0,
				 t, "config_init sets tls_insecure=0 by default");
		PROP_ASSERT_LOOP(!is_portal_auth_disabled(),
				 t, "config_init enables portal auth by default");

		int dep_dns_fwd = (int)rng_u32(2);
		int dep_cna = (int)rng_u32(2);
		int tls_insec = (int)rng_u32(2);
		int dis_portal = (int)rng_u32(2);
		int ttl = rng_range(-10, 90000);
		int smax = rng_range(0, 70000);
		char mac[32];
		if (rng_u32(2))
			gen_random_mac(mac, sizeof(mac), 1, 1);
		else
			snprintf(mac, sizeof(mac), "bad-mac-%d", t);

		char conf_text[1024];
		int n = snprintf(conf_text, sizeof(conf_text),
			"DeviceID dev-%d\n"
			"GatewaySetting {\n"
			"  GatewayID gw-%d\n"
			"  GatewayInterface lo\n"
			"}\n"
			"EnableDNSForward %s\n"
			"BypassAppleCNA %s\n"
			"TlsInsecure %s\n"
			"DisablePortalAuth %s\n"
			"PortalTicketTTL %d\n"
			"PortalTicketStoreMax %d\n"
			"AntiNatPermitMacs %s\n",
			t, t,
			dep_dns_fwd ? "yes" : "no",
			dep_cna ? "1" : "0",
			tls_insec ? "yes" : "no",
			dis_portal ? "1" : "0",
			ttl,
			smax,
			mac);
		PROP_ASSERT_LOOP(n > 0 && (size_t)n < sizeof(conf_text), t, "conf buffer fit");

		free(cfg->configfile);
		cfg->configfile = safe_strdup("/tmp/prop_virtual_wifidogx.conf");
		g_virtual_conf_buf = conf_text;
		g_virtual_conf_len = (size_t)n;
		config_read();
		g_virtual_conf_buf = NULL;
		g_virtual_conf_len = 0;

		PROP_ASSERT_LOOP(cfg->tls_insecure == tls_insec,
				 t, "TlsInsecure parsed accurately");
		PROP_ASSERT_LOOP(cfg->disable_portal_auth == dis_portal,
				 t, "DisablePortalAuth parsed accurately");
		if (ttl > 0 && ttl <= 86400) {
			PROP_ASSERT_LOOP(cfg->portal_ticket_ttl == ttl,
					 t, "valid PortalTicketTTL accepted");
		} else {
			PROP_ASSERT_LOOP(cfg->portal_ticket_ttl == PORTAL_TICKET_DEFAULT_TTL,
					 t, "out-of-range PortalTicketTTL rejected");
		}
		if (smax >= 16 && smax <= 65536) {
			PROP_ASSERT_LOOP(cfg->portal_ticket_store_max == smax,
					 t, "valid PortalTicketStoreMax accepted");
		} else {
			PROP_ASSERT_LOOP(cfg->portal_ticket_store_max == PORTAL_TICKET_DEFAULT_STORE_MAX,
					 t, "out-of-range PortalTicketStoreMax rejected");
		}
		if (is_valid_mac(mac)) {
			PROP_ASSERT_LOOP(cfg->anti_nat_permit_macs && strcmp(cfg->anti_nat_permit_macs, mac) == 0,
					 t, "valid AntiNatPermitMacs accepted");
		} else {
			PROP_ASSERT_LOOP(cfg->anti_nat_permit_macs == NULL,
					 t, "invalid AntiNatPermitMacs rejected");
		}
	}
	teardown_base_test_config();
	config_init();
	setup_base_test_config();
	printf("PASS prop_config_deprecated_and_security_defaults (%d trials)\n", trials);
}

/* ============================================================================
 * P3 & P4: DNS Snoop RFC1035 Parser Bounds, Compression Loops & Wire Keys
 * Commits: 2f65f8c, bc2e961, f386965, 6519428, 8aaa4c1, 061c440, 5b9a26b
 * ============================================================================ */

static int
encode_dns_labels(unsigned char *buf, int buf_sz, int offset, const char *domain)
{
	const char *p = domain;
	int pos = offset;
	while (*p) {
		const char *dot = strchr(p, '.');
		size_t len = dot ? (size_t)(dot - p) : strlen(p);
		if (len == 0 || len > 63 || pos + 1 + (int)len >= buf_sz)
			return -1;
		buf[pos++] = (unsigned char)len;
		memcpy(buf + pos, p, len);
		pos += (int)len;
		p = dot ? dot + 1 : p + len;
	}
	if (pos >= buf_sz)
		return -1;
	buf[pos++] = 0;
	return pos;
}

static void
prop_dns_parse_name_bounds_and_loops(int trials)
{
	for (int t = 0; t < trials; t++) {
		unsigned char pkt[512];
		memset(pkt, 0, sizeof(pkt));

		/* 1. Valid uncompressed + backward-compressed DNS names */
		char dom[160], suffix[80], prefix[64];
		gen_domain_name(suffix, sizeof(suffix), rng_range(1, 3), 1);
		gen_alpha_label(prefix, 1, 20, 1);

		int off_suffix = 12;
		int after_suffix = encode_dns_labels(pkt, sizeof(pkt), off_suffix, suffix);
		PROP_ASSERT_LOOP(after_suffix > off_suffix, t, "encode suffix");

		int name_off = after_suffix + rng_range(0, 8);
		int plen = (int)strlen(prefix);
		pkt[name_off] = (unsigned char)plen;
		memcpy(pkt + name_off + 1, prefix, (size_t)plen);
		int ptr_off = name_off + 1 + plen;
		pkt[ptr_off] = (unsigned char)(0xC0 | ((off_suffix >> 8) & 0x3F));
		pkt[ptr_off + 1] = (unsigned char)(off_suffix & 0xFF);
		int total_len = ptr_off + 2;

		snprintf(dom, sizeof(dom), "%s.%s", prefix, suffix);
		for (size_t i = 0; dom[i]; i++)
			dom[i] = (char)tolower((unsigned char)dom[i]);

		char parsed[MAX_DNS_NAME];
		int next_off = parse_dns_name(pkt, total_len, name_off, parsed, sizeof(parsed));
		PROP_ASSERT_LOOP(next_off == ptr_off + 2, t, "compressed name returns post-pointer offset");
		PROP_ASSERT_LOOP(strcmp(parsed, dom) == 0, t, "compressed name decoded lowercase");
		PROP_ASSERT_LOOP(parse_dns_name(pkt, total_len, name_off, NULL, 0) == ptr_off + 2,
				 t, "skip_only matches parsed offset");

		/* 2. Malformed inputs MUST return -1 without OOB access */
		unsigned char bad[256];
		memset(bad, 0, sizeof(bad));
		int mode = t % 6;
		int bad_len = 64;
		int bad_off = 12;

		if (mode == 0) {
			/* Self-loop pointer at offset 12 -> 12 */
			bad[12] = 0xC0;
			bad[13] = 12;
		} else if (mode == 1) {
			/* Mutual / forward loop: 12 -> 20, 20 -> 12 */
			bad[12] = 0xC0; bad[13] = 20;
			bad[20] = 0xC0; bad[21] = 12;
		} else if (mode == 2) {
			/* Label length > 63 (0x41..0xBF) */
			bad[12] = (unsigned char)(0x40 + rng_range(1, 0x7E));
			bad_len = 64;
		} else if (mode == 3) {
			/* Label extends past payload_len */
			bad[12] = 20;
			bad_len = 12 + 1 + rng_range(0, 19);
		} else if (mode == 4) {
			/* Truncated compression pointer (only 1 byte left) */
			bad[12] = 0xC0;
			bad_len = 13;
		} else {
			/* Missing terminating NUL label (fills to bad_len without 0 byte) */
			bad[12] = 3; bad[13] = 'a'; bad[14] = 'b'; bad[15] = 'c';
			bad[16] = 3; bad[17] = 'd'; bad[18] = 'e'; bad[19] = 'f';
			bad_len = 20;
		}

		char bad_out[MAX_DNS_NAME];
		PROP_ASSERT_LOOP(parse_dns_name(bad, bad_len, bad_off, bad_out, sizeof(bad_out)) == -1,
				 t, "malformed DNS wire name returns -1");
		PROP_ASSERT_LOOP(parse_dns_name(bad, bad_len, -1, bad_out, sizeof(bad_out)) == -1,
				 t, "negative offset returns -1");
		PROP_ASSERT_LOOP(parse_dns_name(bad, bad_len, bad_len, bad_out, sizeof(bad_out)) == -1,
				 t, "offset == payload_len returns -1");
	}
	printf("PASS prop_dns_parse_name_bounds_and_loops (%d trials)\n", trials);
}

static void
prop_dns_snoop_event_and_wire_key(int trials)
{
	/* Static ABI layout checks (bc2e961) */
	PROP_ASSERT(offsetof(struct raw_dns_data, pkt_len) == 0, "raw_dns_data pkt_len at 0");
	PROP_ASSERT(offsetof(struct raw_dns_data, dns_payload) == 45, "raw_dns_data packed payload offset 45");
	PROP_ASSERT(sizeof(struct raw_dns_data) == 45 + MAX_DNS_PAYLOAD_LEN, "raw_dns_data packed total size");

	for (int t = 0; t < trials; t++) {
		clear_trusted_wildcard_domains();

		/* 1. Fuzzed raw_dns_data boundary rejections */
		struct raw_dns_data ev;
		memset(&ev, 0, sizeof(ev));
		if (t % 3 == 0) {
			ev.pkt_len = 0;
		} else if (t % 3 == 1) {
			ev.pkt_len = MAX_DNS_PAYLOAD_LEN + 1U + rng_u32(500);
		} else {
			ev.pkt_len = (uint32_t)rng_range(12, MAX_DNS_PAYLOAD_LEN);
			for (uint32_t i = 0; i < ev.pkt_len; i++)
				ev.dns_payload[i] = (unsigned char)rng_u32(256);
		}
		handle_portal_dns_event(NULL, &ev, sizeof(ev));
		handle_portal_dns_event(NULL, &ev, offsetof(struct raw_dns_data, dns_payload));

		/* 2. Valid DNS response packet learns A/AAAA for matching wildcard domain */
		char dom[96], pat[112], ip_str[INET6_ADDRSTRLEN];
		gen_domain_name(dom, sizeof(dom), 2, 1);
		snprintf(pat, sizeof(pat), "*.%s", dom);
		parse_trusted_wildcard_domain_string(pat);

		memset(&ev, 0, sizeof(ev));
		unsigned char *p = ev.dns_payload;
		uint16_t flags = htons(0x8180); /* QR=1 response */
		uint16_t qd = htons(1);
		uint16_t an = htons(1);
		memcpy(p + 2, &flags, 2);
		memcpy(p + 4, &qd, 2);
		memcpy(p + 6, &an, 2);
		int qend = encode_dns_labels(p, MAX_DNS_PAYLOAD_LEN, 12, dom);
		PROP_ASSERT_LOOP(qend > 12 && qend + 4 + 12 + 16 <= MAX_DNS_PAYLOAD_LEN, t, "dns resp fit");
		p[qend] = 0; p[qend + 1] = 1; p[qend + 2] = 0; p[qend + 3] = 1;
		int off = qend + 4;
		/* Answer NAME as compression pointer to 12 */
		p[off++] = 0xC0; p[off++] = 12;
		int is_v6 = (t & 1);
		uint16_t rtype = htons(is_v6 ? 28 : 1);
		uint16_t rclass = htons(1);
		uint16_t rdlen = htons(is_v6 ? 16 : 4);
		memcpy(p + off, &rtype, 2); off += 2;
		memcpy(p + off, &rclass, 2); off += 2;
		off += 4; /* TTL */
		memcpy(p + off, &rdlen, 2); off += 2;
		if (is_v6) {
			gen_random_ipv6(ip_str, sizeof(ip_str));
			struct in6_addr a6;
			inet_pton(AF_INET6, ip_str, &a6);
			memcpy(p + off, &a6, 16);
			off += 16;
		} else {
			gen_random_ipv4(ip_str, sizeof(ip_str));
			struct in_addr a4;
			inet_pton(AF_INET, ip_str, &a4);
			memcpy(p + off, &a4, 4);
			off += 4;
		}
		ev.pkt_len = (uint32_t)off;
		handle_portal_dns_event(NULL, &ev, sizeof(ev));

		t_domain_trusted *wd = get_trusted_wildcard_domains();
		PROP_ASSERT_LOOP(wd && wd->ips_trusted && strcmp(wd->ips_trusted->ip, ip_str) == 0,
				 t, "handle_portal_dns_event learned wildcard resolved IP");

#ifdef HAVE_LIBBPF
		/* 3. Captive domain wire key case-insensitivity, >64B bound, and EBADF recovery */
		mock_bpf_reset();
		g_mock_bpf_active = 1;

		char mixed[48], lower_dom[48];
		gen_domain_name(lower_dom, sizeof(lower_dom), 2, 0);
		snprintf(mixed, sizeof(mixed), "%s", lower_dom);
		for (size_t i = 0; mixed[i]; i++) {
			if (isalpha((unsigned char)mixed[i]) && rng_u32(2))
				mixed[i] = (char)toupper((unsigned char)mixed[i]);
		}
		char key_m[CAPTIVE_DOMAIN_KEY_LEN], key_l[CAPTIVE_DOMAIN_KEY_LEN];
		PROP_ASSERT_LOOP(domain_to_wire_key(mixed, key_m, sizeof(key_m)) == 0,
				 t, "domain_to_wire_key valid mixed case");
		PROP_ASSERT_LOOP(domain_to_wire_key(lower_dom, key_l, sizeof(key_l)) == 0,
				 t, "domain_to_wire_key valid lowercase");
		PROP_ASSERT_LOOP(memcmp(key_m, key_l, CAPTIVE_DOMAIN_KEY_LEN) == 0,
				 t, "captive wire key is case-insensitive and zero-padded identically");

		g_mock_bpf_ebadf_inject = 1;
		PROP_ASSERT_LOOP(captive_domain_map_set(mixed, "1.1.1.1") == 0 && g_mock_bpf_obj_get_calls >= 2,
				 t, "captive_domain_map_set recovers from EBADF");
		PROP_ASSERT_LOOP(captive_domain_map_is_learned(lower_dom) == 0,
				 t, "seed entry starts unlearned");
		PROP_ASSERT_LOOP(captive_domain_map_learn(lower_dom, "93.184.216.34") == 0,
				 t, "captive_domain_map_learn updates existing seeded key");
		PROP_ASSERT_LOOP(captive_domain_map_is_learned(mixed) == 1,
				 t, "learned flag visible regardless of query case");

		/* Overlong domain >= 64 wire bytes rejected */
		char overlong[80];
		memset(overlong, 'a', 63);
		overlong[63] = '\0';
		PROP_ASSERT_LOOP(domain_to_wire_key(overlong, key_m, sizeof(key_m)) == -1,
				 t, "64B wire key overflow rejected");
		PROP_ASSERT_LOOP(domain_to_wire_key("", key_m, sizeof(key_m)) == -1,
				 t, "empty domain rejected");

		g_mock_bpf_active = 0;
		pthread_mutex_lock(&captive_map_lock);
		if (captive_map_fd >= 0) {
			close(captive_map_fd);
			captive_map_fd = -1;
		}
		pthread_mutex_unlock(&captive_map_lock);
#endif
	}
	clear_trusted_wildcard_domains();
	printf("PASS prop_dns_snoop_event_and_wire_key (%d trials)\n", trials);
}

/* ============================================================================
 * P5-P8: portal_ticket Issuance / Verify / Consume / Tamper / Capacity Bounds
 * Commits: 2c317c3, 432778f, 5b9a26b, eb8e8be
 * ============================================================================ */

static void
prop_portal_ticket_invariants(int trials)
{
	s_config *cfg = config_get_config();
	free(cfg->portal_ticket_secret);
	cfg->portal_ticket_secret = safe_strdup("00112233445566778899aabbccddeeff");
	cfg->portal_ticket_ttl = 120;
	cfg->portal_ticket_store_max = 1024;
	portal_ticket_cleanup();
	portal_ticket_init();

	for (int t = 0; t < trials; t++) {
		char dev_id[32], gw_id[32], mac[24], norm_mac[18], ip[INET6_ADDRSTRLEN];
		gen_alpha_label(dev_id, 4, 16, 1);
		gen_alpha_label(gw_id, 3, 12, 0);
		gen_random_mac(mac, sizeof(mac), 1, 1);
		if (t & 1)
			gen_random_ipv6(ip, sizeof(ip));
		else
			gen_random_ipv4(ip, sizeof(ip));

		free(cfg->device_id);
		cfg->device_id = safe_strdup(dev_id);

		PROP_ASSERT_LOOP(portal_ticket_normalize_mac(mac, norm_mac, sizeof(norm_mac)) == 0,
				 t, "valid MAC normalizes");
		PROP_ASSERT_LOOP(strlen(norm_mac) == 17, t, "normalized MAC len 17");

		char *blob = portal_ticket_issue(dev_id, gw_id, mac, ip);
		PROP_ASSERT_LOOP(blob != NULL, t, "portal_ticket_issue succeeds");

		portal_ticket_payload_t pl;
		PROP_ASSERT_LOOP(portal_ticket_verify(blob, &pl) == 0,
				 t, "fresh ticket verifies");
		PROP_ASSERT_LOOP(strcasecmp(pl.device_id, dev_id) == 0 &&
				 strcmp(pl.gw_id, gw_id) == 0 &&
				 strcmp(pl.mac, norm_mac) == 0 &&
				 strcmp(pl.ip, ip) == 0 &&
				 strcmp(pl.scope, PORTAL_TICKET_SCOPE) == 0 &&
				 pl.v == 1,
				 t, "verified payload matches issued fields & normalized MAC");

		/* Tamper test: mutate a random byte in payload or signature */
		char *tampered = safe_strdup(blob);
		size_t blen = strlen(tampered);
		size_t flip_idx = (size_t)rng_u32((uint32_t)blen);
		if (tampered[flip_idx] == '.')
			flip_idx = (flip_idx + 1) % blen;
		tampered[flip_idx] = (tampered[flip_idx] == 'A') ? 'B' : 'A';
		portal_ticket_payload_t bad_pl;
		PROP_ASSERT_LOOP(portal_ticket_verify(tampered, &bad_pl) == -1,
				 t, "tampered ticket rejected");
		free(tampered);

		/* Device ID mismatch rejected */
		free(cfg->device_id);
		cfg->device_id = safe_strdup("wrong-device-id");
		PROP_ASSERT_LOOP(portal_ticket_verify(blob, &bad_pl) == -1,
				 t, "mismatched device_id rejected");
		free(cfg->device_id);
		cfg->device_id = safe_strdup(dev_id);

		/* Single-use consume + replay rejection */
		PROP_ASSERT_LOOP(portal_ticket_consume(pl.tid) == 0,
				 t, "1st consume succeeds");
		PROP_ASSERT_LOOP(portal_ticket_consume(pl.tid) == -1,
				 t, "2nd consume replay rejected");
		PROP_ASSERT_LOOP(portal_ticket_verify(blob, &bad_pl) == -1,
				 t, "consumed ticket cannot verify");

		/* Invalid MAC normalization check */
		char bad_mac[24];
		gen_alpha_label(bad_mac, 3, 10, 0);
		PROP_ASSERT_LOOP(portal_ticket_normalize_mac(bad_mac, norm_mac, sizeof(norm_mac)) == -1,
				 t, "invalid MAC rejected by normalize_mac");

		free(blob);
	}

	/* Capacity eviction property (store_max bound) */
	free(cfg->device_id);
	cfg->device_id = safe_strdup("prop-dev-01");
	for (int t = 0; t < trials; t++) {
		portal_ticket_cleanup();
		cfg->portal_ticket_store_max = rng_range(16, 32);
		portal_ticket_init();

		int total_issue = cfg->portal_ticket_store_max + 8;
		char *blobs[48];
		memset(blobs, 0, sizeof(blobs));
		for (int i = 0; i < total_issue; i++) {
			char mac[20], ip[24];
			snprintf(mac, sizeof(mac), "02:ca:00:00:%02x:%02x", (i >> 8) & 0xff, i & 0xff);
			snprintf(ip, sizeof(ip), "10.20.%d.%d", (i / 250) & 0xff, 1 + (i % 250));
			blobs[i] = portal_ticket_issue("prop-dev-01", "prop-gw1", mac, ip);
			if (!blobs[i]) {
				for (int j = 0; j < i; j++) free(blobs[j]);
				PROP_ASSERT_LOOP(0, t, "burst issue succeeds");
			}
		}
		int valid_count = 0;
		portal_ticket_payload_t pl;
		for (int i = 0; i < total_issue; i++) {
			if (portal_ticket_verify(blobs[i], &pl) == 0)
				valid_count++;
		}
		int newest_ok = (portal_ticket_verify(blobs[total_issue - 1], &pl) == 0 &&
				 portal_ticket_consume(pl.tid) == 0);
		for (int i = 0; i < total_issue; i++)
			free(blobs[i]);
		PROP_ASSERT_LOOP(valid_count <= cfg->portal_ticket_store_max,
				 t, "store never holds more than store_max valid tickets");
		PROP_ASSERT_LOOP(newest_ok,
				 t, "newest ticket remains valid and consumable within capacity");
	}

	portal_ticket_cleanup();
	printf("PASS prop_portal_ticket_invariants (%d lifecycle + %d capacity trials)\n", trials, trials);
}

/* ============================================================================
 * P9: client_list State Machine & Hash-Index Parity vs Linear Scan Oracle
 * Commits: e9ed9dc, eb8e8be (hash-indexed lookup)
 * ============================================================================ */

static t_client *
oracle_find_by_ip(const char *ip)
{
	if (!ip) return NULL;
	for (t_client *p = client_get_first_client(); p; p = p->next) {
		if ((p->ip && strcmp(p->ip, ip) == 0) ||
		    (p->ip6 && strcmp(p->ip6, ip) == 0))
			return p;
	}
	return NULL;
}

static t_client *
oracle_find_by_mac(const char *mac)
{
	if (!mac) return NULL;
	for (t_client *p = client_get_first_client(); p; p = p->next) {
		if (p->mac && strcasecmp(p->mac, mac) == 0)
			return p;
	}
	return NULL;
}

static t_client *
oracle_find_by_token(const char *tok)
{
	if (!tok) return NULL;
	for (t_client *p = client_get_first_client(); p; p = p->next) {
		if (p->token && strcmp(p->token, tok) == 0)
			return p;
	}
	return NULL;
}

static t_client *
oracle_find(const char *ip, const char *mac)
{
	if (!ip || !mac) return NULL;
	for (t_client *p = client_get_first_client(); p; p = p->next) {
		if (p->mac && strcasecmp(p->mac, mac) == 0 &&
		    ((p->ip && strcmp(p->ip, ip) == 0) ||
		     (p->ip6 && strcmp(p->ip6, ip) == 0)))
			return p;
	}
	return NULL;
}

static t_client *
oracle_find_by_id(unsigned long long id)
{
	for (t_client *p = client_get_first_client(); p; p = p->next) {
		if (p->id == id)
			return p;
	}
	return NULL;
}

static void
randomize_case(const char *src, char *dst, size_t dst_sz)
{
	size_t i;
	for (i = 0; src[i] && i + 1 < dst_sz; i++) {
		char c = src[i];
		if (isalpha((unsigned char)c))
			c = (char)(rng_u32(2) ? toupper((unsigned char)c) : tolower((unsigned char)c));
		dst[i] = c;
	}
	dst[i] = '\0';
}

struct cl_stress_arg {
	t_gateway_setting *gw;
	int iters;
	volatile int stop;
};

static void *
cl_stress_dup_worker(void *arg)
{
	struct cl_stress_arg *sa = arg;
	for (int i = 0; i < sa->iters && !__atomic_load_n(&sa->stop, __ATOMIC_ACQUIRE); i++) {
		t_client *sub = NULL;
		LOCK_CLIENT_LIST();
		client_list_dup(&sub);
		UNLOCK_CLIENT_LIST();
		/* Destroy duplicated list OUTSIDE lock (regression for unlocked last_hit race) */
		client_list_destroy(sub);
	}
	return NULL;
}

static void *
cl_stress_mutator_worker(void *arg)
{
	struct cl_stress_arg *sa = arg;
	for (int i = 0; i < sa->iters; i++) {
		char ip4[32], ip6[64], mac[20], tok[24];
		int slot = i % 16;
		snprintf(ip4, sizeof(ip4), "10.88.%d.%d", (i / 100) & 0xff, 1 + (i % 200));
		snprintf(ip6, sizeof(ip6), "2001:0db8:85a3:0000:0000:8a2e:0370:%04x", (unsigned int)(0x1000 + (i % 64)));
		snprintf(mac, sizeof(mac), "02:88:aa:bb:cc:%02x", slot);
		snprintf(tok, sizeof(tok), "mt-tok-%02d", slot);

		LOCK_CLIENT_LIST();
		t_client *c = client_list_find_by_mac(mac);
		if (!c) {
			client_list_add((i & 1) ? ip6 : ip4, mac, tok, sa->gw);
		} else {
			if (i % 3 == 0) {
				free(c->ip);
				c->ip = safe_strdup(ip4);
				free(c->ip6);
				c->ip6 = safe_strdup(ip6);
			} else if (i % 5 == 0) {
				client_list_delete(c);
			} else {
				(void)client_list_find_by_ip(c->ip ? c->ip : ip6);
				(void)client_list_find_by_token(tok);
				(void)client_list_find_by_client_id(c->id);
			}
		}
		UNLOCK_CLIENT_LIST();
	}
	return NULL;
}

static void
prop_client_list_hash_parity_state_machine(int trials)
{
	t_gateway_setting *gw = get_gateway_settings();
	enum { POOL = 64 };
	char pool_ip4[POOL][32], pool_ip6[POOL][64], pool_mac[POOL][20], pool_tok[POOL][24];
	for (int i = 0; i < POOL; i++) {
		snprintf(pool_ip4[i], sizeof(pool_ip4[i]), "10.66.%d.%d", i / 250, 1 + (i % 250));
		if (i % 4 == 0)
			snprintf(pool_ip6[i], sizeof(pool_ip6[i]), "2001:db8:0:1::%04x", (unsigned int)(i + 1));
		else if (i % 4 == 1)
			snprintf(pool_ip6[i], sizeof(pool_ip6[i]), "fe80::1ff:fe23:4567:%04x", (unsigned int)(i + 1));
		else if (i % 4 == 2)
			snprintf(pool_ip6[i], sizeof(pool_ip6[i]), "2001:0db8:85a3:0000:0000:8a2e:0370:%04x", (unsigned int)(i + 1));
		else
			snprintf(pool_ip6[i], sizeof(pool_ip6[i]), "fd00:10:20:30:40:50:60:%04x", (unsigned int)(i + 1));
		snprintf(pool_mac[i], sizeof(pool_mac[i]), "02:66:aa:00:%02x:%02x", (i >> 8) & 0xff, i & 0xff);
		snprintf(pool_tok[i], sizeof(pool_tok[i]), "tok-p9-%03d", i);
	}

	client_list_init();

#define PROP_ASSERT_UNLOCKED(cond, trial, msg) do { \
	if (!(cond)) { \
		UNLOCK_CLIENT_LIST(); \
		fprintf(stderr, "PROP FAIL %s:%d trial=%d (seed=0x%llx): %s\n", \
			__FILE__, __LINE__, (int)(trial), (unsigned long long)g_rng_state, (msg)); \
		g_failures++; \
		return; \
	} \
} while (0)

	/* Phase A: randomized state machine over 300+ trials verifying hash vs linear parity */
	for (int t = 0; t < trials; t++) {
		int op = rng_range(0, 12);
		int k1 = (int)rng_u32(POOL);
		int k2 = (int)rng_u32(POOL);
		/* Deliberately allow duplicate MACs/tokens on small modulus to test head-first order */
		int mac_idx = (t % 3 == 0) ? (k1 % 8) : k1;
		int tok_idx = (t % 4 == 0) ? (k1 % 6) : k1;

		LOCK_CLIENT_LIST();
		if (op <= 2) {
			/* Add IPv4 or 16..39-char IPv6 client (sometimes with randomized uppercase MAC) */
			char mac_var[20];
			randomize_case(pool_mac[mac_idx], mac_var, sizeof(mac_var));
			const char *ip = (rng_u32(3) == 0) ? pool_ip6[k1] : pool_ip4[k1];
			t_client *added = client_list_add(ip, mac_var, pool_tok[tok_idx], gw);
			PROP_ASSERT_UNLOCKED(added != NULL, t, "valid client_list_add succeeds");
		} else if (op == 3) {
			/* Direct client_list_insert_client (snapshot dual-stack style) */
			t_client *c = client_get_new();
			c->ip = safe_strdup(pool_ip4[k1]);
			c->ip6 = safe_strdup(pool_ip6[k1]);
			c->mac = safe_strdup(pool_mac[mac_idx]);
			c->token = safe_strdup(pool_tok[tok_idx]);
			c->gw_setting = gw;
			client_list_insert_client(c);
		} else if (op == 4) {
			/* Post-find_by_mac consecutive multi-hit + mid-CS interleaved lookups/add before mutation */
			int m1 = mac_idx;
			int m2 = (mac_idx + 1 + (int)rng_u32(7)) % POOL;
			char mv1[20], mv2[20];
			randomize_case(pool_mac[m1], mv1, sizeof(mv1));
			randomize_case(pool_mac[m2], mv2, sizeof(mv2));
			t_client *c1 = client_list_find_by_mac(mv1);
			t_client *c2 = client_list_find_by_mac(mv2);
			/* Interleave mid-CS find_by_ip / find / add before mutating c1 & c2 */
			(void)client_list_find_by_ip(pool_ip4[k1]);
			(void)client_list_find(pool_ip4[k1], mv1);
			if (t % 2 == 0) {
				int kadd = (k2 + 3) % POOL;
				(void)client_list_add(pool_ip4[kadd], pool_mac[kadd], pool_tok[kadd], gw);
			}
			if (c1) {
				free(c1->ip);
				c1->ip = safe_strdup(pool_ip4[k2]);
				free(c1->ip6);
				c1->ip6 = safe_strdup(pool_ip6[k2]);
			}
			if (c2 && c2 != c1) {
				int k3 = (k2 + 1) % POOL;
				free(c2->ip);
				c2->ip = safe_strdup(pool_ip4[k3]);
				free(c2->ip6);
				c2->ip6 = safe_strdup(pool_ip6[k3]);
			}
		} else if (op == 5) {
			/* Post-find_by_client_id / find_by_ip / find_by_token IPv4+IPv6 mutations */
			t_client *c = NULL;
			int which = (int)rng_u32(3);
			if (which == 0) {
				t_client *head = client_get_first_client();
				if (head)
					c = client_list_find_by_client_id(head->id);
			} else if (which == 1) {
				c = client_list_find_by_ip((t & 1) ? pool_ip6[k1] : pool_ip4[k1]);
			} else {
				c = client_list_find_by_token(pool_tok[tok_idx]);
			}
			if (c) {
				free(c->ip);
				c->ip = safe_strdup(pool_ip4[k2]);
				free(c->ip6);
				c->ip6 = safe_strdup(pool_ip6[k2]);
			}
		} else if (op == 6) {
			/* Delete head-matching MAC or IP */
			t_client *c = oracle_find_by_mac(pool_mac[mac_idx]);
			if (c)
				client_list_delete(c);
		} else if (op == 7) {
			/* Remove + manual free (IPv4 or IPv6) */
			t_client *c = oracle_find_by_ip((t & 1) ? pool_ip6[k1] : pool_ip4[k1]);
			if (c) {
				client_list_remove(c);
				client_free_node(c);
			}
		} else if (op == 8) {
			/* client_list_dup + client_list_destroy(sublist) MUST NOT touch global hash */
			t_client *sub = NULL;
			UNLOCK_CLIENT_LIST();
			int cnt = client_list_dup(&sub);
			client_list_destroy(sub);
			LOCK_CLIENT_LIST();
			(void)cnt;
		} else if (op == 9) {
			/* Invalid / empty / NULL IP rejected by client_list_add */
			PROP_ASSERT_UNLOCKED(client_list_add("999.999.1.1", pool_mac[0], "bad", gw) == NULL,
					     t, "invalid IPv4 rejected");
			PROP_ASSERT_UNLOCKED(client_list_add("", pool_mac[0], "bad", gw) == NULL,
					     t, "empty IP rejected");
			PROP_ASSERT_UNLOCKED(client_list_add(NULL, pool_mac[0], "bad", gw) == NULL,
					     t, "NULL IP rejected");
		} else {
			/* Periodic reset check */
			if (t % 50 == 49) {
				t_client *cur = client_get_first_client();
				while (cur) {
					t_client *nxt = cur->next;
					client_list_delete(cur);
					cur = nxt;
				}
				client_list_init();
			}
		}

		/* Exercise UNLOCK_CLIENT_LIST() auto-sync on even trials, explicit sync on odd trials */
		if (t & 1) {
			client_list_sync_pending();
		} else {
			UNLOCK_CLIENT_LIST();
			LOCK_CLIENT_LIST();
		}

		/* Assert 100% hash-index parity vs linear-scan oracle across ALL probe keys */
		int probe = (int)rng_u32(POOL);
		char probe_mac[20];
		randomize_case(pool_mac[probe % 16], probe_mac, sizeof(probe_mac));

		t_client *h_ip4 = client_list_find_by_ip(pool_ip4[probe]);
		t_client *o_ip4 = oracle_find_by_ip(pool_ip4[probe]);
		if (h_ip4 != o_ip4) {
			fprintf(stderr, "DIAG trial=%d ip=%s hash=%p(id=%llu,ip=%s,mac=%s) oracle=%p(id=%llu,ip=%s,mac=%s)\n",
				t, pool_ip4[probe],
				(void *)h_ip4, h_ip4 ? h_ip4->id : 0ULL, h_ip4 && h_ip4->ip ? h_ip4->ip : "NULL", h_ip4 && h_ip4->mac ? h_ip4->mac : "NULL",
				(void *)o_ip4, o_ip4 ? o_ip4->id : 0ULL, o_ip4 && o_ip4->ip ? o_ip4->ip : "NULL", o_ip4 && o_ip4->mac ? o_ip4->mac : "NULL");
		}
		PROP_ASSERT_UNLOCKED(h_ip4 == o_ip4,
				     t, "find_by_ip(v4) parity with linear scan");
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(pool_ip6[probe]) == oracle_find_by_ip(pool_ip6[probe]),
				     t, "find_by_ip(v6 16..39B) parity with linear scan");
		PROP_ASSERT_UNLOCKED(client_list_find_by_mac(probe_mac) == oracle_find_by_mac(probe_mac),
				     t, "find_by_mac (case-insensitive) parity with linear scan");
		PROP_ASSERT_UNLOCKED(client_list_find_by_token(pool_tok[probe % 12]) == oracle_find_by_token(pool_tok[probe % 12]),
				     t, "find_by_token parity with linear scan");
		PROP_ASSERT_UNLOCKED(client_list_find(pool_ip4[probe], probe_mac) == oracle_find(pool_ip4[probe], probe_mac),
				     t, "find(ip4, mac) parity with linear scan");
		PROP_ASSERT_UNLOCKED(client_list_find(pool_ip6[probe], probe_mac) == oracle_find(pool_ip6[probe], probe_mac),
				     t, "find(ip6 16..39B, mac) parity with linear scan");

		t_client *head = client_get_first_client();
		if (head) {
			PROP_ASSERT_UNLOCKED(client_list_find_by_client_id(head->id) == oracle_find_by_id(head->id),
					     t, "find_by_client_id parity with linear scan");
		}
		UNLOCK_CLIENT_LIST();
	}

	/* Phase A2: Guaranteed consecutive multi-find_by_mac + post-find_by_{id,ip,token} IPv4/IPv6 mutations */
	for (int t = 0; t < 40; t++) {
		char ip4_a0[32], ip4_a1[32], ip6_a0[64], ip6_a1[64], mac_a[20], tok_a[24];
		char ip4_b0[32], ip4_b1[32], ip6_b0[64], ip6_b1[64], mac_b[20], tok_b[24];
		snprintf(ip4_a0, sizeof(ip4_a0), "10.67.1.%d", 1 + (t % 200));
		snprintf(ip4_a1, sizeof(ip4_a1), "10.67.2.%d", 1 + (t % 200));
		snprintf(ip6_a0, sizeof(ip6_a0), "2001:db8:0:1::%04x", (unsigned int)(0x200 + t));
		snprintf(ip6_a1, sizeof(ip6_a1), "fe80::1ff:fe23:4567:%04x", (unsigned int)(0x200 + t));
		snprintf(mac_a, sizeof(mac_a), "02:67:01:00:00:%02x", t & 0xff);
		snprintf(tok_a, sizeof(tok_a), "tok-a2a-%03d", t);

		snprintf(ip4_b0, sizeof(ip4_b0), "10.67.3.%d", 1 + (t % 200));
		snprintf(ip4_b1, sizeof(ip4_b1), "10.67.4.%d", 1 + (t % 200));
		snprintf(ip6_b0, sizeof(ip6_b0), "2001:0db8:85a3:0000:0000:8a2e:0370:%04x", (unsigned int)(0x300 + t));
		snprintf(ip6_b1, sizeof(ip6_b1), "2001:0db8:85a3:0000:0000:8a2e:0370:%04x", (unsigned int)(0x400 + t));
		snprintf(mac_b, sizeof(mac_b), "02:67:02:00:00:%02x", t & 0xff);
		snprintf(tok_b, sizeof(tok_b), "tok-a2b-%03d", t);

		LOCK_CLIENT_LIST();
		t_client *ca = client_list_add(ip4_a0, mac_a, tok_a, gw);
		t_client *cb = client_list_add(ip4_b0, mac_b, tok_b, gw);
		PROP_ASSERT_UNLOCKED(ca != NULL && cb != NULL, t, "Phase A2 add pair");
		ca->ip6 = safe_strdup(ip6_a0);
		cb->ip6 = safe_strdup(ip6_b0);
		UNLOCK_CLIENT_LIST();

		/* Re-sync initial ip6 via find_by_mac then mutate BOTH before UNLOCK */
		LOCK_CLIENT_LIST();
		t_client *fa = client_list_find_by_mac(mac_a);
		t_client *fb = client_list_find_by_mac(mac_b);
		PROP_ASSERT_UNLOCKED(fa == ca && fb == cb, t, "consecutive find_by_mac hits");
		free(fa->ip); fa->ip = safe_strdup(ip4_a1);
		free(fa->ip6); fa->ip6 = safe_strdup(ip6_a1);
		free(fb->ip); fb->ip = safe_strdup(ip4_b1);
		free(fb->ip6); fb->ip6 = safe_strdup(ip6_b1);
		UNLOCK_CLIENT_LIST();

		LOCK_CLIENT_LIST();
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ip4_a0) == oracle_find_by_ip(ip4_a0) &&
				     client_list_find_by_ip(ip4_a1) == ca &&
				     client_list_find_by_ip(ip6_a1) == ca &&
				     client_list_find_by_ip(ip4_b0) == oracle_find_by_ip(ip4_b0) &&
				     client_list_find_by_ip(ip4_b1) == cb &&
				     client_list_find_by_ip(ip6_b1) == cb,
				     t, "multi-find_by_mac mutations synced for both clients");

		/* Now mutate via find_by_client_id, find_by_ip, and find_by_token */
		t_client *by_id = client_list_find_by_client_id(ca->id);
		PROP_ASSERT_UNLOCKED(by_id == ca, t, "find_by_client_id hit");
		free(by_id->ip6); by_id->ip6 = safe_strdup(ip6_a0);
		t_client *by_ip = client_list_find_by_ip(ip4_b1);
		PROP_ASSERT_UNLOCKED(by_ip == cb, t, "find_by_ip hit");
		free(by_ip->ip); by_ip->ip = safe_strdup(ip4_b0);
		t_client *by_tok = client_list_find_by_token(tok_a);
		PROP_ASSERT_UNLOCKED(by_tok == ca, t, "find_by_token hit");
		free(by_tok->ip); by_tok->ip = safe_strdup(ip4_a0);
		UNLOCK_CLIENT_LIST();

		LOCK_CLIENT_LIST();
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ip4_a0) == ca &&
				     client_list_find_by_ip(ip6_a0) == ca &&
				     client_list_find_by_ip(ip4_b0) == cb &&
				     client_list_find_by_ip(ip4_a1) == oracle_find_by_ip(ip4_a1) &&
				     client_list_find_by_ip(ip4_b1) == oracle_find_by_ip(ip4_b1),
				     t, "post-find_by_{id,ip,token} mutations synced cleanly");

		/* Mid-CS pending_hits[] persistence regression:
		 * f1 = find_by_mac -> find_by_ip + find + add -> mutate f1->ip/ip6 -> verify mid-CS & post-UNLOCK */
		char ip4_mid[32], mac_mid[20], tok_mid[24];
		snprintf(ip4_mid, sizeof(ip4_mid), "10.67.5.%d", 1 + (t % 200));
		snprintf(mac_mid, sizeof(mac_mid), "02:67:03:00:00:%02x", t & 0xff);
		snprintf(tok_mid, sizeof(tok_mid), "tok-mid-%03d", t);

		t_client *f1 = client_list_find_by_mac(mac_a);
		PROP_ASSERT_UNLOCKED(f1 == ca, t, "mid-CS find_by_mac hit");
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ip4_a0) == ca, t, "mid-CS find_by_ip before mutation");
		PROP_ASSERT_UNLOCKED(client_list_find(ip4_a0, mac_a) == ca, t, "mid-CS find(ip,mac) before mutation");
		t_client *cmid = client_list_add(ip4_mid, mac_mid, tok_mid, gw);
		PROP_ASSERT_UNLOCKED(cmid != NULL, t, "mid-CS client_list_add");

		/* Now mutate f1->ip and f1->ip6 AFTER interleaved find_by_ip/find/add in same CS */
		free(f1->ip); f1->ip = safe_strdup(ip4_a1);
		free(f1->ip6); f1->ip6 = safe_strdup(ip6_a1);

		/* Mid-CS lookup triggers sync_pending_hits(0) and must preserve f1 for subsequent mutations */
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ip4_a1) == ca &&
				     client_list_find_by_ip(ip6_a1) == ca &&
				     client_list_find_by_ip(ip4_a0) == oracle_find_by_ip(ip4_a0) &&
				     client_list_find_by_ip(ip6_a0) == oracle_find_by_ip(ip6_a0),
				     t, "mid-CS mutation after interleaved find_by_ip/find/add synced");
		UNLOCK_CLIENT_LIST();

		LOCK_CLIENT_LIST();
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ip4_a1) == ca &&
				     client_list_find_by_ip(ip6_a1) == ca &&
				     client_list_find_by_ip(ip4_a0) == oracle_find_by_ip(ip4_a0) &&
				     client_list_find_by_ip(ip6_a0) == oracle_find_by_ip(ip6_a0) &&
				     client_list_find_by_ip(ip4_mid) == cmid,
				     t, "post-UNLOCK mid-CS pending_hits[] regression verified");

		client_list_delete(cmid);
		client_list_delete(ca);
		client_list_delete(cb);
		UNLOCK_CLIENT_LIST();
	}

	/* Phase A3: pending_hits[] > 16 overflow coherence (N = 32 sequential find_by_mac + stale-first/miss-first mid-CS) */
	for (int t = 0; t < 20; t++) {
		enum { OVERFLOW_N = 32 };
		t_client *ov_nodes[OVERFLOW_N];
		char ov_ip4[OVERFLOW_N][32], ov_ip6[OVERFLOW_N][64], ov_mac[OVERFLOW_N][20], ov_tok[OVERFLOW_N][24];

		LOCK_CLIENT_LIST();
		for (int i = 0; i < OVERFLOW_N; i++) {
			snprintf(ov_ip4[i], sizeof(ov_ip4[i]), "10.68.%d.%d", 1 + t, 1 + i);
			snprintf(ov_ip6[i], sizeof(ov_ip6[i]), "2001:0db8:85a3:0000:0000:8a2e:%04x:%04x",
				 (unsigned int)(0x100 + t), (unsigned int)(1 + i));
			snprintf(ov_mac[i], sizeof(ov_mac[i]), "02:68:%02x:00:00:%02x", t & 0xff, i & 0xff);
			snprintf(ov_tok[i], sizeof(ov_tok[i]), "tok-ov-%02d-%02d", t, i);
			ov_nodes[i] = client_list_add(ov_ip4[i], ov_mac[i], ov_tok[i], gw);
			PROP_ASSERT_UNLOCKED(ov_nodes[i] != NULL, t, "Phase A3 add node");
			ov_nodes[i]->ip6 = safe_strdup(ov_ip6[i]);
		}
		UNLOCK_CLIENT_LIST();

		/* Ensure initial ip6 is indexed via find_by_mac before overflow test */
		LOCK_CLIENT_LIST();
		for (int i = 0; i < OVERFLOW_N; i++) {
			PROP_ASSERT_UNLOCKED(client_list_find_by_mac(ov_mac[i]) == ov_nodes[i],
					     t, "Phase A3 initial find_by_mac");
		}
		UNLOCK_CLIENT_LIST();

		/* Now run N=32 sequential find_by_mac filling >16 pending_hits[], then mutate ov_nodes[0] */
		char new_v4[32], new_v6[64];
		snprintf(new_v4, sizeof(new_v4), "10.69.%d.200", 1 + t);
		snprintf(new_v6, sizeof(new_v6), "fe80::1ff:fe23:4567:%04x", (unsigned int)(0x800 + t));

		LOCK_CLIENT_LIST();
		for (int i = 0; i < OVERFLOW_N; i++) {
			t_client *hit = client_list_find_by_mac(ov_mac[i]);
			PROP_ASSERT_UNLOCKED(hit == ov_nodes[i], t, "Phase A3 sequential find_by_mac");
		}
		/* Mutate ov_nodes[0] (the earliest hit in the 32-hit sequence) before UNLOCK */
		free(ov_nodes[0]->ip);
		ov_nodes[0]->ip = safe_strdup(new_v4);
		free(ov_nodes[0]->ip6);
		ov_nodes[0]->ip6 = safe_strdup(new_v6);

		if ((t & 1) == 0) {
			/* Stale-first mid-CS probes before UNLOCK */
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ov_ip4[0]) == oracle_find_by_ip(ov_ip4[0]) &&
					     client_list_find(ov_ip4[0], ov_mac[0]) == oracle_find(ov_ip4[0], ov_mac[0]) &&
					     client_list_find_by_ip(ov_ip6[0]) == oracle_find_by_ip(ov_ip6[0]) &&
					     client_list_find(ov_ip6[0], ov_mac[0]) == oracle_find(ov_ip6[0], ov_mac[0]),
					     t, "Phase A3 stale-first mid-CS parity");
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(new_v4) == ov_nodes[0] &&
					     client_list_find(new_v4, ov_mac[0]) == ov_nodes[0] &&
					     client_list_find_by_ip(new_v6) == ov_nodes[0] &&
					     client_list_find(new_v6, ov_mac[0]) == ov_nodes[0],
					     t, "Phase A3 stale-first->new mid-CS parity");
		} else {
			/* Miss-first mid-CS probes before UNLOCK */
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(new_v4) == ov_nodes[0] &&
					     client_list_find(new_v4, ov_mac[0]) == ov_nodes[0] &&
					     client_list_find_by_ip(new_v6) == ov_nodes[0] &&
					     client_list_find(new_v6, ov_mac[0]) == ov_nodes[0],
					     t, "Phase A3 miss-first mid-CS parity");
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ov_ip4[0]) == oracle_find_by_ip(ov_ip4[0]) &&
					     client_list_find(ov_ip4[0], ov_mac[0]) == oracle_find(ov_ip4[0], ov_mac[0]) &&
					     client_list_find_by_ip(ov_ip6[0]) == oracle_find_by_ip(ov_ip6[0]) &&
					     client_list_find(ov_ip6[0], ov_mac[0]) == oracle_find(ov_ip6[0], ov_mac[0]),
					     t, "Phase A3 miss-first->stale mid-CS parity");
		}
		UNLOCK_CLIENT_LIST();

		/* Verify full parity after UNLOCK_CLIENT_LIST() across all 32 nodes */
		LOCK_CLIENT_LIST();
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ov_ip4[0]) == NULL &&
				     client_list_find_by_ip(ov_ip6[0]) == NULL &&
				     client_list_find_by_ip(new_v4) == ov_nodes[0] &&
				     client_list_find_by_ip(new_v6) == ov_nodes[0] &&
				     client_list_find(new_v4, ov_mac[0]) == ov_nodes[0] &&
				     client_list_find(new_v6, ov_mac[0]) == ov_nodes[0],
				     t, "Phase A3 post-UNLOCK nodes[0] parity");
		for (int i = 1; i < OVERFLOW_N; i++) {
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ov_ip4[i]) == ov_nodes[i] &&
					     client_list_find_by_ip(ov_ip6[i]) == ov_nodes[i] &&
					     client_list_find(ov_ip4[i], ov_mac[i]) == ov_nodes[i] &&
					     client_list_find(ov_ip6[i], ov_mac[i]) == ov_nodes[i] &&
					     client_list_find_by_mac(ov_mac[i]) == ov_nodes[i] &&
					     client_list_find_by_token(ov_tok[i]) == ov_nodes[i] &&
					     client_list_find_by_client_id(ov_nodes[i]->id) == ov_nodes[i],
					     t, "Phase A3 post-UNLOCK remaining 31 nodes parity");
		}
		for (int i = 0; i < OVERFLOW_N; i++)
			client_list_delete(ov_nodes[i]);
		UNLOCK_CLIENT_LIST();
	}

	/* Phase A4: >16 pending hits + newer client mutated in-place onto existing older duplicate IPv4/IPv6 (Bug 1a/1b/1c) */
	for (int t = 0; t < 200; t++) {
		enum { DUP_PEND_N = 24 };
		t_client *dn[DUP_PEND_N];
		char dip4[DUP_PEND_N][32], dip6[DUP_PEND_N][64], dmac[DUP_PEND_N][20], dtok[DUP_PEND_N][24];
		int same_mac = (t & 1);
		int victim_old = rng_range(0, 5);
		int mut_new = rng_range(victim_old + 1, DUP_PEND_N - 4); /* strictly newer, NOT last_hit */

		LOCK_CLIENT_LIST();
		for (int i = 0; i < DUP_PEND_N; i++) {
			snprintf(dip4[i], sizeof(dip4[i]), "10.71.%d.%d", 1 + (t % 200), 1 + i);
			snprintf(dip6[i], sizeof(dip6[i]), "2001:db8:71:%x::%x",
				 (unsigned int)(1 + t), (unsigned int)(1 + i));
			if (same_mac && i == mut_new) {
				snprintf(dmac[i], sizeof(dmac[i]), "%s", dmac[victim_old]);
			} else {
				snprintf(dmac[i], sizeof(dmac[i]), "02:71:%02x:00:00:%02x", t & 0xff, i & 0xff);
			}
			snprintf(dtok[i], sizeof(dtok[i]), "tok-dup-%03d-%02d", t, i);
			t_client *nc = client_get_new();
			nc->ip = safe_strdup(dip4[i]);
			nc->ip6 = safe_strdup(dip6[i]);
			nc->mac = safe_strdup(dmac[i]);
			nc->token = safe_strdup(dtok[i]);
			nc->gw_setting = gw;
			client_list_insert_client(nc);
			dn[i] = nc;
		}
		UNLOCK_CLIENT_LIST();

		/* Fill >16 pending_hits[] via find_by_token / find_by_client_id so mut_new is deep in pending_hits[] */
		LOCK_CLIENT_LIST();
		for (int i = 0; i < DUP_PEND_N; i++) {
			t_client *h = (i & 1) ? client_list_find_by_token(dtok[i])
					      : client_list_find_by_client_id(dn[i]->id);
			PROP_ASSERT_UNLOCKED(h == dn[i], t, "Phase A4 populate >16 pending_hits");
		}
		/* Mutate newer node dn[mut_new] onto IPv4 & IPv6 STILL held by older node dn[victim_old] */
		free(dn[mut_new]->ip);
		dn[mut_new]->ip = safe_strdup(dip4[victim_old]);
		free(dn[mut_new]->ip6);
		dn[mut_new]->ip6 = safe_strdup(dip6[victim_old]);

		/* Mid-CS (before UNLOCK): newer node MUST win over older node matching linear scan */
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(dip4[victim_old]) == oracle_find_by_ip(dip4[victim_old]) &&
				     client_list_find_by_ip(dip4[victim_old]) == dn[mut_new],
				     t, "Phase A4 >16 pending newer->older duplicate IPv4 find_by_ip precedence");
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(dip6[victim_old]) == oracle_find_by_ip(dip6[victim_old]) &&
				     client_list_find_by_ip(dip6[victim_old]) == dn[mut_new],
				     t, "Phase A4 >16 pending newer->older duplicate IPv6 find_by_ip precedence");
		PROP_ASSERT_UNLOCKED(client_list_find(dip4[victim_old], dmac[mut_new]) == oracle_find(dip4[victim_old], dmac[mut_new]) &&
				     client_list_find(dip4[victim_old], dmac[mut_new]) == dn[mut_new],
				     t, "Phase A4 >16 pending newer->older duplicate IPv4 find(ip,mac) precedence");
		PROP_ASSERT_UNLOCKED(client_list_find(dip6[victim_old], dmac[mut_new]) == oracle_find(dip6[victim_old], dmac[mut_new]) &&
				     client_list_find(dip6[victim_old], dmac[mut_new]) == dn[mut_new],
				     t, "Phase A4 >16 pending newer->older duplicate IPv6 find(ip,mac) precedence");
		PROP_ASSERT_UNLOCKED(client_list_find(dip4[victim_old], dmac[victim_old]) == oracle_find(dip4[victim_old], dmac[victim_old]),
				     t, "Phase A4 >16 pending older IPv4 find(ip,old_mac) parity");
		PROP_ASSERT_UNLOCKED(client_list_find(dip6[victim_old], dmac[victim_old]) == oracle_find(dip6[victim_old], dmac[victim_old]),
				     t, "Phase A4 >16 pending older IPv6 find(ip,old_mac) parity");
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(dip4[mut_new]) == NULL &&
				     client_list_find_by_ip(dip6[mut_new]) == NULL,
				     t, "Phase A4 >16 pending vacated IPv4/IPv6 return NULL");
		UNLOCK_CLIENT_LIST();

		LOCK_CLIENT_LIST();
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(dip4[victim_old]) == dn[mut_new] &&
				     client_list_find_by_ip(dip6[victim_old]) == dn[mut_new] &&
				     client_list_find(dip4[victim_old], dmac[victim_old]) == oracle_find(dip4[victim_old], dmac[victim_old]),
				     t, "Phase A4 post-UNLOCK duplicate IP precedence parity");
		for (int i = 0; i < DUP_PEND_N; i++)
			client_list_delete(dn[i]);
		UNLOCK_CLIENT_LIST();
	}

	/* Phase A5: client_get_first_client() untracked walk mutation (Bug 2) & ip6_snap[46] O(1) path */
	for (int t = 0; t < 200; t++) {
		enum { WALK_N = 8 };
		t_client *wn[WALK_N];
		char wip4[WALK_N][32], wip6[WALK_N][64], wmac[WALK_N][20], wtok[WALK_N][24];

		LOCK_CLIENT_LIST();
		for (int i = 0; i < WALK_N; i++) {
			snprintf(wip4[i], sizeof(wip4[i]), "10.72.%d.%d", 1 + (t % 200), 1 + i);
			if (i % 3 == 0) {
				/* IPv4-mapped IPv6 (<=45 chars) */
				snprintf(wip6[i], sizeof(wip6[i]), "0000:0000:0000:0000:0000:ffff:10.72.%d.%d",
					 1 + (t % 200), 1 + i);
			} else {
				snprintf(wip6[i], sizeof(wip6[i]), "2001:0db8:7200:%04x:0000:8a2e:0370:%04x",
					 (unsigned int)(1 + t), (unsigned int)(1 + i));
			}
			snprintf(wmac[i], sizeof(wmac[i]), "02:72:%02x:00:00:%02x", t & 0xff, i & 0xff);
			snprintf(wtok[i], sizeof(wtok[i]), "tok-walk-%03d-%02d", t, i);
			t_client *nc = client_get_new();
			if (i % 3 != 1)
				nc->ip = safe_strdup(wip4[i]);
			if (i % 3 != 2)
				nc->ip6 = safe_strdup(wip6[i]);
			nc->mac = safe_strdup(wmac[i]);
			nc->token = safe_strdup(wtok[i]);
			nc->gw_setting = gw;
			client_list_insert_client(nc);
			wn[i] = nc;
		}
		UNLOCK_CLIENT_LIST();

		/* Start a fresh CS with pending_count == 0 && last_hit == NULL, ONLY client_get_first_client() */
		int target_idx = rng_range(0, WALK_N - 1);
		char new_w4[32], new_w6[64];
		if ((t % 3) == 0 && target_idx > 0) {
			/* Mutate onto an existing older client's IPv4/IPv6 */
			snprintf(new_w4, sizeof(new_w4), "%s", wip4[0]);
			snprintf(new_w6, sizeof(new_w6), "%s", wip6[0]);
		} else {
			snprintf(new_w4, sizeof(new_w4), "10.73.%d.%d", 1 + (t % 200), 50 + target_idx);
			snprintf(new_w6, sizeof(new_w6), "fd73:%x::%x", (unsigned int)(1 + t), (unsigned int)(50 + target_idx));
		}

		LOCK_CLIENT_LIST();
		t_client *walk = client_get_first_client();
		while (walk && walk != wn[target_idx])
			walk = walk->next;
		PROP_ASSERT_UNLOCKED(walk == wn[target_idx], t, "Phase A5 walk found target");
		free(walk->ip);
		walk->ip = (t % 5 == 0) ? NULL : safe_strdup(new_w4);
		free(walk->ip6);
		walk->ip6 = (t % 5 == 1) ? NULL : safe_strdup(new_w6);

		if (t & 1) {
			/* Case 1: immediate mid-CS lookup (before UNLOCK) */
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(new_w4) == oracle_find_by_ip(new_w4),
					     t, "Phase A5 mid-CS walk mutation find_by_ip(v4)");
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(new_w6) == oracle_find_by_ip(new_w6),
					     t, "Phase A5 mid-CS walk mutation find_by_ip(v6)");
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(wip4[target_idx]) == oracle_find_by_ip(wip4[target_idx]),
					     t, "Phase A5 mid-CS walk mutation old IPv4");
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(wip6[target_idx]) == oracle_find_by_ip(wip6[target_idx]),
					     t, "Phase A5 mid-CS walk mutation old IPv6");
			PROP_ASSERT_UNLOCKED(client_list_find(new_w4, wmac[target_idx]) == oracle_find(new_w4, wmac[target_idx]),
					     t, "Phase A5 mid-CS walk mutation find(v4, mac)");
			PROP_ASSERT_UNLOCKED(client_list_find(new_w6, wmac[target_idx]) == oracle_find(new_w6, wmac[target_idx]),
					     t, "Phase A5 mid-CS walk mutation find(v6, mac)");
			UNLOCK_CLIENT_LIST();
		} else {
			/* Case 2: UNLOCK immediately, then verify in next CS */
			UNLOCK_CLIENT_LIST();
			LOCK_CLIENT_LIST();
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(new_w4) == oracle_find_by_ip(new_w4),
					     t, "Phase A5 post-UNLOCK walk mutation find_by_ip(v4)");
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(new_w6) == oracle_find_by_ip(new_w6),
					     t, "Phase A5 post-UNLOCK walk mutation find_by_ip(v6)");
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(wip4[target_idx]) == oracle_find_by_ip(wip4[target_idx]),
					     t, "Phase A5 post-UNLOCK walk mutation old IPv4");
			PROP_ASSERT_UNLOCKED(client_list_find_by_ip(wip6[target_idx]) == oracle_find_by_ip(wip6[target_idx]),
					     t, "Phase A5 post-UNLOCK walk mutation old IPv6");
			PROP_ASSERT_UNLOCKED(client_list_find(new_w4, wmac[target_idx]) == oracle_find(new_w4, wmac[target_idx]),
					     t, "Phase A5 post-UNLOCK walk mutation find(v4, mac)");
			PROP_ASSERT_UNLOCKED(client_list_find(new_w6, wmac[target_idx]) == oracle_find(new_w6, wmac[target_idx]),
					     t, "Phase A5 post-UNLOCK walk mutation find(v6, mac)");
			UNLOCK_CLIENT_LIST();
		}

		LOCK_CLIENT_LIST();
		for (int i = 0; i < WALK_N; i++)
			client_list_delete(wn[i]);
		UNLOCK_CLIENT_LIST();
	}

	/* Phase B: Rehash (>256 nodes, mixed IPv4 + 16..39B IPv6) parity + shrink check */
	LOCK_CLIENT_LIST();
	for (t_client *c = client_get_first_client(); c; ) {
		t_client *nxt = c->next;
		client_list_delete(c);
		c = nxt;
	}
	client_list_init();

	enum { REHASH_N = 400 };
	t_client *nodes[REHASH_N];
	for (int i = 0; i < REHASH_N; i++) {
		char ip[64], mac[20], tok[32];
		if (i & 1)
			snprintf(ip, sizeof(ip), "2001:0db8:85a3:0000:0000:8a2e:0370:%04x", (unsigned int)(i + 1));
		else
			snprintf(ip, sizeof(ip), "10.90.%d.%d", i / 250, 1 + (i % 250));
		snprintf(mac, sizeof(mac), "02:90:00:00:%02x:%02x", (i >> 8) & 0xff, i & 0xff);
		snprintf(tok, sizeof(tok), "rehash-tok-%d", i);
		nodes[i] = client_list_add(ip, mac, tok, gw);
		PROP_ASSERT_UNLOCKED(nodes[i] != NULL, i, "rehash insert");
	}
	for (int i = 0; i < REHASH_N; i++) {
		char ip[64], mac[20], tok[32];
		if (i & 1)
			snprintf(ip, sizeof(ip), "2001:0db8:85a3:0000:0000:8a2e:0370:%04x", (unsigned int)(i + 1));
		else
			snprintf(ip, sizeof(ip), "10.90.%d.%d", i / 250, 1 + (i % 250));
		snprintf(mac, sizeof(mac), "02:90:00:00:%02x:%02x", (i >> 8) & 0xff, i & 0xff);
		snprintf(tok, sizeof(tok), "rehash-tok-%d", i);
		PROP_ASSERT_UNLOCKED(client_list_find_by_ip(ip) == nodes[i] &&
				     client_list_find_by_mac(mac) == nodes[i] &&
				     client_list_find_by_token(tok) == nodes[i],
				     i, "all 400 post-rehash lookups match");
	}
	for (int i = 0; i < REHASH_N; i++)
		client_list_delete(nodes[i]);
	UNLOCK_CLIENT_LIST();

	/* Phase C: Multi-threaded concurrent dup+destroy (outside lock) vs find+mutate+add+delete (under lock) */
	struct cl_stress_arg dup_arg = { .gw = gw, .iters = 250, .stop = 0 };
	struct cl_stress_arg mut_arg = { .gw = gw, .iters = 250, .stop = 0 };
	pthread_t t_dup, t_mut;
	pthread_create(&t_dup, NULL, cl_stress_dup_worker, &dup_arg);
	pthread_create(&t_mut, NULL, cl_stress_mutator_worker, &mut_arg);
	pthread_join(t_mut, NULL);
	__atomic_store_n(&dup_arg.stop, 1, __ATOMIC_RELEASE);
	pthread_join(t_dup, NULL);

	LOCK_CLIENT_LIST();
	for (t_client *c = client_get_first_client(); c; ) {
		PROP_ASSERT_UNLOCKED(!c->ip || client_list_find_by_ip(c->ip) == oracle_find_by_ip(c->ip),
				     0, "post-MT stress find_by_ip(v4) parity");
		PROP_ASSERT_UNLOCKED(!c->ip6 || client_list_find_by_ip(c->ip6) == oracle_find_by_ip(c->ip6),
				     0, "post-MT stress find_by_ip(v6) parity");
		PROP_ASSERT_UNLOCKED(!c->mac || client_list_find_by_mac(c->mac) == oracle_find_by_mac(c->mac),
				     0, "post-MT stress find_by_mac parity");
		c = c->next;
	}
	for (t_client *c = client_get_first_client(); c; ) {
		t_client *nxt = c->next;
		client_list_delete(c);
		c = nxt;
	}
	client_list_init();
	UNLOCK_CLIENT_LIST();
#undef PROP_ASSERT_UNLOCKED

	printf("PASS prop_client_list_hash_parity_state_machine (%d state-machine trials + %d rehash nodes + 250 MT stress iters)\n",
	       trials, REHASH_N);
}

/* ============================================================================
 * P10-P12: HTTP 302 Redirect, URL Escaping, Placeholder Bounds & Endpoint Security
 * Commits: 0a1c23e, 227bb26, 5d54ff9, 7b4c47c, 7efaa92, fb66578, 432778f
 * ============================================================================ */

struct prop_http_ctx {
	struct event_base *base;
	uint16_t port;
};

static void *
prop_http_loop_fn(void *arg)
{
	struct prop_http_ctx *ctx = arg;
	event_base_dispatch(ctx->base);
	return NULL;
}

static int
prop_http_roundtrip(uint16_t port, const char *req_str, char *resp, size_t resp_sz)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(port);
	if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
		close(fd);
		return -1;
	}
	size_t len = strlen(req_str);
	size_t off = 0;
	while (off < len) {
		ssize_t w = write(fd, req_str + off, len - off);
		if (w <= 0) {
			close(fd);
			return -1;
		}
		off += (size_t)w;
	}
	size_t tot = 0;
	while (tot + 1 < resp_sz) {
		ssize_t n = read(fd, resp + tot, resp_sz - 1 - tot);
		if (n <= 0)
			break;
		tot += (size_t)n;
	}
	resp[tot] = '\0';
	close(fd);
	return (int)tot;
}

static char g_prop_redir_fragment[256];
static int g_prop_redir_mode = 0; /* 0=302, 1=js_redir, 2=user_redir_page, 3=custom_offline */
static char g_prop_custom_ip[32], g_prop_custom_port[16], g_prop_custom_proto[16];
static char g_prop_custom_cip[32], g_prop_custom_cmac[24];

static void
prop_http_test_cb(struct evhttp_request *req, void *arg)
{
	(void)arg;
	if (g_prop_redir_mode == 0) {
		ev_http_send_redirect_to_auth(req, g_prop_redir_fragment, "redir");
	} else if (g_prop_redir_mode == 1) {
		ev_http_send_js_redirect(req, g_prop_redir_fragment);
	} else if (g_prop_redir_mode == 2) {
		ev_http_send_user_redirect_page(req, g_prop_redir_fragment);
	} else {
		ev_http_reply_client_error(req, LOCAL_CUSTROM_AUTH,
					   g_prop_custom_ip, g_prop_custom_port,
					   g_prop_custom_proto, g_prop_custom_cip, g_prop_custom_cmac);
	}
}

extern struct evbuffer *evb_authserver_offline_page;
extern pthread_mutex_t g_resource_lock;

static void
prop_http_redirect_escaping_and_security(int trials)
{
	struct event_base *base = event_base_new();
	struct evhttp *http = evhttp_new(base);
	PROP_ASSERT(base != NULL && http != NULL, "create loopback evhttp");

	evhttp_set_cb(http, "/prop/redir", prop_http_test_cb, NULL);
	evhttp_set_cb(http, "/wifidog/temporary_pass", ev_http_callback_temporary_pass, NULL);
	evhttp_set_cb(http, "/wifidog/device", ev_http_callback_device, NULL);
	evhttp_set_cb(http, "/wifidog/local_auth", ev_http_callback_local_auth, NULL);
	evhttp_set_gencb(http, ev_http_callback_404, &(int){0});

	struct evhttp_bound_socket *bs = evhttp_bind_socket_with_handle(http, "127.0.0.1", 0);
	PROP_ASSERT(bs != NULL, "bind ephemeral loopback evhttp port");

	struct sockaddr_in sin;
	socklen_t slen = sizeof(sin);
	getsockname(evhttp_bound_socket_get_fd(bs), (struct sockaddr *)&sin, &slen);
	uint16_t port = ntohs(sin.sin_port);

	struct prop_http_ctx hctx = { .base = base, .port = port };
	pthread_t srv_tid;
	pthread_create(&srv_tid, NULL, prop_http_loop_fn, &hctx);

	s_config *cfg = config_get_config();
	char req_str[512], resp[4096];

	/* 1. Redirect XSS & CRLF escaping properties (250 trials) */
	static const char unsafe_chars[] = "'\"\\<>&\r\n\x7f abc123?=";
	for (int t = 0; t < trials; t++) {
		char frag[128];
		int flen = rng_range(8, 64);
		for (int i = 0; i < flen; i++) {
			frag[i] = unsafe_chars[rng_u32((uint32_t)(sizeof(unsafe_chars) - 1))];
		}
		frag[flen] = '\0';
		snprintf(g_prop_redir_fragment, sizeof(g_prop_redir_fragment), "login/?q=%s", frag);
		g_prop_redir_mode = t % 3;

		snprintf(req_str, sizeof(req_str),
			 "GET /prop/redir HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
		int rlen = prop_http_roundtrip(port, req_str, resp, sizeof(resp));
		PROP_ASSERT_LOOP(rlen > 0, t, "http roundtrip succeeded");

		if (g_prop_redir_mode == 0) {
			PROP_ASSERT_LOOP(strncmp(resp, "HTTP/1.1 302 Found", 18) == 0,
					 t, "redirect sends HTTP 302 Found");
		}
		const char *loc = strstr(resp, "Location: ");
		if (loc) {
			loc += 10;
			const char *eol = strstr(loc, "\r\n");
			PROP_ASSERT_LOOP(eol != NULL, t, "Location header terminates cleanly");
			/* Header injection check: no injected Set-Cookie or extra header lines from frag */
			for (const char *c = loc; c < eol; c++) {
				unsigned char uc = (unsigned char)*c;
				PROP_ASSERT_LOOP(uc >= 0x20 && uc != 0x7f,
						 t, "Location header strips all control/CRLF bytes");
			}
		}
		/* JS context check: inside window.location.href = '...' or location.href = "..." */
		const char *js_start = strstr(resp, "location.href = ");
		if (js_start) {
			char quote = js_start[16];
			PROP_ASSERT_LOOP(quote == '\'' || quote == '"', t, "expected JS quote");
			const char *p = js_start + 17;
			int closed = 0;
			while (*p) {
				if (*p == '\\' && *(p + 1)) {
					p += 2;
					continue;
				}
				if (*p == quote) {
					closed = 1;
					p++;
					break;
				}
				/* Unescaped < or > inside JS string could close </script> */
				PROP_ASSERT_LOOP(*p != '<' && *p != '>',
						 t, "JS URL escapes < and > to prevent </script> breakout");
				p++;
			}
			PROP_ASSERT_LOOP(closed && *p == ';',
					 t, "JS string literal never breaks out prematurely");
		}
	}

	/* 2. replace_placeholder_multi repeated-placeholder bounds (5d54ff9) */
	pthread_mutex_lock(&g_resource_lock);
	struct evbuffer *saved_offline = evb_authserver_offline_page;
	evb_authserver_offline_page = evbuffer_new();
	pthread_mutex_unlock(&g_resource_lock);

	g_prop_redir_mode = 3;
	const char *ph_tokens[] = { "{{ip}}", "{{port}}", "{{proto}}", "{{client_ip}}", "{{client_mac}}" };
	for (int t = 0; t < trials; t++) {
		char tmpl[512];
		size_t tpos = 0;
		int reps = rng_range(2, 12);
		for (int r = 0; r < reps && tpos + 32 < sizeof(tmpl); r++) {
			int idx = (int)rng_u32(5);
			tpos += (size_t)snprintf(tmpl + tpos, sizeof(tmpl) - tpos,
						 "%s-", ph_tokens[idx]);
		}
		tmpl[tpos] = '\0';

		gen_random_ipv4(g_prop_custom_ip, sizeof(g_prop_custom_ip));
		snprintf(g_prop_custom_port, sizeof(g_prop_custom_port), "%d", rng_range(1000, 65000));
		snprintf(g_prop_custom_proto, sizeof(g_prop_custom_proto), "%s", (t & 1) ? "https" : "http");
		gen_random_ipv4(g_prop_custom_cip, sizeof(g_prop_custom_cip));
		gen_random_mac(g_prop_custom_cmac, sizeof(g_prop_custom_cmac), 0, 0);

		pthread_mutex_lock(&g_resource_lock);
		evbuffer_drain(evb_authserver_offline_page, evbuffer_get_length(evb_authserver_offline_page));
		evbuffer_add(evb_authserver_offline_page, tmpl, strlen(tmpl) + 1);
		pthread_mutex_unlock(&g_resource_lock);

		snprintf(req_str, sizeof(req_str),
			 "GET /prop/redir HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
		int rlen = prop_http_roundtrip(port, req_str, resp, sizeof(resp));
		PROP_ASSERT_LOOP(rlen > 0 && strstr(resp, "200 OK") != NULL,
				 t, "custom offline page rendered without heap overflow");
		PROP_ASSERT_LOOP(strstr(resp, "{{") == NULL,
				 t, "all placeholder occurrences replaced");
	}

	pthread_mutex_lock(&g_resource_lock);
	evbuffer_free(evb_authserver_offline_page);
	evb_authserver_offline_page = saved_offline;
	pthread_mutex_unlock(&g_resource_lock);

	/* 3. Endpoint security & captive probe 302 + protocol parity (227bb26, 7b4c47c, 7efaa92, fb66578) */
	static const char *captive_hosts[] = {
		"captive.apple.com", "connectivitycheck.gstatic.com",
		"www.msftconnecttest.com", "detectportal.firefox.com"
	};
	static const char *captive_uris[] = {
		"/hotspot-detect.html", "/generate_204", "/connecttest.txt", "/canonical.html"
	};

	for (int t = 0; t < trials; t++) {
		/* 3a. temporary_pass always disabled (503) and never spawns nft */
		g_nft_exec_count = 0;
		char mac[20];
		gen_random_mac(mac, sizeof(mac), 0, 0);
		snprintf(req_str, sizeof(req_str),
			 "GET /wifidog/temporary_pass?mac=%s%%3Breboot HTTP/1.1\r\n"
			 "Host: 127.0.0.1\r\nConnection: close\r\n\r\n", mac);
		prop_http_roundtrip(port, req_str, resp, sizeof(resp));
		PROP_ASSERT_LOOP(strstr(resp, "503 ") != NULL && g_nft_exec_count == 0,
				 t, "temporary_pass disabled (503) and never invokes nft");

		/* 3b. /wifidog/device rejects malformed client_ip */
		snprintf(req_str, sizeof(req_str),
			 "GET /wifidog/device?client_ip=10.0.0.%d%%3Bid HTTP/1.1\r\n"
			 "Host: 127.0.0.1\r\nConnection: close\r\n\r\n", 1 + (t % 200));
		prop_http_roundtrip(port, req_str, resp, sizeof(resp));
		PROP_ASSERT_LOOP(strstr(resp, "Invalid client IP") != NULL,
				 t, "device endpoint rejects injected client_ip");

		/* 3c. /wifidog/local_auth ignores forged query ip/mac when ARP cannot resolve peer */
		t_auth_serv *saved_as = cfg->auth_servers;
		cfg->auth_servers = NULL;
		snprintf(req_str, sizeof(req_str),
			 "GET /wifidog/local_auth?ip=10.9.9.%d&mac=%s HTTP/1.1\r\n"
			 "Host: 127.0.0.1\r\nConnection: close\r\n\r\n", 1 + (t % 200), mac);
		prop_http_roundtrip(port, req_str, resp, sizeof(resp));
		cfg->auth_servers = saved_as;
		PROP_ASSERT_LOOP(strstr(resp, "Cannot resolve client MAC") != NULL,
				 t, "local_auth ignores forged query ip/mac and requires peer ARP");

		/* 3d. Captive probes ALWAYS receive 302 Found even with js_redir=1 (7b4c47c) */
		cfg->js_redir = 1;
		cfg->auth_server_mode = AUTH_MODE_BYPASS;
		mark_online();
		mark_auth_online();
		snprintf(req_str, sizeof(req_str),
			 "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
			 captive_uris[t % 4], captive_hosts[t % 4]);
		prop_http_roundtrip(port, req_str, resp, sizeof(resp));
		cfg->auth_server_mode = AUTH_MODE_CLOUD;
		PROP_ASSERT_LOOP(strncmp(resp, "HTTP/1.1 302 Found", 18) == 0,
				 t, "captive probe triggers HTTP 302 Found even with js_redir=1");
	}

	/* 4. wd_get_redir_url_to_auth protocol & URL encoding check (227bb26, 0a1c23e) */
	for (int t = 0; t < trials; t++) {
		struct evhttp_request *dummy = evhttp_request_new(NULL, NULL);
		evhttp_add_header(evhttp_request_get_output_headers(dummy), "Host", "example.com");
		int is_ssl = t & 1;
		char mac[20], ip[32];
		gen_random_mac(mac, sizeof(mac), 0, 0);
		gen_random_ipv4(ip, sizeof(ip));
		char *url = wd_get_redir_url_to_auth(dummy, cfg->gateway_settings,
						     mac, ip, 2060, cfg->device_id, is_ssl);
		PROP_ASSERT_LOOP(url != NULL, t, "wd_get_redir_url_to_auth non-NULL");
		PROP_ASSERT_LOOP(strncmp(url, is_ssl ? "https://" : "http://", is_ssl ? 8 : 7) == 0,
				 t, "redirect URL protocol matches request is_ssl");
		PROP_ASSERT_LOOP(strstr(url, "&portal_ticket=") != NULL,
				 t, "redirect URL attaches portal_ticket");
		free(url);
		evhttp_request_free(dummy);
	}

	event_base_loopexit(base, NULL);
	pthread_join(srv_tid, NULL);
	evhttp_free(http);
	event_base_free(base);
	portal_ticket_cleanup();
	printf("PASS prop_http_redirect_escaping_and_security (%d trials/sub-property)\n", trials);
}

/* ============================================================================
 * P13-P15: fw_nft Validation & once_auth, BPF ABI/QoS, WS/MQTT/Auth Validation
 * Commits: de84c4a, 38983f4, 3424186, fefdfa2, 10118fe, 6997bca, 7a9d773,
 *          abdd853, 0cf5ef7, d4aa2bf, 432778f, eb8e8be, afd6ccd, b09f054
 * ============================================================================ */

static void
prop_fw_nft_validation_and_once_auth(int trials)
{
	s_config *cfg = config_get_config();
	cfg->auth_server_mode = AUTH_MODE_CLOUD;
	cfg->disable_portal_auth = 0;

	snprintf(g_nft_capture_path, sizeof(g_nft_capture_path),
		 "/tmp/aw_prop_nft_%d.log", (int)getpid());

	for (int t = 0; t < trials; t++) {
		/* 1. Invalid / shell-injected IP & MAC inputs MUST be rejected with zero nft spawns */
		g_nft_exec_count = 0;
		g_conntrack_exec_count = 0;
		const char *bad_ips[] = {
			"10.0.0.1; reboot", "10.0.0.1\nflush ruleset", "999.1.2.3",
			"not-an-ip", "2001:db8::zzzz", ""
		};
		const char *bad_macs[] = {
			"aa:bb:cc:dd:ee:ff; id", "aa:bb:cc:dd:ee", "zz:bb:cc:dd:ee:ff",
			"aa:bb:cc:dd:ee:ff\nflush", ""
		};
		const char *bip = bad_ips[rng_u32(6)];
		const char *bmac = bad_macs[rng_u32(5)];
		char good_ip[32], good_mac[20];
		gen_random_ipv4(good_ip, sizeof(good_ip));
		gen_random_mac(good_mac, sizeof(good_mac), 1, 1);

		PROP_ASSERT_LOOP(nft_fw_access(FW_ACCESS_ALLOW, bip, good_mac, 0) == 1,
				 t, "nft_fw_access rejects invalid IP");
		PROP_ASSERT_LOOP(nft_fw_access(FW_ACCESS_ALLOW, good_ip, bmac, 0) == 1,
				 t, "nft_fw_access rejects invalid MAC");
		nft_fw_add_trusted_mac(bmac, 60);
		nft_fw_del_trusted_mac(bmac);
		nft_fw_set_mac_temporary(bmac, 60);
		nft_fw_add_untrusted_mac(bmac);
		nft_fw_del_untrusted_mac(bmac);
		nft_fw_add_anti_nat_permit(bmac);
		nft_fw_del_anti_nat_permit(bmac);
		nft_fw_add_wildcard_ip(bip);
		PROP_ASSERT_LOOP(g_nft_exec_count == 0,
				 t, "rejected inputs never spawn nft");

		/* 2. FW_ACCESS_ALLOW does NOT flush conntrack (3424186) */
		PROP_ASSERT_LOOP(nft_fw_access(FW_ACCESS_ALLOW, good_ip, good_mac, 0) == 0,
				 t, "valid FW_ACCESS_ALLOW succeeds");
		PROP_ASSERT_LOOP(g_conntrack_exec_count == 0,
				 t, "FW_ACCESS_ALLOW preserves in-flight conntrack entries");

		/* 3. Bypass CIDR filter rejects bad CIDRs and keeps valid ones in 1 atomic batch */
		unlink(g_nft_capture_path);
		const char *entries[4] = {
			good_ip,
			"10.0.0.1/33",
			"2001:db8::/129",
			"192.168.10.0/24; id"
		};
		nft_fw_refresh_bypass_clients(entries, 4);
		FILE *fp = __real_fopen(g_nft_capture_path, "r");
		PROP_ASSERT_LOOP(fp != NULL, t, "bypass refresh captured nft batch");
		char buf[4096];
		size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
		buf[n] = '\0';
		fclose(fp);
		PROP_ASSERT_LOOP(strstr(buf, good_ip) != NULL &&
				 strstr(buf, "/33") == NULL &&
				 strstr(buf, "/129") == NULL &&
				 strstr(buf, "; id") == NULL,
				 t, "bypass refresh filters invalid CIDRs while keeping valid IP");

		/* 4. once_auth / nft_reload_gw rebuilds prerouting & forward rules per auth_mode (fefdfa2) */
		unlink(g_nft_capture_path);
		t_gateway_setting g1, g2;
		memset(&g1, 0, sizeof(g1));
		memset(&g2, 0, sizeof(g2));
		g1.gw_id = "gw-a"; g1.gw_interface = "br-lan0"; g1.gw_address_v4 = "192.168.10.1";
		g1.auth_mode = (int)rng_u32(2);
		g1.next = &g2;
		g2.gw_id = "gw-b"; g2.gw_interface = "br-lan1"; g2.gw_address_v4 = "192.168.11.1";
		g2.auth_mode = (int)rng_u32(2);
		t_gateway_setting *saved_gws = cfg->gateway_settings;
		cfg->gateway_settings = &g1;

		nft_reload_gw();
		cfg->gateway_settings = saved_gws;

		fp = __real_fopen(g_nft_capture_path, "r");
		PROP_ASSERT_LOOP(fp != NULL, t, "nft_reload_gw captured batch");
		n = fread(buf, 1, sizeof(buf) - 1, fp);
		buf[n] = '\0';
		fclose(fp);
		PROP_ASSERT_LOOP(strstr(buf, "flush chain inet wifidogx prerouting") != NULL &&
				 strstr(buf, "flush chain inet wifidogx forward") != NULL,
				 t, "nft_reload_gw flushes prerouting and forward chains");
		PROP_ASSERT_LOOP((strstr(buf, "br-lan0\" jump dstnat_wifidogx_outgoing") != NULL) == (g1.auth_mode != 0),
				 t, "g1 dstnat jump matches g1.auth_mode");
		PROP_ASSERT_LOOP((strstr(buf, "br-lan1\" jump forward_wifidogx_wan") != NULL) == (g2.auth_mode != 0),
				 t, "g2 forward jump matches g2.auth_mode");
	}

	unlink(g_nft_capture_path);
	g_nft_capture_path[0] = '\0';
	printf("PASS prop_fw_nft_validation_and_once_auth (%d trials)\n", trials);
}

static void
prop_bpf_abi_and_qos_preservation(int trials)
{
	/* Static & runtime ABI invariants (6997bca, 7a9d773, abdd853, d4aa2bf) */
	PROP_ASSERT(sizeof(struct traffic_stats) == 176, "traffic_stats == 176B");
	PROP_ASSERT(sizeof(struct qos_limit_cfg) == 88, "qos_limit_cfg == 88B");
	PROP_ASSERT(sizeof(struct domain_entry) == 104, "domain_entry == 104B");
	PROP_ASSERT(sizeof(struct router_ip_cfg) == 8, "router_ip_cfg == 8B");

	for (int t = 0; t < trials; t++) {
		/* Randomized calc_rate_estimator bounded & non-negative */
		struct traffic_stats ts;
		memset(&ts, 0, sizeof(ts));
		uint32_t cur_slot = aw_bpf_gettime() / RATE_ESTIMATOR;
		ts.incoming.est_slot = (t & 1) ? cur_slot : (cur_slot - 1);
		ts.incoming.prev_s_bytes = rng_u32(1000000);
		ts.incoming.cur_s_bytes = rng_u32(1000000);
		uint32_t rate = calc_rate_estimator(&ts, true);
		PROP_ASSERT_LOOP(rate <= 2000000U, t, "calc_rate_estimator bounded");

#ifdef HAVE_LIBBPF
		mock_bpf_reset();
		g_mock_bpf_active = 1;

		char ip4[32];
		gen_random_ipv4(ip4, sizeof(ip4));
		uint32_t down_bps = 100000U + rng_u32(50000000U);
		uint32_t up_bps = 100000U + rng_u32(50000000U);

		/* 1. Apply non-zero QoS rate -> stored in qos_limit_cfg and percpu traffic_stats */
		PROP_ASSERT_LOOP(aw_bpf_qos_apply_client(ip4, NULL, down_bps, up_bps) == 0,
				 t, "aw_bpf_qos_apply_client succeeds");
		PROP_ASSERT_LOOP(g_mock_qos_present &&
				 g_mock_qos_val.incoming.bps == down_bps &&
				 g_mock_qos_val.outgoing.bps == up_bps,
				 t, "qos_limit_cfg stores exact down/up bps");

		/* 2. 0/0 sync preserves existing non-zero local QoS rules (0cf5ef7) */
		PROP_ASSERT_LOOP(aw_bpf_qos_apply_client(ip4, NULL, 0, 0) == 0,
				 t, "0/0 sync apply succeeds");
		PROP_ASSERT_LOOP(g_mock_qos_val.incoming.bps == down_bps &&
				 g_mock_qos_val.outgoing.bps == up_bps,
				 t, "0/0 sync preserves local qos_limit_cfg rates");
		PROP_ASSERT_LOOP(g_mock_stats_vals[0].incoming_rate_limit.bps == down_bps &&
				 g_mock_stats_vals[0].outgoing_rate_limit.bps == up_bps,
				 t, "0/0 sync preserves per-CPU traffic_stats rates");

		/* 3. Ageout remove retains entry if local QoS > 0 (0cf5ef7) */
		PROP_ASSERT_LOOP(aw_bpf_qos_remove_client(ip4, NULL) == 0,
				 t, "remove client with active local QoS retains entry");
		PROP_ASSERT_LOOP(g_mock_qos_present && g_mock_stats_present,
				 t, "active local QoS retained across client ageout");

		/* 4. Invalid IP rejected with EINVAL */
		PROP_ASSERT_LOOP(aw_bpf_qos_apply_client("999.999.0.1", NULL, down_bps, up_bps) == -1,
				 t, "invalid IPv4 rejected by bpf_qos");
		g_mock_bpf_active = 0;
#endif
	}
	printf("PASS prop_bpf_abi_and_qos_preservation (%d trials)\n", trials);
}

static char g_prop_api_resp[8192];

static int
prop_api_send_cb(api_transport_context_t *transport, const char *message, size_t length)
{
	char *buf = transport ? (char *)transport->transport_ctx : NULL;
	if (buf && message) {
		size_t n = length < sizeof(g_prop_api_resp) - 1 ? length : sizeof(g_prop_api_resp) - 1;
		memcpy(buf, message, n);
		buf[n] = '\0';
	}
	return 0;
}

static void
prop_ws_mqtt_auth_validation(int trials)
{
	s_config *cfg = config_get_config();
	evthread_use_pthreads();
	struct event_base *base = event_base_new();
	struct bufferevent *pair[2] = {NULL, NULL};
	PROP_ASSERT(bufferevent_pair_new(base, BEV_OPT_DEFER_CALLBACKS | BEV_OPT_CLOSE_ON_FREE, pair) == 0,
		    "bufferevent_pair_new");

	/* 1. ws_receive randomized frame header fuzzing (400 trials) */
	for (int t = 0; t < trials + 150; t++) {
		unsigned char hdr[16];
		memset(hdr, 0, sizeof(hdr));
		ws_reconnect_requested = 0;
		int mode = t % 4;

		if (mode == 0) {
			/* RFC 6455: control frame (0x8..0xF) with len >= 126 MUST be rejected (-1) */
			uint8_t op = (uint8_t)(0x8 + rng_u32(3)); /* 0x8, 0x9, 0xA */
			hdr[0] = (uint8_t)(0x80 | op);
			hdr[1] = (uint8_t)(126 + rng_u32(2));
			PROP_ASSERT_LOOP(ws_receive(pair[0], hdr, 10) == -1,
					 t, "ws_receive rejects control frame len >= 126");
		} else if (mode == 1) {
			/* MSB-set 64-bit length MUST be rejected without integer overflow */
			hdr[0] = 0x81;
			hdr[1] = 127;
			hdr[2] = (uint8_t)(0x80 | rng_u32(128));
			for (int i = 3; i < 10; i++)
				hdr[i] = (uint8_t)rng_u32(256);
			PROP_ASSERT_LOOP(ws_receive(pair[0], hdr, 10) == -1,
					 t, "ws_receive rejects MSB-set 64-bit length");
		} else if (mode == 2) {
			/* Length > WS_MAX_FRAME_PAYLOAD (1MB) MUST be rejected cleanly */
			uint64_t plen = (uint64_t)WS_MAX_FRAME_PAYLOAD + 1ULL + rng_u32(1000000);
			hdr[0] = 0x81;
			hdr[1] = 127;
			uint64_t be_len = htonll(plen);
			memcpy(hdr + 2, &be_len, 8);
			PROP_ASSERT_LOOP(ws_receive(pair[0], hdr, 10) == -1,
					 t, "ws_receive rejects >1MB payload without huge malloc");
		} else {
			/* Truncated / incomplete buffer returns 0 (wait for more data) */
			hdr[0] = 0x81;
			hdr[1] = (uint8_t)rng_range(10, 120);
			PROP_ASSERT_LOOP(ws_receive(pair[0], hdr, (size_t)rng_range(0, 8)) == 0,
					 t, "ws_receive returns 0 on incomplete frame");
		}
	}

	/* 2. Unified API dispatcher, ACL gate, sync validation, MQTT/WS & logout_client (250 trials) */
	static const char *priv_ops[] = {
		"reboot_device", "ota", "firmware_upgrade", "shell",
		"set_wifi_info", "set_vpn_routes", "sync_trusted_mac"
	};
	for (int t = 0; t < trials; t++) {
		api_transport_context_t tr;
		memset(&tr, 0, sizeof(tr));
		tr.transport_ctx = g_prop_api_resp;
		tr.send_response = prop_api_send_cb;
		tr.protocol_name = (t & 1) ? "mqtt" : "websocket";

		/* 2a. Privileged ops ALWAYS denied when enable_privileged_ops == 0 */
		cfg->enable_privileged_ops = 0;
		const char *pop = priv_ops[rng_u32((uint32_t)(sizeof(priv_ops) / sizeof(priv_ops[0])))];
		json_object *j_priv = json_tokener_parse("{\"req_id\":\"p1\",\"url\":\"http://1.2.3.4/fw\"}");
		g_prop_api_resp[0] = '\0';
		PROP_ASSERT_LOOP(api_dispatch_request(pop, j_priv, &tr),
				 t, "privileged route dispatched to gate");
		PROP_ASSERT_LOOP(strstr(g_prop_api_resp, "1003") != NULL,
				 t, "privileged op denied with 1003 when enable_privileged_ops=0");
		json_object_put(j_priv);

		/* 2b. sync_* non-destructive rejection preserves existing trusted list */
		clear_trusted_domains();
		parse_user_trusted_domain_string("anchor.prop.test");
		const char *bad_sync[] = { "{}", "{\"domains\":123}", "{\"domains\":\"x\"}", "{\"domains\":[\"a b.com\"]}" };
		json_object *j_sync = json_tokener_parse(bad_sync[t % 4]);
		g_prop_api_resp[0] = '\0';
		api_dispatch_request("sync_trusted_domain", j_sync, &tr);
		json_object_put(j_sync);
		LOCK_DOMAIN();
		PROP_ASSERT_LOOP(get_trusted_domains() && strcmp(get_trusted_domains()->domain, "anchor.prop.test") == 0,
				 t, "sync_trusted_domain preserves existing list on invalid payload");
		UNLOCK_DOMAIN();

		/* 2c. firmware_upgrade rejects unsafe URLs even when privileged_ops=1 */
		cfg->enable_privileged_ops = 1;
		const char *bad_urls[] = { "ftp://x/fw", "http://x/fw;id", "https://x/$(id)", "file:///etc/passwd" };
		json_object *j_fw = json_object_new_object();
		json_object_object_add(j_fw, "url", json_object_new_string(bad_urls[t % 4]));
		g_prop_api_resp[0] = '\0';
		api_dispatch_request("firmware_upgrade", j_fw, &tr);
		json_object_put(j_fw);
		cfg->enable_privileged_ops = 0;
		PROP_ASSERT_LOOP(strstr(g_prop_api_resp, "1002") != NULL,
				 t, "firmware_upgrade rejects unsafe URL with 1002");

		/* 2d. Disconnected mqtt_publish_c2s / ws_publish_text fail safely */
		char msg[64];
		snprintf(msg, sizeof(msg), "{\"op\":\"ping\",\"seq\":%d}", t);
		PROP_ASSERT_LOOP(mqtt_publish_c2s(msg) == -1 && mqtt_publish_c2s(NULL) == -1,
				 t, "mqtt_publish_c2s safe when disconnected or NULL");
		PROP_ASSERT_LOOP(ws_publish_text(msg) == -1 && ws_publish_text(NULL) == -1,
				 t, "ws_publish_text safe when disconnected or NULL");
		PROP_ASSERT_LOOP(long_conn_is_healthy() == 0,
				 t, "long_conn_is_healthy returns 0 when disconnected");

		/* 2e. logout_client removes matching client cleanly */
		char cip[32], cmac[20];
		gen_random_ipv4(cip, sizeof(cip));
		gen_random_mac(cmac, sizeof(cmac), 0, 0);
		LOCK_CLIENT_LIST();
		t_client *added = client_list_add(cip, cmac, "logout-tok", cfg->gateway_settings);
		t_client *dup = added ? client_dup(added) : NULL;
		UNLOCK_CLIENT_LIST();
		PROP_ASSERT_LOOP(dup != NULL, t, "client added for logout_client");
		logout_client(dup);
		client_free_node(dup);
		LOCK_CLIENT_LIST();
		PROP_ASSERT_LOOP(client_list_find_by_mac(cmac) == NULL,
				 t, "logout_client removed client from client_list");
		UNLOCK_CLIENT_LIST();
	}

	clear_trusted_domains();
	bufferevent_free(pair[0]);
	bufferevent_free(pair[1]);
	event_base_free(base);
	printf("PASS prop_ws_mqtt_auth_validation (%d ws + %d api/auth trials)\n", trials + 150, trials);
}

/* ============================================================================
 * P16-P21: Z3-Fix Regressions ([03]/[04], [08], [10]/[14], [17]),
 *          fw_nft Mark Precedence (cba0f87), & waitpid/ECHILD (4ad81a0/3488d86)
 * ============================================================================ */

static void
prop_calc_rate_estimator_bounds(int trials)
{
	PROP_ASSERT(calc_rate_estimator_at(NULL, true, 100) == 0 &&
		    calc_rate_estimator_at(NULL, false, 100) == 0,
		    "calc_rate_estimator_at(NULL) returns 0");

	for (int t = 0; t < trials; t++) {
		struct traffic_stats ts;
		memset(&ts, 0, sizeof(ts));
		bool is_in = (t & 1) != 0;

		/* [04] now < 4s => est_slot == 0 MUST NOT underflow to match UINT32_MAX */
		uint32_t early_now = rng_u32(RATE_ESTIMATOR);
		uint32_t big_cur = 1U + rng_u32(0x7fffffffU);
		uint32_t big_prev = 1U + rng_u32(0x7fffffffU);
		if (is_in) {
			ts.incoming.est_slot = UINT32_MAX;
			ts.incoming.cur_s_bytes = big_cur;
			ts.incoming.prev_s_bytes = big_prev;
		} else {
			ts.outgoing.est_slot = UINT32_MAX;
			ts.outgoing.cur_s_bytes = big_cur;
			ts.outgoing.prev_s_bytes = big_prev;
		}
		PROP_ASSERT_LOOP(calc_rate_estimator_at(&ts, is_in, early_now) == 0,
				 t, "[04] est_slot==0 must not underflow and match UINT32_MAX");

		/* [03] High-rate >= 4.29 Gbps saturates cleanly at UINT32_MAX without u32 wraparound */
		uint32_t now = RATE_ESTIMATOR + rng_u32(1000000U);
		uint32_t est_slot = now / RATE_ESTIMATOR;
		uint32_t elapsed = now % RATE_ESTIMATOR;
		uint32_t remain = RATE_ESTIMATOR - elapsed;
		uint32_t prev_b, cur_b;
		if (t % 4 == 0) {
			/* Exact wraparound-to-0 trigger: prev=0x80000000, cur=0x80000000 -> rate64 = 2^32 */
			prev_b = 0x80000000U;
			cur_b = 0x80000000U;
		} else if (t % 4 == 1) {
			prev_b = UINT32_MAX;
			cur_b = UINT32_MAX;
		} else {
			prev_b = (uint32_t)rng_next();
			cur_b = (uint32_t)rng_next();
		}

		memset(&ts, 0, sizeof(ts));
		int mode = t % 3;
		uint64_t expected64 = 0;
		if (mode == 0) {
			if (is_in) {
				ts.incoming.est_slot = est_slot;
				ts.incoming.prev_s_bytes = prev_b;
				ts.incoming.cur_s_bytes = cur_b;
			} else {
				ts.outgoing.est_slot = est_slot;
				ts.outgoing.prev_s_bytes = prev_b;
				ts.outgoing.cur_s_bytes = cur_b;
			}
			uint64_t w = (uint64_t)prev_b * remain + (uint64_t)cur_b * elapsed;
			expected64 = (w * 8ULL) / (RATE_ESTIMATOR * RATE_ESTIMATOR);
		} else if (mode == 1) {
			if (is_in) {
				ts.incoming.est_slot = est_slot - 1U;
				ts.incoming.cur_s_bytes = cur_b;
			} else {
				ts.outgoing.est_slot = est_slot - 1U;
				ts.outgoing.cur_s_bytes = cur_b;
			}
			uint64_t w = (uint64_t)cur_b * RATE_ESTIMATOR;
			expected64 = (w * 8ULL) / (RATE_ESTIMATOR * RATE_ESTIMATOR);
		} else {
			/* Stale slot */
			uint32_t stale = (est_slot >= 2U) ? (est_slot - 2U) : (est_slot + 1U);
			if (is_in) {
				ts.incoming.est_slot = stale;
				ts.incoming.prev_s_bytes = prev_b;
				ts.incoming.cur_s_bytes = cur_b;
			} else {
				ts.outgoing.est_slot = stale;
				ts.outgoing.prev_s_bytes = prev_b;
				ts.outgoing.cur_s_bytes = cur_b;
			}
			expected64 = 0;
		}
		uint32_t expected32 = expected64 > UINT32_MAX ? UINT32_MAX : (uint32_t)expected64;
		uint32_t got = calc_rate_estimator_at(&ts, is_in, now);
		PROP_ASSERT_LOOP(got == expected32,
				 t, "[03] calc_rate_estimator matches exact saturating u64 rate");
	}
	printf("PASS prop_calc_rate_estimator_bounds (%d trials)\n", trials);
}

static void
prop_offline_client_mac_invariants(int trials)
{
	LOCK_OFFLINE_CLIENT_LIST();
	offline_client_list_destroy(client_get_first_offline_client());
	offline_client_list_init();
	UNLOCK_OFFLINE_CLIENT_LIST();

	for (int t = 0; t < trials; t++) {
		char ip1[32], ip2[32], mac_store[20], mac_query[20], mac_other[20];
		gen_random_ipv4(ip1, sizeof(ip1));
		gen_random_ipv4(ip2, sizeof(ip2));
		gen_random_mac(mac_store, sizeof(mac_store), 1, 0);
		randomize_case(mac_store, mac_query, sizeof(mac_query));
		snprintf(mac_other, sizeof(mac_other), "ff:ee:dd:cc:%02x:%02x",
			 (unsigned int)((t >> 8) & 0xff), (unsigned int)(t & 0xff));

		LOCK_OFFLINE_CLIENT_LIST();
		int ok_null_empty = (offline_client_list_find_by_mac(NULL) == NULL);

		/* Also insert a defensive node with NULL mac to confirm ptr->mac guard */
		t_offline_client *null_mac_node = offline_client_get_new();
		null_mac_node->ip = safe_strdup(ip2);
		null_mac_node->mac = NULL;
		offline_client_list_insert_client(null_mac_node);

		t_offline_client *older = offline_client_list_add(ip1, mac_store);
		int ok_null_nonempty = (offline_client_list_find_by_mac(NULL) == NULL);
		int ok_ci_match = (offline_client_list_find_by_mac(mac_query) == older);

		/* Duplicate MAC with opposite case -> head-most (newer) returned */
		char mac_dup[20];
		randomize_case(mac_store, mac_dup, sizeof(mac_dup));
		t_offline_client *newer = offline_client_list_add(ip2, mac_dup);
		int ok_ci_head = (offline_client_list_find_by_mac(mac_query) == newer);
		int ok_nonmatch = (strcasecmp(mac_other, mac_store) == 0 ||
				   offline_client_list_find_by_mac(mac_other) == NULL);

		offline_client_list_destroy(client_get_first_offline_client());
		offline_client_list_init();
		UNLOCK_OFFLINE_CLIENT_LIST();

		PROP_ASSERT_LOOP(ok_null_empty && ok_null_nonempty,
				 t, "[08] offline_client_list_find_by_mac(NULL) returns NULL");
		PROP_ASSERT_LOOP(ok_ci_match,
				 t, "[08] offline_client_list_find_by_mac matches case-insensitively");
		PROP_ASSERT_LOOP(ok_ci_head,
				 t, "[08] offline_client_list_find_by_mac returns head-most case-insensitive match");
		PROP_ASSERT_LOOP(ok_nonmatch,
				 t, "[08] offline_client_list_find_by_mac returns NULL for non-matching MAC");
	}
	printf("PASS prop_offline_client_mac_invariants (%d trials)\n", trials);
}

static void
prop_portal_ticket_fifo_and_json_safety(int trials)
{
	s_config *cfg = config_get_config();
	free(cfg->portal_ticket_secret);
	cfg->portal_ticket_secret = safe_strdup("0123456789abcdef0123456789abcdef");
	cfg->portal_ticket_ttl = 300;
	free(cfg->device_id);
	cfg->device_id = safe_strdup("fifo-dev-01");

	for (int t = 0; t < trials; t++) {
		/* [10] True FIFO eviction: oldest tickets evicted, newest store_max retained */
		portal_ticket_cleanup();
		int smax = rng_range(16, 28);
		int extra = rng_range(1, 10);
		int total = smax + extra;
		cfg->portal_ticket_store_max = smax;
		portal_ticket_init();

		char *blobs[48];
		memset(blobs, 0, sizeof(blobs));
		for (int i = 0; i < total; i++) {
			char mac[20], ip[24];
			snprintf(mac, sizeof(mac), "02:f1:%02x:00:%02x:%02x",
				 t & 0xff, (i >> 8) & 0xff, i & 0xff);
			snprintf(ip, sizeof(ip), "10.30.%d.%d", t & 0xff, 1 + i);
			blobs[i] = portal_ticket_issue("fifo-dev-01", "prop-gw1", mac, ip);
			if (!blobs[i]) {
				for (int j = 0; j < i; j++) free(blobs[j]);
				PROP_ASSERT_LOOP(0, t, "[10] FIFO issue succeeds");
			}
		}

		portal_ticket_payload_t pl;
		int evicted_old_ok = 1;
		for (int i = 0; i < extra; i++) {
			if (portal_ticket_verify(blobs[i], &pl) == 0)
				evicted_old_ok = 0;
		}
		int retained_new_ok = 1;
		for (int i = extra; i < total; i++) {
			if (portal_ticket_verify(blobs[i], &pl) != 0)
				retained_new_ok = 0;
		}
		/* Consume tail (newest) and head (oldest surviving), then issue 2 more to exercise GC tail update */
		int gc_tail_ok = 1;
		if (retained_new_ok) {
			if (portal_ticket_verify(blobs[total - 1], &pl) == 0) {
				if (portal_ticket_consume(pl.tid) != 0)
					gc_tail_ok = 0;
			}
			if (portal_ticket_verify(blobs[extra], &pl) == 0) {
				if (portal_ticket_consume(pl.tid) != 0)
					gc_tail_ok = 0;
			}
			char *post = portal_ticket_issue("fifo-dev-01", "prop-gw1", "02:f1:ff:ff:00:01", "10.30.250.1");
			if (!post || portal_ticket_verify(post, &pl) != 0)
				gc_tail_ok = 0;
			free(post);
		}
		for (int i = 0; i < total; i++)
			free(blobs[i]);
		PROP_ASSERT_LOOP(evicted_old_ok, t, "[10] FIFO evicts oldest tickets first");
		PROP_ASSERT_LOOP(retained_new_ok, t, "[10] FIFO retains all newest store_max tickets");
		PROP_ASSERT_LOOP(gc_tail_ok, t, "[10] tail/head GC + subsequent issue succeeds");

		/* [14] Reject '"', '\\', and ASCII control chars (< 0x20, 0x7f) in device_id/gw_id/ip */
		static const unsigned char bad_chars[] = {
			'"', '\\', 0x01, 0x07, '\t', '\n', '\r', 0x1b, 0x1f, 0x7f
		};
		unsigned char bad_c = bad_chars[rng_u32((uint32_t)sizeof(bad_chars))];
		char poisoned[32];
		snprintf(poisoned, sizeof(poisoned), "ok%cbad", (char)bad_c);
		int field = t % 3;
		const char *d_arg = (field == 0) ? poisoned : "fifo-dev-01";
		const char *g_arg = (field == 1) ? poisoned : "prop-gw1";
		const char *i_arg = (field == 2) ? poisoned : "10.30.1.1";
		char *bad_blob = portal_ticket_issue(d_arg, g_arg, "02:f1:aa:bb:cc:dd", i_arg);
		if (bad_blob) free(bad_blob);
		PROP_ASSERT_LOOP(bad_blob == NULL, t, "[14] forbidden JSON/control char rejected");

		/* [14] Reject overlong inputs that would truncate 512-byte JSON payload */
		int over_len = rng_range(310, 420);
		char over[440];
		memset(over, 'a' + (t % 26), (size_t)over_len);
		over[over_len] = '\0';
		const char *od = (field == 0) ? over : "fifo-dev-01";
		const char *og = (field == 1) ? over : "prop-gw1";
		const char *oi = (field == 2) ? over : "10.30.1.1";
		char *over_blob = portal_ticket_issue(od, og, "02:f1:aa:bb:cc:dd", oi);
		if (over_blob) free(over_blob);
		PROP_ASSERT_LOOP(over_blob == NULL, t, "[14] >=512B JSON payload truncation rejected");
	}

	portal_ticket_cleanup();
	free(cfg->device_id);
	cfg->device_id = safe_strdup("prop-dev-01");
	printf("PASS prop_portal_ticket_fifo_and_json_safety (%d trials)\n", trials);
}

static void
prop_wildcard_degenerate_and_leading_dot(int trials)
{
	static const char *degenerate_pats[] = { "*.", ".", "*..", "..", "" };

	for (int t = 0; t < trials; t++) {
		clear_trusted_wildcard_domains();
		char base_dom[64], sub_lbl[20], ip[32];
		gen_domain_name(base_dom, sizeof(base_dom), 2, 1);
		gen_alpha_label(sub_lbl, 2, 8, 1);
		gen_random_ipv4(ip, sizeof(ip));

		/* 1. Degenerate patterns must NEVER match trailing-dot, normal, or empty queries */
		const char *dpat = degenerate_pats[t % 5];
		if (dpat[0] != '\0')
			parse_trusted_wildcard_domain_string(dpat);
		char trailing_dot[32];
		snprintf(trailing_dot, sizeof(trailing_dot), "%s.", sub_lbl);
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(trailing_dot, ip) == 0,
				 t, "[17] degenerate pattern must not match trailing-dot query");
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(base_dom, ip) == 0,
				 t, "[17] degenerate pattern must not match normal domain");
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(".", ip) == 0 &&
				 add_wildcard_resolved_ip("", ip) == 0,
				 t, "[17] degenerate pattern must not match '.' or empty");

		/* 2. Valid "*." / "." pattern MUST reject leading-dot queries like ".example.com" */
		clear_trusted_wildcard_domains();
		char valid_pat[80], leading_dot[80], double_dot[84], valid_sub[96];
		snprintf(valid_pat, sizeof(valid_pat), "%s%s", (t & 1) ? "*." : ".", base_dom);
		snprintf(leading_dot, sizeof(leading_dot), ".%s", base_dom);
		snprintf(double_dot, sizeof(double_dot), "..%s", base_dom);
		snprintf(valid_sub, sizeof(valid_sub), "%s.%s", sub_lbl, base_dom);

		parse_trusted_wildcard_domain_string(valid_pat);
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(leading_dot, ip) == 0,
				 t, "[17] leading-dot '.example.com' must not match wildcard");
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(double_dot, ip) == 0,
				 t, "[17] double leading-dot '..example.com' must not match wildcard");
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip("", ip) == 0 &&
				 add_wildcard_resolved_ip(".", ip) == 0,
				 t, "[17] empty or '.' query rejected");
		PROP_ASSERT_LOOP(add_wildcard_resolved_ip(valid_sub, ip) == 1,
				 t, "[17] valid subdomain still matches wildcard");
	}
	clear_trusted_wildcard_domains();
	printf("PASS prop_wildcard_degenerate_and_leading_dot (%d trials)\n", trials);
}

static void
prop_fw_nft_mark_precedence(int trials)
{
	s_config *cfg = config_get_config();
	cfg->auth_server_mode = AUTH_MODE_CLOUD;
	cfg->disable_portal_auth = 0;

	int saved_http = cfg->gw_port;
	int saved_https = cfg->gw_https_port;

	snprintf(g_nft_capture_path, sizeof(g_nft_capture_path),
		 "/tmp/aw_prop_nft_mark_%d.log", (int)getpid());

	for (int t = 0; t < trials; t++) {
		cfg->gw_port = rng_range(2060, 2999);
		cfg->gw_https_port = rng_range(8443, 8999);
		unlink(g_nft_capture_path);

		nft_fw_init();

		FILE *fp = __real_fopen(g_nft_capture_path, "r");
		PROP_ASSERT_LOOP(fp != NULL, t, "cba0f87 captured nft_fw_init script");
		char buf[16384];
		size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
		buf[n] = '\0';
		fclose(fp);

		/* Inspect rule indices within dstnat_wifidogx_outgoing and forward_wifidogx_wan */
		int dst_mark2 = -1, dst_mark1 = -1, dst_first_set = -1, dst_unknown = -1, dst_idx = 0;
		int fwd_mark2 = -1, fwd_mark1 = -1, fwd_first_set = -1, fwd_unknown = -1, fwd_idx = 0;
		char *saveptr = NULL;
		for (char *line = strtok_r(buf, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
			if (strstr(line, "add rule inet wifidogx dstnat_wifidogx_outgoing ") != NULL) {
				if (strstr(line, "meta mark") && strstr(line, "0x20000") && strstr(line, "accept"))
					dst_mark2 = dst_idx;
				else if (strstr(line, "meta mark") && strstr(line, "0x10000") && strstr(line, "accept"))
					dst_mark1 = dst_idx;
				else if (strstr(line, "@set_wifidogx_") && dst_first_set < 0)
					dst_first_set = dst_idx;
				else if (strstr(line, "jump dstnat_wifidogx_unknown"))
					dst_unknown = dst_idx;
				dst_idx++;
			} else if (strstr(line, "add rule inet wifidogx forward_wifidogx_wan ") != NULL) {
				if (strstr(line, "meta mark") && strstr(line, "0x20000") && strstr(line, "accept"))
					fwd_mark2 = fwd_idx;
				else if (strstr(line, "meta mark") && strstr(line, "0x10000") && strstr(line, "accept"))
					fwd_mark1 = fwd_idx;
				else if (strstr(line, "@set_wifidogx_") && fwd_first_set < 0)
					fwd_first_set = fwd_idx;
				else if (strstr(line, "jump forward_wifidogx_unknown"))
					fwd_unknown = fwd_idx;
				fwd_idx++;
			}
		}

		PROP_ASSERT_LOOP(dst_mark2 >= 0 && dst_mark1 >= 0 && dst_first_set >= 0 && dst_unknown >= 0,
				 t, "cba0f87 dstnat_wifidogx_outgoing has mark, set, and unknown rules");
		PROP_ASSERT_LOOP(dst_mark2 < dst_first_set && dst_mark1 < dst_first_set && dst_first_set < dst_unknown,
				 t, "cba0f87 dstnat marks precede all set lookups and unknown jump");
		PROP_ASSERT_LOOP(fwd_mark2 >= 0 && fwd_mark1 >= 0 && fwd_first_set >= 0 && fwd_unknown >= 0,
				 t, "cba0f87 forward_wifidogx_wan has mark, set, and unknown rules");
		PROP_ASSERT_LOOP(fwd_mark2 < fwd_first_set && fwd_mark1 < fwd_first_set && fwd_first_set < fwd_unknown,
				 t, "cba0f87 forward marks precede all set lookups and unknown jump");
	}

	cfg->gw_port = saved_http;
	cfg->gw_https_port = saved_https;
	unlink(g_nft_capture_path);
	g_nft_capture_path[0] = '\0';
	printf("PASS prop_fw_nft_mark_precedence (%d trials)\n", trials);
}

static void *
prop_child_churn_worker(void *arg)
{
	volatile int *stop = arg;
	char *const true_argv[] = { "/bin/true", NULL };
	while (!__atomic_load_n(stop, __ATOMIC_ACQUIRE)) {
		pid_t p = 0;
		if (posix_spawn(&p, "/bin/true", NULL, NULL, true_argv, environ) == 0 && p > 0) {
			pid_t w;
			do {
				w = waitpid(p, NULL, 0);
			} while (w < 0 && errno == EINTR);
		}
		usleep(200);
	}
	return NULL;
}

static void
prop_waitpid_echild_handling(int trials)
{
	volatile int stop = 0;
	pthread_t churn;
	pthread_create(&churn, NULL, prop_child_churn_worker, (void *)&stop);

	/* Phase 1: Randomized exit codes & stdout under concurrent child churn (no ECHILD race / no masking) */
	for (int t = 0; t < trials; t++) {
		int want_code = (t % 5 == 0) ? 0 : rng_range(1, 125);
		char marker[32], cmd[128];
		snprintf(marker, sizeof(marker), "aw-%d-%u", t, rng_u32(100000U));
		snprintf(cmd, sizeof(cmd), "printf '%s' && exit %d", marker, want_code);

		char *out = NULL;
		int status = -999;
		int rc;
		if (t & 1) {
			const char *argv[] = { "/bin/sh", "-c", cmd, NULL };
			rc = run_argv_capture(argv, 1, &out, &status);
		} else {
			rc = run_command_capture(cmd, &out, &status);
		}
		int ok = (rc == 0 && status == want_code && out != NULL && strcmp(out, marker) == 0);
		free(out);
		if (!ok) {
			__atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
			pthread_join(churn, NULL);
			PROP_ASSERT_LOOP(0, t, "waitpid exact exit code & stdout preserved under child churn");
		}
	}

	__atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
	pthread_join(churn, NULL);

	/* Phase 2: Explicit SIGCHLD=SIG_IGN -> kernel auto-reaps causing ECHILD; must NOT mask ECHILD to 0 */
	void (*old_chld)(int) = signal(SIGCHLD, SIG_IGN);
	for (int t = 0; t < 20; t++) {
		char *out = NULL;
		int status = 0;
		int cap_rc = run_command_capture("exit 7", &out, &status);
		free(out);
		int exec_rc = execute("/bin/false", 1);
		if (cap_rc != -1 || exec_rc == 0) {
			signal(SIGCHLD, old_chld);
			PROP_ASSERT_LOOP(0, t, "ECHILD from SIG_IGN must not be masked to 0");
		}
	}
	signal(SIGCHLD, old_chld);

	printf("PASS prop_waitpid_echild_handling (%d churn + 20 ECHILD no-mask trials)\n", trials);
}

int
main(void)
{
	const char *seed_env = getenv("PROP_SEED");
	if (!seed_env || !*seed_env)
		seed_env = getenv("AW_PROP_SEED");
	if (seed_env && *seed_env) {
		g_rng_state = strtoull(seed_env, NULL, 0);
		if (g_rng_state == 0)
			g_rng_state = 0x5eed2026cafe1234ULL;
	}
	printf("test_prop_aw: starting with deterministic seed=0x%llx\n",
	       (unsigned long long)g_rng_state);

	signal(SIGPIPE, SIG_IGN);
	evthread_use_pthreads();
	config_init();
	debugconf.debuglevel = LOG_CRIT;
	debugconf.log_stderr = 0;
	debugconf.log_syslog = 0;
	client_list_init();
	offline_client_list_init();
	setup_base_test_config();

	const int N_TRIALS = 250;
	prop_wildcard_domain_matching_and_apex(N_TRIALS);
	prop_wildcard_degenerate_and_leading_dot(N_TRIALS);
	prop_config_deprecated_and_security_defaults(N_TRIALS);
	prop_dns_parse_name_bounds_and_loops(500);
	prop_dns_snoop_event_and_wire_key(N_TRIALS);
	prop_portal_ticket_invariants(N_TRIALS);
	prop_portal_ticket_fifo_and_json_safety(N_TRIALS);
	prop_client_list_hash_parity_state_machine(300);
	prop_offline_client_mac_invariants(N_TRIALS);
	prop_http_redirect_escaping_and_security(N_TRIALS);
	prop_fw_nft_validation_and_once_auth(N_TRIALS);
	prop_fw_nft_mark_precedence(N_TRIALS);
	prop_bpf_abi_and_qos_preservation(N_TRIALS);
	prop_calc_rate_estimator_bounds(N_TRIALS);
	prop_ws_mqtt_auth_validation(N_TRIALS);
	prop_waitpid_echild_handling(200);

	LOCK_CLIENT_LIST();
	for (t_client *c = client_get_first_client(); c; ) {
		t_client *nxt = c->next;
		client_list_delete(c);
		c = nxt;
	}
	UNLOCK_CLIENT_LIST();

	unlink("/tmp/fw4_apfree-wifidog_init.conf.out");
	unlink("/tmp/nftables_wifidogx_trust_clients");
	unlink("/tmp/nftables_wifidogx_client_list");
	teardown_base_test_config();

	if (g_failures > 0) {
		fprintf(stderr, "test_prop_aw FAILED (%d failures)\n", g_failures);
		return 1;
	}
	printf("test_prop_aw passed\n");
	return 0;
}
