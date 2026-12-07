// SPDX-License-Identifier: GPL-3.0-only
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <event2/event.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/http.h>
#include <event2/listener.h>
#include <event2/thread.h>
#include <event2/util.h>

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <json-c/json.h>
#include <libmnl/libmnl.h>
#include <libnftnl/table.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nf_tables.h>

#include "../src/common.h"
#include "../src/conf.h"
#include "../src/debug.h"
#include "../src/safe.h"
#include "../src/util.h"
#include "../src/wd_util.h"
#include "../src/client_list.h"
#include "../src/client_snapshot.h"
#include "../src/firewall.h"
#include "../src/fw_nft.h"
#include "../src/http.h"
#include "../src/portal_cache.h"
#include "../src/api_handlers.h"
#include "../src/dns_snoop.h"
#include "../src/uci_helper.h"
#include "../src/wdctlx_thread.h"
#include "../src/bpf_qos.h"
#include "aw_bpf_compat.h"

#ifndef HAVE_LIBBPF
/* Provide minimal BPF_ANY/BPF_EXIST constants if built without libbpf */
#define BPF_ANY 0
#define BPF_NOEXIST 1
#define BPF_EXIST 2
#else
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#endif

char *program_argv0 = "test_core_fixes";
extern int run_command_capture(const char *cmd, char **out_str, int *exit_status);

static uint16_t g_next_test_port = 22100;

static struct evhttp_bound_socket *
bind_evhttp_test_port(struct evhttp *http, uint16_t *port_out)
{
	for (int tries = 0; tries < 500; tries++) {
		uint16_t p = g_next_test_port++;
		if (g_next_test_port > 23999)
			g_next_test_port = 22100;
		struct evhttp_bound_socket *bs = evhttp_bind_socket_with_handle(http, "127.0.0.1", p);
		if (bs) {
			if (port_out) *port_out = p;
			return bs;
		}
	}
	return NULL;
}

static int
bind_tcp_test_port(int fd, uint16_t *port_out)
{
	for (int tries = 0; tries < 500; tries++) {
		uint16_t p = g_next_test_port++;
		if (g_next_test_port > 23999)
			g_next_test_port = 22100;
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		sin.sin_port = htons(p);
		if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0) {
			if (port_out) *port_out = p;
			return 0;
		}
	}
	return -1;
}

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

/* ============================================================================
 * Linker --wrap mocks to isolate host network, /etc, kernel nftables, UCI, BPF
 * ============================================================================ */

static char g_tmp_dir[128];
static char g_mock_snapshot_path[256];
static char g_mock_dhcp_leases_path[256];
static char g_mock_nft_capture_path[256];
static int g_allow_termination_exit = 0;

/* UCI capture */
static char g_last_uci_opt[64];
static char g_last_uci_vals[2048];

/* popen check */
static int g_unexpected_popen_ip_or_leases = 0;

/* Netlink mnl mock state */
static int g_mock_mnl_active = 0;
static int g_mock_mnl_errcode = 0;
static uint16_t g_last_nlh_flags = 0;
static uint16_t g_last_nlh_type = 0;
static uint32_t g_last_nlh_seq = 0;

/* BPF mock state */
static int g_mock_bpf_enabled = 0;
static int g_mock_bpf_expect_traffic_stats = 0;
static int g_mock_bpf_ebadf_Inject = 0;
static uint64_t g_last_bpf_downrate = 0;
static uint64_t g_last_bpf_uprate = 0;
static int g_bpf_update_calls = 0;
static int g_bpf_obj_get_calls = 0;

extern int __real_execvp(const char *file, char *const argv[]);
extern FILE *__real_popen(const char *command, const char *type);
extern int __real_pclose(FILE *stream);
extern FILE *__real_fopen(const char *pathname, const char *mode);
extern void __real_termination_handler(int s);

int __wrap_execvp(const char *file, char *const argv[]);
FILE *__wrap_popen(const char *command, const char *type);
FILE *__wrap_fopen(const char *pathname, const char *mode);
void __wrap_termination_handler(int s);

int __wrap_uci_open_package(const char *package_name, struct uci_context **ctx_out, struct uci_package **pkg_out);
void __wrap_uci_close_package(struct uci_context *ctx, struct uci_package *pkg);
int __wrap_uci_set_config_path_staged(const char *config_path, const char *value);
int __wrap_uci_commit_package_by_name(const char *package_name);
int __wrap_uci_get_value(const char *package, const char *section, const char *option, char *value, int v_len);
int __wrap_uci_set_value(const char *package, const char *section, const char *option, const char *value);
int __wrap_uci_del_value(const char *package, const char *section, const char *option);
int __wrap_uci_add_list_value(const char *package, const char *section, const char *option, const char *value);
int __wrap_uci_del_list_option(const char *package, const char *section, const char *option);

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

static void
mock_capture_nft_file(const char *path, FILE *fp)
{
	FILE *in = __real_fopen(path, "r");
	if (!in) return;
	char buf[1024];
	size_t n;
	while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
		fwrite(buf, 1, n, fp);
	}
	fclose(in);
}

static void
mock_capture_nft_stdin(FILE *fp, char *const argv[])
{
	char buf[1024];
	ssize_t n;
	size_t total = 0;
	while ((n = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
		fwrite(buf, 1, (size_t)n, fp);
		total += (size_t)n;
	}
	if (total == 0) {
		const char *a0 = (argv && argv[0]) ? argv[0] : "";
		const char *a1 = (argv && argv[0] && argv[1]) ? argv[1] : "";
		fprintf(stderr, "DEBUG __wrap_execvp nft stdin 0 bytes (n=%zd errno=%d fcntl0=%d) argv=[%s,%s]\n",
			n, errno, fcntl(STDIN_FILENO, F_GETFD), a0, a1);
	}
}

static void
mock_capture_nft_exec(char *const argv[])
{
	const char *cap = getenv("AW_TEST_NFT_CAPTURE_FILE");
	if (!cap || !*cap) return;
	FILE *fp = __real_fopen(cap, "a");
	if (!fp) return;

	int has_file_arg = argv && argv[1] && strcmp(argv[1], "-f") == 0 &&
			   argv[2] && strcmp(argv[2], "-") != 0;
	if (has_file_arg) {
		mock_capture_nft_file(argv[2], fp);
	} else {
		mock_capture_nft_stdin(fp, argv);
	}
	fwrite("\n---END---\n", 1, 11, fp);
	fclose(fp);
}

static int
is_allowed_real_exec_target(const char *file)
{
	static const char *const allowed[] = {
		"/bin/sh", "sh", "/bin/true", "true", "/bin/false", "false"
	};
	for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
		if (strcmp(file, allowed[i]) == 0) return 1;
	}
	return 0;
}

int
__wrap_execvp(const char *file, char *const argv[])
{
	if (!file) _exit(127);

	if (strcmp(file, "nft") == 0) {
		mock_capture_nft_exec(argv);
		_exit(0);
	}
	if (strcmp(file, "aw-bpfctl") == 0 || strcmp(file, "uci") == 0) {
		_exit(0);
	}
	if (is_allowed_real_exec_target(file)) {
		return __real_execvp(file, argv);
	}
	_exit(126);
}

FILE *
__wrap_popen(const char *command, const char *type)
{
	(void)type;
	if (!command) return NULL;
	if (strstr(command, "ip route") || strstr(command, "ip -6 route") ||
	    strstr(command, "ip neighbor") || strstr(command, "dhcp.leases")) {
		g_unexpected_popen_ip_or_leases = 1;
		return NULL;
	}
	if (strncmp(command, "nft -j ", 7) == 0) {
		static const char empty_nft[] = "{\"nftables\":[]}";
		return fmemopen((void *)empty_nft, strlen(empty_nft), "r");
	}
	return NULL;
}

FILE *
__wrap_fopen(const char *pathname, const char *mode)
{
	if (pathname) {
		if (strcmp(pathname, "/etc/client_snapshot.json") == 0 && g_mock_snapshot_path[0]) {
			return __real_fopen(g_mock_snapshot_path, mode);
		}
		if (strcmp(pathname, "/tmp/dhcp.leases") == 0 && g_mock_dhcp_leases_path[0]) {
			return __real_fopen(g_mock_dhcp_leases_path, mode);
		}
		if (strcmp(pathname, "/etc/openwrt_version") == 0 && mode && mode[0] == 'r') {
			static const char ver[] = "23.05.0\n";
			return fmemopen((void *)ver, strlen(ver), "r");
		}
	}
	return __real_fopen(pathname, mode);
}

void
__wrap_termination_handler(int s)
{
	(void)s;
	if (g_allow_termination_exit) {
		_exit(0);
	}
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
int __wrap_uci_set_config_path_staged(const char *c, const char *v) { (void)c; (void)v; return -1; }
int __wrap_uci_commit_package_by_name(const char *p) { (void)p; return 0; }
int __wrap_uci_get_value(const char *p, const char *s, const char *o, char *v, int len)
{
	(void)p; (void)s; (void)o; (void)v; (void)len;
	return -1;
}
int __wrap_uci_set_value(const char *p, const char *s, const char *o, const char *v)
{
	(void)p; (void)s;
	snprintf(g_last_uci_opt, sizeof(g_last_uci_opt), "%s", o ? o : "");
	if (v) snprintf(g_last_uci_vals, sizeof(g_last_uci_vals), "%s", v);
	return 0;
}
int __wrap_uci_del_value(const char *p, const char *s, const char *o) { (void)p; (void)s; (void)o; return 0; }
int __wrap_uci_add_list_value(const char *p, const char *s, const char *o, const char *v)
{
	(void)p; (void)s;
	snprintf(g_last_uci_opt, sizeof(g_last_uci_opt), "%s", o ? o : "");
	if (v) {
		size_t cur = strlen(g_last_uci_vals);
		snprintf(g_last_uci_vals + cur, sizeof(g_last_uci_vals) - cur, "%s%s", cur ? "," : "", v);
	}
	return 0;
}
int __wrap_uci_del_list_option(const char *p, const char *s, const char *o)
{
	(void)p; (void)s;
	snprintf(g_last_uci_opt, sizeof(g_last_uci_opt), "%s", o ? o : "");
	g_last_uci_vals[0] = '\0';
	return 0;
}

extern struct mnl_socket *__real_mnl_socket_open(int bus);
extern int __real_mnl_socket_bind(struct mnl_socket *nl, unsigned int groups, pid_t pid);
extern ssize_t __real_mnl_socket_sendto(const struct mnl_socket *nl, const void *req, size_t siz);
extern ssize_t __real_mnl_socket_recvfrom(const struct mnl_socket *nl, void *buf, size_t siz);
extern int __real_mnl_socket_close(struct mnl_socket *nl);

struct mnl_socket *
__wrap_mnl_socket_open(int bus)
{
	if (g_mock_mnl_active && bus == NETLINK_NETFILTER) {
		return (struct mnl_socket *)(uintptr_t)0xCAFE;
	}
	return __real_mnl_socket_open(bus);
}
int
__wrap_mnl_socket_bind(struct mnl_socket *nl, unsigned int groups, pid_t pid)
{
	if (g_mock_mnl_active && nl == (struct mnl_socket *)(uintptr_t)0xCAFE) return 0;
	return __real_mnl_socket_bind(nl, groups, pid);
}
ssize_t
__wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *req, size_t siz)
{
	if (g_mock_mnl_active && nl == (struct mnl_socket *)(uintptr_t)0xCAFE) {
		if (req && siz >= sizeof(struct nlmsghdr)) {
			const struct nlmsghdr *nlh = req;
			g_last_nlh_flags = nlh->nlmsg_flags;
			g_last_nlh_type = nlh->nlmsg_type;
			g_last_nlh_seq = nlh->nlmsg_seq;
		}
		return (ssize_t)siz;
	}
	return __real_mnl_socket_sendto(nl, req, siz);
}
ssize_t
__wrap_mnl_socket_recvfrom(const struct mnl_socket *nl, void *buf, size_t siz)
{
	if (g_mock_mnl_active && nl == (struct mnl_socket *)(uintptr_t)0xCAFE) {
		if (g_mock_mnl_errcode != 0) {
			struct nlmsghdr *nlh = buf;
			memset(nlh, 0, sizeof(*nlh));
			nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
			nlh->nlmsg_type = NLMSG_ERROR;
			nlh->nlmsg_seq = g_last_nlh_seq;
			struct nlmsgerr *err = mnl_nlmsg_get_payload(nlh);
			memset(err, 0, sizeof(*err));
			err->error = g_mock_mnl_errcode;
			return (ssize_t)nlh->nlmsg_len;
		}
		/* Simulate valid table netlink message */
		struct nlmsghdr *nlh = buf;
		memset(nlh, 0, sizeof(*nlh));
		nlh->nlmsg_len = NLMSG_HDRLEN;
		nlh->nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE;
		nlh->nlmsg_seq = g_last_nlh_seq;
		return (ssize_t)(siz > nlh->nlmsg_len ? nlh->nlmsg_len : siz);
	}
	return __real_mnl_socket_recvfrom(nl, buf, siz);
}
int
__wrap_mnl_socket_close(struct mnl_socket *nl)
{
	if (g_mock_mnl_active && nl == (struct mnl_socket *)(uintptr_t)0xCAFE) return 0;
	return __real_mnl_socket_close(nl);
}

#ifdef HAVE_LIBBPF
int
__wrap_bpf_obj_get(const char *pathname)
{
	(void)pathname;
	if (!g_mock_bpf_enabled) {
		errno = ENOENT;
		return -1;
	}
	g_bpf_obj_get_calls++;
	return open("/dev/null", O_RDONLY);
}

int
__wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
	(void)key; (void)flags;
	if (!g_mock_bpf_enabled) {
		errno = ENOENT;
		return -1;
	}
	if (fcntl(fd, F_GETFD) < 0) {
		errno = EBADF;
		return -1;
	}
	if (g_mock_bpf_ebadf_Inject > 0 && __sync_fetch_and_sub(&g_mock_bpf_ebadf_Inject, 1) > 0) {
		errno = EBADF;
		return -1;
	}
	g_bpf_update_calls++;
	if (g_mock_bpf_expect_traffic_stats && value) {
		const struct traffic_stats *ts = value;
		if (ts->incoming_rate_limit.bps > 0 || ts->outgoing_rate_limit.bps > 0) {
			g_last_bpf_downrate = ts->incoming_rate_limit.bps;
			g_last_bpf_uprate = ts->outgoing_rate_limit.bps;
		}
	}
	return 0;
}

int
__wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	(void)key;
	if (!g_mock_bpf_enabled) {
		errno = ENOENT;
		return -1;
	}
	if (fcntl(fd, F_GETFD) < 0) {
		errno = EBADF;
		return -1;
	}
	if (g_mock_bpf_ebadf_Inject > 0 && __sync_fetch_and_sub(&g_mock_bpf_ebadf_Inject, 1) > 0) {
		errno = EBADF;
		return -1;
	}
	if (value) {
		/* For captive_domain_map_is_learned or bpf_lookup: simulate empty by returning ENOENT unless needed */
		memset(value, 0, 8);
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
 * Helpers: test transport capture + ephemeral CA/TLS cert generation + HTTP
 * ============================================================================ */

static char g_api_resp_buf[16384];

static int
test_api_send_response(api_transport_context_t *transport, const char *message, size_t length)
{
	char *buf = transport ? (char *)transport->transport_ctx : NULL;
	if (buf && message) {
		size_t n = length < sizeof(g_api_resp_buf) - 1 ? length : sizeof(g_api_resp_buf) - 1;
		memcpy(buf, message, n);
		buf[n] = '\0';
	}
	return 0;
}

static void
init_test_gateway_config(void)
{
	s_config *cfg = config_get_config();
	if (!cfg->gateway_settings) {
		t_gateway_setting *gw = calloc(1, sizeof(t_gateway_setting));
		gw->gw_id = safe_strdup("testgw1");
		gw->gw_interface = safe_strdup("br-lan");
		gw->gw_address_v4 = safe_strdup("192.168.10.1");
		gw->gw_channel = safe_strdup("ch1");
		gw->auth_mode = 0;
		cfg->gateway_settings = gw;
	}
	if (!cfg->auth_servers) {
		t_auth_serv *as = calloc(1, sizeof(t_auth_serv));
		as->authserv_hostname = safe_strdup("auth.example.test");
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
		cfg->device_id = safe_strdup("dev-test-01");
}

static void
reset_test_gateway_config(void)
{
	s_config *cfg = config_get_config();
	clear_trusted_mac_list();
	clear_untrusted_mac_list();
	clear_trusted_ip_list();
	if (cfg->gateway_settings) {
		free(cfg->gateway_settings->gw_id);
		free(cfg->gateway_settings->gw_interface);
		free(cfg->gateway_settings->gw_address_v4);
		free(cfg->gateway_settings->gw_address_v6);
		free(cfg->gateway_settings->gw_channel);
		free(cfg->gateway_settings);
		cfg->gateway_settings = NULL;
	}
	if (cfg->auth_servers) {
		free(cfg->auth_servers->authserv_hostname);
		free(cfg->auth_servers->authserv_path);
		free(cfg->auth_servers->authserv_login_script_path_fragment);
		free(cfg->auth_servers->authserv_portal_script_path_fragment);
		free(cfg->auth_servers->authserv_msg_script_path_fragment);
		free(cfg->auth_servers->authserv_ping_script_path_fragment);
		free(cfg->auth_servers->authserv_auth_script_path_fragment);
		free(cfg->auth_servers->authserv_ws_script_path_fragment);
		free(cfg->auth_servers->last_ip);
		free(cfg->auth_servers);
		cfg->auth_servers = NULL;
	}
	if (cfg->device_id) {
		free(cfg->device_id);
		cfg->device_id = NULL;
	}
}

static EVP_PKEY *
gen_rsa_key(void)
{
	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
	EVP_PKEY *pkey = NULL;
	if (!pctx) return NULL;
	if (EVP_PKEY_keygen_init(pctx) > 0 &&
	    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) > 0) {
		EVP_PKEY_keygen(pctx, &pkey);
	}
	EVP_PKEY_CTX_free(pctx);
	return pkey;
}

static int
add_x509_ext(X509 *cert, X509 *issuer, int nid, const char *value)
{
	X509V3_CTX ctx;
	X509V3_set_ctx_nodb(&ctx);
	X509V3_set_ctx(&ctx, issuer ? issuer : cert, cert, NULL, NULL, 0);
	X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
	if (!ext) return -1;
	int ok = X509_add_ext(cert, ext, -1);
	X509_EXTENSION_free(ext);
	return ok == 1 ? 0 : -1;
}

static X509 *
build_signed_test_cert(long serial, const char *cn, EVP_PKEY *pub_key,
                       X509 *issuer_cert, EVP_PKEY *sign_key,
                       const char *bc_val, int ext2_nid, const char *ext2_val)
{
	X509 *cert = X509_new();
	X509_NAME *name = X509_NAME_new();
	if (!cert || !name) {
		X509_NAME_free(name);
		X509_free(cert);
		return NULL;
	}

	X509_set_version(cert, 2);
	ASN1_INTEGER_set(X509_get_serialNumber(cert), serial);
	X509_gmtime_adj(X509_get_notBefore(cert), -60);
	X509_gmtime_adj(X509_get_notAfter(cert), 86400);
	X509_set_pubkey(cert, pub_key);
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
				   (const unsigned char *)cn, -1, -1, 0);
	X509_set_subject_name(cert, name);
	X509_set_issuer_name(cert, issuer_cert ? X509_get_subject_name(issuer_cert) : name);
	X509_NAME_free(name);

	X509 *issuer_ref = issuer_cert ? issuer_cert : cert;
	if (add_x509_ext(cert, issuer_ref, NID_basic_constraints, bc_val) != 0 ||
	    add_x509_ext(cert, issuer_ref, ext2_nid, ext2_val) != 0 ||
	    X509_sign(cert, sign_key, EVP_sha256()) <= 0) {
		X509_free(cert);
		return NULL;
	}
	return cert;
}

static int
write_test_pems(const char *ca_pem, const char *srv_cert_pem, const char *srv_key_pem,
                X509 *ca, X509 *srv, EVP_PKEY *srv_key)
{
	FILE *f1 = __real_fopen(ca_pem, "w");
	FILE *f2 = __real_fopen(srv_cert_pem, "w");
	FILE *f3 = __real_fopen(srv_key_pem, "w");
	if (!f1 || !f2 || !f3) {
		if (f1) fclose(f1);
		if (f2) fclose(f2);
		if (f3) fclose(f3);
		return -1;
	}
	PEM_write_X509(f1, ca);
	PEM_write_X509(f2, srv);
	PEM_write_PrivateKey(f3, srv_key, NULL, NULL, 0, NULL, NULL);
	fclose(f1);
	fclose(f2);
	fclose(f3);
	return 0;
}

static int
generate_test_ca_and_leaf(const char *ca_pem, const char *srv_cert_pem, const char *srv_key_pem,
			  const char *san_ext)
{
	EVP_PKEY *ca_key = gen_rsa_key();
	EVP_PKEY *srv_key = gen_rsa_key();
	X509 *ca = NULL;
	X509 *srv = NULL;
	int rc = -1;

	if (!ca_key || !srv_key) goto out;
	ca = build_signed_test_cert(1, "TestRootCA", ca_key, NULL, ca_key,
				    "critical,CA:TRUE", NID_key_usage, "critical,keyCertSign,cRLSign");
	if (!ca) goto out;
	srv = build_signed_test_cert(2, "good.aw.test", srv_key, ca, ca_key,
				     "CA:FALSE", NID_subject_alt_name, san_ext);
	if (!srv) goto out;
	rc = write_test_pems(ca_pem, srv_cert_pem, srv_key_pem, ca, srv, srv_key);

out:
	EVP_PKEY_free(ca_key);
	EVP_PKEY_free(srv_key);
	X509_free(ca);
	X509_free(srv);
	return rc;
}

static int
tcp_connect_loopback(uint16_t port)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(port);
	if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int
http_roundtrip(uint16_t port, const char *raw_req, char *out_buf, size_t out_sz)
{
	int fd = tcp_connect_loopback(port);
	if (fd < 0) return -1;
	size_t rlen = strlen(raw_req);
	if (write(fd, raw_req, rlen) != (ssize_t)rlen) {
		close(fd);
		return -1;
	}
	size_t total = 0;
	while (total + 1 < out_sz) {
		ssize_t n = read(fd, out_buf + total, out_sz - 1 - total);
		if (n <= 0) break;
		total += (size_t)n;
	}
	out_buf[total] = '\0';
	close(fd);
	return (int)total;
}

/* ============================================================================
 * Tests covering core stability, concurrency, and protocol security
 * ============================================================================ */

static void
test_config_and_secrets(void)
{
	s_config *cfg = config_get_config();
	EXPECT_TRUE(cfg->privileged_ops_secret == NULL,
		    "privileged_ops_secret defaults to NULL (no hardcoded secret)");
	EXPECT_EQ_INT(cfg->tls_insecure, 0, "tls_insecure defaults to 0");

	char conf_path[256];
	snprintf(conf_path, sizeof(conf_path), "%s/wifidogx_test.conf", g_tmp_dir);
	FILE *fp = __real_fopen(conf_path, "w");
	EXPECT_TRUE(fp != NULL, "create temp wifidogx.conf");
	if (fp) {
		fprintf(fp,
			"\n"
			"   \n"
			"# comment\n"
			"DeviceID test-cfg-01\n"
			"TlsInsecure 1\n"
			"PrivilegedOpsSecret my-strong-test-secret\n"
			"TrustedMACList aa:bb:cc:dd:ee:01,aa:bb:cc:dd:ee:02\n"
			"TrustedIpList 192.168.50.0/24,123456789012345678901234567890/24\n");
		fclose(fp);
	}

	char *old_cfgfile = cfg->configfile;
	cfg->configfile = safe_strdup(conf_path);
	config_read();

	EXPECT_EQ_INT(cfg->tls_insecure, 1, "TlsInsecure parsed");
	EXPECT_TRUE(cfg->privileged_ops_secret && strcmp(cfg->privileged_ops_secret, "my-strong-test-secret") == 0,
		    "PrivilegedOpsSecret parsed");
	EXPECT_TRUE(is_trusted_mac("aa:bb:cc:dd:ee:01"), "TrustedMACList entry 1 parsed");
	EXPECT_TRUE(is_trusted_mac("aa:bb:cc:dd:ee:02"), "TrustedMACList entry 2 parsed");

	/* MAC list remove_mac_from_list & free_trusted_mac_list must free ip/serial/mac */
	add_mac_from_list("aa:bb:cc:dd:ee:03", 120, "10.0.0.3", TRUSTED_MAC, time(NULL));
	add_mac_from_list("aa:bb:cc:dd:ee:04", 120, "10.0.0.4", UNTRUSTED_MAC, time(NULL));
	remove_mac_from_list("aa:bb:cc:dd:ee:03", TRUSTED_MAC);
	remove_mac_from_list("aa:bb:cc:dd:ee:04", UNTRUSTED_MAC);
	EXPECT_TRUE(!is_trusted_mac("aa:bb:cc:dd:ee:03"), "removed MAC no longer trusted");
	clear_trusted_mac_list();
	clear_untrusted_mac_list();
	clear_trusted_ip_list();

	free(cfg->privileged_ops_secret);
	cfg->privileged_ops_secret = NULL;
	free(cfg->device_id);
	cfg->device_id = NULL;
	free(cfg->configfile);
	cfg->configfile = old_cfgfile;
	cfg->tls_insecure = 0;
	unlink(conf_path);
}

/* API_ACL_PRIVILEGED, trusted_macs UCI option, MAC validation, overflow guard, config/domain lock */
static void *
config_mutator_thread(void *arg)
{
	volatile int *stop = arg;
	s_config *cfg = config_get_config();
	while (!__atomic_load_n(stop, __ATOMIC_ACQUIRE)) {
		LOCK_CONFIG();
		free(cfg->device_id);
		cfg->device_id = safe_strdup("dev-mutated");
		UNLOCK_CONFIG();
		LOCK_DOMAIN();
		t_domain_trusted *d = cfg->domains_trusted;
		(void)d;
		UNLOCK_DOMAIN();
		usleep(500);
	}
	return NULL;
}

static void
test_api_acl_and_locks(void)
{
	init_test_gateway_config();
	s_config *cfg = config_get_config();
	api_transport_context_t ctx = {
		.transport_ctx = g_api_resp_buf,
		.send_response = test_api_send_response,
		.protocol_name = "test",
		.req_id = NULL
	};

	/* Privileged ACL must block sync_trusted_mac & sync_untrusted_mac when enable_privileged_ops==0 */
	LOCK_CONFIG();
	cfg->enable_privileged_ops = 0;
	UNLOCK_CONFIG();

	json_object *req = json_object_new_object();
	json_object *arr = json_object_new_array();
	json_object_array_add(arr, json_object_new_string("aa:bb:cc:dd:ee:10"));
	json_object_object_add(req, "macs", arr);

	memset(g_api_resp_buf, 0, sizeof(g_api_resp_buf));
	bool handled = api_dispatch_request("sync_trusted_mac", req, &ctx);
	EXPECT_TRUE(handled == true && strstr(g_api_resp_buf, "Privileged") != NULL,
		    "sync_trusted_mac blocked when enable_privileged_ops==0");

	memset(g_api_resp_buf, 0, sizeof(g_api_resp_buf));
	handled = api_dispatch_request("sync_untrusted_mac", req, &ctx);
	EXPECT_TRUE(handled == true && strstr(g_api_resp_buf, "Privileged") != NULL,
		    "sync_untrusted_mac blocked when enable_privileged_ops==0");

	/* Enable privileged ops and verify UCI option name "trusted_macs" + MAC validation */
	LOCK_CONFIG();
	cfg->enable_privileged_ops = 1;
	UNLOCK_CONFIG();

	memset(g_last_uci_opt, 0, sizeof(g_last_uci_opt));
	memset(g_last_uci_vals, 0, sizeof(g_last_uci_vals));
	memset(g_api_resp_buf, 0, sizeof(g_api_resp_buf));
	api_dispatch_request("sync_trusted_mac", req, &ctx);
	EXPECT_TRUE(strcmp(g_last_uci_opt, "trusted_macs") == 0,
		    "fixed typo trustd_macs -> trusted_macs");
	EXPECT_TRUE(strstr(g_last_uci_vals, "aa:bb:cc:dd:ee:10") != NULL,
		    "sync_trusted_mac wrote normalized MAC to UCI");

	/* Invalid MAC MUST be rejected */
	json_object *bad_req = json_object_new_object();
	json_object *bad_arr = json_object_new_array();
	json_object_array_add(bad_arr, json_object_new_string("not-a-valid-mac"));
	json_object_object_add(bad_req, "macs", bad_arr);
	memset(g_api_resp_buf, 0, sizeof(g_api_resp_buf));
	api_dispatch_request("sync_trusted_mac", bad_req, &ctx);
	EXPECT_TRUE(strstr(g_api_resp_buf, "Invalid MAC") != NULL,
		    "invalid MAC rejected cleanly");
	json_object_put(bad_req);
	json_object_put(req);

	/* Many MACs stress (size_t offset safety) */
	json_object *many_req = json_object_new_object();
	json_object *many_arr = json_object_new_array();
	for (int i = 0; i < 64; i++) {
		char m[32];
		snprintf(m, sizeof(m), "aa:bb:cc:dd:%02x:%02x", (i >> 8) & 0xff, i & 0xff);
		json_object_array_add(many_arr, json_object_new_string(m));
	}
	json_object_object_add(many_req, "macs", many_arr);
	memset(g_api_resp_buf, 0, sizeof(g_api_resp_buf));
	api_dispatch_request("sync_trusted_mac", many_req, &ctx);
	EXPECT_TRUE(strstr(g_api_resp_buf, "successfully") != NULL,
		    "64 MACs handled without size_t underflow");
	json_object_put(many_req);

	/* Concurrent LOCK_CONFIG / LOCK_DOMAIN reads in auth handlers */
	volatile int stop = 0;
	pthread_t mut;
	pthread_create(&mut, NULL, config_mutator_thread, (void *)&stop);
	for (int i = 0; i < 30; i++) {
		json_object *empty = json_object_new_object();
		handle_get_aw_status_request(empty, &ctx);
		handle_get_device_info_request(empty, &ctx);
		handle_get_trusted_domains_request(empty, &ctx);
		handle_get_trusted_wildcard_domains_request(empty, &ctx);
		json_object_put(empty);
	}
	__atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
	pthread_join(mut, NULL);

	LOCK_CONFIG();
	cfg->enable_privileged_ops = 0;
	UNLOCK_CONFIG();
	clear_trusted_mac_list();
	reset_test_gateway_config();
}

/* api_handlers_bpf uint64_t rates > 4Gbps & is_valid_bitrate_long() */
static void
test_bpf_uint64_rates(void)
{
#ifdef HAVE_LIBBPF
	g_mock_bpf_enabled = 1;
	g_mock_bpf_expect_traffic_stats = 1;
	api_transport_context_t ctx = {
		.transport_ctx = g_api_resp_buf,
		.send_response = test_api_send_response,
		.protocol_name = "test",
		.req_id = NULL
	};

	json_object *req = json_object_new_object();
	json_object_object_add(req, "table", json_object_new_string("ipv4"));
	json_object_object_add(req, "address", json_object_new_string("192.168.10.55"));
	json_object_object_add(req, "downrate", json_object_new_int64(5000000000LL)); /* > UINT32_MAX */
	json_object_object_add(req, "uprate", json_object_new_int64(6000000000LL));

	g_last_bpf_downrate = 0;
	g_last_bpf_uprate = 0;
	memset(g_api_resp_buf, 0, sizeof(g_api_resp_buf));
	handle_bpf_add_request(req, &ctx);
	EXPECT_TRUE(g_last_bpf_downrate == 5000000000ULL && g_last_bpf_uprate == 6000000000ULL,
		    ">4Gbps (5Gbps/6Gbps) preserved in uint64_t rate limit without 32-bit truncation");
	json_object_put(req);

	/* Invalid negative rate must be rejected */
	json_object *bad = json_object_new_object();
	json_object_object_add(bad, "table", json_object_new_string("ipv4"));
	json_object_object_add(bad, "address", json_object_new_string("192.168.10.56"));
	json_object_object_add(bad, "downrate", json_object_new_int64(-10));
	json_object_object_add(bad, "uprate", json_object_new_int64(100));
	memset(g_api_resp_buf, 0, sizeof(g_api_resp_buf));
	handle_bpf_add_request(bad, &ctx);
	EXPECT_TRUE(strstr(g_api_resp_buf, "Invalid") != NULL,
		    "negative bitrate rejected cleanly");
	json_object_put(bad);

	g_mock_bpf_expect_traffic_stats = 0;
	g_mock_bpf_enabled = 0;
#endif
}

/* VPN and WiFi handlers must release json_object on all paths (verified by LSan) */
static void
test_vpn_wifi_no_json_leaks(void)
{
	api_transport_context_t ctx = {
		.transport_ctx = g_api_resp_buf,
		.send_response = test_api_send_response,
		.protocol_name = "test",
		.req_id = NULL
	};

	json_object *empty = json_object_new_object();
	handle_get_ipsec_vpn_request(empty, &ctx);
	handle_set_ipsec_vpn_request(empty, &ctx);
	handle_get_wireguard_vpn_request(empty, &ctx);
	handle_set_wireguard_vpn_request(empty, &ctx);
	handle_get_vpn_routes_request(empty, &ctx);
	handle_set_vpn_routes_request(empty, &ctx);
	handle_delete_vpn_routes_request(empty, &ctx);
	handle_get_wifi_info_request(empty, &ctx);
	handle_set_wifi_info_request(empty, &ctx);
	handle_set_wifi_relay_request(empty, &ctx);
	handle_delete_wifi_relay_request(empty, &ctx);
	json_object_put(empty);

	/* Also trigger non-empty invalid input paths */
	json_object *bad_wg = json_object_new_object();
	json_object_object_add(bad_wg, "private_key", json_object_new_string("notvalid"));
	handle_set_wireguard_vpn_request(bad_wg, &ctx);
	json_object_put(bad_wg);

	json_object *bad_wifi = json_object_new_object();
	json_object_object_add(bad_wifi, "interfaces", json_object_new_string("not-an-array"));
	handle_set_wifi_info_request(bad_wifi, &ctx);
	json_object_put(bad_wifi);
}

/* Snapshot save/load, fw_reconcile lock order, concurrent client mutations */
typedef struct {
	int idx;
	volatile int *stop;
} lock_stress_arg_t;

static void *
lock_stress_worker(void *arg)
{
	lock_stress_arg_t *a = arg;
	for (int i = 0; i < 15 && !__atomic_load_n(a->stop, __ATOMIC_ACQUIRE); i++) {
		char ip[32], mac[32];
		snprintf(ip, sizeof(ip), "192.168.%d.%d", 20 + a->idx, 10 + (i % 5));
		snprintf(mac, sizeof(mac), "02:aa:bb:cc:%02x:%02x", a->idx, i % 5);

		LOCK_CLIENT_LIST();
		t_client *c = client_list_find(ip, mac);
		if (!c) {
			client_list_add(ip, mac, "tok-stress", get_gateway_settings());
		}
		UNLOCK_CLIENT_LIST();

		client_snapshot_save();
		nft_fw_reload_client();
		nft_fw_counters_update();
		nft_fw_reload_trusted_maclist();
	}
	return NULL;
}

static char *
read_test_file_all(const char *path, size_t max_bytes, size_t *out_len)
{
	FILE *fp = __real_fopen(path, "r");
	if (!fp) return NULL;
	char *buf = calloc(1, max_bytes + 1);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	size_t n = fread(buf, 1, max_bytes, fp);
	buf[n] = '\0';
	fclose(fp);
	if (out_len) *out_len = n;
	return buf;
}

static void
verify_reconcile_untrusted_mac_capture(void)
{
	size_t n = 0;
	char *buf = read_test_file_all(g_mock_nft_capture_path, 65535, &n);
	EXPECT_TRUE(buf != NULL, "captured nft rules written");
	if (!buf) return;
	int has_rules = strstr(buf, "set_wifidogx_untrust_macs") != NULL &&
			strstr(buf, "de:ad:be:ef:00:01") != NULL;
	if (!has_rules) {
		fprintf(stderr, "DEBUG nft_reconcile len=%zu head=%.400s\n", n, buf);
	}
	EXPECT_TRUE(has_rules, "fw_reconcile syncs untrusted maclist");
	free(buf);
}

static void
test_snapshot_ipv6_and_empty_restore(void)
{
	EXPECT_TRUE(client_snapshot_add_trusted_mac("aa:bb:cc:dd:ee:77", 180, "SN-INPROC-LEAK-CHECK"),
		    "client_snapshot_add_trusted_mac succeeds without leaking serial");
	EXPECT_TRUE(client_snapshot_remove_trusted_mac("aa:bb:cc:dd:ee:77"),
		    "client_snapshot_remove_trusted_mac cleans up trusted MAC");

	FILE *sfp = __real_fopen(g_mock_snapshot_path, "w");
	if (sfp) {
		fprintf(sfp,
			"{\"online_clients\":["
			"{\"ip\":\"192.168.10.200\",\"mac\":\"invalidmac\",\"token\":\"t\",\"gw_id\":\"testgw1\",\"gw_channel\":\"ch1\"},"
			"{\"ip\":\"\",\"ip6\":\"2001:db8::99\",\"mac\":\"aa:bb:cc:11:22:99\",\"token\":\"tokv6\","
			"\"fw_connection_state\":2,\"gw_id\":\"testgw1\",\"gw_channel\":\"ch1\"}"
			"]}");
		fclose(sfp);
	}
	unlink(g_mock_nft_capture_path);
	EXPECT_EQ_INT(client_snapshot_load(), 0, "client_snapshot_load handles IPv6-only + invalid MAC entries");
	LOCK_CLIENT_LIST();
	t_client *restored_v6 = client_list_find_by_mac("aa:bb:cc:11:22:99");
	int v6_ok = restored_v6 != NULL && restored_v6->ip == NULL &&
		    restored_v6->ip6 != NULL && strcmp(restored_v6->ip6, "2001:db8::99") == 0;
	UNLOCK_CLIENT_LIST();
	EXPECT_TRUE(v6_ok, "IPv6-only snapshot client keeps ip==NULL and restores ip6");

	char *v6buf = read_test_file_all(g_mock_nft_capture_path, 16383, NULL);
	EXPECT_TRUE(v6buf && strstr(v6buf, "2001:db8::99") != NULL,
		    "client_snapshot_load restores IPv6 firewall rule");
	free(v6buf);

	sfp = __real_fopen(g_mock_snapshot_path, "w");
	if (sfp) fclose(sfp); /* 0-byte empty file */
	client_snapshot_load();
}

static void
run_lock_stress_threads(void)
{
	volatile int stop = 0;
	pthread_t th[4];
	lock_stress_arg_t args[4];
	for (int i = 0; i < 4; i++) {
		args[i].idx = i;
		args[i].stop = &stop;
		pthread_create(&th[i], NULL, lock_stress_worker, &args[i]);
	}
	for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
}

static void
test_client_snapshot_and_reconcile_locks(void)
{
	init_test_gateway_config();
	snprintf(g_mock_nft_capture_path, sizeof(g_mock_nft_capture_path), "%s/nft_reconcile.txt", g_tmp_dir);
	unlink(g_mock_nft_capture_path);
	setenv("AW_TEST_NFT_CAPTURE_FILE", g_mock_nft_capture_path, 1);

	/* Seed valid clients and untrusted MAC */
	LOCK_CLIENT_LIST();
	client_list_destroy(client_get_first_client());
	client_list_init();
	t_client *c1 = client_list_add("192.168.10.100", "aa:bb:cc:11:22:33", "tok100", get_gateway_settings());
	if (c1) c1->auth_type = AUTH_TYPE_AUTH_SERVER;
	UNLOCK_CLIENT_LIST();
	parse_untrusted_mac_list("de:ad:be:ef:00:01");

	EXPECT_EQ_INT(client_snapshot_save(), 0, "client_snapshot_save succeeds without UAF");

	/* Clear client list then restore via fw_reconcile() -> tests double-lock avoidance + untrusted mac sync */
	LOCK_CLIENT_LIST();
	client_list_destroy(client_get_first_client());
	client_list_init();
	UNLOCK_CLIENT_LIST();

	fw_reconcile();

	LOCK_CLIENT_LIST();
	t_client *restored = client_list_find("192.168.10.100", "aa:bb:cc:11:22:33");
	EXPECT_TRUE(restored != NULL, "fw_reconcile restored client from snapshot without deadlock");
	UNLOCK_CLIENT_LIST();

	verify_reconcile_untrusted_mac_capture();
	test_snapshot_ipv6_and_empty_restore();
	run_lock_stress_threads();

	LOCK_CLIENT_LIST();
	client_list_destroy(client_get_first_client());
	client_list_init();
	UNLOCK_CLIENT_LIST();

	clear_untrusted_mac_list();
	unsetenv("AW_TEST_NFT_CAPTURE_FILE");
	unlink(g_mock_nft_capture_path);
	unlink(g_mock_snapshot_path);
	reset_test_gateway_config();
}

static void
verify_nft_init_and_domain_capture(void)
{
	size_t n = 0;
	char *buf = read_test_file_all(g_mock_nft_capture_path, 65535, &n);
	EXPECT_TRUE(buf != NULL, "nft_fw_init + domains captured script");
	if (!buf) return;

	if (strstr(buf, "93.184.216.34") == NULL) {
		fprintf(stderr, "DEBUG nft_init len=%zu tail=%.500s\n",
			n, n > 500 ? (buf + n - 500) : buf);
	}
	EXPECT_TRUE(strstr(buf, "set_wifidogx_untrust_macs") != NULL &&
		    strstr(buf, "de:ad:be:ef:00:02") != NULL,
		    "nft_fw_init populates untrusted macs");
	EXPECT_TRUE(strstr(buf, "set_wifidogx_trust_domains") != NULL &&
		    strstr(buf, "93.184.216.34") != NULL,
		    "IPv4 trusted domain IP added to v4 set");
	EXPECT_TRUE(strstr(buf, "set_wifidogx_trust_domains_v6") != NULL &&
		    strstr(buf, "2606:2800:220:1:248:1893:25c8:1946") != NULL,
		    "IPv6 trusted domain IP added to v6 set");
	free(buf);
}

static void
clear_test_trusted_domains(s_config *cfg)
{
	LOCK_DOMAIN();
	while (cfg->domains_trusted) {
		t_domain_trusted *d = cfg->domains_trusted;
		cfg->domains_trusted = d->next;
		while (d->ips_trusted) {
			t_ip_trusted *ip = d->ips_trusted;
			d->ips_trusted = ip->next;
			free(ip);
		}
		free(d->domain);
		free(d);
	}
	UNLOCK_DOMAIN();
}

/* nft_fw_init(), replace_str(), IPv4/IPv6 domain separation, nft_check_core_rules(NLM_F_ACK) */
static void
test_nft_rules_domains_and_netlink(void)
{
	init_test_gateway_config();
	snprintf(g_mock_nft_capture_path, sizeof(g_mock_nft_capture_path), "%s/nft_init.txt", g_tmp_dir);
	unlink(g_mock_nft_capture_path);
	setenv("AW_TEST_NFT_CAPTURE_FILE", g_mock_nft_capture_path, 1);

	s_config *cfg = config_get_config();
	parse_untrusted_mac_list("de:ad:be:ef:00:02");

	/* Seed a user trusted domain with BOTH IPv4 and IPv6 + bad IP test via evdns_add_trusted_domain_ip_cb */
	LOCK_DOMAIN();
	t_domain_trusted *dom = calloc(1, sizeof(t_domain_trusted));
	dom->domain = safe_strdup("dual.example.test");
	dom->next = cfg->domains_trusted;
	cfg->domains_trusted = dom;
	UNLOCK_DOMAIN();

	struct evutil_addrinfo hints;
	struct evutil_addrinfo *res4 = NULL, *res6 = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_flags = EVUTIL_AI_NUMERICHOST;
	evutil_getaddrinfo("93.184.216.34", NULL, &hints, &res4);
	evutil_getaddrinfo("2606:2800:220:1:248:1893:25c8:1946", NULL, &hints, &res6);

	struct {
		char *domain;
		trusted_domain_t which;
	} *req4 = malloc(sizeof(*req4)), *req6 = malloc(sizeof(*req6)), *req_stale = malloc(sizeof(*req_stale));
	req4->domain = strdup("dual.example.test"); req4->which = USER_TRUSTED_DOMAIN;
	req6->domain = strdup("dual.example.test"); req6->which = USER_TRUSTED_DOMAIN;
	req_stale->domain = strdup("deleted.example.test"); req_stale->which = USER_TRUSTED_DOMAIN;

	evdns_add_trusted_domain_ip_cb(0, res4, req4);
	evdns_add_trusted_domain_ip_cb(0, res6, req6);
	evdns_add_trusted_domain_ip_cb(0, NULL, req_stale); /* deleted domain callback safety */

	nft_fw_init();
	nft_fw_set_user_domains_trusted();

	verify_nft_init_and_domain_capture();
	clear_test_trusted_domains(cfg);

	/* nft_check_core_rules MUST use NLM_F_ACK (not NLM_F_DUMP) */
	g_mock_mnl_active = 1;
	g_mock_mnl_errcode = -ENOENT;
	int exists = nft_check_core_rules();
	EXPECT_EQ_INT(exists, 0, "nft_check_core_rules returns 0 when table does not exist");
	EXPECT_EQ_INT(g_last_nlh_flags & NLM_F_DUMP, 0, "NLM_F_DUMP NOT set on GETTABLE");
	EXPECT_TRUE((g_last_nlh_flags & NLM_F_ACK) == NLM_F_ACK, "NLM_F_ACK set on GETTABLE");

	g_mock_mnl_errcode = 0;
	exists = nft_check_core_rules();
	EXPECT_EQ_INT(exists, 1, "nft_check_core_rules returns 1 when table exists");
	g_mock_mnl_active = 0;

	clear_untrusted_mac_list();
	unsetenv("AW_TEST_NFT_CAPTURE_FILE");
	unlink(g_mock_nft_capture_path);
	reset_test_gateway_config();
}

/* waitpid exact pid & no ECHILD->0 masking under concurrent child churn */
static void *
child_reaper_churn_thread(void *arg)
{
	volatile int *stop = arg;
	while (!__atomic_load_n(stop, __ATOMIC_ACQUIRE)) {
		pid_t p = fork();
		if (p == 0) _exit(0);
		if (p > 0) waitpid(p, NULL, 0);
		usleep(1000);
	}
	return NULL;
}

static void
test_signal_waitpid_and_no_echild_masking(void)
{
	volatile int stop = 0;
	pthread_t churn;
	pthread_create(&churn, NULL, child_reaper_churn_thread, (void *)&stop);

	for (int i = 0; i < 8; i++) {
		int rc_ok = execute("/bin/true", 1);
		int rc_fail = execute("/bin/false", 1);
		EXPECT_EQ_INT(rc_ok, 0, "execute(/bin/true) returns 0");
		EXPECT_TRUE(rc_fail != 0, "execute(/bin/false) non-zero never masked to 0");

		char *const argv_false[] = { "/bin/false", NULL };
		int argv_rc = execute_argv(argv_false, 1);
		EXPECT_TRUE(argv_rc != 0, "execute_argv(/bin/false) returns non-zero");

		char *out = NULL;
		int cap_status = 0;
		int cap_rc = run_command_capture("echo hello && exit 7", &out, &cap_status);
		EXPECT_EQ_INT(cap_rc, 0, "run_command_capture returns 0 after waitpid");
		EXPECT_EQ_INT(cap_status, 7, "run_command_capture captures exact exit code 7");
		EXPECT_TRUE(out && strstr(out, "hello") != NULL, "run_command_capture captures stdout");
		free(out);
	}

	__atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
	pthread_join(churn, NULL);
}

/* Network helpers + no double close(fd) + XSS/CRLF redirect escaping */
static void
http_test_js_redir_cb(struct evhttp_request *req, void *arg)
{
	(void)arg;
	ev_http_send_js_redirect(req, "http://evil.test/?q=\"></script><script>alert(1)</script>\r\nX-Inject: 1");
}

static void
http_test_user_redir_cb(struct evhttp_request *req, void *arg)
{
	(void)arg;
	ev_http_send_user_redirect_page(req, "http://evil.test/?q='\"<svg/onload=alert(1)>\r\nSet-Cookie: bad=1");
}

static void
http_test_auth_redir_cb(struct evhttp_request *req, void *arg)
{
	(void)arg;
	ev_http_send_redirect_to_auth(req, "http://evil.test/next\r\nSet-Cookie: bad=1", "ok");
}

typedef struct {
	struct event_base *base;
} http_srv_arg_t;

static void *
http_srv_loop_fn(void *arg)
{
	http_srv_arg_t *a = arg;
	event_base_dispatch(a->base);
	return NULL;
}

static void
test_network_helpers_and_http_redirects(void)
{
	/* injection rejection + Netlink /proc route + /tmp/dhcp.leases pure C read */
	g_unexpected_popen_ip_or_leases = 0;
	char ifname[64] = {0};
	EXPECT_EQ_INT(get_ifname_by_address("127.0.0.1; id", ifname), 0,
		      "get_ifname_by_address rejects shell injection (returns 0)");
	int lo_rc = get_ifname_by_address("127.0.0.1", ifname);
	EXPECT_TRUE(lo_rc == 0 || lo_rc == 1, "get_ifname_by_address ran Netlink cleanly without crash");
	EXPECT_EQ_INT(g_unexpected_popen_ip_or_leases, 0,
		      "popen('ip route') NOT called by get_ifname_by_address");

	char mac[32] = {0};
	EXPECT_EQ_INT(arp_get_mac("lo", "127.0.0.1; id", mac), 0,
		      "arp/ndp_get_mac rejects invalid IP");
	EXPECT_EQ_INT(g_unexpected_popen_ip_or_leases, 0,
		      "popen('ip neighbor') NOT called");

	/* Test get_client_name from mock /tmp/dhcp.leases */
	snprintf(g_mock_dhcp_leases_path, sizeof(g_mock_dhcp_leases_path), "%s/dhcp.leases", g_tmp_dir);
	FILE *lfp = __real_fopen(g_mock_dhcp_leases_path, "w");
	if (lfp) {
		fprintf(lfp, "1700000000 aa:bb:cc:11:22:33 192.168.10.77 my-laptop 01:aa:bb\n");
		fclose(lfp);
	}
	t_client *cl = client_get_new();
	cl->ip = safe_strdup("192.168.10.77");
	get_client_name(cl);
	EXPECT_TRUE(cl->name && strcmp(cl->name, "my-laptop") == 0,
		    "get_client_name reads dhcp.leases directly without popen");
	EXPECT_EQ_INT(g_unexpected_popen_ip_or_leases, 0, "popen not called for dhcp.leases");
	client_free_node(cl);
	unlink(g_mock_dhcp_leases_path);

	/* ev_http_read_html_file must NOT double-close fd */
	char html_path[256];
	snprintf(html_path, sizeof(html_path), "%s/test.html", g_tmp_dir);
	FILE *hfp = __real_fopen(html_path, "w");
	if (hfp) {
		fprintf(hfp, "<html><body>OK</body></html>");
		fclose(hfp);
	}
	int sentinel_pipe[2] = {-1, -1};
	EXPECT_EQ_INT(pipe(sentinel_pipe), 0, "sentinel pipe open");
	struct evbuffer *evb = evbuffer_new();
	EXPECT_TRUE(ev_http_read_html_file(html_path, evb) != NULL, "ev_http_read_html_file succeeds");
	EXPECT_TRUE(fcntl(sentinel_pipe[0], F_GETFD) >= 0 && fcntl(sentinel_pipe[1], F_GETFD) >= 0,
		    "sentinel fds intact after ev_http_read_html_file");
	evbuffer_free(evb); /* releases file segment fd cleanly */
	close(sentinel_pipe[0]);
	close(sentinel_pipe[1]);
	unlink(html_path);

	/* Loopback evhttp tests for redirects + cgi-device */
	init_test_gateway_config();
	struct event_base *base = event_base_new();
	struct evhttp *http = evhttp_new(base);
	evhttp_set_cb(http, "/jsredir", http_test_js_redir_cb, NULL);
	evhttp_set_cb(http, "/userredir", http_test_user_redir_cb, NULL);
	evhttp_set_cb(http, "/authredir", http_test_auth_redir_cb, NULL);
	evhttp_set_cb(http, "/wifidog/device", ev_http_callback_device, NULL);
	uint16_t port = 0;
	struct evhttp_bound_socket *bs = bind_evhttp_test_port(http, &port);
	EXPECT_TRUE(bs != NULL, "bind loopback evhttp server");

	http_srv_arg_t sarg = { .base = base };
	pthread_t srv_t;
	pthread_create(&srv_t, NULL, http_srv_loop_fn, &sarg);

	char resp[4096];
	http_roundtrip(port, "GET /jsredir HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
		       resp, sizeof(resp));
	const char *js_body = strstr(resp, "\r\n\r\n");
	EXPECT_TRUE(js_body != NULL &&
		    strstr(js_body, "<script>alert(1)") == NULL &&
		    strstr(resp, "\nX-Inject:") == NULL &&
		    strstr(resp, "Location: http://evil.test/") != NULL &&
		    strstr(js_body, "\\x3c") != NULL,
		    "ev_http_send_js_redirect escapes JS XSS & strips CR/LF");

	http_roundtrip(port, "GET /userredir HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
		       resp, sizeof(resp));
	EXPECT_TRUE(strstr(resp, "<svg/onload") == NULL &&
		    strstr(resp, "\nSet-Cookie: bad=1") == NULL &&
		    strstr(resp, "&lt;") != NULL,
		    "ev_http_send_user_redirect_page escapes HTML/JS & strips CR/LF");

	http_roundtrip(port, "GET /authredir HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
		       resp, sizeof(resp));
	EXPECT_TRUE(strstr(resp, "\nSet-Cookie: bad=1") == NULL &&
		    strstr(resp, "Location: http://auth.example.test:80/wifidog/") != NULL,
		    "Location header CR/LF stripped (no HTTP response splitting)");

	http_roundtrip(port, "GET /wifidog/device?client_ip=1.2.3.4;id HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
		       resp, sizeof(resp));
	EXPECT_TRUE(strstr(resp, "Invalid client IP") != NULL,
		    "cgi-device rejects invalid IP parameter");

	event_base_loopexit(base, NULL);
	pthread_join(srv_t, NULL);
	evhttp_free(http);
	event_base_free(base);
	reset_test_gateway_config();
}

/* portal_cache (?orig= removed, full cache no double free, queued deferred replies, HTTPS verification) */
static int g_origin_hits = 0;

static void
slow_origin_reply_cb(evutil_socket_t fd, short what, void *arg)
{
	(void)fd;
	(void)what;
	struct evhttp_request *req = (struct evhttp_request *)arg;
	struct evbuffer *b = evbuffer_new();
	evbuffer_add_printf(b, "SLOW_PNG_QUEUED_OK");
	evhttp_add_header(evhttp_request_get_output_headers(req), "Content-Type", "image/png");
	evhttp_send_reply(req, HTTP_OK, "OK", b);
	evbuffer_free(b);
}

static void
origin_asset_cb(struct evhttp_request *req, void *arg)
{
	struct event_base *obase = (struct event_base *)arg;
	__atomic_fetch_add(&g_origin_hits, 1, __ATOMIC_RELAXED);
	const char *uri = evhttp_request_get_uri(req);
	if (uri && strstr(uri, "/slow.png") != NULL && obase) {
		struct timeval tv = { 0, 70000 }; /* 70ms async origin latency */
		event_base_once(obase, -1, EV_TIMEOUT, slow_origin_reply_cb, req, &tv);
		return;
	}
	struct evbuffer *b = evbuffer_new();
	evbuffer_add_printf(b, "PNG_DATA_OK_12345");
	evhttp_add_header(evhttp_request_get_output_headers(req), "Content-Type", "image/png");
	evhttp_send_reply(req, HTTP_OK, "OK", b);
	evbuffer_free(b);
}

typedef struct {
	uint16_t port;
	char req[512];
	char resp[2048];
} queued_client_arg_t;

static void *
queued_http_client_fn(void *arg)
{
	queued_client_arg_t *qa = (queued_client_arg_t *)arg;
	http_roundtrip(qa->port, qa->req, qa->resp, sizeof(qa->resp));
	return NULL;
}

typedef struct {
	int listen_fd;
	uint16_t port;
	SSL_CTX *srv_ctx;
	volatile int stop;
	int expected_accepts;
} tls_srv_ctx_t;

static void *
tls_loopback_server_fn(void *arg)
{
	tls_srv_ctx_t *s = arg;
	for (int i = 0; i < s->expected_accepts && !__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE); i++) {
		int cfd = accept(s->listen_fd, NULL, NULL);
		if (cfd < 0) break;
		SSL *ssl = SSL_new(s->srv_ctx);
		SSL_set_fd(ssl, cfd);
		if (SSL_accept(ssl) == 1) {
			char rbuf[512];
			int rn = SSL_read(ssl, rbuf, sizeof(rbuf) - 1);
			if (rn > 0) {
				const char *http_ok =
					"HTTP/1.1 200 OK\r\n"
					"Content-Type: image/png\r\n"
					"Content-Length: 10\r\n"
					"Connection: close\r\n\r\n"
					"HTTPS_DATA";
				SSL_write(ssl, http_ok, (int)strlen(http_ok));
			}
			SSL_shutdown(ssl);
		}
		SSL_free(ssl);
		close(cfd);
	}
	return NULL;
}

static tls_srv_ctx_t *
start_loopback_tls_server(const char *cert_pem, const char *key_pem, int expected_accepts)
{
	tls_srv_ctx_t *s = calloc(1, sizeof(*s));
	s->expected_accepts = expected_accepts;
	s->srv_ctx = SSL_CTX_new(TLS_server_method());
	SSL_CTX_use_certificate_file(s->srv_ctx, cert_pem, SSL_FILETYPE_PEM);
	SSL_CTX_use_PrivateKey_file(s->srv_ctx, key_pem, SSL_FILETYPE_PEM);

	s->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	int yes = 1;
	setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
	EXPECT_EQ_INT(bind_tcp_test_port(s->listen_fd, &s->port), 0, "bind loopback TLS test port");
	listen(s->listen_fd, 8);
	return s;
}

static void
test_portal_cache_security_and_https(const char *srv_cert_pem, const char *srv_key_pem)
{
	struct event_base *base = event_base_new();
	struct event_base *portal_base = event_base_new();
	struct evhttp *portal_http = evhttp_new(portal_base);
	struct evhttp *origin_http = evhttp_new(base);

	evhttp_set_gencb(portal_http, ev_http_callback_portal_cache, NULL);
	evhttp_set_gencb(origin_http, origin_asset_cb, base);

	uint16_t pport = 0, oport = 0;
	struct evhttp_bound_socket *pbs = bind_evhttp_test_port(portal_http, &pport);
	struct evhttp_bound_socket *obs = bind_evhttp_test_port(origin_http, &oport);
	EXPECT_TRUE(pbs != NULL && obs != NULL, "bind portal and origin evhttp test ports");

	portal_cache_init();
	portal_cache_start_reap_timer(base);

	http_srv_arg_t sarg = { .base = base };
	http_srv_arg_t psarg = { .base = portal_base };
	pthread_t srv_t, portal_srv_t;
	pthread_create(&srv_t, NULL, http_srv_loop_fn, &sarg);
	pthread_create(&portal_srv_t, NULL, http_srv_loop_fn, &psarg);

	/* 1. Unauthenticated ?orig= SSRF MUST NOT trigger upstream fetch and returns 404 */
	char asset_url[256], key[PORTAL_CACHE_KEY_LEN], req_str[512], resp[2048];
	snprintf(asset_url, sizeof(asset_url), "http://127.0.0.1:%u/secret.png", oport);
	portal_cache_make_key("ch1", asset_url, key, sizeof(key));
	snprintf(req_str, sizeof(req_str),
		 "GET /wifidog/portal/cache/%s?orig=aHR0cDovLzEyNy4wLjAuMS9zZWNyZXQucG5n HTTP/1.1\r\n"
		 "Host: 127.0.0.1\r\nConnection: close\r\n\r\n", key);
	__atomic_store_n(&g_origin_hits, 0, __ATOMIC_SEQ_CST);
	http_roundtrip(pport, req_str, resp, sizeof(resp));
	EXPECT_EQ_INT(__atomic_load_n(&g_origin_hits, __ATOMIC_ACQUIRE), 0, "unauthenticated ?orig= did not trigger origin SSRF fetch");
	EXPECT_TRUE(strstr(resp, "404 ") != NULL, "?orig= cache miss returns 404");

	/* 2. Pre-registered proactive HTTP download -> cached and served 200 */
	EXPECT_EQ_INT(portal_cache_download("ch1", asset_url, 60), 0,
		      "portal_cache_download scheduled async HTTP download");
	for (int i = 0; i < 40 && __atomic_load_n(&g_origin_hits, __ATOMIC_ACQUIRE) == 0; i++) usleep(10000);
	usleep(30000);
	EXPECT_EQ_INT(__atomic_load_n(&g_origin_hits, __ATOMIC_ACQUIRE), 1, "proactive HTTP download fetched from origin");

	snprintf(req_str, sizeof(req_str),
		 "GET /wifidog/portal/cache/%s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
		 key);
	http_roundtrip(pport, req_str, resp, sizeof(resp));
	EXPECT_TRUE(strstr(resp, "200 OK") != NULL && strstr(resp, "PNG_DATA_OK_12345") != NULL,
		    "cached pre-registered entry served 200 OK");

	/* 2b. Queued concurrent portal requests + early client disconnect during CACHE_DOWNLOADING
	 * across distinct libevent bases (regression test for evhttp_send_done UAF) */
	char slow_url[256], slow_key[PORTAL_CACHE_KEY_LEN];
	snprintf(slow_url, sizeof(slow_url), "http://127.0.0.1:%u/slow.png", oport);
	portal_cache_make_key("ch1", slow_url, slow_key, sizeof(slow_key));
	EXPECT_EQ_INT(portal_cache_download("ch1", slow_url, 60), 0,
		      "schedule slow proactive HTTP download");
	usleep(10000);

	/* Client A queues onto pending_clients then disconnects before download finishes */
	int early_fd = tcp_connect_loopback(pport);
	EXPECT_TRUE(early_fd >= 0, "connect early-disconnect client to portal_http");
	if (early_fd >= 0) {
		char early_req[512];
		int elen = snprintf(early_req, sizeof(early_req),
				    "GET /wifidog/portal/cache/%s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
				    slow_key);
		ssize_t wr = write(early_fd, early_req, (size_t)elen);
		(void)wr;
		usleep(8000);
		close(early_fd);
	}

	/* Clients B and C queue concurrently and wait for deferred reply */
	queued_client_arg_t qb, qc;
	memset(&qb, 0, sizeof(qb));
	memset(&qc, 0, sizeof(qc));
	qb.port = pport;
	qc.port = pport;
	snprintf(qb.req, sizeof(qb.req),
		 "GET /wifidog/portal/cache/%s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
		 slow_key);
	snprintf(qc.req, sizeof(qc.req), "%s", qb.req);
	pthread_t tb, tc;
	pthread_create(&tb, NULL, queued_http_client_fn, &qb);
	pthread_create(&tc, NULL, queued_http_client_fn, &qc);
	pthread_join(tb, NULL);
	pthread_join(tc, NULL);
	EXPECT_TRUE(strstr(qb.resp, "200 OK") != NULL && strstr(qb.resp, "SLOW_PNG_QUEUED_OK") != NULL,
		    "queued portal client B received deferred 200 OK without UAF");
	EXPECT_TRUE(strstr(qc.resp, "200 OK") != NULL && strstr(qc.resp, "SLOW_PNG_QUEUED_OK") != NULL,
		    "queued portal client C received deferred 200 OK without UAF");

	/* 2c. Synchronous portal_cache_download validation & make_request error paths (with debuglevel=LOG_DEBUG for UAF guard) */
	int saved_dbg = __atomic_load_n(&debugconf.debuglevel, __ATOMIC_RELAXED);
	__atomic_store_n(&debugconf.debuglevel, LOG_DEBUG, __ATOMIC_RELAXED);
	EXPECT_EQ_INT(portal_cache_download("ch1", "ftp://127.0.0.1/bad.png", 60), -1,
		      "synchronous invalid URL scheme returns -1 and cleans slot");
	EXPECT_EQ_INT(portal_cache_download("ch1", "http://127.0.0.1:0/bad.png", 60), -1,
		      "port 0 URL rejected cleanly");
	EXPECT_EQ_INT(portal_cache_download("ch1", "http://127.0.0.1:70000/bad.png", 60), -1,
		      "out-of-range port URL rejected cleanly");
	EXPECT_EQ_INT(portal_cache_download("ch1", "http://[not-an-ipv6]:22199/bad.png", 60), -1,
		      "invalid bracketed IPv6 host rejected cleanly");
	EXPECT_EQ_INT(portal_cache_download("ch1",
		      "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.invalid:22199/bad.png", 60), 0,
		      "overlong DNS label fails synchronously inside evhttp_make_request without ctx UAF");
	usleep(40000);
	__atomic_store_n(&debugconf.debuglevel, saved_dbg, __ATOMIC_RELAXED);

	/* 3. HTTPS portal_cache verification check (self-signed rejected when tls_insecure=0, accepted when 1) */
	tls_srv_ctx_t *tsrv = start_loopback_tls_server(srv_cert_pem, srv_key_pem, 2);
	pthread_t tt;
	pthread_create(&tt, NULL, tls_loopback_server_fn, tsrv);

	char https_url[256], https_key[PORTAL_CACHE_KEY_LEN];
	snprintf(https_url, sizeof(https_url), "https://127.0.0.1:%u/logo.png", tsrv->port);
	portal_cache_make_key("ch1", https_url, https_key, sizeof(https_key));
	snprintf(req_str, sizeof(req_str),
		 "GET /wifidog/portal/cache/%s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
		 https_key);

	LOCK_CONFIG();
	config_get_config()->tls_insecure = 0;
	UNLOCK_CONFIG();
	EXPECT_EQ_INT(portal_cache_download("ch1", https_url, 60), 0, "schedule HTTPS fetch (tls_insecure=0)");
	usleep(120000);
	resp[0] = '\0';
	http_roundtrip(pport, req_str, resp, sizeof(resp));
	EXPECT_TRUE(strstr(resp, "404 ") != NULL,
		    "portal_cache HTTPS rejected untrusted self-signed cert when tls_insecure=0");

	LOCK_CONFIG();
	config_get_config()->tls_insecure = 1;
	UNLOCK_CONFIG();
	EXPECT_EQ_INT(portal_cache_download("ch1", https_url, 60), 0, "schedule HTTPS fetch (tls_insecure=1)");
	int https_ok = 0;
	for (int i = 0; i < 40; i++) {
		resp[0] = '\0';
		http_roundtrip(pport, req_str, resp, sizeof(resp));
		if (strstr(resp, "200 OK") != NULL && strstr(resp, "HTTPS_DATA") != NULL) {
			https_ok = 1;
			break;
		}
		usleep(10000);
	}
	EXPECT_TRUE(https_ok,
		    "portal_cache HTTPS succeeded when tls_insecure=1");
	LOCK_CONFIG();
	config_get_config()->tls_insecure = 0;
	UNLOCK_CONFIG();

	__atomic_store_n(&tsrv->stop, 1, __ATOMIC_RELEASE);
	int wake = tcp_connect_loopback(tsrv->port);
	if (wake >= 0) close(wake);
	pthread_join(tt, NULL);
	close(tsrv->listen_fd);
	SSL_CTX_free(tsrv->srv_ctx);
	free(tsrv);

	event_base_loopexit(portal_base, NULL);
	event_base_loopexit(base, NULL);
	pthread_join(portal_srv_t, NULL);
	pthread_join(srv_t, NULL);
	portal_cache_destroy();
	evhttp_free(portal_http);
	evhttp_free(origin_http);
	event_base_free(portal_base);
	event_base_free(base);
}

/* Live TLS peer CA + SAN hostname/IP verification */
static int
try_tls_client_handshake(uint16_t port, const char *ca_pem, const char *verify_host, int insecure)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
	if (!ctx) return -1;
	if (wd_ssl_ctx_setup_client(ctx, ca_pem, insecure) != 0) {
		SSL_CTX_free(ctx);
		return -1;
	}
	int fd = tcp_connect_loopback(port);
	if (fd < 0) {
		SSL_CTX_free(ctx);
		return -1;
	}
	SSL *ssl = SSL_new(ctx);
	if (!ssl || wd_ssl_setup_host_verify(ssl, verify_host, insecure) != 0) {
		if (ssl) SSL_free(ssl);
		close(fd);
		SSL_CTX_free(ctx);
		return -1;
	}
	SSL_set_fd(ssl, fd);
	int ok = (SSL_connect(ssl) == 1) ? 0 : -1;
	if (ok == 0) {
		const char req[] = "GET / HTTP/1.0\r\n\r\n";
		SSL_write(ssl, req, (int)sizeof(req) - 1);
		SSL_shutdown(ssl);
	}
	SSL_free(ssl);
	close(fd);
	SSL_CTX_free(ctx);
	return ok;
}

static void
test_tls_peer_and_hostname_verification(const char *ca_pem, const char *srv_cert_pem, const char *srv_key_pem)
{
	tls_srv_ctx_t *tsrv = start_loopback_tls_server(srv_cert_pem, srv_key_pem, 8);
	pthread_t tt;
	pthread_create(&tt, NULL, tls_loopback_server_fn, tsrv);

	/* 1. Untrusted CA (system CA doesn't contain our temp test CA) -> MUST FAIL */
	EXPECT_EQ_INT(try_tls_client_handshake(tsrv->port, NULL, "good.aw.test", 0), -1,
		      "untrusted test CA rejected when insecure=0");

	/* 2. Valid CA + wrong hostname -> MUST FAIL */
	EXPECT_EQ_INT(try_tls_client_handshake(tsrv->port, ca_pem, "wrong.aw.test", 0), -1,
		      "mismatched hostname rejected when insecure=0");

	/* 3. Valid CA + matching DNS SAN -> MUST SUCCEED */
	EXPECT_EQ_INT(try_tls_client_handshake(tsrv->port, ca_pem, "good.aw.test", 0), 0,
		      "valid CA + matching SAN DNS passes verification");

	/* 4. Valid CA + matching IPv4 SAN -> MUST SUCCEED */
	EXPECT_EQ_INT(try_tls_client_handshake(tsrv->port, ca_pem, "127.0.0.1", 0), 0,
		      "valid CA + matching SAN IPv4 passes verification");

	/* 5. Valid CA + matching bare & bracketed IPv6 SAN -> MUST SUCCEED */
	EXPECT_EQ_INT(try_tls_client_handshake(tsrv->port, ca_pem, "::1", 0), 0,
		      "valid CA + matching bare IPv6 SAN passes verification");
	EXPECT_EQ_INT(try_tls_client_handshake(tsrv->port, ca_pem, "[::1]", 0), 0,
		      "valid CA + matching bracketed IPv6 SAN passes verification");

	/* 6. Valid CA + mismatched bracketed IPv6 -> MUST FAIL */
	EXPECT_EQ_INT(try_tls_client_handshake(tsrv->port, ca_pem, "[2001:db8::99]", 0), -1,
		      "mismatched bracketed IPv6 SAN rejected when insecure=0");

	/* 7. Untrusted CA + wrong host with insecure=1 -> SUCCEEDS (compat option) */
	EXPECT_EQ_INT(try_tls_client_handshake(tsrv->port, NULL, "wrong.aw.test", 1), 0,
		      "tls_insecure=1 allows compat bypass");

	__atomic_store_n(&tsrv->stop, 1, __ATOMIC_RELEASE);
	pthread_join(tt, NULL);
	close(tsrv->listen_fd);
	SSL_CTX_free(tsrv->srv_ctx);
	free(tsrv);
}

/* dns_snoop concurrent captive_map_fd locking + EBADF reopen */
static void *
dns_snoop_worker(void *arg)
{
	int id = *(int *)arg;
	for (int i = 0; i < 20; i++) {
		char dom[64];
		snprintf(dom, sizeof(dom), "portal%d-%d.apple.com", id, i);
		captive_domain_map_set(dom, "1.1.1.1");
		captive_domain_map_learn(dom, "93.184.216.34");
		captive_domain_map_is_learned(dom);
	}
	return NULL;
}

static void
test_dns_snoop_locking(void)
{
#ifdef HAVE_LIBBPF
	g_mock_bpf_enabled = 1;
	g_mock_bpf_expect_traffic_stats = 0;
	g_mock_bpf_ebadf_Inject = 6;
	g_bpf_obj_get_calls = 0;

	pthread_t th[4];
	int ids[4] = {0, 1, 2, 3};
	for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, dns_snoop_worker, &ids[i]);
	for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);

	EXPECT_TRUE(g_bpf_obj_get_calls >= 2,
		    "concurrent captive_map_fd reopened cleanly under mutex after EBADF");
	g_mock_bpf_enabled = 0;
#endif
}

/* wdctlx Unix socket (chmod 0600, add_auth_client, reset, malformed user_auth) */
static int
unix_cmd_roundtrip(const char *sock_path, const char *cmd, char *resp, size_t resp_sz)
{
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	struct sockaddr_un su;
	memset(&su, 0, sizeof(su));
	su.sun_family = AF_UNIX;
	snprintf(su.sun_path, sizeof(su.sun_path), "%s", sock_path);
	if (connect(fd, (struct sockaddr *)&su, sizeof(su)) != 0) {
		close(fd);
		return -1;
	}
	size_t clen = strlen(cmd);
	if (write(fd, cmd, clen) != (ssize_t)clen) {
		close(fd);
		return -1;
	}
	shutdown(fd, SHUT_WR);
	size_t tot = 0;
	while (tot + 1 < resp_sz) {
		ssize_t n = read(fd, resp + tot, resp_sz - 1 - tot);
		if (n <= 0) break;
		tot += (size_t)n;
	}
	resp[tot] = '\0';
	close(fd);
	return (int)tot;
}

static void
wdctl_child_sigint(int sig)
{
	(void)sig;
	_exit(0);
}

static void
test_wdctl_unix_socket_security_and_commands(void)
{
	char sock_path[96];
	snprintf(sock_path, sizeof(sock_path), "/tmp/wdctlx_test_%d.sock", (int)getpid());
	unlink(sock_path);

	pid_t pid = fork();
	EXPECT_TRUE(pid >= 0, "fork wdctlx child");
	if (pid == 0) {
		signal(SIGINT, wdctl_child_sigint);
		g_allow_termination_exit = 1;
		init_test_gateway_config();
		thread_wdctl(strdup(sock_path));
		_exit(0);
	}

	/* Wait for socket creation */
	struct stat st;
	int ready = 0;
	for (int i = 0; i < 50; i++) {
		if (stat(sock_path, &st) == 0) {
			ready = 1;
			break;
		}
		usleep(20000);
	}
	EXPECT_TRUE(ready == 1, "wdctlx socket bound");
	if (ready) {
		EXPECT_EQ_INT(st.st_mode & 0777, 0600,
			      "wdctlx Unix socket mode is strictly 0600");

		char resp[1024];
		/* add_auth_client JSON must unlock before fw_allow/client_snapshot_save() -> returns "Yes" */
		unix_cmd_roundtrip(sock_path,
				   "add_auth_client {\"ip\":\"192.168.10.50\",\"mac\":\"aa:bb:cc:dd:ee:50\"}\n",
				   resp, sizeof(resp));
		EXPECT_TRUE(strcmp(resp, "Yes") == 0, "add_auth_client JSON succeeded without deadlock");

		/* valid user_auth JSON exercises client_snapshot_add_trusted_mac + anti-NAT */
		unix_cmd_roundtrip(sock_path,
				   "user_auth {\"user\":[{\"serial\":\"SN-WDCTL-1\",\"time\":\"120\","
				   "\"mac\":\"aa:bb:cc:dd:ee:51\",\"nat\":\"1\"}]}\n",
				   resp, sizeof(resp));
		EXPECT_TRUE(strcmp(resp, "Yes") == 0, "valid user_auth JSON succeeded");

		/* malformed/partial user_auth JSON (missing fields / null strings / invalid MAC) */
		unix_cmd_roundtrip(sock_path,
				   "user_auth {\"user\":[{\"mac\":\"aa:bb:cc:dd:ee:52\"},"
				   "{\"serial\":null,\"time\":\"60\",\"mac\":\"invalidmac\",\"nat\":\"0\"}]}\n",
				   resp, sizeof(resp));
		EXPECT_TRUE(strcmp(resp, "Yes") == 0, "partial/invalid user_auth JSON handled cleanly");

		/* reset existing client added by add_auth_client (with trailing newline trimmed) */
		unix_cmd_roundtrip(sock_path, "reset aa:bb:cc:dd:ee:50\n", resp, sizeof(resp));
		EXPECT_TRUE(strcmp(resp, "Yes") == 0, "reset matched and removed client without UAF or deadlock");

		/* second reset for already-removed client must return "No" */
		unix_cmd_roundtrip(sock_path, "reset aa:bb:cc:dd:ee:50\n", resp, sizeof(resp));
		EXPECT_TRUE(strcmp(resp, "No") == 0, "reset on absent client returns No");

		/* reconnect & immediate disconnect does not double-close */
		for (int k = 0; k < 5; k++) {
			int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
			struct sockaddr_un su;
			memset(&su, 0, sizeof(su));
			su.sun_family = AF_UNIX;
			snprintf(su.sun_path, sizeof(su.sun_path), "%s", sock_path);
			if (connect(cfd, (struct sockaddr *)&su, sizeof(su)) == 0) {
				/* immediate EOF */
			}
			close(cfd);
		}

		/* Gracefully stop child */
		unix_cmd_roundtrip(sock_path, "stop\n", resp, sizeof(resp));
	}

	int status = 0;
	waitpid(pid, &status, 0);
	EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		    "wdctlx child exited cleanly without ASan/UBSan fault or SIGSEGV");
	unlink(sock_path);
}

int
main(void)
{
	signal(SIGPIPE, SIG_IGN);
	evthread_use_pthreads();
	config_init();
	debugconf.debuglevel = LOG_CRIT;
	debugconf.log_stderr = 0;
	debugconf.log_syslog = 0;
	client_list_init();
	offline_client_list_init();

	snprintf(g_tmp_dir, sizeof(g_tmp_dir), "/tmp/aw_core_test_%d", (int)getpid());
	mkdir(g_tmp_dir, 0700);
	snprintf(g_mock_snapshot_path, sizeof(g_mock_snapshot_path), "%s/client_snapshot.json", g_tmp_dir);

	char ca_pem[256], srv_cert_pem[256], srv_key_pem[256];
	snprintf(ca_pem, sizeof(ca_pem), "%s/ca.pem", g_tmp_dir);
	snprintf(srv_cert_pem, sizeof(srv_cert_pem), "%s/srv.pem", g_tmp_dir);
	snprintf(srv_key_pem, sizeof(srv_key_pem), "%s/srv.key", g_tmp_dir);
	EXPECT_EQ_INT(generate_test_ca_and_leaf(ca_pem, srv_cert_pem, srv_key_pem,
						 "DNS:good.aw.test,IP:127.0.0.1,IP:0:0:0:0:0:0:0:1"),
		      0, "generate ephemeral test CA & leaf cert");

	test_config_and_secrets();
	test_api_acl_and_locks();
	test_bpf_uint64_rates();
	test_vpn_wifi_no_json_leaks();
	test_client_snapshot_and_reconcile_locks();
	test_nft_rules_domains_and_netlink();
	test_signal_waitpid_and_no_echild_masking();
	test_network_helpers_and_http_redirects();
	test_portal_cache_security_and_https(srv_cert_pem, srv_key_pem);
	test_tls_peer_and_hostname_verification(ca_pem, srv_cert_pem, srv_key_pem);
	test_dns_snoop_locking();
	test_wdctl_unix_socket_security_and_commands();

	unlink("/tmp/fw4_apfree-wifidog_init.conf.out");
	unlink("/tmp/nftables_wifidogx_trust_clients");
	unlink("/tmp/nftables_wifidogx_client_list");
	unlink(ca_pem);
	unlink(srv_cert_pem);
	unlink(srv_key_pem);
	unlink(g_mock_snapshot_path);
	rmdir(g_tmp_dir);

	if (g_failures > 0) {
		fprintf(stderr, "test_core_fixes FAILED (%d failures)\n", g_failures);
		return 1;
	}
	printf("test_core_fixes passed\n");
	return 0;
}
