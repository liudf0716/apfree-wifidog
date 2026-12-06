// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <ctype.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <sys/wait.h>

#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>

#include <libmnl/libmnl.h>
#include <libnftnl/table.h>
#include <libnftnl/chain.h>
#include <libnftnl/rule.h>
#include <libnftnl/set.h>
#include <libnftnl/expr.h>
#include <libnftnl/object.h>
#ifdef HAVE_LIBBPF
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#else
#include <stdint.h>
static inline int libbpf_num_possible_cpus(void)
{
    errno = ENOSYS;
    return -1;
}
static inline int bpf_obj_get(const char *path)
{
    (void)path;
    errno = ENOENT;
    return -1;
}
static inline int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    (void)fd;
    (void)key;
    (void)value;
    errno = ENOSYS;
    return -1;
}
static inline int bpf_map_get_next_key(int fd, const void *key, void *next_key)
{
    (void)fd;
    (void)key;
    (void)next_key;
    errno = ENOENT;
    return -1;
}
#endif

#include "debug.h"
#include "util.h"
#include "wd_util.h"
#include "firewall.h"
#include "fw_nft.h"
#include "client_list.h"
#include "conf.h"
#include "gateway.h"
#include "safe.h"

// Include the eBPF compatibility header for required structures
#include "aw_bpf_compat.h"

#define NFT_FILENAME_OUT "/tmp/fw4_apfree-wifidog_init.conf.out"
#define NFT_WIFIDOGX_CLIENT_LIST "/tmp/nftables_wifidogx_client_list"
#define NFT_WIFIDOGX_TRUST_CLIENTS "/tmp/nftables_wifidogx_trust_clients"

#define NFT_WIFIDOGX_BYPASS_MODE()    \
if (is_bypass_mode()) { \
    debug(LOG_DEBUG, "Bypass mode is enabled, skip nftables rules"); \
    return; \
}

#define NFT_WIFIDOGX_BYPASS_MODE_RETURN(val)    \
if (is_bypass_mode()) { \
    debug(LOG_DEBUG, "Bypass mode is enabled, skip nftables rules"); \
    return val; \
}

static int fw_quiet = 0;
static int nft_fw_counters_update_ebpf(void);
static int nft_fw_counters_update_nftables(void);
static void nft_statistical_set_helper(const char *tab, const char *set_name, char **output, uint32_t *output_len);
static int aw_bpfctl_available(void);
static int aw_bpfctl_execute_best_effort(const char *cmd, const char *context);

static int get_possible_cpus_cached(void)
{
    static int cached = -1;
    if (cached > 0)
        return cached;

    cached = libbpf_num_possible_cpus();
    if (cached <= 0)
        cached = 0;
    return cached;
}

static __u32 sum_u32_sat(__u32 a, __u32 b)
{
    __u64 sum = (__u64)a + (__u64)b;
    return sum > UINT32_MAX ? UINT32_MAX : (__u32)sum;
}

static int lookup_agg_stats_percpu(int map_fd, const void *key, struct traffic_stats *agg)
{
    int ncpus = get_possible_cpus_cached();
    if (ncpus <= 0 || !agg)
        return -1;

    struct traffic_stats *percpu_vals = calloc(ncpus, sizeof(*percpu_vals));
    if (!percpu_vals)
        return -1;

    if (bpf_map_lookup_elem(map_fd, key, percpu_vals) < 0) {
        free(percpu_vals);
        return -1;
    }

    memset(agg, 0, sizeof(*agg));
    for (int i = 0; i < ncpus; i++) {
        agg->incoming.cur_s_bytes = sum_u32_sat(agg->incoming.cur_s_bytes, percpu_vals[i].incoming.cur_s_bytes);
        agg->incoming.prev_s_bytes = sum_u32_sat(agg->incoming.prev_s_bytes, percpu_vals[i].incoming.prev_s_bytes);
        agg->incoming.total_bytes += percpu_vals[i].incoming.total_bytes;
        agg->incoming.total_packets += percpu_vals[i].incoming.total_packets;
        agg->incoming.ppe_bytes += percpu_vals[i].incoming.ppe_bytes;
        agg->incoming.ppe_packets += percpu_vals[i].incoming.ppe_packets;
        if (percpu_vals[i].incoming.est_slot > agg->incoming.est_slot)
            agg->incoming.est_slot = percpu_vals[i].incoming.est_slot;

        agg->outgoing.cur_s_bytes = sum_u32_sat(agg->outgoing.cur_s_bytes, percpu_vals[i].outgoing.cur_s_bytes);
        agg->outgoing.prev_s_bytes = sum_u32_sat(agg->outgoing.prev_s_bytes, percpu_vals[i].outgoing.prev_s_bytes);
        agg->outgoing.total_bytes += percpu_vals[i].outgoing.total_bytes;
        agg->outgoing.total_packets += percpu_vals[i].outgoing.total_packets;
        agg->outgoing.ppe_bytes += percpu_vals[i].outgoing.ppe_bytes;
        agg->outgoing.ppe_packets += percpu_vals[i].outgoing.ppe_packets;
        if (percpu_vals[i].outgoing.est_slot > agg->outgoing.est_slot)
            agg->outgoing.est_slot = percpu_vals[i].outgoing.est_slot;

        if (percpu_vals[i].incoming_rate_limit.bps > agg->incoming_rate_limit.bps)
            agg->incoming_rate_limit.bps = percpu_vals[i].incoming_rate_limit.bps;
        if (percpu_vals[i].outgoing_rate_limit.bps > agg->outgoing_rate_limit.bps)
            agg->outgoing_rate_limit.bps = percpu_vals[i].outgoing_rate_limit.bps;
    }

    free(percpu_vals);
    return 0;
}

static int aw_bpfctl_available(void)
{
    const char *name = "aw-bpfctl";
    const char *cands[] = {"/usr/bin/aw-bpfctl", "/usr/local/bin/aw-bpfctl", NULL};

    for (int i = 0; cands[i]; i++) {
        if (access(cands[i], X_OK) == 0)
            return 1;
    }

    const char *path = getenv("PATH");
    if (!path)
        return 0;

    char *path_copy = safe_strdup(path);
    if (!path_copy)
        return 0;

    char *saveptr = NULL;
    char *tok = strtok_r(path_copy, ":", &saveptr);
    while (tok) {
        char buf[PATH_MAX];

        if (snprintf(buf, sizeof(buf), "%s/%s", tok, name) > 0 && access(buf, X_OK) == 0) {
            free(path_copy);
            return 1;
        }
        tok = strtok_r(NULL, ":", &saveptr);
    }

    free(path_copy);
    return 0;
}

static int aw_bpf_stats_active(void)
{
    return access("/sys/fs/bpf/tc/globals/ipv4_map", F_OK) == 0;
}

static int aw_bpfctl_execute_best_effort(const char *cmd, const char *context)
{
    if (!cmd || !*cmd)
        return -1;

    if (!aw_bpfctl_available()) {
        debug(LOG_INFO, "Skipping aw-bpfctl for %s: aw-bpfctl not available", context ? context : "unknown context");
        return -1;
    }

    int ret = execute(cmd, 0);
    if (ret != 0) {
        debug(LOG_WARNING, "aw-bpfctl command failed for %s (ret=%d): %s",
              context ? context : "unknown context", ret, cmd);
    }

    return ret;
}

const char *nft_wifidogx_init_script[] = {
    "add table inet wifidogx",
    "add set inet wifidogx set_wifidogx_antinat_local_macs { type ether_addr; counter; }",
    "add set inet wifidogx set_wifidogx_auth_servers { type ipv4_addr; }",
    "add set inet wifidogx set_wifidogx_auth_servers_v6 { type ipv6_addr; }",
    "add set inet wifidogx set_wifidogx_gateway { type ipv4_addr; }",
    "add set inet wifidogx set_wifidogx_gateway_v6 { type ipv6_addr; }",
    "add set inet wifidogx set_wifidogx_trust_domains { type ipv4_addr; }",
    "add set inet wifidogx set_wifidogx_trust_domains_v6 { type ipv6_addr; }",
    "add set inet wifidogx set_wifidogx_wildcard_trust_domains { type ipv4_addr; }",
    "add set inet wifidogx set_wifidogx_wildcard_trust_domains_v6 { type ipv6_addr; }",
    "add set inet wifidogx set_wifidogx_inner_trust_domains { type ipv4_addr; }",
    "add set inet wifidogx set_wifidogx_inner_trust_domains_v6 { type ipv6_addr; }",
    "add set inet wifidogx set_wifidogx_bypass_clients { type ipv4_addr; flags interval; auto-merge; }",
    "add set inet wifidogx set_wifidogx_bypass_clients_v6 { type ipv6_addr; flags interval; auto-merge; }",
    "add set inet wifidogx set_wifidogx_trust_clients_out { type ether_addr; flags timeout; timeout 1d; counter; }",
    "add set inet wifidogx set_wifidogx_tmp_trust_clients { type ether_addr; flags timeout; timeout 1m; counter; }",
    "add set inet wifidogx set_wifidogx_untrust_macs { type ether_addr; flags timeout; timeout 30m; counter; }",
    "add set inet wifidogx set_wifidogx_auth_clients_v4 { type ether_addr . ipv4_addr; counter; }",
    "add set inet wifidogx set_wifidogx_auth_clients_v6 { type ether_addr . ipv6_addr; counter; }",
    "add set inet wifidogx set_wifidogx_auth_in_v4 { type ipv4_addr; counter; }",
    "add set inet wifidogx set_wifidogx_auth_in_v6 { type ipv6_addr; counter; }",
    "add chain inet wifidogx prerouting { type nat hook prerouting priority -100; policy accept; }",
    "add chain inet wifidogx forward { type filter hook forward priority -100; policy accept; }",
    "add chain inet wifidogx filter_prerouting { type filter hook prerouting priority -300; policy accept; }",
    "add chain inet wifidogx mangle_prerouting { type filter hook prerouting priority mangle; policy accept; }",
    "add chain inet wifidogx mangle_postrouting { type filter hook postrouting priority mangle; policy accept; }",
    "add chain inet wifidogx wifidogx_antinat",
    "add chain inet wifidogx wifidogx_redirect",
    "add chain inet wifidogx dstnat_wifidogx_outgoing",
    "add chain inet wifidogx dstnat_wifidogx_unknown",
    "add chain inet wifidogx forward_wifidogx_wan",
    "add chain inet wifidogx forward_wifidogx_unknown",
    "add chain inet wifidogx mangle_prerouting_wifidogx_outgoing",
    "add chain inet wifidogx mangle_postrouting_wifidogx_incoming",
    "add rule inet wifidogx mangle_prerouting_wifidogx_outgoing ether saddr . ip saddr @set_wifidogx_auth_clients_v4 meta mark set mark or 0x20000 accept",
    "add rule inet wifidogx mangle_prerouting_wifidogx_outgoing ether saddr . ip6 saddr @set_wifidogx_auth_clients_v6 meta mark set mark or 0x20000 accept",
    "add rule inet wifidogx mangle_postrouting_wifidogx_incoming ip daddr @set_wifidogx_auth_in_v4 accept",
    "add rule inet wifidogx mangle_postrouting_wifidogx_incoming ip6 daddr @set_wifidogx_auth_in_v6 accept",
    "add rule inet wifidogx dstnat_wifidogx_unknown jump wifidogx_redirect",
    "add rule inet wifidogx wifidogx_redirect tcp dport 443 redirect to $HTTPS_PORT$",
    "add rule inet wifidogx wifidogx_redirect udp dport 443 drop",
    "add rule inet wifidogx wifidogx_redirect tcp dport 80 redirect to $HTTP_PORT$",
    "add rule inet wifidogx wifidogx_redirect udp dport 80 drop",
    "add rule inet wifidogx dstnat_wifidogx_outgoing meta mark and 0x00ff0000 == 0x20000 accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing meta mark and 0x00ff0000 == 0x10000 accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip daddr @set_wifidogx_gateway accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip6 daddr @set_wifidogx_gateway_v6 accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ether saddr @set_wifidogx_tmp_trust_clients accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ether saddr @set_wifidogx_trust_clients_out accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip saddr @set_wifidogx_bypass_clients accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip6 saddr @set_wifidogx_bypass_clients_v6 accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip daddr @set_wifidogx_auth_servers accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip6 daddr @set_wifidogx_auth_servers_v6 accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip daddr @set_wifidogx_trust_domains accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip6 daddr @set_wifidogx_trust_domains_v6 accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip daddr @set_wifidogx_inner_trust_domains accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip6 daddr @set_wifidogx_inner_trust_domains_v6 accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip daddr @set_wifidogx_wildcard_trust_domains accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing ip6 daddr @set_wifidogx_wildcard_trust_domains_v6 accept",
    "add rule inet wifidogx dstnat_wifidogx_outgoing jump dstnat_wifidogx_unknown",
    "add rule inet wifidogx forward_wifidogx_wan meta mark and 0x00ff0000 == 0x20000 accept",
    "add rule inet wifidogx forward_wifidogx_wan meta mark and 0x00ff0000 == 0x10000 accept",
    "add rule inet wifidogx forward_wifidogx_wan ip daddr @set_wifidogx_auth_servers accept",
    "add rule inet wifidogx forward_wifidogx_wan ip6 daddr @set_wifidogx_auth_servers_v6 accept",
    "add rule inet wifidogx forward_wifidogx_wan ip daddr @set_wifidogx_trust_domains accept",
    "add rule inet wifidogx forward_wifidogx_wan ip6 daddr @set_wifidogx_trust_domains_v6 accept",
    "add rule inet wifidogx forward_wifidogx_wan ip daddr @set_wifidogx_inner_trust_domains accept",
    "add rule inet wifidogx forward_wifidogx_wan ip6 daddr @set_wifidogx_inner_trust_domains_v6 accept",
    "add rule inet wifidogx forward_wifidogx_wan ip daddr @set_wifidogx_wildcard_trust_domains accept",
    "add rule inet wifidogx forward_wifidogx_wan ip6 daddr @set_wifidogx_wildcard_trust_domains_v6 accept",
    "add rule inet wifidogx forward_wifidogx_wan ether saddr @set_wifidogx_tmp_trust_clients accept",
    "add rule inet wifidogx forward_wifidogx_wan ether saddr @set_wifidogx_trust_clients_out accept",
    "add rule inet wifidogx forward_wifidogx_wan ip saddr @set_wifidogx_bypass_clients accept",
    "add rule inet wifidogx forward_wifidogx_wan ip6 saddr @set_wifidogx_bypass_clients_v6 accept",
    "add rule inet wifidogx forward_wifidogx_wan jump forward_wifidogx_unknown",
    "add rule inet wifidogx forward_wifidogx_unknown reject",
};

const char *nft_wifidogx_anti_nat_script[] = {
    "add rule inet wifidogx wifidogx_antinat iifname $interface$ ether saddr @set_wifidogx_antinat_local_macs accept",
    "add rule inet wifidogx wifidogx_antinat iifname $interface$ ip ttl != { $ttlvalues$ } counter drop",
    "add rule inet wifidogx wifidogx_antinat iifname $interface$ ip6 hoplimit != { $ttlvalues$ } counter drop",
};

/** Replace occurrences of a substring in a string
 * @param content The source string to perform replacement on
 * @param old_str The substring to be replaced
 * @param new_str The string to replace old_str with
 * @param out Buffer to store the resulting string
 * @param out_len Length of the output buffer
 * 
 * This function safely replaces the first occurrence of old_str with new_str
 * in content and stores the result in out. It handles buffer boundaries to
 * prevent overflow.
 */
static void
replace_str(const char *content, const char *old_str, const char *new_str, 
           char *out, int out_len)
{
    if (!content || !old_str || !new_str || !out || out_len <= 0) {
        return;
    }
    out[0] = '\0';

    if (old_str[0] == '\0') {
        snprintf(out, (size_t)out_len, "%s", content);
        return;
    }

    // Find first occurrence of old_str
    const char *p = strstr(content, old_str); 
    if (p == NULL) {
        // No match found - copy original string
        snprintf(out, (size_t)out_len, "%s", content);
        return;
    }

    size_t prefix_len = (size_t)(p - content);
    size_t old_len = strlen(old_str);
    if (prefix_len >= (size_t)out_len) {
        snprintf(out, (size_t)out_len, "%.*s", out_len - 1, content);
        return;
    }

    snprintf(out, (size_t)out_len, "%.*s%s%s",
             (int)prefix_len, content, new_str, p + old_len);
}

/**
 * Generate nftables initialization script for wifidogx
 * 
 * This function generates the nftables configuration script by:
 * 1. Writing base initialization rules
 * 2. Adding DNS and DHCP pass rules
 * 3. Adding DNS redirection rules if DNS forwarding is enabled
 * 
 * The generated script is written to NFT_FILENAME_OUT file.
 */
static void
generate_nft_wifidogx_init_script()
{
    LOCK_CONFIG();
    s_config *config = config_get_config();
    t_gateway_setting *gw_settings = get_gateway_settings();
    FILE* output_file = NULL;
    char buf[1024] = {0};

    // Open output file
    output_file = fopen(NFT_FILENAME_OUT, "w");
    if (output_file == NULL) {
        UNLOCK_CONFIG();
        debug(LOG_ERR, "Failed to open %s for writing", NFT_FILENAME_OUT);
        termination_handler(0);
        return;
    }

    // Write base initialization rules with port substitution
    for (size_t i = 0; i < sizeof(nft_wifidogx_init_script) / sizeof(nft_wifidogx_init_script[0]); i++) {
        const char *rule = nft_wifidogx_init_script[i];
        memset(buf, 0, sizeof(buf));
        
        if (strstr(rule, "$HTTPS_PORT$") && strstr(rule, "$HTTP_PORT$")) {
            // Replace both ports in same rule (shouldn't happen with current rules)
            char tmp[1024] = {0};
            snprintf(tmp, sizeof(tmp), "%d", config->gw_https_port);
            replace_str(rule, "$HTTPS_PORT$", tmp, buf, sizeof(buf));
            memset(tmp, 0, sizeof(tmp));
            snprintf(tmp, sizeof(tmp), "%d", config->gw_port);
            char final_rule[1024] = {0};
            replace_str(buf, "$HTTP_PORT$", tmp, final_rule, sizeof(final_rule));
            fprintf(output_file, "%s\n", final_rule);
        } else if (strstr(rule, "$HTTPS_PORT$")) {
            char port_str[16] = {0};
            snprintf(port_str, sizeof(port_str), "%d", config->gw_https_port);
            replace_str(rule, "$HTTPS_PORT$", port_str, buf, sizeof(buf));
            fprintf(output_file, "%s\n", buf);
        } else if (strstr(rule, "$HTTP_PORT$")) {
            char port_str[16] = {0};
            snprintf(port_str, sizeof(port_str), "%d", config->gw_port);
            replace_str(rule, "$HTTP_PORT$", port_str, buf, sizeof(buf));
            fprintf(output_file, "%s\n", buf);
        } else {
            fprintf(output_file, "%s\n", rule);
        }
    }
    
    if (config->enable_anti_nat) {
        t_gateway_setting *curr_gw = gw_settings;
        while(curr_gw) {
            for (size_t i = 0; i < sizeof(nft_wifidogx_anti_nat_script) / sizeof(nft_wifidogx_anti_nat_script[0]); i++) {
                const char *p = nft_wifidogx_anti_nat_script[i];
                memset(buf, 0, sizeof(buf));

                if (strstr(p, "$interface$") && strstr(p, "$ttlvalues$")) {
                    replace_str(p, "$interface$", curr_gw->gw_interface, buf, sizeof(buf));
                    char tmp[1024] = {0};
                    replace_str(buf, "$ttlvalues$", config->ttl_values, tmp, sizeof(tmp));
                    fprintf(output_file, "%s\n", tmp);
                } else if (strstr(p, "$interface$")) {
                    replace_str(p, "$interface$", curr_gw->gw_interface, buf, sizeof(buf));
                    fprintf(output_file, "%s\n", buf);
                } else if (strstr(p, "$ttlvalues$")) {
                    replace_str(p, "$ttlvalues$", config->ttl_values, buf, sizeof(buf));
                    fprintf(output_file, "%s\n", buf);
                } else {
                    fprintf(output_file, "%s\n", p);
                }
            }
            curr_gw = curr_gw->next;
        }
    }

    // Blacklist rule: filter hook at priority -300 (executes before all NAT/fw4)
    fprintf(output_file, "add rule inet wifidogx filter_prerouting ether saddr @set_wifidogx_untrust_macs drop\n");

    // Add per-interface jumps
    t_gateway_setting *curr_gw = gw_settings;
    while(curr_gw) {
        fprintf(output_file, "add rule inet wifidogx prerouting iifname \"%s\" jump wifidogx_antinat\n", curr_gw->gw_interface);
        if (curr_gw->auth_mode) {
            fprintf(output_file, "add rule inet wifidogx prerouting iifname \"%s\" jump dstnat_wifidogx_outgoing\n", curr_gw->gw_interface);
            fprintf(output_file, "add rule inet wifidogx forward iifname \"%s\" jump forward_wifidogx_wan\n", curr_gw->gw_interface);
        }
        fprintf(output_file, "add rule inet wifidogx mangle_prerouting iifname \"%s\" jump mangle_prerouting_wifidogx_outgoing\n", curr_gw->gw_interface);
        fprintf(output_file, "add rule inet wifidogx mangle_postrouting oifname \"%s\" jump mangle_postrouting_wifidogx_incoming\n", curr_gw->gw_interface);
        curr_gw = curr_gw->next;
    }

    fclose(output_file);
    UNLOCK_CONFIG();
}

static pid_t
nftables_wait_child(pid_t pid, int *status_out)
{
	pid_t rc;
	do {
		rc = waitpid(pid, status_out, 0);
	} while (rc < 0 && errno == EINTR);
	return rc;
}

static int
nftables_write_and_wait(int write_fd, pid_t pid, const char *nft_cmd)
{
	int status = 0;

	if (dprintf(write_fd, "%s\n", nft_cmd) < 0) {
		debug(LOG_ERR, "nft write failed: %s", strerror(errno));
		close(write_fd);
		(void)nftables_wait_child(pid, NULL);
		return 1;
	}
	close(write_fd);

	if (nftables_wait_child(pid, &status) < 0) {
		debug(LOG_ERR, "nft waitpid() failed: %s", strerror(errno));
		return 1;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

static pthread_mutex_t s_nft_exec_mutex = PTHREAD_MUTEX_INITIALIZER;

static int
nftables_exec_script(const char *nft_cmd)
{
	int pipefd[2];
	pid_t pid;

	if (!nft_cmd || !*nft_cmd) {
		return 1;
	}

	pthread_mutex_lock(&s_nft_exec_mutex);

	if (pipe(pipefd) < 0) {
		pthread_mutex_unlock(&s_nft_exec_mutex);
		debug(LOG_ERR, "nft pipe() failed: %s", strerror(errno));
		return 1;
	}
	(void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
	(void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

	pid = fork();
	if (pid < 0) {
		debug(LOG_ERR, "nft fork() failed: %s", strerror(errno));
		close(pipefd[0]);
		close(pipefd[1]);
		pthread_mutex_unlock(&s_nft_exec_mutex);
		return 1;
	}

	if (pid == 0) {
		char *argv[] = { "nft", "-f", "-", NULL };

		close(pipefd[1]);
		if (pipefd[0] != STDIN_FILENO) {
			if (dup2(pipefd[0], STDIN_FILENO) < 0) {
				_exit(127);
			}
			close(pipefd[0]);
		} else {
			(void)fcntl(STDIN_FILENO, F_SETFD, 0);
		}
		if (fw_quiet) {
			close(STDERR_FILENO);
		}
		execvp(argv[0], argv);
		_exit(127);
	}

	close(pipefd[0]);
	int rc = nftables_write_and_wait(pipefd[1], pid, nft_cmd);
	pthread_mutex_unlock(&s_nft_exec_mutex);
	return rc;
}

static int
nftables_load_file(const char *path)
{
	char *argv[4];
	int rc;

	if (!path || !*path || access(path, R_OK) != 0) {
		debug(LOG_ERR, "nft rule file not readable: %s", path ? path : "(null)");
		return 1;
	}

	argv[0] = "nft";
	argv[1] = "-f";
	argv[2] = (char *)path;
	argv[3] = NULL;
	debug(LOG_DEBUG, "Executing nft -f %s", path);
	pthread_mutex_lock(&s_nft_exec_mutex);
	rc = execute_argv(argv, fw_quiet);
	pthread_mutex_unlock(&s_nft_exec_mutex);
	if (rc != 0) {
		if (fw_quiet == 0)
			debug(LOG_ERR, "nft -f failed(%d): %s", rc, path);
		else if (fw_quiet == 1)
			debug(LOG_DEBUG, "nft -f failed(%d): %s", rc, path);
	}
	return rc;
}

static int
nftables_do_command(const char *format, ...)
{
	va_list vlist;
	char *fmt_cmd;
	int rc;

	va_start(vlist, format);
	safe_vasprintf(&fmt_cmd, format, vlist);
	va_end(vlist);

	debug(LOG_DEBUG, "Executing nft -f -: %s", fmt_cmd);
	rc = nftables_exec_script(fmt_cmd);

	if (rc != 0) {
		if (fw_quiet == 0)
			debug(LOG_ERR, "nft command failed(%d): %s", rc, fmt_cmd);
		else if (fw_quiet == 1)
			debug(LOG_DEBUG, "nft command failed(%d): %s", rc, fmt_cmd);
	}

	free(fmt_cmd);
	return rc;
}

static int
nftables_exec_evbuffer(struct evbuffer *evb)
{
	if (!evb)
		return 0;
	size_t len = evbuffer_get_length(evb);
	if (len == 0)
		return 0;
	char *script = malloc(len + 1);
	if (!script)
		return 1;
	evbuffer_copyout(evb, script, len);
	script[len] = '\0';
	int rc = nftables_exec_script(script);
	if (rc != 0) {
		if (fw_quiet == 0)
			debug(LOG_ERR, "nft script failed(%d)", rc);
		else if (fw_quiet == 1)
			debug(LOG_DEBUG, "nft script failed(%d)", rc);
	}
	free(script);
	return rc;
}

static void 
nft_do_init_script_command()
{
    if (access(NFT_FILENAME_OUT, F_OK) == -1) {
        debug(LOG_ERR, "nftables rule file %s not found", NFT_FILENAME_OUT);
        termination_handler(0);
    }

	nftables_load_file(NFT_FILENAME_OUT);
}



/**
 * @brief Get outgoing traffic statistics using libnftables
 *
 * Retrieves statistics for outgoing traffic from the 
 * mangle_prerouting_wifidogx_outgoing chain using libnftables API
 *
 * @param[out] outgoing Pointer to store output string
 * @param[out] outgoing_len Length of output
 */
static void 
nft_statistical_set_helper(const char *tab, const char *set_name, char **output, uint32_t *output_len)
{
    if (!tab || !set_name || !output || !output_len) {
        debug(LOG_ERR, "Invalid parameters");
        return;
    }

    char cmd[256] = {0};
    snprintf(cmd, sizeof(cmd), "nft -j list set inet %s %s", tab, set_name);
    debug(LOG_DEBUG, "Running command: %s", cmd);

    FILE *fp = popen(cmd, "r");
    if (!fp) {
        debug(LOG_ERR, "Failed to run command: %s", strerror(errno));
        return;
    }

    // Read output in chunks
    char *buf = NULL;
    size_t total_len = 0;
    size_t chunk_size = 4096;
    
    while (1) {
        char *new_buf = realloc(buf, total_len + chunk_size);
        if (!new_buf) {
            debug(LOG_ERR, "Memory allocation failed");
            free(buf);
            pclose(fp);
            return;
        }
        buf = new_buf;

        size_t bytes_read = fread(buf + total_len, 1, chunk_size, fp);
        total_len += bytes_read;

        if (bytes_read < chunk_size) {
            if (feof(fp)) {
                break;
            }
            if (ferror(fp)) {
                debug(LOG_ERR, "Error reading command output: %s", strerror(errno));
                free(buf);
                pclose(fp);
                return;
            }
        }
    }

    pclose(fp);

    // Ensure buffer is null terminated
    char *final_buf = realloc(buf, total_len + 1);
    if (!final_buf) {
        debug(LOG_ERR, "Final buffer allocation failed");
        free(buf);
        return;
    }
    final_buf[total_len] = '\0';

    *output = final_buf;
    *output_len = total_len;
}

/**
 * @brief Get outgoing traffic statistics using libnftables
 *
 * Retrieves statistics for outgoing traffic from the 
 * mangle_prerouting_wifidogx_outgoing chain using libnftables API
 *
 * @param[out] outgoing Pointer to store output string
 * @param[out] outgoing_len Length of output
 */
static void
append_gw_rules(struct evbuffer *evb)
{
    t_gateway_setting *gw_settings = get_gateway_settings();
    if (gw_settings == NULL) {
        debug(LOG_ERR, "gateway settings is NULL");
        return;
    }

    while(gw_settings) {
        evbuffer_add_printf(evb, "add rule inet wifidogx prerouting iifname \"%s\" jump wifidogx_antinat\n", gw_settings->gw_interface);
        if (gw_settings->auth_mode) {
            debug(LOG_DEBUG, "add gateway %s to auth", gw_settings->gw_interface);
            if (gw_settings->gw_address_v4 && is_valid_ip(gw_settings->gw_address_v4))
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_gateway { %s }\n", gw_settings->gw_address_v4);
            if (gw_settings->gw_address_v6 && is_valid_ip6(gw_settings->gw_address_v6))
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_gateway_v6 { %s }\n", gw_settings->gw_address_v6);
            evbuffer_add_printf(evb, "add rule inet wifidogx prerouting iifname \"%s\" jump dstnat_wifidogx_outgoing\n", gw_settings->gw_interface);
            evbuffer_add_printf(evb, "add rule inet wifidogx forward iifname \"%s\" jump forward_wifidogx_wan\n", gw_settings->gw_interface);
        }
        gw_settings = gw_settings->next;
    }
}

void
nft_reload_gw()
{
    NFT_WIFIDOGX_BYPASS_MODE();
    
    // Check if portal auth is disabled
    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip reload_gw operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb)
        return;

    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_gateway\n");
    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_gateway_v6\n");
    evbuffer_add_printf(evb, "flush chain inet wifidogx prerouting\n");
    evbuffer_add_printf(evb, "flush chain inet wifidogx forward\n");
    LOCK_CONFIG();
    append_gw_rules(evb);
    UNLOCK_CONFIG();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}


static bool
is_valid_ip_or_cidr_v4(const char *entry)
{
    if (!entry || entry[0] == '\0')
        return false;

    const char *slash = strchr(entry, '/');
    if (!slash)
        return is_valid_ip(entry);

    size_t addr_len = (size_t)(slash - entry);
    if (addr_len == 0 || addr_len >= INET_ADDRSTRLEN)
        return false;

    char addr_buf[INET_ADDRSTRLEN];
    memcpy(addr_buf, entry, addr_len);
    addr_buf[addr_len] = '\0';
    if (!is_valid_ip(addr_buf))
        return false;

    const char *plen_str = slash + 1;
    if (*plen_str == '\0')
        return false;
    char *endp = NULL;
    long plen = strtol(plen_str, &endp, 10);
    return endp && *endp == '\0' && plen >= 0 && plen <= 32;
}

static bool
is_valid_ip_or_cidr_v6(const char *entry)
{
    if (!entry || entry[0] == '\0')
        return false;

    const char *slash = strchr(entry, '/');
    if (!slash)
        return is_valid_ip6(entry);

    size_t addr_len = (size_t)(slash - entry);
    if (addr_len == 0 || addr_len >= INET6_ADDRSTRLEN)
        return false;

    char addr_buf[INET6_ADDRSTRLEN];
    memcpy(addr_buf, entry, addr_len);
    addr_buf[addr_len] = '\0';
    if (!is_valid_ip6(addr_buf))
        return false;

    const char *plen_str = slash + 1;
    if (*plen_str == '\0')
        return false;
    char *endp = NULL;
    long plen = strtol(plen_str, &endp, 10);
    return endp && *endp == '\0' && plen >= 0 && plen <= 128;
}

static void
append_ext_interface_bypass_rules(struct evbuffer *evb)
{
    if (!evb)
        return;

    char *ext_if = NULL;
    LOCK_CONFIG();
    s_config *config = config_get_config();
    if (config && config->external_interface)
        ext_if = safe_strdup(config->external_interface);
    UNLOCK_CONFIG();

    if (!ext_if) {
        debug(LOG_ERR, "ext_interface is NULL");
        return;
    }

    char *ip4 = get_iface_ip(ext_if);
    if (ip4 && is_valid_ip(ip4)) {
        evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_bypass_clients { %s }\n", ip4);
    } else {
        debug(LOG_DEBUG, "get_iface_ip [%s] unavailable", ext_if);
    }
    free(ip4);

    char *ip6 = get_iface_ip6(ext_if);
    if (ip6 && is_valid_ip6(ip6)) {
        evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_bypass_clients_v6 { %s }\n", ip6);
    } else {
        debug(LOG_DEBUG, "get_iface_ip6 [%s] unavailable", ext_if);
    }
    free(ip6);
    free(ext_if);
}

void
nft_fw_refresh_bypass_clients(const char *const *entries, size_t count)
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip refresh_bypass_clients operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb)
        return;

    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_bypass_clients\n");
    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_bypass_clients_v6\n");
    append_ext_interface_bypass_rules(evb);

    for (size_t i = 0; i < count; i++) {
        const char *entry = entries ? entries[i] : NULL;
        if (!entry || entry[0] == '\0')
            continue;
        if (is_valid_ip_or_cidr_v4(entry)) {
            evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_bypass_clients { %s }\n", entry);
        } else if (is_valid_ip_or_cidr_v6(entry)) {
            evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_bypass_clients_v6 { %s }\n", entry);
        }
    }

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}

int
nft_fw_destroy(void)
{
    NFT_WIFIDOGX_BYPASS_MODE_RETURN(0);
    
    // Check if portal auth is disabled
    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip fw_destroy operation");
        return 0;
    }

	FILE *fp;
    char buffer[128];
    int table_exists = 0;

    // Check if the inet wifidogx table exists
    fp = popen("nft list tables", "r");
    if (fp == NULL) {
		debug(LOG_ERR, "Failed to list tables");
        return -1;
    }

    while (fgets(buffer, sizeof(buffer), fp) != NULL) {
        if (strstr(buffer, "inet wifidogx") != NULL) {
            table_exists = 1;
            break;
        }
    }

    pclose(fp);

    // If the table exists, delete it
    if (table_exists) {
        execute("nft delete table inet wifidogx", 0);
    }

    return 0;
}

/**
 * Control client firewall access
 *
 * @param type          Access type - allow or deny
 * @param ip           Client IP address
 * @param mac          Client MAC address 
 * @param tag          Tag for marking rules (unused)
 *
 * @return 0 on success, 1 on failure
 *
 * This function controls client network access by:
 * - FW_ACCESS_ALLOW: Adding rules to allow traffic for the client
 * - FW_ACCESS_DENY: Removing existing rules and optionally clearing conntrack entries
 */
int
nft_fw_access(fw_access_t type, const char *ip, const char *mac, int tag)
{
    char cmd[128] = {0};
    
    // Check if portal auth is disabled
    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip fw_access operation");
        return 0;
    }
    
    if (!ip || !mac) {
        debug(LOG_ERR, "Invalid parameters: ip or mac is NULL");
        return 1;
    }

    if (!is_valid_mac(mac) || (!is_valid_ip(ip) && !is_valid_ip6(ip))) {
        debug(LOG_ERR, "Invalid IP/MAC for nft access: ip=%s mac=%s", ip, mac);
        return 1;
    }

    switch(type) {
        case FW_ACCESS_ALLOW:
            // Add client to O(1) nftables auth sets (and skip incoming counter set when aw-bpf handles stats)
            if (is_valid_ip(ip)) {
                nftables_do_command("add element inet wifidogx set_wifidogx_auth_clients_v4 { %s . %s }",
                                mac, ip);

                if (!aw_bpf_stats_active()) {
                    nftables_do_command("add element inet wifidogx set_wifidogx_auth_in_v4 { %s }", ip);
                }

                snprintf(cmd, sizeof(cmd), "aw-bpfctl ipv4 add %s", ip);
                aw_bpfctl_execute_best_effort(cmd, "FW_ACCESS_ALLOW ipv4");
            } else if (is_valid_ip6(ip)){
                nftables_do_command("add element inet wifidogx set_wifidogx_auth_clients_v6 { %s . %s }",
                                mac, ip);

                if (!aw_bpf_stats_active()) {
                    nftables_do_command("add element inet wifidogx set_wifidogx_auth_in_v6 { %s }", ip);
                }

                snprintf(cmd, sizeof(cmd), "aw-bpfctl ipv6 add %s", ip);
                aw_bpfctl_execute_best_effort(cmd, "FW_ACCESS_ALLOW ipv6");
            } else {
                debug(LOG_ERR, "Invalid IP address: %s", ip);
            }
            
            if (is_valid_mac(mac)) {
                snprintf(cmd, sizeof(cmd), "aw-bpfctl mac add %s", mac);
                aw_bpfctl_execute_best_effort(cmd, "FW_ACCESS_ALLOW mac");
            }

            break;

        case FW_ACCESS_DENY:
            if (is_valid_ip(ip)) {
                nftables_do_command("delete element inet wifidogx set_wifidogx_auth_clients_v4 { %s . %s }",
                                mac, ip);
                if (!aw_bpf_stats_active()) {
                    nftables_do_command("delete element inet wifidogx set_wifidogx_auth_in_v4 { %s }", ip);
                }

                snprintf(cmd, sizeof(cmd), "aw-bpfctl ipv4 del %s", ip);
                aw_bpfctl_execute_best_effort(cmd, "FW_ACCESS_DENY ipv4");

                snprintf(cmd, sizeof(cmd), "conntrack -D -s %s >/dev/null 2>&1", ip);
                execute(cmd, 0);
            } else if (is_valid_ip6(ip)) {
                nftables_do_command("delete element inet wifidogx set_wifidogx_auth_clients_v6 { %s . %s }",
                                mac, ip);
                if (!aw_bpf_stats_active()) {
                    nftables_do_command("delete element inet wifidogx set_wifidogx_auth_in_v6 { %s }", ip);
                }

                snprintf(cmd, sizeof(cmd), "aw-bpfctl ipv6 del %s", ip);
                aw_bpfctl_execute_best_effort(cmd, "FW_ACCESS_DENY ipv6");

                snprintf(cmd, sizeof(cmd), "conntrack -D -s %s >/dev/null 2>&1", ip);
                execute(cmd, 0);
            } else {
                debug(LOG_ERR, "Invalid IP address: %s", ip);
            }

            if (is_valid_mac(mac)) {
                snprintf(cmd, sizeof(cmd), "aw-bpfctl mac del %s", mac);
                aw_bpfctl_execute_best_effort(cmd, "FW_ACCESS_DENY mac");
            }

            break;

        default:
            debug(LOG_ERR, "Unknown fw_access type %d", type);
            return 1;
    }

    return 0;
}

int 
nft_fw_access_host(fw_access_t type, const char *ip)
{
    return 0;
}


/**
 * Reload all client firewall rules and counters
 *
 * This function:
 * 1. Gets first client from client list
 * 2. Creates a temporary file to store nftables rules
 * 3. Flushes existing client chains
 * 4. For each client:
 *    - Adds outgoing traffic rule with packet/byte counters and mark
 *    - Adds incoming traffic rule with packet/byte counters
 * 5. Applies the rules using nft command
 *
 * @return 0 on success, 1 on failure
 */
int 
nft_fw_reload_client()
{
    NFT_WIFIDOGX_BYPASS_MODE_RETURN(0);

    LOCK_CLIENT_LIST();

    t_client *first_client = client_get_first_client();
    if (first_client == NULL) {
        debug(LOG_INFO, "No clients in list!");
        UNLOCK_CLIENT_LIST();
        return 1;
    }

    // Open temporary file to store rules
    FILE *fp = fopen(NFT_WIFIDOGX_CLIENT_LIST, "w");
    if (fp == NULL) {
        debug(LOG_ERR, "Failed to open %s: %s", 
              NFT_WIFIDOGX_CLIENT_LIST, strerror(errno));
        UNLOCK_CLIENT_LIST();
        return 1;
    }

    // Flush existing auth sets (keep fixed lookup rules in mangle chains intact)
    fprintf(fp, "flush set inet wifidogx set_wifidogx_auth_clients_v4\n");
    fprintf(fp, "flush set inet wifidogx set_wifidogx_auth_clients_v6\n");
    fprintf(fp, "flush set inet wifidogx set_wifidogx_auth_in_v4\n");
    fprintf(fp, "flush set inet wifidogx set_wifidogx_auth_in_v6\n");

    int skip_in_stats = aw_bpf_stats_active();

    // Add set elements for each client
    t_client *current = first_client;
    char rule[512];
    do {
        if (current->mac && is_valid_mac(current->mac)) {
            if (current->ip && is_valid_ip(current->ip)) {
                snprintf(rule, sizeof(rule),
                        "add element inet wifidogx set_wifidogx_auth_clients_v4 { %s . %s counter packets %llu bytes %llu }\n",
                        current->mac, current->ip,
                        current->counters.outgoing_packets,
                        current->counters.outgoing_bytes);
                fprintf(fp, "%s", rule);

                if (!skip_in_stats) {
                    snprintf(rule, sizeof(rule),
                            "add element inet wifidogx set_wifidogx_auth_in_v4 { %s counter packets %llu bytes %llu }\n",
                            current->ip,
                            current->counters.incoming_packets,
                            current->counters.incoming_bytes);
                    fprintf(fp, "%s", rule);
                }
            }
            if (current->ip6 && is_valid_ip6(current->ip6)) {
                snprintf(rule, sizeof(rule),
                        "add element inet wifidogx set_wifidogx_auth_clients_v6 { %s . %s counter packets %llu bytes %llu }\n",
                        current->mac, current->ip6,
                        current->counters6.outgoing_packets,
                        current->counters6.outgoing_bytes);
                fprintf(fp, "%s", rule);

                if (!skip_in_stats) {
                    snprintf(rule, sizeof(rule),
                            "add element inet wifidogx set_wifidogx_auth_in_v6 { %s counter packets %llu bytes %llu }\n",
                            current->ip6,
                            current->counters6.incoming_packets,
                            current->counters6.incoming_bytes);
                    fprintf(fp, "%s", rule);
                }
            }
        }

        current = current->next;
    } while (current != NULL);

    fclose(fp);
    UNLOCK_CLIENT_LIST();

    // Apply the rules
    return nftables_load_file(NFT_WIFIDOGX_CLIENT_LIST);
}

/**
 * Reload trusted mac list
 */
int
nft_fw_reload_trusted_maclist()
{
    NFT_WIFIDOGX_BYPASS_MODE_RETURN(0);

    // Open temporary file
    FILE *fp = fopen(NFT_WIFIDOGX_TRUST_CLIENTS, "w");
    if (fp == NULL) {
        debug(LOG_ERR, "Failed to open %s: %s", 
                NFT_WIFIDOGX_TRUST_CLIENTS, strerror(errno));
        return 1;
    }

    // Flush existing trust client set
    fprintf(fp, "flush set inet wifidogx set_wifidogx_trust_clients_out\n");

    LOCK_CONFIG();
    s_config *config = config_get_config();
    t_trusted_mac *mac_list = config->trustedmaclist;
    char norm_mac[18];

    // Add rules for each trusted MAC
    while (mac_list != NULL) {
        if (mac_list->mac && normalize_mac(mac_list->mac, norm_mac, sizeof(norm_mac)) == 0) {
            if (mac_list->remaining_time == 0) {
                fprintf(fp, "add element inet wifidogx set_wifidogx_trust_clients_out { %s }\n", 
                        norm_mac);
            } else {
                fprintf(fp, "add element inet wifidogx set_wifidogx_trust_clients_out { %s timeout %ds }\n",
                        norm_mac, mac_list->remaining_time);
            }
        }
        mac_list = mac_list->next;
    }
    UNLOCK_CONFIG();

    fclose(fp);

    // Apply the rules outside lock
    return nftables_load_file(NFT_WIFIDOGX_TRUST_CLIENTS);
}

/** 
 * Update traffic counters for a client
 *
 * This function updates the traffic statistics for a given client,
 * including packet and byte counts for incoming/outgoing traffic.
 * It also updates the client's online status and wired connection type.
 *
 * @param client        Pointer to client structure to update
 * @param packets       Number of packets counted
 * @param bytes        Number of bytes counted 
 * @param is_outgoing  1 if outgoing traffic, 0 if incoming traffic
 */
static void 
update_client_counters(t_client *client, uint64_t packets, uint64_t bytes, int is_outgoing, int is_ip6)
{
    if (!client) {
        debug(LOG_INFO, "Client is NULL, cannot update counters");
        return;
    }

    // Get client name if not already set
    if (!client->name) {
        debug(LOG_INFO, "Client name not set, retrieving name");
        get_client_name(client); 
    }

    // Determine if client is on wired connection
    if (client->wired == -1) {
        client->wired = br_is_device_wired(client->mac);
    }

    int has_activity = 0;

    // Update traffic counters
    if (is_outgoing) {            // Update with new values
            if (is_ip6) {
                uint64_t old_bytes = client->counters6.outgoing_bytes;
                uint64_t delta_bytes = (bytes >= old_bytes) ? (bytes - old_bytes) : bytes;
                client->counters6.outgoing_bytes = bytes;
                client->counters6.outgoing_packets = packets;
                
                // Calculate outgoing rate
                // We need to estimate the rate based on current bytes and previous values
                // Since we don't have direct access to the traffic_stats structure here,
                // we'll use a simple calculation based on time difference
                time_t now = time(NULL);
                time_t time_diff = now - client->counters6.last_updated;
                if (time_diff > 0 && client->counters6.last_updated > 0) {
                    // Calculate bytes per second
                    client->counters6.outgoing_rate = delta_bytes / time_diff;
                }

                has_activity = (delta_bytes > 0);
            } else {
                uint64_t old_bytes = client->counters.outgoing_bytes;
                uint64_t delta_bytes = (bytes >= old_bytes) ? (bytes - old_bytes) : bytes;
                client->counters.outgoing_bytes = bytes;
                client->counters.outgoing_packets = packets;
                
                // Calculate outgoing rate
                time_t now = time(NULL);
                time_t time_diff = now - client->counters.last_updated;
                if (time_diff > 0 && client->counters.last_updated > 0) {
                    // Calculate bytes per second
                    client->counters.outgoing_rate = delta_bytes / time_diff;
                }

                has_activity = (delta_bytes > 0);
            }
    } else {            // Update with new values
            if (is_ip6) {

                uint64_t old_bytes = client->counters6.incoming_bytes;
                uint64_t delta_bytes = (bytes >= old_bytes) ? (bytes - old_bytes) : bytes;
                client->counters6.incoming_bytes = bytes;
                client->counters6.incoming_packets = packets;
                
                // Calculate incoming rate
                time_t now = time(NULL);
                time_t time_diff = now - client->counters6.last_updated;
                if (time_diff > 0 && client->counters6.last_updated > 0) {
                    // Calculate bytes per second
                    client->counters6.incoming_rate = delta_bytes / time_diff;
                }

                has_activity = (delta_bytes > 0);
            } else {
                uint64_t old_bytes = client->counters.incoming_bytes;
                uint64_t delta_bytes = (bytes >= old_bytes) ? (bytes - old_bytes) : bytes;
                client->counters.incoming_bytes = bytes;
                client->counters.incoming_packets = packets;
                
                // Calculate incoming rate
                time_t now = time(NULL);
                time_t time_diff = now - client->counters.last_updated;
                if (time_diff > 0 && client->counters.last_updated > 0) {
                    // Calculate bytes per second
                    client->counters.incoming_rate = delta_bytes / time_diff;
                }

                has_activity = (delta_bytes > 0);
            }
    }

    // Only refresh activity timestamp when byte counters truly increase.
    // This prevents idle clients from being kept alive by periodic polling.
    if (has_activity) {
        if (is_ip6) {
            client->counters6.last_updated = time(NULL);
        } else {
            client->counters.last_updated = time(NULL);
        }
        client->is_online = 1;
    }

    debug(LOG_INFO, "Updated counters for client: %s, IP: %s, MAC: %s, "
            "Packets: %llu, Bytes: %llu, Outgoing: %d, IP6: %d",
            client->name, client->ip, client->mac, packets, bytes, is_outgoing, is_ip6);
}

/**
 * @brief Process JSON representation of an nftables set with per-element counters
 */
static void
process_nftables_set_json(json_object *jobj, int is_outgoing, int is_ip6)
{
    json_object *jobj_nftables = NULL;
    if (!jobj || !json_object_object_get_ex(jobj, "nftables", &jobj_nftables)) {
        debug(LOG_ERR, "process_nftables_set_json(): jobj_nftables is NULL");
        return;
    }

    int arraylen = json_object_array_length(jobj_nftables);
    for (int i = 0; i < arraylen; i++) {
        json_object *jobj_item = json_object_array_get_idx(jobj_nftables, i);
        json_object *jobj_set = NULL;
        json_object *jobj_elem_arr = NULL;
        if (!jobj_item || !json_object_object_get_ex(jobj_item, "set", &jobj_set))
            continue;
        if (!json_object_object_get_ex(jobj_set, "elem", &jobj_elem_arr) ||
            !json_object_is_type(jobj_elem_arr, json_type_array))
            continue;

        int n_elems = json_object_array_length(jobj_elem_arr);
        for (int j = 0; j < n_elems; j++) {
            json_object *elem_wrap = json_object_array_get_idx(jobj_elem_arr, j);
            json_object *elem_obj = NULL;
            if (!elem_wrap || !json_object_object_get_ex(elem_wrap, "elem", &elem_obj))
                continue;

            json_object *counter_obj = NULL;
            json_object *packets_obj = NULL, *bytes_obj = NULL;
            if (!json_object_object_get_ex(elem_obj, "counter", &counter_obj) ||
                !json_object_object_get_ex(counter_obj, "packets", &packets_obj) ||
                !json_object_object_get_ex(counter_obj, "bytes", &bytes_obj))
                continue;

            uint64_t packets = (uint64_t)json_object_get_int64(packets_obj);
            uint64_t bytes = (uint64_t)json_object_get_int64(bytes_obj);

            json_object *val_obj = NULL;
            if (!json_object_object_get_ex(elem_obj, "val", &val_obj))
                continue;

            const char *mac = NULL;
            const char *ip = NULL;
            json_object *concat_arr = NULL;
            if (json_object_is_type(val_obj, json_type_object) &&
                json_object_object_get_ex(val_obj, "concat", &concat_arr) &&
                json_object_is_type(concat_arr, json_type_array) &&
                json_object_array_length(concat_arr) >= 2) {
                mac = json_object_get_string(json_object_array_get_idx(concat_arr, 0));
                ip = json_object_get_string(json_object_array_get_idx(concat_arr, 1));
            } else if (json_object_is_type(val_obj, json_type_string)) {
                ip = json_object_get_string(val_obj);
            }

            if (!ip) continue;

            t_client *client = mac ? client_list_find(ip, mac) : client_list_find_by_ip(ip);
            if (client) {
                update_client_counters(client, packets, bytes, is_outgoing, is_ip6);
            } else {
                debug(LOG_DEBUG, "No client found for IP: %s, MAC: %s",
                      ip, mac ? mac : "N/A");
            }
        }
    }
}

/**
 * @brief Updates firewall counters by processing eBPF map statistics or nftables
 * 
 * This function first checks if eBPF maps are available in /sys/fs/bpf/tc/globals/
 * If eBPF maps are available, it uses them to get client traffic statistics.
 * If not, it falls back to the original nftables implementation.
 * 
 * @return 0 on success, -1 on failure
 */
int 
nft_fw_counters_update()
{
    NFT_WIFIDOGX_BYPASS_MODE_RETURN(0);

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip counters update");
        return 0;
    }

    int ret = -1;
    // Check if eBPF maps are available
    if (access("/sys/fs/bpf/tc/globals/ipv4_map", F_OK) == 0) {
        debug(LOG_INFO, "Using eBPF maps for traffic statistics");
        ret = nft_fw_counters_update_ebpf();
        if (ret != 0) {
            debug(LOG_WARNING, "eBPF counters unavailable at runtime, falling back to nftables statistics");
            ret = nft_fw_counters_update_nftables();
        }
    } else {
        debug(LOG_INFO, "eBPF maps not available, using nftables for traffic statistics");
        ret = nft_fw_counters_update_nftables();
    }

    return ret;
}

typedef struct {
    char ip[INET6_ADDRSTRLEN];
    struct traffic_stats stats;
} nft_ebpf_stat_entry_t;

static int
nft_fw_counters_update_ebpf()
{
    // Open IPv4 map and collect entries outside locks
    int ipv4_map_fd = bpf_obj_get("/sys/fs/bpf/tc/globals/ipv4_map");
    if (ipv4_map_fd < 0) {
        debug(LOG_ERR, "Failed to open IPv4 map: %s", strerror(errno));
        return -1;
    }

    nft_ebpf_stat_entry_t *v4_entries = NULL;
    size_t v4_count = 0, v4_cap = 0;
    __be32 ipv4_key = 0, next_ipv4_key = 0;
    struct traffic_stats ipv4_stats;
    int first_key = 1;
    int ipv4_iter = 0;

    while (bpf_map_get_next_key(ipv4_map_fd, first_key ? NULL : &ipv4_key, &next_ipv4_key) == 0) {
        if (!first_key && ipv4_key == next_ipv4_key)
            break;
        if (++ipv4_iter > 4096)
            break;
        first_key = 0;
        if (lookup_agg_stats_percpu(ipv4_map_fd, &next_ipv4_key, &ipv4_stats) == 0) {
            char ip_str[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &next_ipv4_key, ip_str, sizeof(ip_str))) {
                if (v4_count == v4_cap) {
                    size_t ncap = v4_cap ? v4_cap * 2 : 64;
                    nft_ebpf_stat_entry_t *tmp = realloc(v4_entries, ncap * sizeof(*tmp));
                    if (!tmp) break;
                    v4_entries = tmp;
                    v4_cap = ncap;
                }
                snprintf(v4_entries[v4_count].ip, sizeof(v4_entries[v4_count].ip), "%s", ip_str);
                v4_entries[v4_count].stats = ipv4_stats;
                v4_count++;
            }
        }
        ipv4_key = next_ipv4_key;
    }
    close(ipv4_map_fd);

    // Open IPv6 map and collect entries outside locks
    nft_ebpf_stat_entry_t *v6_entries = NULL;
    size_t v6_count = 0, v6_cap = 0;
    int ipv6_map_fd = bpf_obj_get("/sys/fs/bpf/tc/globals/ipv6_map");
    if (ipv6_map_fd >= 0) {
        struct in6_addr ipv6_key, next_ipv6_key;
        struct traffic_stats ipv6_stats;
        int first_v6 = 1;
        int ipv6_iter = 0;

        memset(&ipv6_key, 0, sizeof(ipv6_key));
        while (bpf_map_get_next_key(ipv6_map_fd, first_v6 ? NULL : &ipv6_key, &next_ipv6_key) == 0) {
            if (!first_v6 && memcmp(&ipv6_key, &next_ipv6_key, sizeof(ipv6_key)) == 0)
                break;
            if (++ipv6_iter > 4096)
                break;
            first_v6 = 0;
            if (lookup_agg_stats_percpu(ipv6_map_fd, &next_ipv6_key, &ipv6_stats) == 0) {
                char ip_str[INET6_ADDRSTRLEN];
                if (inet_ntop(AF_INET6, &next_ipv6_key, ip_str, sizeof(ip_str))) {
                    if (v6_count == v6_cap) {
                        size_t ncap = v6_cap ? v6_cap * 2 : 64;
                        nft_ebpf_stat_entry_t *tmp = realloc(v6_entries, ncap * sizeof(*tmp));
                        if (!tmp) break;
                        v6_entries = tmp;
                        v6_cap = ncap;
                    }
                    snprintf(v6_entries[v6_count].ip, sizeof(v6_entries[v6_count].ip), "%s", ip_str);
                    v6_entries[v6_count].stats = ipv6_stats;
                    v6_count++;
                }
            }
            memcpy(&ipv6_key, &next_ipv6_key, sizeof(ipv6_key));
        }
        close(ipv6_map_fd);
    } else {
        debug(LOG_WARNING, "Failed to open IPv6 map: %s", strerror(errno));
    }

    // Apply collected stats under LOCK_CLIENT_LIST only (no external commands)
    LOCK_CLIENT_LIST();
    reset_client_list();

    for (size_t i = 0; i < v4_count; i++) {
        t_client *client = client_list_find_by_ip(v4_entries[i].ip);
        if (!client) continue;
        struct traffic_stats *st = &v4_entries[i].stats;
        uint64_t old_in_bytes = client->counters.incoming_bytes;
        uint64_t old_out_bytes = client->counters.outgoing_bytes;

        client->counters.incoming_bytes = st->incoming.total_bytes + st->incoming.ppe_bytes;
        client->counters.incoming_packets = st->incoming.total_packets + st->incoming.ppe_packets;
        client->counters.incoming_rate = calc_rate_estimator(st, true);

        client->counters.outgoing_bytes = st->outgoing.total_bytes + st->outgoing.ppe_bytes;
        client->counters.outgoing_packets = st->outgoing.total_packets + st->outgoing.ppe_packets;
        client->counters.outgoing_rate = calc_rate_estimator(st, false);

        if ((client->counters.incoming_bytes > old_in_bytes) ||
            (client->counters.outgoing_bytes > old_out_bytes)) {
            client->counters.last_updated = time(NULL);
            client->is_online = 1;
        }
        if (!client->name) {
            get_client_name(client);
        }
        if (client->wired == -1) {
            client->wired = br_is_device_wired(client->mac);
        }
        debug(LOG_DEBUG, "Updated IPv4 client: %s, IN: %llu bytes, OUT: %llu bytes",
              v4_entries[i].ip, client->counters.incoming_bytes, client->counters.outgoing_bytes);
    }

    for (size_t i = 0; i < v6_count; i++) {
        t_client *client = client_list_find_by_ip(v6_entries[i].ip);
        if (!client) continue;
        struct traffic_stats *st = &v6_entries[i].stats;
        uint64_t old_in6_bytes = client->counters6.incoming_bytes;
        uint64_t old_out6_bytes = client->counters6.outgoing_bytes;

        client->counters6.incoming_bytes = st->incoming.total_bytes + st->incoming.ppe_bytes;
        client->counters6.incoming_packets = st->incoming.total_packets + st->incoming.ppe_packets;
        client->counters6.incoming_rate = calc_rate_estimator(st, true);

        client->counters6.outgoing_bytes = st->outgoing.total_bytes + st->outgoing.ppe_bytes;
        client->counters6.outgoing_packets = st->outgoing.total_packets + st->outgoing.ppe_packets;
        client->counters6.outgoing_rate = calc_rate_estimator(st, false);

        if ((client->counters6.incoming_bytes > old_in6_bytes) ||
            (client->counters6.outgoing_bytes > old_out6_bytes)) {
            client->counters6.last_updated = time(NULL);
            client->is_online = 1;
        }
        if (!client->name) {
            get_client_name(client);
        }
        if (client->wired == -1) {
            client->wired = br_is_device_wired(client->mac);
        }
        debug(LOG_DEBUG, "Updated IPv6 client: %s, IN: %llu bytes, OUT: %llu bytes",
              v6_entries[i].ip, st->incoming.total_bytes, st->outgoing.total_bytes);
    }

    UNLOCK_CLIENT_LIST();
    free(v4_entries);
    free(v6_entries);

    // Sync trusted MACs into eBPF mac_map outside all locks
    int mac_map_fd = bpf_obj_get("/sys/fs/bpf/tc/globals/mac_map");
    if (mac_map_fd >= 0) {
        char (*macs)[18] = NULL;
        size_t mac_count = 0, mac_cap = 0;

        LOCK_CONFIG();
        const s_config *config = config_get_config();
        for (t_trusted_mac *p = config->trustedmaclist; p != NULL; p = p->next) {
            char norm[18];
            if (p->mac && normalize_mac(p->mac, norm, sizeof(norm)) == 0) {
                if (mac_count == mac_cap) {
                    size_t ncap = mac_cap ? mac_cap * 2 : 16;
                    char (*tmp)[18] = realloc(macs, ncap * sizeof(*tmp));
                    if (!tmp) break;
                    macs = tmp;
                    mac_cap = ncap;
                }
                memcpy(macs[mac_count], norm, sizeof(norm));
                mac_count++;
            }
        }
        UNLOCK_CONFIG();

        for (size_t i = 0; i < mac_count; i++) {
            unsigned char mac_bytes[6];
            if (sscanf(macs[i], "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
                       &mac_bytes[0], &mac_bytes[1], &mac_bytes[2],
                       &mac_bytes[3], &mac_bytes[4], &mac_bytes[5]) == 6) {
                struct traffic_stats stats;
                if (lookup_agg_stats_percpu(mac_map_fd, mac_bytes, &stats) != 0) {
                    char cmd[128];
                    snprintf(cmd, sizeof(cmd), "aw-bpfctl mac add %s", macs[i]);
                    aw_bpfctl_execute_best_effort(cmd, "trusted mac sync");
                }
            }
        }
        free(macs);
        close(mac_map_fd);
    }

    return 0;
}

/**
 * @brief Updates firewall counters using nftables (original implementation)
 * 
 * This function uses the nftables JSON parsing approach to extract
 * traffic statistics. It's used as a fallback when eBPF maps are not available.
 * 
 * @return 0 on success, -1 on failure
 */
static int
nft_fw_counters_update_nftables()
{
    static const struct {
        const char *set_name;
        int is_outgoing;
        int is_ip6;
    } sets[] = {
        { "set_wifidogx_auth_clients_v4", 1, 0 },
        { "set_wifidogx_auth_clients_v6", 1, 1 },
        { "set_wifidogx_auth_in_v4",      0, 0 },
        { "set_wifidogx_auth_in_v6",      0, 1 },
    };
    const size_t n_sets = sizeof(sets) / sizeof(sets[0]);
    json_object *jobjects[4] = {NULL, NULL, NULL, NULL};

    // Query nftables and parse JSON completely outside LOCK_CLIENT_LIST()
    for (size_t i = 0; i < n_sets; i++) {
        char *buf = NULL;
        uint32_t buf_len = 0;
        nft_statistical_set_helper("wifidogx", sets[i].set_name, &buf, &buf_len);
        if (!buf) {
            debug(LOG_WARNING, "Failed to query nft set %s", sets[i].set_name);
            continue;
        }
        json_object *jobj = json_tokener_parse(buf);
        free(buf);
        if (!jobj) {
            debug(LOG_ERR, "Failed to parse json for nft set %s", sets[i].set_name);
            continue;
        }
        jobjects[i] = jobj;
    }

    LOCK_CLIENT_LIST();
    reset_client_list();
    for (size_t i = 0; i < n_sets; i++) {
        if (jobjects[i]) {
            process_nftables_set_json(jobjects[i], sets[i].is_outgoing, sets[i].is_ip6);
        }
    }
    UNLOCK_CLIENT_LIST();

    for (size_t i = 0; i < n_sets; i++) {
        if (jobjects[i]) {
            json_object_put(jobjects[i]);
        }
    }

    return 0;
}

int 
nft_fw_auth_unreachable(int tag)
{
    return 0;
}

int 
nft_fw_auth_reachable()
{
    return 0;
}

static void
append_authservers_rules(struct evbuffer *evb)
{
    t_auth_serv *auth_server = get_auth_server();
    if (auth_server == NULL) {
        debug(LOG_INFO, "auth_server is NULL, maybe local auth mode");
        return;
    }
    t_ip_trusted *ips = auth_server->ips_auth_server;
    if (ips == NULL) {
        debug(LOG_INFO, "auth_server->ips_auth_server is NULL");
        return;
    }
    while(ips) {
        if (ips->ip[0] != '\0') {
            if (ips->ip_type == IP_TYPE_IPV4 && is_valid_ip(ips->ip)) {
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_auth_servers { %s }\n", ips->ip);
            } else if (ips->ip_type == IP_TYPE_IPV6 && is_valid_ip6(ips->ip)) {
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_auth_servers_v6 { %s }\n", ips->ip);
            }
        }
        ips = ips->next;
    }
}

void
nft_fw_clear_authservers()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip clear_authservers operation");
        return;
    }

    nftables_do_command("flush set inet wifidogx set_wifidogx_auth_servers");
    nftables_do_command("flush set inet wifidogx set_wifidogx_auth_servers_v6");
}

void
nft_fw_set_authservers()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip set_authservers operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;

    LOCK_CONFIG();
    append_authservers_rules(evb);
    UNLOCK_CONFIG();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}

static void
append_inner_domains_trusted_rules(struct evbuffer *evb)
{
    const s_config *config = config_get_config();
    t_domain_trusted *domain_trusted = NULL;

    for (domain_trusted = config->inner_domains_trusted; domain_trusted != NULL; domain_trusted = domain_trusted->next) {
        t_ip_trusted *ip_trusted = NULL;
        for(ip_trusted = domain_trusted->ips_trusted; ip_trusted != NULL; ip_trusted = ip_trusted->next) {
            if (ip_trusted->ip[0] == '\0') continue;
            if (ip_trusted->ip_type == IP_TYPE_IPV4 && is_valid_ip(ip_trusted->ip))
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_inner_trust_domains { %s }\n", ip_trusted->ip);
            else if (ip_trusted->ip_type == IP_TYPE_IPV6 && is_valid_ip6(ip_trusted->ip))
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_inner_trust_domains_v6 { %s }\n", ip_trusted->ip);
        }
    }
}

void
nft_fw_clear_inner_domains_trusted()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip clear_inner_domains_trusted operation");
        return;
    }

    nftables_do_command("flush set inet wifidogx set_wifidogx_inner_trust_domains");
    nftables_do_command("flush set inet wifidogx set_wifidogx_inner_trust_domains_v6");
}

void
nft_fw_set_inner_domains_trusted()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip set_inner_domains_trusted operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;

    LOCK_DOMAIN();
    append_inner_domains_trusted_rules(evb);
    UNLOCK_DOMAIN();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}

void
nft_fw_refresh_inner_domains_trusted()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip refresh_inner_domains_trusted operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;

    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_inner_trust_domains\n");
    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_inner_trust_domains_v6\n");
    LOCK_DOMAIN();
    append_inner_domains_trusted_rules(evb);
    UNLOCK_DOMAIN();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}

static void
append_user_domains_trusted_rules(struct evbuffer *evb)
{
    const s_config *config = config_get_config();
    t_domain_trusted *domain_trusted = NULL;

    for (domain_trusted = config->domains_trusted; domain_trusted != NULL; domain_trusted = domain_trusted->next) {
        t_ip_trusted *ip_trusted = NULL;
        for(ip_trusted = domain_trusted->ips_trusted; ip_trusted != NULL; ip_trusted = ip_trusted->next) {
            if (ip_trusted->ip[0] == '\0') continue;
            if (ip_trusted->ip_type == IP_TYPE_IPV6 && is_valid_ip6(ip_trusted->ip)) {
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_trust_domains_v6 { %s }\n", ip_trusted->ip);
            } else if (ip_trusted->ip_type == IP_TYPE_IPV4 && is_valid_ip(ip_trusted->ip)) {
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_trust_domains { %s }\n", ip_trusted->ip);
            }
        }
    }
}

void
nft_fw_set_user_domains_trusted()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip set_user_domains_trusted operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;

	LOCK_DOMAIN();
	append_user_domains_trusted_rules(evb);
	UNLOCK_DOMAIN();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}

void
nft_fw_clear_user_domains_trusted()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip clear_user_domains_trusted operation");
        return;
    }

    nftables_do_command("flush set inet wifidogx set_wifidogx_trust_domains");
    nftables_do_command("flush set inet wifidogx set_wifidogx_trust_domains_v6");
}

void
nft_fw_refresh_user_domains_trusted()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip refresh_user_domains_trusted operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;

    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_trust_domains\n");
    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_trust_domains_v6\n");
    LOCK_DOMAIN();
    append_user_domains_trusted_rules(evb);
    UNLOCK_DOMAIN();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}

static void
append_wildcard_domains_trusted_rules(struct evbuffer *evb)
{
    const s_config *config = config_get_config();
    t_domain_trusted *domain_trusted = NULL;

    for (domain_trusted = config->wildcard_domains_trusted; domain_trusted != NULL; domain_trusted = domain_trusted->next) {
        t_ip_trusted *ip_trusted = NULL;
        for(ip_trusted = domain_trusted->ips_trusted; ip_trusted != NULL; ip_trusted = ip_trusted->next) {
            if (ip_trusted->ip[0] == '\0') continue;
            if (ip_trusted->ip_type == IP_TYPE_IPV4 && is_valid_ip(ip_trusted->ip)) {
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_wildcard_trust_domains { %s }\n", ip_trusted->ip);
            } else if (ip_trusted->ip_type == IP_TYPE_IPV6 && is_valid_ip6(ip_trusted->ip)) {
                evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_wildcard_trust_domains_v6 { %s }\n", ip_trusted->ip);
            }
        }
    }
}

void
nft_fw_clear_wildcard_domains_trusted()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip clear_wildcard_domains_trusted operation");
        return;
    }

    nftables_do_command("flush set inet wifidogx set_wifidogx_wildcard_trust_domains");
    nftables_do_command("flush set inet wifidogx set_wifidogx_wildcard_trust_domains_v6");
}

void
nft_fw_set_wildcard_domains_trusted()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip set_wildcard_domains_trusted operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;

    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_wildcard_trust_domains\n");
    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_wildcard_trust_domains_v6\n");
    LOCK_DOMAIN();
    append_wildcard_domains_trusted_rules(evb);
    UNLOCK_DOMAIN();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}

void
nft_fw_add_wildcard_ip(const char *ip)
{
    struct in6_addr a6;
    struct in_addr a4;

    if (!ip || !ip[0])
        return;
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip add_wildcard_ip operation");
        return;
    }

    if (strchr(ip, ':') && inet_pton(AF_INET6, ip, &a6) == 1)
        nftables_do_command("add element inet wifidogx set_wifidogx_wildcard_trust_domains_v6 { %s }", ip);
    else if (inet_pton(AF_INET, ip, &a4) == 1)
        nftables_do_command("add element inet wifidogx set_wifidogx_wildcard_trust_domains { %s }", ip);
}

static void
__nft_fw_add_trusted_mac(const char *mac, int timeout)
{
    char norm_mac[18];

    if (normalize_mac(mac, norm_mac, sizeof(norm_mac)) != 0) {
        debug(LOG_ERR, "Invalid MAC for trusted add: %s", mac ? mac : "(null)");
        return;
    }
    mac = norm_mac;

    if (timeout == 0)
        nftables_do_command("add element inet wifidogx set_wifidogx_trust_clients_out { %s }", mac);
    else
        nftables_do_command("add element inet wifidogx set_wifidogx_trust_clients_out { %s timeout %ds}", mac, timeout);
    
    char cmd[128] = {0};
    snprintf(cmd, sizeof(cmd), "aw-bpfctl mac add %s", mac);
    aw_bpfctl_execute_best_effort(cmd, "trusted mac add");
}

static void
__nft_fw_del_trusted_mac(const char *mac)
{
    char norm_mac[18];

    if (normalize_mac(mac, norm_mac, sizeof(norm_mac)) != 0) {
        debug(LOG_ERR, "Invalid MAC for trusted delete: %s", mac ? mac : "(null)");
        return;
    }
    mac = norm_mac;

    nftables_do_command("delete element inet wifidogx set_wifidogx_trust_clients_out { %s }", mac);

    char cmd[128] = {0};
    snprintf(cmd, sizeof(cmd), "aw-bpfctl mac del %s", mac);
    aw_bpfctl_execute_best_effort(cmd, "trusted mac del");
}

void
nft_fw_del_trusted_mac(const char *mac)
{
    NFT_WIFIDOGX_BYPASS_MODE();
    __nft_fw_del_trusted_mac(mac);
}

void
nft_fw_add_trusted_mac(const char *mac, int timeout)
{
    NFT_WIFIDOGX_BYPASS_MODE();
    __nft_fw_add_trusted_mac(mac, timeout);
}

void
nft_fw_update_trusted_mac(const char *mac, int timeout)
{
    NFT_WIFIDOGX_BYPASS_MODE();
    __nft_fw_del_trusted_mac(mac);
    __nft_fw_add_trusted_mac(mac, timeout);
}

static void
append_trusted_maclist_rules(struct evbuffer *evb, char (**macs_out)[18], size_t *mac_count_out)
{
    const s_config *config = config_get_config();
    char (*macs)[18] = NULL;
    size_t count = 0, cap = 0;

    for (t_trusted_mac *p = config->trustedmaclist; p != NULL; p = p->next) {
        char norm_mac[18];
        if (!p->mac || normalize_mac(p->mac, norm_mac, sizeof(norm_mac)) != 0) {
            debug(LOG_ERR, "Invalid MAC in trustedmaclist: %s", p->mac ? p->mac : "(null)");
            continue;
        }
        if (p->remaining_time == 0)
            evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_trust_clients_out { %s }\n", norm_mac);
        else
            evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_trust_clients_out { %s timeout %ds }\n", norm_mac, p->remaining_time);

        if (macs_out && mac_count_out) {
            if (count == cap) {
                size_t ncap = cap ? cap * 2 : 16;
                char (*tmp)[18] = realloc(macs, ncap * sizeof(*tmp));
                if (!tmp) continue;
                macs = tmp;
                cap = ncap;
            }
            memcpy(macs[count], norm_mac, sizeof(norm_mac));
            count++;
        }
    }

    if (macs_out && mac_count_out) {
        *macs_out = macs;
        *mac_count_out = count;
    }
}

static void
sync_trusted_macs_bpf(char (*macs)[18], size_t count)
{
    for (size_t i = 0; i < count; i++) {
        char cmd[128] = {0};
        snprintf(cmd, sizeof(cmd), "aw-bpfctl mac add %s", macs[i]);
        aw_bpfctl_execute_best_effort(cmd, "trusted mac add");
    }
}

void
nft_fw_set_trusted_maclist()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip set_trusted_maclist operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;
    char (*macs)[18] = NULL;
    size_t count = 0;

    LOCK_CONFIG();
    append_trusted_maclist_rules(evb, &macs, &count);
    UNLOCK_CONFIG();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
    sync_trusted_macs_bpf(macs, count);
    free(macs);
}

void
nft_fw_clear_trusted_maclist()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip clear_trusted_maclist operation");
        return;
    }

    nftables_do_command("flush set inet wifidogx set_wifidogx_trust_clients_out");
}

void
nft_fw_refresh_trusted_maclist()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip refresh_trusted_maclist operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;
    char (*macs)[18] = NULL;
    size_t count = 0;

    evbuffer_add_printf(evb, "flush set inet wifidogx set_wifidogx_trust_clients_out\n");
    LOCK_CONFIG();
    append_trusted_maclist_rules(evb, &macs, &count);
    UNLOCK_CONFIG();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
    sync_trusted_macs_bpf(macs, count);
    free(macs);
}

void 
nft_fw_set_mac_temporary(const char *mac, int which)
{
    char norm_mac[18];

    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip set_mac_temporary operation");
        return;
    }

    if (normalize_mac(mac, norm_mac, sizeof(norm_mac)) != 0) {
        debug(LOG_ERR, "Invalid MAC for temporary trust: %s", mac ? mac : "(null)");
        return;
    }
    mac = norm_mac;

    if (which == 0) {
		nftables_do_command("add element inet wifidogx set_wifidogx_tmp_trust_clients { %s }", mac);
	} else if(which > 0) { // trusted
		if (which > 60*10)
			which = 60*10;
		nftables_do_command("add element inet wifidogx set_wifidogx_tmp_trust_clients { %s timeout %ds}", mac, which);
	} else if(which < 0) { // untrusted
		nftables_do_command("add element inet wifidogx set_wifidogx_untrust_macs { %s }", mac);
	}
}

static void
append_untrusted_maclist_rules(struct evbuffer *evb)
{
    const s_config *config = config_get_config();
    for (t_trusted_mac *p = config->mac_blacklist; p != NULL; p = p->next) {
        char norm_mac[18];
        if (!p->mac || normalize_mac(p->mac, norm_mac, sizeof(norm_mac)) != 0) {
            debug(LOG_ERR, "Invalid MAC in mac_blacklist: %s", p->mac ? p->mac : "(null)");
            continue;
        }
        if (p->remaining_time > 0)
            evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_untrust_macs { %s timeout %ds }\n", norm_mac, p->remaining_time);
        else
            evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_untrust_macs { %s }\n", norm_mac);
    }
}

void
nft_fw_set_untrusted_maclist()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip set_untrusted_maclist operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;

    LOCK_CONFIG();
    append_untrusted_maclist_rules(evb);
    UNLOCK_CONFIG();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}

void
nft_fw_clear_untrusted_maclist()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip clear_untrusted_maclist operation");
        return;
    }

    nftables_do_command("flush set inet wifidogx set_wifidogx_untrust_macs");
}

void
nft_fw_add_untrusted_mac(const char *mac)
{
    char norm_mac[18];

    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip untrusted_mac operation");
        return;
    }

    if (normalize_mac(mac, norm_mac, sizeof(norm_mac)) != 0) {
        debug(LOG_ERR, "Invalid MAC for untrusted add: %s", mac ? mac : "(null)");
        return;
    }

    nftables_do_command("add element inet wifidogx set_wifidogx_untrust_macs { %s }", norm_mac);
}

void
nft_fw_del_untrusted_mac(const char *mac)
{
    char norm_mac[18];

    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip untrusted_mac operation");
        return;
    }

    if (normalize_mac(mac, norm_mac, sizeof(norm_mac)) != 0) {
        debug(LOG_ERR, "Invalid MAC for untrusted delete: %s", mac ? mac : "(null)");
        return;
    }

    nftables_do_command("delete element inet wifidogx set_wifidogx_untrust_macs { %s }", norm_mac);
}

void
nft_fw_add_anti_nat_permit(const char *mac)
{
    char norm_mac[18];

    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip anti_nat_permit operation");
        return;
    }

    if (normalize_mac(mac, norm_mac, sizeof(norm_mac)) != 0) {
        debug(LOG_ERR, "Invalid MAC for anti-nat add: %s", mac ? mac : "(null)");
        return;
    }

    nftables_do_command("add element inet wifidogx set_wifidogx_antinat_local_macs { %s }", norm_mac);
}

void
nft_fw_del_anti_nat_permit(const char *mac)
{
    char norm_mac[18];

    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip anti_nat_permit operation");
        return;
    }

    if (normalize_mac(mac, norm_mac, sizeof(norm_mac)) != 0) {
        debug(LOG_ERR, "Invalid MAC for anti-nat delete: %s", mac ? mac : "(null)");
        return;
    }

    nftables_do_command("delete element inet wifidogx set_wifidogx_antinat_local_macs { %s }", norm_mac);
}

static void
append_anti_nat_permit_rules(struct evbuffer *evb)
{
    const s_config *config = config_get_config();
    char *copy;
    char *tok;
    char *saveptr;
    char norm_mac[18];

    if (config->anti_nat_permit_macs == NULL) {
        debug(LOG_WARNING, "anti_nat_permit_macs is NULL");
        return;
    }

    copy = safe_strdup(config->anti_nat_permit_macs);
    for (tok = strtok_r(copy, ", \t", &saveptr); tok; tok = strtok_r(NULL, ", \t", &saveptr)) {
        if (normalize_mac(tok, norm_mac, sizeof(norm_mac)) != 0) {
            debug(LOG_ERR, "Invalid MAC in anti_nat_permit_macs: %s", tok);
            continue;
        }
        evbuffer_add_printf(evb, "add element inet wifidogx set_wifidogx_antinat_local_macs { %s }\n", norm_mac);
    }
    free(copy);
}

void
nft_fw_set_anti_nat_permit()
{
    NFT_WIFIDOGX_BYPASS_MODE();

    if (is_portal_auth_disabled()) {
        debug(LOG_DEBUG, "Portal authentication is disabled, skip set_anti_nat_permit operation");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) return;

    LOCK_CONFIG();
    append_anti_nat_permit_rules(evb);
    UNLOCK_CONFIG();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);
}

/**
 * @brief Initializes the nftables firewall rules for WiFiDog
 * 
 * This function performs the complete initialization of nftables firewall rules by:
 * 1. Generating the initial nftables script
 * 2. Executing the initialization script
 * 3. Setting up external interface rules
 * 4. Adding gateway rules
 * 5. Configuring authentication server rules
 * 6. Setting up trusted and untrusted MAC address lists
 * 7. Configuring anti-NAT permit rules
 *
 * @return Returns 1 upon successful completion
 */
int 
nft_fw_init()
{
    NFT_WIFIDOGX_BYPASS_MODE_RETURN(1);
    
    // Check if portal auth is disabled
    if (is_portal_auth_disabled()) {
        debug(LOG_INFO, "Portal authentication is disabled, skip firewall initialization");
        return 1;
    }

	generate_nft_wifidogx_init_script();
	nft_do_init_script_command();

    struct evbuffer *evb = evbuffer_new();
    if (!evb) {
        return 1;
    }

    append_ext_interface_bypass_rules(evb);

    char (*trusted_macs)[18] = NULL;
    size_t trusted_count = 0;

    /* Enforce strict lock hierarchy LOCK_CONFIG -> LOCK_DOMAIN, and release before nft execution */
    LOCK_CONFIG();
    LOCK_DOMAIN();
    append_gw_rules(evb);
    append_authservers_rules(evb);
    append_trusted_maclist_rules(evb, &trusted_macs, &trusted_count);
    append_untrusted_maclist_rules(evb);
    append_anti_nat_permit_rules(evb);
    append_inner_domains_trusted_rules(evb);
    append_user_domains_trusted_rules(evb);
    append_wildcard_domains_trusted_rules(evb);
    UNLOCK_DOMAIN();
    UNLOCK_CONFIG();

    nftables_exec_evbuffer(evb);
    evbuffer_free(evb);

    sync_trusted_macs_bpf(trusted_macs, trusted_count);
    free(trusted_macs);

    return 1;
}

int
nft_check_core_rules(void)
{
    if (is_portal_auth_disabled()) {
        return 1;
    }

    struct mnl_socket *nl;
    struct nlmsghdr *nlh;
    struct nftnl_table *table;
    char buf[MNL_SOCKET_BUFFER_SIZE];
    int ret;
    uint32_t seq;

    nl = mnl_socket_open(NETLINK_NETFILTER);
    if (nl == NULL) {
        debug(LOG_ERR, "Cannot open netlink socket");
        return 0;
    }

    if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) < 0) {
        debug(LOG_ERR, "Cannot bind netlink socket");
        mnl_socket_close(nl);
        return 0;
    }

    nlh = nftnl_nlmsg_build_hdr(buf, NFT_MSG_GETTABLE, NFPROTO_INET,
                                NLM_F_ACK, seq = time(NULL));
    table = nftnl_table_alloc();
    if (table == NULL) {
        debug(LOG_ERR, "Cannot allocate table");
        mnl_socket_close(nl);
        return 0;
    }

    nftnl_table_set_str(table, NFTNL_TABLE_NAME, "wifidogx");
    nftnl_table_nlmsg_build_payload(nlh, table);
    nftnl_table_free(table);

    ret = mnl_socket_sendto(nl, nlh, nlh->nlmsg_len);
    if (ret < 0) {
        debug(LOG_ERR, "Cannot send netlink message");
        mnl_socket_close(nl);
        return 0;
    }

    ret = mnl_socket_recvfrom(nl, buf, sizeof(buf));
    mnl_socket_close(nl);

    if (ret <= 0) return 0;

    // Parse the message header to check for errors
    struct nlmsghdr *nlh_resp = (struct nlmsghdr *)buf;
    if (nlh_resp->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *err = mnl_nlmsg_get_payload(nlh_resp);
        if (err->error != 0) {
            // Table doesn't exist or other netlink error
            debug(LOG_ERR, "Netlink error: %d wifidogx table not exist", err->error);
            return 0;
        }
    }

    // If we received a valid message (not an error), the table exists
    return 1;
}
