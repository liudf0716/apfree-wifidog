// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include "common.h"
#include "safe.h"
#include "util.h"
#include "debug.h"
#include "conf.h"
#include "firewall.h"
#include "auth.h"
#include "centralserver.h"
#include "client_list.h"
#include "client_snapshot.h"
#include "commandline.h"
#include "wd_util.h"
#include "wd_client.h"
#include "bpf_qos.h"
#include <arpa/inet.h>
#ifdef AW_FW3
	#include "fw_iptables.h"
#elif AW_VPP
	#include "fw_vpp.h"
#else
	#include "fw_nft.h"
#endif

static int _fw_deny_raw(const char *, const char *, const int);

/**
 * Allow a client access through the firewall by adding a rule in the firewall to MARK the user's packets with the proper
 * rule by providing his IP and MAC address
 * @param ip IP address to allow
 * @param mac MAC address to allow
 * @param fw_connection_state fw_connection_state Tag
 * @return Return code of the command
 */
int
fw_allow(t_client * client, int new_fw_connection_state)
{
	int result = 0;
	int old_state = client->fw_connection_state;

	/* Deny after if needed. */
	if (old_state != FW_MARK_NONE) {
		debug(LOG_DEBUG, "Clearing previous fw_connection_state %d", old_state);
		_fw_deny_raw(client->ip, client->mac, old_state);
	}

	debug(LOG_INFO, "Allowing %s %s %s with fw_connection_state %d", 
		client->ip?client->ip:"N/A", client->ip6?client->ip6:"N/A", client->mac, new_fw_connection_state);

	client->fw_connection_state = new_fw_connection_state;

	/* Grant first */
#ifdef AW_FW3
	result = iptables_fw_access(FW_ACCESS_ALLOW, client->ip, client->mac, new_fw_connection_state);
#elif AW_FW4
	if (client->ip6) {
		int r6 = nft_fw_access(FW_ACCESS_ALLOW, client->ip6, client->mac, new_fw_connection_state);
		if (r6 != 0) result = r6;
	}
	if (client->ip) {
		int r4 = nft_fw_access(FW_ACCESS_ALLOW, client->ip, client->mac, new_fw_connection_state);
		if (r4 != 0) result = r4;
	}
#else
	result = vpp_fw_access(FW_ACCESS_ALLOW, client->ip, client->mac, new_fw_connection_state);
#endif

	return result;
}

int
fw_allow_ip_mac(const char *ip, const char *mac, int fw_connection_state)
{
	int result = 0;
#ifdef AW_FW3
	result = iptables_fw_access(FW_ACCESS_ALLOW, ip, mac, fw_connection_state);
#elif AW_FW4
     result = nft_fw_access(FW_ACCESS_ALLOW, ip, mac, fw_connection_state);
#elif AW_VPP
    result = vpp_fw_access(FW_ACCESS_ALLOW, ip, mac, fw_connection_state);
 #endif
	return result;
}

/**
 * @brief Deny a client access through the firewall by removing the rule in the firewall that was fw_connection_stateging the user's traffic
 * @param ip IP address to deny
 * @param mac MAC address to deny
 * @param fw_connection_state fw_connection_state Tag
 * @return Return code of the command
 */
int
fw_deny(t_client * client)
{
	int fw_connection_state = client->fw_connection_state;
	char ip4_copy[INET6_ADDRSTRLEN] = {0};
	char ip6_copy[INET6_ADDRSTRLEN] = {0};

	debug(LOG_INFO, "Denying %s %s %s with fw_connection_state %d",
		client->ip?client->ip:"N/A", client->ip6?client->ip6:"N/A", client->mac, client->fw_connection_state);

	/* Snapshot addresses before any state clear (for BPF map cleanup). */
	if (client->ip)
		strncpy(ip4_copy, client->ip, sizeof(ip4_copy) - 1);
	if (client->ip6)
		strncpy(ip6_copy, client->ip6, sizeof(ip6_copy) - 1);

	/* 1) Remove auth QoS / monitor map entries first */
	aw_bpf_qos_remove_client(ip4_copy[0] ? ip4_copy : NULL,
				 ip6_copy[0] ? ip6_copy : NULL);

	client->fw_connection_state = FW_MARK_NONE; /* Clear */
	int nret = 0;
	if (client->ip6) {
		int r6 = _fw_deny_raw(client->ip6, client->mac, fw_connection_state);
		if (r6 != 0) nret = r6;
		conntrack_flush(client->ip6);
	}

	if (client->ip) {
		int r4 = _fw_deny_raw(client->ip, client->mac, fw_connection_state);
		if (r4 != 0) nret = r4;
		conntrack_flush(client->ip);
	}
	return nret;
}

int
fw_deny_ip_mac(const char *ip, const char *mac, int fw_connection_state)
{
	int nret;
	nret = _fw_deny_raw(ip, mac, fw_connection_state);
	conntrack_flush(ip);
	return nret;
}

/** @internal
 * Actually does the clearing, so fw_allow can call it to clear previous mark.
 * @param ip IP address to deny
 * @param mac MAC address to deny
 * @param mark fw_connection_state Tag
 * @return Return code of the command
 */
static int
_fw_deny_raw(const char *ip, const char *mac, const int mark)
{
#ifdef AW_FW3
	return iptables_fw_access(FW_ACCESS_DENY, ip, mac, mark);
#elif AW_FW4
	return nft_fw_access(FW_ACCESS_DENY, ip, mac, mark);
#else
	return vpp_fw_access(FW_ACCESS_DENY, ip, mac, mark);
#endif
}

/** Passthrough for clients when auth server is down */
int
fw_set_authdown(void)
{
	debug(LOG_DEBUG, "Marking auth server down");
#ifdef AW_FW3
	return iptables_fw_auth_unreachable(FW_MARK_AUTH_IS_DOWN);
#elif AW_FW4
	return nft_fw_auth_unreachable(FW_MARK_AUTH_IS_DOWN);
#else
	return 0;
#endif
}

/** Remove passthrough for clients when auth server is up */
int
fw_set_authup(void)
{
	debug(LOG_DEBUG, "Marking auth server up again");
#ifdef AW_FW3
	return iptables_fw_auth_reachable();
#elif AW_FW4
	return nft_fw_auth_reachable();
#else
	return 0;
#endif
}

/* XXX DCY */
/**
 * Get an IP's MAC address from the ARP cache.
 * Go through all the entries in config->arp_table_path until we find the
 * requested IP address and return the MAC address bound to it.
 * @todo Make this function portable (using shell scripts?)
 */
char *
arp_get(const char *req_ip)
{
	if (is_valid_ip(req_ip) == 0) {
		return NULL;
	}

	s_config *config = config_get_config();
	FILE *proc;
	if (!(proc = fopen(config->arp_table_path, "r"))) {
		return NULL;
	}

	/* skip first line */
	while (!feof(proc) && fgetc(proc) != '\n') ;

	/* find ip, copy mac in reply */
	char ip[IP_LENGTH] = {0}, mac[MAC_LENGTH] = {0};
	while (!feof(proc) && (fscanf(proc, " %15[0-9.] %*s %*s %17[a-fa-f0-9:] %*s %*s", ip, mac) == 2)) {
		if (strcmp(ip, req_ip) == 0) {
			fclose(proc);
			return safe_strdup(mac);
		}
	}
	fclose(proc);

	return NULL;
}

char *
arp_get_ip(const char *req_mac)
{
	FILE *proc 		= NULL;
	char ip[16] 	= {0};
	char mac[18] 	= {0};
	char *reply;
	s_config *config = config_get_config();

	if (!(proc = fopen(config->arp_table_path, "r"))) {
		return NULL;
	}

	/* skip first line */
	while (!feof(proc) && fgetc(proc) != '\n') ;

	/* find last mac, copy ip in reply */
	reply = NULL;
	while (!feof(proc) && (fscanf(proc, " %15[0-9.] %*s %*s %17[a-fa-f0-9:] %*s %*s", ip, mac) == 2)) {
		if (strcmp(mac, req_mac) == 0) {
			if(reply) {
				free(reply);
				reply = NULL;
			}
			reply = safe_strdup(ip);
		}
	}

	fclose(proc);

	return reply;
}

/** Initialize the firewall rules
 */
int
fw_init(void)
{
#ifdef AW_VPP
	return 1;
#endif

	int result = 0;
	if (!init_icmp_socket()) {
		return 0;
	}

	debug(LOG_INFO, "Initializing Firewall");
#ifdef AW_FW3
	result = iptables_fw_init();
#elif AW_FW4
	result = nft_fw_init();
#endif

	return result;
}

int
fw_is_ready(void)
{
#ifdef AW_FW4
    return nft_check_core_rules();
#else
    return 1;
#endif
}

int
fw_reconcile(void)
{
    if (fw_is_ready()) return 1;

    debug(LOG_INFO, "Firewall rules missing, reconciling...");

	fw_destroy();
	fw_init();

#ifdef AW_FW4
    /* Restore runtime client sets, trusted MACs, and untrusted MAC blacklist */
    nft_fw_reload_client();
    nft_fw_reload_trusted_maclist();
    nft_fw_set_untrusted_maclist();
#endif

    // Call snapshot load if implemented
    if (!is_portal_auth_disabled() && !is_bypass_mode()) {
        client_snapshot_load();
    } else {
        debug(LOG_DEBUG, "Portal auth disabled or bypass mode, skip snapshot load");
    }

    return 1;
}

static int
has_default_route_v4(void)
{
	FILE *input = fopen("/proc/net/route", "r");
	if (!input) {
		debug(LOG_WARNING, "Failed to open /proc/net/route: %s", strerror(errno));
		return 0;
	}

	char ifname[32] = {0};
	char destination[32] = {0};
	int found = 0;

	while (!feof(input)) {
		if (fscanf(input, "%31s %31s %*s %*s %*s %*s %*s %*s %*s %*s %*s\n", ifname, destination) == 2) {
			if (strcmp(destination, "00000000") == 0) {
				found = 1;
				break;
			}
		}
	}

	fclose(input);
	return found;
}

static int
wait_default_route_v4(int timeout_seconds)
{
	for (int i = 0; i < timeout_seconds; i++) {
		if (has_default_route_v4()) {
			return 1;
		}
		sleep(1);
	}
	return 0;
}

static int
has_interface_carrier(const char *iface)
{
	if (!iface || iface[0] == '\0')
		return 0;

	char path[128];
	snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", iface);
	FILE *fp = fopen(path, "r");
	if (!fp)
		return 1;

	int carrier = 0;
	if (fscanf(fp, "%d", &carrier) != 1)
		carrier = 0;
	fclose(fp);
	return carrier;
}

static int
recover_default_route(void)
{
	if (has_default_route_v4()) {
		return 1;
	}

	s_config *config = config_get_config();
	const char *ext_if = config && config->external_interface ? config->external_interface : "wan";
	if (!has_interface_carrier(ext_if) && !has_interface_carrier("eth1")) {
		debug(LOG_INFO, "WAN link has no carrier (cable unplugged), skipping default route recovery");
		return 0;
	}

	debug(LOG_WARNING, "Default route missing, trying ifup wan/wwan");
	execute("ifup wan >/dev/null 2>&1", 0);
	execute("ifup wwan >/dev/null 2>&1", 0);
	if (wait_default_route_v4(6)) {
		debug(LOG_INFO, "Default route restored by ifup");
		return 1;
	}

	debug(LOG_WARNING, "Default route still missing, trying /etc/init.d/network reload");
	execute("/etc/init.d/network reload >/dev/null 2>&1", 0);
	if (wait_default_route_v4(8)) {
		debug(LOG_INFO, "Default route restored by network reload");
		return 1;
	}

	debug(LOG_WARNING, "Default route not recovered yet, waiting for link/DHCP");
	return 0;
}

void
fw_check_client_timeouts(void)
{
	s_config *config = config_get_config();
	if (!config) {
		return;
	}

	/* Update firewall traffic counters before checking idle time */
	fw_counters_update();

	time_t current_time = time(NULL);
	time_t checkinterval = (config->checkinterval > 0) ? config->checkinterval : DEFAULT_CHECKINTERVAL;
	time_t clienttimeout = (config->clienttimeout > 0) ? config->clienttimeout : DEFAULT_CLIENTTIMEOUT;
	time_t timeout = checkinterval * clienttimeout;

	while (1) {
		t_client *timed_out_snapshot = NULL;

		LOCK_CLIENT_LIST();
		t_client *curr = client_get_first_client();
		while (curr) {
			time_t last_activity = (curr->counters6.last_updated > curr->counters.last_updated)
						? curr->counters6.last_updated
						: curr->counters.last_updated;
			if (last_activity > 0 && (current_time - last_activity) >= timeout) {
				timed_out_snapshot = client_dup(curr);
				break;
			}
			curr = curr->next;
		}
		UNLOCK_CLIENT_LIST();

		if (!timed_out_snapshot) {
			break;
		}

		time_t last_act = (timed_out_snapshot->counters6.last_updated > timed_out_snapshot->counters.last_updated)
					? timed_out_snapshot->counters6.last_updated
					: timed_out_snapshot->counters.last_updated;
		debug(LOG_INFO, "Client %s (%s) timed out locally after %ld seconds of inactivity",
		      timed_out_snapshot->ip ? timed_out_snapshot->ip : "unknown",
		      timed_out_snapshot->mac ? timed_out_snapshot->mac : "unknown",
		      (long)(current_time - last_act));
		logout_client(timed_out_snapshot);
		client_free_node(timed_out_snapshot);
	}
}

void
thread_resilience(void *arg)
{
    debug(LOG_INFO, "Resilience thread started");
    
    int check_interval = 30; // Check firewall every 30 seconds
    int snapshot_interval = 60; // Save snapshot every 60 seconds
	int route_recover_cooldown = 120; // Avoid frequent network restarts
    int last_snapshot = 0;
	time_t last_route_recover = 0;
	int last_fw_check_skipped = -1;
    
    while (1) {
        sleep(check_interval);

		int fw_check_skipped = (is_portal_auth_disabled() || is_bypass_mode()) ? 1 : 0;
		if (fw_check_skipped) {
			if (last_fw_check_skipped != 1) {
				debug(LOG_INFO, "Portal auth disabled or bypass mode, pause firewall integrity check");
			}
		} else {
			if (last_fw_check_skipped == 1) {
				debug(LOG_INFO, "Portal auth enabled and not bypass, resume firewall integrity check");
			}
			if (!fw_is_ready()) {
				debug(LOG_WARNING, "Firewall rules out of sync! Reconciling...");
				fw_reconcile();
			}
			/* Periodically check and age out timed-out authenticated clients locally */
			fw_check_client_timeouts();
        }
		last_fw_check_skipped = fw_check_skipped;

		if (!has_default_route_v4()) {
			time_t now = time(NULL);
			if (last_route_recover == 0 || (now - last_route_recover) >= route_recover_cooldown) {
				debug(LOG_WARNING, "Default route is missing, start recovery workflow");
				recover_default_route();
				last_route_recover = now;
			} else {
				debug(LOG_WARNING,
					  "Default route missing, skip recovery due cooldown (%d sec left)",
					  route_recover_cooldown - (int)(now - last_route_recover));
			}
		}
        
        last_snapshot += check_interval;
        if (last_snapshot >= snapshot_interval) {
            client_snapshot_save();
            last_snapshot = 0;
        }
    }
}

/** Remove all auth server firewall whitelist rules
 */
void
fw_clear_authservers(void)
{
	debug(LOG_DEBUG, "Clearing the authservers list");
#ifdef AW_FW3
	iptables_fw_clear_authservers();
#elif AW_FW4
	nft_fw_clear_authservers();
#endif
}

/** Add the necessary firewall rules to whitelist the authservers
 */
void
fw_set_authservers(void)
{
	debug(LOG_DEBUG, "Setting the authservers list");
#ifdef AW_FW3
	iptables_fw_set_authservers(NULL);
#elif AW_FW4
	nft_fw_set_authservers();
#endif
}

void
fw_clear_wildcard_domains_trusted(void)
{
	debug(LOG_DEBUG, "Clear wildcard trust domains list");
#ifdef AW_FW3
	iptables_fw_clear_ipset_domains_trusted();
#elif AW_FW4
	nft_fw_clear_wildcard_domains_trusted();
#endif
}

void
fw_set_wildcard_domains_trusted(void)
{
	debug(LOG_DEBUG, "Set wildcard trust domains list");
#ifdef AW_FW3
	iptables_fw_set_ipset_domains_trusted();
#elif AW_FW4
	nft_fw_set_wildcard_domains_trusted();
#endif
}

void
fw_add_wildcard_resolved_ip(const char *ip)
{
#ifdef AW_FW4
	nft_fw_add_wildcard_ip(ip);
#else
	(void)ip;
#endif
}

void
fw_refresh_inner_domains_trusted(void)
{
	debug(LOG_DEBUG, "Refresh inner trust domains list");
#ifdef AW_FW3
	iptables_fw_refresh_inner_domains_trusted();
#elif AW_FW4
	nft_fw_refresh_inner_domains_trusted();
#endif
}

void
fw_clear_inner_domains_trusted(void)
{
	debug(LOG_DEBUG, "Clear inner trust domains list");
#ifdef AW_FW3
	iptables_fw_clear_inner_domains_trusted();
#elif AW_FW4
	nft_fw_clear_inner_domains_trusted();
#endif
}

/**
 * @brief set inner trusted domains
 * 
 */ 
void
fw_set_inner_domains_trusted(void)
{
	debug(LOG_DEBUG, "Setting inner trust domains list");
#ifdef AW_FW3
	iptables_fw_set_inner_domains_trusted();
#elif AW_FW4
	nft_fw_set_inner_domains_trusted();
#endif
}


void
fw_refresh_user_domains_trusted(void)
{
	debug(LOG_DEBUG, "Refresh user trust domains list");
#ifdef AW_FW3
	iptables_fw_refresh_user_domains_trusted();
#elif AW_FW4
	nft_fw_refresh_user_domains_trusted();
#endif
}

void
fw_clear_user_domains_trusted(void)
{
	debug(LOG_DEBUG, "Clear user trust domains list");
#ifdef AW_FW3
	iptables_fw_clear_user_domains_trusted();
#elif AW_FW4
	nft_fw_clear_user_domains_trusted();
#endif
}

void
fw_set_user_domains_trusted(void)
{
	debug(LOG_DEBUG, "Setting user trust domains list");
#ifdef AW_FW3
	iptables_fw_set_user_domains_trusted();
#elif AW_FW4
	nft_fw_set_user_domains_trusted();
#endif
}

void
fw_set_trusted_maclist()
{
	debug(LOG_DEBUG, "Set trusted maclist");
#ifdef AW_FW3
	iptables_fw_set_trusted_maclist();
#elif AW_FW4
	nft_fw_set_trusted_maclist();
#endif
}

void
fw_clear_trusted_maclist()
{
	debug(LOG_DEBUG, "Clear trusted maclist");
#ifdef AW_FW3
	iptables_fw_clear_trusted_maclist();
#elif AW_FW4
	nft_fw_clear_trusted_maclist();
#endif
}



void
fw_set_untrusted_maclist()
{
	debug(LOG_DEBUG, "Set untrusted maclist");
#ifdef AW_FW3
	iptables_fw_set_untrusted_maclist();
#elif AW_FW4
	nft_fw_set_untrusted_maclist();
#endif
}

void
fw_clear_untrusted_maclist()
{
	debug(LOG_DEBUG, "Clear untrusted maclist");
#ifdef AW_FW3
	iptables_fw_clear_untrusted_maclist();
#elif AW_FW4
	nft_fw_clear_untrusted_maclist();
#endif
}

void
fw_set_mac_temporary(const char *mac, int which)
{
	debug(LOG_DEBUG, "Set trusted||untrusted mac [%s] temporary", mac);
#ifdef AW_FW3
	iptables_fw_set_mac_temporary(mac, which);
#elif AW_FW4
	nft_fw_set_mac_temporary(mac, which);
#endif
}

/** Remove the firewall rules
 * This is used when we do a clean shutdown of WiFiDog.
 * @return Return code of the fw.destroy script
 */
int
fw_destroy(void)
{
	close_icmp_socket();
	debug(LOG_DEBUG, "Removing Firewall rules");
#ifdef AW_FW3
	return iptables_fw_destroy();
#elif AW_FW4
	return nft_fw_destroy();
#else
	return 0;
#endif
}

/**
 * @brief According to auth server response, treating client's firewall rule
 * 
 */ 
static void
fw_client_operation(int operation, t_client *p1)
{
	switch(operation) {
	case AUTH_DENIED:
	case AUTH_VALIDATION_FAILED:
		fw_deny(p1);
		debug(LOG_DEBUG, "fw_client_operation deny");
		break;
	case AUTH_ALLOWED:
		fw_allow(p1, FW_MARK_KNOWN);
		debug(LOG_DEBUG, "fw_client_operation allow");
		break;
	default:
		break;
	}
}

/**
 * @brief According to auth server response, process client
 * 
 * @param authresponse Response result from auth server
 * @param p1 The client will be process. notice the p1 is duplicate client of connection list
 *           it can't be free here
 *  
 */ 
typedef struct {
	int apply;
	char ip4[INET6_ADDRSTRLEN];
	char ip6[INET6_ADDRSTRLEN];
	char mac[32];
} fw_qos_target_t;

static void
fw_capture_qos_target_locked(const t_authresponse *authresponse, const t_client *tmp_c,
                             fw_qos_target_t *qos)
{
	if (!authresponse->qos_present ||
	    (authresponse->qos_downrate_bps <= 0 && authresponse->qos_uprate_bps <= 0)) {
		return;
	}
	qos->apply = 1;
	if (tmp_c->ip) snprintf(qos->ip4, sizeof(qos->ip4), "%s", tmp_c->ip);
	if (tmp_c->ip6) snprintf(qos->ip6, sizeof(qos->ip6), "%s", tmp_c->ip6);
	if (tmp_c->mac) snprintf(qos->mac, sizeof(qos->mac), "%s", tmp_c->mac);
}

static void
fw_handle_auth_allowed_locked(const t_authresponse *authresponse, t_client *tmp_c,
                              t_client **dup_out, int *need_fw_op, int *op_code,
                              fw_qos_target_t *qos)
{
	if (tmp_c->fw_connection_state != FW_MARK_KNOWN) {
		debug(LOG_INFO, "%s - Access has changed to allowed, refreshing firewall and clearing counters",
		      tmp_c->ip);
		if (tmp_c->fw_connection_state != FW_MARK_PROBATION) {
			tmp_c->counters.incoming_bytes = 0;
			tmp_c->counters.outgoing_bytes = 0;
		} else {
			debug(LOG_INFO,
			      "%s - Skipped clearing counters after all, the user was previously in validation",
			      tmp_c->ip);
		}
		*dup_out = client_dup(tmp_c);
		tmp_c->fw_connection_state = FW_MARK_KNOWN;
		*need_fw_op = 1;
		*op_code = AUTH_ALLOWED;
	}
	/* counters_v2 may refresh channel QoS (only if explicit non-zero limits are provided) */
	fw_capture_qos_target_locked(authresponse, tmp_c, qos);
}

static void
fw_process_authcode_locked(const t_authresponse *authresponse, t_client *tmp_c,
                           t_client **dup_out, int *need_fw_op, int *op_code,
                           fw_qos_target_t *qos)
{
	switch (authresponse->authcode) {
	case AUTH_DENIED:
		debug(LOG_NOTICE, "%s - Denied. Removing client and firewall rules", tmp_c->ip);
		*dup_out = client_dup(tmp_c);
		client_list_delete(tmp_c);
		*need_fw_op = 1;
		*op_code = AUTH_DENIED;
		break;

	case AUTH_VALIDATION_FAILED:
		debug(LOG_NOTICE, "%s - Validation timeout, now denied. Removing client and firewall rules",
		      tmp_c->ip);
		*dup_out = client_dup(tmp_c);
		client_list_delete(tmp_c);
		*need_fw_op = 1;
		*op_code = AUTH_VALIDATION_FAILED;
		break;

	case AUTH_ALLOWED:
		fw_handle_auth_allowed_locked(authresponse, tmp_c, dup_out, need_fw_op, op_code, qos);
		break;

	case AUTH_VALIDATION:
		debug(LOG_INFO, "%s - User in validation period", tmp_c->ip);
		break;

	case AUTH_ERROR:
		debug(LOG_WARNING, "Error communicating with auth server - leaving %s as-is for now", tmp_c->ip);
		break;

	default:
		debug(LOG_ERR, "I do not know about authentication code %d", authresponse->authcode);
		break;
	}
}

static void
fw_apply_qos_unlocked(const t_authresponse *authresponse, const fw_qos_target_t *qos)
{
	if (!qos->apply) {
		return;
	}
	if (aw_bpf_qos_apply_client(qos->ip4[0] ? qos->ip4 : NULL,
				    qos->ip6[0] ? qos->ip6 : NULL,
				    authresponse->qos_downrate_bps,
				    authresponse->qos_uprate_bps) < 0) {
		debug(LOG_WARNING,
		      "bpf_qos apply failed on counters sync ip=%s mac=%s",
		      qos->ip4[0] ? qos->ip4 : "N/A",
		      qos->mac[0] ? qos->mac : "N/A");
	}
}

void
fw_client_process_from_authserver_response(t_authresponse *authresponse, t_client *p1)
{
	s_config *config = config_get_config();
	t_client *dup = NULL;
	int need_fw_op = 0;
	int op_code = 0;
	fw_qos_target_t qos;
	memset(&qos, 0, sizeof(qos));
	assert(p1 != NULL);

	LOCK_CLIENT_LIST();
	t_client *tmp_c = client_list_find_by_client_id(p1->id);
	if (!tmp_c) {
		UNLOCK_CLIENT_LIST();
		debug(LOG_NOTICE, "Client was already removed. Skipping auth processing");
		return;	   /* Next client please */
	}

	if (config->auth_servers) {
		fw_process_authcode_locked(authresponse, tmp_c, &dup, &need_fw_op, &op_code, &qos);
	}
	UNLOCK_CLIENT_LIST();

	if (need_fw_op && dup) {
		fw_client_operation(op_code, dup);
	}
	if (dup) {
		client_free_node(dup);
	}
	fw_apply_qos_unlocked(authresponse, &qos);
}

static const char *
get_gw_clients_counter(t_gateway_setting *gw_setting, t_client *worklist) 
{
    if (!gw_setting)
        return NULL;

    t_auth_serv *auth_server = get_auth_server();
    if (!auth_server) {
        debug(LOG_ERR, "Could not get auth server");
        return NULL;
    }

    json_object *obj = json_object_new_object();
    if (!obj) {
        debug(LOG_ERR, "Could not create json object");
        return NULL;
    }

    json_object_object_add(obj, "device_id", json_object_new_string(config_get_config()->device_id));
    json_object *gateway_array = json_object_new_array();
    if (!gateway_array) {
        debug(LOG_ERR, "Could not create json array");
        json_object_put(obj);
        return NULL;
    }

    while (gw_setting) {
        json_object *gw_obj = json_object_new_object();
        if (!gw_obj) {
            debug(LOG_ERR, "Could not create gw_obj for gateway %s", gw_setting->gw_id);
            gw_setting = gw_setting->next;
            continue;
        }
        json_object_object_add(gw_obj, "gw_id", json_object_new_string(gw_setting->gw_id));
		json_object_object_add(gw_obj, "gw_channel", json_object_new_string(gw_setting->gw_channel));
        json_object *client_array = json_object_new_array();
        if (!client_array) {
            debug(LOG_ERR, "Could not create json array");
            json_object_put(gw_obj);
            json_object_put(obj);
            return NULL;
        }

        t_client *p1 = NULL, *p2 = NULL;
        for (p1 = p2 = worklist; NULL != p1; p1 = p2) {
            p2 = p1->next;
            if (p1->gw_setting && p1->gw_setting != gw_setting) {
				debug(LOG_DEBUG, "client %s client gw_setting %lu not in gateway %s", 
					p1->ip, p1->gw_setting,   gw_setting->gw_id);
				continue;
			}

            json_object *clt = json_object_new_object();
            json_object_object_add(clt, "id", json_object_new_int64(p1->id));
            json_object_object_add(clt, "ip", json_object_new_string(p1->ip));
			json_object_object_add(clt, "ip6", json_object_new_string(p1->ip6 ? p1->ip6 : "N/A"));
            json_object_object_add(clt, "mac", json_object_new_string(p1->mac));
            json_object_object_add(clt, "token", json_object_new_string(p1->token));
            json_object_object_add(clt, "name", json_object_new_string(p1->name ? p1->name : "N/A"));
            json_object_object_add(clt, "incoming_bytes", json_object_new_int64(p1->counters.incoming_bytes));
            json_object_object_add(clt, "outgoing_bytes", json_object_new_int64(p1->counters.outgoing_bytes));
            json_object_object_add(clt, "incoming_rate", json_object_new_int64(p1->counters.incoming_rate));
            json_object_object_add(clt, "outgoing_rate", json_object_new_int64(p1->counters.outgoing_rate));
            json_object_object_add(clt, "incoming_packets", json_object_new_int64(p1->counters.incoming_packets));
            json_object_object_add(clt, "outgoing_packets", json_object_new_int64(p1->counters.outgoing_packets));
            json_object_object_add(clt, "incoming_bytes_v6", json_object_new_int64(p1->counters6.incoming_bytes));
            json_object_object_add(clt, "outgoing_bytes_v6", json_object_new_int64(p1->counters6.outgoing_bytes));
            json_object_object_add(clt, "incoming_rate_v6", json_object_new_int64(p1->counters6.incoming_rate));
            json_object_object_add(clt, "outgoing_rate_v6", json_object_new_int64(p1->counters6.outgoing_rate));
            json_object_object_add(clt, "incoming_packets_v6", json_object_new_int64(p1->counters6.incoming_packets));
            json_object_object_add(clt, "outgoing_packets_v6", json_object_new_int64(p1->counters6.outgoing_packets));
            json_object_object_add(clt, "first_login", json_object_new_int64(p1->first_login));
            json_object_object_add(clt, "is_online", json_object_new_boolean(p1->is_online));
            json_object_object_add(clt, "wired", json_object_new_boolean(p1->wired));
            json_object_array_add(client_array, clt);
        }

        json_object_object_add(gw_obj, "clients", client_array);
        json_object_array_add(gateway_array, gw_obj);
        gw_setting = gw_setting->next;
    }

    json_object_object_add(obj, "gateway", gateway_array);

    const char *json_str = json_object_to_json_string(obj);
    char *result = strdup(json_str);
    json_object_put(obj); // Free the JSON object

    return result;
}

char *
fw_build_counter_v2_payload(void)
{
	t_client *worklist = NULL;
	t_gateway_setting *gw_settings = get_gateway_settings();
	if (!gw_settings) {
		return NULL;
	}

	if (-1 == fw_counters_update()) {
		debug(LOG_ERR, "Could not get counters from firewall!");
		return NULL;
	}

	LOCK_CLIENT_LIST();
	g_online_clients = client_list_dup(&worklist);
	UNLOCK_CLIENT_LIST();

	const char *param = get_gw_clients_counter(gw_settings, worklist);
	client_list_destroy(worklist);
	return (char *)param;
}

void 
conntrack_flush(const char *ip)
{
#ifdef AW_VPP
#else
	debug(LOG_DEBUG, "Flush conntrack for ip [%s]", ip?ip:"all");
	char cmd[128] = {0};
	if (ip) {
		snprintf(cmd, sizeof(cmd), "conntrack -D -s %s", ip);
	} else {
		snprintf(cmd, sizeof(cmd), "conntrack -F");
	}
	execute(cmd, 0);
#endif
}

void
fw_add_trusted_mac(const char *mac, uint32_t timeout)
{
	debug(LOG_DEBUG, "Set trusted mac [%s] with timeout %d", mac, timeout);
#ifdef AW_FW3
	 iptables_fw_set_trusted_mac(mac);
#elif AW_FW4
	nft_fw_add_trusted_mac(mac, timeout);
#endif
}

void
fw_del_trusted_mac(const char *mac)
{
	debug(LOG_DEBUG, "Del trusted mac [%s]", mac);
#ifdef AW_FW3
	iptables_fw_del_trusted_mac(mac);
#elif AW_FW4
	nft_fw_del_trusted_mac(mac);
#endif
}

void
fw_update_trusted_mac(const char *mac, uint32_t timeout)
{
	debug(LOG_DEBUG, "Update trusted mac [%s] with timeout %d", mac, timeout);
#ifdef AW_FW3
	iptables_fw_update_trusted_mac(mac);
#elif AW_FW4
	nft_fw_update_trusted_mac(mac, timeout);
#endif
}

void
fw_add_anti_nat_permit_device(const char *mac)
{
	debug(LOG_DEBUG, "Add anti nat permit device [%s]", mac);
#ifdef AW_FW3
#elif AW_FW4
	nft_fw_add_anti_nat_permit(mac);
#endif
}

void
fw_del_anti_nat_permit_device(const char *mac)
{
	debug(LOG_DEBUG, "Del anti nat permit device [%s]", mac);
#ifdef AW_FW3
#elif AW_FW4
	nft_fw_del_anti_nat_permit(mac);
#endif
}

int
fw_counters_update()
{
	debug(LOG_DEBUG, "Update firewall counters");
#ifdef AW_FW3
	return iptables_fw_counters_update();
#elif AW_VPP
	return vpp_fw_counters_update();
#else
	return nft_fw_counters_update();
#endif
}
