
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <errno.h>
#include <string.h>
#include <pthread.h>
#include <sys/socket.h>

#include <unistd.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <fcntl.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netpacket/packet.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <netinet/if_ether.h>
#include <ifaddrs.h>

#include <json-c/json.h>

#include <dirent.h>
#include <linux/if_bridge.h>
#include <linux/rtnetlink.h>
#include <linux/neighbour.h>

#include "wd_util.h"
#include "gateway.h"
#include "commandline.h"
#include "client_list.h"
#include "conf.h"
#include "safe.h"
#include "util.h"
#include "debug.h"
#include "firewall.h"
#include "version.h"
#include "mqtt_thread.h"
#include "ws_thread.h"
#include "long_conn.h"

#define LOCK_GHBN() do { \
	debug(LOG_DEBUG, "Locking wd_gethostbyname()"); \
	pthread_mutex_lock(&ghbn_mutex); \
	debug(LOG_DEBUG, "wd_gethostbyname() locked"); \
} while (0)

#define UNLOCK_GHBN() do { \
	debug(LOG_DEBUG, "Unlocking wd_gethostbyname()"); \
	pthread_mutex_unlock(&ghbn_mutex); \
	debug(LOG_DEBUG, "wd_gethostbyname() unlocked"); \
} while (0)

#ifdef __ANDROID__
#define WD_SHELL_PATH "/system/bin/sh"
#else
#define WD_SHELL_PATH "/bin/sh"
#endif

extern time_t started_time;

/* Mutex to protect online/offline time variables for thread safety */
static pthread_mutex_t online_status_mutex = PTHREAD_MUTEX_INITIALIZER;

static time_t last_online_time = 0;
static time_t last_offline_time = 0;
static time_t last_auth_online_time = 0;
static time_t last_auth_offline_time = 0;

long served_this_session = 0;

/** @brief Mutex to protect gethostbyname since not reentrant */
static pthread_mutex_t ghbn_mutex = PTHREAD_MUTEX_INITIALIZER;

struct evdns_cb_param {
	struct event_base	*base;
	void	*data;
};

void
mark_online()
{
    pthread_mutex_lock(&online_status_mutex);
    int before = is_online();
    last_online_time = get_monotonic_time();
    int after = is_online();
    pthread_mutex_unlock(&online_status_mutex);
	
    if (before != after) {
        debug(LOG_INFO, "ONLINE status became %s", (after ? "ON" : "OFF"));
    }

}

void
mark_offline_time() 
{
    pthread_mutex_lock(&online_status_mutex);
    int before = is_online();
    last_offline_time = get_monotonic_time();
    int after = is_online();
    pthread_mutex_unlock(&online_status_mutex);
	
    if (before != after) {
        debug(LOG_INFO, "ONLINE status became %s", (after ? "ON" : "OFF"));
    }
}
 
void
mark_offline()
{
    pthread_mutex_lock(&online_status_mutex);
    int before = is_online();
    last_offline_time = get_monotonic_time();
    int after = is_online();
    pthread_mutex_unlock(&online_status_mutex);
		  
    if (before != after) {
        debug(LOG_INFO, "ONLINE status became %s", (after ? "ON" : "OFF"));
    }

    /* If we're offline it definately means the auth server is offline */
    mark_auth_offline();

}

int
is_online()
{
    if (get_mqtt_server() || get_ws_server()) {
        return long_conn_is_healthy();
    }

    if (last_online_time == 0 || (last_offline_time > last_online_time && (last_offline_time - last_online_time) >= (config_get_config()->checkinterval * 2 - 10))) {
        /* We're probably offline */
        return (0);
    } else {
        /* We're probably online */
        return (1);
    }
}

void
mark_auth_online()
{
    pthread_mutex_lock(&online_status_mutex);
    int before = is_auth_online();
    last_auth_online_time = get_monotonic_time();
    int after = is_auth_online();
    pthread_mutex_unlock(&online_status_mutex);

    if (before != after) {
        debug(LOG_INFO, "AUTH_ONLINE status became %s", (after ? "ON" : "OFF"));
    }

    /* If auth server is online it means we're definately online */
    mark_online();

}

void
mark_auth_offline()
{
    int before;
    int after;

    pthread_mutex_lock(&online_status_mutex);
    before = is_auth_online();
    last_auth_offline_time = get_monotonic_time();
    after = is_auth_online();
    pthread_mutex_unlock(&online_status_mutex);

    if (before != after) {
        debug(LOG_INFO, "AUTH_ONLINE status became %s", (after ? "ON" : "OFF"));
    }

}

int
is_auth_online()
{
	s_config *config = config_get_config();
	if (config->auth_server_mode == AUTH_MODE_LOCAL) {
		debug(LOG_DEBUG, "Auth server is in local mode, always returning online");
		return 1;
	}

	if (get_mqtt_server() || get_ws_server()) {
		return long_conn_is_healthy();
	}

	if (!is_online()) {
        /* If we're not online auth is definately not online :) */
        return (0);
    } else if ((last_auth_online_time == 0) || 
			   (last_auth_offline_time > last_auth_online_time && (last_auth_offline_time - last_auth_online_time) >= (config_get_config()->checkinterval * 2))) {
        /* Auth is  probably offline */
        return (0);
    } else {
        /* Auth is probably online */
        return (1);
    }
}

char *
get_aw_uptime(void)
{
	// according to stared_time to calculate uptime of apfree wifidog
	time_t uptime = time(NULL) - started_time;
	unsigned int days = 0, hours = 0, minutes = 0, seconds = 0;
	unsigned int total_seconds = (unsigned int)uptime;
	debug(LOG_DEBUG, "uptime: %d", total_seconds);
	days = total_seconds / (24 * 60 * 60);
	total_seconds %= (24 * 60 * 60);
	hours = total_seconds / (60 * 60);
	total_seconds %= (60 * 60);
	minutes = total_seconds / 60;
	seconds = total_seconds % 60;
	char wifidog_uptime[128] = {0};
	snprintf(wifidog_uptime, 128, "%dD %dH %dM %dS", days, hours, minutes, seconds);
	return safe_strdup(wifidog_uptime);
}

/**
 * @brief Generates a detailed status report of the apfree wifidog system
 * 
 * This function creates a comprehensive text report including:
 * - WiFiDog version
 * - System uptime
 * - Restart status
 * - Internet and auth server connectivity status
 * - Number of clients served
 * - Currently connected clients with their details:
 *   - IP and MAC addresses
 *   - Authentication tokens
 *   - Login times
 *   - Data transfer statistics
 * - Offline client information
 * - Trusted MAC addresses
 * - Authentication server details
 *
 * The status information is built using an evbuffer and converted to a string.
 *
 * @return A dynamically allocated string containing the status report.
 *         The caller is responsible for freeing this memory.
 * @note The returned string must be freed by the caller using free()
 */
/*
 * @return A string containing human-readable status text. MUST BE free()d by caller
 */
char *
get_status_text()
{
	struct evbuffer *evb = evbuffer_new();
	s_config *config;
	t_auth_serv *auth_server;
	t_client *sublist, *current;
	int count, active_count;
	t_trusted_mac *p;
	t_offline_client *oc_list;
	char *status_text;
	char *aw_uptime = get_aw_uptime();

	evbuffer_add_printf(evb, "apfree wifidog status\n\n");

	// === 基本系统信息 ===
	evbuffer_add_printf(evb, "Version: " VERSION "\n");
	evbuffer_add_printf(evb, "Uptime: %s\n", aw_uptime);
	free(aw_uptime);
	evbuffer_add_printf(evb, "Has been restarted: %s%s%d%s\n", 
		restart_orig_pid ? "yes (from PID " : "no ",
		restart_orig_pid ? "" : "",
		restart_orig_pid,
		restart_orig_pid ? ")" : "");

	// === 运行模式和配置状态 ===
	config = config_get_config();
	LOCK_CONFIG();
	
	evbuffer_add_printf(evb, "Auth Server Mode: %s\n", 
		is_local_auth_mode() ? "Local" : 
		is_bypass_mode() ? "Bypass" : "Cloud");
	
	evbuffer_add_printf(evb, "Portal Auth: %s\n", 
		is_portal_auth_disabled() ? "Disabled" : "Enabled");
	
	evbuffer_add_printf(evb, "Bypass Mode: %s\n", 
		is_bypass_mode() ? "Yes" : "No");
	
	evbuffer_add_printf(evb, "Gateway Port: %d\n", config->gw_port);
	evbuffer_add_printf(evb, "HTTPS Port: %d\n", config->gw_https_port);
	evbuffer_add_printf(evb, "Check Interval: %d seconds\n", config->checkinterval);
	evbuffer_add_printf(evb, "Client Timeout: %d seconds\n", config->clienttimeout);
	
	// === 网络和连接状态 ===
	evbuffer_add_printf(evb, "Internet Connectivity: %s\n", (is_online()? "yes" : "no"));
	evbuffer_add_printf(evb, "Auth server reachable: %s\n", (is_auth_online()? "yes" : "no"));
	
	// === 网关设置信息 ===
	t_gateway_setting *gw_settings = get_gateway_settings();
	if (gw_settings) {
		evbuffer_add_printf(evb, "Gateway Settings:\n");
		while (gw_settings) {
			evbuffer_add_printf(evb, "  Interface: %s\n", 
				gw_settings->gw_interface ? gw_settings->gw_interface : "N/A");
			evbuffer_add_printf(evb, "  Gateway ID: %s\n", 
				gw_settings->gw_id ? gw_settings->gw_id : "N/A");
			evbuffer_add_printf(evb, "  IPv4 Address: %s\n", 
				gw_settings->gw_address_v4 ? gw_settings->gw_address_v4 : "N/A");
			evbuffer_add_printf(evb, "  IPv6 Address: %s\n", 
				gw_settings->gw_address_v6 ? gw_settings->gw_address_v6 : "N/A");
			evbuffer_add_printf(evb, "  Channel: %s\n", 
				gw_settings->gw_channel ? gw_settings->gw_channel : "N/A");
			gw_settings = gw_settings->next;
			if (gw_settings) evbuffer_add_printf(evb, "  ---\n");
		}
	}
	
	// === 系统资源信息 ===
	struct sys_info info;
	memset(&info, 0, sizeof(info));
	get_sys_info(&info);
	
	evbuffer_add_printf(evb, "System Resources:\n");
	evbuffer_add_printf(evb, "  System Uptime: %lu seconds\n", info.sys_uptime);
	evbuffer_add_printf(evb, "  Free Memory: %u KB\n", info.sys_memfree);
	evbuffer_add_printf(evb, "  Load Average: %.2f\n", info.sys_load);
	evbuffer_add_printf(evb, "  CPU Usage: %.2f%%\n", info.cpu_usage);
	if (info.cpu_temp > 0) {
		evbuffer_add_printf(evb, "  CPU Temperature: %d°C\n", info.cpu_temp);
	}
	evbuffer_add_printf(evb, "  Netfilter Conntrack: %lu\n", info.nf_conntrack_count);
	
	// === 防火墙和eBPF状态 ===
	evbuffer_add_printf(evb, "Firewall Status:\n");
	evbuffer_add_printf(evb, "  FW4 Enabled: %s\n", config->fw4_enable ? "Yes" : "No");
	evbuffer_add_printf(evb, "  Anti-NAT Enabled: %s\n", config->enable_anti_nat ? "Yes" : "No");
	evbuffer_add_printf(evb, "  Del Conntrack: %s\n", config->enable_del_conntrack ? "Yes" : "No");
	
	// === WebSocket 和 MQTT 状态 ===
	t_ws_server *ws_server = get_ws_server();
	if (ws_server) {
		evbuffer_add_printf(evb, "WebSocket Server:\n");
		evbuffer_add_printf(evb, "  Host: %s\n", ws_server->hostname ? ws_server->hostname : "N/A");
		evbuffer_add_printf(evb, "  Port: %d\n", ws_server->port);
		evbuffer_add_printf(evb, "  Path: %s\n", ws_server->path ? ws_server->path : "N/A");
		evbuffer_add_printf(evb, "  SSL: %s\n", ws_server->use_ssl ? "Yes" : "No");
		evbuffer_add_printf(evb, "  Connected: %s\n", ws_is_connected() ? "yes" : "no");
	}
	
	t_mqtt_server *mqtt_server = get_mqtt_server();
	if (mqtt_server) {
		evbuffer_add_printf(evb, "MQTT Server:\n");
		evbuffer_add_printf(evb, "  Host: %s\n", mqtt_server->hostname ? mqtt_server->hostname : "N/A");
		evbuffer_add_printf(evb, "  Port: %d\n", mqtt_server->port);
		evbuffer_add_printf(evb, "  Username: %s\n", mqtt_server->username ? mqtt_server->username : "N/A");
		evbuffer_add_printf(evb, "  Connected: %s\n", mqtt_is_connected() ? "yes" : "no");
	}
	
	UNLOCK_CONFIG();
	
	// === 客户端统计 ===
	evbuffer_add_printf(evb, "Clients served this session: %lu\n\n", served_this_session);

	LOCK_CLIENT_LIST();
	count = client_list_dup(&sublist);
	UNLOCK_CLIENT_LIST();

	current = sublist;
	evbuffer_add_printf(evb, "%d clients connected.\n", count);

	count = 1;
	active_count = 0;
	while (current != NULL) {
		evbuffer_add_printf(evb, "\nClient %d status [%d]\n", count, current->is_online);
		evbuffer_add_printf(evb, "  IP: %s\n", current->ip?current->ip:"N/A");
		evbuffer_add_printf(evb, "  IP6: %s\n", current->ip6?current->ip6:"N/A");
		evbuffer_add_printf(evb, "  MAC: %s\n", current->mac?current->mac:"N/A");
		evbuffer_add_printf(evb, "  Token: %s\n", current->token?current->token:"N/A");
		evbuffer_add_printf(evb, "  First Login: %lld\n", (long long)current->first_login);
		long long last_activity = (long long)((current->counters6.last_updated > current->counters.last_updated)
			? current->counters6.last_updated : current->counters.last_updated);
		evbuffer_add_printf(evb, "  Online Time: %lld\n", (long long)(time(NULL) - current->first_login));
		evbuffer_add_printf(evb, "  Last Activity: %lld\n", last_activity);
		evbuffer_add_printf(evb, "  Name: %s\n", current->name?current->name:"N/A");
		evbuffer_add_printf(evb, "  Wired: %d\n", current->wired);
		evbuffer_add_printf(evb, "  Download Bytes: %lld\n", (long long)current->counters.incoming_bytes);
		evbuffer_add_printf(evb, "  Upload Bytes: %lld\n", (long long)current->counters.outgoing_bytes);
		evbuffer_add_printf(evb, "  Download Bytes v6: %lld\n", (long long)current->counters6.incoming_bytes);
		evbuffer_add_printf(evb, "  Upload Bytes v6: %lld\n", (long long)current->counters6.outgoing_bytes);
		evbuffer_add_printf(evb, "  Incoming Rate: %lld\n", (long long)current->counters.incoming_rate);
		evbuffer_add_printf(evb, "  Outgoing Rate: %lld\n", (long long)current->counters.outgoing_rate);
		evbuffer_add_printf(evb, "  Incoming Rate v6: %lld\n", (long long)current->counters6.incoming_rate);
		evbuffer_add_printf(evb, "  Outgoing Rate v6: %lld\n", (long long)current->counters6.outgoing_rate);
		evbuffer_add_printf(evb, "  Incoming Packets: %lld\n", (long long)current->counters.incoming_packets);
		evbuffer_add_printf(evb, "  Outgoing Packets: %lld\n", (long long)current->counters.outgoing_packets);
		evbuffer_add_printf(evb, "  Incoming Packets v6: %lld\n", (long long)current->counters6.incoming_packets);
		evbuffer_add_printf(evb, "  Outgoing Packets v6: %lld\n", (long long)current->counters6.outgoing_packets);
		evbuffer_add_printf(evb, "  GW ID: %s\n", current->gw_setting && current->gw_setting->gw_id ? current->gw_setting->gw_id : "N/A");
		evbuffer_add_printf(evb, "  GW Channel: %s\n", current->gw_setting && current->gw_setting->gw_channel ? current->gw_setting->gw_channel : "N/A");
		count++;
		if(current->is_online)
			active_count++;
		current = current->next;
	}

	client_list_destroy(sublist);

	evbuffer_add_printf(evb, "%d client %d active.\n", count-1, active_count);

	LOCK_OFFLINE_CLIENT_LIST();
	evbuffer_add_printf(evb, "%d clients unconnected.\n", offline_client_number());
	oc_list = client_get_first_offline_client();
	while(oc_list != NULL) {    
		evbuffer_add_printf(evb, "  IP: %s MAC: %s Last Login: %lld Hit Counts: %d Client Type: %d Temp Passed: %d\n", 
			oc_list->ip, oc_list->mac, (long long)oc_list->last_login,
			oc_list->hit_counts, oc_list->client_type, oc_list->temp_passed);
		oc_list = oc_list->next;
	}
	UNLOCK_OFFLINE_CLIENT_LIST();

	config = config_get_config();

	LOCK_CONFIG();

	if (config->trustedmaclist != NULL) {
		evbuffer_add_printf(evb, "\nTrusted MAC addresses:\n");
		for (p = config->trustedmaclist; p != NULL; p = p->next) {
			evbuffer_add_printf(evb, "  %s\n", p->mac);
		}
	}

	evbuffer_add_printf(evb, "\nAuthentication servers:\n");
	for (auth_server = config->auth_servers; auth_server != NULL; auth_server = auth_server->next) {
		evbuffer_add_printf(evb, "  Host: %s (%s)\n", 
			auth_server->authserv_hostname, auth_server->last_ip);
	}

	UNLOCK_CONFIG();

	status_text = evb_2_string(evb, NULL);
	evbuffer_free(evb);
	return status_text;
}

char *
get_client_status_json()
{
	struct json_object *jstatus = json_object_new_object();
	t_client *sublist = NULL, *current = NULL;
	int count = 0, active_count = 0;

	LOCK_CLIENT_LIST();
	count = client_list_dup(&sublist);
	UNLOCK_CLIENT_LIST();

	current = sublist;
	struct json_object *jclients = NULL;
	while (current != NULL) {
		if (!jclients)
			jclients = json_object_new_array();
		struct json_object *jclient = json_object_new_object();
		json_object_object_add(jclient, "status", json_object_new_int(current->is_online));
		json_object_object_add(jclient, "ip", json_object_new_string(current->ip ? current->ip : "N/A"));
		json_object_object_add(jclient, "ip6", json_object_new_string(current->ip6 ? current->ip6 : "N/A"));
		json_object_object_add(jclient, "mac", json_object_new_string(current->mac ? current->mac : "N/A"));
		json_object_object_add(jclient, "token", json_object_new_string(current->token ? current->token : "N/A"));
		json_object_object_add(jclient, "name", 
			json_object_new_string(current->name ? current->name : "N/A"));
		json_object_object_add(jclient, "first_login", json_object_new_int64(current->first_login));
		json_object_object_add(jclient, "online_time", 
			json_object_new_int64(time(NULL) - current->first_login));
		long long jlast_activity = (long long)((current->counters6.last_updated > current->counters.last_updated)
			? current->counters6.last_updated : current->counters.last_updated);
		json_object_object_add(jclient, "last_activity", json_object_new_int64(jlast_activity));
		struct json_object *jtraffic = json_object_new_object();
		json_object_object_add(jtraffic, "download_bytes", 
			json_object_new_int64(current->counters.incoming_bytes));
		json_object_object_add(jtraffic, "upload_bytes",
			json_object_new_int64(current->counters.outgoing_bytes));
		json_object_object_add(jtraffic, "download_bytes_v6", 
			json_object_new_int64(current->counters6.incoming_bytes));
		json_object_object_add(jtraffic, "upload_bytes_v6",
			json_object_new_int64(current->counters6.outgoing_bytes));
		json_object_object_add(jtraffic, "incoming_rate", 
			json_object_new_int64(current->counters.incoming_rate));
		json_object_object_add(jtraffic, "outgoing_rate",
			json_object_new_int64(current->counters.outgoing_rate));
		json_object_object_add(jtraffic, "incoming_rate_v6",
			json_object_new_int64(current->counters6.incoming_rate));
		json_object_object_add(jtraffic, "outgoing_rate_v6",
			json_object_new_int64(current->counters6.outgoing_rate));
		json_object_object_add(jtraffic, "incoming_packets",
			json_object_new_int64(current->counters.incoming_packets));
		json_object_object_add(jtraffic, "outgoing_packets",
			json_object_new_int64(current->counters.outgoing_packets));
		json_object_object_add(jtraffic, "incoming_packets_v6",
			json_object_new_int64(current->counters6.incoming_packets));	
		json_object_object_add(jtraffic, "outgoing_packets_v6",
			json_object_new_int64(current->counters6.outgoing_packets));
		/* Attach traffic object to client JSON */
		json_object_object_add(jclient, "traffic", jtraffic);
		json_object_object_add(jclient, "wired", json_object_new_int(current->wired));
		json_object_object_add(jclient, "gw_id",
			json_object_new_string(
				current->gw_setting && current->gw_setting->gw_id
					? current->gw_setting->gw_id
					: "N/A"));
		json_object_object_add(jclient, "gw_channel",
			json_object_new_string(current->gw_setting && current->gw_setting->gw_channel
				? current->gw_setting->gw_channel
				: "N/A"));

		json_object_array_add(jclients, jclient);

		if(current->is_online)
			active_count++;
		current = current->next;
	}

	client_list_destroy(sublist);
	if (jclients)
		json_object_object_add(jstatus, "clients", jclients);

	json_object_object_add(jstatus, "online_client_count", json_object_new_int(count));
	json_object_object_add(jstatus, "active_client_count", json_object_new_int(active_count));
	char *retStr = safe_strdup(json_object_to_json_string(jstatus));
	json_object_put(jstatus);
	return retStr;
}

char *
get_auth_status_json()
{
	struct json_object *jstatus = json_object_new_object();
	t_auth_serv *auth_server;
	s_config *config = config_get_config();

	json_object_object_add(jstatus, "auth_online", json_object_new_int(is_auth_online()));

	struct json_object *jauth_servers = json_object_new_array();
	for (auth_server = config->auth_servers; auth_server != NULL; auth_server = auth_server->next) {
		struct json_object *jauth_server = json_object_new_object();
		json_object_object_add(jauth_server, "host", json_object_new_string(auth_server->authserv_hostname));
		json_object_object_add(jauth_server, "ip", json_object_new_string(auth_server->last_ip));
		json_object_array_add(jauth_servers, jauth_server);
	}

	json_object_object_add(jstatus, "auth_servers", jauth_servers);
	char *retStr = safe_strdup(json_object_to_json_string(jstatus));
	json_object_put(jstatus);
	return retStr;
}

char *
get_wifidogx_json()
{
	struct json_object *jstatus = json_object_new_object();
	// wifidogx's uptime
	time_t uptime = time(NULL) - started_time;

	json_object_object_add(jstatus, "uptime", json_object_new_int64(uptime));
	json_object_object_add(jstatus, "is_internet_connected", json_object_new_int(is_online()));
	json_object_object_add(jstatus, "is_auth_server_connected", json_object_new_int(is_auth_online()));
	json_object_object_add(jstatus, "is_mqtt_connected", json_object_new_int(mqtt_is_connected()));
	json_object_object_add(jstatus, "is_websocket_connected", json_object_new_int(ws_is_connected()));
	json_object_object_add(jstatus, "wifidogx_version", json_object_new_string(VERSION));
	json_object_object_add(jstatus, "auth_server_mode", json_object_new_int(config_get_config()->auth_server_mode));

	char *retStr = safe_strdup(json_object_to_json_string(jstatus));
	json_object_put(jstatus);
	return retStr;
}


/**
 * @brief Get serialized string of trusted IP addresses from the iplist domain
 *   
 * This function retrieves the list of trusted IP addresses stored under the special 
 * "iplist" domain in the domain_trusted configuration and serializes them into a 
 * comma-separated string.
 *
 * @return A newly allocated string containing comma-separated IP addresses,
 *         NULL if no IPs are found or on error.
 *         The caller is responsible for freeing the returned string.
 */
char *
get_serialize_iplist()
{
	s_config *config = config_get_config();
	t_domain_trusted *domain_trusted = NULL;
	t_ip_trusted *iplist = NULL;
	struct evbuffer *evb = NULL;
	int first_ip = 1;

	if (!config || !config->domains_trusted) {
		return NULL;
	}

	LOCK_DOMAIN();

	// Find the special "iplist" domain entry
	for (domain_trusted = config->domains_trusted; 
		 domain_trusted != NULL; 
		 domain_trusted = domain_trusted->next) {
		if (strcmp(domain_trusted->domain, "iplist") == 0) {
			break;
		}
	}

	if (!domain_trusted || !domain_trusted->ips_trusted) {
		UNLOCK_DOMAIN();
		debug(LOG_DEBUG, "No iplist found");
		return NULL;
	}

	evb = evbuffer_new();
	if (!evb) {
		UNLOCK_DOMAIN();
		return NULL;
	}

	// Build comma-separated string of IP addresses 
	for (iplist = domain_trusted->ips_trusted; iplist != NULL; iplist = iplist->next) {
		if (first_ip) {
			evbuffer_add_printf(evb, "%s", iplist->ip);
			first_ip = 0;
		} else {
			evbuffer_add_printf(evb, ",%s", iplist->ip);
		}
	}

	UNLOCK_DOMAIN();

	char *retStr = evb_2_string(evb, NULL);
	evbuffer_free(evb);
	return retStr;
}

/**
 * @brief Serializes trusted domains into a comma-separated string
 *
 * This function gets the list of trusted domains from the configuration
 * and serializes them into a comma-separated string. It skips the special
 * "iplist" domain entry.
 *
 * @return A newly allocated string containing comma-separated domain names,
 *         NULL if no domains are found or on error.
 *         The caller is responsible for freeing the returned string.
 */
char *
get_serialize_trusted_domains()
{
	s_config *config = config_get_config();
	t_domain_trusted *domain_trusted = NULL;
	struct evbuffer *evb = NULL;
	int first_domain = 1;

	if (!config || !config->domains_trusted) {
		return NULL;
	}

	evb = evbuffer_new();
	if (!evb) {
		return NULL;
	}

	LOCK_DOMAIN();

	// Build comma-separated string of domain names
	for (domain_trusted = config->domains_trusted; 
		 domain_trusted != NULL; 
		 domain_trusted = domain_trusted->next) {
		
		// Skip special iplist domain
		if (strcmp(domain_trusted->domain, "iplist") == 0) {
			continue;
		}

		if (first_domain) {
			evbuffer_add_printf(evb, "%s", domain_trusted->domain);
			first_domain = 0;
		} else {
			evbuffer_add_printf(evb, ",%s", domain_trusted->domain);
		}
	}

	UNLOCK_DOMAIN();

	char *retStr = evb_2_string(evb, NULL); 
	evbuffer_free(evb);
	return retStr;
}

/**
 * @brief Serialize trusted pan domains into a comma-separated string
 * 
 * This function gets all trusted pan domains from the configuration and 
 * serializes them into a comma-separated string format.
 *
 * @return A newly allocated string containing comma-separated domain names.
 *         NULL if no pan domains exist or on error. 
 *         The caller is responsible for freeing the returned string.
 */
char *
get_serialize_trusted_wildcard_domains()
{
	s_config *config = config_get_config();
	t_domain_trusted *domain_trusted = NULL;
	struct evbuffer *evb = NULL;
	int first_domain = 1;

	if (!config || !config->wildcard_domains_trusted) {
		return NULL;
	}

	evb = evbuffer_new();
	if (!evb) {
		return NULL;
	}

	LOCK_DOMAIN();

	// Build comma-separated string of domain names
	for (domain_trusted = config->wildcard_domains_trusted; 
		 domain_trusted != NULL; 
		 domain_trusted = domain_trusted->next) {
		
		if (first_domain) {
			evbuffer_add_printf(evb, "%s", domain_trusted->domain);
			first_domain = 0;
		} else {
			evbuffer_add_printf(evb, ",%s", domain_trusted->domain);
		}
	}

	UNLOCK_DOMAIN();

	char *retStr = evb_2_string(evb, NULL);
	evbuffer_free(evb);
	return first_domain ? NULL : retStr;
}

/**
 * @brief Get serialized string of trusted pan domains
 *
 * This function retrieves the list of trusted pan domains from the configuration 
 * and serializes them into a comma-separated string format.
 *
 * @return A newly allocated string containing comma-separated domain names,
 *         NULL if no pan domains exist or on error.
 *         The caller is responsible for freeing the returned string.
 */
char *
mqtt_get_trusted_wildcard_domains_text()
{
	s_config *config = config_get_config();
	t_domain_trusted *domain_trusted = NULL;
	struct evbuffer *evb = NULL;
	int first = 1;

	if (!config || !config->wildcard_domains_trusted) {
		return NULL;
	}

	evb = evbuffer_new();
	if (!evb) {
		return NULL;
	}

	LOCK_DOMAIN();

	// Build comma-separated string of domain names
	for (domain_trusted = config->wildcard_domains_trusted; 
		 domain_trusted != NULL; 
		 domain_trusted = domain_trusted->next) {
		
		if (first) {
			evbuffer_add_printf(evb, "%s", domain_trusted->domain);
			first = 0;
		} else {
			evbuffer_add_printf(evb, ",%s", domain_trusted->domain);
		}
	}

	UNLOCK_DOMAIN();

	char *retStr = evb_2_string(evb, NULL);
	evbuffer_free(evb);
	return first ? NULL : retStr;
}

/**
 * @brief Get JSON formatted string containing trusted domains and their IP addresses
 * 
 * This function retrieves all trusted domains and their associated IP addresses from
 * the configuration and formats them as a JSON array. Each domain is represented as
 * an object with the domain name as key and comma-separated IP list as value.
 *
 * @return A newly allocated string containing the JSON array, or NULL if no trusted
 *         domains exist. The caller must free this string.
 */
char *
mqtt_get_trusted_domains_text()
{
	s_config *config = config_get_config();
	if (config->domains_trusted == NULL)
		return NULL;

	struct json_object *jarray = json_object_new_array();
	
	LOCK_DOMAIN();
	
	for (t_domain_trusted *domain = config->domains_trusted; domain != NULL; domain = domain->next) {
		struct evbuffer *evb = evbuffer_new();
		int first = 1;
		struct json_object *jobj = json_object_new_object();
		
		// Build comma-separated IP list
		for (t_ip_trusted *ip = domain->ips_trusted; ip != NULL; ip = ip->next) {
			if (first) {
				evbuffer_add_printf(evb, "%s", ip->ip);
				first = 0;
			} else {
				evbuffer_add_printf(evb, ",%s", ip->ip);
			}
		}

		// Get IP list as string
		char *iplist = evb_2_string(evb, NULL);
		evbuffer_free(evb);

		// Add domain and its IPs to JSON object
		json_object_object_add(jobj, domain->domain, 
			json_object_new_string(first ? "NULL" : iplist));
		json_object_array_add(jarray, jobj);
		
		if (iplist)
			free(iplist);
	}
	
	UNLOCK_DOMAIN();

	char *retStr = safe_strdup(json_object_to_json_string(jarray));
	json_object_put(jarray);

	return retStr;
}

/**
 * @brief Get JSON formatted string containing IP addresses from the iplist domain
 * 
 * This function looks for a special domain named "iplist" in the trusted domains
 * configuration and returns its IP addresses as a JSON array with a single object.
 * The IPs are formatted as a comma-separated string.
 *
 * @return A newly allocated string containing the JSON array, or NULL if no iplist
 *         domain exists. The caller must free this string.
 */
char *
mqtt_get_trusted_iplist_text()
{
	s_config *config = config_get_config();
	if (config->domains_trusted == NULL)
		return NULL;

	t_domain_trusted *domain = NULL;
	
	LOCK_DOMAIN();
	
	// Find the special "iplist" domain
	for (domain = config->domains_trusted; 
		 domain != NULL && strcmp(domain->domain, "iplist") != 0; 
		 domain = domain->next);

	if (domain == NULL) {
		UNLOCK_DOMAIN();
		return NULL;
	}

	struct evbuffer *evb = evbuffer_new();
	int first = 1;

	// Build comma-separated IP list
	for (t_ip_trusted *ip = domain->ips_trusted; ip != NULL; ip = ip->next) {
		if (first) {
			evbuffer_add_printf(evb, "%s", ip->ip);
			first = 0;
		} else {
			evbuffer_add_printf(evb, ",%s", ip->ip);
		}
	}

	// Create JSON structure
	char *iplist = evb_2_string(evb, NULL);
	struct json_object *jobj = json_object_new_object();
	struct json_object *jarray = json_object_new_array();
	json_object_object_add(jobj, domain->domain,
		json_object_new_string(first ? "NULL" : iplist));
	json_object_array_add(jarray, jobj);

	evbuffer_free(evb);
	if (iplist)
		free(iplist);

	UNLOCK_DOMAIN();

	char *retStr = safe_strdup(json_object_to_json_string(jarray));
	json_object_put(jarray);

	return retStr;
}

/**
 * @brief Get a formatted text representation of trusted domains and their IP addresses
 *
 * This function retrieves the list of trusted domains from the configuration and
 * formats them as a text string. For each domain, it includes:
 * - The domain name
 * - All associated IP addresses
 *
 * The output is formatted with newlines and indentation for readability.
 *
 * @return Newly allocated string containing the formatted domains and IPs.
 *         Must be freed by caller using free().
 *         Returns NULL if no trusted domains exist or on memory allocation failure.
 */
char *
get_trusted_domains_text(void)
{
	struct evbuffer *evb = evbuffer_new();
	if (!evb) {
		return NULL;
	}

	s_config *config = config_get_config();
	if (!config || !config->domains_trusted) {
		evbuffer_free(evb);
		return NULL;
	}

	t_domain_trusted *domain_trusted;
	t_ip_trusted *ip_trusted;

	evbuffer_add_printf(evb, "\nTrusted domains and its ip:\n");

	LOCK_DOMAIN();

	for (domain_trusted = config->domains_trusted; domain_trusted != NULL; domain_trusted = domain_trusted->next) {
		evbuffer_add_printf(evb, "\nDomain: %s\n", domain_trusted->domain);
		
		for (ip_trusted = domain_trusted->ips_trusted; ip_trusted != NULL; ip_trusted = ip_trusted->next) {
			evbuffer_add_printf(evb, "  %s\n", ip_trusted->ip);
		}
	}

	UNLOCK_DOMAIN();

	char *result = evb_2_string(evb, NULL);
	evbuffer_free(evb);
	return result;
}

/**
 * @brief Gets a text representation of trusted pan domains and their IP addresses
 *
 * This function formats a string containing all trusted pan (wildcard) domains 
 * and their associated IP addresses from the configuration. For each domain:
 * - Lists the domain name
 * - If the domain has associated IPs, lists each IP address indented
 * - Otherwise just shows the domain name
 * 
 * The output is formatted with newlines and indentation for readability.
 *
 * @return A newly allocated string containing the formatted domains and IPs.
 *         Must be freed by caller using free().
 *         Returns NULL if no trusted pan domains exist or on memory allocation failure.
 */
char *
get_trusted_wildcard_domains_text(void)
{
	struct evbuffer *evb = evbuffer_new();
	if (!evb) {
		return NULL;
	}

	s_config *config = config_get_config();
	if (!config || !config->wildcard_domains_trusted) {
		evbuffer_free(evb);
		return NULL;
	}

	evbuffer_add_printf(evb, "\nTrusted wildcard domains:\n");

	LOCK_DOMAIN();

	t_domain_trusted *domain_trusted;
	for (domain_trusted = config->wildcard_domains_trusted; 
		 domain_trusted != NULL; 
		 domain_trusted = domain_trusted->next) {
		
		evbuffer_add_printf(evb, " %s ", domain_trusted->domain);
		
		t_ip_trusted *ip_trusted = domain_trusted->ips_trusted;
		if (ip_trusted) {
			evbuffer_add_printf(evb, "with ip:\n");
			for (; ip_trusted != NULL; ip_trusted = ip_trusted->next) {
				char ip[INET_ADDRSTRLEN] = {0};
				inet_ntop(AF_INET, &ip_trusted->uip, ip, INET_ADDRSTRLEN);
				evbuffer_add_printf(evb, "  %s\n", ip);
			}
		} else {
			evbuffer_add_printf(evb, "\n");
		}
	}

	UNLOCK_DOMAIN();

	char *result = evb_2_string(evb, NULL);
	evbuffer_free(evb);
	return result;
}

/**
 * @brief Get serialized MAC address list for MQTT messaging
 * 
 * @param which Type of MAC list to serialize (TRUSTED_MAC, UNTRUSTED_MAC, etc)
 * @return Newly allocated string containing comma-separated MAC addresses,
 *         NULL if list is empty. Caller must free the returned string.
 */
char *
mqtt_get_serialize_maclist(int which) 
{
	return get_serialize_maclist(which);
}

/**
 * @brief Serialize a MAC address list into a comma-separated string
 *
 * This function takes a type of MAC list (trusted, untrusted, etc) and
 * creates a comma-separated string of all MAC addresses in that list.
 * Used for exporting MAC lists in a compact format.
 *
 * @param which Type of MAC list to serialize:
 *        TRUSTED_MAC - Global trusted MAC list
 *        UNTRUSTED_MAC - MAC blacklist
 * @return Newly allocated string with comma-separated MACs, NULL if list empty
 *         Caller must free the returned string
 */
char * 
get_serialize_maclist(int which)
{
	s_config *config = config_get_config();
	t_trusted_mac *maclist = NULL;
	struct evbuffer *evb = NULL;
	char *retstr = NULL;
	int first = 1;

	// Get the requested MAC list
	switch(which) {
		case TRUSTED_MAC:
			maclist = config->trustedmaclist;
			break; 
		case UNTRUSTED_MAC:
			maclist = config->mac_blacklist;
			break;
		default:
			return NULL;
	}

	if (!maclist) {
		return NULL;
	}

	evb = evbuffer_new();
	if (!evb) {
		return NULL;
	}

	LOCK_CONFIG();

	// Build comma-separated list
	while (maclist) {
		if (first) {
			evbuffer_add_printf(evb, "%s", maclist->mac);
			first = 0;
		} else {
			evbuffer_add_printf(evb, ",%s", maclist->mac);
		}
		maclist = maclist->next;
	}

	UNLOCK_CONFIG();

	if (!first) { // If we added any MACs
		retstr = evb_2_string(evb, NULL);
	}

	evbuffer_free(evb);
	return retstr;
}

/**
 * @brief Get formatted text representation of a MAC address list
 *
 * This function generates a human-readable text report of the requested MAC list type.
 * The output includes a header identifying the list type and the MAC addresses
 * formatted in columns.
 *
 * @param which Type of MAC list to display:
 *        TRUSTED_MAC - Global trusted MAC list
 *        UNTRUSTED_MAC - MAC blacklist
 * @return Newly allocated string containing the formatted text,
 *         NULL if list is empty. Caller must free the returned string.
 */
static char *
get_maclist_text(int which)
{
	s_config *config = config_get_config();
	t_trusted_mac *maclist = NULL;
	struct evbuffer *evb = NULL;
	char *header = NULL;
	int count = 0;

	// Set header and get MAC list based on type
	switch(which) {
		case TRUSTED_MAC:
			header = "\nTrusted mac list:\n";
			maclist = config->trustedmaclist;
			break;
		case UNTRUSTED_MAC:
			header = "\nUntrusted mac list:\n";
			maclist = config->mac_blacklist;
			break;
		default:
			return NULL;
	}

	if (!maclist) {
		return NULL;
	}

	evb = evbuffer_new();
	if (!evb) {
		return NULL;
	}

	evbuffer_add_printf(evb, "%s", header);

	LOCK_CONFIG();

	// Format MAC addresses in columns of 4
	while (maclist) {
		evbuffer_add_printf(evb, " %s ", maclist->mac);
		count++;
		if (count == 4) {
			evbuffer_add_printf(evb, "\n");
			count = 0;
		}
		maclist = maclist->next;
	}

	// Add final newline if needed
	if (count != 0) {
		evbuffer_add_printf(evb, "\n");
	}

	UNLOCK_CONFIG();

	char *retstr = evb_2_string(evb, NULL);
	evbuffer_free(evb);
	return retstr;
}

char *
get_trusted_maclist_text()
{
	return get_maclist_text(TRUSTED_MAC);
}

char *
get_untrusted_maclist_text()
{
	return get_maclist_text(UNTRUSTED_MAC);
}

void
trim_newline(char *line)
{
	if(line&&line[strlen(line)-1] == '\n')
		line[strlen(line)-1] = '\0';
}

static int 
get_portno(const char *brname, const char *ifname)
{
#define MAX_PORTS	1024
    int i;
    int ifindex = if_nametoindex(ifname);
    int ifindices[MAX_PORTS];
    unsigned long args[4] = { BRCTL_GET_PORT_LIST,
                  (unsigned long)ifindices, MAX_PORTS, 0 };
    struct ifreq ifr;
    int br_socket_fd = -1;

    if (ifindex <= 0)
        goto error;

    if ((br_socket_fd = socket(AF_LOCAL, SOCK_STREAM, 0)) < 0)
    	goto error;

    memset(ifindices, 0, sizeof(ifindices));
    strncpy(ifr.ifr_name, brname, IFNAMSIZ);
    ifr.ifr_data = (char *) &args;

    if (ioctl(br_socket_fd, SIOCDEVPRIVATE, &ifr) < 0) {
        goto error;
    }

    close(br_socket_fd);
    
    for (i = 0; i < MAX_PORTS; i++) {
        if (ifindices[i] == ifindex)
            return i;
    }

    debug(LOG_INFO, "%s is not a in bridge %s\n", ifname, brname);
 error:
 	if (br_socket_fd > 0) close(br_socket_fd);
    return -1;
}

/*
 * 1: wired; 0: not wired
 */
static int
is_br_port_no_wired(const char *brname, int port_no)
{
	int i, count;
    struct dirent **namelist;
    char path[SYSFS_PATH_MAX] = {0};
    int nret = 0;
	
    snprintf(path, SYSFS_PATH_MAX, SYSFS_CLASS_NET "%s/brif", brname);
    count = scandir(path, &namelist, 0, alphasort);
    if (count < 0) {
    	debug(LOG_ERR, "cant scandir %s", path);
		return nret;
    }
	
	for (i = 0; i < count; i++) {
        if (namelist[i]->d_name[0] == '.'
            && (namelist[i]->d_name[1] == '\0'
            || (namelist[i]->d_name[1] == '.'
                && namelist[i]->d_name[2] == '\0')))
            continue;

        if (!memcmp(namelist[i]->d_name, "eth", 3) && 
			port_no == get_portno(brname, namelist[i]->d_name)) {
			nret = 1;
			break;
		} else if (!memcmp(namelist[i]->d_name, "lan", 3) &&
			port_no == get_portno(brname, namelist[i]->d_name)) {
			nret = 1;
			break;
		}
    }
    for (i = 0; i < count; i++)
        free(namelist[i]);
    free(namelist);
	
	return nret;
}

// if -1; not find mac; else find mac's port_no
static int 
br_read_fdb(const char *bridge, 
        unsigned long offset, int num, const uint8_t *mac_addr, int *port_no)
{
    FILE *f;
    int i, n = 0;
    struct __fdb_entry fe[num];
    char path[SYSFS_PATH_MAX] = {0};

    /* open /sys/class/net/brXXX/brforward */
    snprintf(path, SYSFS_PATH_MAX, SYSFS_CLASS_NET "%s/brforward", bridge);
    f = fopen(path, "r");
    if (f) {
        fseek(f, offset*sizeof(struct __fdb_entry), SEEK_SET);
        n = fread(fe, sizeof(struct __fdb_entry), num, f);
        fclose(f);
    } 

    for (i = 0; i < n; i++) {
    	const struct __fdb_entry *f = &fe[i];
    	debug(LOG_DEBUG, "[%d] %02X:%02X:%02X:%02X:%02X:%02X == %02X:%02X:%02X:%02X:%02X:%02X", i,
				mac_addr[0], mac_addr[1], mac_addr[2], 
			  	mac_addr[3], mac_addr[4], mac_addr[5],
			  	f->mac_addr[0], f->mac_addr[1], f->mac_addr[2], 
			  	f->mac_addr[3], f->mac_addr[4], f->mac_addr[5]);
		if (!memcmp(mac_addr, f->mac_addr, 6)) {
			*port_no = f->port_no;
			return -1;
		}
    }

    return n;
}

static int
mac_str_2_byte(const char *mac, uint8_t *mac_addr)
{
	if( 6 == sscanf( mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
	    			&mac_addr[0], &mac_addr[1], 
	    			&mac_addr[2], &mac_addr[3], 
	    			&mac_addr[4], &mac_addr[5] )) {
	    return 0;
	} else{
		debug(LOG_INFO, "mac %s to byte array failed", mac);
		return 1;
	}
}

/*
 * -1: error; >0: sucess
 */
static int
get_device_br_port_no(const char *mac, const char *bridge)
{
#define	CHUNK	128
	uint8_t mac_addr[6] = {0};
	
	if (mac_str_2_byte(mac, mac_addr))
		return -1;

    int offset = 0;	
    int port_no = -1;
	for (;;) {
        port_no = -1;
        int n = br_read_fdb(bridge, offset, CHUNK, mac_addr, &port_no);
        if (port_no > 0) {
            break;
        }

        if (n <= 0) {       
           	break;
        }

        offset += n;
	}

	return port_no;
}

/*
 * 1: wired; 0: wireless
 */
int
is_device_wired_intern(const char *mac, const char *bridge)
{
	int port_no = 0;
	if ((port_no = get_device_br_port_no(mac, bridge)) > 0) {	
		return is_br_port_no_wired(bridge, port_no);
	} 

	debug(LOG_INFO, "can not find mac %s port_no", mac);
	return 0;
}

/*
 * 根据桥接端口号获取接口名称
 * 成功返回 1，失败返回 0
 */
static int
get_br_port_ifname(const char *brname, int port_no, char *ifname, size_t len)
{
    int i, count;
    struct dirent **namelist;
    char path[SYSFS_PATH_MAX] = {0};

    snprintf(path, SYSFS_PATH_MAX, SYSFS_CLASS_NET "%s/brif", brname);
    count = scandir(path, &namelist, 0, alphasort);
    if (count < 0)
        return 0;

    for (i = 0; i < count; i++) {
        if (namelist[i]->d_name[0] == '.'
            && (namelist[i]->d_name[1] == '\0'
            || (namelist[i]->d_name[1] == '.'
                && namelist[i]->d_name[2] == '\0')))
            continue;

        if (port_no == get_portno(brname, namelist[i]->d_name)) {
            size_t dlen = strlen(namelist[i]->d_name);
            if (dlen >= len) dlen = len - 1;
            memcpy(ifname, namelist[i]->d_name, dlen);
            ifname[dlen] = '\0';
            for (i = 0; i < count; i++) free(namelist[i]);
            free(namelist);
            return 1;
        }
    }
    for (i = 0; i < count; i++) free(namelist[i]);
    free(namelist);
    return 0;
}

/*
 * 通过客户端 MAC 地址获取其连接的 SSID
 * 返回值: 1=WiFi(SSID已填充), 0=有线或未找到(ssid为空)
 */
int
get_client_ssid(const char *mac, const char *bridge, char *ssid, size_t ssid_len)
{
    if (!mac || !bridge || !ssid || ssid_len == 0)
        return 0;

    ssid[0] = '\0';

    // 1. 从桥接 FDB 查 MAC 对应的端口号
    int port_no = get_device_br_port_no(mac, bridge);
    if (port_no <= 0) {
        debug(LOG_DEBUG, "get_client_ssid: mac %s not found in bridge %s", mac, bridge);
        return 0;
    }

    // 2. 端口号 → 接口名
    char ifname[IFNAMSIZ] = {0};
    if (!get_br_port_ifname(bridge, port_no, ifname, sizeof(ifname))) {
        debug(LOG_DEBUG, "get_client_ssid: port_no %d has no ifname in bridge %s", port_no, bridge);
        return 0;
    }

    // 3. 判断是否无线接口 (phy*-ap*)
    if (strncmp(ifname, "phy", 3) != 0) {
        debug(LOG_DEBUG, "get_client_ssid: mac %s on wired port %s", mac, ifname);
        return 0; // 有线
    }

    // 4. 通过 iwinfo 获取 SSID
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "iwinfo %s info 2>/dev/null | grep ESSID", ifname);
    FILE *fp = popen(cmd, "r");
    if (!fp) return 0;

    char buf[128] = {0};
    if (fgets(buf, sizeof(buf), fp)) {
        trim_newline(buf);
        // 解析 ESSID: "xxx" 格式
        char *p = strstr(buf, "ESSID:");
        if (p) {
            p += 6;
            while (*p == ' ' || *p == '"') p++;
            char *end = strchr(p, '"');
            if (end) *end = '\0';
            if (strlen(p) > 0) {
                strncpy(ssid, p, ssid_len - 1);
                ssid[ssid_len - 1] = '\0';
            }
        }
    }
    pclose(fp);

    debug(LOG_INFO, "get_client_ssid: mac %s on %s -> ssid '%s'", mac, ifname, ssid);
    return strlen(ssid) > 0 ? 1 : 0;
}

/*
 * 1: wired; 0: wireless
 */
int
br_is_device_wired(const char *mac){
	if (is_valid_mac(mac)) {
		t_gateway_setting *gw = get_gateway_settings();
		while (gw) {
			if (is_device_wired_intern(mac, gw->gw_interface)) {
				debug(LOG_INFO,"mac %s check in bridge %s is wired", mac, gw->gw_interface);
				return 1;
			}
			gw = gw->next;
		}
	}

	return 0;
}

/*
 * val can be ip or domain
 * 1: is online; 0: is unreachable
 */
int
is_device_online(const char *val)
{
	char cmd[256] = {0};
	FILE *fd = NULL;

	if(val == NULL || strlen(val) < 4 || strlen(val) >= 200)
		return 0;

	for (const char *p = val; *p; p++) {
		char c = *p;
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '.' || c == '-' ||
		    c == '_' || c == ':') {
			continue;
		}
		return 0;
	}
	
	snprintf(cmd, sizeof(cmd), "/usr/sbin/wdping %s", val);
	if((fd = popen(cmd, "r")) != NULL) {
		char result[4] = {0};
		char *pret = fgets(result, 3, fd);
		pclose(fd);
		if (!pret) return 0;
		if(result[0] == '1')
			return 1;
	}

	return 0;
}

// if olen is not NULL, set it rlen value
char *evb_2_string(struct evbuffer *evb, int *olen) 
{
	int rlen = evbuffer_get_length(evb);
	char *str = (char *)safe_malloc(rlen+1);
	memset(str, 0, rlen+1);
	evbuffer_copyout(evb, str, rlen);
	if (olen)
		*olen = rlen;
	return str;
}

struct evdns_domain_req {
	char *domain;
	trusted_domain_t which;
};

static t_domain_trusted *
find_trusted_domain_locked(trusted_domain_t which, const char *domain)
{
	s_config *config = config_get_config();
	t_domain_trusted *p = NULL;
	if (which == INNER_TRUSTED_DOMAIN)
		p = config->inner_domains_trusted;
	else if (which == USER_TRUSTED_DOMAIN)
		p = config->domains_trusted;

	while (p && (!p->domain || strcmp(p->domain, domain) != 0))
		p = p->next;
	return p;
}

static int
extract_addrinfo_ip(const struct evutil_addrinfo *ai, char *hostname, size_t hlen,
                    ip_type_t *ip_type, struct in_addr *v4, struct in6_addr *v6)
{
	memset(hostname, 0, hlen);
	if (ai->ai_family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)ai->ai_addr;
		if (!evutil_inet_ntop(AF_INET, &sin->sin_addr, hostname, hlen))
			return 0;
		*ip_type = IP_TYPE_IPV4;
		*v4 = sin->sin_addr;
		return 1;
	}
	if (ai->ai_family == AF_INET6) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ai->ai_addr;
		if (!evutil_inet_ntop(AF_INET6, &sin6->sin6_addr, hostname, hlen))
			return 0;
		*ip_type = IP_TYPE_IPV6;
		*v6 = sin6->sin6_addr;
		return 1;
	}
	return 0;
}

static void
trusted_domain_add_ip_locked(t_domain_trusted *p, const struct evutil_addrinfo *ai)
{
	char hostname[INET6_ADDRSTRLEN];
	ip_type_t ip_type;
	struct in_addr v4;
	struct in6_addr v6;

	if (!extract_addrinfo_ip(ai, hostname, sizeof(hostname), &ip_type, &v4, &v6))
		return;

	debug(LOG_DEBUG, "parse domain (%s) ip (%s)", p->domain, hostname);
	for (t_ip_trusted *ipt = p->ips_trusted; ipt != NULL; ipt = ipt->next) {
		if (strcmp(ipt->ip, hostname) == 0)
			return;
	}

	t_ip_trusted *ipt = (t_ip_trusted *)calloc(1, sizeof(t_ip_trusted));
	if (!ipt)
		return;
	snprintf(ipt->ip, sizeof(ipt->ip), "%s", hostname);
	ipt->ip_type = ip_type;
	if (ip_type == IP_TYPE_IPV4)
		ipt->uip.ipv4 = v4;
	else
		ipt->uip.ipv6 = v6;
	ipt->next = p->ips_trusted;
	p->ips_trusted = ipt;
}

void evdns_add_trusted_domain_ip_cb(int errcode, struct evutil_addrinfo *addr, void *ptr)
{
	struct evdns_domain_req *req = ptr;
	if (!req) {
		if (addr)
			evutil_freeaddrinfo(addr);
		return;
	}

	if (errcode) {
		debug(LOG_INFO, "parse domain %s , error: %s",
		      req->domain ? req->domain : "(null)", evutil_gai_strerror(errcode));
		goto cleanup;
	}

	LOCK_DOMAIN();
	t_domain_trusted *p = find_trusted_domain_locked(req->which, req->domain);
	if (p) {
		for (struct evutil_addrinfo *ai = addr; ai; ai = ai->ai_next)
			trusted_domain_add_ip_locked(p, ai);
	}
	UNLOCK_DOMAIN();

cleanup:
	if (addr)
		evutil_freeaddrinfo(addr);
	free(req->domain);
	free(req);
}

static void
free_domain_name_list(char **domains, size_t count)
{
	for (size_t i = 0; i < count; i++)
		free(domains[i]);
	free(domains);
}

static char **
snapshot_trusted_domain_names(trusted_domain_t which, size_t *out_count)
{
	s_config *config = config_get_config();
	*out_count = 0;

	LOCK_DOMAIN();
	t_domain_trusted *p = (which == INNER_TRUSTED_DOMAIN)
		? config->inner_domains_trusted : config->domains_trusted;

	size_t domain_count = 0;
	for (t_domain_trusted *it = p; it != NULL; it = it->next) {
		if (it->domain && it->domain[0])
			domain_count++;
	}
	if (domain_count == 0) {
		UNLOCK_DOMAIN();
		debug(LOG_DEBUG, "parsed [%s] domain list is empty",
		      which == INNER_TRUSTED_DOMAIN ? "inner" : "user");
		return NULL;
	}

	char **domains = calloc(domain_count, sizeof(char *));
	if (!domains) {
		UNLOCK_DOMAIN();
		return NULL;
	}
	size_t idx = 0;
	for (t_domain_trusted *it = p; it != NULL && idx < domain_count; it = it->next) {
		if (it->domain && it->domain[0])
			domains[idx++] = safe_strdup(it->domain);
	}
	UNLOCK_DOMAIN();

	*out_count = idx;
	return domains;
}

static int
init_evdns_context(const char *dns_timeout, struct event_base **base_out, struct evdns_base **dns_out)
{
	struct event_base *base = event_base_new();
	if (!base)
		return -1;
	struct evdns_base *dnsbase = evdns_base_new(base, EVDNS_BASE_DISABLE_WHEN_INACTIVE);
	if (!dnsbase) {
		event_base_free(base);
		return -1;
	}
	if (dns_timeout)
		evdns_base_set_option(dnsbase, "timeout", dns_timeout);
	evdns_base_set_option(dnsbase, "randomize-case", "0"); /* TurnOff DNS-0x20 encoding */
	evdns_base_nameserver_ip_add(dnsbase, is_openwrt_platform() ? "127.0.0.1" : "1.1.1.1");
	*base_out = base;
	*dns_out = dnsbase;
	return 0;
}

static void
enqueue_domain_dns_queries(struct evdns_base *dnsbase, trusted_domain_t which,
                           char **domains, size_t count)
{
	struct evutil_addrinfo hints;
	for (size_t i = 0; i < count; i++) {
		struct evdns_domain_req *req = calloc(1, sizeof(*req));
		if (!req) {
			free(domains[i]);
			continue;
		}
		req->domain = domains[i];
		req->which = which;

		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_UNSPEC;
		hints.ai_flags = EVUTIL_AI_CANONNAME;
		hints.ai_socktype = SOCK_STREAM;
		hints.ai_protocol = IPPROTO_TCP;

		evdns_getaddrinfo(dnsbase, req->domain, NULL,
				  &hints, evdns_add_trusted_domain_ip_cb, req);
	}
}

static void 
thread_evdns_parse_trusted_domain_2_ip(void *arg)
{
	trusted_domain_t which = *(trusted_domain_t *)arg;
	s_config *config = config_get_config();
	free(arg);

	if (which != INNER_TRUSTED_DOMAIN && which != USER_TRUSTED_DOMAIN)
		return;

	char *dns_timeout_copy = NULL;
	LOCK_CONFIG();
	if (config->dns_timeout)
		dns_timeout_copy = safe_strdup(config->dns_timeout);
	UNLOCK_CONFIG();

	size_t count = 0;
	char **domains = snapshot_trusted_domain_names(which, &count);
	if (!domains) {
		free(dns_timeout_copy);
		return;
	}

	struct event_base *base = NULL;
	struct evdns_base *dnsbase = NULL;
	if (init_evdns_context(dns_timeout_copy, &base, &dnsbase) != 0) {
		free_domain_name_list(domains, count);
		free(dns_timeout_copy);
		return;
	}
	free(dns_timeout_copy);

	enqueue_domain_dns_queries(dnsbase, which, domains, count);
	free(domains);

	debug(LOG_INFO, "parse domain end, begin event_loop ");
	event_base_dispatch(base);

	if (which == INNER_TRUSTED_DOMAIN)
		fw_refresh_inner_domains_trusted();
	else if (which == USER_TRUSTED_DOMAIN)
		fw_refresh_user_domains_trusted();

	evdns_base_free(dnsbase, 1);
	event_base_free(base);
}

void 
evdns_parse_trusted_domain_2_ip(trusted_domain_t which)
{ 
	// If portal authentication is disabled, no need to parse trusted domains
	if (is_portal_auth_disabled()) {
		debug(LOG_DEBUG, "Portal authentication is disabled, skip parsing trusted domains");
		return;
	}
	
	pthread_t tid_evdns_parse;
	trusted_domain_t *type = malloc(sizeof(trusted_domain_t));
	*type = which;
    pthread_create(&tid_evdns_parse, NULL, (void *)thread_evdns_parse_trusted_domain_2_ip, type);
    pthread_detach(tid_evdns_parse);
}



/** Fork a child and execute a shell command, the parent
 * process waits for the child to return and returns the child's exit()
 * value.
 * @return Return code of the command
 */
int
execute_argv(char *const argv[], int quiet)
{
    pid_t pid, rc;
    int status;

    if (!argv || !argv[0]) {
        return 1;
    }

    pid = fork();
    if (pid < 0) {
        debug(LOG_ERR, "fork(): %s", strerror(errno));
        return 1;
    }
    if (pid == 0) {
        if (quiet)
            close(2);
        execvp(argv[0], argv);
        debug(LOG_ERR, "execvp(%s): %s", argv[0], strerror(errno));
        _exit(1);
    }

    debug(LOG_DEBUG, "Waiting for PID %d to exit", pid);
    do {
        rc = waitpid(pid, &status, 0);
    } while (rc < 0 && errno == EINTR);
    debug(LOG_DEBUG, "Process PID %d exited", rc);

    if (-1 == rc) {
        debug(LOG_ERR, "waitpid() failed (%s)", strerror(errno));
        return 1;
    }

    if (WIFEXITED(status)) {
        return (WEXITSTATUS(status));
    }

    debug(LOG_DEBUG, "Child may have been killed.");
    return 1;
}

int
execute(const char *cmd_line, int quiet)
{
    pid_t pid, rc;
    int status;

    const char *new_argv[4];
    new_argv[0] = WD_SHELL_PATH;
    new_argv[1] = "-c";
    new_argv[2] = cmd_line;
    new_argv[3] = NULL;

    pid = fork();
    if (pid < 0) {
        debug(LOG_ERR, "fork(): %s", strerror(errno));
        return 1;
    }
    if (pid == 0) {             /* for the child process:         */
        /* We don't want to see any errors if quiet flag is on */
        if (quiet)
            close(2);
        if (execvp(WD_SHELL_PATH, (char *const *)new_argv) == -1) { /* execute the command  */
            debug(LOG_ERR, "execvp(): %s", strerror(errno));
        } else {
            debug(LOG_ERR, "execvp() failed");
        }
        _exit(1);
    }

    /* for the parent:      */
    debug(LOG_DEBUG, "Waiting for PID %d to exit", pid);
    do {
        rc = waitpid(pid, &status, 0);
    } while (rc < 0 && errno == EINTR);
    debug(LOG_DEBUG, "Process PID %d exited", rc);

    if (-1 == rc) {
        debug(LOG_ERR, "waitpid() failed (%s)", strerror(errno));
        return 1; /* waitpid failed. */
    }

    if (WIFEXITED(status)) {
        return (WEXITSTATUS(status));
    } else {
        /* If we get here, child did not exit cleanly. Will return non-zero exit code to caller*/
        debug(LOG_DEBUG, "Child may have been killed.");
        return 1;
    }
}

struct in_addr *
wd_gethostbyname(const char *name)
{
    struct hostent *he = NULL;
    struct in_addr *addr = NULL;
    struct in_addr *in_addr_temp = NULL;

    /* XXX Calling function is reponsible for free() */

    addr = safe_malloc(sizeof(*addr));

    LOCK_GHBN();

    he = gethostbyname(name);

    if (he == NULL) {
        free(addr);
        UNLOCK_GHBN();
        return NULL;
    }

    in_addr_temp = (struct in_addr *)he->h_addr_list[0];
    addr->s_addr = in_addr_temp->s_addr;

    UNLOCK_GHBN();

    return addr;
}

char *
get_iface_ip(const char *ifname)
{
    struct ifreq if_data;
    struct in_addr in;
    char *ip_str;
    int sockd;
    u_int32_t ip;

    /* Create a socket */
    if ((sockd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        debug(LOG_ERR, "socket(): %s", strerror(errno));
        return NULL;
    }

    /* Get IP of internal interface */
    strncpy(if_data.ifr_name, ifname, 15);
    if_data.ifr_name[15] = '\0';

    /* Get the IP address */
    if (ioctl(sockd, SIOCGIFADDR, &if_data) < 0) {
        debug(LOG_ERR, "ioctl(): SIOCGIFADDR %s", strerror(errno));
        close(sockd);
        return NULL;
    }
    memcpy((void *)&ip, (void *)&if_data.ifr_addr.sa_data + 2, 4);
    in.s_addr = ip;
	
    close(sockd);
	ip_str = safe_malloc(HTTP_IP_ADDR_LEN);
	if(inet_ntop(AF_INET, &in, ip_str, HTTP_IP_ADDR_LEN))
    	return ip_str;
	
	free(ip_str);	
	return NULL;
}

char *
get_iface_ip6(const char *ifname)
{
	struct ifaddrs *ifaddr, *ifa;
    int family;
    char host[INET6_ADDRSTRLEN] = {0};
    char *ip6_address = NULL;

    // Get the list of network interfaces
    if (getifaddrs(&ifaddr) == -1) {
        perror("getifaddrs");
        return NULL;
    }

    // Loop through the list of interfaces
    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL) {
            continue;
        }

        family = ifa->ifa_addr->sa_family;

        // We only want IPv6 addresses
        if (family == AF_INET6) {
            if (strcmp(ifa->ifa_name, ifname) == 0) {
				void *addr = &((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;
				if (inet_ntop(AF_INET6, addr, host, INET6_ADDRSTRLEN) != NULL) {
					ip6_address = safe_strdup(host);
					break;
				}
			}
        }
    }

    freeifaddrs(ifaddr);
    return ip6_address;
}

char *
get_iface_mac(const char *ifname)
{
    int r, s;
    struct ifreq ifr;
    char *hwaddr, mac[13];

    strncpy(ifr.ifr_name, ifname, 15);
    ifr.ifr_name[15] = '\0';

    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (-1 == s) {
        debug(LOG_ERR, "get_iface_mac socket: %s", strerror(errno));
        return NULL;
    }

    r = ioctl(s, SIOCGIFHWADDR, &ifr);
    if (r == -1) {
        debug(LOG_ERR, "get_iface_mac ioctl(SIOCGIFHWADDR): %s", strerror(errno));
        close(s);
        return NULL;
    }

    hwaddr = ifr.ifr_hwaddr.sa_data;
    close(s);
    snprintf(mac, sizeof(mac), "%02X%02X%02X%02X%02X%02X",
             hwaddr[0] & 0xFF,
             hwaddr[1] & 0xFF, hwaddr[2] & 0xFF, hwaddr[3] & 0xFF, hwaddr[4] & 0xFF, hwaddr[5] & 0xFF);

    return safe_strdup(mac);
}

char *
get_ext_iface(void)
{
    FILE *input;
    char *device, *gw;
    int i = 1;
    int keep_detecting = 1;
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    pthread_mutex_t cond_mutex = PTHREAD_MUTEX_INITIALIZER;
    struct timespec timeout;
    device = (char *)safe_malloc(16);   /* XXX Why 16? */
    gw = (char *)safe_malloc(16);
    debug(LOG_DEBUG, "get_ext_iface(): Autodectecting the external interface from routing table");
    while (keep_detecting) {
        input = fopen("/proc/net/route", "r");
        if (NULL == input) {
            debug(LOG_ERR, "Could not open /proc/net/route (%s).", strerror(errno));
            free(gw);
            free(device);
            return NULL;
        }
        while (!feof(input)) {
            /* XXX scanf(3) is unsafe, risks overrun */
            if ((fscanf(input, "%15s %15s %*s %*s %*s %*s %*s %*s %*s %*s %*s\n", device, gw) == 2)
                && strcmp(gw, "00000000") == 0) {
                free(gw);
                debug(LOG_INFO, "get_ext_iface(): Detected %s as the default interface after trying %d", device, i);
                fclose(input);
                return device;
            }
        }
        fclose(input);
        debug(LOG_ERR,
              "get_ext_iface(): Failed to detect the external interface after try %d (maybe the interface is not up yet?).  Retry limit: %d",
              i, NUM_EXT_INTERFACE_DETECT_RETRY);
        /* Sleep for EXT_INTERFACE_DETECT_RETRY_INTERVAL seconds */
        timeout.tv_sec = time(NULL) + EXT_INTERFACE_DETECT_RETRY_INTERVAL;
        timeout.tv_nsec = 0;
        /* Mutex must be locked for pthread_cond_timedwait... */
        pthread_mutex_lock(&cond_mutex);
        /* Thread safe "sleep" */
        pthread_cond_timedwait(&cond, &cond_mutex, &timeout);   /* XXX need to possibly add this thread to termination_handler */
        /* No longer needs to be locked */
        pthread_mutex_unlock(&cond_mutex);
        //for (i=1; i<=NUM_EXT_INTERFACE_DETECT_RETRY; i++) {
        if (NUM_EXT_INTERFACE_DETECT_RETRY != 0 && i > NUM_EXT_INTERFACE_DETECT_RETRY) {
            keep_detecting = 0;
        }
        i++;
    }
    debug(LOG_ERR, "get_ext_iface(): Failed to detect the external interface after %d tries, aborting", i);
    exit(1);                    /* XXX Should this be termination handler? */
    free(device);
    free(gw);
    return NULL;
}

static int 
ndp_get_mac(const char *dev_name, const char *i_ip, char *o_mac)
{
	if (!dev_name || !dev_name[0] || !i_ip || !o_mac || !is_valid_ip6(i_ip))
		return 0;

	struct in6_addr target_ip6;
	if (inet_pton(AF_INET6, i_ip, &target_ip6) != 1)
		return 0;

	unsigned int target_ifindex = if_nametoindex(dev_name);
	if (target_ifindex == 0)
		return 0;

	int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (nl < 0) {
		debug(LOG_ERR, "ndp_get_mac netlink socket failed: %s", strerror(errno));
		return 0;
	}

	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	setsockopt(nl, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	struct {
		struct nlmsghdr nlh;
		struct ndmsg ndm;
	} req;
	memset(&req, 0, sizeof(req));
	req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.nlh.nlmsg_type = RTM_GETNEIGH;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nlh.nlmsg_seq = 1;
	req.ndm.ndm_family = AF_INET6;
	req.ndm.ndm_ifindex = (int)target_ifindex;

	if (send(nl, &req, req.nlh.nlmsg_len, 0) < 0) {
		close(nl);
		return 0;
	}

	char buf[8192];
	int found = 0;
	int done = 0;
	while (!done && !found) {
		ssize_t len = recv(nl, buf, sizeof(buf), 0);
		if (len <= 0)
			break;
		size_t rem = (size_t)len;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
			if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR) {
				done = 1;
				break;
			}
			if (nh->nlmsg_type != RTM_NEWNEIGH)
				continue;
			struct ndmsg *ndm = (struct ndmsg *)NLMSG_DATA(nh);
			if (ndm->ndm_family != AF_INET6 || (unsigned int)ndm->ndm_ifindex != target_ifindex)
				continue;
			if (ndm->ndm_state & (NUD_INCOMPLETE | NUD_FAILED))
				continue;

			int rta_len = (int)nh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*ndm));
			const void *dst_ptr = NULL;
			const unsigned char *ll_ptr = NULL;
			struct rtattr *rta = (struct rtattr *)((char *)ndm + NLMSG_ALIGN(sizeof(struct ndmsg)));
			for (; RTA_OK(rta, rta_len); rta = RTA_NEXT(rta, rta_len)) {
				if (rta->rta_type == NDA_DST && RTA_PAYLOAD(rta) == sizeof(target_ip6)) {
					dst_ptr = RTA_DATA(rta);
				} else if (rta->rta_type == NDA_LLADDR && RTA_PAYLOAD(rta) == 6) {
					ll_ptr = (const unsigned char *)RTA_DATA(rta);
				}
			}
			if (dst_ptr && ll_ptr && memcmp(dst_ptr, &target_ip6, sizeof(target_ip6)) == 0) {
				snprintf(o_mac, MAC_LENGTH, "%02x:%02x:%02x:%02x:%02x:%02x",
				         ll_ptr[0], ll_ptr[1], ll_ptr[2], ll_ptr[3], ll_ptr[4], ll_ptr[5]);
				found = 1;
				break;
			}
		}
	}

	close(nl);
	return found;
}


/**
 * @brief get client's mac from its ip
 * @return 0 failed or 1 success
 * 
 */ 
int 
arp_get_mac(const char *dev_name, const char *i_ip, char *o_mac) 
{
	int s;
    struct arpreq arpreq;
    struct sockaddr_in *sin;
	
	if (!dev_name || !i_ip || !o_mac)
		return 0;
	
	if (is_valid_ip6(i_ip)) {
		return ndp_get_mac(dev_name, i_ip, o_mac);
	}

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s <= 0) {
		return 0;
	}
	
	memset(&arpreq, 0, sizeof(arpreq));

    sin = (struct sockaddr_in *) &arpreq.arp_pa;
	if (is_valid_ip(i_ip)) {
		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = inet_addr(i_ip);
	} else {
		close(s);
		return 0;
	}

	strncpy(arpreq.arp_dev, dev_name, sizeof(arpreq.arp_dev) - 1);
	arpreq.arp_dev[sizeof(arpreq.arp_dev) - 1] = '\0';
	if (ioctl(s, SIOCGARP, &arpreq) < 0) {
		close(s);
		return 0;
	}
	close(s);
	if (arpreq.arp_flags & ATF_COM) {
        unsigned char *eap = (unsigned char *) &arpreq.arp_ha.sa_data[0];
        snprintf(o_mac, MAC_LENGTH, "%02x:%02x:%02x:%02x:%02x:%02x",
                eap[0], eap[1], eap[2], eap[3], eap[4], eap[5]);
        return 1;
    } 
	
	return 0;
}

int
br_arp_get_mac(t_gateway_setting *gw_settings, const char *i_ip, char *o_mac)
{
	if (!gw_settings || !i_ip || !o_mac)
		return 0;

	if (arp_get_mac(gw_settings->gw_interface, i_ip, o_mac))
		return 1;
	return 0;
}

static int
get_ifname_from_proc_route_v4(const struct in_addr *target, char *ifname)
{
	FILE *fp = fopen("/proc/net/route", "r");
	if (!fp)
		return 0;

	char line[256];
	if (!fgets(line, sizeof(line), fp)) {
		fclose(fp);
		return 0;
	}

	uint32_t best_mask = 0;
	int have_best = 0;
	char best_iface[IFNAMSIZ] = {0};

	while (fgets(line, sizeof(line), fp)) {
		char iface[IFNAMSIZ] = {0};
		unsigned long dest = 0, gw = 0, flags = 0, mask = 0;
		if (sscanf(line, "%15s %lx %lx %lx %*s %*s %*s %lx",
		           iface, &dest, &gw, &flags, &mask) == 5) {
			if (!(flags & 1)) /* RTF_UP */
				continue;
			uint32_t d = (uint32_t)dest;
			uint32_t m = (uint32_t)mask;
			if ((target->s_addr & m) == (d & m)) {
				if (!have_best || ntohl(m) >= ntohl(best_mask)) {
					best_mask = m;
					have_best = 1;
					snprintf(best_iface, sizeof(best_iface), "%s", iface);
				}
			}
		}
	}
	fclose(fp);

	if (have_best && best_iface[0]) {
		snprintf(ifname, IFNAMSIZ, "%s", best_iface);
		return 1;
	}
	return 0;
}

static int
parse_rtm_route_oif(const struct nlmsghdr *nh, char *ifname)
{
	struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nh);
	int rta_len = (int)nh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*rtm));
	for (struct rtattr *ra = RTM_RTA(rtm); RTA_OK(ra, rta_len); ra = RTA_NEXT(ra, rta_len)) {
		if (ra->rta_type != RTA_OIF || RTA_PAYLOAD(ra) != sizeof(int))
			continue;
		int oif = 0;
		memcpy(&oif, RTA_DATA(ra), sizeof(int));
		if (oif > 0 && if_indextoname((unsigned int)oif, ifname) != NULL)
			return 1;
	}
	return 0;
}

static int
parse_netlink_route_resp(char *resp, ssize_t len, char *ifname)
{
	size_t rem = (size_t)len;
	for (struct nlmsghdr *nh = (struct nlmsghdr *)resp; NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
		if (nh->nlmsg_type == NLMSG_ERROR || nh->nlmsg_type == NLMSG_DONE)
			break;
		if (nh->nlmsg_type == RTM_NEWROUTE && parse_rtm_route_oif(nh, ifname))
			return 1;
	}
	return 0;
}

static int
query_ifname_via_netlink(int is_ipv6, const unsigned char *addr_buf, size_t addr_len, char *ifname)
{
	int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (nl < 0)
		return 0;

	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	setsockopt(nl, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	struct {
		struct nlmsghdr nlh;
		struct rtmsg rtm;
		char attrbuf[128];
	} req;
	memset(&req, 0, sizeof(req));
	req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	req.nlh.nlmsg_type = RTM_GETROUTE;
	req.nlh.nlmsg_flags = NLM_F_REQUEST;
	req.nlh.nlmsg_seq = 1;
	req.rtm.rtm_family = is_ipv6 ? AF_INET6 : AF_INET;
	req.rtm.rtm_dst_len = is_ipv6 ? 128 : 32;

	struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nlh.nlmsg_len));
	rta->rta_type = RTA_DST;
	rta->rta_len = (unsigned short)RTA_LENGTH(addr_len);
	memcpy(RTA_DATA(rta), addr_buf, addr_len);
	req.nlh.nlmsg_len = NLMSG_ALIGN(req.nlh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

	int found = 0;
	if (send(nl, &req, req.nlh.nlmsg_len, 0) >= 0) {
		char resp[4096];
		ssize_t len = recv(nl, resp, sizeof(resp), 0);
		if (len > 0)
			found = parse_netlink_route_resp(resp, len, ifname);
	}
	close(nl);
	return found;
}

static int
parse_ip_for_route(const char *address, unsigned char *addr_buf, size_t *addr_len, int *is_ipv6)
{
	if (is_valid_ip(address)) {
		*is_ipv6 = 0;
		*addr_len = sizeof(struct in_addr);
		return inet_pton(AF_INET, address, addr_buf) == 1;
	}
	if (is_valid_ip6(address)) {
		*is_ipv6 = 1;
		*addr_len = sizeof(struct in6_addr);
		return inet_pton(AF_INET6, address, addr_buf) == 1;
	}
	debug(LOG_WARNING, "get_ifname_by_address: invalid IP address '%s'", address);
	return 0;
}

int
get_ifname_by_address(const char *address,  char *ifname)
{
	if (!address || !ifname)
		return 0;

	unsigned char addr_buf[sizeof(struct in6_addr)];
	size_t addr_len = 0;
	int is_ipv6 = 0;
	if (!parse_ip_for_route(address, addr_buf, &addr_len, &is_ipv6))
		return 0;

	if (query_ifname_via_netlink(is_ipv6, addr_buf, addr_len, ifname))
		return 1;

	if (!is_ipv6) {
		struct in_addr v4;
		memcpy(&v4, addr_buf, sizeof(v4));
		return get_ifname_from_proc_route_v4(&v4, ifname);
	}
	return 0;
}

t_gateway_setting *
get_gateway_setting_by_ifname(const char *ifname)
{
	if (!ifname)
		return NULL;

	t_gateway_setting *gw = get_gateway_settings();
	while (gw) {
		if (strcmp(gw->gw_interface, ifname) == 0)
			return gw;
		gw = gw->next;
	}
	return NULL;
}

t_gateway_setting *
get_gateway_setting_by_id(const char *gw_id)
{
	if (!gw_id)
		return NULL;

	t_gateway_setting *gw = get_gateway_settings();
	while (gw) {
		if (strcmp(gw->gw_id, gw_id) == 0)
			return gw;
		gw = gw->next;
	}
	return NULL;
}

static t_gateway_setting *
get_gateway_setting_by_ipv4(const char *ip)
{
	if (!ip)
		return NULL;
	
	// convert ip to uint32_t
	uint32_t ip_int = inet_addr(ip);
	if (ip_int == INADDR_NONE)
		return NULL;
	ip_int = ntohl(ip_int);
	t_gateway_setting *gw = get_gateway_settings();
	while (gw) {
		if ((gw->ip_v4 & gw->mask_v4) == (ip_int & gw->mask_v4))
			return gw;
		gw = gw->next;
	}
	return NULL;
}

static t_gateway_setting *
get_gateway_setting_by_ipv6(const char *ipv6)
{
	if (!ipv6)
		return NULL;

	return get_gateway_settings(); // TODO;
}

t_gateway_setting *
get_gateway_setting_by_addr(const char *addr, int type)
{
	if (type ==1) { // ipv4
		return get_gateway_setting_by_ipv4(addr);
	} else if (type == 2) { // ipv6
		return get_gateway_setting_by_ipv6(addr);
	}

	return NULL;
}

/**
 * @brief Check if a file needs to be generated (doesn't exist or has zero size)
 * @param filepath Path to the file to check
 * @return 1 if file needs to be generated, 0 otherwise
 */
static int
need_generate_cert_file(const char *filepath)
{
	struct stat st;
	
	if (!filepath)
		return 1;
	
	// stat() returns -1 if file doesn't exist, 0 if successful
	if (stat(filepath, &st) != 0)
		return 1; // File doesn't exist
	
	// Check if file size is zero
	return (st.st_size == 0) ? 1 : 0;
}

/**
 * @brief Verify that certificate files exist and have valid content
 * @param ca_crt_file Path to CA certificate file
 * @param svr_crt_file Path to server certificate file
 * @return 1 if both files are valid, 0 otherwise
 */
static int
verify_cert_files(const char *ca_crt_file, const char *svr_crt_file)
{
	if (need_generate_cert_file(ca_crt_file)) {
		debug(LOG_ERR, "CA certificate file verification failed: %s", ca_crt_file);
		return 0;
	}
	
	if (need_generate_cert_file(svr_crt_file)) {
		debug(LOG_ERR, "Server certificate file verification failed: %s", svr_crt_file);
		return 0;
	}
	
	return 1;
}

/**
 * @brief Generate certificates for apfree-wifidog HTTPS server
 * 
 * Certificate dependency logic:
 * - If CA certificate is missing/empty, ALL certificates must be regenerated
 *   (because server cert is signed by CA cert and becomes invalid without it)
 * - If only server certificate is missing/empty, regenerate all certificates
 * - After generation, verifies both certificate files exist and are valid
 * - If verification fails after generation, terminates the program with fatal error
 * 
 * CA cert: saved to config->https_server->ca_crt_file
 * Server cert: saved to config->https_server->svr_crt_file
 * Server key: saved to config->https_server->svr_key_file
 */
void
init_apfree_wifidog_cert()
{
	s_config *config = config_get_config();
	char cmd[256];
	int need_regenerate = 0;
	
	// Check CA certificate first (it's the root of trust)
	if (need_generate_cert_file(config->https_server->ca_crt_file)) {
		debug(LOG_WARNING, "CA certificate file missing or empty: %s", 
			config->https_server->ca_crt_file);
		need_regenerate = 1;  // Must regenerate ALL certs if CA is missing
	}
	
	// Check server certificate (depends on CA certificate)
	if (need_generate_cert_file(config->https_server->svr_crt_file)) {
		debug(LOG_WARNING, "Server certificate file missing or empty: %s", 
			config->https_server->svr_crt_file);
		need_regenerate = 1;  // Must regenerate ALL certs to maintain consistency
	}
	
	// Regenerate ALL certificates if any are missing or empty
	// This ensures the server certificate is properly signed by the current CA
	if (need_regenerate) {
		debug(LOG_INFO, "Regenerating all certificates (CA cert is required to sign server cert)...");
		
		// Step 1: Generate CA certificate (must be done first)
		debug(LOG_INFO, "Generating CA certificate: %s", config->https_server->ca_crt_file);
		snprintf(cmd, sizeof(cmd), 
			"openssl req -new -x509 -days 3650 -nodes -out %s -keyout %s "
			"-subj \"/C=CN/ST=Beijing/L=Beijing/O=apfree/CN=apfree.com\"", 
			config->https_server->ca_crt_file, DEFAULT_CA_KEY_FILE);
		execute(cmd, 0);
		
		// Step 2: Generate server certificate signing request
		debug(LOG_INFO, "Generating server certificate: %s", config->https_server->svr_crt_file);
		snprintf(cmd, sizeof(cmd), 
			"openssl req -new -nodes -out %s -keyout %s "
			"-subj \"/C=CN/ST=Beijing/L=Beijing/O=apfree/CN=apfree.com\"", 
			DEFAULT_SVR_CRT_REQ_FILE, config->https_server->svr_key_file);
		execute(cmd, 0);
		
		// Step 3: Sign the server certificate with CA (this is why CA must exist first)
		snprintf(cmd, sizeof(cmd), 
			"openssl x509 -req -days 3650 -in %s -CA %s -CAkey %s -set_serial 01 -out %s", 
			DEFAULT_SVR_CRT_REQ_FILE, DEFAULT_CA_CRT_FILE, DEFAULT_CA_KEY_FILE, 
			config->https_server->svr_crt_file);
		execute(cmd, 0);
		
		// Verify certificate files after generation
		debug(LOG_INFO, "Verifying generated certificate files...");
		if (!verify_cert_files(config->https_server->ca_crt_file, 
								config->https_server->svr_crt_file)) {
			debug(LOG_CRIT, "FATAL: Certificate generation failed! "
				"Certificate files are missing or empty after generation. "
				"CA cert: %s, Server cert: %s. Terminating apfree-wifidog.",
				config->https_server->ca_crt_file, 
				config->https_server->svr_crt_file);
			termination_handler(0);
		}
		
		debug(LOG_INFO, "Certificate generation and verification successful");
	} else {
		debug(LOG_INFO, "Certificate files already exist and are valid");
	}
}

/**
 * @brief get device's name from dnsmasq's dhcp.leases file 
 */
void
get_client_name(t_client *client)
{
	if (!client)
		return;

	const char *target_ip = NULL;
	if (client->ip && is_valid_ip(client->ip))
		target_ip = client->ip;
	else if (client->ip6 && is_valid_ip6(client->ip6))
		target_ip = client->ip6;
	else
		return;

	FILE *f_dhcp = fopen("/tmp/dhcp.leases", "r");
	if (!f_dhcp)
		return;

	char line[512];
	while (fgets(line, sizeof(line), f_dhcp)) {
		char lease_mac[64] = {0};
		char lease_ip[64] = {0};
		char lease_name[128] = {0};
		if (sscanf(line, "%*s %63s %63s %127s", lease_mac, lease_ip, lease_name) == 3) {
			if (strcmp(lease_ip, target_ip) == 0 && strcmp(lease_name, "*") != 0 && lease_name[0] != '\0') {
				if (client->name)
					free(client->name);
				client->name = safe_strdup(lease_name);
				debug(LOG_INFO, "get_client_name [%s]", lease_name);
				break;
			}
		}
	}
	fclose(f_dhcp);
}

bool
is_openwrt_platform(void)
{
	if (access("/etc/openwrt_release", F_OK) == 0)
		return true;
	return false;
}

int g_online_clients;
char *g_version;
char *g_type;
char *g_name;

static int
get_cpu_temperature(void)
{
	const char *thermal_paths[] = {
		"/sys/class/thermal/thermal_zone0/temp",
		"/sys/class/thermal/thermal_zone1/temp",
		"/sys/class/thermal/thermal_zone2/temp",
		"/sys/class/hwmon/hwmon0/temp1_input",
		"/sys/class/hwmon/hwmon1/temp1_input",
		"/sys/class/hwmon/hwmon2/temp1_input",
		NULL
	};
	FILE *fh = NULL;
	int raw_temp = 0;
	int temp_celsius = -1;

	for (int i = 0; thermal_paths[i] != NULL; i++) {
		fh = fopen(thermal_paths[i], "r");
		if (fh) {
			if (fscanf(fh, "%d", &raw_temp) == 1) {
				temp_celsius = (raw_temp + 500) / 1000;
				fclose(fh);
				break;
			}
			fclose(fh);
		}
	}
	return temp_celsius;
}

void
get_sys_info(struct sys_info *info)
{
	FILE *fh = NULL;

	if (info == NULL)
		return;

	info->cpu_usage = get_cpu_usage();
	info->cpu_temp = get_cpu_temperature();
	info->wifidog_uptime = time(NULL) - started_time;

	if ((fh = fopen("/proc/uptime", "r"))) {
		if (fscanf(fh, "%lu", &info->sys_uptime) != 1)
			debug(LOG_CRIT, "Failed to read uptime");
		fclose(fh);
	}

	if ((fh = fopen("/proc/meminfo", "r"))) {
		while (!feof(fh)) {
			if (fscanf(fh, "MemFree: %u", &info->sys_memfree) == 0) {
				while (!feof(fh) && fgetc(fh) != '\n')
					;
			} else {
				break;
			}
		}
		fclose(fh);
	}

	if ((fh = fopen("/proc/loadavg", "r"))) {
		if (fscanf(fh, "%f", &info->sys_load) != 1)
			debug(LOG_CRIT, "Failed to read loadavg");
		fclose(fh);
	}

	if ((fh = fopen("/proc/sys/net/netfilter/nf_conntrack_count", "r"))) {
		if (fscanf(fh, "%lu", &info->nf_conntrack_count) != 1)
			debug(LOG_CRIT, "Failed to read nf_conntrack_count");
		fclose(fh);
	}

	if (!g_version) {
		FILE *release_file = fopen("/etc/openwrt_release", "r");
		if (release_file) {
			char line[256];
			while (fgets(line, sizeof(line), release_file)) {
				if (strncmp(line, "DISTRIB_REVISION=", 17) == 0) {
					char *value = line + 17;
					if (value[0] == '\'' && strlen(value) > 1) {
						value++;
						char *end_quote = strchr(value, '\'');
						if (end_quote)
							*end_quote = '\0';
					}
					char *newline = strchr(value, '\n');
					if (newline)
						*newline = '\0';
					if (value[0] == 'r') {
						char *dash = strchr(value, '-');
						if (dash)
							*dash = '\0';
						g_version = safe_strdup(value);
					}
					break;
				}
			}
			fclose(release_file);
		}
	}

	if (!g_type) {
		if ((fh = fopen("/var/sysinfo/board_type", "r"))) {
			char name[32] = {0};
			if (fgets(name, 31, fh)) {
				trim_newline(name);
				if (strlen(name) > 0)
					g_type = safe_strdup(name);
			}
			fclose(fh);
		}
	}

	if (!g_name) {
		if ((fh = fopen("/var/sysinfo/board_name", "r"))) {
			char name[32] = {0};
			if (fgets(name, 31, fh)) {
				trim_newline(name);
				if (strlen(name) > 0)
					g_name = safe_strdup(name);
			}
			fclose(fh);
		}
	}
}

int
wd_ssl_ctx_setup_client(SSL_CTX *ctx, const char *cafile, int insecure)
{
	if (!ctx)
		return -1;

	SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

	if (insecure) {
		SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
		return 0;
	}

	int ca_loaded = 0;
	if (cafile && cafile[0]) {
		if (SSL_CTX_load_verify_locations(ctx, cafile, NULL) == 1)
			ca_loaded = 1;
		else
			debug(LOG_WARNING, "Failed to load CA bundle '%s'", cafile);
	} else {
		if (SSL_CTX_set_default_verify_paths(ctx) == 1)
			ca_loaded = 1;
		if (access("/etc/ssl/certs/ca-certificates.crt", R_OK) == 0) {
			if (SSL_CTX_load_verify_locations(ctx, "/etc/ssl/certs/ca-certificates.crt",
							  access("/etc/ssl/certs", R_OK | X_OK) == 0 ? "/etc/ssl/certs" : NULL) == 1)
				ca_loaded = 1;
		} else if (access("/etc/ssl/certs", R_OK | X_OK) == 0) {
			if (SSL_CTX_load_verify_locations(ctx, NULL, "/etc/ssl/certs") == 1)
				ca_loaded = 1;
		}
	}

	if (!ca_loaded) {
		debug(LOG_WARNING, "No system CA store loaded; outbound TLS verification will fail for untrusted certs");
	}

	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	return 0;
}

static const char *
normalize_ssl_verify_host(const char *host, char *ip_buf, size_t ip_buf_size)
{
	size_t hlen = strlen(host);
	if (hlen < 4 || host[0] != '[' || host[hlen - 1] != ']')
		return host;
	if (hlen - 2 >= ip_buf_size)
		return NULL;
	memcpy(ip_buf, host + 1, hlen - 2);
	ip_buf[hlen - 2] = '\0';
	if (!is_valid_ip6(ip_buf))
		return NULL;
	return ip_buf;
}

static int
apply_ssl_peer_verify(SSL *ssl, const char *verify_target, int is_ip)
{
	SSL_set_verify(ssl, SSL_VERIFY_PEER, NULL);
	X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
	if (!param) {
		debug(LOG_ERR, "SSL_get0_param failed for %s", verify_target);
		return -1;
	}
	int ok = is_ip
		? X509_VERIFY_PARAM_set1_ip_asc(param, verify_target)
		: X509_VERIFY_PARAM_set1_host(param, verify_target, 0);
	if (ok != 1) {
		debug(LOG_ERR, "X509_VERIFY_PARAM_set1_%s failed for %s",
		      is_ip ? "ip_asc" : "host", verify_target);
		return -1;
	}
	return 0;
}

int
wd_ssl_setup_host_verify(SSL *ssl, const char *host, int insecure)
{
	if (!ssl || !host || !host[0])
		return -1;

	char ip_buf[INET6_ADDRSTRLEN] = {0};
	const char *verify_target = normalize_ssl_verify_host(host, ip_buf, sizeof(ip_buf));
	if (!verify_target)
		return -1;

	int is_ip = is_valid_ip(verify_target) || is_valid_ip6(verify_target);
	if (!is_ip && SSL_set_tlsext_host_name(ssl, verify_target) != 1) {
		debug(LOG_ERR, "SSL_set_tlsext_host_name failed for %s", verify_target);
		return -1;
	}

	if (insecure) {
		SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
		return 0;
	}
	return apply_ssl_peer_verify(ssl, verify_target, is_ip);
}
