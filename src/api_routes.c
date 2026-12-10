// SPDX-License-Identifier: GPL-3.0-only

#include "common.h"
#include "api_handlers.h"

/**
 * @brief Unified API routing table for downlink commands
 *
 * This table maps operation/message type names to their handler functions.
 * Used for server-to-client command routing via MQTT and WebSocket.
 *
 * Note: Upward reports (heartbeat/connect/bootstrap) are NOT in this table—
 * they are handled directly in mqtt_thread and ws_thread.
 */
static const api_route_entry_t api_routes[] = {
	// System info & status (downlink queries)
    {"get_sys_info",                    handle_get_sys_info_request, API_ACL_NORMAL},
    {"get_status",                      handle_get_aw_status_request, API_ACL_NORMAL},

	// Authentication & client management
    {"gateway_heartbeat",               handle_gateway_state_heartbeat_request, API_ACL_NORMAL},
	{"auth",                            handle_auth_request, API_ACL_NORMAL},
	{"kickoff",                         handle_kickoff_request, API_ACL_NORMAL},
	{"tmp_pass",                        handle_tmp_pass_request, API_ACL_PRIVILEGED},
	{"get_client_info",                 handle_get_client_info_request, API_ACL_NORMAL},
	{"get_clients",                     handle_get_clients_request, API_ACL_NORMAL},
    {"shell",                           handle_shell_request, API_ACL_PRIVILEGED},

	// Firmware management
	{"get_firmware_info",               handle_get_firmware_info_request, API_ACL_NORMAL},
	{"firmware_upgrade",                handle_firmware_upgrade_request, API_ACL_PRIVILEGED},
	{"ota",                             handle_firmware_upgrade_request, API_ACL_PRIVILEGED},

	// Device configuration
    {"update_device_info",              handle_update_device_info_request, API_ACL_PRIVILEGED},
    {"get_device_info",                 handle_get_device_info_request, API_ACL_NORMAL},
	{"set_auth_serv",                   handle_set_auth_server_request, API_ACL_PRIVILEGED},
    {"get_auth_serv",                   handle_get_auth_server_request, API_ACL_NORMAL},
    {"set_mqtt_serv",                   handle_set_mqtt_server_request, API_ACL_PRIVILEGED},
    {"get_mqtt_serv",                   handle_get_mqtt_server_request, API_ACL_NORMAL},
    {"set_websocket_serv",              handle_set_websocket_server_request, API_ACL_PRIVILEGED},
    {"get_websocket_serv",              handle_get_websocket_server_request, API_ACL_NORMAL},
    {"reboot_device",                   handle_reboot_device_request, API_ACL_PRIVILEGED},
    {"set_privileged_ops",              handle_set_privileged_ops_request, API_ACL_NORMAL},
    {"get_privileged_ops",              handle_get_privileged_ops_request, API_ACL_NORMAL},

	// WiFi management
	{"get_wifi_info",                   handle_get_wifi_info_request, API_ACL_NORMAL},
    {"set_wifi_info",                   handle_set_wifi_info_request, API_ACL_PRIVILEGED},
    {"scan_wifi",                       handle_scan_wifi_request, API_ACL_NORMAL},
    {"set_wifi_relay",                  handle_set_wifi_relay_request, API_ACL_PRIVILEGED},
    {"delete_wifi_relay",               handle_delete_wifi_relay_request, API_ACL_PRIVILEGED},
    {"unset_wifi_relay",                handle_delete_wifi_relay_request, API_ACL_PRIVILEGED},

    // VPN management
    {"get_ipsec_vpn",                   handle_get_ipsec_vpn_request, API_ACL_NORMAL},
    {"set_ipsec_vpn",                   handle_set_ipsec_vpn_request, API_ACL_PRIVILEGED},
    {"get_ipsec_vpn_status",            handle_get_ipsec_vpn_status_request, API_ACL_NORMAL},
    {"get_wireguard_vpn",               handle_get_wireguard_vpn_request, API_ACL_NORMAL},
    {"set_wireguard_vpn",               handle_set_wireguard_vpn_request, API_ACL_PRIVILEGED},
    {"get_wireguard_vpn_status",        handle_get_wireguard_vpn_status_request, API_ACL_NORMAL},
    {"generate_wireguard_keys",         handle_generate_wireguard_keys_request, API_ACL_PRIVILEGED},

    // VPN route management
    {"get_vpn_routes",                  handle_get_vpn_routes_request, API_ACL_NORMAL},
    {"set_vpn_routes",                  handle_set_vpn_routes_request, API_ACL_PRIVILEGED},
    {"delete_vpn_routes",               handle_delete_vpn_routes_request, API_ACL_PRIVILEGED},

    // Flow control / BPF management (aw-bpfctl wrapper)
    {"bpf_add",                         handle_bpf_add_request, API_ACL_PRIVILEGED},
    {"qos_monitor_add_by_ipv4",         handle_bpf_add_request, API_ACL_PRIVILEGED},
    {"qos_monitor_add_by_ipv6",         handle_bpf_add_request, API_ACL_PRIVILEGED},
    {"qos_monitor_add_by_mac",          handle_bpf_add_request, API_ACL_PRIVILEGED},
    {"bpf_del",                         handle_bpf_del_request, API_ACL_PRIVILEGED},
    {"qos_monitor_del_by_ipv4",         handle_bpf_del_request, API_ACL_PRIVILEGED},
    {"qos_monitor_del_by_ipv6",         handle_bpf_del_request, API_ACL_PRIVILEGED},
    {"qos_monitor_del_by_mac",          handle_bpf_del_request, API_ACL_PRIVILEGED},
    {"bpf_flush",                       handle_bpf_flush_request, API_ACL_PRIVILEGED},
    {"qos_monitor_flush_by_ipv4",       handle_bpf_flush_request, API_ACL_PRIVILEGED},
    {"qos_monitor_flush_by_ipv6",       handle_bpf_flush_request, API_ACL_PRIVILEGED},
    {"qos_monitor_flush_by_mac",        handle_bpf_flush_request, API_ACL_PRIVILEGED},
    {"bpf_json",                        handle_bpf_json_request, API_ACL_NORMAL},
    {"qos_get_traffic_json_by_ipv4",    handle_bpf_json_request, API_ACL_NORMAL}, // Alias for bpf_json
    {"qos_get_traffic_json_by_ipv6",    handle_bpf_json_request, API_ACL_NORMAL}, // Alias for bpf_json
    {"qos_get_traffic_json_by_mac",     handle_bpf_json_request, API_ACL_NORMAL}, // Alias for bpf_json
    {"qos_get_l7_traffic_json",         handle_bpf_json_request, API_ACL_NORMAL}, // Alias for bpf_json
    {"qos_get_supported_l7_lib_json",   handle_bpf_json_request, API_ACL_NORMAL}, // Alias for bpf_json
    {"bpf_update",                      handle_bpf_update_request, API_ACL_PRIVILEGED},
    {"qos_rule_update_by_ipv4",         handle_bpf_update_request, API_ACL_PRIVILEGED},
    {"qos_rule_update_by_ipv6",         handle_bpf_update_request, API_ACL_PRIVILEGED},
    {"qos_rule_update_by_mac",          handle_bpf_update_request, API_ACL_PRIVILEGED},
    {"bpf_update_all",                  handle_bpf_update_all_request, API_ACL_PRIVILEGED},
    {"qos_update_all_by_ipv4",          handle_bpf_update_all_request, API_ACL_PRIVILEGED},
    {"qos_update_all_by_ipv6",          handle_bpf_update_all_request, API_ACL_PRIVILEGED},
    {"qos_update_all_by_mac",           handle_bpf_update_all_request, API_ACL_PRIVILEGED},

    // Trusted domains
    // Note: Use `sync_trusted_domain` as the canonical operation name.
    {"sync_trusted_domain",             handle_sync_trusted_domain_request, API_ACL_PRIVILEGED},
	{"get_trusted_domains",             handle_get_trusted_domains_request, API_ACL_NORMAL},
	{"sync_trusted_wildcard_domains",   handle_sync_trusted_wildcard_domains_request, API_ACL_PRIVILEGED},
    {"get_trusted_wildcard_domains",    handle_get_trusted_wildcard_domains_request, API_ACL_NORMAL},
    // Trusted MACs (added)
    {"sync_trusted_mac",                handle_sync_trusted_mac_request, API_ACL_PRIVILEGED},
    {"get_trusted_mac",                 handle_get_trusted_mac_request, API_ACL_NORMAL},
    // Untrusted MACs (blacklist)
    {"sync_untrusted_mac",              handle_sync_untrusted_mac_request, API_ACL_PRIVILEGED},
    {"get_untrusted_mac",               handle_get_untrusted_mac_request, API_ACL_NORMAL},

	// End marker
	{NULL, NULL, API_ACL_NORMAL}
};

const api_route_entry_t*
api_get_routes(void)
{
	return api_routes;
}
