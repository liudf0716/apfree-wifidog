
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */


#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <unistd.h> 
#include <strings.h>

#include "common.h"
#include "auth.h"
#include "conf.h"
#include "centralserver.h"
#include "client_list.h"
#include "debug.h"
#include "portal_cache.h"
#include "firewall.h"
#include "http.h"
#include "gateway.h"
#include "safe.h"
#include "util.h"
#include "wdctlx_thread.h"
#include "client_snapshot.h"
#include "wd_util.h"
#include "version.h"
#include "wd_client.h"
#include "portal_ticket.h"
#include "roam_sync.h"

// Define max allowed file size (10KB)
#define MAX_HTML_FILE_SIZE (10 * 1024)

#define SUCCESS_PAGE_MSG  "<!DOCTYPE html>"	\
				"<html>"						\
				"<title>Success</title>"		\
				"<body>"	\
				"Success"	\
				"</body>"	\
				"</html>"

#define AW_LOCAL_REDIRECT_MSG  "<!DOCTYPE html>"	\
                "<html>"						\
                "<title>apfree-wifidog redirect ...</title>"		\
                "<script type=\"text/javascript\">"	\
                    "window.setTimeout(function() {location.href = \"%s\";}, 10);"  \
                "</script>"	\
                "<body>"	\
                "apfree-wifidog redirect ..."	\
                "</body>"	\
                "</html>"

extern struct evbuffer *evb_internet_offline_page, *evb_authserver_offline_page;
extern redir_file_buffer_t *wifidog_redir_html;
extern pthread_mutex_t g_resource_lock;

static void ev_http_resend(struct evhttp_request *req, const int is_ssl);
static int process_wired_device_pass(struct evhttp_request *req, const char *mac);
static void ev_http_respond_options(struct evhttp_request *req);
static void ev_http_send_success_page(struct evhttp_request *req);
static void ev_http_send_redirect(struct evhttp_request *req, const char *redir_url, const char *msg, const uint32_t delay);
#ifndef AW_VPP
static int process_already_login_client(struct evhttp_request *req, const char *mac, const char *remote_host, const int addr_type, const int is_ssl);
#endif



static char *
copy_local_portal_url(void)
{
    char *portal = NULL;
    LOCK_CONFIG();
    s_config *cfg = config_get_config();
    if (cfg && cfg->local_portal)
        portal = safe_strdup(cfg->local_portal);
    UNLOCK_CONFIG();
    return portal;
}

typedef struct {
    unsigned char ch;
    const char *js;
    size_t js_len;
    const char *html;
    size_t html_len;
} redirect_escape_entry_t;

static const redirect_escape_entry_t *
find_redirect_escape(unsigned char c)
{
    static const redirect_escape_entry_t table[] = {
        { '\'', "\\'",   2, "&#39;",  5 },
        { '"',  "\\\"",  2, "&quot;", 6 },
        { '\\', "\\\\",  2, "\\",     1 },
        { '<',  "\\x3c", 4, "&lt;",   4 },
        { '>',  "\\x3e", 4, "&gt;",   4 },
        { '&',  "&",     1, "&amp;",  5 },
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (table[i].ch == c) {
            return &table[i];
        }
    }
    return NULL;
}

static void
append_redirect_escaped(unsigned char c, char **jdst, char **hdst, char **rdst)
{
    if (*rdst) {
        *(*rdst)++ = (char)c;
    }
    const redirect_escape_entry_t *esc = find_redirect_escape(c);
    if (*jdst) {
        if (esc) {
            memcpy(*jdst, esc->js, esc->js_len);
            *jdst += esc->js_len;
        } else {
            *(*jdst)++ = (char)c;
        }
    }
    if (*hdst) {
        if (esc) {
            memcpy(*hdst, esc->html, esc->html_len);
            *hdst += esc->html_len;
        } else {
            *(*hdst)++ = (char)c;
        }
    }
}

static char *
alloc_optional_escape_buf(char **out_ptr, size_t size, int *alloc_err)
{
    if (!out_ptr) {
        return NULL;
    }
    char *buf = malloc(size);
    if (!buf) {
        *alloc_err = 1;
    }
    return buf;
}

static int
escape_redirect_url(const char *url, char **js_out, char **html_out, char **hdr_out)
{
    if (!url) url = "";
    size_t url_len = strlen(url);
    int alloc_err = 0;

    char *js_url = alloc_optional_escape_buf(js_out, url_len * 4 + 1, &alloc_err);
    char *html_url = alloc_optional_escape_buf(html_out, url_len * 6 + 1, &alloc_err);
    char *hdr_url = alloc_optional_escape_buf(hdr_out, url_len + 1, &alloc_err);
    if (alloc_err) {
        free(js_url);
        free(html_url);
        free(hdr_url);
        return -1;
    }

    char *jdst = js_url;
    char *hdst = html_url;
    char *rdst = hdr_url;

    for (const char *src = url; *src; src++) {
        unsigned char c = (unsigned char)*src;
        if (c >= 0x20 && c != 0x7f) {
            append_redirect_escaped(c, &jdst, &hdst, &rdst);
        }
    }
    if (jdst) {
        *jdst = '\0';
        *js_out = js_url;
    }
    if (hdst) {
        *hdst = '\0';
        *html_out = html_url;
    }
    if (rdst) {
        *rdst = '\0';
        *hdr_out = hdr_url;
    }
    return 0;
}

/**
 * @brief reply client to resend its request
 * 
 */ 
static void
ev_http_resend(struct evhttp_request *req, const int is_ssl)
{
    char *orig_url = wd_get_orig_url(req, is_ssl, 0);
    if (!orig_url) {
        orig_url = copy_local_portal_url();
        if (!orig_url) {                     /* nothing to resend to */
            evhttp_send_error(req, HTTP_INTERNAL, "No portal configured");
            return;
        }
    }

    ev_http_send_redirect(req, orig_url, "resend its request", 0);
    free(orig_url);
}


/**
 * @brief If the client already login but get different ip after reconnect gateway device
 * 
 * @return 1 end the http request or 0 continue the request
 */ 
#ifndef AW_VPP
static int
process_already_login_client(struct evhttp_request *req, const char *mac, const char *remote_host, const int addr_type, const int is_ssl)
{
    // Input validation
    if (!mac || !remote_host) {
        debug(LOG_ERR, "Invalid parameters: mac or remote_host is NULL");
        return 0;
    }

    if (addr_type != 1 && addr_type != 2) {
        debug(LOG_ERR, "Invalid address type: %d", addr_type);
        return 0;
    }

    LOCK_CLIENT_LIST();
    t_client *client = client_list_find_by_mac(mac);
    
    // Client not found in local list
    if (!client) {
        t_roam_cache_entry roam_entry;
        if (roam_cache_lookup(mac, &roam_entry)) {
            t_gateway_setting *gw = get_gateway_setting_by_addr(remote_host, addr_type);
            client = client_list_add(remote_host, mac, roam_entry.token, gw);
            if (client) {
                t_client *dup = client_dup(client);
                client->auth_type = AUTH_TYPE_ROAMING;
                client->fw_connection_state = FW_MARK_KNOWN;
                UNLOCK_CLIENT_LIST();
                if (dup) {
                    fw_allow(dup, FW_MARK_KNOWN);
                    client_free_node(dup);
                }
                debug(LOG_INFO, "Instant roaming bypass applied for %s (%s)", mac, remote_host);
                return 1;
            }
        }
        UNLOCK_CLIENT_LIST();
        return 0;
    }

    // Log client info for debugging
    debug(LOG_DEBUG, "Found client %s: ip [%s] ip6 [%s] remote_host [%s] addr_type [%d]",
        mac,
        client->ip ? client->ip : "N/A",
        client->ip6 ? client->ip6 : "N/A",
        remote_host, addr_type);

    int action = 0; // 0: no action, 1: IP changed, 2: Adding additional IP
    char old_ip_to_deny[INET6_ADDRSTRLEN] = {0};

    // Handle IPv4
    if (addr_type == 1) {
        if (client->ip && strcmp(client->ip, remote_host) != 0) {
            // IP changed
            snprintf(old_ip_to_deny, sizeof(old_ip_to_deny), "%s", client->ip);
            free(client->ip);
            client->ip = safe_strdup(remote_host);
            action = 1;
        } else if (!client->ip) {
            // Adding IPv4 to existing IPv6 client
            client->ip = safe_strdup(remote_host);
            action = 2;
        }
    }
    // Handle IPv6
    else if (addr_type == 2) {
        if (client->ip6 && strcmp(client->ip6, remote_host) != 0) {
            // IP changed
            snprintf(old_ip_to_deny, sizeof(old_ip_to_deny), "%s", client->ip6);
            free(client->ip6);
            client->ip6 = safe_strdup(remote_host);
            action = 1;
        } else if (!client->ip6) {
            // Adding IPv6 to existing IPv4 client
            client->ip6 = safe_strdup(remote_host);
            action = 2;
        }
    }
    UNLOCK_CLIENT_LIST();

    // Update firewall rules outside lock
    if (action != 0) {
        fw_allow_ip_mac(remote_host, mac, FW_MARK_KNOWN);
        if (action == 1 && old_ip_to_deny[0]) {
            fw_deny_ip_mac(old_ip_to_deny, mac, FW_MARK_KNOWN);
        }
    }

    // Update firewall rules if needed
    if (action == 1) {
        ev_http_send_success_page(req);
        debug(LOG_INFO, "Updated client %s with new %s address: %s", 
            mac, (addr_type == 1) ? "IPv4" : "IPv6", remote_host);
    } else if (action == 2) {
        ev_http_send_success_page(req);
        debug(LOG_INFO, "Added %s address %s to existing client %s",
            (addr_type == 1) ? "IPv4" : "IPv6", remote_host, mac);
    }

    return action;
}
#endif

static int
process_wired_device_pass(struct evhttp_request *req, const char *mac)
{
	if (!mac) return 0;
	
    if (br_is_device_wired(mac)) {
        if (!is_trusted_mac(mac))
            client_snapshot_add_trusted_mac(mac, 0, "wired");
        ev_http_resend(req, 0);
        return 1;
    }
    return 0;
}

static void
ev_http_respond_options(struct evhttp_request *req)
{
    struct evbuffer *evb = evbuffer_new();
    if (!evb) {
        evhttp_send_error(req, 500, "Internal error");
        return;
    }
    evhttp_add_header(evhttp_request_get_output_headers(req), "Access-Control-Allow-Origin", "*");
    evhttp_add_header(evhttp_request_get_output_headers(req), "Access-Control-Allow-Headers", "*");
    evhttp_add_header(evhttp_request_get_output_headers(req), "Access-Control-Allow-Methods", "GET,POST,OPTIONS,DELETE,PUT");
    evbuffer_add_printf(evb, "options success");
    evhttp_send_reply(req, 204, "options success", evb);
    evbuffer_free(evb);
}

/**
 * @brief reply success page to client
 * 
 */
static void
ev_http_send_success_page(struct evhttp_request *req)
{
    struct evbuffer *evb = evbuffer_new();
    if (!evb) {
        evhttp_send_error(req, HTTP_INTERNAL, "Failed to evbuffer_new");
        return;
    }
    evbuffer_add(evb, SUCCESS_PAGE_MSG, strlen(SUCCESS_PAGE_MSG));
    evhttp_add_header(evhttp_request_get_output_headers(req), "Connection", "close");
    evhttp_send_reply(req, HTTP_OK, "OK", evb);
    evbuffer_free(evb);
}

/**
 * @brief Replace multiple placeholders in a template string with their corresponding values
 *
 * @param template The template string containing placeholders
 * @param placeholders Array of placeholder strings to be replaced
 * @param values Array of values to replace the placeholders with
 * @param count Number of placeholder/value pairs
 * @return Newly allocated string with replacements made, or NULL on failure
 */
static char *
replace_placeholder_multi(const char *template, const char **placeholders, const char **values, size_t count) {
    if (!template || !placeholders || !values || count == 0) {
        return NULL;
    }

    int need_replace = 0;
    for (size_t i = 0; i < count; i++) {
        if (!placeholders[i] || !values[i]) {
            debug(LOG_ERR, "Invalid placeholder or value");
            return NULL;
        }
        if (strstr(template, placeholders[i])) {
            need_replace = 1;
        }
    }

    if (!need_replace) {
        debug(LOG_DEBUG, "No placeholders found in template");
        return safe_strdup(template);
    }

    // Calculate required buffer size by counting exact occurrences of each placeholder
    size_t total_len = strlen(template) + 1;
    size_t *placeholder_lens = malloc(count * sizeof(size_t));
    size_t *value_lens = malloc(count * sizeof(size_t));
    size_t *occurrences = calloc(count, sizeof(size_t));
    
    if (!placeholder_lens || !value_lens || !occurrences) {
        free(placeholder_lens);
        free(value_lens);
        free(occurrences);
        return NULL;
    }

    for (size_t i = 0; i < count; i++) {
        placeholder_lens[i] = strlen(placeholders[i]);
        value_lens[i] = strlen(values[i]);
        
        // Count exact occurrences of placeholders[i] in template
        const char *pos = template;
        while ((pos = strstr(pos, placeholders[i])) != NULL) {
            occurrences[i]++;
            pos += placeholder_lens[i];
        }

        // Adjust total length for all occurrences
        if (value_lens[i] > placeholder_lens[i]) {
            total_len += occurrences[i] * (value_lens[i] - placeholder_lens[i]);
        }
    }

    free(occurrences);

    // Allocate final buffer
    char *result = malloc(total_len);
    if (!result) {
        free(placeholder_lens);
        free(value_lens);
        return NULL;
    }

    const char *src = template;
    char *dst = result;
    
    while (*src) {
        int replaced = 0;
        for (size_t i = 0; i < count; i++) {
            if (strncmp(src, placeholders[i], placeholder_lens[i]) == 0) {
                memcpy(dst, values[i], value_lens[i]);
                dst += value_lens[i];
                src += placeholder_lens[i];
                replaced = 1;
                break;
            }
        }
        if (!replaced) {
            *dst++ = *src++;
        }
    }
    *dst = '\0';

    free(placeholder_lens);
    free(value_lens);
    return result;
}

static struct evbuffer *
process_custom_auth_offline_page(const char *ip, const char *port, const char *proto, const char *client_ip, const char *client_mac)
{
    struct evbuffer *evb = evbuffer_new();
    if (!evb) {
        return NULL;
    }

    const char *placeholders[] = {
        "{{ip}}",
        "{{port}}",
        "{{proto}}",
        "{{client_ip}}",
        "{{client_mac}}"
    };

    const char *values[] = {
        ip,
        port,
        proto,
        client_ip,
        client_mac
    };

    char *page = replace_placeholder_multi((const char *)evbuffer_pullup(evb_authserver_offline_page, -1), placeholders, values, sizeof(placeholders) / sizeof(placeholders[0]));
    if (!page) {
        evbuffer_free(evb);
        return NULL;
    }

    evbuffer_add(evb, page, strlen(page));
    free(page);
    return evb;
}


/**
 * @brief reply client error of gw internet offline or auth server offline
 * 
 * @param req  The http request
 * @param type 1: internet not online
 *             other: auth server offline
 */
void
ev_http_reply_client_error(struct evhttp_request *req, enum reply_client_page_type type, 
    char *ip, char *port, char *proto, char *client_ip, char *client_mac)
{
    struct evbuffer *evb;
    switch(type) {
    case INTERNET_OFFLINE:
        evb = evbuffer_new();
        // lock extern pthread_mutex_t g_resource_lock;
        pthread_mutex_lock(&g_resource_lock);
        // copy evb_internet_offline_page to evb
        {
            size_t len = evbuffer_get_length(evb_internet_offline_page);
            if (len > 0) {
                const void *data = evbuffer_pullup(evb_internet_offline_page, -1);
                if (data) {
                    evbuffer_add(evb, data, len);
                }
            }
        }
        pthread_mutex_unlock(&g_resource_lock);
        break;
    case AUTHSERVER_OFFLINE:
        evb = evbuffer_new();
        pthread_mutex_lock(&g_resource_lock);
        {
            size_t len = evbuffer_get_length(evb_authserver_offline_page);
            if (len > 0) {
                const void *data = evbuffer_pullup(evb_authserver_offline_page, -1);
                if (data) {
                    evbuffer_add(evb, data, len);
                }
            }
        }
        pthread_mutex_unlock(&g_resource_lock);
        break;
    case LOCAL_CUSTROM_AUTH:
        pthread_mutex_lock(&g_resource_lock);
        evb = process_custom_auth_offline_page(ip, port, proto, client_ip, client_mac);
        pthread_mutex_unlock(&g_resource_lock);
        break;
    case LOCAL_AUTH:
    default: {
        char redir_url[256] = {0};
        if (!is_valid_ip(ip))
            snprintf(redir_url, sizeof(redir_url), "%s://[%s]:%s/wifidog/local_auth?ip=%s&mac=%s", proto, ip, port, client_ip, client_mac);
        else
            snprintf(redir_url, sizeof(redir_url), "%s://%s:%s/wifidog/local_auth?ip=%s&mac=%s", proto, ip, port, client_ip, client_mac);
        debug(LOG_DEBUG, "local auth redir_url: %s", redir_url);
        char *js_url = NULL;
        if (escape_redirect_url(redir_url, &js_url, NULL, NULL) == 0 && js_url) {
            evb = evbuffer_new();
            if (evb)
                evbuffer_add_printf(evb, AW_LOCAL_REDIRECT_MSG, js_url);
            free(js_url);
        } else {
            evb = NULL;
        }
        break;
    }
    }

    if (!evb) {
        evhttp_send_error(req, HTTP_INTERNAL, "Failed to evbuffer_new");
        debug(LOG_ERR, "Failed to evbuffer_new");
        return;
    }

    debug(LOG_DEBUG, "reply client type: %d", type);
    evhttp_add_header(evhttp_request_get_output_headers(req), "Connection", "close");
    evhttp_send_reply(req, 200, "OK", evb);
    evbuffer_free(evb);
}

int
ev_http_connection_get_peer(struct evhttp_connection *evcon, char **remote_host, uint16_t *port)
{
    char *ip = NULL;
    evhttp_connection_get_peer(evcon, &ip, port);
    if (ip == NULL) {
        debug(LOG_ERR, "evhttp_connection_get_peer failed");
        return 0;
    }
    debug(LOG_DEBUG, "get peer ip is %s", ip);

    struct sockaddr_storage ss;
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
    struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
    
    // Try IPv6 first
    if (inet_pton(AF_INET6, ip, &sin6->sin6_addr) > 0) {
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            // Handle IPv4-mapped IPv6 address
            struct in_addr ipv4_addr;
            memcpy(&ipv4_addr, &sin6->sin6_addr.s6_addr[12], 4);
            *remote_host = safe_malloc(INET_ADDRSTRLEN);
            if (!inet_ntop(AF_INET, &ipv4_addr, *remote_host, INET_ADDRSTRLEN)) {
                debug(LOG_ERR, "inet_ntop failed for IPv4-mapped address: %s", strerror(errno));
                free(*remote_host);
                return 0;
            }
            debug(LOG_DEBUG, "IPv4-mapped IPv6 address detected, converted to IPv4: %s", *remote_host);
            return 1; // IPv4
        } else {
            // Native IPv6 address
            *remote_host = safe_malloc(INET6_ADDRSTRLEN);
            if (!inet_ntop(AF_INET6, &sin6->sin6_addr, *remote_host, INET6_ADDRSTRLEN)) {
                debug(LOG_ERR, "inet_ntop failed for IPv6 address: %s", strerror(errno));
                free(*remote_host);
                return 0;
            }
            debug(LOG_DEBUG, "IPv6 address detected: %s", *remote_host);
            return 2; // IPv6
        }
    } 
    // Try IPv4
    else if (inet_pton(AF_INET, ip, &sin->sin_addr) > 0) {
        *remote_host = safe_malloc(INET_ADDRSTRLEN);
        if (!inet_ntop(AF_INET, &sin->sin_addr, *remote_host, INET_ADDRSTRLEN)) {
            debug(LOG_ERR, "inet_ntop failed for IPv4 address: %s", strerror(errno));
            free(*remote_host);
            return 0;
        }
        debug(LOG_DEBUG, "IPv4 address detected: %s", *remote_host);
        return 1; // IPv4
    }

    // If we get here, the address format was invalid
    debug(LOG_ERR, "Invalid IP address format: %s", ip);
    *remote_host = NULL;
    return 0;
}

/**
 * @brief Determine what type of offline page to show to clients
 * 
 * @return LOCAL_CUSTROM_AUTH if using custom auth offline page
 *         LOCAL_AUTH if using local auth mode without custom page
 *         AUTHSERVER_OFFLINE if auth server is offline in normal mode
 */
static enum reply_client_page_type
get_authserver_offline_page_type()
{
    // First check if we're in local auth mode
    if (!is_local_auth_mode()) {
        return AUTHSERVER_OFFLINE;
    }
    
    // In local auth mode, check if custom page is configured
    return is_custom_auth_offline_page() ? LOCAL_CUSTROM_AUTH : LOCAL_AUTH;
}

static int
is_captive_probe(struct evhttp_request *req)
{
    if (!req) return 0;
    const char *host = evhttp_request_get_host(req);
    const char *uri = evhttp_request_get_uri(req);
    const char *ua = evhttp_find_header(evhttp_request_get_input_headers(req), "User-Agent");

    if (ua && (strstr(ua, "CaptiveNetworkSupport") || strstr(ua, "wispr") || strstr(ua, "CaptivePortal")))
        return 1;

    if (host) {
        if (strstr(host, "apple.com") || strstr(host, "google") ||
            strstr(host, "gstatic") || strstr(host, "msftconnecttest") ||
            strstr(host, "msftncsi") || strstr(host, "miui") ||
            strstr(host, "oppomobile") || strstr(host, "huawei") ||
            strstr(host, "hicloud") || strstr(host, "hihonorcloud") ||
            strstr(host, "vivo") || strstr(host, "cloudflare") ||
            strstr(host, "qualcomm"))
            return 1;
    }

    if (uri) {
        if (strstr(uri, "hotspot-detect.html") ||
            strstr(uri, "generate_204") ||
            strstr(uri, "gen_204") ||
            strstr(uri, "connecttest.txt") ||
            strstr(uri, "ncsi.txt") ||
            strstr(uri, "canonical.html") ||
            strstr(uri, "mobile/status.php"))
            return 1;
    }

    return 0;
}

/**
 * @brief The 404 handler is also responsible for redirecting to the auth server
 * 
 */
void
ev_http_callback_404(struct evhttp_request *req, void *arg)
{
    /* Intercept portal cache requests */
    const char *uri = evhttp_request_get_uri(req);
    if (uri && strncmp(uri, "/wifidog/portal/cache/", 21) == 0) {
        ev_http_callback_portal_cache(req, arg);
        return;
    }

    if (arg == NULL) {
        debug(LOG_ERR, "ev_http_callback_404 arg is NULL");
        evhttp_send_error(req, 404, "Not Found");
        return;
    }
    int is_ssl = *((int *)arg);
    if (!is_online() && !is_auth_online()) {
        debug(LOG_INFO, "Internet is offline");
        ev_http_reply_client_error(req, INTERNET_OFFLINE, NULL, NULL, NULL, NULL, NULL);
        return;
    }

    char *remote_host = NULL;
    uint16_t port;
    int addr_type = ev_http_connection_get_peer(evhttp_request_get_connection(req), &remote_host, &port);
	if (addr_type == 0) return;
    

    struct bufferevent *bev = evhttp_connection_get_bufferevent(evhttp_request_get_connection(req));
    evutil_socket_t fd = bufferevent_getfd(bev);
    if (fd < 0) {
        free(remote_host);
        debug(LOG_ERR, "bufferevent_getfd failed: %s", strerror(errno));
        evhttp_send_error(req, 200, "Cant get client's fd");
        return;
    }

    t_gateway_setting *gw_setting = get_gateway_setting_by_addr(remote_host, addr_type);
    if (!gw_setting) {
        debug(LOG_ERR, "Failed to get gateway settings for address [%s] type [%d]", remote_host, addr_type);
        free(remote_host);
        evhttp_send_error(req, 200, "Cant get gateway setting by client's ip");
        return;
    }

    s_config *config = config_get_config();
    char mac[MAC_LENGTH] = {0};
    if (is_bypass_mode()) {
        snprintf(mac, sizeof(mac), "%s", "00:00:00:00:00:00");
    } else if (!br_arp_get_mac(gw_setting, remote_host, mac)) {
        debug(LOG_INFO, "get client's mac by ip [%s] failed", remote_host);
        free(remote_host);
        evhttp_send_error(req, 200, "Cant get client's mac by its ip");
        return;
    }
    
    // debug(LOG_DEBUG, "ev_http_callback_404 [%s : %s] address type [%d]", remote_host, mac, addr_type);

#ifndef AW_VPP
    if (process_already_login_client(req, mac, remote_host, addr_type, is_ssl)) {
        free(remote_host);
        return;
    }
#endif
     if (!is_bypass_mode() &&
         config->wired_passed && 
         process_wired_device_pass(req, mac))  {
        free(remote_host);
        return;
    }

    if (!is_auth_online() || is_local_auth_mode()) {
        char gw_port[8] = {0};
        snprintf(gw_port, sizeof(gw_port), "%d", config_get_config()->gw_port);
        enum reply_client_page_type r_type = get_authserver_offline_page_type();
        ev_http_reply_client_error(req, r_type, 
            addr_type==1?gw_setting->gw_address_v4:gw_setting->gw_address_v6, 
            gw_port, "http", remote_host, mac);
        free(remote_host);
        return;
    }    

    // Detect redirect loop: if the request host matches the auth server hostname,
    // the redirect URL has looped back to the gateway (because DNS resolves the auth
    // server domain to the gateway IP for unauthenticated clients). In this case,
    // we must NOT generate another redirect, or it will create an infinite loop.
    t_auth_serv *auth_server = get_auth_server();
    const char *req_host = evhttp_uri_get_host(evhttp_request_get_evhttp_uri(req));
    if (!req_host) req_host = evhttp_request_get_host(req);
    if (req_host && auth_server && auth_server->authserv_hostname &&
        strcasecmp(req_host, auth_server->authserv_hostname) == 0) {
        debug(LOG_WARNING, "Redirect loop detected: request host [%s] matches auth server hostname, "
              "serving offline page to break the loop for client [%s]", req_host, remote_host);
        char gw_port[8] = {0};
        snprintf(gw_port, sizeof(gw_port), "%d", config_get_config()->gw_port);
        ev_http_reply_client_error(req, AUTHSERVER_OFFLINE,
            addr_type==1?gw_setting->gw_address_v4:gw_setting->gw_address_v6,
            gw_port, "http", remote_host, mac);
        free(remote_host);
        return;
    }

    char *redir_url = wd_get_redir_url_to_auth(req, gw_setting, mac, remote_host, config->gw_port, config->device_id, is_ssl);
    if (!redir_url) {
        free(remote_host);
        evhttp_send_error(req, 200, "Cant get client's redirect to auth server's url");
        return;
    }
    
    if (!is_captive_probe(req) && config->js_redir)
        ev_http_send_js_redirect(req, redir_url);
    else
        ev_http_send_redirect(req, redir_url, "Redirect to login page", 0);

    free(remote_host);
    free(redir_url);
}

/**
 * @brief Client's status request
 * 
 */ 
void
ev_http_callback_status(struct evhttp_request *req, void *arg)
{
    char *status = get_status_text();
    struct evbuffer *buffer = evbuffer_new();

    evbuffer_add_printf(buffer, "<html><body><pre>%s</pre></body></html>", status);
    evhttp_add_header(evhttp_request_get_output_headers(req), "Connection", "close");
    evhttp_send_reply(req, HTTP_OK, "OK", buffer);

    free(status);
    evbuffer_free(buffer);
}

/**
 * @brief Convenience function to redirect the web browser to the auth server
 * 
 * @param req The request
 * @param url_fragment The end of the auth server URL to redirect to (the part after path)
 * @param text The text to include in the redirect header ant the mnual redirect title
 */
void
ev_http_send_redirect_to_auth(struct evhttp_request *req, const char *url_fragment, const char *text)
{
    char *url;
    t_auth_serv *auth_server = get_auth_server();

    safe_asprintf(&url, "%s://%s:%d%s%s",
        auth_server->authserv_use_ssl?"https":"http",
        auth_server->authserv_hostname, 
        auth_server->authserv_use_ssl?auth_server->authserv_ssl_port:auth_server->authserv_http_port,
        auth_server->authserv_path, url_fragment);

    ev_http_send_redirect(req, url, text, 0);
	free(url);
} 

/**
 * @brief Sends a redirect to the browser
 * @param req The http request
 * @param url The url to redirect to
 * @param text The text to include in the redirect header and the manual redirect link title.  NULL is acceptable
 */ 
static void
ev_http_send_redirect(struct evhttp_request * req, const char *url, const char *text, const uint32_t timeout)
{
    struct evbuffer *evb = evbuffer_new();
    if (!evb) {
        evhttp_send_error(req, 500, "Internal error");
        return;
    }

    char *js_url = NULL;
    char *html_url = NULL;
    char *hdr_url = NULL;
    if (escape_redirect_url(url, &js_url, &html_url, &hdr_url) != 0) {
        evbuffer_free(evb);
        evhttp_send_error(req, 500, "Internal error");
        return;
    }

    evbuffer_add_printf(evb, 
        "<html><head><title>302 Found</title>"
        "<script type=\"text/javascript\">"
        "window.location.href = '%s';"
        "</script></head>"
        "<body>Please wait, redirecting... If nothing happens, <a href='%s'>click here</a>.</body></html>",
        js_url, html_url);
    
    evhttp_add_header(evhttp_request_get_output_headers(req), "Location", hdr_url);
    free(js_url);
    free(html_url);
    free(hdr_url);

    evhttp_add_header(evhttp_request_get_output_headers(req), "Connection", "close");
    evhttp_add_header(evhttp_request_get_output_headers(req), "Cache-Control", "no-cache, no-store, must-revalidate");
    evhttp_add_header(evhttp_request_get_output_headers(req), "Pragma", "no-cache");
    evhttp_add_header(evhttp_request_get_output_headers(req), "Expires", "0");
    evhttp_send_reply(req, 302, "Found", evb);
    evbuffer_free(evb);
}


/**
 * @brief process client's login and logout request
 * 
 * @param req Client's http request
 * @param arg Auth server's request context
 * 
 */ 
void 
ev_http_callback_auth(struct evhttp_request *req, void *arg)
{
    char *token = NULL;
    char *gw_id = NULL;
    char *remote_host = NULL;
    char *mac = NULL;
    char *logout = NULL;
    char *portal_ticket = NULL;
    t_gateway_setting *gw_setting = NULL;
    t_client *client = NULL;
    s_config *cfg = config_get_config();

    struct wd_request_context *context = (struct wd_request_context *)arg;
    debug(LOG_DEBUG, "ev_http_callback_auth: the request is %s", evhttp_request_get_uri(req));
    if (evhttp_request_get_command(req) == EVHTTP_REQ_OPTIONS) {
        ev_http_respond_options(req);
        debug(LOG_INFO, "options request");
        return;
    }

    evhttp_add_header(evhttp_request_get_output_headers(req), "Access-Control-Allow-Origin", "*");
    evhttp_add_header(evhttp_request_get_output_headers(req), "Access-Control-Allow-Methods", "GET,POST,OPTIONS,DELETE,PUT");
    
    if (!(token = ev_http_find_query(req, "token"))) {
        evhttp_send_error(req, 200, "Invalid token");
        goto CLEAN_UP;
    }

    if (!(gw_id = ev_http_find_query(req, "gw_id"))) {
        evhttp_send_error(req, 200, "Invalid gateway id");
        goto CLEAN_UP;
    }

    if (!(gw_setting = get_gateway_setting_by_id(gw_id))) {
        evhttp_send_error(req, 200, "Invalid gateway id");
        goto CLEAN_UP;
    }

    portal_ticket = ev_http_find_query(req, "portal_ticket");

    /* Always resolve peer identity from the connection for ticket path. */
    char *peer_ip_temp = NULL;
    uint16_t port_temp;
    char peer_mac_buf[MAC_LENGTH] = {0};
    char peer_mac_norm[PORTAL_TICKET_MAC_LEN] = {0};
    int have_peer = 0;

    int addr_type = ev_http_connection_get_peer(evhttp_request_get_connection(req), &peer_ip_temp, &port_temp);
    if (addr_type != 0 && peer_ip_temp &&
        br_arp_get_mac(gw_setting, peer_ip_temp, peer_mac_buf) &&
        portal_ticket_normalize_mac(peer_mac_buf, peer_mac_norm, sizeof(peer_mac_norm)) == 0) {
        have_peer = 1;
    }

    if (portal_ticket && portal_ticket[0]) {
        portal_ticket_payload_t payload;
        if (portal_ticket_verify(portal_ticket, &payload) != 0) {
            evhttp_send_error(req, 200, "Invalid or expired portal_ticket");
            if (peer_ip_temp) free(peer_ip_temp);
            goto CLEAN_UP;
        }
        if (strcasecmp(payload.gw_id, gw_id) != 0) {
            evhttp_send_error(req, 200, "portal_ticket gw_id mismatch");
            if (peer_ip_temp) free(peer_ip_temp);
            goto CLEAN_UP;
        }
        if (!have_peer) {
            evhttp_send_error(req, 200, "Failed to resolve peer MAC for portal_ticket");
            if (peer_ip_temp) free(peer_ip_temp);
            goto CLEAN_UP;
        }
        if (strcasecmp(payload.mac, peer_mac_norm) != 0) {
            debug(LOG_WARNING, "AUTH_REJECT classic path peer mac %s != ticket mac %s",
                  peer_mac_norm, payload.mac);
            evhttp_send_error(req, 200, "portal_ticket peer mismatch");
            if (peer_ip_temp) free(peer_ip_temp);
            goto CLEAN_UP;
        }
        if (cfg && cfg->portal_ticket_strict_ip &&
            peer_ip_temp && strcmp(payload.ip, peer_ip_temp) != 0) {
            evhttp_send_error(req, 200, "portal_ticket peer IP mismatch");
            if (peer_ip_temp) free(peer_ip_temp);
            goto CLEAN_UP;
        }
        if (portal_ticket_consume(payload.tid) != 0) {
            evhttp_send_error(req, 200, "portal_ticket already used");
            if (peer_ip_temp) free(peer_ip_temp);
            goto CLEAN_UP;
        }
        remote_host = safe_strdup(peer_ip_temp);
        mac = safe_strdup(payload.mac);
        free(peer_ip_temp);
        peer_ip_temp = NULL;
    } else {
        if (cfg && cfg->portal_ticket_required) {
            evhttp_send_error(req, 200, "portal_ticket required");
            if (peer_ip_temp) free(peer_ip_temp);
            goto CLEAN_UP;
        }

        /* Legacy dual-track: prefer query client_ip/mac when both present (old AWAS). */
        remote_host = ev_http_find_query(req, "client_ip");
        mac = ev_http_find_query(req, "client_mac");

        if (!remote_host || !mac) {
            if (remote_host) { free(remote_host); remote_host = NULL; }
            if (mac) { free(mac); mac = NULL; }

            if (!have_peer || !peer_ip_temp) {
                evhttp_send_error(req, 200, "Failed to retrieve client IP/MAC");
                if (peer_ip_temp) free(peer_ip_temp);
                goto CLEAN_UP;
            }
            remote_host = safe_strdup(peer_ip_temp);
            mac = safe_strdup(peer_mac_norm);
            free(peer_ip_temp);
            peer_ip_temp = NULL;
        } else {
            if (peer_ip_temp) {
                free(peer_ip_temp);
                peer_ip_temp = NULL;
            }
        }
    }
    
    if (!remote_host || !mac) {
        evhttp_send_error(req, 200, "Failed to determine client IP or MAC address");
        goto CLEAN_UP;
    }

    (void)context;
    (void)token;

    logout = ev_http_find_query(req, "logout");
    LOCK_CLIENT_LIST();
    client = client_list_find_by_mac(mac);
    t_client *client_snap = client ? client_dup(client) : NULL;
    UNLOCK_CLIENT_LIST();

    if (logout) {
        if (!client_snap) {
            evhttp_send_error(req, 200, "Logout request from unknown client");
        } else {
            debug(LOG_INFO, "Logout request from %s", client_snap->ip ? client_snap->ip : mac);
            logout_client(client_snap);
            client_free_node(client_snap);
            evhttp_send_error(req, 200, "OK");
        }
    } else if (client_snap) {
        client_free_node(client_snap);
        char *portal = copy_local_portal_url();
        ev_http_send_user_redirect_page(req, portal ? portal : "");
        free(portal);
    } else {
        evhttp_send_error(req, 200, "Use portal auth; allow is pushed over MQTT/WebSocket");
    }

CLEAN_UP:
    if (mac) free(mac);
    if (remote_host) free(remote_host);
    if (gw_id) free(gw_id);
    if (token) free(token);
    if (logout) free(logout);
    if (portal_ticket) free(portal_ticket);
}

/**
 * @brief process client's disconnect request
 * 
 * @param req Client's http request
 * @param arg useless
 * 
 */ 
void 
ev_http_callback_disconnect(struct evhttp_request *req, void *arg)
{
    (void)arg;
    const char *token = ev_http_find_query(req, "token");
    const char *mac = ev_http_find_query(req, "mac");

	evhttp_add_header(evhttp_request_get_output_headers(req), "Access-Control-Allow-Origin", "*");
    evhttp_add_header(evhttp_request_get_output_headers(req), "Access-Control-Allow-Methods", "GET,POST,OPTIONS,DELETE,PUT");
	
    if (!token || !mac) {
        debug(LOG_INFO, "Disconnect called without both token and MAC given");
        evhttp_send_error(req, HTTP_OK, "Both the token and MAC need to be specified");
        goto CLEAN_UP;
    }

    LOCK_CLIENT_LIST();
    t_client *client = client_list_find_by_mac(mac);
    t_client *client_snap = (client && client->token && !strcmp(client->token, token)) ? client_dup(client) : NULL;
    UNLOCK_CLIENT_LIST();

    if (client_snap) {
        logout_client(client_snap);
        client_free_node(client_snap);
        evhttp_send_error(req, HTTP_OK, "OK");
    } else {
        debug(LOG_INFO, "Disconnect %s with incorrect token %s", mac, token);
        evhttp_send_error(req, HTTP_OK, "Invalid token for MAC");
    }

CLEAN_UP:
    // Clean up allocated memory
    if (token) free((void *)token);
    if (mac) free((void *)mac);
}

static void
gen_random_token(char *token, size_t len)
{
    static const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    unsigned char randbuf[len];
    FILE *fp = fopen("/dev/urandom", "r");
    if (fp) {
        if (fread(randbuf, 1, len, fp) != len) {
            // Fallback to rand() if urandom read fails
            for (size_t i = 0; i < len; i++) {
                token[i] = charset[rand() % (sizeof(charset) - 1)];
            }
        } else {
            for (size_t i = 0; i < len; i++) {
                token[i] = charset[randbuf[i] % (sizeof(charset) - 1)];
            }
        }
        fclose(fp);
    } else {
        // Fallback to rand() if urandom cannot be opened
        for (size_t i = 0; i < len; i++) {
            token[i] = charset[rand() % (sizeof(charset) - 1)];
        }
    }
    token[len] = '\0';
}

void
ev_http_send_user_redirect_page(struct evhttp_request *req, const char *redir_url)
{
    #define REDIRECT_PAGE_TEMPLATE \
        "<html>" \
        "<head>" \
            "<title>Redirecting...</title>" \
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">" \
            "<script type=\"text/javascript\">" \
            "setTimeout(function() {" \
                "window.location.href = '%s';" \
            "}, 1000);" \
            "</script>" \
            "<style>" \
            "body { font-size: 24px; text-align: center; margin: 20px; }" \
            "h1 { font-size: 36px; }" \
            "a { font-size: 28px; }" \
            "</style>" \
        "</head>" \
        "<body>" \
            "<h1>Redirecting...</h1>" \
            "<p>If you are not redirected automatically, follow the <a href='%s'>link</a>.</p>" \
        "</body>" \
        "</html>"

    struct evbuffer *evb = evbuffer_new();
    if (!evb) {
        evhttp_send_error(req, HTTP_INTERNAL, "Failed to create response buffer");
        return;
    }

    char *js_url = NULL;
    char *html_url = NULL;
    if (escape_redirect_url(redir_url, &js_url, &html_url, NULL) != 0) {
        evbuffer_free(evb);
        evhttp_send_error(req, HTTP_INTERNAL, "Failed to prepare redirect URL");
        return;
    }

    evbuffer_add_printf(evb, REDIRECT_PAGE_TEMPLATE, js_url, html_url);
    free(js_url);
    free(html_url);

    evhttp_add_header(evhttp_request_get_output_headers(req), "Connection", "close");
    evhttp_add_header(evhttp_request_get_output_headers(req), 
                     "Content-Type", "text/html; charset=UTF-8");
    evhttp_send_reply(req, HTTP_OK, "OK", evb);
    evbuffer_free(evb);
}

/**
 * @brief process client's local pass request
 * 
 * @param req Client's http request
 * @param arg useless
 * 
 */
void
ev_http_callback_local_auth(struct evhttp_request *req, void *arg)
{
    s_config *config = config_get_config();
    char *peer_ip = NULL;
    uint16_t peer_port = 0;
    char arp_mac[MAC_LENGTH] = {0};
    int addr_type;
    t_gateway_setting *gw = NULL;
    t_client *client = NULL;
    const char *claimed_mac;
    const char *claimed_ip;

    (void)arg;

    if (config->auth_servers) {
        evhttp_send_error(req, HTTP_OK, "Only no auth server configured can use local pass");
        return;
    }

    /* Query ip/mac are only informational. Identity comes from the TCP peer
     * and the ARP/NDP mapping on the gateway interface. */
    claimed_mac = ev_http_find_query(req, "mac");
    claimed_ip = ev_http_find_query(req, "ip");

    addr_type = ev_http_connection_get_peer(evhttp_request_get_connection(req), &peer_ip, &peer_port);
    if (addr_type == 0 || !peer_ip) {
        debug(LOG_INFO, "Local auth rejected: cannot resolve peer address");
        evhttp_send_error(req, HTTP_OK, "Cannot resolve client address");
        goto END;
    }

    gw = get_gateway_setting_by_addr(peer_ip, addr_type);
    if (!gw) {
        debug(LOG_INFO, "Local auth rejected: no gateway for peer %s", peer_ip);
        evhttp_send_error(req, HTTP_OK, "Cant get gateway setting by client's ip");
        goto END;
    }

    if (!br_arp_get_mac(gw, peer_ip, arp_mac) || !is_valid_mac(arp_mac)) {
        debug(LOG_INFO, "Local auth rejected: ARP/NDP lookup failed for %s", peer_ip);
        evhttp_send_error(req, HTTP_OK, "Cannot resolve client MAC");
        goto END;
    }

    if (claimed_mac && is_valid_mac(claimed_mac) && strcasecmp(claimed_mac, arp_mac) != 0) {
        debug(LOG_WARNING, "Local auth ignored claimed MAC %s; using ARP MAC %s", claimed_mac, arp_mac);
    }
    if (claimed_ip && strcmp(claimed_ip, peer_ip) != 0) {
        debug(LOG_WARNING, "Local auth ignored claimed IP %s; using peer IP %s", claimed_ip, peer_ip);
    }

    t_client *dup = NULL;
    int fw_op = 0; /* 0: already logged in, 1: allow new, 2: add missing ip, 3: replace single family ip */
    int old_fw_state = FW_MARK_KNOWN;
    char old_ip_to_deny[INET6_ADDRSTRLEN] = {0};
    int has_both_ips = 0;

    LOCK_CLIENT_LIST();
    client = client_list_find_by_mac(arp_mac);
    if (!client) {
        char rtoken[16] = {0};
        gen_random_token(rtoken, sizeof(rtoken) - 1);
        client = client_list_add(peer_ip, arp_mac, rtoken, gw);
        if (!client) {
            UNLOCK_CLIENT_LIST();
            debug(LOG_ERR, "Local auth failed to add client %s %s", arp_mac, peer_ip);
            evhttp_send_error(req, HTTP_INTERNAL, "Failed to add client");
            goto END;
        }
        client->auth_type = AUTH_TYPE_LOCAL_PASS;
        dup = client_dup(client);
        client->fw_connection_state = FW_MARK_KNOWN;
        fw_op = 1;
        debug(LOG_INFO, "Local pass %s %s", arp_mac, peer_ip);
    } else if ((addr_type == 1 && client->ip && strcmp(client->ip, peer_ip) != 0) ||
               (addr_type == 2 && client->ip6 && strcmp(client->ip6, peer_ip) != 0)) {
        debug(LOG_INFO, "Local pass %s with different IP %s", arp_mac, peer_ip);
        old_fw_state = client->fw_connection_state;
        client->auth_type = AUTH_TYPE_LOCAL_PASS;
        if (addr_type == 1) {
            snprintf(old_ip_to_deny, sizeof(old_ip_to_deny), "%s", client->ip);
            free(client->ip);
            client->ip = safe_strdup(peer_ip);
        } else {
            snprintf(old_ip_to_deny, sizeof(old_ip_to_deny), "%s", client->ip6);
            free(client->ip6);
            client->ip6 = safe_strdup(peer_ip);
        }
        client->fw_connection_state = FW_MARK_KNOWN;
        fw_op = 3;
    } else if ((addr_type == 1 && !client->ip) || (addr_type == 2 && !client->ip6)) {
        debug(LOG_INFO, "Local pass %s adding missing IP type %d", arp_mac, addr_type);
        client->auth_type = AUTH_TYPE_LOCAL_PASS;
        if (addr_type == 1) {
            client->ip = safe_strdup(peer_ip);
        } else {
            client->ip6 = safe_strdup(peer_ip);
        }
        fw_op = 2;
    } else {
        debug(LOG_INFO, "Local pass %s %s already login", arp_mac, peer_ip);
        client->auth_type = AUTH_TYPE_LOCAL_PASS;
        fw_op = 0;
    }
    has_both_ips = (client->ip && client->ip6);
    UNLOCK_CLIENT_LIST();

    if (fw_op == 0) {
        char *portal = copy_local_portal_url();
        ev_http_send_user_redirect_page(req, portal ? portal : "");
        free(portal);
        goto END;
    }

    if (fw_op == 1 && dup) {
        fw_allow(dup, FW_MARK_KNOWN);
        client_free_node(dup);
        dup = NULL;
    } else if (fw_op == 2) {
        fw_allow_ip_mac(peer_ip, arp_mac, FW_MARK_KNOWN);
    } else if (fw_op == 3) {
        fw_allow_ip_mac(peer_ip, arp_mac, FW_MARK_KNOWN);
        if (old_ip_to_deny[0]) {
            fw_deny_ip_mac(old_ip_to_deny, arp_mac, old_fw_state);
        }
    }

    char *portal = copy_local_portal_url();
    if (has_both_ips) {
        debug(LOG_INFO, "Local pass %s both v4/v6 active (%s)", arp_mac, peer_ip);
        ev_http_send_redirect(req, portal ? portal : "", "Redirect to internet", 0);
    } else {
        debug(LOG_INFO, "Local pass %s %s", arp_mac, peer_ip);
        ev_http_send_redirect(req, portal ? portal : "", "Redirect to internet", 1000);
    }
    free(portal);

END:
    if (claimed_mac) free((void *)claimed_mac);
    if (claimed_ip) free((void *)claimed_ip);
    if (peer_ip) free(peer_ip);
}


/**
 * @brief Temporary-pass endpoint (DISABLED)
 *
 * Previously allowed unauthenticated MAC temporary internet access via query
 * params and fed unvalidated MAC into shell-backed nft rules (auth bypass +
 * command injection). Feature is disabled until a signed/authenticated design
 * is in place.
 *
 * @param req Client http request
 */
void
ev_http_callback_temporary_pass(struct evhttp_request *req, void *arg)
{
    (void)arg;

    if (evhttp_request_get_command(req) == EVHTTP_REQ_OPTIONS) {
        ev_http_respond_options(req);
        return;
    }

    debug(LOG_WARNING, "temporary_pass endpoint is disabled; rejecting request");
    evhttp_send_error(req, HTTP_SERVUNAVAIL, "temporary_pass is disabled");
} 

/**
 * @brief process client's device request
 *
 * @param req Client's http request
 * @param arg useless
 *
 */
/**
 * @brief Process client's device request to check bypass user status
 * 
 * @param req Client's HTTP request
 * @param arg Callback argument (unused)
 * 
 * This function:
 * 1. Gets client IP from query string
 * 2. Finds network interface for the client IP
 * 3. Looks up gateway settings for that interface
 * 4. Queries and returns bypass user status as JSON
 */
void
ev_http_callback_device(struct evhttp_request *req, void *arg)
{
    char *client_ip = NULL;
    const char *json_result = NULL;
    struct evbuffer *evb = NULL;

    // Handle CORS preflight request
    if (evhttp_request_get_command(req) == EVHTTP_REQ_OPTIONS) {
        ev_http_respond_options(req);
        return;
    }

    // Set CORS headers
    evhttp_add_header(evhttp_request_get_output_headers(req), 
                     "Access-Control-Allow-Origin", "*");
    evhttp_add_header(evhttp_request_get_output_headers(req), 
                     "Access-Control-Allow-Methods", "GET,POST,OPTIONS,DELETE,PUT");

    // Get and validate client IP
    if (!(client_ip = ev_http_find_query(req, "client_ip"))) {
        evhttp_send_error(req, HTTP_OK, "Client IP must be specified");
        return;
    }
    if (!is_valid_ip(client_ip) && !is_valid_ip6(client_ip)) {
        evhttp_send_error(req, HTTP_OK, "Invalid client IP");
        goto cleanup;
    }

    // Get network interface for client IP
    char if_name[IFNAMSIZ] = {0};
    if (!get_ifname_by_address(client_ip, if_name)) {
        debug(LOG_ERR, "Failed to get interface name for IP [%s]", client_ip);
        evhttp_send_error(req, HTTP_OK, "Unable to determine client interface");
        goto cleanup;
    }

    // Get gateway settings for interface
    t_gateway_setting *gw_setting = get_gateway_setting_by_ifname(if_name);
    if (!gw_setting) {
        debug(LOG_ERR, "Failed to get gateway settings for interface [%s]", if_name);
        evhttp_send_error(req, HTTP_OK, "Unable to get gateway configuration");
        goto cleanup;
    }

    // Query bypass user status
    json_result = client_snapshot_query_status(client_ip, 
                                         gw_setting->gw_id,
                                         gw_setting->gw_address_v4, 
                                         QUERY_BY_IP);
    if (!json_result) {
        evhttp_send_error(req, HTTP_OK, "Failed to query user status");
        goto cleanup;
    }

    // Create and send response
    if (!(evb = evbuffer_new())) {
        evhttp_send_error(req, HTTP_INTERNAL, "Failed to create response buffer");
        goto cleanup;
    }

    evbuffer_add(evb, json_result, strlen(json_result));
    evhttp_add_header(evhttp_request_get_output_headers(req), 
                     "Content-Type", "application/json");
    evhttp_add_header(evhttp_request_get_output_headers(req), 
                     "Connection", "close");
    evhttp_send_reply(req, HTTP_OK, "OK", evb);

cleanup:
    if (client_ip) free(client_ip);
    if (json_result) free((void *)json_result);
    if (evb) evbuffer_free(evb);
}

/**
 * @brief read html file to evbuffer
 * 
 * @param filename The html file
 * @param evb The html file read into evb
 * @return NULL failed or evb
 * 
 */ 
struct evbuffer *
ev_http_read_html_file(const char *filename, struct evbuffer *evb)
{
    if (!evb || !filename) return NULL;
    
    // check size of filename, it is great than 10k then exit
    struct stat st;
    if (stat(filename, &st) == -1) {
        debug(LOG_CRIT, "Failed to stat HTML file %s: %s", filename, strerror(errno));
        return NULL;
    }

    if (st.st_size > MAX_HTML_FILE_SIZE) {
        debug(LOG_CRIT, "HTML file %s too large: %ld bytes (max %d)", 
              filename, (long)st.st_size, MAX_HTML_FILE_SIZE);
        return NULL;
    }

    int fd = open(filename, O_RDONLY);
    if (fd == -1) {
        debug(LOG_CRIT, "Failed to open HTML message file %s: %s", filename, strerror(errno));
        return NULL;
    }
    
    if (evbuffer_add_file(evb, fd, 0, st.st_size)) {
        debug(LOG_CRIT, "Failed to read HTML message file %s: %s", filename, strerror(errno));
        close(fd);
        return NULL;
    }

    return evb;
}

/** 
 * @brief send the web browser's page which will redirect to auth server by its js 
 * 
 * @param req The http request
 * @param url The redirect url by js
 */
void 
ev_http_send_js_redirect(struct evhttp_request *req, const char *redir_url)
{
    struct evbuffer *evb = evbuffer_new ();	

    if (!evb) {
        evhttp_send_error(req, HTTP_INTERNAL, "Failed to evbuffer_new");
        return;
    }

    char *js_url = NULL;
    char *hdr_url = NULL;
    if (escape_redirect_url(redir_url, &js_url, NULL, &hdr_url) != 0) {
        evbuffer_free(evb);
        evhttp_send_error(req, HTTP_INTERNAL, "Failed to prepare redirect URL");
        return;
    }
	
    pthread_mutex_lock(&g_resource_lock);
    if (wifidog_redir_html && wifidog_redir_html->front && wifidog_redir_html->rear) {
        evbuffer_add(evb, wifidog_redir_html->front, wifidog_redir_html->front_len);
        evbuffer_add_printf(evb, WIFIDOG_REDIR_HTML_CONTENT, js_url);
        evbuffer_add(evb, wifidog_redir_html->rear, wifidog_redir_html->rear_len);
    } else {
        evbuffer_add(evb, "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body><script>",
                     strlen("<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body><script>"));
        evbuffer_add_printf(evb, WIFIDOG_REDIR_HTML_CONTENT, js_url);
        evbuffer_add(evb, "</script></body></html>", strlen("</script></body></html>"));
    }
    pthread_mutex_unlock(&g_resource_lock);

    evhttp_add_header(evhttp_request_get_output_headers(req),
		    "Content-Type", "text/html");
	evhttp_add_header(evhttp_request_get_output_headers(req),
		    "Cache-Control", "no-store, must-revalidate");
	evhttp_add_header(evhttp_request_get_output_headers(req),
		    "Expires", "0");
	evhttp_add_header(evhttp_request_get_output_headers(req),
		    "Location", hdr_url);
	evhttp_add_header(evhttp_request_get_output_headers(req),
		    "Connection", "close");

    free(js_url);
    free(hdr_url);

    evhttp_send_reply(req, 200, "OK", evb);

    evbuffer_free(evb);
}

/**
 * @brief get query's value according to key
 * 
 * @param req The http request
 * @param key The key to search
 * @return NULL or key's value, the return value need to be free by caller
 */
char *
ev_http_find_query(struct evhttp_request *req, const char *key)
{
    const struct evhttp_uri *uri = evhttp_request_get_evhttp_uri(req);
    struct evkeyvalq query;

#define TAILQ_INIT(head) do {                   \
    (head)->tqh_first = NULL;                   \
    (head)->tqh_last = &(head)->tqh_first;      \
} while (0)

    TAILQ_INIT(&query);

    if (evhttp_parse_query_str(evhttp_uri_get_query(uri), &query))
        return NULL;
    
    char *r_val = NULL;
    const char *val = evhttp_find_header(&query, key);
    if (val) {
        r_val = safe_strdup(val);
    }

    evhttp_clear_headers(&query);

    return r_val;
}
