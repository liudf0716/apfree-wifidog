// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2024 Dengfeng Liu <liudf0716@gmail.com>
 *
 * Portal page resource cache implementation.
 */

#include "common.h"
#include "portal_cache.h"
#include "conf.h"
#include "util.h"
#include "wd_util.h"
#include "debug.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <event2/bufferevent.h>
#include <event2/bufferevent_ssl.h>
#include <event2/http.h>
#include <json-c/json.h>

/* Global cache instance */
static portal_cache_t g_cache;
static int g_cache_initialized = 0;
static struct event_base *g_evbase = NULL;  /* Dedicated HTTP event base for proactive async downloads */

/* ---- Ref-counted deferred client handle tracking connection close ---- */
typedef struct deferred_client_s {
    pthread_mutex_t             lock;
    int                         refcnt;
    int                         closed;
    struct evhttp_request       *req;
    struct evhttp_connection    *evcon;
    struct event_base           *req_base;
} deferred_client_t;

/* ---- Pending client request for concurrent downloads ---- */
typedef struct pending_client_s {
    deferred_client_t               *dc;
    struct pending_client_s         *next;
} pending_client_t;

typedef struct {
    deferred_client_t               *dc;
    char                            local_path[330];
    char                            content_type[64];
    int                             success;
    int                             http_code;
    char                            reason[64];
} deferred_reply_ctx_t;

static void
deferred_client_unref(deferred_client_t *dc)
{
    if (!dc) return;
    pthread_mutex_lock(&dc->lock);
    int left = --dc->refcnt;
    pthread_mutex_unlock(&dc->lock);
    if (left <= 0) {
        pthread_mutex_destroy(&dc->lock);
        free(dc);
    }
}

static void
deferred_conn_close_cb(struct evhttp_connection *evcon, void *arg)
{
    (void)evcon;
    deferred_client_t *dc = (deferred_client_t *)arg;
    if (!dc) return;
    pthread_mutex_lock(&dc->lock);
    dc->closed = 1;
    dc->req = NULL;
    dc->evcon = NULL;
    pthread_mutex_unlock(&dc->lock);
    deferred_client_unref(dc);
}

static deferred_client_t *
deferred_client_create(struct evhttp_request *req)
{
    if (!req) return NULL;
    deferred_client_t *dc = calloc(1, sizeof(*dc));
    if (!dc) return NULL;
    pthread_mutex_init(&dc->lock, NULL);
    struct evhttp_connection *req_con = evhttp_request_get_connection(req);
    dc->req = req;
    dc->evcon = req_con;
    dc->req_base = req_con ? evhttp_connection_get_base(req_con) : NULL;
    if (req_con) {
        dc->refcnt = 2;
        evhttp_connection_set_closecb(req_con, deferred_conn_close_cb, dc);
    } else {
        dc->refcnt = 1;
    }
    return dc;
}

/* ---- Async download context ---- */
typedef struct {
    char                        url[512];
    char                        key[PORTAL_CACHE_KEY_LEN];
    char                        tmp_path[330];
    char                        local_path[330];
    char                        content_type[64];
    int                         ttl;
    int                         fd;
    size_t                      bytes_written;
    deferred_client_t           *client_dc;     /* First deferred client request */
    pending_client_t            *pending;       /* Additional pending clients */
    struct evhttp_connection    *evcon;         /* HTTP connection for cleanup */
    struct event_base           *dl_base;       /* Target event_base executing the download */
    SSL_CTX                     *ssl_ctx;       /* TLS context when downloading over HTTPS */
    char                        host[256];
    char                        host_header[280];
    char                        full_path[1024];
    int                         port;
    int                         is_https;
    portal_cache_entry_t        *entry;
} download_context_t;

/* MIME type table */
static const struct {
    const char *ext;
    const char *type;
} mime_types[] = {
    {".jpg",  "image/jpeg"},
    {".jpeg", "image/jpeg"},
    {".png",  "image/png"},
    {".gif",  "image/gif"},
    {".webp", "image/webp"},
    {".svg",  "image/svg+xml"},
    {".ico",  "image/x-icon"},
    {".css",  "text/css"},
    {".js",   "application/javascript"},
    {".html", "text/html"},
    {NULL,    "application/octet-stream"}
};

/* ---- SHA256 key generation ---- */
void
portal_cache_make_key(const char *channel, const char *url,
                      char *key, size_t key_size)
{
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        /* Fallback: fill with zeros */
        memset(key, '0', key_size > 64 ? 64 : key_size);
        if (key_size > 64) key[64] = '\0';
        return;
    }

    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    if (channel && *channel)
        EVP_DigestUpdate(ctx, channel, strlen(channel));
    EVP_DigestUpdate(ctx, url, strlen(url));
    EVP_DigestFinal_ex(ctx, hash, &hash_len);
    EVP_MD_CTX_free(ctx);

    for (unsigned int i = 0; i < hash_len && (i * 2 + 2) < key_size; i++)
        snprintf(key + i * 2, 3, "%02x", hash[i]);
}

/* ---- Content-Type inference ---- */
const char *
portal_cache_get_content_type(const char *url)
{
    if (!url) return "application/octet-stream";

    /* Find the last '.' before any '?' (query string) */
    const char *dot = NULL;
    const char *question = strchr(url, '?');
    const char *p = url + strlen(url);

    while (p > url) {
        p--;
        if (*p == '?' && !question) { question = p; continue; }
        if (*p == '.') { dot = p; break; }
        if (*p == '/') break;
    }

    if (!dot) return "application/octet-stream";

    for (int i = 0; mime_types[i].ext; i++) {
        if (strcasecmp(dot, mime_types[i].ext) == 0)
            return mime_types[i].type;
    }
    return "application/octet-stream";
}

/* ---- Find free entry slot ---- */
static portal_cache_entry_t *
find_free_entry(void)
{
    for (int i = 0; i < PORTAL_CACHE_MAX_FILES; i++) {
        if (g_cache.entries[i].state == CACHE_EMPTY)
            return &g_cache.entries[i];
    }
    return NULL;
}

/* ---- Find entry by key ---- */
static portal_cache_entry_t *
find_entry_by_key(const char *key)
{
    for (int i = 0; i < PORTAL_CACHE_MAX_FILES; i++) {
        if (g_cache.entries[i].state != CACHE_EMPTY &&
            strcmp(g_cache.entries[i].cache_key, key) == 0)
            return &g_cache.entries[i];
    }
    return NULL;
}

/* ---- Initialize ---- */
int
portal_cache_init(void)
{
    if (g_cache_initialized) return 0;

    memset(&g_cache, 0, sizeof(g_cache));
    pthread_mutex_init(&g_cache.lock, NULL);
    snprintf(g_cache.cache_dir, sizeof(g_cache.cache_dir), "%s", PORTAL_CACHE_DIR);

    /* Create cache directory */
    if (mkdir(g_cache.cache_dir, 0755) != 0 && errno != EEXIST) {
        debug(LOG_ERR, "Failed to create portal cache dir %s: %s",
              g_cache.cache_dir, strerror(errno));
        return -1;
    }

    g_cache_initialized = 1;
    debug(LOG_INFO, "Portal cache initialized at %s", g_cache.cache_dir);
    return 0;
}

/* ---- Save event base for async downloads ---- */
int
portal_cache_start_reap_timer(struct event_base *base)
{
    if (!base) return -1;
    if (g_cache_initialized) {
        pthread_mutex_lock(&g_cache.lock);
        if (!g_evbase)
            g_evbase = base;
        pthread_mutex_unlock(&g_cache.lock);
    } else if (!g_evbase) {
        g_evbase = base;
    }
    return 0;
}

/* Forward declarations for deferred dispatch */
static void dispatch_pending_clients_list(pending_client_t *pc, const char *local_path,
                                          const char *content_type, int success,
                                          int http_code, const char *reason);

/* ---- Destroy ---- */
void
portal_cache_destroy(void)
{
    if (!g_cache_initialized) return;

    pthread_mutex_lock(&g_cache.lock);
    pending_client_t *all_pending = NULL;
    for (int i = 0; i < PORTAL_CACHE_MAX_FILES; i++) {
        pending_client_t *pc = g_cache.entries[i].pending_clients;
        g_cache.entries[i].pending_clients = NULL;
        while (pc) {
            pending_client_t *next = pc->next;
            pc->next = all_pending;
            all_pending = pc;
            pc = next;
        }
    }
    g_evbase = NULL;
    g_cache_initialized = 0;
    pthread_mutex_unlock(&g_cache.lock);

    while (all_pending) {
        pending_client_t *next = all_pending->next;
        if (all_pending->dc)
            deferred_client_unref(all_pending->dc);
        free(all_pending);
        all_pending = next;
    }

    pthread_mutex_destroy(&g_cache.lock);
}

/* ---- Lookup ---- */
portal_cache_entry_t *
portal_cache_lookup(const char *cache_key)
{
    if (!cache_key || !g_cache_initialized) return NULL;
    return find_entry_by_key(cache_key);
}

/* ---- Check validity ---- */
int
portal_cache_is_valid(const portal_cache_entry_t *entry)
{
    if (!entry) return 0;
    if (entry->state != CACHE_READY) return 0;
    if (time(NULL) > entry->expire_time) return 0;
    if (access(entry->local_path, R_OK) != 0) return 0;
    return 1;
}

/* Forward declaration */
static int portal_cache_download_async(const char *url, const char *local_path,
                                       const char *key, const char *content_type,
                                       int ttl, portal_cache_entry_t *entry,
                                       struct evhttp_request *client_req);

/* ---- Proactive cache download (triggered by bootstrap response) ---- */
int
portal_cache_download(const char *channel, const char *url, int ttl)
{
    if (!channel || !url || !*url || !g_cache_initialized)
        return -1;

    char key[PORTAL_CACHE_KEY_LEN];
    portal_cache_make_key(channel, url, key, sizeof(key));

    pthread_mutex_lock(&g_cache.lock);

    portal_cache_entry_t *entry = find_entry_by_key(key);
    if (entry && (entry->state == CACHE_READY || entry->state == CACHE_DOWNLOADING)) {
        if (entry->state == CACHE_DOWNLOADING || portal_cache_is_valid(entry)) {
            pthread_mutex_unlock(&g_cache.lock);
            return 0; /* already cached/valid or download in progress */
        }
        /* Expired: reuse slot */
    }

    if (!entry) {
        entry = find_free_entry();
        if (!entry) {
            debug(LOG_WARNING, "Portal cache full, cannot cache %s", url);
            pthread_mutex_unlock(&g_cache.lock);
            return -1;
        }
    }

    /* Initialize entry */
    memset(entry->url, 0, sizeof(entry->url));
    snprintf(entry->url, sizeof(entry->url), "%s", url);
    snprintf(entry->cache_key, sizeof(entry->cache_key), "%s", key);
    snprintf(entry->local_path, sizeof(entry->local_path),
             "%s/%s", g_cache.cache_dir, key);
    snprintf(entry->content_type, sizeof(entry->content_type), "%s",
             portal_cache_get_content_type(url));

    entry->state = CACHE_DOWNLOADING;

    /* Remove stale file if exists */
    unlink(entry->local_path);

    char local_path[330];
    char content_type[64];
    snprintf(local_path, sizeof(local_path), "%s", entry->local_path);
    snprintf(content_type, sizeof(content_type), "%s", entry->content_type);

    pthread_mutex_unlock(&g_cache.lock);

    /* Start async download via libevent (no client request to defer) */
    int ret = portal_cache_download_async(url, local_path, key,
                                          content_type, ttl, entry, NULL);
    if (ret != 0) {
        pending_client_t *pc = NULL;
        pthread_mutex_lock(&g_cache.lock);
        pc = entry->pending_clients;
        entry->pending_clients = NULL;
        entry->state = CACHE_EMPTY;
        pthread_mutex_unlock(&g_cache.lock);
        dispatch_pending_clients_list(pc, "", "", 0, HTTP_NOTFOUND, "Download Failed");
        return -1;
    }

    return 0;
}

/* ---- Cleanup expired entries ---- */
void
portal_cache_cleanup_expired(void)
{
    if (!g_cache_initialized) return;

    pending_client_t *expired_pending = NULL;
    pending_client_t *error_pending = NULL;

    pthread_mutex_lock(&g_cache.lock);
    time_t now = time(NULL);

    for (int i = 0; i < PORTAL_CACHE_MAX_FILES; i++) {
        portal_cache_entry_t *e = &g_cache.entries[i];
        if (e->state == CACHE_READY && now > e->expire_time) {
            debug(LOG_INFO, "Portal cache expired: %s", e->cache_key);
            unlink(e->local_path);
            pending_client_t *pc = e->pending_clients;
            e->pending_clients = NULL;
            while (pc) {
                pending_client_t *next = pc->next;
                pc->next = expired_pending;
                expired_pending = pc;
                pc = next;
            }
            memset(e, 0, sizeof(*e));
            e->state = CACHE_EMPTY;
        }
        if (e->state == CACHE_ERROR) {
            pending_client_t *pc = e->pending_clients;
            e->pending_clients = NULL;
            while (pc) {
                pending_client_t *next = pc->next;
                pc->next = error_pending;
                error_pending = pc;
                pc = next;
            }
            memset(e, 0, sizeof(*e));
            e->state = CACHE_EMPTY;
        }
    }
    g_cache.count = 0;
    for (int i = 0; i < PORTAL_CACHE_MAX_FILES; i++) {
        if (g_cache.entries[i].state != CACHE_EMPTY)
            g_cache.count++;
    }
    pthread_mutex_unlock(&g_cache.lock);

    dispatch_pending_clients_list(expired_pending, NULL, NULL, 0, HTTP_NOTFOUND, "Cache Expired");
    dispatch_pending_clients_list(error_pending, NULL, NULL, 0, HTTP_NOTFOUND, "Download Failed");
}

/* ---- Trigger update from bootstrap response ---- */
void
portal_cache_trigger_update(json_object *j_data)
{
    if (!j_data || !g_cache_initialized) return;

    json_object *j_bg = NULL, *j_p1 = NULL, *j_p2 = NULL, *j_p3 = NULL;
    json_object *j_channel = NULL;

    /* Use _original* fields for download (these are the real URLs) */
    json_object_object_get_ex(j_data, "_originalBackgroundUrl", &j_bg);
    json_object_object_get_ex(j_data, "_originalPoster1Url", &j_p1);
    json_object_object_get_ex(j_data, "_originalPoster2Url", &j_p2);
    json_object_object_get_ex(j_data, "_originalPoster3Url", &j_p3);

    /* Fallback: if _original* fields don't exist, use the regular fields */
    if (!j_bg) json_object_object_get_ex(j_data, "backgroundUrl", &j_bg);
    if (!j_p1) json_object_object_get_ex(j_data, "poster1Url", &j_p1);
    if (!j_p2) json_object_object_get_ex(j_data, "poster2Url", &j_p2);
    if (!j_p3) json_object_object_get_ex(j_data, "poster3Url", &j_p3);

    json_object_object_get_ex(j_data, "gwChannel", &j_channel);

    const char *channel = j_channel ? json_object_get_string(j_channel) : "default";
    if (!channel || !*channel) channel = "default";

    const char *urls[4];
    int count = 0;

    if (j_bg) urls[count++] = json_object_get_string(j_bg);
    if (j_p1) urls[count++] = json_object_get_string(j_p1);
    if (j_p2) urls[count++] = json_object_get_string(j_p2);
    if (j_p3) urls[count++] = json_object_get_string(j_p3);

    debug(LOG_INFO, "Portal cache: triggering update for channel '%s', %d images",
          channel, count);

    for (int i = 0; i < count; i++) {
        if (urls[i] && *urls[i]) {
            portal_cache_download(channel, urls[i], PORTAL_CACHE_DEFAULT_TTL);
        }
    }

    /* Cleanup expired in the background */
    portal_cache_cleanup_expired();
}

/* Forward declaration */
static void add_cors_headers(struct evhttp_request *req, struct evkeyvalq *headers);

/* ---- Serve cached file or error on the request's own event_base ---- */
static void
serve_cache_file_or_error(struct evhttp_request *client_req, const char *local_path,
                          const char *content_type, int success,
                          int http_code, const char *reason)
{
    if (!client_req) return;

    if (!success || !local_path || !local_path[0]) {
        evhttp_send_error(client_req, http_code, reason ? reason : "Download Failed");
        return;
    }

    struct stat st;
    int fd = open(local_path, O_RDONLY);
    if (fd < 0 || stat(local_path, &st) != 0) {
        if (fd >= 0) close(fd);
        evhttp_send_error(client_req, HTTP_NOTFOUND, "File Not Found");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) {
        close(fd);
        evhttp_send_error(client_req, HTTP_SERVUNAVAIL, "No Memory");
        return;
    }

    if (evbuffer_add_file(evb, fd, 0, st.st_size) < 0) {
        close(fd);
        evbuffer_free(evb);
        evhttp_send_error(client_req, HTTP_SERVUNAVAIL, "Internal Error");
        return;
    }

    struct evkeyvalq *headers = evhttp_request_get_output_headers(client_req);
    evhttp_add_header(headers, "Content-Type",
                      (content_type && content_type[0]) ? content_type : "application/octet-stream");
    evhttp_add_header(headers, "Cache-Control", "public, max-age=3600");
    evhttp_add_header(headers, "Connection", "close");
    add_cors_headers(client_req, headers);

    evhttp_send_reply(client_req, HTTP_OK, "OK", evb);
    evbuffer_free(evb);
}

static void
deliver_deferred_client(deferred_client_t *dc, const char *local_path,
                        const char *content_type, int success,
                        int http_code, const char *reason)
{
    if (!dc) return;

    struct evhttp_request *req = NULL;
    int drop_closecb_ref = 0;

    pthread_mutex_lock(&dc->lock);
    if (!dc->closed && dc->req) {
        req = dc->req;
        if (dc->evcon) {
            evhttp_connection_set_closecb(dc->evcon, NULL, NULL);
            dc->evcon = NULL;
            drop_closecb_ref = 1;
        }
        dc->req = NULL;
        dc->closed = 1;
    }
    pthread_mutex_unlock(&dc->lock);

    if (drop_closecb_ref)
        deferred_client_unref(dc);

    if (req) {
        serve_cache_file_or_error(req, local_path, content_type,
                                  success, http_code, reason);
    }
    deferred_client_unref(dc);
}

static void
deferred_reply_timer_cb(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    deferred_reply_ctx_t *rctx = (deferred_reply_ctx_t *)arg;
    if (!rctx) return;
    deliver_deferred_client(rctx->dc, rctx->local_path, rctx->content_type,
                            rctx->success, rctx->http_code, rctx->reason);
    free(rctx);
}

static void
dispatch_single_deferred_reply(deferred_client_t *dc,
                               const char *local_path, const char *content_type,
                               int success, int http_code, const char *reason)
{
    if (!dc) return;
    if (!dc->req_base) {
        deliver_deferred_client(dc, local_path, content_type, success, http_code, reason);
        return;
    }

    deferred_reply_ctx_t *rctx = calloc(1, sizeof(*rctx));
    if (!rctx) {
        deferred_client_unref(dc);
        return;
    }
    rctx->dc = dc;
    if (local_path) snprintf(rctx->local_path, sizeof(rctx->local_path), "%s", local_path);
    if (content_type) snprintf(rctx->content_type, sizeof(rctx->content_type), "%s", content_type);
    rctx->success = success;
    rctx->http_code = http_code;
    snprintf(rctx->reason, sizeof(rctx->reason), "%s", reason ? reason : "Download Failed");

    struct timeval tv0 = {0, 0};
    if (event_base_once(dc->req_base, -1, EV_TIMEOUT, deferred_reply_timer_cb, rctx, &tv0) != 0) {
        free(rctx);
        deferred_client_unref(dc);
    }
}

static void
dispatch_pending_clients_list(pending_client_t *pc, const char *local_path,
                              const char *content_type, int success,
                              int http_code, const char *reason)
{
    while (pc) {
        pending_client_t *next = pc->next;
        dispatch_single_deferred_reply(pc->dc, local_path, content_type,
                                       success, http_code, reason);
        free(pc);
        pc = next;
    }
}

/* ---- Async download: chunk callback ---- */
static void
download_chunk_cb(struct evhttp_request *down_req, void *arg)
{
    download_context_t *ctx = arg;
    struct evbuffer *input = evhttp_request_get_input_buffer(down_req);
    size_t chunk_len = evbuffer_get_length(input);

    if (chunk_len == 0) return;

    /* Enforce file size limit */
    if (ctx->bytes_written + chunk_len > PORTAL_CACHE_MAX_SIZE) {
        debug(LOG_WARNING, "Portal cache download exceeds size limit: %s", ctx->url);
        evhttp_cancel_request(down_req);
        return;
    }

    /* Write chunk to temp file */
    int written = evbuffer_write(input, ctx->fd);
    if (written > 0) {
        ctx->bytes_written += written;
    }
}

/* ---- Async download: complete callback ---- */
static void
download_complete_cb(struct evhttp_request *down_req, void *arg)
{
    download_context_t *ctx = arg;
    int status_code = down_req ? evhttp_request_get_response_code(down_req) : 0;

    if (ctx->fd >= 0) {
        close(ctx->fd);
        ctx->fd = -1;
    }

    /* Check if cache was destroyed during download */
    if (!g_cache_initialized) {
        if (ctx->client_dc) deferred_client_unref(ctx->client_dc);
        unlink(ctx->tmp_path);
        if (ctx->evcon) evhttp_connection_free(ctx->evcon);
        if (ctx->ssl_ctx) SSL_CTX_free(ctx->ssl_ctx);
        free(ctx);
        return;
    }

    pending_client_t *pc = NULL;
    char reply_path[330] = {0};
    char reply_type[64] = {0};
    int success = 0;
    int err_code = HTTP_NOTFOUND;
    const char *err_reason = "Download Failed";

    pthread_mutex_lock(&g_cache.lock);
    pc = ctx->entry->pending_clients;
    ctx->entry->pending_clients = NULL;

    if (status_code == HTTP_OK && ctx->bytes_written > 0) {
        /* Success: rename temp to final */
        if (rename(ctx->tmp_path, ctx->local_path) == 0) {
            int ttl = (ctx->ttl > 0) ? ctx->ttl : PORTAL_CACHE_DEFAULT_TTL;
            ctx->entry->file_size = ctx->bytes_written;
            ctx->entry->download_time = time(NULL);
            ctx->entry->expire_time = ctx->entry->download_time + ttl;
            ctx->entry->state = CACHE_READY;
            snprintf(reply_path, sizeof(reply_path), "%s", ctx->entry->local_path);
            snprintf(reply_type, sizeof(reply_type), "%s", ctx->entry->content_type);
            success = 1;
            debug(LOG_INFO, "Portal cache async download ok: %s (%zu bytes)",
                  ctx->key, ctx->bytes_written);
        } else {
            debug(LOG_WARNING, "Portal cache rename failed: %s -> %s: %s",
                  ctx->tmp_path, ctx->local_path, strerror(errno));
            unlink(ctx->tmp_path);
            ctx->entry->state = CACHE_ERROR;
            err_code = HTTP_SERVUNAVAIL;
            err_reason = "Internal Error";
        }
    } else {
        /* Failure */
        ctx->entry->state = CACHE_ERROR;
        unlink(ctx->tmp_path);
        debug(LOG_WARNING, "Portal cache async download failed (status=%d): %s",
              status_code, ctx->url);
    }

    pthread_mutex_unlock(&g_cache.lock);

    if (ctx->client_dc) {
        dispatch_single_deferred_reply(ctx->client_dc, reply_path, reply_type,
                                       success, err_code, err_reason);
        ctx->client_dc = NULL;
    }
    dispatch_pending_clients_list(pc, reply_path, reply_type, success, err_code, err_reason);

    /* Cleanup */
    if (ctx->evcon) evhttp_connection_free(ctx->evcon);
    if (ctx->ssl_ctx) SSL_CTX_free(ctx->ssl_ctx);
    free(ctx);
}

static int
portal_cache_dispatch_request(download_context_t *ctx)
{
    struct evhttp_connection *evcon = NULL;

    if (ctx->is_https) {
        SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx)
            goto fail;
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_default_verify_paths(ssl_ctx);
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, NULL);

        SSL *ssl = SSL_new(ssl_ctx);
        if (!ssl) {
            SSL_CTX_free(ssl_ctx);
            goto fail;
        }
        struct in_addr addr4;
        struct in6_addr addr6;
        int is_ip = (inet_pton(AF_INET, ctx->host, &addr4) == 1 ||
                     inet_pton(AF_INET6, ctx->host, &addr6) == 1);
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        if (!param) {
            SSL_free(ssl);
            SSL_CTX_free(ssl_ctx);
            goto fail;
        }
        if (!is_ip) {
            if (!SSL_set_tlsext_host_name(ssl, ctx->host) ||
                X509_VERIFY_PARAM_set1_host(param, ctx->host, 0) != 1) {
                SSL_free(ssl);
                SSL_CTX_free(ssl_ctx);
                goto fail;
            }
        } else {
            if (X509_VERIFY_PARAM_set1_ip_asc(param, ctx->host) != 1) {
                SSL_free(ssl);
                SSL_CTX_free(ssl_ctx);
                goto fail;
            }
        }
        struct bufferevent *bev = bufferevent_openssl_socket_new(
            ctx->dl_base, -1, ssl, BUFFEREVENT_SSL_CONNECTING,
            BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
        if (!bev) {
            SSL_free(ssl);
            SSL_CTX_free(ssl_ctx);
            goto fail;
        }
        evcon = evhttp_connection_base_bufferevent_new(
            ctx->dl_base, NULL, bev, ctx->host, (unsigned short)ctx->port);
        if (!evcon) {
            bufferevent_free(bev);
            SSL_CTX_free(ssl_ctx);
            goto fail;
        }
        ctx->ssl_ctx = ssl_ctx;
    } else {
        evcon = evhttp_connection_base_new(
            ctx->dl_base, NULL, ctx->host, (unsigned short)ctx->port);
        if (!evcon)
            goto fail;
    }

    evhttp_connection_set_timeout(evcon, 30);
    ctx->evcon = evcon;

    struct evhttp_request *down_req = evhttp_request_new(download_complete_cb, ctx);
    if (!down_req)
        goto fail;

    evhttp_request_set_chunked_cb(down_req, download_chunk_cb);
    evhttp_add_header(evhttp_request_get_output_headers(down_req), "Host",
                      ctx->host_header[0] ? ctx->host_header : ctx->host);
    evhttp_add_header(evhttp_request_get_output_headers(down_req), "Connection", "close");

    /* Copy diagnostic strings before evhttp_make_request: synchronous connect
     * failures invoke download_complete_cb (which frees ctx) before returning 0,
     * and evhttp_make_request takes ownership of down_req (freeing it on -1). */
    char log_url[512];
    char log_host[256];
    snprintf(log_url, sizeof(log_url), "%s", ctx->url);
    snprintf(log_host, sizeof(log_host), "%s", ctx->host);

    if (evhttp_make_request(evcon, down_req, EVHTTP_REQ_GET, ctx->full_path) != 0) {
        debug(LOG_ERR, "Portal cache: failed to make request to %s", log_host);
        goto fail;
    }

    debug(LOG_INFO, "Portal cache async download started: %s", log_url);
    return 0;

fail:
    if (ctx->evcon) {
        evhttp_connection_free(ctx->evcon);
        ctx->evcon = NULL;
    }
    if (ctx->ssl_ctx) {
        SSL_CTX_free(ctx->ssl_ctx);
        ctx->ssl_ctx = NULL;
    }
    if (ctx->fd >= 0) {
        close(ctx->fd);
        ctx->fd = -1;
    }
    unlink(ctx->tmp_path);
    return -1;
}

static void
portal_cache_start_on_base_cb(evutil_socket_t fd, short events, void *arg)
{
    (void)fd;
    (void)events;
    download_context_t *ctx = arg;

    if (!g_cache_initialized) {
        if (ctx->fd >= 0) {
            close(ctx->fd);
            ctx->fd = -1;
        }
        unlink(ctx->tmp_path);
        if (ctx->client_dc) deferred_client_unref(ctx->client_dc);
        free(ctx);
        return;
    }

    if (portal_cache_dispatch_request(ctx) == 0)
        return;

    pending_client_t *pc = NULL;
    pthread_mutex_lock(&g_cache.lock);
    if (ctx->entry) {
        pc = ctx->entry->pending_clients;
        ctx->entry->pending_clients = NULL;
        ctx->entry->state = CACHE_ERROR;
    }
    pthread_mutex_unlock(&g_cache.lock);

    if (ctx->client_dc) {
        dispatch_single_deferred_reply(ctx->client_dc, "", "", 0,
                                       HTTP_NOTFOUND, "Download Failed");
        ctx->client_dc = NULL;
    }
    dispatch_pending_clients_list(pc, "", "", 0, HTTP_NOTFOUND, "Download Failed");
    free(ctx);
}

/* ---- Async download: start ---- */
static int
portal_cache_download_async(const char *url, const char *local_path,
                            const char *key, const char *content_type,
                            int ttl, portal_cache_entry_t *entry,
                            struct evhttp_request *client_req)
{
    /* Parse URL */
    struct evhttp_uri *parsed_uri = evhttp_uri_parse(url);
    if (!parsed_uri) return -1;

    const char *scheme = evhttp_uri_get_scheme(parsed_uri);
    const char *host = evhttp_uri_get_host(parsed_uri);
    int port = evhttp_uri_get_port(parsed_uri);
    const char *path = evhttp_uri_get_path(parsed_uri);
    const char *query = evhttp_uri_get_query(parsed_uri);

    if (!scheme || (strcasecmp(scheme, "http") != 0 && strcasecmp(scheme, "https") != 0) || !host || !*host) {
        evhttp_uri_free(parsed_uri);
        return -1;
    }

    int is_https = (strcasecmp(scheme, "https") == 0);
    int default_port = is_https ? 443 : 80;
    if (port == -1) port = default_port;
    if (port <= 0 || port > 65535) {
        evhttp_uri_free(parsed_uri);
        return -1;
    }

    /* Strip RFC 3986 brackets around IPv6 literals returned by evhttp_uri_get_host */
    char clean_host[256] = {0};
    size_t raw_hlen = strlen(host);
    if (raw_hlen >= 4 && host[0] == '[' && host[raw_hlen - 1] == ']') {
        if (raw_hlen - 2 >= sizeof(clean_host)) {
            evhttp_uri_free(parsed_uri);
            return -1;
        }
        memcpy(clean_host, host + 1, raw_hlen - 2);
        clean_host[raw_hlen - 2] = '\0';
        if (!is_valid_ip6(clean_host)) {
            evhttp_uri_free(parsed_uri);
            return -1;
        }
    } else {
        if (raw_hlen >= sizeof(clean_host)) {
            evhttp_uri_free(parsed_uri);
            return -1;
        }
        snprintf(clean_host, sizeof(clean_host), "%s", host);
    }

    /* Build full path with query */
    char full_path[1024];
    const char *eff_path = (path && *path) ? path : "/";
    if (query) {
        snprintf(full_path, sizeof(full_path), "%s?%s", eff_path, query);
    } else {
        snprintf(full_path, sizeof(full_path), "%s", eff_path);
    }

    struct event_base *dl_base = NULL;
    if (client_req) {
        struct evhttp_connection *req_con = evhttp_request_get_connection(client_req);
        if (req_con)
            dl_base = evhttp_connection_get_base(req_con);
    }
    if (!dl_base) {
        pthread_mutex_lock(&g_cache.lock);
        dl_base = g_evbase;
        pthread_mutex_unlock(&g_cache.lock);
    }
    if (!dl_base) {
        debug(LOG_ERR, "Portal cache: event base not initialized");
        evhttp_uri_free(parsed_uri);
        return -1;
    }

    /* Create download context */
    download_context_t *ctx = calloc(1, sizeof(download_context_t));
    if (!ctx) {
        evhttp_uri_free(parsed_uri);
        return -1;
    }

    snprintf(ctx->url, sizeof(ctx->url), "%s", url);
    snprintf(ctx->key, sizeof(ctx->key), "%s", key);
    snprintf(ctx->tmp_path, sizeof(ctx->tmp_path), "%s/.%s.tmp", g_cache.cache_dir, key);
    snprintf(ctx->local_path, sizeof(ctx->local_path), "%s", local_path);
    snprintf(ctx->content_type, sizeof(ctx->content_type), "%s", content_type);
    snprintf(ctx->host, sizeof(ctx->host), "%s", clean_host);
    if (port != default_port) {
        snprintf(ctx->host_header, sizeof(ctx->host_header), "%s:%d", host, port);
    } else {
        snprintf(ctx->host_header, sizeof(ctx->host_header), "%s", host);
    }
    snprintf(ctx->full_path, sizeof(ctx->full_path), "%s", full_path);
    ctx->port = port;
    ctx->is_https = is_https;
    ctx->dl_base = dl_base;
    ctx->ttl = ttl;
    ctx->client_dc = NULL;
    ctx->entry = entry;
    ctx->evcon = NULL;
    ctx->ssl_ctx = NULL;

    /* Open temp file */
    ctx->fd = open(ctx->tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (ctx->fd < 0) {
        debug(LOG_ERR, "Portal cache: failed to create temp file %s: %s",
              ctx->tmp_path, strerror(errno));
        free(ctx);
        evhttp_uri_free(parsed_uri);
        return -1;
    }

    evhttp_uri_free(parsed_uri);

    if (!client_req) {
        struct timeval zero_tv = {0, 0};
        if (event_base_once(dl_base, -1, EV_TIMEOUT,
                            portal_cache_start_on_base_cb, ctx, &zero_tv) < 0) {
            close(ctx->fd);
            unlink(ctx->tmp_path);
            free(ctx);
            return -1;
        }
        return 0;
    }

    ctx->client_dc = deferred_client_create(client_req);
    if (!ctx->client_dc) {
        close(ctx->fd);
        unlink(ctx->tmp_path);
        free(ctx);
        return -1;
    }

    if (portal_cache_dispatch_request(ctx) != 0) {
        struct evhttp_request *orig_req = NULL;
        pthread_mutex_lock(&ctx->client_dc->lock);
        if (ctx->client_dc->evcon) {
            evhttp_connection_set_closecb(ctx->client_dc->evcon, NULL, NULL);
            ctx->client_dc->evcon = NULL;
            ctx->client_dc->refcnt--;
        }
        orig_req = ctx->client_dc->req;
        ctx->client_dc->req = NULL;
        ctx->client_dc->closed = 1;
        pthread_mutex_unlock(&ctx->client_dc->lock);
        deferred_client_unref(ctx->client_dc);
        (void)orig_req;
        free(ctx);
        return -1;
    }
    return 0;
}

/* ---- CORS header helper: echo Origin dynamically for credentialed requests ---- */
static void
add_cors_headers(struct evhttp_request *req, struct evkeyvalq *headers)
{
    const char *origin = evhttp_find_header(evhttp_request_get_input_headers(req), "Origin");
    if (origin) {
        evhttp_add_header(headers, "Access-Control-Allow-Origin", origin);
        evhttp_add_header(headers, "Access-Control-Allow-Credentials", "true");
    } else {
        evhttp_add_header(headers, "Access-Control-Allow-Origin", "*");
    }
    evhttp_add_header(headers, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    evhttp_add_header(headers, "Access-Control-Allow-Headers", "*");
}

/* ---- HTTP callback: /wifidog/portal/cache/{key} (pre-registered whitelist only) ---- */
void
ev_http_callback_portal_cache(struct evhttp_request *req, void *arg)
{
    (void)arg;

    /* Handle CORS preflight */
    if (evhttp_request_get_command(req) == EVHTTP_REQ_OPTIONS) {
        struct evkeyvalq *headers = evhttp_request_get_output_headers(req);
        add_cors_headers(req, headers);
        evhttp_send_reply(req, HTTP_OK, "OK", NULL);
        return;
    }

    const char *uri = evhttp_request_get_uri(req);
    if (!uri) {
        evhttp_send_error(req, HTTP_NOTFOUND, "Not Found");
        return;
    }

    /* Extract cache key: /wifidog/portal/cache/{key} */
    const char *prefix = "/wifidog/portal/cache/";
    const char *key_start = strstr(uri, prefix);
    if (!key_start) {
        evhttp_send_error(req, HTTP_NOTFOUND, "Not Found");
        return;
    }
    key_start += strlen(prefix);

    /* Key must be exactly 64 hex chars */
    char key[PORTAL_CACHE_KEY_LEN];
    int i;
    for (i = 0; i < 64 && key_start[i] && key_start[i] != '?' && key_start[i] != '/'; i++) {
        if (!((key_start[i] >= '0' && key_start[i] <= '9') ||
              (key_start[i] >= 'a' && key_start[i] <= 'f') ||
              (key_start[i] >= 'A' && key_start[i] <= 'F'))) {
            evhttp_send_error(req, HTTP_NOTFOUND, "Invalid Key");
            return;
        }
        key[i] = key_start[i];
    }
    if (i != 64 || (key_start[i] != '\0' && key_start[i] != '?' && key_start[i] != '/')) {
        evhttp_send_error(req, HTTP_NOTFOUND, "Invalid Key");
        return;
    }
    key[64] = '\0';

    if (!g_cache_initialized) {
        evhttp_send_error(req, HTTP_NOTFOUND, "Cache Miss");
        return;
    }

    pthread_mutex_lock(&g_cache.lock);
    portal_cache_entry_t *entry = portal_cache_lookup(key);

    if (!entry || !portal_cache_is_valid(entry)) {
        /* Only pre-registered entries in CACHE_DOWNLOADING state can queue; never trigger ?orig= fetches */
        if (entry && entry->state == CACHE_DOWNLOADING) {
            debug(LOG_INFO, "Portal cache download in progress, queuing request for: %s", key);

            pending_client_t *pc = malloc(sizeof(pending_client_t));
            if (!pc) {
                pthread_mutex_unlock(&g_cache.lock);
                evhttp_send_error(req, HTTP_SERVUNAVAIL, "No Memory");
                return;
            }
            pc->dc = deferred_client_create(req);
            if (!pc->dc) {
                free(pc);
                pthread_mutex_unlock(&g_cache.lock);
                evhttp_send_error(req, HTTP_SERVUNAVAIL, "No Memory");
                return;
            }
            pc->next = entry->pending_clients;
            entry->pending_clients = pc;

            pthread_mutex_unlock(&g_cache.lock);
            return;
        }

        pthread_mutex_unlock(&g_cache.lock);
        evhttp_send_error(req, HTTP_NOTFOUND, "Cache Miss");
        return;
    }

    /* Copy metadata before unlocking */
    char local_path[330];
    char content_type[64];
    snprintf(local_path, sizeof(local_path), "%s", entry->local_path);
    snprintf(content_type, sizeof(content_type), "%s", entry->content_type);
    pthread_mutex_unlock(&g_cache.lock);

    /* Verify file still exists */
    struct stat st;
    if (stat(local_path, &st) != 0) {
        evhttp_send_error(req, HTTP_NOTFOUND, "File Not Found");
        return;
    }

    int fd = open(local_path, O_RDONLY);
    if (fd < 0) {
        evhttp_send_error(req, HTTP_SERVUNAVAIL, "Open Failed");
        return;
    }

    struct evbuffer *evb = evbuffer_new();
    if (!evb) {
        close(fd);
        evhttp_send_error(req, HTTP_SERVUNAVAIL, "No Memory");
        return;
    }

    if (evbuffer_add_file(evb, fd, 0, st.st_size) < 0) {
        close(fd);
        evbuffer_free(evb);
        evhttp_send_error(req, HTTP_SERVUNAVAIL, "Internal Error");
        return;
    }

    struct evkeyvalq *headers = evhttp_request_get_output_headers(req);
    evhttp_add_header(headers, "Content-Type", content_type);
    evhttp_add_header(headers, "Cache-Control", "public, max-age=3600");
    evhttp_add_header(headers, "Connection", "close");
    add_cors_headers(req, headers);

    evhttp_send_reply(req, HTTP_OK, "OK", evb);
    evbuffer_free(evb);
}
