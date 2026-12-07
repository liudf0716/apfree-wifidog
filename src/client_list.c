
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include "common.h"
#include "safe.h"
#include "debug.h"
#include "conf.h"
#include "client_list.h"
#include "firewall.h"
#include "util.h"
#include "centralserver.h"
#include "wd_util.h"
#include "roam_sync.h"
#include <time.h>

/** @internal
 * Holds a pointer to the first and last elements of the list
 */
static t_client *firstclient = NULL;
static t_client *lastclient = NULL;
static size_t client_count = 0;

#define CLIENT_HASH_INITIAL_CAP 256U

typedef struct {
    t_client *head;
    uint64_t hash;
    char ip[16];
    char mac_lower[20];
    uint8_t ip_len;
    uint8_t mac_len;
    uint8_t has_dup;
    uint8_t pad[9];
} ip4_slot_t;

typedef struct {
    t_client *head;
    uint32_t hash32;
    uint8_t key_len;
    char key[19];
} mac_slot_t;

typedef struct {
    t_client *head;
    uint32_t hash32;
    uint8_t key_len;
    char key[19];
} tok_slot_t;

static ip4_slot_t *ip4_slots = NULL;
static mac_slot_t *mac_slots = NULL;
static tok_slot_t *tok_slots = NULL;
static t_client **ip6_buckets = NULL;
static t_client **id_buckets  = NULL;
static size_t table_cap = 0;
static size_t table_mask = 0;

#define CLIENT_PENDING_INLINE_CAP 64U

/* Tracks recently returned client pointers in O(1) via t_client.in_pending /
 * pending_idx so any in-place client->ip/ip6 mutations under LOCK_CLIENT_LIST()
 * are re-indexed before IP lookups or UNLOCK_CLIENT_LIST(). */
static t_client *pending_inline[CLIENT_PENDING_INLINE_CAP];
static t_client **pending_hits = pending_inline;
static size_t pending_count = 0;
static size_t pending_cap = CLIENT_PENDING_INLINE_CAP;
static t_client *last_hit = NULL;
static unsigned char list_walked_dirty = 0;
static uint64_t hash_seed = 0;
static unsigned char hash_seed_inited = 0;

// liudf added 20160216
static t_offline_client *first_offline_client = NULL;

/** @internal
 * Client ID
 */
static volatile unsigned long long client_id = 1;

static inline unsigned char
ascii_lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static inline int
ascii_strcasecmp_eq(const char *a, const char *b)
{
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;

    while (*pa && *pb) {
        if (*pa != *pb && ascii_lower(*pa) != ascii_lower(*pb)) {
            return 0;
        }
        pa++;
        pb++;
    }
    return *pa == *pb;
}

static inline int
str_eq_mac_lower(const char *lower, const char *s)
{
    const unsigned char *pl = (const unsigned char *)lower;
    const unsigned char *ps = (const unsigned char *)s;

    while (*pl && *ps) {
        if (*pl != *ps && *pl != ascii_lower(*ps)) {
            return 0;
        }
        pl++;
        ps++;
    }
    return *pl == *ps;
}

static inline uint64_t
load_u64(const void *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline void
store_u64(void *p, uint64_t v)
{
    memcpy(p, &v, sizeof(v));
}

static inline uint64_t
swar_lower_u64(uint64_t w)
{
    uint64_t high = w & 0x8080808080808080ULL;
    uint64_t lo = w & 0x7f7f7f7f7f7f7f7fULL;
    uint64_t is_upper = ((lo + 0x3f3f3f3f3f3f3f3fULL) ^ (lo + 0x2525252525252525ULL))
                        & ~high & 0x8080808080808080ULL;
    return w | (is_upper >> 2);
}

static inline int
swar_has_byte(uint64_t w, unsigned char b)
{
    uint64_t x = w ^ (0x0101010101010101ULL * (uint64_t)b);
    return ((x - 0x0101010101010101ULL) & ~x & 0x8080808080808080ULL) != 0;
}

static inline uint64_t
mix64(uint64_t h)
{
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h;
}

static inline uint64_t
hash_u64(unsigned long long id)
{
    return mix64((uint64_t)id + 0x9e3779b97f4a7c15ULL);
}

static void
init_hash_seed(void)
{
    if (hash_seed_inited) {
        return;
    }
    uint64_t s = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t got = read(fd, &s, sizeof(s));
        close(fd);
        if (got != (ssize_t)sizeof(s)) {
            s = 0;
        }
    }
    if (s == 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        s = mix64(((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^
                  ((uint64_t)getpid() << 16) ^ (uint64_t)(uintptr_t)&hash_seed);
    }
    hash_seed = s ^ 0x9e3779b97f4a7c15ULL;
    hash_seed_inited = 1;
}

static __attribute__((noinline)) uint64_t
hash_str_slow(const char *s, size_t len, int *opt_has_colon)
{
    uint64_t seed = hash_seed;
    if (len > 24) {
        uint64_t h = (0x9e3779b97f4a7c15ULL ^ seed) ^ (uint64_t)len;
        int colon = 0;
        size_t off = 0;
        while (off + 8 <= len) {
            uint64_t w = load_u64(s + off);
            if (opt_has_colon) {
                colon |= swar_has_byte(w, ':');
            }
            h = (h ^ w) * 0xbf58476d1ce4e5b9ULL;
            off += 8;
        }
        uint64_t w_tail = load_u64(s + len - 8);
        if (opt_has_colon) {
            *opt_has_colon = colon | swar_has_byte(w_tail, ':');
        }
        h ^= w_tail ^ seed;
        return mix64(h);
    }
    uint64_t h = (0x9e3779b97f4a7c15ULL ^ seed) ^ (uint64_t)len;
    unsigned int colon = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (opt_has_colon) {
            colon |= (unsigned int)(c == ':');
        }
        h = (h * 131ULL) + c;
    }
    if (opt_has_colon) {
        *opt_has_colon = (int)colon;
    }
    return mix64(h ^ seed);
}

static inline uint64_t
hash_str_core(const char *s, size_t *out_len, int *opt_has_colon)
{
    size_t len = strlen(s);
    *out_len = len;

    if (__builtin_expect(len >= 8 && len <= 24, 1)) {
        uint64_t seed = hash_seed;
        uint64_t w0 = load_u64(s);
        uint64_t w2 = load_u64(s + len - 8);
        if (len >= 16) {
            uint64_t w1 = load_u64(s + 8);
            if (opt_has_colon) {
                *opt_has_colon = swar_has_byte(w0, ':') |
                                 swar_has_byte(w1, ':') |
                                 swar_has_byte(w2, ':');
            }
            uint64_t h = ((w0 ^ seed) * 0xbf58476d1ce4e5b9ULL) ^ w1;
            h = (h * 0x94d049bb133111ebULL) ^ w2 ^ seed ^ (uint64_t)len;
            h *= 0xbf58476d1ce4e5b9ULL;
            return h ^ (h >> 31);
        }
        if (opt_has_colon) {
            *opt_has_colon = swar_has_byte(w0, ':') | swar_has_byte(w2, ':');
        }
        uint64_t h = (w0 ^ seed) * 0xbf58476d1ce4e5b9ULL;
        h ^= (w2 >> 31) ^ w2 ^ (uint64_t)len;
        h *= 0x94d049bb133111ebULL;
        return h ^ (h >> 31);
    }
    return hash_str_slow(s, len, opt_has_colon);
}

static inline uint64_t
hash_str_len(const char *s, size_t *out_len)
{
    return hash_str_core(s, out_len, NULL);
}

static inline uint64_t
hash_ip_len(const char *s, size_t *out_len, int *has_colon)
{
    return hash_str_core(s, out_len, has_colon);
}

static inline uint32_t
hash_mac_lower_copy(const char *s, char *out, size_t out_cap, size_t *out_len)
{
    size_t len = strlen(s);
    *out_len = len;

    if (len == 17) {
        uint64_t seed = hash_seed;
        uint64_t w0 = swar_lower_u64(load_u64(s));
        uint64_t w1 = swar_lower_u64(load_u64(s + 8));
        unsigned char c16 = ascii_lower((unsigned char)s[16]);
        if (out_cap >= 18) {
            store_u64(out, w0);
            store_u64(out + 8, w1);
            out[16] = (char)c16;
            out[17] = '\0';
        }
        uint64_t h = (w0 ^ seed ^ 0x9e3779b97f4a7c15ULL) * 0xbf58476d1ce4e5b9ULL;
        h ^= (w1 >> 31) ^ w1 ^ seed ^ ((uint64_t)c16 << 13);
        return (uint32_t)mix64(h);
    }

    uint64_t h0 = 0x9e3779b97f4a7c15ULL ^ hash_seed;
    uint64_t h1 = 0xc2b2ae3d27d4eb4fULL ^ (hash_seed >> 17);
    size_t i = 0;
    while (i + 1 < len) {
        unsigned char c0 = ascii_lower((unsigned char)s[i]);
        unsigned char c1 = ascii_lower((unsigned char)s[i + 1]);
        if (i + 1 < out_cap) {
            out[i] = (char)c0;
            out[i + 1] = (char)c1;
        }
        h0 = (h0 * 131ULL) + c0;
        h1 = (h1 * 131ULL) + c1;
        i += 2;
    }
    if (i < len) {
        unsigned char c0 = ascii_lower((unsigned char)s[i]);
        if (i < out_cap) {
            out[i] = (char)c0;
        }
        h0 = (h0 * 131ULL) + c0;
    }
    if (len < out_cap) {
        out[len] = '\0';
    }
    return (uint32_t)mix64(h0 ^ (h1 * 0x9e3779b185ebca87ULL));
}

static inline void
ip4_slot_set_mac(ip4_slot_t *s, const t_client *c)
{
    if (!c->mac) {
        s->mac_len = 0xfe;
        return;
    }
    size_t mlen = 0;
    (void)hash_mac_lower_copy(c->mac, s->mac_lower, sizeof(s->mac_lower), &mlen);
    if (mlen < sizeof(s->mac_lower)) {
        s->mac_len = (uint8_t)mlen;
    } else {
        s->mac_len = 0xff;
    }
}

static inline void
ip4_slot_insert(ip4_slot_t *slots, size_t mask, t_client *c)
{
    size_t len = strlen(c->ip);
    if (len >= sizeof(slots[0].ip)) {
        c->ip4_indexed = 0;
        c->h_ip4_next = NULL;
        return;
    }
    uint64_t h = c->h_ip4;
    size_t idx = (size_t)(h & mask);

    for (;;) {
        ip4_slot_t *s = &slots[idx];
        if (!s->head) {
            s->head = c;
            s->hash = h;
            memcpy(s->ip, c->ip, len + 1);
            s->ip_len = (uint8_t)len;
            s->has_dup = 0;
            ip4_slot_set_mac(s, c);
            c->h_ip4_next = NULL;
            return;
        }
        if (s->hash == h && s->ip_len == len && memcmp(s->ip, c->ip, len) == 0) {
            /* Insert in descending id order to preserve firstclient list-head precedence. */
            t_client **pp = &s->head;
            while (*pp && (*pp)->id > c->id) {
                pp = &(*pp)->h_ip4_next;
            }
            c->h_ip4_next = *pp;
            *pp = c;
            s->has_dup = (s->head->h_ip4_next != NULL) ? 1 : 0;
            ip4_slot_set_mac(s, s->head);
            return;
        }
        idx = (idx + 1) & mask;
    }
}

static inline void
ip4_slot_remove(ip4_slot_t *slots, size_t mask, t_client *c)
{
    size_t idx = (size_t)(c->h_ip4 & mask);

    while (slots[idx].head != NULL) {
        ip4_slot_t *s = &slots[idx];
        if (s->hash == c->h_ip4) {
            t_client **pp = &s->head;
            int found = 0;
            while (*pp) {
                if (*pp == c) {
                    *pp = c->h_ip4_next;
                    found = 1;
                    break;
                }
                pp = &(*pp)->h_ip4_next;
            }
            if (found) {
                c->h_ip4_next = NULL;
                if (s->head != NULL) {
                    s->has_dup = (s->head->h_ip4_next != NULL) ? 1 : 0;
                    ip4_slot_set_mac(s, s->head);
                    return;
                }
                size_t hole = idx;
                size_t j = (hole + 1) & mask;
                while (slots[j].head != NULL) {
                    size_t home = (size_t)(slots[j].hash & mask);
                    if (((j - home) & mask) >= ((j - hole) & mask)) {
                        slots[hole] = slots[j];
                        hole = j;
                    }
                    j = (j + 1) & mask;
                }
                slots[hole].head = NULL;
                return;
            }
        }
        idx = (idx + 1) & mask;
    }
}

static inline void
mac_slot_insert(mac_slot_t *slots, size_t mask, t_client *c)
{
    char lmac[20];
    size_t len = 0;
    uint32_t h32 = (uint32_t)c->h_mac;
    size_t idx;

    (void)hash_mac_lower_copy(c->mac, lmac, sizeof(lmac), &len);
    idx = (size_t)(h32 & mask);

    for (;;) {
        mac_slot_t *s = &slots[idx];
        if (!s->head) {
            s->head = c;
            s->hash32 = h32;
            if (len <= 18) {
                s->key_len = (uint8_t)len;
                memcpy(s->key, lmac, len + 1);
            } else {
                s->key_len = 0xff;
            }
            c->h_mac_next = NULL;
            return;
        }
        if (s->hash32 == h32) {
            if (len <= 18 && s->key_len == len && memcmp(s->key, lmac, len) == 0) {
                c->h_mac_next = s->head;
                s->head = c;
                return;
            }
            if (len > 18 && s->key_len == 0xff && s->head->mac &&
                ascii_strcasecmp_eq(s->head->mac, c->mac)) {
                c->h_mac_next = s->head;
                s->head = c;
                return;
            }
        }
        idx = (idx + 1) & mask;
    }
}

static inline void
mac_slot_remove(mac_slot_t *slots, size_t mask, t_client *c)
{
    uint32_t h32 = (uint32_t)c->h_mac;
    size_t idx = (size_t)(h32 & mask);

    while (slots[idx].head != NULL) {
        mac_slot_t *s = &slots[idx];
        if (s->hash32 == h32) {
            t_client **pp = &s->head;
            int found = 0;
            while (*pp) {
                if (*pp == c) {
                    *pp = c->h_mac_next;
                    found = 1;
                    break;
                }
                pp = &(*pp)->h_mac_next;
            }
            if (found) {
                c->h_mac_next = NULL;
                if (s->head != NULL) {
                    return;
                }
                size_t hole = idx;
                size_t j = (hole + 1) & mask;
                while (slots[j].head != NULL) {
                    size_t home = (size_t)(slots[j].hash32 & mask);
                    if (((j - home) & mask) >= ((j - hole) & mask)) {
                        slots[hole] = slots[j];
                        hole = j;
                    }
                    j = (j + 1) & mask;
                }
                slots[hole].head = NULL;
                return;
            }
        }
        idx = (idx + 1) & mask;
    }
}

static inline void
tok_slot_insert(tok_slot_t *slots, size_t mask, t_client *c)
{
    size_t len = strlen(c->token);
    uint32_t h32 = (uint32_t)c->h_tok;
    size_t idx = (size_t)(h32 & mask);

    for (;;) {
        tok_slot_t *s = &slots[idx];
        if (!s->head) {
            s->head = c;
            s->hash32 = h32;
            if (len <= 18) {
                s->key_len = (uint8_t)len;
                memcpy(s->key, c->token, len + 1);
            } else {
                s->key_len = 0xff;
                memcpy(s->key, c->token, 19);
            }
            c->h_tok_next = NULL;
            return;
        }
        if (s->hash32 == h32) {
            if (len <= 18 && s->key_len == len && memcmp(s->key, c->token, len) == 0) {
                c->h_tok_next = s->head;
                s->head = c;
                return;
            }
            if (len > 18 && s->key_len == 0xff && memcmp(s->key, c->token, 19) == 0 &&
                s->head->token && strcmp(s->head->token + 19, c->token + 19) == 0) {
                c->h_tok_next = s->head;
                s->head = c;
                return;
            }
        }
        idx = (idx + 1) & mask;
    }
}

static inline void
tok_slot_remove(tok_slot_t *slots, size_t mask, t_client *c)
{
    uint32_t h32 = (uint32_t)c->h_tok;
    size_t idx = (size_t)(h32 & mask);

    while (slots[idx].head != NULL) {
        tok_slot_t *s = &slots[idx];
        if (s->hash32 == h32) {
            t_client **pp = &s->head;
            int found = 0;
            while (*pp) {
                if (*pp == c) {
                    *pp = c->h_tok_next;
                    found = 1;
                    break;
                }
                pp = &(*pp)->h_tok_next;
            }
            if (found) {
                c->h_tok_next = NULL;
                if (s->head != NULL) {
                    return;
                }
                size_t hole = idx;
                size_t j = (hole + 1) & mask;
                while (slots[j].head != NULL) {
                    size_t home = (size_t)(slots[j].hash32 & mask);
                    if (((j - home) & mask) >= ((j - hole) & mask)) {
                        slots[hole] = slots[j];
                        hole = j;
                    }
                    j = (j + 1) & mask;
                }
                slots[hole].head = NULL;
                return;
            }
        }
        idx = (idx + 1) & mask;
    }
}

static inline void
unlink_ip6(t_client *client)
{
    size_t b = (size_t)(client->h_ip6 & table_mask);
    t_client **pp = &ip6_buckets[b];
    while (*pp) {
        if (*pp == client) {
            *pp = client->h_ip6_next;
            break;
        }
        pp = &(*pp)->h_ip6_next;
    }
    client->h_ip6_next = NULL;
}

static inline void
unlink_id(t_client *client)
{
    size_t b = (size_t)(hash_u64(client->id) & table_mask);
    t_client **pp = &id_buckets[b];
    while (*pp) {
        if (*pp == client) {
            *pp = client->h_id_next;
            break;
        }
        pp = &(*pp)->h_id_next;
    }
    client->h_id_next = NULL;
}

static void
sync_node_ips(t_client *c)
{
    if (!c || !c->in_list || table_cap == 0) {
        return;
    }

    if (c->ip) {
        size_t len = 0;
        uint64_t h = hash_str_len(c->ip, &len);
        if (!c->ip4_indexed || h != c->h_ip4 || strcmp(c->ip, c->ip4_snap) != 0) {
            if (c->ip4_indexed) {
                ip4_slot_remove(ip4_slots, table_mask, c);
                c->ip4_indexed = 0;
                c->ip4_snap[0] = '\0';
            }
            if (is_valid_ip(c->ip) && len < sizeof(c->ip4_snap)) {
                c->h_ip4 = h;
                c->ip4_indexed = 1;
                memcpy(c->ip4_snap, c->ip, len + 1);
                ip4_slot_insert(ip4_slots, table_mask, c);
            }
        }
    } else if (c->ip4_indexed) {
        ip4_slot_remove(ip4_slots, table_mask, c);
        c->ip4_indexed = 0;
        c->ip4_snap[0] = '\0';
    }

    if (c->ip6) {
        size_t len = 0;
        uint64_t h = hash_str_len(c->ip6, &len);
        if (!c->ip6_indexed || h != c->h_ip6 || strcmp(c->ip6, c->ip6_snap) != 0) {
            if (c->ip6_indexed) {
                unlink_ip6(c);
                c->ip6_indexed = 0;
                c->ip6_snap[0] = '\0';
            }
            if (is_valid_ip6(c->ip6) && len < sizeof(c->ip6_snap)) {
                size_t b = (size_t)(h & table_mask);
                t_client **pp = &ip6_buckets[b];
                c->h_ip6 = h;
                /* Insert in descending id order to preserve firstclient list-head precedence. */
                while (*pp && (*pp)->id > c->id) {
                    pp = &(*pp)->h_ip6_next;
                }
                c->h_ip6_next = *pp;
                *pp = c;
                c->ip6_indexed = 1;
                memcpy(c->ip6_snap, c->ip6, len + 1);
            }
        }
    } else if (c->ip6_indexed) {
        unlink_ip6(c);
        c->ip6_indexed = 0;
        c->ip6_snap[0] = '\0';
    }
}

#define SYNC_FAST   0
#define SYNC_FORCE  1
#define SYNC_UNLOCK 2

static inline int
node_ip_synced_fast(const t_client *c)
{
    if (__builtin_expect(!c->in_list, 0)) {
        return 0;
    }
    if (__builtin_expect(c->ip != NULL, 1)) {
        if (__builtin_expect(!c->ip4_indexed || strcmp(c->ip, c->ip4_snap) != 0, 0)) {
            return 0;
        }
    } else if (c->ip4_indexed) {
        return 0;
    }
    if (__builtin_expect(c->ip6 != NULL, 0)) {
        if (!c->ip6_indexed || strcmp(c->ip6, c->ip6_snap) != 0) {
            return 0;
        }
    } else if (__builtin_expect(c->ip6_indexed != 0, 0)) {
        return 0;
    }
    return 1;
}

static __attribute__((noinline)) void
sync_pending_hits(int mode)
{
    t_client *lh = last_hit;
    size_t count = pending_count;

    if (list_walked_dirty) {
        list_walked_dirty = 0;
        if (mode == SYNC_UNLOCK) {
            last_hit = NULL;
            pending_count = 0;
            for (size_t i = 0; i < count; i++) {
                pending_hits[i]->in_pending = 0;
                pending_hits[i]->pending_idx = 0;
            }
        }
        for (t_client *c = firstclient; c != NULL; c = c->next) {
            if (!node_ip_synced_fast(c)) {
                sync_node_ips(c);
            }
        }
        return;
    }

    if (mode == SYNC_UNLOCK) {
        last_hit = NULL;
        pending_count = 0;
        for (size_t i = 0; i < count; i++) {
            t_client *c = pending_hits[i];
            c->in_pending = 0;
            c->pending_idx = 0;
            if (!node_ip_synced_fast(c)) {
                sync_node_ips(c);
            }
        }
        if (lh && !node_ip_synced_fast(lh)) {
            sync_node_ips(lh);
        }
        return;
    }

    for (size_t i = 0; i < count; i++) {
        t_client *c = pending_hits[i];
        if (!node_ip_synced_fast(c)) {
            sync_node_ips(c);
        }
    }
    if (lh && !node_ip_synced_fast(lh)) {
        sync_node_ips(lh);
    }
}

static inline void
sync_pending_fast(int mode)
{
    if (__builtin_expect(list_walked_dirty != 0, 0)) {
        sync_pending_hits(mode);
        return;
    }
    if (pending_count == 0) {
        t_client *c = last_hit;
        if (!c) {
            return;
        }
        if (mode == SYNC_UNLOCK) {
            last_hit = NULL;
        }
        if (!node_ip_synced_fast(c)) {
            sync_node_ips(c);
        }
        return;
    }
    sync_pending_hits(mode);
}

static __attribute__((noinline)) void
record_hit_push_prev(t_client *prev, t_client *c)
{
    if (!prev->in_pending) {
        if (pending_count == pending_cap) {
            size_t new_cap = pending_cap * 2;
            t_client **new_buf;
            if (pending_hits == pending_inline) {
                new_buf = safe_malloc(new_cap * sizeof(t_client *));
                memcpy(new_buf, pending_inline, pending_count * sizeof(t_client *));
            } else {
                new_buf = safe_realloc(pending_hits, new_cap * sizeof(t_client *));
            }
            pending_hits = new_buf;
            pending_cap = new_cap;
        }
        prev->in_pending = 1;
        prev->pending_idx = (uint32_t)pending_count;
        pending_hits[pending_count++] = prev;
    }
    last_hit = c;
}

static inline void
record_hit(t_client *c)
{
    t_client *prev = last_hit;
    if (__builtin_expect(prev == NULL && pending_count == 0, 1)) {
        last_hit = c;
        return;
    }
    if (prev == c || c->in_pending) {
        return;
    }
    if (prev == NULL) {
        last_hit = c;
        return;
    }
    record_hit_push_prev(prev, c);
}

void
client_list_sync_pending(void)
{
    if (__builtin_expect(pending_count == 0 && !list_walked_dirty, 1)) {
        t_client *c = last_hit;
        if (c != NULL) {
            last_hit = NULL;
            if (__builtin_expect(!node_ip_synced_fast(c), 0)) {
                sync_node_ips(c);
            }
        }
        return;
    }
    sync_pending_hits(SYNC_UNLOCK);
}

static void
client_list_free_tables(void)
{
    free(ip4_slots);
    free(mac_slots);
    free(tok_slots);
    free(ip6_buckets);
    free(id_buckets);
    ip4_slots   = NULL;
    mac_slots   = NULL;
    tok_slots   = NULL;
    ip6_buckets = NULL;
    id_buckets  = NULL;
    table_cap   = 0;
    table_mask  = 0;
}

static void
rehash_tables(size_t new_cap)
{
    ip4_slot_t *new_ip4 = safe_malloc(new_cap * sizeof(ip4_slot_t));
    mac_slot_t *new_mac = safe_malloc(new_cap * sizeof(mac_slot_t));
    tok_slot_t *new_tok = safe_malloc(new_cap * sizeof(tok_slot_t));
    t_client **new_ip6  = safe_malloc(new_cap * sizeof(t_client *));
    t_client **new_id   = safe_malloc(new_cap * sizeof(t_client *));
    size_t new_mask = new_cap - 1;

    /* Traverse tail-to-head so slot prepends preserve head-first precedence. */
    for (t_client *c = lastclient; c != NULL; c = c->prev) {
        if (c->ip4_indexed && c->ip) {
            ip4_slot_insert(new_ip4, new_mask, c);
        } else {
            c->h_ip4_next = NULL;
        }
        if (c->mac_indexed && c->mac) {
            mac_slot_insert(new_mac, new_mask, c);
        } else {
            c->h_mac_next = NULL;
        }
        if (c->tok_indexed && c->token) {
            tok_slot_insert(new_tok, new_mask, c);
        } else {
            c->h_tok_next = NULL;
        }
        if (c->ip6_indexed) {
            size_t b = (size_t)(c->h_ip6 & new_mask);
            c->h_ip6_next = new_ip6[b];
            new_ip6[b] = c;
        } else {
            c->h_ip6_next = NULL;
        }
        if (c->id_indexed) {
            size_t b = (size_t)(hash_u64(c->id) & new_mask);
            c->h_id_next = new_id[b];
            new_id[b] = c;
        } else {
            c->h_id_next = NULL;
        }
    }

    free(ip4_slots);
    free(mac_slots);
    free(tok_slots);
    free(ip6_buckets);
    free(id_buckets);

    ip4_slots   = new_ip4;
    mac_slots   = new_mac;
    tok_slots   = new_tok;
    ip6_buckets = new_ip6;
    id_buckets  = new_id;
    table_cap   = new_cap;
    table_mask  = new_mask;
}

/** Global mutex to protect access to the client list */
pthread_mutex_t client_list_mutex = PTHREAD_MUTEX_INITIALIZER;

// liudf added 20160216
pthread_mutex_t offline_client_list_mutex = PTHREAD_MUTEX_INITIALIZER;

/** Get a new client struct, not added to the list yet
 * @return Pointer to newly created client object not on the list yet.
 */
t_client *
client_get_new(void)
{
    t_client *client;
    client = safe_malloc(sizeof(t_client));
    client->wired = -1;                   /* keep existing semantic */
    client->auth_type = AUTH_TYPE_UNKNOWN;

    return client;
}

// liudf added 20160216
t_offline_client *
offline_client_get_new(void)
{
	t_offline_client *client;
	client = safe_malloc(sizeof(t_offline_client));
	return client;
}

/** Get the first element of the list of connected clients
 */
t_client *
client_get_first_client(void)
{
    if (firstclient != NULL) {
        list_walked_dirty = 1;
    }
    return firstclient;
}

// liudf added 20160216
t_offline_client *
client_get_first_offline_client(void)
{
	return first_offline_client;
}

/**
 * Initializes the list of connected clients (client)
 */
void
client_list_init(void)
{
    init_hash_seed();
    firstclient = NULL;
    lastclient = NULL;
    client_count = 0;
    pending_count = 0;
    last_hit = NULL;
    list_walked_dirty = 0;
    if (pending_hits != pending_inline) {
        free(pending_hits);
        pending_hits = pending_inline;
        pending_cap = CLIENT_PENDING_INLINE_CAP;
    }
    client_list_free_tables();
}

// liudf added 20160216
void
offline_client_list_init(void)
{
	first_offline_client = NULL;
}

/** Insert client at head of list. Lock should be held when calling this!
 * @param Pointer to t_client object.
 */
void
client_list_insert_client(t_client * client)
{
    t_client *prev_head;

    if (!client) {
        return;
    }

    if (!hash_seed_inited) {
        init_hash_seed();
    }

    if (pending_count > 0 || last_hit != NULL || list_walked_dirty) {
        sync_pending_fast(SYNC_FORCE);
    }

    client->id = client_id++;
    prev_head = firstclient;
    client->prev = NULL;
    client->next = prev_head;
    if (prev_head) {
        prev_head->prev = client;
    } else {
        lastclient = client;
    }
    firstclient = client;
    client->in_list = 1;
    client_count++;

    if (client->ip && is_valid_ip(client->ip)) {
        size_t len = 0;
        client->h_ip4 = hash_str_len(client->ip, &len);
        if (len < sizeof(client->ip4_snap)) {
            client->ip4_indexed = 1;
            memcpy(client->ip4_snap, client->ip, len + 1);
        } else {
            client->ip4_indexed = 0;
            client->ip4_snap[0] = '\0';
        }
    } else {
        client->ip4_indexed = 0;
        client->ip4_snap[0] = '\0';
    }
    client->h_ip4_next = NULL;

    if (client->ip6 && is_valid_ip6(client->ip6)) {
        size_t len = 0;
        client->h_ip6 = hash_str_len(client->ip6, &len);
        if (len < sizeof(client->ip6_snap)) {
            client->ip6_indexed = 1;
            memcpy(client->ip6_snap, client->ip6, len + 1);
        } else {
            client->ip6_indexed = 0;
            client->ip6_snap[0] = '\0';
        }
    } else {
        client->ip6_indexed = 0;
        client->ip6_snap[0] = '\0';
    }
    client->h_ip6_next = NULL;

    if (client->mac) {
        char lmac[20];
        size_t len = 0;
        client->h_mac = (uint64_t)hash_mac_lower_copy(client->mac, lmac, sizeof(lmac), &len);
        client->mac_indexed = 1;
    } else {
        client->mac_indexed = 0;
    }
    client->h_mac_next = NULL;

    if (client->token) {
        size_t len = 0;
        client->h_tok = hash_str_len(client->token, &len);
        client->tok_indexed = 1;
    } else {
        client->tok_indexed = 0;
    }
    client->h_tok_next = NULL;

    client->id_indexed = 1;
    client->h_id_next = NULL;

    if (table_cap == 0) {
        rehash_tables(CLIENT_HASH_INITIAL_CAP);
    } else if (client_count * 5 >= table_cap * 2) {
        rehash_tables(table_cap * 2);
    } else {
        if (client->ip4_indexed) {
            ip4_slot_insert(ip4_slots, table_mask, client);
        }
        if (client->mac_indexed) {
            mac_slot_insert(mac_slots, table_mask, client);
        }
        if (client->tok_indexed) {
            tok_slot_insert(tok_slots, table_mask, client);
        }
        if (client->ip6_indexed) {
            size_t b = (size_t)(client->h_ip6 & table_mask);
            client->h_ip6_next = ip6_buckets[b];
            ip6_buckets[b] = client;
        }
        if (client->id_indexed) {
            size_t b = (size_t)(hash_u64(client->id) & table_mask);
            client->h_id_next = id_buckets[b];
            id_buckets[b] = client;
        }
    }
}

// liudf added 20160216
// before use this api, must lock offline_client_list
void
offline_client_list_insert_client(t_offline_client *client)
{
	t_offline_client *prev_head;

	prev_head = first_offline_client;
	client->next = prev_head;
	first_offline_client = client;
}

/** Based on the parameters it receives, this function creates a new entry
 * in the connections list. All the memory allocation is done here.
 * Client is inserted at the head of the list.
 * @param ip IP address
 * @param mac MAC address
 * @param token Token
 * @return Pointer to the client we just created
 * 
 */
t_client *
client_list_add(const char *ip, const char *mac, const char *token, t_gateway_setting *gw_setting)
{
    t_client *curclient;  

    curclient = client_get_new();

    if (is_valid_ip(ip)) 
        curclient->ip = safe_strdup(ip);
    else if (is_valid_ip6(ip))
        curclient->ip6 = safe_strdup(ip);
    else {
        debug(LOG_ERR, "Invalid IP address format [%s]", ip);
        free(curclient);
        return NULL;
    }
    curclient->mac = safe_strdup(mac);
    // Ensure token is always an allocated empty string when NULL to
    // make later free() calls safe.
    if (token) {
        curclient->token = safe_strdup(token);
    } else {
        curclient->token = safe_strdup("");
    }
    curclient->counters.incoming_bytes = curclient->counters.outgoing_bytes = 0;
    curclient->counters.incoming_packets = curclient->counters.outgoing_packets = 0;
    curclient->counters.incoming_rate = curclient->counters.outgoing_rate = 0;
    curclient->counters6.incoming_bytes = curclient->counters6.outgoing_bytes = 0;
    curclient->counters6.incoming_packets = curclient->counters6.outgoing_packets = 0;
    curclient->counters6.incoming_rate = curclient->counters6.outgoing_rate = 0;
    curclient->counters.last_updated = time(NULL);
    curclient->gw_setting = gw_setting;
    curclient->first_login = time(NULL);

    client_list_insert_client(curclient);

    debug(LOG_INFO, "Added a new client to linked list: IP: %s Token: %s", ip, curclient->token);

    return curclient;
}


// liudf added 201602016
t_offline_client *
offline_client_list_add(const char *ip, const char *mac)
{
	t_offline_client *curclient;
	
    curclient = offline_client_get_new();

    curclient->ip 			= safe_strdup(ip);
    curclient->mac 			= safe_strdup(mac);
	curclient->last_login 	= time(NULL);
	curclient->first_login 	= time(NULL);
	curclient->client_type 	= 0;
	curclient->hit_counts 	= 0;
	curclient->temp_passed 	= 0;

	offline_client_list_insert_client(curclient);
	
    debug(LOG_INFO, "Added a new offline client to linked list: IP: %s Mac: %s", ip, mac);
	return curclient;
}

/** 
 * @brief Duplicate the whole client list to process in a thread safe way
 * MUTEX MUST BE HELD.
 * @param dest pointer TO A POINTER to a t_client (i.e.: t_client **ptr)
 * @return int Number of clients copied
 */
int
client_list_dup(t_client ** dest)
{
    t_client *new, *cur, *top, *prev;
    int copied = 0;

    cur = firstclient;
    new = top = prev = NULL;

    if (NULL == cur) {
        *dest = new;            /* NULL */
        return copied;
    }

    while (NULL != cur) {
        new = client_dup(cur);
        if (NULL == top) {
            /* first item */
            top = new;
        } else {
            prev->next = new;
        }
        prev = new;
        copied++;
        cur = cur->next;
    }

    *dest = top;
    return copied;
}

/** Create a duplicate of a client.
 * @param src Original client
 * @return duplicate client object with next == NULL
 */
t_client *
client_dup(const t_client * src)
{
    t_client *new = NULL;
    
    if (NULL == src) {
        return NULL;
    }
    
    new = client_get_new();

    new->id = src->id;
    if (src->ip) 
        new->ip = safe_strdup(src->ip);
    if (src->ip6)
        new->ip6 = safe_strdup(src->ip6);
    new->mac = safe_strdup(src->mac);
    new->token = safe_strdup(src->token);
	new->fw_connection_state = src->fw_connection_state;
    new->auth_type = src->auth_type;
    new->counters.incoming_bytes = src->counters.incoming_bytes;
    new->counters.incoming_packets = src->counters.incoming_packets;
    new->counters.incoming_rate = src->counters.incoming_rate;
    new->counters.outgoing_bytes = src->counters.outgoing_bytes;
    new->counters.outgoing_packets = src->counters.outgoing_packets;
    new->counters.outgoing_rate = src->counters.outgoing_rate;
    new->counters6.incoming_bytes = src->counters6.incoming_bytes;
    new->counters6.incoming_packets = src->counters6.incoming_packets;
    new->counters6.incoming_rate = src->counters6.incoming_rate;
    new->counters6.outgoing_bytes = src->counters6.outgoing_bytes;
    new->counters6.outgoing_packets = src->counters6.outgoing_packets;
    new->counters6.outgoing_rate = src->counters6.outgoing_rate;
    new->counters.last_updated = src->counters.last_updated;
    new->counters6.last_updated = src->counters6.last_updated;
	
	// liudf added 20160128
	if(src->name)
		new->name = safe_strdup(src->name);
	new->first_login = src->first_login;
	new->is_online = src->is_online;
	new->wired	= src->wired;
    new->gw_setting = src->gw_setting;
    new->next = NULL;

    return new;
}

/**
 * @brief find client by client's id
 * 
 */ 
t_client *
client_list_find_by_client_id(unsigned long long id)
{
    if (table_cap == 0 || !id_buckets) {
        return NULL;
    }
    uint64_t h = hash_u64(id);
    t_client *c = id_buckets[(size_t)(h & table_mask)];
    while (c) {
        if (c->id == id) {
            record_hit(c);
            return c;
        }
        c = c->h_id_next;
    }
    return NULL;
}

/** Find a client in the list from a client struct, matching operates by id.
 * This is useful from a copy of client to find the original.
 * @param client Client to find
 * @return pointer to the client in the list.
 */
t_client *
client_list_find_by_client(t_client * client)
{
    if (!client) {
        return NULL;
    }
    return client_list_find_by_client_id(client->id);
}

/** Finds a  client by its IP and MAC, returns NULL if the client could not
 * be found
 * @param ip IP we are looking for in the linked list
 * @param mac MAC we are looking for in the linked list
 * @return Pointer to the client, or NULL if not found
 */
static __attribute__((noinline)) t_client *
client_list_find_slow(const char *ip, const char *mac, uint64_t h, size_t len,
                      int has_colon, const ip4_slot_t *matched_ip4)
{
    t_client *res = NULL;

    if (matched_ip4) {
        if (!matched_ip4->has_dup) {
            if (matched_ip4->mac_len < sizeof(matched_ip4->mac_lower)) {
                if (str_eq_mac_lower(matched_ip4->mac_lower, mac)) {
                    res = matched_ip4->head;
                }
            } else if (matched_ip4->mac_len == 0xff && matched_ip4->head->mac &&
                       ascii_strcasecmp_eq(matched_ip4->head->mac, mac)) {
                res = matched_ip4->head;
            }
        } else {
            t_client *ptr = matched_ip4->head;
            while (ptr) {
                if (ptr->mac && ascii_strcasecmp_eq(ptr->mac, mac)) {
                    res = ptr;
                    break;
                }
                ptr = ptr->h_ip4_next;
            }
        }
        if (res) {
            record_hit(res);
            return res;
        }
        return NULL;
    }

    if (has_colon && table_cap > 0 && ip6_buckets) {
        t_client *ptr = ip6_buckets[(size_t)(h & table_mask)];
        while (ptr) {
            if (ptr->h_ip6 == h && ptr->ip6 && strcmp(ptr->ip6, ip) == 0 &&
                ptr->mac && ascii_strcasecmp_eq(ptr->mac, mac)) {
                record_hit(ptr);
                return ptr;
            }
            ptr = ptr->h_ip6_next;
        }
    }

    (void)len;
    if (!is_valid_ip(ip) && !is_valid_ip6(ip)) {
        debug(LOG_ERR, "Invalid parameters: ip=%s, mac=%s", ip, mac);
    }
    return NULL;
}

t_client *
client_list_find(const char *ip, const char *mac)
{
    int has_colon = 0;
    size_t len = 0;
    uint64_t h;
    const ip4_slot_t *matched = NULL;

    if (__builtin_expect(!ip || !mac, 0)) {
        debug(LOG_ERR, "Invalid parameters: ip=%s, mac=%s", ip ? ip : "null", mac ? mac : "null");
        return NULL;
    }

    if (last_hit) {
        __builtin_prefetch(last_hit, 0, 1);
    }

    h = hash_ip_len(ip, &len, &has_colon);

    if (pending_count > 0 || last_hit != NULL || list_walked_dirty) {
        if (table_cap > 0 && !has_colon && ip4_slots) {
            __builtin_prefetch(&ip4_slots[(size_t)(h & table_mask)], 0, 1);
        }
        sync_pending_fast(SYNC_FAST);
    }

    if (__builtin_expect(!has_colon && table_cap > 0 && ip4_slots && len < sizeof(ip4_slots[0].ip), 1)) {
        size_t idx = (size_t)(h & table_mask);
        for (;;) {
            const ip4_slot_t *s = &ip4_slots[idx];
            if (!s->head) {
                break;
            }
            if (s->hash == h && s->ip_len == len &&
                ((len >= 8)
                     ? (load_u64(s->ip) == load_u64(ip) &&
                        load_u64(s->ip + len - 8) == load_u64(ip + len - 8))
                     : (memcmp(s->ip, ip, len) == 0))) {
                matched = s;
                break;
            }
            idx = (idx + 1) & table_mask;
        }
        if (__builtin_expect(matched != NULL, 1)) {
            if (__builtin_expect(!matched->has_dup && matched->mac_len == 17, 1)) {
                if (strlen(mac) == 17 &&
                    load_u64(matched->mac_lower) == swar_lower_u64(load_u64(mac)) &&
                    load_u64(matched->mac_lower + 8) == swar_lower_u64(load_u64(mac + 8)) &&
                    (unsigned char)matched->mac_lower[16] == ascii_lower((unsigned char)mac[16])) {
                    t_client *res = matched->head;
                    __builtin_prefetch(res, 0, 1);
                    record_hit(res);
                    return res;
                }
                return NULL;
            }
            return client_list_find_slow(ip, mac, h, len, has_colon, matched);
        }
    }

    return client_list_find_slow(ip, mac, h, len, has_colon, NULL);
}

/**
 * Finds a  client by its IP, returns NULL if the client could not
 * be found
 * @param ip IP we are looking for in the linked list
 * @return Pointer to the client, or NULL if not found
 */
t_client *
client_list_find_by_ip(const char *ip)
{
    int has_colon = 0;
    size_t len = 0;
    uint64_t h;

    if (!ip) {
        debug(LOG_ERR, "Invalid IP address format [null]");
        return NULL;
    }

    if (last_hit) {
        __builtin_prefetch(last_hit, 0, 1);
    }

    h = hash_ip_len(ip, &len, &has_colon);
    if (pending_count > 0 || last_hit != NULL || list_walked_dirty) {
        if (table_cap > 0 && !has_colon && ip4_slots) {
            __builtin_prefetch(&ip4_slots[(size_t)(h & table_mask)], 0, 1);
        }
        sync_pending_fast(SYNC_FAST);
    }

    if (table_cap > 0) {
        if (!has_colon && ip4_slots && len < sizeof(ip4_slots[0].ip)) {
            size_t idx = (size_t)(h & table_mask);
            for (;;) {
                const ip4_slot_t *s = &ip4_slots[idx];
                if (!s->head) {
                    break;
                }
                if (s->hash == h && s->ip_len == len &&
                    ((len >= 8)
                         ? (load_u64(s->ip) == load_u64(ip) &&
                            load_u64(s->ip + len - 8) == load_u64(ip + len - 8))
                         : (memcmp(s->ip, ip, len) == 0))) {
                    t_client *res = s->head;
                    __builtin_prefetch(res, 0, 1);
                    record_hit(res);
                    return res;
                }
                idx = (idx + 1) & table_mask;
            }
        } else if (has_colon && ip6_buckets) {
            t_client *ptr = ip6_buckets[(size_t)(h & table_mask)];
            while (ptr) {
                if (ptr->h_ip6 == h && ptr->ip6 && strcmp(ptr->ip6, ip) == 0) {
                    record_hit(ptr);
                    return ptr;
                }
                ptr = ptr->h_ip6_next;
            }
        }
    }

    if (!is_valid_ip(ip) && !is_valid_ip6(ip)) {
        debug(LOG_ERR, "Invalid IP address format [%s]", ip);
    }
    return NULL;
}


/**
 * Finds a  client by its Mac, returns NULL if the client could not
 * be found
 * @param mac Mac we are looking for in the linked list
 * @return Pointer to the client, or NULL if not found
 */
t_client *
client_list_find_by_mac(const char *mac)
{
    size_t len;
    uint32_t h32;
    size_t idx;

    if (!mac || table_cap == 0 || !mac_slots) {
        return NULL;
    }

    len = strlen(mac);
    if (len == 17) {
        uint64_t seed = hash_seed;
        uint64_t w0 = swar_lower_u64(load_u64(mac));
        uint64_t w1 = swar_lower_u64(load_u64(mac + 8));
        unsigned char c16 = ascii_lower((unsigned char)mac[16]);
        uint64_t h = (w0 ^ seed ^ 0x9e3779b97f4a7c15ULL) * 0xbf58476d1ce4e5b9ULL;
        h ^= (w1 >> 31) ^ w1 ^ seed ^ ((uint64_t)c16 << 13);
        h32 = (uint32_t)mix64(h);
        idx = (size_t)(h32 & table_mask);
        for (;;) {
            const mac_slot_t *s = &mac_slots[idx];
            if (!s->head) {
                return NULL;
            }
            if (s->hash32 == h32 && s->key_len == 17 &&
                load_u64(s->key) == w0 &&
                load_u64(s->key + 8) == w1 &&
                (unsigned char)s->key[16] == c16) {
                t_client *res = s->head;
                __builtin_prefetch(res, 0, 1);
                record_hit(res);
                return res;
            }
            idx = (idx + 1) & table_mask;
        }
    }

    {
        char lmac[20];
        h32 = hash_mac_lower_copy(mac, lmac, sizeof(lmac), &len);
        idx = (size_t)(h32 & table_mask);
        for (;;) {
            const mac_slot_t *s = &mac_slots[idx];
            if (!s->head) {
                return NULL;
            }
            if (s->hash32 == h32) {
                if (len <= 18) {
                    if (s->key_len == len && memcmp(s->key, lmac, len) == 0) {
                        record_hit(s->head);
                        return s->head;
                    }
                } else if (s->key_len == 0xff && s->head->mac &&
                           ascii_strcasecmp_eq(s->head->mac, mac)) {
                    record_hit(s->head);
                    return s->head;
                }
            }
            idx = (idx + 1) & table_mask;
        }
    }
}

// liudf added 20160216
t_offline_client *
offline_client_list_find_by_mac(const char *mac)
{
	t_offline_client *ptr;

	if (!mac) {
		return NULL;
	}

	ptr = first_offline_client;
	while (NULL != ptr) {
		if (ptr->mac && ascii_strcasecmp_eq(ptr->mac, mac)) {
			return ptr;
		}
		ptr = ptr->next;
	}
	return NULL;
}

/** Finds a client by its token
 * @param token Token we are looking for in the linked list
 * @return Pointer to the client, or NULL if not found
 */
t_client *
client_list_find_by_token(const char *token)
{
    size_t len = 0;
    uint32_t h32;
    size_t idx;

    if (!token || table_cap == 0 || !tok_slots) {
        return NULL;
    }

    h32 = (uint32_t)hash_str_len(token, &len);
    idx = (size_t)(h32 & table_mask);
    if (len >= 8 && len <= 18) {
        uint64_t w0 = load_u64(token);
        uint64_t w1 = load_u64(token + len - 8);
        for (;;) {
            const tok_slot_t *s = &tok_slots[idx];
            if (!s->head) {
                return NULL;
            }
            if (s->hash32 == h32 && s->key_len == len &&
                load_u64(s->key) == w0 &&
                load_u64(s->key + len - 8) == w1 &&
                (len <= 16 || (s->key[8] == token[8] && s->key[9] == token[9]))) {
                t_client *res = s->head;
                __builtin_prefetch(res, 0, 1);
                record_hit(res);
                return res;
            }
            idx = (idx + 1) & table_mask;
        }
    }

    for (;;) {
        const tok_slot_t *s = &tok_slots[idx];
        if (!s->head) {
            return NULL;
        }
        if (s->hash32 == h32) {
            if (len <= 18) {
                if (s->key_len == len && memcmp(s->key, token, len) == 0) {
                    record_hit(s->head);
                    return s->head;
                }
            } else if (s->key_len == 0xff && memcmp(s->key, token, 19) == 0 &&
                       s->head->token && strcmp(s->head->token + 19, token + 19) == 0) {
                record_hit(s->head);
                return s->head;
            }
        }
        idx = (idx + 1) & table_mask;
    }
}

/** Destroy the client list. Including all free...
 * DOES NOT UPDATE firstclient or anything else.
 * @param list List to destroy (first item)
 */
void
client_list_destroy(t_client * list)
{
    t_client *next;

    while (NULL != list) {
        next = list->next;
        client_free_node(list);
        list = next;
    }
}

// liudf added 20160216
void
offline_client_list_destroy(t_offline_client *list)
{
	t_offline_client *next;

	while(list) {
		next = list->next;
		offline_client_free_node(list);
		list = next;
	}
}
/** @internal
 * @brief Frees the memory used by a t_client structure
 * This function frees the memory used by the t_client structure in the
 * proper order.
 * @param client Points to the client to be freed
 */
void
client_free_node(t_client * client)
{
    if (!client) return;
    if (client->in_list) {
        client_list_remove(client);
    }
    if (client->mac) free(client->mac);
    if (client->ip) free(client->ip);
    if (client->ip6) free(client->ip6);
    if (client->token) free(client->token);
	if (client->name) free(client->name);
    client->gw_setting = NULL;
    client->next = NULL;
    client->prev = NULL;
    free(client);
}

// liudf added 20160216
void
offline_client_free_node(t_offline_client *client)
{
    if(!client) return;
	if(client->ip) free(client->ip);
    if(client->ip6) free(client->ip6);
	if(client->mac) free(client->mac);
	free(client);
}

int 
offline_client_number()
{
	int number = 0;
	t_offline_client *ptr = first_offline_client;
	while(ptr) {
		ptr = ptr->next;
		number++;
	}
	return number;
}

/**
 * @brief safely remove and delete ageout clients from offline clients list
 * 
 */ 
int 
offline_client_ageout()
{
	time_t cur_time = time(NULL);
	int number = 0;
	
	debug(LOG_DEBUG, "offline_client_ageout !");
	roam_cache_purge_expired();
	LOCK_OFFLINE_CLIENT_LIST();	
	t_offline_client *ptr = first_offline_client;
	while(ptr) {
		int idle_time = cur_time - ptr->last_login;
		if(idle_time > 60) { //if 1 minutes stay idle
			t_offline_client *ptmp = ptr;
			ptr = ptr->next;
			offline_client_list_delete(ptmp);
			// maybe we should block it from route
		} else  {
			ptr = ptr->next;
			number++;
		}
	}
	UNLOCK_OFFLINE_CLIENT_LIST();
	return number;
}


/**
 * @brief Deletes a client from the connections list
 *
 * Removes the specified client from the connections list and then calls
 * the function to free the memory used by the client.
 * @param client Points to the client to be deleted
 */
void
client_list_delete(t_client *client)
{
    client_list_remove(client);
    client_free_node(client);
}

/**
 * @brief safe delete client from the connections list
 * 
 */ 
void
safe_client_list_delete(t_client *client)
{
    LOCK_CLIENT_LIST();
    client_list_delete(client);
    UNLOCK_CLIENT_LIST();
}

/**
 * @brief unsafely remove client from offline clients list and free the client
 * 
 */ 
void
offline_client_list_delete(t_offline_client *client)
{
	offline_client_list_remove(client);
	offline_client_free_node(client);
}

/**
 * @brief unsafely remove client from offline clients list
 * 
 */ 
void
offline_client_list_remove(t_offline_client *client)
{
	t_offline_client *ptr = first_offline_client;
	
	if(!ptr) {
		debug(LOG_ERR, "Node offline list empty!");
	} else if (ptr == client) {
		first_offline_client = ptr->next;
	} else {
		/* Loop forward until we reach our point in the list. */
        while (ptr->next != NULL && ptr->next != client) {
            ptr = ptr->next;
        }
        /* If we reach the end before finding out element, complain. */
        if (ptr->next == NULL) {
            debug(LOG_ERR, "Node to delete could not be found.");
        } else {
            ptr->next = client->next;
        }

	}
}
/**
 * @brief Removes a client from the connections list
 *
 * @param client Points to the client to be deleted
 */
void
client_list_remove(t_client * client)
{
    if (firstclient == NULL) {
        debug(LOG_ERR, "Node list empty!");
        return;
    }
    if (!client || !client->in_list) {
        debug(LOG_ERR, "Node to delete could not be found.");
        return;
    }

    if (last_hit == client) {
        last_hit = NULL;
    }
    if (client->in_pending) {
        size_t idx = client->pending_idx;
        pending_count--;
        if (idx < pending_count) {
            t_client *moved = pending_hits[pending_count];
            pending_hits[idx] = moved;
            moved->pending_idx = (uint32_t)idx;
        }
        client->in_pending = 0;
        client->pending_idx = 0;
    }

    if (table_cap > 0) {
        if (client->ip4_indexed) {
            ip4_slot_remove(ip4_slots, table_mask, client);
            client->ip4_indexed = 0;
            client->ip4_snap[0] = '\0';
        }
        if (client->ip6_indexed) {
            unlink_ip6(client);
            client->ip6_indexed = 0;
            client->ip6_snap[0] = '\0';
        }
        if (client->mac_indexed) {
            mac_slot_remove(mac_slots, table_mask, client);
            client->mac_indexed = 0;
        }
        if (client->tok_indexed) {
            tok_slot_remove(tok_slots, table_mask, client);
            client->tok_indexed = 0;
        }
        if (client->id_indexed) {
            unlink_id(client);
            client->id_indexed = 0;
        }
    }

    if (client->prev) {
        client->prev->next = client->next;
    } else {
        firstclient = client->next;
    }
    if (client->next) {
        client->next->prev = client->prev;
    } else {
        lastclient = client->prev;
    }
    if (firstclient == NULL) {
        list_walked_dirty = 0;
    }

    client->prev = NULL;
    client->next = NULL;
    client->in_list = 0;
    if (client_count > 0) {
        client_count--;
    }
}

/**
 * @brief set all connected clients to offline status
 * 
 */ 
void
reset_client_list()
{
    t_client *ptr = firstclient;
    while (ptr) {
		ptr->is_online = 0;
        ptr = ptr->next;
    }
}

