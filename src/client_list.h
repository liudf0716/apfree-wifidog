
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#ifndef _CLIENT_LIST_H_
#define _CLIENT_LIST_H_

#include <stdint.h>
#include "conf.h"

#define CLIENT_HASH_INDEX 1

/** Global mutex to protect access to the client list */
extern pthread_mutex_t client_list_mutex;
extern pthread_mutex_t offline_client_list_mutex;

/** Counters struct for a client's bandwidth usage (in bytes)
 */
typedef struct _t_counters {
    unsigned long long incoming_bytes;   /**< @brief Incoming data byte total*/
	unsigned long long incoming_packets; /**< @brief Incoming data packet total*/
    unsigned long long outgoing_bytes;   /**< @brief Outgoing data total*/
	unsigned long long outgoing_packets; /**< @brief Outgoing data packet total*/
	unsigned int incoming_rate;   /**< @brief Incoming data rate*/
	unsigned int outgoing_rate;   /**< @brief Outgoing data rate*/
    time_t last_updated;        		 /**< @brief Last update of the counters */
} t_counters;

/** Client node for the connected client linked list.
 */
typedef enum {
	AUTH_TYPE_UNKNOWN = 0,
	AUTH_TYPE_AUTH_SERVER,
	AUTH_TYPE_LOCAL_PASS,
	AUTH_TYPE_TRUSTED_MAC,
	AUTH_TYPE_ROAMING
} client_auth_type_t;

typedef struct _t_client {
    struct _t_client *next;             /**< @brief Pointer to the next client */
    struct _t_client *prev;             /**< @brief Internal pointer to the previous client */
    char *ip;                           /**< @brief Client address */
	char *ip6;
    char ip4_snap[16];                  /**< @brief Snapshot of indexed IPv4 string */
    unsigned char in_list;              /**< @brief 1 if linked in global client list */
    unsigned char ip4_indexed;          /**< @brief 1 if linked in IPv4 hash index */
    unsigned char ip6_indexed;          /**< @brief 1 if linked in IPv6 hash index */
    unsigned char mac_indexed;          /**< @brief 1 if linked in MAC hash index */
    unsigned char tok_indexed;          /**< @brief 1 if linked in token hash index */
    unsigned char id_indexed;           /**< @brief 1 if linked in ID hash index */
    unsigned char in_pending;           /**< @brief 1 if queued in pending_hits */
    uint32_t pending_idx;               /**< @brief Index in pending_hits array */
    int fw_connection_state;     		/**< @brief Connection state in the firewall */
    struct _t_client *h_ip4_next;       /**< @brief Internal hash chain for IPv4 */
    struct _t_client *h_ip6_next;       /**< @brief Internal hash chain for IPv6 */
    struct _t_client *h_mac_next;       /**< @brief Internal hash chain for MAC */
    struct _t_client *h_tok_next;       /**< @brief Internal hash chain for token */
    struct _t_client *h_id_next;        /**< @brief Internal hash chain for id */
    uint64_t h_ip4;                     /**< @brief Cached hash of indexed IPv4 */
    uint64_t h_ip6;                     /**< @brief Cached hash of indexed IPv6 */
    uint64_t h_mac;                     /**< @brief Cached lowercased hash of MAC */
    uint64_t h_tok;                     /**< @brief Cached hash of token */
    char ip6_snap[46];                  /**< @brief Snapshot of indexed IPv6 string */
    unsigned long long id;           	/**< @brief Unique ID per client */
    char *mac;                          /**< @brief Client Mac address */
    char *token;                        /**< @brief Client token */
	client_auth_type_t auth_type;        /**< @brief Authentication type */
	int fd;              				/**< @brief Client HTTP socket (valid only
											during login before one of the
											_http_* function is called */
    t_counters counters;                /**< @brief Counters for input/output of the client. */
	t_counters counters6;
	time_t 	first_login;				/**< @brief first login time */
	char	*name;						/**< @brief device name */
	short 	is_online;
	short	wired;						/** default 0: wireless */
	t_gateway_setting *gw_setting;
} t_client;

// liudf added 20160216
typedef struct _t_offline_client {
	struct _t_offline_client *next;
	char *ip;
	char *ip6;
	char *mac;
	
	time_t 	last_login;	
	time_t	first_login;
	char 	client_type; // 1 is apple;
	char 	temp_passed;
	short 	hit_counts; 
	
} t_offline_client;

struct wd_request_context;

/** @brief Get a new client struct, not added to the list yet */
t_client *client_get_new(void);

t_offline_client *offline_client_get_new(void);

/** @brief Get the first element of the list of connected clients */
t_client *client_get_first_client(void);

t_offline_client *client_get_first_offline_client(void);

/** @brief Initializes the client list */
void client_list_init(void);

/** @brief Syncs any pending in-place IP edits before releasing client_list_mutex */
void client_list_sync_pending(void);

void offline_client_list_init(void);

/** @brief Insert client at head of list */
void client_list_insert_client(t_client *);

void offline_client_list_insert_client(t_offline_client *);

/** @brief Destroy the client list. Including all free... */
void client_list_destroy(t_client *);

void offline_client_list_destroy(t_offline_client *);

/** @brief Adds a new client to the connections list */
t_client *client_list_add(const char *, const char *, const char *, t_gateway_setting *);

t_offline_client *offline_client_list_add(const char *, const char *);

/** Duplicate the whole client list to process in a thread safe way */
int client_list_dup(t_client **);

/** @brief Create a duplicate of a client. */
t_client *client_dup(const t_client *);

/** @brief Finds a client by its IP and MAC */
t_client *client_list_find(const char *, const char *);

/** @brief Find a client in the list from a client struct, matching operates by id. */
t_client *client_list_find_by_client(t_client *);

t_client *client_list_find_by_client_id(unsigned long long);

/** @brief Finds a client only by its IP */
t_client *client_list_find_by_ip(const char *); /* needed by fw_iptables.c, auth.c 
                                                 * and wdctl_thread.c */

/** @brief Finds a client only by its Mac */
t_client *client_list_find_by_mac(const char *);        /* needed by wdctl_thread.c */

t_offline_client *offline_client_list_find_by_mac(const char *);

/** @brief Finds a client by its token */
t_client *client_list_find_by_token(const char *);

/** @brief Deletes a client from the connections list and frees its memory*/
void client_list_delete(t_client *);

/** @brief safe client_list_delete by using lock */
void safe_client_list_delete(t_client *);

void offline_client_list_delete(t_offline_client *);

/** @brief Removes a client from the connections list */
void client_list_remove(t_client *);

void offline_client_list_remove(t_offline_client *);

/** @brief Free memory associated with a client */
void client_free_node(t_client *);

void offline_client_free_node(t_offline_client *);

int offline_client_number();

int offline_client_ageout();

void reset_client_list();

#define LOCK_OFFLINE_CLIENT_LIST() do { \
	debug(LOG_DEBUG, "Locking offline client list"); \
	pthread_mutex_lock(&offline_client_list_mutex); \
	debug(LOG_DEBUG, "Offline client list locked"); \
} while (0)

#define UNLOCK_OFFLINE_CLIENT_LIST() do { \
	debug(LOG_DEBUG, "Unlocking offline client list"); \
	pthread_mutex_unlock(&offline_client_list_mutex); \
	debug(LOG_DEBUG, "Offline client list unlocked"); \
} while (0)

#define LOCK_CLIENT_LIST() do { \
	if (__builtin_expect(__atomic_load_n(&debugconf.debuglevel, __ATOMIC_RELAXED) >= LOG_DEBUG, 0)) \
		debug(LOG_DEBUG, "Locking client list"); \
	pthread_mutex_lock(&client_list_mutex); \
	if (__builtin_expect(__atomic_load_n(&debugconf.debuglevel, __ATOMIC_RELAXED) >= LOG_DEBUG, 0)) \
		debug(LOG_DEBUG, "Client list locked"); \
} while (0)

#define UNLOCK_CLIENT_LIST() do { \
	if (__builtin_expect(__atomic_load_n(&debugconf.debuglevel, __ATOMIC_RELAXED) >= LOG_DEBUG, 0)) \
		debug(LOG_DEBUG, "Unlocking client list"); \
	client_list_sync_pending(); \
	pthread_mutex_unlock(&client_list_mutex); \
	if (__builtin_expect(__atomic_load_n(&debugconf.debuglevel, __ATOMIC_RELAXED) >= LOG_DEBUG, 0)) \
		debug(LOG_DEBUG, "Client list unlocked"); \
} while (0)

#endif                          /* _CLIENT_LIST_H_ */
