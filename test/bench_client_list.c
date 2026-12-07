// SPDX-License-Identifier: GPL-3.0-only
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../src/common.h"
#include "../src/debug.h"
#include "../src/safe.h"
#include "../src/util.h"
#include "../src/conf.h"
#include "../src/client_list.h"

char *program_argv0 = "bench_client_list";
void roam_cache_purge_expired(void);
static s_config g_bench_config;

s_config *
config_get_config(void)
{
	return &g_bench_config;
}

bool
is_portal_auth_disabled(void)
{
	return g_bench_config.disable_portal_auth == 1;
}

void
roam_cache_purge_expired(void)
{
}

static uint64_t
now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void
make_client_strings(size_t idx, char *ip, size_t ip_sz,
		    char *mac, size_t mac_sz,
		    char *token, size_t tok_sz)
{
	unsigned int b1 = (unsigned int)((idx >> 16) & 0xffU);
	unsigned int b2 = (unsigned int)((idx >> 8) & 0xffU);
	unsigned int b3 = (unsigned int)(idx & 0xffU);
	unsigned int octet2 = 1U + (unsigned int)((idx / (254U * 255U)) % 250U);
	unsigned int octet3 = (unsigned int)((idx / 254U) % 255U);
	unsigned int octet4 = 1U + (unsigned int)(idx % 254U);

	snprintf(ip, ip_sz, "10.%u.%u.%u", octet2, octet3, octet4);
	snprintf(mac, mac_sz, "02:aa:%02x:%02x:%02x:%02x",
		 (unsigned int)((idx >> 24) & 0xffU), b1, b2, b3);
	snprintf(token, tok_sz, "tok-%08zu-%04x", idx, (unsigned int)(idx * 2654435761U) & 0xffffU);
}

static void
run_bench_for_n(size_t n, size_t queries)
{
	t_gateway_setting gw;
	char (*ips)[32];
	char (*macs)[20];
	char (*tokens)[32];
	t_client **expected;
	size_t i;
	uint64_t t0, t1;
	volatile uintptr_t sink = 0;

	memset(&gw, 0, sizeof(gw));
	gw.gw_id = "gw-bench";
	gw.gw_channel = "ch-bench";

	ips = calloc(n, sizeof(*ips));
	macs = calloc(n, sizeof(*macs));
	tokens = calloc(n, sizeof(*tokens));
	expected = calloc(n, sizeof(*expected));
	if (!ips || !macs || !tokens || !expected) {
		fprintf(stderr, "OOM allocating benchmark arrays for N=%zu\n", n);
		exit(1);
	}

	client_list_init();
	for (i = 0; i < n; i++) {
		make_client_strings(i, ips[i], sizeof(ips[i]),
				    macs[i], sizeof(macs[i]),
				    tokens[i], sizeof(tokens[i]));
		expected[i] = client_list_add(ips[i], macs[i], tokens[i], &gw);
		if (!expected[i]) {
			fprintf(stderr, "client_list_add failed at i=%zu (%s)\n", i, ips[i]);
			exit(1);
		}
	}

	/* 1. client_list_find_by_ip */
	t0 = now_ns();
	for (i = 0; i < queries; i++) {
		size_t idx = (i * 7919ULL) % n;
		LOCK_CLIENT_LIST();
		t_client *c = client_list_find_by_ip(ips[idx]);
		UNLOCK_CLIENT_LIST();
		if (c != expected[idx]) {
			fprintf(stderr, "find_by_ip mismatch at idx=%zu\n", idx);
			exit(1);
		}
		sink ^= (uintptr_t)c;
	}
	t1 = now_ns();
	printf("N=%-5zu op=find_by_ip    queries=%-7zu total_ms=%9.3f ns_per_op=%9.1f\n",
	       n, queries, (double)(t1 - t0) / 1e6, (double)(t1 - t0) / (double)queries);

	/* 2. client_list_find_by_mac */
	t0 = now_ns();
	for (i = 0; i < queries; i++) {
		size_t idx = (i * 7919ULL) % n;
		LOCK_CLIENT_LIST();
		t_client *c = client_list_find_by_mac(macs[idx]);
		UNLOCK_CLIENT_LIST();
		if (c != expected[idx]) {
			fprintf(stderr, "find_by_mac mismatch at idx=%zu\n", idx);
			exit(1);
		}
		sink ^= (uintptr_t)c;
	}
	t1 = now_ns();
	printf("N=%-5zu op=find_by_mac   queries=%-7zu total_ms=%9.3f ns_per_op=%9.1f\n",
	       n, queries, (double)(t1 - t0) / 1e6, (double)(t1 - t0) / (double)queries);

	/* 3. client_list_find_by_token */
	t0 = now_ns();
	for (i = 0; i < queries; i++) {
		size_t idx = (i * 7919ULL) % n;
		LOCK_CLIENT_LIST();
		t_client *c = client_list_find_by_token(tokens[idx]);
		UNLOCK_CLIENT_LIST();
		if (c != expected[idx]) {
			fprintf(stderr, "find_by_token mismatch at idx=%zu\n", idx);
			exit(1);
		}
		sink ^= (uintptr_t)c;
	}
	t1 = now_ns();
	printf("N=%-5zu op=find_by_token queries=%-7zu total_ms=%9.3f ns_per_op=%9.1f\n",
	       n, queries, (double)(t1 - t0) / 1e6, (double)(t1 - t0) / (double)queries);

	/* 4. client_list_find */
	t0 = now_ns();
	for (i = 0; i < queries; i++) {
		size_t idx = (i * 7919ULL) % n;
		LOCK_CLIENT_LIST();
		t_client *c = client_list_find(ips[idx], macs[idx]);
		UNLOCK_CLIENT_LIST();
		if (c != expected[idx]) {
			fprintf(stderr, "find(ip,mac) mismatch at idx=%zu\n", idx);
			exit(1);
		}
		sink ^= (uintptr_t)c;
	}
	t1 = now_ns();
	printf("N=%-5zu op=find_ip_mac   queries=%-7zu total_ms=%9.3f ns_per_op=%9.1f\n",
	       n, queries, (double)(t1 - t0) / 1e6, (double)(t1 - t0) / (double)queries);

	(void)sink;

	client_list_destroy(client_get_first_client());
	client_list_init();
	free(ips);
	free(macs);
	free(tokens);
	free(expected);
}

static int
verify_invariants(void)
{
	t_gateway_setting gw;
	t_client *a, *b, *c, *snap, *sublist = NULL;
	int failures = 0;

	memset(&gw, 0, sizeof(gw));
	gw.gw_id = "gw-verify";
	gw.gw_channel = "ch-verify";

	/* 1. client_list_init() clears/resets indexes */
	client_list_init();
	if (client_list_find_by_ip("10.99.0.1") != NULL ||
	    client_list_find_by_mac("aa:bb:cc:dd:ee:01") != NULL ||
	    client_list_find_by_token("dup-tok") != NULL) {
		fprintf(stderr, "VERIFY FAIL: empty init lookup non-NULL\n");
		failures++;
	}

	/* 2. Case-insensitive MAC + head-first duplicate key precedence */
	a = client_list_add("10.99.0.1", "aa:bb:cc:dd:ee:01", "dup-tok", &gw);
	b = client_list_add("10.99.0.2", "AA:BB:CC:DD:EE:01", "dup-tok", &gw);
	if (client_list_find_by_mac("Aa:Bb:Cc:Dd:Ee:01") != b ||
	    client_list_find_by_token("dup-tok") != b) {
		fprintf(stderr, "VERIFY FAIL: head-first precedence not preserved\n");
		failures++;
	}

	/* 3. client_list_dup() + client_list_destroy(sublist) MUST NOT evict live nodes */
	if (client_list_dup(&sublist) != 2 || sublist == NULL) {
		fprintf(stderr, "VERIFY FAIL: client_list_dup count\n");
		failures++;
	}
	client_list_destroy(sublist);
	if (client_list_find_by_ip("10.99.0.1") != a ||
	    client_list_find_by_ip("10.99.0.2") != b ||
	    client_list_find_by_mac("aa:bb:cc:dd:ee:01") != b ||
	    client_list_find("10.99.0.1", "AA:BB:CC:DD:EE:01") != a) {
		fprintf(stderr, "VERIFY FAIL: destroy(sublist) evicted live index nodes\n");
		failures++;
	}

	/* Removing head reveals previous duplicate */
	client_list_delete(b);
	if (client_list_find_by_mac("AA:BB:CC:DD:EE:01") != a ||
	    client_list_find_by_token("dup-tok") != a ||
	    client_list_find_by_ip("10.99.0.2") != NULL) {
		fprintf(stderr, "VERIFY FAIL: remove head did not restore previous duplicate\n");
		failures++;
	}

	/* 4. Direct client_list_insert_client() (as used by client_snapshot.c) + IPv6 */
	snap = client_get_new();
	snap->mac = safe_strdup("00:11:22:33:44:55");
	snap->ip = safe_strdup("10.99.0.50");
	snap->ip6 = safe_strdup("2001:db8::50");
	snap->token = safe_strdup("snap-tok");
	snap->gw_setting = &gw;
	client_list_insert_client(snap);

	if (client_list_find_by_ip("10.99.0.50") != snap ||
	    client_list_find_by_ip("2001:db8::50") != snap ||
	    client_list_find("2001:db8::50", "00:11:22:33:44:55") != snap ||
	    client_list_find_by_mac("00:11:22:33:44:55") != snap ||
	    client_list_find_by_token("snap-tok") != snap ||
	    client_list_find_by_client_id(snap->id) != snap) {
		fprintf(stderr, "VERIFY FAIL: direct client_list_insert_client indexing\n");
		failures++;
	}

	/* 5. http.c-style post-insert IP mutation after client_list_find_by_mac() */
	c = client_list_find_by_mac("00:11:22:33:44:55");
	if (c == snap) {
		free(c->ip);
		c->ip = safe_strdup("10.99.0.51");
	}
	if (client_list_find_by_ip("10.99.0.50") != NULL ||
	    client_list_find_by_ip("10.99.0.51") != snap ||
	    client_list_find("10.99.0.51", "00:11:22:33:44:55") != snap) {
		fprintf(stderr, "VERIFY FAIL: post-insert IP mutation sync\n");
		failures++;
	}

	/* 5b. Older node behind newer node mutated to match newer node's IPv4 & IPv6 */
	{
		t_client *older = client_list_add("10.99.0.60", "00:11:22:33:44:60", "tok-60", &gw);
		t_client *newer = client_list_add("10.99.0.61", "00:11:22:33:44:61", "tok-61", &gw);
		t_client *older6 = client_list_add("2001:db8::60", "00:11:22:33:44:62", "tok-62", &gw);
		t_client *newer6 = client_list_add("2001:db8::61", "00:11:22:33:44:63", "tok-63", &gw);
		t_client *found = client_list_find_by_mac("00:11:22:33:44:60");
		if (found == older) {
			free(found->ip);
			found->ip = safe_strdup("10.99.0.61");
		}
#ifdef CLIENT_HASH_INDEX
		client_list_sync_pending();
#endif
		if (client_list_find_by_ip("10.99.0.61") != newer ||
		    client_list_find("10.99.0.61", "00:11:22:33:44:60") != older ||
		    client_list_find("10.99.0.61", "00:11:22:33:44:61") != newer) {
			fprintf(stderr, "VERIFY FAIL: mutated older IPv4 did not preserve head-first order\n");
			failures++;
		}
		found = client_list_find_by_mac("00:11:22:33:44:62");
		if (found == older6) {
			free(found->ip6);
			found->ip6 = safe_strdup("2001:db8::61");
		}
#ifdef CLIENT_HASH_INDEX
		client_list_sync_pending();
#endif
		if (client_list_find_by_ip("2001:db8::61") != newer6 ||
		    client_list_find("2001:db8::61", "00:11:22:33:44:62") != older6) {
			fprintf(stderr, "VERIFY FAIL: mutated older IPv6 did not preserve head-first order\n");
			failures++;
		}
	}

	/* 5c. IPv6 addresses >= 16 chars (16..39 chars) + multi-hit pending sync */
	{
		const char *v6_16 = "2001:db8:0:1::12";
		const char *v6_24 = "fe80::1ff:fe23:4567:890a";
		const char *v6_39 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334";
		t_client *n16 = client_list_add(v6_16, "00:11:22:33:55:16", "tok-v6-16", &gw);
		t_client *n24 = client_list_add(v6_24, "00:11:22:33:55:24", "tok-v6-24", &gw);
		t_client *n39 = client_list_add(v6_39, "00:11:22:33:55:39", "tok-v6-39", &gw);
		if (client_list_find_by_ip(v6_16) != n16 ||
		    client_list_find(v6_16, "00:11:22:33:55:16") != n16 ||
		    client_list_find_by_ip(v6_24) != n24 ||
		    client_list_find(v6_24, "00:11:22:33:55:24") != n24 ||
		    client_list_find_by_ip(v6_39) != n39 ||
		    client_list_find(v6_39, "00:11:22:33:55:39") != n39) {
			fprintf(stderr, "VERIFY FAIL: >=16-char IPv6 lookup failed\n");
			failures++;
		}

		/* Two find_by_mac calls before sync/unlock */
		t_client *m1 = client_list_find_by_mac("00:11:22:33:55:16");
		free(m1->ip6);
		m1->ip6 = safe_strdup("2001:db8:0:2::99");
		(void)client_list_find_by_mac("00:11:22:33:55:24");
		if (client_list_find_by_ip("2001:db8:0:2::99") != m1 ||
		    client_list_find_by_ip(v6_16) != NULL) {
			fprintf(stderr, "VERIFY FAIL: two-find_by_mac lost first pending IP mutation\n");
			failures++;
		}

		/* Post-find_by_client_id & post-find_by_token IP mutation */
		t_client *by_id = client_list_find_by_client_id(n24->id);
		free(by_id->ip6);
		by_id->ip6 = safe_strdup("2001:db8:0:3::99");
		t_client *by_tok = client_list_find_by_token("tok-v6-39");
		free(by_tok->ip6);
		by_tok->ip6 = safe_strdup("2001:db8:0:4::99");
#ifdef CLIENT_HASH_INDEX
		client_list_sync_pending();
#endif
		if (client_list_find_by_ip("2001:db8:0:3::99") != n24 ||
		    client_list_find_by_ip("2001:db8:0:4::99") != n39) {
			fprintf(stderr, "VERIFY FAIL: post-find_by_client_id/token IP mutation failed\n");
			failures++;
		}
	}

	/* 5d. Mid-CS find_by_ip/find/insert_client must NOT clear earlier pending_hits */
	{
		t_client *f1_orig = client_list_add("10.99.0.70", "00:11:22:33:66:01", "tok-70", &gw);
		t_client *f4_orig = client_list_add("10.99.0.71", "00:11:22:33:66:02", "tok-71", &gw);
		LOCK_CLIENT_LIST();
		t_client *f1 = client_list_find_by_mac("00:11:22:33:66:01");
		t_client *f4 = client_list_find_by_ip("10.99.0.71");
		(void)client_list_find("10.99.0.71", "00:11:22:33:66:02");
		(void)client_list_add("10.99.0.72", "00:11:22:33:66:03", "tok-72", &gw);
		if (f1 != f1_orig || f4 != f4_orig) {
			fprintf(stderr, "VERIFY FAIL: setup mid-CS handles mismatch\n");
			failures++;
		} else {
			free(f1->ip);
			f1->ip = safe_strdup("10.99.0.73");
			f1->ip6 = safe_strdup("2001:db8:0:70::73");
		}
		UNLOCK_CLIENT_LIST();
		if (client_list_find_by_ip("10.99.0.70") != NULL ||
		    client_list_find_by_ip("10.99.0.73") != f1_orig ||
		    client_list_find_by_ip("2001:db8:0:70::73") != f1_orig) {
			fprintf(stderr, "VERIFY FAIL: mid-CS find_by_ip/find/add dropped earlier f1 mutation\n");
			failures++;
		}
	}

	/* 5e. >16 (N=32) pending hits + mid-CS mutate nodes[0..3] IPv4 & IPv6 */
	{
		enum { N_PEND = 32 };
		t_client *nodes[N_PEND];
		char ips[N_PEND][32];
		char ip6s[N_PEND][48];
		char macs[N_PEND][20];
		char toks[N_PEND][32];

		for (int i = 0; i < N_PEND; i++) {
			t_client *nc = client_get_new();
			snprintf(ips[i], sizeof(ips[i]), "10.98.1.%d", 10 + i);
			snprintf(ip6s[i], sizeof(ip6s[i]), "2001:db8:0:98::%x", 0x1000 + i);
			snprintf(macs[i], sizeof(macs[i]), "02:98:00:00:00:%02x", i);
			snprintf(toks[i], sizeof(toks[i]), "pend-%d", i);
			nc->ip = safe_strdup(ips[i]);
			nc->ip6 = safe_strdup(ip6s[i]);
			nc->mac = safe_strdup(macs[i]);
			nc->token = safe_strdup(toks[i]);
			nc->gw_setting = &gw;
			client_list_insert_client(nc);
			nodes[i] = nc;
		}

		LOCK_CLIENT_LIST();
		for (int i = 0; i < N_PEND; i++) {
			if (client_list_find_by_mac(macs[i]) != nodes[i]) {
				fprintf(stderr, "VERIFY FAIL: N=32 find_by_mac failed at %d\n", i);
				failures++;
			}
		}

		/* Case 1: query stale old IP first via find_by_ip() */
		free(nodes[0]->ip);
		nodes[0]->ip = safe_strdup("10.98.2.200");
		free(nodes[0]->ip6);
		nodes[0]->ip6 = safe_strdup("2001:db8:0:98::2000");
		if (client_list_find_by_ip(ips[0]) != NULL ||
		    client_list_find_by_ip("10.98.2.200") != nodes[0] ||
		    client_list_find_by_ip(ip6s[0]) != NULL ||
		    client_list_find_by_ip("2001:db8:0:98::2000") != nodes[0]) {
			fprintf(stderr, "VERIFY FAIL: >16 mid-CS stale-first find_by_ip failed\n");
			failures++;
		}

		/* Case 2: query new IP (miss) first via find_by_ip() */
		free(nodes[1]->ip);
		nodes[1]->ip = safe_strdup("10.98.2.201");
		free(nodes[1]->ip6);
		nodes[1]->ip6 = safe_strdup("2001:db8:0:98::2001");
		if (client_list_find_by_ip("10.98.2.201") != nodes[1] ||
		    client_list_find_by_ip(ips[1]) != NULL ||
		    client_list_find_by_ip("2001:db8:0:98::2001") != nodes[1] ||
		    client_list_find_by_ip(ip6s[1]) != NULL) {
			fprintf(stderr, "VERIFY FAIL: >16 mid-CS miss-first find_by_ip failed\n");
			failures++;
		}

		/* Case 3: query stale old IP first via find(ip, mac) */
		free(nodes[2]->ip);
		nodes[2]->ip = safe_strdup("10.98.2.202");
		free(nodes[2]->ip6);
		nodes[2]->ip6 = safe_strdup("2001:db8:0:98::2002");
		if (client_list_find(ips[2], macs[2]) != NULL ||
		    client_list_find("10.98.2.202", macs[2]) != nodes[2] ||
		    client_list_find(ip6s[2], macs[2]) != NULL ||
		    client_list_find("2001:db8:0:98::2002", macs[2]) != nodes[2]) {
			fprintf(stderr, "VERIFY FAIL: >16 mid-CS stale-first find(ip,mac) failed\n");
			failures++;
		}

		/* Case 4: query new IP (miss) first via find(ip, mac) */
		free(nodes[3]->ip);
		nodes[3]->ip = safe_strdup("10.98.2.203");
		free(nodes[3]->ip6);
		nodes[3]->ip6 = safe_strdup("2001:db8:0:98::2003");
		if (client_list_find("10.98.2.203", macs[3]) != nodes[3] ||
		    client_list_find(ips[3], macs[3]) != NULL ||
		    client_list_find("2001:db8:0:98::2003", macs[3]) != nodes[3] ||
		    client_list_find(ip6s[3], macs[3]) != NULL) {
			fprintf(stderr, "VERIFY FAIL: >16 mid-CS miss-first find(ip,mac) failed\n");
			failures++;
		}
		/* Case 5: >16 pending hits + newer client mutated onto older client's existing IPv4/IPv6 */
		free(nodes[20]->ip);
		nodes[20]->ip = safe_strdup(ips[4]);
		free(nodes[20]->ip6);
		nodes[20]->ip6 = safe_strdup(ip6s[4]);
		if (client_list_find_by_ip(ips[4]) != nodes[20] ||
		    client_list_find_by_ip(ip6s[4]) != nodes[20] ||
		    client_list_find(ips[4], macs[20]) != nodes[20] ||
		    client_list_find(ip6s[4], macs[20]) != nodes[20] ||
		    client_list_find(ips[4], macs[4]) != nodes[4] ||
		    client_list_find(ip6s[4], macs[4]) != nodes[4]) {
			fprintf(stderr, "VERIFY FAIL: >16 mid-CS newer->older duplicate IP precedence failed\n");
			failures++;
		}
		UNLOCK_CLIENT_LIST();

		/* Case 6: client_get_first_client() untracked walk mutation */
		LOCK_CLIENT_LIST();
		t_client *walk = client_get_first_client();
		while (walk && walk != nodes[5]) {
			walk = walk->next;
		}
		if (walk == nodes[5]) {
			free(walk->ip);
			walk->ip = safe_strdup("10.98.2.205");
			free(walk->ip6);
			walk->ip6 = safe_strdup("2001:db8:0:98::2005");
		}
		if (client_list_find_by_ip(ips[5]) != NULL ||
		    client_list_find_by_ip("10.98.2.205") != nodes[5] ||
		    client_list_find_by_ip(ip6s[5]) != NULL ||
		    client_list_find_by_ip("2001:db8:0:98::2005") != nodes[5]) {
			fprintf(stderr, "VERIFY FAIL: client_get_first_client() walk mutation sync failed\n");
			failures++;
		}
		UNLOCK_CLIENT_LIST();
	}

	/* 6. client_list_find(ip, mac) must require both IP and MAC to match the same node */
	if (client_list_find("10.99.0.1", "00:11:22:33:44:55") != NULL ||
	    client_list_find("10.99.0.51", "aa:bb:cc:dd:ee:01") != NULL) {
		fprintf(stderr, "VERIFY FAIL: cross-node IP/MAC mismatch returned non-NULL\n");
		failures++;
	}

	/* 7. Rehash across >256 nodes preserving duplicate head-first order */
	{
		t_client *dup_first = client_list_add("10.88.0.1", "de:ad:be:ef:00:01", "rehash-dup", &gw);
		t_client *dup_second = client_list_add("10.88.0.2", "DE:AD:BE:EF:00:01", "rehash-dup", &gw);
		for (int i = 0; i < 400; i++) {
			char ip[32], mac[20], tok[32];
			snprintf(ip, sizeof(ip), "10.77.%d.%d", i / 250, 1 + (i % 250));
			snprintf(mac, sizeof(mac), "02:77:00:00:%02x:%02x", (i >> 8) & 0xff, i & 0xff);
			snprintf(tok, sizeof(tok), "rehash-%d", i);
			client_list_add(ip, mac, tok, &gw);
		}
		if (client_list_find_by_mac("de:ad:be:ef:00:01") != dup_second ||
		    client_list_find_by_token("rehash-dup") != dup_second) {
			fprintf(stderr, "VERIFY FAIL: rehash broke duplicate head-first order\n");
			failures++;
		}
		client_list_delete(dup_second);
		if (client_list_find_by_mac("de:ad:be:ef:00:01") != dup_first ||
		    client_list_find_by_token("rehash-dup") != dup_first) {
			fprintf(stderr, "VERIFY FAIL: post-rehash delete did not reveal prior dup\n");
			failures++;
		}
	}

	/* 8. Reset via client_list_destroy + client_list_init */
	client_list_destroy(client_get_first_client());
	client_list_init();
	if (client_list_find_by_ip("10.99.0.1") != NULL ||
	    client_list_find_by_mac("00:11:22:33:44:55") != NULL) {
		fprintf(stderr, "VERIFY FAIL: post-destroy init still found nodes\n");
		failures++;
	}

	return failures;
}

int
main(int argc, char **argv)
{
	memset(&g_bench_config, 0, sizeof(g_bench_config));
	debugconf.debuglevel = LOG_CRIT;
	debugconf.log_stderr = 0;
	debugconf.log_syslog = 0;

	if (argc > 1 && strcmp(argv[1], "--verify") == 0) {
		int failures = verify_invariants();
		if (failures) {
			fprintf(stderr, "%d invariant checks failed\n", failures);
			return 1;
		}
		printf("client_list invariant checks passed\n");
		return 0;
	}

	run_bench_for_n(100, 100000);
	run_bench_for_n(1000, 50000);
	run_bench_for_n(2000, 20000);
	run_bench_for_n(5000, 10000);

	return 0;
}
