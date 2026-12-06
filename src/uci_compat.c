// SPDX-License-Identifier: GPL-3.0-only
/*
 * uci_compat.c - Offline no-op/notfound fallback for OpenWrt libuci
 */
#include <stdlib.h>
#include "uci_compat.h"

struct uci_context {
	int dummy;
};

struct uci_context *uci_alloc_context(void)
{
	return calloc(1, sizeof(struct uci_context));
}

void uci_free_context(struct uci_context *ctx)
{
	free(ctx);
}

int uci_load(struct uci_context *ctx, const char *name, struct uci_package **package)
{
	(void)ctx;
	(void)name;
	if (package)
		*package = NULL;
	return UCI_ERR_NOTFOUND;
}

int uci_unload(struct uci_context *ctx, struct uci_package *p)
{
	(void)ctx;
	(void)p;
	return UCI_OK;
}

int uci_save(struct uci_context *ctx, struct uci_package *p)
{
	(void)ctx;
	(void)p;
	return UCI_OK;
}

int uci_commit(struct uci_context *ctx, struct uci_package **p, bool overwrite)
{
	(void)ctx;
	(void)p;
	(void)overwrite;
	return UCI_OK;
}

int uci_lookup_ptr(struct uci_context *ctx, struct uci_ptr *ptr, char *str, bool extended)
{
	(void)ctx;
	(void)ptr;
	(void)str;
	(void)extended;
	return UCI_ERR_NOTFOUND;
}

int uci_add_section(struct uci_context *ctx, struct uci_package *p, const char *type, struct uci_section **res)
{
	(void)ctx;
	(void)p;
	(void)type;
	if (res)
		*res = NULL;
	return UCI_ERR_NOTFOUND;
}

int uci_set(struct uci_context *ctx, struct uci_ptr *ptr)
{
	(void)ctx;
	(void)ptr;
	return UCI_ERR_NOTFOUND;
}

int uci_add_list(struct uci_context *ctx, struct uci_ptr *ptr)
{
	(void)ctx;
	(void)ptr;
	return UCI_ERR_NOTFOUND;
}

int uci_del_list(struct uci_context *ctx, struct uci_ptr *ptr)
{
	(void)ctx;
	(void)ptr;
	return UCI_ERR_NOTFOUND;
}

int uci_delete(struct uci_context *ctx, struct uci_ptr *ptr)
{
	(void)ctx;
	(void)ptr;
	return UCI_ERR_NOTFOUND;
}

struct uci_section *uci_lookup_section(struct uci_context *ctx, struct uci_package *p, const char *name)
{
	(void)ctx;
	(void)p;
	(void)name;
	return NULL;
}

struct uci_option *uci_lookup_option(struct uci_context *ctx, struct uci_section *s, const char *name)
{
	(void)ctx;
	(void)s;
	(void)name;
	return NULL;
}

const char *uci_lookup_option_string(struct uci_context *ctx, struct uci_section *s, const char *name)
{
	(void)ctx;
	(void)s;
	(void)name;
	return NULL;
}

int uci_set_confdir(struct uci_context *ctx, const char *dir)
{
	(void)ctx;
	(void)dir;
	return UCI_OK;
}
