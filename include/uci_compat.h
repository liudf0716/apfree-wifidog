// SPDX-License-Identifier: GPL-3.0-only
/*
 * uci_compat.h - Minimal offline compatibility definitions for OpenWrt libuci
 *
 * Used automatically by CMake only when system <uci.h>/libuci is unavailable
 * and AW_AUTO_INSTALL_DEPS=OFF, enabling standalone offline host builds and CTest.
 */
#ifndef AW_UCI_COMPAT_H
#define AW_UCI_COMPAT_H

#include <stdbool.h>
#include <stddef.h>

#define UCI_OK           0
#define UCI_ERR_MEM      1
#define UCI_ERR_INVAL    2
#define UCI_ERR_NOTFOUND 3

struct uci_list {
	struct uci_list *next;
	struct uci_list *prev;
};

struct uci_element {
	struct uci_list list;
	char *name;
};

enum uci_option_type {
	UCI_TYPE_STRING = 0,
	UCI_TYPE_LIST   = 1,
};

struct uci_context;

struct uci_package {
	struct uci_element e;
	struct uci_list sections;
	struct uci_context *ctx;
};

struct uci_section {
	struct uci_element e;
	struct uci_package *package;
	bool anonymous;
	char *type;
	struct uci_list options;
};

struct uci_option {
	struct uci_element e;
	struct uci_section *section;
	enum uci_option_type type;
	union {
		struct uci_list list;
		char *string;
	} v;
};

struct uci_ptr {
	enum {
		UCI_LOOKUP_DONE     = (1 << 0),
		UCI_LOOKUP_COMPLETE = (1 << 1),
	} flags;
	struct uci_package *p;
	struct uci_section *s;
	struct uci_option  *o;
	struct uci_element *last;
	const char *package;
	const char *section;
	const char *option;
	const char *value;
};

#ifndef container_of
#define container_of(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))
#endif

#define list_to_element(ptr) container_of(ptr, struct uci_element, list)
#define uci_to_package(ptr)  container_of(ptr, struct uci_package, e)
#define uci_to_section(ptr)  container_of(ptr, struct uci_section, e)
#define uci_to_option(ptr)   container_of(ptr, struct uci_option, e)

#define uci_foreach_element(_list, _ptr) \
	for (_ptr = list_to_element((_list)->next); \
	     &_ptr->list != (_list); \
	     _ptr = list_to_element(_ptr->list.next))

#define uci_foreach_element_safe(_list, _tmp, _ptr) \
	for (_ptr = list_to_element((_list)->next), \
	     _tmp = list_to_element(_ptr->list.next); \
	     &_ptr->list != (_list); \
	     _ptr = _tmp, _tmp = list_to_element(_ptr->list.next))

struct uci_context *uci_alloc_context(void);
void uci_free_context(struct uci_context *ctx);
int uci_load(struct uci_context *ctx, const char *name, struct uci_package **package);
int uci_unload(struct uci_context *ctx, struct uci_package *p);
int uci_save(struct uci_context *ctx, struct uci_package *p);
int uci_commit(struct uci_context *ctx, struct uci_package **p, bool overwrite);
int uci_lookup_ptr(struct uci_context *ctx, struct uci_ptr *ptr, char *str, bool extended);
int uci_add_section(struct uci_context *ctx, struct uci_package *p, const char *type, struct uci_section **res);
int uci_set(struct uci_context *ctx, struct uci_ptr *ptr);
int uci_add_list(struct uci_context *ctx, struct uci_ptr *ptr);
int uci_del_list(struct uci_context *ctx, struct uci_ptr *ptr);
int uci_delete(struct uci_context *ctx, struct uci_ptr *ptr);
struct uci_section *uci_lookup_section(struct uci_context *ctx, struct uci_package *p, const char *name);
struct uci_option *uci_lookup_option(struct uci_context *ctx, struct uci_section *s, const char *name);
const char *uci_lookup_option_string(struct uci_context *ctx, struct uci_section *s, const char *name);
int uci_set_confdir(struct uci_context *ctx, const char *dir);

#endif /* AW_UCI_COMPAT_H */
