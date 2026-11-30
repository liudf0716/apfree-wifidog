// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#define _GNU_SOURCE
#include "common.h"
#include "api_handlers.h"
#include "debug.h"
#include "conf.h"
#include "api_handlers_internal.h"
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>

extern char **environ;

// Forward declaration of ws_send function (will be implemented in ws_thread.c)
extern void ws_send(struct evbuffer *buf, const char *msg, const size_t len, int frame_type);

// WebSocket frame types
#define TEXT_FRAME 0x1



static bool transport_should_echo_req_id(const api_transport_context_t *transport)
{
    return transport && transport->req_id;
}

json_object *api_response_new(const char *type)
{
    json_object *j_response = json_object_new_object();
    if (!j_response) {
        return NULL;
    }

    json_object_object_add(j_response, "type",
                           json_object_new_string(type && type[0] ? type : "generic_response"));
    json_object_object_add(j_response, "data", json_object_new_object());

    return j_response;
}

json_object *api_response_get_data(json_object *j_response)
{
    if (!j_response) {
        return NULL;
    }

    json_object *j_data = NULL;
    if (!json_object_object_get_ex(j_response, "data", &j_data) ||
        !json_object_is_type(j_data, json_type_object)) {
        j_data = json_object_new_object();
        json_object_object_add(j_response, "data", j_data);
    }

    return j_data;
}

void api_response_set_success(json_object *j_response, const char *message)
{
    if (!j_response) {
        return;
    }

    json_object_object_add(j_response, "status", json_object_new_string("success"));
    json_object_object_add(j_response, "code", json_object_new_int(0));
    json_object_object_add(j_response, "message",
                           json_object_new_string(message && message[0] ? message : "OK"));
}

void api_response_set_error(json_object *j_response, int code, const char *message)
{
    if (!j_response) {
        return;
    }

    json_object_object_add(j_response, "status", json_object_new_string("error"));
    json_object_object_add(j_response, "code",
                           json_object_new_int(code ? code : 1000));
    json_object_object_add(j_response, "message",
                           json_object_new_string(message && message[0] ? message : "Error"));
}

static void maybe_attach_req_id(api_transport_context_t *transport, json_object *j_response)
{
    if (!transport_should_echo_req_id(transport) || !j_response ||
        !json_object_is_type(j_response, json_type_object)) {
        return;
    }

    json_object *existing = NULL;
    if (json_object_object_get_ex(j_response, "req_id", &existing)) {
        return;
    }

    json_object_object_add(j_response, "req_id", json_object_get(transport->req_id));
}

void api_transport_set_req_id(api_transport_context_t *transport, json_object *req_id)
{
    if (!transport) {
        return;
    }

    if (transport->req_id) {
        json_object_put(transport->req_id);
        transport->req_id = NULL;
    }

    if (req_id) {
        transport->req_id = json_object_get(req_id);
    }
}

/**
 * @brief Dispatch API request to appropriate handler
 */
bool 
api_dispatch_request(const char *op_name, json_object *json_req, api_transport_context_t *transport)
{
	if (!op_name || !json_req) {
		debug(LOG_ERR, "Invalid parameters for API dispatch");
		return false;
	}

	// Route to handler using lookup table
    const api_route_entry_t *routes = api_get_routes();
    for (const api_route_entry_t *route = routes; route->name != NULL; route++) {
		if (strcmp(op_name, route->name) == 0) {
			if (route->acl == API_ACL_PRIVILEGED) {
				int priv_enabled = 0;
				LOCK_CONFIG();
				const s_config *cfg = config_get_config();
				if (cfg) {
					priv_enabled = cfg->enable_privileged_ops ? 1 : 0;
				}
				UNLOCK_CONFIG();
				if (!priv_enabled) {
					debug(LOG_WARNING, "Privileged op '%s' rejected (EnablePrivilegedOps is off)", op_name);
					if (transport) {
						json_object *j_response = api_response_new("acl_denied");
						api_response_set_error(j_response, 1003, "Privileged operation is disabled");
						send_json_response(transport, j_response);
						json_object_put(j_response);
					}
					return true;
				}
			}
			if (route->handler) {
                route->handler(json_req, transport);
                return true;
			}
			return true;
		}
	}

	return false;
}

/**
 * @brief WebSocket-specific send response implementation
 * 
 * @param transport Transport context
 * @param message Message to send
 * @param length Length of message
 * @return 0 on success, -1 on error
 */
static int websocket_send_response(api_transport_context_t *transport, const char *message, size_t length) {
    struct bufferevent *bev = transport ? (struct bufferevent *)transport->transport_ctx : NULL;
    if (!bev || !message) {
        return -1;
    }
    
    ws_send(bufferevent_get_output(bev), message, length, TEXT_FRAME);
    return 0;
}

/**
 * @brief MQTT-specific send response implementation
 * 
 * @param transport Transport context
 * @param message Message to send
 * @param length Length of message
 * @return 0 on success, -1 on error
 */
static int mqtt_send_response(api_transport_context_t *transport, const char *message, size_t length) {
    void *mosq = transport ? transport->transport_ctx : NULL;
    if (!mosq || !message) {
        debug(LOG_ERR, "mqtt_send_response: Invalid context or message");
        return -1;
    }

    char *topic = NULL;
    // Get device ID (external function)
    extern const char* get_device_id(void);
    
    // Format topic and response
    if (asprintf(&topic, "wifidogx/v1/%s/s2c/response", get_device_id()) < 0) {
        debug(LOG_ERR, "mqtt_send_response: Failed to allocate topic");
        return -1;
    }

    debug(LOG_INFO, "mqtt_send_response: Publishing to topic: %s", topic);
    
    // Publish via mosquitto library
    int ret = mosquitto_publish(mosq, NULL, topic, 
                               length, message, 0, false);
    
    debug(LOG_INFO, "mqtt_send_response: mosquitto_publish returned: %d", ret);
    
    free(topic);
    
    return ret == 0 ? 0 : -1;
}

/**
 * @brief Create a MQTT transport context
 * 
 * @param mosq The mosquitto instance
 * @param req_id Request ID for correlation
 * @return Allocated transport context, or NULL on error
 */
api_transport_context_t* create_mqtt_transport_context(void *mosq, json_object *req_id) {
    if (!mosq) {
        return NULL;
    }

    api_transport_context_t *transport = malloc(sizeof(api_transport_context_t));
    if (!transport) {
        return NULL;
    }
    
    transport->transport_ctx = mosq;
    transport->send_response = mqtt_send_response;
    transport->protocol_name = "mqtt";
    transport->req_id = NULL;
    api_transport_set_req_id(transport, req_id);
    
    return transport;
}

/**
 * @brief Create a WebSocket transport context
 * 
 * @param bev The bufferevent for WebSocket connection
 * @return Allocated transport context, or NULL on error
 */
api_transport_context_t* create_websocket_transport_context(struct bufferevent *bev, json_object *req_id) {
    if (!bev) {
        return NULL;
    }
    
    api_transport_context_t *transport = malloc(sizeof(api_transport_context_t));
    if (!transport) {
        return NULL;
    }
    
    transport->transport_ctx = bev;
    transport->send_response = websocket_send_response;
    transport->protocol_name = "websocket";
    transport->req_id = NULL;
    api_transport_set_req_id(transport, req_id);
    
    return transport;
}

/**
 * @brief Destroy transport context
 * 
 * @param transport Transport context to destroy
 */
void destroy_transport_context(api_transport_context_t *transport) {
    if (transport) {
        if (transport->req_id) {
            json_object_put(transport->req_id);
            transport->req_id = NULL;
        }
        // transport_ctx is owned by the caller for both MQTT and WebSocket.
        free(transport);
    }
}

/**
 * @brief Send a response using the transport abstraction
 * 
 * @param transport Transport context
 * @param message Message to send
 * @return 0 on success, -1 on error
 */
int send_response(api_transport_context_t *transport, const char *message) {
    if (!transport || !transport->send_response || !message) {
        debug(LOG_ERR, "Invalid transport context or message");
        return -1;
    }

    size_t msg_len = strlen(message);
    debug(LOG_DEBUG, "[BPF_DEBUG] send_response entered, msg_len=%zu", msg_len);

    json_object *j_message = json_tokener_parse(message);
    debug(LOG_DEBUG, "[BPF_DEBUG] json_tokener_parse done, j_message=%p", (void*)j_message);
    if (j_message && json_object_is_type(j_message, json_type_object)) {
        json_object *existing_response = NULL;
        if (json_object_object_get_ex(j_message, "response", &existing_response)) {
            /* Already in MQTT envelope format (e.g. error response), only ensure req_id exists. */
            maybe_attach_req_id(transport, j_message);
            const char *annotated = json_object_to_json_string(j_message);
            debug(LOG_DEBUG, "[BPF_DEBUG] annotated send, len=%zu", strlen(annotated));
            int rc = transport->send_response(transport, annotated, strlen(annotated));
            json_object_put(j_message);
            return rc;
        }

        /* Wrap handler output into unified MQTT-style success envelope. */
        json_object *j_envelope = json_object_new_object();
        if (!j_envelope) {
            debug(LOG_ERR, "[BPF_DEBUG] j_envelope alloc FAILED");
            json_object_put(j_message);
            return transport->send_response(transport, message, strlen(message));
        }

        if (transport->req_id) {
            json_object_object_add(j_envelope, "req_id", json_object_get(transport->req_id));
        }
        json_object_object_add(j_envelope, "response", json_object_new_string("200"));
        json_object_object_add(j_envelope, "data", j_message);

        const char *wrapped = json_object_to_json_string(j_envelope);
        debug(LOG_DEBUG, "[BPF_DEBUG] wrapped send, len=%zu", strlen(wrapped));
        int rc = transport->send_response(transport, wrapped, strlen(wrapped));
        json_object_put(j_envelope);
        debug(LOG_DEBUG, "[BPF_DEBUG] send_response done, rc=%d", rc);
        return rc;
    }

    if (j_message) {
        json_object_put(j_message);
    }

    /* Non-JSON payload fallback: still use MQTT success envelope with string data. */
    json_object *j_envelope = json_object_new_object();
    if (!j_envelope) {
        return transport->send_response(transport, message, strlen(message));
    }
    if (transport->req_id) {
        json_object_object_add(j_envelope, "req_id", json_object_get(transport->req_id));
    }
    json_object_object_add(j_envelope, "response", json_object_new_string("200"));
    json_object_object_add(j_envelope, "data", json_object_new_string(message));

    const char *wrapped = json_object_to_json_string(j_envelope);
    int rc = transport->send_response(transport, wrapped, strlen(wrapped));
    json_object_put(j_envelope);
    return rc;
}

/*
 * Auto-generate simple field descriptions for responses.
 * If a handler has already provided a dedicated `field_descriptions`
 * entry, this function will do nothing. Otherwise it will add a
 * top-level `field_descriptions` object describing keys under `data`.
 */
static void add_auto_field_descriptions(json_object *j_response)
{
    if (!j_response) return;

    json_object *existing = NULL;
    if (json_object_object_get_ex(j_response, "field_descriptions", &existing)) {
        return; /* already provided */
    }

    json_object *j_data = NULL;
    if (!json_object_object_get_ex(j_response, "data", &j_data) || !json_object_is_type(j_data, json_type_object)) {
        /* nothing to describe */
        return;
    }

    json_object *j_fd = json_object_new_object();
    json_object_object_foreach(j_data, key, val) {
        const char *type_name = "unknown";
        switch(json_object_get_type(val)) {
            case json_type_boolean: type_name = "boolean"; break;
            case json_type_double:  type_name = "double";  break;
            case json_type_int:     type_name = "integer"; break;
            case json_type_string:  type_name = "string";  break;
            case json_type_array:   type_name = "array";   break;
            case json_type_object:  type_name = "object";  break;
            default: type_name = "unknown"; break;
        }

        char buf[128];
        snprintf(buf, sizeof(buf), "Auto-generated: key '%s' of type %s", key, type_name);
        json_object_object_add(j_fd, key, json_object_new_string(buf));
    }

    json_object_object_add(j_response, "field_descriptions", j_fd);
}

/* Send a json_object response after adding field descriptions (if missing). */
void send_json_response(api_transport_context_t *transport, json_object *j_response)
{
    if (!j_response) return;
    maybe_attach_req_id(transport, j_response);
    add_auto_field_descriptions(j_response);

    const char *response_str = json_object_to_json_string(j_response);
    if (response_str) {
        send_response(transport, response_str);
    }
}

/**
 * @brief Generate a request identifier for tracing.
 *
 * The identifier is an unsigned integer composed from the current
 * UNIX millisecond timestamp and a small random suffix to reduce
 * collision probability across devices. The returned json_object is
 * a JSON string (16 hex characters) and the caller must free it with
 * json_object_put().
 */
json_object *api_generate_req_id(void)
{
    unsigned int r1 = (unsigned int)random();
    unsigned int r2 = (unsigned int)random();
    char hex[17]; /* 16 hex chars + NUL */
    snprintf(hex, sizeof(hex), "%08x%08x", r1, r2);
    return json_object_new_string(hex);
}

/**
 * @brief Safe UCI configuration setter with input validation
 * 
 * @param config_path UCI configuration path
 * @param value Value to set
 * @return 0 on success, -1 on error
 */
static int read_fd_all(int fd, char **out_buf)
{
    char *buf = NULL;
    size_t buf_len = 0;
    char tmp[512];

    for (;;) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            return -1;
        }
        char *newb = realloc(buf, buf_len + (size_t)n + 1);
        if (!newb) {
            free(buf);
            debug(LOG_ERR, "run_command_capture: memory allocation failed");
            return -1;
        }
        buf = newb;
        memcpy(buf + buf_len, tmp, (size_t)n);
        buf_len += (size_t)n;
        buf[buf_len] = '\0';
    }

    *out_buf = buf;
    return 0;
}

static int wait_child_exit_status(pid_t pid, const char *label, int *exit_status)
{
    int status = 0;
    pid_t wrc;
    do {
        wrc = waitpid(pid, &status, 0);
    } while (wrc < 0 && errno == EINTR);

    if (wrc < 0) {
        debug(LOG_ERR, "run_command_capture: waitpid failed for '%s': %s", label, strerror(errno));
        return -1;
    }

    int rc = -1;
    if (WIFEXITED(status)) {
        rc = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        rc = 128 + WTERMSIG(status);
    }
    if (exit_status) {
        *exit_status = rc;
    }
    return 0;
}

static int setup_spawn_pipe_actions(posix_spawn_file_actions_t *actions,
                                    int pipefd[2], int redirect_stderr_null)
{
    if (posix_spawn_file_actions_init(actions) != 0) {
        return -1;
    }
    int err = posix_spawn_file_actions_addclose(actions, pipefd[0]);
    if (err == 0 && pipefd[1] != STDOUT_FILENO) {
        err = posix_spawn_file_actions_adddup2(actions, pipefd[1], STDOUT_FILENO);
        if (err == 0) {
            err = posix_spawn_file_actions_addclose(actions, pipefd[1]);
        }
    }
    if (err == 0 && redirect_stderr_null) {
        err = posix_spawn_file_actions_addopen(actions, STDERR_FILENO,
                                               "/dev/null", O_WRONLY, 0);
    }
    if (err != 0) {
        posix_spawn_file_actions_destroy(actions);
        return -1;
    }
    return 0;
}

static int assign_capture_output(char *buf, char **out_str)
{
    if (!out_str) {
        free(buf);
        return 0;
    }
    if (!buf) {
        buf = strdup("");
        if (!buf) {
            return -1;
        }
    }
    *out_str = buf;
    return 0;
}

static int run_spawn_capture(const char *exec_path, const char *const argv[],
                             int use_path, int redirect_stderr_null,
                             char **out_str, int *exit_status)
{
    int pipefd[2];
    if (pipe(pipefd) < 0) {
        debug(LOG_ERR, "run_command_capture: pipe failed for '%s': %s", exec_path, strerror(errno));
        return -1;
    }

    posix_spawn_file_actions_t actions;
    if (setup_spawn_pipe_actions(&actions, pipefd, redirect_stderr_null) != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }

    pid_t pid = 0;
    int spawn_err = use_path
        ? posix_spawnp(&pid, exec_path, &actions, NULL, (char *const *)argv, environ)
        : posix_spawn(&pid, exec_path, &actions, NULL, (char *const *)argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);

    if (spawn_err != 0) {
        debug(LOG_ERR, "run_command_capture: posix_spawn failed for '%s': %s",
              exec_path, strerror(spawn_err));
        close(pipefd[0]);
        return -1;
    }

    char *buf = NULL;
    int read_rc = read_fd_all(pipefd[0], &buf);
    close(pipefd[0]);
    int wait_rc = wait_child_exit_status(pid, exec_path, exit_status);
    if (read_rc != 0 || wait_rc != 0) {
        free(buf);
        return -1;
    }

    return assign_capture_output(buf, out_str);
}

int run_argv_capture(const char *const argv[], int redirect_stderr_null,
                     char **out_str, int *exit_status)
{
    if (!argv || !argv[0]) return -1;
    return run_spawn_capture(argv[0], argv, 1, redirect_stderr_null, out_str, exit_status);
}

int run_command_capture(const char *cmd, char **out_str, int *exit_status)
{
    if (!cmd) return -1;
    const char *argv[] = {"sh", "-c", cmd, NULL};
    return run_spawn_capture("/bin/sh", argv, 0, 0, out_str, exit_status);
}

/* System/Firmware handlers moved to api_handlers_sys.c */
