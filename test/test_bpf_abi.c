#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "aw_bpf_compat.h"

_Static_assert(sizeof(struct counters) == 48, "counters ABI size");
_Static_assert(offsetof(struct traffic_stats, outgoing) == 48, "outgoing offset");
_Static_assert(offsetof(struct traffic_stats, incoming_rate_limit) == 96, "incoming rate offset");
_Static_assert(offsetof(struct traffic_stats, outgoing_rate_limit) == 120, "outgoing rate offset");
_Static_assert(offsetof(struct traffic_stats, time_rule) == 144, "traffic time offset");
_Static_assert(_Alignof(struct traffic_stats) == 8, "traffic ABI alignment");
_Static_assert(sizeof(struct traffic_stats) == 176, "traffic ABI stride");

_Static_assert(offsetof(struct qos_limit_cfg, incoming) == 8, "incoming QoS offset");
_Static_assert(offsetof(struct qos_limit_cfg, outgoing) == 32, "outgoing QoS offset");
_Static_assert(offsetof(struct qos_limit_cfg, time_rule) == 56, "QoS time offset");
_Static_assert(_Alignof(struct qos_limit_cfg) == 8, "QoS ABI alignment");
_Static_assert(sizeof(struct qos_limit_cfg) == 88, "QoS ABI stride");

int main(void)
{
    struct traffic_stats values[2] = {0};
    uint64_t expected = UINT64_C(0x0123456789abcdef);
    uint64_t observed;

    values[1].outgoing_rate_limit.tokens = expected;
    memcpy(&observed, (const unsigned char *)values + 176 + 120 + 16,
           sizeof(observed));
    return observed != expected;
}
