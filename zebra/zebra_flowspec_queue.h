// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FRR_ZEBRA_FLOWSPEC_QUEUE_H
#define FRR_ZEBRA_FLOWSPEC_QUEUE_H
#include <stdbool.h>
#include <stdint.h>
#include "zapi_flowspec.h"

struct zserv;
struct stream;
struct zebra_pbr_iptable;

/* Internal owner of FlowSpec policy rules in the Zebra dataplane. */
#define ZEBRA_FLOWSPEC_RULE_SOCK     (-1)
#define ZEBRA_FLOWSPEC_RULE_PRIORITY 100

struct fsc_scope {
	uint16_t count;
	char names[FSC_IFACE_MAX][FSC_IFACE_LEN];
};

struct fsc_job {
	struct fsc_scope scope;
	uint64_t request, generation;
	uint16_t nlri_len, ecommunity_len;
	uint32_t redirect_mark, target_vrf_table;
	bool redirect_ready;
	uint8_t operation;
	int result;
	uint8_t data[FSC_NLRI_MAX + FSC_ECOM_MAX];
};
/* Main-thread routing resources for the ordered Netfilter backend. */
uint32_t zebra_flowspec_route_reserve(struct in_addr gateway, uint32_t vrf_table);
bool zebra_flowspec_route_ready(uint32_t table, struct in_addr gateway);
void zebra_flowspec_route_release(uint32_t mark, struct in_addr gateway);
bool zebra_flowspec_rule_update(uint32_t mark, uint32_t table, bool install);
void zebra_flowspec_rule_result(uint32_t mark, bool install, bool success);

void zebra_flowspec_backend_init(void);
/* Only execute/close run on the dedicated FRR worker; they own backend state. */
int zebra_flowspec_backend_execute(struct fsc_job *job);
void zebra_flowspec_backend_close(void);
/* Read an add or withdraw body and update desired state on the main thread. */
void zebra_flowspec_read(struct zserv *client, struct stream *msg, bool withdraw);
/* Called by Zebra PBR's client teardown hook. */
void zebra_flowspec_client_close(struct zserv *client);
/* Drain the worker and release the rules owned by this Zebra instance. */
void zebra_flowspec_finish(void);
void zebra_flowspec_request_counters(const struct zebra_pbr_iptable *iptable);
bool zebra_flowspec_backend_counters(const char *name, uint64_t *packets, uint64_t *bytes);
#endif
