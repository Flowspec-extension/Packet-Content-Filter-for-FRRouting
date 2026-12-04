// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FRR_ZEBRA_FLOWSPEC_QUEUE_H
#define FRR_ZEBRA_FLOWSPEC_QUEUE_H
#include <stdbool.h>
#include <stdint.h>
#include "zapi_flowspec.h"

struct zserv;
struct stream;
struct zebra_pbr_iptable;

struct fsc_scope {
	uint16_t count;
	char names[FSC_IFACE_MAX][FSC_IFACE_LEN];
};

struct fsc_job {
	struct fsc_scope scope;
	uint64_t request, generation;
	uint16_t nlri_len, ecommunity_len;
	uint8_t operation;
	bool redirect;
	int result;
	uint8_t data[FSC_NLRI_MAX + FSC_ECOM_MAX];
};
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
bool zebra_flowspec_backend_counters(const char *name, bool redirect, uint64_t *packets,
				     uint64_t *bytes);
#endif
