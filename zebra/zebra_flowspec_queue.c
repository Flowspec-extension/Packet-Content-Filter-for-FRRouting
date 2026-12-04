// SPDX-License-Identifier: GPL-2.0-or-later
/* Main-thread desired state + one FRR worker. No BGP object crosses threads. */
#include <zebra.h>
#include "typesafe.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "monotime.h"
#include "memory.h"
#include "log.h"
#include "zebra/zserv.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_flowspec_queue.h"
#include "lib/printfrr.h"
#include "zebra/zebra_pbr.h"

PREDECL_DLIST(flowspec_desired);

struct desired {
	struct fsc_scope scope;
	struct flowspec_desired_item list_item;
	uint64_t generation, request;
	int64_t due;
	uint16_t nlri_len, ecommunity_len;
	unsigned int failures;
	bool withdraw, dirty;
	struct zebra_pbr_iptable *iptable;
	struct zebra_pbr_iptable *previous_iptable;
	uint8_t data[FSC_NLRI_MAX + FSC_ECOM_MAX];
};
DECLARE_DLIST(flowspec_desired, struct desired, list_item);

static struct flowspec_desired_head desired_rules = INIT_DLIST(desired_rules);
static struct frr_pthread *worker;
static struct event *timer, *completion;
static struct fsc_job *active_job;
static uint64_t sequence;
static bool stopped;
static struct zserv *owner;

struct flowspec_counter_request {
	uint64_t generation;
	uint64_t packets;
	uint64_t bytes;
	bool redirect;
	bool valid;
	char name[ZEBRA_IPSET_NAME_SIZE];
};

static struct flowspec_counter_request *counter_request;
static struct event *counter_completion;

static void publish_counters(struct event *event)
{
	struct flowspec_counter_request *request = EVENT_ARG(event);
	struct desired *d;

	frr_each (flowspec_desired, &desired_rules, d) {
		struct zebra_pbr_packet_content *content = d->iptable ? d->iptable->content : NULL;

		if (!content || !content->installed || d->generation != request->generation)
			continue;
		content->counters_valid = request->valid;
		content->packets = request->packets;
		content->bytes = request->bytes;
		break;
	}
	XFREE(MTYPE_TMP, counter_request);
}

static void read_counters(struct event *event)
{
	struct flowspec_counter_request *request = EVENT_ARG(event);

	request->valid = zebra_flowspec_backend_counters(request->name, request->redirect,
							 &request->packets, &request->bytes);
	event_add_event(zrouter.master, publish_counters, request, 0, &counter_completion);
}

void zebra_flowspec_request_counters(const struct zebra_pbr_iptable *iptable)
{
	if (stopped || !worker || counter_request)
		return;

	counter_request = XCALLOC(MTYPE_TMP, sizeof(*counter_request));
	counter_request->generation = iptable->content->generation;
	counter_request->redirect = iptable->content->redirect;
	strlcpy(counter_request->name, iptable->ipset_name, sizeof(counter_request->name));
	event_add_event(worker->master, read_counters, counter_request, 0, NULL);
}

static int64_t now_msec(void)
{
	struct timeval now;

	monotime(&now);

	return (int64_t)now.tv_sec * 1000 + now.tv_usec / 1000;
}

static void dispatch_pending_job(struct event *event);
static void send_result(struct zserv *client, uint64_t request, bool withdraw, int result,
			const uint8_t *nlri, uint16_t nlri_len)
{
	struct stream *s = stream_new(ZEBRA_HEADER_SIZE + 12 + nlri_len);

	zclient_create_header(s, ZEBRA_PBR_FLOWSPEC_NOTIFY, VRF_DEFAULT);
	stream_putq(s, request);
	stream_putc(s, withdraw);
	stream_putc(s, result);
	stream_putw(s, nlri_len);
	stream_put(s, nlri, nlri_len);
	stream_putw_at(s, 0, stream_get_endp(s));
	zserv_send_message(client, s);
}

static void handle_job_completion(struct event *event)
{
	struct fsc_job *job = EVENT_ARG(event);
	struct desired *d;

	frr_each (flowspec_desired, &desired_rules, d)
		if (d->nlri_len == job->nlri_len && memcmp(d->data, job->data, job->nlri_len) == 0)
			break;

	if (d && d->generation == job->generation) {
		if (owner && d->request)
			send_result(owner, d->request, d->withdraw, job->result, job->data,
				    job->nlri_len);
		if (job->result == FSC_RETRY) {
			unsigned int delay = 1U << MIN(d->failures, 5U);

			d->failures++;
			d->due = now_msec() + (int64_t)delay * 1000;
		} else if (d->withdraw && job->result == FSC_OK) {
			flowspec_desired_del(&desired_rules, d);
			zebra_pbr_content_unregister(&d->iptable);
			zebra_pbr_content_unregister(&d->previous_iptable);
			XFREE(MTYPE_TMP, d);
		} else {
			d->dirty = false;
			if (d->iptable && job->result == FSC_OK) {
				d->iptable->content->installed = true;
				d->iptable->content->redirect = job->redirect;
				zebra_pbr_content_unregister(&d->previous_iptable);
			}
		}
	}
	active_job = NULL;
	XFREE(MTYPE_TMP, job);
	event_cancel(&timer);
	event_add_timer_msec(zrouter.master, dispatch_pending_job, NULL, 10, &timer);
}

static void zebra_flowspec_execute(struct event *event)
{
	struct fsc_job *job = EVENT_ARG(event);

	job->result = zebra_flowspec_backend_execute(job);

	event_add_event(zrouter.master, handle_job_completion, job, 0, &completion);
}

static void dispatch_pending_job(struct event *event)
{
	struct desired *d, *chosen = NULL;
	int64_t now = now_msec();

	if (stopped)
		return;
	if (active_job)
		goto later;
	frr_each (flowspec_desired, &desired_rules, d) {
		if (d->dirty && d->due <= now) {
			chosen = d;
			/* Round-robin selection prevents a failing rule starving peers. */
			flowspec_desired_del(&desired_rules, d);
			flowspec_desired_add_tail(&desired_rules, d);
			break;
		}
	}
	if (!chosen)
		goto later;
	active_job = XCALLOC(MTYPE_TMP, sizeof(*active_job));
	active_job->request = chosen->request;
	active_job->generation = chosen->generation;
	active_job->nlri_len = chosen->nlri_len;
	active_job->ecommunity_len = chosen->ecommunity_len;
	active_job->scope = chosen->scope;
	active_job->operation = chosen->withdraw ? FSC_REMOVE : FSC_INSTALL;
	memcpy(active_job->data, chosen->data, chosen->nlri_len + chosen->ecommunity_len);
	event_add_event(worker->master, zebra_flowspec_execute, active_job, 0, NULL);
later:
	event_add_timer_msec(zrouter.master, dispatch_pending_job, NULL, 100, &timer);
}

static int zebra_flowspec_async_start(void)
{
	if (worker)
		return 0;
	if (stopped)
		return -1;
	worker = frr_pthread_new(NULL, "FlowSpec iptables worker", "zebra_fspec");
	if (frr_pthread_run(worker, NULL)) {
		frr_pthread_destroy(worker);
		worker = NULL;
		return -1;
	}
	frr_pthread_wait_running(worker);
	event_add_timer_msec(zrouter.master, dispatch_pending_job, NULL, 10, &timer);
	return 0;
}

void zebra_flowspec_read(struct zserv *client, struct stream *msg, bool withdraw)
{
	uint64_t request;
	uint16_t nlri_len, ecommunity_len, count;
	const uint8_t *data;
	const char *interfaces;
	size_t data_len;
	struct desired *d;

	STREAM_GETQ(msg, request);
	STREAM_GETW(msg, nlri_len);
	STREAM_GETW(msg, ecommunity_len);
	STREAM_GETW(msg, count);
	data_len = (size_t)nlri_len + ecommunity_len;
	if (!request || !nlri_len || nlri_len > FSC_NLRI_MAX || ecommunity_len > FSC_ECOM_MAX ||
	    count > FSC_IFACE_MAX || ecommunity_len % 8 ||
	    (withdraw ? ecommunity_len != 0 || count != 0 : ecommunity_len == 0) ||
	    STREAM_READABLE(msg) != data_len + count * FSC_IFACE_LEN)
		goto stream_failure;

	data = STREAM_DATA(msg) + stream_get_getp(msg);
	interfaces = (const char *)data + data_len;
	for (uint16_t i = 0; i < count; i++) {
		const char *name = interfaces + i * FSC_IFACE_LEN;
		size_t len = strnlen(name, FSC_IFACE_LEN);

		if (!len || len == FSC_IFACE_LEN || name[len - 1] == '+' || strmatch(name, "!"))
			goto stream_failure;
	}

	/* One bgpd client owns this experimental kernel chain per Zebra. */
	if (stopped || (owner && owner != client) || zebra_flowspec_async_start()) {
		send_result(client, request, withdraw, FSC_PERMANENT, data, nlri_len);
		return;
	}
	owner = client;
	frr_each (flowspec_desired, &desired_rules, d)
		if (d->nlri_len == nlri_len && !memcmp(d->data, data, nlri_len))
			break;
	if (!d) {
		d = XCALLOC(MTYPE_TMP, sizeof(*d));
		d->nlri_len = nlri_len;
		flowspec_desired_add_tail(&desired_rules, d);
	}
	d->ecommunity_len = ecommunity_len;
	memcpy(d->data, data, data_len);
	d->scope.count = count;
	memcpy(d->scope.names, interfaces, count * FSC_IFACE_LEN);
	d->generation = ++sequence;
	d->request = request;
	d->withdraw = withdraw;
	d->dirty = true;
	if (!withdraw) {
		char id[FSC_ID_LEN];
		char name[sizeof(FSC_ID_PREFIX) + FSC_ID_LEN - 1];

		fsc_rule_id(id, data, nlri_len, data + nlri_len, ecommunity_len);
		snprintfrr(name, sizeof(name), FSC_ID_PREFIX "%s", id);
		if (d->iptable && !strmatch(d->iptable->ipset_name, name)) {
			if (d->iptable->content->installed) {
				zebra_pbr_content_unregister(&d->previous_iptable);
				d->previous_iptable = d->iptable;
				d->previous_iptable->content->installed = false;
				d->iptable = NULL;
			} else
				zebra_pbr_content_unregister(&d->iptable);
		}
		d->iptable = zebra_pbr_content_register(client, name, d->generation);
		if (d->iptable == d->previous_iptable)
			d->previous_iptable = NULL;
	} else if (d->iptable)
		d->iptable->content->installed = false;
	d->due = 0;
	d->failures = 0;
	return;

stream_failure:
	zlog_warn("Invalid FlowSpec Packet Content ZAPI request");
}

void zebra_flowspec_client_close(struct zserv *client)
{
	struct desired *d;

	if (client != owner)
		return;

	owner = NULL;
	frr_each (flowspec_desired, &desired_rules, d) {
		d->generation = ++sequence;
		d->request = 0;
		d->withdraw = true;
		d->ecommunity_len = 0;
		d->scope.count = 0;
		if (d->iptable)
			d->iptable->content->installed = false;
		d->dirty = true;
		d->due = 0;
		d->failures = 0;
	}
}

static void cleanup(struct event *event)
{
	zebra_flowspec_backend_close();
}

void zebra_flowspec_finish(void)
{
	if (stopped)
		return;
	stopped = true;
	event_cancel(&timer);
	if (worker) {
		/* FIFO cleanup follows any in-flight operation. Join before freeing
		 * job/record memory or cancelling the worker's completion event.
		 */
		event_add_event(worker->master, cleanup, NULL, 0, NULL);
		frr_pthread_stop(worker, NULL);
		event_cancel(&completion);
		event_cancel(&counter_completion);
		XFREE(MTYPE_TMP, counter_request);
		XFREE(MTYPE_TMP, active_job);
		frr_pthread_destroy(worker);
		worker = NULL;
	}
	for (struct desired *d = flowspec_desired_pop(&desired_rules); d;
	     d = flowspec_desired_pop(&desired_rules)) {
		zebra_pbr_content_unregister(&d->iptable);
		zebra_pbr_content_unregister(&d->previous_iptable);
		XFREE(MTYPE_TMP, d);
	}
}
