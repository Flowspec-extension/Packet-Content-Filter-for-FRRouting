// SPDX-License-Identifier: GPL-2.0-or-later
/* Link against the real async object and libfrr. Backend alone is simulated. */
#include <zebra.h>
#include <stdatomic.h>
#include "frr_pthread.h"
#include "libfrr.h"
#include "sigevent.h"
#include "zlog.h"
#include "zebra/zserv.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_flowspec_queue.h"
#include "zebra/zebra_pbr.h"

struct zebra_router zrouter;
static struct zebra_pbr_iptable *registered[4];

struct zebra_pbr_iptable *zebra_pbr_content_register(struct zserv *client, const char *name,
						     uint64_t generation)
{
	for (size_t i = 0; i < array_size(registered); i++) {
		struct zebra_pbr_iptable *entry = registered[i];

		if (entry && !strmatch(entry->ipset_name, name))
			continue;
		if (!entry) {
			entry = calloc(1, sizeof(*entry));
			entry->content = calloc(1, sizeof(*entry->content));
			strlcpy(entry->ipset_name, name, sizeof(entry->ipset_name));
			registered[i] = entry;
		}
		entry->content->generation = generation;
		entry->content->installed = false;
		return entry;
	}
	abort();
}

void zebra_pbr_content_unregister(struct zebra_pbr_iptable **iptable)
{
	if (!*iptable)
		return;
	for (size_t i = 0; i < array_size(registered); i++) {
		if (registered[i] != *iptable)
			continue;
		free((*iptable)->content);
		free(*iptable);
		registered[i] = NULL;
		*iptable = NULL;
		return;
	}
	abort();
}

bool zebra_flowspec_backend_counters(const char *name, bool redirect, uint64_t *packets,
				     uint64_t *bytes)
{
	assert(!strncmp(name, FSC_ID_PREFIX, strlen(FSC_ID_PREFIX)));
	assert(!redirect);
	*packets = 7;
	*bytes = 700;
	return true;
}

static struct zserv client, other_client;
static uint64_t next_request;
static uint64_t last_request;
static unsigned int replies;
static uint8_t last_status;

int zserv_send_message(struct zserv *recipient, struct stream *msg)
{
	uint8_t proto;

	assert(recipient == &client || recipient == &other_client);
	assert(stream_get_endp(msg) == ZEBRA_HEADER_SIZE + 15);
	stream_set_getp(msg, ZEBRA_HEADER_SIZE);
	last_request = stream_getq(msg);
	assert(stream_getc(msg) <= 1);
	last_status = stream_getc(msg);
	assert(stream_getw(msg) == 3);
	assert(stream_getc(msg) == 3);
	assert(stream_getc(msg) == 0x81);
	proto = stream_getc(msg);
	assert(proto == 17 || proto == 6);
	assert(STREAM_READABLE(msg) == 0);
	stream_free(msg);
	replies++;
	return 0;
}

static pthread_t main_id;
static atomic_int calls, removes, closed, other_calls;
static atomic_bool release_job;
static uint64_t last_gen;
static int mode, ticks, phase;
static bool finished;
static atomic_llong first_ms, second_ms;
static uint8_t nlri[] = { 3, 0x81, 17 };
static const uint8_t ec[] = { 0x80, 6, 0, 0, 0, 0, 0, 0 };
static long long nowms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);

	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

int zebra_flowspec_backend_execute(struct fsc_job *job)
{
	assert(!pthread_equal(pthread_self(), main_id));
	if (mode == 8 && job->data[2] == 6) {
		atomic_fetch_add(&other_calls, 1);
		return FSC_OK;
	}
	assert(job->nlri_len == sizeof(nlri) && !memcmp(job->data, nlri, sizeof(nlri)));
	if (job->operation == FSC_REMOVE) {
		atomic_fetch_add(&removes, 1);
		return FSC_OK;
	}
	assert(job->ecommunity_len == 8 && job->data[job->nlri_len] == 0x80);
	if (mode == 9) {
		assert(job->scope.count == 1);
		assert(!strcmp(job->scope.names[0], "eth0"));
	} else {
		assert(job->scope.count == 0);
	}
	int n = atomic_fetch_add(&calls, 1) + 1;

	if (mode == 1 || mode == 4 || mode == 7) {
		if (n == 1)
			while (!atomic_load(&release_job))
				usleep(1000);
	}
	if (mode == 2 && n == 2)
		assert(job->generation > last_gen);
	last_gen = job->generation;
	if (mode == 3) {
		if (n == 1) {
			first_ms = nowms();
			return FSC_RETRY;
		}
		second_ms = nowms();
	}
	if ((mode == 4 && n == 1) || mode == 8)
		return FSC_RETRY;
	if (mode == 5 && n == 1)
		return FSC_PERMANENT;
	return FSC_OK;
}

void zebra_flowspec_backend_close(void)
{
	assert(!pthread_equal(pthread_self(), main_id));
	atomic_fetch_add(&closed, 1);
}

static void submit(struct zserv *sender, uint8_t *rule, bool withdraw, bool truncated)
{
	struct stream *msg = stream_new(64);

	stream_putq(msg, ++next_request);
	stream_putw(msg, sizeof(nlri));
	stream_putw(msg, withdraw ? 0 : sizeof(ec));
	stream_putw(msg, !withdraw && mode == 9 ? 1 : 0);
	stream_put(msg, rule, sizeof(nlri));
	if (!withdraw && !truncated)
		stream_put(msg, ec, sizeof(ec));
	if (!withdraw && mode == 9 && !truncated) {
		static const char iface[FSC_IFACE_LEN] = "eth0";

		stream_put(msg, iface, sizeof(iface));
	}
	zebra_flowspec_read(sender, msg, withdraw);
	stream_free(msg);
}

static void put(bool withdraw)
{
	submit(&client, nlri, withdraw, false);
}

static void *release_later(void *unused)
{
	usleep(50000);
	atomic_store(&release_job, true);
	return NULL;
}

static void tick(struct event *event)
{
	ticks++;
	assert(ticks < 900); /* under 9 seconds; no hung worker/test */
	int n = atomic_load(&calls), r = atomic_load(&removes);

	if (mode == 1 || mode == 4) {
		if (!phase && n == 1 && ticks > 20) {
			assert(ticks >= 20);
			put(true);
			atomic_store(&release_job, true);
			phase = 1;
		}
		if (phase && r == 1) {
			assert(n == 1);
			finished = true;
			return;
		}
	} else if (mode == 2) {
		if (!phase && n == 1) {
			put(true);
			phase = 1;
		} else if (phase == 1 && r == 1) {
			put(false);
			phase = 2;
		} else if (phase == 2 && n == 2) {
			finished = true;
			return;
		}
	} else if (mode == 3 && n == 2 && atomic_load(&second_ms) != 0) {
		assert(second_ms - first_ms >= 900);
		assert(ticks > 80);
		finished = true;
		return;
	} else if (mode == 5) {
		if (!phase && ticks > 150) {
			assert(n == 1);
			put(false);
			phase = 1;
		}
		if (phase && n == 2) {
			finished = true;
			return;
		}
	} else if (mode == 6) {
		if (!phase && n == 1 && replies == 1) {
			assert(last_request == next_request && last_status == FSC_OK);
			submit(&other_client, nlri, false, false);
			assert(replies == 2 && last_status == FSC_PERMANENT);
			zebra_flowspec_client_close(&client);
			phase = 1;
		} else if (phase == 1 && r == 1 && ticks > 20) {
			assert(replies == 2);
			submit(&other_client, nlri, false, false);
			phase = 2;
		} else if (phase == 2 && n == 2 && replies == 3) {
			finished = true;
			return;
		}
	} else if (mode == 9 && n == 1 && replies == 1) {
		assert(last_request == next_request && last_status == FSC_OK);
		assert(registered[0] && registered[0]->content->installed);
		if (!phase) {
			assert(!registered[0]->content->counters_valid);
			zebra_flowspec_request_counters(registered[0]);
			phase = 1;
		} else if (registered[0]->content->counters_valid) {
			assert(registered[0]->content->packets == 7);
			assert(registered[0]->content->bytes == 700);
			finished = true;
			return;
		}
	} else if (mode == 8 && atomic_load(&other_calls) == 1) {
		assert(n == 1 && ticks < 50);
		finished = true;
		return;
	} else if (mode == 7 && n == 1) {
		pthread_t thread;

		pthread_create(&thread, NULL, release_later, NULL);

		zebra_flowspec_finish();
		pthread_join(thread, NULL);
		assert(atomic_load(&closed) == 1);
		finished = true;
		return;
	}
	event_add_timer_msec(zrouter.master, tick, NULL, 10, NULL);
}

int main(int argc, char **argv)
{
	assert(argc == 2);
	mode = atoi(argv[1]);
	main_id = pthread_self();
	zlog_aux_init("flowspec-test", LOG_WARNING);
	zrouter.master = event_master_create("flowspec-test");
	signal_init(zrouter.master, 0, NULL);
	frr_pthread_init();
	frr_is_after_fork = true;
	if (mode == 9)
		submit(&other_client, nlri, false, true);
	put(false);
	if (mode == 2) {
		put(false);
		put(true);
		put(false);
	}
	if (mode == 8) {
		uint8_t other[] = { 3, 0x81, 6 };

		submit(&client, other, false, false);
	}
	/* The request data is copied before the ZAPI input stream is freed. */
	event_add_timer_msec(zrouter.master, tick, NULL, 10, NULL);
	struct event event;

	while (!finished && event_fetch(zrouter.master, &event))
		event_call(&event);
	zebra_flowspec_finish();
	assert(finished && atomic_load(&closed) == 1);
	for (size_t i = 0; i < array_size(registered); i++)
		assert(registered[i] == NULL);
	frr_pthread_finish();
	event_master_free(zrouter.master);
	printf("scenario %d passed; event loop ticks=%d, installs=%d, withdrawals=%d\n", mode,
	       ticks, atomic_load(&calls), atomic_load(&removes));
	return 0;
}
