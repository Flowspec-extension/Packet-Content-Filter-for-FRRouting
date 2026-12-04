// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>
#include "printfrr.h"
#include <string.h>
#include "zebra/zebra_flowspec_queue.h"
static char *kernel[32];
static unsigned int count;
static int fail_insert, fail_delete;
static char *spec(const char *const argv[], unsigned int start)
{
	char text[32768];
	size_t used = 0;

	used += snprintfrr(text + used, sizeof(text) - used, "%s:", argv[4]);

	for (unsigned int i = start; argv[i]; i++) {
		int n = snprintfrr(text + used, sizeof(text) - used, "%s|", argv[i]);

		assert(n >= 0 && (size_t)n < sizeof(text) - used);

		used += n;
	}
	return strdup(text);
}
int fsc_test_run(const char *binary, const char *const argv[], int output)
{
	const char *op = argv[5];

	if (!strcmp(op, "-nvxL")) {
		dprintf(output, " 7 700 DROP udp /* match0x1234 */\n");
		dprintf(output, " 5 500 DROP udp /* match0x1234 */\n");
		dprintf(output, " 4 400 DROP udp /* match0x12345 */\n");
		return 0;
	}
	if (!strcmp(op, "-N"))

		return 0;
	if (!strcmp(op, "-F")) {
		for (unsigned int i = 0; i < count;) {
			if (!strncmp(kernel[i], argv[4], strlen(argv[4]))) {
				free(kernel[i]);
				kernel[i] = kernel[--count];
			} else
				i++;
		}
		return 0;
	}
	if (strcmp(argv[6], "FRR-FSCONTENT"))
		return 0; /* hook already present */
	char *key = spec(argv, !strcmp(op, "-I") ? 8 : 7);
	unsigned int index = 0;

	while (index < count && strcmp(kernel[index], key))

		index++;
	if (!strcmp(op, "-C")) {
		free(key);
		return index < count ? 0 : 1;
	}
	if (!strcmp(op, "-I")) {
		if (fail_insert > 0 && --fail_insert == 0) {
			free(key);
			return 4;
		}
		assert(count < 32);
		kernel[count++] = key;
		return 0;
	}
	if (!strcmp(op, "-D")) {
		free(key);
		if (fail_delete > 0 && --fail_delete == 0)
			return 4;
		assert(index < count);
		free(kernel[index]);
		kernel[index] = kernel[--count];
		return 0;
	}
	abort();
}
static struct fsc_job job = { .operation = FSC_INSTALL };
static const uint8_t nlri[] = { 3,    0x81, 17, 5, 0x91, 0x23, 0x28, 14,
				0x12, 0,    0,	2, 88,	 88,   255,  255 };
static const uint8_t deny[] = { 0x80, 6, 0, 0, 0, 0, 0, 0 };
static const uint8_t rate[] = { 0x80, 12, 0, 0, 0x42, 0xc8, 0, 0 };
static void setjob(const uint8_t *n, size_t len, const uint8_t *e)
{
	job.operation = FSC_INSTALL;
	job.nlri_len = len;
	job.ecommunity_len = 8;
	memcpy(job.data, n, len);
	memcpy(job.data + len, e, 8);
}
int main(void)
{
	uint64_t packets, bytes;

	assert(zebra_flowspec_backend_counters("match0x1234", false, &packets, &bytes));
	assert(packets == 12 && bytes == 1200);
	assert(!zebra_flowspec_backend_counters("match0x0000", false, &packets, &bytes));
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	setjob(nlri, sizeof(nlri), rate);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	/* Narrow an existing unrestricted rule, retain overlapping interface
	 * matches during replacement, then restore the unrestricted rule.
	 */
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	job.scope.count = 2;
	strlcpy(job.scope.names[0], "eth0", sizeof(job.scope.names[0]));
	strlcpy(job.scope.names[1], "eth1", sizeof(job.scope.names[1]));
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 2);
	assert(strstr(kernel[0], "-i|eth0|") && strstr(kernel[1], "-i|eth1|"));
	job.scope.count = 1;
	strlcpy(job.scope.names[0], "eth1", sizeof(job.scope.names[0]));
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(strstr(kernel[0], "-i|eth1|"));
	strlcpy(job.scope.names[0], "eth2", sizeof(job.scope.names[0]));
	fail_insert = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 0);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(strstr(kernel[0], "-i|eth2|"));
	job.scope.count = 0;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(!strstr(kernel[0], "-i|"));
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	/* Failed expansion AND failed rollback must remain withdrawable. */
	uint8_t port[] = { 5, 0x91, 0, 80 };

	setjob(port, sizeof(port), deny);

	fail_insert = 2;
	fail_delete = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 1);
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	/* Failed new update must not hide an older installed action. */
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
	setjob(nlri, sizeof(nlri), rate);
	fail_insert = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 1);
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	/* Permanent compile failure preserves old state until valid withdraw. */
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
	job.ecommunity_len = 0;
	assert(zebra_flowspec_backend_execute(&job) == FSC_PERMANENT && count == 1);
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
	zebra_flowspec_backend_close();
	assert(count == 0);
	puts("native lifecycle, partial install, failed rollback and superseding withdraw passed");
	return 0;
}
