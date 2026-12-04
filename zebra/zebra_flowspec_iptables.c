// SPDX-License-Identifier: GPL-2.0-or-later
/* In-daemon backend: no helper socket, Python runtime or extra service.
 * iptables and ip remain standard Linux userspace kernel interfaces.
 */
#include <zebra.h>
#include "zebra/zebra_flowspec_queue.h"

#ifdef __linux__
#include "printfrr.h"
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/capability.h>
#include "memory.h"
#include "typesafe.h"
#include "privs.h"
#include "json.h"
#include "log.h"
#include "libfrr.h"
#include "zebra/zebra_flowspec_compile.h"

extern struct zebra_privs_t zserv_privs;
PREDECL_DLIST(flowspec_installed);

struct installed {
	struct flowspec_installed_item list_item;
	uint16_t len;
	uint8_t nlri[FSC_NLRI_MAX];
	struct fsc_plan plan;
	struct fsc_scope scope;
};
DECLARE_DLIST(flowspec_installed, struct installed, list_item);

static struct flowspec_installed_head rules = INIT_DLIST(rules);
static bool initialized;

/* Drop every capability except NET_ADMIN/NET_RAW in the exec child. The parent
 * continues to use FRR's normal privilege raising/lowering interface.
 */
static int child_caps(void)
{
#ifdef __linux__
	struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct data[2] = { { 0 }, { 0 } };
	unsigned int slot = CAP_NET_ADMIN / 32;
	unsigned int bit = (1U << (CAP_NET_ADMIN % 32)) | (1U << (CAP_NET_RAW % 32));

	if (geteuid() == 0)
		return 0;
	if (syscall(SYS_capget, &h, data))
		return -1;
	if ((data[slot].permitted & bit) != bit)
		return -1;
	memset(data, 0, sizeof(data));
	data[slot].effective = data[slot].permitted = data[slot].inheritable = bit;
	if (syscall(SYS_capset, &h, data))
		return -1;
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0))
		return -1;
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_ADMIN, 0, 0))
		return -1;
	return prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0);
#else
	return -1;
#endif
}

static int run(const char *binary, const char *const argv[], int output)
{
	pid_t pid = -1, result;
	int status;

	frr_with_privs (&zserv_privs) {
		pid = fork();
		if (pid == 0) {
			/* Bound a misbehaving child and avoid inheriting signal handlers. */
			sigset_t empty;

			sigemptyset(&empty);

			sigprocmask(SIG_SETMASK, &empty, NULL);
			signal(SIGALRM, SIG_DFL);
			alarm(8);
			if (output != -1 && dup2(output, STDOUT_FILENO) == -1)
				_exit(126);
			if (child_caps())
				_exit(126);
			/* Do not allow exec'ed tools to inherit routing/VTY sockets. */
#ifdef SYS_close_range
			if (syscall(SYS_close_range, 3U, ~0U, 0) < 0)
#endif
				for (int fd = 3; fd < 65536; fd++)
					close(fd);
			execv(binary, (char *const *)argv);
			_exit(127);
		}
	}
	if (pid < 0)
		return -1;
	do {
		result = waitpid(pid, &status, 0);
	} while (result < 0 && errno == EINTR);
	return result == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int ipt(const char *table, const char *op, const char *chain, const struct fsc_spec *spec,
	       const char *ifname)
{
	const char *argv[FSC_MAX_ARGS + 12];
	unsigned int n = 0;

	argv[n++] = "/usr/sbin/iptables";

	argv[n++] = "-w";
	argv[n++] = "5";
	argv[n++] = "-t";
	argv[n++] = table;
	argv[n++] = op;
	argv[n++] = chain;
	if (!strcmp(op, "-I"))
		argv[n++] = "1";
	if (ifname) {
		argv[n++] = "-i";
		argv[n++] = ifname;
	}
	if (spec)
		for (unsigned int i = 0; i < spec->argc; i++)
			argv[n++] = spec->argv[i];
	argv[n] = NULL;
	int rc = run(argv[0], argv, -1);

	if (rc && !(rc == 1 && (!strcmp(op, "-C") || !strcmp(op, "-N"))))
		zlog_warn("FlowSpec iptables %s %s/%s failed: status %d", op, table, chain, rc);
	return rc;
}

bool zebra_flowspec_backend_counters(const char *name, bool redirect, uint64_t *packets,
				     uint64_t *bytes)
{
	const char *const argv[] = { "/usr/sbin/iptables", "-w", "5", "-t",
				     redirect ? "mangle" : "filter", "-nvxL", FSC_CHAIN, NULL };
	char comment[sizeof(FSC_ID_PREFIX "/*  */") + FSC_ID_LEN - 1];
	FILE *output = tmpfile();
	char *line = NULL;
	size_t size = 0;
	bool found = false;

	if (!output)
		return false;
	if (run(argv[0], argv, fileno(output)) != 0 || fseek(output, 0, SEEK_SET) != 0)
		goto done;

	snprintfrr(comment, sizeof(comment), "/* %s */", name);
	*packets = 0;
	*bytes = 0;
	while (getline(&line, &size, output) >= 0) {
		unsigned long long pkts, octets;

		if (!strstr(line, comment) ||
		    sscanf(line, "%llu %llu", &pkts, &octets) != 2)
			continue;
		*packets += pkts;
		*bytes += octets;
		found = true;
	}
	if (ferror(output))
		found = false;
done:
	free(line);
	fclose(output);
	return found;
}

static int initialize(void)
{
	static const char *const tables[] = { "filter", "mangle" };
	static const char *const hooks[] = { "FORWARD", "PREROUTING" };

	for (unsigned int i = 0; i < 2; i++) {
		struct fsc_spec jump = { 0 };
		int rc = ipt(tables[i], "-N", FSC_CHAIN, NULL, NULL);

		if (rc != 0 && rc != 1)
			return -1;
		/* Reconcile leftovers from a killed previous Zebra instance. This
		 * private chain is owned by exactly one Zebra per network namespace.
		 */
		if (ipt(tables[i], "-F", FSC_CHAIN, NULL, NULL))
			return -1;
		if (zebra_flowspec_add_arg(&jump, "-j") || zebra_flowspec_add_arg(&jump, FSC_CHAIN))
			return -1;
		rc = ipt(tables[i], "-C", hooks[i], &jump, NULL);
		if (rc != 0 && (rc != 1 || ipt(tables[i], "-I", hooks[i], &jump, NULL)))
			return -1;
	}
	initialized = true;
	return 0;
}

static int redirect(struct fsc_plan *plan)
{
	json_object *map, *item, *mark, *table;
	int64_t m, t;
	char path[PATH_MAX];

	snprintfrr(path, sizeof(path), "%s/flowspec-vpn-targets.json", frr_sysconfdir);

	map = json_object_from_file(path);
	if (!map)
		return -1;
	if (!json_object_object_get_ex(map, plan->target, &item) ||
	    !json_object_object_get_ex(item, "mark", &mark) ||
	    !json_object_object_get_ex(item, "table", &table) ||
	    !json_object_is_type(mark, json_type_int) ||
	    !json_object_is_type(table, json_type_int)) {
		json_object_put(map);
		return -1;
	}
	m = json_object_get_int64(mark);
	t = json_object_get_int64(table);
	if (m <= 0 || m > UINT32_MAX || t <= 0 || t > UINT32_MAX) {
		json_object_put(map);
		return -1;
	}
	for (unsigned int i = 0; i < plan->count; i++) {
		struct fsc_spec *s = &plan->spec[i];

		if (zebra_flowspec_add_arg(s, "-j") || zebra_flowspec_add_arg(s, "MARK") ||
		    zebra_flowspec_add_arg(s, "--set-mark") ||

		    zebra_flowspec_add_arg(s, "%" PRId64, m)) {
			json_object_put(map);
			return -1;
		}
	}
	/* fwmark->table bindings are provisioned by the operator. */
	json_object_put(map);
	return 0;
}

static int remove_plan(const struct fsc_plan *plan, const char *ifname)
{
	const char *table = plan->redirect ? "mangle" : "filter";

	for (unsigned int i = 0; i < plan->count; i++) {
		int rc = ipt(table, "-C", FSC_CHAIN, &plan->spec[i], ifname);

		if (rc == 1)
			continue;
		if (rc || ipt(table, "-D", FSC_CHAIN, &plan->spec[i], ifname))
			return -1;
	}
	return 0;
}

static int install_plan(const struct fsc_plan *plan, const char *ifname)
{
	const char *table = plan->redirect ? "mangle" : "filter";
	unsigned int done = 0;
	bool added[2] = { false, false };

	for (; done < plan->count; done++) {
		int rc = ipt(table, "-C", FSC_CHAIN, &plan->spec[done], ifname);

		if (rc == 0)
			continue;
		if (rc != 1 || ipt(table, "-I", FSC_CHAIN, &plan->spec[done], ifname))
			break;
		added[done] = true;
	}
	if (done == plan->count)
		return 0;
	/* All-or-nothing expansion (e.g. generic port -> TCP plus UDP). */
	for (unsigned int i = 0; i < done; i++)
		if (added[i])
			ipt(table, "-D", FSC_CHAIN, &plan->spec[i], ifname);
	return -1;
}

static bool scope_contains(const struct fsc_scope *scope, const char *ifname)
{
	if (!scope)
		return false;
	if (!ifname)
		return scope->count == 0;
	for (uint16_t i = 0; i < scope->count; i++)
		if (strmatch(scope->names[i], ifname))
			return true;
	return false;
}

static int remove_scoped_plan(const struct installed *entry, const struct fsc_scope *keep)
{
	if (!entry->scope.count)
		return scope_contains(keep, NULL) ? 0 : remove_plan(&entry->plan, NULL);

	for (uint16_t i = 0; i < entry->scope.count; i++) {
		const char *ifname = entry->scope.names[i];

		if (!scope_contains(keep, ifname) && remove_plan(&entry->plan, ifname))
			return -1;
	}
	return 0;
}

static int install_scoped_plan(const struct installed *entry)
{
	if (!entry->scope.count)
		return install_plan(&entry->plan, NULL);

	for (uint16_t i = 0; i < entry->scope.count; i++)
		if (install_plan(&entry->plan, entry->scope.names[i]))
			return -1;
	return 0;
}

static bool same_plan(const struct fsc_plan *a, const struct fsc_plan *b)
{
	if (a->redirect != b->redirect || a->count != b->count)
		return false;
	for (unsigned int i = 0; i < a->count; i++)
		if (a->spec[i].used != b->spec[i].used ||
		    memcmp(a->spec[i].text, b->spec[i].text, a->spec[i].used))
			return false;
	return true;
}

static bool same_nlri(const struct installed *r, const struct fsc_job *job)
{
	return r->len == job->nlri_len && !memcmp(r->nlri, job->data, job->nlri_len);
}

int zebra_flowspec_backend_execute(struct fsc_job *job)
{
	struct installed *entry = NULL, *r;
	char id[FSC_ID_LEN];
	int result = FSC_OK;

	if (job->operation != FSC_INSTALL && job->operation != FSC_REMOVE)
		return FSC_PERMANENT;
	if (job->operation == FSC_INSTALL) {
		entry = XCALLOC(MTYPE_TMP, sizeof(*entry));
		entry->len = job->nlri_len;
		entry->scope = job->scope;
		memcpy(entry->nlri, job->data, job->nlri_len);
		fsc_rule_id(id, job->data, job->nlri_len, job->data + job->nlri_len,
			    job->ecommunity_len);
		if (zebra_flowspec_compile(job->data, job->nlri_len, job->data + job->nlri_len,
					   job->ecommunity_len, id, &entry->plan)) {
			zlog_warn("FlowSpec IPv4 backend: unsupported match/action %s", id);
			XFREE(MTYPE_TMP, entry);
			return FSC_PERMANENT;
		}
		if (entry->plan.redirect && redirect(&entry->plan)) {
			XFREE(MTYPE_TMP, entry);
			return FSC_RETRY;
		}
		frr_each (flowspec_installed, &rules, r) {
			if (!same_nlri(r, job))
				continue;
			/* Remove obsolete interface matches before widening or retrying
			 * an install. Never keep an unrestricted match after narrowing.
			 */
			if (remove_scoped_plan(r, &entry->scope)) {
				XFREE(MTYPE_TMP, entry);
				return FSC_RETRY;
			}
		}
		frr_each (flowspec_installed, &rules, r) {
			if (same_nlri(r, job) && same_plan(&r->plan, &entry->plan) &&
			    r->scope.count == entry->scope.count &&
			    !memcmp(r->scope.names, entry->scope.names,
				    entry->scope.count * FSC_IFACE_LEN)) {
				XFREE(MTYPE_TMP, entry);
				entry = r;
				break;
			}
		}
		/* Retain partial installs so a newer update or withdraw can clean up. */
		if (!r)
			flowspec_installed_add_head(&rules, entry);
		if ((!initialized && initialize()) || install_scoped_plan(entry))
			return FSC_RETRY;
	}
	frr_each_safe (flowspec_installed, &rules, r) {
		if (r == entry || !same_nlri(r, job))
			continue;
		if (remove_scoped_plan(r, entry && same_plan(&r->plan, &entry->plan)
						  ? &entry->scope
						  : NULL)) {
			result = FSC_RETRY;
			continue;
		}
		flowspec_installed_del(&rules, r);
		XFREE(MTYPE_TMP, r);
	}
	if (entry)
		job->redirect = entry->plan.redirect;
	return result;
}

void zebra_flowspec_backend_close(void)
{
	struct installed *entry;

	for (entry = flowspec_installed_pop(&rules); entry;
	     entry = flowspec_installed_pop(&rules)) {
		if (remove_scoped_plan(entry, NULL))
			zlog_warn("FlowSpec backend cleanup failed");
		XFREE(MTYPE_TMP, entry);
	}
}

#else

bool zebra_flowspec_backend_counters(const char *name, bool redirect, uint64_t *packets,
				     uint64_t *bytes)
{
	return false;
}

int zebra_flowspec_backend_execute(struct fsc_job *job)
{
	(void)job;
	return FSC_PERMANENT;
}

void zebra_flowspec_backend_close(void)
{
}

#endif
