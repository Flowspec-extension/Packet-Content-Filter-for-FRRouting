// SPDX-License-Identifier: GPL-2.0-or-later
/* In-daemon backend: no helper socket, Python runtime or extra service.
 * iptables and ip remain standard Linux userspace kernel interfaces.
 */
#include <zebra.h>
#include "zebra/zebra_flowspec_queue.h"

#ifdef __linux__
#include "printfrr.h"
#include <fcntl.h>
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
#include "zebra/zebra_pbr.h"

PREDECL_DLIST(flowspec_installed);

struct installed {
	struct flowspec_installed_item list_item;
	uint16_t len;
	char id[FSC_ID_LEN];
	uint8_t nlri[FSC_NLRI_MAX];
	struct fsc_plan plan;
	struct fsc_scope scope;
};
DECLARE_DLIST(flowspec_installed, struct installed, list_item);

static struct flowspec_installed_head rules = INIT_DLIST(rules);
static bool initialized;

#ifdef FSC_TEST_BACKEND
#include "tests/flowspec-content/test_native_lifecycle.h"

#define run		      fsc_test_run
#define json_object_from_file fsc_test_json_from_file
#else
extern struct zebra_privs_t zserv_privs;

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
			if (output == -1)
				output = open("/dev/null", O_WRONLY);
			if (output == -1 || dup2(output, STDOUT_FILENO) == -1)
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

#endif

static int ipt(const char *table, const char *op, const char *chain, const char *const *args,
	       const char *ifname, unsigned int position)
{
	const char *argv[FSC_MAX_ARGS + 12];
	char position_text[16];
	unsigned int n = 0;

	argv[n++] = "/usr/sbin/iptables";

	argv[n++] = "-w";
	argv[n++] = "5";
	argv[n++] = "-t";
	argv[n++] = table;
	argv[n++] = op;
	argv[n++] = chain;
	if (position) {
		snprintfrr(position_text, sizeof(position_text), "%u", position);
		argv[n++] = position_text;
	}
	if (ifname) {
		argv[n++] = "-i";
		argv[n++] = ifname;
	}
	if (args)
		for (unsigned int i = 0; args[i]; i++)
			argv[n++] = args[i];
	argv[n] = NULL;
	int rc = run(argv[0], argv, -1);

	if (rc && !(rc == 1 && (!strcmp(op, "-C") || !strcmp(op, "-N") || !strcmp(op, "-S"))))
		zlog_warn("FlowSpec iptables %s %s/%s failed: status %d", op, table, chain, rc);
	return rc;
}

static void action_chain_name(char *chain, size_t size, const char *id)
{
	snprintfrr(chain, size, FSC_ACTION_PREFIX "%s", id);
}

static bool is_rule_id(const char *id)
{
	return strlen(id) == FSC_ID_LEN - 1 && strspn(id, "0123456789abcdef") == FSC_ID_LEN - 1;
}

bool zebra_flowspec_backend_counters(const char *name, uint64_t *packets, uint64_t *bytes)
{
	char comment[sizeof("/* " FSC_ID_PREFIX " */") + FSC_ID_LEN - 1];
	const char *const argv[] = {
		"/usr/sbin/iptables", "-w", "5", "-t", "mangle", "-nvxL", FSC_CHAIN, NULL
	};
	const size_t prefix_len = sizeof(FSC_ID_PREFIX) - 1;
	FILE *output;
	char *line = NULL;
	size_t size = 0;
	bool found = false;

	if (strncmp(name, FSC_ID_PREFIX, prefix_len) || !is_rule_id(name + prefix_len))
		return false;
	snprintfrr(comment, sizeof(comment), "/* %s */", name);
	output = tmpfile();
	if (!output)
		return false;
	if (run(argv[0], argv, fileno(output)) || fseek(output, 0, SEEK_SET))
		goto done;

	*packets = 0;
	*bytes = 0;
	while (getline(&line, &size, output) >= 0) {
		unsigned long long pkts, octets;

		if (!strstr(line, comment) || sscanf(line, "%llu %llu", &pkts, &octets) != 2)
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

static int remove_action_chain(const char *chain)
{
	if (ipt("mangle", "-F", chain, NULL, NULL, 0))
		return -1;
	return ipt("mangle", "-X", chain, NULL, NULL, 0);
}

static int cleanup_action_chains(void)
{
	const char *const argv[] = { "/usr/sbin/iptables", "-w", "5", "-t", "mangle", "-S", NULL };
	static const char prefix[] = "-N " FSC_ACTION_PREFIX;
	FILE *output = tmpfile();
	char *line = NULL;
	size_t size = 0;
	int result = -1;

	if (!output)
		return -1;
	if (run(argv[0], argv, fileno(output)) || fseek(output, 0, SEEK_SET))
		goto done;
	while (getline(&line, &size, output) >= 0) {
		if (strncmp(line, prefix, sizeof(prefix) - 1))
			continue;
		line[strcspn(line, "\n")] = '\0';
		if (is_rule_id(line + sizeof(prefix) - 1) && remove_action_chain(line + 3))
			goto done;
	}
	result = ferror(output) ? -1 : 0;
done:
	free(line);
	fclose(output);
	return result;
}

static int initialize(void)
{
	const char *const jump[] = { "-j", FSC_CHAIN, NULL };
	int rc;

	rc = ipt("mangle", "-N", FSC_CHAIN, NULL, NULL, 0);
	if (rc != 0 && rc != 1)
		return -1;
	/* Reconcile the private chains before installing any current rules. */
	if (ipt("mangle", "-F", FSC_CHAIN, NULL, NULL, 0) || cleanup_action_chains())
		return -1;
	rc = ipt("mangle", "-C", "PREROUTING", jump, NULL, 0);
	if (rc != 0 && (rc != 1 || ipt("mangle", "-I", "PREROUTING", jump, NULL, 1)))
		return -1;
	initialized = true;
	return 0;
}

static int append_mark(struct fsc_plan *plan, uint32_t mark)
{
	for (unsigned int i = 0; i < plan->count; i++) {
		struct fsc_spec *s = &plan->spec[i];

		if (zebra_flowspec_add_arg(s, "-j") || zebra_flowspec_add_arg(s, "MARK") ||
		    zebra_flowspec_add_arg(s, "--set-mark") ||
		    zebra_flowspec_add_arg(s, "%u", mark))
			return -1;
	}
	return 0;
}

static int redirect_by_mapping(struct fsc_plan *plan)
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
	json_object_put(map);
	if (m <= 0 || m > UINT32_MAX || t <= 0 || t > UINT32_MAX)
		return -1;
	return append_mark(plan, m);
}

static int ipt_match(const char *op, const struct fsc_spec *spec, const char *chain,
		     const char *ifname, unsigned int position)
{
	const char *args[FSC_MAX_ARGS + 2];
	unsigned int count = spec->action_start;

	memcpy(args, spec->argv, count * sizeof(*args));
	/* The action chain returns to PREROUTING, past the FlowSpec jump. */
	args[count++] = "-g";
	args[count++] = chain;
	args[count] = NULL;
	return ipt("mangle", op, FSC_CHAIN, args, ifname, position);
}

static int install_action_rule(const char *chain, const char *const *args)
{
	int rc = ipt("mangle", "-C", chain, args, NULL, 0);

	return rc != 1 ? rc : ipt("mangle", "-A", chain, args, NULL, 0);
}

static int install_action(const struct installed *entry)
{
	const struct fsc_spec *spec = &entry->plan.spec[0];
	char chain[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];
	const char *const *args = (const char *const *)spec->argv + spec->action_start;
	int rc;

	action_chain_name(chain, sizeof(chain), entry->id);
	rc = ipt("mangle", "-N", chain, NULL, NULL, 0);
	if (rc != 0 && rc != 1)
		return -1;
	if (entry->plan.dscp >= 0) {
		char value[4];
		const char *const marking[] = { "-j", "DSCP", "--set-dscp", value, NULL };

		snprintfrr(value, sizeof(value), "%d", entry->plan.dscp);
		if (install_action_rule(chain, marking))
			return -1;
	}
	return *args ? install_action_rule(chain, args) : 0;
}

static int remove_plan(const struct installed *entry, const char *ifname)
{
	char chain[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];

	action_chain_name(chain, sizeof(chain), entry->id);
	for (unsigned int i = 0; i < entry->plan.count; i++) {
		const struct fsc_spec *spec = &entry->plan.spec[i];
		int rc = ipt_match("-C", spec, chain, ifname, 0);

		if (rc == 1)
			continue;
		if (rc || ipt_match("-D", spec, chain, ifname, 0))
			return -1;
	}
	return 0;
}

static int remove_unused_action(const struct installed *entry)
{
	char chain[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];
	struct installed *r;
	int rc;

	frr_each (flowspec_installed, &rules, r) {
		if (r == entry)
			continue;
		if (strmatch(r->id, entry->id))
			return 0;
	}

	action_chain_name(chain, sizeof(chain), entry->id);
	rc = ipt("mangle", "-S", chain, NULL, NULL, 0);
	if (rc != 1 && (rc || remove_action_chain(chain)))
		return -1;
	return 0;
}

static bool has_precedence(const struct installed *a, const struct installed *b)
{
	return zebra_flowspec_nlri_cmp(a->nlri, a->len, b->nlri, b->len) < 0;
}

static unsigned int install_position(const struct installed *entry)
{
	const char *const argv[] = {
		"/usr/sbin/iptables", "-w", "5", "-t", "mangle", "-nvxL", FSC_CHAIN,
		"--line-numbers",     NULL
	};
	FILE *output = tmpfile();
	char *line = NULL;
	size_t size = 0;
	unsigned int position = 0;

	if (!output)
		return 0;
	if (run(argv[0], argv, fileno(output)) || fseek(output, 0, SEEK_SET))
		goto done;

	position = 1;
	/* Read actual positions since a previous attempt may be partially installed. */
	while (getline(&line, &size, output) >= 0) {
		const char *id = strstr(line, "/* " FSC_ID_PREFIX);
		struct installed *r;
		unsigned int number;

		if (sscanf(line, "%u", &number) != 1)
			continue;
		position = number + 1;
		if (!id)
			continue;
		id += strlen("/* " FSC_ID_PREFIX);
		frr_each (flowspec_installed, &rules, r) {
			if (!strncmp(id, r->id, FSC_ID_LEN - 1))
				break;
		}
		if (r && has_precedence(entry, r)) {
			position = number;
			break;
		}
	}
	if (ferror(output))
		position = 0;
done:
	free(line);
	fclose(output);
	return position;
}

static int install_plan(const struct installed *entry, const char *ifname, unsigned int *position)
{
	const struct fsc_plan *plan = &entry->plan;
	char chain[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];
	const unsigned int count = plan->count;
	unsigned int done = 0;
	bool added[array_size(plan->spec)] = {};

	if (count > array_size(added))
		return -1;
	action_chain_name(chain, sizeof(chain), entry->id);
	for (; done < count; done++) {
		int rc = ipt_match("-C", &plan->spec[done], chain, ifname, 0);

		if (rc == 0)
			continue;
		if (rc != 1 || ipt_match("-I", &plan->spec[done], chain, ifname, *position))
			break;
		(*position)++;
		added[done] = true;
	}
	if (done == count)
		return 0;
	/* All-or-nothing expansion (e.g. generic port -> TCP plus UDP). */
	for (unsigned int i = 0; i < done; i++)
		if (added[i])
			ipt_match("-D", &plan->spec[i], chain, ifname, 0);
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
		return scope_contains(keep, NULL) ? 0 : remove_plan(entry, NULL);

	for (uint16_t i = 0; i < entry->scope.count; i++) {
		const char *ifname = entry->scope.names[i];

		if (!scope_contains(keep, ifname) && remove_plan(entry, ifname))
			return -1;
	}
	return 0;
}

static int install_scoped_plan(const struct installed *entry)
{
	unsigned int position = install_position(entry);

	if (!position)
		return -1;
	if (!entry->scope.count)
		return install_plan(entry, NULL, &position);

	for (uint16_t i = 0; i < entry->scope.count; i++)
		if (install_plan(entry, entry->scope.names[i], &position))
			return -1;
	return 0;
}

static bool same_plan(const struct fsc_plan *a, const struct fsc_plan *b)
{
	if (a->redirect != b->redirect || a->count != b->count || a->dscp != b->dscp)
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

static int apply_job(struct fsc_job *job)
{
	struct installed *entry = NULL, *r;
	int result = FSC_OK;

	if (job->operation != FSC_INSTALL && job->operation != FSC_REMOVE)
		return FSC_PERMANENT;
	if (job->operation == FSC_INSTALL) {
		entry = XCALLOC(MTYPE_TMP, sizeof(*entry));
		entry->len = job->nlri_len;
		entry->scope = job->scope;
		memcpy(entry->nlri, job->data, job->nlri_len);
		fsc_rule_id_with_table(entry->id, job->data, job->nlri_len,
				       job->data + job->nlri_len, job->ecommunity_len,
				       job->target_vrf_table);
		if (zebra_flowspec_compile(job->data, job->nlri_len, job->data + job->nlri_len,
					   job->ecommunity_len, entry->id, &entry->plan)) {
			zlog_warn("FlowSpec IPv4 backend: unsupported match/action %s", entry->id);
			XFREE(MTYPE_TMP, entry);
			return FSC_PERMANENT;
		}
		if (entry->plan.redirect) {
			if (!entry->plan.target[0] || job->target_vrf_table) {
				if (!job->redirect_mark || !job->redirect_ready ||
				    append_mark(&entry->plan, job->redirect_mark)) {
					XFREE(MTYPE_TMP, entry);
					return FSC_RETRY;
				}
			} else if (redirect_by_mapping(&entry->plan)) {
				XFREE(MTYPE_TMP, entry);
				return FSC_RETRY;
			}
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
		if ((!initialized && initialize()) || install_action(entry) ||
		    install_scoped_plan(entry))
			return FSC_RETRY;
	}
	frr_each_safe (flowspec_installed, &rules, r) {
		if (r == entry || !same_nlri(r, job))
			continue;
		if (remove_scoped_plan(r, entry && same_plan(&r->plan, &entry->plan) ? &entry->scope
										     : NULL) ||
		    remove_unused_action(r)) {
			result = FSC_RETRY;
			continue;
		}
		flowspec_installed_del(&rules, r);
		XFREE(MTYPE_TMP, r);
	}
	return result;
}

static int flowspec_iptable_update(int cmd, struct zebra_pbr_iptable *iptable)
{
	struct fsc_job *job = iptable->content ? iptable->content->job : NULL;

	if (!job || cmd != (job->operation == FSC_INSTALL))
		return 0;

	/* Preserve retry vs permanent failure for the worker completion path. */
	job->result = apply_job(job);
	return job->result == FSC_OK;
}

void zebra_flowspec_backend_init(void)
{
	hook_register_prio(zebra_pbr_iptable_update, 0, flowspec_iptable_update);
}

int zebra_flowspec_backend_execute(struct fsc_job *job)
{
	struct zebra_pbr_packet_content content = { .job = job };
	struct zebra_pbr_iptable iptable = { .family = AF_INET, .content = &content };

	job->result = FSC_PERMANENT;
	zebra_pbr_update_iptable(job->operation == FSC_INSTALL, &iptable);
	return job->result;
}

void zebra_flowspec_backend_close(void)
{
	struct installed *entry;

	for (entry = flowspec_installed_pop(&rules); entry;
	     entry = flowspec_installed_pop(&rules)) {
		if (remove_scoped_plan(entry, NULL) || remove_unused_action(entry))
			zlog_warn("FlowSpec backend cleanup failed");
		XFREE(MTYPE_TMP, entry);
	}
}

#else

void zebra_flowspec_backend_init(void)
{
}

bool zebra_flowspec_backend_counters(const char *name, uint64_t *packets, uint64_t *bytes)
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
