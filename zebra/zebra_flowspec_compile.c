// SPDX-License-Identifier: GPL-2.0-or-later
/* IPv4 FlowSpec compiler. Keep the wire parser free of daemon/kernel state. */
#include <zebra.h>
#include "printfrr.h"
#include "zapi_flowspec.h"
#include "zebra_flowspec_compile.h"
#include <arpa/inet.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

struct range {
	bool set;
	unsigned int lo, hi;
};
struct rule {
	char src[32], dst[32];
	struct range num[13];
	bool flags, fragment, payload;
	uint8_t flag_op, flag_val, frag_op, frag_val, otype, size;
	uint16_t offset;
	const uint8_t *content, *mask;
};

int zebra_flowspec_add_arg(struct fsc_spec *s, const char *format, ...)
{
	va_list ap;
	ssize_t n;

	if (s->argc + 1 >= FSC_MAX_ARGS || s->used >= sizeof(s->text))
		return -1;
	va_start(ap, format);
	n = vsnprintfrr(s->text + s->used, sizeof(s->text) - s->used, format, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= sizeof(s->text) - s->used)
		return -1;
	s->argv[s->argc++] = s->text + s->used;
	s->used += n + 1;
	s->argv[s->argc] = NULL;
	return 0;
}

static int parse(const uint8_t *p, size_t len, struct rule *r)
{
	size_t pos = 0;
	unsigned int previous = 0;

	memset(r, 0, sizeof(*r));

	while (pos < len) {
		unsigned int kind = p[pos++], maximum;

		if (kind <= previous || kind > 14 || kind == 13)
			return -1;
		previous = kind;
		if (kind == 1 || kind == 2) {
			uint8_t ip[4] = { 0 };
			char address[INET_ADDRSTRLEN];
			unsigned int bits, bytes;

			if (pos == len)
				return -1;
			bits = p[pos++];
			bytes = (bits + 7) / 8;
			if (bits > 32 || bytes > len - pos)
				return -1;
			memcpy(ip, p + pos, bytes);
			pos += bytes;
			if (bytes && bits % 8)
				ip[bytes - 1] &= 0xff << (8 - bits % 8);
			if (!inet_ntop(AF_INET, ip, address, sizeof(address)))
				return -1;
			snprintfrr(kind == 1 ? r->dst : r->src, sizeof(r->dst), "%s/%u", address,
				   bits);
			continue;
		}
		if (kind == 14) {
			unsigned int n;
			bool any = false;

			if (len - pos < 4)
				return -1;
			r->otype = p[pos] & 15;
			r->offset = (p[pos + 1] << 8) | p[pos + 2];
			r->size = p[pos + 3];
			n = 4 + 2 * r->size;
			if ((p[pos] >> 4) != 1 || r->otype > 3 || !r->size || n > len - pos)
				return -1;
			r->content = p + pos + 4;
			r->mask = r->content + r->size;
			for (unsigned int i = 0; i < r->size; i++)
				any |= r->mask[i] != 0;
			if (!any)
				return -1;
			r->payload = true;
			pos += n;
			continue;
		}
		maximum = (kind == 4 || kind == 5 || kind == 6 || kind == 10) ? 65535
			  : kind == 11					      ? 63
									      : 255;
		struct range *v = &r->num[kind];
		unsigned int index = 0;

		v->set = true;

		v->lo = 0;
		v->hi = maximum;
		for (;;) {
			uint8_t op;
			unsigned int n, lo = 0, hi = maximum;
			uint64_t value = 0;

			if (pos == len)
				return -1;
			op = p[pos++];
			n = 1U << ((op >> 4) & 3);
			if (n > len - pos)
				return -1;
			for (unsigned int i = 0; i < n; i++)
				value = (value << 8) | p[pos++];
			if (value > maximum)
				return -1;
			if (kind == 9 || kind == 12) {
				if (index || !(op & 0x80) || (op & 0x4c))
					return -1;
				if (kind == 9) {
					r->flags = true;
					r->flag_op = op;
					r->flag_val = value;
				} else {
					r->fragment = true;
					r->frag_op = op;
					r->frag_val = value;
				}
				break;
			}
			if ((op & 8) || !!(op & 0x40) != (index > 0))
				return -1;
			switch (op & 7) {
			case 1:
				lo = hi = value;
				break;
			case 2:
				if (value == maximum)
					return -1;
				lo = value + 1;
				break;
			case 3:
				lo = value;
				break;
			case 4:
				if (!value)
					return -1;
				hi = value - 1;
				break;
			case 5:
				hi = value;
				break;
			case 7:
				break;
			default:
				return -1;
			}
			if (lo > v->lo)
				v->lo = lo;
			if (hi < v->hi)
				v->hi = hi;
			if (v->lo > v->hi)
				return -1;
			index++;
			if (op & 0x80)
				break;
		}
	}
	return previous ? 0 : -1;
}

static bool includes(struct range v, unsigned int n)
{
	return !v.set || (v.lo <= n && n <= v.hi);
}

static int range_arg(struct fsc_spec *s, struct range v)
{
	return v.lo == v.hi ? zebra_flowspec_add_arg(s, "%u", v.lo)
			    : zebra_flowspec_add_arg(s, "%u:%u", v.lo, v.hi);
}

static int add_u32_match(struct fsc_spec *s, const char *location, struct range v)
{
	if (zebra_flowspec_add_arg(s, "-m"))
		return -1;
	if (zebra_flowspec_add_arg(s, "u32"))
		return -1;
	if (zebra_flowspec_add_arg(s, "--u32"))
		return -1;
	if (v.lo == v.hi) {
		if (zebra_flowspec_add_arg(s, "%s=%u", location, v.lo))
			return -1;
	} else {
		if (zebra_flowspec_add_arg(s, "%s=%u:%u", location, v.lo, v.hi))
			return -1;
	}
	return 0;
}

static int append_bpf_instruction(char *code, size_t size, size_t *used, unsigned int *count,
				  unsigned int opcode, unsigned int jt, unsigned int jf,
				  unsigned int value)
{
	ssize_t written;

	written = snprintfrr(code + *used, size - *used, ",%u %u %u %u", opcode, jt, jf, value);
	if (written < 0 || (size_t)written >= size - *used)
		return -1;
	*used += written;
	(*count)++;
	return 0;
}

/* xt_bpf reads the IPv4 network header. Local rejects keep jt/jf within 8 bits. */
static int payload_one(struct fsc_spec *s, const struct rule *r, unsigned int start,
		       unsigned int end)
{
	char code[24576];
	size_t used = 0;
	unsigned int count = 0, load = 0x30, base = r->offset;

	if (r->otype) {
		{
			if (append_bpf_instruction(code, sizeof(code), &used, &count, 0xb1, 0, 0,
						   0))
				return -1;
		}
		load = 0x50;
		if (r->otype == 2)
			base += 8;
		if (r->otype == 3) {
			{
				if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x50,
							   0, 0, 12))
					return -1;
			}
			if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x54, 0, 0,
						   0xf0))
				return -1;
			if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x74, 0, 0,
						   2))
				return -1;
			if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x02, 0, 0,
						   0))
				return -1;
			if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x87, 0, 0,
						   0))
				return -1;
			if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x61, 0, 0,
						   0))
				return -1;
			if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x0c, 0, 0,
						   0))
				return -1;
			if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x07, 0, 0,
						   0))
				return -1;
		}
	}
	for (unsigned int i = start; i < end; i++) {
		if (!r->mask[i])
			continue;
		if (append_bpf_instruction(code, sizeof(code), &used, &count, load, 0, 0, base + i))
			return -1;
		if (r->mask[i] != 255) {
			if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x54, 0, 0,
						   r->mask[i]))
				return -1;
		}
		if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x15, 1, 0,
					   r->content[i] & r->mask[i]))
			return -1;
		if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x06, 0, 0, 0))
			return -1;
	}
	if (append_bpf_instruction(code, sizeof(code), &used, &count, 0x06, 0, 0, UINT32_MAX))
		return -1;
	if (zebra_flowspec_add_arg(s, "-m"))
		return -1;
	if (zebra_flowspec_add_arg(s, "bpf"))
		return -1;
	if (zebra_flowspec_add_arg(s, "--bytecode"))
		return -1;
	if (zebra_flowspec_add_arg(s, "%u%s", count, code))
		return -1;
	return 0;
}

static int payload(struct fsc_spec *s, const struct rule *r)
{
	/* xt_bpf's inline program ABI permits only 64 instructions per match.
	 * AND several bounded matches inside one iptables rule.
	 */
	for (unsigned int start = 0; start < r->size; start += 12) {
		unsigned int end = start + 12 < r->size ? start + 12 : r->size;
		bool any = false;

		for (unsigned int i = start; i < end; i++)
			any |= r->mask[i] != 0;
		if (any && payload_one(s, r, start, end))
			return -1;
	}
	return 0;
}

static int matches(struct fsc_spec *s, const struct rule *r, int proto)
{
	if (r->src[0]) {
		{
			if (zebra_flowspec_add_arg(s, "-s"))
				return -1;
		}
		if (zebra_flowspec_add_arg(s, "%s", r->src))
			return -1;
	}
	if (r->dst[0]) {
		{
			if (zebra_flowspec_add_arg(s, "-d"))
				return -1;
		}
		if (zebra_flowspec_add_arg(s, "%s", r->dst))
			return -1;
	}
	if (proto >= 0) {
		{
			if (zebra_flowspec_add_arg(s, "-p"))
				return -1;
		}
		if (zebra_flowspec_add_arg(s, "%d", proto))
			return -1;
	} else if (r->num[3].set && add_u32_match(s, "6&0xff", r->num[3]))
		return -1;
	for (unsigned int k = 4; k <= 6; k++) {
		if (!r->num[k].set)
			continue;
		if (proto != 6 && proto != 17)
			return -1;
		if (zebra_flowspec_add_arg(s, "-m"))
			return -1;
		if (zebra_flowspec_add_arg(s, "multiport"))
			return -1;
		if (zebra_flowspec_add_arg(s, "%s",
					   k == 4   ? "--ports"
					   : k == 5 ? "--dports"
						    : "--sports"))
			return -1;
		if (range_arg(s, r->num[k]))
			return -1;
	}
	if (r->num[7].set && add_u32_match(s, "0>>22&0x3c@0>>24&0xff", r->num[7]))
		return -1;
	if (r->num[8].set && add_u32_match(s, "0>>22&0x3c@0>>16&0xff", r->num[8]))
		return -1;
	if (r->flags) {
		/* RFC 8955 bitmask: MATCH means all selected bits, otherwise any.
		 * u32 accepts ranges, so test ANY using nonzero after masking.
		 */
		unsigned int val = r->flag_val;

		if (val > 255)
			return -1;
		if (zebra_flowspec_add_arg(s, "-m"))
			return -1;
		if (zebra_flowspec_add_arg(s, "u32"))
			return -1;
		if (r->flag_op & 2) {
			if (zebra_flowspec_add_arg(s, "!"))
				return -1;
		}
		if (zebra_flowspec_add_arg(s, "--u32"))
			return -1;
		if (r->flag_op & 1) {
			if (zebra_flowspec_add_arg(s, "0>>22&0x3c@12>>16&%u=%u", val, val))
				return -1;
		} else {
			if (zebra_flowspec_add_arg(s, "0>>22&0x3c@12>>16&%u=1:255", val))
				return -1;
		}
	}
	if (r->num[10].set) {
		{
			if (zebra_flowspec_add_arg(s, "-m"))
				return -1;
		}
		if (zebra_flowspec_add_arg(s, "length"))
			return -1;
		if (zebra_flowspec_add_arg(s, "--length"))
			return -1;
		if (range_arg(s, r->num[10]))
			return -1;
	}
	if (r->num[11].set && add_u32_match(s, "0>>16&0xfc>>2", r->num[11]))
		return -1;
	if (r->fragment) {
		const char *test;

		switch (r->frag_val) {
		case 1:
			test = "4&0x4000=0x4000";
			break;
		case 2:
			test = "4&0x3fff=1:0x3fff";
			break;
		case 4:
			test = "4&0x3fff=0x2000";
			break;
		case 8:
			test = "4&0x3fff=1:0x1fff";
			break;
		default:
			return -1;
		}
		if (zebra_flowspec_add_arg(s, "-m"))
			return -1;
		if (zebra_flowspec_add_arg(s, "u32"))
			return -1;
		if (r->frag_op & 2) {
			if (zebra_flowspec_add_arg(s, "!"))
				return -1;
		}
		if (zebra_flowspec_add_arg(s, "--u32"))
			return -1;
		if (zebra_flowspec_add_arg(s, "%s", test))
			return -1;
	}
	/* Transport-relative tests cannot inspect non-initial fragments. */
	if ((r->payload && r->otype) || r->num[7].set || r->num[8].set || r->flags) {
		struct range zero = { .set = true, .lo = 0, .hi = 0 };

		if (add_u32_match(s, "4&0x1fff", zero))
			return -1;
	}
	return r->payload ? payload(s, r) : 0;
}

int zebra_flowspec_compile(const uint8_t *p, size_t len, const uint8_t *ecom,
			   size_t ecommunity_len, const char *id, struct fsc_plan *out)
{
	struct rule r;
	int protocols[2] = { -1, -1 }, required = -1, action = 0, actions = 0;
	float rate = 0;

	memset(out, 0, sizeof(*out));

	if (!p || !ecom || !id || ecommunity_len % 8 || parse(p, len, &r))
		return -1;
	for (size_t i = 0; i < ecommunity_len; i += 8) {
		const uint8_t *e = ecom + i;

		if (e[0] == 0x80 && (e[1] == 6 || e[1] == 12)) {
			uint32_t bits = ((uint32_t)e[4] << 24) | ((uint32_t)e[5] << 16) |
					((uint32_t)e[6] << 8) | e[7];
			memcpy(&rate, &bits, sizeof(rate));
			if (!isfinite(rate) || rate < 0)
				return -1;
			action = rate == 0 ? 1 : e[1] == 12 ? 3 : 2;
			actions++;
		} else if ((e[0] == 0x80 || e[0] == 0x82) && e[1] == 8) {
			uint32_t a, b;

			if (e[0] == 0x80) {
				a = (e[2] << 8) | e[3];
				b = ((uint32_t)e[4] << 24) | ((uint32_t)e[5] << 16) |
				    ((uint32_t)e[6] << 8) | e[7];
			} else {
				a = ((uint32_t)e[2] << 24) | ((uint32_t)e[3] << 16) |
				    ((uint32_t)e[4] << 8) | e[5];
				b = (e[6] << 8) | e[7];
			}
			snprintfrr(out->target, sizeof(out->target), "%u:%u", a, b);
			action = 4;
			actions++;
		} else if ((e[0] & 0xbf) == 0x80) {
			/* Never silently ignore an unknown FlowSpec action community. */
			return -1;
		}
	}
	if (actions != 1)
		return -1;
	out->redirect = action == 4;
	if (r.payload && r.otype == 2)
		required = 17;
	if (r.payload && r.otype == 3)
		required = 6;
	if (r.num[7].set || r.num[8].set) {
		if (required >= 0 && required != 1)
			return -1;
		required = 1;
	}
	if (r.flags) {
		if (required >= 0 && required != 6)
			return -1;
		required = 6;
	}
	if (required >= 0 && !includes(r.num[3], required))
		return -1;
	if (required >= 0)
		protocols[0] = required;
	else if (r.num[3].set && r.num[3].lo == r.num[3].hi)
		protocols[0] = r.num[3].lo;
	out->count = 1;
	if (r.num[4].set || r.num[5].set || r.num[6].set) {
		if (protocols[0] < 0) {
			out->count = 0;
			if (includes(r.num[3], 6))
				protocols[out->count++] = 6;
			if (includes(r.num[3], 17))
				protocols[out->count++] = 17;
			if (!out->count)
				return -1;
		} else if (protocols[0] != 6 && protocols[0] != 17)
			return -1;
	}
	for (unsigned int i = 0; i < out->count; i++) {
		struct fsc_spec *s = &out->spec[i];

		if (matches(s, &r, protocols[i]))
			return -1;
		if (zebra_flowspec_add_arg(s, "-m"))
			return -1;
		if (zebra_flowspec_add_arg(s, "comment"))
			return -1;
		if (zebra_flowspec_add_arg(s, "--comment"))
			return -1;
		if (zebra_flowspec_add_arg(s, FSC_ID_PREFIX "%s", id))
			return -1;
		if (action == 1) {
			{
				if (zebra_flowspec_add_arg(s, "-j"))
					return -1;
			}
			if (zebra_flowspec_add_arg(s, "DROP"))
				return -1;
		} else if (action == 2 || action == 3) {
			double amount = ceil((double)rate);

			if (amount < 1 || amount > UINT32_MAX ||

			    (action == 3 && (amount > 16777216 || amount != rate)))
				return -1;
			if (zebra_flowspec_add_arg(s, "-m"))
				return -1;
			if (zebra_flowspec_add_arg(s, "hashlimit"))
				return -1;
			if (zebra_flowspec_add_arg(s, "--hashlimit-above"))
				return -1;
			if (zebra_flowspec_add_arg(s, action == 3 ? "%.0f/second" : "%.0fb/second",
						   amount))
				return -1;
			/* Above the plain numeric burst limit, let hashlimit use
			 * its default. Clamping can fall below the byte-rate minimum.
			 */
			if (action == 3 || amount <= 1000000) {
				if (zebra_flowspec_add_arg(s, "--hashlimit-burst") ||
				    zebra_flowspec_add_arg(s, "%.0f", action == 3 ? 1.0 : amount))
					return -1;
			}
			if (zebra_flowspec_add_arg(s, "--hashlimit-name"))
				return -1;
			if (zebra_flowspec_add_arg(s, "fs%.12s", id))
				return -1;
			if (zebra_flowspec_add_arg(s, "-j"))
				return -1;
			if (zebra_flowspec_add_arg(s, "DROP"))
				return -1;
		}
		/* Redirect's MARK and map lookup are supplied by the daemon adapter. */
	}
	return 0;
}
