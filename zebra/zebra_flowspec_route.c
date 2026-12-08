// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>
#include "lib/nexthop.h"
#include "zebra/rib.h"
#include "zebra/zebra_nhg.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_flowspec_queue.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_vrf.h"

/* Reserve a chunk large enough for table_manager to skip reserved IPv4 IDs.
 * One table is used per redirect lease. The rest of its chunk stays reserved.
 */
#define FLOWSPEC_REDIRECT_CHUNK	   256U
#define FLOWSPEC_REDIRECT_INSTANCE UINT16_MAX

uint32_t zebra_flowspec_route_reserve(struct in_addr gateway, uint32_t vrf_table)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	struct table_manager_chunk *chunk;
	struct prefix destination = { .family = AF_INET };
	struct nexthop nh = {
		.type = NEXTHOP_TYPE_IPV4,
		.vrf_id = VRF_DEFAULT,
		.gate.ipv4 = gateway,
	};
	uint32_t table;

	if (!zvrf || !zvrf->tbl_mgr)
		return 0;
	chunk = assign_table_chunk(ZEBRA_ROUTE_PBR, FLOWSPEC_REDIRECT_INSTANCE,
				   FLOWSPEC_REDIRECT_CHUNK, zvrf);
	if (!chunk)
		return 0;
	table = chunk->start;
	if (!vrf_table && rib_add(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_PBR, 0,
				  ZEBRA_FLAG_ALLOW_RECURSION, &destination, NULL, &nh, 0, table, 0,
				  0, 0, 0, false, false) < 0) {
		release_table_chunk(ZEBRA_ROUTE_PBR, FLOWSPEC_REDIRECT_INSTANCE, table, chunk->end,
				    zvrf);
		return 0;
	}
	return table;
}

bool zebra_flowspec_route_ready(uint32_t table, struct in_addr gateway)
{
	struct route_table *rib = zebra_vrf_lookup_table_with_table_id(AFI_IP, SAFI_UNICAST,
								       VRF_DEFAULT, table);
	const struct prefix destination = { .family = AF_INET };
	struct route_node *rn = rib ? route_node_lookup(rib, &destination) : NULL;
	const rib_dest_t *dest;
	const struct route_entry *route;
	const struct nexthop *nh;
	bool ready = false;

	if (!rn)
		return false;
	dest = rib_dest_from_rnode(rn);
	route = dest ? dest->selected_fib : NULL;
	if (route && route->type == ZEBRA_ROUTE_PBR &&
	    !CHECK_FLAG(route->status, ROUTE_ENTRY_REMOVED) &&
	    CHECK_FLAG(route->status, ROUTE_ENTRY_INSTALLED) && route->nhe) {
		nh = route->nhe->nhg.nexthop;
		ready = nh &&
			(nh->type == NEXTHOP_TYPE_IPV4 || nh->type == NEXTHOP_TYPE_IPV4_IFINDEX) &&
			nh->gate.ipv4.s_addr == gateway.s_addr;
	}
	route_unlock_node(rn);
	return ready;
}

void zebra_flowspec_route_release(uint32_t mark, struct in_addr gateway)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	struct prefix destination = { .family = AF_INET };
	struct nexthop nh = {
		.type = NEXTHOP_TYPE_IPV4,
		.vrf_id = VRF_DEFAULT,
		.gate.ipv4 = gateway,
	};

	if (gateway.s_addr)
		rib_delete(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_PBR, 0, 0, &destination,
			   NULL, &nh, 0, mark, 0, 0, false);
	release_table_chunk(ZEBRA_ROUTE_PBR, FLOWSPEC_REDIRECT_INSTANCE, mark,
			    mark + FLOWSPEC_REDIRECT_CHUNK - 1, zvrf);
}

bool zebra_flowspec_rule_update(uint32_t mark, uint32_t table, bool install)
{
	struct zebra_pbr_rule rule = {
		.sock = ZEBRA_FLOWSPEC_RULE_SOCK,
		.vrf_id = VRF_DEFAULT,
		.rule = {
			.family = AF_INET,
			.priority = ZEBRA_FLOWSPEC_RULE_PRIORITY,
			.filter = { .filter_bm = PBR_FILTER_FWMARK, .fwmark = mark },
			.action = { .flags = PBR_ACTION_TABLE, .table = table },
		},
	};
	enum zebra_dplane_result result;

	result = install ? dplane_pbr_rule_add(&rule) : dplane_pbr_rule_delete(&rule);
	return result == ZEBRA_DPLANE_REQUEST_QUEUED;
}
