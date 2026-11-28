warning: Untrusted project-local configuration is disabled. Run `codex exec --trust` to allow project configuration and MCP servers for this and future chats in the project, including MCP commands outside the sandbox. Explicitly untrusted projects must have their trust setting updated first.
Reading additional input from stdin...
OpenAI Codex v0.172.0
--------
workdir: /home/loging/recrafted-bgp-topo-fuzz
model: gpt-6.2-sol
provider: openai
approval: never
sandbox: read-only
reasoning effort: high
reasoning summaries: none
session id: 01a21b7e-c65c-7be3-83cf-f902d8982c24
--------
user
Review one small C data-structure lifecycle change, using local read-only shell commands only. Read build/t11-frr-aggregate-v2/community-rescan-fix.patch, build/frr-upstream-current/bgpd/bgp_community.c:bgp_compute_aggregate_community_hash and bgp_remove_community_from_aggregate, and build/frr-upstream-current/lib/hash.c:hash_clean_and_free. The full aggregate rebuild walks current contributors again. Is clearing this temporary community hash before that walk a logically consistent correction? Check for double-free, stale cached aggregate->community, NULL handling, or a wrong caller scope. Do not inspect network captures, run experiments, edit files, or turn multiple attribute types into separate findings. Give a concise correctness review, not a proof of novelty.
warning: `[features].multi_agent` is deprecated. It still controls the V1 fallback. `[agents].enabled = false` disables subagent tools even when the model selects a subagent version, unless `[features].multi_agent_v2` is enabled.
warning: `[features].multi_agent` is deprecated. It still controls the V1 fallback. `[agents].enabled = false` disables subagent tools even when the model selects a subagent version, unless `[features].multi_agent_v2` is enabled.
hook: SessionStart
hook: SessionStart
hook: SessionStart
hook: SessionStart
hook: SessionStart Failed
hook: SessionStart Failed
hook: SessionStart Failed
hook: SessionStart Failed
hook: UserPromptSubmit
hook: UserPromptSubmit
hook: UserPromptSubmit
hook: UserPromptSubmit Failed
hook: UserPromptSubmit Failed
hook: UserPromptSubmit Failed
codex
I’ll read the patch and the three named functions, then trace the local call path only as far as needed to check ownership and caller scope.
exec
/usr/bin/bash -lc 'cat build/t11-frr-aggregate-v2/community-rescan-fix.patch' in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
--- bgpd/bgp_route.c.orig
+++ bgpd/bgp_route.c
@@ -11006,6 +11006,9 @@
 	aggregate->count = 0;
 	aggregate->incomplete_origin_count = 0;
 	aggregate->egp_origin_count = 0;
+	hash_clean_and_free(&aggregate->community_hash, bgp_aggr_community_remove);
+	if (aggregate->community)
+		community_free(&aggregate->community);
 
 	/* ORIGIN attribute: If at least one route among routes that are
 	   aggregated has ORIGIN with the value INCOMPLETE, then the

exec
/usr/bin/bash -lc "rg -n 'bgp_compute_aggregate_community_hash|bgp_remove_community_from_aggregate|hash_clean_and_free' build/frr-upstream-current/bgpd/bgp_community.c build/frr-upstream-current/lib/hash.c" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
build/frr-upstream-current/lib/hash.c:317:void hash_clean_and_free(struct hash **hash, void (*free_func)(void *))
build/frr-upstream-current/bgpd/bgp_community.c:904:	hash_clean_and_free(&comhash, community_hash_free);
build/frr-upstream-current/bgpd/bgp_community.c:983:	bgp_compute_aggregate_community_hash(aggregate, community);
build/frr-upstream-current/bgpd/bgp_community.c:988:void bgp_compute_aggregate_community_hash(struct bgp_aggregate *aggregate,
build/frr-upstream-current/bgpd/bgp_community.c:1049:void bgp_remove_community_from_aggregate(struct bgp_aggregate *aggregate,

exec
/usr/bin/bash -lc "nl -ba build/frr-upstream-current/lib/hash.c | sed -n '255,345p'" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
   255	
   256	void hash_walk(struct hash *hash, int (*func)(struct hash_bucket *, void *),
   257		       void *arg)
   258	{
   259		unsigned int i;
   260		struct hash_bucket *hb;
   261		struct hash_bucket *hbnext;
   262		int ret = HASHWALK_CONTINUE;
   263	
   264		for (i = 0; i < hash->size; i++) {
   265			for (hb = hash->index[i]; hb; hb = hbnext) {
   266				/* get pointer to next hash bucket here, in case (*func)
   267				 * decides to delete hb by calling hash_release
   268				 */
   269				hbnext = hb->next;
   270				ret = (*func)(hb, arg);
   271				if (ret == HASHWALK_ABORT)
   272					return;
   273			}
   274		}
   275	}
   276	
   277	void hash_clean(struct hash *hash, void (*free_func)(void *))
   278	{
   279		unsigned int i;
   280		struct hash_bucket *hb;
   281		struct hash_bucket *next;
   282	
   283		for (i = 0; i < hash->size; i++) {
   284			for (hb = hash->index[i]; hb; hb = next) {
   285				next = hb->next;
   286	
   287				if (free_func)
   288					(*free_func)(hb->data);
   289	
   290				XFREE(MTYPE_HASH_BUCKET, hb);
   291				hash->count--;
   292			}
   293			hash->index[i] = NULL;
   294		}
   295	
   296		hash->stats.ssq = 0;
   297		hash->stats.empty = hash->size;
   298	}
   299	
   300	static void hash_free(struct hash *hash)
   301	{
   302		frr_with_mutex (&_hashes_mtx) {
   303			if (_hashes) {
   304				listnode_delete(_hashes, hash);
   305				if (_hashes->count == 0) {
   306					list_delete(&_hashes);
   307				}
   308			}
   309		}
   310	
   311		XFREE(MTYPE_HASH, hash->name);
   312	
   313		XFREE(MTYPE_HASH_INDEX, hash->index);
   314		XFREE(MTYPE_HASH, hash);
   315	}
   316	
   317	void hash_clean_and_free(struct hash **hash, void (*free_func)(void *))
   318	{
   319		if (!*hash)
   320			return;
   321	
   322		hash_clean(*hash, free_func);
   323		hash_free(*hash);
   324		*hash = NULL;
   325	}
   326	
   327	static void hash_to_list_iter(struct hash_bucket *hb, void *arg)
   328	{
   329		struct list *list = arg;
   330	
   331		listnode_add(list, hb->data);
   332	}
   333	
   334	struct list *hash_to_list(struct hash *hash)
   335	{
   336		struct list *list = list_new();
   337	
   338		hash_iterate(hash, hash_to_list_iter, list);
   339		return list;
   340	}
   341	
   342	
   343	/* CLI commands ------------------------------------------------------------ */
   344	
   345	DEFUN_NOSH(show_hash_stats,

exec
/usr/bin/bash -lc "nl -ba build/frr-upstream-current/bgpd/bgp_community.c | sed -n '930,1145p'" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
   930			return NULL;
   931	
   932		for (i = 0; i < community->size; i++) {
   933			val = community_val_get(community, i);
   934			if (val == COMMUNITY_LLGR_STALE || (i > 0 && val <= prev))
   935				break;
   936			prev = val;
   937		}
   938		if (i == community->size)
   939			return community->size ? community : NULL;
   940	
   941		*copy = community_uniq_sort(community);
   942		community_del_val(*copy, &llgr_stale);
   943	
   944		if ((*copy)->size == 0) {
   945			community_free(copy);
   946			return NULL;
   947		}
   948	
   949		return *copy;
   950	}
   951	
   952	static void *bgp_aggr_community_hash_alloc(void *p)
   953	{
   954		struct community *ref = (struct community *)p;
   955		struct community *community = NULL;
   956	
   957		community = community_dup(ref);
   958		return community;
   959	}
   960	
   961	static void bgp_aggr_community_prepare(struct hash_bucket *hb, void *arg)
   962	{
   963		struct community *hb_community = hb->data;
   964		struct community **aggr_community = arg;
   965	
   966		if (*aggr_community)
   967			*aggr_community = community_merge(*aggr_community,
   968							  hb_community);
   969		else
   970			*aggr_community = community_dup(hb_community);
   971	}
   972	
   973	void bgp_aggr_community_remove(void *arg)
   974	{
   975		struct community *community = arg;
   976	
   977		community_free(&community);
   978	}
   979	
   980	void bgp_compute_aggregate_community(struct bgp_aggregate *aggregate,
   981					     struct community *community)
   982	{
   983		bgp_compute_aggregate_community_hash(aggregate, community);
   984		bgp_compute_aggregate_community_val(aggregate);
   985	}
   986	
   987	
   988	void bgp_compute_aggregate_community_hash(struct bgp_aggregate *aggregate,
   989						  struct community *community)
   990	{
   991		struct community *aggr_community = NULL;
   992		struct community *copy;
   993	
   994		if (aggregate == NULL)
   995			return;
   996	
   997		community = bgp_aggr_community_key(community, &copy);
   998		if (community == NULL)
   999			return;
  1000	
  1001		/* Create hash if not already created.
  1002		 */
  1003		if (aggregate->community_hash == NULL)
  1004			aggregate->community_hash = hash_create(
  1005				(unsigned int (*)(const void *))community_hash_make,
  1006				(bool (*)(const void *, const void *))community_cmp,
  1007				"BGP Aggregator community hash");
  1008	
  1009		aggr_community = bgp_aggr_community_lookup(aggregate, community);
  1010		if (aggr_community == NULL) {
  1011			/* Insert community into hash.
  1012			 */
  1013			aggr_community = hash_get(aggregate->community_hash, community,
  1014						  bgp_aggr_community_hash_alloc);
  1015		}
  1016	
  1017		/* Increment reference counter.
  1018		 */
  1019		aggr_community->refcnt++;
  1020	
  1021		community_free(&copy);
  1022	}
  1023	
  1024	void bgp_compute_aggregate_community_val(struct bgp_aggregate *aggregate)
  1025	{
  1026		struct community *commerge = NULL;
  1027	
  1028		if (aggregate == NULL)
  1029			return;
  1030	
  1031		/* Re-compute aggregate's community.
  1032		 */
  1033		if (aggregate->community)
  1034			community_free(&aggregate->community);
  1035		if (aggregate->community_hash &&
  1036		    aggregate->community_hash->count) {
  1037			hash_iterate(aggregate->community_hash,
  1038				     bgp_aggr_community_prepare,
  1039				     &aggregate->community);
  1040			commerge = aggregate->community;
  1041			aggregate->community = community_uniq_sort(commerge);
  1042			if (commerge)
  1043				community_free(&commerge);
  1044		}
  1045	}
  1046	
  1047	
  1048	
  1049	void bgp_remove_community_from_aggregate(struct bgp_aggregate *aggregate,
  1050						 struct community *community)
  1051	{
  1052		struct community *aggr_community = NULL;
  1053		struct community *ret_comm = NULL;
  1054		struct community *copy;
  1055	
  1056		if ((!aggregate) || (!aggregate->community_hash))
  1057			return;
  1058	
  1059		community = bgp_aggr_community_key(community, &copy);
  1060		if (!community)
  1061			return;
  1062	
  1063		/* Look-up the community in the hash.
  1064		 */
  1065		aggr_community = bgp_aggr_community_lookup(aggregate, community);
  1066		if (aggr_community) {
  1067			aggr_community->refcnt--;
  1068	
  1069			if (aggr_community->refcnt == 0) {
  1070				ret_comm = hash_release(aggregate->community_hash,
  1071							aggr_community);
  1072				community_free(&ret_comm);
  1073	
  1074				bgp_compute_aggregate_community_val(aggregate);
  1075			}
  1076		}
  1077	
  1078		community_free(&copy);
  1079	}
  1080	
  1081	void bgp_remove_comm_from_aggregate_hash(struct bgp_aggregate *aggregate,
  1082			struct community *community)
  1083	{
  1084	
  1085		struct community *aggr_community = NULL;
  1086		struct community *ret_comm = NULL;
  1087		struct community *copy;
  1088	
  1089		if ((!aggregate) || (!aggregate->community_hash))
  1090			return;
  1091	
  1092		community = bgp_aggr_community_key(community, &copy);
  1093		if (!community)
  1094			return;
  1095	
  1096		/* Look-up the community in the hash.
  1097		 */
  1098		aggr_community = bgp_aggr_community_lookup(aggregate, community);
  1099		if (aggr_community) {
  1100			aggr_community->refcnt--;
  1101	
  1102			if (aggr_community->refcnt == 0) {
  1103				ret_comm = hash_release(aggregate->community_hash,
  1104							aggr_community);
  1105				community_free(&ret_comm);
  1106			}
  1107		}
  1108	
  1109		community_free(&copy);
  1110	}

exec
/usr/bin/bash -lc "rg -n 'bgp_compute_aggregate_community_hash|bgp_remove_community_from_aggregate|bgp_aggr_community_remove|incomplete_origin_count = 0|aggregate->community(_hash)?\\b' build/frr-upstream-current/bgpd/bgp_route.c build/frr-upstream-current/bgpd/bgp_attr.c; rg -n '"'^void community_free|''^struct community '"\\*community_(merge|dup|uniq_sort|intern)' build/frr-upstream-current/bgpd/bgp_community.c" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
build/frr-upstream-current/bgpd/bgp_route.c:11007:	aggregate->incomplete_origin_count = 0;
build/frr-upstream-current/bgpd/bgp_route.c:11136:				bgp_compute_aggregate_community_hash(
build/frr-upstream-current/bgpd/bgp_route.c:11180:		if (aggregate->community)
build/frr-upstream-current/bgpd/bgp_route.c:11183:			community = community_dup(aggregate->community);
build/frr-upstream-current/bgpd/bgp_route.c:11311:		if (aggregate->community)
build/frr-upstream-current/bgpd/bgp_route.c:11312:			community_free(&aggregate->community);
build/frr-upstream-current/bgpd/bgp_route.c:11417:		if (aggregate->community)
build/frr-upstream-current/bgpd/bgp_route.c:11418:			community = community_dup(aggregate->community);
build/frr-upstream-current/bgpd/bgp_route.c:11517:			bgp_remove_community_from_aggregate(
build/frr-upstream-current/bgpd/bgp_route.c:11550:		if (aggregate->community)
build/frr-upstream-current/bgpd/bgp_route.c:11551:			community = community_dup(aggregate->community);
build/frr-upstream-current/bgpd/bgp_route.c:12054:	if (aggregate->community)
build/frr-upstream-current/bgpd/bgp_route.c:12055:		community_free(&aggregate->community);
build/frr-upstream-current/bgpd/bgp_route.c:12057:	hash_clean_and_free(&aggregate->community_hash,
build/frr-upstream-current/bgpd/bgp_route.c:12058:			    bgp_aggr_community_remove);
28:void community_free(struct community **com)
143:struct community *community_uniq_sort(struct community *com)
458:struct community *community_intern(struct community *com)
523:struct community *community_dup(struct community *com)
602:struct community *community_merge(struct community *com1,

exec
/usr/bin/bash -lc "nl -ba build/frr-upstream-current/bgpd/bgp_route.c | sed -n '10970,11213p'" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
 10970	
 10971		bgp_aggregate_toggle_suppressed(aggregate, bgp, p, afi, safi, false);
 10972	}
 10973	
 10974	/* Update an aggregate as routes are added/removed from the BGP table */
 10975	bool bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi,
 10976				 safi_t safi, struct bgp_aggregate *aggregate)
 10977	{
 10978		struct bgp_table *table;
 10979		struct bgp_dest *top;
 10980		struct bgp_dest *dest;
 10981		uint8_t origin;
 10982		struct aspath *aspath = NULL;
 10983		struct community *community = NULL;
 10984		struct ecommunity *ecommunity = NULL;
 10985		struct lcommunity *lcommunity = NULL;
 10986		struct bgp_path_info *pi, *next;
 10987		uint8_t atomic_aggregate = 0;
 10988	
 10989		/* If the bgp instance is being deleted or self peer is deleted
 10990		 * then do not create aggregate route
 10991		 */
 10992		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
 10993		    bgp->peer_self == NULL)
 10994			return false;
 10995	
 10996		/* Initialize and test routes for MED difference. */
 10997		if (aggregate->match_med)
 10998			bgp_aggregate_test_all_med(aggregate, bgp, p, afi, safi);
 10999	
 11000		/*
 11001		 * Reset aggregate count: we might've been called from route map
 11002		 * update so in that case we must retest all more specific routes.
 11003		 *
 11004		 * \see `bgp_route_map_process_update`.
 11005		 */
 11006		aggregate->count = 0;
 11007		aggregate->incomplete_origin_count = 0;
 11008		aggregate->egp_origin_count = 0;
 11009	
 11010		/* ORIGIN attribute: If at least one route among routes that are
 11011		   aggregated has ORIGIN with the value INCOMPLETE, then the
 11012		   aggregated route must have the ORIGIN attribute with the value
 11013		   INCOMPLETE. Otherwise, if at least one route among routes that
 11014		   are aggregated has ORIGIN with the value EGP, then the aggregated
 11015		   route must have the origin attribute with the value EGP. In all
 11016		   other case the value of the ORIGIN attribute of the aggregated
 11017		   route is INTERNAL. */
 11018		origin = BGP_ORIGIN_IGP;
 11019	
 11020		table = bgp->rib[afi][safi];
 11021	
 11022		top = bgp_node_get(table, p);
 11023		for (dest = bgp_node_get(table, p); dest;
 11024		     dest = bgp_route_next_until(dest, top)) {
 11025			const struct prefix *dest_p = bgp_dest_get_prefix(dest);
 11026	
 11027			if (dest_p->prefixlen <= p->prefixlen)
 11028				continue;
 11029	
 11030			for (pi = bgp_dest_get_bgp_path_info(dest); (pi != NULL) && (next = pi->next, 1);
 11031			     pi = next) {
 11032				if (BGP_PATH_HOLDDOWN(pi))
 11033					continue;
 11034	
 11035				if (bgp_attr_exists(pi->attr, BGP_ATTR_ATOMIC_AGGREGATE))
 11036					atomic_aggregate = 1;
 11037	
 11038				if (pi->sub_type == BGP_ROUTE_AGGREGATE)
 11039					continue;
 11040	
 11041				/*
 11042				 * summary-only aggregate route suppress
 11043				 * aggregated route announcements.
 11044				 *
 11045				 * MED matching:
 11046				 * Don't create summaries if MED didn't match
 11047				 * otherwise neither the specific routes and the
 11048				 * aggregation will be announced.
 11049				 */
 11050				if (aggregate->summary_only
 11051				    && AGGREGATE_MED_VALID(aggregate)) {
 11052					if (aggr_suppress_path(aggregate, pi)) {
 11053						bgp_process(bgp, dest, pi, afi, safi);
 11054						if (SAFI_UNICAST == safi &&
 11055						    (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
 11056						     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT))
 11057							vpn_leak_from_vrf_withdraw(bgp_get_default(), bgp,
 11058										   pi);
 11059						if (advertise_type5_routes_multipath(bgp, afi, safi) &&
 11060						    is_route_injectable_into_evpn(bgp, afi, safi, pi))
 11061							bgp_evpn_unexport_type5_route(bgp, dest, pi, afi,
 11062										      safi);
 11063	
 11064						bgp_ls_withdraw_bgp_prefix(bgp, afi, safi, dest, pi);
 11065					}
 11066				}
 11067	
 11068				/*
 11069				 * Suppress more specific routes that match the route
 11070				 * map results.
 11071				 *
 11072				 * MED matching:
 11073				 * Don't suppress routes if MED matching is enabled and
 11074				 * it mismatched otherwise we might end up with no
 11075				 * routes for this path.
 11076				 */
 11077				if (aggregate->suppress_map_name
 11078				    && AGGREGATE_MED_VALID(aggregate)
 11079				    && aggr_suppress_map_test(bgp, aggregate, pi)) {
 11080					if (aggr_suppress_path(aggregate, pi)) {
 11081						bgp_process(bgp, dest, pi, afi, safi);
 11082						if (SAFI_UNICAST == safi &&
 11083						    (bgp->inst_type == BGP_INSTANCE_TYPE_VRF ||
 11084						     bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT))
 11085							vpn_leak_from_vrf_withdraw(bgp_get_default(), bgp,
 11086										   pi);
 11087						if (advertise_type5_routes_multipath(bgp, afi, safi) &&
 11088						    is_route_injectable_into_evpn(bgp, afi, safi, pi))
 11089							bgp_evpn_unexport_type5_route(bgp, dest, pi, afi,
 11090										      safi);
 11091	
 11092						bgp_ls_withdraw_bgp_prefix(bgp, afi, safi, dest, pi);
 11093					}
 11094				}
 11095	
 11096				aggregate->count++;
 11097	
 11098				/*
 11099	                        * If at least one route among routes that are
 11100	                        * aggregated has ORIGIN with the value INCOMPLETE,
 11101	                        * then the aggregated route MUST have the ORIGIN
 11102	                        * attribute with the value INCOMPLETE.  Otherwise, if
 11103	                        * at least one route among routes that are aggregated
 11104	                        * has ORIGIN with the value EGP, then the aggregated
 11105	                        * route MUST have the ORIGIN attribute with the value
 11106	                        * EGP.
 11107	                        */
 11108				switch (pi->attr->origin) {
 11109				case BGP_ORIGIN_INCOMPLETE:
 11110					aggregate->incomplete_origin_count++;
 11111				break;
 11112				case BGP_ORIGIN_EGP:
 11113					aggregate->egp_origin_count++;
 11114				break;
 11115				default:
 11116					/*Do nothing.
 11117					 */
 11118				break;
 11119				}
 11120	
 11121				if (!aggregate->as_set)
 11122					continue;
 11123	
 11124				/*
 11125				 * as-set aggregate route generate origin, as path,
 11126				 * and community aggregation.
 11127				 */
 11128				/* Compute aggregate route's as-path.
 11129				 */
 11130				bgp_compute_aggregate_aspath_hash(aggregate,
 11131								  pi->attr->aspath);
 11132	
 11133				/* Compute aggregate route's community.
 11134				 */
 11135				if (bgp_attr_get_community(pi->attr))
 11136					bgp_compute_aggregate_community_hash(
 11137						aggregate,
 11138						bgp_attr_get_community(pi->attr));
 11139	
 11140				/* Compute aggregate route's extended community.
 11141				 */
 11142				if (bgp_attr_get_ecommunity(pi->attr))
 11143					bgp_compute_aggregate_ecommunity_hash(
 11144						aggregate,
 11145						bgp_attr_get_ecommunity(pi->attr));
 11146	
 11147				/* Compute aggregate route's large community.
 11148				 */
 11149				if (bgp_attr_get_lcommunity(pi->attr))
 11150					bgp_compute_aggregate_lcommunity_hash(
 11151						aggregate,
 11152						bgp_attr_get_lcommunity(pi->attr));
 11153			}
 11154		}
 11155		if (aggregate->as_set) {
 11156			bgp_compute_aggregate_aspath_val(aggregate);
 11157			bgp_compute_aggregate_community_val(aggregate);
 11158			bgp_compute_aggregate_ecommunity_val(aggregate);
 11159			bgp_compute_aggregate_lcommunity_val(aggregate);
 11160		}
 11161	
 11162	
 11163		bgp_dest_unlock_node(top);
 11164	
 11165	
 11166		if (aggregate->incomplete_origin_count > 0)
 11167			origin = BGP_ORIGIN_INCOMPLETE;
 11168		else if (aggregate->egp_origin_count > 0)
 11169			origin = BGP_ORIGIN_EGP;
 11170	
 11171		if (aggregate->origin != BGP_ORIGIN_UNSPECIFIED)
 11172			origin = aggregate->origin;
 11173	
 11174		if (aggregate->as_set) {
 11175			if (aggregate->aspath)
 11176				/* Retrieve aggregate route's as-path.
 11177				 */
 11178				aspath = aspath_dup(aggregate->aspath);
 11179	
 11180			if (aggregate->community)
 11181				/* Retrieve aggregate route's community.
 11182				 */
 11183				community = community_dup(aggregate->community);
 11184	
 11185			if (aggregate->ecommunity)
 11186				/* Retrieve aggregate route's ecommunity.
 11187				 */
 11188				ecommunity = ecommunity_dup(aggregate->ecommunity);
 11189	
 11190			if (aggregate->lcommunity)
 11191				/* Retrieve aggregate route's lcommunity.
 11192				 */
 11193				lcommunity = lcommunity_dup(aggregate->lcommunity);
 11194		}
 11195	
 11196		/* Unimport suppressed routes from EVPN */
 11197		bgp_aggr_supp_withdraw_from_evpn(bgp, afi, safi);
 11198	
 11199		bgp_aggregate_install(bgp, afi, safi, p, origin, aspath, community,
 11200				      ecommunity, lcommunity, atomic_aggregate,
 11201				      aggregate);
 11202	
 11203		return true;
 11204	}
 11205	
 11206	void bgp_aggregate_delete(struct bgp *bgp, const struct prefix *p, afi_t afi,
 11207				  safi_t safi, struct bgp_aggregate *aggregate)
 11208	{
 11209		struct bgp_table *table;
 11210		struct bgp_dest *top;
 11211		struct bgp_dest *dest;
 11212		struct bgp_path_info *pi, *next;
 11213	

exec
/usr/bin/bash -lc "rg -n 'bgp_aggregate_route\\(|bgp_aggregate_route_add\\(|bgp_compute_aggregate_community_val\\(|bgp_remove_comm_from_aggregate_hash\\(' build/frr-upstream-current/bgpd/bgp_route.c; nl -ba build/frr-upstream-current/bgpd/bgp_community.c | sed -n '20,44p;140,181p;520,548p;599,639p;910,932p'; rg -n '"'^#define XFREE'"' build/frr-upstream-current/lib/memory.h" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
10975:bool bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi,
11157:		bgp_compute_aggregate_community_val(aggregate);
11285:					bgp_remove_comm_from_aggregate_hash(
11943:	if (!bgp_aggregate_route(bgp, &p, afi, safi, aggregate)) {
    20	
    21	/* Allocate a new communities value.  */
    22	struct community *community_new(void)
    23	{
    24		return XCALLOC(MTYPE_COMMUNITY, sizeof(struct community));
    25	}
    26	
    27	/* Free communities value.  */
    28	void community_free(struct community **com)
    29	{
    30		if (!(*com))
    31			return;
    32	
    33		XFREE(MTYPE_COMMUNITY_VAL, (*com)->val);
    34		XFREE(MTYPE_COMMUNITY_STR, (*com)->str);
    35	
    36		if ((*com)->json) {
    37			json_object_free((*com)->json);
    38			(*com)->json = NULL;
    39		}
    40	
    41		XFREE(MTYPE_COMMUNITY, (*com));
    42	}
    43	
    44	/* Add one community value to the community. */
   140	}
   141	
   142	/* Sort and uniq given community. */
   143	struct community *community_uniq_sort(struct community *com)
   144	{
   145		int i;
   146		struct community *new;
   147		uint32_t val;
   148	
   149		if (!com)
   150			return NULL;
   151	
   152		new = community_new();
   153		new->json = NULL;
   154	
   155		for (i = 0; i < com->size; i++) {
   156			val = community_val_get(com, i);
   157	
   158			if (!community_include(new, val))
   159				community_add_val(new, val);
   160		}
   161	
   162		qsort(new->val, new->size, sizeof(uint32_t), community_compare);
   163	
   164		return new;
   165	}
   166	
   167	/* Convert communities attribute to string.
   168	
   169	   For Well-known communities value, below keyword is used.
   170	
   171	   0xFFFF0000      "graceful-shutdown"
   172	   0xFFFF0001      "accept-own"
   173	   0xFFFF0002      "route-filter-translated-v4"
   174	   0xFFFF0003      "route-filter-v4"
   175	   0xFFFF0004      "route-filter-translated-v6"
   176	   0xFFFF0005      "route-filter-v6"
   177	   0xFFFF0006      "llgr-stale"
   178	   0xFFFF0007      "no-llgr"
   179	   0xFFFF0008      "accept-own-nexthop"
   180	   0xFFFF029A      "blackhole"
   181	   0xFFFFFF01      "no-export"
   520		return community_intern(new);
   521	}
   522	
   523	struct community *community_dup(struct community *com)
   524	{
   525		struct community *new;
   526	
   527		new = XCALLOC(MTYPE_COMMUNITY, sizeof(struct community));
   528		new->size = com->size;
   529		if (new->size) {
   530			new->val = XMALLOC(MTYPE_COMMUNITY_VAL,
   531					   com->size * COMMUNITY_SIZE);
   532			memcpy(new->val, com->val, com->size * COMMUNITY_SIZE);
   533		} else
   534			new->val = NULL;
   535		return new;
   536	}
   537	
   538	/* Return string representation of communities attribute. */
   539	char *community_str(struct community *com, bool make_json)
   540	{
   541		if (!com)
   542			return NULL;
   543	
   544		if (!com->str)
   545			set_community_string(com, false);
   546		if (make_json && !com->json)
   547			set_community_string(com, true);
   548		return com->str;
   599	}
   600	
   601	/* Add com2 to the end of com1. */
   602	struct community *community_merge(struct community *com1,
   603					  struct community *com2)
   604	{
   605		com1->val = XREALLOC(MTYPE_COMMUNITY_VAL, com1->val,
   606				     (com1->size + com2->size) * COMMUNITY_SIZE);
   607	
   608		memcpy(com1->val + com1->size, com2->val, com2->size * COMMUNITY_SIZE);
   609		com1->size += com2->size;
   610	
   611		return com1;
   612	}
   613	
   614	/* Community token enum. */
   615	enum community_token {
   616		community_token_val,
   617		community_token_gshut,
   618		community_token_accept_own,
   619		community_token_route_filter_translated_v4,
   620		community_token_route_filter_v4,
   621		community_token_route_filter_translated_v6,
   622		community_token_route_filter_v6,
   623		community_token_llgr_stale,
   624		community_token_no_llgr,
   625		community_token_accept_own_nexthop,
   626		community_token_blackhole,
   627		community_token_no_export,
   628		community_token_no_advertise,
   629		community_token_local_as,
   630		community_token_no_peer,
   631		community_token_unknown
   632	};
   633	
   634	/* Helper to check if a given community is valid */
   635	static bool community_valid(const char *community)
   636	{
   637		int octets = 0;
   638		char **splits;
   639		int num;
   910	{
   911		return hash_lookup(aggregate->community_hash, community);
   912	}
   913	
   914	/*
   915	 * bgp_set_llgr_stale() adds LLGR_STALE to contributing paths in place, so
   916	 * use the sorted community without LLGR_STALE as the aggregate hash key.
   917	 * The caller must free *copy.
   918	 */
   919	static struct community *bgp_aggr_community_key(struct community *community,
   920							struct community **copy)
   921	{
   922		uint32_t llgr_stale = htonl(COMMUNITY_LLGR_STALE);
   923		uint32_t prev = 0;
   924		uint32_t val;
   925		int i;
   926	
   927		*copy = NULL;
   928	
   929		if (!community)
   930			return NULL;
   931	
   932		for (i = 0; i < community->size; i++) {
158:#define XFREE(mtype, ptr)                                                      \

exec
/usr/bin/bash -lc "nl -ba build/frr-upstream-current/bgpd/bgp_route.c | sed -n '11370,11427p;11485,11557p;11930,11954p;12044,12063p'; nl -ba build/frr-upstream-current/lib/hash.c | sed -n '186,229p'" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
 11370		default:
 11371			/* Do nothing.
 11372			 */
 11373		break;
 11374		}
 11375	
 11376		if (aggregate->incomplete_origin_count > 0)
 11377			origin = BGP_ORIGIN_INCOMPLETE;
 11378		else if (aggregate->egp_origin_count > 0)
 11379			origin = BGP_ORIGIN_EGP;
 11380	
 11381		if (aggregate->origin != BGP_ORIGIN_UNSPECIFIED)
 11382			origin = aggregate->origin;
 11383	
 11384		if (aggregate->as_set) {
 11385			/* Compute aggregate route's as-path.
 11386			 */
 11387			bgp_compute_aggregate_aspath(aggregate,
 11388						     pinew->attr->aspath);
 11389	
 11390			/* Compute aggregate route's community.
 11391			 */
 11392			if (bgp_attr_get_community(pinew->attr))
 11393				bgp_compute_aggregate_community(
 11394					aggregate, bgp_attr_get_community(pinew->attr));
 11395	
 11396			/* Compute aggregate route's extended community.
 11397			 */
 11398			if (bgp_attr_get_ecommunity(pinew->attr))
 11399				bgp_compute_aggregate_ecommunity(
 11400					aggregate,
 11401					bgp_attr_get_ecommunity(pinew->attr));
 11402	
 11403			/* Compute aggregate route's large community.
 11404			 */
 11405			if (bgp_attr_get_lcommunity(pinew->attr))
 11406				bgp_compute_aggregate_lcommunity(
 11407					aggregate,
 11408					bgp_attr_get_lcommunity(pinew->attr));
 11409	
 11410			/* Retrieve aggregate route's as-path.
 11411			 */
 11412			if (aggregate->aspath)
 11413				aspath = aspath_dup(aggregate->aspath);
 11414	
 11415			/* Retrieve aggregate route's community.
 11416			 */
 11417			if (aggregate->community)
 11418				community = community_dup(aggregate->community);
 11419	
 11420			/* Retrieve aggregate route's ecommunity.
 11421			 */
 11422			if (aggregate->ecommunity)
 11423				ecommunity = ecommunity_dup(aggregate->ecommunity);
 11424	
 11425			/* Retrieve aggregate route's lcommunity.
 11426			 */
 11427			if (aggregate->lcommunity)
 11485					vpn_leak_from_vrf_update(bgp_get_default(), bgp, pi);
 11486				if (advertise_type5_routes_multipath(bgp, afi, safi) &&
 11487				    is_route_injectable_into_evpn(bgp, afi, safi, pi))
 11488					bgp_evpn_export_type5_route(bgp, pi->net, pi, afi, safi);
 11489	
 11490				bgp_ls_originate_bgp_prefix(bgp, afi, safi, pi->net, pi);
 11491			}
 11492	
 11493		/*
 11494		 * This must be called after `summary`, `suppress-map` check to avoid
 11495		 * "unsuppressing" twice.
 11496		 */
 11497		if (aggregate->match_med)
 11498			bgp_aggregate_med_update(aggregate, bgp, aggr_p, afi, safi, pi);
 11499	
 11500		if (aggregate->count > 0)
 11501			aggregate->count--;
 11502	
 11503		if (pi->attr->origin == BGP_ORIGIN_INCOMPLETE)
 11504			aggregate->incomplete_origin_count--;
 11505		else if (pi->attr->origin == BGP_ORIGIN_EGP)
 11506			aggregate->egp_origin_count--;
 11507	
 11508		if (aggregate->as_set) {
 11509			/* Remove as-path from aggregate.
 11510			 */
 11511			bgp_remove_aspath_from_aggregate(aggregate,
 11512							 pi->attr->aspath);
 11513	
 11514			if (bgp_attr_get_community(pi->attr))
 11515				/* Remove community from aggregate.
 11516				 */
 11517				bgp_remove_community_from_aggregate(
 11518					aggregate, bgp_attr_get_community(pi->attr));
 11519	
 11520			if (bgp_attr_get_ecommunity(pi->attr))
 11521				/* Remove ecommunity from aggregate.
 11522				 */
 11523				bgp_remove_ecommunity_from_aggregate(
 11524					aggregate, bgp_attr_get_ecommunity(pi->attr));
 11525	
 11526			if (bgp_attr_get_lcommunity(pi->attr))
 11527				/* Remove lcommunity from aggregate.
 11528				 */
 11529				bgp_remove_lcommunity_from_aggregate(
 11530					aggregate, bgp_attr_get_lcommunity(pi->attr));
 11531		}
 11532	
 11533		origin = BGP_ORIGIN_IGP;
 11534		if (aggregate->incomplete_origin_count > 0)
 11535			origin = BGP_ORIGIN_INCOMPLETE;
 11536		else if (aggregate->egp_origin_count > 0)
 11537			origin = BGP_ORIGIN_EGP;
 11538	
 11539		if (aggregate->origin != BGP_ORIGIN_UNSPECIFIED)
 11540			origin = aggregate->origin;
 11541	
 11542		if (aggregate->as_set) {
 11543			/* Retrieve aggregate route's as-path.
 11544			 */
 11545			if (aggregate->aspath)
 11546				aspath = aspath_dup(aggregate->aspath);
 11547	
 11548			/* Retrieve aggregate route's community.
 11549			 */
 11550			if (aggregate->community)
 11551				community = community_dup(aggregate->community);
 11552	
 11553			/* Retrieve aggregate route's ecommunity.
 11554			 */
 11555			if (aggregate->ecommunity)
 11556				ecommunity = ecommunity_dup(aggregate->ecommunity);
 11557	
 11930	
 11931		/* UPA (Unreachable Prefix Announcement) configuration */
 11932		aggregate->upa_enabled = upa_enabled;
 11933		aggregate->upa_drop = upa_drop;
 11934		aggregate->upa_max_routes = upa_max_routes;
 11935	
 11936		if (BGP_DEBUG(upa, UPA))
 11937			zlog_debug("%s: aggregate %pFX upa_enabled=%d upa_drop=%d upa_max_routes=%u",
 11938				   __func__, &p, upa_enabled, upa_drop, upa_max_routes);
 11939	
 11940		bgp_dest_set_bgp_aggregate_info(dest, aggregate);
 11941	
 11942		/* Aggregate address insert into BGP routing table. */
 11943		if (!bgp_aggregate_route(bgp, &p, afi, safi, aggregate)) {
 11944			/* Keep table state consistent and avoid stale aggregate pointer. */
 11945			bgp_dest_set_bgp_aggregate_info(dest, NULL);
 11946			bgp_aggregate_free(aggregate);
 11947			bgp_dest_unlock_node(dest);
 11948			return CMD_WARNING_CONFIG_FAILED;
 11949		}
 11950	
 11951		/* Handle UPA origination/withdrawal based on configuration change */
 11952		if (upa_enabled && !old_upa_enabled) {
 11953			/* UPA was just enabled - originate for existing unreachable prefixes */
 11954			if (BGP_DEBUG(upa, UPA))
 12044		if (no)
 12045			return bgp_aggregate_unset(vty, prefix_s, AFI_IP, safi);
 12046	
 12047		return bgp_aggregate_set(vty, prefix_s, AFI_IP, safi, rmap_name, summary_only != NULL,
 12048					 as_set, origin, match_med != NULL, suppress_map, upa_enabled,
 12049					 upa_drop_flag, upa_max);
 12050	}
 12051	
 12052	void bgp_free_aggregate_info(struct bgp_aggregate *aggregate)
 12053	{
 12054		if (aggregate->community)
 12055			community_free(&aggregate->community);
 12056	
 12057		hash_clean_and_free(&aggregate->community_hash,
 12058				    bgp_aggr_community_remove);
 12059	
 12060		if (aggregate->ecommunity)
 12061			ecommunity_free(&aggregate->ecommunity);
 12062	
 12063		hash_clean_and_free(&aggregate->ecommunity_hash,
   186	
   187	unsigned int string_hash_make(const char *str)
   188	{
   189		unsigned int hash = 0;
   190	
   191		while (*str)
   192			hash = (hash * 33) ^ (unsigned int)*str++;
   193	
   194		return hash;
   195	}
   196	
   197	void *hash_release(struct hash *hash, void *data)
   198	{
   199		void *ret = NULL;
   200		unsigned int key;
   201		unsigned int index;
   202		struct hash_bucket *bucket;
   203		struct hash_bucket *pp;
   204	
   205		key = (*hash->hash_key)(data);
   206		index = key & (hash->size - 1);
   207	
   208		for (bucket = pp = hash->index[index]; bucket; bucket = bucket->next) {
   209			if (bucket->key == key
   210			    && (*hash->hash_cmp)(bucket->data, data)) {
   211				int oldlen = hash->index[index]->len;
   212				int newlen = oldlen - 1;
   213	
   214				if (bucket == pp)
   215					hash->index[index] = bucket->next;
   216				else
   217					pp->next = bucket->next;
   218	
   219				if (hash->index[index])
   220					hash->index[index]->len = newlen;
   221				else
   222					hash->stats.empty++;
   223	
   224				hash_update_ssq(hash, oldlen, newlen);
   225	
   226				ret = bucket->data;
   227				XFREE(MTYPE_HASH_BUCKET, bucket);
   228				hash->count--;
   229				break;

exec
/usr/bin/bash -lc "rg -n '\\bbgp_aggregate_route\\(' build/frr-upstream-current/bgpd; nl -ba build/frr-upstream-current/lib/memory.h | sed -n '153,168p'; nl -ba build/t11-frr-aggregate-v2/community-rescan-fix.patch" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
build/frr-upstream-current/bgpd/bgp_route.h:1018:extern bool bgp_aggregate_route(struct bgp *bgp, const struct prefix *p,
build/frr-upstream-current/bgpd/bgp_routemap.c:5102:				(void)bgp_aggregate_route(bgp, bn_p, afi, safi,
build/frr-upstream-current/bgpd/bgp_route.c:10975:bool bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi,
build/frr-upstream-current/bgpd/bgp_route.c:11943:	if (!bgp_aggregate_route(bgp, &p, afi, safi, aggregate)) {
   153	#define XMALLOC(mtype, size)		qmalloc(mtype, size)
   154	#define XCALLOC(mtype, size)		qcalloc(mtype, size)
   155	#define XREALLOC(mtype, ptr, size)	qrealloc(mtype, ptr, size)
   156	#define XSTRDUP(mtype, str)		qstrdup(mtype, str)
   157	#define XCOUNTFREE(mtype, ptr)		qcountfree(mtype, ptr)
   158	#define XFREE(mtype, ptr)                                                      \
   159		do {                                                                   \
   160			qfree(mtype, ptr);                                             \
   161			ptr = NULL;                                                    \
   162		} while (0)
   163	
   164	static inline size_t mtype_stats_alloc(struct memtype *mt)
   165	{
   166		return mt->n_alloc;
   167	}
   168	
     1	--- bgpd/bgp_route.c.orig
     2	+++ bgpd/bgp_route.c
     3	@@ -11006,6 +11006,9 @@
     4	 	aggregate->count = 0;
     5	 	aggregate->incomplete_origin_count = 0;
     6	 	aggregate->egp_origin_count = 0;
     7	+	hash_clean_and_free(&aggregate->community_hash, bgp_aggr_community_remove);
     8	+	if (aggregate->community)
     9	+		community_free(&aggregate->community);
    10	 
    11	 	/* ORIGIN attribute: If at least one route among routes that are
    12	 	   aggregated has ORIGIN with the value INCOMPLETE, then the

codex
Yes. Clearing the standard-community hash at the start of `bgp_aggregate_route()` is logically consistent. The full walk increments a reference count for each eligible contributor. Keeping the old hash would count surviving contributors again and retain entries for contributors that are gone. The reset belongs in the full rebuild, where both aggregate configuration and route-map updates reach it. Incremental add and remove paths continue to use the rebuilt counts. [Patch](/home/loging/recrafted-bgp-topo-fuzz/build/t11-frr-aggregate-v2/community-rescan-fix.patch:7) · [Full rebuild](/home/loging/recrafted-bgp-topo-fuzz/build/frr-upstream-current/bgpd/bgp_route.c:10975)

I found no double-free, stale cache, or NULL-handling issue in this change. Hash entries own copies, and `aggregate->community` is a separate allocation. Incremental removal unlinks an entry before freeing it, so hash cleanup only frees entries still present. Both cleanup calls clear their pointers. An absent hash is safe, the first eligible community recreates it, and a walk with no eligible communities leaves the cache `NULL`. [Community lifecycle](/home/loging/recrafted-bgp-topo-fuzz/build/frr-upstream-current/bgpd/bgp_community.c:952) · [Hash cleanup](/home/loging/recrafted-bgp-topo-fuzz/build/frr-upstream-current/lib/hash.c:317)
hook: Stop
hook: Stop
hook: Stop Failed
hook: Stop Failed
tokens used
32,801
Yes. Clearing the standard-community hash at the start of `bgp_aggregate_route()` is logically consistent. The full walk increments a reference count for each eligible contributor. Keeping the old hash would count surviving contributors again and retain entries for contributors that are gone. The reset belongs in the full rebuild, where both aggregate configuration and route-map updates reach it. Incremental add and remove paths continue to use the rebuilt counts. [Patch](/home/loging/recrafted-bgp-topo-fuzz/build/t11-frr-aggregate-v2/community-rescan-fix.patch:7) · [Full rebuild](/home/loging/recrafted-bgp-topo-fuzz/build/frr-upstream-current/bgpd/bgp_route.c:10975)

I found no double-free, stale cache, or NULL-handling issue in this change. Hash entries own copies, and `aggregate->community` is a separate allocation. Incremental removal unlinks an entry before freeing it, so hash cleanup only frees entries still present. Both cleanup calls clear their pointers. An absent hash is safe, the first eligible community recreates it, and a walk with no eligible communities leaves the cache `NULL`. [Community lifecycle](/home/loging/recrafted-bgp-topo-fuzz/build/frr-upstream-current/bgpd/bgp_community.c:952) · [Hash cleanup](/home/loging/recrafted-bgp-topo-fuzz/build/frr-upstream-current/lib/hash.c:317)
