#define MODULE_LOG_PREFIX "cache"

#include "globals.h"
#include "module-cacheex.h"
#include "module-cw-cycle-check.h"
#include "oscam-array.h"
#include "oscam-cache.h"
#include "oscam-chk.h"
#include "oscam-client.h"
#include "oscam-ecm.h"
#include "oscam-garbage.h"
#include "oscam-lock.h"
#include "oscam-net.h"
#include "oscam-string.h"
#include "oscam-time.h"
#include "oscam-hashtable.h"
#ifdef CS_CACHEEX_AIO
#include "oscam-log.h"
#include "oscam-conf.h"
#include "oscam-config.h"

#define cs_cache_matcher "oscam.cachematch"

#endif


// CACHE functions **************************************************************+
struct s_pushclient
{
	struct s_client *cl;
	struct s_pushclient *next_push;
};

typedef struct cw_t
{
	uint8_t             cw[16];
	uint8_t             odd_even;            // odd/even byte (0x80 0x81)
	uint8_t             cwc_cycletime;
	uint8_t             cwc_next_cw_cycle;
	uint8_t             got_bad_cwc;         // used by cycle check
	uint16_t            caid;                // first caid received
	uint32_t            prid;                // first prid received
	uint16_t            srvid;               // first srvid received
	struct s_reader     *selected_reader;    // first answering: reader
	struct s_client     *cacheex_src;        // first answering: cacheex client
	group_t             grp;                 // updated grp
	uint8_t             csp;                 // updated if answer from csp
	uint8_t             cacheex;             // updated if answer from cacheex
	uint8_t             localcards;          // updated if answer from local cards (or proxy using localcards option)
	uint8_t             proxy;               // updated if answer from local reader
	uint32_t            count;               // count of same cws receved
#ifdef CS_CACHEEX_AIO
	uint8_t				localgenerated;      // flag for local generated CWs
	uint8_t				cacheex_srcid[8];	 // cacheex: src-id
	struct timeb        first_recv_time;     // time of first cw received
	uint8_t				dont_use;			 // mark as dont use (too early, low entropy)
	uint8_t				cacheex_hop;
#endif
	// for push out
	pthread_rwlock_t    pushout_client_lock;
	struct s_pushclient *pushout_client;     // list of clients that pushing cw
	// end push out
	node                ht_node;             // node for hash table
	node                ll_node;             // node for linked list
} CW;

typedef struct cache_t
{
	hash_table          ht_cw;
	list                ll_cw;
	struct timeb        upd_time;            // updated time. Update time at each cw got
	struct timeb        first_recv_time;     // time of first cw received
	uint32_t            csp_hash;
#ifdef CS_CACHEEX_AIO
	uint64_t 			cpsmerged;			// caid,provid,srvid merged
#endif
	node                ht_node;             // node for hash table
	node                ll_node;             // node for linked list
} ECMHASH;

#ifdef CS_CACHEEX_AIO
typedef struct cps_t {
	node 				ht_cps_node;
	uint32_t			csp_hash;
	uint64_t 			cpsmerged;
} CPS;

typedef struct cw_cache_t
{
	uint8_t             cw[16];
	uint16_t            caid;
	uint32_t            prid;
	uint16_t            srvid;
	int8_t				dont_use;
	struct timeb        first_recv_time;     // time of first cw received
	struct timeb        upd_time;            // updated time. Update time at each cw got
	node				ht_node;
	node				ll_node;
} CW_CACHE;

typedef struct cw_cache_setting_t
{
	int8_t			mode;
	uint16_t		timediff_old_cw;
} CW_CACHE_SETTING;

typedef struct autodetect_good_nodes {
	node 				ht_agn_node;
	uint64_t			count;
	uint64_t 			node_id;
	uint16_t            caid;
} AGN;

typedef struct cacheex_hashtable_nodelist
{
	uint16_t					caid;
	uint64_t					nodeid;
	uint8_t						autodetected;
	uint64_t					count;
	node						ht_node;
} CX_HT_NL;
#endif

static pthread_rwlock_t cache_lock;
#ifdef CS_CACHEEX_AIO
static pthread_rwlock_t cw_cache_lock;
static pthread_rwlock_t cps_cache_lock;
pthread_rwlock_t agn_cache_lock;
pthread_rwlock_t bl_cache_lock;
pthread_rwlock_t wl_cache_lock;
#endif
static hash_table ht_cache;
#ifdef CS_CACHEEX_AIO
static hash_table ht_cw_cache;
static hash_table ht_cps_cache;
hash_table ht_agn_cache;
hash_table ht_bl_cache;
hash_table ht_wl_cache;
#endif
static list ll_cache;
#ifdef CS_CACHEEX_AIO
static list ll_cw_cache;
#endif
static int8_t cache_init_done = 0;

#ifdef CS_CACHEEX_AIO
static int8_t cw_cache_init_done = 0;
#ifdef CS_CACHEEX_AIO
#define CW_COUNT_FLAG_MASK UINT32_C(0x1F000000)
#define CW_COUNT_VAL_MASK  UINT32_C(0x00FFFFFF)
#endif

static uint32_t lg_cache_size = 0;

void init_cw_cache(void)
{
#ifdef CS_CACHEEX
	if(cfg.cw_cache_size > 0 || cfg.cw_cache_memory > 0)
	{
		init_hash_table(&ht_cw_cache, &ll_cw_cache);
		if (pthread_rwlock_init(&cw_cache_lock,NULL) != 0)
			{ cs_log("Error creating lock cw_cache_lock!"); }
		else
			{ cw_cache_init_done = 1; }
	}
#endif
}
#endif

void init_cache(void)
{
	init_hash_table(&ht_cache, &ll_cache);
	if (pthread_rwlock_init(&cache_lock,NULL) != 0)
		{ cs_log("Error creating lock cache_lock!"); }
	else
		{ cache_init_done = 1; }

#ifdef CS_CACHEEX_AIO
	init_hash_table_matcher(&ht_cps_cache);
	if (pthread_rwlock_init(&cps_cache_lock,NULL) != 0)
	{
		cs_log("Error creating lock cps_cache_lock!");
		cache_init_done = 0;
	}
	else
	{
		cache_init_done = 1;
	}

	tommy_hashlin_init(&ht_bl_cache);
	if (pthread_rwlock_init(&bl_cache_lock,NULL) != 0)
	{
		cs_log("Error creating lock bl_cache_lock!");
		cache_init_done = 0;
	}
	else
	{
		cache_init_done = 1;
	}

	tommy_hashlin_init(&ht_wl_cache);
	if (pthread_rwlock_init(&wl_cache_lock,NULL) != 0)
	{
		cs_log("Error creating lock wl_cache_lock!");
		cache_init_done = 0;
	}
	else
	{
		cache_init_done = 1;
	}

	tommy_hashlin_init(&ht_agn_cache);
	if (pthread_rwlock_init(&agn_cache_lock,NULL) != 0)
	{
		cs_log("Error creating lock agn_cache_lock!");
		cache_init_done = 0;
	}
	else
	{
		cache_init_done = 1;
	}

	if (!cfg.ll_cacheex_blocklist)
	{
		cfg.ll_cacheex_blocklist = ll_create("ll_cacheex_blocklist");
	}
	if (!cfg.ll_cacheex_whitelist)
	{
		cfg.ll_cacheex_whitelist = ll_create("ll_cacheex_whitelist");
	}
	if (!cfg.ll_cacheex_wl_nodes_caid)
	{
		cfg.ll_cacheex_wl_nodes_caid = ll_create("ll_cacheex_wl_nodes_caid");
	}
#endif
}

void free_cache(void)
{
	cleanup_cache(true);
#ifdef CS_CACHEEX_AIO
	cw_cache_cleanup(true);
	ecm_cache_cleanup(true);

	// ht agn/bl/wl clean:
	tommy_hashlin_foreach(&ht_agn_cache, free);
	tommy_hashlin_foreach(&ht_bl_cache, free);
	tommy_hashlin_foreach(&ht_wl_cache, free);

	cw_cache_init_done = 0;
	deinitialize_hash_table(&ht_cw_cache);
	tommy_hashlin_done(&ht_agn_cache);
	tommy_hashlin_done(&ht_bl_cache);
	tommy_hashlin_done(&ht_wl_cache);

	pthread_rwlock_destroy(&cw_cache_lock);
	pthread_rwlock_destroy(&agn_cache_lock);
	pthread_rwlock_destroy(&bl_cache_lock);
	pthread_rwlock_destroy(&wl_cache_lock);
#endif
	cache_init_done = 0;
	deinitialize_hash_table(&ht_cache);
	pthread_rwlock_destroy(&cache_lock);
}

#ifdef CS_CACHEEX_AIO
uint32_t cache_size_lg(void)
{
	if(!cache_init_done)
		{ return 0; }

	return lg_cache_size;
}

uint32_t cache_size_cps(void)
{
	if(!cache_init_done)
		return 0;

	return count_hash_table(&ht_cps_cache);
}

uint32_t blocklist_size(void)
{
	uint32_t sum = 0;

	if(ll_has_elements(cfg.ll_cacheex_blocklist))
	{
		sum += ll_count(cfg.ll_cacheex_blocklist);
	}

	if (cache_init_done)
	{
		SAFE_RWLOCK_RDLOCK(&bl_cache_lock);
		sum += tommy_hashlin_count(&ht_bl_cache);
		SAFE_RWLOCK_UNLOCK(&bl_cache_lock);
	}

	return sum;
}
#endif

uint32_t cache_size(void)
{
	if(!cache_init_done)
		{ return 0; }

	return count_hash_table(&ht_cache);
}

static uint8_t count_sort(CW *a, CW *b)
{
	if (a->count == b->count) return 0;
	return (a->count > b->count) ? -1 : 1; // DESC order by count
}

#ifdef CS_CACHEEX_AIO
static uint8_t time_sort(CW_CACHE *a, CW_CACHE *b)
{
	if (((int64_t)(a->upd_time.time) * 1000ull + (int64_t) a->upd_time.millitm) == ((int64_t)(b->upd_time.time) * 1000ull + (int64_t) b->upd_time.millitm)) return 0;
	return (((int64_t)(a->upd_time.time) * 1000ull + (int64_t) a->upd_time.millitm) > ((int64_t)(b->upd_time.time) * 1000ull + (int64_t) b->upd_time.millitm)) ? -1 : 1;
}
#endif

uint8_t check_is_pushed(void *cwp, struct s_client *cl)
{
	struct s_pushclient *cl_tmp;
	CW* cw = (CW*)cwp;
	bool pushed=false;

	SAFE_RWLOCK_RDLOCK(&cw->pushout_client_lock);
	for (cl_tmp = cw->pushout_client; cl_tmp; cl_tmp = cl_tmp->next_push)
	{
		if(cl_tmp->cl==cl)
		{
			pushed=true;
			break;
		}
	}

	if(!pushed)
	{
		SAFE_RWLOCK_UNLOCK(&cw->pushout_client_lock);
		SAFE_RWLOCK_WRLOCK(&cw->pushout_client_lock);

		struct s_pushclient *new_push_client;
		if(cs_malloc(&new_push_client, sizeof(struct s_pushclient)))
		{
			new_push_client->cl=cl;

			new_push_client->next_push=cw->pushout_client;
			cw->pushout_client=new_push_client;
		}

		SAFE_RWLOCK_UNLOCK(&cw->pushout_client_lock);
		return 0;
	}
	else
	{
		SAFE_RWLOCK_UNLOCK(&cw->pushout_client_lock);
		return 1;
	}
}

uint8_t get_odd_even(ECM_REQUEST *er)
{
	return (er->ecm[0] != 0x80 && er->ecm[0] != 0x81 ? 0 : er->ecm[0]);
}


CW *get_first_cw(ECMHASH *ecmhash, ECM_REQUEST *er
#ifdef CS_CACHEEX_AIO
, bool cpsHit
#endif
)
{
	if(!ecmhash) return NULL;

	node *j;
	CW *cw;

	j = get_first_node_list(&ecmhash->ll_cw);
	while (j) {
		cw = get_data_from_node(j);
#ifdef CS_CACHEEX_AIO
		if (cw && !cw->got_bad_cwc && (cpsHit || (cw->odd_even == get_odd_even(er) && !__atomic_load_n(&cw->dont_use, __ATOMIC_ACQUIRE))))
#else
		if(cw && cw->odd_even == get_odd_even(er) && !cw->got_bad_cwc)
#endif
			return cw;

		j = j->next;
	}

	return NULL;
}

int compare_csp_hash(const void *arg, const void *obj)
{
	uint32_t h = ((const ECMHASH*)obj)->csp_hash;
	return memcmp(arg, &h, 4);
}

#ifdef CS_CACHEEX_AIO
static int compare_cps(const void *arg, const void *obj)
{
	uint64_t cps = ((const CPS*)obj)->cpsmerged;
	return memcmp(arg, &cps, 8);
}

static inline uint64_t make_cpsmerged(uint16_t caid, uint32_t prid, uint16_t srvid)
{
	return ((uint64_t)caid << 40) | (((uint64_t)prid & 0xFFFFFF) << 16) | srvid;
}

static int compare_agn(const void *arg, const void *obj)
{
	uint64_t agn = ((const AGN*)obj)->node_id;
	return memcmp(arg, &agn, 8);
}
#endif

static int compare_cw(const void *arg, const void *obj)
{
	return memcmp(arg, ((const CW*)obj)->cw, 16);
}

#ifdef CS_CACHEEX_AIO
static int compare_cw_cache(const void *arg, const void *obj)
{
	return memcmp(arg, ((const CW_CACHE*)obj)->cw, 16);
}
#endif

static bool cwcycle_check_cache(struct s_client *cl, ECM_REQUEST *er, CW *cw
#ifdef CS_CACHEEX_AIO
, bool cpsHit
#endif
)
{
	(void)cl; (void)er; (void)cw;
#ifdef CS_CACHEEX_AIO
	if (!cpsHit)
	{
#endif
#ifdef CW_CYCLE_CHECK
	if(cw->got_bad_cwc)
		return 0;

	uint8_t cwc_ct   = cw->cwc_cycletime > 0 ? cw->cwc_cycletime : 0;
	uint8_t cwc_ncwc = cw->cwc_next_cw_cycle < 2 ? cw->cwc_next_cw_cycle : 2;
	if(checkcwcycle(cl, er, NULL, cw->cw, 0, cwc_ct, cwc_ncwc) != 0)
	{
		cs_log_dbg(D_CWC | D_LB, "{client %s, caid %04X, srvid %04X} [check_cache] cyclecheck passed ecm in INT. cache.", (cl ? cl->account->usr : "-"), er->caid, er->srvid);
	}
	else
	{
#ifdef CS_CACHEEX_AIO
		if(!er->localgenerated || cfg.dropbadcws)
		{
#endif
			cs_log_dbg(D_CWC, "cyclecheck [BAD CW Cycle] from Int. Cache detected.. {client %s, caid %04X, srvid %04X} [check_cache] -> skip cache answer", (cl ? cl->account->usr : "-"), er->caid, er->srvid);
			cw->got_bad_cwc = 1; // no need to check it again
			return 0;
#ifdef CS_CACHEEX_AIO
		}
		else
		{
			cs_log_dbg(D_CWC, "cyclecheck [BAD CW Cycle] from Int. Cache detected.. {client %s, caid %04X, srvid %04X} [check_cache] -> lg-flagged CW -> do nothing", (cl ? cl->account->usr : "-"), er->caid, er->srvid);
		}
#endif
	}
#endif
#ifdef CS_CACHEEX_AIO
	}
#endif
	return 1;
}

/*
 * This function returns cw (mostly received) in cache for er, or NULL if not found.
 * IMPORTANT:
 * 		- If found, DON'T forget to free returned ecm, because it is a copy useful to get data
 * 		- If found, and cacheex_src client of returned ecm is not NULL, and we want to access it,
 *        remember to check for its validity (client structure is still existent)
 *        E.g.: if(ecm->cacheex_src && is_valid_client(ecm->cacheex_src) && !ecm->cacheex_src->kill)
 *        We don't want make this stuff here to avoid useless cpu time if outside function we would not access to it.
 */
struct ecm_request_t *check_cache(ECM_REQUEST *er, struct s_client *cl)
{
	if(!cache_init_done || !er->csp_hash) return NULL;

	ECM_REQUEST *ecm = NULL;
	ECMHASH *result;
	CW *cw;
	group_t grp = cl ? cl->grp : 0;

#ifdef CS_CACHEEX_AIO
	bool cpsHit = false;
	char channame[32], schaninfo[64];
#endif

	SAFE_RWLOCK_RDLOCK(&cache_lock);

	result = find_hash_table(&ht_cache, &er->csp_hash, sizeof(uint32_t),&compare_csp_hash);
#ifdef CS_CACHEEX_AIO
	cw = get_first_cw(result, er, false);
	if (!cw && cl && cl->account && cl->account->cache_match_enable)
	{
		uint64_t cpsmerged;
		struct s_cache_matcher *entry = cfg.cache_matcher;

		while (entry)
		{
			if (
				(entry->caid == er->caid) &&
				(!entry->provid || entry->provid == er->prid) &&
				(!entry->srvid || entry->srvid == er->srvid))
			{
				cpsmerged = make_cpsmerged(entry->to_caid,
					((!entry->to_provid) ? er->prid : entry->to_provid),
					((!entry->to_srvid) ? er->srvid : entry->to_srvid));

				CPS *result_cps;
				SAFE_RWLOCK_RDLOCK(&cps_cache_lock);
				result_cps = find_hash_table_matcher(&ht_cps_cache, &cpsmerged, sizeof(cpsmerged), &compare_cps, &cpsmerged);
				SAFE_RWLOCK_UNLOCK(&cps_cache_lock);
				if (result_cps)
				{
					result = find_hash_table(&ht_cache, &result_cps->csp_hash, sizeof(int32_t), &compare_csp_hash);
					cw = get_first_cw(result, er, true);
					if (cw && !__atomic_load_n(&cw->dont_use, __ATOMIC_ACQUIRE))
					{
						struct s_client *clcall = cur_client();
						if (clcall && clcall->tid)
						{
							get_servicename_or_null(cl, er->srvid, er->prid, er->caid, channame, sizeof(channame));
							if (!channame[0])
							{
								schaninfo[0] = '\0';
							}
							else
							{
								snprintf(schaninfo, sizeof(schaninfo) - 1, " - %s", channame);
							}

							cs_log("%s cachematch(line: %i) request(%04X:%06X:%04X) cache(%04X:%06X:%04X)%s", cl->account->usr , entry->line, er->caid, er->prid, er->srvid, cw->caid, cw->prid, cw->srvid, schaninfo);
						}

						cpsHit = true;
						break;
					}
				}
			}
			entry = entry->next;
		}

		if (!cpsHit)
			goto out_err;
	}
	else if (!cw)
#else
	cw = get_first_cw(result, er);
	if (!cw)
#endif
		goto out_err;

	if(cw->csp // csp have no grp!
		|| !grp // csp client(no grp) searching for cache
		|| ((grp && cw->grp) && (grp & cw->grp)) // ecm group --> only when readers/ex-clients answer (e_found) it
#ifdef CS_CACHEEX_AIO
		|| cpsHit // ignore grp if cachematch hit
#endif
		)
 	{
#ifdef CS_CACHEEX_AIO
		if (!__atomic_load_n(&cw->dont_use, __ATOMIC_ACQUIRE))
		{
			uint16_t cw_min_time = 0;
			if (check_client(cl) && cl && cl->account && (cl->account->cw_min_time.cvnum > 0))
			{
				cw_min_time = caidvaluetab_get_value(&cl->account->cw_min_time, er->caid, 0);
			}
			else
			{
				cw_min_time = caidvaluetab_get_value(&cfg.cw_min_time, er->caid, 0);
			}

			if (cw_min_time)
			{
				// too early CW => dont use
				int64_t ecm_cw_time = 0;
				ecm_cw_time = comp_timeb(&cw->first_recv_time, &er->tps);

				if (ecm_cw_time >= 0 && ecm_cw_time < cw_min_time)
				{
					char cwstr[33];
					cs_hexdump(0, cw->cw, 16, cwstr, sizeof(cwstr));

					cs_log("CW %s - %04X:%06X:%04X in cache not used (peer: %s - srcid:  %" PRIu64 "X): time elapsed from ECM-request => CW first-income: %" PRId64 "ms < %hums", cwstr, er->caid, er->prid, er->srvid, is_valid_client(cw->cacheex_src) ? username(cw->cacheex_src) : "unknown", cacheex_node_id(cw->cacheex_srcid), ecm_cw_time, cw_min_time);
					__atomic_store_n(&cw->dont_use, 1, __ATOMIC_RELEASE);
					__atomic_store_n(&er->cw_dont_use, 1, __ATOMIC_RELEASE);
				}
			}
		}

		if (__atomic_load_n(&cw->dont_use, __ATOMIC_ACQUIRE) || __atomic_load_n(&er->cw_dont_use, __ATOMIC_ACQUIRE))
		{
			__atomic_store_n(&er->cw_dont_use, 1, __ATOMIC_RELEASE);
			goto out_err;
		}
#endif
 #ifdef CS_CACHEEX
		//if preferlocalcards=2 for this ecm request, we can server ONLY cw from localcards readers until stage<3
		if(er->preferlocalcards==2 && !cw->localcards && er->stage<3){
			goto out_err;
		}

		CWCHECK check_cw = get_cwcheck(er);

#ifdef CS_CACHEEX_AIO
		uint32_t cw_count_cleaned = cw->count;
		const uint32_t cw_count_lg_mask = UINT32_C(0x0F000000);
		const uint32_t cw_count_prio_mask = UINT32_C(0x10000000);

		if (cfg.cacheex_cwcheck_disable_lg_prio && (cw_count_cleaned & (cw_count_lg_mask | cw_count_prio_mask)) > 0)
		{
			cw_count_cleaned &= ~(cw_count_lg_mask | cw_count_prio_mask);
		}
#endif

		if((!cw->proxy && !cw->localcards) // cw received from ONLY cacheex/csp peers
			&& check_cw.counter>1
#ifdef CS_CACHEEX_AIO
			&& cw_count_cleaned < check_cw.counter
#else
			&& cw->count < check_cw.counter
#endif
			&& (check_cw.mode == 1 || !er->cacheex_wait_time_expired))
		{
			goto out_err;
		}

#ifdef CS_CACHEEX_AIO
		// client
		if( cl && cl->account && !cw->localgenerated
			&& !(chk_srvid_localgenerated_only_exception(er)) // service-based exception
			&& (cl->account->cacheex.localgenerated_only
				|| (chk_lg_only(er, &cl->account->cacheex.lg_only_tab))
				) // only lg-flagged CWs
		)
		{
			goto out_err;
		}
#endif
#endif

		if (!cwcycle_check_cache(cl, er, cw
#ifdef CS_CACHEEX_AIO
		, cpsHit
#endif
		))
			goto out_err;

		if (cs_malloc(&ecm, sizeof(ECM_REQUEST)))
		{
			ecm->rc = E_FOUND;
			ecm->rcEx = 0;
			memcpy(ecm->cw, cw->cw, 16);
			ecm->grp = cw->grp;
			ecm->selected_reader = cw->selected_reader;
			ecm->cwc_cycletime = cw->cwc_cycletime;
			ecm->cwc_next_cw_cycle = cw->cwc_next_cw_cycle;
			ecm->cacheex_src = cw->cacheex_src;
#ifdef CS_CACHEEX_AIO
			ecm->localgenerated = (cw->localgenerated) ? 1:0;
			if (cw->dont_use)
			{
				ecm->cw_dont_use = 1;
			}
			ecm->cacheex_hop = cw->cacheex_hop;
			memcpy(ecm->cacheex_srcid, cw->cacheex_srcid, 8);
#endif
			ecm->cw_count = cw->count;
		}
	}

out_err:
	SAFE_RWLOCK_UNLOCK(&cache_lock);
	return ecm;
}

#ifdef CS_CACHEEX_AIO
uint16_t get_cacheex_nopushafter(ECM_REQUEST *er)
{
	return caidvaluetab_get_value(&cfg.cacheex_nopushafter_tab, er->caid, 0);
}
#endif

static void cacheex_cache_add(ECM_REQUEST *er, ECMHASH *result, CW *cw, bool add_new_cw)
{
	(void)er; (void)result; (void)cw; (void)add_new_cw;
#ifdef CS_CACHEEX
	er->cw_cache = cw;
	cacheex_cache_push(er);

	// cacheex debug log lines and cw diff stuff
	if(!check_client(er->cacheex_src))
		return;

#ifdef CS_CACHEEX_AIO
	if (!er->cw_dont_use)
	{
		if (add_new_cw)
		{
			if (er->localgenerated)
			{
				er->cacheex_src->cwcacheexgotlg_first++;
			}
			else
			{
				er->cacheex_src->cwcacheexgot_first++;
			}
		}

		if (D_CACHEEX & cs_dblevel)
		{
			if(!add_new_cw)
			{
				debug_ecm(D_CACHEEX| D_CSP, "got duplicate pushed ECM %s from %s - hop %i %s, src-nodeid %" PRIu64 "X", buf, er->from_csp ? "csp" : username(er->cacheex_src), ll_count(er->csp_lastnodes), er->localgenerated ? "(lg)" : "", cacheex_node_id(er->cacheex_srcid));
				cacheex_list_hop_nodeids(er);
				return;
			}

			debug_ecm(D_CACHEEX|D_CSP, "got pushed ECM %s from %s - hop %i %s, src-nodeid %" PRIu64 "X", buf, er->from_csp ? "csp" : username(er->cacheex_src), ll_count(er->csp_lastnodes), er->localgenerated ? "(lg)" : "", cacheex_node_id(er->cacheex_srcid));
			cacheex_list_hop_nodeids(er);
		}
		else
		{
#endif
		if(!add_new_cw)
		{
#ifdef CS_CACHEEX_AIO
			debug_ecm(D_CACHEEX| D_CSP, "got duplicate pushed ECM %s from %s - hop %i %s", buf, er->from_csp ? "csp" : username(er->cacheex_src), ll_count(er->csp_lastnodes), er->localgenerated ? "(lg)" : "");
			cacheex_list_hop_nodeids(er);
#else
			debug_ecm(D_CACHEEX| D_CSP, "got duplicate pushed ECM %s from %s", buf, er->from_csp ? "csp" : username(er->cacheex_src));
#endif
			return;
		}

#ifdef CS_CACHEEX_AIO
			debug_ecm(D_CACHEEX|D_CSP, "got pushed ECM %s from %s - hop %i %s", buf, er->from_csp ? "csp" : username(er->cacheex_src), ll_count(er->csp_lastnodes), er->localgenerated ? "(lg)" : "");
			cacheex_list_hop_nodeids(er);
#else
		debug_ecm(D_CACHEEX|D_CSP, "got pushed ECM %s from %s", buf, er->from_csp ? "csp" : username(er->cacheex_src));
#endif

#ifdef CS_CACHEEX_AIO
		}
	}
#endif

	CW *cw_first = get_first_cw(result, er
#ifdef CS_CACHEEX_AIO
		, false
#endif
	);
	if(!cw_first
#ifdef CS_CACHEEX_AIO
		|| cw_first->dont_use || er->cw_dont_use
#endif
	)
		return;

	// compare er cw with mostly counted cached cw
	if(memcmp(er->cw, cw_first->cw, sizeof(er->cw)) != 0)
	{
		er->cacheex_src->cwcacheexerrcw++;
		if (er->cacheex_src->account)
			er->cacheex_src->account->cwcacheexerrcw++;

		if (((D_CACHEEX | D_CSP) & cs_dblevel)) // avoid useless operations if debug is not enabled
		{
			char cw1[16*3+2], cw2[16*3+2];
			cs_hexdump(0, er->cw, 16, cw1, sizeof(cw1));
			cs_hexdump(0, cw_first->cw, 16, cw2, sizeof(cw2));

			char ip1[INET6_ADDRSTRLEN] = "", ip2[INET6_ADDRSTRLEN] = "";
			if (check_client(er->cacheex_src))
				cs_strncpy(ip1, cs_inet_ntoa(er->cacheex_src->ip), sizeof(ip1));
			if (check_client(cw_first->cacheex_src))
				cs_strncpy(ip2, cs_inet_ntoa(cw_first->cacheex_src->ip), sizeof(ip2));
			else if (cw_first->selected_reader && check_client(cw_first->selected_reader->client))
				cs_strncpy(ip2, cs_inet_ntoa(cw_first->selected_reader->client->ip), sizeof(ip2));

#ifdef CS_CACHEEX_AIO
			uint8_t fakeF0 = 0, offset = 0;

			if(get_odd_even(er) == 0x81)
				offset = 8;

			if(
				(cw_first->cw[7+offset] != 0x00 && er->cw[7+offset] != 0x00)
				&& (cw_first->cw[7+offset] ^ 0xF0) == er->cw[7+offset]
			)
			{
				fakeF0 = 1;
			}

			debug_ecm(D_CACHEEX | D_CSP, "WARNING: Different CWs %s from %s(%s)<>%s(%s): %s<>%s lg: %i<>%i, hop:%02i, src-nodeid: %" PRIu64 "X%s", buf,
#else
			debug_ecm(D_CACHEEX| D_CSP, "WARNING: Different CWs %s from %s(%s)<>%s(%s): %s<>%s ", buf,
#endif
				er->from_csp ? "csp" : username(er->cacheex_src), ip1,
				check_client(cw_first->cacheex_src)?username(cw_first->cacheex_src):(cw_first->selected_reader?cw_first->selected_reader->label:"unknown/csp"), ip2,
#ifdef CS_CACHEEX_AIO
				cw1, cw2, er->localgenerated, cw_first->localgenerated, er->csp_lastnodes ? ll_count(er->csp_lastnodes) : 0, er->csp_lastnodes ? cacheex_node_id(er->cacheex_srcid): 0, fakeF0 ? " [last byte xor 0xF0]" : "");
#else
				cw1, cw2);
#endif
#ifdef WITH_DEBUG
			if(cs_dblevel & D_CACHEEX)
			{
				LL_LOCKITER *li = ll_li_create(er->csp_lastnodes, 0);
				uint8_t *nodeid;
				uint8_t hops = 0;
				while((nodeid = ll_li_next(li)))
				{
					cs_log_dbg(D_CACHEEX, "Different CW-nodelist hop%02u: %" PRIu64 "X", ++hops, cacheex_node_id(nodeid));
				}
				ll_li_destroy(li);
			}
#endif
		}
	}
#endif
}

#ifdef CS_CACHEEX_AIO
CW_CACHE_SETTING get_cw_cache(ECM_REQUEST *er)
{
	int32_t i, timediff_old_cw = 0;
	int8_t mode = 0;

	for(i = 0; i < cfg.cw_cache_settings.cwchecknum; i++)
	{
		CWCHECKTAB_DATA *d = &cfg.cw_cache_settings.cwcheckdata[i];

		if(i == 0 && d->caid <= 0)
		{
			mode = d->mode;
			timediff_old_cw = d->counter;
			continue; //check other, only valid for unset
		}

		if(d->caid == er->caid || d->caid == er->caid >> 8 || ((d->cmask >= 0 && (er->caid & d->cmask) == d->caid) || d->caid == -1))
		{
			if((d->prid >= 0 && d->prid == (int32_t)er->prid) || d->prid == -1)
			{
				if((d->srvid >= 0 && d->srvid == er->srvid) || d->srvid == -1)
				{
					mode = d->mode;
					timediff_old_cw = d->counter;
					break;
				}
			}
		}
	}

	//check for correct values
	if(mode>3 || mode<0) mode=0;
	if(timediff_old_cw<1) timediff_old_cw=0;

	CW_CACHE_SETTING cw_cache_setting;
	memset(&cw_cache_setting, 0, sizeof(CW_CACHE_SETTING));
	cw_cache_setting.mode = mode;
	cw_cache_setting.timediff_old_cw = timediff_old_cw;

	return cw_cache_setting;
}

bool cw_cache_check(ECM_REQUEST *er)
{
	if ( chk_is_null_CW(er->cw))
	{
		cs_log_dump_dbg(D_CW_CACHE, er->cw, 16, "[cw_cache] null CW skipped");
		return false;
	}

	if(cw_cache_init_done)
	{
		CW_CACHE_SETTING cw_cache_setting = get_cw_cache(er);
		if(cw_cache_setting.mode > 0)
		{
			CW_CACHE *cw_cache = NULL;
			SAFE_RWLOCK_WRLOCK(&cw_cache_lock);
			cw_cache = find_hash_table(&ht_cw_cache, &er->cw, sizeof(er->cw), &compare_cw_cache);
			// add cw to ht_cw_cache if < cw_cache_size
			if(!cw_cache)
			{
				// cw_cache-size(count/memory) pre-check
				if(
					(cfg.cw_cache_size && (cfg.cw_cache_size > tommy_hashlin_count(&ht_cw_cache)))
					|| 	(cfg.cw_cache_memory && (cfg.cw_cache_memory*1024*1024 > (2 * tommy_hashlin_memory_usage(&ht_cw_cache))))
				)
				{
					if(cs_malloc(&cw_cache, sizeof(CW_CACHE)))
					{
						memcpy(cw_cache->cw, er->cw, sizeof(er->cw));
						cw_cache->caid = er->caid;
						cw_cache->prid = er->prid;
						cw_cache->srvid = er->srvid;
						cw_cache->dont_use = er->cw_dont_use;
						cs_ftime(&cw_cache->first_recv_time);
						cs_ftime(&cw_cache->upd_time);

						tommy_hashlin_insert(&ht_cw_cache, &cw_cache->ht_node, cw_cache, tommy_hash_u32(0, &er->cw, sizeof(er->cw)));
						tommy_list_insert_tail(&ll_cw_cache, &cw_cache->ll_node, cw_cache);

						SAFE_RWLOCK_UNLOCK(&cw_cache_lock);
						return true;
					}
					else
					{
						SAFE_RWLOCK_UNLOCK(&cw_cache_lock);
						cs_log("[cw_cache] ERROR: NO added HASH to cw_cache!!");
						return false;
					}
				}
				else
				{
					// clean cache call;
					SAFE_RWLOCK_UNLOCK(&cw_cache_lock);
					cw_cache_cleanup(false);
					return false;
				}
			}
			// cw found
			else
			{
				char cw1[16*3+2];
				char cw2[16*3+2];
				int8_t drop_cw = 0;
				int64_t gone_diff = 0;

				gone_diff = comp_timeb(&er->tps, &cw_cache->first_recv_time);

				if(D_CW_CACHE & cs_dblevel)
				{
					cs_hexdump(0, cw_cache->cw, 16, cw1, sizeof(cw1));
					cs_hexdump(0, er->cw, 16, cw2, sizeof(cw2));
				}

				// drop dont_use CWs
				if (cw_cache->dont_use)
				{
					cs_log_dbg(D_CW_CACHE,"[dont_use] cache: %04X:%06X:%04X:%s | in: %04X:%06X:%04X:%s %s - hop %i%s, src-nodeid %" PRIu64 "X", cw_cache->caid, cw_cache->prid, cw_cache->srvid, cw1, er->caid, er->prid, er->srvid, cw2, (er->selected_reader && cs_strlen(er->selected_reader->label)) ? er->selected_reader->label : username(er->cacheex_src), ll_count(er->csp_lastnodes), (er->localgenerated) ? " (lg)" : "", er->csp_lastnodes ? cacheex_node_id(er->cacheex_srcid): 0);
					cs_log_dbg(D_CW_CACHE,"incoming CW dropped - current cw_cache_size: %i - cw_cache-mem-size: %iMiB", count_hash_table(&ht_cw_cache), 2*(int)tommy_hashlin_memory_usage(&ht_cw_cache)/1024/1024);
					SAFE_RWLOCK_UNLOCK(&cw_cache_lock);
					return false;
				}

				if(cw_cache_setting.timediff_old_cw > 0 && gone_diff > cw_cache_setting.timediff_old_cw) // late (>cw_cache_setting.timediff_old_cw) cw incoming
				{
					// log every dupe cw
					if(cs_dblevel & D_CW_CACHE)
					{
						cs_log_dbg(D_CW_CACHE,"[dupe CW] cache: %04X:%06X:%04X:%s | in: %04X:%06X:%04X:%s | diff(now): %"PRIi64" ms > %"PRIu16" - %s - hop %i%s, src-nodeid %" PRIu64 "X", cw_cache->caid, cw_cache->prid, cw_cache->srvid, cw1, er->caid, er->prid, er->srvid, cw2, gone_diff, cw_cache_setting.timediff_old_cw, (er->selected_reader && cs_strlen(er->selected_reader->label)) ? er->selected_reader->label : username(er->cacheex_src), ll_count(er->csp_lastnodes), (er->localgenerated) ? " (lg)" : "", er->csp_lastnodes ? cacheex_node_id(er->cacheex_srcid): 0);
					}

					if(cw_cache->srvid == er->srvid && cw_cache->caid == er->caid) // same cw for same caid&srvid
					{
						cs_ftime(&cw_cache->upd_time);
						cs_log_dbg(D_CW_CACHE,"[late CW] cache: %04X:%06X:%04X:%s | in: %04X:%06X:%04X:%s | diff(now): %"PRIi64" ms > %"PRIu16" - %s - hop %i%s", cw_cache->caid, cw_cache->prid, cw_cache->srvid, cw1, er->caid, er->prid, er->srvid, cw2, gone_diff, cw_cache_setting.timediff_old_cw, (er->selected_reader && cs_strlen(er->selected_reader->label)) ? er->selected_reader->label : username(er->cacheex_src), ll_count(er->csp_lastnodes), (er->localgenerated) ? " (lg)" : "");
						drop_cw=1;

					}
					else if(cw_cache->srvid != er->srvid) // same cw for different srvid & late
					{
						cs_ftime(&cw_cache->upd_time);
						cs_log_dbg(D_CW_CACHE,"[dupe&late CW] cache: %04X:%06X:%04X:%s | in: %04X:%06X:%04X:%s| diff(now): %"PRIi64" ms - %s - hop %i%s", cw_cache->caid, cw_cache->prid, cw_cache->srvid, cw1, er->caid, er->prid, er->srvid, cw2, gone_diff, (er->selected_reader && cs_strlen(er->selected_reader->label)) ? er->selected_reader->label : username(er->cacheex_src), ll_count(er->csp_lastnodes), (er->localgenerated) ? " (lg)" : "");
						drop_cw = 1;
					}
					else if(gone_diff > 15000) // same cw later as 15 secs
					{
#ifdef WITH_DEBUG
						if(cs_dblevel & D_CW_CACHE)
						{
							cs_log_dbg(D_CW_CACHE,"[late-15sec+ CW] cache: %04X:%06X:%04X:%s | in: %04X:%06X:%04X:%s | diff(now): %"PRIi64" ms > %"PRIu16" - %s - hop %i%s, src-nodeid %" PRIu64 "X", cw_cache->caid, cw_cache->prid, cw_cache->srvid, cw1, er->caid, er->prid, er->srvid, cw2, gone_diff, cw_cache_setting.timediff_old_cw, (er->selected_reader && cs_strlen(er->selected_reader->label)) ? er->selected_reader->label : username(er->cacheex_src), ll_count(er->csp_lastnodes), (er->localgenerated) ? " (lg)" : "", er->csp_lastnodes ? cacheex_node_id(er->cacheex_srcid): 0);
						}
#endif
						drop_cw = 1;
					}

					if(cw_cache_setting.mode > 1 && drop_cw)
					{
						// cw_cache->drop_count++;
						cs_log_dbg(D_CW_CACHE,"incoming CW dropped - current cw_cache_size: %i - cw_cache-mem-size: %iMiB", count_hash_table(&ht_cw_cache), 2*(int)tommy_hashlin_memory_usage(&ht_cw_cache)/1024/1024);
						SAFE_RWLOCK_UNLOCK(&cw_cache_lock);
						return false;
					}
				}
			}

			SAFE_RWLOCK_UNLOCK(&cw_cache_lock);
			return true;
		}
	}
	else
	{
		cs_log_dbg(D_CW_CACHE,"[cw_cache] cw_cache_init_done %i cfg.cw_cache_size: %u cfg.cw_cache_memory %u", cw_cache_init_done, cfg.cw_cache_size, cfg.cw_cache_memory);
		return true;
	}
	return true;
}
#endif

void add_cache(ECM_REQUEST *er)
{
	if(!cache_init_done || !er->csp_hash) return;
#ifdef CS_CACHEEX_AIO
	// cw_cache_check
	if(!cw_cache_check(er))
	{
		return;
	}

	uint64_t cpsmerged = make_cpsmerged(er->caid, er->prid, er->srvid);
#endif
	ECMHASH *result = NULL;
	CW *cw = NULL;
	bool add_new_cw=false;

	SAFE_RWLOCK_WRLOCK(&cache_lock);

	// add csp_hash to cache
	result = find_hash_table(&ht_cache, &er->csp_hash, sizeof(uint32_t), &compare_csp_hash);
	if(!result)
	{
		if(cs_malloc(&result, sizeof(ECMHASH)))
		{
			result->csp_hash = er->csp_hash;
#ifdef CS_CACHEEX_AIO
			result->cpsmerged = cpsmerged;
#endif
			init_hash_table(&result->ht_cw, &result->ll_cw);
			cs_ftime(&result->first_recv_time);
			add_hash_table(&ht_cache, &result->ht_node, &ll_cache, &result->ll_node, result, &result->csp_hash, sizeof(uint32_t));
		}
		else
		{
			SAFE_RWLOCK_UNLOCK(&cache_lock);
			cs_log("ERROR: NO added HASH to cache!!");
			return;
		}
	}

#ifdef CS_CACHEEX_AIO
	CPS *result_cps;
	SAFE_RWLOCK_WRLOCK(&cps_cache_lock);
	result_cps = find_hash_table_matcher(&ht_cps_cache, &cpsmerged, sizeof(cpsmerged), &compare_cps, &cpsmerged);
	if(!result_cps){
		if(cs_malloc(&result_cps, sizeof(CPS))){
			result_cps->csp_hash = result->csp_hash;
			result_cps->cpsmerged = cpsmerged;

			add_hash_table_matcher(&ht_cps_cache, &result_cps->ht_cps_node, result_cps, &cpsmerged, sizeof(cpsmerged));
		}
		else{
			SAFE_RWLOCK_UNLOCK(&cps_cache_lock);
			SAFE_RWLOCK_UNLOCK(&cache_lock);
			cs_log("ERROR: NO added HASH to cps-cache!!");
			return;
		}
	}
	else{
		result_cps->csp_hash = result->csp_hash;
	}
	SAFE_RWLOCK_UNLOCK(&cps_cache_lock);
#endif
	cs_ftime(&result->upd_time); // need to be updated at each cw! We use it for deleting this hash when no more cws arrive inside max_cache_time!

	//add cw to this csp hash
	cw = find_hash_table(&result->ht_cw, er->cw, sizeof(er->cw), &compare_cw);

	if(!cw)
	{
		if(count_hash_table(&result->ht_cw) >= 10) // max 10 different cws stored
		{
			SAFE_RWLOCK_UNLOCK(&cache_lock);
			return;
		}

		while(1)
		{
			if(cs_malloc(&cw, sizeof(CW)))
			{
				memcpy(cw->cw, er->cw, sizeof(er->cw));
				cw->odd_even = get_odd_even(er);
				cw->cwc_cycletime = er->cwc_cycletime;
				cw->cwc_next_cw_cycle = er->cwc_next_cw_cycle;
#ifdef CS_CACHEEX_AIO
				cw->count = er->cw_count & CW_COUNT_FLAG_MASK;
#else
				cw->count= 0;
#endif
				cw->csp = 0;
				cw->cacheex = 0;
				cw->localcards=0;
				cw->proxy=0;
				cw->grp = 0;
				cw->caid = er->caid;
				cw->prid = er->prid;
				cw->srvid = er->srvid;
				cw->selected_reader=er->selected_reader;
				cw->cacheex_src=er->cacheex_src;
				cw->pushout_client = NULL;
#ifdef CS_CACHEEX_AIO
				cs_ftime(&cw->first_recv_time);
				cw->dont_use = er->cw_dont_use;
				cw->cacheex_hop = er->cacheex_hop;
				memcpy(cw->cacheex_srcid, er->cacheex_srcid, 8);
#endif

				while(1)
				{
					if (pthread_rwlock_init(&cw->pushout_client_lock, NULL) == 0)
						break;

					cs_log("Error creating lock pushout_client_lock!");
					cs_sleepms(1);
				}

				add_hash_table(&result->ht_cw, &cw->ht_node, &result->ll_cw, &cw->ll_node, cw, cw->cw, sizeof(er->cw));
				add_new_cw=true;
				break;
			}

			cs_log("ERROR: NO added CW to cache!! Re-trying...");
			cs_sleepms(1);
		}
	}
#ifdef CS_CACHEEX_AIO
	uint8_t cxSameSrcid = 0;
	uint8_t cxSrcid[8] = { 0 };

	if (!add_new_cw && er->cacheex_src && memcmp(er->cacheex_srcid, cxSrcid, 8) != 0)
	{
		if (!memcmp(cw->cacheex_srcid, er->cacheex_srcid, 8))
		{
			cxSameSrcid = 1;
		}
	}

	if (!er->cw_dont_use && er->from_cacheex && (er->caid == 0x098C || er->caid == 0x098D))
	{
		CW *cw_first = get_first_cw(result, er, false);
		CX_NL_DATA wl_data;
		uint8_t whitelisted = 0;
		memset(&wl_data, 0, sizeof(wl_data));
		wl_data.nodeid = cacheex_node_id(er->cacheex_srcid);
		wl_data.permanent = 1;

		if(ll_contains_data(cfg.ll_cacheex_whitelist, &wl_data, sizeof(CX_NL_DATA)))
		{
			cs_log_dbg(D_CACHEEX, "ll_cacheex_whitelist -> %" PRIu64 "X whitelisted", cacheex_node_id(er->cacheex_srcid));
			whitelisted = 1;
		}

		uint64_t cxnode = cacheex_node_id(er->cacheex_srcid);
		SAFE_RWLOCK_RDLOCK(&wl_cache_lock);
		tommy_node *hti = tommy_hashlin_bucket(&ht_wl_cache, tommy_hash_u32(0, &cxnode, sizeof(cxnode)));
		while (hti)
		{
			CX_HT_NL *obj = hti->data;

			if (obj->caid == er->caid && cxnode == obj->nodeid)
			{
				cs_log_dbg(D_CACHEEX, "ht_wl_cache -> %" PRIu64 "X whitelisted", cxnode);
				whitelisted = 1;
				break;
			}
			hti = hti->next;
		}
		SAFE_RWLOCK_UNLOCK(&wl_cache_lock);

		if (cw_first && !whitelisted)
		{
			uint8_t i, sum_er = 0, sum_cw = 0;
			uint8_t offset = checkCWpart(er->cw, 0) ? 0 : 8;
			const size_t cw_len = sizeof(er->cw);
			if (offset >= cw_len)
				{ offset = 0; }

			for (i = 0; i < 8 && (size_t)(i + offset) < cw_len; i += 1)
			{
				if((er->cw[i + offset] & 0x0F) == (er->cw[i + offset] >> 4 & 0x0F))
				{
					sum_er++;
				}
				if((cw_first->cw[i + offset] & 0x0F) == (cw_first->cw[i + offset] >> 4 & 0x0F))
				{
					sum_cw++;
				}
			}

			if(sum_er != sum_cw)
			{
				uint8_t bl_ht_found = 0;
				char cwstr1[33];
				char cwstr2[33];

				if (sum_er < sum_cw)
				{
					er->cw_count |= 0x10000000;
					cw->count |= 0x10000000;
					__atomic_store_n(&cw_first->dont_use, 1, __ATOMIC_RELEASE);

					if (cfg.cacheex_bl_nodes_caid_autodetect)
					{
						// search
						cxnode = cacheex_node_id(cw_first->cacheex_srcid);
						SAFE_RWLOCK_WRLOCK(&bl_cache_lock);
						hti = tommy_hashlin_bucket(&ht_bl_cache, tommy_hash_u32(0, &cxnode, sizeof(cxnode)));
						while (hti)
						{
							CX_HT_NL *obj = hti->data;

							if (obj->caid == cw_first->caid && cxnode == obj->nodeid)
							{
								bl_ht_found = 1;
								obj->count++;
								break;
							}
							hti = hti->next;
						}

						if (!bl_ht_found)
						{
							// add
							CX_HT_NL *bl;
							if (cfg.cacheex_bl_nodes_caid_limit > 0
								&& tommy_hashlin_count(&ht_bl_cache) >= cfg.cacheex_bl_nodes_caid_limit)
							{
								cs_log_dbg(D_CACHEEX, "cacheex_bl_nodes_caid_limit reached (%u), skip autodetect insert",
									cfg.cacheex_bl_nodes_caid_limit);
							}
							else if (cs_malloc(&bl, sizeof(CX_HT_NL)))
							{
								bl->caid = cw_first->caid;
								bl->nodeid = cxnode;
								bl->autodetected = 1;
								bl->count++;
								tommy_hashlin_insert(&ht_bl_cache, &bl->ht_node, bl, tommy_hash_u32(0, &bl->nodeid, sizeof(bl->nodeid)));
							}
						}
						SAFE_RWLOCK_UNLOCK(&bl_cache_lock);
					}

					debug_ecm(D_CACHEEX | D_CSP, "Different CW - possible bad nodeid: %" PRIu64 "X - sum_er: %i sum_cw: %i %s", cacheex_node_id(cw_first->cacheex_srcid), sum_er, sum_cw, buf);
					cs_hexdump(0, er->cw, 16, cwstr1, sizeof(cwstr1));
					cs_hexdump(0, cw_first->cw, 16, cwstr2, sizeof(cwstr2));
					cs_log_dbg(D_CACHEEX, "Different CW - possible bad nodeid er->cw <> cw->cw %s<>%s",cwstr1, cwstr2);


				}
				else if (sum_er > sum_cw)
				{
					cw_first->count |= 0x10000000;
					__atomic_store_n(&er->cw_dont_use, 1, __ATOMIC_RELEASE);
					__atomic_store_n(&cw->dont_use, 1, __ATOMIC_RELEASE);

					if (cfg.cacheex_bl_nodes_caid_autodetect)
					{
						// search
						cxnode = cacheex_node_id(er->cacheex_srcid);
						SAFE_RWLOCK_WRLOCK(&bl_cache_lock);
						hti = tommy_hashlin_bucket(&ht_bl_cache, tommy_hash_u32(0, &cxnode, sizeof(cxnode)));
						while (hti)
						{
							CX_HT_NL *obj = hti->data;

							if (obj->caid == er->caid && cxnode == obj->nodeid)
							{
								bl_ht_found = 1;
								obj->count++;
								break;
							}
							hti = hti->next;
						}

						if (!bl_ht_found)
						{
							// add
							CX_HT_NL *bl;
							if (cfg.cacheex_bl_nodes_caid_limit > 0
								&& tommy_hashlin_count(&ht_bl_cache) >= cfg.cacheex_bl_nodes_caid_limit)
							{
								cs_log_dbg(D_CACHEEX, "cacheex_bl_nodes_caid_limit reached (%u), skip autodetect insert",
									cfg.cacheex_bl_nodes_caid_limit);
							}
							else if (cs_malloc(&bl, sizeof(CX_HT_NL)))
							{
								bl->caid = er->caid;
								bl->nodeid = cxnode;
								bl->autodetected = 1;
								bl->count++;
								tommy_hashlin_insert(&ht_bl_cache, &bl->ht_node, bl, tommy_hash_u32(0, &bl->nodeid, sizeof(bl->nodeid)));
							}
						}
						SAFE_RWLOCK_UNLOCK(&bl_cache_lock);
					}

					debug_ecm(D_CACHEEX | D_CSP, "Different CW - possible bad nodeid: %" PRIu64 "X - sum_er: %i sum_cw: %i %s", cacheex_node_id(er->cacheex_srcid), sum_er, sum_cw, buf);
					cs_hexdump(0, er->cw, 16, cwstr1, sizeof(cwstr1));
					cs_hexdump(0, cw_first->cw, 16, cwstr2, sizeof(cwstr2));
					cs_log_dbg(D_CACHEEX, "Different CW - possible bad nodeid er->cw <> cw->cw %s<>%s",cwstr1, cwstr2);

					if (config_enabled(WITH_DEBUG) && D_CACHEEX & cs_dblevel)
					{
						LL_LOCKITER *lihops = ll_li_create(er->csp_lastnodes, 0);
						uint8_t *nodeid;
						uint8_t hops = 0;
						while((nodeid = ll_li_next(lihops)))
						{
							cs_log_dbg(D_CACHEEX, "Different CW - possible bad nodeid: %" PRIu64 "X - hop%02u: %" PRIu64 "X", cacheex_node_id(er->cacheex_srcid), ++hops, cacheex_node_id(nodeid));
						}
						ll_li_destroy(lihops);
					}
				}
			}
			else	// auto good nodes
			{
				uint64_t cacheex_srcid = cacheex_node_id(er->cacheex_srcid);
				AGN *result_agn;
				SAFE_RWLOCK_WRLOCK(&agn_cache_lock);

				result_agn = find_hash_table_matcher(&ht_agn_cache, &cacheex_srcid, sizeof(cacheex_srcid), &compare_agn, &cacheex_srcid);
				if (!result_agn){
					if (cs_malloc(&result_agn, sizeof(AGN)))
					{
						result_agn->caid = er->caid;
						result_agn->count = 1;
						result_agn->node_id = cacheex_node_id(er->cacheex_srcid);

						add_hash_table_matcher(&ht_agn_cache, &result_agn->ht_agn_node, result_agn, &cacheex_srcid, sizeof(cacheex_srcid));
					}
						else
						{
							SAFE_RWLOCK_UNLOCK(&agn_cache_lock);
							SAFE_RWLOCK_UNLOCK(&cache_lock);
							cs_log("ERROR: NO added HASH to agn-cache!!");
							return;
						}
				}
				else
				{
					if (result_agn->caid == er->caid)
						result_agn->count++;
				}
				SAFE_RWLOCK_UNLOCK(&agn_cache_lock);
			}
		}

		if (whitelisted)
		{
			uint64_t cacheex_srcid = cacheex_node_id(er->cacheex_srcid);
			AGN *result_agn;
			SAFE_RWLOCK_WRLOCK(&agn_cache_lock);

			result_agn = find_hash_table_matcher(&ht_agn_cache, &cacheex_srcid, sizeof(cacheex_srcid), &compare_agn, &cacheex_srcid);
			if (!result_agn){
				if (cs_malloc(&result_agn, sizeof(AGN)))
				{
					result_agn->caid = er->caid;
					result_agn->count = 1;
					result_agn->node_id = cacheex_node_id(er->cacheex_srcid);

					add_hash_table_matcher(&ht_agn_cache, &result_agn->ht_agn_node, result_agn, &cacheex_srcid, sizeof(cacheex_srcid));
				}
					else
					{
						SAFE_RWLOCK_UNLOCK(&agn_cache_lock);
						SAFE_RWLOCK_UNLOCK(&cache_lock);
						cs_log("ERROR: NO added HASH to agn-cache!!");
						return;
					}
			}
			else
			{
				if (result_agn->caid == er->caid)
					result_agn->count++;
			}
			SAFE_RWLOCK_UNLOCK(&agn_cache_lock);
		}
	}
#endif
	// update if answered from csp/cacheex/local_proxy
	if(er->from_cacheex) cw->cacheex = 1;
	if(er->from_csp) cw->csp = 1;
	if(!er->cacheex_src)
	{
		if(is_localreader(er->selected_reader, er)) cw->localcards=1;
		else cw->proxy = 1;
	}

#ifdef CS_CACHEEX_AIO
	// copy flag for local generated CW
	if(er->localgenerated || (er->selected_reader && !is_network_reader(er->selected_reader)))
	{
		cw->localgenerated = 1;
		er->localgenerated = 1;
		// to favorite CWs with this flag while sorting
		if(!(cw->count & 0x0F000000))
		{
			cw->count |= 0x0F000000;
			lg_cache_size++;
		}
	}
	else
	{
		cw->localgenerated = 0;
	}
#endif

	// always update group and counter
	cw->grp |= er->grp;
#ifdef CS_CACHEEX_AIO
	if (!cxSameSrcid)
	{
		if (!cw->dont_use)
		{
			uint32_t inc = 1;
			if (er->cacheex_src != NULL)
			{
				if (er->cacheex_src->account && er->cacheex_src->account->cacheex.cw_multiplier > 1)
				{
					inc = er->cacheex_src->account->cacheex.cw_multiplier;
				}
				else if (er->cacheex_src->reader && er->cacheex_src->reader->cacheex.cw_multiplier > 1)
				{
					inc = er->cacheex_src->reader->cacheex.cw_multiplier;
				}
			}
			uint32_t flags = (cw->count | er->cw_count) & CW_COUNT_FLAG_MASK;
			uint32_t cur_val = cw->count & CW_COUNT_VAL_MASK;
			uint32_t new_val = (cur_val <= CW_COUNT_VAL_MASK - inc) ? (cur_val + inc) : CW_COUNT_VAL_MASK;
			cw->count = flags | new_val;
		}
	}
	else
	{
		uint8_t *first_node = ll_has_elements(er->csp_lastnodes);
		cs_log_dbg(D_CACHEEX, "got CW with same src-id: %" PRIu64 "X - hop1-id: %" PRIu64 "X - cw-count not increased\n", cacheex_node_id(er->cacheex_srcid), first_node ? cacheex_node_id(first_node) : 0);
		SAFE_RWLOCK_UNLOCK(&cache_lock);
		return;
	}
#else
	cw->count++;
#endif

#ifdef CS_CACHEEX_AIO
	// add count to er for checking @ cacheex_push
	if (!cw->dont_use)
	{
		uint32_t flags = (er->cw_count | cw->count) & CW_COUNT_FLAG_MASK;
		uint32_t er_val = er->cw_count & CW_COUNT_VAL_MASK;
		uint32_t cw_val = cw->count & CW_COUNT_VAL_MASK;
		uint32_t sum_val = (er_val <= CW_COUNT_VAL_MASK - cw_val) ? (er_val + cw_val) : CW_COUNT_VAL_MASK;
		er->cw_count = flags | sum_val;
	}
#endif
	// sort cw_list by counter (DESC order)
	if(cw->count>1)
		sort_list(&result->ll_cw, count_sort);

#ifdef CS_CACHEEX_AIO
	// dont push CWs flagged as dont_use
	if (cw->dont_use && cfg.cacheex_drop_block_or_not_allowlisted)
	{
		cs_log_dbg(D_CACHEEX, "cacheex: push denied, CW marked as dont use");
		SAFE_RWLOCK_UNLOCK(&cache_lock);
		return;
	}

	// dont push not flagged CWs - global
	if(!er->localgenerated &&
		(
			!chk_srvid_localgenerated_only_exception(er)
			&& (cfg.cacheex_localgenerated_only || chk_lg_only(er, &cfg.cacheex_lg_only_tab))
		)	)
	{
		cs_log_dbg(D_CACHEEX, "cacheex: push denied, cacheex_localgenerated_only->global");
		SAFE_RWLOCK_UNLOCK(&cache_lock);
		return;
	}

	// dont push CW if time for caid > x  && from local reader | proxy
	if(er->rc < 3 && er->ecm_time && get_cacheex_nopushafter(er) != 0 &&(get_cacheex_nopushafter(er) < er->ecm_time ))
	{
		cs_log_dbg(D_CACHEEX, "cacheex: push denied, cacheex_nopushafter %04X:%u < %i, reader: %s", er->caid, get_cacheex_nopushafter(er), er->ecm_time, er->selected_reader->label);
		SAFE_RWLOCK_UNLOCK(&cache_lock);
		return;
	}

	// no cacheex-push on diff-cw's if no localgenerated flag exist
	if(cfg.cacheex_dropdiffs && (count_hash_table(&result->ht_cw) > 1) && !er->localgenerated)
	{
		cs_log_dbg(D_CACHEEX,"cacheex: diff CW - cacheex push denied src: %s", er->selected_reader->label);
		SAFE_RWLOCK_UNLOCK(&cache_lock);
		return;
	}
#endif

	SAFE_RWLOCK_UNLOCK(&cache_lock);

	cacheex_cache_add(er, result, cw, add_new_cw);
}

#ifdef CS_CACHEEX_AIO
void cw_cache_cleanup(bool force)
{
	if(!cw_cache_init_done)
		{ return; }

	SAFE_RWLOCK_WRLOCK(&cw_cache_lock);

	CW_CACHE *cw_cache;
	node *i, *i_next;

	uint32_t ll_c = 0;
	uint32_t ll_ten_percent = (uint)tommy_list_count(&ll_cw_cache)*0.1; // 10 percent of cache

	if(!force)
		sort_list(&ll_cw_cache, time_sort);

	i = get_first_node_list(&ll_cw_cache);
	while(i)
	{
		i_next = i->next;

		cw_cache = get_data_from_node(i);

		if(!cw_cache)
		{
			i = i_next;
			continue;
		}
		if(!force)
		{
			++ll_c;

			if(ll_c < ll_ten_percent)
			{
				remove_elem_list(&ll_cw_cache, &cw_cache->ll_node);
				remove_elem_hash_table(&ht_cw_cache, &cw_cache->ht_node);
				NULLFREE(cw_cache);
			}
			else{
				break;
			}
		}
		else
		{
			remove_elem_list(&ll_cw_cache, &cw_cache->ll_node);
			remove_elem_hash_table(&ht_cw_cache, &cw_cache->ht_node);
			NULLFREE(cw_cache);
		}

		i = i_next;
	}

	SAFE_RWLOCK_UNLOCK(&cw_cache_lock);
}
#endif

void cleanup_cache(bool force)
{
	ECMHASH *ecmhash;
	CW *cw;
	struct s_pushclient *pc, *nxt;
	node *i,*i_next,*j,*j_next;
#ifdef CS_CACHEEX_AIO
	CPS *result_cps;
#endif

	struct timeb now;
	int64_t gone_first, gone_upd;

	if(!cache_init_done)
		{ return; }

	SAFE_RWLOCK_WRLOCK(&cache_lock);
#ifdef CS_CACHEEX_AIO
	SAFE_RWLOCK_WRLOCK(&cps_cache_lock);
#endif

	i = get_first_node_list(&ll_cache);
	while(i)
	{
		i_next = i->next;
		ecmhash = get_data_from_node(i);

		if(!ecmhash)
		{
			i = i_next;
			continue;
		}

		cs_ftime(&now);
		gone_first = comp_timeb(&now, &ecmhash->first_recv_time);
		gone_upd = comp_timeb(&now, &ecmhash->upd_time);

		if(!force && gone_first<=(cfg.max_cache_time*1000)) // not continue, useless check for nexts one!
		{
			break;
		}

		if(force || gone_upd>(cfg.max_cache_time*1000))
		{
			j = get_first_node_list(&ecmhash->ll_cw);
			while(j)
			{
				j_next = j->next;
				cw = get_data_from_node(j);
				if(cw)
				{
					pthread_rwlock_destroy(&cw->pushout_client_lock);
					pc = cw->pushout_client;
					cw->pushout_client=NULL;
					while(pc)
					{
						nxt = pc->next_push;
						NULLFREE(pc);
						pc = nxt;
					}
#ifdef CS_CACHEEX_AIO
					if(cw->count & 0x0F000000)
					{
						lg_cache_size--;
					}
#endif
					remove_elem_list(&ecmhash->ll_cw, &cw->ll_node);
					remove_elem_hash_table(&ecmhash->ht_cw, &cw->ht_node);
					NULLFREE(cw);
				}
				j = j_next;
			}

#ifdef CS_CACHEEX_AIO
			result_cps = find_hash_table_matcher(&ht_cps_cache, &ecmhash->cpsmerged, sizeof(ecmhash->cpsmerged), &compare_cps, &ecmhash->cpsmerged);
			if (result_cps != NULL && result_cps->csp_hash == ecmhash->csp_hash)
			{
				remove_elem_hash_table(&ht_cps_cache, &result_cps->ht_cps_node);
				NULLFREE(result_cps);
			}
#endif
			deinitialize_hash_table(&ecmhash->ht_cw);
			remove_elem_list(&ll_cache, &ecmhash->ll_node);
			remove_elem_hash_table(&ht_cache, &ecmhash->ht_node);
			NULLFREE(ecmhash);
		}
		i = i_next;
	}
	SAFE_RWLOCK_UNLOCK(&cache_lock);
#ifdef CS_CACHEEX_AIO
	SAFE_RWLOCK_UNLOCK(&cps_cache_lock);
#endif
}

#ifdef CS_CACHEEX_AIO
// - oscam.cachematch
//Format:
//caid:provid:srvid=caid:provid:srvid
int32_t cache_matcher_parse_line(const char *raw, struct s_cache_matcher *out, char *norm, size_t norm_size)
{
	char stripped[1024];
	char local_norm[1024];
	char *dst = (norm && norm_size > 0) ? norm : local_norm;
	size_t dst_size = (norm && norm_size > 0) ? norm_size : sizeof(local_norm);

	if (!raw || !out)
	{
		return -1;
	}

	dst[0] = '\0';

	size_t s_len = 0;
	for (size_t i = 0; raw[i] != '\0'; i++)
	{
		char c = raw[i];
		if (c == '#' || c == '/')
		{
			break;
		}
		if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
		{
			continue;
		}
		if (s_len + 1 >= sizeof(stripped))
		{
			return -1;
		}
		stripped[s_len++] = c;
	}
	stripped[s_len] = '\0';

	if (s_len == 0)
	{
		return 0;
	}

	size_t out_pos = 0;
	for (size_t i = 0; i < s_len; i++)
	{
		if (out_pos + 1 >= dst_size)
		{
			dst[out_pos] = '\0';
			return -1;
		}
		dst[out_pos++] = stripped[i];

		if (stripped[i] == ':' &&
			(stripped[i + 1] == ':' || stripped[i + 1] == '=' || stripped[i + 1] == '\0'))
		{
			if (out_pos + 1 >= dst_size)
			{
				dst[out_pos] = '\0';
				return -1;
			}
			dst[out_pos++] = '0';
		}
	}
	dst[out_pos] = '\0';

	uint32_t caid = 0, srvid = 0, to_caid = 0, to_srvid = 0, provid = 0, to_provid = 0;
	int32_t ret = sscanf(dst, "%04X:%06X:%04X=%04X:%06X:%04X", &caid, &provid, &srvid, &to_caid, &to_provid, &to_srvid);
	if (ret < 6)
	{
		return -1;
	}

	out->caid = (uint16_t)caid;
	out->provid = provid;
	out->srvid = (uint16_t)srvid;
	out->to_caid = (uint16_t)to_caid;
	out->to_provid = to_provid;
	out->to_srvid = (uint16_t)to_srvid;
	return 1;
}

static struct s_cache_matcher *cache_matcher_read_int(void)
{
	FILE *fp = open_config_file(cs_cache_matcher);
	if (!fp)
	{
		char filename[256];
		get_config_filename(filename, sizeof(filename), cs_cache_matcher);
		cs_log("oscam.cachematch: open failed for %s (errno=%d %s)", filename, errno, strerror(errno));
		return NULL;
	}

	char token[1024];

	int32_t count = 0;
	struct s_cache_matcher *new_cache_matcher = NULL, *entry, *last = NULL;
	uint32_t line = 0;

	while (fgets(token, sizeof(token), fp))
	{
		line++;
		size_t raw_len = strlen(token);
		if (raw_len == sizeof(token) - 1 && token[raw_len - 1] != '\n')
		{
			int ch;
			while ((ch = fgetc(fp)) != EOF && ch != '\n')
			{
				/* discard remainder of overlong line */
			}
		}

		struct s_cache_matcher parsed;
		char norm[1024];
		int32_t status = cache_matcher_parse_line(token, &parsed, norm, sizeof(norm));
		if (status == 0)
		{
			continue;
		}
		if (norm[0])
		{
			cs_log("oscam.cachematch: line %u: %s", line, norm);
		}
		if (status < 0)
		{
			cs_log("oscam.cachematch: invalid format on line %u: %s", line, norm[0] ? norm : "(line too long)");
			continue;
		}

		if (!cs_malloc(&entry, sizeof(struct s_cache_matcher)))
		{
			fclose(fp);
			return new_cache_matcher;
		}
		count++;
		entry->line = line;
		entry->caid = parsed.caid;
		entry->provid = parsed.provid;
		entry->srvid = parsed.srvid;
		entry->to_caid = parsed.to_caid;
		entry->to_provid = parsed.to_provid;
		entry->to_srvid = parsed.to_srvid;

		cs_log("oscam.cachematch: %04X:%06X:%04X=%04X:%06X:%04X", entry->caid, entry->provid, entry->srvid, entry->to_caid, entry->to_provid, entry->to_srvid);

		if (!new_cache_matcher)
		{
			new_cache_matcher = entry;
			last = new_cache_matcher;
		}
		else
		{
			last->next = entry;
			last = entry;
		}
	}

	if (count)
	{
		cs_log("oscam.cachematch: %d entries read from %s", count, cs_cache_matcher);
	}

	fclose(fp);

	return new_cache_matcher;
}

void cache_load_config_file(void)
{
	struct s_cache_matcher *entry, *old_list;

	old_list = cfg.cache_matcher;
	cfg.cache_matcher = cache_matcher_read_int();

	while (old_list)
	{
		entry = old_list->next;
		NULLFREE(old_list);
		old_list = entry;
	}
}


void cacheex_get_srcnodeid(ECM_REQUEST *er, uint8_t *remotenodeid)
{
	uint8_t *data;
	data = ll_last_element(er->csp_lastnodes);
	if(data)
	{
		memcpy(remotenodeid, data, 8);
	}
	else
	{
		memset(remotenodeid, 0 , 8);
	}
}
#endif
