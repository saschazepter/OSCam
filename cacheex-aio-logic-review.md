# CacheEX AIO Logic & Design Audit (`01_cacheex-aio_teminvictus` vs `master`)

- **Branch:** `01_cacheex-aio_teminvictus` (`72278f5e`)
- **Base:** `master` merge-base `544f1e48b52c2f6d595c528c3ae89bc9bf762b8a`
- **Scope:** Full diff against `master` (75 files, ~6,000+ lines added)

---

## 1. Critical & High-Impact Logical Bugs & Concurrency Hazards

- [x] **1. `enablecrccws` / `check_nds_cwex()` bugs: null-CW misclassification, missing user drop, `goto` override bypass**
  - **Files:** `oscam-ecm.c:2602-2740`, `module-cacheex.c:1440-1570`
  - **Note on intended design:** Per `cacheex-aio_teminvictus_howto.txt` ("crc-check enabled only for"), `enablecrccws = 1` intentionally inverts the list model (CAIDs in `enablecrccws_only_for` get normal 48-bit CRC checks; unlisted CAIDs are treated as 64-bit CWs and run through the `hit > 1` / `check_nds_cwex()` bad-CW detector) and intentionally removes `caid_is_videoguard()` so non-VideoGuard 64-bit CAIDs are covered too. (Doc note: line 356 of the howto warns about VideoGuard/NDS 48-bit CWs, but any unlisted 48-bit CAID is affected.)
  - **Issues:**
    - In `module-cacheex.c:1515, 1543`, `check_nds_cwex(er)` runs **before** `chk_is_null_CW(er->cw)` (line `1559`), misclassifying null CWs (`00..00`) as checksum errors (`hit == 2`) and double-counting `cwcacheexerr` (both `cwcacheexerr_chksum` and `cwcacheexerr_nullcw`) when not dropped.
    - In `module-cacheex.c:1537-1555`, the CacheEX user branch (`cl->typ == 'c'`) increments `cwcacheexerr` / `cwcacheexerr_chksum` and logs a bad CW, but never checks `cfg.dropbadcws` and never drops the CW.
    - When `cfg.enablecrccws == 1`, jumping via `goto` into the inner blocks bypasses per-reader/per-account `disablecrccws` / `disablecrccacheex` overrides and also runs on CSP pushes (`cl->typ == 'c' && cl->account == NULL`), which are skipped in `disablecrccws` mode.
    - Minor (inherited from `master`): `oscam-ecm.c:2699-2707`, `module-cacheex.c:1057-1065`, and `send_dcw` (`oscam-ecm.c:1630-1645`) inspect only one 8-byte half on full 16-byte CWs.
  - **Fix direction:** Move `chk_is_null_CW()` ahead of `check_nds_cwex()`, honor `cfg.dropbadcws` in the CacheEX user (`cl->typ == 'c'`) branch, replace `goto`-into-`else` blocks with clean boolean predicates that clarify CSP and per-reader/account override precedence, and optionally check both halves for full CWs.

- [ ] **2. Unsynchronized reload UAF on `cfg.ecm_hdr_whitelist` & cross-file config conflicts**
  - **Files:** `oscam-config.c:1287-1464`, `oscam-config-global.c:39-55`, `oscam-conf-chk.c:555-595`, `oscam-chk.c:1061-1078`
  - **Issues:**
    - `global_whitelist_read_int()` and `ecmheaderwhitelist_fn()` free/realloc `cfg.ecm_hdr_whitelist.ehdata` in place with zero locking while ECM worker threads iterate it concurrently in `matching_reader()` (`oscam-chk.c:1066-1078`) — live UAF / crash hazard on reload.
    - Saving `[global]` in WebIF writes `oscam.whitelist` `h:` entries into `oscam.conf`.
    - Stale `static bool whitelist_loaded_h` is never cleared when `ecm_hdr_whitelist` is edited via `[global]` WebIF, so a later `oscam.whitelist` reload without `h:` lines wipes `cfg.ecm_hdr_whitelist`.
    - Malformed/incomplete `h:` lines (e.g. `h:098C` with `ret >= 1`) clear `cfg.ecm_hdr_whitelist` without adding anything.
    - Enabling `ecm_hdr_whitelist_global = 1` silently disables all per-reader `ecmheaderwhitelist` rules even when the global table is empty or has no entry for that CAID.
  - **Fix direction:** Protect `cfg.ecm_hdr_whitelist` with a rwlock (or atomic pointer swap + `add_garbage()`), require `ret == 7 && str1[0] != '\0'` for `h:` lines, track `oscam.conf` vs `oscam.whitelist` ownership cleanly (don't serialize `h:` entries back to `oscam.conf`), and consider falling back to per-reader `ecmheaderwhitelist` when no global entry applies (or evaluating global whitelist once in `get_cw()`).

- [ ] **3. Repeated-nibble autodetect heuristic: high false-positive rate, demotes local/whitelisted CWs, pollutes `ht_agn_cache`**
  - **Files:** `oscam-cache.c:1198-1385`, `module-cacheex.c:1270-1333`
  - **Issues:**
    - Across 8 uniformly random bytes, $P(\text{repeated-nibble bytes} \ge 1) \approx 40.3\%$. On any real-vs-fake CW collision, ~28% of the time the fake CW has fewer repeated-nibble bytes, so `cw_first` (the real CW) is marked `dont_use = 1`, the fake CW is promoted with prio (`0x10000000`, outranking local `0x0F000000` LG CWs), and the good node is added to `ht_bl_cache` (`autodetected = 1`), permanently losing ~40% of its future CWs.
    - `cw_first` is never checked against whitelist, `localgenerated`, `localcards`, or higher `count` before being demoted; if `cw_first` came from a local/proxy reader (`cacheex_srcid == 0`), `nodeid = 0` is inserted into `ht_bl_cache`.
    - When `add_new_cw == true` (different CW) and `sum_er == sum_cw`, execution falls into `else` (`oscam-cache.c:1375-1378`) and calls `agn_cache_record()`, recording conflicting/fake senders as auto-good nodes.
    - `ht_agn_cache` is write-only (except WebIF display), never protects high-reputation nodes, and is never pruned once full.
  - **Fix direction:** Require a high-confidence repeated-nibble threshold (e.g. `>= 4` bytes, $P \approx 0.08\%$), never demote whitelisted/`localgenerated`/`localcards`/higher-count `cw_first` or insert `nodeid == 0`, only call `agn_cache_record()` when `!add_new_cw` (matching CW), and ensure `localgenerated` ranks above non-LG `prio` (or separate sorting priority cleanly).

- [ ] **4. `cw_min_time`: cross-client poisoning, data race, memory leak, proxy ECM stalls & thread-safety hazard**
  - **Files:** `oscam-cache.c:621-655, 721`, `oscam-ecm.c:2517-2559, 3525`, `module-cacheex.c:481-486, 2122-2171`, `module-csp.c:235`
  - **Issues:**
    - **Cache path:** Comparing `cw->first_recv_time` against a *later* client's `er->tps` lets a late requester set `cw->dont_use = 1` on the shared `CW`, killing a valid CW for all clients.
    - **Account-vs-global fallback mismatch:** `oscam-cache.c:624-631` skips `cfg.cw_min_time` whenever `account->cw_min_time.cvnum > 0`, even if `er->caid` isn't in the account table (unlike `oscam-ecm.c:2524-2531`).
    - **Data race & leak:** `check_cache()` writes `cw->dont_use` atomically under `RDLOCK(&cache_lock)` while other paths (`oscam-cache.c:721, 813, 1420, 1453, 1468`) read it non-atomically. If `cw->dont_use` flips between lines `651` and `721`, `check_cache()` returns a heap-allocated `ecm` with `ecm->cw_dont_use == 1` which callers (`get_cw`, `chkcache_process`, `cacheex_timeout`, `csp_recv`) leak instead of freeing.
    - **Bypasses local/primary readers:** When `er->cw_dont_use == 1` on `cacheex_timeout` (`module-cacheex.c:2164-2170`), OSCam jumps directly to `fallback_timeout(er)`, skipping local cards and primary readers.
    - **Reader/proxy path (`oscam-ecm.c:2517-2559`):** Returning `0` without scheduling `ACTION_ECM_ANSWER_READER` (`chk_dcw`) or calling `distribute_ea(ea)` stalls ECMs until `ftimeout` and strands `ea->pending` clients; `trigger_fallback` fires prematurely when another concurrent non-fallback reader is still in flight; `fallback_timeout(er)` is called directly on the reader thread instead of via `add_job()`; no `is_network_reader(reader)` check (affects fast local smartcards too); missing `ecm_cw_time >= 0` guard for backward NTP steps.
  - **Fix direction:** Do not mutate shared `cw->dont_use` per-client in `check_cache()` (reject only for the current request or compare against the ECM's first request time), align account-to-global fallback, free `ecm` inside `check_cache()` if `dont_use` is set, use uniform atomic accesses on `cw->dont_use`, and in `write_ecm_answer()` route rejected proxy answers through normal `E_NOTFOUND` / `ACTION_ECM_ANSWER_READER` / `distribute_ea()` handling with `is_network_reader()` and `ecm_cw_time >= 0`.

- [ ] **5. `cacheex_block_nodes_cw_block = 1` & low-entropy CWs still push out when `drop == 0`, plus valid-CW poisoning**
  - **Files:** `module-cacheex.c:1337-1342, 1416-1421, 1621-1622, 1708-1737`, `oscam-cache.c:956-1004, 1420, 1468`
  - **Issues:**
    - Setting `er->stage = 3` in `cacheex_add_to_cache_int()` is dead code (nothing in the push pipeline reads `er->stage`).
    - Because `cw_block` and low-entropy paths fall through to `add_cache()`, and `oscam-cache.c:1468` only suppresses push-out when `cfg.cacheex_drop_block_or_not_allowlisted == 1`, both `cw_block` CWs and low-entropy fake CWs are still re-shared to peers when `drop == 0` (the default) and still increment `cwcacheexgot` (double-counting low-entropy CWs as both `err` and `got`).
    - `cw_block` also fails to mark an already-cached CW as `dont_use = 1` if a non-blocked peer arrived first (`oscam-cache.c:982, 1129`).
    - Conversely, if a blocklisted/non-allowlisted peer pushes a **valid** CW first (`er->cw_dont_use = 1`), `cw_cache_check()` (`oscam-cache.c:956, 998`) and `add_cache()` (`oscam-cache.c:1420`) permanently poison that CW so later arrivals from a whitelisted peer or local card are dropped/ignored too.
  - **Fix direction:** Define clear, separate semantics for "drop/suppress push-out" vs "share the fakes" vs "globally blacklist CW", stop counting dropped/low-entropy CWs in `cwcacheexgot`, and allow trusted (local/whitelisted) arrivals to clear `dont_use` on valid CWs (unless explicitly `cw_block`-blacklisted).

- [ ] **6. `oscam.cachematch` (`ht_cps_cache`): cannot map to `to_provid = 000000`, wrong parity on transitions, bypasses `grp` & `cyclecheck`**
  - **Files:** `oscam-cache.c:389, 487, 552-618, 1102-1122, 1727, 1827-1840`
  - **Issues:**
    - `(!entry->to_provid) ? er->prid : entry->to_provid` makes mapping a non-zero provider to `000000` (e.g. `1830:003411:EF10=098C:000000:EF10`) impossible.
    - `ht_cps_cache` stores only one `csp_hash` per `(caid, prid, srvid)` and overwrites it even for `dont_use` CWs.
    - `get_first_cw(..., true)` skips odd/even parity checking, allowing an EVEN request at ECM rollover to receive an ODD CW (all-zero active half on half-CW CAIDs).
    - `cpsHit` bypasses both `cwcycle_check_cache()` and client group (`grp`) access control.
    - Loop breaks on first `cw` match before `cw_min_time` / `preferlocalcards` / `cwcheck` / `localgenerated_only` filtering, preventing subsequent `oscam.cachematch` rules from being tried.
    - Parser accepts trailing garbage, truncates 5+ hex-digit `to_srvid`, and allows `caid == 0` / `to_caid == 0`.
  - **Fix direction:** Track explicit `to_provid_wildcard` / `to_srvid_wildcard` booleans (only set when the field was empty, not `000000`/`0000`), store separate EVEN/ODD `csp_hash` slots updated only by usable (`!dont_use`) CWs, enforce `grp` and `cwcycle_check_cache` on `cpsHit`, and tighten parser validation.

- [ ] **7. `cwcycle_check_cache()` checks `er->localgenerated` (always `0`) instead of `cw->localgenerated`**
  - **Files:** `oscam-cache.c:496-515, 702, 720`, `module-cw-cycle-check.c:793, 818, 873`
  - **Issue:** `er` is a fresh client request (`er->localgenerated == 0`) when `cwcycle_check_cache()` runs; `cw->localgenerated` is only copied to the returned `ecm` at line `720`. Thus `!er->localgenerated` is always true, LG-flagged cached CWs are always skipped on bad cycle even when `cfg.dropbadcws == 0`, and lines `511-514` are dead code.
  - **Fix direction:** Check `cw->localgenerated` in `cwcycle_check_cache()` (and pass/set `cw->localgenerated` appropriately for `checkcwcycle()`).

- [ ] **8. DVBAPI `request_mode == 2` permanent black screen on failover; `request_mode == 3` breaks non-prio fallback, CHID filters & descrambler slots**
  - **Files:** `module-dvbapi.c:6827-6870, 7555-7615, 7671, 7698-7752, 8299-8347`
  - **Issues:**
    - **Mode 2:** Peer PIDs stay open on `E_FOUND` (`request_mode >= 2`), but line `7593` still marks them `checked = 4`. If the active PID later fails (`E_NOTFOUND`, `pidindex = -1`), line `7558` only allows `checked == 4` recovery for `request_mode == 3`, permanently ignoring valid CWs arriving on the peer PID.
    - **Mode 3:** Never stops filters on `E_NOTFOUND`, so `ecmcounter` never drops to `0` (blocking fallback to non-prioritized `checked == 2` PIDs), never resets kernel CHID section filters after clearing `CHID`/`table`, and leaves the failed PID's hardware descrambler slot allocated when another PID recovers.
  - **Fix direction:** Extend line `7558` to `cfg.dvbapi_requestmode >= 2 && demux[i].pidindex == -1`, reprogram section filters when resetting `CHID`/`table` in mode 3, release/reuse the old descrambler slot on failover, and handle prio→non-prio fallback when all prio PIDs return `E_NOTFOUND`.

- [ ] **9. `maxhop` push-out short-circuit bug (`maxhop_lg < maxhop`), missing per-CAID push-out check & feature-16 bugs**
  - **Files:** `module-camd35-cacheex.c:676-710, 1114-1129`, `module-cccam-cacheex.c:669-703, 1089-1111`, `module-cacheex.c:695-782`
  - **Issues:**
    - Push-out checks `hops >= maxhop && (!lg || hops >= maxhop_lg)`. Because master's `maxhop_lg >= maxhop` clamp was removed, setting `maxhop_lg < maxhop` short-circuits the `&&` and completely ignores `maxhop_lg`.
    - Neither `camd35_cacheex_push_chk` nor `cc_cacheex_push_chk` calls `cacheex_maxhop_caid()` / `cacheex_maxhop_lg_caid()` — per-CAID maxhop is completely ignored on push-out.
    - `cacheex_global_maxhop = 1` overrides peer-advertised `allow_maxhop` values received via feature 16, and blocks fallback to per-reader/account per-CAID tables whenever any global per-CAID entry exists.
    - Feature 16 trigger sends `0` when `cacheex_global_maxhop = 1 && cfg.cacheex_maxhop == 0` instead of falling back to reader/account `maxhop`; `module-cccam-cacheex.c:690-702` (`mode == 3`) misses the `> 0` guard on signed `int8_t`.
    - `cacheex_maxhop_lg()` mutates `cl->reader/account->cacheex.maxhop_lg` in place from worker threads without locking and clamps to `10` inconsistently with `maxhop_caid` / `maxhop_lg_caid`.
  - **Fix direction:** Branch on `er->localgenerated ? maxhop_lg : maxhop` in push-out, incorporate per-CAID lookups, stop mutating config structs in getter functions, and fix feature-16 fallback & signedness guards.

- [ ] **10. Blocklist/whitelist/CSP interaction bugs**
  - **Files:** `module-cacheex.c:1103-1169, 1188-1267, 1359-1436, 1625-1680`
  - **Issues:**
    - `cacheex_bl_nodes_caid_anywhere` exits its loop on the first `autodetected == 1` hop, missing any explicitly blocklisted (`autodetected == 0`) hop later in `er->csp_lastnodes` (and can attribute `obj->count++` to the wrong hop).
    - A CAID-whitelisted node skips `cacheex_bl_nodes_caid` but can still be rejected by global `cacheex_wl_nodes` / `cacheex_block_nodes` (and even enter `add_cache` with both `cw_dont_use = 1` and prio `0x10000000`).
    - CSP pushes (`cacheex_srcid == 0`) can never be whitelisted, and a single low-entropy CSP CW inserts `nodeid = 0` into `ll_cacheex_blocklist`, blocking all future CSP CWs.
    - Dynamic `ll_cacheex_blocklist` insertions have no size cap and never expire with default `cacheex_block_nodes_time = 0` (unbounded growth).
    - Autodetect `sum_dbl` runs before `chk_is_null_CW` / `chk_halfCW`, misclassifying null/malformed CWs from autodetected nodes.
  - **Fix direction:** Keep scanning `csp_lastnodes` until an explicit (`!autodetected`) hit is found (tracking any autodetected hit separately), guard dynamic blocklist inserts against `src_nodeid == 0` and cap list size, clarify CAID-whitelist vs global-whitelist precedence, and run structural CW validation (`chk_is_null_CW` / `chk_halfCW`) before autodetect/heuristic checks.

---

## 2. Medium-Impact Logic, Reload & WebIF/API Bugs

- [ ] **11. NodeID change detector breaks on reconnect, never expires for idle peers & has a WebIF data race**
  - **Files:** `module-cacheex.c:345-414, 1105-1113`, `module-camd35.c:920-923`, `module-cccam.c:2769-2771, 4479-4481`, `module-webif.c:8816-8823`, `globals.h:1981-1983`
  - **Issues:**
    - `camd35_client_init()` zeroes `cl->cxnodeid_last` on every reconnect, wiping history and resetting `cxnodeid_changer_detected`. Mode-3 users get a fresh `struct s_client` on reconnect, so reconnect changes are never detected; meanwhile the matching fields on `struct s_reader` (`globals.h:1981-1983`) are completely unused dead fields.
    - `cacheex_nodeid_display_time` expiration is only checked when a new *matching* push arrives — idle/disconnected peers stay highlighted red forever, and disabling `cacheex_nodeid_change_detect` doesn't clear existing flags.
    - `module-webif.c:8820` reads `cl->cxnodeid_changer_detected` without `cl->thread_lock`, and `send_oscam_cacheex()` traverses `first_client` without `clientlist_lock`.
    - `cacheex_update_nodeid_change()` locks `cl->thread_lock` on every push even when `cacheex_nodeid_change_detect == 0`, runs for all CCcam connections (nested under `cc->cards_busy`), and passes all-zero `remotenodeid` when `csp_lastnodes` is empty.
  - **Fix direction:** Persist nodeid change state on `s_reader`/`s_auth` (or stop zeroing on camd35 reconnect), evaluate `display_time` expiry in `cacheex_nodeid_change_detected()` under lock, skip all-zero nodeids, and short-circuit when `cacheex_nodeid_change_detect == 0`.

- [ ] **12. `add_cache` bugs: `cw->localgenerated` clobber, first-sender-only `cxSameSrcid`, missing `account->cwcacheexgot*_first`**
  - **Files:** `oscam-cache.c:758-768, 1187-1196, 1388-1446`, `module-webif.c:8967-8970`
  - **Issues:**
    - A non-LG duplicate sets `cw->localgenerated = 0` while leaving `0x0F000000` in `cw->count` (split state between `check_cache` and `send_dcw`).
    - `cxSameSrcid` only deduplicates against the first inserter's `cacheex_srcid` (misses duplicates from 2nd+ nodes or after a local reader insert) and mutates `cw->grp`/`cw->localgenerated`/`lg_cache_size++` before returning early.
    - `er->cacheex_src->account->cwcacheexgot_first` and `cwcacheexgotlg_first` are never incremented, so CacheEX user `Got 1st` columns in WebIF are permanently `0`.
  - **Fix direction:** Never clear `cw->localgenerated` back to `0` on a non-LG duplicate; check `cxSameSrcid` before mutating `cw` (and consider tracking a small seen-srcid set); increment `account->cwcacheexgot[lg]_first` alongside `client->...`.

- [ ] **13. Non-atomic `[cache]` reload windows, dynamic-state wipe & config-order dependency**
  - **Files:** `oscam-config-global.c:329-576, 1040-1041`
  - **Issues:**
    - Every `[cache]` WebIF save calls `ll_clear_data()` + per-element `ll_append()` (creating a live window with empty/partial whitelists and blocklists), rebuilds `ll_cacheex_wl_nodes_caid` outside `wl_cache_lock`, and wipes all dynamically blocked low-entropy nodes (`ll_cacheex_blocklist`) and autodetected CAID entries/counts (`ht_bl_cache`).
    - `cacheex_bl_nodes_caid_limit` is enforced only when `cacheex_bl_nodes_caid_list` is parsed, so placing `list` before `limit` in `oscam.conf` ignores `limit`; static entries exceeding `limit` stay in `CX_NL_CAID` while being silently dropped from `ht_bl_cache`; duplicate `(caid, nodeid)` entries are not deduplicated.
  - **Fix direction:** Preserve dynamic (`permanent == 0` / `autodetected == 1`) entries on static list reloads (or provide an explicit reset action), build replacement lists/tables before swapping under lock, deduplicate entries, and enforce `cacheex_bl_nodes_caid_limit` in `cache_fixups_fn()` as well.

- [ ] **14. `double_check` skip, `localgenerated` propagation race & `format_ecm` mode-3 hop**
  - **Files:** `oscam-ecm.c:1915-1924, 2487, 3979-3994`, `oscam-reader.c:157-164, 1202-1208`
  - **Issues:**
    - `is_localreader()` returns true for network proxies with `localcards=`, allowing remote proxies to bypass `cfg.double_check` (use `!is_network_reader()` if physical-local-only is intended).
    - `oscam-reader.c:1203` reads `ea->er->localgenerated` unlocked after releasing `ea->ecmanswer_lock` and shares request-level `er->localgenerated` across concurrent readers (can leak/clobber LG; should live on `ea->localgenerated`).
    - `ecm_ratelimit_findspace()` (`oscam-reader.c:157-164`) doesn't copy `ecm->localgenerated` to `er->localgenerated` before `write_ecm_answer()`.
    - `format_ecm()` (`oscam-ecm.c:3986`) checks only `selected_reader->cacheex.mode`, so CacheEX mode-3 user hits always log `hop = 0`.

- [ ] **15. WebIF & API bugs (`send_oscam_cacheex`, `send_oscam_reader`, `userconfiglist.xml`, `cs_accounts_chk`, `free_cache`)**
  - **Files:** `module-webif.c:2330-2645, 5304-5324, 9058-9185`, `webif/api.xml/userconfiglist.xml:7,24`, `oscam-config-account.c:746-755`, `oscam-cache.c:239-245`
  - **Issues:**
    - **CacheEX per-service sub-rows** (`module-webif.c:9131-9185`) fail to clear `GOTLG`/`PUSHLG`, `GOT_FIRST*`, `REL_CACHEXHITGOT`, `CWCINFO`, `ERRCW`, `ERR`, and `ERR_*`, leaking parent totals into every expanded row (and CSP rows leak the previous peer's `CWCINFO`); number formatting (`PRINTF_LOCAL_D` vs `"%d"`) is inconsistent across client/reader/CSP branches.
    - **`send_oscam_reader()` `new_proto`** (`module-webif.c:2330`): uninitialized pointer whose alloc/free guards re-read unlocked `feature_bitfield`/`c35_extmode` concurrently (and `c35_extmode > 1 && !feature_bitfield` allocates without using it). Initialize to `NULL` and unconditionally `free(new_proto)`.
    - **`send_oscam_user_config()` `CLIENTCAUHTTP`** (`module-webif.c:5314-5321`): iterates `account->aureader_list` without `readerlist_lock`, emits `<BR>` outside `!apicall`, and has no live-polling update or `data-sort-value`.
    - **`userconfiglist.xml`** unconditionally emits `<cwoklg></cwoklg>` and `<cwoklgreaders></cwoklgreaders>` as empty tags in non-AIO builds.
    - **`cs_accounts_chk()`** (`oscam-config-account.c:746-755`) drops `cwfoundlg`/`cwcachelg` on live userdb reload while preserving `cwfound`/`cwcache`.
    - **`free_cache()`** (`oscam-cache.c:239-245`) destroys `ht_cw_cache`/`cw_cache_lock` even when `cw_cache_init_done == 0` (the default).
    - **Live polling** (`webif/include/jscript.js:1084-1086`): `updateCacheextotals()` still omits `total_cachexhit` (while updating `rel_cachexhit`).

- [ ] **16. Low-entropy FULL CW false positives, `oscam.fakecws` reload race & `saveemm()` edge case**
  - **Files:** `oscam-chk.c:1364-1444`, `oscam-config.c:820-967`, `oscam-emm.c:328-333`
  - **Issues:**
    - Setting only `cacheex_block_fakecws_entropy_half > 0` tests both 8-byte halves of every FULL CW (~20% of random 8-byte halves have a repeated byte → `H = 2.75`), risking permanent auto-blocking of legitimate peers when `cacheex_block_nodes_time = 0`. Also `cs_log("[low_entropy] ...\n\n")` injects double blank lines and lacks a `if (!cw)` null guard.
    - `init_fakecws()` clears `cfg.fakecws` before re-parsing (reload blind window, concurrent SIGHUP+WebIF race, missing `fclose(fp)` on `cs_malloc` failure).
    - `saveemm()` falls back to `sizeof(ep->emm)` (512 bytes) if `ep->emmlen == 0` instead of bailing out.

---

## 3. Design, Performance, UX & Maintainability Improvements

- [ ] **17. Hot-path lock contention & algorithmic scaling**
  - `module-cacheex.c:1180, 1239, 1292`: Replace `WRLOCK(&bl_cache_lock)` on every push/hop with `RDLOCK` + `__atomic_fetch_add(&obj->count, 1, __ATOMIC_RELAXED)`.
  - `module-cacheex.c:1155, 1363-1412`: Convert `O(N)` / `O(N * H)` linked-list scans (`ll_cacheex_blocklist`, `ll_cacheex_whitelist`, `ll_cacheex_wl_nodes_caid`) to hash tables (`tommy_hashlin`).
  - `oscam-cache.c:581-591, 1207-1384`: Avoid holding `cache_lock` across whitelist/blocklist/AGN lookups, `get_servicename_or_null()`, and unconditional `cs_log()`; drop redundant `cps_cache_lock`.
  - `oscam-chk.c:1364-1385`: Replace 512-byte `hist[256]` + 256× `log2()` loop in `cw_entropy()` with a direct 8/16-byte frequency count + 17-entry precomputed LUT.
  - `oscam-conf-mk.c:1365-1529`: Remove `cs_log_dbg` calls inside rwlock-held `tommy_hashlin_foreach_arg` callbacks (prevents starving CacheEX writers when `D_CACHEEX` is on).
  - `oscam-chk.c:1062`: Evaluate `cfg.ecm_hdr_whitelist` once per ECM in `get_cw()` instead of repeating per active reader.

- [ ] **18. Config input validation, locale safety & WebIF parity**
  - `oscam-conf-chk.c:602-662`: Validate `endptr`, `errno`, negative signs, hex input, and invalid CAIDs (`0xFFFF` → dead `caid == 0` entries) in `chk_cacheex_nodelist*`.
  - `oscam-conf.c:245-252`, `oscam-config-global.c:945-961`: Clamp entropy thresholds to valid ranges (`[0, 3.0]` half / `[0, 4.0]` full) and avoid writing locale-dependent commas (`2,500000`) into `oscam.conf` under comma-decimal `http_locale`.
  - Add `cacheex_bl_nodes_caid_limit` to WebIF `[cache]` (`cache_cacheexaiocsp.html` + `send_oscam_config_cache()`).
  - Add `oscam.cachematch` to WebIF `Files` editor (`send_oscam_files()` + `webif/files/menu.html`) and add safe runtime reload support.
  - Fix inaccurate template format hints & limits: `cacheex_ecm_filter` (`caid[&mask][@provid][$servid][,n]` vs `caid[,n]`, `maxlength="320"` vs `1385`), node lists (decimal `nodeid` + `caid:nodeid[,nodeid][;...]`), and minor UI typos (`"proxys"` → `"proxies"`, `"OK an local generated"` → `"OK and local generated"`, `REL_CWOKLG_READERS` denominator tooltip, `cacheex.html` confirm prompts & `#cacheexagnodelist` vertical alignment).

- [ ] **19. Code deduplication, dead code & maintainability cleanup**
  - Move duplicated `CX_HT_NL` / `AGN` struct definitions and `extern ht_*_cache` / `*_cache_lock` declarations (currently copy-pasted across 4 `.c` files) into `oscam-cache.h`, along with shared `CW_COUNT_*_MASK` constants.
  - Fix wrong field-name arguments in `oscam-array.h:30` (`ctdata, ctnum` → `cxnldata, cxnlnum`) and remove `cfg.ll_cacheex_*` creation side effect from pure parser `chk_cacheex_nodelist()` (`oscam-conf-chk.c:653-661`).
  - Remove dead/unused code: `s_reader.cxnodeid_*` (`globals.h:1981-1983`), write-only `s_cw.valid_crc` (`globals.h:2220`, shrinks `struct s_cw` back from 17 to 16 bytes), commented-out reset block & 6 unused externs in `module-webif.c:40, 54-61, 392-412`, redundant `DISPLAY*` logic in `send_oscam_status()`, unused `extern char cs_confdir[]` in `module-cacheex.c:24`, duplicate hop-list loops at `module-cacheex.c:1215, 1322`, and noisy `D_LB` additions in `module-anticasc.c` / `oscam-work.c`.
  - Update `write_versionfile()` in `oscam.c:377` (`cacheex-aio_teminvictus_v13` → `v14`), tighten `config.sh:906` `CS_VERSION` regex, and align `#ifdef CS_CACHEEX` / `CS_CACHEEX_AIO` guards.
  - Consider using partial template includes (like `global_cacheex_aio.html` / `header_aio.json`) instead of full-file AIO HTML forks to stop template drift.

---

## 4. Verified Solid Additions

- `chk_halfCW()` / `normalize_halfCW()` const-safe separation and explicit VideoGuard `0xF0` normalization.
- `cacheex_node_id()` UB-free `memcpy` helper and `fakecw_bucket_index()` improved bucket distribution.
- Saturating `cw_count` bitmask math and `make_cpsmerged()` 56-bit collision-free key packing.
- `append_reason()` safe string builder and `get_emmcache_filename()` unified path handling.
- `strToFloatVal()` safe float parsing and bounded `cx_strbuf_appendf()` serialization in `oscam-conf-mk.c`.
- `cacheex_cleanup_blocklist()` safe iterator deletion + `add_garbage()` cleanup and strict `agn → bl → wl` lock ordering.
- `httpreadonly` enforcement across all WebIF actions, `append_service_label_dyn()` dynamic service labels, and `send_EMM()` UAF/bounds hardening.
- `init_ecm_cache()` config-size fix, `cw_cache_check()` null-CW guard, CMake/Makefile `-lm` & CPack version parsing, and the new unit tests in `tests.c`.
