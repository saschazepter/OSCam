# CacheEX AIO Branch Review (`01_cacheex-aio_teminvictus`)

Audit of `master..HEAD` (`544f1e48b..24e916940`) after rebasing onto `master` (12012).
Items are prioritized by severity and formatted as a checklist for incremental fixes.

---

## Critical — Crashes, Memory Corruption & Concurrency

- [x] **1. Stack buffer overflow & underflow in `oscam.cachematch` parser**
  - **Location:** `oscam-cache.c:1650-1683` (`cache_matcher_read_int`)
  - **Root cause:** In-place edits on `char token[1024]` have three bounds bugs:
    1. Leading `' '` (`i == 0`) executes `i--` (`i = -1`) and falls through to lines 1671/1678 reading `token[-1]`.
    2. `' '` removal (`memmove(&token[i], &token[i+1], len - i + 1)`) reads 1 byte past `token[len]` (OOB when `fgets` fills `token[1024]`).
    3. `::` / `:=` / `:\0` expansion (`memmove(&token[i+2], &token[i+1], len - i + 1)`) never checks `len + 1 < sizeof(token)`, overflowing `token[1024]` by up to ~1023 bytes on crafted input.
  - **Fix direction:** Parse into a separate bounded output buffer (checking `out_pos + 2 < sizeof(out)`), or strictly guard indices, `len`, and `sizeof(token)`.

- [x] **2. Heap buffer overflows & output corruption in CacheEX list serializers**
  - **Location:** `oscam-conf-mk.c:1336-1505` (`mk_t_cacheex_bl_list`, `mk_t_cacheex_auto_good_nodes_list`, `mk_t_cacheex_nodes_caid_list`)
  - **Root cause:**
    - `mk_t_cacheex_nodes_caid_list` double-prints entries when `caid == 0` (`:nodeidXnodeidX`) and adds unclamped `snprintf()` return values to `pos`; once `pos > maxlen`, `maxlen - pos` wraps to a huge `size_t` and writes past the heap buffer.
    - `bl_list_append` and `auto_good_nodes_list_append` recompute `maxlen = 97 * tommy_hashlin_count(...)` inside the callback instead of passing the allocated size in a context struct; concurrent table growth or shrinkage causes heap overflow (`maxlen > alloc` or `maxlen - strlen(arg)` underflow). Also uses `void *` arithmetic (`arg + strlen(arg)`) and `O(N^2)` `strlen(arg)`.
  - **Fix direction:** Pass `{ char *buf; size_t pos; size_t cap; }` context structs, clamp `snprintf()` return values (`>= 0` and `< remaining`), fix the `caid == 0` branch, and make callbacks `static`.

- [x] **3. Unlocked concurrent access to `ht_bl_cache`, `ht_wl_cache`, and `ht_agn_cache`**
  - **Location:** `oscam-cache.c:274, 1144-1276`, `module-cacheex.c:1118-1299`, `oscam-config-global.c:372-503`, `oscam-conf-mk.c:1336-1466`
  - **Root cause:** `bl_cache_lock` and `wl_cache_lock` are initialized and declared `extern`, but never acquired anywhere. Concurrent `tommy_hashlin_insert()` (bucket splitting/reallocation), bucket scans, `obj->count++`, `tommy_hashlin_count()`, and full `tommy_hashlin_foreach(..., free)` + `done` + `init` on config reload cause data races, corrupted hashlin state, and UAF. `agn_cache_lock` is also missing in `mk_t_cacheex_auto_good_nodes_list()`.
  - **Fix direction:** Acquire read locks for lookups/iteration (or write locks when mutating `obj->count` / inserting / rebuilding), and establish a consistent lock ordering with `cache_lock`.

- [x] **4. Use-after-free & dynamic-entry leak on node list reload/clear**
  - **Location:** `oscam-config-global.c:329-361` (`cacheex_block_nodes_list_fn`), `oscam-config-global.c:372-503` (`cacheex_wl/bl_nodes_caid_list_fn`), `oscam-config-global.c:505-537` (`cacheex_wl_nodes_list_fn`)
  - **Root cause:**
    - `cfg.ll_cacheex_blocklist` and `cfg.ll_cacheex_whitelist` store interior pointers (`&cxnldata[j]`). Clearing with `""` frees `cxnldata` without clearing the linked list -> dangling pointers.
    - Reloading with non-empty value frees old `cxnldata` inside `chk_cacheex_nodelist()` *before* `ll_clear()` -> live UAF window.
    - `ll_clear()` leaks dynamically `cs_malloc`'d blocklist entries (`permanent == 0`) appended by `module-cacheex.c:1618-1623` (while `ll_clear_data()` would crash on interior pointers).
    - Clearing CAID lists (`""` at lines 436, 490) does not clear `ht_wl_cache`, `cfg.ll_cacheex_wl_nodes_caid`, or `ht_bl_cache`. Line 422-425 also leaks `caid_list` on `caid_list_data` OOM.
  - **Fix direction:** Store uniformly heap-allocated `CX_NL_DATA` entries (or synchronize access with a dedicated lock), clear/replace lists and hash tables atomically under locks, and handle `""` clear paths consistently.

- [x] **5. NULL pointer dereference in `send_oscam_user_config()`**
  - **Location:** `module-webif.c:5282`
  - **Root cause:** `if (!account->aureader_list->count)` dereferences `account->aureader_list` when it is `NULL` (any account without `au` configured).
  - **Fix direction:** Use `if (!ll_count(account->aureader_list))`.

- [x] **6. Use-after-free & heap buffer over-read in WebIF `send_EMM()` -> `saveemm()`**
  - **Location:** `module-webif.c:8408-8409`, `oscam-emm.c:309-366`, `oscam-emm.h:9`
  - **Root cause:**
    - `add_job(rdr->client, ACTION_READER_EMM, emm_pack, sizeof(EMM_PACKET))` transfers ownership of `emm_pack` and frees it on error or in the worker thread; calling `saveemm(rdr, emm_pack, "written")` afterward is a UAF.
    - Previously `saveemm()` was `static` and only called after `do_emm()` validated `SCT_LEN(ep->emm)`. Now exposed via `send_EMM()`, `saveemm()` computes `int32_t emm_length = SCT_LEN(ep->emm)` (up to 4098 bytes) without bounds-checking against `sizeof(ep->emm)` (512) or `ep->emmlen`, causing up to 3586 bytes of heap over-read into EMM log files.
  - **Fix direction:** Call `saveemm()` before `add_job()` (or on a copy, and only if `add_job()` succeeds / or log from the reader EMM path) and validate `emm_length <= (int32_t)sizeof(ep->emm)` and `emm_length <= ep->emmlen` inside `saveemm()`.

- [x] **7. Unlocked `first_client` traversal in `cacheex_reset_nodeid_changes()`**
  - **Location:** `module-webif.c:8787-8796`
  - **Root cause:** Walks `first_client->next` and locks `cl->thread_lock` without holding `cs_readlock(__func__, &clientlist_lock)`.
  - **Fix direction:** Wrap traversal in `cs_readlock` / `cs_readunlock` on `clientlist_lock`.

- [x] **8. NULL dereferences, UAF hazard, and unaligned access UB**
  - `oscam-cache.c:1423` (`add_cache`): `cacheex_node_id(ll_has_elements(er->csp_lastnodes))` crashes under `D_CACHEEX` if `csp_lastnodes` is NULL/empty.
  - `oscam-ecm.c:2516, 2538` (`write_ecm_answer`): `cs_hexdump(0, cw, 16, ...)` called without `cw != NULL` check.
  - `module-cacheex.c:1496, 1501` (branch-introduced with `cfg.dropbadcws`) and `1480, 1506` (also missing NULL guard on `master`): unchecked `cl->reader` / `cl->account` dereferences.
  - `oscam-cache.c:577` (`check_cache`): `username(cw->cacheex_src)` without `is_valid_client(cw->cacheex_src)` risks UAF on freed client.
  - `module-cacheex.h:4-8` (`cacheex_node_id`, latent on `master`, newly exposed on misaligned `uint8_t cacheex_srcid[8]` at `oscam-cache.c:53-54` and `globals.h:1145-1147`): casts misaligned pointer to `const uint64_t *` (UB / `SIGBUS` on ARM/MIPS). Fix with `memcpy(&val, var, sizeof(val))`.

---

## High — Functional Bugs, Regressions & Memory Leaks

- [x] **9. Accidental regressions vs `master` (macOS/BSD build & VideoGuard2 `ins42`)**
  - **macOS/BSD `<sys/sysmacros.h>`:** `globals.h:40` dropped `#if !defined(__APPLE__) && !defined(__FreeBSD__) && !defined(__OpenBSD__)`.
  - **macOS serial overclocking:** `csctapi/io_serial.c:43-45, 137-214` dropped `#include <IOKIT/serial/ioss.h>` (while line 195 uses `IOSSIOSPEED`) and broke the `#if defined(__APPLE__)` branch order.
  - **VideoGuard2 `ins42`:** Dropped from `globals.h`, `oscam-config-reader.c` (leaving stray `"ins42"` in `hw_only_settings[]` at line 1424), `reader-videoguard2.c`, `module-webif.c`, and `webif/readerconfig/readerconfig_hwreader_videoguard.html`.
  - **Fix direction:** Restore upstream `master` code for all three.

- [x] **10. `chk_halfCW()` refactor broke VideoGuard `0xF0` normalization**
  - **Location:** `oscam-chk.c:1249-1277`, `module-cacheex.c:1554-1629`
  - **Root cause:** Clearing `tmp[15] = 0` on a local copy leaves `er->cw[15] == 0xF0`. Immediately afterward, `chk_is_fakecw_entropy(er->cw)` sees both halves non-zero, misclassifies the valid HALF CW as a low-entropy FULL CW (`H2 ≈ 0.54`), marks it `cw_dont_use`, auto-blocklists the valid source node, and splits `ht_cw` deduplication.
  - **Fix direction:** Normalize `er->cw[15] = 0x00` (when `is_halfCW_er(er) && get_odd_even(er) == EVEN_FLAG && er->cw[15] == F0_MARKER`) in the CacheEX/reader normalization step before entropy checks and `add_cache()`.

- [x] **11. `oscam.whitelist` `h:` lines fall through into `cfg.global_whitelist` and reject all ECMs**
  - **Location:** `oscam-config.c:1358-1435` (`global_whitelist_read_int`)
  - **Root cause:** Missing `continue;` after handling `type == 'h'` inserts `'h'` entries into `new_whitelist`; any `oscam.whitelist` with only `h:` lines then causes `chk_global_whitelist()` to return `0` for all ECMs. Also, removing all `h:` lines on reload leaves stale `cfg.ecm_hdr_whitelist` entries because `first_h_option` stays `0`.
  - **Fix direction:** Clear `cfg.ecm_hdr_whitelist` when reloading `oscam.whitelist` (or track whether any `h:` entries were loaded) and `continue;` after processing `type == 'h'` (moving its debug log before `continue`).

- [x] **12. Invalid JSON & broken placeholders in `oscamapi.json`**
  - **Location:** `webif/api.json/cacheexaiobit.json:13-27`, `webif/api.json/header.json:40,88`, `webif/api.json/header_aio.json:11`
  - **Root cause:**
    - `cacheexaiobit.json:26` has a trailing comma before `}` -> invalid JSON.
    - `cacheexaiobit.json:13-16` omit `##...##` delimiters (`"GOTLG"`, `"GOT_FIRST"`, `"GOTLG_FIRST"`, `"GOT_FIRST_ALL"`), and line 16 should reference `##GOT_FIRST_SUM##`.
    - `header.json:88` duplicates `"blocklist_size"` already emitted by `header_aio.json:11` (and emits `"blocklist_size":""` in non-AIO builds).

- [x] **13. Silent config data loss & duplicate/misordered `[cache]` options**
  - **User Edit wipe:** `module-webif.c:4362-4375` never sets `CACHEEX_MAXHOP_CAID` / `CACHEEX_MAXHOP_LG_CAID`, so saving `user_edit.html` clears existing per-CAID maxhop settings.
  - **Duplicate options:** `oscam-config-global.c:971-972` and `1015-1016` register `cw_min_time` and `cw_min_time_for_proxy` twice in `cache_opts[]`.
  - **Missing `[cache]` save checks:** `oscam-config-global.c:933-955` (`cache_should_save_fn`) omits most new `[cache]` options (`cacheex_block_nodes*`, `cacheex_wl_nodes*`, `cacheex_bl_nodes_caid*`, `cacheex_drop_block_or_not_allowlisted`, `cacheex_global_maxhop`, `cacheex_maxhop*`, `cacheex_nodeid_*`, `cacheex_cwcheck_disable_lg_prio`).
  - **Option order bug:** `oscam-config-global.c:1003` (`cacheex_bl_nodes_caid_list`) precedes `1006` (`cacheex_bl_nodes_caid_limit`), so custom limits are ignored during startup parse.

- [x] **14. Active runtime memory leaks**
  - **`cw_dont_use` ECM leak & caller bypass:** `oscam-cache.c:572-588, 641-661`, `oscam-ecm.c:3507-3532`, `module-cacheex.c:466-546, 2067-2086`, `module-csp.c:233-254`, `oscam-reader.c:154`. `check_cache()` allocates/returns `ecm` with `cw_dont_use = 1`; callers guarding `if (ecm && !ecm->cw_dont_use)` leak `ecm`, while `oscam-reader.c:154` doesn't check `cw_dont_use` at all. Either `goto out_err;` in `check_cache()` or free `ecm` in every caller.
  - **`ht_cps_cache` non-eviction & leak:** `oscam-cache.c:1017-1023` never assigns `result->cpsmerged = cpsmerged`, so `cleanup_cache()` (`oscam-cache.c:1606`) always searches key `0` and never evicts `CPS` entries; line 1611 also omits `NULLFREE(result_cps)`.
  - **Config save leaks:** `oscam-config-global.c:363-370, 442-449, 496-503, 539-546` execute `return;` before `free_mk_t(value);`.
  - **WebIF CacheEX page leaks:** `module-webif.c:9159-9160` passes `mk_t_cacheex_auto_good_nodes_list()` and `mk_t_cacheex_bl_list()` directly to `tpl_addVar()` without calling `free_mk_t()`.

- [x] **15. Uninitialized stack structs passed to `ll_contains_data()` (`memcmp` UB)**
  - **Location:** `module-cacheex.c:1144-1147` (`CAIDTAB_DATA caid_list`), `oscam-cache.c:1132-1137` (`CX_NL_DATA wl_data`)
  - **Root cause:** Uninitialized struct fields and padding bytes are compared by `memcmp()`, causing UB and breaking CAID/global whitelist matching.
  - **Fix direction:** Zero-initialize structs (`= {0}` or `memset`) or use a dedicated field-comparison helper instead of `ll_contains_data()`.

- [x] **16. Bitmask carry overflow on `er->cw_count`**
  - **Location:** `module-cacheex.c:1130`, `oscam-cache.c:1077, 1186, 1433`
  - **Root cause:** `er->cw_count |= 0x10000000`, copied to `cw->count`, then `er->cw_count += cw->count` overflows bit 28 into bit 29 (`0x20000001`), clearing the prio flag and corrupting the CW count. Also, line 1186 sets the prio bit *after* `cw->count` was copied at line 1077.
  - **Fix direction:** Separate flag bits (`flags = (er->cw_count | cw->count) & 0x1F000000`) from the numeric counter before adding/merging, or store flags in dedicated struct fields.

- [x] **17. Locking hazards on `cw->dont_use`, `cfg.ll_cacheex_blocklist`, and `ea->ecmanswer_lock`**
  - `oscam-cache.c:480, 578-586`: writes `cw->dont_use = 1` / `er->cw_dont_use = 1` while holding read locks.
  - `module-cacheex.c:30-44, 1157...`: `cacheex_set_cw_dont_use()` takes global `ecmcache_lock` write lock on a thread-private `er` while shared `er` writes in `check_cache()` and `write_ecm_answer()` don't.
  - `module-cacheex.c:301-314, 1597-1626`: unlocked lazy init of `cfg.ll_cacheex_blocklist`, mutation of `entry->time` under read lock, reading entries after `ll_iter_next()` drops its lock in `cacheex_cleanup_blocklist()`, and TOCTOU duplicates between `ll_li_destroy()` and `ll_append()`.
  - `oscam-ecm.c:2505, 2540-2546`: `write_ecm_answer()` holds `ea->ecmanswer_lock` write lock across `fallback_timeout(er)` and returns without marking `ea->status |= REQUEST_ANSWERED` (leaving `ea` stuck until timeout).

- [x] **18. WebIF live polling bugs (`usercol26` collision, missing `usercol29`, wrong `totals.rel_cwoklg` key)**
  - **Location:** `webif/userconfig/userconfig_entry.html:6`, `webif/userconfig/userconfig_entry_aio.html:13`, `webif/include/jscript.js:639-644, 1085`
  - **Root cause:** Non-AIO uses `usercol26` for AU, so `jscript.js` blanks AU with `undefined` (`cwcachelg`); AIO `usercol29` (`cwokall`) is never polled; line 1085 passes `"totals.rel_cwoklg"` instead of `"rel_cwoklg"`.

---

## Medium — Logic, Edge Cases, Portability & Shutdown Leaks

- [x] **19. Bad CW (`sum_er > sum_cw`) never marked `cw->dont_use = 1`**
  - **Location:** `oscam-cache.c:1094, 1235-1238`
  - **Root cause:** Line 1238 sets `er->cw_dont_use = 1` *after* `cw->dont_use = er->cw_dont_use` at line 1094, leaving the bad CW usable in cache.

- [x] **20. AGN (`ht_agn_cache`) self-comparison, unbounded growth & CAID collision**
  - **Location:** `oscam-cache.c:1108, 1131, 1178, 1297-1360`
  - **Root cause:** `cw` is added to `result->ll_cw` before `get_first_cw()`, so every first 098C/098D CW compares against itself (`sum_er == sum_cw`) and inserts uncorroborated `srcnodeid`s into `ht_agn_cache` with no cap/eviction; `compare_agn` ignores `caid`.

- [x] **21. Dead branch & hash-collision false block in blocklist logic**
  - **Location:** `module-cacheex.c:1230-1299`
  - **Root cause:** Line 1248 (`!blocklisted && ... && node_in_lastnodes`) is unreachable because lines 1230-1231 already set `blocklisted = 1`; line 1273 (`if (obj->caid == er->caid)`) omits `&& cxnode == obj->nodeid`.

- [x] **22. `get_first_cw(..., true)` returns `dont_use` head CW instead of advancing**
  - **Location:** `oscam-cache.c:363, 508-509`
  - **Root cause:** `(cpsHit || (cw->odd_even == get_odd_even(er) && !cw->dont_use))` short-circuits `!cw->dont_use` when `cpsHit == true`.

- [x] **23. Per-reader `ecm_hdr_whitelist` disabled in AIO builds**
  - **Location:** `oscam-chk.c:1061-1085` (`matching_reader`)
  - **Root cause:** Under `#ifdef CS_CACHEEX_AIO`, replaces `rdr->ecm_hdr_whitelist` instead of falling back to it when `cfg.ecm_hdr_whitelist_global == 0`.

- [ ] **24. False `localgenerated` tainting on `E_NOTFOUND` reader answers**
  - **Location:** `oscam-reader.c:1202-1208`
  - **Root cause:** Sets `er->localgenerated = 1` unconditionally without checking `ea->rc == E_FOUND`.

- [ ] **25. CacheEX maxhop truncation / sign-extension & Camd35 feature-16 asymmetry**
  - **Location:** `module-cacheex.c:693-779`, `module-camd35-cacheex.c:664-702, 1405-1427`, `module-cccam-cacheex.c:669-675, 1479-1503`
  - **Root cause:** `int8_t` return values truncate `uint16_t` CAID overrides and sign-extend into `uint16_t` (negative or `>= 128` values bypass maxhop); Camd35 feature trigger wasn't updated for `cfg.cacheex_global_maxhop`; CCcam sends `10` instead of `0` when global maxhop is `0`.

- [ ] **26. DVBAPI `request_mode` 2 & 3 bugs**
  - **Location:** `module-dvbapi.c:2231, 7555-7617, 7702-7763`, `module-dvbapi-chancache.c:128, 168`
  - **Root cause:** `dvbapi_parse_cat` still checks `== 1` instead of `> 0` (EMM filters starve ECM filters); mode 3 leaves filter running after `E_NOTFOUND` while setting `checked = 4`/`pidindex = -1`, permanently dropping subsequent `E_FOUND` CWs; modes 2/3 re-run locked filter/PID scan and log on every CW on multi-PID channels.

- [ ] **27. Default `oscam.emmcache` / `oscam.emmstat` path moved to `/tmp/.oscam`**
  - **Location:** `oscam-emm-cache.c:31-44`
  - **Root cause:** When `emmlogdir` is unset, switched from `get_config_filename()` to `get_tmp_dir_filename()`, losing persistence across reboots on `tmpfs` and diverging from `oscam-emm.c`.

- [ ] **28. WebIF CacheEX stats bugs, HTML/table mismatches & non-AIO UI leaks**
  - `module-webif.c:8889-9063`: `REL_PUSH` uses `cwcacheexpushlg` instead of `cwcacheexpush` (lines 8910, 8991); `GOT_FIRST_REL` divides by zero when `cwcacheexgot == 0` (lines 8924, 8998, 9062); `<span style='color:red;'>` pollutes JSON API `"node"` (lines 8891, 8972); CSP loop leaves `REL_*` stale; `first_client` dereferenced unchecked.
  - `webif/config/global.html:79-99` & `webif/cacheex/cacheex.html:19`: render AIO-only inputs/actions in non-AIO builds.
  - Table/HTML errors: `status_cacheexaioinfo.html:11-17` (15 cols in 13-col table), `cacheexaio/cacheex.html:31` (`COLSPAN="26"` for 25 cols), `userconfigaio.html:68-69` (`3+10` instead of `2+11`; line 88 unescaped `&`), `readerconfig_cacheexaiobit.html:11` & `user_edit_cacheexaiobit.html:11` (missing `</TD>`).
  - `webif/include/jscript.js:4-11`: `sortUL('#cacheexagnodelist')` moves `<li>` out of `<ul>` into `<td>`.

- [ ] **29. Float parsing, debug log, lock init, stats & shutdown cleanup**
  - `oscam-conf.c:9, 32-68`: `strToFloatVal()` accepts `"nan"`/`"inf"`/`"1e100"`, silently returns `0.0f` for `"abc"` instead of `defaultvalue` (needs `endptr`, `isfinite`, range check, and `<locale.h>`).
  - `oscam-config.c:1217-1219`: `chk_global_whitelist()` logs `"mapped NEW to NEW"` because the log moved after overwriting `er->caid`/`er->prid`.
  - `oscam-cache.c:168-216`: `init_cache()` overwrites earlier `cache_init_done = 0` failures with `1`.
  - `module-cacheex.c:622-628`: De Morgan bug in `cacheex_add_stats()`; lines `577-614` omit clearing 5 error counters in non-AIO `CS_CACHEEX` builds; line `309` 32-bit signed overflow in `cacheex_block_nodes_time * 1000`.
  - `oscam-config-global.c:1708-1741` & `oscam-cache.c:220-246`: missing shutdown frees for `ht_cps_cache`, `cfg.cache_matcher`, and all new `cfg.cacheex_*` tables/lists.
  - `globals.h:386-387` & `CMakeLists.txt:1038-1042`: unconditional `#undef CS_VERSION` overrides `-DCS_VERSION=...`, and dotless `CS_VERSION` breaks CPack version splitting.

---

## Low — Warnings, Hot-Path Overhead & Hygiene

- [ ] **30. Compiler warnings & minor cleanups**
  - `module-cw-cycle-check.c:85-97`: `should_drop_bad_cw()` triggers `-Wunused-function` when `CW_CYCLE_CHECK` is enabled without `CS_CACHEEX_AIO`; `case 2:` logs the drop twice (lines 93, 835).
  - `module-camd35.c:921`: unsynchronized `memset(cl->cxnodeid_last, ...)` on re-init.
  - `oscam-config.c:887-898`: early return skips `oscam.fakecws summary:` log if all lines were invalid.
  - `globals.h:2690-2719`: 29 AIO-only `s_config` fields guarded by `#ifdef CS_CACHEEX` instead of `#ifdef CS_CACHEEX_AIO`.
  - `oscam-conf-mk.c:1314-1318`: unused `cacheex_node_id()`.
  - `oscam-ecm.c:3963-3980`: unreachable lines in `format_ecm()` under `CS_CACHEEX_AIO`; lines `1624-1643` append `[48]`/`[64]` even on `E_NOTFOUND`.
  - `module-webif.c:176-205`: guard `newcap > SIZE_MAX / 2` before `newcap *= 2` in `append_service_label_dyn()`.
  - WebIF polish: orphan `<label for=...>` in `readerconfig_cacheexaiobit.html:44` & `user_edit_cacheexaiobit.html:63`; typo `"whitelisted notes"` in `cache_cacheexaiocsp.html:59-60`; duplicate DOM IDs in `status.html:52-57`.

- [ ] **31. Hot-path overhead when debug logging is off**
  - `module-cacheex.c:1093-1094`: `format_ecm()` called unconditionally on every CacheEX push (and duplicated inside `debug_ecm`).
  - `oscam-cache.c:721, 730`: `cacheex_list_hop_nodeids(er)` called in the `else` branch when `D_CACHEEX` is **off**.
  - `oscam-chk.c:1391`: `cs_hexdump()` called unconditionally in `chk_is_fakecw_entropy()`.

- [ ] **32. Unit test coverage**
  - Add tests in `tests.c` for `strToFloatVal`, `chk_cacheex_nodelist*` / `mk_t_cacheex_nodes*`, `chk_halfCW` (`0xF0` + entropy), and `oscam.cachematch` parsing.

---

## Pre-existing on `master` (Unrelated to this Branch)

- [ ] **Config table type mismatches (`./devtools/check_config_tables.sh`)**
  - `oscam-config-global.c:1033` vs `globals.h:2671`: `waittime_block_time` is `DEF_OPT_INT32` for a `uint16_t` field (4-byte `memcpy` overwrites adjacent `cfg.csp` on 32-bit targets / padding on 64-bit).
  - `oscam-config-global.c:688` vs `globals.h:2342`: `cacheex_srcname_webif` is `DEF_OPT_INT8` for a `uint8_t` field.
