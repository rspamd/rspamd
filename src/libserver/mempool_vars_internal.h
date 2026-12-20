/*
 * Copyright 2025 Vsevolod Stakhov
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef RSPAMD_MEMPOOL_VARS_INTERNAL_H
#define RSPAMD_MEMPOOL_VARS_INTERNAL_H

/* Basic rspamd mempool variables names */
#define RSPAMD_MEMPOOL_AVG_WORDS_LEN "avg_words_len"
#define RSPAMD_MEMPOOL_SHORT_WORDS_CNT "short_words_cnt"
#define RSPAMD_MEMPOOL_HEADERS_HASH "headers_hash"
#define RSPAMD_MEMPOOL_MTA_TAG "MTA-Tag"
#define RSPAMD_MEMPOOL_MTA_NAME "MTA-Name"
#define RSPAMD_MEMPOOL_SPF_DOMAIN "spf_domain"
#define RSPAMD_MEMPOOL_SPF_RECORD "spf_record"
/*
 * Policy results published by the spf and dmarc modules so that other modules
 * do not have to reimplement them by matching the (configurable) symbol names.
 *
 * spf_result: none, pass, fail, softfail, neutral, permerror, temperror
 * dmarc_result: no_record, pass, fail_none, fail_quarantine, fail_reject,
 *               permerror, temperror
 *
 * Both are plain NUL terminated strings and are simply absent if the
 * corresponding check has not been performed.
 */
#define RSPAMD_MEMPOOL_SPF_RESULT "spf_result"
#define RSPAMD_MEMPOOL_DMARC_RESULT "dmarc_result"
/*
 * Set by the hfilter module to a gboolean telling whether the PTR name of the
 * sender matches one of its generic/dynamic naming patterns. Absent when
 * hfilter or its hostname checks are disabled, or when there is no PTR name.
 */
#define RSPAMD_MEMPOOL_HOSTNAME_GENERIC "hostname_generic"
/*
 * Was the memo of the principal recipient, which the scan identity keeps now
 * (rspamd_task_get_principal_recipient). The name stays reserved: nothing
 * reads the variable, and settings must not make it look like they set it.
 */
#define RSPAMD_MEMPOOL_PRINCIPAL_RECIPIENT "principal_recipient"
/* The user that per user statistics are keyed on */
#define RSPAMD_MEMPOOL_STAT_USER "stat_user"
/* Every variable whose name starts with this belongs to the scan identity */
#define RSPAMD_MEMPOOL_IDENTITY_PREFIX "identity_"
/*
 * The tenant and the account that a key of statistics was made of (`%t` and
 * `%a` of a key pattern), as `tenant\naccount`: the cache of learned messages
 * is kept apart for each such key, as it is for each user
 */
#define RSPAMD_MEMPOOL_STAT_IDENTITY "identity_stat_key"
/*
 * Set by a statistics backend that has no key for a task, to the name of
 * what the key pattern needs and the scan identity does not have ("tenant"
 * or "account"). Such a task is not classified and cannot be learned.
 */
#define RSPAMD_MEMPOOL_STAT_UNSET "identity_stat_unset"
#define RSPAMD_MEMPOOL_MILTER_REPLY "milter_reply"
#define RSPAMD_MEMPOOL_DKIM_SIGNATURE "dkim-signature"
#define RSPAMD_MEMPOOL_DMARC_CHECKS "dmarc_checks"
#define RSPAMD_MEMPOOL_DKIM_BH_CACHE "dkim_bh_cache"
#define RSPAMD_MEMPOOL_DKIM_CHECK_RESULTS "dkim_results"
#define RSPAMD_MEMPOOL_DKIM_ALIGNMENT "dkim_alignment"
#define RSPAMD_MEMPOOL_DKIM_ALIGNMENT_TEMPFAIL "dkim_alignment_tempfail"
#define RSPAMD_MEMPOOL_DKIM_SIGN_KEY "dkim_key"
#define RSPAMD_MEMPOOL_DKIM_SIGN_SELECTOR "dkim_selector"
#define RSPAMD_MEMPOOL_ARC_SIGN_KEY "arc_key"
#define RSPAMD_MEMPOOL_ARC_SIGN_SELECTOR "arc_selector"
#define RSPAMD_MEMPOOL_STAT_SIGNATURE "stat_signature"
#define RSPAMD_MEMPOOL_FUZZY_RESULT "fuzzy_hashes"
#define RSPAMD_MEMPOOL_FUZZY_MATCHES "fuzzy_matches"
#define RSPAMD_MEMPOOL_FUZZY_CHECKED "fuzzy_checked"
#define RSPAMD_MEMPOOL_SPAM_LEARNS "spam_learns"
#define RSPAMD_MEMPOOL_HAM_LEARNS "ham_learns"
#define RSPAMD_MEMPOOL_RE_MAPS_CACHE "re_maps_cache"
#define RSPAMD_MEMPOOL_HTTP_STAT_BACKEND_RUNTIME "stat_http_runtime"
#define RSPAMD_MEMPOOL_FUZZY_STAT "fuzzy_stat"
/* Set once an url of the message is not taken, as it has max_urls of them */
#define RSPAMD_MEMPOOL_URLS_LIMIT_REACHED "urls_limit_reached"

#endif
