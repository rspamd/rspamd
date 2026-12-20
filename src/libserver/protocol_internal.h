/*
 * Copyright 2024 Vsevolod Stakhov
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

#ifndef RSPAMD_PROTOCOL_INTERNAL_H
#define RSPAMD_PROTOCOL_INTERNAL_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Just check if the passed message is spam or not and reply as
 * described below
 */
#define MSG_CMD_CHECK "check"

/*
 * Modern check version
 */
#define MSG_CMD_CHECK_V2 "checkv2"
/*
 * Multipart check version
 */
#define MSG_CMD_CHECK_V3 "checkv3"
#define MSG_CMD_SCAN "scan"

/*
 * Check if message is spam or not, and return score plus list
 * of symbols hit
 */
#define MSG_CMD_SYMBOLS "symbols"
/*
 * Check if message is spam or not, and return score plus report
 */
#define MSG_CMD_REPORT "report"
/*
 * Check if message is spam or not, and return score plus report
 * if the message is spam
 */
#define MSG_CMD_REPORT_IFSPAM "report_ifspam"
/*
 * Ignore this message -- client opened connection then changed
 */
#define MSG_CMD_SKIP "skip"
/*
 * Return a confirmation that spamd is alive
 */
#define MSG_CMD_PING "ping"

#define MSG_CMD_METRICS "metrics"
/*
 * Process this message as described above and return modified message
 */
#define MSG_CMD_PROCESS "process"
/*
 * Headers
 */
#define HELO_HEADER "Helo"
#define FROM_HEADER "From"
#define IP_ADDR_HEADER "IP"
#define RCPT_HEADER "Rcpt"
#define SUBJECT_HEADER "Subject"
#define SETTINGS_ID_HEADER "Settings-ID"
/*
 * Sent as "yes" by the proxy next to a Settings-ID that its upstream
 * configuration sets: on /checkv3 such a Settings-ID replaces the metadata
 * settings_id, as on v2 it replaces the client's Settings-ID header. A proxy
 * that does not set the Settings-ID passes the mark on with it, so a
 * proxy earlier in a chain keeps its precedence
 */
#define SETTINGS_ID_OVERRIDE_HEADER "Settings-ID-Override"
#define SETTINGS_HEADER "Settings"
#define QUEUE_ID_HEADER "Queue-ID"
#define USER_HEADER "User"
#define URLS_HEADER "URL-Format"
#define PASS_HEADER "Pass"
#define HOSTNAME_HEADER "Hostname"
#define DELIVER_TO_HEADER "Deliver-To"
#define NO_LOG_HEADER "Log"
#define LOG_TAG_HEADER "Log-Tag"
#define USER_AGENT_HEADER "User-Agent"
#define MTA_TAG_HEADER "MTA-Tag"
#define PROFILE_HEADER "Profile"
#define TLS_CIPHER_HEADER "TLS-Cipher"
#define TLS_VERSION_HEADER "TLS-Version"
#define MTA_NAME_HEADER "MTA-Name"
#define MILTER_HEADER "Milter"
#define FILENAME_HEADER "Filename"
#define FLAGS_HEADER "Flags"
#define CERT_ISSUER_HEADER "TLS-Cert-Issuer"
#define CERT_SUBJECT_HEADER "TLS-Cert-Subject"
#define MAILER_HEADER "Mailer"
#define RAW_DATA_HEADER "Raw"
#define COMPRESSION_HEADER "Compression"
#define MESSAGE_OFFSET_HEADER "Message-Offset"
#define CONTENT_ENCODING_HEADER "Content-Encoding"
#define ACCEPT_ENCODING_HEADER "Accept-Enconding"

/*
 * Privileged message source controls.
 *
 * These headers make rspamd read the message from a local object that the
 * client names (a file path or a POSIX shared memory object) instead of from
 * the request body, so they are only honoured on transports that the accepting
 * worker has explicitly marked as trusted via `allow_file_and_shm_inputs`.
 *
 * NB: FILENAME_HEADER ("Filename") is deliberately NOT part of this set: it is
 * purely descriptive metadata about the message being sent inline and it never
 * selects a message source.
 */
#define FILE_HEADER "File"
#define PATH_HEADER "Path"
#define SHM_HEADER "Shm"
#define SHM_OFFSET_HEADER "Shm-Offset"
#define SHM_LENGTH_HEADER "Shm-Length"

#ifdef __cplusplus
}
#endif

#endif//RSPAMD_PROTOCOL_INTERNAL_H
