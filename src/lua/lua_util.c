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
#include "lua_common.h"
#include "lua_thread_pool.h"
#include "unix-std.h"
#include "lua_compress.h"
#include "libmime/email_addr.h"
#include "libmime/content_type.h"
#include "libmime/mime_headers.h"
#include "libmime/mime_encoding.h"
#include "libutil/hash.h"
#include "libutil/str_util.h"
#include "libutil/cxx/utf8_util.h"
#include "libutil/cxx/smtputf8_syntax.h"
#include <zlib.h> /* for crc32() */
#include "libserver/html/html.h"
#include "libserver/hyperscan_tools.h"
#include "libserver/async_session.h"
#include "libserver/mailbox_canon.h"
#include "libserver/scan_identity.h"

#include "lua_parsers.h"


#include "replxx.h"
#include <math.h>
#include <glob.h>
#include <sys/types.h>
#include <sys/time.h>
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <sys/sysctl.h>
#ifdef __FreeBSD__
#include <sys/user.h>
#endif
#ifdef __NetBSD__
#include <sys/param.h>
#endif
#endif
#ifdef __APPLE__
#include <mach/mach.h>
#endif

#include "unicode/uspoof.h"
#include "unicode/uscript.h"
#include "unicode/uchar.h"
#include <unicode/ucnv.h>
#include "rspamd_simdutf.h"

/***
 * @module rspamd_util
 * This module contains some generic purpose utilities that could be useful for
 * testing and production rules.
 */

/***
 * @function util.create_event_base()
 * Creates new event base for processing asynchronous events
 * @return {ev_base} new event processing base
 */
LUA_FUNCTION_DEF(util, create_event_base);
/***
 * @function util.load_rspamd_config(filename)
 * Load rspamd config from the specified file. The Lua code of the config runs in
 * the Lua state of the caller with `rspamd_config` set to the new config; the
 * globals `rspamd_config`, `config`, `metrics`, `composites`, `classifiers`,
 * `rspamd_classifiers`, `rspamd_maps`, `rspamd_paths`, `rspamd_env` and
 * `rspamd_version` are as before on return. Nothing frees the returned config.
 * @param {string} filename path to the config file
 * @return {confg} new configuration object suitable for access or nil on error
 */
LUA_FUNCTION_DEF(util, load_rspamd_config);
/***
 * @function util.config_from_ucl(any, string)
 * Load rspamd config from ucl represented by any lua table
 * @return {confg} new configuration object suitable for access
 */
LUA_FUNCTION_DEF(util, config_from_ucl);
/***
 * @function util.encode_base64(input[, str_len, [newlines_type]])
 * Encodes data in base64 breaking lines if needed
 * @param {text or string} input input data
 * @param {number} str_len optional size of lines or 0 if split is not needed
 * @return {rspamd_text} encoded data chunk
 */
LUA_FUNCTION_DEF(util, encode_base64);
/***
 * @function util.encode_qp(input[, str_len, [newlines_type]])
 * Encodes data in quoted printable breaking lines if needed
 * @param {text or string} input input data
 * @param {number} str_len optional size of lines or 0 if split is not needed
 * @return {rspamd_text} encoded data chunk
 */
LUA_FUNCTION_DEF(util, encode_qp);

/***
 * @function util.decode_qp(input)
 * Decodes data from quoted printable
 * @param {text or string} input input data
 * @return {rspamd_text} decoded data chunk
 */
LUA_FUNCTION_DEF(util, decode_qp);

/***
 * @function util.decode_html_entities(input)
 * Decodes HTML entities in text (numeric &#XX; &#xXX; and named &amp; etc)
 * @param {text or string} input input data
 * @return {rspamd_text} decoded data chunk
 */
LUA_FUNCTION_DEF(util, decode_html_entities);

/***
 * @function util.decode_base64(input)
 * Decodes data from base64 ignoring whitespace characters
 * @param {text or string} input data to decode; if `rspamd{text}` is used then the string is modified **in-place**
 * @return {rspamd_text} decoded data chunk
 */
LUA_FUNCTION_DEF(util, decode_base64);

/***
 * @function util.decode_ascii85(input[, size_limit])
 * Decodes data from ASCII85 (Base85) encoding used in PDF files
 * @param {text or string} input data to decode
 * @param {integer} size_limit optional maximum size of the decoded data; decoding fails over it
 * @return {rspamd_text} decoded data chunk or nil on error
 */
LUA_FUNCTION_DEF(util, decode_ascii85);

/***
 * @function util.encode_base32(input, [b32type = 'default'])
 * Encodes data in base32 breaking lines if needed
 * @param {text or string} input input data
 * @param {string} b32type base32 type (default, bleach, rfc)
 * @return {rspamd_text} encoded data chunk
 */
LUA_FUNCTION_DEF(util, encode_base32);
/***
 * @function util.decode_base32(input, [b32type = 'default'])
 * Decodes data from base32 ignoring whitespace characters
 * @param {text or string} input data to decode
 * @param {string} b32type base32 type (default, bleach, rfc)
 * @return {rspamd_text} decoded data chunk
 */
LUA_FUNCTION_DEF(util, decode_base32);

/***
 * @function util.decode_url(input)
 * Decodes data from url encoding
 * @param {text or string} input data to decode
 * @return {rspamd_text} decoded data chunk
 */
LUA_FUNCTION_DEF(util, decode_url);

/***
 * @function util.tokenize_text(input[, exceptions])
 * Create tokens from a text using optional exceptions list
 * @param {text/string} input input data
 * @param {table} exceptions, a table of pairs containing <start_pos,length> of exceptions in the input
 * @return {table/strings} list of strings representing words in the text
 */
LUA_FUNCTION_DEF(util, tokenize_text);
LUA_FUNCTION_DEF(util, process_message);
/***
 * @function util.tanh(num)
 * Calculates hyperbolic tangent of the specified floating point value
 * @param {number} num input number
 * @return {number} hyperbolic tangent of the variable
 */
LUA_FUNCTION_DEF(util, tanh);

/***
 * @function util.parse_html(input)
 * Parses HTML and returns the according text
 * @param {string|text} in input HTML
 * @return {rspamd_text} processed text with no HTML tags
 */
LUA_FUNCTION_DEF(util, parse_html);

/***
 * @function util.levenshtein_distance(s1, s2)
 * Returns levenstein distance between two strings
 * @param {string} s1 the first string
 * @param {string} s2 the second string
 * @return {number} number of differences in two strings
 */
LUA_FUNCTION_DEF(util, levenshtein_distance);

/***
 * @function util.fold_header(name, value, [how, [stop_chars]])
 * Fold rfc822 header according to the folding rules
 *
 * @param {string} name name of the header
 * @param {string} value value of the header
 * @param {string} how "cr" for \r, "lf" for \n and "crlf" for \r\n (default)
 * @param {string} stop_chars also fold header when the
 * @return {string} Folded value of the header
 */
LUA_FUNCTION_DEF(util, fold_header);

/***
 * @function util.fold_header_unstructured(name, value, [how])
 * Fold an unstructured header value (Subject, free text) the RFC 5322 way:
 * line breaks go only before existing whitespace, which is kept, so unfolding
 * gives the value back unchanged. Unlike `fold_header`, it never folds after
 * ',' or ';' and never turns the folding whitespace into a tab.
 *
 * @param {string} name name of the header
 * @param {string} value value of the header
 * @param {string} how "cr" for \r, "lf" for \n and "crlf" for \r\n (default)
 * @return {string} Folded value of the header
 */
LUA_FUNCTION_DEF(util, fold_header_unstructured);

/***
 * @function util.is_uppercase(str)
 * Returns true if a string is all uppercase
 *
 * @param {string} str input string
 * @return {bool} true if a string is all uppercase
 */
LUA_FUNCTION_DEF(util, is_uppercase);

/***
 * @function util.humanize_number(num)
 * Returns humanized representation of given number (like 1k instead of 1000)
 *
 * @param {number} num number to humanize
 * @return {string} humanized representation of a number
 */
LUA_FUNCTION_DEF(util, humanize_number);

/***
 * @function util.get_tld(host)
 * Returns effective second level domain (eSLD) for the specified host.
 * This function uses the Public Suffix List (PSL) to determine boundaries
 * and compute the eSLD, not the top-level domain.
 *
 * @param {string} host hostname
 * @return {string} eSLD part of the hostname or the full hostname if eSLD was not found
 */
LUA_FUNCTION_DEF(util, get_tld);

/***
 * @function util.glob(pattern)
 * Returns results for the glob match for the specified pattern
 *
 * @param {string} pattern glob pattern to match ('?' and '*' are supported)
 * @return {table/string} list of matched files
 */
LUA_FUNCTION_DEF(util, glob);

/***
 * @function util.parse_mail_address(str, [pool])
 * Parses email address and returns a table of tables in the following format:
 *
 * - `raw` - the original value without any processing
 * - `name` - name of internet address in UTF8, e.g. for `Vsevolod Stakhov <blah@foo.com>` it returns `Vsevolod Stakhov`
 * - `addr` - address part of the address
 * - `user` - user part (if present) of the address, e.g. `blah`
 * - `domain` - domain part (if present), e.g. `foo.com`
 * - `flags` - table with following keys set to true if given condition fulfilled:
 *   - [valid] - valid SMTP address in conformity with https://tools.ietf.org/html/rfc5321#section-4.1.
 *   - [ip] - domain is IPv4/IPv6 address
 *   - [braced] - angled `<blah@foo.com>` address
 *   - [quoted] - quoted user part
 *   - [empty] - empty address
 *   - [backslash] - user part contains backslash
 *   - [8bit] - contains 8bit characters
 *
 * @param {string} str input string
 * @param {rspamd_mempool} pool memory pool to use
 * @return {table/tables} parsed list of mail addresses
 */
LUA_FUNCTION_DEF(util, parse_mail_address);

/***
 * @function util.strlen_utf8(str)
 * Returns length of string encoded in utf-8 in characters.
 * If invalid characters are found, then this function returns number of bytes.
 * @param {string} str utf8 encoded string
 * @return {number} number of characters in string
 */
LUA_FUNCTION_DEF(util, strlen_utf8);

/***
 * @function util.lower_utf8(str)
 * Converts utf8 string to lower case
 * @param {string} str utf8 encoded string
 * @return {string} lowercased utf8 string
 */
LUA_FUNCTION_DEF(util, lower_utf8);

/***
 * @function util.normalize_utf8(str)
 *  Gets a string in UTF8 and normalises it to NFKC_Casefold form
 * @param {string} str utf8 encoded string
 * @return {string,integer} lowercased utf8 string + result of the normalisation (use bit.band to check):
 * RSPAMD_UNICODE_NORM_NORMAL = 0,
 * RSPAMD_UNICODE_NORM_UNNORMAL = (1 << 0),
 * RSPAMD_UNICODE_NORM_ZERO_SPACES = (1 << 1),
 * RSPAMD_UNICODE_NORM_ERROR = (1 << 2),
 * RSPAMD_UNICODE_NORM_OVERFLOW = (1 << 3)
 */
LUA_FUNCTION_DEF(util, normalize_utf8);


/***
 * @function util.transliterate(str)
 * Converts utf8 encoded string to latin transliteration
 * @param {string/text} str utf8 encoded string
 * @return {text} transliterated string
 */
LUA_FUNCTION_DEF(util, transliterate);

/***
 * @function util.to_utf8(str, charset)
 * Converts a string from a specific charset to UTF-8
 * @param {string/text} str input string
 * @param {string} charset input charset (e.g. "utf-16le", "utf-16be")
 * @return {text} utf8 string or nil on error
 */
LUA_FUNCTION_DEF(util, to_utf8);

/***
 * @function util.strequal_caseless(str1, str2)
 * Compares two strings regardless of their case using ascii comparison.
 * Returns `true` if `str1` is equal to `str2`
 * @param {string} str1 utf8 encoded string
 * @param {string} str2 utf8 encoded string
 * @return {bool} result of comparison
 */
LUA_FUNCTION_DEF(util, strequal_caseless);


/***
 * @function util.strequal_caseless_utf8(str1, str2)
 * Compares two utf8 strings regardless of their case using utf8 collation rules.
 * Returns `true` if `str1` is equal to `str2`
 * @param {string} str1 utf8 encoded string
 * @param {string} str2 utf8 encoded string
 * @return {bool} result of comparison
 */
LUA_FUNCTION_DEF(util, strequal_caseless_utf8);


/***
 * @function util.get_ticks()
 * Returns current number of ticks as floating point number
 * @return {number} number of current clock ticks (monotonically increasing)
 */
LUA_FUNCTION_DEF(util, get_ticks);

/***
 * @function util.get_time()
 * Returns current time as unix time in floating point representation
 * @return {number} number of seconds since 01.01.1970
 */
LUA_FUNCTION_DEF(util, get_time);

/***
 * @function util.time_to_string(seconds)
 * Converts time from Unix time to HTTP date format
 * @param {number} seconds unix timestamp
 * @return {string} date as HTTP date
 */
LUA_FUNCTION_DEF(util, time_to_string);

/***
 * @function util.stat(fname)
 * Performs stat(2) on a specified filepath and returns table of values
 *
 * - `size`: size of file in bytes
 * - `type`: type of filepath: `regular`, `directory`, `special`
 * - `mtime`: modification time as unix time
 *
 * @return {string,table} string is returned when error is occurred
 * @example
 *
 * local err,st = util.stat('/etc/password')
 *
 * if err then
 *   -- handle error
 * else
 *   print(st['size'])
 * end
 */
LUA_FUNCTION_DEF(util, stat);

/***
 * @function util.unlink(fname)
 * Removes the specified file from the filesystem
 *
 * @param {string} fname filename to remove
 * @return {boolean,[string]} true if file has been deleted or false,'error string'
 */
LUA_FUNCTION_DEF(util, unlink);

/***
 * @function util.lock_file(fname, [fd])
 * Lock the specified file. This function returns {number} which must be passed to `util.unlock_file` after usage
 * or you'll have a resource leak
 *
 * @param {string} fname filename to lock
 * @param {number} fd use the specified fd instead of opening one
 * @return {number|nil,string} number if locking was successful or nil + error otherwise
 */
LUA_FUNCTION_DEF(util, lock_file);

/***
 * @function util.unlock_file(fd, [close_fd])
 * Unlock the specified file closing the file descriptor associated.
 *
 * @param {number} fd descriptor to unlock
 * @param {boolean} close_fd close descriptor on unlocking (default: TRUE)
 * @return {boolean[,string]} true if a file was unlocked
 */
LUA_FUNCTION_DEF(util, unlock_file);

/***
 * @function util.create_file(fname, [mode])
 * Creates the specified file with the default mode 0644
 *
 * @param {string} fname filename to create
 * @param {number} mode open mode (you should use octal number here)
 * @return {number|nil,string} file descriptor or pair nil + error string
 */
LUA_FUNCTION_DEF(util, create_file);

/***
 * @function util.close_file(fd)
 * Closes descriptor fd
 *
 * @param {number} fd descriptor to close
 * @return {boolean[,string]} true if a file was closed
 */
LUA_FUNCTION_DEF(util, close_file);

/***
 * @function util.hyperscan_notice_known(fname)
 * Notifies the hyperscan cache system that a file is known and should not be
 * deleted during cleanup. This should be called when loading cached hyperscan
 * databases from files.
 *
 * @param {string} fname path to the hyperscan cache file
 */
LUA_FUNCTION_DEF(util, hyperscan_notice_known);

/***
 * @function util.hyperscan_get_platform_id()
 * Returns the platform identifier string for hyperscan cache keys.
 * This includes the hyperscan version, platform tune, and CPU features.
 *
 * @return {string} platform identifier (e.g., "hs54_haswell_avx2_abc123")
 */
LUA_FUNCTION_DEF(util, hyperscan_get_platform_id);

/***
 * @function util.random_hex(size)
 * Returns random hex string of the specified size
 *
 * @param {number} len length of desired string in bytes
 * @return {string} string with random hex digests
 */
LUA_FUNCTION_DEF(util, random_hex);

/***
 * @function util.zstd_compress(data, [level=1])
 * Compresses input using zstd compression
 *
 * @param {string/rspamd_text} data input data
 * @return {rspamd_text} compressed data
 */
LUA_FUNCTION_DEF(util, zstd_compress);

/***
 * @function util.zstd_decompress(data)
 * Decompresses input using zstd algorithm
 *
 * @param {string/rspamd_text} data compressed data
 * @return {error,rspamd_text} pair of error + decompressed text
 */
LUA_FUNCTION_DEF(util, zstd_decompress);

/***
 * @function util.gzip_decompress(data, [size_limit])
 * Decompresses input using gzip algorithm
 *
 * @param {string/rspamd_text} data compressed data
 * @param {integer} size_limit optional size limit
 * @return {rspamd_text} decompressed text
 */
LUA_FUNCTION_DEF(util, gzip_decompress);

/***
 * @function util.inflate(data, [size_limit])
 * Decompresses input using inflate algorithm
 *
 * @param {string/rspamd_text} data compressed data
 * @param {integer} size_limit optional size limit
 * @return {rspamd_text} decompressed text, or nil and a description of the error
 */
LUA_FUNCTION_DEF(util, inflate);

/***
 * @function util.gzip_compress(data, [level=1])
 * Compresses input using gzip compression
 *
 * @param {string/rspamd_text} data input data
 * @return {rspamd_text} compressed data
 */
LUA_FUNCTION_DEF(util, gzip_compress);

/***
 * @function util.normalize_prob(prob, [bias = 0.5])
 * Normalize probabilities using polynom
 *
 * @param {number} prob probability param
 * @param {number} bias number to subtract for making the final solution
 * @return {number} normalized number
 */
LUA_FUNCTION_DEF(util, normalize_prob);
/***
 * @function util.is_utf_spoofed(str, [str2])
 * Returns true if a string is spoofed (possibly with another string `str2`)
 * @return {boolean} true if a string is spoofed
 */
LUA_FUNCTION_DEF(util, is_utf_spoofed);

/***
 * @function util.utf8_confusable_skeleton(str)
 * Returns the UTS #39 confusable skeleton for a UTF-8 string.
 * @return {string} confusable skeleton
 */
LUA_FUNCTION_DEF(util, utf8_confusable_skeleton);

/**
* @function util.is_utf_mixed_script(str)
* Returns true if a string contains mixed unicode scripts
* @param {string} String to check
* @return {boolean} true if a string contains chars with mixed unicode script
*/
LUA_FUNCTION_DEF(util, is_utf_mixed_script);

/**
* @function util.is_utf_outside_range(str, range_start, range_end)
* Returns true if a string contains chars outside range
* @param {string} String to check
* @param {number} start of character range similar to uset_addRange
* @param {number} end of character range similar to uset_addRange
* @return {boolean} true if a string contains chars outside selected utf range
*/
LUA_FUNCTION_DEF(util, is_utf_outside_range);

/***
* @function util.get_string_stats(str)
* Returns table with number of letters and digits in string
* @return {table} with string stats keys are "digits" and "letters"
*/
LUA_FUNCTION_DEF(util, get_string_stats);

/***
 * @function util.is_valid_utf8(str)
 * Returns true if a string is valid UTF8 string
 * @return {boolean} true if a string is spoofed
 */
LUA_FUNCTION_DEF(util, is_valid_utf8);

/***
 * @function util.is_valid_smtputf8_address(user, domain[, quoted])
 * Checks an address against draft-ietf-mailmaint-smtputf8-syntax: no
 * a-labels (see RSPAMD_SMTPUTF8_ACCEPT_A_LABEL_DOMAINS), only code points
 * from the PRECIS IdentifierClass, a single script and NFC
 * @param {string} user local part, without quotes
 * @param {string} domain domain part
 * @param {boolean} quoted whether the local part was a quoted string
 * @return {boolean,string} true, or false and the name of the rule broken
 */
LUA_FUNCTION_DEF(util, is_valid_smtputf8_address);

/***
 * @function util.has_obscured_unicode(str)
 * Returns true if a string has obscure UTF symbols (zero width spaces, order marks), ignores invalid utf characters
 * @return {boolean} true if a has obscured unicode characters (+ character and offset if found)
 */
LUA_FUNCTION_DEF(util, has_obscured_unicode);

/***
 * @function util.get_text_quality(str)
 * Analyzes text quality for UTF-8 strings, useful for filtering garbage text extracted from PDFs
 * and other text quality analysis tasks. Uses ICU for proper Unicode character classification
 * (supports all scripts).
 * @param {string|rspamd_text} str input text to analyze
 * @return {table} table with comprehensive text quality metrics:
 *   - letters: count of Unicode letters (any script)
 *   - digits: count of Unicode digits
 *   - punctuation: count of punctuation characters
 *   - spaces: count of whitespace characters
 *   - printable: count of all printable characters
 *   - words: count of word-like sequences (2+ consecutive letters)
 *   - word_chars: total characters in words
 *   - total: total character count
 *   - emojis: count of emoji characters
 *   - uppercase: count of uppercase letters
 *   - lowercase: count of lowercase letters
 *   - ascii_chars: count of ASCII characters (0-127)
 *   - non_ascii_chars: count of non-ASCII characters
 *   - latin_vowels: count of Latin vowels (a,e,i,o,u)
 *   - latin_consonants: count of Latin consonants
 *   - script_transitions: count of script changes (e.g., Latin to Cyrillic)
 *   - double_spaces: count of consecutive space sequences
 *   - non_printable: count of non-printable/invalid characters
 */
LUA_FUNCTION_DEF(util, get_text_quality);

/***
 * @function util.readline([prompt])
 * Returns string read from stdin with history and editing support
 * @return {string} string read from the input (with line endings stripped)
 */
LUA_FUNCTION_DEF(util, readline);

/***
 * @function util.readpassphrase([prompt])
 * Returns string read from stdin disabling echo
 * @return {string} string read from the input (with line endings stripped)
 */
LUA_FUNCTION_DEF(util, readpassphrase);

/***
 * @function util.file_exists(file)
 * Checks if a specified file exists and is available for reading
 * @return {boolean,string} true if file exists + string error if not
 */
LUA_FUNCTION_DEF(util, file_exists);

/***
 * @function util.mkdir(dir[, recursive])
 * Creates a specified directory
 * @return {boolean[,error]} true if directory has been created
 */
LUA_FUNCTION_DEF(util, mkdir);

/***
 * @function util.umask(mask)
 * Sets new umask. Accepts either numeric octal string, e.g. '022' or a plain
 * number, e.g. 0x12 (since Lua does not support octal integrals)
 * @return {number} old umask
 */
LUA_FUNCTION_DEF(util, umask);

/***
 * @function util.isatty()
 * Returns if stdout is a tty
 * @return {boolean} true in case of output being tty
 */
LUA_FUNCTION_DEF(util, isatty);

/***
 * @function util.pack(fmt, ...)
 *
 * Backport of Lua 5.3 `string.pack` function:
 * Returns a binary string containing the values v1, v2, etc. packed (that is,
 * serialized in binary form) according to the format string `fmt`
 * A format string is a sequence of conversion options. The conversion
 * options are as follows:
 *
 *    * <: sets little endian
 *    * >: sets big endian
 *    * =: sets native endian
 *    * ![n]: sets maximum alignment to n (default is native alignment)
 *    * b: a signed byte (char)
 *    * B: an unsigned byte (char)
 *    * h: a signed short (native size)
 *    * H: an unsigned short (native size)
 *    * l: a signed long (native size)
 *    * L: an unsigned long (native size)
 *    * j: a lua_Integer
 *    * J: a lua_Unsigned
 *    * T: a size_t (native size)
 *    * i[n]: a signed int with n bytes (default is native size)
 *    * I[n]: an unsigned int with n bytes (default is native size)
 *    * f: a float (native size)
 *    * d: a double (native size)
 *    * n: a lua_Number
 *    * cn: a fixed-sized string with n bytes
 *    * z: a zero-terminated string
 *    * s[n]: a string preceded by its length coded as an unsigned integer with
 *    * n bytes (default is a size_t)
 *    * x: one byte of padding
 *    * Xop: an empty item that aligns according to option op (which is otherwise ignored)
 *    * ' ': (empty space) ignored
 *
 * (A "[n]" means an optional integral numeral.) Except for padding, spaces,
 * and configurations (options "xX <=>!"), each option corresponds to an
 * argument (in string.pack) or a result (in string.unpack).
 *
 * For options "!n", "sn", "in", and "In", n can be any integer between 1 and
 * All integral options check overflows; string.pack checks whether the given
 * value fits in the given size; string.unpack checks whether the read value
 * fits in a Lua integer.
 *
 * Any format string starts as if prefixed by "!1=", that is, with maximum
 * alignment of 1 (no alignment) and native endianness.
 *
 * Alignment works as follows: For each option, the format gets extra padding
 * until the data starts at an offset that is a multiple of the minimum
 * between the option size and the maximum alignment; this minimum must be a
 * power of 2. Options "c" and "z" are not aligned; option "s" follows the
 * alignment of its starting integer.
 *
 * All padding is filled with zeros by string.pack (and ignored by unpack).
 */
LUA_FUNCTION_DEF(util, pack);

/***
 * @function util.packsize(fmt)
 *
 * Returns size of the packed binary string returned for the same `fmt` argument
 * by @see util.pack
 */
LUA_FUNCTION_DEF(util, packsize);

/***
 * @function util.unpack(fmt, s [, pos])
 * Unpacks string `s` according to the format string `fmt` as described in
 * @see util.pack
 *
 * @returns {multiple} list of unpacked values according to `fmt`
 */
LUA_FUNCTION_DEF(util, unpack);

/***
 *  @function util.caseless_hash(str[, seed])
 * Calculates caseless non-crypto hash from a string or rspamd text
 * @param str string or lua_text
 * @param seed mandatory seed (0xdeadbabe by default)
 * @return {int64} boxed int64_t
 */
LUA_FUNCTION_DEF(util, caseless_hash);

/***
 *  @function util.caseless_hash_fast(str[, seed])
 * Calculates caseless non-crypto hash from a string or rspamd text
 * @param str string or lua_text
 * @param seed mandatory seed (0xdeadbabe by default)
 * @return {number} number from int64_t
 */
LUA_FUNCTION_DEF(util, caseless_hash_fast);

/***
 *  @function util.crc32(input[, start[, len]])
 * Calculates the CRC-32 checksum of a string or rspamd_text, optionally over the
 * byte range starting at `start` (1-indexed, default 1) and spanning `len` bytes
 * (default: to the end). The range is read in place (no copy). This is the
 * standard CRC-32 (zlib crc32 / YARA hash.crc32, polynomial 0xEDB88320) and the
 * result is a Lua integer suitable for numeric comparison.
 * @param {string|text} input data to checksum
 * @param {integer} start 1-based start index
 * @param {integer} len number of bytes
 * @return {integer} crc32 value as an unsigned 32-bit integer
 */
LUA_FUNCTION_DEF(util, crc32);

/***
 *  @function util.get_hostname()
 * Returns hostname for this machine
 * @return {string} hostname
 */
LUA_FUNCTION_DEF(util, get_hostname);

/***
 *  @function util.get_uptime()
 * Returns system uptime in seconds
 * @return {number} uptime in seconds
 */
LUA_FUNCTION_DEF(util, get_uptime);

/***
 *  @function util.get_pid()
 * Returns current process PID
 * @return {number} process ID
 */
LUA_FUNCTION_DEF(util, get_pid);

/***
 *  @function util.get_memory_usage()
 * Returns memory usage information for current process
 * @return {table} memory usage info with 'rss' and 'vsize' fields in bytes
 */
LUA_FUNCTION_DEF(util, get_memory_usage);

/***
 *  @function util.parse_content_type(ct_string, mempool)
 * Parses content-type string to a table:
 * - `type`
 * - `subtype`
 * - `charset`
 * - `boundary`
 * - other attributes
 *
 * @param {string} ct_string content type as string
 * @param {rspamd_mempool} mempool needed to store temporary data (e.g. task pool)
 * @return table or nil if cannot parse content type
 */
LUA_FUNCTION_DEF(util, parse_content_type);

/***
 *  @function util.mime_header_encode(hdr[, is_structured])
 * RFC 2047-encodes a header value if it carries 8-bit data
 * @param {string} hdr input header
 * @param {boolean} is_structured if true, the value is an address list: only
 * display names, group names and comments are encoded, addresses (which have
 * no RFC 2047 form) are kept as they are; otherwise it is unstructured text
 * @return encoded header
 */
LUA_FUNCTION_DEF(util, mime_header_encode);

/***
 *  @function util.btc_polymod(input_values)
 * Performs bitcoin polymod function
 * @param {table|numbers} input_values
 * @return {boolean} true if polymod has been successful
 */
LUA_FUNCTION_DEF(util, btc_polymod);

/***
 * @function util.parse_smtp_date(str[, local_tz])
 * Converts an SMTP date string to unix timestamp
 * @param {string} str input string
 * @param {boolean} local_tz convert to local tz if `true`
 * @return {number} time as unix timestamp (converted to float)
 */
LUA_FUNCTION_DEF(util, parse_smtp_date);

/***
 * @function util.mailbox_identity(addr[, opts])
 * Canonical form of a mailbox: a key to compare and to look up mailboxes
 * with. It is not an address: never write it back to a task and never send
 * mail to it.
 *
 * The domain is lowercased and folded through `equivalent_domains` (if any);
 * the dots of the local part are dropped when the resulting domain is one of
 * `dotless_domains`; the local part is cut at the first tag delimiter and
 * lowercased. Only ASCII letters are lowercased, and domains are always
 * compared without case.
 *
 * - An empty local part has no canonical form: the function returns `nil`.
 *   No rule empties a local part either: a delimiter in the first position is
 *   not a tag (`+tag@example.com` is left alone) and a local part made of dots
 *   only keeps them.
 * - Without a domain the result is `local@` and the domain is an empty string.
 * - A string is cut at the last `@`. Quotes are ordinary characters there:
 *   `"a+b"@example.com` gives `"a@example.com`. Addresses that come from a task
 *   are unquoted already, so pass these tables as they are.
 * - Non-ASCII bytes are copied as they are: there is no Unicode case folding
 *   and no conversion between the U-label and the A-label form of a domain.
 *
 * Options:
 *
 * - `tag_delimiters`: string, each character is a delimiter (default `+`, an
 *   empty string disables tag stripping)
 * - `dotless_domains`: list of domains where dots in the local part mean
 *   nothing (default `gmail.com` and `googlemail.com`, an empty list disables
 *   dot removal)
 * - `equivalent_domains`: a table `{ ['alias.domain'] = 'canonical.domain' }`
 *   with lowercase keys, or a function that gets a lowercased domain and
 *   returns the domain to use instead (or nil). There is no default: only
 *   what the caller passes is used
 * - `lowercase`: set to `false` to keep the case of the local part and of a
 *   domain that is not folded (default `true`)
 *
 * With `rspamd_config` in place of the options the function uses those of the
 * `identity` section of the configuration (`tag_delimiters`,
 * `dotless_domains`, `equivalent_domains`), so the result is the form that
 * the account of a scan identity has (see `task:get_account()`).
 *
 * @param {string|table|text} addr address string or a table with `user` and `domain` fields
 * @param {table|rspamd_config} opts optional options, or `rspamd_config` for the options of the `identity` section
 * @return {string} canonical form `local@domain`, or nil if there is no local part
 * @return {table} list of the stripped tags as they were written: what follows
 * the first delimiter cut at every delimiter, empty pieces included
 * (`user+a++b` gives `{'a', '', 'b'}`); nil if no tag was stripped
 * @return {string} canonical local part
 * @return {string} canonical domain
 * @return {boolean} true if the canonical form differs from the input in any way
 * @example
 * local id, tags = rspamd_util.mailbox_identity('First.Last+news@GMail.com')
 * -- id = 'firstlast@gmail.com', tags = {'news'}
 */
LUA_FUNCTION_DEF(util, mailbox_identity);

/***
 * @function util.mailbox_canonical_domain(domain[, opts])
 * Canonical form of a domain as `rspamd_util.mailbox_identity` makes it:
 * lowercased and folded through `equivalent_domains` of the options
 * @param {string} domain domain name
 * @param {table|rspamd_config} opts optional options, the same as for `mailbox_identity`
 * @return {string} canonical domain (nil if `domain` is not a string)
 * @return {boolean} true if the domain was replaced by an equivalent one
 */
LUA_FUNCTION_DEF(util, mailbox_canonical_domain);


static const struct luaL_reg utillib_f[] = {
	LUA_INTERFACE_DEF(util, create_event_base),
	LUA_INTERFACE_DEF(util, load_rspamd_config),
	LUA_INTERFACE_DEF(util, config_from_ucl),
	LUA_INTERFACE_DEF(util, process_message),
	LUA_INTERFACE_DEF(util, encode_base64),
	LUA_INTERFACE_DEF(util, encode_qp),
	LUA_INTERFACE_DEF(util, decode_qp),
	LUA_INTERFACE_DEF(util, decode_html_entities),
	LUA_INTERFACE_DEF(util, decode_base64),
	LUA_INTERFACE_DEF(util, decode_ascii85),
	LUA_INTERFACE_DEF(util, encode_base32),
	LUA_INTERFACE_DEF(util, decode_base32),
	LUA_INTERFACE_DEF(util, decode_url),
	LUA_INTERFACE_DEF(util, tokenize_text),
	LUA_INTERFACE_DEF(util, tanh),
	LUA_INTERFACE_DEF(util, parse_html),
	LUA_INTERFACE_DEF(util, levenshtein_distance),
	LUA_INTERFACE_DEF(util, fold_header),
	LUA_INTERFACE_DEF(util, fold_header_unstructured),
	LUA_INTERFACE_DEF(util, is_uppercase),
	LUA_INTERFACE_DEF(util, humanize_number),
	LUA_INTERFACE_DEF(util, get_tld),
	LUA_INTERFACE_DEF(util, glob),
	{"parse_addr", lua_util_parse_mail_address},
	LUA_INTERFACE_DEF(util, parse_mail_address),
	LUA_INTERFACE_DEF(util, strlen_utf8),
	LUA_INTERFACE_DEF(util, lower_utf8),
	LUA_INTERFACE_DEF(util, normalize_utf8),
	LUA_INTERFACE_DEF(util, transliterate),
	LUA_INTERFACE_DEF(util, to_utf8),
	LUA_INTERFACE_DEF(util, strequal_caseless),
	LUA_INTERFACE_DEF(util, strequal_caseless_utf8),
	LUA_INTERFACE_DEF(util, get_ticks),
	LUA_INTERFACE_DEF(util, get_time),
	LUA_INTERFACE_DEF(util, time_to_string),
	LUA_INTERFACE_DEF(util, stat),
	LUA_INTERFACE_DEF(util, unlink),
	LUA_INTERFACE_DEF(util, lock_file),
	LUA_INTERFACE_DEF(util, unlock_file),
	LUA_INTERFACE_DEF(util, create_file),
	LUA_INTERFACE_DEF(util, close_file),
	LUA_INTERFACE_DEF(util, hyperscan_notice_known),
	LUA_INTERFACE_DEF(util, hyperscan_get_platform_id),
	LUA_INTERFACE_DEF(util, random_hex),
	LUA_INTERFACE_DEF(util, zstd_compress),
	LUA_INTERFACE_DEF(util, zstd_decompress),
	LUA_INTERFACE_DEF(util, gzip_compress),
	LUA_INTERFACE_DEF(util, gzip_decompress),
	LUA_INTERFACE_DEF(util, inflate),
	LUA_INTERFACE_DEF(util, normalize_prob),
	LUA_INTERFACE_DEF(util, caseless_hash),
	LUA_INTERFACE_DEF(util, caseless_hash_fast),
	LUA_INTERFACE_DEF(util, crc32),
	LUA_INTERFACE_DEF(util, is_utf_spoofed),
	LUA_INTERFACE_DEF(util, utf8_confusable_skeleton),
	LUA_INTERFACE_DEF(util, is_utf_mixed_script),
	LUA_INTERFACE_DEF(util, is_utf_outside_range),
	LUA_INTERFACE_DEF(util, get_string_stats),
	LUA_INTERFACE_DEF(util, is_valid_utf8),
	LUA_INTERFACE_DEF(util, is_valid_smtputf8_address),
	LUA_INTERFACE_DEF(util, has_obscured_unicode),
	LUA_INTERFACE_DEF(util, get_text_quality),
	LUA_INTERFACE_DEF(util, readline),
	LUA_INTERFACE_DEF(util, readpassphrase),
	LUA_INTERFACE_DEF(util, file_exists),
	LUA_INTERFACE_DEF(util, mkdir),
	LUA_INTERFACE_DEF(util, umask),
	LUA_INTERFACE_DEF(util, isatty),
	LUA_INTERFACE_DEF(util, get_hostname),
	LUA_INTERFACE_DEF(util, get_uptime),
	LUA_INTERFACE_DEF(util, get_pid),
	LUA_INTERFACE_DEF(util, get_memory_usage),
	LUA_INTERFACE_DEF(util, parse_content_type),
	LUA_INTERFACE_DEF(util, mime_header_encode),
	LUA_INTERFACE_DEF(util, pack),
	LUA_INTERFACE_DEF(util, unpack),
	LUA_INTERFACE_DEF(util, packsize),
	LUA_INTERFACE_DEF(util, btc_polymod),
	LUA_INTERFACE_DEF(util, parse_smtp_date),
	LUA_INTERFACE_DEF(util, mailbox_identity),
	LUA_INTERFACE_DEF(util, mailbox_canonical_domain),
	{NULL, NULL}};

LUA_FUNCTION_DEF(int64, tostring);
LUA_FUNCTION_DEF(int64, fromstring);
LUA_FUNCTION_DEF(int64, tonumber);
LUA_FUNCTION_DEF(int64, hex);

static const struct luaL_reg int64lib_f[] = {
	LUA_INTERFACE_DEF(int64, fromstring),
	{NULL, NULL}};
static const struct luaL_reg int64lib_m[] = {
	LUA_INTERFACE_DEF(int64, tostring),
	LUA_INTERFACE_DEF(int64, tonumber),
	LUA_INTERFACE_DEF(int64, hex),
	{"__tostring", lua_int64_tostring},
	{NULL, NULL}};

LUA_FUNCTION_DEF(ev_base, loop);
LUA_FUNCTION_DEF(ev_base, update_time);
LUA_FUNCTION_DEF(ev_base, timestamp);
LUA_FUNCTION_DEF(ev_base, pending_events);
LUA_FUNCTION_DEF(ev_base, add_timer);
LUA_FUNCTION_DEF(ev_base, sleep);

static const struct luaL_reg ev_baselib_m[] = {
	LUA_INTERFACE_DEF(ev_base, loop),
	LUA_INTERFACE_DEF(ev_base, update_time),
	LUA_INTERFACE_DEF(ev_base, timestamp),
	LUA_INTERFACE_DEF(ev_base, pending_events),
	LUA_INTERFACE_DEF(ev_base, add_timer),
	LUA_INTERFACE_DEF(ev_base, sleep),
	{"__tostring", rspamd_lua_class_tostring},
	{NULL, NULL}};

static int64_t
lua_check_int64(lua_State *L, int pos)
{
	void *ud = rspamd_lua_check_udata(L, pos, rspamd_int64_classname);
	luaL_argcheck(L, ud != NULL, pos, "'int64' expected");
	return ud ? *((int64_t *) ud) : 0LL;
}


static int
lua_util_create_event_base(lua_State *L)
{
	LUA_TRACE_POINT;
	struct ev_loop **pev_base;

	pev_base = lua_newuserdata(L, sizeof(struct ev_loop *));
	rspamd_lua_setclass(L, rspamd_ev_base_classname, -1);
	*pev_base = ev_loop_new(EVFLAG_SIGNALFD | EVBACKEND_ALL);

	return 1;
}

/*
 * Main state of the Lua VM that L belongs to. A config made without a Lua state
 * of its own keeps this one for later use: L itself can be a pooled thread that
 * is terminated or runs something else by then.
 */
static lua_State *
lua_util_main_state(lua_State *L)
{
	lua_State *main_L = NULL;

	if (lua_pushthread(L)) {
		lua_pop(L, 1);

		return L;
	}

	lua_pop(L, 1);

#ifdef LUA_RIDX_MAINTHREAD
	lua_rawgeti(L, LUA_REGISTRYINDEX, LUA_RIDX_MAINTHREAD);
	main_L = lua_tothread(L, -1);
	lua_pop(L, 1);
#else
	/* The registry has no main thread here: the config that owns the VM has it */
	lua_getglobal(L, "rspamd_config");

	if (lua_type(L, -1) == LUA_TUSERDATA) {
		struct rspamd_config **pcfg = rspamd_lua_check_udata_maybe(L, -1,
																   rspamd_config_classname);

		if (pcfg && *pcfg && (*pcfg)->own_lua_state) {
			main_L = RSPAMD_LUA_CFG_STATE(*pcfg);
		}
	}

	lua_pop(L, 1);
#endif

	return main_L ? main_L : L;
}

/*
 * Globals that reading a config sets in its Lua state: rspamd_config_read()
 * replaces rspamd_config and creates the others when they are absent, the Lua
 * entry of a config (rules/rspamd.lua) creates rspamd_maps. A config that shares
 * the VM of its caller gives them back on return. The hidden ones are nil while
 * the config is read, so that its Lua code fills tables of its own and leaves
 * the tables of the caller as they are.
 */
static const struct {
	const char *name;
	gboolean hide;
} lua_util_cfg_globals[] = {
	{"rspamd_config", FALSE},
	{"rspamd_paths", FALSE},
	{"rspamd_env", FALSE},
	{"rspamd_version", FALSE},
	{"config", TRUE},
	{"metrics", TRUE},
	{"composites", TRUE},
	{"classifiers", TRUE},
	{"rspamd_classifiers", TRUE},
	{"rspamd_maps", TRUE},
};

/*
 * Keeps the globals above in a registry table: reading a config can clear the
 * stack of L. Returns the reference to pass to lua_util_restore_cfg_globals().
 */
static int
lua_util_save_cfg_globals(lua_State *L)
{
	unsigned int i;

	lua_createtable(L, 0, G_N_ELEMENTS(lua_util_cfg_globals));

	for (i = 0; i < G_N_ELEMENTS(lua_util_cfg_globals); i++) {
		lua_getglobal(L, lua_util_cfg_globals[i].name);
		lua_setfield(L, -2, lua_util_cfg_globals[i].name);

		if (lua_util_cfg_globals[i].hide) {
			lua_pushnil(L);
			lua_setglobal(L, lua_util_cfg_globals[i].name);
		}
	}

	return luaL_ref(L, LUA_REGISTRYINDEX);
}

static void
lua_util_restore_cfg_globals(lua_State *L, int ref)
{
	unsigned int i;

	lua_rawgeti(L, LUA_REGISTRYINDEX, ref);

	for (i = 0; i < G_N_ELEMENTS(lua_util_cfg_globals); i++) {
		lua_getfield(L, -1, lua_util_cfg_globals[i].name);
		lua_setglobal(L, lua_util_cfg_globals[i].name);
	}

	lua_pop(L, 1);
	luaL_unref(L, LUA_REGISTRYINDEX, ref);
}

/*
 * Libraries of the config in the rspamd_config global, with a new reference.
 * They belong to the process: a config read in the same VM shares them, as a
 * reloaded config does.
 */
static struct rspamd_external_libs_ctx *
lua_util_caller_libs(lua_State *L)
{
	struct rspamd_external_libs_ctx *libs = NULL;
	struct rspamd_config **pcfg;

	lua_getglobal(L, "rspamd_config");
	pcfg = rspamd_lua_check_udata_maybe(L, -1, rspamd_config_classname);

	if (pcfg && *pcfg && (*pcfg)->libs_ctx) {
		libs = (*pcfg)->libs_ctx;
		REF_RETAIN(libs);
	}

	lua_pop(L, 1);

	return libs;
}

static int
lua_util_load_rspamd_config(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_config *cfg, **pcfg;
	const char *cfg_name;

	cfg_name = luaL_checkstring(L, 1);

	if (cfg_name) {
		lua_State *main_L = lua_util_main_state(L);
		struct rspamd_external_libs_ctx *libs = lua_util_caller_libs(main_L);
		gboolean loaded;
		int globals_ref;

		if (libs == NULL) {
			msg_err("cannot load config from %s: no rspamd_config with libraries "
					"in this Lua state",
					cfg_name);
			lua_pushnil(L);

			return 1;
		}

		cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_SKIP_LUA);
		cfg->lua_state = main_L;
		cfg->libs_ctx = libs;
		/* Reading the config can clear the stack of L, the argument included */
		cfg->cfg_name = rspamd_mempool_strdup(cfg->cfg_pool, cfg_name);

		globals_ref = lua_util_save_cfg_globals(main_L);
		loaded = rspamd_config_read(cfg, cfg->cfg_name, NULL, NULL, NULL,
									FALSE, NULL);

		if (loaded) {
			rspamd_config_post_load(cfg, 0);
		}

		/* rspamd_config can refer to cfg here, and cfg is freed on failure */
		lua_util_restore_cfg_globals(main_L, globals_ref);

		if (!loaded) {
			msg_err_config("cannot load config from %s", cfg->cfg_name);
			CFG_REF_RELEASE(cfg);
			lua_pushnil(L);
		}
		else {
			pcfg = lua_newuserdata(L, sizeof(struct rspamd_config *));
			rspamd_lua_setclass(L, rspamd_config_classname, -1);
			*pcfg = cfg;
		}
	}

	return 1;
}

static int
parse_config_options(const char *str_options)
{
	int ret = 0;
	char **vec;
	const char *str;
	unsigned int i, l;

	vec = g_strsplit_set(str_options, ",;", -1);
	if (vec) {
		l = g_strv_length(vec);
		for (i = 0; i < l; i++) {
			str = vec[i];

			if (g_ascii_strcasecmp(str, "INIT_URL") == 0) {
				ret |= RSPAMD_CONFIG_INIT_URL;
			}
			else if (g_ascii_strcasecmp(str, "INIT_LIBS") == 0) {
				ret |= RSPAMD_CONFIG_INIT_LIBS;
			}
			else if (g_ascii_strcasecmp(str, "INIT_SYMCACHE") == 0) {
				ret |= RSPAMD_CONFIG_INIT_SYMCACHE;
			}
			else if (g_ascii_strcasecmp(str, "INIT_VALIDATE") == 0) {
				ret |= RSPAMD_CONFIG_INIT_VALIDATE;
			}
			else if (g_ascii_strcasecmp(str, "INIT_NO_TLD") == 0) {
				ret |= RSPAMD_CONFIG_INIT_NO_TLD;
			}
			else if (g_ascii_strcasecmp(str, "INIT_PRELOAD_MAPS") == 0) {
				ret |= RSPAMD_CONFIG_INIT_PRELOAD_MAPS;
			}
			else {
				msg_warn("bad type: %s", str);
			}
		}

		g_strfreev(vec);
	}

	return ret;
}

static int
lua_util_config_from_ucl(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_config *cfg = NULL, **pcfg;
	struct rspamd_rcl_sections_map *top;
	GError *err = NULL;
	ucl_object_t *obj;
	const char *str_options = NULL;
	int int_options = 0;


	obj = ucl_object_lua_import(L, 1);
	if (lua_gettop(L) == 2) {
		if (lua_type(L, 2) == LUA_TSTRING) {
			str_options = lua_tostring(L, 2);
			int_options = parse_config_options(str_options);
		}
		else {
			msg_err("config_from_ucl: second parameter is expected to be string");
			ucl_object_unref(obj);
			obj = NULL;
		}
	}

	if (obj) {
		lua_State *main_L = lua_util_main_state(L);

		cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_SKIP_LUA);
		cfg->lua_state = main_L;

		cfg->cfg_ucl_obj = obj;
		top = rspamd_rcl_config_init(cfg, NULL);

		if (!rspamd_rcl_parse(top, cfg, cfg, cfg->cfg_pool, cfg->cfg_ucl_obj, &err)) {
			msg_err("rcl parse error: %s", err ? err->message : "unknown error");
			if (err) {
				g_error_free(err);
			}
			rspamd_rcl_sections_free(top);
			/* Config owns obj (cfg_ucl_obj) and unrefs it on release */
			CFG_REF_RELEASE(cfg);
			cfg = NULL;
			top = NULL;
			lua_pushnil(L);
		}
		else {

			if (int_options & RSPAMD_CONFIG_INIT_LIBS) {
				cfg->libs_ctx = rspamd_init_libs();
			}

			rspamd_config_post_load(cfg, int_options);
			pcfg = lua_newuserdata(L, sizeof(struct rspamd_config *));
			rspamd_lua_setclass(L, rspamd_config_classname, -1);
			*pcfg = cfg;
		}

		if (top) {
			rspamd_rcl_sections_free(top);
		}
	}
	else {
		lua_pushnil(L);
	}

	return 1;
}

static gboolean
lua_util_task_fin(struct rspamd_task *task, void *ud)
{
	ucl_object_t **target = ud;

	*target = rspamd_protocol_write_ucl(task, RSPAMD_PROTOCOL_DEFAULT);
	rdns_resolver_release(task->resolver->r);

	return TRUE;
}

static int
lua_util_process_message(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_config *cfg = lua_check_config(L, 1);
	const char *message;
	gsize mlen;
	struct rspamd_task *task;
	struct ev_loop *base;
	ucl_object_t *res = NULL;

	message = luaL_checklstring(L, 2, &mlen);

	if (cfg != NULL && message != NULL) {
		base = ev_loop_new(EVFLAG_SIGNALFD | EVBACKEND_ALL);
		rspamd_init_filters(cfg, false, false);
		task = rspamd_task_new(NULL, cfg, NULL, NULL, base, FALSE);
		task->msg.begin = rspamd_mempool_alloc(task->task_pool, mlen);
		rspamd_strlcpy((gpointer) task->msg.begin, message, mlen);
		task->msg.len = mlen;
		task->fin_callback = lua_util_task_fin;
		task->fin_arg = &res;
		task->resolver = rspamd_dns_resolver_init(NULL, base, cfg);
		task->s = rspamd_task_create_session(task, task->task_pool, rspamd_task_fin,
											 NULL, (event_finalizer_t) rspamd_task_free);

		if (!rspamd_task_load_message(task, NULL, message, mlen)) {
			lua_pushnil(L);
		}
		else {
			if (rspamd_task_process(task, RSPAMD_TASK_PROCESS_ALL)) {
				ev_loop(base, 0);

				if (res != NULL) {
					ucl_object_push_lua(L, res, true);

					ucl_object_unref(res);
				}
				else {
					ucl_object_push_lua(L,
										rspamd_protocol_write_ucl(task, RSPAMD_PROTOCOL_DEFAULT),
										true);
					rdns_resolver_release(task->resolver->r);
					rspamd_session_destroy(task->s);
				}
			}
			else {
				lua_pushnil(L);
			}
		}

		ev_loop_destroy(base);
	}
	else {
		lua_pushnil(L);
	}

	return 1;
}

static int
lua_util_encode_base64(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;
	char *out;
	gsize outlen;
	long str_lim = 0;
	gboolean fold = FALSE;

	t = lua_check_text_or_string(L, 1);

	if (lua_gettop(L) > 1) {
		str_lim = luaL_checkinteger(L, 2);
		fold = str_lim > 0;
	}

	if (t == NULL) {
		return luaL_error(L, "invalid arguments");
	}
	else {

		if (fold) {
			out = rspamd_encode_base64(t->start, t->len, str_lim, &outlen);
		}
		else {
			enum rspamd_newlines_type how = RSPAMD_TASK_NEWLINES_CRLF;

			if (lua_type(L, 3) == LUA_TSTRING) {
				const char *how_str = lua_tostring(L, 3);

				if (g_ascii_strcasecmp(how_str, "cr") == 0) {
					how = RSPAMD_TASK_NEWLINES_CR;
				}
				else if (g_ascii_strcasecmp(how_str, "lf") == 0) {
					how = RSPAMD_TASK_NEWLINES_LF;
				}
				else if (g_ascii_strcasecmp(how_str, "crlf") != 0) {
					return luaL_error(L, "invalid newline style: %s", how_str);
				}
			}

			out = rspamd_encode_base64_fold(t->start, t->len, str_lim, &outlen, how);
		}

		if (out != NULL) {
			/*
			 * Manually set OWN flag, as `lua_new_text` will allocate another chunk of memory,
			 * and we will have memory leak of the memory allocated by `rspamd_encode_base64_fold`
			 */
			t = lua_new_text(L, out, outlen, FALSE);
			t->flags = RSPAMD_TEXT_FLAG_OWN;
		}
		else {
			lua_pushnil(L);
		}
	}

	return 1;
}

static int
lua_util_encode_qp(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;
	const char *s = NULL;
	char *out;
	gsize inlen, outlen;
	unsigned int str_lim = 0;

	if (lua_type(L, 1) == LUA_TSTRING) {
		s = luaL_checklstring(L, 1, &inlen);
	}
	else if (lua_type(L, 1) == LUA_TUSERDATA) {
		t = lua_check_text(L, 1);

		if (t != NULL) {
			s = t->start;
			inlen = t->len;
		}
	}

	if (lua_gettop(L) > 1) {
		str_lim = luaL_checknumber(L, 2);
	}

	if (s == NULL) {
		lua_pushnil(L);
	}
	else {
		enum rspamd_newlines_type how = RSPAMD_TASK_NEWLINES_CRLF;

		if (lua_type(L, 3) == LUA_TSTRING) {
			const char *how_str = lua_tostring(L, 3);

			if (g_ascii_strcasecmp(how_str, "cr") == 0) {
				how = RSPAMD_TASK_NEWLINES_CR;
			}
			else if (g_ascii_strcasecmp(how_str, "lf") == 0) {
				how = RSPAMD_TASK_NEWLINES_LF;
			}
			else if (g_ascii_strcasecmp(how_str, "crlf") != 0) {
				return luaL_error(L, "invalid newline style: %s", how_str);
			}
		}

		out = rspamd_encode_qp_fold(s, inlen, str_lim, &outlen, how);

		if (out != NULL) {
			t = lua_newuserdata(L, sizeof(*t));
			rspamd_lua_setclass(L, rspamd_text_classname, -1);
			t->start = out;
			t->len = outlen;
			/* Need destruction */
			t->flags = RSPAMD_TEXT_FLAG_OWN;
		}
		else {
			lua_pushnil(L);
		}
	}

	return 1;
}

static int
lua_util_decode_qp(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t, *out;
	const char *s = NULL;
	gsize inlen = 0;
	gssize outlen;

	if (lua_type(L, 1) == LUA_TSTRING) {
		s = luaL_checklstring(L, 1, &inlen);
	}
	else if (lua_type(L, 1) == LUA_TUSERDATA) {
		t = lua_check_text(L, 1);

		if (t != NULL) {
			s = t->start;
			inlen = t->len;
		}
	}

	if (s == NULL) {
		lua_pushnil(L);
	}
	else {
		out = lua_newuserdata(L, sizeof(*t));
		rspamd_lua_setclass(L, rspamd_text_classname, -1);
		out->start = g_malloc(inlen + 1);
		out->flags = RSPAMD_TEXT_FLAG_OWN;
		outlen = rspamd_decode_qp_buf(s, inlen, (char *) out->start, inlen + 1);

		if (outlen > 0) {
			out->len = outlen;
		}
		else {
			/*
			 * It removes out and frees memory on gc due to RSPAMD_TEXT_FLAG_OWN
			 */
			lua_pop(L, 1);
			lua_pushnil(L);
		}
	}

	return 1;
}

static int
lua_util_decode_html_entities(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t, *out;
	const char *s = NULL;
	gsize inlen = 0;
	unsigned int outlen;

	if (lua_type(L, 1) == LUA_TSTRING) {
		s = luaL_checklstring(L, 1, &inlen);
	}
	else if (lua_type(L, 1) == LUA_TUSERDATA) {
		t = lua_check_text(L, 1);

		if (t != NULL) {
			s = t->start;
			inlen = t->len;
		}
	}

	if (s == NULL || inlen == 0) {
		lua_pushnil(L);
	}
	else {
		out = lua_newuserdata(L, sizeof(*out));
		rspamd_lua_setclass(L, rspamd_text_classname, -1);
		out->start = g_malloc(inlen + 1);
		out->flags = RSPAMD_TEXT_FLAG_OWN;
		memcpy((char *) out->start, s, inlen);
		((char *) out->start)[inlen] = '\0';
		outlen = rspamd_html_decode_entitles_inplace((char *) out->start, inlen);
		out->len = outlen;
	}

	return 1;
}

static int
lua_util_decode_base64(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;
	const char *s = NULL;
	gsize inlen = 0, outlen;

	if (lua_type(L, 1) == LUA_TSTRING) {
		s = luaL_checklstring(L, 1, &inlen);
	}
	else if (lua_type(L, 1) == LUA_TUSERDATA) {
		t = lua_check_text(L, 1);

		if (t != NULL) {
			s = t->start;
			inlen = t->len;
		}
	}

	if (s != NULL) {
		t = lua_newuserdata(L, sizeof(*t));
		rspamd_lua_setclass(L, rspamd_text_classname, -1);
		t->len = (inlen / 4) * 3 + 3;
		t->start = g_malloc(t->len);

		rspamd_cryptobox_base64_decode(s, inlen, (unsigned char *) t->start,
									   &outlen);
		t->len = outlen;
		t->flags = RSPAMD_TEXT_FLAG_OWN;
	}
	else {
		lua_pushnil(L);
	}

	return 1;
}

static int
lua_util_decode_ascii85(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;
	const char *s = NULL;
	gsize inlen = 0;
	gssize outlen;

	if (lua_type(L, 1) == LUA_TSTRING) {
		s = luaL_checklstring(L, 1, &inlen);
	}
	else if (lua_type(L, 1) == LUA_TUSERDATA) {
		t = lua_check_text(L, 1);

		if (t != NULL) {
			s = t->start;
			inlen = t->len;
		}
	}

	if (s != NULL && inlen > 0) {
		/*
		 * ASCII85 expands 5 chars to 4 bytes, and a `z` stands for 4 zero
		 * bytes on its own
		 */
		gsize nz = 0;
		const char *zp = s, *zend = s + inlen;

		while ((zp = memchr(zp, 'z', zend - zp)) != NULL) {
			nz++;
			zp++;
		}

		gsize max_outlen = ((inlen - nz) * 4 / 5) + 4 + nz * 4;

		if (lua_type(L, 2) == LUA_TNUMBER) {
			lua_Integer size_limit = lua_tointeger(L, 2);

			if (size_limit <= 0) {
				return luaL_error(L, "invalid arguments (size_limit)");
			}

			/* More than that does not fit and fails the decoding */
			if ((gsize) size_limit < max_outlen) {
				max_outlen = size_limit;
			}
		}

		unsigned char *buf = g_malloc(max_outlen);

		outlen = rspamd_decode_ascii85_buf(s, inlen, buf, max_outlen);

		if (outlen >= 0) {
			t = lua_newuserdata(L, sizeof(*t));
			rspamd_lua_setclass(L, rspamd_text_classname, -1);
			t->start = (const char *) buf;
			t->len = outlen;
			t->flags = RSPAMD_TEXT_FLAG_OWN;
		}
		else {
			g_free(buf);
			lua_pushnil(L);
		}
	}
	else {
		lua_pushnil(L);
	}

	return 1;
}

static int
lua_util_encode_base32(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;
	const char *s = NULL;
	char *out;
	enum rspamd_base32_type btype = RSPAMD_BASE32_DEFAULT;
	gsize inlen, outlen;

	if (lua_type(L, 1) == LUA_TSTRING) {
		s = luaL_checklstring(L, 1, &inlen);
	}
	else if (lua_type(L, 1) == LUA_TUSERDATA) {
		t = lua_check_text(L, 1);

		if (t != NULL) {
			s = t->start;
			inlen = t->len;
		}
	}

	if (lua_type(L, 2) == LUA_TSTRING) {
		btype = rspamd_base32_decode_type_from_str(lua_tostring(L, 2));

		if (btype == RSPAMD_BASE32_INVALID) {
			return luaL_error(L, "invalid b32 type: %s", lua_tostring(L, 2));
		}
	}

	if (s == NULL) {
		return luaL_error(L, "invalid arguments");
	}
	else {
		out = rspamd_encode_base32(s, inlen, btype);

		if (out != NULL) {
			t = lua_newuserdata(L, sizeof(*t));
			outlen = strlen(out);
			rspamd_lua_setclass(L, rspamd_text_classname, -1);
			t->start = out;
			t->len = outlen;
			/* Need destruction */
			t->flags = RSPAMD_TEXT_FLAG_OWN;
		}
		else {
			lua_pushnil(L);
		}
	}

	return 1;
}

static int
lua_util_decode_base32(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;
	const char *s = NULL;
	gsize inlen, outlen;
	enum rspamd_base32_type btype = RSPAMD_BASE32_DEFAULT;

	if (lua_type(L, 1) == LUA_TSTRING) {
		s = luaL_checklstring(L, 1, &inlen);
	}
	else if (lua_type(L, 1) == LUA_TUSERDATA) {
		t = lua_check_text(L, 1);

		if (t != NULL) {
			s = t->start;
			inlen = t->len;
		}
	}

	if (lua_type(L, 2) == LUA_TSTRING) {
		btype = rspamd_base32_decode_type_from_str(lua_tostring(L, 2));

		if (btype == RSPAMD_BASE32_INVALID) {
			return luaL_error(L, "invalid b32 type: %s", lua_tostring(L, 2));
		}
	}

	if (s != NULL) {
		unsigned char *decoded;

		decoded = rspamd_decode_base32(s, inlen, &outlen, btype);

		if (decoded) {
			t = lua_newuserdata(L, sizeof(*t));
			rspamd_lua_setclass(L, rspamd_text_classname, -1);
			t->start = (const char *) decoded;
			t->len = outlen;
			t->flags = RSPAMD_TEXT_FLAG_OWN;
		}
		else {
			lua_pushnil(L);
		}
	}
	else {
		lua_pushnil(L);
	}

	return 1;
}

static int
lua_util_decode_url(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;

	t = lua_check_text_or_string(L, 1);

	if (t != NULL) {
		struct rspamd_lua_text *out = lua_new_text(L, NULL, t->len, TRUE);

		out->len = rspamd_url_decode((char *) out->start, t->start, t->len);
	}
	else {
		lua_pushnil(L);
	}

	return 1;
}


static int
lua_util_tokenize_text(lua_State *L)
{
	return lua_parsers_tokenize_text(L);
}

static int
lua_util_tanh(lua_State *L)
{
	LUA_TRACE_POINT;
	double in = luaL_checknumber(L, 1);

	lua_pushnumber(L, tanh(in));

	return 1;
}

static int
lua_util_parse_html(lua_State *L)
{
	return lua_parsers_parse_html(L);
}

static int
lua_util_levenshtein_distance(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t1, *t2;
	int dist = 0;
	unsigned int replace_cost = 1;

	t1 = lua_check_text_or_string(L, 1);
	t2 = lua_check_text_or_string(L, 2);
	if (lua_isnumber(L, 3)) {
		replace_cost = lua_tointeger(L, 3);
	}

	if (t1 && t2) {
		dist = rspamd_strings_levenshtein_distance(t1->start, t1->len, t2->start, t2->len,
												   replace_cost);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	lua_pushinteger(L, dist);

	return 1;
}

static int
lua_util_fold_header(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *how, *stop_chars = NULL;
	struct rspamd_lua_text *name, *value;
	GString *folded;

	name = lua_check_text_or_string(L, 1);
	value = lua_check_text_or_string(L, 2);

	if (name && value) {

		if (lua_isstring(L, 3)) {

			how = lua_tostring(L, 3);

			if (lua_isstring(L, 4)) {
				stop_chars = lua_tostring(L, 4);
			}

			if (strcmp(how, "cr") == 0) {
				folded = rspamd_header_value_fold(name->start, name->len,
												  value->start, value->len,
												  0,
												  RSPAMD_TASK_NEWLINES_CR, stop_chars);
			}
			else if (strcmp(how, "lf") == 0) {
				folded = rspamd_header_value_fold(name->start, name->len,
												  value->start, value->len, 0,
												  RSPAMD_TASK_NEWLINES_LF, stop_chars);
			}
			else {
				folded = rspamd_header_value_fold(name->start, name->len,
												  value->start, value->len, 0,
												  RSPAMD_TASK_NEWLINES_CRLF, stop_chars);
			}
		}
		else {
			folded = rspamd_header_value_fold(name->start, name->len,
											  value->start, value->len, 0,
											  RSPAMD_TASK_NEWLINES_CRLF, stop_chars);
		}

		if (folded) {
			lua_pushlstring(L, folded->str, folded->len);
			g_string_free(folded, TRUE);

			return 1;
		}
	}

	lua_pushnil(L);
	return 1;
}

static int
lua_util_fold_header_unstructured(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *name, *value;
	enum rspamd_newlines_type how = RSPAMD_TASK_NEWLINES_CRLF;
	GString *folded;

	name = lua_check_text_or_string(L, 1);
	value = lua_check_text_or_string(L, 2);

	if (!name || !value) {
		return luaL_error(L, "invalid arguments");
	}

	if (lua_isstring(L, 3)) {
		const char *how_str = lua_tostring(L, 3);

		if (strcmp(how_str, "cr") == 0) {
			how = RSPAMD_TASK_NEWLINES_CR;
		}
		else if (strcmp(how_str, "lf") == 0) {
			how = RSPAMD_TASK_NEWLINES_LF;
		}
	}

	folded = rspamd_header_value_fold_unstructured(name->start, name->len,
												   value->start, value->len, 0, how);
	lua_pushlstring(L, folded->str, folded->len);
	g_string_free(folded, TRUE);

	return 1;
}

static int
lua_util_is_uppercase(lua_State *L)
{
	LUA_TRACE_POINT;
	int32_t i = 0;
	UChar32 uc;
	bool is_upper = false, is_lower = false, is_other = false;

	struct rspamd_lua_text *t = lua_check_text_or_string(L, 1);
	if (t) {
		while (i >= 0 && i < t->len) {
			U8_NEXT(t->start, i, t->len, uc);

			if (uc < 0) {
				break;
			}

			if (u_isupper(uc)) {
				is_upper = true;
			}
			else if (u_islower(uc)) {
				is_lower = true;
				break;
			}
			else if (u_charType(uc) == U_OTHER_LETTER) {
				is_other = true;
				break;
			}
		}
	}

	if (is_upper && !is_lower && !is_other) {
		lua_pushboolean(L, TRUE);
	}
	else {
		lua_pushboolean(L, FALSE);
	}

	return 1;
}

static int
lua_util_humanize_number(lua_State *L)
{
	LUA_TRACE_POINT;
	int64_t number = luaL_checkinteger(L, 1);
	char numbuf[32];


	rspamd_snprintf(numbuf, sizeof(numbuf), "%hL", number);
	lua_pushstring(L, numbuf);

	return 1;
}

static int
lua_util_get_tld(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *host;
	gsize hostlen;
	rspamd_ftok_t tld;

	host = luaL_checklstring(L, 1, &hostlen);

	if (host) {
		if (!rspamd_url_find_tld(host, hostlen, &tld)) {
			lua_pushlstring(L, host, hostlen);
		}
		else {
			lua_pushlstring(L, tld.begin, tld.len);
		}
	}
	else {
		lua_pushnil(L);
	}

	return 1;
}


static int
lua_util_glob(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *pattern;
	glob_t gl;
	int top, i, flags = 0;

	top = lua_gettop(L);
	memset(&gl, 0, sizeof(gl));

	for (i = 1; i <= top; i++, flags |= GLOB_APPEND) {
		pattern = luaL_checkstring(L, i);

		if (pattern) {
			if (glob(pattern, flags, NULL, &gl) != 0) {
				/* There is no way to return error here, so just create an table */
				lua_createtable(L, 0, 0);
				globfree(&gl);

				return 1;
			}
		}
	}

	lua_createtable(L, gl.gl_pathc, 0);
	/* Push results */
	for (i = 0; i < (int) gl.gl_pathc; i++) {
		lua_pushstring(L, gl.gl_pathv[i]);
		lua_rawseti(L, -2, i + 1);
	}

	globfree(&gl);

	return 1;
}

static int
lua_util_parse_mail_address(lua_State *L)
{
	return lua_parsers_parse_mail_address(L);
}

static int
lua_util_strlen_utf8(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;

	t = lua_check_text_or_string(L, 1);

	if (t) {
		int32_t i = 0, nchars = 0;
		UChar32 uc;

		while (i < t->len) {
			U8_NEXT((uint8_t *) t->start, i, t->len, uc);
			nchars++;
		}

		lua_pushinteger(L, nchars);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_util_lower_utf8(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;

	char *dst;
	UChar32 uc;
	UBool err = 0;
	int32_t i = 0, j = 0;

	t = lua_check_text_or_string(L, 1);

	if (t) {
		/*
		 * U+023A and U+023E grow from 2 to 3 bytes when lowercased, and
		 * U8_APPEND does not check the capacity for ASCII characters
		 */
		int32_t dst_len = t->len + t->len / 2;
		dst = g_malloc(dst_len);

		while (i < t->len && err == 0) {
			U8_NEXT((uint8_t *) t->start, i, t->len, uc);
			uc = u_tolower(uc);
			U8_APPEND(dst, j, dst_len, uc, err);
		}

		if (lua_isstring(L, 1)) {
			lua_pushlstring(L, dst, j);
			g_free(dst);
		}
		else {
			t = lua_new_text(L, dst, j, FALSE);
			/* We have actually allocated text data before */
			t->flags |= RSPAMD_TEXT_FLAG_OWN;
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_util_normalize_utf8(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;
	bool is_text = lua_type(L, 1) == LUA_TUSERDATA;

	t = lua_check_text_or_string(L, 1);

	if (!t) {
		return luaL_error(L, "invalid arguments");
	}

	char *cpy = g_malloc(t->len + 1);
	memcpy(cpy, t->start, t->len);
	cpy[t->len] = '\0';
	gsize len = t->len;
	enum rspamd_utf8_normalise_result res = rspamd_normalise_unicode_inplace(cpy, &len);

	if (is_text) {
		struct rspamd_lua_text *out = lua_new_text(L, cpy, len, FALSE);
		out->flags |= RSPAMD_TEXT_FLAG_OWN;
	}
	else {
		lua_pushlstring(L, cpy, len);
		g_free(cpy);
	}

	lua_pushinteger(L, res);

	return 2;
}

static int
lua_util_transliterate(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;
	t = lua_check_text_or_string(L, 1);

	if (!t) {
		return luaL_error(L, "invalid arguments");
	}

	gsize outlen;
	char *transliterated = rspamd_utf8_transliterate(t->start, t->len, &outlen);

	t = lua_new_text(L, transliterated, outlen, FALSE);
	t->flags = RSPAMD_TEXT_FLAG_OWN;

	return 1;
}

static int
lua_util_to_utf8(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t;
	const char *charset;
	char *dest;
	int32_t dest_len, dest_cap;
	UErrorCode err = U_ZERO_ERROR;

	t = lua_check_text_or_string(L, 1);
	charset = luaL_checkstring(L, 2);

	if (!t || !charset) {
		return luaL_error(L, "invalid arguments");
	}

	if (t->len > (G_MAXINT32 / 2 - 16)) {
		lua_pushnil(L);
		return 1;
	}

	if (!rspamd_mime_charset_is_safe(charset)) {
		/* ICU would crash on this input, see rspamd_mime_charset_is_safe */
		lua_pushnil(L);
		return 1;
	}

	dest_cap = t->len + (t->len / 2) + 16;
	dest = g_malloc(dest_cap);

	dest_len = ucnv_convert("UTF-8", charset, dest, dest_cap, t->start, t->len, &err);

	if (dest_len < 0) {
		g_free(dest);
		lua_pushnil(L);
		return 1;
	}

	if (err == U_BUFFER_OVERFLOW_ERROR) {
		g_free(dest);
		err = U_ZERO_ERROR;
		dest_cap = dest_len + 1;
		dest = g_malloc(dest_cap);
		dest_len = ucnv_convert("UTF-8", charset, dest, dest_cap, t->start, t->len, &err);

		if (dest_len < 0) {
			g_free(dest);
			lua_pushnil(L);
			return 1;
		}
	}

	if (U_FAILURE(err)) {
		g_free(dest);
		lua_pushnil(L);
		return 1;
	}

	struct rspamd_lua_text *out = lua_new_text(L, dest, dest_len, FALSE);
	out->flags |= RSPAMD_TEXT_FLAG_OWN;

	return 1;
}

static int
lua_util_strequal_caseless(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t1, *t2;
	int ret = -1;

	t1 = lua_check_text_or_string(L, 1);
	t2 = lua_check_text_or_string(L, 2);

	if (t1 && t2) {

		if (t1->len == t2->len) {
			ret = rspamd_lc_cmp(t1->start, t2->start, t1->len);
		}
		else {
			ret = t1->len - t2->len;
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	lua_pushboolean(L, (ret == 0) ? true : false);
	return 1;
}

static int
lua_util_strequal_caseless_utf8(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t1, *t2;
	int ret = -1;

	t1 = lua_check_text_or_string(L, 1);
	t2 = lua_check_text_or_string(L, 2);

	if (t1 && t2) {
		ret = rspamd_utf8_strcmp_sizes(t1->start, t1->len, t2->start, t2->len);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	lua_pushboolean(L, (ret == 0) ? true : false);

	return 1;
}

static int
lua_util_get_ticks(lua_State *L)
{
	LUA_TRACE_POINT;
	double ticks;
	gboolean rdtsc = FALSE;

	if (lua_isboolean(L, 1)) {
		rdtsc = lua_toboolean(L, 1);
	}

	ticks = rspamd_get_ticks(rdtsc);
	lua_pushnumber(L, ticks);

	return 1;
}

static int
lua_util_get_time(lua_State *L)
{
	LUA_TRACE_POINT;

	lua_pushnumber(L, ev_time());

	return 1;
}

static int
lua_util_time_to_string(lua_State *L)
{
	LUA_TRACE_POINT;
	double seconds;
	char timebuf[128];

	if (lua_isnumber(L, 1)) {
		seconds = lua_tonumber(L, 1);
	}
	else {
		seconds = ev_time();
	}

	rspamd_http_date_format(timebuf, sizeof(timebuf), seconds);
	lua_pushstring(L, timebuf);

	return 1;
}

static int
lua_util_stat(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *fpath;
	struct stat st;

	fpath = luaL_checkstring(L, 1);

	if (fpath) {
		if (stat(fpath, &st) == -1) {
			lua_pushstring(L, strerror(errno));
			lua_pushnil(L);
		}
		else {
			lua_pushnil(L);
			lua_createtable(L, 0, 3);

			lua_pushstring(L, "size");
			lua_pushinteger(L, st.st_size);
			lua_settable(L, -3);

			lua_pushstring(L, "mtime");
			lua_pushinteger(L, st.st_mtime);
			lua_settable(L, -3);

			lua_pushstring(L, "type");
			if (S_ISREG(st.st_mode)) {
				lua_pushstring(L, "regular");
			}
			else if (S_ISDIR(st.st_mode)) {
				lua_pushstring(L, "directory");
			}
			else {
				lua_pushstring(L, "special");
			}
			lua_settable(L, -3);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 2;
}

static int
lua_util_unlink(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *fpath;
	int ret;

	fpath = luaL_checkstring(L, 1);

	if (fpath) {
		ret = unlink(fpath);

		if (ret == -1) {
			lua_pushboolean(L, false);
			lua_pushstring(L, strerror(errno));

			return 2;
		}

		lua_pushboolean(L, true);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_util_lock_file(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *fpath;
	int fd = -1;
	gboolean own = FALSE;

#if !HAVE_FLOCK
	struct flock fl = {
		.l_type = F_WRLCK,
		.l_whence = SEEK_SET,
		.l_start = 0,
		.l_len = 0};
#endif

	fpath = luaL_checkstring(L, 1);

	if (fpath) {
		if (lua_isnumber(L, 2)) {
			fd = lua_tointeger(L, 2);
		}
		else {
			fd = open(fpath, O_RDONLY);
			own = TRUE;
		}

		if (fd == -1) {
			lua_pushnil(L);
			lua_pushstring(L, strerror(errno));

			return 2;
		}

#if HAVE_FLOCK
		if (flock(fd, LOCK_EX) == -1) {
#else
		if (fcntl(fd, F_SETLKW, &fl) == -1) {
#endif
			lua_pushnil(L);
			lua_pushstring(L, strerror(errno));

			if (own) {
				close(fd);
			}

			return 2;
		}

		lua_pushinteger(L, fd);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_util_unlock_file(lua_State *L)
{
	LUA_TRACE_POINT;
	int fd = -1, ret, serrno;
	gboolean do_close = TRUE;

#if !HAVE_FLOCK
	struct flock fl = {
		.l_type = F_UNLCK,
		.l_whence = SEEK_SET,
		.l_start = 0,
		.l_len = 0};
#endif

	if (lua_isnumber(L, 1)) {
		fd = lua_tointeger(L, 1);

		if (lua_isboolean(L, 2)) {
			do_close = lua_toboolean(L, 2);
		}

#if HAVE_FLOCK
		ret = flock(fd, LOCK_UN);
#else
		ret = fcntl(fd, F_SETLKW, &fl);
#endif

		if (do_close) {
			serrno = errno;
			close(fd);
			errno = serrno;
		}

		if (ret == -1) {
			lua_pushboolean(L, false);
			lua_pushstring(L, strerror(errno));

			return 2;
		}

		lua_pushboolean(L, true);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_util_create_file(lua_State *L)
{
	LUA_TRACE_POINT;
	int fd, mode = 00644;
	const char *fpath;

	fpath = luaL_checkstring(L, 1);

	if (fpath) {
		if (lua_isnumber(L, 2)) {
			mode = lua_tointeger(L, 2);
		}

		fd = rspamd_file_xopen(fpath, O_RDWR | O_CREAT | O_TRUNC, mode, 0);

		if (fd == -1) {
			lua_pushnil(L);
			lua_pushstring(L, strerror(errno));

			return 2;
		}

		lua_pushinteger(L, fd);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_util_close_file(lua_State *L)
{
	LUA_TRACE_POINT;
	int fd = -1;

	if (lua_isnumber(L, 1)) {
		fd = lua_tointeger(L, 1);

		if (close(fd) == -1) {
			lua_pushboolean(L, false);
			lua_pushstring(L, strerror(errno));

			return 2;
		}

		lua_pushboolean(L, true);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_util_hyperscan_notice_known(lua_State *L)
{
	LUA_TRACE_POINT;
#ifdef WITH_HYPERSCAN
	const char *fname = luaL_checkstring(L, 1);

	if (fname) {
		rspamd_hyperscan_notice_known(fname);
	}
#else
	(void) L;
#endif

	return 0;
}

static int
lua_util_hyperscan_get_platform_id(lua_State *L)
{
	LUA_TRACE_POINT;
#ifdef WITH_HYPERSCAN
	const char *platform_id = rspamd_hyperscan_get_platform_id();
	lua_pushstring(L, platform_id);
#else
	lua_pushstring(L, "no_hyperscan");
#endif

	return 1;
}

static int
lua_util_random_hex(lua_State *L)
{
	LUA_TRACE_POINT;
	char *buf;
	int buflen;

	buflen = lua_tointeger(L, 1);

	if (buflen <= 0) {
		return luaL_error(L, "invalid arguments");
	}

	buf = g_malloc(buflen);
	rspamd_random_hex(buf, buflen);
	lua_pushlstring(L, buf, buflen);
	g_free(buf);

	return 1;
}

static int
lua_util_zstd_compress(lua_State *L)
{
	return lua_compress_zstd_compress(L);
}

static int
lua_util_zstd_decompress(lua_State *L)
{
	return lua_compress_zstd_decompress(L);
}

static int
lua_util_gzip_compress(lua_State *L)
{
	return lua_compress_zlib_compress(L);
}

static int
lua_util_gzip_decompress(lua_State *L)
{
	return lua_compress_zlib_decompress(L, true);
}

static int
lua_util_inflate(lua_State *L)
{
	return lua_compress_zlib_decompress(L, false);
}

static int
lua_util_normalize_prob(lua_State *L)
{
	LUA_TRACE_POINT;
	double x, bias = 0.5;

	x = lua_tonumber(L, 1);

	if (lua_type(L, 2) == LUA_TNUMBER) {
		bias = lua_tonumber(L, 2);
	}

	lua_pushnumber(L, rspamd_normalize_probability(x, bias));

	return 1;
}

static int
lua_util_caseless_hash(lua_State *L)
{
	LUA_TRACE_POINT;
	uint64_t seed = 0xdeadbabe, h;
	struct rspamd_lua_text *t = NULL;
	int64_t *r;

	t = lua_check_text_or_string(L, 1);

	if (t == NULL || t->start == NULL) {
		return luaL_error(L, "invalid arguments");
	}

	if (lua_type(L, 2) == LUA_TNUMBER) {
		seed = lua_tointeger(L, 2);
	}
	else if (lua_type(L, 2) == LUA_TUSERDATA) {
		seed = lua_check_int64(L, 2);
	}

	h = rspamd_icase_hash(t->start, t->len, seed);
	r = lua_newuserdata(L, sizeof(*r));
	*r = h;
	rspamd_lua_setclass(L, rspamd_int64_classname, -1);

	return 1;
}

static int
lua_util_caseless_hash_fast(lua_State *L)
{
	LUA_TRACE_POINT;
	uint64_t seed = 0xdeadbabe, h;
	struct rspamd_lua_text *t = NULL;
	union {
		uint64_t i;
		double d;
	} u;

	t = lua_check_text_or_string(L, 1);

	if (t == NULL || t->start == NULL) {
		return luaL_error(L, "invalid arguments");
	}

	if (lua_type(L, 2) == LUA_TNUMBER) {
		seed = lua_tointeger(L, 2);
	}
	else if (lua_type(L, 2) == LUA_TUSERDATA) {
		seed = lua_check_int64(L, 2);
	}

	/*
	 * Here, we loose entropy from 64 bits to 52 bits roughly, however,
	 * it is still fine for practical applications
	 */

	h = rspamd_icase_hash(t->start, t->len, seed);
	u.i = G_GUINT64_CONSTANT(0x3FF) << 52 | h >> 12;
	lua_pushnumber(L, u.d - 1.0);

	return 1;
}

static int
lua_util_crc32(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t = NULL;
	int64_t start = 1, len = -1;

	t = lua_check_text_or_string(L, 1);

	if (t == NULL || t->start == NULL) {
		return luaL_error(L, "invalid arguments");
	}

	if (lua_isnumber(L, 2)) {
		start = lua_tointeger(L, 2);
	}
	if (lua_isnumber(L, 3)) {
		len = lua_tointeger(L, 3);
	}

	if (start < 1 || (start - 1) > t->len) {
		return luaL_error(L, "invalid start offset %d (input len %d)",
						  (int) start, (int) t->len);
	}

	if (len == -1) {
		len = t->len - (start - 1);
	}

	if (len < 0 || len > (t->len - (start - 1))) {
		return luaL_error(L, "invalid length");
	}

	/* Standard CRC-32 (poly 0xEDB88320), bit-exact with zlib/YARA hash.crc32 */
	const unsigned char *p = (const unsigned char *) t->start + (start - 1);
	gsize remain = (gsize) len;
	uLong crc = crc32(0L, Z_NULL, 0);

	/* zlib crc32() takes a uInt length, so feed the slice in chunks */
	while (remain > 0) {
		uInt chunk = remain > G_MAXUINT ? G_MAXUINT : (uInt) remain;
		crc = crc32(crc, p, chunk);
		p += chunk;
		remain -= chunk;
	}

	lua_pushinteger(L, (lua_Integer) (uint32_t) crc);

	return 1;
}

static int
lua_util_is_utf_spoofed(lua_State *L)
{
	LUA_TRACE_POINT;
	gsize l1, l2;
	int ret, nres = 2;
	const char *s1 = lua_tolstring(L, 1, &l1),
			   *s2 = lua_tolstring(L, 2, &l2);
	static USpoofChecker *spc, *spc_sgl;
	UErrorCode uc_err = U_ZERO_ERROR;

	if (s1 && s2) {
		if (spc == NULL) {
			spc = uspoof_open(&uc_err);

			if (uc_err != U_ZERO_ERROR) {
				msg_err("cannot init spoof checker: %s", u_errorName(uc_err));
				lua_pushboolean(L, false);

				return 1;
			}

			/* Disable single script confusables, as it is not what we want to check */
			uspoof_setChecks(spc,
							 USPOOF_CONFUSABLE & ~USPOOF_SINGLE_SCRIPT_CONFUSABLE,
							 &uc_err);
			if (uc_err != U_ZERO_ERROR) {
				msg_err("Cannot set proper checks for uspoof: %s", u_errorName(uc_err));
				lua_pushboolean(L, false);
				uspoof_close(spc);
				return 1;
			}
		}

		ret = uspoof_areConfusableUTF8(spc, s1, l1, s2, l2, &uc_err);
	}
	else if (s1) {
		/* We have just s1, not s2 */
		if (spc_sgl == NULL) {
			spc_sgl = uspoof_open(&uc_err);

			if (uc_err != U_ZERO_ERROR) {
				msg_err("cannot init spoof checker: %s", u_errorName(uc_err));
				lua_pushboolean(L, false);

				return 1;
			}

			uspoof_setChecks(spc_sgl,
							 USPOOF_INVISIBLE | USPOOF_MIXED_SCRIPT_CONFUSABLE | USPOOF_ANY_CASE,
							 &uc_err);
			if (uc_err != U_ZERO_ERROR) {
				msg_err("Cannot set proper checks for uspoof: %s", u_errorName(uc_err));
				lua_pushboolean(L, false);
				uspoof_close(spc_sgl);
				return 1;
			}
		}

		ret = uspoof_checkUTF8(spc_sgl, s1, l1, NULL, &uc_err);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	lua_pushboolean(L, !!(ret != 0));

	switch (ret) {
	case 0:
		nres = 1;
		break;
	case USPOOF_SINGLE_SCRIPT_CONFUSABLE:
		lua_pushstring(L, "single");
		break;
	case USPOOF_MIXED_SCRIPT_CONFUSABLE:
		lua_pushstring(L, "multiple");
		break;
	case USPOOF_WHOLE_SCRIPT_CONFUSABLE:
		lua_pushstring(L, "whole");
		break;
	default:
		lua_pushstring(L, "unknown");
		break;
	}

	return nres;
}

static int
lua_util_utf8_confusable_skeleton(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t = lua_check_text_or_string(L, 1);
	static struct rspamd_unicode_spoof_checker *checker;
	gssize skeleton_len;
	char *skeleton;

	if (t == NULL || t->start == NULL) {
		return luaL_error(L, "invalid arguments");
	}

	if (checker == NULL) {
		checker = rspamd_unicode_spoof_checker_create();
		if (checker == NULL) {
			return luaL_error(L, "cannot init spoof checker");
		}
	}

	skeleton_len = rspamd_unicode_spoof_skeleton(checker, t->start, t->len,
												 NULL, 0);
	if (skeleton_len < 0) {
		return luaL_error(L, "cannot create confusable skeleton");
	}
	if (skeleton_len == 0) {
		lua_pushliteral(L, "");
		return 1;
	}

	skeleton = g_malloc(skeleton_len);
	if (rspamd_unicode_spoof_skeleton(checker, t->start, t->len,
									  skeleton, skeleton_len) != skeleton_len) {
		g_free(skeleton);
		return luaL_error(L, "cannot create confusable skeleton");
	}

	lua_pushlstring(L, skeleton, skeleton_len);
	g_free(skeleton);

	return 1;
}

static int
lua_util_is_utf_mixed_script(lua_State *L)
{
	LUA_TRACE_POINT;
	gsize len_of_string;
	const unsigned char *string_to_check = lua_tolstring(L, 1, &len_of_string);
	UScriptCode last_script_code = USCRIPT_INVALID_CODE;
	UErrorCode uc_err = U_ZERO_ERROR;

	if (string_to_check) {
		uint index = 0;
		UChar32 char_to_check = 0;

		while (index < len_of_string) {
			U8_NEXT(string_to_check, index, len_of_string, char_to_check);

			if (char_to_check < 0) {
				return luaL_error(L, "passed string is not valid utf");
			}

			UScriptCode current_script_code = uscript_getScript(char_to_check, &uc_err);

			if (uc_err != U_ZERO_ERROR) {
				msg_err("cannot get unicode script for character, error: %s",
						u_errorName(uc_err));
				lua_pushboolean(L, false);

				return 1;
			}

			if (current_script_code != USCRIPT_COMMON &&
				current_script_code != USCRIPT_INHERITED) {

				if (last_script_code == USCRIPT_INVALID_CODE) {
					last_script_code = current_script_code;
				}
				else {
					if (last_script_code != current_script_code) {
						lua_pushboolean(L, true);

						return 1;
					}
				}
			}
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	lua_pushboolean(L, false);

	return 1;
}

static int
lua_util_get_string_stats(lua_State *L)
{
	LUA_TRACE_POINT;
	int num_of_digits = 0, num_of_letters = 0;
	struct rspamd_lua_text *t;

	t = lua_check_text_or_string(L, 1);

	if (t) {
		const char *p = t->start, *end = t->start + t->len;
		while (p < end) {
			if (g_ascii_isdigit(*p)) {
				num_of_digits++;
			}
			else if (g_ascii_isalpha(*p)) {
				num_of_letters++;
			}
			p++;
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	lua_createtable(L, 0, 2);
	lua_pushstring(L, "digits");
	lua_pushinteger(L, num_of_digits);
	lua_settable(L, -3);
	lua_pushstring(L, "letters");
	lua_pushinteger(L, num_of_letters);
	lua_settable(L, -3);

	return 1;
}


static int
lua_util_is_utf_outside_range(lua_State *L)
{
	LUA_TRACE_POINT;
	int ret;
	struct rspamd_lua_text *t = lua_check_text_or_string(L, 1);
	uint32_t range_start = lua_tointeger(L, 2);
	uint32_t range_end = lua_tointeger(L, 3);

	static rspamd_lru_hash_t *validators;

	if (validators == NULL) {
		validators = rspamd_lru_hash_new_full(16, g_free, (GDestroyNotify) uspoof_close, g_int64_hash, g_int64_equal);
	}

	if (t) {
		uint64_t hash_key = (uint64_t) range_end << 32 || range_start;

		USpoofChecker *validator = rspamd_lru_hash_lookup(validators, &hash_key, 0);

		UErrorCode uc_err = U_ZERO_ERROR;

		if (validator == NULL) {
			USet *allowed_chars;
			uint64_t *creation_hash_key = g_malloc(sizeof(uint64_t));
			*creation_hash_key = hash_key;

			validator = uspoof_open(&uc_err);
			if (uc_err != U_ZERO_ERROR) {
				msg_err("cannot init spoof checker: %s", u_errorName(uc_err));
				lua_pushboolean(L, false);
				uspoof_close(validator);
				g_free(creation_hash_key);
				return 1;
			}

			allowed_chars = uset_openEmpty();
			uset_addRange(allowed_chars, range_start, range_end);
			uspoof_setAllowedChars(validator, allowed_chars, &uc_err);

			uspoof_setChecks(validator,
							 USPOOF_CHAR_LIMIT | USPOOF_ANY_CASE, &uc_err);

			uset_close(allowed_chars);

			if (uc_err != U_ZERO_ERROR) {
				msg_err("Cannot configure uspoof: %s", u_errorName(uc_err));
				lua_pushboolean(L, false);
				uspoof_close(validator);
				g_free(creation_hash_key);
				return 1;
			}

			rspamd_lru_hash_insert(validators, creation_hash_key, validator,
								   0, 0);
		}

		int32_t pos = 0;
		ret = uspoof_checkUTF8(validator, t->start, t->len, &pos,
							   &uc_err);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	lua_pushboolean(L, !!(ret != 0));

	return 1;
}


static int
lua_util_get_hostname(lua_State *L)
{
	LUA_TRACE_POINT;
	char *hostbuf;
	gsize hostlen;

	hostlen = sysconf(_SC_HOST_NAME_MAX);

	if (hostlen <= 0) {
		hostlen = 256;
	}
	else {
		hostlen++;
	}

	hostbuf = g_alloca(hostlen);
	memset(hostbuf, 0, hostlen);
	gethostname(hostbuf, hostlen - 1);

	lua_pushstring(L, hostbuf);

	return 1;
}

static int
lua_util_get_uptime(lua_State *L)
{
	LUA_TRACE_POINT;
	double uptime = 0.0;

#ifdef __linux__
	FILE *f = fopen("/proc/uptime", "r");
	if (f) {
		if (fscanf(f, "%lf", &uptime) != 1) {
			uptime = 0.0;
		}
		fclose(f);
	}
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
	struct timeval boottime;
	size_t len = sizeof(boottime);
	int mib[2] = {CTL_KERN, KERN_BOOTTIME};

	if (sysctl(mib, 2, &boottime, &len, NULL, 0) == 0) {
		struct timeval now;
		gettimeofday(&now, NULL);
		uptime = (now.tv_sec - boottime.tv_sec) +
				 (now.tv_usec - boottime.tv_usec) / 1000000.0;
	}
#endif

	lua_pushnumber(L, uptime);
	return 1;
}

static int
lua_util_get_pid(lua_State *L)
{
	LUA_TRACE_POINT;
	lua_pushinteger(L, getpid());
	return 1;
}

static int
lua_util_get_memory_usage(lua_State *L)
{
	LUA_TRACE_POINT;
	lua_createtable(L, 0, 2);

#ifdef __linux__
	FILE *f = fopen("/proc/self/status", "r");
	if (f) {
		char line[256];
		long rss = 0, vsize = 0;

		while (fgets(line, sizeof(line), f)) {
			if (sscanf(line, "VmRSS: %ld kB", &rss) == 1) {
				rss *= 1024; /* Convert to bytes */
			}
			else if (sscanf(line, "VmSize: %ld kB", &vsize) == 1) {
				vsize *= 1024; /* Convert to bytes */
			}
		}
		fclose(f);

		lua_pushstring(L, "rss");
		lua_pushinteger(L, rss);
		lua_settable(L, -3);

		lua_pushstring(L, "vsize");
		lua_pushinteger(L, vsize);
		lua_settable(L, -3);
	}
#elif defined(__APPLE__)
	struct task_basic_info info;
	mach_msg_type_number_t count = TASK_BASIC_INFO_COUNT;

	if (task_info(mach_task_self(), TASK_BASIC_INFO, (task_info_t) &info, &count) == KERN_SUCCESS) {
		lua_pushstring(L, "rss");
		lua_pushinteger(L, info.resident_size);
		lua_settable(L, -3);

		lua_pushstring(L, "vsize");
		lua_pushinteger(L, info.virtual_size);
		lua_settable(L, -3);
	}
#elif defined(__NetBSD__)
	struct kinfo_proc2 kp;
	size_t len = sizeof(kp);
	int mib[6] = {CTL_KERN, KERN_PROC2, KERN_PROC_PID, getpid(), sizeof(struct kinfo_proc2), 1};

	if (sysctl(mib, 6, &kp, &len, NULL, 0) == 0) {
		lua_pushstring(L, "rss");
		lua_pushinteger(L, kp.p_vm_rssize * getpagesize());
		lua_settable(L, -3);

		lua_pushstring(L, "vsize");
		lua_pushinteger(L, kp.p_vm_vsize * getpagesize());
		lua_settable(L, -3);
	}
#elif defined(__FreeBSD__)
	struct kinfo_proc kp;
	size_t len = sizeof(kp);
	int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};

	if (sysctl(mib, 4, &kp, &len, NULL, 0) == 0) {
		lua_pushstring(L, "rss");
		lua_pushinteger(L, kp.ki_rssize * getpagesize());
		lua_settable(L, -3);

		lua_pushstring(L, "vsize");
		lua_pushinteger(L, kp.ki_size);
		lua_settable(L, -3);
	}
#elif defined(__OpenBSD__)
	struct kinfo_proc kp;
	size_t len = sizeof(kp);
	int mib[6] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid(), sizeof(struct kinfo_proc), 1};

	if (sysctl(mib, 6, &kp, &len, NULL, 0) == 0) {
		lua_pushstring(L, "rss");
		lua_pushinteger(L, kp.p_vm_rssize * getpagesize());
		lua_settable(L, -3);

		lua_pushstring(L, "vsize");
		lua_pushinteger(L, (kp.p_vm_tsize + kp.p_vm_dsize + kp.p_vm_ssize) * getpagesize());
		lua_settable(L, -3);
	}
#endif

	return 1;
}

static int
lua_util_parse_content_type(lua_State *L)
{
	return lua_parsers_parse_content_type(L);
}


static int
lua_util_mime_header_encode(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *hdr = lua_check_text_or_string(L, 1);
	char *encoded;
	bool is_structured = false;

	if (!hdr) {
		return luaL_error(L, "invalid arguments");
	}

	if (lua_isboolean(L, 2)) {
		is_structured = lua_toboolean(L, 2);
	}

	encoded = rspamd_mime_header_encode(hdr->start, hdr->len, is_structured);
	lua_pushstring(L, encoded);
	g_free(encoded);

	return 1;
}

static int
lua_util_is_valid_utf8(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_text *t = lua_check_text_or_string(L, 1);

	if (t) {
		goffset error_offset = rspamd_fast_utf8_validate(t->start, t->len);

		if (error_offset == 0) {
			lua_pushboolean(L, true);
		}
		else {
			lua_pushboolean(L, false);
			lua_pushinteger(L, error_offset);

			return 2;
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_util_is_valid_smtputf8_address(lua_State *L)
{
	LUA_TRACE_POINT;
	gsize user_len, domain_len;
	const char *user = luaL_checklstring(L, 1, &user_len);
	const char *domain = luaL_checklstring(L, 2, &domain_len);
	gboolean quoted = lua_toboolean(L, 3);
	enum rspamd_smtputf8_syntax_result r;

	r = rspamd_smtputf8_check_address(user, user_len, domain, domain_len,
									  quoted);

	if (r == RSPAMD_SMTPUTF8_VALID) {
		lua_pushboolean(L, true);

		return 1;
	}

	lua_pushboolean(L, false);
	lua_pushstring(L, rspamd_smtputf8_result_name(r));

	return 2;
}

static int
lua_util_has_obscured_unicode(lua_State *L)
{
	LUA_TRACE_POINT;
	int32_t i = 0, prev_i;
	UChar32 uc;

	struct rspamd_lua_text *t = lua_check_text_or_string(L, 1);

	while (i < t->len) {
		prev_i = i;
		U8_NEXT(t->start, i, t->len, uc);

		if (uc > 0) {
			if (IS_OBSCURED_CHAR(uc)) {
				lua_pushboolean(L, true);
				lua_pushinteger(L, uc);     /* Character */
				lua_pushinteger(L, prev_i); /* Offset */

				return 3;
			}
		}
	}

	lua_pushboolean(L, false);

	return 1;
}

/* Helper to check if a character is a Latin vowel */
static inline gboolean
is_latin_vowel(UChar32 uc)
{
	/* Lowercase and uppercase Latin vowels */
	return uc == 'a' || uc == 'e' || uc == 'i' || uc == 'o' || uc == 'u' ||
		   uc == 'A' || uc == 'E' || uc == 'I' || uc == 'O' || uc == 'U';
}

static int
lua_util_get_text_quality(lua_State *L)
{
	LUA_TRACE_POINT;
	int32_t i = 0;
	UChar32 uc, prev_uc = 0;
	UScriptCode prev_script = USCRIPT_INVALID_CODE;
	UErrorCode uc_err = U_ZERO_ERROR;

	/* Basic counts */
	int letters = 0;
	int spaces = 0;
	int printable = 0;
	int total = 0;
	int words = 0;
	int word_chars = 0;
	int current_word_len = 0;
	gboolean in_word = FALSE;

	/* Extended metrics */
	int digits = 0;
	int punctuation = 0;
	int emojis = 0;
	int uppercase = 0;
	int lowercase = 0;
	int ascii_chars = 0;
	int non_ascii_chars = 0;
	int latin_vowels = 0;
	int latin_consonants = 0;
	int script_transitions = 0;
	int double_spaces = 0;
	int non_printable = 0;
	gboolean prev_was_space = FALSE;

	struct rspamd_lua_text *t = lua_check_text_or_string(L, 1);

	if (t == NULL || t->len == 0) {
		lua_createtable(L, 0, 18);
		lua_pushstring(L, "letters");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "digits");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "punctuation");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "spaces");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "printable");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "words");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "word_chars");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "total");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "emojis");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "uppercase");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "lowercase");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "ascii_chars");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "non_ascii_chars");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "latin_vowels");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "latin_consonants");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "script_transitions");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "double_spaces");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		lua_pushstring(L, "non_printable");
		lua_pushinteger(L, 0);
		lua_settable(L, -3);
		return 1;
	}

	while (i < t->len) {
		U8_NEXT(t->start, i, t->len, uc);
		total++;

		if (uc < 0) {
			/* Invalid UTF-8 sequence */
			non_printable++;
			in_word = FALSE;
			if (current_word_len >= 2) {
				words++;
				word_chars += current_word_len;
			}
			current_word_len = 0;
			prev_was_space = FALSE;
			prev_script = USCRIPT_INVALID_CODE;
			continue;
		}

		/* ASCII vs non-ASCII */
		if (uc <= 127) {
			ascii_chars++;
		}
		else {
			non_ascii_chars++;
		}

		/* Check if it's a letter (any Unicode script) */
		if (u_isalpha(uc)) {
			letters++;
			printable++;
			current_word_len++;
			in_word = TRUE;

			/* Case detection */
			if (u_isupper(uc)) {
				uppercase++;
			}
			else if (u_islower(uc)) {
				lowercase++;
			}

			/* Latin vowel/consonant detection */
			uc_err = U_ZERO_ERROR;
			UScriptCode script = uscript_getScript(uc, &uc_err);
			if (script == USCRIPT_LATIN) {
				if (is_latin_vowel(uc)) {
					latin_vowels++;
				}
				else {
					latin_consonants++;
				}
			}

			/* Script transition detection (only for letters) */
			if (prev_script != USCRIPT_INVALID_CODE &&
				prev_script != USCRIPT_COMMON &&
				prev_script != USCRIPT_INHERITED &&
				script != USCRIPT_COMMON &&
				script != USCRIPT_INHERITED &&
				script != prev_script) {
				script_transitions++;
			}
			if (script != USCRIPT_COMMON && script != USCRIPT_INHERITED) {
				prev_script = script;
			}

			prev_was_space = FALSE;
		}
		else if (u_isdigit(uc)) {
			digits++;
			printable++;
			/* Digits break words for our purposes */
			if (in_word && current_word_len >= 2) {
				words++;
				word_chars += current_word_len;
			}
			current_word_len = 0;
			in_word = FALSE;
			prev_was_space = FALSE;
		}
		else if (u_isUWhiteSpace(uc)) {
			spaces++;
			printable++;

			/* Double space detection */
			if (prev_was_space) {
				double_spaces++;
			}
			prev_was_space = TRUE;

			/* End of word */
			if (in_word && current_word_len >= 2) {
				words++;
				word_chars += current_word_len;
			}
			current_word_len = 0;
			in_word = FALSE;
		}
		else if (u_ispunct(uc)) {
			punctuation++;
			printable++;
			/* Punctuation breaks words */
			if (in_word && current_word_len >= 2) {
				words++;
				word_chars += current_word_len;
			}
			current_word_len = 0;
			in_word = FALSE;
			prev_was_space = FALSE;
		}
		else if (u_hasBinaryProperty(uc, UCHAR_EMOJI)) {
			/* Check for emoji (after digits/letters since 0-9 have UCHAR_EMOJI property) */
			emojis++;
			printable++;
			/* Emojis break words */
			if (in_word && current_word_len >= 2) {
				words++;
				word_chars += current_word_len;
			}
			current_word_len = 0;
			in_word = FALSE;
			prev_was_space = FALSE;
			prev_script = USCRIPT_INVALID_CODE;
		}
		else if (u_isgraph(uc)) {
			/* Other printable characters (symbols, etc.) */
			printable++;
			if (in_word && current_word_len >= 2) {
				words++;
				word_chars += current_word_len;
			}
			current_word_len = 0;
			in_word = FALSE;
			prev_was_space = FALSE;
		}
		else {
			/* Non-printable characters */
			non_printable++;
			if (in_word && current_word_len >= 2) {
				words++;
				word_chars += current_word_len;
			}
			current_word_len = 0;
			in_word = FALSE;
			prev_was_space = FALSE;
		}

		prev_uc = uc;
	}

	/* Handle trailing word */
	if (in_word && current_word_len >= 2) {
		words++;
		word_chars += current_word_len;
	}

	(void) prev_uc;

	lua_createtable(L, 0, 18);

	lua_pushstring(L, "letters");
	lua_pushinteger(L, letters);
	lua_settable(L, -3);

	lua_pushstring(L, "digits");
	lua_pushinteger(L, digits);
	lua_settable(L, -3);

	lua_pushstring(L, "punctuation");
	lua_pushinteger(L, punctuation);
	lua_settable(L, -3);

	lua_pushstring(L, "spaces");
	lua_pushinteger(L, spaces);
	lua_settable(L, -3);

	lua_pushstring(L, "printable");
	lua_pushinteger(L, printable);
	lua_settable(L, -3);

	lua_pushstring(L, "words");
	lua_pushinteger(L, words);
	lua_settable(L, -3);

	lua_pushstring(L, "word_chars");
	lua_pushinteger(L, word_chars);
	lua_settable(L, -3);

	lua_pushstring(L, "total");
	lua_pushinteger(L, total);
	lua_settable(L, -3);

	lua_pushstring(L, "emojis");
	lua_pushinteger(L, emojis);
	lua_settable(L, -3);

	lua_pushstring(L, "uppercase");
	lua_pushinteger(L, uppercase);
	lua_settable(L, -3);

	lua_pushstring(L, "lowercase");
	lua_pushinteger(L, lowercase);
	lua_settable(L, -3);

	lua_pushstring(L, "ascii_chars");
	lua_pushinteger(L, ascii_chars);
	lua_settable(L, -3);

	lua_pushstring(L, "non_ascii_chars");
	lua_pushinteger(L, non_ascii_chars);
	lua_settable(L, -3);

	lua_pushstring(L, "latin_vowels");
	lua_pushinteger(L, latin_vowels);
	lua_settable(L, -3);

	lua_pushstring(L, "latin_consonants");
	lua_pushinteger(L, latin_consonants);
	lua_settable(L, -3);

	lua_pushstring(L, "script_transitions");
	lua_pushinteger(L, script_transitions);
	lua_settable(L, -3);

	lua_pushstring(L, "double_spaces");
	lua_pushinteger(L, double_spaces);
	lua_settable(L, -3);

	lua_pushstring(L, "non_printable");
	lua_pushinteger(L, non_printable);
	lua_settable(L, -3);

	return 1;
}

static int
lua_util_readline(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *prompt = "";
	char *input = NULL;

	if (lua_type(L, 1) == LUA_TSTRING) {
		prompt = lua_tostring(L, 1);
	}

	static Replxx *rx_instance = NULL;

	if (rx_instance == NULL) {
		rx_instance = replxx_init();
		/* See https://github.com/AmokHuginnsson/replxx/issues/137 */
		replxx_history_add(rx_instance, "");
	}

	input = (char *) replxx_input(rx_instance, prompt);

	if (input) {
		lua_pushstring(L, input);
	}
	else {
		lua_pushnil(L);
	}

	return 1;
}

static int
lua_util_readpassphrase(lua_State *L)
{
	LUA_TRACE_POINT;
	char test_password[8192];
	gsize r;

	r = rspamd_read_passphrase(test_password, sizeof(test_password), 0, NULL);

	if (r > 0) {
		lua_pushlstring(L, test_password, r);
	}
	else {
		lua_pushnil(L);
	}

	/* In fact, we still pass it to Lua which is not very safe */
	rspamd_explicit_memzero(test_password, sizeof(test_password));

	return 1;
}

static int
lua_util_file_exists(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *fname = luaL_checkstring(L, 1);
	int serrno;

	if (fname) {
		if (access(fname, R_OK) == -1) {
			serrno = errno;
			lua_pushboolean(L, false);
			lua_pushstring(L, strerror(serrno));
		}
		else {
			lua_pushboolean(L, true);
			lua_pushnil(L);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 2;
}

static int
lua_util_mkdir(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *dname = luaL_checkstring(L, 1);
	gboolean recursive = FALSE;
	int r = -1;

	if (dname) {
		if (lua_isboolean(L, 2)) {
			recursive = lua_toboolean(L, 2);
		}

		if (recursive) {
			char path[PATH_MAX];
			gsize len, i;

			len = rspamd_strlcpy(path, dname, sizeof(path));

			/* Strip last / */
			if (path[len - 1] == '/') {
				path[len - 1] = '\0';
				len--;
			}

			for (i = 1; i < len; i++) {
				if (path[i] == '/') {
					path[i] = '\0';

					errno = 0;
					r = mkdir(path, S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH);

					if (r == -1 && errno != EEXIST) {
						break;
					}

					path[i] = '/';
				}
			}

			/* Final path component */
			r = mkdir(path, S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH);
		}
		else {
			r = mkdir(dname, S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH);
		}

		if (r == -1 && errno != EEXIST) {
			lua_pushboolean(L, false);
			lua_pushstring(L, strerror(errno));

			return 2;
		}

		lua_pushboolean(L, true);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}


static int
lua_util_umask(lua_State *L)
{
	LUA_TRACE_POINT;
	mode_t mask = 0, old;

	if (lua_type(L, 1) == LUA_TSTRING) {
		const char *str = lua_tostring(L, 1);

		if (str[0] == '0') {
			/* e.g. '022' */
			mask = strtol(str, NULL, 8);
		}
		else {
			/* XXX: implement modestring parsing at some point */
			return luaL_error(L, "invalid arguments");
		}
	}
	else if (lua_type(L, 1) == LUA_TNUMBER) {
		mask = lua_tointeger(L, 1);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	old = umask(mask);

	lua_pushinteger(L, old);

	return 1;
}

static int
lua_util_isatty(lua_State *L)
{
	LUA_TRACE_POINT;
	if (isatty(STDOUT_FILENO)) {
		lua_pushboolean(L, true);
	}
	else {
		lua_pushboolean(L, false);
	}

	return 1;
}

/* Backport from Lua 5.3 */

/******************************************************************************
* Copyright (C) 1994-2016 Lua.org, PUC-Rio.
*
* Permission is hereby granted, free of charge, to any person obtaining
* a copy of this software and associated documentation files (the
* "Software"), to deal in the Software without restriction, including
* without limitation the rights to use, copy, modify, merge, publish,
* distribute, sublicense, and/or sell copies of the Software, and to
* permit persons to whom the Software is furnished to do so, subject to
* the following conditions:
*
* The above copyright notice and this permission notice shall be
* included in all copies or substantial portions of the Software.
*
* THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
* EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
* MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
* IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
* CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
* TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
* SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
******************************************************************************/

/*
** {======================================================
** PACK/UNPACK
** =======================================================
*/


/* value used for padding */
#if !defined(LUA_PACKPADBYTE)
#define LUA_PACKPADBYTE 0x00
#endif

/* maximum size for the binary representation of an integer */
#define MAXINTSIZE 16

/* number of bits in a character */
#define NB CHAR_BIT

/* mask for one character (NB 1's) */
#define MC ((1 << NB) - 1)

/* size of a lua_Integer */
#define SZINT ((int) sizeof(lua_Integer))

#define MAX_SIZET ((size_t) (~(size_t) 0))

#define MAXSIZE \
	(sizeof(size_t) < sizeof(int) ? MAX_SIZET : (size_t) (INT_MAX))


/* dummy union to get native endianness */
static const union {
	int dummy;
	char little; /* true if machine is little endian */
} nativeendian = {1};


/* dummy structure to get native alignment requirements */
struct cD {
	char c;
	union {
		double d;
		void *p;
		lua_Integer i;
		lua_Number n;
	} u;
};

#define MAXALIGN (offsetof(struct cD, u))

/*
** Union for serializing floats
*/
typedef union Ftypes {
	float f;
	double d;
	lua_Number n;
	char buff[5 * sizeof(lua_Number)]; /* enough for any float type */
} Ftypes;


/*
** information to pack/unpack stuff
*/
typedef struct Header {
	lua_State *L;
	int islittle;
	int maxalign;
} Header;

/*
** options for pack/unpack
*/
typedef enum KOption {
	Kint,       /* signed integers */
	Kuint,      /* unsigned integers */
	Kfloat,     /* floating-point numbers */
	Kchar,      /* fixed-length strings */
	Kstring,    /* strings with prefixed length */
	Kzstr,      /* zero-terminated strings */
	Kpadding,   /* padding */
	Kpaddalign, /* padding for alignment */
	Knop        /* no-op (configuration or spaces) */
} KOption;

#if LUA_VERSION_NUM <= 502
#define lua_Unsigned size_t
#endif

#if LUA_VERSION_NUM < 502

#define lua_Unsigned size_t

typedef struct luaL_Buffer_53 {
	luaL_Buffer b; /* make incorrect code crash! */
	char *ptr;
	size_t nelems;
	size_t capacity;
	lua_State *L2;
} luaL_Buffer_53;

#define luaL_Buffer luaL_Buffer_53
#define COMPAT53_PREFIX lua
#undef COMPAT53_API

#if defined(__GNUC__) || defined(__clang__)
#define COMPAT53_API __attribute__((__unused__)) static
#else
#define COMPAT53_API static
#endif

#define COMPAT53_CONCAT_HELPER(a, b) a##b
#define COMPAT53_CONCAT(a, b) COMPAT53_CONCAT_HELPER(a, b)

#define luaL_buffinit COMPAT53_CONCAT(COMPAT53_PREFIX, _buffinit_53)
COMPAT53_API void luaL_buffinit(lua_State *L, luaL_Buffer_53 *B);
#define luaL_prepbuffsize COMPAT53_CONCAT(COMPAT53_PREFIX, _prepbufsize_53)
COMPAT53_API char *luaL_prepbuffsize(luaL_Buffer_53 *B, size_t s);
#define luaL_addlstring COMPAT53_CONCAT(COMPAT53_PREFIX, _addlstring_53)
COMPAT53_API void luaL_addlstring(luaL_Buffer_53 *B, const char *s, size_t l);
#define luaL_addvalue COMPAT53_CONCAT(COMPAT53_PREFIX, _addvalue_53)
COMPAT53_API void luaL_addvalue(luaL_Buffer_53 *B);
#define luaL_pushresult COMPAT53_CONCAT(COMPAT53_PREFIX, _pushresult_53)
COMPAT53_API void luaL_pushresult(luaL_Buffer_53 *B);
#undef luaL_buffinitsize
#define luaL_buffinitsize(L, B, s) \
	(luaL_buffinit(L, B), luaL_prepbuffsize(B, s))

#undef luaL_prepbuffer
#define luaL_prepbuffer(B) \
	luaL_prepbuffsize(B, LUAL_BUFFERSIZE)

#undef luaL_addchar
#define luaL_addchar(B, c)                                            \
	((void) ((B)->nelems < (B)->capacity || luaL_prepbuffsize(B, 1)), \
	 ((B)->ptr[(B)->nelems++] = (c)))

#undef luaL_addsize
#define luaL_addsize(B, s) \
	((B)->nelems += (s))

#undef luaL_addstring
#define luaL_addstring(B, s) \
	luaL_addlstring(B, s, strlen(s))

#undef luaL_pushresultsize
#define luaL_pushresultsize(B, s) \
	(luaL_addsize(B, s), luaL_pushresult(B))

COMPAT53_API void
luaL_buffinit(lua_State *L, luaL_Buffer_53 *B)
{
	/* make it crash if used via pointer to a 5.1-style luaL_Buffer */
	B->b.p = NULL;
	B->b.L = NULL;
	B->b.lvl = 0;
	/* reuse the buffer from the 5.1-style luaL_Buffer though! */
	B->ptr = B->b.buffer;
	B->nelems = 0;
	B->capacity = LUAL_BUFFERSIZE;
	B->L2 = L;
}


COMPAT53_API char *
luaL_prepbuffsize(luaL_Buffer_53 *B, size_t s)
{
	if (B->capacity - B->nelems < s) { /* needs to grow */
		char *newptr = NULL;
		size_t newcap = B->capacity * 2;
		if (newcap - B->nelems < s)
			newcap = B->nelems + s;
		if (newcap < B->capacity) /* overflow */
			luaL_error(B->L2, "buffer too large");
		newptr = (char *) lua_newuserdata(B->L2, newcap);
		memcpy(newptr, B->ptr, B->nelems);
		if (B->ptr != B->b.buffer) {
			lua_replace(B->L2, -2); /* remove old buffer */
		}
		B->ptr = newptr;
		B->capacity = newcap;
	}
	return B->ptr + B->nelems;
}


COMPAT53_API void
luaL_addlstring(luaL_Buffer_53 *B, const char *s, size_t l)
{
	memcpy(luaL_prepbuffsize(B, l), s, l);
	luaL_addsize(B, l);
}


COMPAT53_API void
luaL_addvalue(luaL_Buffer_53 *B)
{
	size_t len = 0;
	const char *s = lua_tolstring(B->L2, -1, &len);
	if (!s)
		luaL_error(B->L2, "cannot convert value to string");
	if (B->ptr != B->b.buffer) {
		lua_insert(B->L2, -2); /* userdata buffer must be at stack top */
	}
	luaL_addlstring(B, s, len);
	lua_remove(B->L2, B->ptr != B->b.buffer ? -2 : -1);
}


COMPAT53_API void
luaL_pushresult(luaL_Buffer_53 *B)
{
	lua_pushlstring(B->L2, B->ptr, B->nelems);
	if (B->ptr != B->b.buffer) {
		lua_replace(B->L2, -2); /* remove userdata buffer */
	}
}

#endif

/*
** Read an integer numeral from string 'fmt' or return 'df' if
** there is no numeral
*/
static int
digit(int c)
{
	return '0' <= c && c <= '9';
}

static int
getnum(const char **fmt, int df)
{
	if (!digit(**fmt)) /* no number? */
		return df;     /* return default value */
	else {
		int a = 0;
		do {
			a = a * 10 + (*((*fmt)++) - '0');
		} while (digit(**fmt) && a <= ((int) MAXSIZE - 9) / 10);
		return a;
	}
}


/*
** Read an integer numeral and raises an error if it is larger
** than the maximum size for integers.
*/
static int
getnumlimit(Header *h, const char **fmt, int df)
{
	int sz = getnum(fmt, df);
	if (sz > MAXINTSIZE || sz <= 0)
		luaL_error(h->L, "integral size (%d) out of limits [1,%d]",
				   sz, MAXINTSIZE);
	return sz;
}


/*
** Initialize Header
*/
static void
initheader(lua_State *L, Header *h)
{
	h->L = L;
	h->islittle = nativeendian.little;
	h->maxalign = 1;
}


/*
** Read and classify next option. 'size' is filled with option's size.
*/
static KOption
getoption(Header *h, const char **fmt, int *size)
{
	int opt = *((*fmt)++);
	*size = 0; /* default */
	switch (opt) {
	case 'b':
		*size = sizeof(char);
		return Kint;
	case 'B':
		*size = sizeof(char);
		return Kuint;
	case 'h':
		*size = sizeof(short);
		return Kint;
	case 'H':
		*size = sizeof(short);
		return Kuint;
	case 'l':
		*size = sizeof(long);
		return Kint;
	case 'L':
		*size = sizeof(long);
		return Kuint;
	case 'j':
		*size = sizeof(lua_Integer);
		return Kint;
	case 'J':
		*size = sizeof(lua_Integer);
		return Kuint;
	case 'T':
		*size = sizeof(size_t);
		return Kuint;
	case 'f':
		*size = sizeof(float);
		return Kfloat;
	case 'd':
		*size = sizeof(double);
		return Kfloat;
	case 'n':
		*size = sizeof(lua_Number);
		return Kfloat;
	case 'i':
		*size = getnumlimit(h, fmt, sizeof(int));
		return Kint;
	case 'I':
		*size = getnumlimit(h, fmt, sizeof(int));
		return Kuint;
	case 's':
		*size = getnumlimit(h, fmt, sizeof(size_t));
		return Kstring;
	case 'c':
		*size = getnum(fmt, -1);
		if (*size == -1)
			luaL_error(h->L, "missing size for format option 'c'");
		return Kchar;
	case 'z':
		return Kzstr;
	case 'x':
		*size = 1;
		return Kpadding;
	case 'X':
		return Kpaddalign;
	case ' ':
		break;
	case '<':
		h->islittle = 1;
		break;
	case '>':
		h->islittle = 0;
		break;
	case '=':
		h->islittle = nativeendian.little;
		break;
	case '!':
		h->maxalign = getnumlimit(h, fmt, MAXALIGN);
		break;
	default:
		luaL_error(h->L, "invalid format option '%c'", opt);
	}
	return Knop;
}


/*
** Read, classify, and fill other details about the next option.
** 'psize' is filled with option's size, 'notoalign' with its
** alignment requirements.
** Local variable 'size' gets the size to be aligned. (Kpadal option
** always gets its full alignment, other options are limited by
** the maximum alignment ('maxalign'). Kchar option needs no alignment
** despite its size.
*/
static KOption
getdetails(Header *h, size_t totalsize,
		   const char **fmt, int *psize, int *ntoalign)
{
	KOption opt = getoption(h, fmt, psize);
	int align = *psize;      /* usually, alignment follows size */
	if (opt == Kpaddalign) { /* 'X' gets alignment from following option */
		if (**fmt == '\0' || getoption(h, fmt, &align) == Kchar || align == 0)
			luaL_argerror(h->L, 1, "invalid next option for option 'X'");
	}
	if (align <= 1 || opt == Kchar) /* need no alignment? */
		*ntoalign = 0;
	else {
		if (align > h->maxalign) /* enforce maximum alignment */
			align = h->maxalign;
		if ((align & (align - 1)) != 0) /* is 'align' not a power of 2? */
			luaL_argerror(h->L, 1, "format asks for alignment not power of 2");
		*ntoalign = (align - (int) (totalsize & (align - 1))) & (align - 1);
	}
	return opt;
}


/*
** Pack integer 'n' with 'size' bytes and 'islittle' endianness.
** The final 'if' handles the case when 'size' is larger than
** the size of a Lua integer, correcting the extra sign-extension
** bytes if necessary (by default they would be zeros).
*/
static void
packint(luaL_Buffer *b, lua_Unsigned n,
		int islittle, int size, int neg)
{
	char *buff = luaL_prepbuffsize(b, size);
	int i;
	buff[islittle ? 0 : size - 1] = (char) (n & MC); /* first byte */
	for (i = 1; i < size; i++) {
		n >>= NB;
		buff[islittle ? i : size - 1 - i] = (char) (n & MC);
	}
	if (neg && size > SZINT) {         /* negative number need sign extension? */
		for (i = SZINT; i < size; i++) /* correct extra bytes */
			buff[islittle ? i : size - 1 - i] = (char) MC;
	}
	luaL_addsize(b, size); /* add result to buffer */
}


/*
** Copy 'size' bytes from 'src' to 'dest', correcting endianness if
** given 'islittle' is different from native endianness.
*/
static void
copywithendian(volatile char *dest, volatile const char *src,
			   int size, int islittle)
{
	if (islittle == nativeendian.little) {
		while (size-- != 0)
			*(dest++) = *(src++);
	}
	else {
		dest += size - 1;
		while (size-- != 0)
			*(dest--) = *(src++);
	}
}


static int
lua_util_pack(lua_State *L)
{
	luaL_Buffer b;
	Header h;
	const char *fmt = luaL_checkstring(L, 1); /* format string */
	int arg = 1;                              /* current argument to pack */
	size_t totalsize = 0;                     /* accumulate total size of result */
	initheader(L, &h);
	lua_pushnil(L); /* mark to separate arguments from string buffer */
	luaL_buffinit(L, &b);

	while (*fmt != '\0') {
		int size, ntoalign;
		KOption opt = getdetails(&h, totalsize, &fmt, &size, &ntoalign);
		totalsize += ntoalign + size;
		while (ntoalign-- > 0)
			luaL_addchar(&b, LUA_PACKPADBYTE); /* fill alignment */
		arg++;
		switch (opt) {
		case Kint: { /* signed integers */
			lua_Integer n = luaL_checkinteger(L, arg);
			if (size < SZINT) { /* need overflow check? */
				lua_Integer lim = (lua_Integer) 1 << ((size * NB) - 1);
				luaL_argcheck(L, -lim <= n && n < lim, arg, "integer overflow");
			}
			packint(&b, (lua_Unsigned) n, h.islittle, size, (n < 0));
			break;
		}
		case Kuint: { /* unsigned integers */
			lua_Integer n = luaL_checkinteger(L, arg);
			if (size < SZINT) /* need overflow check? */
				luaL_argcheck(L,
							  (lua_Unsigned) n < ((lua_Unsigned) 1 << (size * NB)),
							  arg,
							  "unsigned overflow");
			packint(&b, (lua_Unsigned) n, h.islittle, size, 0);
			break;
		}
		case Kfloat: { /* floating-point options */
			volatile Ftypes u;
			char *buff = luaL_prepbuffsize(&b, size);
			lua_Number n = luaL_checknumber(L, arg); /* get argument */
			if (size == sizeof(u.f))
				u.f = (float) n; /* copy it into 'u' */
			else if (size == sizeof(u.d))
				u.d = (double) n;
			else
				u.n = n;
			/* move 'u' to final result, correcting endianness if needed */
			copywithendian(buff, u.buff, size, h.islittle);
			luaL_addsize(&b, size);
			break;
		}
		case Kchar: { /* fixed-size string */
			size_t len;
			const char *s = luaL_checklstring(L, arg, &len);
			if ((size_t) size <=
				len) /* string larger than (or equal to) needed? */
				luaL_addlstring(&b,
								s,
								size);        /* truncate string to asked size */
			else {                            /* string smaller than needed */
				luaL_addlstring(&b, s, len);  /* add it all */
				while (len++ < (size_t) size) /* pad extra space */
					luaL_addchar(&b, LUA_PACKPADBYTE);
			}
			break;
		}
		case Kstring: { /* strings with length count */
			size_t len;
			const char *s = luaL_checklstring(L, arg, &len);
			luaL_argcheck(L, size >= (int) sizeof(size_t) || len < ((size_t) 1 << (size * NB)),
						  arg, "string length does not fit in given size");
			packint(&b,
					(lua_Unsigned) len,
					h.islittle,
					size,
					0); /* pack length */
			luaL_addlstring(&b, s, len);
			totalsize += len;
			break;
		}
		case Kzstr: { /* zero-terminated string */
			size_t len;
			const char *s = luaL_checklstring(L, arg, &len);
			luaL_argcheck(L, strlen(s) == len, arg, "string contains zeros");
			luaL_addlstring(&b, s, len);
			luaL_addchar(&b, '\0'); /* add zero at the end */
			totalsize += len + 1;
			break;
		}
		case Kpadding:
			luaL_addchar(&b, LUA_PACKPADBYTE); /* FALLTHROUGH */
		case Kpaddalign:
		case Knop:
			arg--; /* undo increment */
			break;
		}
	}
	luaL_pushresult(&b);
	return 1;
}


static int
lua_util_packsize(lua_State *L)
{
	Header h;
	const char *fmt = luaL_checkstring(L, 1); /* format string */
	size_t totalsize = 0;                     /* accumulate total size of result */
	initheader(L, &h);
	while (*fmt != '\0') {
		int size, ntoalign;
		KOption opt = getdetails(&h, totalsize, &fmt, &size, &ntoalign);
		size += ntoalign; /* total space used by option */
		luaL_argcheck(L, totalsize <= MAXSIZE - size, 1,
					  "format result too large");
		totalsize += size;
		switch (opt) {
		case Kstring: /* strings with length count */
		case Kzstr:   /* zero-terminated string */
			luaL_argerror(L, 1, "variable-length format");
			/* call never return, but to avoid warnings: */ /* FALLTHROUGH */
		default:
			break;
		}
	}
	lua_pushinteger(L, (lua_Integer) totalsize);
	return 1;
}


/*
** Unpack an integer with 'size' bytes and 'islittle' endianness.
** If size is smaller than the size of a Lua integer and integer
** is signed, must do sign extension (propagating the sign to the
** higher bits); if size is larger than the size of a Lua integer,
** it must check the unread bytes to see whether they do not cause an
** overflow.
*/
static lua_Integer
unpackint(lua_State *L, const char *str,
		  int islittle, int size, int issigned)
{
	lua_Unsigned res = 0;
	int i;
	int limit = (size <= SZINT) ? size : SZINT;
	for (i = limit - 1; i >= 0; i--) {
		res <<= NB;
		res |= (lua_Unsigned) (unsigned char) str[islittle ? i : size - 1 - i];
	}
	if (size < SZINT) { /* real size smaller than lua_Integer? */
		if (issigned) { /* needs sign extension? */
			lua_Unsigned mask = (lua_Unsigned) 1 << (size * NB - 1);
			res = ((res ^ mask) - mask); /* do sign extension */
		}
	}
	else if (size > SZINT) { /* must check unread bytes */
		int mask = (!issigned || (lua_Integer) res >= 0) ? 0 : MC;
		for (i = limit; i < size; i++) {
			if ((unsigned char) str[islittle ? i : size - 1 - i] != mask)
				luaL_error(L,
						   "%d-byte integer does not fit into Lua Integer",
						   size);
		}
	}
	return (lua_Integer) res;
}

static lua_Integer
posrelat(lua_Integer pos, size_t len)
{
	if (pos >= 0)
		return pos;
	else if (0u - (size_t) pos > len)
		return 0;
	else
		return (lua_Integer) len + pos + 1;
}

static int
lua_util_unpack(lua_State *L)
{
	Header h;
	const char *fmt = luaL_checkstring(L, 1);
	size_t ld;
	const char *data;
	int n = 0; /* number of results */

	if (lua_type(L, 2) == LUA_TUSERDATA) {
		struct rspamd_lua_text *t = lua_check_text(L, 2);

		if (!t) {
			return luaL_error(L, "invalid arguments");
		}

		data = t->start;
		ld = t->len;
	}
	else {
		data = luaL_checklstring(L, 2, &ld);
	}

	size_t pos = (size_t) posrelat(luaL_optinteger(L, 3, 1), ld) - 1;
	luaL_argcheck(L, pos <= ld, 3, "initial position out of string");

	initheader(L, &h);

	while (*fmt != '\0') {
		int size, ntoalign;
		KOption opt = getdetails(&h, pos, &fmt, &size, &ntoalign);
		if ((size_t) ntoalign + size > ~pos || pos + ntoalign + size > ld)
			luaL_argerror(L, 2, "data string too short");
		pos += ntoalign; /* skip alignment */
		/* stack space for item + next position */
		luaL_checkstack(L, 2, "too many results");
		n++;
		switch (opt) {
		case Kint:
		case Kuint: {
			lua_Integer res = unpackint(L, data + pos, h.islittle, size,
										(opt == Kint));
			lua_pushinteger(L, res);
			break;
		}
		case Kfloat: {
			volatile Ftypes u;
			lua_Number num;
			copywithendian(u.buff, data + pos, size, h.islittle);
			if (size == sizeof(u.f))
				num = (lua_Number) u.f;
			else if (size == sizeof(u.d))
				num = (lua_Number) u.d;
			else
				num = u.n;
			lua_pushnumber(L, num);
			break;
		}
		case Kchar: {
			lua_pushlstring(L, data + pos, size);
			break;
		}
		case Kstring: {
			size_t len = (size_t) unpackint(L,
											data + pos,
											h.islittle,
											size,
											0);
			luaL_argcheck(L,
						  pos + len + size <= ld,
						  2,
						  "data string too short");
			lua_pushlstring(L, data + pos + size, len);
			pos += len; /* skip string */
			break;
		}
		case Kzstr: {
			size_t len = (int) strlen(data + pos);
			lua_pushlstring(L, data + pos, len);
			pos += len + 1; /* skip string plus final '\0' */
			break;
		}
		case Kpaddalign:
		case Kpadding:
		case Knop:
			n--; /* undo increment */
			break;
		}
		pos += size;
	}
	lua_pushinteger(L, pos + 1); /* next position */
	return n + 1;
}

static int
lua_util_btc_polymod(lua_State *L)
{
	uint64_t c = 1;

	if (lua_type(L, 1) != LUA_TTABLE) {
		return luaL_error(L, "invalid arguments");
	}

	for (lua_pushnil(L); lua_next(L, 1); lua_pop(L, 1)) {
		uint8_t c0 = c >> 35;
		uint64_t d = lua_tointeger(L, -1);

		c = ((c & 0x07ffffffff) << 5) ^ d;

		if (c0 & 0x01) c ^= 0x98f2bc8e61;
		if (c0 & 0x02) c ^= 0x79b76d99e2;
		if (c0 & 0x04) c ^= 0xf33e5fb3c4;
		if (c0 & 0x08) c ^= 0xae2eabe2a8;
		if (c0 & 0x10) c ^= 0x1e4f43e470;
	}

	if ((c ^ 1) == 0) {
		lua_pushboolean(L, true);
	}
	else {
		lua_pushboolean(L, false);
	}

	return 1;
}

static int
lua_util_parse_smtp_date(lua_State *L)
{
	return lua_parsers_parse_smtp_date(L);
}

struct lua_mailbox_canon_ctx {
	lua_State *L;
	int fold_idx;         /* equivalent_domains (table or function), 0 if none */
	int dotless_idx;      /* dotless_domains, 0 for the defaults */
	gboolean fold_failed; /* the error object is on the top of the stack */
};

static const char *
lua_mailbox_canon_fold(const char *domain, gsize len, gsize *outlen, void *ud)
{
	struct lua_mailbox_canon_ctx *ctx = (struct lua_mailbox_canon_ctx *) ud;
	lua_State *L = ctx->L;

	if (ctx->fold_failed) {
		return NULL;
	}

	if (lua_type(L, ctx->fold_idx) == LUA_TFUNCTION) {
		lua_pushvalue(L, ctx->fold_idx);
		lua_pushlstring(L, domain, len);

		if (lua_pcall(L, 1, 1, 0) != 0) {
			/* Raised by the caller when no C++ frame is in the way */
			ctx->fold_failed = TRUE;

			return NULL;
		}
	}
	else {
		lua_pushlstring(L, domain, len);
		lua_rawget(L, ctx->fold_idx);
	}

	if (lua_type(L, -1) == LUA_TSTRING) {
		/* Left on the stack: the canonicaliser reads it after we return */
		return lua_tolstring(L, -1, outlen);
	}

	lua_pop(L, 1);

	return NULL;
}

static gboolean
lua_mailbox_canon_is_dotless(const char *domain, gsize len, void *ud)
{
	struct lua_mailbox_canon_ctx *ctx = (struct lua_mailbox_canon_ctx *) ud;
	lua_State *L = ctx->L;
	unsigned int n = rspamd_lua_table_size(L, ctx->dotless_idx);

	for (unsigned int i = 1; i <= n; i++) {
		gboolean found = FALSE;

		lua_rawgeti(L, ctx->dotless_idx, i);

		if (lua_type(L, -1) == LUA_TSTRING) {
			gsize slen;
			const char *s = lua_tolstring(L, -1, &slen);

			found = (slen == len && g_ascii_strncasecmp(s, domain, len) == 0);
		}

		lua_pop(L, 1);

		if (found) {
			return TRUE;
		}
	}

	return FALSE;
}

/*
 * Reads the options table at `idx` (an absolute index). The values that the
 * options point to are left on the stack, so they live for as long as the
 * caller's frame does.
 */
static void
lua_mailbox_canon_get_opts(lua_State *L, int idx,
						   struct rspamd_mailbox_canon_opts *opts,
						   struct lua_mailbox_canon_ctx *ctx)
{
	memset(opts, 0, sizeof(*opts));
	memset(ctx, 0, sizeof(*ctx));
	ctx->L = L;

	if (lua_isnoneornil(L, idx)) {
		return;
	}

	if (lua_type(L, idx) == LUA_TUSERDATA) {
		/* The options of the `identity` section; the configuration owns them */
		struct rspamd_config *cfg = lua_check_config(L, idx);

		if (cfg != NULL) {
			*opts = *rspamd_identity_get_canon_opts(cfg);
		}

		return;
	}

	luaL_checktype(L, idx, LUA_TTABLE);
	luaL_checkstack(L, 16, "mailbox canonicaliser options");

	lua_pushliteral(L, "tag_delimiters");
	lua_rawget(L, idx);

	if (lua_type(L, -1) == LUA_TSTRING) {
		opts->tag_delimiters = lua_tostring(L, -1);
	}
	else if (!lua_isnil(L, -1)) {
		luaL_error(L, "invalid options: tag_delimiters must be a string");
	}

	lua_pushliteral(L, "dotless_domains");
	lua_rawget(L, idx);

	if (lua_type(L, -1) == LUA_TTABLE) {
		ctx->dotless_idx = lua_gettop(L);
		opts->is_dotless = lua_mailbox_canon_is_dotless;
		opts->dotless_ud = ctx;
	}
	else if (!lua_isnil(L, -1)) {
		luaL_error(L, "invalid options: dotless_domains must be a list of strings");
	}

	lua_pushliteral(L, "equivalent_domains");
	lua_rawget(L, idx);

	if (lua_type(L, -1) == LUA_TTABLE || lua_type(L, -1) == LUA_TFUNCTION) {
		ctx->fold_idx = lua_gettop(L);
		opts->fold = lua_mailbox_canon_fold;
		opts->fold_ud = ctx;
	}
	else if (!lua_isnil(L, -1)) {
		luaL_error(L, "invalid options: equivalent_domains must be a table or a function");
	}

	lua_pushliteral(L, "lowercase");
	lua_rawget(L, idx);

	if (lua_isboolean(L, -1)) {
		if (!lua_toboolean(L, -1)) {
			opts->flags |= RSPAMD_MAILBOX_CANON_KEEP_CASE;
		}
	}
	else if (!lua_isnil(L, -1)) {
		luaL_error(L, "invalid options: lowercase must be a boolean");
	}

	lua_pop(L, 1);
}

/*
 * The output goes to a buffer on the stack. An address that does not fit
 * (and no valid address is that long) costs one heap allocation.
 */
#define LUA_MAILBOX_CANON_BUFLEN 512
/* The input, then a fold that returns a longer domain */
#define LUA_MAILBOX_CANON_MAX_GROW 2

static int
lua_util_mailbox_identity(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_mailbox_canon_opts opts;
	struct rspamd_mailbox_canon_result res;
	struct lua_mailbox_canon_ctx ctx;
	enum rspamd_mailbox_canon_status st;
	const char *local = NULL, *domain = NULL;
	gsize local_len = 0, domain_len = 0, buflen = LUA_MAILBOX_CANON_BUFLEN;
	char sbuf[LUA_MAILBOX_CANON_BUFLEN], *buf = sbuf, *heap = NULL;

	lua_settop(L, 2);

	switch (lua_type(L, 1)) {
	case LUA_TSTRING: {
		gsize len;
		const char *addr = lua_tolstring(L, 1, &len);

		rspamd_mailbox_split(addr, len, &local, &local_len, &domain, &domain_len);
		break;
	}
	case LUA_TUSERDATA: {
		struct rspamd_lua_text *t = lua_check_text_or_string(L, 1);

		if (t != NULL) {
			rspamd_mailbox_split(t->start, t->len, &local, &local_len, &domain, &domain_len);
		}
		break;
	}
	case LUA_TTABLE:
		/* Both stay on the stack until we return */
		lua_pushliteral(L, "user");
		lua_rawget(L, 1);
		if (lua_type(L, -1) == LUA_TSTRING) {
			local = lua_tolstring(L, -1, &local_len);
		}

		lua_pushliteral(L, "domain");
		lua_rawget(L, 1);
		if (lua_type(L, -1) == LUA_TSTRING) {
			domain = lua_tolstring(L, -1, &domain_len);
		}
		break;
	default:
		break;
	}

	lua_mailbox_canon_get_opts(L, 2, &opts, &ctx);

	if (local_len == 0) {
		lua_pushnil(L);

		return 1;
	}

	for (unsigned int grown = 0;; grown++) {
		st = rspamd_mailbox_canon_buf(local, local_len, domain, domain_len,
									  &opts, buf, buflen, &res);

		if (st != RSPAMD_MAILBOX_CANON_NO_SPACE || ctx.fold_failed ||
			grown >= LUA_MAILBOX_CANON_MAX_GROW) {
			break;
		}

		g_free(heap);
		buflen = res.needed;
		heap = g_malloc(buflen);
		buf = heap;
	}

	if (ctx.fold_failed) {
		g_free(heap);

		return lua_error(L);
	}

	if (st != RSPAMD_MAILBOX_CANON_OK) {
		g_free(heap);
		lua_pushnil(L);

		return 1;
	}

	lua_pushlstring(L, res.canon, res.canon_len);

	if (res.flags & RSPAMD_MAILBOX_CANON_TAG_STRIPPED) {
		const char *tag;
		gsize tag_len, pos = 0;
		int ntags = 0;

		lua_createtable(L, 1, 0);

		while (rspamd_mailbox_next_tag(res.tags, res.tags_len, opts.tag_delimiters,
									   &pos, &tag, &tag_len)) {
			lua_pushlstring(L, tag, tag_len);
			lua_rawseti(L, -2, ++ntags);
		}
	}
	else {
		lua_pushnil(L);
	}

	lua_pushlstring(L, res.local, res.local_len);
	lua_pushlstring(L, res.domain, res.domain_len);
	lua_pushboolean(L, res.flags != 0);
	g_free(heap);

	return 5;
}

static int
lua_util_mailbox_canonical_domain(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_mailbox_canon_opts opts;
	struct lua_mailbox_canon_ctx ctx;
	enum rspamd_mailbox_canon_status st;
	const char *domain, *out = NULL;
	gsize len, outlen = 0, buflen = LUA_MAILBOX_CANON_BUFLEN;
	unsigned int flags = 0;
	char sbuf[LUA_MAILBOX_CANON_BUFLEN], *buf = sbuf, *heap = NULL;

	lua_settop(L, 2);
	lua_mailbox_canon_get_opts(L, 2, &opts, &ctx);

	if (lua_type(L, 1) != LUA_TSTRING) {
		lua_pushnil(L);

		return 1;
	}

	domain = lua_tolstring(L, 1, &len);

	for (unsigned int grown = 0;; grown++) {
		st = rspamd_mailbox_canon_domain_buf(domain, len, &opts, buf, buflen,
											 &out, &outlen, &flags);

		if (st != RSPAMD_MAILBOX_CANON_NO_SPACE || ctx.fold_failed ||
			grown >= LUA_MAILBOX_CANON_MAX_GROW) {
			break;
		}

		g_free(heap);
		buflen = outlen;
		heap = g_malloc(buflen);
		buf = heap;
	}

	if (ctx.fold_failed) {
		g_free(heap);

		return lua_error(L);
	}

	if (st != RSPAMD_MAILBOX_CANON_OK) {
		g_free(heap);
		lua_pushnil(L);

		return 1;
	}

	lua_pushlstring(L, out, outlen);
	lua_pushboolean(L, (flags & RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED) != 0);
	g_free(heap);

	return 2;
}


static int
lua_load_util(lua_State *L)
{
	lua_newtable(L);
	luaL_register(L, NULL, utillib_f);

	return 1;
}

static int
lua_load_int64(lua_State *L)
{
	lua_newtable(L);
	luaL_register(L, NULL, int64lib_f);

	return 1;
}


void luaopen_util(lua_State *L)
{
	rspamd_lua_new_class(L, rspamd_ev_base_classname, ev_baselib_m);
	lua_pop(L, 1);
	rspamd_lua_new_class(L, rspamd_int64_classname, int64lib_m);
	lua_pop(L, 1);
	rspamd_lua_add_preload(L, "rspamd_util", lua_load_util);
	rspamd_lua_add_preload(L, "rspamd_int64", lua_load_int64);
}

static int
lua_int64_tostring(lua_State *L)
{
	int64_t n = lua_check_int64(L, 1);
	char buf[32];
	bool is_signed = false;

	if (lua_isboolean(L, 2)) {
		is_signed = lua_toboolean(L, 2);
	}

	if (is_signed) {
		rspamd_snprintf(buf, sizeof(buf), "%L", n);
	}
	else {
		rspamd_snprintf(buf, sizeof(buf), "%uL", n);
	}
	lua_pushstring(L, buf);

	return 1;
}

static int
lua_int64_fromstring(lua_State *L)
{
	struct rspamd_lua_text *t = lua_check_text_or_string(L, 1);

	if (t && t->len > 0) {
		uint64_t u64;
		const char *p = t->start;
		gsize len = t->len;
		bool neg = false;

		/*
		 * We use complicated negation to allow both signed and unsinged values to
		 * fit into result.
		 * So we read int64 as unsigned and copy it to signed number.
		 * If we wanted u64 this allows to have the same memory representation of
		 * signed and unsigned.
		 * If we wanted signed i64 we still can use -1000500 and it will be parsed
		 * properly
		 */
		if (*p == '-') {
			neg = true;
			p++;
			len--;
		}
		if (!rspamd_strtou64(p, len, &u64)) {
			lua_pushnil(L);
			lua_pushstring(L, "invalid number");
			return 2;
		}

		int64_t *i64_p = lua_newuserdata(L, sizeof(int64_t));
		rspamd_lua_setclass(L, rspamd_int64_classname, -1);
		memcpy(i64_p, &u64, sizeof(u64));

		if (neg) {
			*i64_p = -(*i64_p);
		}
	}
	else {
	}

	return 1;
}

static int
lua_int64_tonumber(lua_State *L)
{
	int64_t n = lua_check_int64(L, 1);
	double d;

	d = n;
	lua_pushinteger(L, d);

	return 1;
}

static int
lua_int64_hex(lua_State *L)
{
	int64_t n = lua_check_int64(L, 1);
	char buf[32];

	rspamd_snprintf(buf, sizeof(buf), "%XL", n);
	lua_pushstring(L, buf);

	return 1;
}

static int
lua_ev_base_loop(lua_State *L)
{
	int flags = 0;
	struct ev_loop *ev_base;

	ev_base = lua_check_ev_base(L, 1);
	if (lua_isnumber(L, 2)) {
		flags = lua_tointeger(L, 2);
	}

	int ret = ev_run(ev_base, flags);
	lua_pushinteger(L, ret);

	return 1;
}

static int
lua_ev_base_update_time(lua_State *L)
{
	struct ev_loop *ev_base;

	ev_base = lua_check_ev_base(L, 1);
	ev_now_update_if_cheap(ev_base);

	lua_pushnumber(L, ev_time());

	return 1;
}

static int
lua_ev_base_timestamp(lua_State *L)
{
	struct ev_loop *ev_base;

	ev_base = lua_check_ev_base(L, 1);
	lua_pushnumber(L, ev_now(ev_base));

	return 1;
}

static int
lua_ev_base_pending_events(lua_State *L)
{
	struct ev_loop *ev_base;

	ev_base = lua_check_ev_base(L, 1);
	lua_pushnumber(L, ev_pending_count(ev_base));

	return 1;
}

struct rspamd_ev_base_cbdata {
	lua_State *L;
	struct rspamd_config *cfg;
	int cbref;
	ev_timer ev;
};

static void
lua_ev_base_cb(struct ev_loop *loop, struct ev_timer *t, int events)
{
	struct rspamd_ev_base_cbdata *cbdata = (struct rspamd_ev_base_cbdata *) t->data;
	struct lua_callback_state cbs;
	gboolean pooled = FALSE;
	lua_State *L;
	bool schedule_more = false;

	/*
	 * Not the state that has added the timer if it can be avoided: that one
	 * can be a pooled thread which is a suspended coroutine of somebody else
	 * by now, and a call on it would break that coroutine
	 */
	if (cbdata->cfg && cbdata->cfg->lua_thread_pool) {
		lua_thread_pool_prepare_callback(cbdata->cfg->lua_thread_pool, &cbs);
		L = cbs.L;
		pooled = TRUE;
	}
	else {
		L = cbdata->L;
	}

	lua_pushcfunction(L, &rspamd_lua_traceback);
	int err_idx = lua_gettop(L);
	lua_rawgeti(L, LUA_REGISTRYINDEX, cbdata->cbref);

	if (lua_pcall(L, 0, 1, err_idx) != 0) {
		msg_err("call to periodic "
				"script failed: %s",
				lua_tostring(L, -1));
	}
	else {
		if (lua_isnumber(L, -1)) {
			schedule_more = true;
			ev_timer_set(&cbdata->ev, lua_tonumber(L, -1), 0.0);
		}
	}

	/* Drop the traceback handler and the result/error message */
	lua_settop(L, err_idx - 1);

	if (pooled) {
		lua_thread_pool_restore_callback(&cbs);
	}

	if (schedule_more) {
		/*
		 * The timer is a one shot one and it has been stopped before this
		 * callback: ev_timer_again does nothing for a timer without repeat
		 * that is not active, so it has to be started
		 */
		ev_timer_start(loop, t);
	}
	else {
		/* Cleanup */
		ev_timer_stop(loop, t);
		luaL_unref(cbdata->cfg ? cbdata->cfg->lua_state : cbdata->L,
				   LUA_REGISTRYINDEX, cbdata->cbref);
		g_free(cbdata);
	}
}

static int
lua_ev_base_add_timer(lua_State *L)
{
	struct ev_loop *ev_base;

	ev_base = lua_check_ev_base(L, 1);
	if (!lua_isfunction(L, 3)) {
		return luaL_error(L, "invalid arguments: callback expected");
	}

	if (!lua_isnumber(L, 2)) {
		return luaL_error(L, "invalid arguments: timeout expected");
	}

	struct rspamd_ev_base_cbdata *cbdata = g_malloc0(sizeof(*cbdata));
	cbdata->L = L;

	/* The config gives the thread pool to run the callback on */
	lua_getglobal(L, "rspamd_config");
	if (lua_type(L, -1) == LUA_TUSERDATA) {
		struct rspamd_config **pcfg = rspamd_lua_check_udata_maybe(L, -1, rspamd_config_classname);

		if (pcfg) {
			cbdata->cfg = *pcfg;
		}
	}
	lua_pop(L, 1);

	lua_pushvalue(L, 3);
	cbdata->ev.data = cbdata;
	cbdata->cbref = luaL_ref(L, LUA_REGISTRYINDEX);

	ev_timer_init(&cbdata->ev, lua_ev_base_cb, lua_tonumber(L, 2), 0.0);
	ev_timer_start(ev_base, &cbdata->ev);

	return 0;
}

struct rspamd_ev_base_sleep_cbdata {
	lua_State *L;
	/* Gives the thread pool to run the callback on (async mode) */
	struct rspamd_config *cfg;
	int cbref;
	struct thread_entry *thread;
	guint64 thread_generation;
	struct rspamd_async_session *session;
	struct ev_loop *event_loop;
	/* Sync sleep of a task coroutine: the symbol that waits for it */
	struct rspamd_task *task;
	struct rspamd_symcache_dynamic_item *item;
	/* The coroutine has been woken up */
	gboolean resumed;
	/* The timer callback is resuming the coroutine and frees cbdata itself */
	gboolean resuming;
	/* The session event is gone */
	gboolean finalised;
	ev_timer ev;
};

/* Dummy finalizer for sleep session events - the timer handles cleanup */
static void
lua_ev_base_sleep_session_fin(gpointer ud)
{
	/* Nothing to do - timer callback handles everything */
}

/*
 * Wakes up the coroutine of a task-bound sync sleep. The caller keeps cbdata
 * alive: the resumed code can finish the task session.
 */
static void
lua_ev_base_sleep_task_wakeup(struct rspamd_ev_base_sleep_cbdata *cbdata,
							  gboolean interrupted)
{
	struct thread_entry *thread = cbdata->thread;

	cbdata->resumed = TRUE;

	if (thread->state != LUA_THREAD_DEAD) {
		lua_State *L = thread->lua_state;
		int top = lua_gettop(L), nres = 0;

		if (interrupted) {
			/* Lets a waiting loop stop: no further sleep is possible */
			lua_pushboolean(L, false);
			lua_pushliteral(L, "task is finishing");
			nres = 2;
		}

		if (!lua_thread_resume_checked(thread, cbdata->thread_generation, nres)) {
			/* Not our coroutine any more: leave its stack as it was */
			lua_settop(L, top);
		}
	}
}

static void
lua_ev_base_sleep_task_free(struct rspamd_ev_base_sleep_cbdata *cbdata)
{
	/* Balances the retain taken when the coroutine went to sleep */
	lua_thread_pool_release_entry(cbdata->thread);
	g_free(cbdata);
}

/*
 * Sync sleep of a task coroutine. The event belongs to the task session, so
 * this is called exactly once, while the task is alive:
 * - by rspamd_session_remove_event() after the timer has fired and the
 *   coroutine has been resumed;
 * - by the session cleanup (task timeout, task destruction) otherwise: the
 *   coroutine wakes up early, as it does for any other request cancelled by
 *   the cleanup.
 */
static void
lua_ev_base_sleep_task_fin(gpointer ud)
{
	struct rspamd_ev_base_sleep_cbdata *cbdata =
		(struct rspamd_ev_base_sleep_cbdata *) ud;

	ev_timer_stop(cbdata->event_loop, &cbdata->ev);

	if (!cbdata->resumed) {
		lua_ev_base_sleep_task_wakeup(cbdata, TRUE);
	}

	if (cbdata->item) {
		rspamd_symcache_item_async_dec_check(cbdata->task, cbdata->item, "lua sleep");
	}

	if (cbdata->resuming) {
		/* Called from the inside of the timer callback, which goes on with cbdata */
		cbdata->finalised = TRUE;
	}
	else {
		lua_ev_base_sleep_task_free(cbdata);
	}
}

static void
lua_ev_base_sleep_task_cb(struct ev_loop *loop, struct ev_timer *t, int events)
{
	struct rspamd_ev_base_sleep_cbdata *cbdata =
		(struct rspamd_ev_base_sleep_cbdata *) t->data;

	ev_timer_stop(loop, t);
	/*
	 * The session cleanup stops the timer before the task is freed, so both
	 * are alive here. The event is removed after the coroutine has stopped:
	 * it holds the task while that code runs, whatever other events the code
	 * removes itself.
	 */
	cbdata->resuming = TRUE;
	lua_ev_base_sleep_task_wakeup(cbdata, FALSE);
	cbdata->resuming = FALSE;

	if (cbdata->finalised) {
		/* The session has been cleaned up by the resumed code: no event, maybe no task */
		lua_ev_base_sleep_task_free(cbdata);
	}
	else {
		rspamd_session_remove_event(cbdata->session, lua_ev_base_sleep_task_fin,
									cbdata);
	}
}

static void
lua_ev_base_sleep_cb(struct ev_loop *loop, struct ev_timer *t, int events)
{
	struct rspamd_ev_base_sleep_cbdata *cbdata =
		(struct rspamd_ev_base_sleep_cbdata *) t->data;

	ev_timer_stop(loop, t);

	/* Remove session event if we registered one */
	if (cbdata->session) {
		rspamd_session_remove_event(cbdata->session,
									lua_ev_base_sleep_session_fin, cbdata);
	}

	if (cbdata->cbref != -1) {
		/* Async mode: call the callback */
		struct lua_callback_state cbs;
		gboolean pooled = FALSE;
		lua_State *L;

		/*
		 * Not the state that has called sleep() if it can be avoided: that one
		 * can be a pooled thread which is terminated or is a suspended
		 * coroutine of somebody else by now
		 */
		if (cbdata->cfg && cbdata->cfg->lua_thread_pool) {
			lua_thread_pool_prepare_callback(cbdata->cfg->lua_thread_pool, &cbs);
			L = cbs.L;
			pooled = TRUE;
		}
		else {
			L = cbdata->L;
		}

		lua_pushcfunction(L, &rspamd_lua_traceback);
		int err_idx = lua_gettop(L);
		lua_rawgeti(L, LUA_REGISTRYINDEX, cbdata->cbref);

		if (lua_pcall(L, 0, 0, err_idx) != 0) {
			msg_err("call to sleep callback failed: %s", lua_tostring(L, -1));
		}

		lua_settop(L, err_idx - 1);

		if (pooled) {
			lua_thread_pool_restore_callback(&cbs);
		}

		luaL_unref(cbdata->cfg ? cbdata->cfg->lua_state : cbdata->L,
				   LUA_REGISTRYINDEX, cbdata->cbref);
	}
	else if (cbdata->thread) {
		/*
		 * Sync mode: resume the coroutine. The resume is refused if its task
		 * has been destroyed meanwhile; nothing below touches the task.
		 */
		lua_thread_resume_checked(cbdata->thread, cbdata->thread_generation, 0);
	}

	if (cbdata->thread) {
		/* Balances the retain taken when the coroutine went to sleep */
		lua_thread_pool_release_entry(cbdata->thread);
		cbdata->thread = NULL;
	}

	g_free(cbdata);
}

/***
 * @method ev_base:sleep(time[, callback])
 * Sleep for the specified time. If callback is provided, it's called asynchronously
 * after the timeout. If no callback, this yields the current coroutine and resumes
 * it after the timeout (synchronous mode). The synchronous mode needs a coroutine
 * that can yield (a symbol registered with `flags = 'coro'`); it raises an error
 * anywhere else, e.g. in an async callback.
 * A synchronous sleep of a task coroutine holds the task. If the task is finished
 * meanwhile (timeout, the client has gone), the sleep ends early.
 * @param {number} time timeout in seconds
 * @param {function} callback optional callback for async mode
 * @return nothing; `false` and an error message if a synchronous sleep has been
 * interrupted as its task is being finished (no further sleep is possible then)
 */
/* Helper to get rspamadm_session from Lua globals if available */
static struct rspamd_async_session *
lua_get_rspamadm_session(lua_State *L)
{
	struct rspamd_async_session *session = NULL;

	lua_getglobal(L, "rspamadm_session");

	if (lua_type(L, -1) == LUA_TUSERDATA) {
		void *ud = rspamd_lua_check_udata_maybe(L, -1, rspamd_session_classname);
		if (ud) {
			session = *((struct rspamd_async_session **) ud);
		}
	}

	lua_pop(L, 1);
	return session;
}

static int
lua_ev_base_sleep(lua_State *L)
{
	struct ev_loop *ev_base;

	ev_base = lua_check_ev_base(L, 1);

	if (!lua_isnumber(L, 2)) {
		return luaL_error(L, "invalid arguments: timeout expected");
	}

	double timeout = lua_tonumber(L, 2);

	struct rspamd_ev_base_sleep_cbdata *cbdata = g_malloc0(sizeof(*cbdata));
	cbdata->L = L;
	cbdata->ev.data = cbdata;
	cbdata->cbref = -1;
	cbdata->thread = NULL;
	cbdata->session = NULL;

	/* Try to get rspamadm_session for session event tracking */
	struct rspamd_async_session *session = lua_get_rspamadm_session(L);
	/* The config gives the thread pool: to run the callback on or to yield */
	struct rspamd_config *cfg = NULL;

	lua_getglobal(L, "rspamd_config");

	if (lua_type(L, -1) == LUA_TUSERDATA) {
		/* Must not raise: cbdata would leak */
		struct rspamd_config **pcfg = rspamd_lua_check_udata_maybe(L, -1,
																   rspamd_config_classname);

		if (pcfg) {
			cfg = *pcfg;
		}
	}

	lua_pop(L, 1);
	cbdata->cfg = cfg;

	if (lua_isfunction(L, 3)) {
		/* Async mode with callback */
		lua_pushvalue(L, 3);
		cbdata->cbref = luaL_ref(L, LUA_REGISTRYINDEX);

		/* Register session event if available so wait_session_events waits for us */
		if (session) {
			cbdata->session = session;
			rspamd_session_add_event(session,
									 lua_ev_base_sleep_session_fin, cbdata, "lua sleep");
		}

		ev_timer_init(&cbdata->ev, lua_ev_base_sleep_cb, timeout, 0.0);
		ev_timer_start(ev_base, &cbdata->ev);

		return 0;
	}
	else {
		/* Sync mode using coroutines */
		struct thread_entry *thread;

		if (cfg == NULL || cfg->lua_thread_pool == NULL) {
			/* No thread pool available, cannot do sync sleep */
			g_free(cbdata);
			return luaL_error(L, "sync sleep requires lua_thread_pool (use callback for async)");
		}

		thread = lua_thread_pool_get_yieldable_entry(cfg->lua_thread_pool, L);

		if (thread == NULL) {
			g_free(cbdata);
			return luaL_error(L, "ev_base:sleep() without a callback must be called "
								 "from a coroutine that can yield (a symbol registered "
								 "with flags = 'coro', not an async callback)");
		}

		if (session == NULL && thread->task != NULL && thread->task->s != NULL) {
			/*
			 * Bind the sleep to the task: the task waits for it, and its session
			 * cleanup wakes the coroutine up before the task is freed
			 */
			if (rspamd_session_add_event(thread->task->s,
										 lua_ev_base_sleep_task_fin, cbdata,
										 "lua sleep") == NULL) {
				/*
				 * The task is being finished; failing here also stops a retry
				 * loop that would otherwise spin without ever sleeping
				 */
				g_free(cbdata);
				return luaL_error(L, "ev_base:sleep(): the task session is terminating");
			}

			cbdata->session = thread->task->s;
			cbdata->event_loop = ev_base;
			cbdata->task = thread->task;
			/*
			 * Accounted to the symbol like any other request of the coroutine,
			 * so the symcache does not take the sleep for a slow synchronous rule
			 */
			cbdata->item = rspamd_symcache_get_cur_item(thread->task);

			if (cbdata->item) {
				rspamd_symcache_item_async_inc(thread->task, cbdata->item, "lua sleep");
			}

			ev_timer_init(&cbdata->ev, lua_ev_base_sleep_task_cb, timeout, 0.0);
		}
		else {
			/* Register session event if available so wait_session_events waits for us */
			if (session) {
				cbdata->session = session;
				rspamd_session_add_event(session,
										 lua_ev_base_sleep_session_fin, cbdata, "lua sleep");
			}

			ev_timer_init(&cbdata->ev, lua_ev_base_sleep_cb, timeout, 0.0);
		}

		cbdata->thread = thread;
		cbdata->thread_generation = thread->generation;
		/* Held until the coroutine is resumed (or the resume is refused) */
		lua_thread_pool_retain_entry(thread);
		ev_timer_start(ev_base, &cbdata->ev);

		return lua_thread_yield(thread, 0);
	}
}
