# Librspamd-util
SET(LIBRSPAMDUTILSRC
				${CMAKE_CURRENT_SOURCE_DIR}/addr.c
				${CMAKE_CURRENT_SOURCE_DIR}/compression.c
				${CMAKE_CURRENT_SOURCE_DIR}/libev_helper.c
				${CMAKE_CURRENT_SOURCE_DIR}/expression.c
				${CMAKE_CURRENT_SOURCE_DIR}/fstring.c
				${CMAKE_CURRENT_SOURCE_DIR}/fpconv_format.c
				${CMAKE_CURRENT_SOURCE_DIR}/hash.c
				${CMAKE_CURRENT_SOURCE_DIR}/mem_pool.c
				${CMAKE_CURRENT_SOURCE_DIR}/printf.c
				${CMAKE_CURRENT_SOURCE_DIR}/radix.c
				${CMAKE_CURRENT_SOURCE_DIR}/radix_iplist.cxx
				${CMAKE_CURRENT_SOURCE_DIR}/regexp.c
				${CMAKE_CURRENT_SOURCE_DIR}/rrd.c
				${CMAKE_CURRENT_SOURCE_DIR}/shingles.c
				${CMAKE_CURRENT_SOURCE_DIR}/shingles_html.cxx
				${CMAKE_CURRENT_SOURCE_DIR}/sqlite_utils.c
				${CMAKE_CURRENT_SOURCE_DIR}/str_util.c
				${CMAKE_CURRENT_SOURCE_DIR}/upstream.c
				${CMAKE_CURRENT_SOURCE_DIR}/util.c
				${CMAKE_CURRENT_SOURCE_DIR}/multipattern.c
				${CMAKE_CURRENT_SOURCE_DIR}/cxx/ip_prefix.cxx
				${CMAKE_CURRENT_SOURCE_DIR}/cxx/utf8_util.cxx
		${CMAKE_CURRENT_SOURCE_DIR}/cxx/header_fold.cxx
		${CMAKE_CURRENT_SOURCE_DIR}/cxx/path_normalize.cxx
		${CMAKE_CURRENT_SOURCE_DIR}/cxx/regexp_escape.cxx
		${CMAKE_CURRENT_SOURCE_DIR}/cxx/smtputf8_syntax.cxx
		${CMAKE_CURRENT_SOURCE_DIR}/cxx/rspamd-simdutf.cxx
		${CMAKE_CURRENT_SOURCE_DIR}/cxx/util_tests.cxx
		${CMAKE_CURRENT_SOURCE_DIR}/cxx/file_util.cxx)
# Rspamdutil
SET(RSPAMD_UTIL ${LIBRSPAMDUTILSRC} PARENT_SCOPE)