# Controller worker setup
# Please don't modify this file as your changes might be overwritten with
# the next update.
#
# You can modify 'local.d/worker-controller.inc' to add and merge
# parameters defined inside this section
#
# You can modify 'override.d/worker-controller.inc' to strictly override all
# parameters defined inside this section
#
# See https://rspamd.com/doc/faq.html#what-are-the-locald-and-overrided-directories
# for details
# Module documentation: https://rspamd.com/doc/workers/controller.html

count = 1;
# With `enable_password` set, this one is for reading and scanning only. A scan
# has its usual effects then (history, statistics, autolearning, greylisting,
# ratelimits, replies), but it does not sign, train or read files of the server.
password = "q1";
# Addresses that get full access without a password. If a proxy sends
# X-Forwarded-For or X-Real-IP, the address of the client must be listed too.
# Any page that is open in a browser at such an address can send requests, so a
# browser gets this access only on a page of the controller itself, that is
# opened by an IP address, as localhost, by the hostname of this machine, by a
# name from `allowed_origins` or `neighbours`, or over https. Others are asked
# for the password. A proxy must not change the Host header, as nginx does by
# default (use `proxy_set_header Host $http_host;`).
# Programs (rspamc, curl, monitoring, scripts) are not checked for that, unless
# they send Origin or Accept-Language as browsers do: such a program should send
# the Password header. Commands that change data need POST (curl -X POST) if
# there is no Password header.
secure_ip = "127.0.0.1";
secure_ip = "::1";
static_dir = "${WWWDIR}";

# Other names and sites for browsers that use the access without a password:
# "rspamd.example.com" - a name of this server, with any port;
# "https://panel.example.com" or "http://panel.example.com:8080" - a site whose
# pages may use this controller, for example the web interface of another node;
# "*" - no checks at all, so any page can use this access (not recommended).
# If this option is set, only the listed sites and `neighbours` can read replies
# from their pages: in a cluster set it on every node, with the address where
# the web interface is opened.
# allowed_origins = ["rspamd.example.com", "https://panel.example.com"];

# Sites that may show the web interface in a frame. The controller itself always
# can, others cannot by default.
# frame_ancestors = ["https://panel.example.com"];

# Replaces the whole Content-Security-Policy of the web interface, for example
# for a customised `static_dir`. With an empty string there is no policy and no
# X-Frame-Options, so any site can show the interface in a frame.
# content_security_policy = "";

# Allow client-named message sources: the `File`/`Path`/`Shm`/`Shm-Offset`/
# `Shm-Length` headers and the v3 `file`/`shm`/`shm_offset`/`shm_length`
# metadata keys, which make rspamd read a path or map a shared memory object
# chosen by the client. TCP listeners only: unix sockets always permit these
# inputs, since filesystem permissions control access there.
# Only real request headers are honoured: the same names given as query
# arguments are refused.
# The `/lua` and `/plugins/...` endpoints never take them over TCP.
# Do not enable on a listener reachable from untrusted networks. Neither
# `password`/`enable_password`, nor a `secure_ip` match, nor an encrypted
# connection authorizes this capability: it is a separate one.
# `true` here for backwards compatibility; it becomes `false` by default in the
# next major release.
allow_file_and_shm_inputs = true;

# Upper bound on concurrent connections served by a controller process.
# 0 (the default) means unlimited; a finite value bounds concurrency.
# max_connections = 0;
