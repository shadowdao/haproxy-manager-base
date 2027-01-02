#web
frontend web
    bind 0.0.0.0:80
    # crt can now be a path, so it will load all .pem files in the path
    bind 0.0.0.0:443 ssl crt {{ crt_path }} alpn h2,http/1.1

    # HTTP/3 over QUIC (UDP/443). Same cert path as the TCP listener above.
    # The Debian haproxy package is built +QUIC (QUIC_OPENSSL_COMPAT), so this
    # is config-only — no source build. Requires UDP/443 published on the
    # container (`-p 443:443/udp`) and open at the host firewall. `h3` is the
    # only ALPN QUIC negotiates; h2/http1 stay on the TCP bind above. Sharing
    # the frontend means all the real-IP, rate-limit, IP-block and Coraza
    # rules below apply identically to H3 traffic.
{%- if not http3_disabled %}
    bind quic4@0.0.0.0:443 ssl crt {{ crt_path }} alpn h3
{%- endif %}

    # Advertise H3 so browsers upgrade their existing TCP (h2) connection to
    # QUIC on the next request. `ma` is how long (seconds) the client may
    # cache the advertisement. http-after-response applies it to every
    # response, including haproxy-generated ones (blocks, default page).
{%- if http3_disabled %}
    http-after-response set-header alt-svc "clear"
{%- else %}
    http-after-response set-header alt-svc "h3=\":443\"; ma=86400"
{%- endif %}

    # Capture Host header so it appears in httplog output (in %hr field).
    # ORDER IS LOAD-BEARING: this is capture slot 0, referenced by the
    # access log-format below as %[capture.req.hdr(0)].
    http-request capture req.hdr(Host) len 64

    # Capture slot 1 = User-Agent. Incident response needs it to tell a
    # scanner from a browser, and it is not in `option httplog` output.
    # Any new capture MUST be appended AFTER this line, never inserted
    # above it, or the slot indices in the log-format silently shift and
    # the access log starts attributing the wrong string to the wrong field.
    # req.fhdr(), NOT req.hdr(): req.hdr() treats the header as a comma-
    # separated list and returns only the LAST element. Real User-Agent strings
    # contain commas -- "Mozilla/5.0 (Windows NT 10.0; Win64; x64)
    # AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    # captured with req.hdr() logs as just "like Gecko) Chrome/131.0.0.0
    # Safari/537.36", silently losing the platform half -- which is exactly the
    # half you need to tell a spoofed crawler from a real browser.
    # Observed in production on whp01 before this was corrected.
    http-request capture req.fhdr(User-Agent) len 200

    # --- Access logging -----------------------------------------------------
    # Scoped to THIS frontend on purpose: it references capture slots and
    # var(txn.real_ip), which only exist here. Putting it in `defaults` would
    # apply it to the stats frontend and every backend too, where those
    # samples are undefined.
    #
    # `log-format` overrides `option httplog` for this proxy (haproxy emits a
    # harmless warning saying so). The first 16 fields are byte-identical to
    # the 3.0 httplog default, so anything that already parses httplog keeps
    # working; the `key=value` tail is additive.
    #
    # Why the default httplog is not enough for incident response:
    #   %ci  is the PROXY's address for Cloudflare-fronted sites, not the
    #        visitor. The real client is var(txn.real_ip), resolved further
    #        down from CF-Connecting-IP / X-Real-IP / X-Forwarded-For and only
    #        honoured from trusted proxies. BOTH are logged: cip= is who to
    #        rate-limit or block, %ci is which edge it arrived through.
    #   %ID  is NOT included by `option httplog` (verified against
    #        haproxy 3.0.11). Without it the documented support workflow
    #        -- X-Request-Reference -> access log -> coraza audit.log -> rule_id
    #        -- cannot be completed. id= is what makes that join possible.
    #   host=/ua= identify the vhost and client; %ST/%B/%tsc give status,
    #        bytes and the termination state that distinguishes a rate-limit
    #        deny (PR--) from a tarpit (PT--) from a normal close.
    #   wafb=/wafe= WAF body coverage: wafb is complete|partial|- (did Coraza
    #        get the whole request body, see the Coraza block below), or skip
    #        (static file, not sent to Coraza: HAPROXY_CORAZA_SKIP_STATIC);
    #        wafe is var(txn.coraza.error), set when the SPOE call failed or
    #        timed out and the request went through UNINSPECTED (fail-open).
    #        Both are "-" when the WAF is off or the request had no body.
    #   wrule=/wrules=/wscore= WHY Coraza acted, without opening audit.log:
    #        wrule is the interrupting rule (949110 for anomaly blocks),
    #        wrules every matched CRS attack rule (e.g. 920440,949110),
    #        wscore the inbound anomaly score. Set by coraza-spoa via the
    #        exportRuleIDs SPOE arg (hap_coraza_spoe_engine.tpl). All "-"
    #        when the WAF is off; wrule is "-" unless Coraza interrupted.
    log-format "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r cip=%[var(txn.real_ip)] id=%ID host=%[capture.req.hdr(0)] ua=%[capture.req.hdr(1)] sni=%[ssl_fc_sni] hv=%[fc_http_major] wafb=%[var(txn.waf_body)] wafe=%[var(txn.coraza.error)] wrule=%[var(txn.coraza.ruleid)] wrules=%[var(txn.coraza.rule_ids)] wscore=%[var(txn.coraza.anomaly_score)]{% if waf_learn_map %} learn=%[var(txn.learn_log)]{% endif %}"

{%- if panel_app %}
    # Panel app route: how much of the buffer the request line and headers take,
    # measured BEFORE anything below rewrites the URL or deletes a header (the
    # bytes received are what filled the buffer; the method, any token of any
    # length, is part of them). Used by the completeness check for bodies
    # without a Content-Length, further down.
    acl panel_app_raw_host req.hdr(host),field(1,:),lower -m str {{ panel_app.host }}
    http-request set-var(txn.panel_url) url,length if panel_app_raw_host
    http-request set-var(txn.panel_meth) method,length if panel_app_raw_host
    http-request set-var(txn.panel_head) req.hdrs,length,add(txn.panel_url),add(txn.panel_meth) if panel_app_raw_host
{%- endif %}

{%- if coraza_spoe_backend %}
    # WAF: size of the request head AS RECEIVED, which is what filled the
    # buffer. Measure before anything rewrites the URL or deletes a header.
    http-request set-var(txn.waf_url_len) url,length
    http-request set-var(txn.waf_meth_len) method,length
    http-request set-var(txn.waf_head_len) req.hdrs,length,add(txn.waf_url_len),add(txn.waf_meth_len)
{%- endif %}

    # --- URI normalisation (MUST be the first path-touching block here) ---
    # Every path-based control in this frontend (the ACME health-check bypass,
    # wp-login, xmlrpc, the wp-json/batch virtual patch, the wp-admin gate, the
    # blocked-IP and suspension set-path rules, and everything Coraza inspects)
    # matched the RAW request-target while the backend NORMALISED and DECODED
    # it before resolving a file. Every gap between those two behaviours is a
    # bypass, and each one had to be patched individually. Five were found in
    # the wp-admin gate alone, all the same class:
    #
    #   //wp-admin/plugins.php            raw path starts "//" -> the safe-path
    #                                     guard failed -> request fell through
    #                                     ungated, backend served it
    #   /wp-admin/css/../plugins.php      matched the css/js/images asset
    #                                     bypass; backend resolved ".." and
    #                                     booted plugins.php
    #   /wp-admin/js/%2e%2e/plugins.php   same, with the ".." percent-encoded
    #   /wp%2Dadmin/plugins.php           "wp-admin" spelled with %2D never
    #                                     matched any wp-admin ACL at all
    #   /wp-admin%2Fplugins.php           encoded separator; see the dedicated
    #                                     rule in the wp-admin gate below
    #
    # Rather than keep bolting a counter-pattern onto each rule, normalise the
    # URI once, here, so every rule below matches the SAME string the backend
    # will resolve. HAProxy rewrites the request-target in place, so the
    # backend receives the normalised form too.
    #
    # ORDER IS LOAD-BEARING and was determined empirically against real
    # haproxy 3.0.11, not from the docs. The decoders must run BEFORE the path
    # walkers: with the reverse order, /wp-admin/js/%2e%2e/plugins.php ends up
    # as /wp-admin/js/../plugins.php -- decoded, but the ".." left unresolved,
    # because path-strip-dotdot had already run by the time the "%2e%2e"
    # became "..". Verified both directions side by side.
    #
    #   percent-to-uppercase       %2f -> %2F. Canonicalises the spelling of
    #                              whatever stays encoded, so downstream rules
    #                              need one case of each escape, not two.
    #   percent-decode-unreserved  Decodes ONLY RFC 3986 unreserved chars
    #                              (A-Za-z0-9-._~). This is what turns %2e%2e
    #                              into .. and wp%2Dadmin into wp-admin.
    #                              Reserved escapes are deliberately left
    #                              alone -- %2F in particular, which is why
    #                              the wp-admin gate needs its own encoded-
    #                              slash rule (see below).
    #   path-merge-slashes         //x -> /x. Also removes the entire class of
    #                              "leading // defeats an anchored regex".
    #   path-strip-dot             /a/./b -> /a/b.
    #   path-strip-dotdot full     /a/b/../c -> /a/c. "full" additionally
    #                              resolves ".." segments that would climb
    #                              above the root (/../../wp-admin/x.php ->
    #                              /wp-admin/x.php); without "full" HAProxy
    #                              leaves those in place and the vector
    #                              survives -- measured, both forms tested.
    #
    # DELIBERATELY NOT ENABLED: query-sort-by-name. Reordering query-string
    # parameters would silently break anything that signs or caches on the
    # exact query string (signed asset URLs, HMAC'd callbacks, CDN cache
    # keys). This is NOT because the enabled normalizers already leave the
    # query alone -- see BLAST RADIUS just below, they don't -- it is a
    # deliberate line drawn between "case-fold / decode", which RFC 3986
    # defines as no-ops, and "reorder", which is not a no-op for a caller
    # treating the query as an opaque signed string.
    #
    # BLAST RADIUS: this block applies to EVERY request for EVERY site on
    # EVERY tier, so the decoding was kept minimal on purpose -- and it is
    # NOT scoped to the path. percent-to-uppercase and percent-decode-
    # unreserved normalise the WHOLE request-target as HAProxy parses it --
    # query string included, not just the path component the ACLs below
    # match on -- and the BACKEND receives the rewritten query on the wire,
    # not just an internal haproxy view of it. Measured against real HAProxy
    # 3.0.11:
    #   /a?sig=%2babc%2fdef  -> /a?sig=%2Babc%2Fdef   (percent-hex upper-cased)
    #   /a?b=%41%42%43       -> /a?b=ABC               (unreserved chars decoded)
    #   /a?tok=%7e%2d%5f%2e  -> /a?tok=~-_.            (unreserved chars decoded)
    # Only parameter ORDER is preserved -- that guarantee is exactly why
    # query-sort-by-name above is the one normalizer in this family left
    # disabled. Per RFC 3986 both enabled rewrites are defined as the same
    # URI (case in a percent-escape, and an unreserved character vs. its
    # escape, carry no distinct meaning), but "the same URI" is not "the
    # same bytes": an application that HMACs or otherwise signs the RAW
    # query string, rather than parsing it first, could see a mutated value
    # and fail to verify an otherwise-legitimate request. Checked against
    # this fleet: no .NET backends (.NET's UrlEncode emits lowercase
    # percent-hex, which percent-to-uppercase would rewrite) and no
    # URL-in-path proxies, so there is no known victim today -- but do not
    # assume "path only" from this block; that was the actual bug in an
    # earlier draft of this comment.
    #
    # normalize-uri is EXPERIMENTAL in 3.0 and requires
    # `expose-experimental-directives` in the global section
    # (hap_header.tpl). Without it HAProxy does not start. Remove one and you
    # must remove the other.
    http-request normalize-uri percent-to-uppercase
    http-request normalize-uri percent-decode-unreserved
    http-request normalize-uri path-merge-slashes
    http-request normalize-uri path-strip-dot
    http-request normalize-uri path-strip-dotdot full

    # --- Trusted-proxy gate (MUST precede real-IP resolution below) ---
    # CF-Connecting-IP / X-Real-IP / X-Forwarded-For are client-supplied. Any
    # peer that is not a known reverse proxy gets them stripped, so the
    # set-var chain below falls through to `src` -- the real TCP peer.
    #
    # Without this, a direct client dictates txn.real_ip, and every control
    # keyed on that variable trusts the attacker's own claim: rate limiting
    # (track-sc0), the trusted-IP whitelist, the wp-login brute-force table and
    # cookie challenge, the wp-json/batch/v1 virtual patch, IP blocking, and
    # Coraza's src-ip. Spoofing a whitelisted IP bypassed all of them.
    #
    # ORDER MATTERS: these must come before the set-var lines. HAProxy applies
    # http-request rules in file order, so a strip placed afterwards would
    # validate cleanly and accomplish nothing.
    #
    # Cloudflare-fronted domains keep working: CF's edge matches
    # from_trusted_proxy, so its CF-Connecting-IP survives.
    acl from_trusted_proxy src -f /etc/haproxy/cloudflare_ips.list -f /etc/haproxy/trusted_proxies.list

    # SECRET-AUTHENTICATED UPSTREAM PROXIES (proxy_auth.map, operator data).
    # For a peer that must NOT be trusted by address alone -- typically a
    # shared hosting server forwarding one migrated site's visitors here while
    # DNS still points at it: every customer on that server can send requests
    # from the same address. Each line is "<source ip/cidr> <sha256 hex of a
    # shared secret>". A request from a listed source may set X-Real-IP (and
    # nothing else: CF-Connecting-IP / X-Forwarded-For from it are always
    # stripped below) only when it carries exactly one X-WHP-Proxy-Auth header
    # whose SHA-256 equals that source's entry. Without it, or with a wrong
    # one, the source is an ordinary client. The secret header is removed
    # before any other rule, the WAF or a backend can see it; the edge never
    # stores the secret itself.
    http-request set-var(txn.pxauth_want) src,map_ip(/etc/haproxy/proxy_auth.map)
    http-request set-var(txn.pxauth_got) req.fhdr(X-WHP-Proxy-Auth),sha2(256),hex,lower if { var(txn.pxauth_want) -m len 64 } { req.fhdr_cnt(X-WHP-Proxy-Auth) eq 1 }
    http-request del-header X-WHP-Proxy-Auth
    acl pxauth_ok var(txn.pxauth_got),strcmp(txn.pxauth_want) eq 0
    # What an authenticated proxy may put in X-Real-IP: exactly one value, a
    # parseable public address. Loopback / private / link-local means the
    # request started on the proxy host itself; it is then an ordinary client.
    acl pxauth_xri_single req.hdr_cnt(X-Real-IP) eq 1
    acl pxauth_xri_parses req.hdr_ip(X-Real-IP) -m found
    acl pxauth_xri_private req.hdr_ip(X-Real-IP) 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 ::1 fc00::/7 fe80::/10
{%- if waf_learn_map %}

    # --- WAF learn sessions (opt-in, HAPROXY_WAF_LEARN), part 1 of 4 --------
    # For at most one hour, one enrolled browser on one hostname is not stopped
    # by the anomaly score. The session id goes to Coraza in X-WHP-WAF-Learn,
    # which only this edge may set.
    http-request del-header X-WHP-WAF-Learn
    # X-WHP-Learn-Addr and X-WHP-Learn-CDN tell the enrolment page who is asking
    # (part 3). "_" counts as "-" there, so those spellings go too.
    http-request del-header ^x[-_]whp[-_]learn[-_] -m reg
    # A peer that is not trusted but sends forwarding headers is a CDN or proxy
    # this edge does not know: the address seen is not the visitor's. Note the
    # header names here, before the rules below delete them. An authenticated
    # proxy counts as trusted when its X-Real-IP is going to be used.
    http-request set-var(txn.learn_peer) bool(true) if from_trusted_proxy
    http-request set-var(txn.learn_peer) bool(true) if pxauth_ok pxauth_xri_single pxauth_xri_parses !pxauth_xri_private
    http-request set-var(txn.learn_cdn) str()
{%- for name in waf_learn_cdn_headers %}
    http-request set-var(txn.learn_cdn) var(txn.learn_cdn),concat({{ name }};) if !{ var(txn.learn_peer) -m found } { req.fhdr_cnt({{ name }}) gt 0 }
{%- endfor %}
{%- endif %}

    http-request del-header CF-Connecting-IP if !from_trusted_proxy
    http-request del-header X-Real-IP        if !from_trusted_proxy !pxauth_ok
    http-request del-header X-Real-IP        if !from_trusted_proxy !pxauth_xri_single
    http-request del-header X-Real-IP        if !from_trusted_proxy !pxauth_xri_parses
    http-request del-header X-Real-IP        if !from_trusted_proxy pxauth_xri_private
    http-request del-header X-Forwarded-For  if !from_trusted_proxy

    # Detect real client IP from proxy headers if they exist
    # Priority: CF-Connecting-IP (Cloudflare) > X-Real-IP > X-Forwarded-For > src
    acl has_cf_connecting_ip req.hdr(CF-Connecting-IP) -m found
    acl has_x_real_ip req.hdr(X-Real-IP) -m found
    acl has_x_forwarded_for req.hdr(X-Forwarded-For) -m found

    # Set the real IP based on available headers. Use hdr_ip (not hdr) so the
    # variable is typed as IP — required by the Coraza SPOE arg `src-ip` which
    # decodes binary IP bytes (passing a string IP panics the SPOA goroutine).
    # `hdr_ip(X-Forwarded-For,1)` extracts the FIRST address from a possibly
    # comma-separated chain (original client, not intermediate proxies).
    http-request set-var(txn.real_ip) req.hdr_ip(CF-Connecting-IP) if has_cf_connecting_ip
    http-request set-var(txn.real_ip) req.hdr_ip(X-Real-IP) if !has_cf_connecting_ip has_x_real_ip
    http-request set-var(txn.real_ip) req.hdr_ip(X-Forwarded-For,1) if !has_cf_connecting_ip !has_x_real_ip has_x_forwarded_for
    http-request set-var(txn.real_ip) src if !has_cf_connecting_ip !has_x_real_ip !has_x_forwarded_for
    # A header that was honoured but does not parse as an address leaves
    # txn.real_ip unset (tracking, IP blocks and the WAF would then see
    # nothing): fall back to the TCP source.
    http-request set-var(txn.real_ip) src if !{ var(txn.real_ip) -m found }
{%- if waf_learn_map %}

    # --- WAF learn sessions, part 2 of 4: does this request belong to one? ---
    # Map line: "<host>|<address>|<sha256 of the cookie> <expiry>:<session id>".
    # HAProxy compares the expiry with its own clock, so a session ends on time
    # whatever else has stopped, and an entry further ahead than one hour never
    # matches. Everything that is missing or malformed means no match.
    # IPv6 is matched per /64. ipmask turns an IPv4-mapped or 6to4 address into
    # its IPv4 address; enrolment stores this very value, so both always agree.
    http-request set-var(txn.learn_addr) var(txn.real_ip),ipmask(32,64)
    http-request set-var(txn.learn_hash) req.cook(__Host-whp-learn),sha2(256),hex,lower if { ssl_fc } { req.cook_cnt(__Host-whp-learn) eq 1 } { req.cook(__Host-whp-learn) -m len 43 }
    http-request set-var(txn.learn_key) req.fhdr(host),host_only,lower,concat(|,txn.learn_addr,|),concat(,txn.learn_hash) if { var(txn.learn_hash) -m found } { var(txn.learn_addr) -m found }
    http-request set-var(txn.learn_entry) var(txn.learn_key),map_str({{ waf_learn_map }}) if { var(txn.learn_key) -m found }
    acl learn_entry_ok var(txn.learn_entry) -m reg ^[0-9]{1,10}:wl_[a-z2-7]{26}$
    http-request set-var(txn.learn_now) date() if learn_entry_ok
    http-request set-var(txn.learn_left) var(txn.learn_entry),field(1,:),sub(txn.learn_now) if learn_entry_ok
    http-request set-var(txn.learn_id) var(txn.learn_entry),field(2,:) if learn_entry_ok { var(txn.learn_left) -m int gt 0 } { var(txn.learn_left) -m int le 3600 }
    # Access log: "-", "<id>:none", or "<id>:pass" (part 4).
    http-request set-var(txn.learn_log) var(txn.learn_id),concat(:none) if { var(txn.learn_id) -m found }
    # The cookie stays at the edge: neither the WAF (its audit log) nor the site
    # gets it. A browser sends it once, in one Cookie line; what is left of a
    # hand-made request with several copies loses its Cookie header.
    # These run on every request, before the rate limits: no two neighbouring
    # parts of a pattern may match the same blanks (quadratic backtracking).
    http-request del-header Cookie if { req.fhdr_cnt(cookie) eq 1 } { req.fhdr(cookie) -m reg '^[ \t]*__Host-whp-learn[ \t]*=[^;]*(;[ \t]*)?$' }
{%- for _ in range(2) %}
    http-request replace-header Cookie '^[ \t]*__Host-whp-learn[ \t]*=[^;]*(;[ \t]*)?(.*)$' '\2'
    http-request replace-header Cookie '^(.*?);[ \t]*__Host-whp-learn[ \t]*=[^;]*(.*)$' '\1\2'
{%- endfor %}
    http-request del-header Cookie if { req.fhdr(cookie) -m reg '(^|;)[ \t]*__Host-whp-learn[ \t]*=' }
{%- endif %}

{%- if panel_app %}
    # --- Panel app route (opt-in, panel-app-route.json): which requests -----
    # Decided here, before anything is counted: these paths are not fed into
    # the global per-address counters (web-hosted AI apps of many customers
    # arrive from a few provider addresses) and have their own limit below.
    # The client address is the TCP source, or CF-Connecting-IP from a
    # Cloudflare peer -- never X-Forwarded-For / X-Real-IP, whoever sends it.
    acl panel_app_host req.hdr(host),field(1,:),lower -m str {{ panel_app.host }}
    acl panel_app_endpoint path /mcp /.well-known/oauth-protected-resource /.well-known/oauth-protected-resource/mcp /.well-known/oauth-authorization-server /oauth/register /oauth/token /oauth/revoke
    acl panel_app_browser path /oauth/authorize /oauth/code
    acl panel_app_cf src -f /etc/haproxy/cloudflare_ips.list
    http-request set-var(txn.panel_app) bool(true) if panel_app_host panel_app_endpoint
    http-request set-var(txn.panel_app) bool(true) if panel_app_host METH_GET panel_app_browser
    acl panel_app_req var(txn.panel_app) -m found
    http-request set-var(txn.panel_client) src if panel_app_req
    http-request set-var(txn.panel_client) req.hdr_ip(CF-Connecting-IP) if panel_app_req panel_app_cf { req.hdr_cnt(CF-Connecting-IP) eq 1 } { req.hdr_ip(CF-Connecting-IP) -m found }
    # Limits are kept per IPv4 address / IPv6 /64.
    http-request set-var(txn.panel_key) var(txn.panel_client),ipmask(32,64) if panel_app_req
    # The panel's name without the port, for the suspended-host ACL below.
    http-request set-var(txn.panel_name) str({{ panel_app.host }}) if panel_app_req
    # The approval pages' query strings (state, codes) stay out of the access
    # log: no line for these. Set this early so a later deny is covered too.
    http-request set-log-level silent if panel_app_req panel_app_browser { query -m found }
{%- endif %}

    # --- Connection & rate tracking ---
    stick-table type ip size 200k expire 10m store conn_cur,conn_rate(10s),http_req_rate(10s),http_err_rate(30s)
    http-request track-sc0 var(txn.real_ip){% if panel_app %} if !panel_app_req{% endif %}

    # Edge liveness probes (WHP haproxy-watchdog, bash and Go: plain HTTP to
    # http://localhost/.edge-health, older watchdogs http://localhost/; the
    # in-container scripts/healthcheck.sh: http://127.0.0.1/). Answered with a
    # static body that reveals nothing, to ANY source, AFTER track-sc0 (so
    # probe floods are still counted) but BEFORE every limit / tarpit / deny /
    # IP-block / WAF rule, so liveness never depends on the caller's identity:
    # the watchdog arrives from the client-net gateway, which every
    # hairpinning tenant shares and can push over the global limits. Nothing
    # earlier in this frontend can reject them: there are no tcp-request
    # rules, the only earlier http-request rules are captures, URI
    # normalisation, header/var bookkeeping and track-sc0, and the Coraza SPOE
    # is an explicit send-spoe-group far below.
    #
    # Only for Host localhost / 127.0.0.1 over plain HTTP, so customer domains
    # do not expose the path. A forged `Host: localhost` from anywhere gets
    # the same "ok": that host is unrouted (default splash) anyway.
    acl is_edge_health path /.edge-health
    acl edge_probe_host hdr(host),field(1,:),lower -m str localhost 127.0.0.1
    http-request return status 200 content-type text/plain string ok if is_edge_health edge_probe_host !{ ssl_fc }
    http-request return status 200 content-type text/plain string ok if { path / } edge_probe_host !{ ssl_fc }

    # Whitelist: let health checks, local, and trusted traffic bypass rate limits
    #
    # is_local exempts a source from EVERY limit and WordPress gate below.
    # Scope is rendered by haproxy_manager.is_local_networks():
    #   * DEFAULT (standalone / non-WHP edges, unchanged from every image
    #     before 2026.11.13): loopback + 10/8, 172.16/12, 192.168/16, so LAN
    #     clients and hairpinned host services stay exempt.
    #   * HAPROXY_LOCAL_LOOPBACK_ONLY=1 (WHP sets it): the edge container's OWN
    #     loopback only (scripts/healthcheck.sh probes http://127.0.0.1/). WHP's
    #     edge sits on the shared Docker bridge client-net (172.16/12; Docker's
    #     default pools continue into 192.168/16) next to every tenant site
    #     container, so a private range there would exempt tenants. Any other
    #     genuinely trusted source belongs in trusted_ips.list / trusted_ips.map.
    acl is_local src {{ (is_local_networks or ['127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']) | join(' ') }}
    # is_bridge_gateway matches NOTHING by default. It is an explicit opt-in
    # escape hatch: HAPROXY_BRIDGE_GATEWAY=<ipv4[,ipv4]> (container env,
    # haproxy_manager.bridge_gateways()) renders `src <addr>` and exempts that
    # address from the five GLOBAL limits below (never from the wp-login /
    # xmlrpc / wp batch / wp-admin gates). On WHP the client-net gateway is
    # where docker-proxy delivers BOTH host callers and every tenant that
    # hairpins through the host's public IP, so enabling it re-exempts all
    # hairpinned tenant traffic from the global limits. The trade-off of
    # leaving it off: those tenants share one tracked identity, so one tenant
    # can push it over a global limit and slow the others' loopback requests.
{%- if bridge_gateways %}
    acl is_bridge_gateway src {{ bridge_gateways | join(' ') }}
{%- else %}
    acl is_bridge_gateway always_false
{%- endif %}
    acl is_trusted_ip src -f /etc/haproxy/trusted_ips.list
    acl is_health_check path_beg /.well-known/acme-challenge
    acl is_whitelisted var(txn.real_ip),map_ip(/etc/haproxy/trusted_ips.map,0) -m int gt 0

    # --- Rate limit rules (applied in order, first match wins) ---
    # Thresholds are generous to accommodate media-heavy sites where a
    # single page can load 100+ images/assets. These only trigger on
    # obvious automated abuse, not real users.
    #
    # Hard block: >5000 req/10s per IP (500 req/s — sustained flood)
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 5000 } !is_local !is_bridge_gateway !is_trusted_ip !is_whitelisted !is_health_check
    # Tarpit: >3000 req/10s per IP (300 req/s — aggressive bot/scraper)
    http-request tarpit deny_status 429 if { sc_http_req_rate(0) gt 3000 } !is_local !is_bridge_gateway !is_trusted_ip !is_whitelisted !is_health_check
    # Connection rate limit: >500 new connections per 10s per IP
    http-request deny deny_status 429 if { sc_conn_rate(0) gt 500 } !is_local !is_bridge_gateway !is_trusted_ip !is_whitelisted !is_health_check
    # Concurrent connection limit: >500 simultaneous connections per IP
    http-request deny deny_status 429 if { sc_conn_cur(0) gt 500 } !is_local !is_bridge_gateway !is_trusted_ip !is_whitelisted !is_health_check
    # High error rate: >100 errors in 30s (scanner/fuzzer behavior)
    http-request tarpit deny_status 403 if { sc_http_err_rate(0) gt 100 } !is_local !is_bridge_gateway !is_trusted_ip !is_whitelisted !is_health_check

    # --- WordPress wp-login.php brute-force protection ---
    # The generic limits above are deliberately high (media-heavy sites), so a
    # slow credential-stuffing run (dozens of login POSTs/min) slips under them.
    # Track POSTs to wp-login.php per real client IP in a DEDICATED 60s table
    # (sc1 / backend wp_bruteforce, defined in hap_security_tables.tpl) and
    # tarpit once an IP exceeds 30/min. Only login POSTs are counted — GETs of
    # the login form, normal browsing, and the handful of POSTs a legit user
    # makes are unaffected; an offending IP can still browse, just not keep
    # hammering login. path_end also covers subdirectory WP installs. Honors the
    # same whitelist (is_local / trusted_ips.list / trusted_ips.map; NOT the bridge gateway).
    acl wp_login_path path_end /wp-login.php
    http-request track-sc1 var(txn.real_ip) table wp_bruteforce if METH_POST wp_login_path
    http-request tarpit deny_status 429 if METH_POST wp_login_path { sc_http_req_rate(1) gt 30 } !is_local !is_trusted_ip !is_whitelisted

    # --- WordPress wp-login.php "must-load-the-form-first" cookie challenge ---
    # Defeats DISTRIBUTED credential-stuffing (hundreds of thousands of unique
    # IPs, each low-and-slow, so the per-IP rule above can't see them). Such
    # bots POST straight to /wp-login.php without ever GETting the form — on
    # these sites the login POST:GET ratio is ~15:1. We hand out a cookie when
    # the form is actually fetched (GET) and require it on POST; direct-POST
    # bots lack it and are denied AT THE EDGE before reaching PHP. Real logins
    # are unaffected — WordPress login already requires loading the page and
    # accepting cookies. Immediate deny (NOT tarpit) — under a 300k-POST flood,
    # holding tarpit connections would exhaust HAProxy. Honors the whitelist.
    # Mark login-form GETs at REQUEST time (method/path are reliably evaluable
    # here; in the response phase they are not) so the cookie is emitted on the
    # form's own response.
    http-request set-var(txn.wp_login_form) int(1) if METH_GET wp_login_path
    http-after-response add-header set-cookie "whplc=1; Path=/; Max-Age=1800; HttpOnly; Secure; SameSite=Lax" if { var(txn.wp_login_form) -m found }
    acl has_login_cookie req.cook(whplc) -m found
    http-request deny deny_status 403 if METH_POST wp_login_path !has_login_cookie !is_local !is_trusted_ip !is_whitelisted

    # --- WordPress xmlrpc.php flood protection ---
    # xmlrpc.php floods are a common, sustained abuse pattern that the generic
    # limits above don't catch: those trigger at 3000/5000 req/10s (300-500
    # req/s, sized for media-heavy pageloads), while observed xmlrpc floods run
    # at just a few req/s for hours -- comfortably under that ceiling but still
    # enough to pin PHP-FPM workers and show up as 503s for the rest of the
    # site. Same shape of problem as wp-login credential stuffing, so it gets
    # the same fix: track POSTs to xmlrpc.php per real client IP in a DEDICATED
    # 60s table (sc2 / backend xmlrpc_bruteforce, defined in
    # hap_security_tables.tpl -- kept separate from wp_bruteforce so the two
    # endpoints' traffic can't inflate each other's counter, see that file for
    # the reasoning) and tarpit once an IP exceeds the threshold.
    #
    # Threshold is 60/min (double wp-login's 30/min), not because xmlrpc abuse
    # is less severe but because legitimate traffic here is machine-to-machine
    # rather than a human filling out a form: Jetpack sync, the WordPress
    # mobile app, and remote-publishing clients (e.g. an offline blog editor)
    # can legitimately burst several xmlrpc calls in quick succession. 60/min
    # (1 req/s average over the window) comfortably absorbs that burst while
    # still tripping well before an hours-long few-req/s flood does real
    # damage -- at 2 req/s sustained the 60s counter clears the threshold in
    # under a minute.
    #
    # Tarpit (not deny), matching the wp-login rule: this is per-IP tracking
    # of a bounded set of offenders, not the wp-login cookie challenge's
    # distributed hundreds-of-thousands-of-IPs scenario where holding
    # connections would exhaust HAProxy itself, so tying up the flooding IP's
    # connections is the cheaper and more effective response. path_end (not
    # path_beg) covers subdirectory WP installs, same reasoning as wp-login.
    # Honors the same whitelist (is_local / trusted_ips.list / trusted_ips.map; NOT the bridge gateway)
    # so health checks and trusted infrastructure are unaffected, and legit
    # clients under the threshold are never blocked outright.
    #
    # The numbers above are the DEFAULTS. An operator can change them per host
    # with /etc/haproxy/xmlrpc_limit.conf ("<max POSTs> <window seconds>") and
    # exempt sources with /etc/haproxy/xmlrpc_exempt.list -- see README.md.
    acl xmlrpc_path path_end /xmlrpc.php
    http-request track-sc2 var(txn.real_ip) table xmlrpc_bruteforce if METH_POST xmlrpc_path
{% if xmlrpc_exempt %}
    # Sources exempt from this ONE limit (e.g. Jetpack's published ranges).
    # Matched on the resolved client IP, so it works behind Cloudflare.
    acl is_xmlrpc_exempt var(txn.real_ip) -m ip -f /etc/haproxy/xmlrpc_exempt.list
{% endif %}
    http-request tarpit deny_status 429 if METH_POST xmlrpc_path { sc_http_req_rate(2) gt {{ xmlrpc_limit|default(60) }} } !is_local !is_trusted_ip !is_whitelisted{% if xmlrpc_exempt %} !is_xmlrpc_exempt{% endif %}

    # WordPress REST batch endpoint lockdown ("wp2shell": CVE-2026-63030 +
    # CVE-2026-60137). Chaining a core SQL injection with REST batch-route
    # confusion gives unauthenticated RCE on WP 6.9.0-6.9.4 and 7.0.0-7.0.1
    # (fixed in 6.9.5 / 7.0.2). Exploits are public and were used against this
    # fleet on 2026-07-19/20; one site was compromised via this path before
    # patching. This is a virtual patch: it does not repair the vulnerable
    # application logic, it only removes reachability, so it stays until every
    # site is confirmed on a fixed release.
    #
    # Both routing forms must be covered -- a rule matching only the pretty
    # permalink path leaves the ?rest_route= fallback wide open, and urlp()
    # does not URL-decode, hence the third ACL for the %2F spelling.
    #
    # Anonymous-only. batch/v1 is used legitimately by the block editor for
    # multi-entity saves, so a blanket deny would break wp-admin for real
    # users; requiring a wordpress_logged_in_* cookie costs them nothing.
    # req.cook() needs an exact name and WordPress suffixes a per-site hash,
    # so this substring-matches the raw Cookie header instead.
    #
    # Immediate deny, not tarpit -- holding connections open helps an attacker
    # who is already scripting this. Honors the same whitelist as above.
    acl wp_batch_path path_beg /wp-json/batch/v1
    acl wp_batch_route urlp(rest_route) -i -m beg /batch/v1
    acl wp_batch_route_enc query -i -m sub rest_route=%2Fbatch%2Fv1
    acl has_wp_logged_in req.hdr(Cookie) -i -m sub wordpress_logged_in_
    http-request deny deny_status 403 if wp_batch_path !has_wp_logged_in !is_local !is_trusted_ip !is_whitelisted
    http-request deny deny_status 403 if wp_batch_route !has_wp_logged_in !is_local !is_trusted_ip !is_whitelisted
    http-request deny deny_status 403 if wp_batch_route_enc !has_wp_logged_in !is_local !is_trusted_ip !is_whitelisted

    # --- WordPress admin edge gate ---
    # Measured on whp02, 2026-08-14: distributed unauthenticated GETs booting
    # WordPress just to bounce back a login redirect --
    #   2801 GET /wp-admin/profile.php   2781 GET /wp-admin/edit.php   2761 GET /wp-admin/plugins.php
    # -- spread across many source IPs at roughly 4 req/min per IP, each hit
    # burning a PHP-FPM/lsphp worker. Two sites absorbed 1,243 resulting 503s
    # in nine hours as their pools saturated.
    #
    # IDENTITY, NOT RATE. This is the one rule in this file that tracks
    # nothing and has no stick-table counter or threshold. Every rate-based
    # control above (the generic limits, wp_bruteforce, xmlrpc_bruteforce) is
    # per-IP, and per-IP rate is exactly what this attack is engineered to
    # stay under: ~4 req/min from any single IP is indistinguishable from a
    # slow human, and the source set is large enough that no threshold can be
    # lowered to catch it without also catching real visitors. There is also
    # no free stick-table slot left to try anyway -- sc0/sc1/sc2 are already
    # used above and HAProxy's default tune.stick-counters is 3, so a fourth
    # tracked counter is not an option here. DO NOT "simplify" this into a
    # rate/threshold rule later: the whole point is that a threshold cannot
    # see this traffic. Instead we gate on identity -- a real logged-in
    # WordPress user always carries a wordpress_logged_in_* cookie (the same
    # ACL the wp2shell block above already declares), and an unauthenticated
    # request to a wp-admin page has no legitimate reason to boot PHP at all.
    #
    # 302, not 403. WordPress itself redirects an unauthenticated /wp-admin/
    # request to wp-login.php, so replicating that at the edge means an admin
    # whose session merely expired lands on the normal login screen instead
    # of an error page -- we are not trading a bot problem for a support
    # ticket. Bots get a cheap redirect they ignore.
    #
    # path_reg, not path_beg. A subdirectory install at /blog/wp-admin/ slips
    # past a prefix match; path_reg with an optional leading "/" catches both
    # root and subdirectory installs, same reasoning as the wp-login and
    # xmlrpc path_end rules above.
    #
    # regsub rewrites the redirect target itself, so /blog/wp-admin/x.php
    # redirects to /blog/wp-login.php rather than 404ing at the site root.
    #
    # DO NOT write regsub's regex argument with a capturing group / literal
    # parentheses, e.g. regsub((^|/)wp-admin/.*,\1wp-login.php) -- neither
    # inlined into the redirect's `location` nor in a standalone set-var.
    # HAProxy 3.0.11's converter-argument parser counts parens to find the
    # end of the regsub(...) call itself, so the *inner* "(^|/)" grouping
    # parens are misread as closing the outer call early -- it does not
    # matter whether the argument is quoted ("...": still fails) or the
    # parens are backslash-escaped (\(...\): still fails). Every such form
    # was verified against real HAProxy 3.0.11-1+deb13u3 and all produce the
    # same ALERT: "invalid arg 2 in converter 'regsub' : missing arguments
    # (got 1/2)". This is a converter-argument-parsing limitation, not a
    # log-format/`%[...]` issue -- the identical failure reproduces in a
    # plain set-var (outside any log-format string), which rules out the
    # `location` value's log-format context as the cause.
    #
    # The fix sidesteps groups/backreferences entirely: HTTP paths always
    # start with "/", so the leading "(^|/)" alternation is redundant --
    # matching the literal substring "/wp-admin/" (both slashes, no group)
    # is sufficient to anchor to a real path segment (a false match like
    # "/somewp-admin/" doesn't contain "/wp-admin/" as a substring, since
    # there's no "/" directly before "wp-admin"). No backreference is
    # needed either: regsub only replaces the matched substring, so
    # replacing "/wp-admin/.*" with a literal "/wp-login.php" leaves
    # whatever precedes it (the subdirectory-install prefix, if any)
    # untouched. Computed in its own set-var so it is a plain sample
    # expression, not something baked into the redirect's log-format
    # string. Behaviorally verified live against real HAProxy 3.0.11:
    # /wp-admin/edit.php -> /wp-login.php and
    # /blog/wp-admin/plugins.php -> /blog/wp-login.php, both with
    # redirect_to preserved. See
    # .superpowers/sdd/2026-08-14-wpadmin-edge-gate/task-3b-report.md.
    #
    # redirect_to carries the path only (%[path,url_enc]), not the query
    # string -- deliberate, see design spec. An admin bounced off
    # post.php?post=123&action=edit lands back on a blank post.php rather
    # than that exact post. Capturing the full URI needs capture.req.uri
    # (extra config, and the captured value is length-capped) for a benefit
    # that only matters on session expiry, so it was not worth it.
    #
    # THE ALLOWLIST IS MEASURED, NOT GUESSED -- taken from actual fleet
    # traffic returning 200 on /wp-admin/*. admin-ajax.php and admin-post.php
    # are the standard front-end AJAX/form-handler endpoints real themes and
    # plugins call while logged out. Critically, wp-login.php loads its OWN
    # css/js FROM /wp-admin/ (load-styles.php, load-scripts.php, and the
    # static wp_admin_asset dirs below) -- miss those and every login page on
    # the fleet renders unstyled with a broken password-strength meter, while
    # wp-login.php itself still returns 200, making it a silent regression
    # that "looks like" the gate is working.
    #
    # Each allowlist entry is anchored to /wp-admin/<file>, not a bare
    # filename suffix. A bare `path_end /admin-ajax.php` also matches
    # /wp-admin/evil/admin-ajax.php -- which ALSO matches wp_admin_path
    # (path_reg only requires /wp-admin/ to appear somewhere), so an
    # attacker-inserted path segment would sail through this allowlist
    # ungated and boot full WordPress, exactly the resource exhaustion this
    # gate exists to stop. Anchoring still covers subdirectory installs via
    # suffix matching (/blog/wp-admin/admin-ajax.php ends with
    # /wp-admin/admin-ajax.php) while rejecting an inserted directory.
    #
    # The WordPress install/setup screens ARE exempt (wp_admin_install below):
    # exactly /wp-admin/setup-config.php and /wp-admin/install.php. A fresh
    # WordPress with no wp-config.php redirects EVERY request to
    # /wp-admin/setup-config.php, and a person doing a manual install has no
    # cookie by definition -- gating those two pages bounced the installer to
    # wp-login.php?redirect_to=/wp-admin/setup-config.php (a login form that
    # can never succeed on a site with no database) and, worse, that URL then
    # tripped CRS 930120 ("config.php" in ARGS:redirect_to) so the visitor saw
    # the WAF block page instead of WordPress's own setup screen. WordPress
    # itself refuses both once the site is installed (setup-config.php exits
    # "wp-config.php already exists"; install.php shows "Already Installed"
    # when the options table has siteurl), so the exemption exposes nothing on
    # a finished site. RESIDUAL RISK (known tradeoff of exempting these two pages,
    # requested 2026-11-19): (1) WordPress files present but NO wp-config.php
    # (half upload, deleted by mistake, mid-restore/transfer): any visitor can
    # run setup-config.php with their own database and then install.php, i.e.
    # take the site over (admin -> plugin upload -> code execution). Scanners
    # probe for exactly this. (2) A half-installed site (wp-config.php present,
    # no tables, or a $table_prefix pointing at no tables) lets any visitor
    # finish install.php?step=2 and choose the admin account. The old gate
    # blocked cookieless scanners from both on edge-fronted sites (not a real
    # defence: has_wp_logged_in only checks the cookie NAME, so a targeted
    # attacker could always send one); WordPress itself never did.
    # Matching is exact (path_end on the normalised path,
    # case-sensitive): /wp-admin/setup-config.php.php, /wp-admin/Install.php,
    # /wp-admin/install.php/x, /wp-admin/evil/install.php are all still gated.
    # upgrade.php is NOT exempt: WordPress only sends logged-in users there
    # (admin_init), and a logged-in user carries the cookie, so it needs no
    # exemption. The install screens' CSS/JS come from the css|js|images dirs
    # and load-styles.php / load-scripts.php, already allowed above.
    #
    # Honors the same whitelist as every other rule in this frontend
    # (is_local / trusted_ips.list / trusted_ips.map; NOT the bridge gateway), and a per-site opt-out
    # via /etc/haproxy/wpadmin_gate_exempt.list (operator-managed, seeded
    # empty by start-up.sh) for sites where a plugin legitimately serves
    # unauthenticated visitors from a /wp-admin/ URL outside this allowlist.
    # EVERY ACL BELOW MATCHES THE NORMALISED PATH. The normalize-uri chain at
    # the top of this frontend has already merged duplicate slashes, resolved
    # "." / ".." segments (including percent-encoded ones) and decoded
    # unreserved escapes by the time these run, so these patterns only have to
    # describe the ONE canonical spelling the backend will resolve -- they do
    # not have to anticipate every encoding of it. That is the whole point of
    # the normalisation block; do not "harden" these regexes by re-adding
    # encoding variants, fix the normalisation instead.
    #
    # wp_admin_safe_path guards against an OPEN REDIRECT this gate would
    # otherwise introduce. The redirect target below is built by rewriting
    # `path` with regsub -- regsub only replaces the matched substring, so
    # everything BEFORE the matched "/wp-admin/" survives untouched in the
    # output. `path` is not guaranteed to be a clean site-relative string;
    # three concrete requests turn that survival into an off-site
    # `Location:` header:
    #   //evil.example.com/wp-admin/x.php        -> //evil.example.com/wp-login.php
    #     (protocol-relative -- browsers resolve "//host/path" to
    #     "https://host/path", so this redirects off-site with no scheme
    #     needed). NOW NEUTRALISED UPSTREAM: path-merge-slashes rewrites this
    #     to /evil.example.com/wp-admin/x.php before any ACL sees it, so the
    #     Location becomes the same-origin /evil.example.com/wp-login.php.
    #     Verified live.
    #   /\evil.example.com/wp-admin/x.php        -> /\evil.example.com/wp-login.php
    #     (browsers normalise a leading "/\" the same as "//"). STILL LIVE
    #     after normalisation -- a backslash is not a slash, so no normalizer
    #     touches it. This ACL is the only thing that stops it.
    #   https://evil.example.com/wp-admin/x.php  -> https://evil.example.com/wp-login.php
    #     (RFC 7230 absolute-form request targets can make HAProxy's `path`
    #     fetch return a full URI, not just the path component). HAProxy's own
    #     H1 parser answers 400 on this frontend; this ACL is the backstop.
    # So wp_admin_safe_path is NOT redundant with the normalisation and must
    # not be deleted as such -- one of its three vectors survives normalisation
    # untouched.
    #
    # It is used TWO ways, and the pair matters:
    #   - as a POSITIVE condition on the redirect, so a pathological path can
    #     never produce a `Location:` header at all; and
    #   - as an explicit deny, so such a path is not merely un-redirected.
    # The deny is what closes the failure mode the positive-condition form
    # introduced on its own: "not redirected" used to mean "falls through to
    # the backend UNGATED", i.e. the exact PHP-booting request this gate
    # exists to stop, reachable by prefixing "//" (that specific spelling is
    # now normalised away, but "/\" is not). Post-normalisation the only
    # paths that reach the deny are "/\..." ones, which cannot resolve to a
    # real file on any tier, so nothing legitimate is denied.
    # -i (case-insensitive) and the matching ",i" flag on the regsub below are
    # a PAIR -- adding one without the other produces an infinite redirect
    # loop, because a case-sensitive regsub finds no "/wp-admin/" in
    # "/WP-ADMIN/plugins.php", returns `path` UNCHANGED, and the Location then
    # points at the request's own URL. Verified live that the pair is correct:
    # /WP-ADMIN/plugins.php -> /wp-login.php and /blog/WP-Admin/plugins.php ->
    # /blog/wp-login.php.
    #
    # On this fleet's Linux backends /WP-ADMIN/plugins.php 404s without booting
    # PHP, so this is hardening rather than a live-bypass fix; it matters if a
    # docroot ever sits on a case-insensitive mount, where that same request
    # WOULD boot PHP. The cost is that a site with a real directory literally
    # named e.g. /docs/WP-Admin/ now gets gated -- the same false positive the
    # lowercase pattern already has, which is what the per-site exempt list
    # exists to resolve.
    acl wp_admin_path      path_reg -i (^|/)wp-admin/
    # Four literal backslashes here is NOT a typo. HAProxy's config-line word
    # parser treats backslash as its OWN escape character before the value
    # ever reaches the regex engine: "\\" (two backslashes) in the config
    # collapses to one literal backslash by the time PCRE compiles it, which
    # leaves an unterminated character class ("[^/\]") and fails with
    # "missing terminating ] for character class" -- verified against real
    # HAProxy 3.0.11. Four backslashes ("\\\\") collapse to two ("\\"),
    # which PCRE then reads as a single escaped-backslash class member --
    # the intended "reject a literal backslash" semantics.
    acl wp_admin_safe_path path_reg ^/[^/\\\\]
    acl wp_admin_allowed   path_end /wp-admin/admin-ajax.php /wp-admin/admin-post.php /wp-admin/load-styles.php /wp-admin/load-scripts.php
    acl wp_admin_install   path_end /wp-admin/setup-config.php /wp-admin/install.php
    # The (?!.*\.php) lookahead is DEFENCE IN DEPTH, not the primary fix. This
    # ACL grants an un-gated bypass to everything under wp-admin/css|js|images,
    # and it used to anchor its prefix but not its suffix, so
    # /wp-admin/css/../plugins.php took the bypass and the backend then
    # resolved ".." and booted plugins.php. path-strip-dotdot now rewrites that
    # to /wp-admin/plugins.php before this ACL runs, which is the real fix; the
    # lookahead additionally makes the bypass structurally incapable of
    # covering a PHP entrypoint even if a future encoding trick survives
    # normalisation. It excludes ".php" ONLY -- no static asset contains that
    # substring, so it cannot cause the silent "login page renders unstyled"
    # regression that an extension allowlist would risk. Requires PCRE2, which
    # both the Debian (deployed) and Alpine haproxy builds have (+PCRE2).
    #
    # THE "--" IS LOAD-BEARING, DO NOT DELETE IT. HAProxy warns on any pattern
    # whose first character is "(", because it cannot tell an intended regex
    # from a fetch-argument list someone typo'd a space into:
    #   parsing acl 'wp_admin_asset' : matching 'path_reg' for pattern
    #   '(^|/)wp-admin/...' is likely a mistake and probably not what you want.
    #   Maybe you need to remove the extraneous space before '('.
    # "--" is HAProxy's documented end-of-flags marker and is the fix it names
    # itself ("please insert '--' between the match and the pattern"). It changes
    # no matching semantics -- verified live on whp02: /wp-admin/css/login.min.css
    # still passes and /wp-admin/css/x.php is still gated, before and after.
    # Left unsilenced this fires on EVERY config load and reload on every host,
    # where it trains operators to skim past warnings and can bury a real one.
    # wp_admin_path escapes the warning only because its "-i" flag happens to
    # consume the flag slot first; it is not otherwise special.
    acl wp_admin_asset     path_reg -- (^|/)wp-admin/(css|js|images)/(?!.*\.php).*$
    acl wp_gate_exempt     hdr(host),lower -f /etc/haproxy/wpadmin_gate_exempt.list
    # ENCODED SEPARATOR. percent-decode-unreserved deliberately does NOT decode
    # %2F -- "/" is a reserved character, and decoding it in the normalizer
    # would change the path's structure (it would invent new segments), which
    # is precisely why HAProxy refuses to. But OpenLiteSpeed DOES decode it and
    # then serves the file: /wp-admin%2Fplugins.php was measured returning 302
    # from a real WordPress site on the OLS tier, i.e. full PHP boot, while
    # matching none of the ACLs above. Apache returns 404 for the same request
    # (AllowEncodedSlashes Off), so this is an OLS-tier defect -- and OLS is the
    # tier currently saturating.
    #
    # DENY, not "treat it as a wp-admin path and redirect". Two reasons:
    #   1. The redirect target is computed by regsub(/wp-admin/.*) which finds
    #      no "/wp-admin/" in "/wp-admin%2Fplugins.php", so `path` would come
    #      back UNCHANGED and the Location would point at the request's own
    #      URL -- an infinite redirect loop, not a gate.
    #   2. Nothing legitimate emits it. A path segment cannot contain a literal
    #      "/", so %2F inside a path is always either a probe or a proxy-
    #      confusion attempt, and the Apache tier has been 404ing it all along,
    #      so no site on the fleet can depend on it.
    #
    # SCOPED to paths that mention wp-admin, not all paths. A blanket "deny any
    # %2F in any path" would also hit REST/API-style routes on non-WordPress
    # customer apps that legitimately pass an encoded slash inside a path
    # parameter. Scoping keeps the blast radius inside the attack surface this
    # gate owns.
    #
    # Matching is on the SUBSTRING, not an anchored pattern, on purpose:
    # /blog%2Fwp-admin/plugins.php hides the separator BEFORE "wp-admin", where
    # an anchored (^|/)wp-admin/ never matches, and OLS still resolves it to
    # /blog/wp-admin/plugins.php. Substring matching catches the separator
    # wherever it is. percent-to-uppercase has already folded %2f into %2F;
    # the -i is belt and braces so this rule stands on its own if the
    # normalizer is ever reordered.
    #
    # %5C (encoded backslash) is denied on the same terms. On this fleet's
    # Linux backends a backslash is an ordinary filename character, so
    # /wp-admin%5Cplugins.php 404s rather than booting PHP -- measured, it is
    # not a live bypass today. It is included because it is the same
    # encoded-separator trick against a backend that happens to treat "\" as
    # one, it costs nothing, and no legitimate path contains it.
    acl wp_admin_word         path -i -m sub wp-admin
    acl path_has_encoded_sep  path -i -m sub %2f %5c
    http-request deny deny_status 403 if wp_admin_word path_has_encoded_sep !has_wp_logged_in !wp_gate_exempt !is_local !is_trusted_ip !is_whitelisted
    http-request deny deny_status 403 if wp_admin_path !wp_admin_safe_path !has_wp_logged_in !wp_gate_exempt !is_local !is_trusted_ip !is_whitelisted
    http-request set-var(txn.wp_login_url) path,regsub(/wp-admin/.*,/wp-login.php,i) if wp_admin_path
    http-request redirect code 302 location %[var(txn.wp_login_url)]?redirect_to=%[path,url_enc] if wp_admin_path wp_admin_safe_path !wp_admin_allowed !wp_admin_install !wp_admin_asset !has_wp_logged_in !wp_gate_exempt !is_local !is_trusted_ip !is_whitelisted

    # IP blocking using map file (manual blocks only)
    # Map file format: /etc/haproxy/blocked_ips.map contains "<ip_or_cidr> 1" per line
    # Runtime updates (worker command, map referenced by PATH -- "#<id>" ids
    # move on every config regeneration and "#0" silently adds nothing):
    #   echo "@1 add map /etc/haproxy/blocked_ips.map IP_ADDRESS 1" | socat stdio /tmp/haproxy-cli
    # Checks the real client IP (from headers if present, otherwise src)
    # map_ip() converter supports both single IPs and CIDR ranges (e.g., 192.168.1.0/24)
    acl is_blocked_ip var(txn.real_ip),map_ip(/etc/haproxy/blocked_ips.map,0) -m int gt 0
{%- if panel_app %}
    acl is_blocked_ip var(txn.panel_client),map_ip(/etc/haproxy/blocked_ips.map,0) -m int gt 0
{%- endif %}
    http-request set-path /blocked-ip if is_blocked_ip
    use_backend default-backend if is_blocked_ip
{%- if suspension_enabled %}

    # Site suspension routing. Any Host header listed in
    # /etc/haproxy/suspended_domains.list is rewritten to /suspended and
    # routed through default-backend, which is the same Flask app that
    # serves the default page and blocked-ip page (port 8080 inside this
    # container). The `/suspended` route returns HTTP 503 with a static
    # suspension page. External tooling (e.g. WHP's site_disable.php)
    # maintains the list file via `docker cp`. An empty list is safe —
    # the ACL simply doesn't match. Sits after IP-blocking so 429/403
    # still trigger first.
    acl is_suspended_domain hdr(host),lower -f /etc/haproxy/suspended_domains.list
{%- if panel_app %}
    acl is_suspended_domain var(txn.panel_name) -m str -f /etc/haproxy/suspended_domains.list
{%- endif %}
    http-request set-path /suspended if is_suspended_domain
    use_backend default-backend if is_suspended_domain
{%- endif %}
{%- for name in unbuilt_exact %}
    http-request set-var(txn.unbuilt) bool(true) if { req.hdr(host),field(1,:),lower -m str {{ name }} }
{%- endfor %}
{%- for suffix, narrower in unbuilt_suffixes %}
    http-request set-var(txn.unbuilt) bool(true) if { req.hdr(host),field(1,:),lower -m end {{ suffix }} } !{ req.hdr(host),field(1,:),lower -m str -f /etc/haproxy/routed_hosts.list }{% for w in narrower %} !{ req.hdr(host),field(1,:),lower -m end {{ w }} }{% endfor %}
{%- endfor %}
{%- if unbuilt_exact or unbuilt_suffixes %}
    acl unbuilt_host var(txn.unbuilt) -m bool
{%- endif %}
{%- if panel_app %}

    # --- Panel app route: handling ----------------------------------------
    # BEFORE the splash, the WAF and every site's routing ACL: these requests
    # carry tokens and codes, so they are never sent to the WAF (its audit log)
    # or to a customer wildcard covering the name. `allow` ends the frontend's
    # request rules, so everything that must still apply to these requests
    # stands ABOVE the first one: the route's own limits (blocked and
    # suspended included) and the multipart refusal.
    http-request track-sc1 var(txn.panel_key) table edge-panel-app if panel_app_req
    http-request deny deny_status 429 if panel_app_req { sc_http_req_rate(1) gt {{ panel_app_rate_limit }} } !is_local !is_trusted_ip
    http-request deny deny_status 429 if panel_app_req { sc_conn_cur(1) gt {{ panel_app_conn_limit }} } !is_local !is_trusted_ip
    # No endpoint here takes multipart, so all of it is refused (this includes
    # the multipart-without-Content-Length patch further down, which `allow`
    # would skip). req.fhdr in an ACL matches any Content-Type line.
    http-request deny deny_status 400 hdr x-whp-edge-block "multipart-not-accepted" if panel_app_req { req.fhdr(content-type) -m sub -i multipart/ }
    # Only the methods the panel serves here (MCP, OAuth, CORS preflight).
    http-request deny deny_status 405 if panel_app_req !{ method GET HEAD POST DELETE OPTIONS }
    # The whole body is here before the panel is contacted, so a stalled
    # upload never takes one of its connections: wait (408 after the timeout;
    # the stream counts against the concurrency limit meanwhile) and refuse
    # what is not complete. With a Content-Length, complete means exactly that
    # much is buffered, in a large buffer when one regular buffer is too small;
    # if none can be allocated the check fails and the request is refused.
    # Without one, wait-for-body returns only at the end of the body or with a
    # full buffer, so anything well below a REGULAR buffer is complete --
    # counting the URL and headers as received (txn.panel_head, above), or a
    # long query fills the buffer unnoticed. Unsized bodies never get the
    # large buffer and keep the small limit.
    # req.hdr_val() is a signed 32-bit number: a Content-Length of 2^32+5
    # reads as 5 and passed every size rule below. So first the TEXT: at most
    # five digits (after any zeros), or refused.
    acl panel_app_cl_short req.fhdr(content-length) -m reg ^0*[0-9]{1,5}$
    http-request deny deny_status 413 if panel_app_req { req.hdr_cnt(content-length) gt 0 } !panel_app_cl_short
    http-request deny deny_status 413 if panel_app_req { req.hdr_val(content-length) gt {{ panel_app_max_body }} }
    # Blocked and suspended keep precedence: their use_backend above comes
    # first. They leave HERE, after the limits and length checks and before
    # anything waits for a body or takes a large-buffer slot.
    http-request allow if panel_app_req is_blocked_ip
{%- if suspension_enabled %}
    http-request allow if panel_app_req is_suspended_domain
{%- endif %}
    # Large bodies in flight: a few per client (IPv4 address / IPv6 /64), and a
    # total (its key is the IPv6 discard prefix, which no client has). Only a
    # request counted here gets a large buffer, and less time to fill it.
    # sc0 is free: route requests are not in the global table.
    # "Large" is what one regular buffer cannot hold: the body alone, or the
    # body together with the URL and headers as received.
    http-request set-var(txn.panel_big) bool(true) if panel_app_req { req.hdr_val(content-length) gt {{ panel_app_max_body_unsized }} }
    http-request set-var(txn.panel_big) bool(true) if panel_app_req { req.hdr_val(content-length) gt 0 } { req.hdr_val(content-length),add(txn.panel_head) gt {{ panel_app_max_body_unsized + 512 }} }
    acl panel_app_big var(txn.panel_big) -m found
    http-request track-sc0 var(txn.panel_key) table edge-panel-app-large if panel_app_req !panel_app_browser panel_app_big
    http-request deny deny_status 429 if panel_app_req !panel_app_browser panel_app_big { sc_conn_cur(0) gt {{ panel_app_large_per_client }} } !is_local !is_trusted_ip
    http-request track-sc2 str(100::) table edge-panel-app if panel_app_req !panel_app_browser panel_app_big
    http-request deny deny_status 503 if panel_app_req !panel_app_browser panel_app_big { sc_conn_cur(2) gt {{ panel_app_large_limit }} }
    acl panel_app_sized req.hdr_cnt(content-length) eq 1
    http-request wait-for-body time {{ panel_app_large_body_timeout }} use-large-buffer if panel_app_req !panel_app_browser panel_app_big panel_app_sized
    # Every route request, large or not (a no-op once the body is complete).
    http-request wait-for-body time {{ panel_app_body_timeout }} if panel_app_req !panel_app_browser
    http-request set-var(txn.panel_body) req.hdr_val(content-length) if panel_app_req !panel_app_browser panel_app_sized
    http-request deny deny_status 413 if panel_app_req { var(txn.panel_body) -m found } !{ req.body_len,sub(txn.panel_body) eq 0 }
    http-request deny deny_status 413 if panel_app_req !panel_app_browser !{ var(txn.panel_body) -m found } !{ req.body_len,add(txn.panel_head) lt {{ panel_app_max_body_unsized + 512 }} }
    http-request return status 404 content-type "text/html; charset=utf-8" hdr cache-control "no-store" hdr x-robots-tag "noindex, nofollow, noarchive" hdr x-content-type-options "nosniff" file /haproxy/errors/default-splash.html if panel_app_req !{ ssl_fc }
    # Approval happens on the panel itself: send the browser there.
    http-request redirect code 302 location https://{{ panel_app.host }}:8443%[pathq] if panel_app_req panel_app_browser
    use_backend edge-panel-app if panel_app_req
    http-request allow if panel_app_req
{%- endif %}
{%- if default_splash %}

    # Default splash for traffic that is NOT routed to any site: the server's
    # own hostname (registered cert-only, no backend), a bare IP, a stale or
    # mistyped name. HAProxy answers it ITSELF with a static page and the
    # request goes no further -- in particular it never reaches the Coraza
    # SPOE call below.
    #
    # Why: `use_backend default-backend` does not short-circuit anything --
    # HAProxy runs EVERY http-request rule (Coraza included) before it picks
    # a backend. So the catch-all used to be WAF-inspected with the full
    # server-wide rule set like customer traffic, and a browser visiting the
    # server hostname also carries the control panel's cookies (cookies are
    # not port-scoped: whp01:8443 cookies are sent to whp01:443). Anything
    # Coraza matched there showed the WAF block page for a host that has no
    # site behind it to protect. A fixed static reply has nothing to protect.
    #
    # "Routed" is decided from two lists generate_config() writes from the
    # SAME domain rows it renders the routing ACLs from (exact names, and
    # ".base" suffixes for wildcards), port stripped and lowercased. They
    # are a SUPERSET of what routes -- the routing ACLs below compare the raw
    # Host (port included) -- so a host that routes is never splashed; the
    # worst a mismatch can do is send an unrouted request through the WAF to
    # default-backend, which is the pre-splash behaviour. Both lists are part
    # of the rollback set (_config_backup_pairs) so they cannot drift from
    # the haproxy.cfg that is actually loaded.
    #
    # Kept OUT of the splash: ACME http-01 (the server hostname's own cert is
    # issued through it), blocked IPs (blocked-ip page) and suspended hosts
    # (suspended page). Rate limits, the IP block and the wp-* gates above
    # still apply. EVERY path is 404 with the same page, plus
    # X-Robots-Tag noindex and /robots.txt "Disallow: /", so search engines
    # never index the server's IP or hostname as a site.
    # Disable with HAPROXY_DEFAULT_SPLASH=off (back to default-backend).
    acl splash_routed_host req.hdr(host),field(1,:),lower -f /etc/haproxy/routed_hosts.list
    acl splash_routed_host req.hdr(host),field(1,:),lower -m end -f /etc/haproxy/routed_wildcards.list
    acl splash_acme path_beg /.well-known/acme-challenge/
    acl splash_robots path /robots.txt
{%- for host in ['!splash_routed_host'] + (['unbuilt_host'] if unbuilt_exact or unbuilt_suffixes else []) %}
    http-request return status 200 content-type "text/plain; charset=utf-8" hdr cache-control "no-store" hdr x-robots-tag "noindex, nofollow, noarchive" hdr x-content-type-options "nosniff" file /haproxy/errors/robots-unrouted.txt if {{ host }} !splash_acme !is_blocked_ip{% if suspension_enabled %} !is_suspended_domain{% endif %} splash_robots
    http-request return status 404 content-type "text/html; charset=utf-8" hdr cache-control "no-store" hdr x-robots-tag "noindex, nofollow, noarchive" hdr x-content-type-options "nosniff" file /haproxy/errors/default-splash.html if {{ host }} !splash_acme !is_blocked_ip{% if suspension_enabled %} !is_suspended_domain{% endif %} !splash_robots
{%- endfor %}
{%- endif %}

{%- if waf_learn_map %}

    # --- WAF learn sessions, part 3 of 4: the page that enrols a browser -----
    # https://<site>/.well-known/whp-learn is answered by the :8080 app, which
    # believes these two headers: the address as part 2 compares it, and the
    # forwarding headers of an unknown CDN. "allow" ends the rules here, so the
    # link's token never gets into the WAF's audit log. Blocked addresses and
    # suspended sites have another path by now.
    # The app gets no body without a declared length of 1 to 1024 bytes. Compared
    # as text, so that no huge number can wrap around.
    acl learn_page path /.well-known/whp-learn
    acl learn_body_ok req.fhdr(content-length) -m reg ^([1-9][0-9]{0,2}|10[01][0-9]|102[0-4])$
    http-request deny deny_status 413 if learn_page { ssl_fc } METH_POST !learn_body_ok
    # ... and only a complete one. http-buffer-request also lets a request go on
    # when its headers have filled the buffer; the app's four threads, which
    # serve the blocked, suspended and default pages too, would then wait for
    # the client.
    http-request set-var(txn.learn_body) req.hdr_val(content-length) if learn_page { ssl_fc } METH_POST
    http-request deny deny_status 413 if learn_page { ssl_fc } METH_POST !{ req.body_len,sub(txn.learn_body) eq 0 }
    http-request set-header X-WHP-Learn-Addr %[var(txn.learn_addr)] if learn_page { ssl_fc }
    http-request set-header X-WHP-Learn-CDN %[var(txn.learn_cdn)] if learn_page { ssl_fc }
    use_backend default-backend if learn_page { ssl_fc }
    http-request allow if learn_page { ssl_fc }
{%- endif %}

    # CVE-2026-109618 (GHSA-w8hw-w9fx-j79w, PHP "RCE via OOM corruption"),
    # vector (a): a multipart/form-data body with no declared length is not
    # bounded by post_max_size -- PHP's multipart parser keeps reading it. A
    # body WITH a Content-Length is checked against post_max_size before it is
    # parsed. So a multipart request must carry exactly what every browser and
    # HTTP library already sends for a form: a Content-Length.
    #
    # req.hdr_cnt(content-length) is the header as the client sent it, on
    # every protocol: HTTP/1.1 chunked has none (and the H1 mux DROPS a
    # Content-Length sent alongside Transfer-Encoding, so smuggling one in
    # beside chunked does not pass either); HTTP/2 and HTTP/3 have none when
    # the client streams the body. H1/H2/H3 all check a declared
    # content-length against the DATA received, so it cannot lie about the
    # length (same reasoning as the WAF body stamp below).
    # Browsers send content-length for form posts and FormData uploads on
    # h1/h2/h3; the only body a browser sends without one is a fetch() with a
    # ReadableStream body (Chrome, h2/h3 only, `duplex: 'half'`), which is not
    # what form uploads use.
    #
    # Not WAF-gated and not exempt for trusted IPs: this is a protocol
    # guarantee the vulnerable parser needs, independent of Coraza and its
    # mode. req.fhdr (not req.hdr) so a comma inside the value cannot split it.
    # The rest of the advisory (part-header floods, empty file controls, deep
    # field names) needs the body and lives in coraza-spoa/overrides.conf
    # (209610-209616). Remove once patched PHP is on every customer image.
    acl is_multipart_form req.fhdr(content-type) -m sub -i multipart/form-data
    http-request deny deny_status 400 hdr x-whp-edge-block "multipart-without-content-length" if is_multipart_form !{ req.hdr_cnt(content-length) gt 0 }
{%- if coraza_spoe_backend %}

    # Coraza WAF inspection via SPOE. Runs AFTER rate-limit and IP-block
    # guards (no point asking the WAF about requests we're already dropping)
    # and AFTER the real-client-IP resolution (so Coraza sees the right src).
    filter spoe engine coraza config /etc/haproxy/coraza-spoe.cfg

    # --- Make Coraza actually see the request body -------------------------
    # send-spoe-group sends `req.body` = whatever body bytes are in the buffer
    # AT THAT MOMENT. Without buffering that is usually NOTHING: measured on
    # haproxy 3.0.11 + coraza-spoa v0.7.1, a 14-byte `content=$a($b)` POST
    # whose body was written in a second send() right after the headers
    # passed 933180 (an enforced rule) uninspected, while the identical bytes
    # in one send() were blocked. A body sent 2s late, or after an
    # `Expect: 100-continue`, was never inspected at all.
    #
    # `option http-buffer-request` makes HAProxy wait, before evaluating the
    # http-request rules, until the WHOLE body is in or the buffer is full,
    # bounded by `timeout http-request` (30s, hap_header.tpl). It answers
    # `Expect: 100-continue` itself so the client actually sends the body.
    # It does NOT hold uploads: once one buffer (tune.bufsize, 16 KB) is full
    # the request is forwarded and the rest streams through as before -- a
    # 50 MB upload is not stored at the edge.
    option http-buffer-request

    # Exactly one Content-Type, or 400. With two Content-Type lines Coraza and
    # the backend disagree about what the body IS: Coraza evaluates every value
    # (`text/xml` on either line selects its XML processor, which accepts a
    # form body without error), while Apache merges the lines with ", " and
    # PHP cuts the media type at the first ',' / ';'. Measured (Coraza v3.7.0
    # + PHP 8.3): `application/x-www-form-urlencoded` + `text/xml` puts the
    # payload in $_POST with nothing inspected. req.fhdr_cnt counts header
    # LINES, so a single comma-joined value (which browsers produce when a
    # script calls setRequestHeader twice) is not affected here; that form is
    # parsed consistently enough by both sides (see the report's matrix).
    # Browsers, curl, PHP-curl and the common HTTP libraries send one line.
    http-request deny deny_status 400 if { req.fhdr_cnt(content-type) gt 1 }

    # Tell Coraza whether it got the whole body. Coraza cannot tell on its
    # own (REQUEST_BODY_LENGTH is only filled by the urlencoded/raw
    # processors), and the difference matters: a TRUNCATED JSON body, or a
    # multipart body cut inside a boundary/part header, fails to parse by
    # construction, so the body-parse-error rules (200002/200003) may only
    # deny a COMPLETE body. WHP's generated Coraza rules
    # (regenerate-coraza-overrides.sh) key on this header:
    #   complete -> 200002/200003 deny on multipart/JSON (enforce mode)
    #   partial  -> 200002/200003 removed for this request (every mode)
    #
    # With a Content-Length: complete iff req.body_len (buffered) equals the
    # Content-Length HEADER value (req.hdr_val). NOT req.body_size: that is
    # "buffered + htx->extra", and in HAProxy 3.0 only the H1 and H2 muxes
    # set htx->extra from Content-Length -- the H3 mux never does (h3.c), so
    # over HTTP/3 req.body_size == req.body_len and every body cut at one
    # buffer was stamped `complete`. Measured: whp01 logged 73,795 H3
    # `complete` and 0 `partial` (Oct 6-19 2026); a 265,778-byte Divi save
    # over H3 reached Coraza as its first ~15 KB, failed to parse and was
    # 403'd by WHP's 991900020. H1/H2/H3 all validate Content-Length against
    # the DATA actually received (h3.c rejects a mismatch), so the header is
    # a protocol-independent "how long the body really is".
    # Without one (HTTP/1.1 chunked, HTTP/2-3 without content-length) HAProxy
    # 3.0 has no "end of message" fetch and req.body_size is just what is
    # buffered. But http-buffer-request only releases the request early when
    # the body ENDED or the buffer FILLED (a stalled body gets a 408 instead),
    # and body + headers well below one buffer (12 KB of the ~15 KB usable)
    # cannot have filled it. So that is complete, anything else partial.
    # Without this branch an attacker only had to add
    # `Transfer-Encoding: chunked` to escape enforcement (measured).
    #
    # Client-supplied copies are deleted FIRST so it cannot be forged, and it
    # is deleted again after the SPOE call so backends never see it.
    # txn.waf_body is also logged (`wafb=` in the log-format above) so the
    # complete/partial mix is measurable per host.
    http-request del-header X-WHP-WAF-Body
    http-request set-var(txn.waf_body_size) req.hdr_val(content-length) if { req.hdr_cnt(content-length) eq 1 }
    http-request set-var(txn.waf_body) str(complete) if { var(txn.waf_body_size) -m found } { req.body_len,sub(txn.waf_body_size) eq 0 }
    http-request set-var(txn.waf_body) str(partial) if { var(txn.waf_body_size) -m found } !{ req.body_len,sub(txn.waf_body_size) eq 0 }
    # The whole head shares the buffer with the body (txn.waf_head_len, above).
    http-request set-var(txn.waf_hdrs_len) var(txn.waf_head_len) if !{ var(txn.waf_body_size) -m found } { req.body_len gt 0 }
    http-request set-var(txn.waf_body) str(complete) if { var(txn.waf_hdrs_len) -m found } { req.body_len,add(txn.waf_hdrs_len) lt 12288 }
    http-request set-var(txn.waf_body) str(partial) if !{ var(txn.waf_body_size) -m found } { req.body_len gt 0 } !{ var(txn.waf_body) -m found }
    # req.hdr_val() above is a signed 32-bit number: a Content-Length of
    # 2^32+k reads as k, so a body cut after k bytes looked complete, and
    # rules that relax for a `complete` body applied to it. A length of more
    # than nine digits never fits a buffer: partial, whatever was counted.
    http-request set-var(txn.waf_body) str(partial) if { req.hdr_cnt(content-length) gt 0 } !{ req.fhdr(content-length) -m reg ^0*[0-9]{1,9}$ }
    # A very large head leaves too little room to judge the body: stamp it
    # partial.
    acl waf_bodyless_method method GET HEAD OPTIONS
    acl waf_large_head var(txn.waf_head_len) -m int ge 12288
    http-request set-var(txn.waf_body) str(partial) if waf_large_head !waf_bodyless_method !{ var(txn.waf_body) -m found }
{%- if coraza_deny_unseen_body %}
    # HAPROXY_CORAZA_DENY_UNSEEN_BODY (opt-in): refuse such a request unless
    # the whole body is in.
    acl waf_body_complete var(txn.waf_body) -m str complete
    acl waf_may_have_body req.hdr_cnt(content-length) gt 0
    acl waf_may_have_body req.hdr_cnt(transfer-encoding) gt 0
    http-request deny deny_status 431 hdr x-whp-edge-block "headers-too-large-to-inspect" if waf_large_head !waf_body_complete waf_may_have_body
    http-request deny deny_status 431 hdr x-whp-edge-block "headers-too-large-to-inspect" if waf_large_head !waf_body_complete !waf_bodyless_method
{%- endif %}
    http-request set-header X-WHP-WAF-Body %[var(txn.waf_body)] if { var(txn.waf_body) -m found }
{%- if waf_learn_map %}
    http-request set-header X-WHP-WAF-Learn %[var(txn.learn_id)] if { var(txn.learn_id) -m found }
{%- endif %}
{%- if coraza_skip_static %}

    # --- Skip inspection of plain static files (opt-in) --------------------
    # HAPROXY_CORAZA_SKIP_STATIC. A request that meets EVERY condition here is
    # not sent to Coraza; `wafb=skip` marks it in the access log. Everything
    # above (IP blocks, rate limits, WordPress gates, denies) still applies.
    #
    # The list is positive: anything it does not describe is inspected.
    #   * GET / HEAD, no body (nothing buffered, no Content-Length, no
    #     Transfer-Encoding) and no Upgrade.
    #   * Path under /wp-content/ or /wp-includes/ at the ROOT only (WordPress
    #     in a subdirectory is inspected). The path was normalised at the top
    #     of this frontend and is what the backend receives.
    #   * Only letters, digits and _ @ + ~ - between single dots and slashes:
    #     no percent-escape, ";", backslash, control or non-ASCII byte, "..",
    #     "//", leading or trailing dot.
    #   * No dot in any directory name, so /wp-content/x.php/y.css (PATH_INFO,
    #     which runs x.php) is inspected. No script suffix inside the file name
    #     either: Apache's AddHandler runs x.php.css as PHP.
    #   * The last suffix is a static asset type, lower case (upper case only
    #     for camera-style image names).
    #   * No query string, or exactly ver=<safe characters>.
    #   * Request head, as received, well below the buffer size.
    #
    # The edge cannot know whether the file exists. A request for a missing
    # one reaches the site's rewrite rules (WordPress: index.php) with headers
    # and cookies that Coraza has not seen.
    acl waf_static_method method GET HEAD
    acl waf_static_path path -m reg '^/wp-(content|includes)/([A-Za-z0-9_@+~-]+/)*[A-Za-z0-9_@+~-]+([.][A-Za-z0-9_@+~-]+)*[.](css|js|map|png|jpg|jpeg|gif|webp|avif|svg|ico|woff|woff2|ttf|eot|mp4|webm|PNG|JPG|JPEG)$'
    acl waf_static_script path -i -m reg '[.](php[0-9]?|phtml|pht|phar|phps|cgi|pl|py|sh|asp|aspx|jsp|shtml)[.]'
    acl waf_static_query query -m reg '^(ver=[A-Za-z0-9._-]{0,64})?$'
    http-request set-var(txn.waf_static) bool(true) if waf_static_method waf_static_path !waf_static_script { var(txn.waf_head_len) -m int lt 12288 } !{ req.body_len gt 0 } !{ req.hdr_cnt(content-length) gt 0 } !{ req.hdr_cnt(transfer-encoding) gt 0 } !{ req.hdr_cnt(upgrade) gt 0 }
    http-request unset-var(txn.waf_static) if { query -m found } !waf_static_query
    http-request set-var(txn.waf_body) str(skip) if { var(txn.waf_static) -m found }
{%- endif %}

    http-request send-spoe-group coraza coraza-req{% if coraza_skip_static %} if !{ var(txn.waf_static) -m found }{% endif %}
    http-request del-header X-WHP-WAF-Body
{%- if waf_learn_map %}
    http-request del-header X-WHP-WAF-Learn

    # --- WAF learn sessions, part 4 of 4: let this request pass? ------------
    # Only a denial by the anomaly score (949110) or by 933180, which has a deny
    # of its own, and only if Coraza's list of matched rules is there and names
    # none of these, which would have been denied for themselves:
    #   921xxx request smuggling, 944xxx Log4Shell family, 190000-199999 the
    #   detection-only copies of other denies (coraza-spoa/pre-crs-denies.conf),
    #   2096xx.
    # Cases: scripts/test-fixtures/waf-learn-cases.json. WHP decides the same
    # way from the same cases; change both.
    acl learn_rule var(txn.coraza.ruleid) -m str 949110 933180
    acl learn_rules_listed var(txn.coraza.rule_ids) -m reg ^[0-9]+(,[0-9]+)*$
    acl learn_never var(txn.coraza.rule_ids) -m reg -- (^|,)(921[0-9]{3}|944[0-9]{3}|19[0-9]{4}|2096[0-9]{2})(,|$)
    http-request set-var(txn.waf_learn_pass) bool(true) if { var(txn.learn_id) -m found } { var(txn.coraza.action) -m str deny } learn_rule learn_rules_listed !learn_never
    http-request set-var(txn.learn_log) var(txn.learn_id),concat(:pass) if { var(txn.waf_learn_pass) -m bool }
{%- endif %}

    # Enforce Coraza's verdict. The SPOA sets var(txn.coraza.action) to
    # "deny" / "drop" / "redirect" when a rule with the corresponding
    # disruptive action fires (depends on SecRuleEngine mode + per-rule
    # ctl:ruleEngine overrides). Without these rules, Coraza would inspect
    # but never block.
    #
    # On request-phase deny we return a rendered HTML page that surfaces the
    # request reference (the unique-id) so a customer who's been blocked
    # incorrectly can open a support ticket and quote it. lf-file expands
    # log-format expressions inside the file at response time, so
    # %[unique-id] / %[req.hdr(host)] / etc. get substituted live.
    # Response-phase deny stays as a bare 403 — outbound blocks are rare in
    # our config (Coraza response inspection is disabled by default) and
    # an HTML body on a 403 generated mid-response could land mid-stream.
    http-request return status 403 content-type "text/html; charset=utf-8" hdr waf-block "request" hdr x-request-reference "%[unique-id]" lf-file /haproxy/errors/403-waf.html if { var(txn.coraza.action) -m str deny }{% if waf_learn_map %} !{ var(txn.waf_learn_pass) -m bool }{% endif %}
    http-response deny deny_status 403 hdr waf-block "response" hdr x-request-reference "%[unique-id]" if { var(txn.coraza.action) -m str deny }{% if waf_learn_map %} !{ var(txn.waf_learn_pass) -m bool }{% endif %}
    http-request silent-drop if { var(txn.coraza.action) -m str drop }
    http-response silent-drop if { var(txn.coraza.action) -m str drop }
    http-request redirect code 302 location %[var(txn.coraza.data)] if { var(txn.coraza.action) -m str redirect }
    http-response redirect code 302 location %[var(txn.coraza.data)] if { var(txn.coraza.action) -m str redirect }

    # FAIL-OPEN on SPOA error. Upstream's example does the opposite — denies
    # 500 if var(txn.coraza.error) is set — but for a hosting platform we'd
    # rather lose WAF coverage briefly than 503 customer sites. The error
    # variable still gets set, so monitoring can observe it.
{%- endif %}
