# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Development Commands

### Testing
- **API Testing**: `./scripts/test-api.sh` - Tests all API endpoints with optional authentication
- **Certificate Request Testing**: `./scripts/test-certificate-request.sh` - Tests certificate generation endpoints
- **Stick-table contract**: `python3 scripts/test-stick-table-contract.py` - offline; holds the templates' `store` clauses, `STICK_TABLE_FIELD_CONTRACT`, and every consumer to each other. Run it after touching any `stick-table` line.
- **Runtime-map contract**: `python3 scripts/test-runtime-map-contract.py` - offline; asserts the runtime map commands are `@1`-prefixed, reference the map by FILE PATH (never `#<id>`), carry the value `1`, and that every captured rejection is classified as a failure. Run it after touching any `add map`/`del map`/`clear map` path.
- **Certificate destruction safety**: `python3 scripts/test-cert-write-safety.py` - offline; asserts a live `.pem` is never truncated, removed, or its certbot lineage deleted while any configured domain still references it (one bundle serves many names, so `ssl_cert_path` is routinely shared). Run it after touching any `os.remove`/`certbot delete`/PEM-write path.
- **API thread-pool safety**: `python3 scripts/test-gunicorn-socket-timeouts.py` - runs REAL gunicorn (~60s); asserts a silent/half-written client cannot pin a gthread pool thread (per-connection socket timeout, `HAPROXY_MGR_CLIENT_TIMEOUT`), 2050 never-sending connections are reaped (`HAPROXY_MGR_FIRST_BYTE_TIMEOUT`), slowloris header drips are cut (`HAPROXY_MGR_HEADER_DEADLINE`, counted from enqueue), 40 reconnecting drippers cannot starve legit requests, the :8000 peer filter (`HAPROXY_MGR_API_ALLOWED_PEERS`) refuses non-allowed peers, slow legit requests are not cut off, the wedge watchdog (`HAPROXY_MGR_WEDGE_SECONDS`) replaces a fully stuck worker, and an in-process call to a stalled upstream times out. Run it after touching `haproxy_gunicorn_worker.py`, start-up.sh's gunicorn lines, or upgrading gunicorn (the worker overrides gthread internals: `enqueue_req`, `accept`, `on_client_socket_readable`, `murder_keepalived`, `handle`, `handle_request`).
- **Panel app route**: `python3 scripts/test-panel-app-route.py` - settings file validation, render (absent/invalid file = same config), and behaviour on a real haproxy with a fake panel and a fake SPOE agent (skips the live part without haproxy unless `REQUIRE_REAL_HAPROXY=1`). Run it after touching `panel_app` blocks in `hap_listener.tpl`, `hap_panel_app_backend.tpl` or `panel_app_route()`. README "Panel app route".
- **WAF body inspection**: `python3 scripts/test-waf-body-inspection.py` - offline (runs in the image build); pins `option http-buffer-request`, the `X-WHP-WAF-Body` complete/partial stamp (strip -> stamp -> SPOE -> strip), `tune.bufsize` against the 100 ms SPOE fail-open budget and the 65535-byte SPOP frame cap, and Coraza's body limits in `coraza-spoa/config.yaml`. Run it after touching the Coraza block, `tune.bufsize`, or the SPOE engine.
- **WAF learn sessions**: `python3 scripts/test-waf-learn-api.py` - offline (runs in the image build); store, map file and API behind `HAPROXY_WAF_LEARN`. The map key holds a hash of the cookie: never log a `HaproxyCliError` from that code (it quotes the command). Write the map file under the reload lock, then the runtime map, then read it back. README "WAF learn sessions".
- **WAF learn enrolment**: `python3 scripts/test-waf-learn-enrol.py` - real haproxy, the :8080 page, the access log field and the whole chain (runs in the image build). `WRITE_FIXTURES=1` renews `scripts/test-fixtures/waf-learn-access-log.txt`, which WHP's log parser tests copy.
- **WAF learn rules**: `python3 scripts/test-waf-learn-rules.py` - real haproxy and a fake SPOP agent (runs in the image build). `WAF_LEARN_CORAZA=<host:port>` adds a test against the real coraza-spoa image with `SecRuleUpdateActionById 949110 "ctl:ruleEngine=On"`. `scripts/test-fixtures/waf-learn-cases.json` decides what may pass; the WHP panel has a copy, change both. With `HAPROXY_WAF_LEARN` off the rendered config must stay byte-identical.
- **Coraza application exclusions (Dolibarr)**: `cd coraza-spoa/waf-tests && go test -count=1 ./...` - runs the REAL Coraza v3.7.0 + CRS 4.25.0 against `coraza-spoa/app-exclusions.conf` and the baked `overrides.conf` in WHP's enforce profile (949110 promoted). Asserts the blocked Dolibarr HTML-signature POST now passes (urlencoded and multipart), the same HTML in a non-editor argument, in `signature` on a non-Dolibarr path, without the Dolibarr cookie/CSRF token, with a query-borne copy, or with a `<script>`/`onerror=`/SQLi payload still blocks, and pins the file's invariants (pass-only, `ruleRemoveTargetById` on `ARGS:<name>` only, reserved ids 992900001-099, reviewed rule list, never 949). Also runs as the `waftest` stage of `coraza-spoa/Dockerfile`, so a failure fails the image build. The multipart denies 209630-209640 and 209646-209649 are OPT-IN: rule 992909630 removes them unless the container env has `CORAZA_MULTIPART_STRICT=log` (match + audit log with their own ids, never deny: action `whpmpdeny`, `mpguard/strict.go`) or `=1` (deny in every mode); WHP sets `log` by default, `1` per server. `TestMultipartStrictGate`, `TestMultipartStrictLogMode` and `TestMultipartStrictLogModeAudited` pin the states, every other waf-test runs with `1`. `multipart_test.go` pins the multipart parser-differential denies 209630-209640 in `overrides.conf` (`filename*=`/`name*=`, repeated params, non-canonical Content-Disposition or request Content-Type, two Content-Type headers, a Go parse error on a complete body): each shape is denied in the image and enforce profiles, normal browser/WordPress/CF7/curl multipart passes. `rawbody_test.go` pins 209646-209649, fed by `coraza-spoa/mpguard/` (a raw-body Go pre-check compiled into the binary in front of Coraza's multipart processor: data after the close, non-canonical/bare-LF delimiter lines, non-identity Content-Transfer-Encoding or a 4 KB+ header/preamble line split at PHP's 5120-byte buffer, no close on a complete body): bypasses denied with RCE/XSS/SQLi payloads, complete or partial; browsers, WordPress, CF7, Gravity Forms, curl, Go, Python and truncated large uploads pass. Real-PHP proof: `coraza-spoa/waf-tests/php-parity/run.sh` (Docker; PHP 8.3 + 8.5, includes a random-body parity fuzz). Run it after touching `app-exclusions.conf`, `overrides.conf`, or bumping the coraza-spoa pin. `deny_order_test.go` pins `pre-crs-denies.conf`: detection-only copies (1996xx) of the 2096xx denies, which must change no verdict (`DENY_ORDER_FULL=1` runs every strict mode, ~2 min). Change a 2096xx condition in both files.
- **Superseded-cert retirement**: covered by the same file (`TestRetirementRules`, `TestSanOverlapRetirement`). A new bundle retires any OTHER pem/lineage sharing ANY name (CN or SAN) with it - the pem moved to `cert-retired/`, the lineage's live+archive+renewal moved TOGETHER to `/etc/letsencrypt/retired/<stamp>/` (leaving archive/ behind makes certbot refuse the name forever), never deleted; the bundle's own `--cert-name` lineage is `live/<primary>` exactly and is never retired - unless that cert is still the only valid one for a name this edge serves (`retirement_blockers()`). `GET /api/capabilities` advertises this to WHP, which must not use whole-site re-bundling without it. Expired pems already in the crt dir are moved to `cert-retired/` by `cert_retire_expired_pems` (never the last pem, never `default_self_signed_cert.pem`). Expired lineages are never published (`cert_is_expired` in `cert-publish-lib.sh`, `leaf_is_expired()` in Python). Fixtures: `scripts/test-fixtures/san-certs/`.
- **Multi-arch index assembly (coraza-spoa)**: `python3 scripts/test-assemble-multiarch-index.py` - offline (NOT run in the image build; it also reads `.gitea/workflows/build-push-coraza.yaml`); `scripts/assemble-multiarch-index.sh` turns the by-digest amd64 + arm64 pushes into the tag(s): arm64 is attached only if THIS run's arm64 step outcome is `success` (failure => amd64-only tag, never a stale arm64), a bad amd64 digest publishes nothing. `scripts/e2e-coraza-multiarch.sh` rehearses the whole thing against throwaway local registries (see coraza-spoa/README.md "Multi-arch").
- **Main image is multi-arch or nothing**: `build-push.yaml` requires amd64 AND arm64 (no `continue-on-error`; the assemble script gets `--require-arm64`), so a failure on either fails the run and moves no tag. arm64 is built natively on the `arm64` runner (no secrets there; it uploads an OCI tarball, which the x86 job treats as untrusted: `scripts/check-oci-layout.py` validates it and pinned `crane` copies it, never `FROM`; test `python3 scripts/test-check-oci-layout.py`) when `scripts/select-arm64-runner.py` sees it online, else under QEMU (needs secret `RUNNER_STATUS_TOKEN`: org owner, `read:organization`; unset = always QEMU). Test: `python3 scripts/test-select-arm64-runner.py` (offline, NOT run in the image build). The coraza-spoa workflow above still falls back to amd64-only. The build gate therefore has to pass under QEMU: keep wall-clock and `/proc` assumptions in suites emulation-safe.
- **Publish verify gate**: `python3 scripts/test-verify-published-tags.py` - offline (needs `jq`; NOT run in the image build); `scripts/verify-published-tags.sh` is the last build-push.yaml step: every tag in every registry must resolve, carry the assembled platforms, and share ONE index digest. The digest is the sha256 of `imagetools inspect --raw` cross-checked against the text `Digest:` line / bare `--format` output (buildx 0.28 ignores `--format` and prints full text; CI run 5381).
- **Supervisor fast relaunch**: `python3 scripts/test-haproxy-supervisor-relaunch.py` - runs in the image build; needs a real `haproxy` (skips without one). Starts a real master, runs the real `haproxy-supervisor.sh`, SIGABRTs the worker and asserts a new master is serving < 3 s after the old one exits (under arm64 emulation: 4 x the measured cost of haproxy alone, clamped to 5-10 s), started from bash (python stub never ran), marker present during and gone after, no second master, invalid config -> python fallback. `scripts/test-haproxy-supervisor.py` (stubs, ~60 s) covers the fast/fallback/idempotency logic. Run both after touching `haproxy-supervisor.sh`.
- **API input validation**: `python3 scripts/test-api-input-validation.py` - runs in the image build. Anything rendered into `haproxy.cfg`, a map file or a CLI command goes through the `clean_*` checks in `haproxy_manager.py`, on API input and again when stored values are rendered.
- **Custom templates**: `python3 scripts/test-custom-templates.py` - runs in the image build; `HAPROXY_CUSTOM_TEMPLATE_DIR` (default `/haproxy/custom-templates`, host-mounted) is searched after `templates/`, so a built-in wins a name clash (warned). Real `haproxy -c` of a custom template is in `scripts/validate-rendered-config.py`. See README "Custom Templates".
- **Per-host thread count knob**: `python3 scripts/test-nbthread-knob.py` - runs in the image build; `HAPROXY_NBTHREAD` (container env, 1-64; invalid/unset = ignored) renders `nbthread N` in `global` ONLY when set, so every other host's config is byte-identical. Real `haproxy -c` of `nbthread 1` is the `nbthread-1` scenario in `scripts/validate-rendered-config.py`. WHP side: `/etc/whp/edge-nbthread` -> `lib-edge-container.sh` -> `docker run -e` at recreate.
- **Health-check timing**: `python3 scripts/test-health-check-timing.py` - runs in the image build; one `default-server inter 30s fastinter 10s downinter 30s rise 2 fall 3` in `defaults` + `spread-checks 50` in `global` (hap_header.tpl), never per server line; the Coraza SPOA server keeps `inter 2s`. Pins that a dead backend is still detected in <= 2 min and that `fastinter` (which sizes the post-reload start-up stagger window) stays >= 5s. Real `haproxy -c` coverage: the `check-timing`/`spread-checks` assertions in `scripts/validate-rendered-config.py`.
- **Check before store**: `python3 scripts/test-config-precheck.py` - runs in the image build with a real `haproxy`. `POST /api/domain` goes through `commit_change()` (scratch DB copy, `haproxy -c` on a candidate, then store). The check only ever refuses a new change: publishing and start-up write and roll back as before, and never leave out or rewrite a backend to make a config pass. A new write that takes free-form values into the config must use it too.
- **Default splash**: `python3 scripts/test-default-splash.py` - offline (runs in the image build); unrouted hosts (server hostname, bare IP, unknown names) are answered by `http-request return ... file /haproxy/errors/default-splash.html` BEFORE the Coraza SPOE call, never for a routed host (`routed_hosts.list`/`routed_wildcards.list`, written by `generate_config()` from the routing rows and in the rollback set), never for ACME/blocked/suspended. Run it after touching the splash block, the routing ACL templates, or the domain loops in `generate_config()`. See README "Default Splash".
- **gunicorn access logging**: `python3 scripts/test-gunicorn-access-logging.py` - real gunicorn; :8080 has no access log, :8000 access goes to `/var/log/haproxy/api-access.log` (rotated by `scripts/gunicorn-access-rotate.py`), nothing per-request on stdout (journald rate-limit/Graylog flood), gunicorn errors stay on stderr. See docs/logging.md. Run after touching start-up.sh's gunicorn lines.
- **is_local / bridge-gateway scope**: `python3 scripts/test-is-local-acl.py` - offline (runs in the image build); `is_local` is legacy loopback + 10/8 + 172.16/12 + 192.168/16 by DEFAULT (non-WHP compatibility) and loopback only (no overlap with any private range) when `HAPROXY_LOCAL_LOOPBACK_ONLY=1` (WHP sets it), every rule that used `!is_local` still does, `is_bridge_gateway` is `always_false` by default and, when opted in, exempt from the five global limits only (never a WordPress gate), `bridge_gateways()` parsing (no auto-detection, warn once), the localhost probes after `track-sc0` and before any blocking rule; with a real `haproxy` (image build) it also drives the extracted rules: probes answer only for Host localhost/127.0.0.1, `/.edge-health/../wp-json/batch/v1` is still gated, and a default-config source over 100 errors/30s is tarpitted while both probes still answer 200 at once. Run it after touching the whitelist ACLs or the limit rules.
- **Access log receiver**: `python3 scripts/test-access-log-receiver.py` - offline (runs in the image build); one datagram = one line (PRI stripped, control chars neutralised), size cap + gzip generations, write errors drop without raising, real UNIX-socket path. Run it after touching `haproxy-log-receiver.py` or the `log` line in `hap_header.tpl`.
- **Verified reloads**: `python3 scripts/test-master-reload.py` - offline (runs in the image build with `REQUIRE_REAL_HAPROXY=1`; needs `socat`; the `TestRealMaster` cases also start a REAL `haproxy -W -db -S` master: they skip without the binary, but FAIL when `REQUIRE_REAL_HAPROXY=1`, so the image build cannot silently lose them). `master_reload()` in haproxy_manager.py is the ONLY way Python sends `reload`, and `haproxy_master_reload()` in `scripts/cert-publish-lib.sh` the only way the shell scripts do. socat's exit status proves nothing: the master answers a rejected reload in the BODY with exit 0, and with socat's default `-t 0.5` a reload slower than 0.5 s answers NOTHING with exit 0 (both measured on 3.2.28). Success = `Success=1` header (the FIRST line of a real answer; authoritative over marker text in the log below it) + `Loading success.` AND `show proc` showing the master reload counter up (or a new master) and a worker pid not there before. A `Success=0` header (or `[ALERT]`/`Loading failure` without a Success line) = `load_failed`; an unconfirmed `Success=1` (no `Loading success.`, socat error) is `rejected`, never `load_failed`: no retry; `reload_haproxy_safely()` rolls back and reloads the restored set. Busy/empty/refused/"success but no new worker" is retried once, then fails WITHOUT rollback and WITHOUT `promote_current_config_to_backup()` (the config validated). Unparsable `show proc` = success with `verified='body-only'`, logged at ERROR and NEVER promoted to the known-good backup (the real-master tests catch a HAProxy bump that breaks the parser). Serialized across threads and processes (threading.Lock + flock on `HAPROXY_RELOAD_LOCK`, default `/run/haproxy-reload.lock`, shared with the shell helper, which refuses a symlinked lock; every shell helper run inside `$(...)` under the lock, and every sleep, closes the lock fd first and every socat runs under `timeout`, so a killed script leaves no child holding the lock beyond short text filters); a caller that waited while a reload sent after its request was verified is coalesced onto it. Lock waits are bounded: `lock_wait` is a REQUIRED keyword argument of `master_reload()` (a static test rejects missing/`None` waits and aliasing in API paths); `None` = `HAPROXY_RELOAD_LOCK_WAIT` (invalid -> default) else the holder's worst case (`_reload_holder_worst_case()`) + 5 s, API handlers `HAPROXY_RELOAD_API_LOCK_WAIT` (30 s), IP block/unblock `attempts=1, lock_wait=10` (their response never depends on the reload), so a hung master cannot pin every gunicorn thread and fail `/health`. Never log "reloaded successfully" unless verified. A fake master-CLI socket drives success, body load failure, stale marker under `Success=1`, `Success=1` with socat error, busy with clean exit, success-but-counter-never-moves (the production case), slow answer, slow worker start, garbled `show proc`, lock timeout, coalescing, concurrent threads/processes/shell, and a shell script killed mid-reload and mid-`show proc`; `scripts/test-cert-scripts.py` covers the same through renew/sync-certificates.sh. Run it after touching any reload path, `show proc` parsing, or `cert-publish-lib.sh`.
- **Runtime CLI client + operator tool**: `python3 scripts/test-hapctl.py` - runs in the image build with `REQUIRE_REAL_HAPROXY=1` (its `TestRealMasterTool` cases start a real `haproxy -W -db -S` master and FAIL without the binary there). `haproxy_cli_client.py` (stdlib only, no import side effects) is the ONE runtime-API client: `haproxy_manager.haproxy_cli()`/`_cli_send`/`HaproxyCliError` re-export it, and `scripts/hapctl.py` (behind the thin shims `clear-ip.sh`, `manage-blocked-ips.sh`; `show-edge-ip-rates.sh` uses `hapctl.py raw` for the socket only) imports it. The transport is a direct UNIX-socket exchange: send one line, half-close, read to EOF under a deadline (`HAPROXY_CLI_TIMEOUT`, 30 s, for the tool; `HAPROXY_CLI_API_TIMEOUT`, 10 s, for the API); EAGAIN on connect (full accept backlog) is retried until the deadline; deadline first = `HaproxyCliTimeout` (a `HaproxyCliError` with EMPTY `.responses`, so it can never look like `Key not found.` or an empty map). NOT socat: socat exits 0 on its own timeouts (default `-t 0.5`, and with any `-t`/`-T`, measured on 1.8.0.0), so a slow worker's empty/partial answer was indistinguishable from a mutation's empty success. Never reintroduce `| socat` in the operator scripts (static test). IP arguments are validated (bare IPv4/IPv6, CIDR only for map entries) before anything is sent. block/unblock/clear write the map file (atomically, canonical IPs) under the reload flock (bounded, `HAPCTL_LOCK_WAIT`, never write the stamp) and send the runtime command AFTER releasing it, so a reload in flight cannot drop the change and a hung worker cannot block reloads; table commands take no lock. API runtime calls use `HAPROXY_CLI_API_TIMEOUT` (10 s); `sync_blocked_ips`/`clear_expired_blocks` stop their per-IP loop at the first `HaproxyCliTimeout` (`stop_on_timeout=True`) and report partial, and `clear_expired_blocks` commits its DB delete before any runtime call. The shims keep the old usage text/stdout/exit codes (goldens captured from the old scripts against a real 3.2.26 master); exit 1 is new only where the old script printed success for something HAProxy rejected or never answered. Run it after touching `haproxy_cli_client.py`, `haproxy_cli()` or the operator scripts.
- **Manual Testing**: Run `curl` commands against `http://localhost:8000` endpoints as shown in README.md

### Reading stick tables (and why it is easy to get silently wrong)

`/tmp/haproxy-cli` is HAProxy's **master** CLI socket. Worker commands
(`show table`, `show map`, `add map`, ...) need an `@1` prefix. Without it
HAProxy answers `Unknown command: 'show', ...` **and socat still exits 0** — so
an exit-status check passes and the help text gets parsed as data. Always use
`haproxy_cli(cmd, worker=True)` in Python (or `scripts/hapctl.py` from a shell),
which inspects the response body and reads it to EOF under a deadline.

Stick-table entries are `name=value` / `name(window_ms)=value` pairs, not fixed
columns; the first token is an allocation pointer (`0x...:`), not the key. Parse
by NAME, and treat a missing field as an ERROR — never default it to `0`. The
`web` table stores only `conn_cur`, `conn_rate`, `http_req_rate`,
`http_err_rate`; it holds **no history and no counter of past blocks**. What was
actually denied/tarpitted is in the edge access log, since 2026.11.2 INSIDE the
container at `/var/log/haproxy/access.log` (in-container receiver, volume
`haproxy-logs`; README "Access Log"), not in any stick table. (2026.08.8-2026.11.1
sent it to host rsyslog on 172.18.0.1:514, which had no listener on the fleet.)

This is written down because `/api/security/stats` and `show-tarpit-ips.sh`
reported "Scan Count"/"BLOCKED" figures parsed from `gpc0`/`gpc1` — fields no
stick table has ever stored — for their entire existence. See the header of
`haproxy_tarpit_config.txt` and the contract test.

### Changing a runtime map (`add map` / `del map`)

Same socket, two more ways to fail silently — and both were live in
`add_ip_to_runtime_map()`/`remove_ip_from_runtime_map()` for their whole
existence:

* **Reference the map by FILE PATH, never `#<id>`.** Ids are assigned at
  config-parse time and move on every config regeneration (on whp01
  `blocked_ips.map` is 37, `trusted_ips.map` is 10 — there is no id 0). Use
  `add map /etc/haproxy/blocked_ips.map <ip> 1`.
* **A mutation answers NOTHING on success**, so an empty body is the only
  success — any output at all is a rejection. Worse, `@1 add map #0 <ip> 1`
  *also* answers nothing and adds nothing, so the body cannot prove an add
  worked. **Read it back** with `@1 get map <path> <key>`.
* Entries must carry the value `1`; haproxy.cfg matches with
  `map_ip(...,0) -m int gt 0`, so a valueless entry does not block.

In Python use `haproxy_cli(cmd, worker=True, expect_empty=True)` for mutations
and `runtime_map_lookup()` / `runtime_map_keys()` to verify. The runtime map is
only a fast path: `/etc/haproxy/blocked_ips.map` is authoritative and HAProxy
re-reads it on reload, so a failed runtime command must degrade to
"enforced on reload" and be reported, never swallowed.

### Running the Application
- **Docker Build**: `docker build -t haproxy-manager .`
- **Local Development**: `python haproxy_manager.py` (requires HAProxy, certbot, and dependencies installed)
- **Container Run**: See README.md for various docker run configurations

### Monitoring and Debugging
- **Error Monitoring**: `./scripts/monitor-errors.sh` - Monitor application error logs
- **External Monitoring**: `./scripts/monitor-errors-external.sh` - External monitoring script
- **Health Check**: `curl http://localhost:8000/health`
- **Log Files**: 
  - `/var/log/haproxy-manager.log` - General application logs
  - `/var/log/haproxy-manager-errors.log` - Error logs for alerting

## Architecture Overview

### Core Components

1. **haproxy_manager.py** - Main Flask application providing:
   - RESTful API for HAProxy configuration management
   - SQLite database integration for domain/backend storage
   - Let's Encrypt certificate automation
   - HAProxy configuration generation from Jinja2 templates
   - Optional API key authentication via `HAPROXY_API_KEY` environment variable

2. **Database Schema** - SQLite database with three main tables:
   - `domains` - Domain configurations with SSL settings
   - `backends` - Backend service definitions linked to domains  
   - `backend_servers` - Individual servers within backend groups

3. **Template System** - Jinja2 templates for HAProxy configuration generation:
   - `hap_header.tpl` - Global HAProxy settings, defaults, and HTTP/2 tuning
   - `hap_backend.tpl` - Backend server definitions
   - `hap_listener.tpl` - Frontend listener configurations with rate limiting
   - `hap_letsencrypt.tpl` - SSL certificate configurations
   - `hap_security_tables.tpl` - Stats frontend and security stick tables
   - Template override support for custom backend configurations (built-in, or from the host-mounted custom template folder)

4. **Certificate Management** - Automated SSL certificate handling:
   - Let's Encrypt integration with certbot
   - Self-signed certificate fallback for development
   - Certificate renewal automation via cron
   - Certificate download endpoints for external services

### Configuration Flow

1. Domain added via `/api/domain` endpoint → Database updated
2. `generate_config()` function → Reads database, renders Jinja2 templates → Writes `/etc/haproxy/haproxy.cfg`
3. HAProxy reload via the master CLI (`/tmp/haproxy-cli`) through `master_reload()` (verified from the answer body + `show proc`, never socat's exit status), or process start
4. SSL certificate generation via Let's Encrypt or self-signed fallback

### Key Design Patterns

- **Template-driven configuration**: HAProxy config generated from modular Jinja2 templates
- **Database-backed state**: All configuration persisted in SQLite for reliability
- **API-first design**: All operations exposed via REST endpoints
- **Process monitoring**: Health checks and automatic HAProxy restart capabilities
- **Comprehensive logging**: Operation logging with error alerting support

### Authentication & Security

- Optional API key authentication controlled by `HAPROXY_API_KEY` environment variable
- All API endpoints (except `/health` and `/`) require Bearer token when API key is set
- Certificate private keys combined with certificates in HAProxy-compatible format
- Default backend page for unmatched domains instead of exposing HAProxy errors

### Rate Limiting & Connection Limits (hap_listener.tpl)

- **Stick table**: `type ip size 200k expire 10m` tracking `conn_cur`, `conn_rate(10s)`, `http_req_rate(10s)`, `http_err_rate(30s)`
- Tracks real client IP via `var(txn.real_ip)` to work correctly behind Cloudflare/proxies
- **Rate limit thresholds**:
  - Tarpit at 3000 req/10s (300 req/s)
  - Hard block (deny) at 5000 req/10s (500 req/s)
  - Connection rate limit: 500/10s
  - Concurrent connection limit: 500
  - Error rate limit: 100/30s
- **Whitelist bypasses** (exempt from rate limits):
  - `is_local` — DEFAULT: 127.0.0.0/8, ::1, 10/8, 172.16/12, 192.168/16 (legacy, kept for standalone non-WHP edges). With `HAPROXY_LOCAL_LOOPBACK_ONLY=1` (WHP sets it): TCP source 127.0.0.0/8 / ::1 only (the edge container's own loopback). On WHP **never a private range**: `client-net` (Docker, from 172.16.0.0/12; default pools continue into 192.168.0.0/16) is shared with every tenant container. Exempt from everything, including the WordPress gates
  - `is_bridge_gateway` — matches NOTHING by default (`always_false`). Explicit opt-in only: `HAPROXY_BRIDGE_GATEWAY=<ipv4[,ipv4]>` (`haproxy_manager.bridge_gateways()`, exact unicast IPv4 only, no auto-detection) exempts those addresses from the five GLOBAL limits, never from the wp-login / xmlrpc / wp batch / wp-admin gates. On WHP the client-net gateway carries host callers AND every tenant hairpinning through the public IP, so enabling it re-exempts all hairpinned tenant traffic from the global limits
  - Liveness probes — `http-request return 200 ok` for `/.edge-health` and `/` when Host is `localhost`/`127.0.0.1` over plain HTTP (WHP haproxy-watchdog, old and new; in-container `healthcheck.sh`), to ANY source, after `track-sc0` (floods still counted) but before every limit/deny/WAF rule, so liveness never depends on the caller's identity. Customer domains do not expose the path. Pinned by `scripts/test-is-local-acl.py`
  - `is_trusted_ip` — source IPs listed in `trusted_ips.list`
  - `is_whitelisted` — real IPs (from proxy headers) matched in `trusted_ips.map`

### Trusted IP Whitelist Files

- `trusted_ips.list` — Source IP whitelist for rate limit bypass (one CIDR/IP per line)
- `trusted_ips.map` — Real IP whitelist for proxy-header matching (format: `<IP> 1`)
- Both files are baked into the Docker image via `COPY` in the Dockerfile
- Ship as comment-only templates (no real IPs). Add trusted IPs locally and do **not** commit them — this repo is mirrored publicly. Entries persist in the `/etc/haproxy` named volume across recreates

### Timeout Hardening (hap_header.tpl)

- `timeout http-request`: 300s -> 30s (slowloris protection)
- `timeout connect`: 120s -> 10s
- `timeout client`: 10m -> 5m
- `timeout http-keep-alive`: 120s -> 30s

### HTTP/2 Protection (hap_header.tpl)

- `tune.h2.fe.max-total-streams 2000` — limits total streams per HTTP/2 connection
- `tune.h2.fe.glitches-threshold 50` — CVE-2023-44487 Rapid Reset protection

### Stats Frontend (hap_security_tables.tpl)

- HAProxy stats page bound to `127.0.0.1:8404` (localhost only, accessible inside container)
- Template: `templates/hap_security_tables.tpl`

### Deployment Context

- Designed to run as Docker container with persistent volumes for certificates and configurations
- Exposes ports 80 (HTTP), 443 (HTTPS), and 8000 (management API/UI)
- Stats page on port 8404 (localhost only inside container)
- Management interface on port 8000 should be firewall-protected in production
- Dockerfile HEALTHCHECK runs `scripts/healthcheck.sh`: port 8000 `/health` (4s max) AND port 80 (HAProxy). WHP's `lib-edge-container.sh` passes its own `--health-cmd`, which REPLACES the image's; it must call `/haproxy/scripts/healthcheck.sh` or the fleet never probes :8000
- **The :8000 API refuses peers other than 127.0.0.1/::1 and the container's default gateway** (`HAPROXY_MGR_API_ALLOWED_PEERS`, default `127.0.0.1,::1,gateway`; ports via `HAPROXY_MGR_PEER_FILTER_PORTS`, default `8000`). haproxy-manager shares `client-net` with every tenant container; host callers arrive from the gateway via docker-proxy. Only effective with the WHP `-p 127.0.0.1:8000:8000` publish (a 0.0.0.0 publish lets a tenant hairpin through the host and arrive from the gateway). A sidecar that must call :8000 directly needs its IP added
- gunicorn uses `haproxy_gunicorn_worker.TimeoutThreadWorker` (gthread + client socket timeout + first-byte deadline + total header deadline + wedge watchdog). Stock gthread leaves client sockets blocking with NO timeout; `--timeout` only watches the main thread's heartbeat
- Supports deployment on servers with git directory at `/root/whp` and web file sync via rsync to `/docker/whp/web/`
- HAProxy is the 3.4 LTS series from haproxy.debian.net (`trixie-backports-3.4`, native OpenSSL 3.5 QUIC; defaults that 3.3/3.4 changed are pinned back in `hap_header.tpl`, see docs/upgrade-haproxy-3.4.md); exact build in `/haproxy/HAPROXY_VERSION`. Debian trixie's 3.0.11 had the DNS-resolver watchdog abort (haproxy #3101)
- HAProxy runs as `haproxy -W -db` (foreground master, started by `haproxy_manager.spawn_haproxy_master()`), NOT daemonised: `daemon` re-points the master's stderr at /dev/null and loses ALERTs and the ha_panic/watchdog thread dump. Its stderr is appended to `/var/log/haproxy/haproxy-stderr.log` (haproxy-logs volume) and `scripts/haproxy-stderr-relay.py` re-emits it on the container stderr (`haproxy-stderr: ` prefix). The in-container supervisor probes with `pidof` every `HAPROXY_SUPERVISOR_INTERVAL` (default 1 s) and, when HAProxy is gone, relaunches it DIRECTLY FROM BASH against the on-disk config (`haproxy -c` then the same `haproxy -W -db -S ...` command, detached to PID 1; ~0.8 s measured on an idle host, was 16 s through python on a starved one) and falls back to `ensure_haproxy.py` only if the config is missing/invalid or the launch fails; while recovering it keeps the marker `/tmp/haproxy-restarting` (`<epoch> <pid>`, `HAPROXY_SUPERVISOR_MARKER`) so the host watchdog does not `docker restart` on top of it; Crash evidence (dump blocks opened only by the anchored `Thread N is about to kill` header, `[ALERT]    (PID) :`, `Current worker (N) exited with code N`; ANCHORED patterns, so keywords echoed from URLs/Host/server names never match) bypasses the bucket within a budget (1000 lines / 10 min, 60 s cooldown after a bound closes a block) and goes to STDERR (journald PRIORITY 3); routine reload noise is collapsed into one `[relay] reload/start ok: N routine lines collapsed` line per reload and everything benign goes to STDOUT (PRIORITY 6; docker's journald driver does not parse `<N>` prefixes), with a per-minute `[relay] suppressed N lines` summary. `python3 scripts/test-haproxy-stderr-relay.py` (offline) covers the relay