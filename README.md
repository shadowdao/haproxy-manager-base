# HAProxy Manager

A Flask-based API service for managing HAProxy configurations, domains, and SSL certificates.
A Flask-based API service for managing HAProxy configurations with dynamic SSL certificate management and health monitoring.

To run the container:
```bash
# Without API key authentication (default)
docker run -d -p 80:80 -p 443:443 -p 443:443/udp -p 8000:8000 -v lets-encrypt:/etc/letsencrypt -v haproxy:/etc/haproxy -v /srv/haproxy-manager/custom-templates:/haproxy/custom-templates:ro --name haproxy-manager your-registry.example.com/cloud-hosting-platform/haproxy-manager-base:latest

# With API key authentication (recommended for production)
docker run -d -p 80:80 -p 443:443 -p 443:443/udp -p 8000:8000 -v lets-encrypt:/etc/letsencrypt -v haproxy:/etc/haproxy -v /srv/haproxy-manager/custom-templates:/haproxy/custom-templates:ro -e HAPROXY_API_KEY=your-secure-api-key-here --name haproxy-manager your-registry.example.com/cloud-hosting-platform/haproxy-manager-base:latest
```

## Custom Templates

**Upgrading to HAProxy 3.4 (2026.12.17):** check your templates first, see
[docs/upgrade-haproxy-3.4.md](docs/upgrade-haproxy-3.4.md).

A domain's `template_override` names a backend template, without the `.tpl`
suffix. Put your own templates in a folder on the host and mount it at
`/haproxy/custom-templates`, as the `docker run` examples here do:

```bash
-v /srv/haproxy-manager/custom-templates:/haproxy/custom-templates:ro
```

`/srv/haproxy-manager/custom-templates/hap_backend_mine.tpl` on the host is then
used by `"template_override": "hap_backend_mine"`. Start from a copy of a
built-in one:

```bash
mkdir -p /srv/haproxy-manager/custom-templates
docker cp haproxy-manager:/haproxy/templates/hap_backend_basic.tpl \
    /srv/haproxy-manager/custom-templates/hap_backend_mine.tpl
```

* A template must define both `backend {{ name }}-backend` and
  `backend {{ name }}-sse-backend`; the routing rules refer to both.
* Do not add files to `/haproxy/templates` inside the container: they are lost
  when the container is recreated. Do not mount a folder over it either, which
  hides the built-in templates.
* If a custom template has the same file name as a built-in one, the built-in
  one is used and a warning is logged.
* The folder is optional; it may be absent or empty.
* The folder must stay mounted while any domain uses a template from it. A
  domain whose backend cannot be built (template missing or failing to render,
  or no servers) gets no routing rules, and a warning names the domain and
  template. Its requests are handled as for an unconfigured host, even when a
  wildcard domain covers the name. Other sites are not affected. There is no
  fallback to another template. `POST /api/domain` returns 400 and changes
  nothing when the backend cannot be built.
* Keep real files in the folder. A symlink pointing outside it does not resolve
  inside the container.
* Templates are read when the config is generated. After editing one, call
  `GET /api/regenerate`.
* `HAPROXY_CUSTOM_TEMPLATE_DIR` changes the path inside the container.

**Moving a hand-added template.** If a container has a file or symlink you added
under `/haproxy/templates`, copy its contents into the host folder and recreate
the container with the mount:

```bash
docker exec haproxy-manager cat /haproxy/templates/hap_backend_mine.tpl \
    > /srv/haproxy-manager/custom-templates/hap_backend_mine.tpl
```

## Features

- RESTful API for HAProxy configuration management
- Database-backed configuration storage using SQLite
- Automatic HAProxy configuration generation from templates
- Let's Encrypt SSL certificate integration with auto-renewal
- Health monitoring endpoint
- Dynamic backend server management
- Template override support for custom backend configurations
- Process monitoring and auto-restart capabilities
- Socket-based HAProxy runtime API integration
- **NEW**: API key authentication for secure access
- **NEW**: Certificate renewal API endpoint
- **NEW**: Certificate download endpoints for other services
- **NEW**: Comprehensive error logging and alerting system
- **NEW**: Certificate status monitoring with expiration dates
- **NEW**: Default backend page for unmatched domains

## Security

### API Key Authentication

When the `HAPROXY_API_KEY` environment variable is set, all API endpoints (except `/health` and `/`) require authentication using a Bearer token:

```bash
# Example API call with authentication
curl -H "Authorization: Bearer your-secure-api-key-here" \
     http://localhost:8000/api/domains
```

If no API key is set, the service runs without authentication (useful for development).

## Requirements

- HAProxy
- Python 3.x
- Flask
- SQLite3
- Certbot (for Let's Encrypt certificates)
- OpenSSL (for self-signed start-up certificate)

## Web UI Interface

The HAProxy Manager includes a web-based user interface accessible at port 8000, providing:
- Domain and backend server management interface
- SSL certificate status monitoring

__Do Not Expose port 8000 to the open internet__
If you need to have it exposed to the internet, restrict it to an IP Address via IPTABLES or other firewalls.
```bash
# Allow access from the specific IP address (replace 192.168.1.100 with your IP)
iptables -A INPUT -p tcp --dport 8000 -s {YOUR_PUBLIC_IP} -j ACCEPT

# Drop all other connections to port 8000
iptables -A INPUT -p tcp --dport 8000 -j DROP
```
If you need to be able to access the web interface from multiple locations, I recommend putting it behind an authenticated Proxy like Authentik

## API Endpoints

### Health Check
Check the status of the HAProxy Manager service.

```bash
GET /health

# Response
{
    "status": "healthy",
    "haproxy_status": "running",
    "database": "connected"
}
```

### Get Domains
Retrieve all configured domains and their backend information.

```bash
GET /api/domains
Authorization: Bearer your-api-key

# Response
[
    {
        "id": 1,
        "domain": "example.com",
        "ssl_enabled": 1,
        "ssl_cert_path": "/etc/haproxy/certs/example.com.pem",
        "template_override": null,
        "backend_name": "example_backend"
    }
]
```

### Add Domain
Add a new domain with backend servers configuration.

```bash
POST /api/domain
Authorization: Bearer your-api-key
Content-Type: application/json

{
    "domain": "example.com",
    "backend_name": "example_backend",
    "template_override": null,
    "servers": [
        {
            "name": "server1",
            "address": "10.0.0.1",
            "port": 8080,
            "options": "check"
        },
        {
            "name": "server2",
            "address": "10.0.0.2",
            "port": 8080,
            "options": "check backup"
        }
    ]
}

# Response
{
    "status": "success",
    "domain_id": 1
}
```

### Enable SSL
Request and configure SSL certificate for a domain using Let's Encrypt.

```bash
POST /api/ssl
Authorization: Bearer your-api-key
Content-Type: application/json

{
    "domain": "example.com"
}

# Response
{
    "status": "success"
}
```

### Remove Domain
Remove a domain and its associated backend configuration.

```bash
DELETE /api/domain
Authorization: Bearer your-api-key
Content-Type: application/json

{
    "domain": "example.com"
}

# Response
{
    "status": "success",
    "message": "Domain configuration removed"
}
```

### Regenerate Configuration
Regenerate HAProxy configuration from database.

```bash
GET /api/regenerate
Authorization: Bearer your-api-key

# Response
{
    "status": "success"
}
```

### Reload HAProxy
Reload HAProxy configuration without restart.

```bash
GET /api/reload
Authorization: Bearer your-api-key

# Response
{
    "status": "success"
}
```

Since 2026.12.2 every reload (this endpoint, config regeneration, certificate
renewal, IP block/unblock, and `renew-certificates.sh` / `sync-certificates.sh`)
is **verified**. Before 2026.12.2 a reload HAProxy rejected was reported as
success, because socat exits 0 either way.

* **Success** means HAProxy answered `Loading success.` (`Success=1` header)
  AND its master `show proc` shows a new worker. Two weaker outcomes also
  return success: *coalesced* (another caller's verified reload, sent after
  this request, already loaded the change) and *body-only* (HAProxy said
  `Loading success.` but `show proc` could not be read; logged as an ERROR,
  and the config is not recorded as the known-good rollback target).
* **Refused config** (`Success=0` / `[ALERT]`): not retried. Config
  regeneration rolls back to the last known-good config and reloads it.
* **Busy, no answer, or a "success" HAProxy never acts on**: retried once, then
  reported as `{"status": "failed", "error": "..."}` (HTTP 500); the validated
  config stays on disk and is not rolled back.
* Reloads are serialized across processes with a lock file
  (`HAPROXY_RELOAD_LOCK`). API calls wait at most `HAPROXY_RELOAD_API_LOCK_WAIT`
  (30 s) for another reload to finish, then fail with "reload NOT sent".
* **Added latency:** a verified reload typically takes 0.1-2 s longer than the
  old fire-and-forget command. `POST`/`DELETE /api/blocked-ips` now wait for
  one verified reload attempt (at most 10 s for the lock plus one reload,
  normally under 2 s) before answering; their response does not depend on it.

## Changes HAProxy would reject

`POST /api/domain` is checked with `haproxy -c` on a copy of the database before
it is stored. A change HAProxy rejects answers `400` with its message; the
database, live config and running proxy are unchanged. `503` means another
change was still running.

Publishing and start-up are unchanged: nothing is left out of the config to make
it pass. If the stored data already fails the check, changes behave as before
(stored, not published, `500`), so bad rows can be corrected or deleted one at a
time. A new backend that fails on its own is still refused.

`GET /api/config/status` says whether the stored data passes (`ok`, `degraded`,
`failing` with HAProxy's message) and lists skipped domains and blocked IPs.
Skipped entries are also flagged on `GET /api/blocked-ips` (`skipped`, `error`).

## Operator scripts (runtime CLI)

Inside the container, `scripts/hapctl.py` is the one tool for HAProxy runtime
state. It uses the same client as the API (`haproxy_cli_client.py`): it adds
the `@1` worker prefix on the master socket (`/tmp/haproxy-cli`, falling back
to the bare command on a plain stats socket), reads each answer until HAProxy
closes the connection (deadline `HAPROXY_CLI_TIMEOUT`), and judges the answer
BODY. The old scripts piped into `socat stdio`, which exits 0 for a rejected
command and returns an EMPTY answer after 0.5 s when the worker is slow, and an
empty answer is also what a successful `add map` looks like.

The existing scripts are kept as thin shims, with the same arguments, usage text,
output and exit codes:

| Script | Runs | Changes |
|--------|------|---------|
| `clear-ip.sh <IP>` | `hapctl.py clear-ip` | Sends `clear table web key <IP>`; the old `del table` is not a HAProxy command, so the old script never cleared anything and still printed "Successfully cleared". It now exits 1 if HAProxy rejects the command or the IP is still in the table. A key that is not in the table counts as cleared. |
| `manage-blocked-ips.sh <cmd> [IP]` | `hapctl.py blocked-ips` | It exits 1 (and does not print "Blocked IP" or "Unblocked IP") when HAProxy rejects the runtime change or does not answer in time; the map file is still updated, so the next reload enforces it. `blacklist`, `unblacklist` and `auto-blacklist` now fail visibly, because the `web` table stores no `gpc` counters (HAProxy answers `Unknown data type`). block, unblock and clear write the map file under the reload lock (waiting at most `HAPCTL_LOCK_WAIT`) and send the runtime command after releasing it, so an in-flight reload cannot drop the change and a hung worker cannot block reloads. |
| `show-edge-ip-rates.sh` | its own parser; the socket exchange runs through `hapctl.py raw` | A slow or cut-off answer is now an error instead of a short table. The "Operator actions" footer text changed: it used to suggest `printf ... \| socat stdio` commands and now names `hapctl.py raw --worker [--expect-empty]` and `clear-ip.sh`. |

IP arguments must be a bare IPv4 or IPv6 address (a CIDR network is also accepted
for block and unblock, but not `/0` and not one with host bits set, such as
`10.0.0.1/8`). Anything else is refused before anything is sent: the IP is placed
into a CLI command line, where whitespace, `;` and newlines are syntax. IPs are
written and sent in canonical form (`2001:0db8::1` becomes `2001:db8::1`, so both
spellings are one entry). unblock still deletes every spelling the map file
used, because HAProxy's `del map` matches the key text byte for byte. The map
file is replaced atomically (a temp file in the same directory, then a rename)
and keeps its mode and owner. Mount it as part of a **directory**, as this
README's `docker run` examples and WHP do with `-v haproxy:/etc/haproxy`. A
single-file bind mount (`-v ./blocked_ips.map:/etc/haproxy/blocked_ips.map`)
cannot be renamed over: the rename fails with EBUSY, and that already applied
to the API's own map writes (`write_config_atomically()`).

Which socket each tool talks to:

| Who | Setting | Default |
|-----|---------|---------|
| API (`haproxy_cli()`) | none: `/var/run/haproxy.sock` if it is a socket, else the master socket | `/tmp/haproxy-cli` |
| `master_reload()`, the cert scripts' reload helper, `hapctl.py` and its shims | `HAPROXY_MASTER_SOCKET` (a test seam; it must match HAProxy's `-S`), or `hapctl.py --socket` | `/tmp/haproxy-cli` |
| `show-edge-ip-rates.sh` | `HAPROXY_SOCKET`, else `HAPROXY_MASTER_SOCKET` | `/tmp/haproxy-cli` |

`hapctl.py raw` sends ONE command line. HAProxy treats `;` as a command
separator, so `raw --worker 'a; b'` sends `@1 a; b`: only `a` reaches the
worker, `b` runs on the master, and `--expect-empty` judges the combined
answer. Use one call per command. `hapctl.py` exits 0 on success, 1 on any
failure or subcommand usage error, and 2 for an unknown subcommand.
For raw access, run `hapctl.py raw [--worker] [--expect-empty] [--timeout S] '<command>'`
(see `IP_BLOCKING_API.md`).

## New Certificate Management Endpoints

### Request Certificate Generation
Request certificate generation for one or more domains.

```bash
POST /api/certificates/request
Authorization: Bearer your-api-key
Content-Type: application/json

{
    "domains": ["example.com", "api.example.com"],
    "force_renewal": false,
    "include_www": true
}

# Response
{
    "status": "completed",
    "summary": {
        "total": 2,
        "successful": 2,
        "failed": 0
    },
    "results": [
        {
            "domain": "example.com",
            "status": "success",
            "message": "Certificate obtained successfully",
            "cert_path": "/etc/haproxy/certs/example.com.pem",
            "domains_covered": ["example.com", "www.example.com"]
        },
        {
            "domain": "api.example.com",
            "status": "success",
            "message": "Certificate obtained successfully",
            "cert_path": "/etc/haproxy/certs/api.example.com.pem",
            "domains_covered": ["api.example.com"]
        }
    ]
}
```

### Renew All Certificates
Trigger renewal of all Let's Encrypt certificates and reload HAProxy.

```bash
POST /api/certificates/renew
Authorization: Bearer your-api-key

# Response
{
    "status": "success",
    "message": "Certificates renewed and HAProxy reloaded"
}
```

### Get Certificate Status
Get status of all certificates including expiration dates.

```bash
GET /api/certificates/status
Authorization: Bearer your-api-key

# Response
{
    "certificates": [
        {
            "domain": "example.com",
            "ssl_enabled": true,
            "cert_path": "/etc/haproxy/certs/example.com.pem",
            "expires": "2024-12-31T23:59:59",
            "days_until_expiry": 45
        }
    ]
}
```

### Download Certificate Files
Download certificate files for use by other services.

```bash
# Download combined certificate (cert + key)
GET /api/certificates/example.com/download
Authorization: Bearer your-api-key

# Download private key only
GET /api/certificates/example.com/key
Authorization: Bearer your-api-key

# Download certificate only (no private key)
GET /api/certificates/example.com/cert
Authorization: Bearer your-api-key
```

## Certificate Renewal

The HAProxy Manager includes automatic certificate renewal with multiple scheduling options:

### Automatic Renewal (Container-based)
By default, a cron job runs inside the container every 12 hours to check and renew certificates:
- Runs at minute 0 of every 12th hour (12:00 AM, 12:00 PM)
- Automatically reloads HAProxy if certificates are renewed
- Logs all renewal attempts to `/var/log/haproxy-manager.log`
- Errors logged to `/var/log/haproxy-manager-errors.log`

### Manual Renewal via API
Trigger certificate renewal manually using the API:
```bash
curl -X POST http://localhost:8000/api/certificates/renew \
  -H "Authorization: Bearer your-api-key"
```

### Host-side Renewal (Recommended for Production)
For more control over scheduling, run renewals from the host machine using the provided script:

```bash
# Make the script executable
chmod +x scripts/host-renew-certificates.sh

# Add to host crontab (edit with: crontab -e)
0 */12 * * * /path/to/haproxy-manager-base/scripts/host-renew-certificates.sh

# Or run manually
./scripts/host-renew-certificates.sh
```

The host-side script:
- Executes the renewal process inside the running container
- Maintains separate host-side logs at `/var/log/haproxy-manager-host-renewal.log`
- Automatically detects if the container is running
- Supports custom container names via `CONTAINER_NAME` environment variable

See [scripts/host-crontab-example.txt](scripts/host-crontab-example.txt) for more crontab configuration examples.

### Renewal Script Features
The renewal script ([scripts/renew-certificates.sh](scripts/renew-certificates.sh)) includes:
- Comprehensive logging with timestamps
- Retry logic for HAProxy reload (3 attempts with 5-second delays)
- HAProxy socket health checks before reload
- Proper error handling and exit codes
- Detection of whether certificates actually needed renewal

## Logging and Monitoring

The HAProxy Manager includes comprehensive logging and error tracking:

### Log Files
- `/var/log/haproxy-manager.log` - General application logs
- `/var/log/haproxy-manager-errors.log` - Error logs for alerting
- `/var/log/haproxy-manager-host-renewal.log` - Host-side renewal logs (when using host script)

### Logged Operations
All API operations are logged with timestamps and success/failure status:
- Domain management (add/remove)
- SSL certificate operations
- Configuration generation
- HAProxy reload/restart operations
- Certificate renewals

### Error Alerting
Failed operations are logged to the error log file. You can monitor this file for alerting:
```bash
# Monitor error log for alerting
tail -f /var/log/haproxy-manager-errors.log
```

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `HAPROXY_API_KEY` | API key for authentication (optional) | None (no auth) |
| `HAPROXY_MAX_RELOADS` | Reloads an old worker may survive (while connections are still open on it) before it is killed; 1-1000. See docs/upgrade-haproxy-3.4.md | `30` |
| `HAPROXY_CUSTOM_TEMPLATE_DIR` | Folder inside the container searched for `template_override` templates after the built-in ones. See "Custom Templates" | `/haproxy/custom-templates` |
| `HAPROXY_DEFAULT_PAGE_TITLE` | Title for the default page | Site Not Configured |
| `HAPROXY_DEFAULT_MAIN_MESSAGE` | Main message on the default page | This domain has not been configured yet. Please contact your system administrator to set up this website. |
| `HAPROXY_DEFAULT_SECONDARY_MESSAGE` | Secondary message on the default page | If you believe this is an error, please check the domain name and try again. |
| `HAPROXY_CORAZA_SKIP_STATIC` | `1`/`true`/`yes`/`on`: requests for plain static files are not sent to the Coraza WAF. Only with `HAPROXY_CORAZA_SPOE_BACKEND`. See "Skipping the WAF for static files" below | off |
| `HAPROXY_CORAZA_DENY_UNSEEN_BODY` | `1`/`true`/`yes`/`on`, with the Coraza WAF: answer 431 to a request whose headers are too large for its body to be inspected. Only the first buffer of any body is inspected | off |
| `HAPROXY_WAF_LEARN` | `1`/`true`/`yes`/`on`, with the Coraza WAF: learn sessions. See "WAF learn sessions" below | off |
| `HAPROXY_DEFAULT_SPLASH` | `off` (or `0`/`false`/`no`) disables the default splash for unrouted hosts and restores the default-backend page below | on |
| `HAPROXY_HTTP3` | `off` (or `0`/`false`/`no`) removes the HTTP/3 (QUIC, UDP/443) listener and sends `alt-svc: clear`, so browsers drop the cached h3 advertisement. Applied when the container is (re)created | on |
| `HAPROXY_LOCAL_LOOPBACK_ONLY` | `1`/`true`/`yes`/`on` narrows the `is_local` exemption (every global rate limit / tarpit and every WordPress gate) to the container's own loopback (`127.0.0.0/8`, `::1`). Unset keeps the legacy scope: loopback (`127.0.0.0/8`, plus `::1` since 2026.12.1) + `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. **WHP sets it** (its edge shares a Docker bridge with tenant containers). See "Non-WHP deployments" below | off (legacy scope) |
| `HAPROXY_RELOAD_TIMEOUT` | Seconds to wait for HAProxy's answer to `reload` (it answers once the new worker has loaded or failed) | 60 |
| `HAPROXY_RELOAD_VERIFY_SECONDS` | Seconds to poll the master's `show proc` for the new worker after a success answer | 10 |
| `HAPROXY_RELOAD_RETRY_WAIT` | Pause before the single retry of an unverified reload | 2 |
| `HAPROXY_RELOAD_LOCK` | Lock file serializing reloads across processes (Python and the cert scripts) | `/run/haproxy-reload.lock` (`/tmp/...` if `/run` is not writable) |
| `HAPROXY_RELOAD_LOCK_WAIT` | Max seconds a non-API caller (cert scripts) waits for the lock | the holder's worst case (~190 s with the defaults) |
| `HAPROXY_RELOAD_API_LOCK_WAIT` | Max seconds an API request waits for the lock (bounded so a hung master cannot tie up every API thread) | 30 |
| `HAPROXY_MASTER_SOCKET` | Master CLI socket used for reloads. Must be the `-S` path HAProxy is started with (`spawn_haproxy_master()` and `haproxy-supervisor.sh` use `/tmp/haproxy-cli`, as do the other CLI users); test seam, do not change in deployments | `/tmp/haproxy-cli` |
| `HAPROXY_CLI_TIMEOUT` | Deadline (seconds, whole exchange) for one runtime CLI command (`add/del/show map`, `show/set/clear table`, ...) sent by `scripts/hapctl.py` and its shims. A command HAProxy has not finished answering by then is an ERROR, never an empty success | 30 |
| `HAPROXY_CLI_API_TIMEOUT` | The same deadline for runtime commands sent by the API. Loops over many IPs (`/api/blocked-ips/sync`, `/api/security/clear-expired`) stop at the first timeout and report a partial result | 10 |
| `HAPROXY_BLOCKED_IPS_MAP` | Map file `manage-blocked-ips.sh` / `hapctl.py blocked-ips` edits (the API always uses `/etc/haproxy/blocked_ips.map`) | `/etc/haproxy/blocked_ips.map` |
| `HAPCTL_LOCK_WAIT` | Seconds `manage-blocked-ips.sh` block/unblock/clear wait for an in-flight reload (`HAPROXY_RELOAD_LOCK`) before writing the map file without it (the runtime command is sent after the lock is released) | 30 |
| `HAPROXY_SOCKET` | CLI socket read by `show-edge-ip-rates.sh` only (kept from before; falls back to `HAPROXY_MASTER_SOCKET`) | `/tmp/haproxy-cli` |
| `HAPROXY_BRIDGE_GATEWAY` | Comma list of single IPv4 addresses exempted from the five GLOBAL limits only (never the WordPress gates). No auto-detection | none |

### Skipping the WAF for static files

With `HAPROXY_CORAZA_SKIP_STATIC=1` a request is not inspected only if all of this holds: GET or HEAD; no body and no `Upgrade`; request head well below the buffer size; path under `/wp-content/` or `/wp-includes/` at the root (not in a subdirectory); only `A-Za-z0-9_@+~-`, single dots and slashes; no dot in a directory name; no script suffix (`.php.`, `.phar.`, ...) in the file name; last suffix one of `css js map png jpg jpeg gif webp avif svg ico woff woff2 ttf eot mp4 webm` (or `PNG JPG JPEG`); no query string, or `ver=` with `A-Za-z0-9._-` (at most 64). Such lines carry `wafb=skip` in the access log. IP blocks, rate limits and the WordPress gates still apply.

What is given up: no Coraza rule sees the headers, cookies or path of these requests. The edge cannot know whether the file exists, so a request for a missing one reaches the application (WordPress serves it through `index.php`) uninspected. Leave the option off where that is not acceptable.

### WAF learn sessions

With `HAPROXY_WAF_LEARN=1`, one browser can work on one hostname for at most one hour without being stopped by the WAF's anomaly score. Off (the default), the configuration is unchanged, no file is created and the API below answers 404.

The API uses the normal API key. Times are Unix seconds.

| Call | Answer |
|------|--------|
| `GET /api/waf-learn/status` | `{enabled, rendered, now, max_seconds}`; `rendered`: the running HAProxy has the rules |
| `POST /api/waf-learn/sessions` with `{id, host, link_hash, link_expires, expires}` | 201 and the session; 400 for a bad field (`expires` more than 3600 s ahead, `link_expires` more than 600 s ahead or after `expires`); 409 if the id exists or the host has a live session |
| `GET /api/waf-learn/sessions` | a list of sessions (ended ones for a day) |
| `GET /api/waf-learn/sessions/<id>` | `{id, host, state, end_reason?, created, link_expires, expires, enrolled_at?, address?, cdn_headers?}`; `state` is `pending`, `enrolled` or `ended`; `end_reason` is `expired`, `link_expired`, `deleted` or `cdn`; `cdn_headers` is a list of header names |
| `DELETE /api/waf-learn/sessions/<id>` | `{"ended": true}` once the running HAProxy has no entry for it (also for an unknown id); 503 if that could not be confirmed: try again |

`id` is `wl_` and 26 characters `a-z2-7`; `link_hash` is the SHA-256 (hex) of the link's token, which is 32 random bytes in base64url. No call extends or changes a session.

Files, mode 0600, in `/etc/haproxy`: `waf_learn.map` (`<host>|<address>|<sha256 of the cookie> <expiry>:<id>`) and `waf_learn_sessions.json`. Neither holds a token or a cookie. HAProxy compares the expiry with its own clock, so a session ends on time without the API. Both files are cleaned at start-up, before HAProxy runs, and are not part of a configuration rollback.

**Who matches.** A request belongs to a session only over TLS (HTTP/3 too), with exactly one `__Host-whp-learn` cookie, for the session's hostname, from the enrolled address (IPv6: the same /64), and before the expiry. HAProxy removes the cookie from every request, so neither the WAF's audit log nor the site sees it. It gives Coraza the session id in `X-WHP-WAF-Learn`, a header that a client cannot set.

**What passes.** Only a denial by the anomaly score (949110) or by 933180, and only if Coraza's list of matched rules contains no 921xxx (request smuggling), no 944xxx (Log4Shell), no 2096xx and no id from 190000 to 199999 (the detection-only copies of other denies, `coraza-spoa/pre-crs-denies.conf`). Everything else is blocked as usual, and blocked addresses, suspension and rate limits come first. The cases are in `scripts/test-fixtures/waf-learn-cases.json`; WHP uses the same file.

**Enrolment.** The link is `https://<host>/.well-known/whp-learn#<token>`. Opening it changes nothing; the button posts the token from the same origin, and the answer sets the cookie (`Secure; HttpOnly; SameSite=Strict; Path=/`, until the session ends). The page is answered by the `:8080` app, before the WAF, and only for requests from HAProxy on this host. A POST without a `Content-Length` of 1 to 1024 bytes gets 413 from HAProxy, and so does one whose body is not completely buffered there (headers of about 15 KB). If the browser comes through a CDN or proxy that is not in the trusted lists, the edge sees the CDN's address and not the visitor's: the session then ends with `cdn`, and `cdn_headers` names the headers that gave it away. Forwarding headers added by a browser extension or a company proxy have the same effect.

**Access log.** When on, each line ends with ` learn=<value>` after `wscore=`: `-` (no session), `<id>:pass` (a WAF block was let through) or `<id>:none` (in a session, nothing let through: not blocked, or blocked all the same). Examples: `scripts/test-fixtures/waf-learn-access-log.txt`.

Limit: after `DELETE`, a worker that is still draining old connections from an earlier reload keeps its own copy of the map until it exits. The expiry applies there as well.

Tests: `scripts/test-waf-learn-api.py`, `scripts/test-waf-learn-rules.py`, `scripts/test-waf-learn-enrol.py` (the last two with `WAF_LEARN_CORAZA=<host:port>` also against a real coraza-spoa with 949110 enforced).

## Non-WHP deployments (standalone edges)

This image is also run outside WHP (e.g. a home/office edge in front of LAN
services, usually without `HAPROXY_API_KEY`). WHP-driven hardening that could
change behaviour for such a deployment is **opt-in**: the image default keeps
the old behaviour and WHP switches the new one on explicitly from
`scripts/lib-edge-container.sh` / `scripts/apply-coraza-waf-mode.sh`.

| Flag | Container | Default (standalone) | WHP sets | What changes when set |
|------|-----------|----------------------|----------|------------------------|
| `HAPROXY_LOCAL_LOOPBACK_ONLY=1` | haproxy-manager | off: LAN (`10/8`, `172.16/12`, `192.168/16`) and loopback sources are exempt from the global limits and the wp-login / xmlrpc / wp batch / wp-admin gates, as before 2026.11.13 | yes | only loopback is exempt; LAN clients and hairpinned host services become subject to the limits and WordPress gates (add them to `trusted_ips.list` / `trusted_ips.map` if they need the exemption) |
| `CORAZA_MULTIPART_STRICT=log` or `=1` | coraza-spoa | off: the multipart parser-differential rules 209630-209640 and 209646-209649 are removed per request (rule 992909630) | yes (`log`, then `1` per server) | `log`: those shapes are only logged (audit log, own rule ids, never a deny). `1`: denied in every WAF mode, including DetectionOnly. They flag `filename*=` / `name*=`, which .NET `MultipartFormDataContent`, PowerShell 7 `-Form` and Spring (non-ASCII names) send; see coraza-spoa/README.md "Multipart strict mode" |

Not flag-gated (applies to every deployment):

* `:8000` API: still no key required unless `HAPROXY_API_KEY` is set.
* `/.edge-health` and `/` with `Host: localhost`/`127.0.0.1` over plain HTTP
  answer `200 ok` (liveness probes) before any limit, since 2026.11.13. Other
  hosts are not affected; before, those two requests got the unrouted-host
  splash (or the default-backend page with `HAPROXY_DEFAULT_SPLASH=off`). A
  standalone edge that routes the hostname `localhost` itself loses those two
  paths for it.
* `haproxy_tarpit_config.txt` (a reference file, not used by the image) now
  allows only `127.0.0.1` for its `trusted_networks` and stats ACLs.
* The Dolibarr exclusions (992900011-) and denies (209641-209645) only act on
  hosts an operator opted in to the Dolibarr profile.

Before updating a standalone edge, pin the tag you test (`:<VERSION>`), not
`:latest`, and read this table.

## xmlrpc.php rate limit (optional tuning)

By default a client IP sending more than 60 `POST .../xmlrpc.php` requests in
60 seconds is tarpitted and answered 429. Two optional files in the
`/etc/haproxy` volume change that; without them the generated config enforces
the default. Both are read when the config is regenerated
(`GET /api/regenerate`).

| File | Content | Effect |
|------|---------|--------|
| `xmlrpc_limit.conf` | `<max POSTs> <window seconds>`, e.g. `20 600`; window 1-1800 | replaces `60 60` |
| `xmlrpc_exempt.list` | one IP or CIDR per line, `#` comments on their own lines | these client IPs are exempt from this limit only (all other limits still apply) |

An invalid file is ignored as a whole and logged at ERROR in
`haproxy-manager.log`. The exempt list is matched against the resolved client
IP (so it works behind a trusted proxy). It is not refreshed automatically:
if you list a third party's ranges (for example Jetpack's), update them
yourself. Removing a file and regenerating restores the default.

## Panel app route (opt-in, control-panel hosts)

Off unless `/etc/haproxy/panel-app-route.json` exists (owned by root, mode 0600;
the control panel writes it). Without it the generated config does not change.

```json
{"version":1,"host":"panel.example.net","upstream":"172.18.0.1:8443","secret":"<64 hex>"}
```

For that exact host (case and port ignored), then `GET /api/regenerate`:

| Request | Answer |
|---|---|
| HTTPS `/mcp`, `/.well-known/oauth-protected-resource[/mcp]`, `/.well-known/oauth-authorization-server`, `/oauth/register`, `/oauth/token`, `/oauth/revoke` | proxied to `upstream` over TLS; the certificate must verify for `host` (system CA store) |
| HTTPS `GET /oauth/authorize`, `/oauth/code` | 302 to `https://<host>:8443`, same path and query |
| the same requests over plain HTTP | 404 |
| anything else | unchanged |

- The panel receives `X-WHP-Edge-Auth: <secret>` and `X-WHP-Edge-Client-IP`: the TCP
  source, or `CF-Connecting-IP` from a Cloudflare peer. `Cookie`, `X-WHP-*`,
  `X-Forwarded-*`, `Forwarded` and `X-Real-IP` sent by the client are removed.
- Never sent to the WAF, and a wildcard site covering `host` does not get them.
- Blocked addresses and suspended hosts are not forwarded (usual page, or 429
  over the limits below).
- Not counted by the global per-address limits. Own limits per client (IPv4
  address / IPv6 /64): 3000 requests per 60 s and 16 at a time (429).
- At most 56 connections to the panel in total (64 more may wait 5 s, then
  503): the panel allows 64 from the edge's one address.
- `multipart/*` request bodies are refused (400).
- The body is buffered whole before the panel is contacted, within 10 s (408):
  at most 64 KB with a `Content-Length` (413), 12 KB without one (413; less if
  the URL and headers are unusually large). Bodies over 12 KB use HAProxy's
  large buffers (`tune.bufsize.large`, this route only) and at most 128 of them
  are in flight at once (503), 4 per client (429); they have 5 s to arrive. A
  `Content-Length` of more than five digits is refused (413). A stalled upload
  never reaches the panel.
- Only `GET`, `HEAD`, `POST`, `DELETE` and `OPTIONS` are passed on; any other
  method on the proxied paths gets 405.
- With the WAF on, `option http-buffer-request` waits first: a stalled upload
  smaller than the buffer gets its 408 only after 30 s (`timeout
  http-request`, shared by every site), and is not counted in the 16 until
  then. It still never reaches the panel.
- During a graceful reload the old and new HAProxy processes each have their
  own limits, so the panel can briefly see more than 56 connections.
- `X-WHP-Route-Probe` is passed to the panel and its `X-WHP-Route-Proof` answer
  back (the panel's turn-on check).
- No access-log line for `/oauth/authorize` and `/oauth/code` requests that
  carry a query string.
- Not rendered if `host` is a routed site, or if the file is invalid (logged).
- While rendered, `haproxy.cfg` is mode 0600 (it contains the secret). After the
  route is turned off and a reload has succeeded, so that neither it nor its
  backup holds the secret, the earlier mode comes back.
- `GET /api/capabilities` lists `panel-app-route`.

## Default Splash (unrouted hosts)

Since 2026.11.1 (404-everywhere + robots since 2026.11.2), any request whose Host is **not routed to a site** -- the
server's own hostname (registered cert-only, no backend), a bare IP, a stale
or unknown name, a request with no Host at all -- is answered by HAProxy
itself with the static page `errors/default-splash.html` (`http-request
return ... file`): `404` on EVERY path (including `/`) so search engines never
index the server's IP or hostname as a site, with `cache-control: no-store`,
`x-robots-tag: noindex, nofollow, noarchive` and `x-content-type-options:
nosniff`; `/robots.txt` is `200 text/plain` `User-agent: *` / `Disallow: /`
(`errors/robots-unrouted.txt`). Monitors pointed at the bare server hostname
on 80/443 must accept 404 (WHP's own probes -- healthcheck.sh, the watchdog --
accept any status). The page
names no version, echoes nothing from the request (it is loaded with `file`,
not `lf-file`), and links nowhere -- in particular not to the control panel.

**Why.** `use_backend default-backend` does not short-circuit HAProxy's
`http-request` rules, so the old catch-all was inspected by Coraza with the
full server-wide rule set like customer traffic. A browser on
`https://<server-hostname>/` also sends the control panel's cookies (cookies
are not port-scoped, so `:8443` cookies go to `:443`), and anything Coraza
matched there showed the WAF block page for a host with no site behind it.
The splash rules sit before the SPOE call, so unrouted requests never reach
the WAF; there is nothing behind them to protect.

**What still applies / is kept out:** rate limits, the IP block (blocked IPs
still get the blocked-ip page), the wp-* gates, and the multipart guard run
first; `/.well-known/acme-challenge/` still reaches certbot (the server
hostname's own certificate is issued through it); hosts in
`suspended_domains.list` still get the suspended page. Configured sites,
wildcards and their WAF inspection are unchanged. Plain HTTP on `:80` gets
the splash too, not a redirect: an unknown name usually has no valid
certificate, so a redirect would trade a clean page for a TLS warning.
Over TLS the presented certificate is whatever SNI selects -- the
hostname's own cert if one is issued, otherwise the default bundle.

**How "routed" is decided.** `generate_config()` writes
`/etc/haproxy/routed_hosts.list` (exact names) and
`/etc/haproxy/routed_wildcards.list` (`.base` suffixes) from the same domain
rows, in the same call, as the routing ACLs, and both are in the rollback set
next to `haproxy.cfg`. The splash ACLs compare the Host port-stripped and
lowercased, a superset of the routing ACLs (which compare the raw Host), so a
host that routes is never splashed. Never hand-edit the lists; they are
rewritten on every regeneration (also when the splash is off, so turning it
on never meets a missing `-f` file).

**Deploying to an existing host.** The page ships at
`/haproxy/errors/default-splash.html` and the template under
`/haproxy/templates/` -- both in the image, OUTSIDE the `/etc/haproxy` named
volume, so the volume cannot shadow them. The lists live in the volume but are
generated, not copied. So an image bump plus a recreate of the container is
the whole deployment: on start `generate_config()` renders the new listener
and writes both lists, then HAProxy loads them. Nothing to copy into the
volume, no WHP-side change. Verify after the recreate:

```bash
docker exec haproxy-manager grep -c default-splash.html /etc/haproxy/haproxy.cfg   # 2
docker exec haproxy-manager cat /etc/haproxy/routed_hosts.list                     # every site
curl -skI https://<server-hostname>/                       # 404 + x-robots-tag noindex
curl -sk https://<server-hostname>/robots.txt              # User-agent: * / Disallow: /
curl -sk -o /dev/null -w '%{http_code}\n' https://<a-customer-site>/                 # unchanged
```

Rollback: recreate on the previous image tag, or set
`HAPROXY_DEFAULT_SPLASH=off` and regenerate.

Covered by `scripts/test-default-splash.py` (template order/conditions, the
page, list generation) and the `splash-off` scenario of
`scripts/validate-rendered-config.py`.

> gunicorn access logs (:8080 none, :8000 bounded file, not stdout): see docs/logging.md.

## Access Log (in-container, since 2026.11.2)

HAProxy logs (`log /log.sock ... format rfc5424`, `hap_header.tpl`) to a UNIX
datagram socket inside its chroot (`/var/lib/haproxy/log.sock`).
`scripts/haproxy-log-receiver.py`, started and supervised by `start-up.sh` (a
restart loop: back within ~2 s), writes one line per request to
`/var/log/haproxy/access.log`, rotated at 40 MB with 4 gzip generations
(worst case 200 MB; `HAPROXY_ACCESS_LOG_MAX_BYTES`, `HAPROXY_ACCESS_LOG_BACKUPS`).
No network listener anywhere. Fields: client/real IP (`cip=`), Host, status,
termination state, request id, UA, SNI, HTTP version, WAF body stamp and the
Coraza `wrule=/wrules=/wscore=` fields (unchanged `log-format`).

* **Never blocks HAProxy.** Sends are non-blocking: a dead or stalled receiver,
  or a full disk, only drops log lines (counted as `DroppedLogs` in
  `echo "@1 show info" | socat stdio /tmp/haproxy-cli`). Lab: with the
  receiver SIGSTOPped, 2500/2500 requests still answered 200 in ~1 s;
  1025 lines queued, 1475 dropped and counted.
* **Not in `docker logs`.** The receiver prints no log lines (WHP's AI log
  monitor reads `docker logs haproxy-manager`; a per-request firehose there
  would storm it). Only its start line and rate-limited errors go to stderr.
* **Persistence.** Mount a named volume at `/var/log/haproxy` (WHP:
  `-v haproxy-logs:/var/log/haproxy`) or the log resets on every recreate.
  Give the container `--sysctl net.unix.max_dgram_qlen=1024` (a netns starts
  at 10) for burst headroom.
* `HAPROXY_SYSLOG_TARGET=<ip>:<port>` still overrides the target for a remote
  collector. The old default `172.18.0.1:514` (host rsyslog) is gone.

Reading it:

```bash
docker exec haproxy-manager tail -f /var/log/haproxy/access.log
docker exec haproxy-manager grep ' 403 ' /var/log/haproxy/access.log | tail
docker exec haproxy-manager sh -c 'zcat /var/log/haproxy/access.log.*.gz' | grep <request-id>
docker cp haproxy-manager:/var/log/haproxy/ ./edge-logs/    # or the volume's _data dir on the host
```

Rollout: image bump + recreate with the volume and sysctl (WHP's
`lib-edge-container.sh` adds both). The receiver, its script and the template
are in the image, outside the `/etc/haproxy` named volume, so nothing can be
shadowed; `haproxy.cfg` is regenerated on start with the new `log` line.

## HAProxy stderr (panic dumps, [ALERT]s) - since 2026.11.4

HAProxy is started as `haproxy -W -db` so the master keeps a real stderr (with
the `daemon` keyword HAProxy points it at /dev/null, which discarded the
`[ALERT]` lines, `Current worker (N) exited with code 134` and the whole
watchdog/`ha_panic` thread dump). It is appended to
`/var/log/haproxy/haproxy-stderr.log` (the `haproxy-logs` volume, so it
survives a recreate) and `scripts/haproxy-stderr-relay.py` re-emits every line
on the container's stderr prefixed `haproxy-stderr: ` (rate-limited, file
rotated at 20 MiB x 3). `docker logs haproxy-manager` and whatever docker
logging driver the host configured therefore carry the crash text; the
per-request access log stays out of it. The in-container supervisor probes
with `pidof` every `HAPROXY_SUPERVISOR_INTERVAL` seconds (default 2, was 15) and
backs off to `HAPROXY_SUPERVISOR_MAX_BACKOFF` (30) only when a restart attempt
fails. Measured (3.2.26, empty config): crash to listeners back = 1.2-2.0 s.

## Default Backend Configuration

With the default splash on (above), unrouted hosts no longer reach this page; it still serves the blocked-IP and suspended pages, and serves unrouted hosts again when `HAPROXY_DEFAULT_SPLASH=off`.

When a domain is accessed that hasn't been configured in HAProxy, the system will serve a default page instead of showing an error. This default page:

- Informs visitors that the site is not configured
- Displays the domain name and current timestamp
- Is fully customizable through environment variables

### Customizing the Default Page

You can customize the default page by setting environment variables:

```bash
docker run -d \
  -p 80:80 -p 443:443 -p 443:443/udp -p 8000:8000 \
  -v lets-encrypt:/etc/letsencrypt \
  -v haproxy:/etc/haproxy \
  -v /srv/haproxy-manager/custom-templates:/haproxy/custom-templates:ro \
  -e HAPROXY_API_KEY=your-secure-api-key-here \
  -e HAPROXY_DEFAULT_PAGE_TITLE="Website Coming Soon" \
  -e HAPROXY_DEFAULT_MAIN_MESSAGE="This website is currently under construction and will be available soon." \
  -e HAPROXY_DEFAULT_SECONDARY_MESSAGE="Please check back later or contact us for more information." \
  --name haproxy-manager \
  your-registry.example.com/cloud-hosting-platform/haproxy-manager-base:latest
```

## Example Usage

### Setting up with API key authentication:
```bash
# Start container with API key
docker run -d \
  -p 80:80 -p 443:443 -p 443:443/udp -p 8000:8000 \
  -v lets-encrypt:/etc/letsencrypt \
  -v haproxy:/etc/haproxy \
  -v /srv/haproxy-manager/custom-templates:/haproxy/custom-templates:ro \
  -e HAPROXY_API_KEY=your-secure-api-key-here \
  --name haproxy-manager \
  your-registry.example.com/cloud-hosting-platform/haproxy-manager-base:latest

# Add a domain
curl -X POST http://localhost:8000/api/domain \
  -H "Authorization: Bearer your-secure-api-key-here" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "example.com",
    "backend_name": "example_backend",
    "servers": [
      {"name": "server1", "address": "10.0.0.1", "port": 8080, "options": "check"}
    ]
  }'

# Request SSL certificate
curl -X POST http://localhost:8000/api/ssl \
  -H "Authorization: Bearer your-secure-api-key-here" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'

# Renew certificates
curl -X POST http://localhost:8000/api/certificates/renew \
  -H "Authorization: Bearer your-secure-api-key-here"

# Request certificate generation for another service
curl -X POST http://localhost:8000/api/certificates/request \
  -H "Authorization: Bearer your-secure-api-key-here" \
  -H "Content-Type: application/json" \
  -d '{
    "domains": ["api.example.com"],
    "force_renewal": false,
    "include_www": false
  }'

# Download certificate for another service
curl -H "Authorization: Bearer your-secure-api-key-here" \
  http://localhost:8000/api/certificates/example.com/download \
  -o example.com.pem
```
