# Panel app route (edge half) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Steps use checkboxes.

**Goal:** Opt-in forwarding of the panel's AI-app (MCP/OAuth) endpoints on 443.

**Architecture:** `panel_app_route()` in `haproxy_manager.py` reads the opt-in file; `hap_listener.tpl`
gets conditional blocks; a new `hap_panel_app_backend.tpl` holds the header rewrite, the TLS-verified
server and its own rate table. Nothing is rendered without the file.

**Spec:** WHP repo `docs/superpowers/specs/2026-12-25-mcp-web-apps-443-design.md`
("Settled after the builder check" wins).

## Global Constraints

- File `/etc/haproxy/panel-app-route.json`, root-owned, mode 0600:
  `{"version":1,"host":"<fqdn>","upstream":"<ipv4>:8443","secret":"<64 hex>"}`
- Capability `panel-app-route` in `EDGE_CAPABILITIES`.
- File absent or invalid: rendered config byte-identical to before.
- Headers `X-WHP-Edge-Auth`, `X-WHP-Edge-Client-IP`; `Cookie` and inbound `X-WHP-Edge-*` deleted.
- These paths never reach the WAF; blocked addresses keep precedence.

## Review Focus

- Blocked or suspended request with a token on these paths: block page, still not sent to the WAF.
- Host is an exactly routed site (any case): route not rendered.
- Client-written `CF-Connecting-IP` / `X-Forwarded-For`: ignored unless the peer is Cloudflare.
- Route haproxy would reject or a half-written file: regeneration must still succeed.
- Plain HTTP: nothing proxied or redirected.

## Tasks

### Task 1: Settings reader
- [x] Failing tests in `scripts/test-panel-app-route.py`: `panel_app_route(path, owner_uid)` returns
  `{'host','upstream','secret'}` for a good file; `None` for absent, wrong owner, group/other bits,
  symlink, bad JSON, extra/missing key, bad version/host/upstream/secret.
- [x] Implement; run; commit.

### Task 2: Render and capability
- [x] Failing tests: absent/invalid file gives identical config; routed host not rendered; capability
  listed; config and backup are 0600 while the route is rendered.
- [x] Failing live tests (real haproxy, fake TLS upstream, fake SPOE agent): route table, redirects,
  header delete/set, forged headers, Cloudflare peer, blocked precedence, splash unchanged, own rate
  limit, global counters untouched, no SPOE connection, impostor certificate gets nothing.
- [x] Implement templates and `generate_config()`; run; commit.

### Task 3: Build gate, docs, version
- [x] Add the test to the Dockerfile gate (`REQUIRE_REAL_HAPROXY=1`), README section, VERSION bump.
- [x] Image build runs the whole suite; compare configs against origin/main for byte identity; commit.
