# coraza-spoa sidecar

A sidecar container that runs [Coraza-SPOA](https://github.com/corazawaf/coraza-spoa) as a WAF engine for `haproxy-manager`. HAProxy consults it per-request via the SPOE/SPOP protocol; Coraza evaluates the request against OWASP CRS rules and tells HAProxy whether to allow or block.

## Design constraints

- **`haproxy-manager` does NOT depend on this sidecar.** The base image works standalone (used in other projects and home networks) without WAF. SPOE config in the generated `haproxy.cfg` is opt-in via an env var on `haproxy-manager`.
- **Fail-open when the sidecar is unhealthy.** `option set-on-error continue` in the HAProxy SPOE config means request flow continues uninspected if coraza-spoa is unreachable, rather than 503-ing customer traffic.
- **Detect-only globally; enforce explicitly.** See `overrides.conf` for the day-one enforce list. Most CRS rules log without blocking until we've tuned per-customer false positives.

## Deployment shape

Two containers per host, both on the `client-net` docker network:

```
haproxy-manager        (existing) — ports 80, 443, 8000
   │ SPOE TCP/9000 → reach coraza-spoa by container DNS
   ▼
coraza-spoa            (this image)
   port 9000 (SPOE) — NOT exposed on host; internal network only
   /var/log/coraza    — bind-mounted to host for AI Monitor consumption
```

Typical `docker run`:

```bash
mkdir -p /var/log/coraza
chown 65532:65532 /var/log/coraza   # distroless nonroot UID

docker run -d \
    --name coraza-spoa \
    --network client-net \
    --restart unless-stopped \
    -v /var/log/coraza:/var/log/coraza \
    your-registry.example.com/cloud-hosting-platform/coraza-spoa:latest
```

Then on the `haproxy-manager` container, add the env var:

```
-e HAPROXY_CORAZA_SPOE_BACKEND=coraza-spoa:9000
```

The haproxy-manager template engine sees the env var and renders the SPOE config block pointing at this sidecar. Without the env var, no SPOE blocks render — the haproxy-manager image's behavior is unchanged.

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | Multi-stage build (golang:1.26 → distroless), pinned to upstream coraza-spoa tag |
| `config.yaml` | SPOA listener config + one named application `haproxy` |
| `overrides.conf` | Day-one enforce list (`ctl:ruleEngine=On` for high-confidence rule IDs) |
| `pre-crs-denies.conf` | Detection-only copies (1996xx) of the 2096xx denies in `overrides.conf`, loaded directly before the CRS; see "Detection-only copies" |
| `app-exclusions.conf` | Built-in, pass-only, target-scoped CRS exclusions for specific applications (Dolibarr editor fields), loaded before the CRS rules; ids 992900001-099 |
| `waf-tests/` | Go tests (real Coraza + CRS) that pin `app-exclusions.conf` and the multipart rules in `overrides.conf`; run in the image build (`waftest` stage). `waf-tests/php-parity/run.sh` (Docker, not in the build) checks them against real PHP 8.3/8.5 |
| `mpguard/` | Raw-body multipart pre-check compiled into the coraza-spoa binary (copied in as `internal/whpmpguard`, wrapping Coraza's multipart body processor); feeds deny rules 209646-209649. Unit tests run in the `waftest` stage |
| `README.md` | This file |

## Audit log

`/var/log/coraza/audit.log` — JSON, one event per line, RelevantOnly (only requests that triggered ≥1 rule are logged). AI Monitor should be configured to tail this on each host.

Entries include rule IDs, matched patterns, request metadata, and action taken (`log` for detect-only, `deny` for enforced). Use the JSON `action` field to filter blocked vs. observed.

## Upgrading the pin

The coraza-spoa tag decides the Coraza engine and the bundled CRS versions. The image loads the CRS **long-term-support** line (`@crs-setup-lts.conf.example`, `@owasp_crs_lts/`, 4.25.x); `@owasp_crs/` in the same binary is the newest CRS and is not used.

1. Check upstream releases (<https://github.com/corazawaf/coraza-spoa/releases>) and read the Coraza release notes for behaviour changes.
2. Skim the CRS changelog for new or changed rules in the `overrides.conf` ID ranges.
3. Bump `ARG CORAZA_SPOA_VERSION` in the Dockerfile. Move the Coraza pin in `mpguard/go.mod` and `waf-tests/go.mod`, and the CRS `lts` pin in `catalog-extractor/go.mod` and `waf-tests/go.mod`, to the versions that tag bundles. The build fails if the Coraza pins differ.
4. Move WHP's WAF regression net (`scripts/tests/waf-regression` and `scripts/tests/coraza-body-parse-harness` in the WHP repo) to the same versions and run it.
5. Bump `coraza-spoa/VERSION` (YYYY.MM.N). To publish a candidate without moving `:latest`, push a `coraza-release/<anything>` branch: CI publishes only `:<VERSION>-rc` and `:<sha>`. Pin it per host with WHP's coraza image pin (`/etc/whp/coraza-image`, then `container-manager.sh recreate coraza-spoa`).
6. A merge to `main` publishes `:latest`, `:<VERSION>` and `:<sha>`. Moving `:latest` IS a fleet-wide rollout: `apply-coraza-waf-mode.sh` pulls `:latest` on every WAF mode apply on unpinned hosts.

## Tuning false positives

When a legitimate request triggers a blocked rule, the audit log shows the rule ID. Two ways to silence it:

1. **Per-rule exception** in `overrides.conf`: `SecRuleRemoveById <id>` (full disable) or `SecRuleRemoveTargetById <id> "<target>"` (targeted exception).
2. **Drop from the enforce list**: remove the rule's ID range from the `ctl:ruleEngine=On` overrides; it falls back to detect-only.

Application-specific false positives that are the same on every host (an editor that posts HTML) belong in `app-exclusions.conf`, not in `overrides.conf`: a `ctl:ruleRemoveTargetById` has to run before the CRS rule it exempts, so that file is included before `@owasp_crs_lts/*.conf`. Keep each block gated on an application-specific signal, limited to named arguments and rules, add cases to `waf-tests/`, and run `cd coraza-spoa/waf-tests && go test ./...` (a few seconds once the modules are cached).

After tuning, push the change — CI rebuilds, then `recreate coraza-spoa` on each host to apply.

## Multi-arch (linux/amd64 + linux/arm64)

The image is built for both platforms **without QEMU**: the two Go stages are
`FROM --platform=$BUILDPLATFORM` (the in-house `golang:1.26` mirror is amd64-only,
which is enough) and the binary is cross-compiled with
`CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH`. The catalog-extractor runs at
build time on the build platform; its JSON output is architecture-neutral. Only the
final distroless stage is per target platform. The amd64 image content is
byte-identical to the pre-multi-arch build (measured: same rootfs tree, same
`/coraza-spoa` sha256).

CI (`.gitea/workflows/build-push-coraza.yaml`, one job on the trusted x86 runner):
amd64 and arm64 are each pushed **by digest, untagged, to both registries**
(Gitea + GHCR; the same digest lands in both), then
`scripts/assemble-multiarch-index.sh` creates `:latest` in each registry with
`docker buildx imagetools create` from `<repo>@<amd64>` and `<repo>@<arm64>`.
The arm64 step is `continue-on-error`; when it fails the tag is published
amd64-only, as before, and the arm64 digest is only ever taken from the current
run's step output (a previous build's arm64 is never re-attached).

Attestations: buildx provenance is kept per platform. A by-digest push with
attestations is a small per-platform index (image + `attestation-manifest`);
`imagetools create` over two of them yields one index with all four entries
(amd64, its attestation, arm64, its attestation), each attestation still pointing
at its own platform manifest; `imagetools inspect --format '{{json .Provenance}}'`
shows both. Nothing flattens or drops them.

Local rehearsal (no real registry is touched): `scripts/e2e-coraza-multiarch.sh`
(usage in its header).

## Detection-only copies (`pre-crs-denies.conf`, 1996xx)

The rules 209610-209616 and 209630-209649 deny on their own merit, but load after the CRS. When a request also reaches the anomaly threshold, 949110 ends it first and the 2096xx rule never runs. `pre-crs-denies.conf` has a copy of each, with the same conditions and only `pass,nolog`, so that `txn.coraza.rule_ids` (`wrules=` in the access log) names it: id 1996xx for 2096xx.

- The copies change no verdict, score, severity or reported rule.
- `txn.coraza.rule_ids` lists only ids 910000-959999 and 190000-199999. 2096xx and 99xxxxxxx are never in it; such a deny is visible only as `txn.coraza.ruleid`. The image build fails if the pinned coraza-spoa stops exporting 190000-199999.
- A copy is listed when its original would deny: the multipart copies only with `CORAZA_MULTIPART_STRICT=1`.
- Removing or overriding 2096xx does not affect its copy. The request then passes, and the copy is still listed.
- The copies are `nolog`: they appear in neither the audit log nor `spoa.log`, and never make a request audit-relevant.
- Do not override 1996xx. `ctl:ruleEngine=On` or `deny` on a copy changes verdicts.
- 199690-199699 are reserved for copies that WHP renders into `pre-overrides.conf`.
- Change a condition in both files. `waf-tests/deny_order_test.go` compares them, and fails for a new deny in `overrides.conf` that has no copy.

## Multipart strict mode (`CORAZA_MULTIPART_STRICT`, opt-in)

The multipart parser-differential rules (209630-209640 in `overrides.conf`,
and 209646-209649 fed by mpguard below) are controlled by the container env
`CORAZA_MULTIPART_STRICT`, read once at rule load (`mpguard/strict.go`):

| Value | Effect |
|---|---|
| unset, `0`, anything else | **off** (image default): rule 992909630 removes them per transaction in phase 1; a standalone deployment keeps the pre-2026.11.12 behaviour |
| `log` (any case) | **log only**: they match and are written to the audit log with their own ids, and never deny or switch the engine on, whatever `SecRuleEngine` says. Under `DetectionOnly` each hit is recorded the way Coraza's own `deny` is there (a would-be 403, `is_interrupted: false`), so `SecAuditEngine RelevantOnly` writes it. Under `SecRuleEngine On` a hit is audited only if something else made the request relevant |
| `1` / `true` / `yes` / `on` | **deny**: 403 in every engine mode, DetectionOnly included (exactly the old `deny` + `ctl:ruleEngine=On`; a per-rule `SecRuleUpdateActionById <id> "ctl:ruleEngine=DetectionOnly"` still demotes the unchained 209646-209649) |

The rules carry `whpmpdeny` (disruptive, on the chain starter) and
`whpmpengine` (where `ctl:ruleEngine=On` was: the last chain link); deny mode
is exactly `ctl:ruleEngine=On` + `deny`, any other mode never blocks. They flag `filename*=` /
`name*=`, which .NET `MultipartFormDataContent`, PowerShell 7 `-Form` and
Spring (non-ASCII names) send, so measure with `log` before `1`. WHP sets `log`
by default and `1` per server (WHP: `scripts/apply-coraza-waf-mode.sh`, runbook
`docs/runbooks/coraza-multipart-strict.md`). Pinned by `waf-tests`
`TestMultipartStrictGate`, `TestMultipartStrictLogMode` and
`TestMultipartStrictLogModeAudited`; every other waf-test runs with `1`.

**Non-WHP deployments:** nothing to do; unset is off. To try it: run with
`CORAZA_MULTIPART_STRICT=log` under `SecRuleEngine DetectionOnly` (under `On`
log-mode hits are not written to a RelevantOnly audit log), count the hits
below, then switch to `1` if nothing legitimate shows up.

The rule actions are custom (`whpmpdeny`, `whpmpengine`), so Coraza's own
match text for a deny reads `Custom disruptive action triggered` rather than
`Access denied`; ids, status and the audit fields are unchanged. The image
build refuses a coraza-spoa whose Coraza version differs from
`mpguard/go.mod` (mpguard reaches into Coraza internals).

### Counting log-mode hits per host

On the host, over the audit log and its rotations (adjust the path to where
`/var/log/coraza` is mounted; WHP: `/var/log/coraza`). One line per request
and rule id: `logged`, or `request-blocked` when the request was blocked by
any rule (the audit JSON does not say which one: in log mode that is another
rule, e.g. CRS 949110; with `1` usually the multipart rule). Lines that are
not complete JSON (a log being written or rotated) are skipped:

```bash
zcat -f /var/log/coraza/audit.log* | jq -R -r 'fromjson? // empty
  | ([.messages[]?.data.id | tonumber? | select((. >= 209631 and . <= 209634) or (. >= 209638 and . <= 209640) or (. >= 209646 and . <= 209649))] | unique) as $ids
  | select(($ids | length) > 0)
  | ((.transaction.request.headers // {}) | to_entries | map(select(.key | ascii_downcase == "host")) | (.[0].value // ["-"]) | if type == "array" then .[0] else . end | ascii_downcase | sub(":[0-9]+$"; "")) as $host
  | (if .transaction.is_interrupted then "request-blocked" else "logged" end) as $what
  | $ids[] | "\(.)\t\($what)\t\($host)"' | sort | uniq -c | sort -rn
```

For the clients behind them, replace `"host"` with `"user-agent"` in the
header lookup (and drop the `sub(...)` port strip). No bodies are logged
(`SecAuditLogParts` has no `C`). After ~3 days with no hits from a real
client (scanners are fine), switch the server to `1`; a host with real hits
needs that client fixed or a break-glass exception first.

## Multipart raw-body pre-check (mpguard, rules 209646-209649)

Coraza parses multipart with Go's `mime/multipart`; PHP's rfc1867 parser splits
the same bytes differently in places no SecLang variable can show. `mpguard`
reads the raw body in front of Coraza's multipart processor (the processor
still gets every byte) and sets a TX variable that a deny rule in
`overrides.conf` acts on:

| Rule | Shape | Why |
|---|---|---|
| 209646 | non-whitespace after the closing `--B--` | Go stops there, PHP parses any `--B` line after it as a new part |
| 209647 | a line starting with `--B` that is not exactly `--B` CRLF after a CRLF (bare LF before/after it, padding, trailing bytes), or a delimiter right after a part's header block | PHP splits at any `\n--B`, Go only at `\r\n--B` CRLF: a field hidden inside a file part |
| 209648 | `Content-Transfer-Encoding` other than 7bit/8bit/binary, or a part header / preamble line of 4096+ bytes | Go decodes quoted-printable before the rules see it, PHP does not; PHP splits a line at its 5120-byte buffer seam, so a header hidden after padding exists for PHP only |
| 209649 | no closing delimiter in a body the edge stamped `complete` | Go drops the unterminated last part at EOF, PHP keeps it |

Truncated bodies (`X-WHP-WAF-Body: partial`, the edge's 16 KB cut, or no
stamp from an older edge) never trip 209649, and mpguard judges a line only
once its LF is inside the window, so a cut never causes a deny; shapes before
the cut still do. Same engine range and strict-mode switch as 209630-209640
(break-glass 991000001 removes them; WHP keeps them in customer emergency
mode).

Proof against real PHP: `cd coraza-spoa/waf-tests && php-parity/run.sh`
starts `php:8.3-cli` and `php:8.5-cli` and asserts (1) every bypass shape
really hides a value from Coraza in PHP and is denied, (2) for every body the
WAF lets through, including tens of thousands of random bodies built from the
tokens both parsers split on (`PARITY_N`, `PARITY_SEED`), every `$_POST` value
and `$_FILES` name PHP produced was one Coraza inspected. Run it after
touching `mpguard/` or the multipart rules, or bumping Coraza.
