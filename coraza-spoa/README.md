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
| `Dockerfile` | Multi-stage build (golang:1.25 → distroless), pinned to upstream coraza-spoa tag |
| `config.yaml` | SPOA listener config + one named application `haproxy` |
| `overrides.conf` | Day-one enforce list (`ctl:ruleEngine=On` for high-confidence rule IDs) |
| `app-exclusions.conf` | Built-in, pass-only, target-scoped CRS exclusions for specific applications (Dolibarr editor fields), loaded before the CRS rules; ids 992900001-099 |
| `waf-tests/` | Go tests (real Coraza + CRS) that pin `app-exclusions.conf` and the multipart rules in `overrides.conf`; run in the image build (`waftest` stage). `waf-tests/php-parity/run.sh` (Docker, not in the build) checks them against real PHP 8.3/8.5 |
| `mpguard/` | Raw-body multipart pre-check compiled into the coraza-spoa binary (copied in as `internal/whpmpguard`, wrapping Coraza's multipart body processor); feeds rules 209646-209650, OFF unless `tx.whp_mpguard` is set (see below). Unit tests run in the `waftest` stage |
| `README.md` | This file |

## Audit log

`/var/log/coraza/audit.log` — JSON, one event per line, RelevantOnly (only requests that triggered ≥1 rule are logged). AI Monitor should be configured to tail this on each host.

Entries include rule IDs, matched patterns, request metadata, and action taken (`log` for detect-only, `deny` for enforced). Use the JSON `action` field to filter blocked vs. observed.

## Upgrading the pin

CRS rules are bundled into the coraza-spoa binary at build time, so the CRS version is whatever ships with the pinned coraza-spoa tag. To upgrade:

1. Check upstream releases: <https://github.com/corazawaf/coraza-spoa/releases>
2. Skim the CHANGELOG for new/changed rules in the `overrides.conf` ID ranges.
3. Bump `ARG CORAZA_SPOA_VERSION` in the Dockerfile.
4. Push to `main` — the Gitea workflow at `.gitea/workflows/build-push-coraza.yaml` rebuilds + pushes `:latest`.
5. On each host, run `container-manager.sh recreate coraza-spoa` to pull the new image.

## Tuning false positives

When a legitimate request triggers a blocked rule, the audit log shows the rule ID. Two ways to silence it:

1. **Per-rule exception** in `overrides.conf`: `SecRuleRemoveById <id>` (full disable) or `SecRuleRemoveTargetById <id> "<target>"` (targeted exception).
2. **Drop from the enforce list**: remove the rule's ID range from the `ctl:ruleEngine=On` overrides; it falls back to detect-only.

Application-specific false positives that are the same on every host (an editor that posts HTML) belong in `app-exclusions.conf`, not in `overrides.conf`: a `ctl:ruleRemoveTargetById` has to run before the CRS rule it exempts, so that file is included before `@owasp_crs/*.conf`. Keep each block gated on an application-specific signal, limited to named arguments and rules, add cases to `waf-tests/`, and run `cd coraza-spoa/waf-tests && go test ./...` (a few seconds once the modules are cached).

After tuning, push the change — CI rebuilds, then `recreate coraza-spoa` on each host to apply.

## Multi-arch (linux/amd64 + linux/arm64)

The image is built for both platforms **without QEMU**: the two Go stages are
`FROM --platform=$BUILDPLATFORM` (the in-house `golang:1.25` mirror is amd64-only,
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

## Multipart raw-body pre-check (mpguard, rules 209646-209650)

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
the cut still do. Same engine range as 209610-209640 (break-glass 991000001
removes them; WHP keeps them in customer emergency mode).

### The switch: `tx.whp_mpguard` (off by default)

The pre-check is **off** in the image as shipped. Set it with a phase-1 rule
in any file the config includes (`local-overrides.conf` or
`pre-overrides.conf`):

    SecAction "id:<your id>,phase:1,pass,nolog,t:none,setvar:tx.whp_mpguard=1"

| Value | Effect |
|---|---|
| unset, `0`, anything else | off: mpguard neither copies nor scans the body, and no rule in 209646-209650 can match (the behaviour before mpguard existed) |
| `1` | on, following `SecRuleEngine`: rule 209650 (one rule for every kind, the kind in its logdata) denies with 403 when the engine is `On` and only logs in `DetectionOnly` |
| `2` | on, forced: 209646-209649 deny in every engine mode via `ctl:ruleEngine=On`, like the other 2096xx multipart rules. **WHP sets this** (rendered into `local-overrides.conf`) |

**Non-WHP deployments** (home proxy and other users of this image): nothing
changes unless you set the switch. The shapes it denies are ones PHP parses
differently from Coraza; a non-PHP backend may read them fine, and some
hand-rolled clients send them (an all-LF body, no closing delimiter,
`Content-Transfer-Encoding: base64`/`quoted-printable`, a 4 KB+ part header).
If you front PHP, start with `1` under `SecRuleEngine DetectionOnly`, read the
209650 audit lines, then switch the engine (or use `2`). The
`X-WHP-WAF-Body: complete` stamp 209649 needs comes from this repo's HAProxy
template; without it 209649 never fires.

Proof against real PHP: `cd coraza-spoa/waf-tests && php-parity/run.sh`
starts `php:8.3-cli` and `php:8.5-cli` and asserts (1) every bypass shape
really hides a value from Coraza in PHP and is denied, (2) for every body the
WAF lets through, including tens of thousands of random bodies built from the
tokens both parsers split on (`PARITY_N`, `PARITY_SEED`), every `$_POST` value
and `$_FILES` name PHP produced was one Coraza inspected. Run it after
touching `mpguard/` or the multipart rules, or bumping Coraza.
