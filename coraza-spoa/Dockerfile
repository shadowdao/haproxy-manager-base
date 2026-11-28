# Coraza-SPOA sidecar for haproxy-manager.
#
# Layout: built from upstream source. main.go is at the repo root; CRS rules
# are bundled into the binary at build time (referenced as @owasp_crs/), so
# the CRS version is whatever ships with the pinned coraza-spoa tag.
#
# Pin: review the upstream CHANGELOG (https://github.com/corazawaf/coraza-spoa/releases)
# before bumping. New tags can ship newer CRS, which can introduce new rules
# whose IDs fall into the "enforce day-one" ranges in overrides.conf — verify
# those are still high-confidence before promoting a new tag to prod.

ARG CORAZA_SPOA_VERSION=v0.7.1

# Coraza engine override (security): coraza-spoa v0.7.1 pins
# github.com/corazawaf/coraza/v3 v3.7.0, which is affected by the v3.8.x
# advisories (jsDecode octal bypass GHSA-pc5q-qfxp-ggqv, JSON key-collision
# bypass GHSA-5gj4-9gm7-2fx2, ProcessURI dropping ARGS_GET GHSA-x26q-wvhg-fh4m,
# first-Content-Type desync GHSA-w253-m66g-rx24, ...). The engine is upgraded
# IN PLACE (go get of this exact version, verified against go.sum /
# sum.golang.org) instead of moving to coraza-spoa v0.9.x, so the SPOA agent
# and coraza-coreruleset (CRS 4.25.0) stay exactly what WHP's WAF regression
# net (scripts/tests/waf-regression in the WHP repo) measures; only the
# engine changes. The build FAILS if the binary does not embed this version.
# Behaviour changes that matter are documented in config.yaml
# (SecArgumentsLimit) and in the WHP PR that moved the regression net.
ARG CORAZA_VERSION=v3.8.1

# golang:1.25 from the in-house mirror. The 2026-05-12 Cloudflare incident
# took out docker.io blob pulls TWICE in one day (first for python:3.12-slim,
# then for this image's golang:1.25), so both are mirrored at
# repo.anhonesthost.net via the .gitea/workflows/mirror-base-image.yaml
# weekly job.
#
# Multi-arch (linux/amd64 + linux/arm64) WITHOUT QEMU: both Go stages are pinned
# to the BUILD host's platform (--platform=$BUILDPLATFORM, so the amd64-only
# golang mirror is enough) and the binary is CROSS-COMPILED for the target via
# GOOS/GOARCH. CGO is off (it already was), so cross-compiling is exact. Only
# the final distroless stage is per target platform (gcr.io publishes arm64).
FROM --platform=$BUILDPLATFORM repo.anhonesthost.net/cloud-hosting-platform/golang:1.25 AS build
ARG CORAZA_SPOA_VERSION
ARG CORAZA_VERSION
ARG TARGETOS
ARG TARGETARCH
# OPTIONAL internal package cache, e.g. --build-arg PKG_CACHE=https://192.168.1.40
# (CT130 pkg-cache, https only; CI sets it only after probing the cache with the
# pinned CA). Unset = upstream Debian repositories and the default GOPROXY,
# exactly as before. Go modules stay verified against go.sum / sum.golang.org
# (GOSUMDB unchanged). Every RUN that rewrites ends with `restore`, which FAILS
# the build if any reference to the cache is left. Only build stages use it;
# nothing from here reaches the distroless runtime image except the binaries.
# scripts/ + keys/pkg-cache/ in this directory are byte-identical copies of the
# repo-root ones (this image's build context is ./coraza-spoa); canonical
# source: cloud-apache-container (scripts/pkg-cache-repos.sh, docs/pkg-cache.md).
ARG PKG_CACHE=
COPY ./scripts/pkg-cache-repos.sh /usr/local/sbin/pkg-cache-repos.sh
COPY ./keys/pkg-cache/ /usr/local/share/pkg-cache/
WORKDIR /src
RUN /usr/local/sbin/pkg-cache-repos.sh apt \
    && apt-get update \
    && apt-get install -y --no-install-recommends git \
    && /usr/local/sbin/pkg-cache-repos.sh restore \
    && rm -rf /var/lib/apt/lists/*
# mpguard: WHP's raw-body multipart pre-check (rules 209646-209649 in
# overrides.conf). It is compiled INTO the upstream binary: its sources are
# copied into the cloned module as internal/whpmpguard (tests and its own
# go.mod left out, so it builds against exactly the Coraza the binary uses)
# and a one-line file in package main imports it, which registers it in front
# of Coraza's multipart body processor. The build fails if the binary does not
# carry it (the TX variable name is a string constant in the package).
COPY mpguard/ /whp/mpguard/
# The source itself is cloned from GitHub over HTTPS (not proxied).
RUN git clone --depth 1 --branch "${CORAZA_SPOA_VERSION}" \
        https://github.com/corazawaf/coraza-spoa.git . \
    && mkdir internal/whpmpguard \
    && cp /whp/mpguard/*.go internal/whpmpguard/ \
    && rm -f internal/whpmpguard/*_test.go \
    && printf 'package main\n\nimport _ "github.com/corazawaf/coraza-spoa/internal/whpmpguard"\n' > whp_mpguard.go \
    && eval "$(/usr/local/sbin/pkg-cache-repos.sh go-env)" \
    && go get "github.com/corazawaf/coraza/v3@${CORAZA_VERSION}" \
    && go mod download \
    && want="$(grep -oE 'github.com/corazawaf/coraza/v3 v[^ ]+' /whp/mpguard/go.mod | awk '{print $2}' | head -n1)" \
    && got="$(go list -m -f '{{.Version}}' github.com/corazawaf/coraza/v3)" \
    && { [ -n "$want" ] && [ "$want" = "$got" ] || { echo "mpguard is pinned to Coraza $want but coraza-spoa ${CORAZA_SPOA_VERSION} builds $got: mpguard links into Coraza internals (go:linkname, reflection); bump mpguard/go.mod (and waf-tests) and re-run waf-tests" >&2; exit 1; }; } \
    && CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" go build -trimpath -ldflags='-s -w' -o /out/coraza-spoa . \
    && grep -q whp_mp_unterminated /out/coraza-spoa \
    && go version -m /out/coraza-spoa | grep -E "^[[:space:]]+dep[[:space:]]+github.com/corazawaf/coraza/v3[[:space:]]+${CORAZA_VERSION}[[:space:]]" \
    && /usr/local/sbin/pkg-cache-repos.sh restore

# Catalog extractor: walks the bundled CRS at build time and emits
# rules-catalog.json so WHP's UI can render rule metadata without parsing
# .conf files at runtime. Uses the SAME coraza-coreruleset version pin as
# the coraza-spoa binary above (drift between the two would mislabel rules).
# Runs at build time, so it is built and RUN for the build platform (no
# GOOS/GOARCH); its JSON output is architecture-neutral and is copied into
# every target platform's image.
FROM --platform=$BUILDPLATFORM repo.anhonesthost.net/cloud-hosting-platform/golang:1.25 AS catalog
# Same optional package cache as the build stage (module downloads only).
ARG PKG_CACHE=
COPY ./scripts/pkg-cache-repos.sh /usr/local/sbin/pkg-cache-repos.sh
COPY ./keys/pkg-cache/ /usr/local/share/pkg-cache/
WORKDIR /src
COPY catalog-extractor/ .
RUN eval "$(/usr/local/sbin/pkg-cache-repos.sh go-env)" \
    && go build -trimpath -o /out/catalog-extractor . \
    && /usr/local/sbin/pkg-cache-repos.sh restore \
    && /out/catalog-extractor > /out/rules-catalog.json

# WAF exclusion tests: runs the real Coraza + bundled CRS (the same pins as the
# catalog stage / coraza-spoa tag) against app-exclusions.conf and the baked
# overrides.conf, so an exclusion that stops working, or one that starts
# letting an attack through, fails the image build instead of shipping. Runs for
# the build platform. The runtime stage copies the marker file, which is what
# makes BuildKit execute this stage at all (an unreferenced stage is skipped).
FROM --platform=$BUILDPLATFORM repo.anhonesthost.net/cloud-hosting-platform/golang:1.25 AS waftest
ARG PKG_CACHE=
COPY ./scripts/pkg-cache-repos.sh /usr/local/sbin/pkg-cache-repos.sh
COPY ./keys/pkg-cache/ /usr/local/share/pkg-cache/
WORKDIR /src
COPY config.yaml pre-overrides.conf app-exclusions.conf overrides.conf local-overrides.conf ./
COPY mpguard/ ./mpguard/
COPY waf-tests/ ./waf-tests/
RUN eval "$(/usr/local/sbin/pkg-cache-repos.sh go-env)" \
    && (cd mpguard && CGO_ENABLED=0 go test -count=1 ./...) \
    && cd waf-tests \
    && CGO_ENABLED=0 go test -count=1 ./... \
    && /usr/local/sbin/pkg-cache-repos.sh restore \
    && mkdir /out && echo passed > /out/waf-tests-passed

# Distroless runtime: no shell, no package manager, no /tmp by default —
# smallest attack surface for an exposed service. Audit log directory is
# bind-mounted; coraza-spoa writes to it via direct file I/O (no shell needed).
FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="coraza-spoa-whp" \
      org.opencontainers.image.description="Coraza WAF SPOA agent configured for WHP haproxy-manager integration" \
      org.opencontainers.image.source="https://github.com/shadowdao/haproxy-manager-base" \
      org.opencontainers.image.licenses="MIT"

COPY --from=build /out/coraza-spoa /coraza-spoa
COPY config.yaml /etc/coraza-spoa/config.yaml
COPY overrides.conf /etc/coraza/overrides.conf
COPY pre-overrides.conf /etc/coraza/pre-overrides.conf
COPY app-exclusions.conf /etc/coraza/app-exclusions.conf
COPY local-overrides.conf /etc/coraza/local-overrides.conf
COPY host-exceptions/ /etc/coraza/host-exceptions/
COPY --from=catalog /out/rules-catalog.json /etc/coraza/rules-catalog.json
COPY --from=waftest /out/waf-tests-passed /etc/coraza/waf-tests-passed

# Audit log directory — bind-mount /var/log/coraza:/var/log/coraza from host
# so logs persist across container restarts and AI Monitor can tail them.
# Distroless nonroot user has UID 65532; the host directory must be writable
# by that UID (install script will chown it appropriately).
VOLUME ["/var/log/coraza"]

# SPOE TCP port — bound on 0.0.0.0:9000 inside the container. The host-side
# port mapping is controlled by `docker run -p` (typically not exposed beyond
# the internal docker network, since haproxy-manager reaches it by container
# name on client-net).
EXPOSE 9000

ENTRYPOINT ["/coraza-spoa", "--config", "/etc/coraza-spoa/config.yaml"]
