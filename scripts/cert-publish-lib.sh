# shellcheck shell=bash
# cert-publish-lib.sh - safe publication of HAProxy certificate bundles.
#
# This file is SOURCED, never executed (hence no shebang / no exec bit).
#
# Why this exists
# ---------------
# renew-certificates.sh and sync-certificates.sh used to publish a bundle with
#
#     cat "$CERT_FILE" "$KEY_FILE" > "$COMBINED_FILE"
#
# where $COMBINED_FILE is the LIVE pem HAProxy is serving right now. The shell
# truncates the destination to zero bytes when it sets up the redirect, BEFORE
# cat ever runs, so any failure after that point (unreadable source, ENOSPC,
# container killed mid-write) leaves a zero-length or key-less pem in place.
# Checking cat's exit status does not help: the damage is already done.
#
# That matters more here than for an ordinary file because HAProxy loads
# $SSL_CERTS_DIR as a DIRECTORY:
#
#     bind 0.0.0.0:443 ssl crt /etc/haproxy/certs
#
# It tries to load *every* file in that directory, and one unloadable file
# fails the whole bind - i.e. HTTPS goes down for every customer on the host.
#
# Two consequences drive the design below:
#   1. Assemble somewhere else and rename into place, so the live pem is either
#      the old bundle or the new one and never a half-written one.
#   2. NEVER create a temp file, .tmp, .backup or any other non-final file
#      inside $SSL_CERTS_DIR. Staging and backups live in SIBLING directories.
#
# Directory layout (kept identical to the Python half in haproxy_manager.py):
#   staging: $(dirname $SSL_CERTS_DIR)/cert-staging   [$CERT_STAGING_DIR]
#   backups: $(dirname $SSL_CERTS_DIR)/cert-backups   [$CERT_BACKUP_DIR]
# Both siblings of the certs dir, so they are on the same filesystem and the
# final mv is a rename(2) - atomic. There is deliberately no "just write it
# directly into the certs dir" fallback path.
#
# The same-filesystem property is CHECKED, not assumed (see cert_publish step
# (c)). An earlier revision of this comment claimed a cross-device mv would
# "fail loudly and leave the live pem alone". It does not: GNU mv falls back to
# copy-then-unlink across filesystems, so it OPENS THE DESTINATION FOR WRITING
# and only then discovers it cannot finish - e.g. with a full destination
# filesystem the live pem is already overwritten when mv reports failure. That
# is precisely the truncation this library exists to prevent, so the device
# numbers of the staging dir and the certs dir are compared with stat(1) before
# anything is written, and a mismatch aborts the publish. Both directories are
# env-overridable ($CERT_STAGING_DIR / $SSL_CERTS_DIR), so "they are siblings"
# is not something the code can take on faith. This mirrors the explicit
# st_dev check in publish_pem_bundle() on the Python side.

# Logging: the callers define their own log_info/log_error. Only provide
# fallbacks so this library is usable standalone (e.g. from a test or a shell).
declare -F log_info >/dev/null || log_info() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [INFO] $*"
}
declare -F log_error >/dev/null || log_error() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [ERROR] $*" >&2
}
# log_warn is not part of the callers' vocabulary; route it through log_info
# with a loud prefix so it lands in the main log without tripping the
# error-log monitors (scripts/monitor-errors.sh) for non-fatal conditions.
declare -F log_warn >/dev/null || log_warn() {
    log_info "WARNING: $*"
}

cert_staging_dir() {
    if [ -n "${CERT_STAGING_DIR:-}" ]; then
        echo "$CERT_STAGING_DIR"
    else
        echo "$(dirname "${SSL_CERTS_DIR:-/etc/haproxy/certs}")/cert-staging"
    fi
}

cert_backup_dir() {
    if [ -n "${CERT_BACKUP_DIR:-}" ]; then
        echo "$CERT_BACKUP_DIR"
    else
        echo "$(dirname "${SSL_CERTS_DIR:-/etc/haproxy/certs}")/cert-backups"
    fi
}

# cert_bundle_valid FILE
#
# Returns 0 if FILE is publishable as an HAProxy pem bundle.
#
# Layer 1 (structure, pure shell/grep): covers the truncation / partial-write /
#         key-less failure modes this library exists to prevent.
# Layer 2 (cryptographic pairing via the openssl CLI): covers what layer 1
#         cannot see. Structural checks are weak on their own - a bundle of
#         EMPTY pem blocks ("-----BEGIN CERTIFICATE-----" immediately followed
#         by "-----END CERTIFICATE-----") satisfies every grep below and is
#         caught only by openssl.
#
# BOTH LAYERS ARE MANDATORY. An absent openssl binary is a hard failure, not a
# skip.
#
# The previous revision made layer 2 best-effort and justified it with "the
# container image installs haproxy, certbot and socat, but not necessarily the
# openssl CLI". That premise is false. openssl 3.x is present in the image: it
# is a dependency of ca-certificates, which certbot needs, and
# generate_self_signed_cert() in haproxy_manager.py shells out to `openssl req`
# with check=True during first-run setup, so a container that reached the point
# of publishing a bundle has always had it. The "unavailable" branch therefore
# never fired in production, which means the fail-open was safe only by
# accident - and a comment that justifies a decision on a false premise is
# worse than no comment, because the next person extends the reasoning.
#
# Making it mandatory does mean a hypothetical image without openssl stops
# publishing renewals. That is the right trade: it fails immediately and
# loudly, into the monitored error log, on the first renewal run, whereas
# publishing an unpaired or empty-block bundle takes the whole :443 bind (i.e.
# every site on the host) down at the next reload. There is deliberately no
# python `cryptography` fallback: the app runs on /usr/local/bin/python3 (the
# base image's 3.12), where cryptography is NOT importable - it is installed
# for Debian's /usr/bin/python3 as a certbot dependency. Coding to a hardcoded
# /usr/bin/python3 would just be a second unverified premise.
cert_bundle_valid() {
    local file="$1"

    if [ -z "$file" ]; then
        log_error "cert_bundle_valid: no file given"
        return 1
    fi
    if [ ! -f "$file" ]; then
        log_error "Certificate bundle $file does not exist (or is not a regular file)"
        return 1
    fi

    # openssl is checked BEFORE any content check so a broken image is reported
    # as a broken image rather than as a bad certificate.
    if ! command -v openssl >/dev/null 2>&1; then
        log_error "openssl binary not found - REFUSING to publish $file." \
                  "The cert/key pairing check (openssl x509 -pubkey vs openssl pkey -pubout)" \
                  "is mandatory; structural checks alone cannot tell a real bundle from" \
                  "empty pem blocks. Install openssl in this image."
        return 1
    fi

    # Read the file ONCE and run every check against that snapshot.
    #
    # This used to open $file six times (two [ ] tests, three greps, two
    # openssl invocations). cert_bundle_valid() is called on the LIVE pem in
    # cert_publish() step (d), where a concurrent publisher can replace it
    # between two of those opens - each open then sees a different file. The
    # observable symptom was a spurious "private key does not match the
    # certificate" ERROR in the monitored error log for a pair that was fine:
    # openssl x509 read the old bundle and openssl pkey the new one.
    local content
    if ! content="$(cat -- "$file" 2>/dev/null)"; then
        log_error "Certificate bundle $file could not be read"
        return 1
    fi
    if [ -z "$content" ]; then
        log_error "Certificate bundle $file is empty"
        return 1
    fi

    # --- layer 1: structure -------------------------------------------------
    if ! grep -qF -- '-----BEGIN CERTIFICATE-----' <<< "$content"; then
        log_error "Certificate bundle $file contains no certificate block"
        return 1
    fi
    if ! grep -qF -- '-----END CERTIFICATE-----' <<< "$content"; then
        log_error "Certificate bundle $file has an unterminated certificate block (truncated?)"
        return 1
    fi

    local key_begin key_end
    key_begin="$(grep -m1 -oE -- '-----BEGIN (RSA |EC )?PRIVATE KEY-----' <<< "$content")"
    if [ -z "$key_begin" ]; then
        log_error "Certificate bundle $file contains no private key block"
        return 1
    fi
    key_end="${key_begin/BEGIN/END}"
    if ! grep -qF -- "$key_end" <<< "$content"; then
        log_error "Certificate bundle $file has an unterminated private key block (truncated?)"
        return 1
    fi

    # --- layer 2: cert/key pairing ------------------------------------------
    # Fed from the same snapshot on stdin (openssl reads stdin when -in is
    # omitted) rather than re-opening $file, so layer 2 judges exactly the
    # bytes layer 1 judged. -passin pass: means an encrypted key fails fast
    # instead of prompting - a passphrase prompt in a cron job is a hang, not
    # an error.
    local cert_pub key_pub
    if ! cert_pub="$(openssl x509 -noout -pubkey 2>/dev/null <<< "$content")" \
       || [ -z "$cert_pub" ]; then
        log_error "Certificate bundle $file: openssl could not read the certificate"
        return 1
    fi
    if ! key_pub="$(openssl pkey -pubout -passin pass: 2>/dev/null <<< "$content")" \
       || [ -z "$key_pub" ]; then
        log_error "Certificate bundle $file: openssl could not read the private key"
        return 1
    fi
    if [ "$cert_pub" != "$key_pub" ]; then
        log_error "Certificate bundle $file: private key does not match the certificate"
        return 1
    fi

    return 0
}

# cert_is_expired CERT_FILE
#
# Returns 0 only when openssl positively reports that the first certificate in
# CERT_FILE has expired. Anything else (not expired, unreadable, no openssl)
# returns 1; unreadable material is rejected with a better message by
# cert_bundle_valid().
#
# Why: HAProxy loads the crt directory wholesale and serves the FIRST file that
# claims an SNI name. An expired bundle in there is never useful and can only
# shadow a valid one - on 2026-10-07 renew-certificates.sh kept re-publishing
# the expired brain-jar.com lineage every 12 hours, and HAProxy served it for
# brainjar.net instead of the valid brainjar.net bundle next to it.
cert_is_expired() {
    local file="$1" out
    [ -f "$file" ] || return 1
    command -v openssl >/dev/null 2>&1 || return 1
    out="$(openssl x509 -checkend 0 -noout -in "$file" 2>/dev/null </dev/null)"
    [ $? -eq 1 ] && [[ "$out" == *"will expire"* ]]
}

# cert_not_after CERT_FILE - the notAfter date string, or empty.
cert_not_after() {
    openssl x509 -enddate -noout -in "$1" 2>/dev/null </dev/null | sed 's/^notAfter=//'
}

cert_retired_dir() {
    if [ -n "${CERT_RETIRED_DIR:-}" ]; then
        echo "$CERT_RETIRED_DIR"
    else
        echo "$(dirname "${SSL_CERTS_DIR:-/etc/haproxy/certs}")/cert-retired"
    fi
}

# cert_retire_expired_pems
#
# Move every EXPIRED *.pem out of $SSL_CERTS_DIR into cert-retired/ (a sibling,
# never inside the crt dir). Sets CERT_RETIRED_EXPIRED to the number moved.
#
# Not publishing expired lineages stops the re-publish loop, but a pem that was
# published while valid and has expired since stays in the crt dir and keeps
# shadowing - that was exactly brain-jar.com.pem (review M2). An expired
# certificate is never a valid certificate for anyone, so it can always go: the
# only-valid-cert safety rule cannot be violated by moving it. Two exceptions:
#   * default_self_signed_cert.pem - HAProxy's fallback, regenerated separately;
#   * the LAST .pem in the directory - a crt directory with no certificate at
#     all fails the whole :443 bind, which is worse than serving an expired one.
# Nothing is deleted; reverse with mv.
cert_retire_expired_pems() {
    local dir="${SSL_CERTS_DIR:-/etc/haproxy/certs}" retired f base dest remaining
    CERT_RETIRED_EXPIRED=0
    retired="$(cert_retired_dir)"
    for f in "$dir"/*.pem; do
        [ -f "$f" ] || continue
        base="$(basename "$f")"
        [ "$base" = "default_self_signed_cert.pem" ] && continue
        cert_is_expired "$f" || continue
        remaining="$(find "$dir" -maxdepth 1 -type f -name '*.pem' | wc -l)"
        if [ "$remaining" -le 1 ]; then
            log_error "Expired certificate $f is the only certificate left in $dir - NOT retiring it (an empty crt directory fails the :443 bind)"
            continue
        fi
        if ! mkdir -p "$retired"; then
            log_error "cannot create $retired - expired $f left in place"
            continue
        fi
        dest="$retired/$base"
        [ -e "$dest" ] && dest="$dest.$(date -u +%Y%m%dT%H%M%SZ)"
        if mv -- "$f" "$dest"; then
            log_error "Retired EXPIRED certificate $base (notAfter $(cert_not_after "$dest")) from $dir to $dest - it could only shadow valid certificates"
            CERT_RETIRED_EXPIRED=$((CERT_RETIRED_EXPIRED + 1))
        else
            log_error "failed to move expired $f to $dest"
        fi
    done
}

# cert_san_list FILE - the DNS names of the first certificate in FILE, one a line.
cert_san_list() {
    openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null \
        | tr ',' '\n' | sed -n 's/^[[:space:]]*DNS://p' | tr 'A-Z' 'a-z'
}

# cert_carried_narrows NEW_CERT DEST - true when DEST holds a still valid
# carried-over certificate (marked by POST /api/certificates/carried) and
# NEW_CERT lacks one of its names. Stricter than the API, which also allows
# dropping names this edge does not serve.
cert_carried_narrows() {
    local new="$1" dest="$2" marks fp names name
    marks="$(dirname "$(dirname "$dest")")/cert-carried"
    [ -d "$marks" ] && [ -f "$dest" ] || return 1
    fp="$(openssl x509 -in "$dest" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//' | tr -d ':' | tr 'a-f' 'A-F')"
    [ -n "$fp" ] && [ -e "$marks/$fp" ] || return 1
    cert_is_expired "$dest" && return 1
    names="$(cert_san_list "$new")"
    while read -r name; do
        [ -n "$name" ] || continue
        printf '%s\n' "$names" | grep -qxF -- "$name" || return 0
    done <<< "$(cert_san_list "$dest")"
    return 1
}

# cert_publish CERT_FILE KEY_FILE DEST_FILE
#
# Assemble CERT_FILE + KEY_FILE into DEST_FILE without ever exposing a
# partially written DEST_FILE to HAProxy. Returns 0 on success.
#
# On ANY failure DEST_FILE is left exactly as it was.
cert_publish() {
    if [ $# -ne 3 ]; then
        log_error "cert_publish: expected 3 arguments (cert key dest), got $#"
        return 1
    fi

    local cert_file="$1" key_file="$2" dest_file="$3"
    local staging_dir backup_dir dest_dir tmp base

    # (a) sources must exist and be non-empty before we touch anything.
    if [ ! -s "$cert_file" ]; then
        log_error "cert_publish: certificate $cert_file is missing or empty"
        return 1
    fi
    if [ ! -s "$key_file" ]; then
        log_error "cert_publish: private key $key_file is missing or empty"
        return 1
    fi
    # (a2) never publish an expired certificate (see cert_is_expired).
    if cert_is_expired "$cert_file"; then
        log_error "cert_publish: certificate $cert_file expired ($(cert_not_after "$cert_file")) - refusing to publish $dest_file"
        return 1
    fi

    if cert_carried_narrows "$cert_file" "$dest_file"; then
        log_error "cert_publish: $dest_file holds a still valid carried-over certificate with names $cert_file lacks - refusing to replace it"
        return 1
    fi

    # (b) assemble in the staging dir - NOT in the certs dir, which HAProxy
    #     scans wholesale.
    staging_dir="$(cert_staging_dir)"
    dest_dir="$(dirname "$dest_file")"
    if ! mkdir -p "$staging_dir" || ! mkdir -p "$dest_dir"; then
        log_error "cert_publish: cannot create staging directory $staging_dir or destination directory $dest_dir"
        return 1
    fi

    # (c) the final swap is `mv`, which is only a rename(2) - and therefore only
    #     atomic - within one filesystem. Across filesystems GNU mv copies:
    #     it truncates and writes the DESTINATION, then unlinks the source, so a
    #     failure part-way through (ENOSPC is the realistic one) leaves exactly
    #     the half-written live pem this library exists to prevent. Both paths
    #     are env-overridable, so check instead of assuming. Same check as the
    #     st_dev comparison in publish_pem_bundle() on the Python side.
    local staging_dev dest_dev
    staging_dev="$(stat -Lc '%d' "$staging_dir" 2>/dev/null)"
    dest_dev="$(stat -Lc '%d' "$dest_dir" 2>/dev/null)"
    if [ -z "$staging_dev" ] || [ -z "$dest_dev" ]; then
        log_error "cert_publish: cannot stat $staging_dir and/or $dest_dir - refusing to publish $dest_file"
        return 1
    fi
    if [ "$staging_dev" != "$dest_dev" ]; then
        log_error "cert_publish: staging dir $staging_dir and destination dir $dest_dir" \
                  "are on different filesystems, so the bundle cannot be swapped in atomically." \
                  "Refusing to publish $dest_file (live file left untouched);" \
                  "point CERT_STAGING_DIR at a directory on the same filesystem as $dest_dir"
        return 1
    fi

    # Sweep temps orphaned by a kill -9 / OOM in an earlier run. Two shapes,
    # because two publishers share this directory: mktemp's six-X suffix from
    # this library, and `<name>.<random>.tmp` from write_config_atomically() on
    # the Python side (tempfile.mkstemp(prefix=name + '.', suffix='.tmp')).
    # Matching only the mktemp shape - as this did - left every Python-side
    # temp behind forever.
    find "$staging_dir" -maxdepth 1 -type f \
        \( -name '*.??????' -o -name '*.tmp' \) -mmin +1440 -delete 2>/dev/null

    base="$(basename "$dest_file")"
    tmp="$(mktemp "${staging_dir}/${base}.XXXXXX" 2>/dev/null)"
    if [ -z "$tmp" ] || [ ! -f "$tmp" ]; then
        log_error "cert_publish: cannot create a staging file in $staging_dir"
        return 1
    fi
    # 0600 while the temp file holds a private key; the final mode is matched
    # to the file being replaced just before the swap (see below).
    chmod 600 "$tmp" 2>/dev/null

    if ! cat "$cert_file" "$key_file" > "$tmp"; then
        log_error "cert_publish: failed to assemble $cert_file + $key_file (live $dest_file left untouched)"
        rm -f "$tmp"
        return 1
    fi
    if [ ! -s "$tmp" ]; then
        log_error "cert_publish: assembled bundle for $dest_file is empty (live file left untouched)"
        rm -f "$tmp"
        return 1
    fi

    # (d) never promote something HAProxy would choke on.
    if ! cert_bundle_valid "$tmp"; then
        log_error "cert_publish: assembled bundle for $dest_file failed validation (live file left untouched)"
        rm -f "$tmp"
        return 1
    fi

    # (e) back up the bundle we are about to replace - but only if it is itself
    #     valid. Overwriting a good backup with garbage would turn "restore the
    #     backup" into "restore a different broken file". Same semantics as
    #     create_backup(require_valid=True) in haproxy_manager.py.
    if [ -e "$dest_file" ]; then
        backup_dir="$(cert_backup_dir)"
        if cert_bundle_valid "$dest_file"; then
            if mkdir -p "$backup_dir"; then
                if ! cp -p "$dest_file" "${backup_dir}/${base}"; then
                    log_warn "could not back up $dest_file to ${backup_dir}/${base}; publishing anyway"
                fi
            else
                log_warn "could not create backup directory $backup_dir; publishing without a backup"
            fi
        else
            log_warn "existing $dest_file is not a valid bundle - KEEPING the previous backup" \
                     "in $backup_dir rather than overwriting it with an unusable one"
        fi
    fi

    # Preserve the mode of the bundle being replaced (0644 by default, which is
    # what `cat > file` produced under the standard umask). mktemp gives 0600,
    # and mv carries the temp file's mode onto the destination, so without this
    # every publish would silently tighten the live pem's permissions. Changing
    # who can read these files is not something a write-safety fix should do as
    # a side effect - and it must match write_config_atomically() on the Python
    # side, which preserves the mode the same way.
    #
    # -L (follow symlinks) matters: stat without it reports the mode of the
    # SYMLINK, which is 0777 on Linux and is not a permission at all. A live
    # pem that is a symlink therefore produced a world-WRITABLE 0777 private
    # key sitting in the crt directory. With -L we copy the mode of the file
    # the link points at, which is the mode an operator actually chose.
    local mode
    mode="$(stat -Lc '%a' "$dest_file" 2>/dev/null)"
    [ -n "$mode" ] || mode=644
    chmod "$mode" "$tmp" 2>/dev/null

    # (f) atomic swap. Same filesystem, verified in (c); if it still fails,
    #     stop - do not fall back to writing into the certs dir.
    if ! mv -f "$tmp" "$dest_file"; then
        log_error "cert_publish: failed to move $tmp into place as $dest_file" \
                  "(live file left untouched; NOT falling back to a direct write)"
        rm -f "$tmp"
        return 1
    fi

    return 0
}

# haproxy_config_ok
#
# Gate a reload on `haproxy -c`. Returns 0 if the config validates, or if we
# cannot check (no haproxy binary) - a missing checker must not block a reload
# that is otherwise needed, but a checker that says "no" always wins.
haproxy_config_ok() {
    local cfg="${HAPROXY_CONFIG:-/etc/haproxy/haproxy.cfg}"
    local out rc

    if ! command -v haproxy >/dev/null 2>&1; then
        log_warn "haproxy binary not found - skipping 'haproxy -c' validation before reload"
        return 0
    fi

    out="$(haproxy -c -f "$cfg" 2>&1 </dev/null)"
    rc=$?
    if [ $rc -eq 0 ]; then
        return 0
    fi

    log_error "haproxy -c -f $cfg failed (exit $rc): $out"
    return 1
}

# haproxy_master_reload
#
# Reload HAProxy over the master CLI and VERIFY it. Shell twin of
# master_reload() in haproxy_manager.py (read the block comment there for the
# incident and the measured HAProxy 3.2 answers); same lock file, same rules:
#   * never trust socat's exit status: the master answers a rejected reload in
#     the BODY and socat still exits 0. Success needs the answer's `Success=`
#     header line (the first one) to be 1 (when present) and "Loading
#     success.", AND
#     `show proc` showing the master reload counter increased (or a new master)
#     and a worker pid that was not there before;
#   * read the answer with `socat -t`: the default 0.5 s gives up before a
#     slow reload answers (MEASURED: empty body, exit 0);
#   * a `Success=0` header (or, without a Success line, "Loading failure" /
#     "Fatal errors found" / [ALERT] without success) = the config was refused:
#     fail at once, no retry;
#   * anything else unverified (busy, refused connection, empty answer, a
#     "success" with no new worker) is retried once, then fails;
#   * an unparsable `show proc` falls back to the body, logged as an ERROR
#     (returns 0: HAProxy itself said "Loading success.").
# Serialized with the Python side through flock(1) on the same lock file
# (default /run/haproxy-reload.lock, /tmp/haproxy-reload.lock when /run is not
# writable; a symlink there is refused, like Python's O_NOFOLLOW). Every
# helper that runs inside $(...) while the lock is held, and every sleep,
# closes the lock fd first, and every socat runs under `timeout`, so if this
# script is killed no surviving child keeps the lock beyond a few
# milliseconds (short awk/grep/sed filters on in-memory text may still have
# it open while they finish).
# Returns 0 only when the reload is verified (or body-only); otherwise logs why
# and returns 1.
#
# Optional env (defaults match the Python side): HAPROXY_MASTER_SOCKET
# (/tmp/haproxy-cli; must be the -S path HAProxy was started with),
# HAPROXY_RELOAD_LOCK, HAPROXY_RELOAD_TIMEOUT (60),
# HAPROXY_RELOAD_VERIFY_SECONDS (10), HAPROXY_RELOAD_RETRY_WAIT (2),
# HAPROXY_RELOAD_LOCK_WAIT (default: the holder's worst case, as in Python).
# Non-numeric / non-positive values fall back to the default; ".5" is read as
# 0.5.

# _hmr_seconds VALUE DEFAULT -> a positive decimal number of seconds.
_hmr_seconds() {
    _hmr_drop_lock_fd
    local v="$1"
    case "$v" in .[0-9]*) v="0$v" ;; esac
    if [[ "$v" =~ ^[0-9]+(\.[0-9]+)?$ ]] && awk -v x="$v" 'BEGIN { exit !(x > 0) }'; then
        echo "$v"
    else
        echo "$2"
    fi
}

_hmr_now_ms() {
    _hmr_drop_lock_fd
    local t
    t="$(date +%s%3N)"
    case "$t" in *N*|'') echo $(( $(date +%s) * 1000 )) ;; *) echo "$t" ;; esac
}

# Close the reload-lock fd in the CURRENT (sub)shell. Called first inside every
# $(...) / helper that runs while the lock is held, so neither that subshell
# nor its children hold the lock if this script is killed mid-reload. The
# helpers that call it are ONLY ever used inside $(...): calling one in the
# main shell would release the lock.
_hmr_drop_lock_fd() {
    if [ -n "${_HMR_LOCK_FD:-}" ]; then
        exec {_HMR_LOCK_FD}>&-
    fi
}

# sleep without the lock fd (a killed script must not leave `sleep` holding it)
_hmr_sleep() {
    ( _hmr_drop_lock_fd; exec sleep "$1" )
}

# _hmr_socat_t T ARGS... : socat -t T under a hard `timeout T+2`, the same
# bound Python puts on its socat (subprocess timeout).
_hmr_socat_t() {
    local t="$1" hard
    shift
    hard="$(awk -v t="$t" 'BEGIN { printf "%.1f", t + 2 }')"
    timeout "$hard" socat -t "$t" "$@"
}

_hmr_lock_path() {
    if [ -n "${HAPROXY_RELOAD_LOCK:-}" ]; then
        echo "$HAPROXY_RELOAD_LOCK"
    elif [ -d /run ] && [ -w /run ]; then
        echo /run/haproxy-reload.lock
    else
        echo /tmp/haproxy-reload.lock
    fi
}

# _haproxy_show_proc_summary: one line "MASTERPID RELOADS FAILED W1,W2 O1,O2"
# (workers / old workers, "-" when empty, FAILED "-" when not shown), or
# nothing when `show proc` cannot be read or parsed.
_haproxy_show_proc_summary() {
    _hmr_drop_lock_fd
    local sock="${HAPROXY_MASTER_SOCKET:-/tmp/haproxy-cli}" out
    out="$(printf 'show proc\n' | _hmr_socat_t 3 stdio "$sock" 2>/dev/null)" || return 0
    printf '%s\n' "$out" | awk '
        BEGIN { col = 3; sec = "" }
        # Columns are the <...> names ("<relative PID>" is one column).
        /^#<PID>/ { n = 0; for (i = 1; i <= NF; i++) { if ($i ~ /^#?</) n++; if ($i == "<reloads>") col = n }; next }
        /^#/ {
            l = tolower($0); sub(/^#[ \t]*/, "", l)
            if (l ~ /^old workers/) sec = "old"; else if (l ~ /^workers/) sec = "w"; else sec = "other"
            next
        }
        $1 ~ /^[0-9]+$/ && $2 == "master" {
            if ($col !~ /^[0-9]+$/) { bad = 1; next }
            mp = $1; rl = $col; fl = "-"
            if (match($0, /\[failed: *[0-9]+\]/)) { f = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", f); fl = f }
            next
        }
        $1 ~ /^[0-9]+$/ && $2 == "worker" {
            if (sec == "old") o = o (o == "" ? "" : ",") $1
            else if (sec == "w" || sec == "") w = w (w == "" ? "" : ",") $1
        }
        END {
            if (bad || mp == "") exit
            print mp, rl, fl, (w == "" ? "-" : w), (o == "" ? "-" : o)
        }'
}

# _haproxy_reload_new_worker PRE POST -> prints the new worker pid(s), returns
# 0 when POST shows a counted reload (or a new master) and a new worker.
_haproxy_reload_new_worker() {
    _hmr_drop_lock_fd
    local pre="$1" post="$2" pre_mp pre_rl _f pre_w pre_o mp rl _f2 w _o pid new=""
    read -r pre_mp pre_rl _f pre_w pre_o <<<"$pre"
    read -r mp rl _f2 w _o <<<"$post"
    [ -n "$mp" ] || return 1
    if [ "$mp" = "$pre_mp" ] && [ "$rl" -le "$pre_rl" ]; then
        return 1
    fi
    for pid in ${w//,/ }; do
        [ "$pid" = "-" ] && continue
        case ",$pre_w,$pre_o," in *",$pid,"*) ;; *) new="$new $pid" ;; esac
    done
    [ -n "$new" ] || return 1
    echo "$new"
}

# _haproxy_reload_verdict BODY RC -> prints ok | load_failed | rejected
_haproxy_reload_verdict() {
    _hmr_drop_lock_fd
    local body="$1" rc="$2" last
    # Answered WITH Success=0, but nothing was loaded or refused: retry.
    if printf '%s\n' "$body" | grep -qE '^Another reload is still in progress\.[[:space:]]*$'; then
        echo rejected; return
    fi
    last="$(printf '%s\n' "$body" | sed -n 's/^[[:space:]]*Success=\([0-9][0-9]*\)[[:space:]]*$/\1/p' | head -n 1)"
    if [ -n "$last" ]; then
        # The Success= header (first line of a real answer) is authoritative
        # over marker text in the log below it; with a header we always
        # return here (Success=1 unconfirmed = rejected, never load_failed).
        if [ "$last" = 0 ]; then echo load_failed; return; fi
        if [ "$rc" -eq 0 ] && printf '%s' "$body" | grep -qF 'Loading success'; then echo ok; return; fi
        echo rejected; return
    fi
    if printf '%s' "$body" | grep -qE 'Loading failure|Fatal errors found|Failed to load worker' \
       || { printf '%s' "$body" | grep -qF '[ALERT]' && ! printf '%s' "$body" | grep -qF 'Loading success'; }; then
        echo load_failed; return
    fi
    if [ "$rc" -eq 0 ] && printf '%s' "$body" | grep -qF 'Loading success'; then echo ok; return; fi
    echo rejected
}

_haproxy_master_reload_locked() {
    local sock="${HAPROXY_MASTER_SOCKET:-/tmp/haproxy-cli}"
    local timeout verify retry_wait
    timeout="$(_hmr_seconds "${HAPROXY_RELOAD_TIMEOUT:-}" 60)"
    verify="$(_hmr_seconds "${HAPROXY_RELOAD_VERIFY_SECONDS:-}" 10)"
    retry_wait="$(_hmr_seconds "${HAPROXY_RELOAD_RETRY_WAIT:-}" 2)"
    local attempt pre post body rc deadline_ms new verdict notes=""

    for attempt in 1 2; do
        pre="$(_haproxy_show_proc_summary)"
        body="$(_hmr_drop_lock_fd; printf 'reload\n' | _hmr_socat_t "$timeout" stdio "$sock" 2>&1)"
        rc=$?
        verdict="$(_haproxy_reload_verdict "$body" "$rc")"
        if [ "$verdict" = load_failed ]; then
            log_error "HAProxy rejected the reload (config refused): $(printf '%s' "$body" | tail -n 20 | tr '\n' ' ')"
            return 1
        fi
        if [ "$verdict" = ok ]; then
            if [ -z "$pre" ]; then
                log_error "HAProxy answered 'Loading success.' but 'show proc' on $sock could not be read, so the new worker could NOT be verified (body-only)"
                return 0
            fi
            deadline_ms=$(( $(_hmr_now_ms) + $(awk -v v="$verify" 'BEGIN { printf "%d", v * 1000 }') ))
            while :; do
                post="$(_haproxy_show_proc_summary)"
                if new="$(_haproxy_reload_new_worker "$pre" "$post")"; then
                    log_info "HAProxy reloaded successfully (verified: show proc before [$pre] after [$post], new worker(s):$new)"
                    return 0
                fi
                [ "$(_hmr_now_ms)" -ge "$deadline_ms" ] && break
                _hmr_sleep 0.2
            done
            notes="$notes attempt $attempt: 'Loading success.' but no new worker within ${verify}s (before [$pre] after [$post]);"
        elif [ "$rc" -ne 0 ]; then
            notes="$notes attempt $attempt: socat exit $rc: $(printf '%s' "$body" | tail -n 3 | tr '\n' ' ');"
        elif [ -z "$body" ]; then
            notes="$notes attempt $attempt: empty answer;"
        else
            notes="$notes attempt $attempt: no 'Loading success.' in answer: $(printf '%s' "$body" | head -c 300 | tr '\n' ' ');"
        fi
        [ "$attempt" -lt 2 ] && _hmr_sleep "$retry_wait"
    done
    log_error "HAProxy reload NOT verified after 2 attempts; HAProxy may still be serving the previous configuration:$notes"
    return 1
}

haproxy_master_reload() {
    local lock lock_wait rc timeout verify retry_wait
    lock="$(_hmr_lock_path)"
    timeout="$(_hmr_seconds "${HAPROXY_RELOAD_TIMEOUT:-}" 60)"
    verify="$(_hmr_seconds "${HAPROXY_RELOAD_VERIFY_SECONDS:-}" 10)"
    retry_wait="$(_hmr_seconds "${HAPROXY_RELOAD_RETRY_WAIT:-}" 2)"
    # Default lock wait = the holder's worst case, same formula as Python's
    # _reload_holder_worst_case() (show proc 3 s + 2 s slack, 3 tries) + 5.
    lock_wait="$(awk -v t="$timeout" -v v="$verify" -v r="$retry_wait" \
        'BEGIN { a = 3*5 + 2*0.3 + t + 2 + v + 5 + 0.2; printf "%.1f", 2*a + r + 5 }')"
    lock_wait="$(_hmr_seconds "${HAPROXY_RELOAD_LOCK_WAIT:-}" "$lock_wait")"

    if [ -L "$lock" ]; then
        log_error "reload lock $lock is a symlink - refusing to open it; reloading without serialization"
    elif command -v flock >/dev/null 2>&1 && { : >>"$lock"; } 2>/dev/null \
         && exec {_HMR_LOCK_FD}>>"$lock"; then
        if ! flock -w "$lock_wait" "$_HMR_LOCK_FD"; then
            exec {_HMR_LOCK_FD}>&-
            unset _HMR_LOCK_FD
            log_error "HAProxy reload NOT sent: reload lock $lock still held after ${lock_wait}s"
            return 1
        fi
        _haproxy_master_reload_locked
        rc=$?
        exec {_HMR_LOCK_FD}>&-
        unset _HMR_LOCK_FD
        return $rc
    else
        log_warn "reload lock $lock unavailable (no flock or not writable) - reloading without serialization"
    fi
    _haproxy_master_reload_locked
}
