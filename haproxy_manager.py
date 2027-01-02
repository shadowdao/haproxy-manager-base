import sqlite3
import os
from flask import Flask, abort, request, jsonify, render_template, send_file
from pathlib import Path
import subprocess
import jinja2
import socket
import psutil
import functools
import hashlib
import hmac
import logging
from datetime import datetime, timedelta, timezone
import json
import ipaddress
import shutil
import stat
import tempfile
import threading
import time
import re
import secrets
import fcntl
import contextlib

import haproxy_cli_client as _hcc

# ---------------------------------------------------------------------------
# Bounded subprocess execution (incident 2026-07-07)
# ---------------------------------------------------------------------------
# Every external command this manager runs — certbot ACME issuance/renewal,
# `socat` reloads over the haproxy admin socket, `haproxy -c` validation — is a
# potential hang. The management API runs under gunicorn gthread workers, and a
# subprocess.run() with NO timeout blocks its worker thread forever if the
# command stalls (e.g. an ACME/upstream that stops responding mid-read).
# gunicorn's --timeout does not rescue this: for gthread it only kills a worker
# whose *main* thread stops heart-beating, but the main thread keeps polling
# while pool threads are wedged. Enough stalled calls exhaust the 4-thread pool
# and the whole API stops responding — "healthy" health-check, every request
# 30s-timeouts — which is exactly what stalled WHP site updates on 2026-07-07.
#
# Fix: give EVERY subprocess.run() a default timeout unless the caller passes
# one explicitly. On expiry Python kills the child and raises
# subprocess.TimeoutExpired (a subclass of Exception); the existing per-endpoint
# try/except turns that into a clean error AND releases the worker thread.
# Bounding by default (instead of editing ~30 call sites) means no site can be
# missed and any future call is protected automatically.
DEFAULT_SUBPROCESS_TIMEOUT = int(os.environ.get('HAPROXY_MGR_SUBPROCESS_TIMEOUT', '180'))
_unbounded_subprocess_run = subprocess.run


def _bounded_subprocess_run(*args, **kwargs):
    if kwargs.get('timeout') is None:
        kwargs['timeout'] = DEFAULT_SUBPROCESS_TIMEOUT
    return _unbounded_subprocess_run(*args, **kwargs)


subprocess.run = _bounded_subprocess_run

# ---------------------------------------------------------------------------
# Default socket timeout (incident 2026-10-09) -- defence in depth only
# ---------------------------------------------------------------------------
# This module makes no outbound network calls today (ACME, HAProxy's admin
# socket etc. all go through bounded subprocesses above). This default makes
# sure any socket created in-process later -- a urllib/http.client call added
# to some handler -- cannot block a worker thread forever by omission.
#
# It does NOT protect the API's CLIENT connections: gunicorn's gthread worker
# calls sock.setblocking(True) on each one, which resets the timeout to None
# and overrides this default. That is what actually wedged the pool on
# 2026-10-09; it is fixed by haproxy_gunicorn_worker.TimeoutThreadWorker.
DEFAULT_SOCKET_TIMEOUT = float(os.environ.get('HAPROXY_MGR_SOCKET_DEFAULT_TIMEOUT', '60'))
if DEFAULT_SOCKET_TIMEOUT > 0:
    socket.setdefaulttimeout(DEFAULT_SOCKET_TIMEOUT)

try:
    from haproxy_gunicorn_worker import pool_status as _gunicorn_pool_status
except Exception:  # dev server / tests without gunicorn
    def _gunicorn_pool_status():
        return None

app = Flask(__name__)

# Default page server (port 8080) — served to HAProxy clients whose request hit
# an unconfigured domain OR whose IP is blocked. Defined at module level so
# gunicorn can import it from start-up.sh; previously this was created inside
# the __main__ block, which prevented out-of-process WSGI servers from reaching
# it. Routes accept ALL HTTP methods because HAProxy proxies the original
# request verb unchanged — a POST to a blocked domain would otherwise 405,
# which is just log noise.
default_app = Flask('haproxy_default')
default_app.template_folder = 'templates'

_ANY_METHOD = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']


@default_app.route('/', methods=_ANY_METHOD)
def default_page():
    """Serve the default page for unmatched domains."""
    return render_template(
        'default_page.html',
        page_title=os.environ.get('HAPROXY_DEFAULT_PAGE_TITLE', 'Site Not Configured'),
        main_message=os.environ.get(
            'HAPROXY_DEFAULT_MAIN_MESSAGE',
            'This domain has not been configured yet. Please contact your '
            'system administrator to set up this website.'
        ),
        secondary_message=os.environ.get(
            'HAPROXY_DEFAULT_SECONDARY_MESSAGE',
            'If you believe this is an error, please check the domain name '
            'and try again.'
        ),
    )


@default_app.route('/blocked-ip', methods=_ANY_METHOD)
def blocked_ip_page():
    """Serve the blocked IP page for blocked clients (HTTP 403)."""
    return render_template('blocked_ip_page.html'), 403


@default_app.route('/suspended', methods=_ANY_METHOD)
def suspended_page():
    """Serve the suspended-site page (HTTP 503) for hosts listed in
    /etc/haproxy/suspended_domains.list. Routed here via the frontend
    path-rewrite ACL when HAPROXY_SUSPENSION_ENABLED=true."""
    return render_template('suspended_page.html'), 503


# Configuration
DB_FILE = '/etc/haproxy/haproxy_config.db'
TEMPLATE_DIR = Path('templates')
CUSTOM_TEMPLATE_DIR = Path(os.environ.get('HAPROXY_CUSTOM_TEMPLATE_DIR') or '/haproxy/custom-templates')
HAPROXY_CONFIG_PATH = '/etc/haproxy/haproxy.cfg'
HAPROXY_BACKUP_PATH = '/etc/haproxy/haproxy.cfg.backup'
BLOCKED_IPS_MAP_PATH = '/etc/haproxy/blocked_ips.map'
BLOCKED_IPS_MAP_BACKUP_PATH = '/etc/haproxy/blocked_ips.map.backup'
# Coraza SPOE engine file. `haproxy -c` parses this too (the frontend's
# `filter spoe engine coraza config <path>` line points at it), so it is part
# of the same restorable config set as haproxy.cfg — rolling back haproxy.cfg
# while leaving a broken coraza-spoe.cfg behind still fails validation.
CORAZA_SPOE_CONFIG_PATH = '/etc/haproxy/coraza-spoe.cfg'
CORAZA_SPOE_BACKUP_PATH = '/etc/haproxy/coraza-spoe.cfg.backup'
# Hosts the frontend routes to a site (default splash, hap_listener.tpl). The
# paths are hardcoded in the template's `-f` ACLs, like blocked_ips.map, and
# written by generate_config() from the same rows as the routing ACLs.
# HAProxy's access-log target: the receiver's socket, CHROOT-RELATIVE
# (hap_header.tpl `chroot /var/lib/haproxy`), i.e. /var/lib/haproxy/log.sock.
DEFAULT_LOG_TARGET = '/log.sock'
ROUTED_HOSTS_PATH = '/etc/haproxy/routed_hosts.list'
ROUTED_HOSTS_BACKUP_PATH = '/etc/haproxy/routed_hosts.list.backup'
ROUTED_WILDCARDS_PATH = '/etc/haproxy/routed_wildcards.list'
ROUTED_WILDCARDS_BACKUP_PATH = '/etc/haproxy/routed_wildcards.list.backup'
# WAF learn sessions (HAPROXY_WAF_LEARN, see waf_learn_enabled()). Not in
# _config_backup_pairs(): a configuration rollback must not bring back a
# session that has ended.
WAF_LEARN_MAP_PATH = '/etc/haproxy/waf_learn.map'
WAF_LEARN_SESSIONS_PATH = '/etc/haproxy/waf_learn_sessions.json'
HAPROXY_SOCKET_PATH = '/var/run/haproxy.sock'
# HAProxy loads this path as a DIRECTORY (`bind ... ssl crt /etc/haproxy/certs`),
# which means it tries to load EVERY file it finds in here. Nothing but final,
# validated `<name>.pem` bundles may ever exist in this directory - no temp
# files, no `.backup` copies. Staging and backups live in the sibling
# directories below, on the same filesystem so os.replace() stays atomic.
# See publish_pem_bundle().
SSL_CERTS_DIR = '/etc/haproxy/certs'
# Stable per-host secret for QUIC Retry/address-validation tokens. Lives in the
# /etc/haproxy named volume so it survives container recreates; self-healed on
# first config render. See get_or_create_cluster_secret().
CLUSTER_SECRET_PATH = '/etc/haproxy/cluster-secret'
API_KEY = os.environ.get('HAPROXY_API_KEY')  # Optional API key for authentication

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/var/log/haproxy-manager.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

def require_api_key(f):
    """Decorator to require API key authentication if API_KEY is set"""
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if API_KEY:
            auth_header = request.headers.get('Authorization')
            # Constant-time comparison so response timing doesn't leak how
            # much of a guessed key matched. Compared as bytes because
            # compare_digest rejects non-ASCII str.
            if not auth_header or not hmac.compare_digest(
                    auth_header.encode('utf-8', 'surrogateescape'),
                    f'Bearer {API_KEY}'.encode('utf-8', 'surrogateescape')):
                return jsonify({'error': 'Unauthorized - Invalid or missing API key'}), 401
        return f(*args, **kwargs)
    return decorated_function

def log_operation(operation, success=True, error_message=None):
    """Log operations for monitoring and alerting"""
    log_entry = {
        'timestamp': datetime.now().isoformat(),
        'operation': operation,
        'success': success,
        'error': error_message
    }
    
    if success:
        logger.info(f"Operation {operation} completed successfully")
    else:
        logger.error(f"Operation {operation} failed: {error_message}")
        # Here you could add additional alerting (email, webhook, etc.)
        # For now, we'll just log to a dedicated error log
        with open('/var/log/haproxy-manager-errors.log', 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
    
    return log_entry

def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()

        # Create domains table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS domains (
                id INTEGER PRIMARY KEY,
                domain TEXT UNIQUE NOT NULL,
                ssl_enabled BOOLEAN DEFAULT 0,
                ssl_cert_path TEXT,
                template_override TEXT
            )
        ''')

        # Create backends table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS backends (
                id INTEGER PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                domain_id INTEGER,
                settings TEXT,
                FOREIGN KEY (domain_id) REFERENCES domains (id)
            )
        ''')

        # Create backend_servers table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS backend_servers (
                id INTEGER PRIMARY KEY,
                backend_id INTEGER,
                server_name TEXT NOT NULL,
                server_address TEXT NOT NULL,
                server_port INTEGER NOT NULL,
                server_options TEXT,
                FOREIGN KEY (backend_id) REFERENCES backends (id)
            )
        ''')

        # Create blocked_ips table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY,
                ip_address TEXT UNIQUE NOT NULL,
                reason TEXT,
                blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                blocked_by TEXT
            )
        ''')
        # Migration: add is_wildcard column if it doesn't exist
        try:
            cursor.execute("ALTER TABLE domains ADD COLUMN is_wildcard BOOLEAN DEFAULT 0")
        except sqlite3.OperationalError:
            pass  # Column already exists

        conn.commit()

# ---------------------------------------------------------------------------
# Input validation
#
# Domains, backend and server values and blocked IPs are written into
# haproxy.cfg, map files and runtime CLI commands, all of which are line based.
# The same checks run on API input and, because every regeneration renders them
# again, on values already stored in the database. Each clean_* function returns
# the value with surrounding whitespace removed, or raises ValueError.
# ---------------------------------------------------------------------------
_DOMAIN_RE = re.compile(r'[\w.*\[\]][\w.*:\[\]-]{0,254}')
_BACKEND_NAME_RE = re.compile(r'[A-Za-z0-9_.:-]{1,255}')
# The characters HAProxy permits in a server or proxy name.
_SERVER_NAME_RE = _BACKEND_NAME_RE
_SERVER_ADDRESS_RE = re.compile(r'[A-Za-z0-9_.:@/\[\]-]{1,255}')
# Printable ASCII and tab. No '$': HAProxy expands variables in quoted strings.
_SERVER_OPTIONS_RE = re.compile(r'[\t\x20-\x23\x25-\x7e]*')


def _clean(value, pattern, what):
    if isinstance(value, str):
        value = value.strip()
        if pattern.fullmatch(value):
            return value
    raise ValueError(f'invalid {what}: {value!r}')


def clean_domain(value):
    return _clean(value, _DOMAIN_RE, 'domain')


def is_valid_domain(value):
    """True if value is usable as it stands (certificate names and paths)."""
    try:
        return clean_domain(value) == value
    except ValueError:
        return False


def clean_server_port(value):
    text = str(value).strip() if type(value) in (int, str) else ''
    if re.fullmatch(r'[0-9]{1,5}', text) and int(text) <= 65535:
        return int(text)
    raise ValueError(f'invalid server port: {value!r}')


def clean_server_options(value):
    """Keywords for one `server` line: any of them, on that line only."""
    if value is None or value == 'None':
        return ''
    value = _clean(value, _SERVER_OPTIONS_RE, 'server options')
    # An open quote or a trailing escape makes HAProxy reject the whole file.
    quote, escaped = None, False
    for char in value:
        if escaped:
            escaped = False
        elif char == '\\' and quote != "'":
            escaped = True
        elif quote:
            quote = None if char == quote else quote
        elif char in '"\'':
            quote = char
        elif char == '#':
            break
    if quote or escaped:
        raise ValueError(f'invalid server options: unbalanced quote or escape: {value!r}')
    return value


def clean_backend_name(value):
    return _clean(value, _BACKEND_NAME_RE, 'backend name')


def clean_server(server):
    """A backend_servers row (or the same keys from a request), checked."""
    return {**server,
            'server_name': _clean(server.get('server_name'), _SERVER_NAME_RE, 'server name'),
            'server_address': _clean(server.get('server_address'), _SERVER_ADDRESS_RE,
                                     'server address'),
            'server_port': clean_server_port(server.get('server_port')),
            'server_options': clean_server_options(server.get('server_options'))}


def clean_ip_or_cidr(value):
    """A blocked-IP entry: IPv4/IPv6 address, optionally /prefix or /netmask."""
    if isinstance(value, str):
        value = value.strip()
        address, slash, mask = value.partition('/')
        try:
            # '%' starts an IPv6 zone id, which may hold any character.
            if '%' in address:
                raise ValueError
            ip = ipaddress.ip_address(address)
            if not slash:
                return value
            if re.fullmatch(r'[0-9]{1,3}', mask) and int(mask) <= ip.max_prefixlen:
                return value
            if ip.version == 4 and str(
                    ipaddress.IPv4Network(f'0.0.0.0/{mask}').netmask) == mask:
                return value
        except ValueError:
            pass
    raise ValueError(f'invalid IP address or CIDR: {value!r}')


def split_blocked_entries(values):
    """(entries that may be written to the map, [{'ip_address', 'error'}] not)."""
    good, skipped = [], []
    for value in values:
        try:
            good.append(clean_ip_or_cidr(value))
        except ValueError as e:
            logger.error(f"Skipping stored blocked IP: {e}")
            skipped.append({'ip_address': value, 'error': str(e)})
    return list(dict.fromkeys(good)), skipped


def valid_blocked_entries(values):
    """The stored entries that may be written to the map or sent to HAProxy."""
    return split_blocked_entries(values)[0]


def blocked_ips_map_content(entries):
    return ''.join(f"{ip} 1\n" for ip in entries)


def validate_ip_address(ip_string):
    """Validate if a string is a single IP address (no CIDR)"""
    try:
        return clean_ip_or_cidr(ip_string) == ip_string and '/' not in ip_string
    except ValueError:
        return False

# Certbot uses fasteners (fcntl-based) to serialize concurrent invocations.
# When a previous certbot run is SIGKILLed mid-execution (container restart,
# OOM, manual kill), the kernel releases the fcntl lock automatically — but
# the LOCK FILE on disk persists. Subsequent runs sometimes report
# "Another instance of Certbot is already running" anyway, blocking SSL
# issuance until someone manually clears the files.
#
# Our hung-process scenario (observed 2026-05-09 during the bundling rollout):
# certbot from a previous attempt sat in defunct state holding the lock fd.
# Once the process eventually exited, the locks were physically removable but
# the symptoms persisted across multiple subsequent attempts.
#
# This helper probes each known lock path with fcntl.LOCK_NB. If we get the
# lock, no real process holds it and the file is stale — we delete it. If we
# DON'T get the lock, a real certbot is running and we leave it alone (so we
# never accidentally trigger concurrent certbot runs).
CERTBOT_LOCK_PATHS = (
    '/etc/letsencrypt/.certbot.lock',
    '/var/lib/letsencrypt/.certbot.lock',
    '/var/log/letsencrypt/.certbot.lock',
)

def clear_stale_certbot_locks():
    """Remove stale certbot lock files. Safe to call before any ACME run.
    Returns {'cleared': [paths...], 'held': [paths...]} for logging.
    """
    cleared, held = [], []
    for path in CERTBOT_LOCK_PATHS:
        if not os.path.exists(path):
            continue
        try:
            fd = os.open(path, os.O_RDWR)
        except FileNotFoundError:
            continue
        except Exception as e:
            held.append(f'{path} (open: {e})')
            continue
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            # A real process holds it; do not touch.
            os.close(fd)
            held.append(path)
            continue
        try:
            # We hold the lock now. Release before unlinking so the lock
            # state is clean if someone races us.
            fcntl.flock(fd, fcntl.LOCK_UN)
        except Exception:
            pass
        try:
            os.close(fd)
        except Exception:
            pass
        try:
            os.remove(path)
            cleared.append(path)
        except FileNotFoundError:
            cleared.append(path)
        except Exception as e:
            held.append(f'{path} (unlink: {e})')
    return {'cleared': cleared, 'held': held}

def find_certbot_live_dir(base_domain):
    """Find the most recent certbot live directory for a domain.
    Certbot creates -NNNN suffixed dirs for repeated requests."""
    live_dir = '/etc/letsencrypt/live'
    if not os.path.isdir(live_dir):
        return None
    candidates = []
    for entry in os.listdir(live_dir):
        if entry == base_domain or re.match(rf'^{re.escape(base_domain)}-\d{{4}}$', entry):
            full_path = os.path.join(live_dir, entry)
            fullchain = os.path.join(full_path, 'fullchain.pem')
            if os.path.exists(fullchain):
                candidates.append((full_path, os.path.getmtime(fullchain)))
    if not candidates:
        return None
    # Return the most recently modified
    candidates.sort(key=lambda x: x[1], reverse=True)
    return candidates[0][0]

# ---------------------------------------------------------------------------
# Certificate publishing
# ---------------------------------------------------------------------------
# Until 2026-08 every code path that refreshed a combined PEM did this:
#
#     with open(combined_path, 'w') as combined:            # TRUNCATES the file
#         subprocess.run(['cat', cert, key], stdout=combined)   # rc ignored
#
# `combined_path` is the live bundle HAProxy is serving. open(...,'w') empties
# it BEFORE a single byte of source material has been read, and the `cat` exit
# status was never checked. Any failure in between - source unreadable, disk
# full, container killed, certbot lineage half-written - left a truncated or
# key-less PEM in place. HAProxy loads /etc/haproxy/certs as a directory, so one
# unusable file there fails the whole `bind ... ssl crt` and takes down HTTPS
# for every site on the host. Unlike a bad haproxy.cfg this is NOT recoverable
# by config rollback, and re-issuing hits Let's Encrypt rate limits.
#
# Everything below exists to make publishing a bundle all-or-nothing:
#   assemble in a staging dir -> validate -> back up the old one -> os.replace()
# The live file is only ever swapped for a complete, validated replacement.


class CertificatePublishError(Exception):
    """A certificate bundle could not be published. The live PEM is untouched."""


def _cert_sibling_dir(name):
    """A directory next to SSL_CERTS_DIR (NOT inside it).

    HAProxy loads SSL_CERTS_DIR as a crt directory and tries to load every file
    in it, so staging and backup copies must live outside. Siblings share the
    /etc/haproxy filesystem, which is what keeps os.replace() atomic.

    Derived at call time so tests that repoint SSL_CERTS_DIR get matching
    staging/backup dirs, the same pattern as _config_backup_pairs().
    """
    parent = os.path.dirname(SSL_CERTS_DIR.rstrip('/')) or '/'
    return os.path.join(parent, name)


def cert_staging_dir():
    """Directory where bundles are assembled and validated before publishing."""
    return _cert_sibling_dir('cert-staging')


def cert_backup_dir():
    """Directory holding the previous copy of each published bundle.

    Mirrors the config backup on the parent branch (one `.backup` alongside
    haproxy.cfg): one copy per cert, overwritten on each successful publish, so
    an operator always has a manual path back to the bundle that was being
    served before the last change.
    """
    return _cert_sibling_dir('cert-backups')


# ENCRYPTED PRIVATE KEY is deliberately absent: HAProxy cannot use a
# passphrase-protected key from a crt file, so a bundle containing one is not
# publishable, and the structural layer is the only layer that names the
# problem ("no complete private key block") rather than reporting it as an
# unreadable key.
_PEM_KEY_LABELS = ('PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY')


def _pem_labels(text):
    """Labels of well-formed PEM blocks in text, in order.

    A block counts only if its BEGIN line is followed by the matching END line,
    so a bundle truncated in the middle of a block yields no label for it -
    which is exactly the corruption we are guarding against.
    """
    labels = []
    open_label = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('-----BEGIN ') and line.endswith('-----'):
            open_label = line[len('-----BEGIN '):-len('-----')].strip()
        elif line.startswith('-----END ') and line.endswith('-----'):
            end_label = line[len('-----END '):-len('-----')].strip()
            if open_label is not None and end_label == open_label:
                labels.append(end_label)
            open_label = None
    return labels


def validate_pem_structure(text):
    """Structural check on an assembled bundle. Returns (ok, message).

    Pure Python and therefore ALWAYS available - it can never be skipped for
    lack of a tool. It catches every failure mode the truncation bug produced:
    empty file, certificate without a key, key without a certificate, and a
    block cut off mid-write.

    It is NOT sufficient on its own, which is why _openssl_pairing_status() is
    mandatory rather than best-effort: a bundle of EMPTY pem blocks (a BEGIN
    line immediately followed by its END line, no base64 between them) passes
    every check here and is rejected only by openssl.
    """
    if not text.strip():
        return False, 'bundle is empty'
    labels = _pem_labels(text)
    if not labels:
        return False, 'bundle contains no complete PEM block (truncated?)'
    if 'CERTIFICATE' not in labels:
        return False, 'bundle contains no complete CERTIFICATE block'
    if not any(label in _PEM_KEY_LABELS for label in labels):
        return False, 'bundle contains no complete private key block'
    return True, None


def _openssl_pairing_status(path):
    """Does the private key in `path` match the leaf certificate in `path`?

    Returns (status, message) with status 'valid' | 'invalid' | 'unavailable'.

    `openssl x509` reads the FIRST certificate in the file (our bundles are
    fullchain-then-key, so that is the leaf) and `openssl pkey` scans past the
    certificate blocks to the first private key, so both run against the
    assembled bundle directly. Comparing the two public keys proves the pair.

    'unavailable' means the openssl BINARY is absent - a verdict about our
    tooling, not about the bundle. validate_pem_bundle() treats it as a HARD
    FAILURE.

    That is a deliberate reversal. This docstring used to say "the Dockerfile
    installs haproxy, certbot, socat and curl but not the openssl CLI, so this
    is a real possibility", and callers accepted the bundle on the structural
    checks alone. The premise is false: openssl 3.x IS in the image, as a
    dependency of ca-certificates (which certbot requires), and
    generate_self_signed_cert() below already runs `openssl req` with
    check=True during first-run setup - so no container has ever reached a
    publish without it. The 'unavailable' branch never fired, which means the
    pairing check has in fact always run, and THAT is what made the fail-open
    harmless - not the stated reasoning. Structural validation on its own is
    weak: a bundle of empty pem blocks passes validate_pem_structure() and is
    caught only here.

    So an absent openssl now means the image is broken, and we say so and stop
    instead of quietly downgrading to the weaker check. The cost is that a
    hypothetical openssl-less image stops publishing renewals - but it does so
    immediately and loudly, in the monitored error log, at the first renewal,
    rather than 90 days later; and publishing an unverified bundle can take the
    whole :443 bind, i.e. every site on the host, down at the next reload.

    There is no python `cryptography` fallback on purpose: this process runs on
    /usr/local/bin/python3 (the base image's 3.12), where cryptography is not
    importable. It is installed for Debian's /usr/bin/python3 as a certbot
    dependency, and reaching for that interpreter would be a second unverified
    premise of exactly the kind this comment is correcting.
    """
    try:
        cert_pub = subprocess.run(
            ['openssl', 'x509', '-in', path, '-noout', '-pubkey'],
            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 'unavailable', 'openssl binary not found'
    except Exception as e:
        return 'unavailable', f'could not run openssl: {e}'
    if cert_pub.returncode != 0:
        return 'invalid', ('leaf certificate is unreadable: '
                           f'{(cert_pub.stderr or "").strip()[:200]}')
    try:
        # -passin pass: plus a closed stdin so an (unexpected) encrypted key
        # fails fast instead of blocking on a passphrase prompt.
        key_pub = subprocess.run(
            ['openssl', 'pkey', '-in', path, '-pubout', '-passin', 'pass:'],
            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 'unavailable', 'openssl binary not found'
    except Exception as e:
        return 'unavailable', f'could not run openssl: {e}'
    if key_pub.returncode != 0:
        return 'invalid', ('private key is unreadable: '
                           f'{(key_pub.stderr or "").strip()[:200]}')
    if cert_pub.stdout.strip() != key_pub.stdout.strip():
        return 'invalid', 'private key does not match the leaf certificate'
    return 'valid', None


def validate_pem_bundle(path):
    """Validate a bundle file on disk. Returns (ok, message).

    Structural validation AND the cryptographic pairing check, both mandatory -
    see _openssl_pairing_status() for why a missing openssl is a failure rather
    than a downgrade to structure-only.
    """
    try:
        with open(path, 'r') as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as e:
        # UnicodeDecodeError, not just OSError: a bundle corrupted into binary
        # is unreadable as text but reads perfectly well as bytes, so `except
        # OSError` let the decode error escape as an unhandled traceback.
        return False, f'cannot read assembled bundle: {e}'

    ok, msg = validate_pem_structure(text)
    if not ok:
        return False, msg

    status, pair_msg = _openssl_pairing_status(path)
    if status == 'invalid':
        return False, pair_msg
    if status == 'unavailable':
        logger.error(
            "Certificate key/leaf pairing check could not run for %s (%s) - "
            "REFUSING to publish. openssl is required; structural validation "
            "alone cannot tell a real bundle from empty pem blocks.",
            path, pair_msg)
        return False, (f'cert/key pairing check unavailable ({pair_msg}); '
                       'refusing to publish on structural checks alone')
    return True, None


def backup_existing_pem(dest_path):
    """Copy the currently published bundle aside before it is replaced.

    Only a bundle that still validates is promoted to backup: overwriting a
    good backup with an already-corrupt live file would turn "restore the
    backup" into "restore different garbage". Same require_valid reasoning as
    create_backup() for haproxy.cfg.

    Never fatal - failing to take a backup must not stop us replacing a cert
    with a validated one - but always logged.
    """
    if not os.path.exists(dest_path):
        return None
    try:
        with open(dest_path, 'r') as fh:
            ok, msg = validate_pem_structure(fh.read())
    except (OSError, UnicodeDecodeError) as e:
        # UnicodeDecodeError, not just OSError. A live pem corrupted into
        # BINARY (the exact state a republish is meant to heal) raises
        # UnicodeDecodeError here, and with only OSError caught it escaped all
        # the way out of publish_pem_bundle() - so the one operation that would
        # have put a working certificate back blew up on the way to taking a
        # backup of the broken one. The shell half recovers from this fine;
        # this is the only reason the Python half did not.
        ok, msg = False, str(e)
    backup_path = os.path.join(cert_backup_dir(), os.path.basename(dest_path))
    if not ok:
        logger.warning(
            "Not backing up %s before replacing it: the file on disk is not a "
            "valid bundle (%s). Keeping any previous backup at %s.",
            dest_path, msg, backup_path)
        return None
    try:
        os.makedirs(cert_backup_dir(), exist_ok=True)
        shutil.copy2(dest_path, backup_path)
        return backup_path
    except Exception as e:
        logger.error("Failed to back up %s to %s: %s",
                     dest_path, backup_path, e)
        return None


def leaf_is_expired(path):
    """True only when openssl positively says the first certificate in `path`
    has expired. Unreadable/missing openssl returns False: those cases are
    rejected, with a better message, by validate_pem_bundle()."""
    try:
        proc = subprocess.run(
            ['openssl', 'x509', '-checkend', '0', '-noout', '-in', path],
            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    except Exception:
        return False
    return proc.returncode == 1 and 'will expire' in (proc.stdout or '')


def publish_pem_bundle(dest_path, source_paths):
    """Publish cert+key as a combined PEM at dest_path, atomically.

    source_paths are concatenated in order (fullchain first, then privkey) into
    a staging file OUTSIDE the crt directory, validated there, and only then
    moved into place with os.replace(). If anything fails, the exception is
    raised and dest_path still holds the previous, working bundle - the live
    PEM is never opened for writing at any point.

    Returns the path of the backup taken (or None). Raises
    CertificatePublishError on any failure.
    """
    for src in source_paths:
        if not os.path.exists(src):
            raise CertificatePublishError(
                f'source certificate material missing: {src}')

    parts = []
    for src in source_paths:
        try:
            with open(src, 'r') as fh:
                data = fh.read()
        except (OSError, UnicodeDecodeError) as e:
            # Binary-corrupt source material must be a clean, reported refusal,
            # not an unhandled UnicodeDecodeError out of the request handler.
            raise CertificatePublishError(f'cannot read {src}: {e}')
        if not data.strip():
            raise CertificatePublishError(f'source file is empty: {src}')
        if not data.endswith('\n'):
            # Guard against a cert whose last line runs into the key's BEGIN
            # line; certbot always ends with a newline, but a hand-placed file
            # might not.
            data += '\n'
        parts.append(data)
    content = ''.join(parts)

    ok, msg = validate_pem_structure(content)
    if not ok:
        raise CertificatePublishError(
            f'assembled bundle for {dest_path} is not usable: {msg}')

    # Never publish an expired certificate. HAProxy loads the crt directory
    # wholesale and serves the first file that claims an SNI name, so an
    # expired file in there can only ever shadow a valid one (brain-jar.com.pem
    # did exactly that to brainjar.net on 2026-10-07).
    if leaf_is_expired(source_paths[0]):
        raise CertificatePublishError(
            f'refusing to publish {dest_path}: the certificate in '
            f'{source_paths[0]} has expired')

    dest_dir = os.path.dirname(dest_path) or '.'
    try:
        os.makedirs(dest_dir, exist_ok=True)
        os.makedirs(cert_staging_dir(), exist_ok=True)
    except OSError as e:
        raise CertificatePublishError(f'cannot prepare directories: {e}')

    # os.replace() is only atomic within one filesystem. Checking up front
    # turns an EXDEV rename failure into an operator-readable message; the
    # outcome is the same either way (nothing published, live PEM untouched)
    # because staging inside the crt directory is not an acceptable fallback.
    try:
        if os.stat(cert_staging_dir()).st_dev != os.stat(dest_dir).st_dev:
            raise CertificatePublishError(
                f'{cert_staging_dir()} and {dest_dir} are on different '
                'filesystems, so a certificate cannot be swapped in atomically')
    except OSError as e:
        raise CertificatePublishError(f'cannot stat certificate dirs: {e}')

    backup_path = backup_existing_pem(dest_path)

    def _validate_staged(staged_path):
        return validate_pem_bundle(staged_path)

    try:
        write_config_atomically(dest_path, content,
                                staging_dir=cert_staging_dir(),
                                validate=_validate_staged)
    except Exception as e:
        raise CertificatePublishError(
            f'refused to publish {dest_path}: {e}. The previously served '
            'certificate is still in place.')
    logger.info("Published validated certificate bundle to %s%s", dest_path,
                f' (previous copy backed up to {backup_path})'
                if backup_path else '')
    return backup_path


def certbot_register():
    """Register with Let's Encrypt using the certbot client and agree to the terms of service"""
    result = subprocess.run(['certbot', 'show_account'],  capture_output=True)
    if result.returncode != 0:
        subprocess.run(['certbot', 'register', '--agree-tos', '--register-unsafely-without-email', '--no-eff-email'])

def generate_self_signed_cert(ssl_certs_dir):
    """Generate a self-signed certificate for a domain."""
    self_sign_cert = os.path.join(ssl_certs_dir, "default_self_signed_cert.pem")
    print(self_sign_cert)
    if os.path.exists(self_sign_cert):
        print("Self Signed Cert Found")
        return True
    try:
        os.mkdir(ssl_certs_dir)
    except FileExistsError:
        pass
    DOMAIN = socket.gethostname()
    # Generate private key and certificate
    subprocess.run([
        'openssl', 'req', '-x509', '-newkey', 'rsa:4096',
        '-keyout', '/tmp/key.pem',
        '-out', '/tmp/cert.pem',
        '-days', '3650',
        '-nodes',  # No passphrase
        '-subj', f'/CN={DOMAIN}'
    ], check=True)

    # Combine cert and key for HAProxy. Same publisher as every other bundle:
    # this file lands in the crt directory, so a half-written one would break
    # the TLS bind for every site on the host, and because the function
    # short-circuits on "file exists" a corrupt one would never be regenerated.
    try:
        publish_pem_bundle(self_sign_cert, ['/tmp/cert.pem', '/tmp/key.pem'])
    except CertificatePublishError as e:
        # do_initial_setup() calls this unguarded, so raising here would abort
        # container startup before HAProxy is ever launched. Refusing to write
        # an unusable default cert is right; taking the whole container down
        # over it is not - start_haproxy() already degrades gracefully.
        logger.critical("Could not publish the default self-signed certificate "
                        "to %s: %s", self_sign_cert, e)
        return False
    finally:
        for file in ['/tmp/cert.pem', '/tmp/key.pem']:
            try:
                os.remove(file)  # Clean up temporary files
            except OSError:
                pass
    generate_config()
    return True

def is_process_running(process_name):
    for process in psutil.process_iter(['name']):
        if process.info['name'] == process_name:
            return True
    return False

# ---------------------------------------------------------------------------
# Launching the HAProxy master (2026-11 forensics change)
#
# haproxy.cfg carries `daemon`, and in daemon mode HAProxy re-points the
# master's stdin/stdout/stderr at /dev/null after it has parsed the config
# (MEASURED on 3.0.11: /proc/<master>/fd/2 -> /dev/null). That discarded every
# [ALERT], the "exited with code 134" master line and the whole ha_panic()/
# watchdog thread dump of the 2026-11 aborts: only the core file survived.
#
# `-db` overrides `daemon` (MEASURED: foreground master, still master-worker,
# reload via the CLI keeps the same master pid), so the master keeps a real
# stderr. We append it to HAPROXY_STDERR_LOG (haproxy-logs volume, survives a
# container recreate) and scripts/haproxy-stderr-relay.py forwards it to the
# container's stderr (-> docker logging driver -> host journald/Graylog).
#
# The master is started as `sh -c '... &'` so it is re-parented to PID 1 exactly
# as the old daemon fork did (PID 1 reaps it; a Popen child would sit as a
# zombie in the API worker and is_process_running('haproxy') would keep
# reporting it alive).
# ---------------------------------------------------------------------------
HAPROXY_STDERR_LOG = os.environ.get('HAPROXY_STDERR_LOG', '/var/log/haproxy/haproxy-stderr.log')
try:
    HAPROXY_START_WAIT = float(os.environ.get('HAPROXY_START_WAIT', '10'))
except ValueError:
    HAPROXY_START_WAIT = 10.0


def _stderr_log_path():
    """HAPROXY_STDERR_LOG if its directory is writable, else a /tmp fallback
    (a missing volume must never stop HAProxy from starting)."""
    path = HAPROXY_STDERR_LOG
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        # 0640: HAProxy echoes tenant hostnames/backend names here (not world-readable)
        os.close(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640))
        return path
    except OSError:
        return '/tmp/haproxy-stderr.log'


def spawn_haproxy_master():
    """Start `haproxy -W -db` detached, stderr appended to the stderr log.

    Returns a subprocess.CompletedProcess (returncode 0, .stderr = the new log
    text) once HAProxy has loaded its configuration; raises
    subprocess.CalledProcessError (.stderr = what HAProxy printed) if it exits
    or never comes up within HAPROXY_START_WAIT seconds. Same contract the old
    blocking `subprocess.run([... '-W' ...], check=True)` call sites relied on.
    """
    cmd = ['haproxy', '-W', '-db', '-S', '/tmp/haproxy-cli,level,admin',
           '-f', HAPROXY_CONFIG_PATH]
    log_path = _stderr_log_path()
    try:
        offset = os.path.getsize(log_path)
    except OSError:
        offset = 0
    subprocess.run(
        ['sh', '-c', 'log=$1; shift; (umask 027; : >>"$log"); chmod 0640 "$log" 2>/dev/null; '
         '"$@" </dev/null >>"$log" 2>&1 &', 'sh', log_path] + cmd,
        check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)

    def new_text():
        try:
            with open(log_path, 'rb') as fh:
                fh.seek(offset)
                return fh.read().decode('utf-8', 'replace')
        except OSError:
            return ''

    deadline = time.monotonic() + HAPROXY_START_WAIT
    started = time.monotonic()
    while time.monotonic() < deadline:
        text = new_text()
        if 'Loading success.' in text:
            return subprocess.CompletedProcess(cmd, 0, '', text)
        if time.monotonic() - started > 1.0 and not is_process_running('haproxy'):
            break
        time.sleep(0.1)
    text = new_text()
    if is_process_running('haproxy') and '[ALERT]' not in text:
        # Slow to log (big config) but alive: treat as started.
        return subprocess.CompletedProcess(cmd, 0, '', text)
    raise subprocess.CalledProcessError(1, cmd, output='', stderr=text[-4000:])


# ---------------------------------------------------------------------------
# Verified master-CLI reload (2026.12.2) -- master_reload() is the ONLY way
# Python sends `reload` to HAProxy.
#
# Incident: the manager logged "HAProxy reloaded successfully" three times in
# ~9 s (a new site's config regen + cert publish) while HAProxy's master showed
# NO new worker (its only worker was 7 h old), so the new certificate was never
# loaded and the edge served the default cert. A manual reload a little later
# worked at once. Every reload site treated socat's exit status 0 as success,
# but the master CLI reports problems in the response BODY and socat still
# exits 0 (same trap as the stick-table / runtime-map code, see
# _HAPROXY_CLI_ERROR_MARKERS). Why the reloads at that time did not take is NOT
# proven; rapid back-to-back reloads are the likeliest candidate.
#
# MEASURED on HAProxy 3.2.28 (`haproxy -W -db -S /tmp/haproxy-cli,level,admin`):
#   * a good reload answers `Success=1` / `--` / startup log ending in
#     `[NOTICE] (1) : Loading success.`, and `show proc` then has the master's
#     reload counter +1 and a NEW pid under `# workers` (the old one moves to
#     `# old workers` until it drains);
#   * a config the new worker refuses answers `Success=0` + `[ALERT]` lines +
#     `Failed to load worker (N) exited with code 1`; the counter still goes up
#     and `[failed: N]` with it, and no new worker appears;
#   * while the master is re-executing, a second client gets `Connection
#     refused` (socat exit 1, empty body);
#   * with socat's DEFAULT `-t 0.5` a reload that takes more than half a second
#     to load returns an EMPTY body with exit 0 (socat gives up 0.5 s after
#     stdin EOF). So the response is read with `-t <timeout>`.
#
# Contract:
#   * serialized: one reload at a time across threads AND processes (two
#     gunicorn workers on :8000, the :8080 app, the cert shell scripts), via a
#     threading.Lock plus fcntl.flock on HAPROXY_RELOAD_LOCK. A caller that
#     waited while another caller's reload was sent AFTER it asked, and was
#     verified, is coalesced onto that reload (it already loaded this caller's
#     config, which was written before the call) instead of reloading again;
#   * success = the answer's `Success=` header (its first line) is 1 (when
#     present) and it has "Loading success.", AND `show proc` shows the master reload counter
#     increased (or a new master) and a worker pid that was not there before.
#     An unparsable `show proc` cannot verify: that falls back to the body,
#     logged at ERROR, and the result says verified='body-only' (callers must
#     not treat it as proof: reload_haproxy_safely() does not promote it to the
#     known-good backup);
#   * a rejected/busy/empty/unconfirmed answer, or a "success" HAProxy never
#     acts on, is retried ONCE after HAPROXY_RELOAD_RETRY_WAIT;
#   * an explicit load failure (Success=0, [ALERT] without success) is NOT
#     retried and is reported with load_failed=True so reload_haproxy_safely()
#     can roll the config back; anything else unverified is load_failed=False;
#   * never raises: every failure comes back as ReloadResult(ok=False);
#   * bounded: `lock_wait` is a REQUIRED keyword argument; API handlers pass
#     HAPROXY_RELOAD_API_LOCK_WAIT (or less) so a hung master cannot pin every
#     gunicorn thread (and /health with them). lock_wait=None (non-HTTP
#     callers only) = HAPROXY_RELOAD_LOCK_WAIT, else the holder's worst case
#     (_reload_holder_worst_case()) + 5 s.
#
# HAPROXY_MASTER_SOCKET must name the same socket as the `-S` of
# spawn_haproxy_master() and scripts/haproxy-supervisor.sh (both
# /tmp/haproxy-cli; haproxy_cli() and the operator scripts assume it too). It
# is a test seam, not a deployment knob.
#
# All tunables are optional env vars with safe defaults (shared image).
# scripts/test-master-reload.py drives this against a fake master CLI socket.
# The shell scripts use haproxy_master_reload() in scripts/cert-publish-lib.sh,
# same semantics, same lock file.
# ---------------------------------------------------------------------------
HAPROXY_MASTER_SOCKET = os.environ.get('HAPROXY_MASTER_SOCKET', '/tmp/haproxy-cli')


def _default_reload_lock_path():
    """/run when writable (not world-writable like /tmp), else /tmp. The shell
    twin in cert-publish-lib.sh makes the same choice."""
    return ('/run/haproxy-reload.lock' if os.access('/run', os.W_OK)
            else '/tmp/haproxy-reload.lock')


HAPROXY_RELOAD_LOCK_PATH = os.environ.get('HAPROXY_RELOAD_LOCK') or _default_reload_lock_path()


def _env_positive_seconds(name, default):
    try:
        value = float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return float(default)
    return value if value > 0 else float(default)


# How long HAProxy may take to answer `reload` (it answers once the new worker
# has loaded or failed; thousands of certificates take seconds).
HAPROXY_RELOAD_TIMEOUT = _env_positive_seconds('HAPROXY_RELOAD_TIMEOUT', 60)
# How long to poll `show proc` for the new worker after a success answer.
HAPROXY_RELOAD_VERIFY_SECONDS = _env_positive_seconds('HAPROXY_RELOAD_VERIFY_SECONDS', 10)
HAPROXY_RELOAD_RETRY_WAIT = _env_positive_seconds('HAPROXY_RELOAD_RETRY_WAIT', 2)
# How long a caller waits for another caller's reload to finish. Unset = the
# holder's worst case (_reload_holder_worst_case()), so a waiter never gives
# up on a holder that is still legitimately working.
def _env_optional_seconds(name):
    """Positive float from the env, or None when unset/invalid (= default)."""
    try:
        value = float(os.environ.get(name, ''))
    except ValueError:
        return None
    return value if value > 0 else None


HAPROXY_RELOAD_LOCK_WAIT = _env_optional_seconds('HAPROXY_RELOAD_LOCK_WAIT')
# Lock wait for HTTP API handlers: short, so a hung master cannot pin every
# gunicorn thread. A waiter that gives up reports "reload not sent".
HAPROXY_RELOAD_API_LOCK_WAIT = _env_positive_seconds('HAPROXY_RELOAD_API_LOCK_WAIT', 30)
# `show proc` answer timeout, and the extra seconds a socat call may take on
# top of its -t timeout before subprocess kills it.
_SHOW_PROC_TIMEOUT = 3
_SOCAT_SLACK = 2
_SHOW_PROC_TRIES = 3
_SHOW_PROC_PAUSE = 0.3


def _reload_holder_worst_case(timeout, verify_seconds, attempts, retry_wait):
    """Longest a master_reload() can hold the lock, from the same constants."""
    show_proc = _SHOW_PROC_TIMEOUT + _SOCAT_SLACK
    per_attempt = (_SHOW_PROC_TRIES * show_proc + (_SHOW_PROC_TRIES - 1) * _SHOW_PROC_PAUSE
                   + timeout + _SOCAT_SLACK
                   + verify_seconds + show_proc + 0.2)
    return attempts * per_attempt + (attempts - 1) * retry_wait

# A worker refused the new configuration: a config problem, roll back.
_RELOAD_LOAD_FAILURE_MARKERS = (
    'Success=0',
    'Loading failure',
    'Fatal errors found',
    'Failed to load worker',
)
_RELOAD_SUCCESS_MARKER = 'Loading success'
# The master answers this, WITH `Success=0`, to a reload that arrives while the
# previous load is still running: nothing was loaded or refused.
_RELOAD_BUSY_RE = re.compile(r'^Another reload is still in progress\.\s*$', re.MULTILINE)
_SHOW_PROC_FAILED_RE = re.compile(r'\[failed:\s*(\d+)\]')
_RELOAD_STATUS_RE = re.compile(r'^\s*Success=(\d+)\s*$', re.MULTILINE)

_RELOAD_THREAD_LOCK = threading.Lock()
# In-process copy of the lock-file stamp (time the last VERIFIED reload was
# sent), used when the lock file cannot be opened.
_last_verified_reload_sent_at = 0.0


class MasterProc:
    """Parsed `show proc` from the master CLI."""

    __slots__ = ('master_pid', 'reloads', 'failed', 'workers', 'old_workers')

    def __init__(self, master_pid, reloads, failed, workers, old_workers):
        self.master_pid = master_pid
        self.reloads = reloads
        self.failed = failed
        self.workers = tuple(workers)
        self.old_workers = tuple(old_workers)

    @property
    def all_worker_pids(self):
        return set(self.workers) | set(self.old_workers)

    def __repr__(self):
        return ('MasterProc(master=%s reloads=%s failed=%s workers=%s old=%s)'
                % (self.master_pid, self.reloads, self.failed,
                   list(self.workers), list(self.old_workers)))


def parse_master_show_proc(text):
    """MasterProc for a master-CLI `show proc` answer, or None if unparsable.

    Format (3.2):
        #<PID>  <type>  <reloads>  <uptime>  <version>
        226300  master  16 [failed: 0]  3d12h...  3.2.x
        # workers
        231877  worker  0  0d00h00m03s  3.2.x
        # old workers
        231001  worker  1  0d07h...     3.2.x
    The reload column is located from the header (older releases had an
    extra <relative PID> column before it). None -- never a guess -- when the
    master line or its reload count cannot be read.
    """
    if not text or _cli_response_is_error(text):
        return None
    reload_col = 2
    section = None
    master_pid = reloads = failed = None
    workers, old_workers = [], []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#'):
            low = line.lower()
            if low.startswith('#<pid>'):
                # Columns are the <...> names; "<relative PID>" is one column.
                header = re.findall(r'<[^>]*>', line)
                if '<reloads>' in header:
                    reload_col = header.index('<reloads>')
            elif low.lstrip('# ').startswith('old workers'):
                section = 'old'
            elif low.lstrip('# ').startswith('workers'):
                section = 'workers'
            else:
                section = 'other'   # programs, etc.
            continue
        tokens = line.split()
        if len(tokens) < 2 or not tokens[0].isdigit():
            continue
        pid, kind = int(tokens[0]), tokens[1]
        if kind == 'master':
            if len(tokens) <= reload_col or not tokens[reload_col].isdigit():
                return None
            master_pid = pid
            reloads = int(tokens[reload_col])
            m = _SHOW_PROC_FAILED_RE.search(line)
            failed = int(m.group(1)) if m else None
        elif kind == 'worker':
            if section == 'old':
                old_workers.append(pid)
            elif section in (None, 'workers'):
                workers.append(pid)
    if master_pid is None or reloads is None:
        return None
    return MasterProc(master_pid, reloads, failed, workers, old_workers)


class ReloadResult:
    """Outcome of master_reload(). Truthy only when ok.

    verified: 'show-proc' (new worker seen), 'body-only' (HAProxy said
    "Loading success." but show proc was unreadable), 'coalesced' (a reload
    sent after this caller asked was verified while it waited), or None.
    load_failed: HAProxy explicitly refused to load the configuration.
    """

    __slots__ = ('ok', 'verified', 'load_failed', 'message', 'body', 'attempts')

    def __init__(self, ok, message, verified=None, load_failed=False, body='', attempts=0):
        self.ok = bool(ok)
        self.message = message
        self.verified = verified
        self.load_failed = bool(load_failed)
        self.body = body or ''
        self.attempts = attempts

    def __bool__(self):
        return self.ok

    def __repr__(self):
        return ('ReloadResult(ok=%s verified=%s load_failed=%s attempts=%s message=%r)'
                % (self.ok, self.verified, self.load_failed, self.attempts, self.message))


def _master_cli_send(command, timeout):
    """(returncode or None, stdout, error text). Never raises."""
    try:
        proc = subprocess.run(
            ['socat', '-t', '%g' % timeout, 'stdio', HAPROXY_MASTER_SOCKET],
            input=command + '\n', capture_output=True, text=True,
            timeout=timeout + _SOCAT_SLACK)
        return proc.returncode, proc.stdout or '', (proc.stderr or '').strip()
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode('utf-8', 'replace') if isinstance(e.stdout, bytes) else (e.stdout or '')
        return None, out, 'no answer within %ss' % timeout
    except Exception as e:  # socat missing, etc.
        return None, '', str(e)


def master_show_proc(timeout=_SHOW_PROC_TIMEOUT):
    rc, out, _err = _master_cli_send('show proc', timeout)
    if rc != 0:
        return None
    return parse_master_show_proc(out)


def _show_proc_settled(tries=_SHOW_PROC_TRIES, pause=_SHOW_PROC_PAUSE):
    for i in range(tries):
        proc = master_show_proc()
        if proc is not None:
            return proc
        if i + 1 < tries:
            time.sleep(pause)
    return None


def classify_reload_answer(returncode, body, error=''):
    """('ok'|'load_failed'|'rejected', reason) for one `reload` answer."""
    text = body or ''
    if _RELOAD_BUSY_RE.search(text):
        return 'rejected', 'another reload is still in progress'
    # HAProxy >= 2.7 states the outcome in a `Success=N` HEADER line (the
    # first line, then `--`, then the startup log). That first status line is
    # authoritative over marker text in the log below it (a stale "Fatal
    # errors found" logged under `Success=1` is not a refusal), and with a
    # status line we always return here: Success=1 that cannot be confirmed
    # is 'rejected' (retry, never a rollback). Same as the shell twin
    # _haproxy_reload_verdict.
    status = _RELOAD_STATUS_RE.search(text)
    if status:
        if status.group(1) == '0':
            return 'load_failed', 'HAProxy answered Success=0 (configuration refused)'
        if returncode == 0 and _RELOAD_SUCCESS_MARKER in text:
            return 'ok', 'Success=1, Loading success.'
        if returncode != 0:
            return 'rejected', ('Success=1 but socat %s'
                                % ('timed out' if returncode is None else 'exited %s' % returncode))
        return 'rejected', 'Success=1 but no "Loading success." in the answer'
    if any(marker in text for marker in _RELOAD_LOAD_FAILURE_MARKERS):
        return 'load_failed', 'HAProxy refused to load the configuration'
    if '[ALERT]' in text and _RELOAD_SUCCESS_MARKER not in text:
        return 'load_failed', 'HAProxy printed [ALERT] and no "Loading success."'
    if returncode != 0:
        return 'rejected', ('socat %s talking to %s: %s'
                            % ('timed out' if returncode is None else 'exited %s' % returncode,
                               HAPROXY_MASTER_SOCKET, error or '<no error text>'))
    if _RELOAD_SUCCESS_MARKER in text:
        return 'ok', 'Loading success.'
    if not text.strip():
        return 'rejected', 'empty answer (connection dropped or reload never ran)'
    return 'rejected', 'answer has no "Loading success.": %r' % text.strip()[:300]


def _wait_for_new_worker(pre, verify_seconds):
    """(verified, last MasterProc or None, new worker pids)."""
    deadline = time.monotonic() + verify_seconds
    last = None
    while True:
        cur = master_show_proc()
        if cur is not None:
            last = cur
            new = [pid for pid in cur.workers if pid not in pre.all_worker_pids]
            counted = (cur.master_pid != pre.master_pid) or (cur.reloads > pre.reloads)
            if counted and new:
                return True, cur, new
        if time.monotonic() >= deadline:
            return False, last, []
        time.sleep(0.2)


@contextlib.contextmanager
def _reload_lock(wait):
    """Hold the in-process lock and the cross-process flock. Yields the lock
    file object (None if it cannot be opened). Raises TimeoutError."""
    deadline = time.monotonic() + wait
    if not _RELOAD_THREAD_LOCK.acquire(timeout=wait):
        raise TimeoutError('another reload in this process held the lock for %ss' % wait)
    fh = None
    try:
        try:
            fd = os.open(HAPROXY_RELOAD_LOCK_PATH,
                         os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            fh = os.fdopen(fd, 'r+')
        except OSError as e:
            logger.warning("Reload lock file %s unavailable (%s): reloads are only "
                           "serialized within this process", HAPROXY_RELOAD_LOCK_PATH, e)
        if fh is not None:
            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError('another process held %s for %ss'
                                           % (HAPROXY_RELOAD_LOCK_PATH, wait))
                    time.sleep(0.05)
        yield fh
    finally:
        if fh is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            fh.close()
        _RELOAD_THREAD_LOCK.release()


def _read_reload_stamp(fh):
    stamp = _last_verified_reload_sent_at
    if fh is not None:
        try:
            fh.seek(0)
            first = fh.read(64).split()
            if first:
                stamp = max(stamp, float(first[0]))
        except (OSError, ValueError):
            pass
    return stamp


def _write_reload_stamp(fh, sent_at):
    global _last_verified_reload_sent_at
    _last_verified_reload_sent_at = max(_last_verified_reload_sent_at, sent_at)
    if fh is not None:
        try:
            fh.seek(0)
            fh.truncate()
            fh.write('%.6f\n' % sent_at)
            fh.flush()
        except OSError as e:
            logger.warning("Could not record reload stamp in %s: %s", HAPROXY_RELOAD_LOCK_PATH, e)


def _master_reload_locked(timeout, verify_seconds, attempts, retry_wait):
    notes = []
    body = ''
    for attempt in range(1, attempts + 1):
        pre = _show_proc_settled()
        sent_at = time.time()
        rc, body, err = _master_cli_send('reload', timeout)
        verdict, reason = classify_reload_answer(rc, body, err)
        if verdict == 'load_failed':
            msg = ('HAProxy rejected the reload (attempt %d): %s. Answer: %s'
                   % (attempt, reason, (body or '').strip()[-1500:]))
            logger.error(msg)
            return ReloadResult(False, msg, load_failed=True, body=body, attempts=attempt), sent_at
        if verdict == 'ok':
            if pre is None:
                msg = ('HAProxy answered "Loading success." but `show proc` on %s could '
                       'not be read before the reload, so the new worker could NOT be '
                       'verified (body-only)' % HAPROXY_MASTER_SOCKET)
                logger.error(msg)
                return ReloadResult(True, msg, verified='body-only', body=body,
                                    attempts=attempt), sent_at
            ok, post, new = _wait_for_new_worker(pre, verify_seconds)
            if ok:
                msg = ('HAProxy reloaded successfully (verified: master reloads %d -> %d, '
                       'new worker pid(s) %s)' % (pre.reloads, post.reloads,
                                                  ','.join(map(str, new))))
                return ReloadResult(True, msg, verified='show-proc', body=body,
                                    attempts=attempt), sent_at
            reason = ('answered "Loading success." but no new worker appeared within '
                      '%gs (before: %r, after: %r)' % (verify_seconds, pre, post))
        notes.append('attempt %d: %s' % (attempt, reason))
        logger.warning("HAProxy reload not verified, %s", notes[-1])
        if attempt < attempts:
            time.sleep(retry_wait)
    msg = ('HAProxy reload NOT verified after %d attempt(s); HAProxy may still be '
           'serving the previous configuration: %s' % (attempts, '; '.join(notes)))
    logger.error(msg)
    return ReloadResult(False, msg, body=body, attempts=attempts), None


def master_reload(*, lock_wait, timeout=None, verify_seconds=None, attempts=2,
                  retry_wait=None):
    """Send `reload` to the master CLI and VERIFY it. Returns ReloadResult;
    never raises. See the block comment above for the contract.

    lock_wait is REQUIRED (keyword-only) so no caller can forget to bound how
    long it waits for another reload: API handlers pass
    HAPROXY_RELOAD_API_LOCK_WAIT or less. None means "as long as a holder can
    take" (HAPROXY_RELOAD_LOCK_WAIT, else the holder's worst case + 5 s) and
    is only for callers that are not serving an HTTP request."""
    timeout = HAPROXY_RELOAD_TIMEOUT if timeout is None else timeout
    verify_seconds = HAPROXY_RELOAD_VERIFY_SECONDS if verify_seconds is None else verify_seconds
    retry_wait = HAPROXY_RELOAD_RETRY_WAIT if retry_wait is None else retry_wait
    attempts = max(1, int(attempts))
    # Any holder may be running the default 2 attempts with these constants.
    holder_worst = _reload_holder_worst_case(timeout, verify_seconds,
                                             max(2, attempts), retry_wait)
    if lock_wait is None:
        lock_wait = (HAPROXY_RELOAD_LOCK_WAIT if HAPROXY_RELOAD_LOCK_WAIT is not None
                     else holder_worst + 5)
    requested_at = time.time()
    try:
        with _reload_lock(lock_wait) as fh:
            if _read_reload_stamp(fh) >= requested_at:
                msg = ('HAProxy reload coalesced: a reload sent after this request '
                       'was verified while it waited for the reload lock')
                logger.info(msg)
                return ReloadResult(True, msg, verified='coalesced')
            result, sent_at = _master_reload_locked(timeout, verify_seconds,
                                                    attempts, retry_wait)
            if result.ok and result.verified == 'show-proc' and sent_at is not None:
                _write_reload_stamp(fh, sent_at)
            return result
    except TimeoutError as e:
        msg = ('HAProxy reload NOT sent: another reload still held the reload lock '
               'after %gs (%s; one reload can hold it up to ~%.0fs). Whatever is on '
               'disk is not verified as loaded; it is loaded by the next reload '
               'that is sent after it was written' % (lock_wait, e, holder_worst))
        logger.error(msg)
        return ReloadResult(False, msg)
    except Exception as e:
        msg = 'HAProxy reload could not be performed: %s' % e
        logger.error(msg)
        return ReloadResult(False, msg)


# Initialize template engine
template_loader = jinja2.ChoiceLoader([
    jinja2.FileSystemLoader(TEMPLATE_DIR),
    jinja2.FileSystemLoader(CUSTOM_TEMPLATE_DIR),
])
template_env = jinja2.Environment(loader=template_loader)


def warn_shadowed_custom_templates():
    try:
        shadowed = set(os.listdir(CUSTOM_TEMPLATE_DIR)) & set(os.listdir(TEMPLATE_DIR))
    except OSError:
        return
    for name in sorted(shadowed):
        logger.warning(f"Ignoring custom template {CUSTOM_TEMPLATE_DIR / name}: "
                       "the image's built-in template of the same name wins")

@app.route('/api/domains', methods=['GET'])
@require_api_key
def get_domains():
    try:
        with sqlite3.connect(DB_FILE) as conn:
          conn.row_factory = sqlite3.Row
          cursor = conn.cursor()
          cursor.execute('''
            SELECT d.*, b.name as backend_name
            FROM domains d
            LEFT JOIN backends b ON d.id = b.domain_id
        ''')
        domains = [dict(row) for row in cursor.fetchall()]
        log_operation('get_domains', True)
        return jsonify(domains)
    except Exception as e:
        log_operation('get_domains', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/health', methods=['GET'])
def health_check():
    try:
        # Check if HAProxy is running
        haproxy_running = is_process_running('haproxy')

        # Check if database is accessible
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT 1')
            cursor.fetchone()

        body = {
            'status': 'healthy',
            'haproxy_status': 'running' if haproxy_running else 'stopped',
            'database': 'connected'
        }
        # Pool saturation of the worker that answered ('busy' includes this
        # probe). Leaking threads show as busy/oldest_busy_seconds climbing;
        # a fully wedged worker cannot answer at all, which is what the
        # healthcheck's short --max-time catches.
        pool = _gunicorn_pool_status()
        if pool is not None:
            body['worker'] = pool
        return jsonify(body), 200
    except Exception as e:
        return jsonify({
            'status': 'unhealthy',
            'error': str(e)
        }), 500

# What this edge supports. WHP's orchestrator only switches to whole-site
# re-bundling with unreachable_names when it sees these (HARD RULE: the WHP side
# must not rely on 2026.10.3 behaviour against an older image, whose CN-only
# quarantine + `certbot delete` would act on the larger bundles).
EDGE_CAPABILITIES = ['bundle_renewed_flag', 'san_overlap_retirement',
                     'unreachable_names', 'retired_lineage_tree',
                     'panel-app-route', 'config-status', 'waf-learn']


def _image_version():
    for path in ('/haproxy/VERSION', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'VERSION')):
        try:
            with open(path) as fh:
                return fh.read().strip()
        except OSError:
            continue
    return 'unknown'


@app.route('/api/capabilities', methods=['GET'])
@require_api_key
def get_capabilities():
    return jsonify({'version': _image_version(), 'capabilities': EDGE_CAPABILITIES})


@app.route('/api/config/status', methods=['GET'])
@require_api_key
def config_status():
    """What the stored data has that HAProxy does not get, and whether it passes."""
    try:
        with contextlib.closing(sqlite3.connect(DB_FILE)) as conn:
            conn.row_factory = sqlite3.Row
            plan = build_config(conn.cursor())
        ok, message = check_candidate(plan)
        status = 'failing' if not ok else (
            'degraded' if plan['problems'] or plan['skipped_ips'] else 'ok')
        return jsonify({'status': status, 'error': message or None,
                        'domains': plan['problems'], 'blocked_ips': plan['skipped_ips']})
    except Exception as e:
        log_operation('config_status', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/regenerate', methods=['GET'])
@require_api_key
def regenerate_conf():
    try:
        generate_config()
        log_operation('regenerate_config', True)
        return jsonify({'status': 'success'}), 200
    except Exception as e:
        log_operation('regenerate_config', False, str(e))
        return jsonify({
            'status': 'failed',
            'error': str(e)
        }), 500
    
@app.route('/api/reload', methods=['GET'])
@require_api_key
def reload_haproxy():
    try:
        if is_process_running('haproxy'):
            # Verified reload: socat's exit status says nothing (see
            # master_reload()).
            result = master_reload(lock_wait=HAPROXY_RELOAD_API_LOCK_WAIT)
            if result.ok:
                log_operation('reload_haproxy', True, result.message)
                return jsonify({'status': 'success'}), 200
            log_operation('reload_haproxy', False, result.message)
            return jsonify({'status': 'failed', 'error': result.message}), 500
        else:
            # Start HAProxy if it's not running
            result = spawn_haproxy_master()
            if result.returncode == 0:
                print("HAProxy started successfully")
                log_operation('start_haproxy', True)
                return jsonify({'status': 'success'}), 200
            else:
                error_msg = f"HAProxy start command returned: {result.stdout}\nError output: {result.stderr}"
                print(error_msg)
                log_operation('start_haproxy', False, error_msg)
                return jsonify({'status': 'failed', 'error': error_msg}), 500
    except subprocess.CalledProcessError as e:
        error_msg = f"Failed to start HAProxy: {e.stdout}\n{e.stderr}"
        print(error_msg)
        log_operation('reload_haproxy', False, error_msg)
        return jsonify({'status': 'failed', 'error': error_msg}), 500

@app.route('/api/domain', methods=['POST'])
@require_api_key
def add_domain():
    data = request.get_json()
    domain = data.get('domain')
    template_override = data.get('template_override')
    backend_name = data.get('backend_name')
    servers = data.get('servers', [])
    is_wildcard = data.get('is_wildcard', False)

    if not domain or not backend_name:
        log_operation('add_domain', False, 'Domain and backend_name are required')
        return jsonify({'status': 'error', 'message': 'Domain and backend_name are required'}), 400

    try:
        domain = clean_domain(domain)
        backend_name = clean_backend_name(backend_name)
    except ValueError as e:
        log_operation('add_domain', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 400

    try:
        with contextlib.closing(sqlite3.connect(DB_FILE)) as conn:
            existing_domain = conn.execute(
                'SELECT id, ssl_enabled FROM domains WHERE domain = ?', (domain,)).fetchone()

        candidate = [{'server_name': server.get('name'),
                      'server_address': server.get('address'),
                      'server_port': server.get('port'),
                      'server_options': server.get('options')}
                     for server in servers]
        try:
            cleaned = [clean_server(server) for server in candidate]
            names = [server['server_name'] for server in cleaned]
            repeated = sorted({n for n in names if names.count(n) > 1})
            if repeated:
                raise ValueError(f'duplicate server name: {", ".join(repeated)}')
            render_backend(backend_name, template_override,
                           existing_domain[1] if existing_domain else 0, cleaned)
        except Exception as e:
            message = (f"Backend for {domain} cannot be built from template "
                       f"{backend_template_file(template_override)}: {type(e).__name__}: {e}")
            log_operation('add_domain', False, message)
            return jsonify({'status': 'error', 'message': message}), 400
    except Exception as e:
        log_operation('add_domain', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

    def apply(cursor):
        cursor.execute('SELECT id, ssl_enabled, ssl_cert_path FROM domains WHERE domain = ?', (domain,))
        existing_domain = cursor.fetchone()

        if existing_domain:
            # Domain exists - update it while preserving SSL settings
            domain_id = existing_domain[0]
            ssl_enabled = existing_domain[1]
            ssl_cert_path = existing_domain[2]

            cursor.execute('''
                UPDATE domains
                SET template_override = ?, is_wildcard = ?
                WHERE id = ?
            ''', (template_override, 1 if is_wildcard else 0, domain_id))

            # Update backend or create if doesn't exist
            cursor.execute('SELECT id FROM backends WHERE domain_id = ?', (domain_id,))
            backend_result = cursor.fetchone()

            if backend_result:
                backend_id = backend_result[0]
                # Update existing backend name
                cursor.execute('UPDATE backends SET name = ? WHERE id = ?', (backend_name, backend_id))
                # Remove old servers
                cursor.execute('DELETE FROM backend_servers WHERE backend_id = ?', (backend_id,))
            else:
                # Create new backend
                cursor.execute('INSERT INTO backends (name, domain_id) VALUES (?, ?)',
                              (backend_name, domain_id))
                backend_id = cursor.lastrowid

            logger.info(f"Updated existing domain {domain} (preserved SSL: enabled={ssl_enabled}, cert={ssl_cert_path})")
        else:
            # New domain - insert it
            cursor.execute('INSERT INTO domains (domain, template_override, is_wildcard) VALUES (?, ?, ?)',
                          (domain, template_override, 1 if is_wildcard else 0))
            domain_id = cursor.lastrowid

            # Add backend
            cursor.execute('INSERT INTO backends (name, domain_id) VALUES (?, ?)',
                          (backend_name, domain_id))
            backend_id = cursor.lastrowid

            logger.info(f"Added new domain {domain}")

        # Add/update backend servers
        for server, given in zip(cleaned, candidate):
            options = None if given['server_options'] is None else server['server_options']
            cursor.execute('''
                INSERT INTO backend_servers
                (backend_id, server_name, server_address, server_port, server_options)
                VALUES (?, ?, ?, ?, ?)
            ''', (backend_id, server['server_name'], server['server_address'],
                 server['server_port'], options))
        return domain_id

    try:
        domain_id = commit_change(apply, domain)
        log_operation('add_domain', True, f'Domain {domain} configured successfully')
        return jsonify({'status': 'success', 'domain_id': domain_id})
    except ConfigError as e:
        log_operation('add_domain', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), e.status
    except Exception as e:
        log_operation('add_domain', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/default-page')
def default_page():
    """Serve the default page for unmatched domains"""
    admin_email = os.environ.get('HAPROXY_ADMIN_EMAIL', 'admin@example.com')
    
    return render_template('default_page.html',
        page_title=os.environ.get('HAPROXY_DEFAULT_PAGE_TITLE', 'Site Not Configured'),
        main_message=os.environ.get('HAPROXY_DEFAULT_MAIN_MESSAGE', 'This domain has not been configured yet. Please contact your system administrator to set up this website.'),
        secondary_message=os.environ.get('HAPROXY_DEFAULT_SECONDARY_MESSAGE', 'If you believe this is an error, please check the domain name and try again.')
    )

@app.route('/api/ssl', methods=['POST'])
@require_api_key
def request_ssl():
    """Legacy endpoint for requesting SSL certificate for a single domain"""
    data = request.get_json()
    domain = data.get('domain')

    if not domain:
        log_operation('request_ssl', False, 'Domain not provided')
        return jsonify({'status': 'error', 'message': 'Domain is required'}), 400

    if not is_valid_domain(domain):
        log_operation('request_ssl', False, f'Invalid domain: {domain!r}')
        return jsonify({'status': 'error', 'message': 'Invalid domain'}), 400

    try:
        # Defensive: clear any stale lock left by a SIGKILLed prior run.
        clear_stale_certbot_locks()

        # Request Let's Encrypt certificate
        result = subprocess.run([
            'certbot', 'certonly', '-n', '--standalone',
            '--preferred-challenges', 'http', '--http-01-port=8688',
            '-d', domain
        ], capture_output=True, text=True)

        if result.returncode == 0:
            # Find the certbot live directory (handles -NNNN suffixes)
            live_dir = find_certbot_live_dir(domain)
            if not live_dir:
                error_msg = f'Certificate obtained but live directory not found for {domain}'
                log_operation('request_ssl', False, error_msg)
                return jsonify({'status': 'error', 'message': error_msg}), 500

            cert_path = os.path.join(live_dir, 'fullchain.pem')
            key_path = os.path.join(live_dir, 'privkey.pem')
            combined_path = f'{SSL_CERTS_DIR}/{domain}.pem'

            # Ensure SSL certs directory exists
            os.makedirs(SSL_CERTS_DIR, exist_ok=True)

            try:
                publish_pem_bundle(combined_path, [cert_path, key_path])
            except CertificatePublishError as e:
                # Nothing was written: any previously served bundle for this
                # name is untouched and HAProxy is not reloaded.
                error_msg = f'Certificate issued but not published: {e}'
                logger.critical(error_msg)
                log_operation('request_ssl', False, error_msg)
                return jsonify({'status': 'error', 'message': error_msg}), 500

            # Update database
            with sqlite3.connect(DB_FILE) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE domains
                    SET ssl_enabled = 1, ssl_cert_path = ?
                    WHERE domain = ?
                ''', (combined_path, domain))
            # Close cursor and connection
            cursor.close()
            conn.close()
            generate_config()
            log_operation('request_ssl', True, f'SSL certificate obtained for {domain}')
            return jsonify({
                'status': 'success',
                'domain': domain,
                'cert_path': combined_path,
                'message': 'Certificate obtained successfully'
            })
        else:
            error_msg = f'Failed to obtain SSL certificate: {result.stderr}'
            log_operation('request_ssl', False, error_msg)
            return jsonify({'status': 'error', 'message': error_msg}), 500
    except Exception as e:
        log_operation('request_ssl', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

# ---------------------------------------------------------------------------
# Superseded-certificate retirement (incident 2026-10-07, brainjar.net)
# ---------------------------------------------------------------------------
# HAProxy loads /etc/haproxy/certs as a DIRECTORY and, when two files claim the
# same SNI name, serves whichever it loaded first. So a new bundle has no effect
# while an older file that also lists one of its names is still in there.
#
# brainjar.net served an EXPIRED certificate for two days for exactly that
# reason. The orchestrator re-bundled brainjar.net and its seven siblings
# without the dead brain-jar.com, but the cleanup that was meant to move the old
# file aside matched on the old certificate's CN only. Its CN was brain-jar.com,
# which was not in the new bundle, so brain-jar.com.pem (which also listed all
# eight brainjar names) stayed put and kept winning the SNI match. On top of
# that, renew-certificates.sh re-published the old lineage from live/ every 12
# hours, so moving the file alone would not have stuck.
#
# What retirement does now:
#   * any OTHER pem/lineage that shares ANY name with the new bundle (CN or
#     SAN) is a candidate, not only one whose CN is in the bundle;
#   * a candidate is moved aside only if no name that this edge still serves
#     would lose its last valid certificate (the shared-PEM hazard: one bundle
#     routinely serves several sites' names, see domains_referencing_cert_path);
#   * nothing is deleted. The pem goes to the cert-retired sibling directory and
#     the lineage's live/<name>, archive/<name> and renewal/<name>.conf go
#     together to /etc/letsencrypt/retired/<stamp>/ (retire_lineage_tree), so
#     certbot stops renewing it, renew-certificates.sh stops re-publishing it,
#     and the name can still be issued again later. Every move is logged and
#     can be reversed with mv.
#     (This used to `certbot delete` the lineage, which is irreversible.)

# Where certbot keeps its lineages. A module global so the tests can repoint
# it; find_certbot_live_dir() predates it and still hardcodes the live path.
LETSENCRYPT_DIR = '/etc/letsencrypt'


def cert_retired_dir():
    """Where retired .pem files are moved. Sibling of the crt dir, never inside."""
    return _cert_sibling_dir('cert-retired')


def parse_cert_text(text):
    """Parse `openssl x509 -noout -subject -nameopt multiline -enddate
    -fingerprint -sha256 -ext subjectAltName` output.

    Returns {'cn', 'names', 'not_after', 'fingerprint'}; names is the lower-cased
    set of the CN plus every DNS SAN. not_after is a UTC epoch or None.
    """
    cn = None
    names = set()
    not_after = None
    fingerprint = None
    in_san = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith('commonName') and '=' in line and cn is None:
            cn = line.split('=', 1)[1].strip().lower()
            continue
        if line.startswith('notAfter='):
            try:
                not_after = int(datetime.strptime(
                    ' '.join(line.split('=', 1)[1].split()),
                    '%b %d %H:%M:%S %Y %Z').replace(
                        tzinfo=timezone.utc).timestamp())
            except ValueError:
                not_after = None
            continue
        if '=' in line and line.lower().split('=', 1)[0].endswith('fingerprint'):
            fingerprint = line.split('=', 1)[1].strip().upper()
            continue
        if line.startswith('X509v3 Subject Alternative Name'):
            in_san = True
            continue
        if in_san:
            for part in line.split(','):
                part = part.strip()
                if part.startswith('DNS:'):
                    names.add(part[4:].strip().lower())
            in_san = False
    if cn:
        names.add(cn)
    return {'cn': cn, 'names': names, 'not_after': not_after,
            'fingerprint': fingerprint}


def read_cert_info(path):
    """parse_cert_text() for the first certificate in `path`, or None."""
    try:
        proc = subprocess.run(
            ['openssl', 'x509', '-in', path, '-noout', '-subject',
             '-nameopt', 'multiline', '-enddate', '-fingerprint', '-sha256',
             '-ext', 'subjectAltName'],
            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    info = parse_cert_text(proc.stdout)
    return info if info['names'] else None


def cert_name_covers(cert_name, host):
    """Does certificate name `cert_name` (maybe `*.x`) cover hostname `host`?"""
    cert_name = (cert_name or '').lower()
    host = (host or '').lower()
    if cert_name == host:
        return True
    if cert_name.startswith('*.') and not host.startswith('*.'):
        suffix = cert_name[1:]  # ".example.com"
        head = host[:-len(suffix)] if host.endswith(suffix) else ''
        return bool(head) and '.' not in head
    return False


def _cert_covers(names, host):
    return any(cert_name_covers(n, host) for n in names)


def _served_names():
    """Every hostname this edge has a route for (the SQLite domains table)."""
    try:
        with sqlite3.connect(DB_FILE) as conn:
            return {row[0].lower() for row in
                    conn.execute('SELECT domain FROM domains').fetchall()
                    if row[0]}
    except Exception as e:
        # Unknown served set -> treat every name as served, i.e. never retire a
        # still-valid certificate on the strength of a failed query.
        logger.error("Could not read the domains table for retirement checks: %s", e)
        return None


def retirement_blockers(candidate, others, bundle_names, served_names,
                        unreachable_names, now=None):
    """Names that would lose their LAST valid certificate if `candidate` went.

    candidate/others are read_cert_info() dicts. `others` are the certificates
    that would remain in the crt directory. Pure, so it is unit-testable.

    * An expired candidate blocks nothing: it is not a valid certificate for
      anyone, and while it sits in the crt dir it can only shadow a good one.
    * A name the caller asserts is not served here (unreachable_names - DNS
      points elsewhere or nowhere) blocks nothing.
    * A name with no route on this edge blocks nothing.
    * served_names=None (could not read the DB) means "assume everything is
      served", so a valid candidate is kept unless the bundle covers it all.
    """
    now = time.time() if now is None else now
    if candidate.get('not_after') is None:
        return ['<unreadable expiry>']
    if candidate['not_after'] <= now:
        return []
    unreachable = {n.lower() for n in (unreachable_names or ())}
    bundle = {n.lower() for n in bundle_names}
    if served_names is None:
        candidates_to_check = set(candidate['names'])
    else:
        candidates_to_check = {s for s in served_names
                               if _cert_covers(candidate['names'], s)}
    blockers = []
    for name in sorted(candidates_to_check):
        if name in unreachable or _cert_covers(bundle, name):
            continue
        covered_elsewhere = any(
            o is not candidate
            and o.get('fingerprint') != candidate.get('fingerprint')
            and o.get('not_after') is not None and o['not_after'] > now
            and _cert_covers(o['names'], name)
            for o in others)
        if not covered_elsewhere:
            blockers.append(name)
    return blockers


def _overlaps_bundle(info, bundle_names):
    return any(_cert_covers(info['names'], b) for b in bundle_names) or \
        any(n in {b.lower() for b in bundle_names} for n in info['names'])


def _unique_dest(directory, name):
    dest = os.path.join(directory, name)
    if not os.path.exists(dest):
        return dest
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    dest = os.path.join(directory, f'{name}.{stamp}')
    n = 1
    while os.path.exists(dest):
        dest = os.path.join(directory, f'{name}.{stamp}.{n}')
        n += 1
    return dest


def _quarantine_superseded_certs(keep_path, keep_lineage, bundle_names,
                                 unreachable_names=()):
    """Move aside .pem files in the crt dir that overlap the new bundle.

    Runs after the new bundle is published and before HAProxy reloads, so the
    replacement is never the only thing we have. See the block comment above
    for the rules. Returns {'removed', 'kept', 'skipped', 'errors'}.
    """
    summary = {'removed': [], 'kept': [], 'skipped': [], 'errors': []}
    if not os.path.isdir(SSL_CERTS_DIR):
        return summary

    keep_basename = os.path.basename(keep_path)
    served = _served_names()

    # Inventory once; `remaining` shrinks as files are retired so the coverage
    # check for the next candidate sees what will actually be left.
    inventory = {}
    for fname in sorted(os.listdir(SSL_CERTS_DIR)):
        if not fname.endswith('.pem'):
            continue
        info = read_cert_info(os.path.join(SSL_CERTS_DIR, fname))
        if info is None:
            summary['skipped'].append({'file': fname, 'reason': 'openssl could not read it'})
            continue
        inventory[fname] = info

    remaining = dict(inventory)
    for fname, info in inventory.items():
        if fname == keep_basename:
            continue
        if not _overlaps_bundle(info, bundle_names):
            continue
        others = [i for f, i in remaining.items() if f != fname]
        blockers = retirement_blockers(info, others, bundle_names, served,
                                       unreachable_names)
        if blockers:
            logger.warning(
                "Not retiring %s although it overlaps the new %s bundle: it is "
                "still the only valid certificate for %s", fname, keep_lineage,
                ', '.join(blockers))
            summary['kept'].append({'file': fname, 'blockers': blockers})
            continue
        try:
            os.makedirs(cert_retired_dir(), exist_ok=True)
            dest = _unique_dest(cert_retired_dir(), fname)
            shutil.move(os.path.join(SSL_CERTS_DIR, fname), dest)
            remaining.pop(fname, None)
            logger.warning(
                "Retired superseded certificate %s (names: %s; expires %s) -> %s "
                "because it overlaps the new %s bundle",
                fname, ', '.join(sorted(info['names'])),
                datetime.fromtimestamp(info['not_after'], timezone.utc).isoformat()
                if info['not_after'] else 'unknown', dest, keep_lineage)
            summary['removed'].append({
                'file': fname,
                'cn': info['cn'],
                'names': sorted(info['names']),
                'expired': bool(info['not_after'] and info['not_after'] <= time.time()),
                'moved_to': dest,
            })
        except Exception as e:
            summary['errors'].append({'file': fname, 'error': str(e)})
    return summary


def retire_lineage_tree(lineage, stamp=None):
    """Move a certbot lineage COMPLETELY out of certbot's view, without deleting.

    live/<x>, archive/<x> and renewal/<x>.conf go together to
    LETSENCRYPT_DIR/retired/<UTCstamp>/{live,archive,renewal}/. All three must
    move: certbot's storage.RenewableCert.new_lineage() refuses to create a
    lineage while archive/<x> exists ("archive directory exists for <x>") - and
    it has already written an empty renewal/<x>.conf by then, which breaks every
    later --cert-name <x> and every `certbot renew` parse (review H2, verified
    against certbot 2.11). Moving only live/ and renewal/ (as the first version
    of this did) therefore made the name permanently un-issuable.

    The retired tree keeps the same depth as /etc/letsencrypt, so the relative
    live/<x>/*.pem -> ../../archive/<x>/*N.pem symlinks still resolve, and a
    restore is three mv's back. Returns {'retired_to': dir, 'moved': [...]}.
    Raises on failure after moving back anything already moved.
    """
    stamp = stamp or datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    root = os.path.join(LETSENCRYPT_DIR, 'retired', stamp)
    n = 1
    while any(os.path.exists(os.path.join(root, part, name)) for part, name in
              (('live', lineage), ('archive', lineage), ('renewal', f'{lineage}.conf'))):
        root = os.path.join(LETSENCRYPT_DIR, 'retired', f'{stamp}.{n}')
        n += 1
    plan = [(os.path.join(LETSENCRYPT_DIR, part, name), os.path.join(root, part, name))
            for part, name in (('renewal', f'{lineage}.conf'), ('live', lineage),
                               ('archive', lineage))]
    moved = []
    try:
        for src, dst in plan:
            if os.path.lexists(src):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.move(src, dst)
                moved.append((src, dst))
    except Exception:
        for src, dst in reversed(moved):
            try:
                shutil.move(dst, src)
            except Exception as e:  # pragma: no cover - logged, nothing else to do
                logger.critical("Could not restore %s from %s: %s", src, dst, e)
        raise
    return {'retired_to': root, 'moved': [d for _, d in moved]}


def _retire_superseded_lineages(keep_lineage, bundle_names, unreachable_names=(),
                                keep_fingerprint=None):
    """Move overlapping certbot lineages out of certbot's tree (retire_lineage_tree).

    Same overlap and safety rules as _quarantine_superseded_certs(), evaluated
    against the pem files that are left in the crt dir. Runs only after HAProxy
    has loaded the new bundle. keep_lineage is the bundle's --cert-name and is
    never retired.
    """
    summary = {'retired': [], 'kept': [], 'errors': []}
    live_root = os.path.join(LETSENCRYPT_DIR, 'live')
    if not os.path.isdir(live_root):
        return summary
    served = _served_names()

    remaining_pems = []
    if os.path.isdir(SSL_CERTS_DIR):
        for fname in sorted(os.listdir(SSL_CERTS_DIR)):
            if fname.endswith('.pem'):
                info = read_cert_info(os.path.join(SSL_CERTS_DIR, fname))
                if info is not None:
                    info['_file'] = fname
                    remaining_pems.append(info)

    for lineage in sorted(os.listdir(live_root)):
        lineage_dir = os.path.join(live_root, lineage)
        # Hard guard: the bundle's own --cert-name lineage is never a candidate,
        # whatever any other check says (review H1).
        if lineage == keep_lineage or not os.path.isdir(lineage_dir):
            continue
        cert_file = os.path.join(lineage_dir, 'cert.pem')
        if not os.path.exists(cert_file):
            cert_file = os.path.join(lineage_dir, 'fullchain.pem')
        info = read_cert_info(cert_file)
        if info is None or not _overlaps_bundle(info, bundle_names):
            continue
        if keep_fingerprint and info.get('fingerprint') == keep_fingerprint:
            continue
        # The lineage's own published pem is not "another" certificate, even if
        # its fingerprint drifted from the lineage (renewed, not republished).
        others = [p for p in remaining_pems if p['_file'] != f'{lineage}.pem']
        blockers = retirement_blockers(info, others, bundle_names, served,
                                       unreachable_names)
        if blockers:
            logger.warning(
                "Not retiring certbot lineage %s although it overlaps the new %s "
                "bundle: it is still the only valid certificate for %s",
                lineage, keep_lineage, ', '.join(blockers))
            summary['kept'].append({'lineage': lineage, 'blockers': blockers})
            continue
        entry = {'lineage': lineage, 'names': sorted(info['names'])}
        try:
            entry.update(retire_lineage_tree(lineage))
            logger.warning(
                "Retired certbot lineage %s (names: %s) because it overlaps the "
                "new %s bundle: live, archive and renewal conf moved to %s. "
                "Restore with three mv's back.", lineage,
                ', '.join(entry['names']), keep_lineage, entry['retired_to'])
            summary['retired'].append(entry)
        except Exception as e:
            entry['error'] = str(e)
            summary['errors'].append(entry)
    return summary


@app.route('/api/ssl/bundle', methods=['POST'])
@require_api_key
def request_ssl_bundle():
    """Issue a single Let's Encrypt cert covering multiple SANs.

    Used by WHP's per-site bundling: one ACME order, one combined .pem,
    one DB row update per included name. Replaces N separate single-domain
    /api/ssl calls when a site has multiple domains.

    Body:
      {"primary": "example.com", "sans": ["www.example.com", ...],
       "unreachable_names": ["dead.example.com", ...]}   # optional

    unreachable_names: names the caller (WHP's orchestrator) has established do
    not resolve to this host. They are left out of the bundle by the caller;
    here they only tell superseded-certificate retirement that an older cert's
    coverage of them is not worth keeping (see retirement_blockers()).

    The response says whether certbot actually issued ("renewed") or found the
    existing lineage not yet due and did nothing, and carries the published
    certificate's not_after, so the caller can schedule from the real expiry
    instead of recording a no-op as a renewal.

    The cert lineage uses --cert-name <primary>, so renewal under the same
    name doesn't proliferate -0001/-0002 dirs (the issue we hit with the
    legacy single-domain flow). The combined PEM is written to
    /etc/haproxy/certs/<primary>.pem; HAProxy matches SNI against the cert's
    SAN list, so this single file serves all included names.
    """
    data = request.get_json() or {}
    primary = (data.get('primary') or '').strip()
    sans = data.get('sans') or []

    if not primary:
        log_operation('request_ssl_bundle', False, 'primary not provided')
        return jsonify({'status': 'error', 'message': '"primary" is required'}), 400

    # Basic shape validation. certbot will hard-validate the rest.
    domain_re = re.compile(
        r'^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$',
        re.IGNORECASE,
    )
    if not domain_re.match(primary):
        return jsonify({'status': 'error', 'message': f'invalid primary: {primary!r}'}), 400

    # Build the unique ordered name list — primary first, then de-duped SANs.
    if not isinstance(sans, list):
        return jsonify({'status': 'error', 'message': '"sans" must be a list'}), 400
    cleaned_sans = []
    for s in sans:
        if not isinstance(s, str):
            return jsonify({'status': 'error', 'message': f'invalid SAN entry: {s!r}'}), 400
        s = s.strip()
        if not s:
            continue
        if not domain_re.match(s):
            return jsonify({'status': 'error', 'message': f'invalid SAN: {s!r}'}), 400
        cleaned_sans.append(s)

    unreachable_names = data.get('unreachable_names') or []
    if not isinstance(unreachable_names, list) or not all(
            isinstance(n, str) for n in unreachable_names):
        return jsonify({'status': 'error',
                        'message': '"unreachable_names" must be a list of strings'}), 400
    unreachable_names = [n.strip().lower() for n in unreachable_names if n.strip()]

    seen = {primary}
    names = [primary]
    for s in cleaned_sans:
        if s not in seen:
            names.append(s)
            seen.add(s)

    # Let's Encrypt allows up to 100 names per cert.
    if len(names) > 100:
        return jsonify({
            'status': 'error',
            'message': f'Too many SANs ({len(names)}); Let\'s Encrypt limit is 100',
        }), 400

    # --keep-until-expiring is what -n does anyway when the lineage exists with
    # the same names; it is spelled out so the no-op case is deliberate, and it
    # is detected below rather than reported as an issuance.
    cmd = [
        'certbot', 'certonly', '-n', '--standalone', '--keep-until-expiring',
        '--preferred-challenges', 'http', '--http-01-port=8688',
        '--cert-name', primary,
    ]
    for n in names:
        cmd.extend(['-d', n])

    try:
        # Defensive: clear any stale lock left by a SIGKILLed prior run.
        clear_stale_certbot_locks()

        # The lineage is EXACTLY live/<primary>: certbot was given
        # --cert-name <primary>, which is authoritative. find_certbot_live_dir()
        # must NOT be used here - it returns the newest of <primary> and
        # <primary>-NNNN, so after a "not yet due" no-op a stale, more recently
        # renewed <primary>-0001 would be published as <primary>.pem and the
        # real <primary> lineage would then be retired as "superseded" (review
        # H1, reproduced with brainjar.net). fullchain.pem starts with the leaf.
        lineage_dir = os.path.join(LETSENCRYPT_DIR, 'live', primary)
        before_info = read_cert_info(os.path.join(lineage_dir, 'fullchain.pem')) \
            if os.path.isdir(lineage_dir) else None

        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            stderr_excerpt = (result.stderr or '').strip()[:800]
            error_msg = f'Failed to obtain SSL bundle for {primary}: {stderr_excerpt}'
            log_operation('request_ssl_bundle', False, error_msg)
            return jsonify({
                'status': 'error',
                'message': error_msg,
                'primary': primary,
                'attempted_names': names,
            }), 500

        # --cert-name <primary> means the lineage is live/<primary>, exactly.
        live_dir = lineage_dir if os.path.isdir(lineage_dir) else None
        if not live_dir:
            error_msg = f'Bundle issued but live dir not found for {primary}'
            log_operation('request_ssl_bundle', False, error_msg)
            return jsonify({'status': 'error', 'message': error_msg}), 500

        cert_path = os.path.join(live_dir, 'fullchain.pem')
        key_path = os.path.join(live_dir, 'privkey.pem')
        combined_path = f'{SSL_CERTS_DIR}/{primary}.pem'

        # Did certbot issue, or did it find the lineage not yet due? Measured by
        # the certificate itself (fingerprint before vs after), with certbot's
        # own wording as a second signal.
        new_info = read_cert_info(cert_path)
        output = (result.stdout or '') + (result.stderr or '')
        certbot_not_due = ('not yet due for renewal' in output.lower()
                           or 'no action taken' in output.lower())
        if before_info is None:
            renewed = new_info is not None
        elif new_info is None:
            renewed = not certbot_not_due
        else:
            renewed = new_info.get('fingerprint') != before_info.get('fingerprint')

        os.makedirs(SSL_CERTS_DIR, exist_ok=True)
        try:
            publish_pem_bundle(combined_path, [cert_path, key_path])
        except CertificatePublishError as e:
            # Publishing is all-or-nothing, so at this point nothing has been
            # written, no old certificate has been touched and no lineage has
            # been deleted. Stop before any of that becomes untrue.
            error_msg = f'Bundle issued but not published for {primary}: {e}'
            logger.critical(error_msg)
            log_operation('request_ssl_bundle', False, error_msg)
            return jsonify({'status': 'error', 'message': error_msg,
                            'primary': primary, 'names': names}), 500

        # Mark every name in the bundle as ssl_enabled, all pointing at the
        # same combined .pem. HAProxy serves one file for many SNI hostnames.
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            for n in names:
                cursor.execute('''
                    UPDATE domains
                    SET ssl_enabled = 1, ssl_cert_path = ?
                    WHERE domain = ?
                ''', (combined_path, n))
            conn.commit()
            cursor.close()

        # Clean up superseded lineages. When the bundle covers names that were
        # previously each in their own single-SAN -0001/-0002 lineage, those
        # older .pem files coexist in /etc/haproxy/certs/ and get loaded by the
        # `bind ... ssl crt /etc/haproxy/certs` directive. HAProxy then picks
        # one of them by alphabetical/load order — frequently the older
        # single-SAN file — and the new bundle has no effect on what's served.
        # This block moves those superseded files out of the crt directory
        # before the generate_config() reload so HAProxy picks up the bundle.
        # It only runs once publish_pem_bundle() above has validated the
        # replacement and put it in place, so the old certificate is never the
        # only copy we have.
        cleanup_summary = _quarantine_superseded_certs(
            keep_path=combined_path,
            keep_lineage=primary,
            bundle_names=set(names),
            unreachable_names=unreachable_names,
        )

        # Raises if the config does not validate or HAProxy does not reload;
        # the certbot lineages below are therefore only deleted once the new
        # bundle is genuinely being served.
        try:
            generate_config()
        except Exception:
            if cleanup_summary['removed']:
                logger.critical(
                    "HAProxy did not reload after publishing the bundle for "
                    "%s. The superseded certificate files were moved to %s and "
                    "their certbot lineages were NOT retired, so they can be "
                    "restored by hand: %s",
                    primary, cert_retired_dir(),
                    [e['file'] for e in cleanup_summary['removed']])
            raise

        # Only now that HAProxy has loaded the new bundle: stop certbot renewing
        # (and renew-certificates.sh re-publishing) overlapping old lineages.
        lineage_summary = _retire_superseded_lineages(
            keep_lineage=primary,
            bundle_names=set(names),
            unreachable_names=unreachable_names,
            keep_fingerprint=new_info.get('fingerprint') if new_info else None,
        )
        cleanup_summary['lineages'] = lineage_summary

        not_after = new_info.get('not_after') if new_info else None
        log_operation(
            'request_ssl_bundle', True,
            f'SSL bundle {"issued" if renewed else "not yet due (existing certificate kept)"} '
            f'for {primary} covering {len(names)} names; retired '
            f'{len(cleanup_summary["removed"])} superseded pem(s) and '
            f'{len(lineage_summary["retired"])} lineage(s)'
        )
        return jsonify({
            'status': 'success',
            'primary': primary,
            'names': names,
            'cert_path': combined_path,
            'renewed': bool(renewed),
            'capabilities': EDGE_CAPABILITIES,
            'certbot_not_due': bool(certbot_not_due),
            'not_after': not_after,
            'not_after_iso': datetime.fromtimestamp(not_after, timezone.utc).isoformat()
            if not_after else None,
            'fingerprint': new_info.get('fingerprint') if new_info else None,
            'cleanup': cleanup_summary,
            'message': (f'Bundled certificate obtained for {len(names)} names'
                        if renewed else
                        f'Existing certificate for {len(names)} names is not yet '
                        'due for renewal; nothing was issued'),
        })
    except Exception as e:
        log_operation('request_ssl_bundle', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/certificates/renew', methods=['POST'])
@require_api_key
def renew_certificates():
    """Renew all certificates and reload HAProxy"""
    try:
        # Defensive: clear any stale lock left by a SIGKILLed prior run.
        clear_stale_certbot_locks()

        # Run certbot renew. Explicit long timeout (overrides the module
        # default): `renew` walks every lineage and can legitimately make many
        # ACME round-trips when several certs are actually due.
        result = subprocess.run([
            'certbot', 'renew', '--quiet'
        ], capture_output=True, text=True, timeout=900)
        
        if result.returncode == 0:
            # Check if any certificates were renewed
            if 'Congratulations' in result.stdout or 'renewed' in result.stdout:
                # Update combined certificates for HAProxy
                publish_failures = []
                with sqlite3.connect(DB_FILE) as conn:
                    cursor = conn.cursor()
                    cursor.execute('SELECT domain, ssl_cert_path FROM domains WHERE ssl_enabled = 1')
                    domains = cursor.fetchall()

                    for domain, cert_path in domains:
                        if cert_path and os.path.exists(cert_path):
                            # For wildcard domains, strip *. prefix for directory lookup
                            lookup_domain = domain[2:] if domain.startswith('*.') else domain
                            live_dir = find_certbot_live_dir(lookup_domain)
                            if live_dir:
                                letsencrypt_cert = os.path.join(live_dir, 'fullchain.pem')
                                letsencrypt_key = os.path.join(live_dir, 'privkey.pem')

                                if os.path.exists(letsencrypt_cert) and os.path.exists(letsencrypt_key):
                                    # A failure here leaves the currently
                                    # served bundle in place. That certificate
                                    # is still valid (renewal runs ~30 days
                                    # before expiry and retries every 12h), so
                                    # keeping it is strictly better than
                                    # replacing it with something unverified.
                                    try:
                                        publish_pem_bundle(
                                            cert_path,
                                            [letsencrypt_cert, letsencrypt_key])
                                    except CertificatePublishError as e:
                                        logger.critical(
                                            "Renewed certificate for %s was NOT "
                                            "published: %s", domain, e)
                                        publish_failures.append(
                                            {'domain': domain, 'error': str(e)})

                # Regenerate config and reload HAProxy. Safe to do with
                # publish failures present: those certificates were left
                # untouched, so nothing unvalidated is being loaded.
                # generate_config() performs the VERIFIED reload itself
                # (reload_haproxy_safely() -> master_reload()) and raises if it
                # was not verified -> the outer handler answers 500 'error', as
                # it always did for a generate_config() failure. This used to
                # be followed by a second, unchecked `reload` sent straight
                # after the first one.
                generate_config()

                if publish_failures:
                    error_msg = (
                        f'{len(publish_failures)} renewed certificate(s) could '
                        'not be published and are still being served from '
                        'their previous bundle')
                    log_operation('renew_certificates', False, error_msg)
                    return jsonify({'status': 'partial_success',
                                    'message': error_msg,
                                    'failures': publish_failures}), 500
                log_operation('renew_certificates', True, 'Certificates renewed and HAProxy reloaded')
                return jsonify({'status': 'success', 'message': 'Certificates renewed and HAProxy reloaded'})
            else:
                log_operation('renew_certificates', True, 'No certificates needed renewal')
                return jsonify({'status': 'success', 'message': 'No certificates needed renewal'})
        else:
            error_msg = f'Certificate renewal failed: {result.stderr}'
            log_operation('renew_certificates', False, error_msg)
            return jsonify({'status': 'error', 'message': error_msg}), 500
    except Exception as e:
        log_operation('renew_certificates', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/certificates/<domain>/download', methods=['GET'])
@require_api_key
def download_certificate(domain):
    """Download the combined certificate file for a domain"""
    try:
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT ssl_cert_path FROM domains WHERE domain = ? AND ssl_enabled = 1', (domain,))
            result = cursor.fetchone()
            
            if not result or not result[0]:
                return jsonify({'status': 'error', 'message': 'Certificate not found for domain'}), 404
            
            cert_path = result[0]
            if not os.path.exists(cert_path):
                return jsonify({'status': 'error', 'message': 'Certificate file not found'}), 404
            
            log_operation('download_certificate', True, f'Certificate downloaded for {domain}')
            return send_file(cert_path, as_attachment=True, download_name=f'{domain}.pem')
    except Exception as e:
        log_operation('download_certificate', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/certificates/<domain>/key', methods=['GET'])
@require_api_key
def download_private_key(domain):
    """Download the private key for a domain"""
    try:
        lookup_domain = domain[2:] if domain.startswith('*.') else domain
        live_dir = find_certbot_live_dir(lookup_domain)
        if not live_dir:
            return jsonify({'status': 'error', 'message': 'Private key not found for domain'}), 404
        key_path = os.path.join(live_dir, 'privkey.pem')
        if not os.path.exists(key_path):
            return jsonify({'status': 'error', 'message': 'Private key not found for domain'}), 404
        
        log_operation('download_private_key', True, f'Private key downloaded for {domain}')
        return send_file(key_path, as_attachment=True, download_name=f'{domain}_key.pem')
    except Exception as e:
        log_operation('download_private_key', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/certificates/<domain>/cert', methods=['GET'])
@require_api_key
def download_cert_only(domain):
    """Download only the certificate (without private key) for a domain"""
    try:
        lookup_domain = domain[2:] if domain.startswith('*.') else domain
        live_dir = find_certbot_live_dir(lookup_domain)
        if not live_dir:
            return jsonify({'status': 'error', 'message': 'Certificate not found for domain'}), 404
        cert_path = os.path.join(live_dir, 'fullchain.pem')
        if not os.path.exists(cert_path):
            return jsonify({'status': 'error', 'message': 'Certificate not found for domain'}), 404
        
        log_operation('download_cert_only', True, f'Certificate (only) downloaded for {domain}')
        return send_file(cert_path, as_attachment=True, download_name=f'{domain}_cert.pem')
    except Exception as e:
        log_operation('download_cert_only', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/certificates/status', methods=['GET'])
@require_api_key
def get_certificate_status():
    """Get status of all certificates including expiration dates"""
    try:
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT domain, ssl_enabled, ssl_cert_path FROM domains WHERE ssl_enabled = 1')
            domains = cursor.fetchall()
            
            cert_status = []
            for domain, ssl_enabled, cert_path in domains:
                status = {
                    'domain': domain,
                    'ssl_enabled': bool(ssl_enabled),
                    'cert_path': cert_path,
                    'expires': None,
                    'days_until_expiry': None
                }
                
                if cert_path and os.path.exists(cert_path):
                    # Check certificate expiration using openssl
                    try:
                        result = subprocess.run([
                            'openssl', 'x509', '-in', cert_path, '-noout', '-dates'
                        ], capture_output=True, text=True)
                        
                        if result.returncode == 0:
                            # Parse the notAfter date
                            for line in result.stdout.split('\n'):
                                if 'notAfter=' in line:
                                    expiry_date_str = line.split('=')[1].strip()
                                    from datetime import datetime
                                    expiry_date = datetime.strptime(expiry_date_str, '%b %d %H:%M:%S %Y %Z')
                                    status['expires'] = expiry_date.isoformat()
                                    
                                    # Calculate days until expiry
                                    days_until = (expiry_date - datetime.now()).days
                                    status['days_until_expiry'] = days_until
                                    break
                    except Exception as e:
                        status['error'] = str(e)
                
                cert_status.append(status)
            
            log_operation('get_certificate_status', True)
            return jsonify({'certificates': cert_status})
    except Exception as e:
        log_operation('get_certificate_status', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/certificates/request', methods=['POST'])
@require_api_key
def request_certificates():
    """Request certificate generation for one or more domains"""
    data = request.get_json()
    domains = data.get('domains', [])
    force_renewal = data.get('force_renewal', False)
    include_www = data.get('include_www', True)
    
    if not domains:
        log_operation('request_certificates', False, 'No domains provided')
        return jsonify({'status': 'error', 'message': 'At least one domain is required'}), 400
    
    if not isinstance(domains, list):
        domains = [domains]  # Convert single domain to list
    
    results = []
    success_count = 0
    error_count = 0
    
    for domain in domains:
        if not is_valid_domain(domain):
            results.append({'domain': domain, 'status': 'error', 'message': 'Invalid domain'})
            error_count += 1
            continue
        try:
            # Prepare domain list for certbot (include www subdomain if requested)
            certbot_domains = [domain]
            if include_www and not domain.startswith('www.'):
                certbot_domains.append(f'www.{domain}')
            
            # Build certbot command
            cmd = [
                'certbot', 'certonly', '-n', '--standalone',
                '--preferred-challenges', 'http', '--http-01-port=8688'
            ]
            
            if force_renewal:
                cmd.append('--force-renewal')
            
            # Add domains
            for d in certbot_domains:
                cmd.extend(['-d', d])
            
            # Request certificate
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                # Find the certbot live directory (handles -NNNN suffixes)
                live_dir = find_certbot_live_dir(domain)
                if not live_dir:
                    error_msg = f'Certificate obtained but live directory not found for {domain}'
                    results.append({
                        'domain': domain,
                        'status': 'error',
                        'message': error_msg
                    })
                    error_count += 1
                    continue

                cert_path = os.path.join(live_dir, 'fullchain.pem')
                key_path = os.path.join(live_dir, 'privkey.pem')
                combined_path = f'{SSL_CERTS_DIR}/{domain}.pem'

                # Ensure SSL certs directory exists
                os.makedirs(SSL_CERTS_DIR, exist_ok=True)

                try:
                    publish_pem_bundle(combined_path, [cert_path, key_path])
                except CertificatePublishError as e:
                    error_msg = f'Certificate issued but not published: {e}'
                    logger.critical('%s (%s)', error_msg, domain)
                    results.append({
                        'domain': domain,
                        'status': 'error',
                        'message': error_msg,
                    })
                    error_count += 1
                    continue

                # Update database (add domain if it doesn't exist)
                with sqlite3.connect(DB_FILE) as conn:
                    cursor = conn.cursor()
                    
                    # Check if domain exists
                    cursor.execute('SELECT id FROM domains WHERE domain = ?', (domain,))
                    domain_exists = cursor.fetchone()
                    
                    if domain_exists:
                        # Update existing domain
                        cursor.execute('''
                            UPDATE domains
                            SET ssl_enabled = 1, ssl_cert_path = ?
                            WHERE domain = ?
                        ''', (combined_path, domain))
                    else:
                        # Add new domain with SSL enabled
                        cursor.execute('''
                            INSERT INTO domains (domain, ssl_enabled, ssl_cert_path)
                            VALUES (?, 1, ?)
                        ''', (domain, combined_path))
                
                results.append({
                    'domain': domain,
                    'status': 'success',
                    'message': 'Certificate obtained successfully',
                    'cert_path': combined_path,
                    'domains_covered': certbot_domains
                })
                success_count += 1
                
            else:
                error_msg = f'Failed to obtain certificate for {domain}: {result.stderr}'
                results.append({
                    'domain': domain,
                    'status': 'error',
                    'message': error_msg,
                    'stderr': result.stderr
                })
                error_count += 1
                
        except Exception as e:
            error_msg = f'Exception while processing {domain}: {str(e)}'
            results.append({
                'domain': domain,
                'status': 'error',
                'message': error_msg
            })
            error_count += 1
    
    # Regenerate HAProxy config if any certificates were successful
    if success_count > 0:
        try:
            generate_config()
            log_operation('request_certificates', True, f'Successfully obtained {success_count} certificates, {error_count} failed')
        except Exception as e:
            log_operation('request_certificates', False, f'Certificates obtained but config generation failed: {str(e)}')
    
    # Return results
    response = {
        'status': 'completed',
        'summary': {
            'total': len(domains),
            'successful': success_count,
            'failed': error_count
        },
        'results': results
    }
    
    if error_count == 0:
        return jsonify(response), 200
    elif success_count > 0:
        return jsonify(response), 207  # Multi-status (some succeeded, some failed)
    else:
        return jsonify(response), 500  # All failed

def lineage_name_for_cert_path(cert_path):
    """The certbot lineage name implied by a published bundle path.

    Every writer in this module publishes to ``{SSL_CERTS_DIR}/<name>.pem`` and
    issues that lineage with ``--cert-name <name>`` (see request_ssl() and
    request_ssl_bundle()); _quarantine_superseded_certs() derives the lineage
    from the filename the same way. So the basename minus ``.pem`` IS the
    lineage, and it is NOT necessarily the domain being removed: a bundle
    issued as ``--cert-name example.com`` also serves www.example.com and any
    other SAN, all of whose DB rows point at ``/etc/haproxy/certs/example.com.pem``.
    """
    if not cert_path:
        return None
    base = os.path.basename(cert_path)
    return base[:-len('.pem')] if base.endswith('.pem') else base


def domains_referencing_cert_path(cursor, cert_path):
    """Domains (still in the table) whose ssl_cert_path is exactly `cert_path`.

    Call this AFTER the row being removed has been deleted, so the answer is
    "who else still needs this file".

    ssl_enabled is deliberately NOT filtered on. HAProxy binds the whole crt
    directory, so a file is load-bearing for any row that names it; and the
    asymmetry of the two mistakes is total - keeping a stale PEM costs nothing,
    unlinking a live one is HTTPS down for every name it serves.
    """
    if not cert_path:
        return []
    cursor.execute(
        'SELECT domain FROM domains WHERE ssl_cert_path = ? ORDER BY domain',
        (cert_path,))
    return [row[0] for row in cursor.fetchall()]


def domains_referencing_lineage(cursor, lineage):
    """Domains (still in the table) served by certbot lineage `lineage`.

    Same shape as domains_referencing_cert_path(), one level further back:
    `certbot delete --cert-name X` destroys the archive, live symlinks and
    renewal config for X. If any remaining domain is served by a bundle
    published from that lineage, deleting it means the next renewal silently
    stops happening for all of them and the material cannot be recovered
    without a fresh, rate-limited ACME order.
    """
    if not lineage:
        return []
    cursor.execute(
        "SELECT domain, ssl_cert_path FROM domains "
        "WHERE ssl_cert_path IS NOT NULL AND ssl_cert_path != ''")
    return sorted({domain for domain, path in cursor.fetchall()
                   if lineage_name_for_cert_path(path) == lineage})


@app.route('/api/domain', methods=['DELETE'])
@require_api_key
def remove_domain():
    data = request.get_json()
    domain = data.get('domain')

    if not domain:
        log_operation('remove_domain', False, 'Domain is required')
        return jsonify({'status': 'error', 'message': 'Domain is required'}), 400

    try:
        # Under the lock from the lookup to the commit: SQLite reuses ids, so
        # another change must not come in between.
        with config_lock():
            with sqlite3.connect(DB_FILE) as conn:
                cursor = conn.cursor()

                # Get domain ID and SSL status
                cursor.execute('SELECT id, ssl_enabled, ssl_cert_path FROM domains WHERE domain = ?', (domain,))
                domain_result = cursor.fetchone()

                if not domain_result and isinstance(domain, str):
                    domain = domain.strip()
                    cursor.execute('SELECT id, ssl_enabled, ssl_cert_path FROM domains WHERE domain = ?', (domain,))
                    domain_result = cursor.fetchone()

                if not domain_result:
                    log_operation('remove_domain', False, f'Domain {domain} not found')
                    return jsonify({'status': 'error', 'message': 'Domain not found'}), 404

                domain_id, ssl_enabled, ssl_cert_path = domain_result

                # Get backend IDs associated with this domain
                cursor.execute('SELECT id FROM backends WHERE domain_id = ?', (domain_id,))
                backend_ids = [row[0] for row in cursor.fetchall()]

                # Delete backend servers
                for backend_id in backend_ids:
                    cursor.execute('DELETE FROM backend_servers WHERE backend_id = ?', (backend_id,))

                # Delete backends
                cursor.execute('DELETE FROM backends WHERE domain_id = ?', (domain_id,))

                # Delete domain
                cursor.execute('DELETE FROM domains WHERE id = ?', (domain_id,))

                # Refcount the certificate BEFORE anything is unlinked or deleted,
                # with the row above already gone so the query answers "who else
                # still needs this". One .pem serves many names: request_ssl_bundle()
                # issues a single SAN cert and points EVERY included domain's row at
                # the same /etc/haproxy/certs/<primary>.pem. Removing one of those
                # names used to os.remove() that file and `certbot delete` its
                # lineage unconditionally - taking HTTPS down for every other name
                # in the bundle, and destroying the only recoverable copy with it.
                cert_path_users = domains_referencing_cert_path(cursor, ssl_cert_path)
                lineage = lineage_name_for_cert_path(ssl_cert_path) if ssl_cert_path else None
                # The lineage to delete is the one this domain's bundle came from,
                # not the domain's own name - for a SAN member those differ.
                lineage_users = domains_referencing_lineage(cursor, lineage)

        cert_retained_for = []
        lineage_retained_for = []

        # Delete SSL certificate from HAProxy certs directory
        if ssl_enabled and ssl_cert_path:
            if cert_path_users:
                cert_retained_for = cert_path_users
                logger.info(
                    "Kept HAProxy certificate file %s while removing %s: still "
                    "referenced by %d other domain(s): %s",
                    ssl_cert_path, domain, len(cert_path_users),
                    ', '.join(cert_path_users))
            else:
                try:
                    os.remove(ssl_cert_path)
                    logger.info(f"Removed HAProxy certificate file: {ssl_cert_path}")
                except OSError as e:
                    logger.warning(f"Failed to remove certificate file {ssl_cert_path}: {e}")

        # Remove certificate from certbot
        if ssl_enabled:
            if not lineage:
                logger.info(
                    "Skipping certbot delete for %s: no certificate path on the "
                    "removed row, so no lineage can be attributed to it", domain)
            elif lineage_users:
                lineage_retained_for = lineage_users
                logger.info(
                    "Kept Let's Encrypt lineage %s while removing %s: still "
                    "serving %d other domain(s): %s",
                    lineage, domain, len(lineage_users), ', '.join(lineage_users))
            else:
                try:
                    result = subprocess.run(
                        ['certbot', 'delete', '--cert-name', lineage, '--non-interactive'],
                        capture_output=True, text=True
                    )
                    if result.returncode == 0:
                        logger.info(f"Removed Let's Encrypt certificate {lineage} for {domain}")
                    else:
                        logger.warning(f"Failed to remove Let's Encrypt certificate {lineage} for {domain}: {result.stderr}")
                except Exception as e:
                    logger.warning(f"Error removing Let's Encrypt certificate {lineage} for {domain}: {e}")

        # Regenerate HAProxy config
        generate_config()

        log_operation('remove_domain', True, f'Domain {domain} removed successfully')
        return jsonify({
            'status': 'success',
            'message': 'Domain configuration removed',
            'certificate_retained_for': cert_retained_for,
            'lineage_retained_for': lineage_retained_for,
        })

    except ConfigError as e:
        log_operation('remove_domain', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), e.status
    except Exception as e:
        log_operation('remove_domain', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/blocked-ips', methods=['GET'])
@require_api_key
def get_blocked_ips():
    """Get all blocked IP addresses"""
    try:
        with sqlite3.connect(DB_FILE) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM blocked_ips ORDER BY blocked_at DESC')
            blocked_ips = [dict(row) for row in cursor.fetchall()]
            for row in blocked_ips:
                skipped = split_blocked_entries([row['ip_address']])[1]
                if skipped:
                    row['skipped'], row['error'] = True, skipped[0]['error']
            log_operation('get_blocked_ips', True)
            return jsonify(blocked_ips)
    except Exception as e:
        log_operation('get_blocked_ips', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/blocked-ips', methods=['POST'])
@require_api_key
def add_blocked_ip():
    """Add an IP address to the blocked list"""
    data = request.get_json()
    ip_address = data.get('ip_address')
    reason = data.get('reason', 'No reason provided')
    blocked_by = data.get('blocked_by', 'API')

    if not ip_address:
        log_operation('add_blocked_ip', False, 'IP address is required')
        return jsonify({'status': 'error', 'message': 'IP address is required'}), 400

    try:
        ip_address = clean_ip_or_cidr(ip_address)
    except ValueError as e:
        log_operation('add_blocked_ip', False, str(e))
        return jsonify({'status': 'error', 'message': 'Invalid IP address or CIDR'}), 400

    try:
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute('INSERT INTO blocked_ips (ip_address, reason, blocked_by) VALUES (?, ?, ?)',
                          (ip_address, reason, blocked_by))
            blocked_ip_id = cursor.lastrowid

        # Update map file and add to runtime (no full reload needed)
        if not update_blocked_ips_map():
            log_operation('add_blocked_ip', False, f'Failed to update map file for {ip_address}')
            return jsonify({'status': 'error', 'message': 'Failed to update blocked IPs map file'}), 500
        
        # Add to runtime map for immediate effect. The map FILE above is what
        # actually enforces the block once HAProxy re-reads it; this is only
        # the fast path, so a False here is reported, not fatal.
        runtime_ok = add_ip_to_runtime_map(ip_address)
        
        # Reload HAProxy to ensure consistency
        try:
            if is_process_running('haproxy'):
                # The response never depends on this reload (the map file is
                # authoritative and the runtime map is the fast path), so wait
                # briefly and try once: a hung master must not pin API threads.
                reload_result = master_reload(attempts=1, lock_wait=10)
                if not reload_result.ok:
                    logger.error(f"HAProxy reload not verified after blocking IP {ip_address}: {reload_result.message}")
        except Exception as e:
            logger.warning(f"Error reloading HAProxy after blocking IP {ip_address}: {e}")
        
        log_operation('add_blocked_ip', True,
                      f'IP {ip_address} blocked successfully '
                      f'(runtime map fast path: {"ok" if runtime_ok else "FAILED, enforced on reload"})')
        return jsonify({
            'status': 'success',
            'blocked_ip_id': blocked_ip_id,
            'message': f'IP {ip_address} has been blocked',
            # False = the block is enforced from the map file at reload rather
            # than instantly. The caller can tell the difference; it used to be
            # reported as instant unconditionally.
            'runtime_map_updated': runtime_ok
        })
    except sqlite3.IntegrityError:
        log_operation('add_blocked_ip', False, f'IP {ip_address} is already blocked')
        return jsonify({'status': 'error', 'message': 'IP address is already blocked'}), 409
    except Exception as e:
        log_operation('add_blocked_ip', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/blocked-ips', methods=['DELETE'])
@require_api_key
def remove_blocked_ip():
    """Remove an IP address from the blocked list"""
    data = request.get_json()
    ip_address = data.get('ip_address')

    if not ip_address:
        log_operation('remove_blocked_ip', False, 'IP address is required')
        return jsonify({'status': 'error', 'message': 'IP address is required'}), 400

    try:
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT id FROM blocked_ips WHERE ip_address = ?', (ip_address,))
            ip_result = cursor.fetchone()

            if not ip_result and isinstance(ip_address, str):
                ip_address = ip_address.strip()
                cursor.execute('SELECT id FROM blocked_ips WHERE ip_address = ?', (ip_address,))
                ip_result = cursor.fetchone()
            
            if not ip_result:
                log_operation('remove_blocked_ip', False, f'IP {ip_address} not found in blocked list')
                return jsonify({'status': 'error', 'message': 'IP address not found in blocked list'}), 404

            cursor.execute('DELETE FROM blocked_ips WHERE ip_address = ?', (ip_address,))

        # Update map file and remove from runtime (no full reload needed)
        if not update_blocked_ips_map():
            log_operation('remove_blocked_ip', False, f'Failed to update map file for {ip_address}')
            return jsonify({'status': 'error', 'message': 'Failed to update blocked IPs map file'}), 500
        
        # Remove from runtime map for immediate effect. As with blocking, the
        # map file is authoritative and the reload below picks it up.
        runtime_ok = remove_ip_from_runtime_map(ip_address)
        
        # Reload HAProxy to ensure consistency
        try:
            if is_process_running('haproxy'):
                # The response never depends on this reload (the map file is
                # authoritative and the runtime map is the fast path), so wait
                # briefly and try once: a hung master must not pin API threads.
                reload_result = master_reload(attempts=1, lock_wait=10)
                if not reload_result.ok:
                    logger.error(f"HAProxy reload not verified after unblocking IP {ip_address}: {reload_result.message}")
        except Exception as e:
            logger.warning(f"Error reloading HAProxy after unblocking IP {ip_address}: {e}")
        
        log_operation('remove_blocked_ip', True,
                      f'IP {ip_address} unblocked successfully '
                      f'(runtime map fast path: {"ok" if runtime_ok else "FAILED, applied on reload"})')
        return jsonify({
            'status': 'success',
            'message': f'IP {ip_address} has been unblocked',
            'runtime_map_updated': runtime_ok
        })
    except Exception as e:
        log_operation('remove_blocked_ip', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/config/reload', methods=['POST'])
@require_api_key
def reload_config_safely():
    """Safely reload HAProxy configuration with validation and rollback"""
    try:
        # Regenerate config files including map
        generate_config()
        
        log_operation('reload_config_safely', True, 'Configuration reloaded safely')
        return jsonify({'status': 'success', 'message': 'HAProxy configuration reloaded safely'})
    except Exception as e:
        log_operation('reload_config_safely', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/blocked-ips/sync', methods=['POST'])
@require_api_key
def sync_blocked_ips():
    """Sync blocked IPs from database to runtime map"""
    try:
        # Update map file
        if not update_blocked_ips_map():
            return jsonify({'status': 'error', 'message': 'Failed to update map file'}), 500
        
        # Clear and reload runtime map
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT ip_address FROM blocked_ips ORDER BY ip_address')
            blocked_ips, skipped = split_blocked_entries(row[0] for row in cursor.fetchall())
        
        # Clear the runtime map and re-add every blocked IP. The map is
        # referenced by FILE PATH: `clear map #0` (what this used to send, with
        # no `@1` either) was answered by the master socket with "Unknown
        # command: 'clear'" and socat exited 0, so this whole block was a no-op
        # that reported a full sync.
        try:
            haproxy_cli('clear map %s' % BLOCKED_IPS_MAP_PATH,
                        worker=True, expect_empty=True)
        except HaproxyCliError as e:
            log_operation('sync_blocked_ips', False, f'Failed to clear runtime map: {e}')
            logger.warning("Failed to clear runtime map: %s. The map file is "
                           "still authoritative and correct.", e)
            return jsonify({
                'status': 'error',
                'message': f'Failed to clear runtime map: {e}',
                'map_file_updated': True,
                'runtime_map_synced': False,
                'total_ips': len(blocked_ips)
            }), 500

        # verify=False here: one `show map` read-back below costs a single
        # round trip instead of one per IP, and answers the same question for
        # the whole set.
        accepted = 0
        timed_out = None
        for ip in blocked_ips:
            try:
                if add_ip_to_runtime_map(ip, verify=False, stop_on_timeout=True):
                    accepted += 1
            except HaproxyCliTimeout as e:
                # One unanswered command = the worker is stuck. Waiting the
                # full budget again for every remaining IP would pin this API
                # thread for N x the timeout; stop and report what is known.
                timed_out = e
                break

        if timed_out is not None:
            msg = (f'Runtime map sync stopped after a timeout ({accepted}/{len(blocked_ips)} '
                   f'commands accepted before it): {timed_out}. The map file is updated; '
                   f'HAProxy applies it on the next reload.')
            logger.warning(msg)
            log_operation('sync_blocked_ips', False, msg)
            return jsonify({
                'status': 'partial',
                'message': msg,
                'total_ips': len(blocked_ips),
                'accepted_commands': accepted,
                'map_file_updated': True,
                'runtime_map_synced': False,
                'runtime_timeout': True,
            }), 207

        # Ground truth, not a count of commands that did not visibly complain.
        try:
            present = runtime_map_keys(BLOCKED_IPS_MAP_PATH)
        except HaproxyCliError as e:
            log_operation('sync_blocked_ips', False, f'Could not read back runtime map: {e}')
            return jsonify({
                'status': 'error',
                'message': f'Could not read back the runtime map to verify the sync: {e}',
                'map_file_updated': True,
                'runtime_map_synced': False,
                'total_ips': len(blocked_ips)
            }), 500

        missing = [ip for ip in blocked_ips if ip not in present]
        synced = len(blocked_ips) - len(missing)
        ok = not missing
        if missing:
            logger.warning(
                "Runtime map sync incomplete: %d/%d IPs are not in %s (first "
                "few: %s). They remain blocked via the map file on reload.",
                len(missing), len(blocked_ips), BLOCKED_IPS_MAP_PATH, missing[:5])

        log_operation('sync_blocked_ips', ok,
                      f'Verified {synced}/{len(blocked_ips)} IPs present in the runtime map')
        return jsonify({
            'status': 'success' if ok else 'partial',
            'message': f'Verified {synced}/{len(blocked_ips)} IPs present in the runtime map',
            'total_ips': len(blocked_ips),
            'synced_ips': synced,
            'accepted_commands': accepted,
            'missing_ips': missing[:50],
            'skipped_ips': skipped[:50],
            'runtime_map_synced': ok
        }), (200 if ok else 207)
    except Exception as e:
        log_operation('sync_blocked_ips', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

# ---------------------------------------------------------------------------
# HAProxy runtime API (stick tables)
#
# WHY THIS SECTION IS SO DEFENSIVE
# --------------------------------
# The previous /api/security/stats read `gpc0` and `gpc1` out of `show table
# web` and reported them as "scan count" / "offense count" / "blocked". No
# stick table in this repo has EVER stored a general-purpose counter — see
# STICK_TABLE_FIELD_CONTRACT below and the `store` clauses in
# templates/hap_listener.tpl and templates/hap_security_tables.tpl. Three
# separate silences let that survive:
#
#   1. `int(parts[3])` on a positional split raised ValueError on `exp=368842`
#      and the loop just `continue`d, so every row was skipped and the endpoint
#      always answered `active_threats: 0` with an empty list. An operator
#      reading that saw "no threats" and could not tell it apart from "the
#      parser is broken".
#   2. The command was sent WITHOUT a worker prefix. /tmp/haproxy-cli is the
#      MASTER socket; `show table web` there is answered with "Unknown command:
#      'show', but maybe one of the following ones is a better match: ..." --
#      and socat still exits 0, so `result.returncode != 0` never fired. The
#      reported `total_tracked_ips` was literally the number of lines in that
#      help text minus one (8), while the real table held 388 entries.
#   3. The shell consumers defaulted every missing field to 0 (`${gpc0:-0}`),
#      so a field that does not exist rendered as a confident zero.
#
# Rules for anything added here, all three aimed at the same failure mode:
#   * Read the CONTRACT, not positions. Stick-table output is `name=value` /
#     `name(window)=value` pairs whose order and presence follow the template's
#     `store` clause. Positional indexing silently reads the wrong column the
#     moment that clause changes.
#   * NEVER default a missing field to a number. A field the table does not
#     store must surface as an error naming the field, not as 0.
#   * NEVER trust socat's exit status. HAProxy reports command errors in the
#     response BODY and the socket still closes cleanly. Use haproxy_cli().
#
# scripts/test-stick-table-contract.py holds STICK_TABLE_FIELD_CONTRACT, the
# rendered templates and the shell consumers to each other, and fails if any
# one of them drifts.
# ---------------------------------------------------------------------------

# What each stick table ACTUALLY stores, per its `store` clause. The single
# source of truth for every consumer in this repo. Keep in sync with the
# templates -- the contract test enforces that, in both directions.
STICK_TABLE_FIELD_CONTRACT = {
    'web': ('conn_cur', 'conn_rate', 'http_req_rate', 'http_err_rate'),
    'wp_bruteforce': ('http_req_rate',),
    'xmlrpc_bruteforce': ('http_req_rate',),
}

# Metadata every stick-table entry carries regardless of the `store` clause.
STICK_TABLE_ENTRY_META = ('key', 'use', 'exp', 'shard')

# The runtime-API client lives in haproxy_cli_client.py (shared with the
# operator tool scripts/hapctl.py). These names are re-exported so every
# existing caller and test keeps working: _HAPROXY_CLI_ERROR_MARKERS,
# HaproxyCliError, _cli_response_is_error, _cli_send, haproxy_cli.
_HAPROXY_CLI_ERROR_MARKERS = _hcc.CLI_ERROR_MARKERS
HaproxyCliError = _hcc.HaproxyCliError
HaproxyCliTimeout = _hcc.HaproxyCliTimeout
_cli_response_is_error = _hcc.response_is_error

_STICK_TABLE_TOKEN_RE = re.compile(r'^([a-z_][a-z0-9_]*)(?:\(([^)]*)\))?=(.*)$')
_STICK_TABLE_HEADER_RE = re.compile(
    r'^#\s*table:\s*(?P<name>[^,]+),\s*type:\s*(?P<type>[^,]+),\s*'
    r'size:\s*(?P<size>\d+),\s*used:\s*(?P<used>\d+)')


def _haproxy_socket_path():
    try:
        if stat.S_ISSOCK(os.stat(HAPROXY_SOCKET_PATH).st_mode):
            return HAPROXY_SOCKET_PATH
    except OSError:
        pass
    return HAPROXY_MASTER_SOCKET


# Transport for haproxy_cli(): talks to the socket directly and reads the
# answer to EOF under a deadline (see haproxy_cli_client.py for why socat
# could not: its timeouts exit 0 with an empty or partial body, which a
# mutation read as success). Raises HaproxyCliTimeout / HaproxyCliError.
# Module-level so the offline contract tests can replace it.
_cli_send = _hcc.cli_send

# Per-command deadline for runtime CLI calls made by THIS process (API
# handlers): short, so a hung worker cannot pin a gunicorn thread for long and
# loops over many IPs stop at the first timeout (see sync_blocked_ips /
# clear_expired_blocks). The operator tool keeps HAPROXY_CLI_TIMEOUT (30 s).
HAPROXY_CLI_API_TIMEOUT = _hcc._env_positive_float('HAPROXY_CLI_API_TIMEOUT', 10)


def haproxy_cli(command, worker=False, timeout=None, expect_empty=False):
    """Send one runtime-API command and return its response, or raise.

    `worker=True` marks a command that only the WORKER answers (show table,
    show map, add map, ...). On this deployment the socket is HAProxy's MASTER
    CLI, where those need an `@1` prefix; on a plain stats socket they must NOT
    have one. Rather than guessing from configuration that can change under us,
    try the prefixed form and fall back -- and raise if BOTH are rejected,
    instead of returning HAProxy's help text as if it were data.

    `expect_empty=True` is for MUTATING commands (add/del/clear map, set map).
    HAProxy answers those with nothing at all on success, so the rule inverts:
    a COMPLETE empty body is the success, and ANY non-empty body is a
    rejection. That is deliberately stricter than matching
    _HAPROXY_CLI_ERROR_MARKERS -- the marker list can only ever recognise the
    rejections someone has already seen, and a mutation that prints anything
    has not done what was asked. Two real examples this catches that the
    marker list did not: `'add map' expects three parameters ...` and
    `Unknown map identifier.`

    A timeout (HAProxy did not close the connection within `timeout`,
    default HAPROXY_CLI_API_TIMEOUT = 10 s) raises HaproxyCliTimeout, a
    HaproxyCliError subclass with empty `.responses`. Before 2026-12 socat's
    0.5 s default turned a slow answer into an empty one, which a mutation
    read as SUCCESS. Implementation: haproxy_cli_client.haproxy_cli().
    """
    return _hcc.haproxy_cli(
        command, socket_path=_haproxy_socket_path(), worker=worker,
        timeout=timeout if timeout is not None else HAPROXY_CLI_API_TIMEOUT,
        expect_empty=expect_empty,
        # Resolved at call time so a replaced module-level _cli_send is used.
        send=lambda c, p, t: _cli_send(c, p, t))


def parse_stick_table_entry(line):
    """{field: {'value': str, 'window_ms': int|None}} for one `show table` row.

    Parses `name=value` / `name(window)=value` pairs by NAME. The leading
    `0x...:` allocation pointer is skipped -- reading it as the key is how the
    old code came to report memory addresses as IP addresses.
    """
    fields = {}
    for token in line.split():
        m = _STICK_TABLE_TOKEN_RE.match(token)
        if not m:
            continue  # the 0x...: pointer, or anything else unnamed
        name, window, value = m.group(1), m.group(2), m.group(3)
        fields[name] = {
            'value': value,
            'window_ms': int(window) if window and window.isdigit() else None,
        }
    return fields


def read_stick_table(table):
    """(header dict, [(raw line, parsed fields)]) for a stick table.

    Raises HaproxyCliError if the response is not a stick-table dump, or if any
    row is missing a field the contract says the table stores. A field the
    table does not carry is an ERROR here, never a zero.
    """
    expected = STICK_TABLE_FIELD_CONTRACT.get(table)
    if expected is None:
        raise HaproxyCliError(
            'no field contract for stick table %r; add it to '
            'STICK_TABLE_FIELD_CONTRACT (and to the templates) first' % table)

    raw = haproxy_cli('show table %s' % table, worker=True)
    lines = raw.strip().split('\n')
    header = _STICK_TABLE_HEADER_RE.match(lines[0]) if lines else None
    if not header:
        raise HaproxyCliError(
            'response to `show table %s` is not a stick-table dump; first line '
            'was %r' % (table, lines[0][:200] if lines else ''))

    entries = []
    for line in lines[1:]:
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        fields = parse_stick_table_entry(line)
        if 'key' not in fields:
            raise HaproxyCliError(
                'stick-table row for %r has no key= field: %r' % (table, line[:200]))
        missing = [f for f in expected if f not in fields]
        if missing:
            raise HaproxyCliError(
                'stick table %r no longer stores %s -- STICK_TABLE_FIELD_CONTRACT '
                'and the `store` clause in templates/hap_listener.tpl have drifted '
                'apart. Present: %s. Offending row: %r'
                % (table, ', '.join(missing),
                   ', '.join(sorted(fields)), line[:200]))
        entries.append((line, fields))

    return {
        'name': header.group('name'),
        'type': header.group('type'),
        'size': int(header.group('size')),
        'used': int(header.group('used')),
    }, entries


@app.route('/api/security/stats', methods=['GET'])
@require_api_key
def get_security_stats():
    """Per-source connection and request rates from the `web` stick table.

    Reports ONLY what the table stores: conn_cur, conn_rate, http_req_rate and
    http_err_rate, each with the window HAProxy is actually counting over. It
    deliberately does NOT classify a "threat level" or report a "blocked" flag:
    the thresholds live in templates/hap_listener.tpl and a copy here would be
    a second source of truth free to drift, which is the class of bug this
    endpoint used to be. Sources at or over a limit are visible from the rates
    themselves, and the enforcement that actually happened -- 429s, tarpits
    (termination state PT), WAF denials -- is in the edge access log on the
    HOST at /var/log/haproxy.log, which records per-request outcomes the stick
    table never held.

    Query params:
      limit         max sources returned (default 50)
      min_req_rate  only sources at or above this http_req_rate (default 1,
                    i.e. sources with current activity; pass 0 for all)
    """
    try:
        limit = max(1, min(int(request.args.get('limit', 50)), 1000))
        min_req_rate = max(0, int(request.args.get('min_req_rate', 1)))
    except ValueError:
        return jsonify({'status': 'error',
                        'message': 'limit and min_req_rate must be integers'}), 400

    try:
        header, entries = read_stick_table('web')
    except HaproxyCliError as e:
        log_operation('get_security_stats', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 502
    except Exception as e:
        log_operation('get_security_stats', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

    counters = STICK_TABLE_FIELD_CONTRACT['web']
    windows = {}
    sources = []
    active = 0
    for line, fields in entries:
        row = {'ip': fields['key']['value']}
        for name in counters:
            # A non-numeric counter means HAProxy's output format changed under
            # us. Say so; do not coerce it to 0 and report it as a measurement.
            try:
                row[name] = int(fields[name]['value'])
            except ValueError:
                msg = ('stick table web reported a non-numeric %s=%r; the '
                       '`show table` output format has changed. Row: %r'
                       % (name, fields[name]['value'], line[:200]))
                log_operation('get_security_stats', False, msg)
                return jsonify({'status': 'error', 'message': msg}), 502
            if fields[name]['window_ms'] is not None:
                windows.setdefault(name, fields[name]['window_ms'])
        if any(row[name] > 0 for name in counters):
            active += 1
        if row['http_req_rate'] >= min_req_rate:
            sources.append(row)

    sources.sort(key=lambda r: (r['http_req_rate'], r['http_err_rate'],
                                r['conn_rate'], r['conn_cur']), reverse=True)

    return jsonify({
        'status': 'success',
        'table': header['name'],
        'table_size': header['size'],
        'total_tracked_ips': header['used'],
        'sources_with_activity': active,
        'counters': list(counters),
        'counter_windows_ms': windows,
        'returned': len(sources[:limit]),
        'min_req_rate': min_req_rate,
        'sources': sources[:limit],
        'note': ('Current per-source rates only. The stick table stores no '
                 'history and no counter of past blocks; enforcement events '
                 'are in the edge access log on the host at /var/log/haproxy.log.'),
    })

@app.route('/api/security/temporary-block', methods=['POST'])
@require_api_key
def temporary_block():
    """Temporarily block an IP address (auto-unblocks after specified time)"""
    data = request.get_json()
    ip_address = data.get('ip_address')
    duration_minutes = data.get('duration_minutes', 60)  # Default 1 hour

    if not ip_address:
        return jsonify({'status': 'error', 'message': 'IP address is required'}), 400

    if not validate_ip_address(ip_address):
        return jsonify({'status': 'error', 'message': 'Invalid IP address format'}), 400

    try:
        # Add to blocked IPs with expiration time
        expiry_time = datetime.now() + timedelta(minutes=duration_minutes)

        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            # Check if table has expiry column, add if not
            cursor.execute("PRAGMA table_info(blocked_ips)")
            columns = [column[1] for column in cursor.fetchall()]

            if 'expiry_time' not in columns:
                cursor.execute('ALTER TABLE blocked_ips ADD COLUMN expiry_time TEXT')

            # Add or update the blocked IP with expiry
            cursor.execute('''
                INSERT OR REPLACE INTO blocked_ips (ip_address, reason, expiry_time)
                VALUES (?, ?, ?)
            ''', (ip_address, f'Temporary block for {duration_minutes} minutes', expiry_time.isoformat()))

        # Update map file and add to runtime
        if not update_blocked_ips_map():
            return jsonify({'status': 'error', 'message': 'Failed to update map file'}), 500

        runtime_ok = add_ip_to_runtime_map(ip_address)

        log_operation('temporary_block', True,
                      f'Temporarily blocked {ip_address} for {duration_minutes} minutes '
                      f'(runtime map fast path: {"ok" if runtime_ok else "FAILED, enforced on reload"})')
        return jsonify({
            'status': 'success',
            'message': f'IP {ip_address} temporarily blocked for {duration_minutes} minutes',
            'expires_at': expiry_time.isoformat(),
            'runtime_map_updated': runtime_ok
        })
    except Exception as e:
        log_operation('temporary_block', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/security/clear-expired', methods=['POST'])
@require_api_key
def clear_expired_blocks():
    """Remove expired temporary IP blocks"""
    try:
        current_time = datetime.now()
        expired_ips = []
        # IPs the runtime fast path could not drop. They still come out of the
        # map file below, so they unblock on the next reload -- but silently
        # reporting them as cleared is what this whole change is about.
        runtime_failures = []

        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()

            # Check if expiry_time column exists
            cursor.execute("PRAGMA table_info(blocked_ips)")
            columns = [column[1] for column in cursor.fetchall()]

            if 'expiry_time' in columns:
                # Find and remove expired blocks
                cursor.execute('''
                    SELECT ip_address FROM blocked_ips
                    WHERE expiry_time IS NOT NULL AND expiry_time < ?
                ''', (current_time.isoformat(),))

                expired_ips = [row[0] for row in cursor.fetchall()]

                # Remove expired IPs from the DB and COMMIT before touching
                # the runtime map: a CLI call can take up to its timeout, and
                # holding the SQLite write lock that long blocks every other
                # writer (block/unblock requests) behind it.
                # Only what is still expired: temporary_block() may have
                # renewed a block since the SELECT.
                candidates, expired_ips = expired_ips, []
                for ip in candidates:
                    cursor.execute('DELETE FROM blocked_ips WHERE ip_address = ? '
                                   'AND expiry_time < ?', (ip, current_time.isoformat()))
                    if cursor.rowcount:
                        expired_ips.append(ip)
                conn.commit()

        for i, ip in enumerate(expired_ips):
            try:
                if not remove_ip_from_runtime_map(ip, stop_on_timeout=True):
                    runtime_failures.append(ip)
            except HaproxyCliTimeout as e:
                # Stop at the first timeout (see sync_blocked_ips); the rest
                # are reported as not removed from the runtime map.
                logger.warning("Runtime map unblock stopped after a timeout: %s. %d expired "
                               "IP(s) stay blocked until the next reload.", e,
                               len(expired_ips) - i)
                runtime_failures.extend(expired_ips[i:])
                break

        # Update map file if any IPs were removed
        if expired_ips:
            update_blocked_ips_map()

        log_operation('clear_expired_blocks', not runtime_failures,
                      f'Cleared {len(expired_ips)} expired IP blocks '
                      f'({len(runtime_failures)} not removed from the runtime map)')
        return jsonify({
            'status': 'success' if not runtime_failures else 'partial',
            'message': f'Cleared {len(expired_ips)} expired IP blocks',
            'cleared_ips': expired_ips,
            'runtime_map_failures': runtime_failures
        })
    except Exception as e:
        log_operation('clear_expired_blocks', False, str(e))
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/ssl/dns-challenge/request', methods=['POST'])
@require_api_key
def dns_challenge_request():
    """Start DNS-01 challenge for wildcard certificate"""
    data = request.get_json()
    domain = data.get('domain')

    if not domain:
        return jsonify({'success': False, 'error': 'Domain is required'}), 400

    # Extract base domain (strip *. prefix if present)
    base_domain = domain
    if base_domain.startswith('*.'):
        base_domain = base_domain[2:]

    # Validate base_domain format
    if not re.fullmatch(r'[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*', base_domain):
        return jsonify({'success': False, 'error': 'Invalid domain format'}), 400

    # Clean up any previous challenge files
    token_file = f'/tmp/dns-challenge-{base_domain}.token'
    proceed_file = f'/tmp/dns-challenge-{base_domain}.proceed'
    for f in [token_file, proceed_file]:
        if os.path.exists(f):
            os.remove(f)

    # Start certbot in background thread
    def run_certbot():
        try:
            auth_hook = '/haproxy/scripts/dns-challenge-auth-hook.sh'
            cleanup_hook = '/haproxy/scripts/dns-challenge-cleanup-hook.sh'
            logger.info(f"Starting certbot DNS-01 for *.{base_domain} with auth_hook={auth_hook}")
            result = subprocess.run([
                'certbot', 'certonly', '-n',
                '--manual', '--preferred-challenges', 'dns-01',
                '-d', f'*.{base_domain}',
                '--manual-auth-hook', auth_hook,
                '--manual-cleanup-hook', cleanup_hook
            ], capture_output=True, text=True, timeout=600)
            logger.info(f"DNS-01 certbot stdout for *.{base_domain}: {result.stdout}")
            if result.returncode == 0:
                logger.info(f"DNS-01 certbot completed successfully for *.{base_domain}")
            else:
                logger.error(f"DNS-01 certbot failed for *.{base_domain} (rc={result.returncode}): {result.stderr}")
        except subprocess.TimeoutExpired:
            logger.error(f"DNS-01 certbot timed out for *.{base_domain}")
        except Exception as e:
            logger.error(f"DNS-01 certbot error for *.{base_domain}: {e}")

    certbot_thread = threading.Thread(target=run_certbot, daemon=True)
    certbot_thread.start()

    # Poll for the auth hook to write the challenge token
    max_wait = 30
    poll_interval = 0.5
    elapsed = 0
    while elapsed < max_wait:
        if os.path.exists(token_file):
            try:
                with open(token_file, 'r') as f:
                    challenge_token = f.read().strip()
                if challenge_token:
                    log_operation('dns_challenge_request', True, f'Challenge token obtained for *.{base_domain}')
                    return jsonify({
                        'success': True,
                        'data': {
                            'challenge_token': challenge_token,
                            'base_domain': base_domain
                        }
                    })
            except Exception as e:
                logger.warning(f"Error reading token file: {e}")
        time.sleep(poll_interval)
        elapsed += poll_interval

    log_operation('dns_challenge_request', False, f'Timed out waiting for challenge token for *.{base_domain}')
    return jsonify({'success': False, 'error': 'Timed out waiting for challenge token from certbot'}), 504

@app.route('/api/ssl/dns-challenge/verify', methods=['POST'])
@require_api_key
def dns_challenge_verify():
    """Signal certbot to proceed after DNS record is set, wait for cert"""
    data = request.get_json()
    domain = data.get('domain')

    if not domain:
        return jsonify({'success': False, 'error': 'Domain is required'}), 400

    # Extract base domain (strip *. prefix if present)
    base_domain = domain
    if base_domain.startswith('*.'):
        base_domain = base_domain[2:]

    # Validate base_domain format
    if not re.fullmatch(r'[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*', base_domain):
        return jsonify({'success': False, 'error': 'Invalid domain format'}), 400

    # Create proceed signal file so the auth hook can continue
    proceed_file = f'/tmp/dns-challenge-{base_domain}.proceed'
    try:
        with open(proceed_file, 'w') as f:
            f.write('proceed')
    except Exception as e:
        log_operation('dns_challenge_verify', False, f'Failed to create proceed file: {e}')
        return jsonify({'success': False, 'error': f'Failed to signal certbot: {e}'}), 500

    # Wait for certbot to finish and produce the certificate
    max_wait = 120
    poll_interval = 1
    elapsed = 0
    live_dir = None

    while elapsed < max_wait:
        live_dir = find_certbot_live_dir(base_domain)
        if live_dir:
            cert_path = os.path.join(live_dir, 'fullchain.pem')
            key_path = os.path.join(live_dir, 'privkey.pem')
            if os.path.exists(cert_path) and os.path.exists(key_path):
                # Check that files were recently modified (within last 5 minutes)
                cert_mtime = os.path.getmtime(cert_path)
                if (time.time() - cert_mtime) < 300:
                    break
        time.sleep(poll_interval)
        elapsed += poll_interval

    if elapsed >= max_wait or not live_dir:
        log_operation('dns_challenge_verify', False, f'Timed out waiting for certificate for *.{base_domain}')
        return jsonify({'success': False, 'error': 'Timed out waiting for certificate from certbot'}), 504

    # Combine fullchain + privkey into HAProxy cert
    cert_path = os.path.join(live_dir, 'fullchain.pem')
    key_path = os.path.join(live_dir, 'privkey.pem')
    try:
        os.makedirs(SSL_CERTS_DIR, exist_ok=True)
        combined_path = f'{SSL_CERTS_DIR}/_wildcard_.{base_domain}.pem'

        try:
            publish_pem_bundle(combined_path, [cert_path, key_path])
        except CertificatePublishError as e:
            error_msg = f'Wildcard certificate obtained but not published: {e}'
            logger.critical(error_msg)
            log_operation('dns_challenge_verify', False, error_msg)
            return jsonify({'success': False, 'error': error_msg}), 500

        # Update database
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            # Match wildcard domain entry (stored as *.domain.tld)
            cursor.execute('''
                UPDATE domains
                SET ssl_enabled = 1, ssl_cert_path = ?
                WHERE domain = ? OR domain = ?
            ''', (combined_path, f'*.{base_domain}', base_domain))

        # Regenerate config and reload HAProxy
        generate_config()

        log_operation('dns_challenge_verify', True, f'Wildcard certificate obtained for *.{base_domain}')
        return jsonify({
            'success': True,
            'data': {
                'domain': f'*.{base_domain}',
                'cert_path': combined_path,
                'message': 'Wildcard certificate obtained and HAProxy updated'
            }
        })
    except Exception as e:
        log_operation('dns_challenge_verify', False, str(e))
        return jsonify({'success': False, 'error': str(e)}), 500

def get_or_create_cluster_secret():
    """Return a stable secret for QUIC token derivation, generating it once.

    HAProxy uses `cluster-secret` to key QUIC Retry/address-validation tokens.
    Without a stable value it picks a random one each (re)start and logs a
    notice; tokens then don't survive reloads. We persist one in the
    /etc/haproxy named volume so it's stable across container recreates.
    Exclusive-create avoids a race if two renders run concurrently. Failure to
    read/write is non-fatal: we fall back to an empty string and the template
    simply omits the directive (HAProxy reverts to its random-per-process
    behaviour), so QUIC still works.
    """
    try:
        if os.path.exists(CLUSTER_SECRET_PATH):
            with open(CLUSTER_SECRET_PATH, 'r') as f:
                secret = f.read().strip()
                if secret:
                    return secret
            # File exists but is blank — e.g. a create that died between
            # open() and write(), or a volume restored empty. Without healing
            # it here we fall through to the O_EXCL create below, which fails
            # with FileExistsError, and the handler re-reads the same blank
            # file: this function would return '' forever and the host would
            # never get the stable secret its docstring promises.
            #
            # Rewrite in place under an exclusive lock rather than unlinking
            # and recreating: the file is never momentarily absent, and two
            # workers healing at once serialise instead of racing to install
            # two different secrets.
            try:
                fd = os.open(CLUSTER_SECRET_PATH, os.O_RDWR)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    # Re-read under the lock: another worker may have healed it
                    # while we were waiting.
                    existing = os.read(fd, 4096).decode(errors='replace').strip()
                    if existing:
                        return existing
                    secret = os.urandom(32).hex()
                    os.ftruncate(fd, 0)
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.write(fd, secret.encode())
                    os.fchmod(fd, 0o600)
                    logger.warning(
                        "Healed empty QUIC cluster-secret at %s",
                        CLUSTER_SECRET_PATH)
                    return secret
                finally:
                    os.close(fd)
            except Exception as e:
                logger.error("Failed to heal empty cluster-secret: %s", e)
                return ''
        # Generate and persist exclusively (0600). hex => config-safe charset.
        secret = os.urandom(32).hex()
        fd = os.open(CLUSTER_SECRET_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, secret.encode())
        finally:
            os.close(fd)
        logger.info("Generated new QUIC cluster-secret at %s", CLUSTER_SECRET_PATH)
        return secret
    except FileExistsError:
        # Lost the create race — another render just wrote it; read it back.
        try:
            with open(CLUSTER_SECRET_PATH, 'r') as f:
                return f.read().strip()
        except Exception as e:
            logger.error("Failed to read cluster-secret after race: %s", e)
            return ''
    except Exception as e:
        logger.error("Failed to get/create cluster-secret: %s", e)
        return ''


def parse_nbthread(raw):
    """HAPROXY_NBTHREAD -> int 1..64, or None (= do not render `nbthread`).

    Fail-safe: anything that is not a plain positive integer in range is
    IGNORED with a warning, never rendered, so a typo in a host file cannot
    produce an invalid haproxy.cfg (which would be a total edge outage)."""
    raw = (raw or '').strip()
    if not raw:
        return None
    if not (raw.isascii() and raw.isdigit()) or not 1 <= int(raw) <= 64:
        logger.warning(f"Ignoring HAPROXY_NBTHREAD={raw!r}: expected an integer 1-64")
        return None
    return int(raw)

def parse_max_reloads(raw):
    """HAPROXY_MAX_RELOADS -> int 1..1000, or None (= the template's default).

    Same fail-safe as HAPROXY_NBTHREAD: a bad value is ignored, never rendered."""
    raw = (raw or '').strip()
    if not raw:
        return None
    if not (raw.isascii() and raw.isdigit()) or not 1 <= int(raw) <= 1000:
        logger.warning(f"Ignoring HAPROXY_MAX_RELOADS={raw!r}: expected an integer 1-1000")
        return None
    return int(raw)

# HAPROXY_BRIDGE_GATEWAY entries already warned about: bridge_gateways() runs
# on every config regeneration, so warn once per bad entry, not every time.
_BRIDGE_GATEWAY_WARNED = set()


def _warn_bridge_gateway_once(tok, why):
    if tok in _BRIDGE_GATEWAY_WARNED:
        return
    _BRIDGE_GATEWAY_WARNED.add(tok)
    logger.warning(f"Ignoring HAPROXY_BRIDGE_GATEWAY entry {tok!r}: {why}")


def bridge_gateways(raw=None):
    """Addresses rendered into `acl is_bridge_gateway` (hap_listener.tpl).

    EMPTY BY DEFAULT: the ACL then renders `always_false`. Only an explicit
    HAPROXY_BRIDGE_GATEWAY (container env; a comma list of single IPv4
    addresses) enables it, exempting those addresses from the GLOBAL limits
    only. There is deliberately no auto-detection: on WHP the client-net
    gateway is where docker-proxy delivers every tenant that hairpins through
    the host's public IP, so exempting it re-exempts all hairpinned tenant
    traffic from the global limits. Only exact unicast addresses are accepted
    (no CIDRs, no loopback/unspecified/multicast/link-local); anything else is
    ignored with a warning, never widened."""
    if raw is None:
        raw = os.environ.get('HAPROXY_BRIDGE_GATEWAY')
    raw = (raw or '').strip()
    if not raw or raw.lower() in ('none', 'off', 'false', '0'):
        return []
    out = []
    for tok in (t.strip() for t in raw.split(',')):
        if not tok:
            continue
        try:
            ip = ipaddress.IPv4Address(tok)
        except ValueError:
            _warn_bridge_gateway_once(tok, 'expected a single IPv4 address')
            continue
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip == ipaddress.IPv4Address('255.255.255.255'):
            _warn_bridge_gateway_once(tok, 'not a usable unicast address')
            continue
        if str(ip) not in out:
            out.append(str(ip))
    return out


# Legacy `is_local` scope: the RFC1918 ranges every image before 2026.11.13
# exempted. Kept as the DEFAULT so standalone deployments (a home/office edge
# whose LAN clients and hairpinned host services arrive from 10/8, 172.16/12 or
# 192.168/16) keep their exemption across an image update.
IS_LOCAL_LEGACY_NETS = ('127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
IS_LOCAL_LOOPBACK_NETS = ('127.0.0.0/8', '::1')


def local_loopback_only(raw=None):
    """True when HAPROXY_LOCAL_LOOPBACK_ONLY opts in to the narrow `is_local`.

    OFF BY DEFAULT (non-WHP compatibility): `is_local` then covers loopback
    plus 10/8, 172.16/12 and 192.168/16, as it always did. WHP sets it (its
    lib-edge-container.sh) because the WHP edge shares the Docker bridge
    client-net (172.16/12) with every tenant container, so a private-range
    exemption there exempts tenants from every limit and WordPress gate.
    Truthy values: 1, true, yes, on (same parsing as HAPROXY_SUSPENSION_ENABLED)."""
    if raw is None:
        raw = os.environ.get('HAPROXY_LOCAL_LOOPBACK_ONLY', '')
    return (raw or '').strip().lower() in ('1', 'true', 'yes', 'on')


def is_local_networks():
    """Sources rendered into `acl is_local src ...` (hap_listener.tpl)."""
    return list(IS_LOCAL_LOOPBACK_NETS if local_loopback_only() else IS_LOCAL_LEGACY_NETS)


def xmlrpc_limit_settings(path='/etc/haproxy/xmlrpc_limit.conf',
                          exempt_path='/etc/haproxy/xmlrpc_exempt.list'):
    """Opt-in operator settings. Absent files = 60 POSTs / 60s, no exemption.

    path holds "<max POSTs> <window seconds>".
    """
    limit, window = 60, 60
    try:
        with open(path) as f:
            a, b = f.read().split()
        a, b = int(a), int(b)
        if a < 1 or not 1 <= b <= 1800:
            raise ValueError('out of range')
        limit, window = a, b
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        logger.error(f"Ignoring {path}: {e}")
    # One unparsable line makes HAProxy reject the whole config (and with it
    # every later regeneration), so the exemption is only rendered when every
    # entry is an IP or CIDR. Comments must be on their own line.
    exempt = False
    try:
        with open(exempt_path) as f:
            entries = [l.strip() for l in f]
        entries = [l for l in entries if l and not l.startswith('#')]
        for entry in entries:
            ipaddress.ip_network(entry, strict=False)
        exempt = bool(entries)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        logger.error(f"Ignoring {exempt_path}: {e}")
    return limit, window, exempt


# Opt-in "panel app route": web-hosted AI apps only reach 443, so a fixed set
# of MCP/OAuth paths for ONE host is forwarded to the control panel on :8443.
# The file is written by the panel; absent or unusable = nothing is rendered.
PANEL_APP_ROUTE_PATH = '/etc/haproxy/panel-app-route.json'
PANEL_APP_ROUTE_OWNER = 0
# Requests per 60s per client address on those paths. Web apps of many
# customers arrive from a few provider addresses, so it is generous.
PANEL_APP_RATE_LIMIT = 3000
# Concurrency. Every route request reaches the panel from the edge's ONE
# address, and the panel allows 64 connections per address (WHP
# pipeline.ConnPerIP, of 2048 in total). So the total stays under 64, and one
# client (IPv4 address / IPv6 /64) far under the total.
PANEL_APP_CONN_LIMIT = 16
PANEL_APP_SERVER_MAXCONN = 56
PANEL_APP_SERVER_MAXQUEUE = 64
# A request body is buffered WHOLE at the edge before the panel is contacted,
# so a stalled upload holds no panel connection, and must arrive within the
# timeout. Two limits (HAProxy 3.4):
#  - with a Content-Length: PANEL_APP_MAX_BODY, buffered in a LARGE buffer
#    (tune.bufsize.large, only used by this route's wait-for-body; every other
#    site keeps tune.bufsize). Completeness is exact (buffered == declared), so
#    a failed large-buffer allocation denies (413) and never forwards a part.
#  - without one: PANEL_APP_MAX_BODY_UNSIZED, which must stay BELOW what one
#    regular buffer holds. HAProxy has no end-of-body fetch, and if a large
#    buffer cannot be allocated wait-for-body returns with a full regular
#    buffer, which a larger limit would mistake for a complete body.
PANEL_APP_MAX_BODY = 65536
PANEL_APP_MAX_BODY_UNSIZED = 12288
# 64 KB body + request headers (up to one regular buffer) + HTX overhead.
PANEL_APP_LARGE_BUFSIZE = 98304
# Requests over PANEL_APP_MAX_BODY_UNSIZED in flight: per client, and all
# clients together. HAProxy does not limit large buffers itself, so the total
# bounds their memory (128 x 96 KB = 12 MB of the 1 GB edge) and the
# per-client share keeps a few clients from using it up. A slot is held for the
# whole request, the panel's response included.
PANEL_APP_LARGE_PER_CLIENT = 4
PANEL_APP_LARGE_LIMIT = 128
PANEL_APP_LARGE_BODY_TIMEOUT = '5s'
PANEL_APP_BODY_TIMEOUT = '10s'


def panel_app_route(path=None, owner_uid=None):
    """Validated {'host', 'upstream', 'secret'} or None.

    Everything returned is rendered into haproxy.cfg, so each value is held to
    a strict shape. Log messages never carry file content (it has a secret).
    """
    path = path or PANEL_APP_ROUTE_PATH
    owner_uid = PANEL_APP_ROUTE_OWNER if owner_uid is None else owner_uid

    def reject(why):
        logger.error(f"Ignoring {path}: {why}")

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as e:
        return reject(e.strerror)
    try:
        # Checked before fdopen(), which raises on a directory without closing.
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            os.close(fd)
            return reject('not a regular file')
        with os.fdopen(fd, 'rb') as fh:
            if info.st_uid != owner_uid or info.st_mode & 0o077:
                return reject(f'must be owned by uid {owner_uid} with mode 0600')
            raw = fh.read(4097)
        if len(raw) > 4096:
            return reject('too large')
        data = json.loads(raw)
    except OSError as e:
        return reject(e.strerror)
    except (ValueError, RecursionError):
        return reject('not valid JSON')
    if not isinstance(data, dict) or set(data) != {'version', 'host', 'upstream', 'secret'}:
        return reject('expected exactly version, host, upstream, secret')
    if type(data['version']) is not int or data['version'] != 1:
        return reject('unsupported version')
    host, upstream, secret = data['host'], data['upstream'], data['secret']
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if not (isinstance(host, str) and host.isascii() and len(host) <= 253
            and re.fullmatch(rf'(?:{label}\.)+(?=[a-z]){label}', host.lower())):
        return reject('host is not a fully qualified domain name')
    match = isinstance(upstream, str) and re.fullmatch(r'([0-9.]+):8443', upstream)
    try:
        address = ipaddress.IPv4Address(match.group(1)) if match else None
    except ValueError:
        address = None
    if (address is None or not address.is_private or address.is_unspecified
            or address.is_link_local or address.is_multicast or address.is_reserved
            or address in ipaddress.IPv4Network('0.0.0.0/8')):
        return reject('upstream must be <private IPv4>:8443')
    if not (isinstance(secret, str) and re.fullmatch(r'[0-9a-f]{64}', secret)):
        return reject('secret must be 64 lowercase hex characters')
    return {'host': host.lower(), 'upstream': upstream, 'secret': secret}


# The route's secret line in a config file, and where the mode the config had
# before it was first made private is kept.
PANEL_APP_SECRET_LINE = 'set-header X-WHP-Edge-Auth '


def _panel_app_mode_path():
    return HAPROXY_CONFIG_PATH + '.panel-app-mode'


def make_config_private():
    """0600 for a config that holds (or is about to hold) the route's secret."""
    marker = _panel_app_mode_path()
    exists = os.path.exists(HAPROXY_CONFIG_PATH)
    if not os.path.exists(marker):
        mode = stat.S_IMODE(os.stat(HAPROXY_CONFIG_PATH).st_mode) if exists else 0o644
        write_config_atomically(marker, f'{mode:o}\n')
    if exists:
        os.chmod(HAPROXY_CONFIG_PATH, 0o600)


def restore_config_mode():
    """Undo make_config_private() once no copy of the config has the secret.

    Does nothing on an edge that never had the route (no marker file).
    """
    marker = _panel_app_mode_path()
    try:
        with open(marker) as fh:
            mode = int(fh.read(), 8) & 0o777
        paths = [p for p in (HAPROXY_CONFIG_PATH, HAPROXY_BACKUP_PATH)
                 if os.path.exists(p)]
        for path in paths:
            with open(path) as fh:
                if PANEL_APP_SECRET_LINE in fh.read():
                    return
        for path in paths:
            os.chmod(path, mode)
        os.unlink(marker)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        logger.error(f"Cannot restore the mode of {HAPROXY_CONFIG_PATH}: {e}")


# Backends the other templates define.
FIXED_BACKEND_NAMES = ('default-backend', 'letsencrypt-backend', 'coraza-spoa-backend',
                       'edge-panel-app', 'wp_bruteforce', 'xmlrpc_bruteforce')


def backend_template_file(template_override):
    return ('hap_backend' if template_override is None else template_override) + '.tpl'


def check_template_override(template_override):
    """Of the built-in templates, only the backend ones may be selected."""
    if template_override is None:
        return
    # The same path segments Jinja's loader ignores.
    relative = '/'.join(part for part in backend_template_file(template_override).split('/')
                        if part not in ('', '.'))
    if not relative.startswith('hap_backend') and (TEMPLATE_DIR / relative).exists():
        raise ValueError(f'{template_override!r} is not a backend template')


def render_backend(name, template_override, ssl_enabled, servers):
    if not servers:
        raise ValueError('no servers')
    check_template_override(template_override)
    name = clean_backend_name(name)
    servers = [clean_server(server) for server in servers]
    context = {'name': name, 'servers': servers}
    if template_override is None:
        context['ssl_enabled'] = ssl_enabled
    return template_env.get_template(backend_template_file(template_override)).render(**context)


def wildcard_shadowed_hosts(unbuilt_hosts, unbuilt_wildcards, routed_hosts, routed_wildcards):
    """Unbuilt names that a routed wildcard would otherwise serve.

    Returns (exact names, [(suffix, routed narrower suffixes), ...]).
    """
    def clean(names):
        out = set()
        for name in names:
            name = name.strip().lower()
            if re.fullmatch(r'[a-z0-9_.-]+', name):
                out.add(name)
            else:
                logger.error(f"cannot keep unrouted host {name!r} off a wildcard backend")
        return out

    wildcards = {w.lower() for w in routed_wildcards}

    def covered(name):
        return any(name != w and name.endswith(w) for w in wildcards)

    exact = clean(unbuilt_hosts) - {h.lower() for h in routed_hosts}
    suffixes = clean(unbuilt_wildcards) - wildcards
    return (sorted(filter(covered, exact)),
            [(s, sorted(w for w in wildcards if w.endswith(s)))
             for s in sorted(filter(covered, suffixes))])


_SECTION_NAME_RE = re.compile(r'(?m)^[ \t]*(?:backend|listen)[ \t]+(\S+)')


def build_config(cursor, leave_out=frozenset()):
    """Render the whole config set from the rows `cursor` sees. Writes none of it.

    leave_out: domain ids not to build (only used to check a change).
    """
    query = '''
        SELECT
            d.id as domain_id,
            d.domain,
            d.ssl_enabled,
            d.ssl_cert_path,
            d.template_override,
            d.is_wildcard,
            b.id as backend_id,
            b.name as backend_name
        FROM domains d
        LEFT JOIN backends b ON d.id = b.domain_id
    '''
    cursor.execute(query)

    # Fetch and immediately convert to list of dicts to avoid any cursor issues
    domains = [dict(domain) for domain in cursor.fetchall()]
    
    # Get blocked IPs
    cursor.execute('SELECT ip_address FROM blocked_ips')
    blocked_ips = [row[0] for row in cursor.fetchall()]
    
    config_parts = []
    files = {}

    # Optional Coraza WAF integration. When HAPROXY_CORAZA_SPOE_BACKEND is
    # set on the haproxy-manager container, we render an extra TCP backend
    # pointing at a coraza-spoa sidecar AND inject a `filter spoe ...` line
    # into the frontend via hap_listener.tpl. Unset (the default for
    # standalone deployments, home networks, and any non-WHP use of this
    # image) -> the generated haproxy.cfg is byte-identical to today's.
    coraza_spoe_backend = os.environ.get('HAPROXY_CORAZA_SPOE_BACKEND')

    # Opt-in: do not send plain static files to Coraza (the exact conditions
    # are in hap_listener.tpl). Off = the config is unchanged.
    skip_static_raw = os.environ.get('HAPROXY_CORAZA_SKIP_STATIC', '').strip().lower()
    coraza_skip_static = skip_static_raw in ('1', 'true', 'yes', 'on')
    # Opt-in: with the WAF on, refuse a request whose headers leave no room
    # for its body in the inspection buffer (see hap_listener.tpl).
    deny_unseen_raw = os.environ.get('HAPROXY_CORAZA_DENY_UNSEEN_BODY', '').strip().lower()
    coraza_deny_unseen_body = deny_unseen_raw in ('1', 'true', 'yes', 'on')

    # Optional site-suspension routing. When HAPROXY_SUSPENSION_ENABLED is
    # set (any truthy value), the frontend gets an ACL that rewrites the
    # path to /suspended and routes through default-backend for any host
    # listed in /etc/haproxy/suspended_domains.list. The /suspended Flask
    # route in this same process returns HTTP 503 + a static page — no
    # separate container needed (mirrors the existing /blocked-ip pattern).
    # Same opt-in shape as Coraza: unset -> config byte-identical to today.
    # We just ensure the list file exists (haproxy refuses to start with
    # `-f` pointing at a missing file).
    suspension_raw = os.environ.get('HAPROXY_SUSPENSION_ENABLED', '').strip().lower()
    suspension_enabled = suspension_raw in ('1', 'true', 'yes', 'on')
    if suspension_enabled:
        suspended_list_path = '/etc/haproxy/suspended_domains.list'
        if not os.path.exists(suspended_list_path):
            try:
                with open(suspended_list_path, 'w') as f:
                    f.write('')
                os.chmod(suspended_list_path, 0o644)
                logger.info(f"Created empty {suspended_list_path}")
            except Exception as e:
                logger.error(f"Failed to create {suspended_list_path}: {e}")

    # Access-log destination for the `log` line in the global section:
    # the in-container receiver's UNIX socket (scripts/haproxy-log-receiver.py),
    # given relative to haproxy's chroot (/var/lib/haproxy) -- see
    # hap_header.tpl. HAPROXY_SYSLOG_TARGET overrides it (`<ip>:<port>` for
    # a remote collector). The old default, 172.18.0.1:514 (host rsyslog on
    # the docker bridge), had no listener on the fleet.
    syslog_target = (os.environ.get('HAPROXY_SYSLOG_TARGET', '').strip()
                     or DEFAULT_LOG_TARGET)

    # Default splash for unrouted hosts (server hostname, bare IP, unknown
    # names) answered by HAProxy before the WAF -- see hap_listener.tpl.
    # ON by default: it depends on no sidecar and only changes what an
    # unrouted request sees. HAPROXY_DEFAULT_SPLASH=off restores the old
    # default-backend page (WAF-inspected).
    splash_raw = os.environ.get('HAPROXY_DEFAULT_SPLASH', '').strip().lower()
    default_splash = splash_raw not in ('0', 'false', 'no', 'off')

    http3_raw = os.environ.get('HAPROXY_HTTP3', '').strip().lower()
    http3_disabled = http3_raw in ('0', 'false', 'no', 'off')

    # Optional per-host thread count (global `nbthread`). Unset/invalid =
    # not rendered = HAProxy's automatic choice, byte-identical config.
    nbthread = parse_nbthread(os.environ.get('HAPROXY_NBTHREAD'))

    max_reloads = parse_max_reloads(os.environ.get('HAPROXY_MAX_RELOADS'))

    xmlrpc_limit, xmlrpc_window, xmlrpc_exempt = xmlrpc_limit_settings()

    warn_shadowed_custom_templates()

    # Add Haproxy Default Headers
    default_headers = template_env.get_template('hap_header.tpl').render(
        cluster_secret = get_or_create_cluster_secret(),
        syslog_target = syslog_target,
        nbthread = nbthread,
        coraza_spoe_backend = coraza_spoe_backend,
        max_reloads = max_reloads,
    )
    config_parts.append(default_headers)

    # Add Let's Encrypt
    letsencrypt_acl = template_env.get_template('hap_letsencrypt.tpl').render()
    config_parts.append(letsencrypt_acl)
    config_acls = []
    config_backends = []
    # Every name a routing ACL is rendered for (default splash lists).
    routed_hosts = []
    routed_wildcards = []
    unbuilt_hosts = []
    unbuilt_wildcards = []
    problems = []

    def not_routed(domain, reason):
        problems.append({'domain': domain['domain'], 'backend': domain['backend_name'],
                         'reason': reason})

    # Add default backend rule (will be used when no domain matches)
    default_rule = "    # Default backend for unmatched domains\n    default_backend default-backend\n"
    config_parts.append(default_rule)
    
    # Split domains into exact and wildcard for ACL ordering
    exact_domains = [d for d in domains if not d.get('is_wildcard')]
    wildcard_domains = [d for d in domains if d.get('is_wildcard')]

    # HAProxy rejects a second backend of the same name, and a second rule
    # for a routed name never matches. Rows stored as they are used go
    # first, so an untrimmed copy cannot displace one.
    backend_names = set(FIXED_BACKEND_NAMES)
    routed_keys = set()

    def routed_key(domain):
        name = str(domain['domain']).strip().lower()
        wild = bool(domain.get('is_wildcard'))
        return (wild, name.removeprefix('*.') if wild else name)

    for group in (exact_domains, wildcard_domains):
        group.sort(key=lambda d: d['domain'] != str(d['domain']).strip())

    # Helper to generate backend config for a domain
    def generate_backend_for_domain(domain):
        if domain['domain_id'] in leave_out:
            return False
        try:
            cursor.execute('''
                SELECT * FROM backend_servers WHERE backend_id = ?
            ''', (domain['backend_id'],))
            servers = [dict(server) for server in cursor.fetchall()]

            clean_domain(domain['domain'])
            if domain['template_override'] is not None:
                logger.info(f"Template Override is set to: {domain['template_override']}")
            block = render_backend(
                domain['backend_name'], domain['template_override'],
                domain['ssl_enabled'], servers)
            emitted = _SECTION_NAME_RE.findall(block)
            repeated = sorted(backend_names.intersection(emitted))
            if repeated:
                raise ValueError(f'backend already defined: {", ".join(repeated)}')
            backend_names.update(emitted)
            config_backends.append(block)
            logger.debug(f"Added backend block for: {domain['backend_name']}")
            return True
        except Exception as e:
            logger.warning(f"Domain {domain['domain']!r} is NOT routed: template "
                           f"{backend_template_file(domain['template_override'])} failed for backend "
                           f"{domain['backend_name']}: {type(e).__name__}: {e}")
            not_routed(domain, f'{type(e).__name__}: {e}')
            return False

    # First pass: exact domain ACLs (higher priority - evaluated first)
    for domain in exact_domains:
        if not domain['backend_name']:
            # Expected for domains registered without a proxy backend (e.g. the
            # panel's own hostname, present only for certificate management).
            # Log at INFO — not WARNING — so it doesn't trip log monitors as an
            # error; it recurs on every generate_config by design.
            logger.info(f"Skipping domain {domain['domain']} - no proxy backend (cert/management-only)")
            continue

        if routed_key(domain) in routed_keys:
            logger.warning(f"Skipping duplicate of an already routed domain: {domain['domain']!r}")
            not_routed(domain, 'duplicate of an already routed name')
            continue

        if not generate_backend_for_domain(domain):
            unbuilt_hosts.append(domain['domain'])
            continue

        try:
            domain_acl = template_env.get_template('hap_subdomain_acl.tpl').render(
                domain=domain['domain'].strip(),
                name=domain['backend_name'].strip()
            )
            config_acls.append(domain_acl)
            routed_hosts.append(domain['domain'].strip())
            routed_keys.add(routed_key(domain))
            logger.debug(f"Added ACL for domain: {domain['domain']}")
        except Exception as e:
            logger.error(f"Error generating domain ACL for {domain['domain']}: {e}")
            continue

    # Second pass: wildcard domain ACLs (lower priority - evaluated after exact matches)
    for domain in wildcard_domains:
        if not domain['backend_name']:
            # See note above — INFO, not WARNING; expected for cert/management-only domains.
            logger.info(f"Skipping wildcard domain {domain['domain']} - no proxy backend (cert/management-only)")
            continue

        if routed_key(domain) in routed_keys:
            logger.warning(f"Skipping duplicate of an already routed wildcard: {domain['domain']!r}")
            not_routed(domain, 'duplicate of an already routed name')
            continue

        if not generate_backend_for_domain(domain):
            unbuilt_wildcards.append('.' + domain['domain'].removeprefix('*.'))
            continue

        try:
            # Strip *. prefix to get base domain for hdr_end matching
            base_domain = domain['domain'].strip()
            if base_domain.startswith('*.'):
                base_domain = base_domain[2:]

            domain_acl = template_env.get_template('hap_wildcard_acl.tpl').render(
                domain=domain['domain'].strip(),
                name=domain['backend_name'].strip(),
                base_domain=base_domain
            )
            config_acls.append(domain_acl)
            routed_wildcards.append('.' + base_domain)
            routed_keys.add(routed_key(domain))
            logger.debug(f"Added wildcard ACL for domain: {domain['domain']}")
        except Exception as e:
            logger.error(f"Error generating wildcard ACL for {domain['domain']}: {e}")
            continue

    # A domain with no backend must not fall through to a wildcard covering it.
    unbuilt_exact, unbuilt_suffixes = wildcard_shadowed_hosts(
        unbuilt_hosts, unbuilt_wildcards, routed_hosts, routed_wildcards)
    if unbuilt_exact or unbuilt_suffixes:
        config_acls.insert(0, "    use_backend default-backend if unbuilt_host\n")

    # A real site on that name wins over the panel app route.
    panel_app = panel_app_route()
    if panel_app and panel_app['host'] in {
            h.strip().lower() for h in routed_hosts + unbuilt_hosts}:
        logger.error(f"Panel app route NOT rendered: {panel_app['host']} is a "
                     "routed site on this edge")
        panel_app = None

    # The large-buffer pool exists only where the route does.
    if panel_app:
        config_parts[0] = template_env.get_template('hap_header.tpl').render(
            cluster_secret = get_or_create_cluster_secret(),
            syslog_target = syslog_target,
            nbthread = nbthread,
            coraza_spoe_backend = coraza_spoe_backend,
            large_bufsize = PANEL_APP_LARGE_BUFSIZE,
            max_reloads = max_reloads,
        )

    # Add Listener Block
    listener_block = template_env.get_template('hap_listener.tpl').render(
        crt_path = SSL_CERTS_DIR,
        coraza_spoe_backend = coraza_spoe_backend,
        coraza_skip_static = coraza_skip_static,
        coraza_deny_unseen_body = coraza_deny_unseen_body,
        waf_learn_map = waf_learn_map_ready(),
        waf_learn_cdn_headers = WAF_LEARN_CDN_HEADERS,
        suspension_enabled = suspension_enabled,
        default_splash = default_splash,
        http3_disabled = http3_disabled,
        bridge_gateways = bridge_gateways(),
        is_local_networks = is_local_networks(),
        xmlrpc_limit = xmlrpc_limit,
        xmlrpc_exempt = xmlrpc_exempt,
        unbuilt_exact = unbuilt_exact,
        unbuilt_suffixes = unbuilt_suffixes,
        panel_app = panel_app,
        panel_app_rate_limit = PANEL_APP_RATE_LIMIT,
        panel_app_conn_limit = PANEL_APP_CONN_LIMIT,
        panel_app_max_body = PANEL_APP_MAX_BODY,
        panel_app_max_body_unsized = PANEL_APP_MAX_BODY_UNSIZED,
        panel_app_large_limit = PANEL_APP_LARGE_LIMIT,
        panel_app_large_per_client = PANEL_APP_LARGE_PER_CLIENT,
        panel_app_large_body_timeout = PANEL_APP_LARGE_BODY_TIMEOUT,
        panel_app_body_timeout = PANEL_APP_BODY_TIMEOUT,
    )
    config_parts.insert(1, listener_block)

    # Add ACLS
    config_parts.append('\n' .join(config_acls))
    # Add LetsEncrypt Backend
    letsencrypt_backend = template_env.get_template('hap_letsencrypt_backend.tpl').render()
    config_parts.append(letsencrypt_backend)

    # Add Security Tables
    try:
        security_tables = template_env.get_template('hap_security_tables.tpl').render(
            xmlrpc_window = xmlrpc_window)
        config_parts.append(security_tables)
    except Exception as e:
        logger.warning(f"Security tables template not found: {e}")

    # Add Default Backend
    try:
        default_backend = template_env.get_template('hap_default_backend.tpl').render()
        config_parts.append(default_backend)
    except Exception as e:
        logger.error(f"Error generating default backend: {e}")
        # Fallback to a simple default backend
        fallback_backend = '''# Default backend for unmatched domains
backend default-backend
    mode http
    option http-server-close
    server default-page 127.0.0.1:8080'''
        config_parts.append(fallback_backend)
    if panel_app:
        config_parts.append(template_env.get_template(
            'hap_panel_app_backend.tpl').render(
                panel_app=panel_app,
                maxconn=PANEL_APP_SERVER_MAXCONN,
                maxqueue=PANEL_APP_SERVER_MAXQUEUE) + '\n')
    # Add Backends
    config_parts.append('\n' .join(config_backends) + '\n')

    # Coraza WAF backend + SPOE engine config file (only when env var set).
    # Writing /etc/haproxy/coraza-spoe.cfg here keeps it in sync with the
    # filter line that hap_listener.tpl just rendered into the frontend.
    # Explicit trailing '\n' because this is now the LAST config_part —
    # HAProxy fails parse with "Missing LF on last line" otherwise.
    if coraza_spoe_backend:
        coraza_backend_block = template_env.get_template(
            'hap_coraza_spoa_backend.tpl'
        ).render(agent_target=coraza_spoe_backend)
        config_parts.append(coraza_backend_block + '\n')

        coraza_spoe_cfg = template_env.get_template(
            'hap_coraza_spoe_engine.tpl'
        ).render()
        # HAProxy also rejects this file without a trailing LF
        # ("Missing LF on last line"). Belt-and-suspenders — even if the
        # template ends with a newline, Jinja2 can trim it depending on
        # how the file was authored.
        if not coraza_spoe_cfg.endswith('\n'):
            coraza_spoe_cfg += '\n'
        files[CORAZA_SPOE_CONFIG_PATH] = coraza_spoe_cfg
    # Routed-host lists for the default splash, from the same rows as the
    # routing ACLs above, so haproxy.cfg and the lists are one generation.
    files[ROUTED_HOSTS_PATH] = render_routed_list(routed_hosts)
    files[ROUTED_WILDCARDS_PATH] = render_routed_list(routed_wildcards)
    entries, skipped_ips = split_blocked_entries(blocked_ips)
    files[BLOCKED_IPS_MAP_PATH] = blocked_ips_map_content(entries)

    return {
        'config': '\n'.join(config_parts),
        'files': files,
        'domain_ids': {d['domain']: d['domain_id'] for d in domains},
        'problems': problems,
        'skipped_ips': skipped_ips,
        'panel_app': panel_app,
    }

def generate_config():
    try:
        with config_lock(required=False):
            # Snapshot the last-known-good config BEFORE anything below touches a
            # file in /etc/haproxy. Everything this function writes (haproxy.cfg,
            # blocked_ips.map, coraza-spoe.cfg) is validated as one set by
            # `haproxy -c`, so the rollback point has to predate the first of
            # them - see create_backup().
            backup_ok, backup_status = create_backup()
            if not backup_ok:
                # Could not even attempt a snapshot (I/O error). Writing a new
                # config now would leave us with no way back, so refuse.
                raise Exception(
                    "Refusing to regenerate config: failed to back up the current "
                    "configuration, so a failed change could not be rolled back"
                )
            with contextlib.closing(sqlite3.connect(DB_FILE)) as conn:
                conn.row_factory = sqlite3.Row
                plan = build_config(conn.cursor())
            panel_app = plan['panel_app']

            # The map through its own writer. promote_backup=False: the
            # rollback snapshot was taken above and this map is part of the
            # not-yet-validated change.
            update_blocked_ips_map(promote_backup=False)
            for path, content in plan['files'].items():
                if path != BLOCKED_IPS_MAP_PATH:
                    write_config_atomically(path, content)

            # With the panel app route the config holds its secret: root only.
            # The atomic writer keeps the mode of the file it replaces, and the
            # backup copies keep it too.
            if panel_app:
                make_config_private()
            write_config_atomically(HAPROXY_CONFIG_PATH, plan['config'])
            if panel_app:
                os.chmod(HAPROXY_CONFIG_PATH, 0o600)

            # Use safe reload with validation and rollback
            success, message = reload_haproxy_safely(backup_status=backup_status)
            if success:
                if not panel_app:
                    restore_config_mode()
                logger.info("Configuration generated and HAProxy reloaded safely")
                log_operation('generate_config', True, 'Configuration generated and HAProxy reloaded safely')
            else:
                error_msg = f"Safe reload failed: {message}"
                logger.error(error_msg)
                log_operation('generate_config', False, error_msg)
                raise Exception(error_msg)
    except Exception as e:
        error_msg = f"Error generating config: {e}"
        logger.error(error_msg)
        log_operation('generate_config', False, error_msg)
        import traceback
        traceback.print_exc()
        raise

# ---------------------------------------------------------------------------
# Check a new backend before it is stored
#
# A value can pass input validation and still be rejected by HAProxy (a
# misspelled server keyword). Stored, it fails every later change. So POST
# /api/domain, the one write that brings such values in, is applied to an
# in-memory copy of the database and checked with `haproxy -c` first.
#
# This only ever refuses a new change. Publishing and start-up do not use it:
# they write and roll back exactly as before, and nothing is ever left out of
# or added to the config to make it pass.
# ---------------------------------------------------------------------------
class ConfigError(Exception):
    """A change refused with nothing stored."""
    status = 500


class ConfigRejectedChange(ConfigError):
    status = 400


class ConfigBusy(ConfigError):
    status = 503


CONFIG_LOCK_PATH = (os.environ.get('HAPROXY_CONFIG_LOCK')
                    or ('/run/haproxy-config.lock' if os.access('/run', os.W_OK)
                        else '/tmp/haproxy-config.lock'))
# Below the panel's 30 s request timeout, so a queued change is refused before
# its caller has given up on it.
CONFIG_LOCK_WAIT = 15
_CONFIG_THREAD_LOCK = threading.RLock()
_config_lock_depth = threading.local()


@contextlib.contextmanager
def config_lock(required=True):
    """Re-entrant in one thread; exclusive across threads and processes.

    required=False (publishing what is already stored): after the wait, carry
    on unserialised instead of failing.
    """
    deadline = time.monotonic() + CONFIG_LOCK_WAIT
    fh, held, locked = None, False, False
    try:
        held = _CONFIG_THREAD_LOCK.acquire(timeout=CONFIG_LOCK_WAIT)
        locked = held
        depth = getattr(_config_lock_depth, 'value', 0)
        if held and not depth:
            try:
                fd = os.open(CONFIG_LOCK_PATH,
                             os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
                fh = os.fdopen(fd, 'r+')
            except OSError as e:
                logger.warning("Config lock file %s unavailable (%s): changes are only "
                               "serialized within this process", CONFIG_LOCK_PATH, e)
            while fh is not None:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        locked = False
                        break
                    time.sleep(0.05)
        if not locked:
            if required:
                raise ConfigBusy('another configuration change is still running; '
                                 'nothing was changed')
            logger.warning("Publishing without the config lock: held too long")
        _config_lock_depth.value = depth + (1 if locked else 0)
        try:
            yield
        finally:
            _config_lock_depth.value = depth
    finally:
        if fh is not None:
            fh.close()  # releases the flock
        if held:
            _CONFIG_THREAD_LOCK.release()


def check_candidate(plan):
    """`haproxy -c` on a private copy of the config set. Returns (ok, message).

    Raises ConfigError if the check could not be run.
    """
    with tempfile.TemporaryDirectory(prefix='haproxy-candidate-') as tmp:
        text = plan['config']
        for live_path, content in plan['files'].items():
            name = os.path.basename(live_path)
            copy = os.path.join(tmp, name)
            with open(copy, 'w') as fh:
                fh.write(content)
            for reference in {live_path, '/etc/haproxy/' + name}:
                text = text.replace(reference, copy)
        config_path = os.path.join(tmp, 'haproxy.cfg')
        with open(config_path, 'w') as fh:
            fh.write(text)
        status, message = validate_config_file(config_path)
        if status == 'valid':
            return True, ''
        if status != 'invalid':
            raise ConfigError(f'the configuration could not be checked, nothing was changed: {message}')
        alerts = [re.sub(r'^.*?\[ALERT\]\s*(\(\d+\)\s*)?:?\s*', '', line)
                  for line in message.splitlines() if '[ALERT]' in line]
        message = ' | '.join(alerts) or message
        return False, message.replace(config_path, 'haproxy.cfg').replace(tmp, '/etc/haproxy')[:600]


def _change_is_at_fault(changed, plan, domain):
    """The candidate failed: is it this change, or what was already there?

    True if the database passes without the change, or the changed domain
    fails on its own where no domain at all passes.
    """
    with contextlib.closing(sqlite3.connect(DB_FILE)) as conn:
        conn.row_factory = sqlite3.Row
        if check_candidate(build_config(conn.cursor()))[0]:
            return True
    others = set(plan['domain_ids'].values()) - {plan['domain_ids'].get(domain)}
    everything = set(plan['domain_ids'].values())
    return (not check_candidate(build_config(changed, leave_out=others))[0]
            and check_candidate(build_config(changed, leave_out=everything))[0])


def commit_change(apply, domain):
    """Store and publish a change to one domain, unless it is what HAProxy rejects.

    apply(cursor) makes the change and is run twice: on a scratch copy for the
    check, then on the database. If the configuration already fails without the
    change, it is stored and published as before, so that rows can still be
    corrected one at a time.
    """
    with config_lock():
        with contextlib.closing(sqlite3.connect(':memory:')) as scratch:
            with contextlib.closing(sqlite3.connect(DB_FILE)) as live:
                live.backup(scratch)
            apply(scratch.cursor())
            scratch.row_factory = sqlite3.Row
            plan = build_config(scratch.cursor())
            ok, message = check_candidate(plan)
            if not ok and _change_is_at_fault(scratch.cursor(), plan, domain):
                raise ConfigRejectedChange(
                    f'HAProxy rejects the configuration with this change, nothing was changed: {message}')
        with sqlite3.connect(DB_FILE) as conn:
            result = apply(conn.cursor())
        generate_config()
        return result


# ---------------------------------------------------------------------------
# Config backup / rollback
# ---------------------------------------------------------------------------
# Rollback only works if the backup predates the write it is supposed to undo.
# Until 2026-08 create_backup() ran from inside reload_haproxy_safely(), i.e.
# AFTER generate_config() had already overwritten haproxy.cfg — so the "backup"
# was a copy of the new (possibly broken) config and restore_backup() restored
# the same broken bytes. The advertised rollback was a no-op and a fatal
# haproxy.cfg persisted on disk, where start_haproxy() refuses to launch (the
# June 2026 missing-template incident). create_backup() must now be called by
# the writer, BEFORE the first byte is written.

# Statuses returned by create_backup() that mean a rollback target exists.
_ROLLBACK_AVAILABLE_STATUSES = ('created', 'kept_previous')


def _files_identical(path_a, path_b):
    """Byte-compare two files.

    Deliberately not filecmp.cmp(): it memoises on (size, mtime), and
    shutil.copy2() preserves mtime, so a stale cache entry could report a
    changed config as unchanged. These files are small; read them.
    """
    try:
        if os.path.getsize(path_a) != os.path.getsize(path_b):
            return False
        with open(path_a, 'rb') as fa, open(path_b, 'rb') as fb:
            while True:
                chunk_a = fa.read(65536)
                chunk_b = fb.read(65536)
                if chunk_a != chunk_b:
                    return False
                if not chunk_a:
                    return True
    except OSError:
        return False


def _config_set_matches_backup():
    """True if every live config file is byte-identical to its backup copy.

    After a successful reload the live set has already been recorded as
    known-good (see promote_current_config_to_backup()), which is the common
    case at the start of the next generation. Recognising it lets create_backup()
    skip both the re-validation and the copy - worth doing because
    `haproxy -c` on an edge with hundreds of certificates is not free and
    generate_config() runs synchronously inside customer-facing API calls.
    """
    for live_path, backup_path in _config_backup_pairs():
        if os.path.exists(live_path) != os.path.exists(backup_path):
            return False
        if (os.path.exists(live_path)
                and not _files_identical(live_path, backup_path)):
            return False
    return True


def render_routed_list(names):
    """Pattern-file body for the default-splash routed-host ACLs.

    One lowercased name per line, sorted and de-duplicated so an unchanged
    fleet renders byte-identical files (create_backup() skips re-validation
    when the live set equals the backup). A name containing whitespace cannot
    be one pattern line (a newline would split it in two) and could not be a
    working `hdr(host) -i` routing ACL either; it is dropped and logged at
    ERROR, because a missing entry means the splash answers that host.
    """
    out = set()
    for name in names:
        clean = (name or '').strip().lower()
        if not clean or any(c.isspace() for c in clean):
            logger.error(f"default splash: cannot list routed host {name!r}; "
                         "it will be answered by the splash page")
            continue
        out.add(clean)
    body = ''.join(f'{n}\n' for n in sorted(out))
    return '# Generated by haproxy_manager.generate_config() - do not edit\n' + body


def _config_backup_pairs():
    """(live, backup) pairs forming one restorable config set.

    Built at call time rather than at import so the module-level path constants
    stay patchable (tests, alternate deployments).
    """
    return (
        (HAPROXY_CONFIG_PATH, HAPROXY_BACKUP_PATH),
        (BLOCKED_IPS_MAP_PATH, BLOCKED_IPS_MAP_BACKUP_PATH),
        (CORAZA_SPOE_CONFIG_PATH, CORAZA_SPOE_BACKUP_PATH),
        (ROUTED_HOSTS_PATH, ROUTED_HOSTS_BACKUP_PATH),
        (ROUTED_WILDCARDS_PATH, ROUTED_WILDCARDS_BACKUP_PATH),
    )


def write_config_atomically(path, content, staging_dir=None, validate=None, mode=None):
    """Write content to path via temp file + rename.

    A half-written haproxy.cfg (disk full, container killed mid-write) is just
    as fatal as an invalid one and is invisible to the caller. os.replace() is
    atomic within a filesystem, so the file on disk is always either the whole
    old config or the whole new one — never a truncated hybrid. This also keeps
    the "existing config is already broken" case from being self-inflicted.

    The same guarantee is what certificate bundles need, so this is the single
    atomic publisher for both (see publish_pem_bundle()); the two extra
    arguments exist for that caller:

    staging_dir: where the temp file is created. Defaults to the destination's
        own directory, which is right for /etc/haproxy but WRONG for
        /etc/haproxy/certs — HAProxy loads that path as a crt directory and
        tries to load every file in it, so a `.tmp` there (or one leaked by a
        crash) can break the whole TLS bind. Must be on the same filesystem as
        `path` or os.replace() cannot be atomic; if it is not, the rename fails
        loudly and the destination is left untouched, which is the safe outcome.

    validate: optional callable(temp_path) -> (ok, message), run on the staged
        file BEFORE it is moved into place. Returning False aborts the publish
        with the temp file removed and `path` still holding its previous
        contents. This is the only ordering that lets us validate the
        replacement without having destroyed the original first.

    mode: permissions of the published file. Default: those of the file it
        replaces, else 0644.
    """
    directory = staging_dir or os.path.dirname(path) or '.'
    # Preserve the mode of the file we are replacing; mkstemp defaults to 0600
    # and HAProxy config files are conventionally 0644.
    if mode is None:
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
        except OSError:
            mode = 0o644
    fd, tmp_path = tempfile.mkstemp(
        dir=directory, prefix=os.path.basename(path) + '.', suffix='.tmp'
    )
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        if validate is not None:
            ok, message = validate(tmp_path)
            if not ok:
                raise ValueError(f'staged file failed validation: {message}')
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def create_backup(require_valid=True):
    """Snapshot the CURRENT on-disk config set as the rollback point.

    MUST be called BEFORE the new configuration is written — see the module
    comment above. Calling it afterwards silently disarms rollback.

    require_valid=True (default) refuses to promote a config that HAProxy
    already rejects. Backing up a broken config would make "rollback" mean
    "restore a different broken config"; keeping the older, validated backup
    instead means a rollback always lands on something HAProxy will actually
    start with. Cost is one `haproxy -c` run per config generation.

    Returns (ok, status):
      ok=False, status='error'      - the copy itself failed; caller decides.
      status='created'              - backup now holds the current config.
      status='kept_previous'        - current config missing or invalid; the
                                      existing (older, good) backup was kept.
      status='unavailable'          - nothing to roll back to at all (first
                                      run, or broken config and no prior
                                      backup). Rollback is NOT possible.
    """
    try:
        snapshot_ok = True
        reason = None

        if not os.path.exists(HAPROXY_CONFIG_PATH):
            snapshot_ok = False
            reason = 'no existing HAProxy config on disk (first run?)'
        elif _config_set_matches_backup():
            # The backup already IS the current config, recorded when it last
            # loaded successfully. Nothing to copy and nothing to re-validate.
            logger.debug("Config backup already matches the live config")
            return True, 'created'
        elif require_valid:
            status, msg = validate_config_file(HAPROXY_CONFIG_PATH)
            if status == 'invalid':
                snapshot_ok = False
                reason = f'current config on disk does not validate: {msg}'
            elif status == 'unavailable':
                # The validator itself could not run (no haproxy binary, etc).
                # That is NOT evidence the config is bad, and refusing to back
                # up would leave us with no rollback target at all, so fall
                # back to last-written semantics and say so loudly.
                logger.warning(
                    f"Could not verify current config before backup ({msg}); "
                    "backing it up unverified"
                )

        if not snapshot_ok:
            if os.path.exists(HAPROXY_BACKUP_PATH):
                logger.warning(
                    f"Not refreshing config backup: {reason}. Keeping the "
                    f"existing backup at {HAPROXY_BACKUP_PATH} as the rollback "
                    "target."
                )
                return True, 'kept_previous'
            logger.error(
                f"No config backup could be taken: {reason}, and no previous "
                f"backup exists at {HAPROXY_BACKUP_PATH}. ROLLBACK IS NOT "
                "AVAILABLE for this configuration change."
            )
            return True, 'unavailable'

        for live_path, backup_path in _config_backup_pairs():
            if os.path.exists(live_path):
                shutil.copy2(live_path, backup_path)
        logger.info("Backup of last-known-good config created successfully")
        return True, 'created'
    except Exception as e:
        logger.error(f"Failed to create backup: {e}")
        return False, 'error'

def promote_current_config_to_backup():
    """Record the live config as the known-good rollback target.

    Called ONLY after the config has both validated and been loaded by HAProxy,
    so "backup" really means "the last configuration this box was running".
    Must never be called before a reload attempt: doing so would make the
    backup a copy of the config we may still have to roll back from - the same
    class of bug as backing up after the write.

    Without this, a box whose very first generation succeeded has no rollback
    target at all until its second successful generation, and any corruption of
    haproxy.cfg in between leaves nothing to recover to.
    """
    try:
        for live_path, backup_path in _config_backup_pairs():
            if os.path.exists(live_path):
                shutil.copy2(live_path, backup_path)
        logger.debug("Known-good config backup updated after successful reload")
        return True
    except Exception as e:
        # Non-fatal: the config is live and working, we just failed to record
        # it. Loud, because the next change now has a staler rollback target.
        logger.error(f"Failed to record known-good config backup: {e}")
        return False


def restore_backup():
    """Restore the backed-up config set over the live files.

    Returns (restored, message). restored=False means NOTHING was rolled back
    and the live config is still whatever the failed change left on disk —
    callers MUST surface that difference, it is the difference between "we
    recovered" and "this edge is sitting on a config HAProxy will not load".
    """
    if not os.path.exists(HAPROXY_BACKUP_PATH):
        msg = (f"No config backup at {HAPROXY_BACKUP_PATH} - cannot roll back; "
               f"{HAPROXY_CONFIG_PATH} still holds the failed configuration")
        logger.critical(msg)
        return False, msg
    try:
        for live_path, backup_path in _config_backup_pairs():
            if os.path.exists(backup_path):
                shutil.copy2(backup_path, live_path)
        msg = f"Configuration restored from backup ({HAPROXY_BACKUP_PATH})"
        logger.info(msg)
        return True, msg
    except Exception as e:
        msg = (f"Failed to restore backup: {e} - {HAPROXY_CONFIG_PATH} may hold "
               "a broken configuration")
        logger.critical(msg)
        return False, msg


def validate_config_file(config_path):
    """Run `haproxy -c` against config_path.

    Returns (status, message) with status one of:
      'valid'       - HAProxy parsed the file successfully
      'invalid'     - HAProxy rejected it (message carries stderr)
      'unavailable' - the validator could not be run at all (binary missing,
                      timeout, ...). Deliberately distinct from 'invalid':
                      it tells us nothing about the config.
    """
    try:
        result = subprocess.run(['haproxy', '-c', '-f', config_path],
                                capture_output=True, text=True)
    except Exception as e:
        return 'unavailable', f"Error validating HAProxy config: {e}"
    if result.returncode == 0:
        return 'valid', None
    return 'invalid', f"HAProxy configuration validation failed: {result.stderr}"


def validate_haproxy_config():
    """Validate the live HAProxy configuration file. Returns (is_valid, error).

    NOTE the invalid/unavailable distinction validate_config_file() draws does
    NOT survive here: this returns a bare bool, so a validator that could not
    run is reported the same as a rejected config and the reload path rolls
    back, logging "Config validation failed". That is deliberate - without a
    working validator we cannot claim the new config is safe, and the reload
    path is the one place where guessing wrong takes the edge down. The
    distinction is only acted on inside create_backup(), where treating
    "cannot check" as "bad" would mean refusing to keep any rollback target at
    all. (The 2026-08 commit message said flatly that "a missing haproxy binary
    is not read as a bad config"; that is true of create_backup() only.)
    """
    status, message = validate_config_file(HAPROXY_CONFIG_PATH)
    if status == 'valid':
        logger.info("HAProxy configuration validation passed")
        return True, None
    logger.error(message)
    return False, message

def reload_haproxy_safely(backup_status=None):
    """Safely reload HAProxy with validation and rollback.

    PRECONDITION: the caller must already have called create_backup() BEFORE
    writing the new config, and pass the status it returned. This function runs
    after the new config is on disk, so it cannot take a meaningful backup
    itself — doing so is exactly the bug this contract exists to prevent.

    backup_status=None means the caller did not take a pre-write backup. We do
    NOT create one here (that would overwrite a genuinely good backup with the
    unverified new config); we log it and fall back to whatever backup already
    exists on disk.
    """
    try:
        if backup_status is None:
            logger.error(
                "reload_haproxy_safely() called without a pre-write backup "
                "status - rollback will fall back to whatever backup already "
                "exists on disk. Callers must call create_backup() BEFORE "
                "writing the new configuration."
            )
        elif backup_status not in _ROLLBACK_AVAILABLE_STATUSES:
            logger.warning(
                f"Proceeding with reload without a rollback target "
                f"(backup status: {backup_status})"
            )

        # Validate new configuration
        is_valid, error_msg = validate_haproxy_config()
        if not is_valid:
            # Restore backup on validation failure
            restored, restore_msg = restore_backup()
            if not restored:
                logger.critical(
                    "Config validation failed AND rollback was not possible - "
                    f"{HAPROXY_CONFIG_PATH} holds an invalid configuration that "
                    "HAProxy will refuse to start with"
                )
                return False, (f"Config validation failed: {error_msg} | "
                               f"ROLLBACK FAILED: {restore_msg}")
            return False, f"Config validation failed: {error_msg}"

        # Attempt reload
        if is_process_running('haproxy'):
            # Verified reload over the master CLI (master_reload()): never
            # socat's exit status, which is 0 for a rejected reload too.
            try:
                # API handlers call this (via generate_config()): bounded wait.
                reload_result = master_reload(lock_wait=HAPROXY_RELOAD_API_LOCK_WAIT)

                if reload_result.ok:
                    if reload_result.verified == 'body-only':
                        # HAProxy said "Loading success." but show proc could
                        # not confirm a new worker: report success as before,
                        # but never record an unproven config as known-good.
                        logger.error("Reload not verified via show proc; NOT promoting "
                                     "the config to the known-good backup")
                        return True, reload_result.message
                    logger.info(reload_result.message)
                    # Now - and only now - is this config known good.
                    promote_current_config_to_backup()
                    return True, reload_result.message
                elif reload_result.load_failed:
                    # HAProxy explicitly refused this config (it keeps serving
                    # the old worker): restore the known-good set and reload it
                    # so disk and memory agree again.
                    restored, restore_msg = restore_backup()
                    error_msg = f"HAProxy reload failed: {reload_result.message}"
                    if restored:
                        rollback_reload = master_reload(lock_wait=HAPROXY_RELOAD_API_LOCK_WAIT)
                        if not rollback_reload.ok:
                            error_msg += (" | reload of the restored config not "
                                          f"verified: {rollback_reload.message}")
                    else:
                        error_msg += f" | ROLLBACK FAILED: {restore_msg}"
                    logger.error(error_msg)
                    return False, error_msg
                else:
                    # Not verified, but not a config rejection either (the
                    # config validated): busy master, dropped answer, or a
                    # reload HAProxy never acted on. Do NOT restore the backup
                    # (that would undo a good change on disk) and do NOT promote
                    # this config to known-good (it is not proven loaded).
                    error_msg = (f"HAProxy reload not verified: {reload_result.message} "
                                 "(config validated and left in place; not rolled back)")
                    logger.error(error_msg)
                    return False, error_msg
            except Exception as e:
                # Critical error during reload, restore backup
                restored, restore_msg = restore_backup()
                error_msg = f"Critical error during reload: {e}"
                if not restored:
                    error_msg += f" | ROLLBACK FAILED: {restore_msg}"
                logger.error(error_msg)
                return False, error_msg
        else:
            # HAProxy not running, start it
            try:
                result = spawn_haproxy_master()
                logger.info("HAProxy started successfully")
                # Now - and only now - is this config known good.
                promote_current_config_to_backup()
                return True, "HAProxy started successfully"
            except subprocess.CalledProcessError as e:
                # Start failed, restore backup
                restored, restore_msg = restore_backup()
                error_msg = f"Failed to start HAProxy: {e.stderr}"
                if not restored:
                    error_msg += f" | ROLLBACK FAILED: {restore_msg}"
                logger.error(error_msg)
                return False, error_msg
    except Exception as e:
        # KNOWN GAP (pre-existing, unchanged by the 2026-08 backup-ordering
        # fix): this outer handler does NOT roll back. The window is narrow -
        # everything after the validation gate has its own handler - but an
        # exception raised between the gate and those handlers leaves the new
        # config on disk. Left as-is deliberately; rolling back from here would
        # also undo changes that had in fact loaded.
        error_msg = f"Critical error in reload process: {e}"
        logger.error(error_msg)
        return False, error_msg

def _blocked_ips_map_is_wellformed(path):
    """True if every key in a blocked-IPs map is one HAProxy will parse.

    map_ip() rejects the ENTIRE configuration if a single key is not an IP or
    CIDR ("'198.51.10' is not a valid IPv4 or IPv6 address at line 2 of file
    ..."), so this is the property that decides whether the file is safe to
    record as a rollback target. Pure Python over a small file - deliberately
    not another `haproxy -c`, which is the cost this check exists to avoid.
    """
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                ipaddress.ip_network(line.split()[0], strict=False)
    except (OSError, ValueError, IndexError):
        return False
    return True


def _promote_blocked_ips_map_to_backup():
    """Keep blocked_ips.map.backup in step with the map just written.

    The /api/blocked-ips routes call update_blocked_ips_map() OUTSIDE
    generate_config(): the map write IS the whole change there, published
    against a config HAProxy is already running. Without promoting it, the live
    map drifts from its backup, create_backup() misses its fast path on the
    NEXT config change, and an edge that blocks IPs automatically (this fleet
    does) pays an extra `haproxy -c` on the following customer-facing domain
    add - permanently, since every block re-opens the drift.

    Guarded twice:
      * a config backup set must already exist - never fabricate a rollback
        target out of nothing (see restore_backup()); and
      * the map must be well-formed, so promoting it cannot leave a "rollback
        target" HAProxy refuses to load. That would be this module's own bug
        on a different file.
    When either fails we leave the older backup map alone and the next
    create_backup() takes the slow, `haproxy -c`-validated path - i.e. the
    behaviour before this function existed. Nothing here can lose data.

    Note the map is promoted after the write rather than after the caller's
    reload: the routes only warn on a failed reload and carry on, so there is
    no reload result to gate on. A well-formed map that HAProxy has not loaded
    yet is still a loadable rollback target, which is the guarantee that
    matters.
    """
    if not os.path.exists(HAPROXY_BACKUP_PATH):
        return False
    if not _blocked_ips_map_is_wellformed(BLOCKED_IPS_MAP_PATH):
        logger.warning(
            f"Not recording {BLOCKED_IPS_MAP_PATH} as known-good: it contains "
            "an entry HAProxy cannot parse, which would make the whole "
            "configuration invalid. Keeping the previous backup map."
        )
        return False
    try:
        shutil.copy2(BLOCKED_IPS_MAP_PATH, BLOCKED_IPS_MAP_BACKUP_PATH)
        return True
    except OSError as e:
        logger.warning(f"Could not update the backup blocked IPs map: {e}")
        return False


def update_blocked_ips_map(promote_backup=True):
    """Update the blocked IPs map file from database.

    promote_backup=False is for callers that are in the middle of an
    unvalidated configuration change - generate_config() has already taken the
    rollback snapshot by the time it gets here, so refreshing the backup map
    would overwrite the very bytes rollback needs.
    """
    try:
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT ip_address FROM blocked_ips ORDER BY ip_address')
            blocked_ips = valid_blocked_entries(row[0] for row in cursor.fetchall())

        # Write map file in HAProxy map format: <key> <value>
        # For IP blocking, we use: <ip_or_cidr> 1
        # This allows map_ip() to work with both single IPs and CIDR ranges
        os.makedirs(os.path.dirname(BLOCKED_IPS_MAP_PATH), exist_ok=True)
        # Atomically, for the same reason haproxy.cfg is: `haproxy -c` LOADS
        # this file (hap_listener.tpl matches on
        # map_ip(/etc/haproxy/blocked_ips.map,0)), and a half-written final
        # line is a FATAL config error rather than one dropped entry - verified
        # against HAProxy 2.8. A truncated map is therefore exactly the failure
        # this module's backup ordering exists to prevent, on a different file.
        write_config_atomically(
            BLOCKED_IPS_MAP_PATH,
            blocked_ips_map_content(blocked_ips)
        )

        if promote_backup:
            _promote_blocked_ips_map_to_backup()

        logger.info(f"Updated blocked IPs map file with {len(blocked_ips)} IPs")
        return True
    except Exception as e:
        logger.error(f"Failed to update blocked IPs map: {e}")
        return False

# ---------------------------------------------------------------------------
# Runtime map fast path (blocked IPs)
#
# WHAT WAS WRONG, AND WHY NOBODY NOTICED FOR ITS ENTIRE EXISTENCE
# ---------------------------------------------------------------
# add_ip_to_runtime_map()/remove_ip_from_runtime_map() sent
# `add map #0 <ip> 1` / `del map #0 <ip>` to /tmp/haproxy-cli and returned True
# whenever socat exited 0. Two independent defects, three silences:
#
#   1. NO `@1` PREFIX. /tmp/haproxy-cli is HAProxy's MASTER CLI socket. Map
#      commands are worker commands. The master answers
#      `Unknown command: 'add', but maybe one of the following ones is a better
#      match: ...` -- and socat still exits 0, so `result.returncode == 0` was
#      true and the function logged "Added IP x to runtime map".
#   2. `#0` IS NOT A VALID MAP ID. Ids are assigned at config-parse time and
#      move whenever the config is regenerated; on whp01 blocked_ips.map is
#      id 37 and trusted_ips.map is 10. There is no id 0. Hardcoding ANY number
#      is wrong -- reference the map by its FILE PATH, which is stable because
#      it is what haproxy.cfg names in `map_ip(/etc/haproxy/blocked_ips.map,0)`.
#   3. `add map #0 ...` fails SILENTLY EVEN WITH `@1`. Captured on HAProxy
#      3.0.11: `@1 add map #0 192.0.2.88 1` returns an EMPTY body, exit 0, and
#      adds nothing to any map -- while `@1 del map #0 <ip>` and
#      `@1 show map #0` both answer `Unknown map identifier.`. So a
#      response-body check alone cannot catch defect 2 on the add path. That is
#      why every mutation here is READ BACK with `get map` instead of trusting
#      either the exit status or the (empty) reply.
#
# The blocking itself never depended on this: update_blocked_ips_map() rewrites
# /etc/haproxy/blocked_ips.map and the callers reload HAProxy, which re-reads
# the file. The FILE IS AUTHORITATIVE; this is only the no-reload fast path.
# Every function below therefore returns a bool the caller can report, and
# never raises into a request handler -- a runtime-map failure must degrade to
# "enforced on reload", not to "not blocked" and not to a 500.
#
# scripts/test-runtime-map-contract.py holds the command strings and the
# classification of every captured response to these rules.
# ---------------------------------------------------------------------------

# The value every blocked_ips.map entry must carry. haproxy.cfg matches with
# `map_ip(/etc/haproxy/blocked_ips.map,0) -m int gt 0`, so a keyed entry with
# no value evaluates to 0 and is NOT blocked. Runtime map and file must agree.
BLOCKED_IPS_MAP_VALUE = '1'

_GET_MAP_FOUND_RE = re.compile(r'\bfound=(yes|no)\b')
_GET_MAP_VALUE_RE = re.compile(r'\bvalue="([^"]*)"')


def runtime_map_lookup(map_path, key):
    """(found, value) for one key in a runtime map, or raise HaproxyCliError.

    Reads back what `add map`/`del map` actually did. `get map` answers
    `type=ip, case=sensitive, found=yes, idx=tree, key="1.2.3.4", value="1",
    type="str"` or `type=ip, case=sensitive, found=no`; an unusable map
    reference answers `Unknown map identifier.`, which haproxy_cli() rejects.
    """
    out = haproxy_cli('get map %s %s' % (map_path, key), worker=True)
    match = _GET_MAP_FOUND_RE.search(out)
    if not match:
        raise HaproxyCliError(
            'unparseable `get map %s %s` response (no found=yes/no): %r'
            % (map_path, key, out.strip()[:200]))
    if match.group(1) == 'no':
        return (False, None)
    value = _GET_MAP_VALUE_RE.search(out)
    return (True, value.group(1) if value else None)


def runtime_map_keys(map_path):
    """The set of keys currently in a runtime map, or raise HaproxyCliError.

    `show map <file>` emits `<0x-pointer> <key> <value>` per line. An empty map
    legitimately emits nothing, which is why this does not go through the
    non-empty check.
    """
    try:
        out = haproxy_cli('show map %s' % map_path, worker=True)
    except HaproxyCliError as e:
        # An empty map is a real, distinguishable state -- not a rejection.
        # On the master socket the `@1` form answers '' and the bare fallback
        # is then rejected by the master, so ANY empty answer means empty
        # (a timeout carries no responses at all and still raises).
        if '' in e.responses:
            return set()
        raise
    keys = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith('0x'):
            keys.add(parts[1])
    return keys


def add_ip_to_runtime_map(ip_address, verify=True, stop_on_timeout=False):
    """Add IP to the running HAProxy's blocked map without a reload.

    Returns True only when the entry is verifiably present with the value the
    config matches on. stop_on_timeout=True re-raises HaproxyCliTimeout (for
    loops over many IPs, which must stop at the first one). False means the FILE + reload path is what will enforce
    this block -- which it does regardless; see the section comment above.
    """
    try:
        ip_address = clean_ip_or_cidr(ip_address)
        haproxy_cli(
            'add map %s %s %s' % (BLOCKED_IPS_MAP_PATH, ip_address, BLOCKED_IPS_MAP_VALUE),
            worker=True, expect_empty=True)
        if verify:
            found, value = runtime_map_lookup(BLOCKED_IPS_MAP_PATH, ip_address)
            if not found:
                raise HaproxyCliError(
                    '`add map` was accepted but %s is not in %s afterwards -- '
                    'the command did nothing (this is exactly how `#0` failed)'
                    % (ip_address, BLOCKED_IPS_MAP_PATH))
            if value != BLOCKED_IPS_MAP_VALUE:
                raise HaproxyCliError(
                    '%s is in %s with value %r, not %r -- haproxy.cfg matches '
                    'with `-m int gt 0`, so this entry does NOT block'
                    % (ip_address, BLOCKED_IPS_MAP_PATH, value, BLOCKED_IPS_MAP_VALUE))
        logger.info(f"Added IP {ip_address} to runtime map (verified={verify})")
        return True
    except HaproxyCliError as e:
        if stop_on_timeout and isinstance(e, HaproxyCliTimeout):
            raise  # the caller's loop stops here instead of waiting N times
        logger.warning(
            "Runtime map fast path FAILED for %s: %s. The block is NOT lost -- "
            "%s was rewritten and HAProxy re-reads it on reload -- but it does "
            "not take effect until that reload completes.",
            ip_address, e, BLOCKED_IPS_MAP_PATH)
        return False
    except Exception as e:
        logger.error(f"Error adding IP {ip_address} to runtime map: {e}")
        return False


MAP_DUPLICATE_LIMIT = 100


def remove_ip_from_runtime_map(ip_address, verify=True, stop_on_timeout=False):
    """Remove IP from the running HAProxy's blocked map without a reload.

    Returns True only when the key is verifiably gone. `Key not found.` means
    the runtime map never had it, which is the requested end state, so that is
    a success -- but it is logged, because it also means the runtime map and
    the file had drifted apart.
    """
    try:
        ip_address = clean_ip_or_cidr(ip_address)
        # HAProxy 3.3+ deletes ONE entry per `del map`, and `add map` keeps
        # duplicates: repeat until the key is gone (bounded).
        for attempt in range(MAP_DUPLICATE_LIMIT):
            try:
                haproxy_cli('del map %s %s' % (BLOCKED_IPS_MAP_PATH, ip_address),
                            worker=True, expect_empty=True)
            except HaproxyCliError as e:
                if not any(body.startswith('Key not found') for body in e.responses):
                    raise
                if attempt == 0:
                    logger.info(
                        "Runtime map had no entry for %s to remove (`Key not found.`); "
                        "the file and the runtime map had drifted", ip_address)
                break
        if verify:
            found, _ = runtime_map_lookup(BLOCKED_IPS_MAP_PATH, ip_address)
            if found:
                raise HaproxyCliError(
                    '`del map` was accepted but %s is STILL in %s'
                    % (ip_address, BLOCKED_IPS_MAP_PATH))
        logger.info(f"Removed IP {ip_address} from runtime map (verified={verify})")
        return True
    except HaproxyCliError as e:
        if stop_on_timeout and isinstance(e, HaproxyCliTimeout):
            raise  # the caller's loop stops here instead of waiting N times
        logger.warning(
            "Runtime map fast path FAILED for %s: %s. The unblock is NOT lost -- "
            "%s was rewritten and HAProxy re-reads it on reload -- but the IP "
            "stays blocked until that reload completes.",
            ip_address, e, BLOCKED_IPS_MAP_PATH)
        return False
    except Exception as e:
        logger.error(f"Error removing IP {ip_address} from runtime map: {e}")
        return False

# ---------------------------------------------------------------------------
# WAF learn sessions (HAPROXY_WAF_LEARN, off by default)
#
# For at most one hour, one enrolled browser on one hostname is not stopped by
# the WAF's anomaly score. HAProxy decides that by itself (hap_listener.tpl):
# it looks up "<host>|<address>|<sha256 of the cookie>" in waf_learn.map and
# compares the expiry in the value with its own clock, so a session ends on
# time with this process stopped. This part only adds and removes map entries
# and keeps the session list.
#
# The link token and the cookie are never stored or logged, only their hashes.
# The cookie hash is part of the map key, and a HaproxyCliError message quotes
# the command: never log or return one from here (_waf_learn_cli).
# ---------------------------------------------------------------------------
WAF_LEARN_MAX_SECONDS = 3600
WAF_LEARN_LINK_SECONDS = 600
# How long an ended session stays listed.
WAF_LEARN_KEEP_ENDED = 86400
WAF_LEARN_RELOAD_WAIT = 10
# Forwarding headers an untrusted peer may have sent (hap_listener.tpl).
WAF_LEARN_CDN_HEADERS = ('CF-Connecting-IP', 'X-Forwarded-For', 'X-Real-IP',
                         'Forwarded', 'Via', 'CDN-Loop', 'True-Client-IP')
_WAF_LEARN_ID_RE = re.compile(r'wl_[a-z2-7]{26}')
_WAF_LEARN_HASH_RE = re.compile(r'[0-9a-f]{64}')
_WAF_LEARN_TOKEN_RE = re.compile(r'[A-Za-z0-9_-]{43}')
_WAF_LEARN_LABEL = r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?'
_WAF_LEARN_HOST_RE = re.compile(rf'(?=.{{1,253}}\Z)(?:{_WAF_LEARN_LABEL}\.)+(?=[a-z]){_WAF_LEARN_LABEL}')
_WAF_LEARN_ROW_RE = re.compile(r'([^|\s]+)\|([0-9a-f.:]+)\|[0-9a-f]{64} ([0-9]{1,10}):(wl_[a-z2-7]{26})')


class WafLearnError(ConfigError):
    """The change could not be completed; nothing passes that did not before."""
    status = 503


def waf_learn_enabled():
    raw = os.environ.get('HAPROXY_WAF_LEARN', '').strip().lower()
    return raw in ('1', 'true', 'yes', 'on') and bool(os.environ.get('HAPROXY_CORAZA_SPOE_BACKEND'))


def waf_learn_map_ready():
    """The map's path for the listener template, or None: render no learn rules.

    HAProxy refuses a configuration that names a missing map.
    """
    if not waf_learn_enabled():
        return None
    try:
        os.close(os.open(WAF_LEARN_MAP_PATH, os.O_RDONLY | os.O_CREAT, 0o600))
    except OSError as e:
        logger.error("WAF learn: cannot create %s (%s), learn rules are left out",
                     WAF_LEARN_MAP_PATH, e.strerror)
        return None
    return WAF_LEARN_MAP_PATH


def waf_learn_host(value):
    """Lower case, without port and trailing dot; None if it is not a hostname."""
    if not isinstance(value, str):
        return None
    host = re.sub(r':[0-9]{1,5}\Z', '', value.lower()).removesuffix('.')
    return host if _WAF_LEARN_HOST_RE.fullmatch(host) else None


def waf_learn_address(value):
    """The address as HAProxy writes it in the map key: an IPv4 address (an
    IPv4-mapped one too), or the /64 of an IPv6 address. None if invalid."""
    if not isinstance(value, str) or '%' in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return socket.inet_ntop(socket.AF_INET6, address.packed[:8] + bytes(8))
    return str(address)


def _waf_learn_sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _waf_learn_valid(s, now):
    try:
        return bool(
            _WAF_LEARN_ID_RE.fullmatch(s['id']) and _WAF_LEARN_HASH_RE.fullmatch(s['link_hash'])
            and waf_learn_host(s['host']) == s['host']
            and all(type(s[k]) is int for k in ('created', 'link_expires', 'expires'))
            and s['expires'] <= now + WAF_LEARN_MAX_SECONDS
            and (s['state'] == 'pending'
                 or s['state'] == 'enrolled' and waf_learn_address(s['address']) == s['address']
                 or s['state'] == 'ended' and isinstance(s['end_reason'], str)))
    except (TypeError, KeyError):
        return False


def _waf_learn_load(now):
    """{id: session}, each in its state at `now`. An unusable file is no sessions."""
    try:
        with open(WAF_LEARN_SESSIONS_PATH) as fh:
            stored = json.load(fh)['sessions']
        sessions = {s['id']: s for s in stored if _waf_learn_valid(s, now)}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as e:
        logger.error("WAF learn: %s is unusable (%s), no sessions",
                     WAF_LEARN_SESSIONS_PATH, type(e).__name__)
        return {}
    for s in sessions.values():
        if s['state'] != 'ended':
            if s['expires'] <= now:
                s.update(state='ended', end_reason='expired')
            elif s['state'] == 'pending' and s['link_expires'] <= now:
                s.update(state='ended', end_reason='link_expired')
    return sessions


def _waf_learn_save(sessions, now):
    keep = [s for s in sessions.values()
            if s['state'] != 'ended' or s['expires'] > now - WAF_LEARN_KEEP_ENDED]
    write_config_atomically(WAF_LEARN_SESSIONS_PATH,
                            json.dumps({'version': 1, 'sessions': keep}, indent=1) + '\n', mode=0o600)


def _waf_learn_rows(now):
    """The usable lines of the map file."""
    try:
        with open(WAF_LEARN_MAP_PATH, errors='replace') as fh:
            lines = fh.read().split('\n')
    except FileNotFoundError:
        return []
    rows = []
    for line in dict.fromkeys(lines):
        match = _WAF_LEARN_ROW_RE.fullmatch(line)
        if match and 0 < int(match.group(3)) - now <= WAF_LEARN_MAX_SECONDS:
            rows.append(line)
    return rows


def _waf_learn_write_map(rows):
    """Replace the map file. Under the reload lock, so that no worker that has
    already read the old file can become the running one afterwards."""
    try:
        with _reload_lock(WAF_LEARN_RELOAD_WAIT):
            write_config_atomically(WAF_LEARN_MAP_PATH, ''.join(r + '\n' for r in rows), mode=0o600)
    except TimeoutError:
        raise WafLearnError('a reload of HAProxy is still running, try again') from None


def _waf_learn_cli(command, **kw):
    """haproxy_cli() whose errors do not carry the command (see above)."""
    try:
        return haproxy_cli(f'{command[0]} map {WAF_LEARN_MAP_PATH} {" ".join(command[1:])}'.rstrip(),
                           worker=True, **kw)
    except HaproxyCliError as e:
        error = WafLearnError('HAProxy did not confirm the change')
        error.responses = e.responses
    raise error


def _waf_learn_runtime():
    """[(key, value)] in the running HAProxy. None: its configuration has no
    such map, so there are no learn rules in it either."""
    try:
        out = _waf_learn_cli(['show'])
    except WafLearnError as e:
        if '' in e.responses:       # an empty map, see runtime_map_keys()
            return []
        if any(r.startswith('Unknown map identifier') for r in e.responses):
            return None
        raise
    return [tuple(parts[1:3]) for parts in map(str.split, out.splitlines())
            if len(parts) == 3 and parts[0].startswith('0x')]


def _waf_learn_runtime_remove(session_id):
    """Remove the session from the running HAProxy; raises unless it is gone."""
    def keys():
        return [k for k, v in _waf_learn_runtime() or [] if v.endswith(':' + session_id)]
    # One `del map` per listed entry: see remove_ip_from_runtime_map().
    for key in keys()[:MAP_DUPLICATE_LIMIT]:
        try:
            _waf_learn_cli(['del', key], expect_empty=True)
        except WafLearnError as e:
            if not any(r.startswith('Key not found') for r in e.responses):
                raise
    if keys():
        raise WafLearnError('HAProxy did not confirm the change')


def waf_learn_create(data):
    """Store a session from the API's fields; ValueError, or ConfigError."""
    now = int(time.time())
    if not isinstance(data, dict) or set(data) != {'id', 'host', 'link_hash', 'link_expires', 'expires'}:
        raise ValueError('expected exactly id, host, link_hash, link_expires, expires')
    host = waf_learn_host(data['host'])
    if not (isinstance(data['id'], str) and _WAF_LEARN_ID_RE.fullmatch(data['id'])):
        raise ValueError('bad id')
    if host is None:
        raise ValueError('bad host')
    if not (isinstance(data['link_hash'], str) and _WAF_LEARN_HASH_RE.fullmatch(data['link_hash'])):
        raise ValueError('bad link_hash')
    if type(data['expires']) is not int or not now < data['expires'] <= now + WAF_LEARN_MAX_SECONDS:
        raise ValueError(f'expires must be a time within {WAF_LEARN_MAX_SECONDS} seconds from now')
    if (type(data['link_expires']) is not int or data['link_expires'] > data['expires']
            or not now < data['link_expires'] <= now + WAF_LEARN_LINK_SECONDS):
        raise ValueError(f'link_expires must be a time within {WAF_LEARN_LINK_SECONDS} seconds '
                         'from now, and not after expires')
    session = {'id': data['id'], 'host': host, 'link_hash': data['link_hash'], 'state': 'pending',
               'created': now, 'link_expires': data['link_expires'], 'expires': data['expires']}
    with config_lock():
        sessions = _waf_learn_load(now)
        if session['id'] in sessions:
            raise FileExistsError('this id exists already')
        if any(s['host'] == host and s['state'] != 'ended' for s in sessions.values()):
            raise FileExistsError('this host has a live session')
        sessions[session['id']] = session
        _waf_learn_save(sessions, now)
    logger.info("WAF learn: session %s created for %s", session['id'], host)
    return session


def waf_learn_enrol(host, token, address, cdn_headers):
    """Use the link: (cookie, expires), or None if it is not valid here and now.

    With cdn_headers (the browser came through a CDN this edge does not trust,
    so `address` is the CDN's) the session is ended instead. ConfigError: it
    could not be done, and the link can be used again.
    """
    host = waf_learn_host(host)
    if not waf_learn_enabled() or host is None or not (
            isinstance(token, str) and _WAF_LEARN_TOKEN_RE.fullmatch(token)):
        return None
    digest = _waf_learn_sha(token)

    def find(sessions):
        return next((s for s in sessions.values() if s['state'] == 'pending' and s['host'] == host
                     and hmac.compare_digest(s['link_hash'], digest)), None)

    # Anyone can call this: without a valid token, take no lock.
    if find(_waf_learn_load(int(time.time()))) is None:
        return None
    with config_lock():
        now = int(time.time())
        sessions = _waf_learn_load(now)
        session = find(sessions)
        if session is None:
            return None
        if cdn_headers:
            session.update(state='ended', end_reason='cdn',
                           cdn_headers=[h for h in WAF_LEARN_CDN_HEADERS if h in cdn_headers])
            _waf_learn_save(sessions, now)
            logger.info("WAF learn: session %s ended, %s is behind a CDN this edge does not trust",
                        session['id'], host)
            return None
        address = waf_learn_address(address)
        if address is None:
            return None
        cookie = secrets.token_urlsafe(32)
        key = f'{host}|{address}|{_waf_learn_sha(cookie)}'
        value = f"{session['expires']}:{session['id']}"
        try:
            rows = _waf_learn_rows(now)
            _waf_learn_write_map(rows + [f'{key} {value}'])
        except OSError:
            raise WafLearnError('the session could not be stored') from None
        try:
            _waf_learn_cli(['add', key, value], expect_empty=True)
            if (key, value) not in (_waf_learn_runtime() or []):
                raise WafLearnError('HAProxy did not confirm the change')
            session.update(state='enrolled', enrolled_at=now, address=address)
            _waf_learn_save(sessions, now)
        except (ConfigError, OSError) as e:
            why = type(e).__name__
            # Nobody has the cookie, so what cannot be undone lets nobody pass.
            for undo in (lambda: _waf_learn_write_map(rows),
                         lambda: _waf_learn_runtime_remove(session['id'])):
                try:
                    undo()
                except (ConfigError, OSError):
                    logger.warning("WAF learn: an unused entry of session %s is left until it "
                                   "expires", session['id'])
            logger.error("WAF learn: session %s could not be enrolled (%s)", session['id'], why)
            error = e if isinstance(e, ConfigError) else WafLearnError('the session could not be stored')
        else:
            logger.info("WAF learn: session %s enrolled for %s from %s", session['id'], host, address)
            return cookie, session['expires']
    raise error


def waf_learn_end(session_id, reason):
    """End a session. True only once the running HAProxy has no entry for it."""
    if not _WAF_LEARN_ID_RE.fullmatch(session_id):
        return True
    with config_lock():
        now = int(time.time())
        sessions = _waf_learn_load(now)
        session = sessions.get(session_id, {})
        done = True
        try:
            # An unused link is dead from here on, whatever HAProxy answers.
            if session.get('state') == 'pending':
                session.update(state='ended', end_reason=reason)
                _waf_learn_save(sessions, now)
            rows = _waf_learn_rows(now)
            keep = [r for r in rows if not r.endswith(':' + session_id)]
            if keep != rows:
                _waf_learn_write_map(keep)
        except (ConfigError, OSError) as e:
            logger.error("WAF learn: session %s is still on disk (%s)", session_id, type(e).__name__)
            done = False
        try:
            _waf_learn_runtime_remove(session_id)
            if done and session.get('state') == 'enrolled':
                session.update(state='ended', end_reason=reason)
                _waf_learn_save(sessions, now)
        except (ConfigError, OSError) as e:
            logger.error("WAF learn: session %s could not be ended (%s)", session_id, type(e).__name__)
            done = False
    if done:
        logger.info("WAF learn: session %s ended (%s)", session_id, session.get('end_reason', 'not known'))
    return done


def waf_learn_startup():
    """Before HAProxy starts: keep only the map lines of live sessions."""
    if not waf_learn_enabled():
        return
    try:
        with config_lock(required=False):
            now = int(time.time())
            sessions = _waf_learn_load(now)
            live = {(s['host'], s['address'], str(s['expires']), s['id'])
                    for s in sessions.values() if s['state'] == 'enrolled'}
            _waf_learn_write_map([r for r in _waf_learn_rows(now)
                                  if _WAF_LEARN_ROW_RE.fullmatch(r).groups() in live])
            _waf_learn_save(sessions, now)
    except (ConfigError, OSError) as e:
        # HAProxy still checks every expiry itself.
        logger.error("WAF learn: could not clean up the sessions (%s)", type(e).__name__)


def _waf_learn_api(f):
    """404 when off (like an image without it), else the API key as usual."""
    authenticated = require_api_key(f)

    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if not waf_learn_enabled():
            abort(404)
        try:
            return authenticated(*args, **kwargs)
        except ConfigError as e:
            return jsonify({'status': 'error', 'message': str(e)}), e.status
        except OSError as e:
            logger.error("WAF learn: %s: %s", f.__name__, type(e).__name__)
            return jsonify({'status': 'error', 'message': 'the sessions could not be stored'}), 500
    return decorated_function


def _waf_learn_public(session):
    return {k: v for k, v in session.items() if k != 'link_hash'}


@app.route('/api/waf-learn/status', methods=['GET'])
@_waf_learn_api
def waf_learn_status():
    try:
        rendered = _waf_learn_runtime() is not None
    except WafLearnError:
        rendered = False
    return jsonify({'enabled': True, 'rendered': rendered, 'now': int(time.time()),
                    'max_seconds': WAF_LEARN_MAX_SECONDS})


@app.route('/api/waf-learn/sessions', methods=['GET'])
@_waf_learn_api
def waf_learn_sessions():
    return jsonify([_waf_learn_public(s) for s in _waf_learn_load(int(time.time())).values()])


@app.route('/api/waf-learn/sessions', methods=['POST'])
@_waf_learn_api
def waf_learn_sessions_create():
    try:
        return jsonify(_waf_learn_public(waf_learn_create(request.get_json(silent=True)))), 201
    except ValueError as e:
        return jsonify({'status': 'error', 'message': str(e)}), 400
    except FileExistsError as e:
        return jsonify({'status': 'error', 'message': str(e)}), 409


@app.route('/api/waf-learn/sessions/<session_id>', methods=['GET'])
@_waf_learn_api
def waf_learn_session(session_id):
    session = _waf_learn_load(int(time.time())).get(session_id)
    if session is None:
        return jsonify({'status': 'error', 'message': 'unknown session'}), 404
    return jsonify(_waf_learn_public(session))


@app.route('/api/waf-learn/sessions/<session_id>', methods=['DELETE'])
@_waf_learn_api
def waf_learn_session_delete(session_id):
    if waf_learn_end(session_id, 'deleted'):
        return jsonify({'ended': True})
    return jsonify({'status': 'error', 'message': 'HAProxy did not confirm that the session has '
                                                  'ended, try again'}), 503


# The page below is the only route of this app that reads a body.
WAF_LEARN_MAX_BODY = 1024
default_app.config['MAX_CONTENT_LENGTH'] = WAF_LEARN_MAX_BODY


@default_app.route('/.well-known/whp-learn', methods=_ANY_METHOD)
def waf_learn_page():
    """Show what the link does (GET), or use it (POST of {"token": ...}).

    :8080 listens on all interfaces, also for the site containers: only HAProxy
    on this host is believed, and only on the one route where it sets
    X-WHP-Learn-Addr itself (it deletes a client's on all others).
    """
    host = waf_learn_host(request.host)
    address = request.headers.get('X-WHP-Learn-Addr')
    if not waf_learn_enabled() or request.remote_addr != '127.0.0.1' or host is None or not address:
        abort(404)
    nonce = secrets.token_urlsafe(18)
    cookie = None
    if request.method in ('GET', 'HEAD'):
        answer, code = render_template('waf_learn.html', host=host, nonce=nonce), 200
    elif request.method == 'POST':
        cdn = [h for h in request.headers.get('X-WHP-Learn-CDN', '').split(';') if h]
        token, answer, code = None, {'status': 'cdn' if cdn else 'invalid'}, 403
        # A page of another site can make a browser send a POST, but not with
        # this Origin. No length (a chunked body) means no limit: not read.
        if (request.headers.get('Origin') == 'https://' + host
                and 0 < (request.content_length or 0) <= WAF_LEARN_MAX_BODY):
            body = request.get_json(force=True, silent=True)
            token = body.get('token') if isinstance(body, dict) else None
        try:
            enrolled = waf_learn_enrol(host, token, address, cdn)
            if enrolled:
                cookie, expires = enrolled
                answer, code = {'status': 'enrolled', 'expires': expires}, 200
        except (ConfigError, OSError) as e:
            logger.error("WAF learn: enrolment for %s failed (%s)", host, type(e).__name__)
            answer, code = {'status': 'retry'}, 503
    else:
        answer, code = {'status': 'invalid'}, 405
    response = default_app.make_response((answer, code))
    response.headers.update({
        'Cache-Control': 'no-store',
        'X-Robots-Tag': 'noindex, nofollow, noarchive',
        'Referrer-Policy': 'no-referrer',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy':
            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    })
    if cookie:
        response.headers['Set-Cookie'] = (
            f'__Host-whp-learn={cookie}; Secure; HttpOnly; SameSite=Strict; Path=/; '
            f'Max-Age={max(0, expires - int(time.time()))}')
    return response


def start_haproxy():
    if not is_process_running('haproxy'):
        try:
            # First check if the config file exists and is valid
            if not os.path.exists(HAPROXY_CONFIG_PATH):
                logger.warning("HAProxy config file not found, skipping HAProxy start")
                return
            
            # Test the configuration before starting
            test_result = subprocess.run(
                ['haproxy', '-c', '-f', HAPROXY_CONFIG_PATH],
                capture_output=True,
                text=True
            )
            
            if test_result.returncode != 0:
                logger.error(f"HAProxy configuration is invalid: {test_result.stderr}")
                logger.warning("Attempting to regenerate configuration...")
                
                # Try to regenerate the configuration
                try:
                    generate_config()
                    logger.info("Configuration regenerated successfully")
                except Exception as gen_error:
                    logger.error(f"Failed to regenerate configuration: {gen_error}")
                    logger.warning("HAProxy will not start due to configuration errors")
                    log_operation('start_haproxy', False, f"Invalid config: {test_result.stderr}")
                    return
                
                # Test the configuration again
                test_result = subprocess.run(
                    ['haproxy', '-c', '-f', HAPROXY_CONFIG_PATH],
                    capture_output=True,
                    text=True
                )
                
                if test_result.returncode != 0:
                    logger.error(f"HAProxy configuration is still invalid after regeneration: {test_result.stderr}")
                    logger.warning("HAProxy will not start due to configuration errors")
                    log_operation('start_haproxy', False, f"Invalid config: {test_result.stderr}")
                    return
            
            # Configuration is valid, start HAProxy
            result = spawn_haproxy_master()
            if result.returncode == 0:
                logger.info("HAProxy started successfully")
                log_operation('start_haproxy', True, 'HAProxy started successfully')
            else:
                error_msg = f"HAProxy start command returned: {result.stdout}\nError output: {result.stderr}"
                logger.error(error_msg)
                log_operation('start_haproxy', False, error_msg)
        except subprocess.CalledProcessError as e:
            error_msg = f"Failed to start HAProxy: {e.stdout}\n{e.stderr}"
            logger.error(error_msg)
            log_operation('start_haproxy', False, error_msg)
            # Don't raise the exception - let the container continue without HAProxy
            logger.warning("Container will continue without HAProxy running")
        except Exception as e:
            error_msg = f"Unexpected error starting HAProxy: {e}"
            logger.error(error_msg)
            log_operation('start_haproxy', False, error_msg)
            logger.warning("Container will continue without HAProxy running")

def do_initial_setup():
    """One-time container-startup setup: DB schema, certbot account, fresh
    self-signed cert, config generation, and HAProxy launch. Idempotent;
    safe to re-run, but in prod it should run exactly once per container
    instance (via scripts/init.py before gunicorn workers spawn) so that
    start_haproxy() doesn't race with itself across forks.
    """
    init_db()
    # Clear any stale certbot locks left from a previous container instance
    # that didn't shut down cleanly. Safe — only removes locks that no live
    # process holds (verified via fcntl probe).
    _stale = clear_stale_certbot_locks()
    if _stale['cleared']:
        logger.info(f"Cleared stale certbot lock(s) at startup: {_stale['cleared']}")
    if _stale['held']:
        logger.warning(f"certbot lock(s) actively held at startup: {_stale['held']}")
    certbot_register()
    generate_self_signed_cert(SSL_CERTS_DIR)
    waf_learn_startup()

    # Always regenerate config before starting HAProxy to ensure compatibility
    try:
        generate_config()
        logger.info("Configuration generated successfully before startup")
    except Exception as e:
        logger.error(f"Failed to generate initial configuration: {e}")
        # Continue anyway, HAProxy will fail to start but the service will be available

    start_haproxy()
    certbot_register()


if __name__ == '__main__':
    # Direct-invocation path: `python haproxy_manager.py`. Used for local dev
    # and as a fallback. In the container this runs only when scripts/start-up.sh
    # is bypassed; production uses gunicorn after scripts/init.py.
    do_initial_setup()

    # Run both Flask apps on the werkzeug dev server. Acceptable for local
    # development but NOT production — gunicorn is the prod server, invoked
    # from scripts/start-up.sh.
    from threading import Thread
    Thread(
        target=lambda: default_app.run(host='0.0.0.0', port=8080),
        daemon=True,
    ).start()
    app.run(host='0.0.0.0', port=8000)
