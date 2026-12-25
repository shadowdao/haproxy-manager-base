#!/usr/bin/env python3
"""Check and unpack the OCI tarball that the arm64 runner handed to the publish job.

    check-oci-layout.py <image.tar> <empty directory>

The tarball is UNTRUSTED: it was built on a shared host-mode runner and is read
in the job that holds the registry credentials. Only plain files with the names
an OCI layout uses are unpacked; it must hold exactly one linux/arm64 image
whose blobs all match their digests, with nothing fetched from elsewhere and no
ONBUILD triggers (they would run in whatever builds FROM the published image).

The Go programs that read these documents next (crane, the registries, Docker)
match JSON keys to fields ignoring case, Unicode folds included ("Config",
"OnBuild" spelled "ONBuild", "digest" with a long s). Rather than copy that
rule, every object they read as a structure may only hold the exactly spelled
keys below. Label, annotation, port and volume maps are data: any key.

Prints the manifest digest, and nothing else, on stdout. Anything wrong: exit 1.
"""
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile

DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
NAME = re.compile(r'oci-layout|index\.json|manifest\.json|blobs|blobs/sha256|blobs/sha256/[0-9a-f]{64}')
MANIFEST_TYPES = ('application/vnd.oci.image.manifest.v1+json',
                  'application/vnd.docker.distribution.manifest.v2+json')


class Refused(Exception):
    pass


def require(ok, why):
    if not ok:
        raise Refused(why)


# What BuildKit writes (plus optional OCI fields). Anything else is refused, so
# a new field in a BuildKit upgrade shows up here as a loud failure.
INDEX = 'schemaVersion mediaType manifests annotations'
MANIFEST = 'schemaVersion mediaType config layers annotations'
DESCRIPTOR = 'mediaType digest size annotations platform'      # no urls, no data
PLATFORM = 'architecture os os.version os.features variant'
IMAGE = 'architecture os os.version os.features variant created author config rootfs history'
RUNTIME = ('User ExposedPorts Env Entrypoint Cmd Volumes WorkingDir Labels StopSignal '
           'ArgsEscaped Healthcheck Shell OnBuild')
HEALTHCHECK = 'Test Interval Timeout StartPeriod StartInterval Retries'
ROOTFS = 'type diff_ids'
HISTORY = 'created created_by author comment empty_layer'


def fields(obj, allowed, what):
    """`obj`, checked to be an object with none but the `allowed` keys."""
    require(isinstance(obj, dict), '%s is not an object' % what)
    extra = sorted(set(obj) - set(allowed.split()))
    require(not extra, 'unexpected key in %s: %s' % (what, ascii(extra[:3])))
    return obj


def _no_duplicates(pairs):
    require(len(dict(pairs)) == len(pairs), 'repeated JSON keys')
    return dict(pairs)


def unpack(tar_path, dest):
    require(os.path.isfile(tar_path) and not os.path.islink(tar_path), 'the tarball is not a regular file')
    require(os.path.isdir(dest) and not os.listdir(dest), 'destination is not an empty directory')
    seen = set()
    with tarfile.open(tar_path, 'r:') as tar:
        for m in tar:
            require(NAME.fullmatch(m.name) is not None, 'unexpected path in the archive: %r' % m.name)
            require(m.name not in seen, 'path twice in the archive: %r' % m.name)
            seen.add(m.name)
            path = os.path.join(dest, m.name)
            if m.isdir():
                os.makedirs(path, exist_ok=True)
                continue
            require(m.isreg(), 'not a regular file (link or special): %r' % m.name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with tar.extractfile(m) as src, open(path, 'xb') as out:
                shutil.copyfileobj(src, out)


def load(path):
    with open(path, 'rb') as fh:
        return json.loads(fh.read(), object_pairs_hook=_no_duplicates)


def blob(root, desc):
    """Path of the blob a descriptor names, verified."""
    fields(desc, DESCRIPTOR, 'a descriptor')
    fields(desc.get('platform', {}), PLATFORM, 'a platform')
    digest = desc.get('digest')
    require(isinstance(digest, str) and DIGEST.fullmatch(digest) is not None, 'bad digest: %r' % digest)
    path = os.path.join(root, 'blobs', 'sha256', digest[7:])
    require(os.path.isfile(path) and not os.path.islink(path), 'missing blob %s' % digest)
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    require(h.hexdigest() == digest[7:], 'blob does not match its digest: %s' % digest)
    require(desc.get('size') == os.path.getsize(path), 'blob size mismatch: %s' % digest)
    return path


def check(root):
    manifests = fields(load(os.path.join(root, 'index.json')), INDEX, 'index.json').get('manifests')
    require(isinstance(manifests, list) and len(manifests) == 1, 'index.json must list exactly one manifest')
    top = fields(manifests[0], DESCRIPTOR, 'a descriptor')
    require(top.get('mediaType') in MANIFEST_TYPES, 'not a single image manifest: %r' % top.get('mediaType'))
    manifest = fields(load(blob(root, top)), MANIFEST, 'the manifest')
    require(manifest.get('mediaType', top['mediaType']) == top['mediaType'], 'manifest is not an image manifest')
    layers = manifest.get('layers')
    require(isinstance(layers, list) and layers, 'no layers')
    for layer in layers:
        blob(root, layer)
    config = fields(load(blob(root, manifest['config'])), IMAGE, 'the image config')
    fields(config.get('rootfs', {}), ROOTFS, 'rootfs')
    for entry in config.get('history', []):
        fields(entry, HISTORY, 'history')
    runtime = fields(config.get('config', {}), RUNTIME, 'the runtime config')
    fields(runtime.get('Healthcheck', {}), HEALTHCHECK, 'Healthcheck')
    require(config.get('architecture') == 'arm64' and config.get('os') == 'linux', 'not a linux/arm64 image')
    require(not runtime.get('OnBuild'), 'the image has ONBUILD triggers')
    return top['digest']


def main(argv):
    if len(argv) != 3:
        print('usage: check-oci-layout.py <image.tar> <empty directory>', file=sys.stderr)
        return 2
    try:
        unpack(argv[1], argv[2])
        digest = check(argv[2])
    except Exception as e:      # repr: nothing from the archive can start a new log line
        print('::error::refusing the arm64 image: %s' % repr(str(e) if isinstance(e, Refused) else e), file=sys.stderr)
        return 1
    print(digest)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
