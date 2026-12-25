#!/usr/bin/env python3
"""Check and unpack the OCI tarball that the arm64 runner handed to the publish job.

    check-oci-layout.py <image.tar> <empty directory>

The tarball is UNTRUSTED: it was built on a shared host-mode runner and is read
in the job that holds the registry credentials. Only plain files with the names
an OCI layout uses are unpacked; it must hold exactly one linux/arm64 image
whose blobs all match their digests, with nothing fetched from elsewhere and no
ONBUILD triggers (they would run in whatever builds FROM the published image).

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


def _no_case_duplicates(pairs):
    # the Go tools that read this next match JSON keys case-insensitively
    require(len({k.lower() for k, _ in pairs}) == len(pairs), 'ambiguous (repeated) JSON keys')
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
        return json.loads(fh.read(), object_pairs_hook=_no_case_duplicates)


def blob(root, desc):
    """Path of the blob a descriptor names, verified."""
    digest = desc.get('digest')
    require(isinstance(digest, str) and DIGEST.fullmatch(digest) is not None, 'bad digest: %r' % digest)
    require(not {k.lower() for k in desc} & {'urls', 'data'}, 'descriptor points outside the layout')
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
    manifests = load(os.path.join(root, 'index.json')).get('manifests')
    require(isinstance(manifests, list) and len(manifests) == 1, 'index.json must list exactly one manifest')
    top = manifests[0]
    require(top.get('mediaType') in MANIFEST_TYPES, 'not a single image manifest: %r' % top.get('mediaType'))
    manifest = load(blob(root, top))
    require(manifest.get('mediaType', top['mediaType']) == top['mediaType'] and 'manifests' not in manifest,
            'manifest is not an image manifest')
    layers = manifest.get('layers')
    require(isinstance(layers, list) and layers, 'no layers')
    for layer in layers:
        blob(root, layer)
    config = load(blob(root, manifest['config']))
    require(config.get('architecture') == 'arm64' and config.get('os') == 'linux', 'not a linux/arm64 image')
    runtime = {k.lower(): v for k, v in (config.get('config') or {}).items()}
    require(not runtime.get('onbuild'), 'the image has ONBUILD triggers')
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
