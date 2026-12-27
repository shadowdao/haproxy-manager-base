#!/usr/bin/env python3
"""Fail if an ELF core dump is anywhere under the given directory.

A core written during the image build carries the build environment and would
be published with its layer. Found by content, so any name or directory counts.

    check-no-core-dumps.py /
"""
import os
import stat
import sys

SKIP = ('/proc', '/sys', '/dev')


def is_core(path):
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return False
        with open(path, 'rb') as fh:
            head = fh.read(18)
    except OSError:
        return False
    if len(head) < 18 or head[:4] != b'\x7fELF':
        return False
    order = 'little' if head[5] == 1 else 'big'
    return int.from_bytes(head[16:18], order) == 4      # ET_CORE


def find(root):
    for directory, subdirs, files in os.walk(root):
        subdirs[:] = [d for d in subdirs if os.path.join(directory, d) not in SKIP]
        for name in files:
            path = os.path.join(directory, name)
            if is_core(path):
                yield path


if __name__ == '__main__':
    found = list(find(sys.argv[1] if len(sys.argv) > 1 else '/'))
    for path in found:
        print('FATAL: core dump in the image: %s' % path, file=sys.stderr)
    sys.exit(1 if found else 0)
