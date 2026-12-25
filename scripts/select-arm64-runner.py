#!/usr/bin/env python3
"""Decide where build-push.yaml builds linux/arm64: `native` or `emulated`.

A job aimed at an offline runner is not failed, it queues (up to Gitea's
abandoned-job timeout), so the workflow asks first. `native` ONLY when Gitea
lists an enabled, online runner carrying the label. Every doubt (no token, no
permission, timeout, odd answer) is `emulated`, and the exit status is always 0.

A busy runner counts as online: the job then waits its turn.

Env: RUNNER_STATUS_TOKEN (token of an org owner, scope read:organization),
RUNNERS_URL (the org runner list), RUNNER_LABEL (default arm64), GITHUB_OUTPUT.
"""
import json
import os
import urllib.request

URL = 'https://repo.anhonesthost.net/api/v1/orgs/cloud-hosting-platform/actions/runners'


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):      # never forward the token elsewhere
        return None


def select(env):
    """(mode, reason)"""
    token = env.get('RUNNER_STATUS_TOKEN', '').strip()
    label = env.get('RUNNER_LABEL') or 'arm64'
    if not token:
        return 'emulated', 'secret RUNNER_STATUS_TOKEN is not set'
    try:
        req = urllib.request.Request(env.get('RUNNERS_URL') or URL, headers={'Authorization': 'token ' + token})
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=20) as resp:
            runners = json.load(resp)['runners']
        for r in runners:
            if (r.get('status') == 'online' and r.get('disabled') is False
                    and label in [l.get('name') for l in r.get('labels') or []]):
                return 'native', 'runner %s is online%s' % (r.get('name'), ' (busy: the job will wait)' if r.get('busy') else '')
    except Exception as e:      # fail towards emulation, whatever went wrong
        return 'emulated', 'could not query the runners: %s: %s' % (type(e).__name__, e)
    return 'emulated', 'no enabled, online runner has the label %r' % label


def main():
    mode, reason = select(os.environ)
    print('%sarm64 build: %s (%s)' % ('' if mode == 'native' else '::warning::', mode, reason))
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a') as fh:
            fh.write('arm64=%s\n' % mode)


if __name__ == '__main__':
    main()
