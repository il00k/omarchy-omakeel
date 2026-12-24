"""Shared helpers for the OmaKeel tests: import path, fixtures, and fakes."""

from __future__ import annotations

import json
import os
import subprocess
import sys

TESTS = os.path.dirname(os.path.realpath(__file__))
LIB = os.path.join(TESTS, "..", "lib")
if LIB not in sys.path:
    sys.path.insert(0, os.path.realpath(LIB))


def fixture(name):
    with open(os.path.join(TESTS, "fixtures", name), "r", encoding="utf-8") as handle:
        return handle.read()


class FakeRun:
    """Stands in for run_command. Routes each argv to a canned (code, stdout, stderr).

    A value that is an exception class or instance is raised instead, which
    lets a test model a missing binary or a timeout. A plain function is
    called with argv, for a fake that answers from its arguments.
    """

    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        # The cwd and env each call got, in the same order as calls.
        self.options = []

    def __call__(self, argv, timeout, **options):
        self.calls.append(list(argv))
        self.options.append(options)
        key = " ".join(argv[:2])
        if key not in self.routes:
            key = argv[0]
        outcome = self.routes.get(key, (0, "", ""))
        if isinstance(outcome, BaseException):
            raise outcome
        if isinstance(outcome, type) and issubclass(outcome, BaseException):
            raise outcome(argv[0])
        if callable(outcome):
            return outcome(argv)
        return outcome


class QuietFeeds:
    """Stands in for collect.fetch_machine: every upstream list answers, and none lists anything.

    Scan tests pass it as collect.Deps(machine=...) so the machine scan never
    reaches the network. urls records each request.
    """

    def __init__(self):
        self.urls = []

    def __call__(self, url, body=None, timeout=None):
        from omakeel import upstream, web

        self.urls.append(url)
        if url == upstream.OSV_BATCH:
            return json.dumps({"results": [{} for _ in body["queries"]]})
        if url == upstream.NODE_SECURITY:
            return "{}"
        if url == upstream.NODE_RELEASES:
            return "[]"
        raise web.NotFound(url)


def no_tools(name):
    """Stands in for shutil.which on a machine with no developer tools on PATH."""
    return None


MISSING = FileNotFoundError
TIMED_OUT = subprocess.TimeoutExpired


def facts(**overrides):
    """A complete, quiet facts dict. Override only what a test is about."""
    base = {
        "config": {"host_cves": True, "kernel": True, "exposure": True},
        "arch_audit": {"state": "ok", "advisories": [], "error": ""},
        "installed": {},
        "loaded": [],
        "kev": {"status": "fresh", "cves": [], "fetchedAt": 1000},
        "kernel": {"running": "6.9.2-arch1-1", "newest": None},
        "firewall": {"state": "active", "policy": "DROP"},
        "listeners": [],
        "docker": [],
    }
    base.update(overrides)
    return base


def advisory(package, severity, cves, fixed=None, status="Vulnerable", name="ASA-TEST"):
    return {
        "name": name,
        "packages": [package],
        "status": status,
        "severity": severity,
        "fixed": fixed,
        "issues": list(cves),
    }


def listener(address, port, proto="tcp", process=""):
    return {"proto": proto, "address": address, "port": port, "process": process, "pid": None}


def find(document_or_findings, finding_id):
    findings = document_or_findings["findings"] if isinstance(document_or_findings, dict) else document_or_findings
    matches = [f for f in findings if f["id"] == finding_id]
    if len(matches) != 1:
        raise AssertionError(f"expected exactly one finding {finding_id}, got {len(matches)}")
    return matches[0]
