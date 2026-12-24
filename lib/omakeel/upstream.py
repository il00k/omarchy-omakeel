"""Upstream security lists for the machine scan, with one cache and one request budget per scan.

Sources, all public and read over HTTPS through web.py on web.MACHINE_HOSTS:
  - OSV (api.osv.dev): which known issues affect a program's exact version,
    for the Linux kernel, Go and pnpm. A request carries only the program's
    name, its ecosystem and its version number, or an issue id.
  - CIRCL (vulnerability.circl.lu): a severity score for a CVE when OSV
    lists none. A request carries only the CVE id.
  - The Node.js security list (nodejs/security-wg on GitHub) and the Node.js
    release list (nodejs.org/dist/index.json), fetched whole: nothing about
    this computer is sent.

Every answer is cached for 24 hours in ~/.cache/omakeel/machine.json, so a
board refresh with a warm cache sends nothing. When a lookup fails (offline,
or a list is down or answers in a shape OmaKeel cannot read), no further
request is made this scan, and the saved answer is used if there is one, up
to 30 days old: Feeds.notice() then says "using saved results". A lookup with
neither a fresh nor a saved answer counts as unavailable, never as clean.
A scan makes at most MAX_REQUESTS requests within DEADLINE_SECONDS; the rest
wait for the next scan and the check counts as incomplete.
"""

from __future__ import annotations

import re
import time

from . import circl, osv, parse, state, versions, web

CACHE_FILE = "machine.json"
TTL_SECONDS = 24 * 60 * 60
KEEP_SECONDS = 30 * 24 * 60 * 60
MAX_CACHE_ENTRIES = 600
MAX_REQUESTS = 40
# The whole machine scan's network time. OSV can take 30 seconds or more to
# match a kernel version, and answers in pages, so the kernel lookup gets a
# longer timeout per page than the other lookups (web.TIMEOUT).
DEADLINE_SECONDS = 100
PAGE_TIMEOUT = 50
MAX_PAGES = 4
MAX_TOKEN = 2048
MAX_RESPONSE = 2 * 1024 * 1024
MAX_ADVISORIES = 2000
MAX_RELEASES = 5000
MAX_AFFECTED = 50
MAX_SUMMARY = 200

OSV_BATCH = osv.BATCH_URL
OSV_VULN = osv.VULN_URL
CIRCL_CVE = circl.URL
NODE_SECURITY = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
NODE_RELEASES = "https://nodejs.org/dist/index.json"
NODE_SEVERITIES = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
GHSA_SEVERITIES = {"CRITICAL": "Critical", "HIGH": "High", "MODERATE": "Medium", "MEDIUM": "Medium", "LOW": "Low"}
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def clean_text(value, limit=MAX_SUMMARY):
    """value with every control character and line break replaced by one space, then cut to limit."""
    if not isinstance(value, str):
        return ""
    return " ".join(CONTROL.sub(" ", value[:limit * 4]).split())[:limit]


def _cve_ids(values):
    return sorted({v for v in values if circl.is_cve_id(v)}) if isinstance(values, list) else []


# ---- Parsers. Each takes a response's text and raises parse.ParseError on any shape it does not expect.


def _load(text, what):
    if not isinstance(text, str) or len(text) > MAX_RESPONSE:
        raise parse.ParseError(f"{what} is larger than expected")
    return parse.load_json(text)


def parse_node_security(text):
    """[{cves, vulnerable, patched, severity}] from the Node.js security list.

    An entry with no valid CVE id or no range is left out. A severity other
    than critical, high, medium or low is Unknown.
    """
    data = _load(text, "Node.js security list")
    if not isinstance(data, dict):
        raise parse.ParseError("Node.js security list is not an object")
    out = []
    for entry in list(data.values())[:MAX_ADVISORIES]:
        if not isinstance(entry, dict):
            continue
        cves = _cve_ids(entry.get("cve"))
        vulnerable = entry.get("vulnerable")
        patched = entry.get("patched")
        if not cves or not isinstance(vulnerable, str) or len(vulnerable) > versions.MAX_RANGE:
            continue
        if patched is not None and (not isinstance(patched, str) or len(patched) > versions.MAX_RANGE):
            continue
        severity = entry.get("severity")
        out.append({
            "cves": cves, "vulnerable": vulnerable, "patched": patched or None,
            "severity": NODE_SEVERITIES.get(severity.lower(), "Unknown") if isinstance(severity, str) else "Unknown",
        })
    return out


def parse_node_releases(text):
    """Every Node.js release version from nodejs.org/dist/index.json, without its "v", prereleases left out."""
    data = _load(text, "Node.js release list")
    if not isinstance(data, list):
        raise parse.ParseError("Node.js release list is not a list")
    out = []
    for entry in data[:MAX_RELEASES]:
        value = entry.get("version") if isinstance(entry, dict) else None
        parsed = versions.parse(value) if isinstance(value, str) and value.startswith("v") else None
        if parsed is not None and not parsed[3]:
            out.append(versions.text(parsed))
    return out


def _compact_affected(affected, ecosystem, name):
    out = []
    for entry in affected[:MAX_AFFECTED] if isinstance(affected, list) else []:
        package = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != ecosystem or package.get("name") != name:
            continue
        ranges = []
        for item in entry.get("ranges") or []:
            if isinstance(item, dict) and item.get("type") in ("ECOSYSTEM", "SEMVER") and isinstance(item.get("events"), list):
                ranges.append({"type": item["type"], "events": item["events"][:versions.MAX_EVENTS]})
        listed = entry.get("versions")
        listed = [v for v in listed[:5000] if isinstance(v, str) and len(v) <= versions.MAX_TEXT] if isinstance(listed, list) else []
        out.append({"package": {"ecosystem": ecosystem, "name": name}, "ranges": ranges[:versions.MAX_RANGES],
                    "versions": listed})
    return out


def _score(severity):
    for item in severity if isinstance(severity, list) else []:
        if isinstance(item, dict) and item.get("type") == "CVSS_V3":
            score = versions.cvss3_score(item.get("score"))
            if score is not None:
                return score
    return None


def parse_osv_record(text, ecosystem, name):
    """One OSV record, kept to what the machine scan needs for one package.

    {id, aliases (CVE ids), summary, affected (this package's entries only),
    score (CVSS 3 base score from its vector, or None), label (a GitHub
    severity word, or None), withdrawn}.
    """
    data = _load(text, "OSV record")
    if not isinstance(data, dict) or not isinstance(data.get("id"), str) or not osv.VULN_ID.fullmatch(data["id"]):
        raise parse.ParseError("OSV record has no id")
    specific = data.get("database_specific") if isinstance(data.get("database_specific"), dict) else {}
    label = specific.get("severity")
    return {
        "id": data["id"],
        "aliases": _cve_ids(([data["id"]] if data["id"].startswith("CVE-") else []) + list(data.get("aliases") or [])),
        "summary": clean_text(data.get("summary")),
        "affected": _compact_affected(data.get("affected"), ecosystem, name),
        "score": _score(data.get("severity")),
        "label": GHSA_SEVERITIES.get(label.upper()) if isinstance(label, str) else None,
        "withdrawn": bool(data.get("withdrawn")),
    }


def parse_page(text):
    """(ids, next page token or None) from a one-query OSV batch answer. Raises ParseError on a bad shape."""
    data = _load(text, "OSV answer")
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
        raise parse.ParseError("OSV answer does not match the query")
    vulns = results[0].get("vulns", [])
    if not isinstance(vulns, list):
        raise parse.ParseError("OSV vulns is not a list")
    ids = set()
    for vuln in vulns:
        vid = vuln.get("id") if isinstance(vuln, dict) else None
        if not isinstance(vid, str) or not osv.VULN_ID.fullmatch(vid):
            raise parse.ParseError("OSV id is not valid")
        ids.add(vid)
    token = results[0].get("next_page_token")
    if token in (None, ""):
        return ids, None
    if not isinstance(token, str) or len(token) > MAX_TOKEN or not token.isascii() or not token.isprintable():
        raise parse.ParseError("OSV page token is not valid")
    return ids, token


# ---- Cached answers read back. Each one is checked again, the same way a fresh answer is.


def _clean_releases(value):
    """Saved release versions, each one checked again: a plain release version, or it is dropped."""
    if not isinstance(value, list):
        return None
    out = []
    for item in value[:MAX_RELEASES]:
        parsed = versions.parse(item) if isinstance(item, str) else None
        if parsed is not None and not parsed[3]:
            out.append(versions.text(parsed))
    return out


def _clean_node_security(value):
    if not isinstance(value, list):
        return None
    out = []
    for entry in value:
        if not isinstance(entry, dict) or not isinstance(entry.get("vulnerable"), str):
            continue
        patched = entry.get("patched")
        out.append({"cves": _cve_ids(entry.get("cves")), "vulnerable": entry["vulnerable"][:versions.MAX_RANGE],
                    "patched": patched[:versions.MAX_RANGE] if isinstance(patched, str) else None,
                    "severity": entry.get("severity") if entry.get("severity") in parse.SEVERITIES else "Unknown"})
    return out


def _clean_record(value):
    if value is None:
        return None
    if not isinstance(value, dict) or not isinstance(value.get("id"), str):
        return None
    score = value.get("score")
    return {
        "id": value["id"], "aliases": _cve_ids(value.get("aliases")), "summary": clean_text(value.get("summary")),
        "affected": value.get("affected") if isinstance(value.get("affected"), list) else [],
        "score": score if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10 else None,
        "label": value.get("label") if value.get("label") in parse.SEVERITIES else None,
        "withdrawn": value.get("withdrawn") is True,
    }


def _clean_query(value):
    if not isinstance(value, dict) or not isinstance(value.get("ids"), list):
        return None
    return {"ids": sorted({v for v in value["ids"] if isinstance(v, str) and osv.VULN_ID.fullmatch(v)}),
            "more": value.get("more") is True}


def _clean_circl(value):
    if not isinstance(value, dict):
        return None
    score = value.get("cvss")
    return {"cvss": score if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10 else None}


# ---- The cache and the budget


class Feeds:
    """One scan's view of the upstream lists: cached answers, a request budget, and what went wrong."""

    def __init__(self, cache_path, now, fetch, clock=time.monotonic, max_requests=MAX_REQUESTS):
        self.cache_path = cache_path
        self.now = now
        self.fetch = fetch
        self.clock = clock
        self.max_requests = max_requests
        self.deadline = clock() + DEADLINE_SECONDS
        raw = state.read_json_bounded(cache_path, {})
        entries = raw.get("entries") if isinstance(raw, dict) else None
        self.entries = {k: v for k, v in entries.items() if self._kept(v)} if isinstance(entries, dict) else {}
        self.requests = 0
        self.dirty = False
        self.down = False
        self.error = ""
        self.skipped = False
        self.missing = False
        self.answered = False
        self.saved_at = None

    def _kept(self, entry):
        return (isinstance(entry, dict) and isinstance(entry.get("fetched_at"), int)
                and not isinstance(entry.get("fetched_at"), bool) and 0 <= self.now - entry["fetched_at"] < KEEP_SECONDS)

    def _fresh(self, entry):
        return 0 <= self.now - entry["fetched_at"] < TTL_SECONDS

    def _timeout(self, limit):
        return max(1.0, min(limit, self.deadline - self.clock()))

    def _get(self, url, body=None, limit=web.TIMEOUT):
        return self.fetch(url, body, timeout=self._timeout(limit))

    def _may_request(self):
        if self.down:
            return False
        if self.requests >= self.max_requests or self.clock() > self.deadline:
            self.skipped = True
            return False
        return True

    def _is_fresh(self, entry):
        return entry is not None and self._fresh(entry)

    def _fail(self, exc):
        self.down = True
        self.error = clean_text(str(exc) or type(exc).__name__)

    def _store(self, cache_key, data):
        self.entries[cache_key] = {"fetched_at": self.now, "data": data}
        self.dirty = True

    def _answer(self, cache_key, clean):
        """(found, data) from the cache after any request: fresh, else saved (noted), else missing."""
        entry = self.entries.get(cache_key)
        if entry is None:
            self.missing = True
            return False, None
        self.answered = True
        if not self._fresh(entry):
            self.saved_at = entry["fetched_at"] if self.saved_at is None else min(self.saved_at, entry["fetched_at"])
        return True, clean(entry.get("data"))

    def lookup(self, cache_key, request, read, clean, whole_list=False):
        """(found, data) for one cached lookup.

        request() makes the request and returns its text; read(text) parses it.
        A fresh cached answer is used without a request. found is False only
        when there is no answer at all, fresh or saved. A 404 for one id is an
        answer: the list has nothing for it. A 404 for a whole_list (the
        Node.js lists) means the list is gone, which is a failure like any other.
        """
        if not self._is_fresh(self.entries.get(cache_key)) and self._may_request():
            self.requests += 1
            try:
                data = read(request())
            except web.NotFound as exc:
                if whole_list:
                    self._fail(exc)
                else:
                    self._store(cache_key, None)
            except (OSError, ValueError) as exc:
                self._fail(exc)
            else:
                self._store(cache_key, data)
        return self._answer(cache_key, clean)

    def complete(self):
        """True when every lookup this scan had an answer, fresh or saved."""
        return not self.missing and not self.skipped

    def notice(self):
        """'unavailable', 'stale' or None: the one quiet note a failed lookup earns."""
        if not self.down:
            return None
        return "unavailable" if self.missing else "stale"

    def save(self):
        """Write the cache when it changed: entries older than 30 days dropped, at most MAX_CACHE_ENTRIES kept."""
        if not self.dirty:
            return
        kept = sorted(self.entries.items(), key=lambda item: (item[1]["fetched_at"], item[0]))[-MAX_CACHE_ENTRIES:]
        try:
            state.write_json(self.cache_path, {"version": 1, "entries": dict(sorted(kept))})
        except OSError:
            pass

    # ---- the lookups

    def node_advisories(self):
        return self.lookup("node:security", lambda: self._get(NODE_SECURITY), parse_node_security,
                           _clean_node_security, whole_list=True)

    def node_releases(self):
        return self.lookup("node:releases", lambda: self._get(NODE_RELEASES), parse_node_releases,
                           _clean_releases, whole_list=True)

    def osv_ids(self, targets):
        """{(ecosystem, name, version): {"ids", "more"} or None} for each target.

        The targets not cached go in one batch request; each answer is then
        cached on its own. None means no answer, fresh or saved. more is True
        when OSV had more ids than one page holds, so the list is incomplete.
        """
        def cache_key(target):
            return "osv:query:{}:{}@{}".format(*target)

        wanted = [t for t in targets if not self._is_fresh(self.entries.get(cache_key(t)))]
        if wanted and self._may_request():
            self.requests += 1
            body = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in wanted]}
            try:
                ids, more = osv.parse_batch(self._get(OSV_BATCH, body), len(wanted))
            except (OSError, ValueError) as exc:
                self._fail(exc)
            else:
                for target, found in zip(wanted, ids):
                    self._store(cache_key(target), {"ids": found, "more": more})
        out = {}
        for target in targets:
            found, data = self._answer(cache_key(target), _clean_query)
            out[target] = data if found else None
        return out

    def osv_paged_ids(self, ecosystem, name, version):
        """{"ids", "more"} or None for one target, following OSV's page tokens (at most MAX_PAGES pages).

        Only a lookup that read every page it asked for is cached. more is
        True when OSV still had pages after MAX_PAGES.
        """
        cache_key = f"osv:query:{ecosystem}:{name}@{version}"
        if not self._is_fresh(self.entries.get(cache_key)):
            ids, token, pages, whole = set(), None, 0, True
            while pages < MAX_PAGES:
                if not self._may_request():
                    whole = False
                    break
                self.requests += 1
                query = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
                if token:
                    query["page_token"] = token
                try:
                    found, token = parse_page(self._get(OSV_BATCH, {"queries": [query]}, PAGE_TIMEOUT))
                except (OSError, ValueError) as exc:
                    self._fail(exc)
                    whole = False
                    break
                ids |= found
                pages += 1
                if token is None:
                    break
            if whole:
                self._store(cache_key, {"ids": sorted(ids), "more": token is not None})
        found, data = self._answer(cache_key, _clean_query)
        return data if found else None

    def osv_record(self, vid, ecosystem, name):
        if not isinstance(vid, str) or not osv.VULN_ID.fullmatch(vid):
            return False, None
        return self.lookup(f"osv:vuln:{ecosystem}:{name}:{vid}", lambda: self._get(OSV_VULN + vid),
                           lambda text: parse_osv_record(text, ecosystem, name), _clean_record)

    def circl_score(self, cve):
        if not circl.is_cve_id(cve):
            return False, None
        found, data = self.lookup(f"circl:{cve}", lambda: self._get(CIRCL_CVE + cve),
                                  lambda text: {"cvss": circl.parse_cve(text)["cvss"]}, _clean_circl)
        return found, (data or {}).get("cvss")


def severity(record, feeds, allow_circl=True):
    """(severity word, score or None, source) for one OSV record.

    Its CVSS 3 vector comes first, then a GitHub severity word, then CIRCL's
    score for its CVE id. Unknown when none of them says.
    """
    if record.get("score") is not None:
        return versions.severity_of(record["score"]), record["score"], "OSV"
    if record.get("label"):
        return record["label"], None, "OSV"
    if allow_circl:
        for cve in record.get("aliases") or []:
            found, score = feeds.circl_score(cve)
            if found and score is not None:
                return versions.severity_of(score), score, "CIRCL"
            if found:
                break
    return "Unknown", None, ""
