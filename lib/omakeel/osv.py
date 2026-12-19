"""OSV.dev lookups for AI coding tools and MCP servers (opt-in `osv`).

Versions are read from files, never from a running program: the package.json
that sits next to each AI CLI's real binary, and the agents facts for MCP
packages. Nothing is executed. A request carries only ecosystem, package name
and version (and an advisory id for a fix lookup). Answers are cached for 24
hours. A malicious id (MAL-) is urgent; an advisory is a warning only when OSV
lists a fixed version for that package.
"""

from __future__ import annotations

import http.client
import json
import os
import re

from . import parse, state

ECOSYSTEMS = ("npm", "PyPI")
BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/"
MAX_QUERIES = 50
MAX_DETAILS = 20
MAX_RESPONSE = 1024 * 1024
MAX_MANIFEST = 256 * 1024
MAX_WALK = 8
TTL_SECONDS = 24 * 60 * 60
CACHE_FILE = "osv.json"
MAX_CACHE_ENTRIES = 500
# (npm package, the binary it installs). The binary is found on PATH and its package.json is read.
AI_CLIS = (
    ("@anthropic-ai/claude-code", "claude"),
    ("@openai/codex", "codex"),
    ("@google/gemini-cli", "gemini"),
    ("opencode-ai", "opencode"),
    ("@modelcontextprotocol/inspector", "mcp-inspector"),
)
NPM_NAME = re.compile(r"(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]{1,214}")
PYPI_NAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+~!-]{0,63}")
VULN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


def valid_target(ecosystem, name, version):
    """True for an ecosystem, package name and version OmaKeel will send to OSV."""
    if ecosystem == "npm":
        name_ok = isinstance(name, str) and NPM_NAME.fullmatch(name) is not None
    elif ecosystem == "PyPI":
        name_ok = isinstance(name, str) and PYPI_NAME.fullmatch(name) is not None
    else:
        return False
    return name_ok and isinstance(version, str) and VERSION.fullmatch(version) is not None


def _safe_path(value):
    """A local absolute path string, or None. Evidence is checked again by the model."""
    if not isinstance(value, str) or not value.startswith("/") or "\x00" in value or "\n" in value:
        return None
    return value if len(value) <= 4096 else None


def _manifest(folder):
    path = os.path.join(folder, "package.json")
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_MANIFEST:
            return None
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def installed_version(real_path, package):
    """(version, package folder) from the nearest package.json named `package`, walking up from the real file."""
    folder = os.path.dirname(real_path)
    for _ in range(MAX_WALK):
        data = _manifest(folder)
        if data and data.get("name") == package and isinstance(data.get("version"), str):
            return data["version"], folder
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    return None


def cli_targets(which, realpath=os.path.realpath):
    """(targets, unresolved count) for the AI CLIs on PATH. A binary whose version cannot be read is unresolved."""
    targets, unresolved = [], 0
    for package, binary in AI_CLIS:
        path = which(binary)
        if not path:
            continue
        found = installed_version(realpath(path), package)
        if found is None or not valid_target("npm", package, found[0]):
            unresolved += 1
            continue
        version, folder = found
        targets.append({
            "ecosystem": "npm", "name": package, "version": version, "source": "cli",
            "path": _safe_path(os.path.join(folder, "package.json")),
        })
    return targets, unresolved


def mcp_targets(agents):
    """(targets, dropped count) from facts["agents"]["packages"]. A missing key means no packages."""
    packages = agents.get("packages") if isinstance(agents, dict) else None
    targets, dropped = [], 0
    for item in packages if isinstance(packages, list) else []:
        if not isinstance(item, dict) or not valid_target(item.get("ecosystem"), item.get("name"), item.get("version")):
            dropped += 1
            continue
        targets.append({
            "ecosystem": item["ecosystem"], "name": item["name"], "version": item["version"],
            "source": "mcp", "path": _safe_path(item.get("path")),
        })
    return targets, dropped


def _key(target):
    return f"{target['ecosystem']}:{target['name']}@{target['version']}"


def _query(target):
    return {"package": {"name": target["name"], "ecosystem": target["ecosystem"]}, "version": target["version"]}


def _dicts(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def parse_batch(text, count):
    """(ids per query in order, more) from a querybatch response. Raises ParseError on any unexpected shape."""
    if not isinstance(text, str) or len(text) > MAX_RESPONSE:
        raise parse.ParseError("OSV response is larger than expected")
    data = json.loads(text)
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list) or len(results) != count:
        raise parse.ParseError("OSV batch does not match the queries")
    out, more = [], False
    for item in results:
        if not isinstance(item, dict):
            raise parse.ParseError("OSV result is not an object")
        if item.get("next_page_token"):
            more = True
        vulns = item.get("vulns", [])
        if not isinstance(vulns, list):
            raise parse.ParseError("OSV vulns is not a list")
        ids = set()
        for vuln in vulns:
            vid = vuln.get("id") if isinstance(vuln, dict) else None
            if not isinstance(vid, str) or VULN_ID.fullmatch(vid) is None:
                raise parse.ParseError("OSV id is not valid")
            ids.add(vid)
        out.append(sorted(ids))
    return out, more


def parse_vuln(text):
    """{'ecosystem:name': first fixed version} for one advisory. Raises ParseError on a bad shape."""
    if not isinstance(text, str) or len(text) > MAX_RESPONSE:
        raise parse.ParseError("OSV advisory is larger than expected")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise parse.ParseError("OSV advisory is not an object")
    if data.get("withdrawn"):
        return {}
    fixed = {}
    for affected in _dicts(data.get("affected")):
        package = affected.get("package") if isinstance(affected.get("package"), dict) else {}
        ecosystem, name = package.get("ecosystem"), package.get("name")
        if not isinstance(ecosystem, str) or not isinstance(name, str):
            continue
        for ranges in _dicts(affected.get("ranges")):
            for event in _dicts(ranges.get("events")):
                version = event.get("fixed")
                if isinstance(version, str) and VERSION.fullmatch(version):
                    fixed.setdefault(f"{ecosystem}:{name}", version)
    return fixed


def _fresh(entry, now):
    return isinstance(entry, dict) and isinstance(entry.get("fetched_at"), int) and 0 <= now - entry["fetched_at"] < TTL_SECONDS


def _fresh_query(entry, now):
    """A cached batch answer that is still within the TTL and holds only valid ids."""
    if not _fresh(entry, now) or not isinstance(entry.get("ids"), list):
        return False
    return all(isinstance(vid, str) and VULN_ID.fullmatch(vid) for vid in entry["ids"])


def _fresh_vuln(entry, now):
    """A cached advisory fix map that is still within the TTL and holds only version strings."""
    if not _fresh(entry, now) or not isinstance(entry.get("fixed"), dict):
        return False
    return all(isinstance(k, str) and isinstance(v, str) for k, v in entry["fixed"].items())


def _prune(entries, now):
    kept = {k: v for k, v in entries.items() if _fresh(v, now)}
    return dict(sorted(kept.items())[-MAX_CACHE_ENTRIES:])


def _cache(path):
    raw = state.read_json(path, None)
    raw = raw if isinstance(raw, dict) else {}
    queries = raw.get("queries") if isinstance(raw.get("queries"), dict) else {}
    vulns = raw.get("vulns") if isinstance(raw.get("vulns"), dict) else {}
    return queries, vulns


def _failed(error):
    return {"state": "failed", "error": error[:200], "complete": False, "hits": []}


def check(targets, cache_path, now, request):
    """What OSV says about each target. Returns a plain dict and never raises for a failed lookup."""
    if not targets:
        return {"state": "ok", "error": "", "complete": True, "hits": []}
    used = targets[:MAX_QUERIES]
    complete = len(targets) <= MAX_QUERIES
    queries, vulns = _cache(cache_path)
    dirty = False
    missing = [t for t in used if not _fresh_query(queries.get(_key(t)), now)]
    try:
        if missing:
            ids_per_query, more = parse_batch(request(BATCH_URL, {"queries": [_query(t) for t in missing]}), len(missing))
            complete = complete and not more
            for target, ids in zip(missing, ids_per_query):
                queries[_key(target)] = {"fetched_at": now, "ids": ids}
            dirty = True
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return _failed(str(exc) or type(exc).__name__)

    hits, seen = [], set()
    for target in used:
        for vid in queries[_key(target)]["ids"]:
            marker = (target["ecosystem"], target["name"], vid)
            if marker in seen:
                continue
            seen.add(marker)
            hits.append({
                "ecosystem": target["ecosystem"], "name": target["name"], "version": target["version"],
                "id": vid, "malicious": vid.startswith("MAL-"), "source": target["source"], "path": target["path"],
            })

    fixed_by_id, detail_failed, fetched = {}, False, 0
    for vid in sorted({h["id"] for h in hits if not h["malicious"]}):
        if _fresh_vuln(vulns.get(vid), now):
            fixed_by_id[vid] = vulns[vid]["fixed"]
            continue
        if detail_failed or fetched >= MAX_DETAILS:
            continue
        try:
            fixed = parse_vuln(request(VULN_URL + vid, None))
        except (OSError, ValueError, http.client.HTTPException):
            detail_failed = True
            continue
        fetched += 1
        fixed_by_id[vid] = fixed
        vulns[vid] = {"fetched_at": now, "fixed": fixed}
        dirty = True

    # fixed: the fixed version when OSV lists one, "" when the advisory has none for
    # this package, None when the detail could not be read this scan.
    for hit in hits:
        if hit["malicious"]:
            hit["fixed"] = None
        elif hit["id"] in fixed_by_id:
            hit["fixed"] = fixed_by_id[hit["id"]].get(f"{hit['ecosystem']}:{hit['name']}", "")
        else:
            hit["fixed"] = None
            complete = False
    if dirty:
        _write(cache_path, queries, vulns, now)
    return {"state": "ok", "error": "", "complete": complete, "hits": hits}


def _write(path, queries, vulns, now):
    try:
        state.write_json(path, {"queries": _prune(queries, now), "vulns": _prune(vulns, now)})
    except OSError:
        pass


def gather(agents, which, cache_path, now, request):
    """The osv fact for this scan: targets from disk and facts, the OSV answer, and whether every target was checked."""
    cli, unresolved = cli_targets(which)
    mcp, dropped = mcp_targets(agents)
    seen, targets = set(), []
    for target in sorted(cli + mcp, key=lambda t: (t["ecosystem"], t["name"], t["version"], t["source"])):
        if _key(target) not in seen:
            seen.add(_key(target))
            targets.append(target)
    result = check(targets, cache_path, now, request)
    if result["state"] == "ok":
        result["complete"] = result["complete"] and unresolved == 0 and dropped == 0
    result["unresolved"] = unresolved
    result["targets"] = len(targets)
    result["paths"] = sorted({t["path"] for t in targets if t["path"]})
    return result
