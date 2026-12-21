"""CIRCL CVE enrichment (opt-in `circl`): a CVSS score, a short plain summary and the publish date.

Only CVE ids the package findings already cite are asked for, each one checked
with parse.CVE_ID before any request is made. The answer is cached for 24 hours.
Enrichment only adds a `circl` object to a cveDetails entry; it never changes
any other field, so it never wakes a snooze.
"""

from __future__ import annotations

import json
import re

from . import parse, state, web

URL = "https://vulnerability.circl.lu/api/cve/"
MAX_CVES = 10
MAX_RESPONSE = 1024 * 1024
SUMMARY_CHARS = 300
TTL_SECONDS = 24 * 60 * 60
CACHE_FILE = "circl.json"
CVSS_KEYS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")
TAG = re.compile(r"<[^>]+>")


def _strip_tags(value):
    """value with each HTML tag replaced by a space, in linear time.

    From a "<" with no ">" after it, TAG read to the end of the text, so many
    of them cost quadratic time. No tag ends after the last ">", so only the
    text up to it is searched, with the same result.
    """
    cut = value.rfind(">") + 1
    return TAG.sub(" ", value[:cut]) + value[cut:]


def is_cve_id(value):
    """True for a CVE id in the exact form parse.CVE_ID accepts, with no trailing newline or non-ASCII digits."""
    return isinstance(value, str) and value.isascii() and parse.CVE_ID.fullmatch(value) is not None


def candidates(advisories, kev_cves):
    """The valid CVE ids the package findings cite, KEV-listed first, at most MAX_CVES."""
    seen = set()
    for advisory in advisories or []:
        for cve in advisory.get("issues") or []:
            if is_cve_id(cve):
                seen.add(cve)
    listed = set(kev_cves or [])
    return sorted(seen, key=lambda cve: (cve not in listed, cve))[:MAX_CVES]


def _score(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 10:
        return None
    return float(value)


def _cvss(data):
    containers = data.get("containers") if isinstance(data.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    lists = [cna.get("metrics")] + [
        adp.get("metrics") for adp in containers.get("adp") or [] if isinstance(adp, dict)
    ]
    for key in CVSS_KEYS:
        for metrics in lists:
            for metric in metrics if isinstance(metrics, list) else []:
                block = metric.get(key) if isinstance(metric, dict) else None
                score = _score(block.get("baseScore")) if isinstance(block, dict) else None
                if score is not None:
                    return score
    impact = data.get("impact") if isinstance(data.get("impact"), dict) else {}
    for metric, block in (("baseMetricV3", "cvssV3"), ("baseMetricV2", "cvssV2")):
        holder = impact.get(metric)
        inner = holder.get(block) if isinstance(holder, dict) else None
        score = _score(inner.get("baseScore")) if isinstance(inner, dict) else None
        if score is not None:
            return score
    return None


def _summary(data):
    containers = data.get("containers") if isinstance(data.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    texts = [item for item in cna.get("descriptions") or [] if isinstance(item, dict)]
    texts.sort(key=lambda item: not str(item.get("lang", "")).lower().startswith("en"))
    value = next((item.get("value") for item in texts if isinstance(item.get("value"), str)), None)
    if value is None:
        value = data.get("summary") if isinstance(data.get("summary"), str) else data.get("description")
    if not isinstance(value, str):
        return ""
    return " ".join(_strip_tags(value).split())[:SUMMARY_CHARS]


def _published(data):
    meta = data.get("cveMetadata") if isinstance(data.get("cveMetadata"), dict) else {}
    value = meta.get("datePublished") or data.get("published")
    return value if isinstance(value, str) and 0 < len(value) <= 40 else None


def parse_cve(text):
    """{'cvss', 'summary', 'published'} from a CIRCL CVE record. Raises ParseError on a bad shape."""
    if not isinstance(text, str) or len(text) > MAX_RESPONSE:
        raise parse.ParseError("CIRCL response is larger than expected")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise parse.ParseError("CIRCL record is not an object")
    return {"cvss": _cvss(data), "summary": _summary(data), "published": _published(data)}


def _clean(value):
    """A cached record read back with the same checks as a fresh one, or None."""
    if value is None:
        return None
    if not isinstance(value, dict):
        return None
    summary = value.get("summary")
    published = value.get("published")
    return {
        "cvss": _score(value.get("cvss")),
        "summary": summary[:SUMMARY_CHARS] if isinstance(summary, str) else "",
        "published": published if isinstance(published, str) and 0 < len(published) <= 40 else None,
    }


def _fresh(entry, now):
    return isinstance(entry, dict) and isinstance(entry.get("fetched_at"), int) and 0 <= now - entry["fetched_at"] < TTL_SECONDS


def _cache(path):
    raw = state.read_json(path, None)
    return raw if isinstance(raw, dict) else {}


def gather(cves, cache_path, now, request):
    """{'state': ok|failed, 'error', 'data': {cve: {cvss, summary, published} or None}} for the ids given."""
    entries = _cache(cache_path)
    data, error, changed = {}, "", False
    for cve in cves:
        if not is_cve_id(cve):
            continue
        cached = entries.get(cve)
        if _fresh(cached, now):
            data[cve] = _clean(cached.get("data"))
            continue
        try:
            data[cve] = parse_cve(request(URL + cve, None))
        except web.NotFound:
            data[cve] = None
        except (OSError, ValueError) as exc:
            error = (str(exc) or type(exc).__name__)[:200]
            break
        entries[cve] = {"fetched_at": now, "data": data[cve]}
        changed = True
    if changed:
        try:
            state.write_json(cache_path, {k: v for k, v in entries.items() if _fresh(v, now)})
        except OSError:
            pass
    return {"state": "failed" if error else "ok", "error": error, "data": data}
