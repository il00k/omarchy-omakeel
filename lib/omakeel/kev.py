"""CISA Known Exploited Vulnerabilities: cached with a TTL, usable offline.

The feed is fetched at most once per TTL. If the fetch fails, the last cached
list is used and marked stale. With no cache at all, the status is
'unavailable' and no CVE is matched, so the rest of the scan still runs.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import state
from .parse import parse_kev

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TTL_SECONDS = 24 * 60 * 60


@dataclass(frozen=True)
class KevFeed:
    status: str                 # "fresh", "stale" or "unavailable"
    cves: frozenset
    fetched_at: int | None

    def as_facts(self):
        return {"status": self.status, "cves": sorted(self.cves), "fetchedAt": self.fetched_at}


def _read_cache(path):
    raw = state.read_json(path, None)
    if not isinstance(raw, dict) or not isinstance(raw.get("fetched_at"), int):
        return None
    cves = raw.get("cves")
    if not isinstance(cves, list) or not all(isinstance(c, str) for c in cves):
        return None
    return raw["fetched_at"], frozenset(cves)


def load(cache_path, now, fetch, ttl=TTL_SECONDS):
    """The KEV CVE set, from cache when fresh, else from `fetch(KEV_URL)`.

    fetch returns the feed text and raises OSError or ValueError on failure.
    """
    cached = _read_cache(cache_path)
    if cached is not None and 0 <= now - cached[0] < ttl:
        return KevFeed("fresh", cached[1], cached[0])
    try:
        cves = parse_kev(fetch(KEV_URL))
    except (OSError, ValueError):
        if cached is not None:
            return KevFeed("stale", cached[1], cached[0])
        return KevFeed("unavailable", frozenset(), None)
    try:
        state.write_json(cache_path, {"fetched_at": now, "cves": sorted(cves)})
    except OSError:
        pass
    return KevFeed("fresh", cves, now)
