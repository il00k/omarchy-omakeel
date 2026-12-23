"""Newer images on Docker Hub (opt-in `docker_updates`, off by default).

For each running container that follows a Docker Hub tag (such as
nginx:latest), OmaKeel asks Docker Hub's public tag page which copy the tag
points at now, and compares it with the copy on this computer. A request
carries only the image name and tag, goes to hub.docker.com through web.py,
and never downloads an image: a tag page is not a pull, and nothing here
calls Docker. Answers are cached for 24 hours.
"""

from __future__ import annotations

import json
import re

from . import parse, state, web

URL = "https://hub.docker.com/v2/repositories/"
MAX_LOOKUPS = 20
MAX_RESPONSE = 1024 * 1024
TTL_SECONDS = 24 * 60 * 60
CACHE_FILE = "dockerhub.json"
_PART = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
KEY = re.compile(rf"{_PART}/{_PART}:[A-Za-z0-9_][A-Za-z0-9_.-]{{0,127}}")


def url_for(key):
    """The tag page for namespace/name:tag. Raises ValueError for any other shape."""
    if not isinstance(key, str) or not KEY.fullmatch(key):
        raise ValueError("not a Docker Hub image and tag")
    repo, _, tag = key.partition(":")
    return f"{URL}{repo}/tags/{tag}"


def parse_tag(text):
    """The digest a Docker Hub tag points at, or None when the page names none. Raises ParseError on a bad shape."""
    if not isinstance(text, str) or len(text) > MAX_RESPONSE:
        raise parse.ParseError("Docker Hub response is larger than expected")
    try:
        data = parse.load_json(text)
    except json.JSONDecodeError:
        raise parse.ParseError("Docker Hub response is not JSON") from None
    if not isinstance(data, dict):
        raise parse.ParseError("Docker Hub tag is not an object")
    digest = data.get("digest")
    return digest if isinstance(digest, str) and parse.IMAGE_ID.fullmatch(digest) else None


def _fresh(entry, now):
    return (isinstance(entry, dict) and isinstance(entry.get("fetched_at"), int)
            and 0 <= now - entry["fetched_at"] < TTL_SECONDS)


def _cached_digest(entry):
    digest = entry.get("digest")
    return digest if isinstance(digest, str) and parse.IMAGE_ID.fullmatch(digest) else None


def gather(keys, cache_path, now, request):
    """{'state': ok|failed, 'error', 'complete', 'latest': {key: digest or None}} for the keys given.

    complete is false when there were more keys than MAX_LOOKUPS, or a lookup
    failed. The first failure stops the rest, like every opt-in lookup.
    """
    raw = state.read_json(cache_path, None)
    entries = raw if isinstance(raw, dict) else {}
    wanted = [key for key in keys if isinstance(key, str) and KEY.fullmatch(key)]
    latest, error, changed = {}, "", False
    for key in wanted[:MAX_LOOKUPS]:
        cached = entries.get(key)
        if _fresh(cached, now):
            latest[key] = _cached_digest(cached)
            continue
        try:
            latest[key] = parse_tag(request(url_for(key), None))
        except web.NotFound:
            # A private or deleted repository has no public tag page. That proves nothing about it.
            latest[key] = None
        except (OSError, ValueError) as exc:
            error = (str(exc) or type(exc).__name__)[:200]
            break
        entries[key] = {"fetched_at": now, "digest": latest[key]}
        changed = True
    if changed:
        try:
            state.write_json(cache_path, {k: v for k, v in entries.items() if _fresh(v, now)})
        except OSError:
            pass
    return {
        "state": "failed" if error else "ok",
        "error": error,
        "complete": not error and len(wanted) <= MAX_LOOKUPS,
        "latest": latest,
    }
