"""The one HTTP path the opt-in intelligence checks use.

Only the fixed HTTPS hosts below are reachable. Each request has a timeout and
a response size cap. A POST sends only the JSON its caller built, and nothing
here adds a key, a token or a local path. Tests never reach this function:
they inject a fake through collect.Deps.request.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_HOSTS = ("api.osv.dev", "vulnerability.circl.lu")
TIMEOUT = 15
MAX_BYTES = 1024 * 1024
USER_AGENT = "omakeel/1 (+https://github.com/il00k/omarchy-omakeel)"


class NotFound(ValueError):
    """The service has no record for this id (HTTP 404)."""


def request_text(url, body=None):
    """The response text for a GET (body None) or a JSON POST. Raises OSError, ValueError or NotFound."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError("host is not on the OmaKeel allowlist")
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            raw = response.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        exc.close()
        if exc.code == 404:
            raise NotFound(url) from None
        raise
    if len(raw) > MAX_BYTES:
        raise ValueError("response is larger than expected")
    return raw.decode("utf-8", errors="replace")
