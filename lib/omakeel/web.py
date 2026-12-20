"""The one HTTP path the opt-in intelligence checks use.

Only the fixed HTTPS hosts below are reachable. The first URL and every
redirect are checked the same way: https, an allowlisted host, and no user
name or password. Each request has one wall-clock budget
for connecting, redirects and reading the body, and a response size cap. A
POST sends only the JSON its caller built, and nothing here adds a key, a
token or a local path. Proxies from the environment are not used. Tests
never reach this function: they inject a fake through collect.Deps.request.
"""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_HOSTS = ("api.osv.dev", "vulnerability.circl.lu")
TIMEOUT = 15
MAX_BYTES = 1024 * 1024
MAX_REDIRECTS = 5
CHUNK_BYTES = 64 * 1024
USER_AGENT = "omakeel/1 (+https://github.com/il00k/omarchy-omakeel)"


class NotFound(ValueError):
    """The service has no record for this id (HTTP 404)."""


def check_url(url):
    """Raise ValueError unless url is https on an allowlisted host, with no userinfo."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError("URL is not valid") from None
    if parts.scheme != "https":
        raise ValueError("only https URLs are allowed")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("URL must not carry a user name or password")
    if (parts.hostname or "").lower() not in ALLOWED_HOSTS:
        raise ValueError("host is not on the OmaKeel allowlist")


class _Budget:
    """One wall-clock deadline shared by every hop and read of a request.

    A timer shuts down every socket the request opened when the deadline
    passes, so a stalled connect, handshake, header or body read ends too.
    """

    def __init__(self, timeout):
        self.deadline = time.monotonic() + timeout
        self.expired = False
        self._sockets = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(max(timeout, 0), self._expire)
        self._timer.daemon = True
        self._timer.start()

    def _expire(self):
        with self._lock:
            self.expired = True
            sockets, self._sockets = self._sockets, []
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def track(self, sock):
        if sock is None:
            return
        with self._lock:
            expired = self.expired
            if not expired:
                self._sockets.append(sock)
        if expired:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def remaining(self):
        """Seconds left. Raises TimeoutError once the budget is used up."""
        left = self.deadline - time.monotonic()
        if self.expired or left <= 0:
            raise TimeoutError("request exceeded its time budget")
        return left

    def close(self):
        self._timer.cancel()
        with self._lock:
            self._sockets = []


def _response_socket(response):
    """The socket under an HTTP response, or None if it cannot be reached."""
    try:
        return response.fp.raw._sock
    except AttributeError:
        return None


def _set_timeout(sock, seconds):
    if sock is not None:
        try:
            sock.settimeout(seconds)
        except OSError:
            pass


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to a URL that passes check_url, at most MAX_REDIRECTS times."""

    def __init__(self, budget):
        self.budget = budget
        self.hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops += 1
        if self.hops > MAX_REDIRECTS:
            raise ValueError("too many redirects")
        check_url(urllib.parse.urljoin(req.full_url, newurl))
        self.budget.remaining()
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _https_handler(budget, context):
    class Handler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            left = budget.remaining()
            req.timeout = left
            response = self.do_open(http.client.HTTPSConnection, req, context=self._context)
            sock = _response_socket(response)
            budget.track(sock)
            _set_timeout(sock, budget.remaining())
            return response

    return Handler(context=context) if context is not None else Handler()


def _read_bounded(response, budget, limit):
    """Read at most limit + 1 bytes, checking the budget before and during each chunk."""
    sock = _response_socket(response)
    read1 = getattr(response, "read1", None) or response.read
    chunks = []
    total = 0
    while total <= limit:
        _set_timeout(sock, budget.remaining())
        try:
            chunk = read1(min(CHUNK_BYTES, limit + 1 - total))
        except (OSError, http.client.HTTPException):
            budget.remaining()
            raise
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    budget.remaining()
    return b"".join(chunks)


def request_text(url, body=None, timeout=TIMEOUT, _context=None):
    """The response text for a GET (body None) or a JSON POST. Raises OSError, ValueError or NotFound."""
    check_url(url)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)
    budget = _Budget(timeout)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _CheckedRedirects(budget),
        _https_handler(budget, _context),
    )
    try:
        try:
            with opener.open(request, timeout=timeout) as response:
                final = response.geturl()
                check_url(final)
                raw = _read_bounded(response, budget, MAX_BYTES)
        except urllib.error.HTTPError as exc:
            exc.close()
            budget.remaining()
            if exc.code == 404:
                raise NotFound(url) from None
            if 300 <= exc.code < 400:
                raise ValueError("redirect was not followed") from None
            raise
        except (OSError, http.client.HTTPException):
            budget.remaining()
            raise
    finally:
        budget.close()
    if len(raw) > MAX_BYTES:
        raise ValueError("response is larger than expected")
    return raw.decode("utf-8", errors="replace")
