"""The one HTTP path OmaKeel uses: the CISA KEV feed and the opt-in intelligence checks.

Only the fixed HTTPS hosts below are reachable, on port 443. Each caller has
its own host list, so the intelligence checks cannot reach the KEV host and
the KEV fetch cannot reach the intelligence hosts. The first URL and every
redirect are checked the same way: https, a host on the caller's list, port
443 or none given, and no user name or password. Each request has one wall-clock budget that covers the
name lookup, connecting, the TLS handshake, the response headers, every
redirect and the body. Every response, a redirect's included, is read under
the same size cap. A POST sends only the JSON its caller built, and nothing
here adds a key, a token or a local path. Proxies from the environment are
not used. Scan tests never reach this function: they inject fakes through
collect.Deps.request and collect.Deps.fetch.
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
KEV_HOSTS = ("www.cisa.gov",)
# The opt-in docker_updates check reads public tag pages here, and nothing else.
DOCKER_HUB_HOSTS = ("hub.docker.com",)
# The machine scan (runtimes and kernel_cves, on by default) reads OSV, CIRCL
# and the Node.js security and release lists here, and nothing else.
MACHINE_HOSTS = ("api.osv.dev", "vulnerability.circl.lu", "nodejs.org", "raw.githubusercontent.com")
HTTPS_PORT = 443
TIMEOUT = 15
MAX_BYTES = 1024 * 1024
MAX_REDIRECTS = 5
CHUNK_BYTES = 64 * 1024
USER_AGENT = "omakeel/1 (+https://github.com/il00k/omarchy-omakeel)"


class NotFound(ValueError):
    """The service has no record for this id (HTTP 404)."""


def check_url(url, hosts=None):
    """Raise ValueError unless url is https on one of hosts and port 443, with no userinfo.

    hosts defaults to ALLOWED_HOSTS, the intelligence hosts. A single string
    is refused with TypeError: "in" would then match any part of it, so
    "www.cisa.gov" would let "cisa.gov" through.
    """
    allowed = ALLOWED_HOSTS if hosts is None else hosts
    if isinstance(allowed, (str, bytes)):
        raise TypeError("hosts must be a collection of host names, not one string")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError("URL is not valid") from None
    if parts.scheme != "https":
        raise ValueError("only https URLs are allowed")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("URL must not carry a user name or password")
    if (parts.hostname or "").lower() not in allowed:
        raise ValueError("host is not on the OmaKeel allowlist")
    if port is not None and port != HTTPS_PORT:
        raise ValueError("only port 443 is allowed")


class _Budget:
    """One wall-clock deadline shared by every hop and read of a request.

    Each socket is tracked from the moment it is created, before it connects,
    through a duplicate of its descriptor. When the deadline passes a timer
    shuts every tracked connection down, which ends a stalled or dripping
    handshake, header read or body read. Shutting down the duplicate works
    even after ssl has taken over the original socket object.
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
            sockets = list(self._sockets)
        for sock in sockets:
            _shutdown(sock)

    def track(self, sock):
        dup = sock.dup()
        with self._lock:
            self._sockets.append(dup)
            expired = self.expired
        if expired:
            _shutdown(dup)

    def remaining(self):
        """Seconds left. Raises TimeoutError once the budget is used up."""
        left = self.deadline - time.monotonic()
        if self.expired or left <= 0:
            raise TimeoutError("request exceeded its time budget")
        return left

    def close(self):
        self._timer.cancel()
        with self._lock:
            sockets, self._sockets = self._sockets, []
        for sock in sockets:
            sock.close()


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _resolve(host, port, budget):
    """getaddrinfo, given up on when the budget runs out.

    getaddrinfo has no timeout of its own, so it runs on a daemon thread and
    this waits only for the time left. A lookup that outlives the budget
    finishes in the background and its answer is dropped.
    """
    result = {}

    def lookup():
        try:
            result["infos"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            result["error"] = exc

    thread = threading.Thread(target=lookup, daemon=True)
    thread.start()
    thread.join(budget.remaining())
    if thread.is_alive():
        raise TimeoutError("request exceeded its time budget")
    if "error" in result:
        raise result["error"]
    return result["infos"]


def _connect(address, budget):
    """A connected TCP socket, tracked by the budget before connect() starts."""
    host, port = address
    error = OSError(f"no address for {host}")
    for family, kind, proto, _, addr in _resolve(host, port, budget):
        sock = socket.socket(family, kind, proto)
        try:
            budget.track(sock)
            sock.settimeout(budget.remaining())
            sock.connect(addr)
            return sock
        except TimeoutError:
            sock.close()
            raise
        except OSError as exc:
            sock.close()
            error = exc
    raise error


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

    def __init__(self, budget, hosts, limit):
        self.budget = budget
        self.hosts = hosts
        self.limit = limit
        self.hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # A refused redirect raises before the stdlib handler would close the
        # response, so every error here closes it, or its socket stays open.
        try:
            self.hops += 1
            if self.hops > MAX_REDIRECTS:
                raise ValueError("too many redirects")
            check_url(urllib.parse.urljoin(req.full_url, newurl), self.hosts)
            # The stdlib handler drains the redirect body with an unbounded
            # fp.read() after this returns, so drain it here under the cap; its
            # read then finds the body already at its end.
            if len(_read_bounded(fp, self.budget, self.limit)) > self.limit:
                raise ValueError("response is larger than expected")
        except BaseException:
            fp.close()
            raise
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _https_handler(budget, context):
    class Connection(http.client.HTTPSConnection):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._create_connection = lambda address, *_: _connect(address, budget)

    class Handler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            # Every blocking step before the body (handshake, sending, the
            # headers) uses this socket timeout, and the timer covers the rest.
            req.timeout = budget.remaining()
            return self.do_open(Connection, req, context=self._context)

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


def request_text(url, body=None, timeout=TIMEOUT, *, hosts=None, limit=MAX_BYTES, _context=None):
    """The response text for a GET (body None) or a JSON POST. Raises OSError, ValueError or NotFound.

    hosts is the allowlist for the first URL and every redirect, ALLOWED_HOSTS
    when None. limit caps each response body in bytes.
    """
    check_url(url, hosts)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)
    budget = _Budget(timeout)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _CheckedRedirects(budget, hosts, limit),
        _https_handler(budget, _context),
    )
    try:
        try:
            with opener.open(request, timeout=timeout) as response:
                final = response.geturl()
                check_url(final, hosts)
                raw = _read_bounded(response, budget, limit)
        except urllib.error.HTTPError as exc:
            exc.close()
            budget.remaining()
            if exc.code == 404:
                raise NotFound(url) from None
            if 300 <= exc.code < 400:
                raise ValueError("redirect was not followed") from None
            raise
        except (OSError, http.client.HTTPException) as exc:
            budget.remaining()
            # Every socket timeout is the time left in the budget, so a
            # timeout that urllib wrapped in URLError is the budget running out.
            if isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError):
                raise TimeoutError("request exceeded its time budget") from None
            # A broken response (a bad status line, a cut-off body) is not an
            # OSError, so it becomes one here and callers catch one family.
            if isinstance(exc, http.client.HTTPException):
                raise OSError(f"HTTP response could not be read: {type(exc).__name__}") from None
            raise
    finally:
        budget.close()
    if len(raw) > limit:
        raise ValueError("response is larger than expected")
    return raw.decode("utf-8", errors="replace")
