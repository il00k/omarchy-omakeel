"""The HTTP path for intelligence and the KEV feed: redirect checks, one wall-clock budget, and the size cap.

A local HTTPS server on 127.0.0.1 stands in for the services. The allowlist is
patched to "localhost" and the pinned port to the server's port for the test, and the client trusts only the test
certificate through the private _context argument.
"""

from __future__ import annotations

import gc
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import warnings
from unittest import mock

import support  # noqa: F401  (sets the import path)
from omakeel import collect, kev, web


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        port = self.server.server_address[1]
        path = self.path
        if path.startswith("/redir/"):
            target = path[len("/redir/"):]
            if target == "big-body" or target == "endless-body":
                self.send_response(302)
                self.send_header("Location", f"https://localhost:{port}/ok")
                if target == "big-body":
                    body = b"r" * (web.MAX_BYTES + 10)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    while True:
                        self.wfile.write(b"r" * 65536)
                except OSError:
                    pass
                return
            if target.startswith("slow"):
                time.sleep(0.8)
            locations = {
                "relative": "/ok",
                "http": f"http://localhost:{port}/ok",
                "other": "https://example.com/",
                "port": f"https://localhost:{8443 if port != 8443 else 8444}/ok",
                "userinfo": f"https://user:pass@localhost:{port}/ok",
                "ok": f"https://localhost:{port}/ok",
                "loop": f"https://localhost:{port}/redir/loop",
            }
            if target.startswith("slow"):
                locations[target] = f"https://localhost:{port}/redir/slow"
            if target.startswith("chain"):
                step = int(target[len("chain"):])
                locations[target] = (f"https://localhost:{port}/redir/chain{step + 1}" if step < 9
                                     else f"https://localhost:{port}/ok")
            self.send_response(302)
            self.send_header("Location", locations[target])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/drip":
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            try:
                for _ in range(1000):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.25)
            except OSError:
                pass
            return
        if path == "/drip-headers":
            try:
                self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                for _ in range(1000):
                    self.wfile.write(b"X-Drip: 1\r\n")
                    self.wfile.flush()
                    time.sleep(0.25)
            except OSError:
                pass
            self.close_connection = True
            return
        if path == "/garbage":
            self.wfile.write(b"NOT HTTP\r\n\r\n")
            self.close_connection = True
            return
        if path in ("/kev", "/kev-big"):
            # A feed over the 1 MiB intelligence cap, and one over the KEV cap.
            size = 2 * web.MAX_BYTES if path == "/kev" else collect.MAX_KEV_BYTES + 10
            self.send_response(200)
            self.send_header("Content-Length", str(size))
            self.end_headers()
            try:
                self.wfile.write(b"k" * size)
            except OSError:
                pass
            return
        if path == "/stall":
            time.sleep(20)
            return
        body = b"a" * (web.MAX_BYTES + 10) if path == "/big" else b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


class CheckUrlTests(unittest.TestCase):
    """The allowlist check alone, against the real hosts and port."""

    def test_the_kev_and_intelligence_host_lists_do_not_overlap(self):
        kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        web.check_url(kev_url, web.KEV_HOSTS)
        web.check_url("https://api.osv.dev/v1/query")
        for url, hosts in ((kev_url, None), ("https://api.osv.dev/v1/query", web.KEV_HOSTS),
                           ("https://vulnerability.circl.lu/", web.KEV_HOSTS),
                           ("https://www.cisa.gov:8443/feed.json", web.KEV_HOSTS),
                           ("http://www.cisa.gov/feed.json", web.KEV_HOSTS)):
            with self.assertRaises(ValueError, msg=url):
                web.check_url(url, hosts)

    def test_a_host_list_given_as_one_string_is_refused(self):
        # "in" on a string matches any part of it, so "www.cisa.gov" would
        # have let https://cisa.gov/ through.
        for hosts in ("www.cisa.gov", b"www.cisa.gov"):
            with self.assertRaises(TypeError):
                web.check_url("https://cisa.gov/", hosts)
            with self.assertRaises(TypeError):
                web.request_text("https://www.cisa.gov/", hosts=hosts)

    def test_an_allowlisted_host_is_reachable_only_on_port_443(self):
        for url in ("https://api.osv.dev/v1/query", "https://api.osv.dev:443/v1/query",
                    "https://vulnerability.circl.lu:443/api/cve/CVE-2024-3094", "https://api.osv.dev:/v1/query"):
            web.check_url(url)
        for url in ("https://api.osv.dev:8443/v1/query", "https://api.osv.dev:80/v1/query",
                    "https://api.osv.dev:0/v1/query", "https://vulnerability.circl.lu:444/",
                    "https://api.osv.dev:65536/", "https://api.osv.dev:-1/"):
            with self.assertRaises(ValueError, msg=url):
                web.check_url(url)


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to make a test certificate")
class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cert = os.path.join(cls.dir.name, "cert.pem")
        key = os.path.join(cls.dir.name, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
             "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
            check=True, capture_output=True,
        )
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.client = ssl.create_default_context(cafile=cert)
        cls.base = f"https://localhost:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.dir.cleanup()

    def setUp(self):
        patcher = mock.patch.object(web, "ALLOWED_HOSTS", ("localhost",))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.allow_port(self.server.server_address[1])

    def allow_port(self, port):
        patcher = mock.patch.object(web, "HTTPS_PORT", port)
        patcher.start()
        self.addCleanup(patcher.stop)

    def get(self, path, timeout=5, body=None):
        return web.request_text(self.base + path, body, timeout=timeout, _context=self.client)

    def test_a_plain_request_works(self):
        self.assertEqual(self.get("/ok"), '{"ok": true}')
        self.assertEqual(self.get("/ok", body={"q": 1}), '{"ok": true}')

    def test_an_https_redirect_to_an_allowed_host_is_followed(self):
        self.assertEqual(self.get("/redir/ok"), '{"ok": true}')

    def test_a_redirect_to_http_is_refused(self):
        with self.assertRaisesRegex(ValueError, "https"):
            self.get("/redir/http")

    def test_a_redirect_to_a_host_off_the_allowlist_is_refused(self):
        with self.assertRaisesRegex(ValueError, "allowlist"):
            self.get("/redir/other")

    def test_a_refused_redirect_closes_its_response(self):
        # A refused redirect raised before the response was closed, so its
        # socket stayed open until garbage collection.
        for path in ("/redir/other", "/redir/port", "/redir/http", "/redir/userinfo", "/redir/loop"):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                with self.assertRaises(ValueError, msg=path):
                    self.get(path)
                gc.collect()
            self.assertEqual([str(w.message) for w in caught if issubclass(w.category, ResourceWarning)], [], path)

    def test_a_broken_response_is_an_os_error(self):
        # http.client raises BadStatusLine, which is not an OSError, so every
        # caller had to catch it separately.
        with self.assertRaises(OSError) as raised:
            self.get("/garbage")
        self.assertIn("BadStatusLine", str(raised.exception))

    def test_a_redirect_to_another_port_is_refused(self):
        with self.assertRaisesRegex(ValueError, "port"):
            self.get("/redir/port")

    def test_a_redirect_with_userinfo_is_refused(self):
        with self.assertRaisesRegex(ValueError, "user name"):
            self.get("/redir/userinfo")

    def test_more_than_five_redirects_are_refused(self):
        self.assertEqual(self.get("/redir/chain5"), '{"ok": true}')
        with self.assertRaises(ValueError):
            self.get("/redir/chain4")
        with self.assertRaises(ValueError):
            self.get("/redir/loop")

    def test_the_first_url_is_checked_too(self):
        for url in ("http://localhost/", "https://example.com/", "https://u@localhost/", "https://localhost:bad/"):
            with self.assertRaises(ValueError, msg=url):
                web.request_text(url, _context=self.client)

    def test_a_slow_drip_body_stops_at_the_wall_clock_budget(self):
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.get("/drip", timeout=2)
        self.assertLess(time.monotonic() - start, 3.5)

    def test_a_stalled_response_stops_at_the_wall_clock_budget(self):
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.get("/stall", timeout=2)
        self.assertLess(time.monotonic() - start, 3.5)

    def test_an_oversized_response_is_refused(self):
        with self.assertRaisesRegex(ValueError, "larger"):
            self.get("/big")

    def test_a_relative_redirect_is_resolved_and_followed(self):
        self.assertEqual(self.get("/redir/relative"), '{"ok": true}')

    def test_an_environment_proxy_is_not_used(self):
        proxy = {"HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9", "NO_PROXY": ""}
        with mock.patch.dict(os.environ, proxy):
            self.assertEqual(self.get("/ok"), '{"ok": true}')

    def test_an_oversized_redirect_body_is_refused(self):
        with self.assertRaisesRegex(ValueError, "larger"):
            self.get("/redir/big-body")

    def test_an_endless_redirect_body_is_refused_at_the_cap(self):
        start = time.monotonic()
        with self.assertRaisesRegex(ValueError, "larger"):
            self.get("/redir/endless-body")
        self.assertLess(time.monotonic() - start, 3)

    def test_dripping_response_headers_stop_at_the_wall_clock_budget(self):
        self.assert_times_out(lambda: self.get("/drip-headers", timeout=2))

    def test_slow_redirects_stop_at_the_wall_clock_budget(self):
        self.assert_times_out(lambda: self.get("/redir/slow", timeout=2))

    def test_a_slow_name_lookup_stops_at_the_wall_clock_budget(self):
        def slow_lookup(*args, **kwargs):
            time.sleep(10)
            return []

        with mock.patch.object(web.socket, "getaddrinfo", slow_lookup):
            self.assert_times_out(lambda: self.get("/ok", timeout=2))

    def test_a_stalled_connect_stops_at_the_wall_clock_budget(self):
        listener, held = self.full_backlog()
        try:
            port = listener.getsockname()[1]
            self.allow_port(port)
            self.assert_times_out(lambda: web.request_text(
                f"https://localhost:{port}/", timeout=2, _context=self.client))
        finally:
            for sock in held + [listener]:
                sock.close()

    def test_a_dripping_tls_handshake_stops_at_the_wall_clock_budget(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)

        def drip():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    # A TLS handshake record header promising 16 KiB, then one
                    # byte at a time: each read gets data well inside any
                    # per-read socket timeout.
                    conn.sendall(bytes([0x16, 0x03, 0x03, 0x40, 0x00]))
                    for _ in range(1000):
                        conn.sendall(b"\x00")
                        time.sleep(0.25)
                except OSError:
                    pass

        threading.Thread(target=drip, daemon=True).start()
        port = listener.getsockname()[1]
        self.allow_port(port)
        with mock.patch.object(web.socket, "getaddrinfo", self.ipv4_only):
            self.assert_times_out(lambda: web.request_text(
                f"https://localhost:{port}/", timeout=2, _context=self.client))

    def kev(self, path, timeout=None):
        """collect.fetch_kev against the test server, with localhost as the only KEV host."""
        for name, value in (("KEV_HOSTS", ("localhost",)), ("ALLOWED_HOSTS", ("api.osv.dev",))):
            patcher = mock.patch.object(web, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        if timeout is not None:
            patcher = mock.patch.object(collect, "KEV_FETCH_TIMEOUT", timeout)
            patcher.start()
            self.addCleanup(patcher.stop)
        return collect.fetch_kev(self.base + path, _context=self.client)

    def test_the_kev_feed_has_its_own_host_list_and_an_8_mib_cap(self):
        self.assertEqual(len(self.kev("/kev")), 2 * web.MAX_BYTES)
        with self.assertRaisesRegex(ValueError, "allowlist"):
            self.get("/ok")  # the intelligence list no longer has the KEV host

    def test_an_oversized_kev_feed_is_refused(self):
        with self.assertRaisesRegex(ValueError, "larger"):
            self.kev("/kev-big")

    def test_a_kev_redirect_off_the_kev_host_list_or_port_is_refused(self):
        self.assertEqual(self.kev("/redir/ok"), '{"ok": true}')
        for path, reason in (("/redir/other", "allowlist"), ("/redir/port", "port"), ("/redir/http", "https")):
            with self.assertRaisesRegex(ValueError, reason, msg=path):
                self.kev(path)

    def test_a_stalled_kev_feed_stops_at_the_wall_clock_budget(self):
        self.assert_times_out(lambda: self.kev("/drip", timeout=2))

    def test_a_broken_kev_response_falls_back_to_the_quiet_unavailable_notice(self):
        with self.assertRaises(OSError):
            self.kev("/garbage")
        with tempfile.TemporaryDirectory() as folder:
            feed = kev.load(os.path.join(folder, "kev.json"), 1_800_000_000, lambda _url: self.kev("/garbage"))
        self.assertEqual(feed.status, "unavailable")

    @staticmethod
    def ipv4_only(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    def assert_times_out(self, call):
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            call()
        self.assertLess(time.monotonic() - start, 3.5)

    def full_backlog(self):
        """A listener whose accept queue is full, so the next connect() hangs."""
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(0)
        port = listener.getsockname()[1]
        held = []
        for _ in range(8):
            sock = socket.socket()
            sock.settimeout(0.3)
            try:
                sock.connect(("127.0.0.1", port))
            except OSError:
                sock.close()
                return listener, held
            held.append(sock)
        listener.close()
        for sock in held:
            sock.close()
        self.skipTest("this kernel does not stall connect() on a full backlog")


if __name__ == "__main__":
    unittest.main()
