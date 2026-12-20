"""The intelligence HTTP path: redirect checks, one wall-clock budget, and the size cap.

A local HTTPS server on 127.0.0.1 stands in for the services. The allowlist is
patched to "localhost" for the test, and the client trusts only the test
certificate through the private _context argument.
"""

from __future__ import annotations

import http.server
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

import support  # noqa: F401  (sets the import path)
from omakeel import web


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        port = self.server.server_address[1]
        path = self.path
        if path.startswith("/redir/"):
            target = path[len("/redir/"):]
            locations = {
                "http": f"http://localhost:{port}/ok",
                "other": "https://example.com/",
                "userinfo": f"https://user:pass@localhost:{port}/ok",
                "ok": f"https://localhost:{port}/ok",
                "loop": f"https://localhost:{port}/redir/loop",
            }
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
        if path == "/stall":
            time.sleep(20)
            return
        body = b"a" * (web.MAX_BYTES + 10) if path == "/big" else b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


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


if __name__ == "__main__":
    unittest.main()
