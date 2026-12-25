"""Optional actual Nmap integration against one temporary loopback HTTP server."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import shutil
import threading

import pytest

from netscan.scanner import scan_tcp


@pytest.mark.skipif(shutil.which("nmap") is None, reason="Nmap binary unavailable")
def test_loopback_tcp_integration():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"local integration fixture")

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            results = scan_tcp("127.0.0.1", str(port))
            assert any(row["port"] == port and row["state"] == "open" for row in results)
        finally:
            server.shutdown()
            thread.join(timeout=5)
