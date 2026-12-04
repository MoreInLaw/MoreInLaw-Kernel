#!/usr/bin/env python3
"""Zero-dependency demo server for MoreInLaw-Kernel Visualizer.
Serves visualizer/ static files and proxies /proxy/<path> to the live test server
(default: https://34-82-219-36.sslip.io/backend) so browser demos avoid CORS blocks.
"""
import http.server
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
DEFAULT_TARGET = "https://34-82-219-36.sslip.io"
ROOT_DIR = os.path.dirname(os.path.abspath(__file__))


def get_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            import subprocess
            out = subprocess.check_output(["hostname", "-I"], text=True).strip().split()
            if out:
                return out[0]
        except Exception:
            pass
        return "127.0.0.1"


class DemoHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT_DIR, **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _handle_proxy(self, method):
        target_host = self.headers.get("X-Target-Host", DEFAULT_TARGET).rstrip("/")
        subpath = self.path[len("/proxy"):]
        if not subpath.startswith("/"):
            subpath = "/" + subpath
        url = f"{target_host}{subpath}"

        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else None

        fwd_headers = {}
        for h in ("Content-Type", "Authorization", "Accept"):
            if h in self.headers:
                fwd_headers[h] = self.headers[h]
        # Allow passing Authorization via X-Demo-Auth so proxies never strip it
        if "X-Demo-Auth" in self.headers:
            fwd_headers["Authorization"] = self.headers["X-Demo-Auth"]

        req = urllib.request.Request(url, data=body, headers=fwd_headers, method=method)
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                raw = resp.read()
                status = resp.status
                ctype = resp.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as e:
            raw = e.read()
            status = e.code
            ctype = e.headers.get("Content-Type", "application/json")
        except Exception as e:
            raw = json.dumps({"error": str(e), "code": "PROXY_ERROR"}).encode()
            status = 502
            ctype = "application/json"

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Proxy-Latency-Ms", str(elapsed_ms))
        self.send_header("X-Proxy-Target", url)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.startswith("/proxy/"):
            return self._handle_proxy("GET")
        return super().do_GET()

    def do_POST(self):
        if self.path.startswith("/proxy/"):
            return self._handle_proxy("POST")
        self.send_error(405)

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[demo] {self.address_string()} {fmt % args}\n")


if __name__ == "__main__":
    lan_ip = get_lan_ip()
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), DemoHandler)
    print(f"MoreInLaw Kernel Visualizer (proxy -> {DEFAULT_TARGET})")
    print(f"  Local : http://localhost:{PORT}")
    print(f"  LAN   : http://{lan_ip}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
