"""Strict TEST stub of the Distribution API and of the private artifact storage (e2e only).

Serves HTTPS on 127.0.0.1:443 for distribution.test.invalid and artifacts.example.invalid inside a
container without network. Behaviour is chosen by the API key (test keys only). Never a commercial
endpoint: the names are reserved .invalid domains resolved through /etc/hosts of the container.
"""
import base64
import json
import re
import ssl
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REL = Path(sys.argv[1])
CERT, KEY = sys.argv[2], sys.argv[3]
MANIFEST = (REL / "manifest.json").read_bytes()
SIG = json.loads((REL / "manifest.json.sig").read_text())
ROGUE = json.loads((REL / "rogue.sig").read_text())
DOC = json.loads(MANIFEST)
ROUTE = re.compile(r"^/v1/products/gittodocs-engine/releases/([a-z0-9.]+)/platforms/(linux-(?:amd64|arm64))/download-authorization$")
SECRET = "E2eTestSecretNeverAReal0123456789abcdefghij"  # 43 characters, TEST only


def key(name):
    return f"gtd_dev_{name:a<16}_{SECRET}"


KEYS = {key(n): n for n in ("valid", "revoked", "tamper", "rogue", "ratelimit", "redirect", "noexec", "down")}
SEEN_HEADERS = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, status, body=b"", ctype="application/json", headers=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def problem(self, status, code, **headers):
        self.send(status, json.dumps({"type": "about:blank", "title": code, "status": status, "code": code,
                                      "request_id": "stub-req"}).encode(), "application/problem+json", headers)

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host == "artifacts.example.invalid":
            m = re.match(r"^/(linux-(?:amd64|arm64))/(valid|tamper)$", self.path.split("?")[0])
            if not m or self.headers.get("Authorization"):
                return self.send(403, b"")
            data = (REL / f"gittodocs-engine-{DOC['version']}-{m.group(1)}.tar.gz").read_bytes()
            if m.group(2) == "tamper":
                data = data[:-1] + bytes([data[-1] ^ 1])
            return self.send(200, data, "application/gzip")
        SEEN_HEADERS.append(sorted(self.headers.keys()))
        auth = self.headers.get("Authorization", "")
        who = KEYS.get(auth[7:]) if auth.startswith("Bearer ") else None
        m = ROUTE.match(self.path)
        if who is None or who == "revoked":
            return self.problem(401, "unauthenticated")
        if who == "down":
            self.close_connection = True
            self.connection.shutdown(2)
            return
        if not m:
            return self.problem(404, "release_not_found")
        if who == "ratelimit":
            return self.problem(429, "rate_limited", **{"Retry-After": "0"})
        if who == "redirect":
            return self.send(302, b"", headers={"Location": "https://evil.invalid/"})
        version, platform = m.groups()
        if version not in ("latest", DOC["version"]):
            return self.problem(404, "release_not_found")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        exp = (now + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sig = ROGUE if who == "rogue" else SIG
        body = {"authorization_id": "dla_01JFD0TEST0000000000000001", "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expires_at": exp,
                "release": {"release_id": DOC["release_id"], "product": "gittodocs-engine", "version": DOC["version"],
                            "platform": platform, "status": "active"},
                "manifest": {"encoding": "base64", "content": base64.b64encode(MANIFEST).decode(), "signature": sig},
                "download": {"method": "GET", "expires_at": exp,
                             "url": f"https://artifacts.example.invalid/{platform}/"
                                    f"{'tamper' if who == 'tamper' else 'valid'}?X-Amz-Signature=e2e"},
                "entitlement": {"product": "gittodocs-engine",
                                "rights": ["download"] if who == "noexec" else ["download", "execute"],
                                "license_status": "active"}}
        self.send(200, json.dumps(body).encode())


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 443), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(json.dumps(sorted(KEYS)), flush=True)
    srv.serve_forever()
