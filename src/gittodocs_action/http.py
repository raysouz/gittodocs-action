"""HTTPS transport of the Distribution API and of the pre-signed artifact download.

No redirect is followed (the API key or a pre-signed URL would leave the pinned origin), only HTTPS,
bounded response sizes and timeouts. The transport never logs URLs or headers.
"""
from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit

MAX_API_BYTES = 256 * 1024
MAX_ARTIFACT_BYTES = 268435456  # contract maximum artifact size
API_TIMEOUT = 20
DOWNLOAD_TIMEOUT = 120


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _opener():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))


def _read(resp, limit):
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError("response too large")
    return data


class HttpsTransport:
    """Real transport; tests replace it with a scripted one or point it at a local TLS stub."""

    def __init__(self, opener=None):
        self.opener = opener or _opener()

    def _call(self, url, headers, limit, timeout):
        if urlsplit(url).scheme != "https":
            raise ValueError("only https is allowed")
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers), _read(resp, limit)
        except urllib.error.HTTPError as err:
            try:
                body = _read(err, MAX_API_BYTES)
            except Exception:  # noqa: BLE001 - an unreadable error body is just empty
                body = b""
            return err.code, dict(err.headers or {}), body
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, ssl.SSLError, OSError):
            return 0, {}, b""

    def authorize(self, url, headers):
        return self._call(url, headers, MAX_API_BYTES, API_TIMEOUT)

    def download(self, url):
        # The pre-signed URL carries its own authorization: no API key, no other header.
        return self._call(url, {"User-Agent": "gittodocs-action"}, MAX_ARTIFACT_BYTES, DOWNLOAD_TIMEOUT)
