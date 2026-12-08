"""Tiny fixed-operation nftables control API; binds only to the control network."""

from __future__ import annotations

import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from urllib.parse import parse_qs, urlsplit


def _valid_ip(value: object) -> tuple[str, str]:
    if not isinstance(value, str):
        raise ValueError("ip must be a string")
    ip = ip_address(value)
    if str(ip) != value or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        raise ValueError("invalid block target")
    return value, "block4" if ip.version == 4 else "block6"


def _nft(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["nft", *args], capture_output=True, text=True, timeout=3, check=False)


def _present(ip: str, name: str) -> bool:
    result = _nft("-j", "list", "set", "inet", "vigia", name)
    if result.returncode:
        raise RuntimeError("nft list failed")
    # nft JSON represents timed elements as {"elem":{"val":"IP",...}}.
    data = json.loads(result.stdout)
    for item in data.get("nftables", []):
        for element in item.get("set", {}).get("elem", []):
            val = element.get("elem", {}).get("val") if isinstance(element, dict) else element
            if val == ip or element == ip:
                return True
    return False


class Handler(BaseHTTPRequestHandler):
    def _reply(self, code: int, value: dict[str, object]) -> None:
        body = json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        url = urlsplit(self.path)
        if url.path == "/healthz":
            self._reply(200, {"ok": _nft("list", "table", "inet", "vigia").returncode == 0})
            return
        if url.path != "/status":
            self._reply(404, {"error": "unknown operation"})
            return
        try:
            ip, name = _valid_ip(parse_qs(url.query).get("ip", [None])[0])
            self._reply(200, {"ip": ip, "blocked": _present(ip, name)})
        except (ValueError, RuntimeError) as exc:
            self._reply(400, {"error": str(exc)})

    def do_POST(self) -> None:  # noqa: N802
        if self.path not in ("/block", "/unblock"):
            self._reply(404, {"error": "unknown operation"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 256:
                raise ValueError("invalid body size")
            data = json.loads(self.rfile.read(size))
            ip, name = _valid_ip(data.get("ip"))
            if self.path == "/block":
                ttl = data.get("ttl_seconds")
                if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= 3600:
                    raise ValueError("invalid ttl")
                operation = ("add", "element", "inet", "vigia", name, f"{{ {ip} timeout {ttl}s }}")
            else:
                operation = ("delete", "element", "inet", "vigia", name, f"{{ {ip} }}")
            result = _nft(*operation)
            if result.returncode and not (self.path == "/unblock" and not _present(ip, name)):
                raise RuntimeError("nft operation failed")
            present = _present(ip, name)
            if present != (self.path == "/block"):
                raise RuntimeError("postcondition failed")
            self._reply(200, {"ip": ip, "blocked": present})
        except (ValueError, TypeError, json.JSONDecodeError, RuntimeError) as exc:
            self._reply(400, {"error": str(exc)})


if __name__ == "__main__":
    ThreadingHTTPServer((os.environ.get("CONTROL_BIND", "172.30.40.10"), 8091), Handler).serve_forever()
