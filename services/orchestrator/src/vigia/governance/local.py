"""Open the internal console from localhost over the operator's Docker context."""

import base64
import json
import subprocess
import sys
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import cast

from vigia.governance import __name__ as package

# Only these headers belong to the console protocol. Never forward proxy headers.
REQUEST_HEADERS = ("Authorization", "Content-Type", "HX-Request")
RESPONSE_HEADERS = (
    "Content-Type",
    "WWW-Authenticate",
    "Location",
    "Cache-Control",
    "X-Frame-Options",
    "Content-Security-Policy",
)


def forward() -> None:
    message = json.load(sys.stdin)
    conn = HTTPConnection("127.0.0.1", 8093, timeout=35)
    conn.request(message["method"], message["path"], base64.b64decode(message["body"]), message["headers"])
    response = conn.getresponse()
    json.dump(
        {
            "status": response.status,
            "headers": {k: response.getheader(k) for k in RESPONSE_HEADERS if response.getheader(k)},
            "body": base64.b64encode(response.read()).decode(),
        },
        sys.stdout,
    )
    conn.close()


class Handler(BaseHTTPRequestHandler):
    def dispatch(self) -> None:
        if self.headers.get(
            "Host"
        ) != f"127.0.0.1:{cast(ThreadingHTTPServer, self.server).server_port}" or not self.path.startswith("/"):
            self.send_error(400)
            return
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 <= size <= 8192:
                self.send_error(413)
                return
            payload = {
                "method": self.command,
                "path": self.path,
                "headers": {k: self.headers[k] for k in REQUEST_HEADERS if k in self.headers},
                "body": base64.b64encode(self.rfile.read(size)).decode(),
            }
            proc = subprocess.run(  # noqa: S603 - fixed argv; HTTP payload travels on stdin
                [  # noqa: S607 - fixed local Docker CLI
                    "docker",
                    "compose",
                    "--profile",
                    "lab",
                    "--profile",
                    "response",
                    "exec",
                    "-T",
                    "console",
                    "python",
                    "-m",
                    package + ".local",
                    "forward",
                ],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=50,
                check=True,
            )
            reply = json.loads(proc.stdout)
            body = base64.b64decode(reply["body"])
            self.send_response(reply["status"])
            for k, v in reply["headers"].items():
                if k in RESPONSE_HEADERS:
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ValueError, OSError, subprocess.SubprocessError):
            self.send_error(502, "Internal console unavailable")

    do_GET = dispatch
    do_POST = dispatch


if __name__ == "__main__":
    if sys.argv[1:] == ["forward"]:
        forward()
    else:
        print("http://127.0.0.1:8093/", flush=True)
        ThreadingHTTPServer(("127.0.0.1", 8093), Handler).serve_forever()
