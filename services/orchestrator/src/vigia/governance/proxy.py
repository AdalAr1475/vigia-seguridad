"""Fixed Docker operations for the broker on its dedicated internal network."""

import json
import os
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import UUID

import httpx

PROJECT = os.environ["COMPOSE_PROJECT_NAME"]


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        match = re.fullmatch(r"/(pause|unpause)/(juice-shop|dvwa|vulnapp)", self.path)
        if not match:
            self.send_error(404)
            return
        operation, service = match.groups()
        try:
            transport = httpx.HTTPTransport(uds="/var/run/docker.sock")
            with httpx.Client(transport=transport, base_url="http://localhost", timeout=8) as docker:
                path = "/containers/" + PROJECT + "-" + service + "-1"
                inspected = docker.get(path + "/json")
                inspected.raise_for_status()
                data = inspected.json()
                labels = data["Config"]["Labels"]
                if (
                    labels.get("com.docker.compose.project") != PROJECT
                    or labels.get("com.docker.compose.service") != service
                ):
                    raise ValueError("container identity mismatch")
                container_id = data["Id"]
                action_id = str(UUID(self.headers.get("X-Vigia-Action", "")))
                path = "/containers/" + container_id
                desired = operation == "pause"
                with sqlite3.connect("/state/ownership.db") as state:
                    state.execute(
                        "CREATE TABLE IF NOT EXISTS ownership "
                        "(target TEXT PRIMARY KEY, container TEXT NOT NULL, action TEXT NOT NULL)"
                    )
                    state.execute("BEGIN IMMEDIATE")
                    owner = state.execute(
                        "SELECT container,action FROM ownership WHERE target=?", (service,)
                    ).fetchone()
                    if owner != (container_id, action_id):
                        if not desired or data["State"]["Paused"]:
                            raise ValueError("operation does not own this pause")
                        state.execute(
                            "INSERT OR REPLACE INTO ownership VALUES (?,?,?)", (service, container_id, action_id)
                        )
                    state.commit()
                if data["State"]["Paused"] != desired:
                    docker.post(path + "/" + operation).raise_for_status()
                check = docker.get(path + "/json")
                check.raise_for_status()
                if check.json()["State"]["Paused"] != desired:
                    raise ValueError("failed postcondition")
            body = json.dumps({"paused": desired}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (httpx.HTTPError, KeyError, ValueError):
            self.send_error(409, "container operation not confirmed")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104 - internal Compose network only
