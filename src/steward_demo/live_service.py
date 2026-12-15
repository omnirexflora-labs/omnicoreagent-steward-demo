"""Real local HTTP server backed by ``repo/service_app.py`` and ``auth_keys.db``.

Dynamically reloads ``repo/service_app.py`` and queries ``auth_keys.db`` on
every request so the independent attacker script tests the live patched code
and live rotated signing keys in real time.
"""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Self


def _load_active_keys(keys_db: Path) -> set[str]:
    conn = sqlite3.connect(keys_db)
    try:
        rows = conn.execute("SELECT key_value FROM signing_keys WHERE active = 1").fetchall()
        return {str(r[0]) for r in rows}
    finally:
        conn.close()


def _invoke_service_app(
    service_file: Path,
    path: str,
    auth_header: str | None,
    active_keys: set[str],
) -> tuple[int, dict[str, Any]]:
    spec = importlib.util.spec_from_file_location("steward_live_service_app", service_file)
    if spec is None or spec.loader is None:
        return 500, {"error": "unable to load service_app.py"}
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.handle_request(path, auth_header, active_keys)


class LiveTargetServer:
    """Context-managed localhost HTTP server for live exploit & containment verification."""

    def __init__(self, repo_dir: Path, keys_db: Path) -> None:
        self.service_file = repo_dir / "service_app.py"
        self.keys_db = keys_db
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> str:
        service_file = self.service_file
        keys_db = self.keys_db

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                active_keys = _load_active_keys(keys_db)
                status, payload = _invoke_service_app(
                    service_file,
                    self.path,
                    self.headers.get("Authorization"),
                    active_keys,
                )
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()
