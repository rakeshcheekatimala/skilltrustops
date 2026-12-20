"""Vercel Python Serverless Function: POST /api/scan."""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from skilltrustops.services.web_api import (  # noqa: E402
    MAX_REQUEST_BYTES,
    allowed_origin,
    handle_scan,
)


class handler(BaseHTTPRequestHandler):
    """Thin transport adapter; all policy lives in web_api.handle_scan."""

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length <= 0 or length > MAX_REQUEST_BYTES:
            self._send(413 if length > 0 else 400, {"error": "Invalid payload size."})
            return
        body = self.rfile.read(length)
        status, data = handle_scan(body, self.headers.get("Content-Type"))
        self._send(status, data)

    def do_GET(self) -> None:
        self._send(405, {"error": "Use POST."})

    def _cors(self) -> None:
        origin = allowed_origin(self.headers.get("Origin"))
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _send(self, status: int, data: dict[str, object]) -> None:
        encoded = json.dumps(data, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: object) -> None:
        return
