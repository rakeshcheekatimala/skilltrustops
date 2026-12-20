"""Vercel Python Serverless Function: GET /api/health."""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from skilltrustops import __version__  # noqa: E402
from skilltrustops.rules.version import RULESET_VERSION  # noqa: E402


class handler(BaseHTTPRequestHandler):
    """Lightweight engine health and version endpoint."""

    def do_GET(self) -> None:
        payload = json.dumps(
            {
                "status": "ok",
                "engine": "skilltrustops",
                "version": __version__,
                "ruleset_version": RULESET_VERSION,
                "deterministic": True,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "public, max-age=60")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return
