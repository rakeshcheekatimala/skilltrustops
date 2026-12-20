"""Local development server mirroring Vercel /api/scan and /api/health."""

from __future__ import annotations

import os
import sys
from http.server import ThreadingHTTPServer
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from api.health import handler as HealthHandler  # noqa: E402
from api.scan import handler as ScanHandler  # noqa: E402


class LocalDevRouter(ScanHandler):
    """Route /api/health and /api/scan on a single local port for Vite proxy."""

    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] == "/api/health":
            HealthHandler.do_GET(self)  # type: ignore[arg-type]
            return
        self._send(404, {"error": f"Not found: {self.path}"})

    def do_POST(self) -> None:
        if self.path.split("?", 1)[0] == "/api/scan":
            super().do_POST()
            return
        self._send(404, {"error": f"Not found: {self.path}"})


def main() -> None:
    port = int(os.environ.get("STO_API_PORT", "8787"))
    server = ThreadingHTTPServer(("127.0.0.1", port), LocalDevRouter)
    print(f"SkillTrustOps local API listening on http://127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
