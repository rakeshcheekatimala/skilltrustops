"""Transport-independent, hardened request handling for the web sandbox API."""

from __future__ import annotations

import json
import logging
import os
import signal
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from pydantic import ValidationError

from skilltrustops.services.web_sandbox import SandboxScanRequest, run_web_sandbox_scan

MAX_REQUEST_BYTES = 384 * 1024
SCAN_BUDGET_SECONDS = float(os.environ.get("STO_SCAN_BUDGET_SECONDS", "8"))

logger = logging.getLogger("skilltrustops.web")


class ScanBudgetExceededError(Exception):
    """The scan exceeded its wall-clock budget."""


@contextmanager
def _wall_clock_budget(seconds: float) -> Iterator[None]:
    """Abort pathological inputs (e.g. regex blow-up) on the main thread."""
    usable = (
        hasattr(signal, "setitimer")
        and threading.current_thread() is threading.main_thread()
    )
    if not usable:
        yield
        return

    def _raise(_signum: int, _frame: Any) -> None:
        raise ScanBudgetExceededError

    previous = signal.signal(signal.SIGALRM, _raise)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def allowed_origin(origin: str | None) -> str | None:
    """Return the origin to echo in CORS, or None. Same-origin needs no CORS."""
    configured = {
        o.strip() for o in os.environ.get("STO_ALLOWED_ORIGINS", "").split(",") if o
    }
    return origin if origin and origin in configured else None


def handle_scan(
    raw_body: bytes, content_type: str | None
) -> tuple[int, dict[str, Any]]:
    """Validate, execute, and sanitize. Never leaks internals or echoes input."""
    if not (content_type or "").lower().startswith("application/json"):
        return 415, {"error": "Content-Type must be application/json."}
    if not raw_body or len(raw_body) > MAX_REQUEST_BYTES:
        return 413, {
            "error": f"Payload must be 1 B to {MAX_REQUEST_BYTES // 1024} KiB."
        }
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return 400, {"error": "Malformed JSON body."}
    if not isinstance(payload, dict):
        return 400, {"error": "JSON body must be an object."}
    try:
        request = SandboxScanRequest.model_validate(payload)
        with _wall_clock_budget(SCAN_BUDGET_SECONDS):
            return 200, run_web_sandbox_scan(request)
    except ValidationError as exc:
        # Locations and messages only: never echo submitted input or secrets.
        details = [
            {"loc": [str(p) for p in e["loc"]], "msg": e["msg"]} for e in exc.errors()
        ]
        return 422, {"error": "Invalid scan request.", "details": details[:10]}
    except ScanBudgetExceededError:
        return 503, {"error": "Scan exceeded its time budget. Reduce the input."}
    except ValueError as exc:
        return 400, {"error": _safe_message(exc)}
    except Exception:
        logger.exception("sandbox scan failed")
        return 500, {"error": "Internal scan error."}


def _safe_message(exc: Exception) -> str:
    text = str(exc).replace("\n", " ")[:300]
    # Never expose filesystem locations from the ephemeral workspace.
    for marker in ("/tmp", "/var", "/Users", "/home", "/private"):  # nosec B108
        if marker in text:
            return "Input could not be processed."
    return text
