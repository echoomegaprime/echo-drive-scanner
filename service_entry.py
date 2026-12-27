"""Headless Task Scheduler entry point for the Drive Scanner service.

The scheduled task launches this module directly.  Keeping uvicorn in the
task-owned process tree makes Task Scheduler state truthful and allows a stop
or crash restart to reap the entire owned tree.
"""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import uvicorn


ROOT = Path(__file__).resolve().parent
LOG_DIR = ROOT / "logs"


def configure_environment() -> tuple[str, int]:
    """Apply the production-safe service defaults without exposing a secret."""
    os.environ.setdefault("DRIVESCAN_HOST", "0.0.0.0")
    os.environ.setdefault("DRIVESCAN_PORT", "8460")
    os.environ.setdefault("DRIVESCAN_SERVICE_TOKEN", uuid.uuid4().hex)
    os.environ.setdefault("DRIVESCAN_TRUSTED_CLIENTS", "100.113.87.107")
    os.environ.setdefault(
        "DRIVESCAN_PROTECTED_PATHS",
        os.pathsep.join(
            [
                r"C:\Users\bobmc\Documents\personal",
                r"C:\Users\bobmc\OneDrive\Personal",
                r"C:\ECHO_OMEGA_PRIME\MEMORY_CORE",
                r"C:\ECHO_OMEGA_PRIME\VAULT",
            ]
        ),
    )
    return os.environ["DRIVESCAN_HOST"], int(os.environ["DRIVESCAN_PORT"])


def configure_logs() -> None:
    """Append service output to operational log files."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    sys.stdout = (LOG_DIR / "service_out.log").open("a", encoding="utf-8", buffering=1)
    sys.stderr = (LOG_DIR / "service_err.log").open("a", encoding="utf-8", buffering=1)


def main() -> int:
    host, port = configure_environment()
    configure_logs()
    uvicorn.run("dashboard.server:app", host=host, port=port, reload=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
