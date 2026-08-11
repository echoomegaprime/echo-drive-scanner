r"""Critical journey for the ECHO Certification Forge.

The Forge runs this argv (declared as a top-level `journey` field in the
POST /v1/certifications request body -- NOT read from .echo/certification.json;
see [[reference-certification-forge-submit-recipe-20260810]] gotcha #8) inside
its isolated `python:3.12-alpine` sandbox, against the exact acquired commit,
with no network and no pip-installed dependencies (fastapi, httpx, etc. are
NOT present there) -- so the actual FastAPI app cannot be imported or run.
The full behavioural suite (`python quality_gate.py` -- 99 tests, mypy,
Ruff, coverage floors, a live smoke test, and a dependency audit, run
against a fully installed environment) runs in CI on this same commit; this
journey proves the artifact the Forge actually acquired is the intact,
complete source -- and that it doesn't regress the two dependency-resolution
bugs this consolidation pass fixed.

This repository is Python-only (FastAPI dashboard/API, no CF Worker); this
journey therefore checks structural and textual invariants using only the
Python standard library, matching what the sandbox actually has available.

Checks:
  1. The critical surfaces exist -- the dashboard entrypoint, security
     module, path-validation config, dependency manifests, and quality gate.
  2. `dashboard/server.py` and `dashboard/security.py` have not been
     truncated -- a cheap, tokenizer-free line and byte-size floor.
  3. `requirements.txt` still declares `httpx` -- regression guard for the
     missing-dependency bug this pass fixed (three real modules import it
     directly; the bug was invisible to the existing test suite because none
     of them were reachable from any tested code path, so a text-anchored
     check here is the only guard that would catch it disappearing again).
  4. `requirements-dev.txt` has not regressed back to the `httpx2` typo that
     doesn't satisfy the `httpx` import at all.
  5. `pyproject.toml`'s pytest `filterwarnings` ignore rule still targets the
     real module path (`starlette.exceptions.StarletteDeprecationWarning`),
     not the stale `starlette.testclient.*` path that silently never
     matched and turned a benign, already-anticipated deprecation warning
     into a hard test failure.
  6. No hardcoded secret-shaped literals in the acquired source.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import NoReturn

CRITICAL_SURFACES = (
    "dashboard/server.py",
    "dashboard/security.py",
    "config.py",
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "quality_gate.py",
)

SECRET_LITERAL_PATTERN = re.compile(
    r'(?:api_key|secret|password|token)\s*=\s*["\'][a-zA-Z0-9_\-]{16,}["\']',
    re.IGNORECASE,
)

MIN_SERVER_PY_LINES = 600
MIN_SECURITY_PY_LINES = 130


def _fail(message: str) -> NoReturn:
    print(f"ECHO_DRIVE_SCANNER_CRITICAL_JOURNEY_FAILED: {message}", file=sys.stderr)
    raise SystemExit(1)


def check_critical_surfaces() -> None:
    for surface in CRITICAL_SURFACES:
        if not Path(surface).exists():
            _fail(f"missing critical surface: {surface}")


def check_not_truncated() -> None:
    server_text = Path("dashboard/server.py").read_text(encoding="utf-8")
    security_text = Path("dashboard/security.py").read_text(encoding="utf-8")
    server_lines = server_text.count("\n") + 1
    security_lines = security_text.count("\n") + 1
    if server_lines < MIN_SERVER_PY_LINES:
        _fail(f"dashboard/server.py has only {server_lines} lines (expected >= {MIN_SERVER_PY_LINES}) -- possible truncation")
    if security_lines < MIN_SECURITY_PY_LINES:
        _fail(f"dashboard/security.py has only {security_lines} lines (expected >= {MIN_SECURITY_PY_LINES}) -- possible truncation")
    if "def create_app(" not in server_text:
        _fail("dashboard/server.py is missing its create_app() factory")
    if "def authorized_client(" not in security_text:
        _fail("dashboard/security.py is missing its authorized_client() gate")


def check_no_hardcoded_secrets() -> None:
    for surface in ("dashboard/server.py", "dashboard/security.py", "config.py"):
        match = SECRET_LITERAL_PATTERN.search(Path(surface).read_text(encoding="utf-8"))
        if match:
            _fail(f"{surface} contains a hardcoded secret-shaped literal: {match.group(0)[:40]}...")


def check_httpx_dependency_present() -> None:
    text = Path("requirements.txt").read_text(encoding="utf-8")
    if not re.search(r"^httpx(?![\w.-])", text, re.MULTILINE):
        _fail(
            "requirements.txt no longer declares httpx -- this is exactly the missing-dependency "
            "regression fixed in this consolidation pass (intelligence/assimilator.py, "
            "ekm_generator.py, and error_hunter.py import it directly)"
        )


def check_no_httpx2_typo() -> None:
    text = Path("requirements-dev.txt").read_text(encoding="utf-8")
    if re.search(r"^httpx2\b", text, re.MULTILINE):
        _fail(
            "requirements-dev.txt reintroduced the httpx2 typo -- httpx2 is a real but DIFFERENT "
            "PyPI package that does not satisfy the httpx import"
        )


def check_warning_filter_path() -> None:
    text = Path("pyproject.toml").read_text(encoding="utf-8")
    if "starlette.exceptions.StarletteDeprecationWarning" not in text:
        _fail(
            "pyproject.toml's filterwarnings no longer targets "
            "starlette.exceptions.StarletteDeprecationWarning -- this is the stale-path "
            "regression fixed in this consolidation pass (the class does not live in "
            "starlette.testclient in the version this repo depends on)"
        )


def main() -> None:
    check_critical_surfaces()
    check_not_truncated()
    check_no_hardcoded_secrets()
    check_httpx_dependency_present()
    check_no_httpx2_typo()
    check_warning_filter_path()
    print(
        "ECHO_DRIVE_SCANNER_CRITICAL_JOURNEY_OK "
        "critical_surfaces=7 hardcoded_secrets=0 "
        "httpx_dependency_present=1 no_httpx2_typo=1 warning_filter_path_fixed=1"
    )


if __name__ == "__main__":
    main()
