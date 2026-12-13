# Changelog

## Unreleased

- Require Starlette 1.3.1 or newer so dependency audits cannot resolve to the
  vulnerable 0.x line.

- Keep pytest warning-strict while tolerating two exact upstream FastAPI dependency
  deprecations during test collection.

## Unreleased -- consolidation pass (2026-08-11)

### Fixed
- **Starlette 1.0 pytest startup compatibility**: the supported unbounded Starlette
  dependency no longer defines `StarletteDeprecationWarning`. Use the stable built-in
  warning category while retaining the message-specific filter.
- **Missing production dependency**: `httpx` (needed by three real modules totalling
  1823 lines: `intelligence/assimilator.py`, `ekm_generator.py`, `error_hunter.py`)
  was never listed in `requirements.txt`; `requirements-dev.txt` instead pinned the
  unrelated `httpx2` package. Reproduced the resulting `ModuleNotFoundError` from a
  fresh `.venv`, then fixed both requirement files.
- **Stale pytest warning-filter category path**: installing real `httpx` surfaced a
  `StarletteDeprecationWarning` that the repo's own `pyproject.toml` already tried
  (and failed) to suppress due to a stale module path. Corrected
  `starlette.testclient.StarletteDeprecationWarning` ->
  `starlette.exceptions.StarletteDeprecationWarning`.
- Governance scaffolding added: `LICENSE` (MIT, matching the license this repo
  already declared in its README but never shipped as a file), `SECURITY.md`,
  `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.github/` issue/PR templates and CI.

### Verified, not changed
- Full `python quality_gate.py` run (10 gates: compile, dependency integrity, lint,
  mypy, tests, critical/production coverage floors, SDK contract, live smoke,
  dependency audit) passes clean on the fixed dependency set, rerun fresh rather than
  trusted from the committed artifacts.
- Auth boundary (`dashboard/security.py`) already used constant-time comparison and
  fails closed by construction; `config.py::validate_scan_path` already correctly
  bounds path-prefix matching with a separator check. No changes needed.

## 2.2.0 -- prior release (2026-07-16)

AI-powered filesystem intelligence scanner: 6-phase pipeline (discovery,
classification, scoring, deduplication, function-library extraction, build
proposals), governed dashboard/API with source-IP + token authorization, opaque path
redaction, protected-path enforcement, and a 12-capability `echo.drivescan.*` SDK
contract. 99 tests, 92.60% security-critical branch coverage.
