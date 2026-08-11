# Security policy

Echo Drive Scanner is a governed FastAPI service (see README.md § "Governed service
contract — v2.1" for the full security boundary: source-IP/token authorization,
constant-time comparison, request-size bounds, opaque path redaction, protected-path
and allowlist enforcement, and a file-actions kill switch that defaults off).

## Fixed in this consolidation pass

1. **Missing production dependency.** Three real, substantial modules
   (`intelligence/assimilator.py`, `intelligence/ekm_generator.py`,
   `intelligence/error_hunter.py` — 1823 lines total) import `httpx` directly, but
   `httpx` was never listed in `requirements.txt`. `requirements-dev.txt` instead
   pinned `httpx2>=0.1.0` — a real but *different* PyPI package (a next-generation
   successor with its own distinct import name) that does not satisfy the `httpx`
   import at all. None of the three modules are currently imported by `server.py`,
   `scanner.py`, `cli.py`, or any test, so this did not surface in the existing test
   suite or `pip check` — it would only have surfaced as a `ModuleNotFoundError` the
   moment anyone actually used those features. Reproduced from a fully fresh `.venv`
   before fixing; added `httpx>=0.27.0` to `requirements.txt` and removed the
   `httpx2` line from `requirements-dev.txt`.
2. **Stale pytest warning-filter path (found while fixing #1).** Installing real
   `httpx` surfaced a `StarletteDeprecationWarning` from Starlette's `TestClient`
   (which now prefers `httpx2`), and `pyproject.toml`'s `filterwarnings = ["error",
   ...]` turned that into a hard test failure. The repo already had an `ignore` rule
   targeting exactly this warning — but its category path
   (`starlette.testclient.StarletteDeprecationWarning`) was stale; the class
   actually lives in `starlette.exceptions` in the installed Starlette version, so
   the filter silently never matched. Fixed the category path so the pre-existing,
   clearly-intentional suppression works as designed.

Both fixes verified from a fully fresh `.venv` (deleted and recreated) following the
README's own documented setup: `pip install -r requirements-dev.txt && pytest` now
passes 99/99, and all three previously-unimportable modules import cleanly. The full
`python quality_gate.py` run (compile, dependency integrity, lint, mypy, tests,
coverage floors, SDK contract, live smoke, dependency audit) also passes clean on the
fixed dependency set — rerun fresh rather than trusting the committed artifacts at
face value.

## What was verified already correct, not changed

The auth boundary (`dashboard/security.py::authorized_client`) already used
`hmac.compare_digest` for constant-time token comparison and is fail-closed by
construction (`bool(expected and supplied and ...)` — an unconfigured token can never
be satisfied). `config.py::validate_scan_path` correctly resolves symlinks and uses a
separator-bounded prefix check (`path == prefix or path.startswith(prefix + os.sep)`),
avoiding the classic `"/etc2".startswith("/etc")` false-negative bypass. File deletion
is never exposed as an API; destructive actions quarantine (move, never delete) and
require both a policy flag (`DRIVESCAN_ALLOW_FILE_ACTIONS=1`) and a per-request
confirmation matching the exact recommendation id.

## Supported version

Security fixes target the current `main` branch. Historical commits are retained for
evidence and are not patched in place.

## Report a vulnerability

Do not open a public issue for a suspected vulnerability. Send a private report to
`security@echo-op.com` with:

- affected endpoint and exact revision;
- reproduction steps and expected impact;
- safe contact details for follow-up.

Never include a live `DRIVESCAN_SERVICE_TOKEN` in a report.
