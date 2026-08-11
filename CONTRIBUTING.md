# Contributing

Thank you for improving Echo Drive Scanner. This project is MIT-licensed (see
[LICENSE](LICENSE)) — contributions are welcome and, once merged, are licensed under
the same terms.

## Development path

1. Open an issue describing the behavior being changed.
2. Create a focused branch from current `main`.
3. Install dev dependencies and validate before opening a pull request:

   ```powershell
   pip install -r requirements-dev.txt
   python quality_gate.py
   ```

   `quality_gate.py` stops on the first failure and verifies compilation, dependency
   integrity, Ruff, mypy on production surfaces, the full test suite, coverage
   floors, the SDK contract manifest, a live smoke test, and a dependency
   vulnerability audit. All ten gates must pass.
4. Open a pull request using the repository template and include exact
   `quality_gate.py` output.

## Pull-request requirements

- No secrets (`DRIVESCAN_SERVICE_TOKEN`) are included.
- No stubs, placeholders, or self-asserted readiness.
- **Any change to `requirements.txt`/`requirements-dev.txt` must be verified against
  a fully fresh `.venv`, not just the contributor's existing environment** — this
  repo previously shipped a missing `httpx` dependency that a stale local venv could
  easily have hidden. See SECURITY.md for the exact failure mode.
- **Any change to `dashboard/security.py` or the auth middleware in
  `dashboard/server.py` must be called out explicitly** in the pull request
  description, with the specific threat it changes.
