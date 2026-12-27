"""Tests for the safety-critical scan path scope controls in config."""

from __future__ import annotations

from config import is_protected_path, validate_scan_path


def test_validate_scan_path_rejects_protected_absolute() -> None:
    ok, reason = validate_scan_path(r"C:\Windows\System32")
    assert ok is False
    assert "protected" in reason


def test_validate_scan_path_rejects_protected_substring() -> None:
    ok, reason = validate_scan_path("O:/data/secret/x", protected=["secret"], allowlist=[])
    assert ok is False
    assert "protected pattern" in reason


def test_validate_scan_path_skips_empty_protected_entries() -> None:
    ok, _ = validate_scan_path("O:/data/plain", protected=["", "   "], allowlist=[])
    assert ok is True


def test_validate_scan_path_allowlist_inside() -> None:
    ok, _ = validate_scan_path(r"O:\proj\a", protected=[], allowlist=[r"O:\proj"])
    assert ok is True


def test_validate_scan_path_allowlist_outside() -> None:
    ok, reason = validate_scan_path(r"O:\other\a", protected=[], allowlist=[r"O:\proj"])
    assert ok is False
    assert "allowlist" in reason


def test_validate_scan_path_unresolvable() -> None:
    ok, reason = validate_scan_path("bad\x00path", protected=[], allowlist=[])
    assert ok is False
    assert "cannot resolve" in reason


def test_is_protected_path_ignores_allowlist() -> None:
    assert is_protected_path(r"C:\Windows\x") is True
    assert is_protected_path(r"O:\normal\data") is False
