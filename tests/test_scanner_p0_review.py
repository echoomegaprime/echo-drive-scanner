"""Independent scanner review regressions. No network or operator data."""
import asyncio
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from dashboard.security import public_response
from intelligence.function_library import scan_secrets, scrub_config, scrub_source


@pytest.mark.parametrize("path", [
    r"\Users\testuser\project\example.py", r"id_C:\synth\project\data.txt",
    r"..\private\demo.txt", "../private/demo.txt",
])
def test_embedded_path_forms_are_private(path):
    payload = {path: [f"scan stopped at {path}"]}
    assert path not in repr(public_response(payload)).replace("\\\\", "\\")


@pytest.mark.parametrize("word", ["task-runner-config-v2", "risk-assessment-panel"])
def test_provider_prefix_requires_boundary(word):
    assert scan_secrets(word, Path("sample.txt")) == []
    assert scrub_source(word) == word


@pytest.mark.parametrize("key", ["auth", "pwd"])
def test_auth_alias_is_scrubbed_before_storage(key):
    assert "fixture-value" not in scrub_source(f"{key}=fixture-value")
    assert "fixture-value" not in scrub_config(key, "fixture-value")


@pytest.mark.parametrize("text", [
    "Authorization: Basic fixture-value",
    'curl -H "Authorization: Basic fixture-value" https://example.invalid',
    '{"Authorization": "Basic fixture-value"}',
    "headers = {'Authorization': 'Basic fixture-value'}",
])
def test_basic_header_value_is_scrubbed(text):
    assert "fixture-value" not in scrub_source(text)


def test_basic_prose_is_not_redacted():
    assert scrub_source("Basic usage: run the tool") == "Basic usage: run the tool"


def test_error_analysis_cannot_send_source_paths(monkeypatch):
    from intelligence import error_hunter

    for name in ("GS343_URL", "SHARED_BRAIN_URL"):
        monkeypatch.setattr(error_hunter, name, "http://127.0.0.1:1", raising=False)
    db = Mock()
    db.list_files.return_value = []
    with patch("httpx.AsyncClient") as transport:
        result = asyncio.run(error_hunter.ErrorHunter(db).hunt(1))
    assert not transport.called
    assert result.new_templates_created == 0
