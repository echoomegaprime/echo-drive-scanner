"""Exercise the sampler, both discovery APIs and dashboard errors with synthetic fixtures."""

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from config import ScanConfig, validate_scan_path
from dashboard.server import create_app
from intelligence.content_sampler import ContentSampler
from scanner import discover_files, discover_files_streaming


def test_personal_directory_is_pruned_and_direct_sampling_never_opens_it(tmp_path, monkeypatch):
    nested = tmp_path / "nested"
    hidden = nested / "PeRsOnAl" / "fixture.txt"
    visible = nested / "personal-project" / "fixture.txt"
    for path in (hidden, visible):
        path.parent.mkdir(parents=True)
        path.write_text("synthetic sample", encoding="utf-8")

    assert not validate_scan_path(hidden, protected=[], allowlist=[str(tmp_path)])[0]
    for discover in (discover_files, discover_files_streaming):
        assert list(discover([str(nested)], ScanConfig())) == [visible]

    opened = []
    original_open = Path.open

    def record_open(path, *args, **kwargs):
        opened.append(path)
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", record_open)
    sampler = ContentSampler()
    guarded, public = asyncio.run(sampler.sample_files_parallel([hidden, visible]))
    assert guarded.detected_domain == "PROTECTED" and guarded.content_sample is None
    assert public.content_sample == "synthetic sample"
    assert hidden not in opened and visible in opened


def test_protected_root_and_detail_page_errors_carry_same_request_id(tmp_path):
    client = TestClient(create_app(tmp_path / "test.db"))
    headers = {"X-Request-ID": "synthetic-boundary-check"}
    rejected = client.post(
        "/api/scan/start", json={"paths": [str(tmp_path / "PeRsOnAl")]}, headers=headers
    )
    too_many = client.get("/api/files/1", params={"limit": 1001}, headers=headers)
    for response, status, code in ((rejected, 400, "path_rejected"),
                                   (too_many, 422, "validation_failed")):
        assert response.status_code == status
        assert response.json()["error"] == code
        assert response.json()["request_id"] == response.headers["X-Request-ID"] == headers["X-Request-ID"]
