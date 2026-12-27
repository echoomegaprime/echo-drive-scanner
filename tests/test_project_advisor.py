"""Tests for the Stage-10 Project Advisor.

Covers logic-signature extraction, priority scoring, every proposal
category (data pipeline, knowledge API, promote-partial, shared library,
orphaned data, promoted script), stack inference, effort estimation,
Knowledge Forge formatting, and SQLite proposal persistence.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from intelligence.project_advisor import (
    ProjectAdvisor,
    _extract_logic_signatures,
    _human_size,
    _score_priority,
    format_proposals_for_knowledge_forge,
    store_proposals_to_db,
)
from storage.models import FileRecord, IntelligenceScore


def _file(fid: int, path: str, ext: str, size: int = 1000) -> FileRecord:
    return FileRecord(
        id=fid,
        path=path,
        filename=path.rsplit("/", 1)[-1],
        extension=ext,
        size_bytes=size,
    )


def _score(fid: int, domain: str) -> IntelligenceScore:
    return IntelligenceScore(file_id=fid, primary_domain=domain)


# ── Helpers: human size ──────────────────────────────────────────────────────


def test_human_size_scales_units() -> None:
    assert _human_size(512) == "512.0 B"
    assert _human_size(2048) == "2.0 KB"
    assert _human_size(5 * 1024**3) == "5.0 GB"


def test_human_size_petabyte_overflow() -> None:
    assert _human_size(2 * 1024**5).endswith("PB")


# ── Logic signatures ─────────────────────────────────────────────────────────


def test_extract_logic_signatures_empty_content() -> None:
    sigs = _extract_logic_signatures("")
    assert sigs["functions"] == []
    assert sigs["estimated_lines"] == 0
    assert sigs["has_main"] is False
    assert sigs["fragment_signals"] == []


def test_extract_logic_signatures_full_content() -> None:
    content = (
        "import os\n"
        "from fastapi import FastAPI\n"
        "class Service:\n"
        "    pass\n"
        "def main():\n"
        "    # TODO fix this\n"
        "    requests.get('https://api.example.com')\n"
        "app = FastAPI()\n"
        "@app.get('/x')\n"
        "def handler():\n"
        "    pass\n"
    )
    sigs = _extract_logic_signatures(content)
    assert "main" in sigs["functions"]
    assert "handler" in sigs["functions"]
    assert "Service" in sigs["classes"]
    assert "os" in sigs["imports"]
    assert sigs["has_main"] is True
    assert sigs["has_api"] is True
    assert sigs["api_calls"]
    assert sigs["fragment_signals"]


# ── Priority scoring ─────────────────────────────────────────────────────────


def test_score_priority_caps_at_hundred() -> None:
    assert _score_priority(150, 2_000_000_000, True, 0.5, 1.0) == 100.0


def test_score_priority_minimum_bucket() -> None:
    assert _score_priority(1, 0, False, 0.0, 0.0) == 3.0


def test_score_priority_mid_buckets() -> None:
    # 20 files (+15) and 50 MB (+5) with no other signals.
    assert _score_priority(20, 50_000_000, False, 0.0, 0.0) == 20.0
    # 5 files (+8) and 150 MB (+10).
    assert _score_priority(5, 150_000_000, False, 0.0, 0.0) == 18.0


# ── Proposal categories via analyze() ────────────────────────────────────────


def test_analyze_empty_returns_empty() -> None:
    assert ProjectAdvisor().analyze([], {}, {}, scan_id=1) == []


def test_analyze_generates_data_pipeline_proposal() -> None:
    files = [_file(i, f"O:/tax/data_{i}.csv", ".csv") for i in range(1, 7)]
    scores = {f.id or 0: _score(f.id or 0, "TAX") for f in files}
    proposals = ProjectAdvisor().analyze(files, scores, {}, scan_id=5)
    pipelines = [p for p in proposals if p["category"] == "DATA_PIPELINE"]
    assert pipelines
    proposal = pipelines[0]
    assert proposal["proposal_type"] == "PROJECT"
    assert proposal["domain"] == "TAX"
    assert proposal["scan_id"] == 5
    assert proposal["file_count"] == 6
    assert proposal["suggested_name"] == "echo-tax-pipeline"


def test_analyze_generates_knowledge_api_proposal() -> None:
    docs = [_file(i, f"O:/legal/doc_{i}.pdf", ".pdf") for i in range(1, 13)]
    data = [_file(i, f"O:/legal/data_{i}.csv", ".csv") for i in range(13, 17)]
    files = docs + data
    scores = {f.id or 0: _score(f.id or 0, "LEGAL") for f in files}
    proposals = ProjectAdvisor().analyze(files, scores, {}, scan_id=1)
    api = [p for p in proposals if p["category"] == "KNOWLEDGE_API"]
    assert api
    assert api[0]["suggested_name"] == "echo-legal-knowledge-api"


def test_analyze_promotes_partial_directory() -> None:
    files = [_file(i, f"O:/proj/f{i}.py", ".py") for i in (1, 2, 3)]
    contents = {
        "O:/proj/f1.py": "def main():\n    # TODO\n    pass\n",
        "O:/proj/f2.py": "import argparse\n# WIP work\ndef run():\n    pass\n",
        "O:/proj/f3.py": "class Helper:\n    pass\ndef util():\n    return 1\n",
    }
    scores = {i: _score(i, "PROG") for i in (1, 2, 3)}
    proposals = ProjectAdvisor().analyze(files, scores, {}, scan_id=1, file_contents=contents)
    partial = [p for p in proposals if p["category"] == "PROMOTE_PARTIAL"]
    assert partial
    assert partial[0]["proposal_type"] == "PROGRAM"
    assert "main" in partial[0]["capabilities"]
    assert partial[0]["existing_classes"]


def test_analyze_detects_shared_library() -> None:
    common = "\n".join(f"def shared_{n}(x):\n    return x\n" for n in range(6))
    files = [_file(i, f"O:/mod/m{i}.py", ".py") for i in range(1, 7)]
    contents = {f.path: common for f in files}
    proposals = ProjectAdvisor().analyze(files, {}, {}, scan_id=1, file_contents=contents)
    shared = [p for p in proposals if p["category"] == "SHARED_LIBRARY"]
    assert shared
    assert len(shared[0]["duplicate_functions"]) >= 5
    assert shared[0]["suggested_name"] == "echo-shared-utils"


def test_analyze_detects_orphaned_data() -> None:
    files = [_file(i, f"O:/dump/big_{i}.parquet", ".parquet", size=600_000) for i in range(1, 4)]
    proposals = ProjectAdvisor().analyze(files, {}, {}, scan_id=1)
    orphan = [p for p in proposals if p["category"] == "DATA_VIEWER"]
    assert orphan
    assert orphan[0]["proposal_type"] == "PROGRAM"
    stack = orphan[0]["suggested_stack"]
    assert "PyArrow" in stack or "Polars" in stack


def test_analyze_detects_promoted_script() -> None:
    body = (
        "import argparse\nimport sqlite3\nimport jwt\n"
        + "\n".join(f"def func_{n}():\n    return {n}\n" for n in range(20))
        + "\nclass A:\n    pass\nclass B:\n    pass\n"
        + "def main():\n    pass\n"
    )
    files = [_file(1, "O:/tools/mega.py", ".py", size=20_000)]
    proposals = ProjectAdvisor().analyze(
        files, {}, {}, scan_id=1, file_contents={"O:/tools/mega.py": body}
    )
    promoted = [p for p in proposals if p["category"] == "PROMOTE_SCRIPT"]
    assert promoted
    assert promoted[0]["file_count"] == 1
    assert promoted[0]["suggested_name"] == "mega"


def test_analyze_sorts_proposals_by_priority_desc() -> None:
    files = [_file(i, f"O:/tax/d_{i}.csv", ".csv", size=300_000) for i in range(1, 8)]
    scores = {f.id or 0: _score(f.id or 0, "TAX") for f in files}
    proposals = ProjectAdvisor().analyze(files, scores, {}, scan_id=1)
    priorities = [p["priority_score"] for p in proposals]
    assert priorities == sorted(priorities, reverse=True)
    assert len(proposals) >= 1


# ── Grouping edge case ───────────────────────────────────────────────────────


def test_group_by_directory_requires_three_files() -> None:
    advisor = ProjectAdvisor()
    files = [_file(1, "O:/a/x.py", ".py"), _file(2, "O:/a/y.py", ".py")]
    groups = advisor._group_by_directory(files)
    assert groups == {}


# ── Stack inference + effort estimation ──────────────────────────────────────


def test_infer_stack_detects_technologies() -> None:
    advisor = ProjectAdvisor()
    sigs = [
        {
            "imports": ["fastapi", "sqlite3", "pandas", "loguru", "pydantic", "aiohttp"],
            "has_api": True,
            "has_db": True,
            "has_cli": False,
        }
    ]
    stack = advisor._infer_stack(sigs)
    assert "FastAPI" in stack
    assert "SQLite" in stack
    assert len(stack) <= 6


def test_infer_stack_defaults_to_python() -> None:
    assert ProjectAdvisor()._infer_stack([{"imports": []}]) == ["Python 3.11"]


def test_suggest_stack_for_extensions() -> None:
    advisor = ProjectAdvisor()
    assert "Pandas" in advisor._suggest_stack_for_extensions([".csv"])
    assert "orjson" in advisor._suggest_stack_for_extensions([".json"])
    assert "pdfplumber" in advisor._suggest_stack_for_extensions([".pdf"])
    assert advisor._suggest_stack_for_extensions([".unknown"]) == ["Python 3.11"]


def test_estimate_effort_tiers() -> None:
    advisor = ProjectAdvisor()
    assert advisor._estimate_effort(3, 0.8).startswith("Large")
    assert advisor._estimate_effort(25, 0.2).startswith("Medium-Large")
    assert advisor._estimate_effort(15, 0.2).startswith("Medium (2-3")
    assert advisor._estimate_effort(5, 0.2).startswith("Small-Medium")


# ── Knowledge Forge formatting ───────────────────────────────────────────────


def test_format_proposals_for_knowledge_forge() -> None:
    proposals = [
        {
            "proposal_type": "PROJECT",
            "title": "P1",
            "priority_score": 90.0,
            "domain": "TAX",
            "effort_estimate": "Small",
            "category": "DATA_PIPELINE",
            "summary": "summary one",
            "rationale": ["r1"],
            "suggested_stack": ["Python 3.11"],
            "suggested_name": "echo-tax",
        },
        {
            "proposal_type": "PROGRAM",
            "title": "G1",
            "priority_score": 80.0,
            "category": "SHARED_LIBRARY",
            "effort_estimate": "Medium",
            "summary": "summary two",
            "rationale": ["r2"],
            "existing_functions": ["fn"],
            "capabilities": ["cli"],
            "suggested_stack": ["setuptools"],
        },
    ]
    payload = format_proposals_for_knowledge_forge(proposals, scan_id=3, scan_paths=["O:/x"])
    assert payload["doc_type"] == "project_advisor_report"
    assert "scan-3" in payload["tags"]
    content = payload["content"]
    assert "P1" in content
    assert "G1" in content
    assert "PROJECT PROPOSALS" in content
    assert "PROGRAM RECOMMENDATIONS" in content


# ── SQLite persistence ───────────────────────────────────────────────────────


def test_store_proposals_to_db_persists_serialized_fields(tmp_path: Path) -> None:
    db_path = str(tmp_path / "prop.db")
    proposals = [
        {
            "scan_id": 1,
            "proposal_type": "PROJECT",
            "category": "DATA_PIPELINE",
            "domain": "TAX",
            "title": "T",
            "summary": "s",
            "rationale": ["r"],
            "suggested_stack": ["Python 3.11"],
            "suggested_name": "n",
            "effort_estimate": "Small",
            "priority_score": 55.5,
            "source_files": ["O:/a"],
            "file_count": 3,
            "total_bytes": 100,
            "created_at": "2026-01-01",
        }
    ]
    assert store_proposals_to_db(db_path, proposals) == 1
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT title, priority_score, rationale, source_files FROM project_proposals"
        ).fetchall()
    finally:
        conn.close()
    assert rows[0][0] == "T"
    assert rows[0][1] == 55.5
    assert json.loads(rows[0][2]) == ["r"]
    assert json.loads(rows[0][3]) == ["O:/a"]


def test_store_proposals_to_db_is_idempotent_on_table_and_appends(tmp_path: Path) -> None:
    db_path = str(tmp_path / "p.db")
    minimal = [{"scan_id": 1, "proposal_type": "PROGRAM", "category": "X", "title": "A"}]
    assert store_proposals_to_db(db_path, minimal) == 1
    assert store_proposals_to_db(db_path, minimal) == 1
    conn = sqlite3.connect(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) FROM project_proposals").fetchone()[0]
    finally:
        conn.close()
    assert count == 2
