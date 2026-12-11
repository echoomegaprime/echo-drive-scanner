"""The files table renders the public display label, never a missing raw path."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_JS = ROOT / "dashboard" / "static" / "dashboard.js"
LABELS_JS = ROOT / "dashboard" / "static" / "file-labels.js"
INDEX_HTML = ROOT / "dashboard" / "templates" / "index.html"

_NODE = r"""
const labels = require(process.argv[1]);
const file = JSON.parse(process.argv[2]);
const cells = labels.fileIdentityCells(file);
process.stdout.write(JSON.stringify(cells));
"""


def _cells(file: dict) -> dict[str, str]:
    completed = subprocess.run(
        ["node", "--input-type=commonjs", "-e", _NODE, str(LABELS_JS), json.dumps(file)],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def test_files_table_does_not_read_removed_path_fields() -> None:
    source = DASHBOARD_JS.read_text(encoding="utf-8")
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "f.path" not in source
    assert "f.parent_dir" not in source
    assert "fileIdentityCells" in source
    assert "globalThis.driveScanFileLabels" in LABELS_JS.read_text(encoding="utf-8")
    assert "/static/file-labels.js" in html
    assert html.index("/static/file-labels.js") < html.index("/static/dashboard.js")


def test_public_file_row_shows_display_path_not_undefined() -> None:
    cells = _cells(
        {
            "id": 7,
            "filename": "summary.pdf",
            "display_path": "…/q1/summary.pdf",
        }
    )
    assert cells["name_html"] == '<td title="…/q1/summary.pdf">summary.pdf</td>'
    assert cells["location_html"] == '<td title="…/q1/summary.pdf">…/q1</td>'
    assert cells["detail_html"] == (
        '<h3>summary.pdf</h3>'
        '<p style="color:var(--text-secondary);font-size:12px">…/q1/summary.pdf</p>'
    )
    rendered = "".join(cells.values())
    assert "undefined" not in rendered
    assert "C:\\" not in rendered
    assert "parent_dir" not in rendered


def test_protected_and_leaf_labels_have_no_raw_parent() -> None:
    protected = _cells({"filename": "secret.txt", "display_path": "[protected]/[redacted]"})
    assert protected["location_html"] == '<td title="[protected]/[redacted]">[protected]</td>'
    assert "undefined" not in protected["detail_html"]

    leaf = _cells({"filename": "standalone.txt", "display_path": "standalone.txt"})
    assert leaf["location_html"] == '<td title="standalone.txt"></td>'
    assert "undefined" not in "".join(leaf.values())

    missing = _cells({"filename": "orphan.txt"})
    assert missing["name_html"] == '<td title="">orphan.txt</td>'
    assert missing["location_html"] == '<td title=""></td>'
    assert "undefined" not in missing["detail_html"]


def test_file_labels_escape_html_in_the_public_record() -> None:
    cells = _cells({"filename": '<img alt="x">', "display_path": "…/a/<b>'"})
    rendered = "".join(cells.values())
    assert "<img" not in rendered
    assert "<b>" not in rendered
    assert "&lt;img alt=&quot;x&quot;&gt;" in cells["name_html"]
    assert "…/a/&lt;b&gt;&#39;" in cells["location_html"]
    assert "…/a/&lt;b&gt;&#39;" in cells["detail_html"]
