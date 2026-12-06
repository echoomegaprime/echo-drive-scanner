"""Exhaustive coverage suite for intelligence.content_sampler.ContentSampler.

Covers every extraction path (text, source-code, JSON, CSV, PDF, DOCX,
spreadsheet, SQLite, binary/archive and unsupported), size/truncation limits,
MIME/signature/domain detection, keyword extraction, hashing (xxhash + md5
fallback), batch/parallel APIs, the async semaphore path, optional-dependency
absence, and every exception branch (permission denied, file disappearance,
generic OS/unexpected errors).

All tests use temporary files and monkeypatched fakes -- no network, no real
PDF/DOCX/XLSX libraries required.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import types
from pathlib import Path

import pytest

import intelligence.content_sampler as cs
from config import KEYWORD_LIMIT, SAMPLE_SIZE
from intelligence.content_sampler import ContentSampler
from storage.models import FileSample

# â”€â”€ PNG magic bytes (from config FILE_SIGNATURES) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
PNG_SIGNATURE = bytes.fromhex("89504e47") + b"\r\n\x1a\n" + b"\x00" * 8


@pytest.fixture
def sampler() -> ContentSampler:
    return ContentSampler()


def _run(coro):
    return asyncio.run(coro)


# â”€â”€ Fake stat / path helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


class _FakeStatPath:
    """Delegates to a real Path but reports a chosen size and/or raises.

    Only the attributes the sampler touches are proxied: stat(), suffix, name,
    open() and str().
    """

    def __init__(
        self, real: Path, *, size: int | None = None, stat_exc: BaseException | None = None
    ):
        self._real = real
        self._size = size
        self._stat_exc = stat_exc

    def stat(self):  # noqa: D401 - proxy
        if self._stat_exc is not None:
            raise self._stat_exc
        real_size = self._real.stat().st_size if self._real.exists() else 0
        return types.SimpleNamespace(st_size=self._size if self._size is not None else real_size)

    @property
    def suffix(self) -> str:
        return self._real.suffix

    @property
    def name(self) -> str:
        return self._real.name

    def open(self, *args, **kwargs):
        return self._real.open(*args, **kwargs)

    def __str__(self) -> str:
        return str(self._real)


# â”€â”€ Fake optional-dependency doubles â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


class _FakePage:
    def __init__(self, text: str):
        self._text = text

    def get_text(self) -> str:
        return self._text


class _FakePdfDoc:
    def __init__(self, pages: list[str]):
        self._pages = [_FakePage(p) for p in pages]
        self.closed = False

    def __len__(self) -> int:
        return len(self._pages)

    def __getitem__(self, i: int) -> _FakePage:
        return self._pages[i]

    def close(self) -> None:
        self.closed = True


class _FakeFitz:
    def __init__(self, pages: list[str], *, raise_on_open: bool = False):
        self._pages = pages
        self._raise = raise_on_open

    def open(self, path):  # noqa: A003 - mirrors fitz.open
        if self._raise:
            raise RuntimeError("corrupt pdf")
        return _FakePdfDoc(self._pages)


class _FakeParagraph:
    def __init__(self, text: str):
        self.text = text


class _FakeDocxDoc:
    def __init__(self, paras: list[str]):
        self.paragraphs = [_FakeParagraph(p) for p in paras]


class _FakeWorksheet:
    def __init__(self, rows):
        self._rows = rows

    def iter_rows(self, values_only: bool = True):
        yield from self._rows


class _FakeWorkbook:
    def __init__(self, rows):
        self.active = _FakeWorksheet(rows)
        self.closed = False

    def close(self) -> None:
        self.closed = True


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Signature reading
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_read_signature_full_16_bytes(sampler, tmp_path):
    p = tmp_path / "sig.bin"
    p.write_bytes(bytes(range(32)))
    sig = sampler._read_signature(p)
    # SIGNATURE_SIZE == 16 -> 32 hex chars
    assert len(sig) == 32
    assert sig == bytes(range(16)).hex()


def test_read_signature_small_file(sampler, tmp_path):
    p = tmp_path / "tiny.bin"
    p.write_bytes(b"\x01\x02\x03")
    assert sampler._read_signature(p) == "010203"


def test_read_signature_exception_returns_empty(sampler, tmp_path):
    missing = tmp_path / "does-not-exist.bin"
    assert sampler._read_signature(missing) == ""


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# MIME / text-mime detection
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_detect_mime_from_magic_png(sampler, tmp_path):
    p = tmp_path / "img.png"
    assert sampler._detect_mime(p, PNG_SIGNATURE) == "image/png"


def test_detect_mime_from_extension_fallback(sampler, tmp_path):
    p = tmp_path / "note.md"
    assert sampler._detect_mime(p, b"plain text no magic") == "text/markdown"


def test_detect_mime_unknown_extension_octet_stream(sampler, tmp_path):
    p = tmp_path / "mystery.zzz"
    assert sampler._detect_mime(p, b"\x00\x01\x02") == "application/octet-stream"


@pytest.mark.parametrize(
    "mime,expected",
    [
        ("text/plain", True),
        ("text/x-python", True),
        ("application/json", True),
        ("application/xml", True),
        ("application/javascript", True),
        ("application/x-python", True),
        ("image/png", False),
        ("application/octet-stream", False),
    ],
)
def test_is_text_mime(sampler, mime, expected):
    assert sampler._is_text_mime(mime) is expected


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Text / CSV extraction + truncation
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_text_basic(sampler, tmp_path):
    p = tmp_path / "doc.txt"
    p.write_text("alpha beta gamma alpha beta alpha", encoding="utf-8")
    content, keywords = sampler._sample_text(p)
    assert content is not None
    assert "alpha" in keywords
    # Most frequent word first
    assert keywords[0] == "alpha"


def test_sample_text_truncates_at_sample_size(sampler, tmp_path):
    p = tmp_path / "big.txt"
    p.write_text("x" * (SAMPLE_SIZE * 3), encoding="utf-8")
    content, _ = sampler._sample_text(p)
    assert content is not None
    assert len(content) == SAMPLE_SIZE


def test_sample_text_exception_returns_none(sampler, tmp_path):
    missing = tmp_path / "gone.txt"
    assert sampler._sample_text(missing) == (None, [])


def test_csv_routes_through_text(sampler, tmp_path):
    p = tmp_path / "data.csv"
    p.write_text("name,amount\nfoo,10\nbar,20\n", encoding="utf-8")
    content, keywords = sampler._read_content_sample(p, "text/csv")
    assert content is not None
    assert "name" in keywords or "amount" in keywords


def test_read_content_sample_text_via_mime_only(sampler, tmp_path):
    # Extension not special-cased but mime says text -> text path.
    p = tmp_path / "readme.rst"  # .rst is in TEXT_EXTENSIONS
    p.write_text("documentation content here", encoding="utf-8")
    content, keywords = sampler._read_content_sample(p, "text/x-rst")
    assert content is not None
    assert "documentation" in keywords


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Source-code extraction
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_code_extracts_imports_functions_classes(sampler, tmp_path):
    p = tmp_path / "mod.py"
    p.write_text(
        "import os\n"
        "from pathlib import Path\n"
        "def fetch():\n"
        "    return helper()\n"
        "class Widget:\n"
        "    pass\n"
        "async def go():\n"
        "    await thing()\n",
        encoding="utf-8",
    )
    content, keywords = sampler._sample_code(p)
    assert content is not None
    assert "os" in keywords
    assert "pathlib" in keywords
    assert "fetch" in keywords  # plain def captured by the function regex
    assert "Widget" in keywords
    assert "async" in keywords  # async/await captured as code keywords
    assert "await" in keywords


def test_sample_code_exception_returns_none(sampler, tmp_path):
    missing = tmp_path / "nope.py"
    assert sampler._sample_code(missing) == (None, [])


def test_extract_keywords_from_code_respects_limit(sampler):
    text = "\n".join(f"def fn_{i}():\n    pass" for i in range(200))
    kws = sampler._extract_keywords_from_code(text)
    assert len(kws) <= KEYWORD_LIMIT


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# JSON extraction
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_json_valid_extracts_keys(sampler, tmp_path):
    p = tmp_path / "conf.json"
    p.write_text(json.dumps({"database": {"host": "x"}, "port": 5432}), encoding="utf-8")
    content, keywords = sampler._sample_json(p)
    assert content is not None
    assert "database" in keywords
    assert "host" in keywords
    assert "port" in keywords


def test_sample_json_invalid_falls_back_to_text(sampler, tmp_path):
    p = tmp_path / "broken.json"
    p.write_text("{ not valid json broker payload payload }", encoding="utf-8")
    content, keywords = sampler._sample_json(p)
    assert content is not None
    assert "payload" in keywords


def test_sample_json_exception_returns_none(sampler, tmp_path):
    missing = tmp_path / "absent.json"
    assert sampler._sample_json(missing) == (None, [])


def test_extract_json_keys_list_and_depth(sampler):
    data = {
        "top": [
            {"a": 1, "b": {"c": {"d": {"e": "too-deep"}}}},
            {"f": 2},
        ]
    }
    keys = sampler._extract_json_keys(data)
    assert "top" in keys
    assert "a" in keys
    assert "f" in keys
    # Depth limit prevents reaching 'e' (depth > 3)
    assert "e" not in keys


def test_extract_json_keys_depth_guard(sampler):
    assert sampler._extract_json_keys({"x": 1}, depth=4) == []


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# PDF extraction (mocked fitz) + optional-dependency absence
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_pdf_missing_dependency(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_FITZ", False)
    p = tmp_path / "x.pdf"
    p.write_bytes(b"%PDF-1.4")
    assert sampler._sample_pdf(p) == (None, [])


def test_sample_pdf_extracts_first_two_pages(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_FITZ", True)
    monkeypatch.setattr(
        cs, "fitz", _FakeFitz(["invoice ledger", "second page", "third page"]), raising=False
    )
    p = tmp_path / "report.pdf"
    p.write_bytes(b"%PDF-1.4")
    content, keywords = sampler._sample_pdf(p)
    assert content is not None
    assert "third" not in content  # only first 2 pages
    assert "invoice" in keywords


def test_sample_pdf_truncates(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_FITZ", True)
    monkeypatch.setattr(cs, "fitz", _FakeFitz(["word " * SAMPLE_SIZE]), raising=False)
    p = tmp_path / "long.pdf"
    p.write_bytes(b"%PDF-1.4")
    content, _ = sampler._sample_pdf(p)
    assert content is not None
    assert len(content) <= SAMPLE_SIZE


def test_sample_pdf_exception_returns_none(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_FITZ", True)
    monkeypatch.setattr(cs, "fitz", _FakeFitz([], raise_on_open=True), raising=False)
    p = tmp_path / "corrupt.pdf"
    p.write_bytes(b"%PDF-1.4")
    assert sampler._sample_pdf(p) == (None, [])


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# DOCX extraction (mocked python-docx)
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_docx_missing_dependency(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_DOCX", False)
    p = tmp_path / "x.docx"
    p.write_bytes(b"PK\x03\x04")
    assert sampler._sample_docx(p) == (None, [])


def test_sample_docx_extracts_paragraphs(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_DOCX", True)

    def fake_document(path):
        return _FakeDocxDoc(["contract clause one", "  ", "indemnification terms"])

    monkeypatch.setattr(cs, "Document", fake_document, raising=False)
    p = tmp_path / "agreement.docx"
    p.write_bytes(b"PK\x03\x04")
    content, keywords = sampler._sample_docx(p)
    assert content is not None
    assert "contract" in keywords
    assert "clause" in keywords


def test_sample_docx_exception_returns_none(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_DOCX", True)

    def boom(path):
        raise RuntimeError("bad docx")

    monkeypatch.setattr(cs, "Document", boom, raising=False)
    p = tmp_path / "bad.docx"
    p.write_bytes(b"PK\x03\x04")
    assert sampler._sample_docx(p) == (None, [])


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# XLSX / spreadsheet extraction (mocked openpyxl)
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_xlsx_missing_dependency(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_OPENPYXL", False)
    p = tmp_path / "x.xlsx"
    p.write_bytes(b"PK\x03\x04")
    assert sampler._sample_xlsx(p) == (None, [])


def test_sample_xlsx_extracts_rows(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_OPENPYXL", True)
    rows = [("Revenue", "Expense"), (100, None), ("balance", "ledger")]

    def fake_load_workbook(path, read_only=True, data_only=True):
        return _FakeWorkbook(rows)

    monkeypatch.setattr(cs, "load_workbook", fake_load_workbook, raising=False)
    p = tmp_path / "book.xlsx"
    p.write_bytes(b"PK\x03\x04")
    content, keywords = sampler._sample_xlsx(p)
    assert content is not None
    assert "revenue" in keywords
    # None cell values are skipped without error
    assert "None" not in content


def test_sample_xlsx_stops_after_eleven_rows(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_OPENPYXL", True)
    rows = [(f"row{i}",) for i in range(50)]

    def fake_load_workbook(path, read_only=True, data_only=True):
        return _FakeWorkbook(rows)

    monkeypatch.setattr(cs, "load_workbook", fake_load_workbook, raising=False)
    p = tmp_path / "wide.xlsx"
    p.write_bytes(b"PK\x03\x04")
    content, _ = sampler._sample_xlsx(p)
    assert content is not None
    assert "row11" not in content  # header + 10 data rows -> index 0..10 only
    assert "row10" in content


def test_sample_xlsx_exception_returns_none(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_OPENPYXL", True)

    def boom(path, read_only=True, data_only=True):
        raise RuntimeError("bad xlsx")

    monkeypatch.setattr(cs, "load_workbook", boom, raising=False)
    p = tmp_path / "bad.xlsx"
    p.write_bytes(b"PK\x03\x04")
    assert sampler._sample_xlsx(p) == (None, [])


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# SQLite extraction (real sqlite)
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_sqlite_extracts_tables_and_columns(sampler, tmp_path):
    p = tmp_path / "store.db"
    conn = sqlite3.connect(p)
    conn.execute("CREATE TABLE customers (customer_id INTEGER, full_name TEXT)")
    conn.execute("CREATE TABLE orders (order_id INTEGER, total REAL)")
    conn.commit()
    conn.close()

    content, keywords = sampler._sample_sqlite(p)
    assert content is not None
    assert "customers" in keywords
    assert "customer_id" in keywords
    assert "orders" in keywords
    assert content.startswith("Tables:")


def test_sample_sqlite_non_database_returns_none(sampler, tmp_path):
    p = tmp_path / "fake.db"
    p.write_bytes(b"this is definitely not a sqlite database file")
    assert sampler._sample_sqlite(p) == (None, [])


def test_read_content_sample_dispatches_sqlite(sampler, tmp_path):
    p = tmp_path / "d.sqlite3"
    conn = sqlite3.connect(p)
    conn.execute("CREATE TABLE t (col_a INTEGER)")
    conn.commit()
    conn.close()
    content, keywords = sampler._read_content_sample(p, "application/x-sqlite3")
    assert "col_a" in keywords


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Binary / archive / unsupported paths
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_read_content_sample_binary_returns_none(sampler, tmp_path):
    p = tmp_path / "img.png"
    p.write_bytes(PNG_SIGNATURE)
    assert sampler._read_content_sample(p, "image/png") == (None, [])


def test_read_content_sample_archive_returns_none(sampler, tmp_path):
    p = tmp_path / "bundle.zip"
    p.write_bytes(bytes.fromhex("504b0304") + b"\x00" * 20)
    assert sampler._read_content_sample(p, "application/zip") == (None, [])


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Keyword extraction primitives
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_extract_keywords_filters_stopwords_and_short(sampler):
    kws = sampler._extract_keywords_from_text("the be to of a in it xy zzz reactor reactor")
    assert "the" not in kws  # stopword
    assert "xy" not in kws  # too short (< 3)
    assert "reactor" in kws


def test_extract_keywords_respects_limit(sampler):
    text = " ".join(f"unique_token_{i}" for i in range(300))
    kws = sampler._extract_keywords_from_text(text)
    assert len(kws) <= KEYWORD_LIMIT


def test_extract_keywords_empty_text(sampler):
    assert sampler._extract_keywords_from_text("") == []


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Domain detection (all four stages)
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_detect_domain_stage1_extension(sampler, tmp_path):
    p = tmp_path / "script.py"
    domain, conf = sampler._detect_domain(p, ".py", None, [])
    assert domain == "PROG"
    assert conf == 0.95


def test_detect_domain_stage2_path(sampler, tmp_path):
    p = Path("/archive/tax/return_1040.dat")
    domain, conf = sampler._detect_domain(p, ".dat", None, [])
    assert domain == "TAX"
    assert conf == 0.85


def test_detect_domain_stage3_content(sampler, tmp_path):
    p = Path("/generic/file.dat")
    domain, conf = sampler._detect_domain(p, ".dat", "quarterly invoice and revenue report", [])
    assert domain == "FIN"
    assert conf == 0.70


def test_detect_domain_stage3_keywords(sampler):
    p = Path("/generic/file.dat")
    domain, conf = sampler._detect_domain(p, ".dat", None, ["patient", "diagnosis"])
    assert domain == "MED"
    assert conf == 0.70


def test_detect_domain_stage4_unknown(sampler, tmp_path):
    p = tmp_path / "generic" / "file.dat"
    domain, conf = sampler._detect_domain(p, ".dat", "totally neutral prose here", [])
    assert domain == "UNKNOWN"
    assert conf == 0.0


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Hashing (sha256 + xxhash / md5 fallback + thresholds)
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_compute_hashes_sha256_correct(sampler, tmp_path):
    content = b"hash me please" * 100
    p = tmp_path / "h.bin"
    p.write_bytes(content)
    sha, fast = sampler._compute_hashes(p)
    assert sha == hashlib.sha256(content).hexdigest()
    assert fast  # non-empty fast hash


def test_compute_hashes_md5_fallback(sampler, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "HAS_XXHASH", False)
    content = b"fallback content"
    p = tmp_path / "m.bin"
    p.write_bytes(content)
    sha, fast = sampler._compute_hashes(p)
    assert sha == hashlib.sha256(content).hexdigest()
    assert fast == hashlib.md5(content).hexdigest()


def test_compute_hashes_exception_returns_empty(sampler, tmp_path):
    missing = tmp_path / "nofile.bin"
    assert sampler._compute_hashes(missing) == ("", "")


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Full sample_file happy paths
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_file_text_full(sampler, tmp_path):
    p = tmp_path / "notes.txt"
    p.write_text("neutral prose about widgets and gadgets", encoding="utf-8")
    fs = sampler.sample_file(p)
    assert isinstance(fs, FileSample)
    assert fs.filename == "notes.txt"
    assert fs.extension == ".txt"
    assert fs.mime_type == "text/plain"
    assert fs.is_binary is False
    assert fs.content_sample is not None
    assert fs.keywords
    assert len(fs.sha256) == 64
    assert fs.xxhash
    assert fs.size_bytes == p.stat().st_size
    assert fs.extraction_ms >= 0.0


def test_sample_file_binary_png(sampler, tmp_path):
    p = tmp_path / "pixel.png"
    p.write_bytes(PNG_SIGNATURE)
    fs = sampler.sample_file(p)
    assert fs.mime_type == "image/png"
    assert fs.is_binary is True
    assert fs.content_sample is None
    assert fs.keywords == []
    assert fs.file_signature.startswith("89504e47")


def test_sample_file_code_domain(sampler, tmp_path):
    p = tmp_path / "app.py"
    p.write_text("import sys\n\ndef main():\n    pass\n", encoding="utf-8")
    fs = sampler.sample_file(p)
    assert fs.detected_domain == "PROG"
    assert fs.domain_confidence == 0.95


# â”€â”€ size / truncation limits inside sample_file â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_file_skips_sampling_for_large_files(sampler, tmp_path):
    real = tmp_path / "huge.txt"
    real.write_text("small on disk but reported huge", encoding="utf-8")
    fake = _FakeStatPath(real, size=200_000_000)  # > 100MB sampling cap
    fs = sampler.sample_file(fake)  # type: ignore[arg-type]
    assert fs.content_sample is None
    assert fs.keywords == []
    # Still under 1GB hash threshold -> hashes computed
    assert len(fs.sha256) == 64


def test_sample_file_skips_hashing_above_threshold(sampler, tmp_path):
    p = tmp_path / "data.txt"
    p.write_text("content that would normally be hashed", encoding="utf-8")
    sampler._hash_threshold = 5  # force size >= threshold
    fs = sampler.sample_file(p)
    assert fs.sha256 == ""
    assert fs.xxhash == ""
    # Content still sampled (size below 100MB cap)
    assert fs.content_sample is not None


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Exception paths in sample_file
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_file_permission_error(sampler, tmp_path):
    real = tmp_path / "secret.txt"
    real.write_text("locked", encoding="utf-8")
    fake = _FakeStatPath(real, stat_exc=PermissionError("denied"))
    fs = sampler.sample_file(fake)  # type: ignore[arg-type]
    assert fs.is_binary is True
    assert fs.mime_type == "application/octet-stream"
    assert fs.detected_domain == "UNKNOWN"
    assert fs.content_sample is None
    assert fs.filename == "secret.txt"


def test_sample_file_missing_file_os_error(sampler, tmp_path):
    missing = tmp_path / "vanished.txt"  # never created
    fs = sampler.sample_file(missing)
    assert isinstance(fs, FileSample)
    assert fs.mime_type == "application/octet-stream"
    assert fs.size_bytes == 0
    assert fs.detected_domain == "UNKNOWN"


def test_sample_file_unexpected_exception(sampler, tmp_path):
    real = tmp_path / "weird.txt"
    real.write_text("data", encoding="utf-8")
    fake = _FakeStatPath(real, stat_exc=ValueError("unexpected"))
    fs = sampler.sample_file(fake)  # type: ignore[arg-type]
    assert isinstance(fs, FileSample)
    assert fs.is_binary is True
    assert fs.size_bytes >= 0


def test_create_error_sample_stat_failure_zero_size(sampler, tmp_path):
    real = tmp_path / "err.txt"
    real.write_text("x", encoding="utf-8")
    fake = _FakeStatPath(real, stat_exc=OSError("no stat"))
    fs = sampler._create_error_sample(fake, "boom")  # type: ignore[arg-type]
    assert fs.size_bytes == 0
    assert fs.detected_domain == "UNKNOWN"


def test_create_error_sample_reads_size_when_possible(sampler, tmp_path):
    p = tmp_path / "readable.txt"
    p.write_text("abcdef", encoding="utf-8")
    fs = sampler._create_error_sample(p, "some error")
    assert fs.size_bytes == 6
    assert fs.filename == "readable.txt"
    assert fs.content_sample is None


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Batch + parallel + async semaphore
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€


def test_sample_batch_returns_all(sampler, tmp_path):
    paths = []
    for i in range(5):
        p = tmp_path / f"f{i}.txt"
        p.write_text(f"file number {i} content", encoding="utf-8")
        paths.append(p)
    results = _run(sampler.sample_batch(paths))
    assert len(results) == 5
    assert all(isinstance(r, FileSample) for r in results)


def test_sample_batch_semaphore_handles_many(sampler, tmp_path):
    # More paths than the internal semaphore limit (100) to exercise waiting.
    paths = []
    for i in range(150):
        p = tmp_path / f"g{i}.txt"
        p.write_text("payload", encoding="utf-8")
        paths.append(p)
    results = _run(sampler.sample_batch(paths))
    assert len(results) == 150
    assert all(isinstance(r, FileSample) for r in results)


def test_sample_files_parallel_ok(sampler, tmp_path):
    paths = []
    for i in range(4):
        p = tmp_path / f"p{i}.txt"
        p.write_text("parallel content", encoding="utf-8")
        paths.append(p)
    results = _run(sampler.sample_files_parallel(paths, max_workers=4))
    assert len(results) == 4
    assert all(isinstance(r, FileSample) for r in results)


def test_sample_files_parallel_maps_exceptions_to_none(sampler, tmp_path, monkeypatch):
    good = tmp_path / "good.txt"
    good.write_text("fine", encoding="utf-8")
    bad = tmp_path / "bad.txt"
    bad.write_text("boom", encoding="utf-8")

    original = ContentSampler.sample_file

    def flaky(self, path):
        if Path(str(path)).name == "bad.txt":
            raise RuntimeError("sampling blew up")
        return original(self, path)

    monkeypatch.setattr(ContentSampler, "sample_file", flaky)
    results = _run(sampler.sample_files_parallel([good, bad], max_workers=2))
    assert len(results) == 2
    assert isinstance(results[0], FileSample)
    assert results[1] is None
