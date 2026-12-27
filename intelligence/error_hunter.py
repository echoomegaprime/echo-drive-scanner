"""
Error Hunter — Scan files for error patterns locally.
================================================================================
Scans log files and code for tracebacks, exceptions, and error patterns.
Deduplicates within the scan. No network transport is admitted.
"""

from __future__ import annotations

# ─── Config ──────────────────────────────────────────────────────────────────
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from loguru import logger
from pydantic import BaseModel, Field

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB for log files
LOG_EXTENSIONS = {".log", ".out", ".err"}
CODE_EXTENSIONS = {".py", ".js", ".ts", ".tsx", ".jsx"}

# ─── Error Patterns ──────────────────────────────────────────────────────────

PYTHON_TRACEBACK = re.compile(
    r"Traceback \(most recent call last\):\n"
    r"(?:  File .+\n    .+\n)+"
    r"(\w+(?:Error|Exception|Warning)): (.+)",
    re.MULTILINE,
)

PYTHON_EXCEPTION_LINE = re.compile(r"(?:raise\s+)?(\w+(?:Error|Exception|Warning))\s*\(([^)]*)\)")

PYTHON_EXCEPT_BLOCK = re.compile(
    r"except\s+(\w+(?:Error|Exception)?(?:\s*,\s*\w+(?:Error|Exception)?)*)\s*(?:as\s+\w+)?\s*:"
)

JS_ERROR_PATTERN = re.compile(
    r"(?:throw new |catch\s*\(\s*\w+\s*\)\s*\{[^}]*)"
    r"(\w+Error)\s*\(([^)]*)\)",
)

LOG_ERROR_LINE = re.compile(
    r"(?:ERROR|CRITICAL|FATAL)\s*[|\]:]\s*(.+)",
    re.IGNORECASE,
)

LOG_EXCEPTION = re.compile(
    r"(\w+(?:Error|Exception|Failure))\s*:\s*(.+)",
)

HTTP_ERROR = re.compile(
    r"(?:status[_\s]?code|HTTP)\s*[=:]\s*([45]\d{2})\b.*?(?:message|detail|error)\s*[=:]\s*['\"]?([^'\"}\n]+)",
    re.IGNORECASE,
)


# ─── Models ──────────────────────────────────────────────────────────────────


class ErrorPattern(BaseModel):
    error_type: str
    message: str
    source_file: str
    module: str = ""
    function: str = ""
    line_number: int = 0
    frequency: int = 1
    severity: str = "medium"
    category: str = "runtime"
    fingerprint: str = ""

    def compute_fingerprint(self) -> str:
        """Generate a dedup fingerprint."""
        normalized_msg = re.sub(r"[\d]+", "N", self.message)
        normalized_msg = re.sub(r"['\"].*?['\"]", "STR", normalized_msg)
        normalized_msg = re.sub(r"/[\w/.-]+", "PATH", normalized_msg)
        self.fingerprint = f"{self.error_type}::{normalized_msg[:100]}"
        return self.fingerprint


class ErrorHuntResult(BaseModel):
    total_patterns_found: int = 0
    unique_patterns: int = 0
    new_templates_created: int = 0
    existing_templates_matched: int = 0
    files_scanned: int = 0
    patterns: list[ErrorPattern] = Field(default_factory=list)
    top_errors: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


# ─── Error Hunter ────────────────────────────────────────────────────────────


class ErrorHunter:
    """Scan files for error patterns locally."""

    def __init__(self, db: Any) -> None:
        self.db = db

    async def hunt(self, scan_id: int, max_files: int = 500) -> ErrorHuntResult:
        """Run full error hunting pipeline."""
        result = ErrorHuntResult()

        files = self.db.list_files(scan_id=scan_id, limit=max_files * 2)
        target_files = [f for f in files if self._is_scannable(f)][:max_files]

        logger.info(f"Error hunting across {len(target_files)} files from scan {scan_id}")

        all_patterns: list[ErrorPattern] = []
        for f in target_files:
            fpath = f.path if hasattr(f, "path") else f.get("path", "")
            try:
                patterns = self._scan_file(fpath)
                all_patterns.extend(patterns)
                result.files_scanned += 1
            except Exception as e:
                result.errors.append(f"{fpath}: {e}")

        # Compute fingerprints and deduplicate
        fingerprint_groups: dict[str, list[ErrorPattern]] = defaultdict(list)
        for p in all_patterns:
            p.compute_fingerprint()
            fingerprint_groups[p.fingerprint].append(p)

        deduped: list[ErrorPattern] = []
        for _fp, group in fingerprint_groups.items():
            representative = group[0]
            representative.frequency = len(group)
            deduped.append(representative)

        result.total_patterns_found = len(all_patterns)
        result.unique_patterns = len(deduped)
        result.patterns = sorted(deduped, key=lambda x: x.frequency, reverse=True)

        logger.bind(operation="error_hunt", outbound=False).debug("Keeping scan results local")

        # Build top errors
        result.top_errors = [
            {
                "error_type": p.error_type,
                "message": p.message[:200],
                "frequency": p.frequency,
                "severity": p.severity,
                "source": p.source_file,
            }
            for p in result.patterns[:20]
        ]

        logger.info(
            f"Error hunt complete: {result.total_patterns_found} found, "
            f"{result.unique_patterns} unique, {result.new_templates_created} remote templates"
        )
        return result

    def _is_scannable(self, f: Any) -> bool:
        """Check if file should be scanned for errors."""
        fpath = f.path if hasattr(f, "path") else f.get("path", "")
        ext = Path(fpath).suffix.lower()
        size = f.size_bytes if hasattr(f, "size_bytes") else f.get("size_bytes", 0)
        return ext in (LOG_EXTENSIONS | CODE_EXTENSIONS) and 0 < size < MAX_FILE_SIZE

    def _scan_file(self, path: str) -> list[ErrorPattern]:
        """Scan a single file for error patterns."""
        try:
            content = Path(path).read_text(encoding="utf-8", errors="replace")
        except (OSError, PermissionError):
            return []

        ext = Path(path).suffix.lower()
        patterns: list[ErrorPattern] = []

        if ext == ".py":
            patterns.extend(self._scan_python(content, path))
        elif ext in (".js", ".ts", ".tsx", ".jsx"):
            patterns.extend(self._scan_javascript(content, path))
        elif ext in LOG_EXTENSIONS:
            patterns.extend(self._scan_log(content, path))

        return patterns

    def _scan_python(self, content: str, path: str) -> list[ErrorPattern]:
        """Scan Python file for error patterns."""
        patterns: list[ErrorPattern] = []

        # Full tracebacks
        for m in PYTHON_TRACEBACK.finditer(content):
            patterns.append(
                ErrorPattern(
                    error_type=m.group(1),
                    message=m.group(2).strip()[:500],
                    source_file=path,
                    severity=self._classify_severity(m.group(1)),
                    category="traceback",
                )
            )

        # Raised exceptions
        for m in PYTHON_EXCEPTION_LINE.finditer(content):
            patterns.append(
                ErrorPattern(
                    error_type=m.group(1),
                    message=m.group(2).strip().strip("'\"")[:500],
                    source_file=path,
                    severity=self._classify_severity(m.group(1)),
                    category="raised",
                )
            )

        # Except blocks (what errors are being caught)
        for m in PYTHON_EXCEPT_BLOCK.finditer(content):
            for exc_type in re.split(r"\s*,\s*", m.group(1)):
                exc_type = exc_type.strip()
                if exc_type and exc_type != "Exception":
                    patterns.append(
                        ErrorPattern(
                            error_type=exc_type,
                            message=f"Caught in {Path(path).name}",
                            source_file=path,
                            severity="low",
                            category="handled",
                        )
                    )

        return patterns

    def _scan_javascript(self, content: str, path: str) -> list[ErrorPattern]:
        """Scan JS/TS file for error patterns."""
        patterns: list[ErrorPattern] = []

        for m in JS_ERROR_PATTERN.finditer(content):
            patterns.append(
                ErrorPattern(
                    error_type=m.group(1),
                    message=m.group(2).strip().strip("'\"")[:500],
                    source_file=path,
                    severity=self._classify_severity(m.group(1)),
                    category="thrown",
                )
            )

        # Console.error calls
        for m in re.finditer(r"console\.error\s*\(\s*['\"`]([^'\"`]+)", content):
            patterns.append(
                ErrorPattern(
                    error_type="ConsoleError",
                    message=m.group(1)[:500],
                    source_file=path,
                    severity="low",
                    category="logged",
                )
            )

        return patterns

    def _scan_log(self, content: str, path: str) -> list[ErrorPattern]:
        """Scan log file for error patterns."""
        patterns: list[ErrorPattern] = []

        for m in LOG_ERROR_LINE.finditer(content):
            msg = m.group(1).strip()[:500]
            exc_match = LOG_EXCEPTION.search(msg)
            if exc_match:
                patterns.append(
                    ErrorPattern(
                        error_type=exc_match.group(1),
                        message=exc_match.group(2).strip()[:500],
                        source_file=path,
                        severity=self._classify_severity(exc_match.group(1)),
                        category="log",
                    )
                )
            else:
                patterns.append(
                    ErrorPattern(
                        error_type="LogError",
                        message=msg,
                        source_file=path,
                        severity="medium",
                        category="log",
                    )
                )

        for m in HTTP_ERROR.finditer(content):
            status = int(m.group(1))
            patterns.append(
                ErrorPattern(
                    error_type=f"HTTP{status}",
                    message=m.group(2).strip()[:500],
                    source_file=path,
                    severity="high" if status >= 500 else "medium",
                    category="http",
                )
            )

        return patterns

    @staticmethod
    def _classify_severity(error_type: str) -> str:
        """Classify error severity based on type name."""
        critical = {"SystemExit", "MemoryError", "RecursionError", "SystemError"}
        high = {
            "ConnectionError",
            "TimeoutError",
            "PermissionError",
            "FileNotFoundError",
            "ImportError",
            "ModuleNotFoundError",
            "DatabaseError",
            "IntegrityError",
        }
        low = {"DeprecationWarning", "FutureWarning", "UserWarning", "SyntaxWarning"}

        if error_type in critical:
            return "critical"
        if error_type in high:
            return "high"
        if error_type in low:
            return "low"
        return "medium"
