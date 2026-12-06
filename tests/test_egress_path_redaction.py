"""Outbound pushes must not carry the operator's real directory layout.

``ekm_generator`` and ``assimilator`` push summaries to SHARED_BRAIN /
KNOWLEDGE_FORGE / MEMORY_PRIME when the corresponding DRIVESCAN_*_URL is set.
Three sites interpolated a raw absolute path directly into the free-text
``content`` field:

    f"- {p.name} ({p.project_type}) at {p.path}: ..."
    f"Top files: {'; '.join(f.get('path','')[-60:] ...)}"

Because the path rode inside prose rather than a ``path`` key, an audit of
payload keys reported zero leaks. It was dormant only because the URLs are unset
— setting one would have started shipping the directory layout off-box silently.

This test asserts the redaction helper, not the network call: the push path needs
a live remote, and a test that skips when unreachable would pass while proving
nothing.
"""

from __future__ import annotations

import re

RAW_PATH = re.compile(
    r"""(?ix)
    [A-Z]:[\\/]{1,2}(?:users|home)[\\/]{1,2}[^"'\s\\/]+
    | /(?:home|Users)/[^"'\s/]+
    """
)


def test_safe_path_redacts_windows_and_posix() -> None:
    from intelligence.ekm_generator import _safe_path

    for raw in (
        r"C:\Users\bobmc\echo-drive-scanner\intelligence",
        "C:/Users/bobmc/echo-drive-scanner/proptest",
        "/home/forge/secrets/keys",
        "/Users/bobmc/Documents/personal",
    ):
        out = _safe_path(raw)
        assert not RAW_PATH.search(out), f"{raw!r} survived redaction as {out!r}"
        assert out, "redaction must yield a label, not an empty string"


def test_safe_path_never_falls_back_to_the_raw_value() -> None:
    """A redaction failure must not degrade to emitting the original path.

    The helper swallows exceptions so a push is never blocked; the danger is that
    the ``except`` returns the input. Feed it something that is not a str.
    """
    from intelligence.ekm_generator import _safe_path

    class Hostile:
        def __str__(self) -> str:  # pragma: no cover - exercised via _safe_path
            raise RuntimeError("boom")

    out = _safe_path(Hostile())  # type: ignore[arg-type]
    assert out == "[path-redacted]", out


def test_no_raw_path_interpolation_remains_in_egress_source() -> None:
    """Red CI over the source itself.

    The leak was a formatting choice, not a data-flow bug, so the durable guard
    is at the text level: no outbound content string may interpolate a bare path
    attribute again.
    """
    import pathlib

    import intelligence.ekm_generator as mod

    src = pathlib.Path(str(mod.__file__)).read_text(encoding="utf-8")
    offenders = [
        line.strip()
        for line in src.splitlines()
        if re.search(r'\{p\.path\}|\bpath\b[^\n]*\[-60:\]', line)
    ]
    assert not offenders, "raw path interpolated into outbound content:\n" + "\n".join(offenders)
