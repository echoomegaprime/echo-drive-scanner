"""Exhaustive coverage suite for intelligence.function_library.

Covers AST extraction of sync/async functions, every argument kind
(positional-only, regular, defaults, *args, keyword-only, **kwargs) with and
without annotations, return annotations, decorators, methods inside classes,
duplicate function names, syntax-error handling, the quality-score rubric,
body/docstring truncation, body-hash normalization, the JS/TS regex extractor,
secret scanning with masked previews, schema/prompt/config/endpoint/error/
credential extraction, and the ``extract_all`` batch dispatcher (python, js and
unsupported-language paths) including every result counter.

Every extractor here takes an in-memory ``content`` string plus a ``Path`` (the
module never touches the filesystem), so all fixtures are literal source
snippets -- no temp files, no network, no external parsers.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from textwrap import dedent

from intelligence.function_library import (
    _body_hash,
    _mask_secret,
    _quality_score,
    detect_patterns,
    extract_all,
    extract_api_endpoints,
    extract_configs,
    extract_credential_refs,
    extract_errors,
    extract_js_functions,
    extract_prompts,
    extract_python_functions,
    extract_schemas,
    scan_secrets,
)

PY = Path("module.py")
JS = Path("app.js")
TS = Path("types.ts")
TXT = Path("notes.txt")


def _first_func(src: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    """Parse ``src`` and return its first top-level function node."""
    node = ast.parse(dedent(src)).body[0]
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    return node


def _by_name(records: list[dict], name: str) -> dict:
    matches = [r for r in records if r["name"] == name]
    assert len(matches) == 1, f"expected exactly one {name!r}, got {len(matches)}"
    return matches[0]


# ── _body_hash ────────────────────────────────────────────────────────────


def test_body_hash_is_whitespace_normalized_and_16_hex():
    h = _body_hash("  a   b\n\tc  ")
    assert h == _body_hash("a b c")
    assert len(h) == 16
    assert all(c in "0123456789abcdef" for c in h)
    # Matches an md5 prefix of the normalized string.
    assert h == hashlib.md5(b"a b c").hexdigest()[:16]


def test_body_hash_differs_for_different_content():
    assert _body_hash("return 1") != _body_hash("return 2")


# ── _quality_score rubric ─────────────────────────────────────────────────


def test_quality_score_minimal_short_function():
    # No docstring/returns/args/try/async; 1 line < 5 -> only the +5 length bonus.
    node = _first_func("def f():\n    pass\n")
    assert _quality_score(node) == 5


def test_quality_score_partial_type_hints_ratio_rounds_down():
    # 1 of 3 args typed -> int(0.333 * 20) == 6; 1 line -> +5. No other bonuses.
    node = _first_func("def h(a: int, b, c):\n    return 1\n")
    assert _quality_score(node) == 6 + 5


def test_quality_score_five_line_body_hits_length_band():
    src = (
        "def g(a, b):\n"
        "    x = 1\n"
        "    y = 2\n"
        "    z = 3\n"
        "    w = 4\n"
        "    return a\n"
    )
    # end-start == 5 -> in 5..50 band -> +20; untyped args & no doc -> nothing else.
    assert _quality_score(_first_func(src)) == 20


def test_quality_score_long_body_gets_no_length_bonus():
    body = "\n".join(f"    x{i} = {i}" for i in range(60))
    node = _first_func(f"def big():\n{body}\n")
    # >50 lines -> length branch contributes 0; nothing else applies.
    assert _quality_score(node) == 0


def test_quality_score_caps_at_100_with_every_bonus():
    src = """
    async def full(a: int, b: int) -> int:
        \"\"\"Docstring counts for 25.\"\"\"
        try:
            u = 1
            v = 2
            w = 3
            t = 4
        except Exception:
            pass
        return a + b
    """
    node = _first_func(src)
    # 25 doc + 15 return + 20 typed(2/2) + 20 length + 10 try + 10 async = 100.
    assert _quality_score(node) == 100


# ── extract_python_functions: signatures & records ────────────────────────


def test_python_full_arg_kinds_signature_and_arg_count():
    src = dedent(
        """
        async def foo(a, /, b, *args, c, **kw) -> int:
            return 0
        """
    )
    (rec,) = extract_python_functions(PY, src)
    assert rec["signature"] == "async def foo(a, /, b, *args, c, **kw) -> int"
    assert rec["is_async"] is True
    assert rec["language"] == "python"
    assert rec["file_path"] == str(PY)
    # posonly(1)+regular(1)+kwonly(1)+vararg(1)+kwarg(1)
    assert rec["arg_count"] == 5


def test_python_keyword_only_star_without_vararg():
    (rec,) = extract_python_functions(PY, "def f(a, *, b):\n    return b\n")
    assert rec["signature"] == "def f(a, *, b)"
    assert rec["arg_count"] == 2
    assert rec["is_async"] is False


def test_python_annotations_rendered_on_all_arg_kinds():
    src = "def f(a: int, *args: str, **kw: float) -> None:\n    return None\n"
    (rec,) = extract_python_functions(PY, src)
    assert rec["signature"] == "def f(a: int, *args: str, **kw: float) -> None"


def test_python_defaults_are_not_rendered_in_signature():
    # Current behaviour: default values are intentionally dropped from signatures.
    (rec,) = extract_python_functions(PY, "def f(a=1, b=2):\n    return a\n")
    assert rec["signature"] == "def f(a, b)"


def test_python_positional_only_slash_placement():
    (rec,) = extract_python_functions(PY, "def f(a, b, /, c):\n    return c\n")
    assert rec["signature"] == "def f(a, b, /, c)"


def test_python_decorator_excluded_from_body_and_lineno():
    src = dedent(
        """
        @staticmethod
        def decorated(x):
            return x
        """
    ).strip()
    (rec,) = extract_python_functions(PY, src)
    # lineno points at the `def`, not the decorator.
    assert rec["line_number"] == 2
    assert "@staticmethod" not in rec["body"]
    assert rec["body"].startswith("def decorated(x):")


def test_python_methods_extracted_class_itself_not():
    src = dedent(
        """
        class Thing:
            def method(self):
                return 1
        """
    )
    recs = extract_python_functions(PY, src)
    assert [r["name"] for r in recs] == ["method"]


def test_python_duplicate_names_both_extracted_distinct_hashes():
    src = dedent(
        """
        def foo():
            return 1

        def foo():
            return 2
        """
    )
    recs = extract_python_functions(PY, src)
    assert len(recs) == 2
    assert {r["name"] for r in recs} == {"foo"}
    assert recs[0]["body_hash"] != recs[1]["body_hash"]


def test_python_syntax_error_returns_empty():
    assert extract_python_functions(PY, "def broken(:\n    pass\n") == []


def test_python_pattern_detection_in_body():
    src = dedent(
        """
        def do_work():
            \"\"\"Retry with backoff on failure.\"\"\"
            for attempt in range(3):
                pass
        """
    )
    (rec,) = extract_python_functions(PY, src)
    assert "retry_backoff" in rec["patterns"]


def test_python_docstring_truncated_to_500():
    doc = "x" * 600
    src = f'def f():\n    """{doc}"""\n    return 1\n'
    (rec,) = extract_python_functions(PY, src)
    assert len(rec["docstring"]) == 500
    assert rec["body"][:4000] == rec["body"]  # body capped at 4000


def test_python_sync_prefix_and_metadata():
    (rec,) = extract_python_functions(PY, "def plain():\n    return 1\n")
    assert rec["signature"].startswith("def plain(")
    assert rec["is_async"] is False
    assert rec["quality_score"] >= 0


# ── extract_js_functions ──────────────────────────────────────────────────


def test_js_async_function_declaration():
    (rec,) = extract_js_functions(JS, "async function fetchData(url, opts) {\n  return 1;\n}")
    assert rec["name"] == "fetchData"
    assert rec["is_async"] is True
    assert rec["signature"] == "async function fetchData(url, opts)"
    assert rec["arg_count"] == 2
    assert rec["language"] == "javascript"
    assert rec["quality_score"] == 40


def test_js_arrow_const_no_args():
    (rec,) = extract_js_functions(JS, "const noop = () => {\n  return;\n}")
    assert rec["name"] == "noop"
    assert rec["is_async"] is False
    assert rec["signature"] == "function noop()"
    assert rec["arg_count"] == 0


def test_js_async_arrow_const():
    (rec,) = extract_js_functions(JS, "const load = async (x) => {\n  return x;\n}")
    assert rec["name"] == "load"
    assert rec["is_async"] is True
    assert rec["signature"] == "async function load(x)"
    assert rec["arg_count"] == 1


def test_ts_suffix_reports_typescript_language():
    (rec,) = extract_js_functions(TS, "function typed(a) {\n  return a;\n}")
    assert rec["language"] == "typescript"


def test_js_keywords_are_not_treated_as_functions():
    content = "if (x) {\n  doThing();\n}\nfor (i) {\n  more();\n}"
    names = [r["name"] for r in extract_js_functions(JS, content)]
    assert "if" not in names
    assert "for" not in names


# ── _mask_secret & scan_secrets ───────────────────────────────────────────


def test_mask_secret_short_values_fully_hidden():
    assert _mask_secret("abc") == "****"
    assert _mask_secret("abcd") == "****"


def test_mask_secret_long_value_keeps_only_edges():
    assert _mask_secret("abcdef") == "ab…ef (len~<16)"


# Mask now reports a length BUCKET, not the exact length: `len=43` plus the
# first/last two characters is a head start on a known key format. Strictly
# less information than before; the never-stores-raw contract is unchanged.
def test_scan_secrets_masks_openai_key_and_never_stores_raw():
    raw = "sk-" + "a" * 40
    content = f"KEY = '{raw}'\n"
    findings = scan_secrets(content, PY)
    types = {f["secret_type"] for f in findings}
    assert "openai_key" in types
    hit = next(f for f in findings if f["secret_type"] == "openai_key")
    assert hit["match_preview"] == "sk…aa (len~32-63)"
    assert hit["line_number"] == 1
    # The raw secret must never survive into the preview.
    assert raw not in hit["match_preview"]


def test_scan_secrets_detects_ssn_with_line_number():
    content = "name = 'x'\nssn = 123-45-6789\n"
    findings = scan_secrets(content, PY)
    ssn = next(f for f in findings if f["secret_type"] == "ssn")
    assert ssn["match_preview"] == "12…89 (len~<16)"
    assert ssn["line_number"] == 2
    assert ssn["file_path"] == str(PY)


def test_scan_secrets_clean_content_returns_nothing():
    assert scan_secrets("total = 1 + 2\n", PY) == []


# ── detect_patterns ───────────────────────────────────────────────────────


def test_detect_patterns_single_hit_with_language():
    found = detect_patterns("class CircuitBreaker:\n    pass\n", PY)
    names = {f["pattern"] for f in found}
    assert "circuit_breaker" in names
    cb = next(f for f in found if f["pattern"] == "circuit_breaker")
    assert cb["language"] == "python"
    assert cb["file_path"] == str(PY)


def test_detect_patterns_unknown_language_for_odd_suffix():
    found = detect_patterns("def create_thing():\n    pass\n", Path("x.rb"))
    factory = next(f for f in found if f["pattern"] == "factory")
    assert factory["language"] == "unknown"


# ── extract_schemas ───────────────────────────────────────────────────────


def test_schemas_pydantic_and_typeddict_and_dataclass_form():
    content = dedent(
        """
        class User(BaseModel):
            name: str

        class Cfg(TypedDict):
            debug: bool

        class Old(dataclass):
            pass
        """
    )
    schemas = extract_schemas(content, PY, "python")
    by_name = {s["name"]: s["schema_type"] for s in schemas}
    assert by_name["User"] == "pydantic"
    assert by_name["Cfg"] == "typed_dict"
    # dataclass-by-inheritance is bucketed as typed_dict (only BaseModel => pydantic).
    assert by_name["Old"] == "typed_dict"


def test_schemas_sqlite_create_table():
    content = "CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY, path TEXT);"
    (schema,) = extract_schemas(content, PY, "python")
    assert schema["schema_type"] == "sqlite_table"
    assert schema["name"] == "files"
    assert schema["definition"].startswith("CREATE TABLE")


def test_schemas_typescript_interface():
    content = "interface Point {\n  x: number;\n  y: number;\n}"
    (schema,) = extract_schemas(content, TS, "typescript")
    assert schema["schema_type"] == "ts_interface"
    assert schema["name"] == "Point"


def test_schemas_empty_for_unknown_language():
    assert extract_schemas("class User(BaseModel): pass", PY, "ruby") == []


# ── extract_api_endpoints ─────────────────────────────────────────────────


def test_endpoints_express_and_fastapi():
    content = dedent(
        """
        app.get('/users', handler)
        router.post("/items", create)

        @app.put('/items/1')
        def update():
            pass

        @router.delete("/items/2")
        async def remove():
            pass
        """
    )
    eps = extract_api_endpoints(content, JS, "javascript")
    pairs = {(e["method"], e["path"]) for e in eps}
    assert ("GET", "/users") in pairs
    assert ("POST", "/items") in pairs
    assert ("PUT", "/items/1") in pairs
    assert ("DELETE", "/items/2") in pairs


def test_endpoints_none_when_no_routes():
    assert extract_api_endpoints("x = 1\n", PY, "python") == []


# ── extract_prompts ───────────────────────────────────────────────────────


def test_prompts_system_prompt_assignment_over_threshold():
    long = "You are a meticulous assistant that always double-checks its work."
    (p,) = extract_prompts(f'system_prompt = "{long}"\n', PY)
    assert p["prompt_type"] == "system_prompt"
    assert p["content"] == long
    assert p["length"] == len(long)


def test_prompts_chat_system_role_block():
    long = "Always be concise and never verbose, and cite your sources when possible."
    content = f'msg = {{"role": "system", "content": "{long}"}}\n'
    prompts = extract_prompts(content, PY)
    chat = next(p for p in prompts if p["prompt_type"] == "chat_system")
    assert chat["content"] == long
    assert chat["length"] == len(long)


def test_prompts_short_content_ignored():
    assert extract_prompts('system_prompt = "hi"\n', PY) == []


# ── extract_configs ───────────────────────────────────────────────────────


def test_configs_python_constant_and_env_refs():
    content = dedent(
        """
        MAX_SIZE = 1024
        os.environ["API_HOST"]
        val = process.env["API_PORT"]
        """
    )
    configs = extract_configs(content, PY, "python")
    const = next(c for c in configs if c["key"] == "MAX_SIZE")
    assert const["value_preview"] == "1024"
    assert const["language"] == "python"
    env = {c["key"]: c["value_preview"] for c in configs if c["value_preview"] == "env_var"}
    assert env["API_HOST"] == "env_var"
    assert env["API_PORT"] == "env_var"


def test_configs_non_python_only_scans_env():
    content = 'const PORT = process.env["SERVICE_PORT"];\n'
    configs = extract_configs(content, JS, "javascript")
    assert [c["key"] for c in configs] == ["SERVICE_PORT"]
    assert configs[0]["value_preview"] == "env_var"


# ── extract_errors ────────────────────────────────────────────────────────


def test_errors_python_except_block():
    content = "try:\n    x = 1\nexcept ValueError:\n    log(err)\n    raise\n"
    (err,) = extract_errors(content, PY, "python")
    assert err["exception_type"] == "ValueError"
    assert "log(err)" in err["handler_body"]
    assert err["language"] == "python"


def test_errors_javascript_catch_block():
    content = "try { risky(); } catch (e) { handle(e); }"
    (err,) = extract_errors(content, JS, "javascript")
    assert err["exception_type"] == "e"
    assert "handle(e);" in err["handler_body"]


# ── extract_credential_refs ───────────────────────────────────────────────


def test_credential_refs_capture_key_names_only():
    content = dedent(
        """
        os.environ.get("SECRET_KEY")
        token = process.env.API_TOKEN
        conn = key_load("db_pass")
        """
    )
    refs = extract_credential_refs(content, PY)
    keys = {r["credential_key"] for r in refs}
    assert {"SECRET_KEY", "API_TOKEN", "db_pass"} <= keys
    # Only the reference key is stored -- never a value field.
    assert all(set(r.keys()) == {"file_path", "credential_key"} for r in refs)


def test_credential_refs_empty_when_none_present():
    assert extract_credential_refs("total = a + b\n", PY) == []


# ── extract_all batch dispatcher & result counters ────────────────────────


def test_extract_all_python_counts_every_bucket():
    content = dedent(
        """
        API_HOST = "localhost"

        class User(BaseModel):
            name: str

        @app.get("/health")
        def health():
            \"\"\"Health check.\"\"\"
            try:
                return 1
            except ValueError:
                return 0

        SECRET = os.environ.get("DB_SECRET")
        leaked = "sk-{key}"
        """
    ).format(key="a" * 40)
    result = extract_all(PY, content)
    assert {r["name"] for r in result["functions"]} == {"health"}
    assert len(result["functions"]) == 1
    assert any(s["name"] == "User" for s in result["schemas"])
    assert ("GET", "/health") in {(e["method"], e["path"]) for e in result["endpoints"]}
    assert any(c["key"] == "API_HOST" for c in result["configs"])
    assert any(e["exception_type"] == "ValueError" for e in result["errors"])
    assert any(c["credential_key"] == "DB_SECRET" for c in result["credentials"])
    assert any(s["secret_type"] == "openai_key" for s in result["secrets"])


def test_extract_all_javascript_uses_regex_extractor():
    content = "async function main(a) {\n  return a;\n}\n"
    result = extract_all(JS, content)
    assert [f["name"] for f in result["functions"]] == ["main"]
    assert result["functions"][0]["language"] == "javascript"


def test_extract_all_unknown_language_limits_buckets():
    raw = "sk-" + "a" * 40
    long = "You are a helpful assistant that carefully follows every instruction."
    content = dedent(
        f"""
        system_prompt = "{long}"
        cfg = os.environ.get("MY_TOKEN")
        leaked = "{raw}"
        """
    )
    result = extract_all(TXT, content)
    # Structural extractors are skipped for unsupported languages...
    assert result["functions"] == []
    assert result["patterns"] == []
    assert result["schemas"] == []
    assert result["endpoints"] == []
    assert result["configs"] == []
    assert result["errors"] == []
    # ...but prompt/credential/secret scanning still runs on any file type.
    assert any(p["prompt_type"] == "system_prompt" for p in result["prompts"])
    assert any(c["credential_key"] == "MY_TOKEN" for c in result["credentials"])
    assert any(s["secret_type"] == "openai_key" for s in result["secrets"])
