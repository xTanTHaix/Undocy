"""Offline + injection hygiene: the UI must be provably self-contained.

These assertions are the machine check behind three product promises:
  1. zero external network references anywhere in the shell
  2. no markup injection primitives in shipped JS
  3. no secrets reachable from UI code paths
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

UI = Path(__file__).resolve().parent.parent / "ui"

SHIPPED_JS = sorted(UI.rglob("*.js"))
SHIPPED_CSS = sorted(UI.rglob("*.css"))
SHIPPED_HTML = sorted(UI.rglob("*.html"))

# Diagnostics may reference these strings; shipped code may not.
FORBIDDEN_JS = [
    r"\.innerHTML\s*=",
    r"\.outerHTML\s*=",
    r"insertAdjacentHTML",
    r"document\.write",
    r"eval\s*\(",
    r"new\s+Function\s*\(",
    r"setAttribute\(\s*['\"]on",
]

EXTERNAL_PATTERNS = [
    re.compile(r"https?://(?!127\.0\.0\.1|localhost)", re.IGNORECASE),
    re.compile(r"//cdn\.", re.IGNORECASE),
    re.compile(r"fonts\.googleapis", re.IGNORECASE),
    re.compile(r"unpkg\.com|jsdelivr|cdnjs", re.IGNORECASE),
]

# Namespace URIs are XML identifiers, never fetched. Strip them before scanning.
SAFE_URIS = (
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/1999/xlink",
)


def _strip_safe_uris(text: str) -> str:
    for uri in SAFE_URIS:
        text = text.replace(uri, "<svg-namespace>")
    return text


def test_ui_directory_has_expected_files():
    assert SHIPPED_HTML, "no html"
    assert len(SHIPPED_JS) >= 10, f"only {len(SHIPPED_JS)} js files"
    assert len(SHIPPED_CSS) >= 4


@pytest.mark.parametrize("path", SHIPPED_JS, ids=lambda p: p.name)
def test_no_injection_primitives(path: Path):
    text = path.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_JS:
        match = re.search(pattern, text)
        assert match is None, f"{path.name} contains forbidden primitive {pattern} at {match.start() if match else 0}"


@pytest.mark.parametrize("path", SHIPPED_JS + SHIPPED_CSS, ids=lambda p: p.name)
def test_no_external_references(path: Path):
    text = _strip_safe_uris(path.read_text(encoding="utf-8"))
    for pattern in EXTERNAL_PATTERNS:
        match = pattern.search(text)
        assert match is None, f"{path.name} references external resource: {match.group(0) if match else ''}"


@pytest.mark.parametrize("path", SHIPPED_HTML, ids=lambda p: p.name)
def test_html_is_offline_and_csp_locked(path: Path):
    text = _strip_safe_uris(path.read_text(encoding="utf-8"))
    for pattern in EXTERNAL_PATTERNS:
        assert pattern.search(text) is None

    assert "Content-Security-Policy" in text
    low = text.lower()
    assert "default-src 'none'" in low
    # Relative absolute-path assets only (served by our loopback server).
    for match in re.finditer(r'(?:src|href)="([^"]+)"', text):
        target = match.group(1)
        assert target.startswith(("/", "#")), f"unexpected asset reference {target}"


def test_no_inline_script_in_shell():
    index = (UI / "index.html").read_text(encoding="utf-8")
    # Meta CSP does not allow 'unsafe-inline' for scripts.
    assert "script-src 'self'" in index
    assert "unsafe-inline" not in index.split("<body>")[0].split("Content-Security-Policy")[1]
    assert "<script>" not in index, "shell must not contain inline script"


def test_every_view_uses_dom_builder():
    views = sorted((UI / "views").glob("*.js"))
    assert views
    for view in views:
        text = view.read_text(encoding="utf-8")
        assert "dom.js" in text, f"{view.name} does not import the DOM builder"


def test_dom_builder_rejects_html_attribute():
    dom = (UI / "dom.js").read_text(encoding="utf-8")
    assert 'key === "innerHTML"' in dom
    assert "createTextNode" in dom


def test_no_secret_material_in_ui_sources():
    # The UI must never contain a literal that looks like a credential.
    patterns = [
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    ]
    for path in SHIPPED_JS + SHIPPED_CSS + SHIPPED_HTML:
        text = path.read_text(encoding="utf-8")
        for pattern in patterns:
            assert pattern.search(text) is None, f"{path.name} contains credential-shaped literal"


def test_server_csp_constants_match_shell():
    server = (Path(__file__).resolve().parent.parent / "undocy_hub" / "server.py").read_text(encoding="utf-8")
    assert "default-src 'none'" in server
    assert "script-src 'self'" in server
    assert "object-src 'none'" in server
    assert "frame-ancestors 'self'" in server


def test_no_framework_or_build_step():
    """The shell must stay dependency free: no imports of third-party modules."""
    for path in SHIPPED_JS:
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"^\s*import\s+.*?from\s+[\"']([^\"']+)[\"']", text, re.MULTILINE):
            spec = match.group(1)
            assert spec.startswith("."), f"{path.name} imports bare module {spec}"
