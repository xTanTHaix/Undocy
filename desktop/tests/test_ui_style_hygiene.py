"""UI hygiene: the shell must not depend on inline styles or remote assets.

The Content-Security-Policy used by the shell is `style-src 'self'`, which
blocks `style="..."` attributes. Anything relying on them renders unstyled, so
this test fails the build instead of letting a visual regression ship.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

UI = Path(__file__).resolve().parent.parent / "ui"
HTML = sorted(UI.rglob("*.html"))
JS = sorted(UI.rglob("*.js"))
CSS = sorted(UI.rglob("*.css"))

INLINE_STYLE_ATTR = re.compile(r"""\sstyle\s*=\s*["']""")
STYLE_OBJECT = re.compile(r"\bstyle\s*:\s*\{")


@pytest.mark.parametrize("path", HTML, ids=lambda p: p.name)
def test_html_has_no_inline_style_attributes(path: Path):
    text = path.read_text(encoding="utf-8")
    assert INLINE_STYLE_ATTR.search(text) is None, f"{path.name} uses a style attribute"


@pytest.mark.parametrize("path", JS, ids=lambda p: p.name)
def test_js_never_builds_style_objects(path: Path):
    text = path.read_text(encoding="utf-8")
    assert STYLE_OBJECT.search(text) is None, f"{path.name} builds a style object"


@pytest.mark.parametrize("path", JS, ids=lambda p: p.name)
def test_js_never_touches_cssom(path: Path):
    """CSSOM writes are banned except for CSS custom properties.

    Setting a custom property (`--mx`) cannot inject a declaration: the value
    is never parsed as a property/value pair, so it cannot smuggle `url(...)`
    or `expression(...)`. Everything else must go through a class.
    """
    text = path.read_text(encoding="utf-8")
    for match in re.finditer(r"\.style\.setProperty\(\s*(['\"])([^'\"]+)\1", text):
        assert match.group(2).startswith("--"), (
            f"{path.name} writes the real property {match.group(2)!r} via CSSOM"
        )
    assert 'setAttribute("style"' not in text
    assert "setAttribute('style'" not in text


def test_dom_builder_rejects_style():
    """`h()` must throw on a `style` attribute instead of applying it."""
    dom = (UI / "dom.js").read_text(encoding="utf-8")
    assert 'throw new Error("inline styles are not allowed' in dom
    # There must be no branch that actually assigns a style.
    assert "el.style.setProperty" not in dom


@pytest.mark.parametrize("path", CSS, ids=lambda p: p.name)
def test_css_has_no_remote_imports(path: Path):
    text = path.read_text(encoding="utf-8")
    assert "@import url(http" not in text
    assert "@import url(//" not in text
    assert "url(https://" not in text


def test_csp_forbids_inline_styles():
    index = (UI / "index.html").read_text(encoding="utf-8")
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', index)
    assert csp is not None
    policy = csp.group(1)
    assert "style-src 'self'" in policy
    assert "unsafe-inline" not in policy


def test_views_use_shared_primitives():
    """Views should compose classes, not hand-roll presentation."""
    for view in sorted((UI / "views").glob("*.js")):
        text = view.read_text(encoding="utf-8")
        assert 'from "../dom.js"' in text, f"{view.name} bypasses the DOM builder"
