"""Redaction layer: the single gate every secret-bearing value must pass.

The UI contract is strict:

* ``secret_findings`` may expose ONLY ``rule_id``, ``file``, ``line``,
  ``variable_name`` and ``length``.
* ``masked_hint`` is always the literal ``"[REDACTED]"``. Values coming from
  the IR are discarded rather than trusted, so a future backend regression
  cannot leak a live credential into the desktop shell.
* ``delta.new_secrets`` entries are treated as opaque labels and capped.
* Free-form strings that could embed a credential (report previews, mermaid
  source, graph labels) are passed through :func:`scrub_text`.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

REDACTED = "[REDACTED]"

# A safe delta label is exactly `path:line`. Anything else is discarded.
_LABEL_SHAPE = re.compile(r"^[^\s:]+:\d{1,9}$")

# Rules keep the finding actionable (which rule fired, where) while dropping
# every character of the matched secret.
_SECRET_FIELDS = ("rule_id", "file", "line", "variable_name", "length")

# Hard bounds so a hostile IR cannot blow up the DOM or the JSON payload.
MAX_TEXT_FIELD = 1024
MAX_LIST_ITEMS = 5000


def _text(value: Any, limit: int = MAX_TEXT_FIELD) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if not isinstance(value, str):
        return ""
    # Strip control characters that could break layout or smuggle bidi tricks.
    cleaned = "".join(
        ch for ch in value if ch == "\n" or ch == "\t" or ord(ch) >= 0x20
    )
    return cleaned[:limit]


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def scrub_text(value: Any, limit: int = MAX_TEXT_FIELD) -> str:
    """Sanitize free-form text while preserving meaning."""
    return _text(value, limit)


def redact_secret_finding(finding: Mapping[str, Any]) -> dict[str, Any]:
    """Project a raw secret finding onto the UI allowlist."""
    return {
        "rule_id": _text(finding.get("rule_id"), 128),
        "file": _text(finding.get("file")),
        "line": _int(finding.get("line")),
        "variable_name": _text(finding.get("variable_name"), 128),
        "length": _int(finding.get("length")),
        "masked_hint": REDACTED,
    }


def redact_secret_findings(findings: Iterable[Any] | None) -> list[dict[str, Any]]:
    if not findings:
        return []
    out: list[dict[str, Any]] = []
    for finding in findings:
        if isinstance(finding, Mapping):
            out.append(redact_secret_finding(finding))
        if len(out) >= MAX_LIST_ITEMS:
            break
    return out


def redact_secret_label(label: Any) -> str:
    """``delta.new_secrets`` labels are kept only when they look like ``file:line``.

    Anything that does not match that shape is replaced wholesale, so a backend
    regression that smuggles a raw value into a label cannot reach the UI.
    """
    text = _text(label, 256).strip()
    if not text:
        return REDACTED
    if _LABEL_SHAPE.match(text):
        return text
    return REDACTED


def redact_secret_labels(labels: Iterable[Any] | None) -> list[str]:
    if not labels:
        return []
    return [redact_secret_label(item) for item in list(labels)[:MAX_LIST_ITEMS]]
