"""Tolerant readers for ``registry.json``, ``<slug>/meta.json`` and the IR.

Nothing here raises on malformed project artifacts: a broken directory must
degrade to a card with an ``issues`` list instead of taking the whole hub down.
Every string that leaves this module goes through :mod:`undocy_hub.redact`.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .redact import (
    MAX_LIST_ITEMS,
    redact_secret_findings,
    redact_secret_labels,
    scrub_text,
)

IR_SCHEMA_VERSION = "0.1.0b"

MAX_IR_BYTES = 128 * 1024 * 1024

HEALTH_KEYS = (
    "overall_score",
    "doc_score",
    "wiring_score",
    "coupling_score",
    "quality_score",
    "safety_score",
    "test_coverage_score",
)

ISSUE_REGISTRY_MISSING = "registry_missing"
ISSUE_REGISTRY_CORRUPT = "registry_corrupt"
ISSUE_SLUG_UNSAFE = "slug_unsafe"
ISSUE_META_MISSING = "meta_missing"
ISSUE_META_CORRUPT = "meta_corrupt"
ISSUE_IR_MISSING = "ir_missing"
ISSUE_IR_CORRUPT = "ir_corrupt"
ISSUE_SCHEMA_MISMATCH = "schema_mismatch"
ISSUE_PATH_ESCAPE = "path_escape"


def _text(value: Any, limit: int = 1024) -> str:
    return scrub_text(value, limit)


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _opt_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _bool(value: Any) -> bool:
    return bool(value) if isinstance(value, bool) else False


def _str_list(value: Any, limit: int = MAX_LIST_ITEMS) -> list[str]:
    if not isinstance(value, list):
        return []
    return [_text(item, 512) for item in value[:limit] if isinstance(item, str)]


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _read_json(path: Path) -> tuple[Any, str | None]:
    """Return ``(payload, error)`` — never raises."""
    try:
        with path.open("rb") as handle:
            raw = handle.read()
    except OSError:
        return None, "unreadable"
    if len(raw) > MAX_IR_BYTES:
        return None, "too_large"
    try:
        return json.loads(raw.decode("utf-8-sig")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "invalid_json"


def is_safe_slug(slug: str) -> bool:
    """Mirror the backend's slug rule: one lowercase ASCII path segment."""
    if not slug or len(slug) > 56:
        return False
    if slug in {".", "..", "registry.json", "registry.json.corrupt", "index.md", "INDEX.md"}:
        return False
    if slug in _WIN32_RESERVED:
        return False
    return all(ch.isdigit() or ("a" <= ch <= "z") or ch == "-" for ch in slug) and not (
        slug.startswith("-") or slug.endswith("-")
    )


_WIN32_RESERVED = {
    "con", "prn", "aux", "nul",
    "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
    "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
}


def slug_base(slug: str) -> str:
    """``app-2`` -> ``app`` so the UI can group collision suffixes."""
    head, sep, tail = slug.rpartition("-")
    if sep and tail.isdigit() and head:
        return head
    return slug


@dataclass
class HealthBreakdown:
    overall_score: int = 100
    doc_score: int = 100
    wiring_score: int = 100
    coupling_score: int = 100
    quality_score: int = 100
    safety_score: int = 100
    test_coverage_score: int = 100

    @classmethod
    def from_payload(cls, payload: Any) -> HealthBreakdown:
        data = _mapping(payload)
        kwargs = {}
        for key in HEALTH_KEYS:
            raw = data.get(key)
            kwargs[key] = max(0, min(100, _int(raw, 100)))
        return cls(**kwargs)

    def as_dict(self) -> dict[str, int]:
        return {key: getattr(self, key) for key in HEALTH_KEYS}


@dataclass
class ProjectSummary:
    """One Home / sidebar card."""

    key: str
    slug: str
    slug_base: str
    original_path: str
    languages: list[str] = field(default_factory=list)
    health_score: int = 0
    health_delta: int | None = None
    last_analyzed_at: str = ""
    created_at: str = ""
    files_scanned: int = 0
    hub_fallback: bool = False
    has_meta: bool = False
    has_ir: bool = False
    ir_schema_version: str = ""
    issues: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    health: HealthBreakdown = field(default_factory=HealthBreakdown)

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "slug": self.slug,
            "slug_base": self.slug_base,
            "original_path": self.original_path,
            "languages": self.languages,
            "health_score": self.health_score,
            "health_delta": self.health_delta,
            "last_analyzed_at": self.last_analyzed_at,
            "created_at": self.created_at,
            "files_scanned": self.files_scanned,
            "hub_fallback": self.hub_fallback,
            "has_meta": self.has_meta,
            "has_ir": self.has_ir,
            "ir_schema_version": self.ir_schema_version,
            "issues": self.issues,
            "counts": self.counts,
            "health": self.health.as_dict(),
        }


class HubRegistry:
    """Filesystem-backed view over the workspace hub."""

    def __init__(self, hub_root: Path, fallback: bool = False) -> None:
        self.hub_root = Path(hub_root)
        self.fallback = fallback

    # ---------------------------------------------------------------- registry

    @property
    def registry_path(self) -> Path:
        return self.hub_root / "registry.json"

    def load_registry(self) -> tuple[dict[str, Any], list[str]]:
        issues: list[str] = []
        if not self.registry_path.is_file():
            return {"schema_version": IR_SCHEMA_VERSION, "projects": {}}, [ISSUE_REGISTRY_MISSING]
        payload, error = _read_json(self.registry_path)
        if error is not None or not isinstance(payload, Mapping):
            return {"schema_version": "", "projects": {}}, [ISSUE_REGISTRY_CORRUPT]
        projects = payload.get("projects")
        if not isinstance(projects, Mapping):
            issues.append(ISSUE_REGISTRY_CORRUPT)
            projects = {}
        return {
            "schema_version": _text(payload.get("schema_version"), 32),
            "projects": {
                _text(key, 128): value
                for key, value in projects.items()
                if isinstance(key, str) and isinstance(value, Mapping)
            },
        }, issues

    # ---------------------------------------------------------------- projects

    def project_dir(self, slug: str) -> Path | None:
        if not is_safe_slug(slug):
            return None
        candidate = (self.hub_root / slug).resolve()
        try:
            if not candidate.is_relative_to(self.hub_root.resolve()):
                return None
        except (OSError, ValueError):
            return None
        return candidate

    def load_meta(self, slug: str) -> tuple[dict[str, Any], str | None]:
        directory = self.project_dir(slug)
        if directory is None:
            return {}, ISSUE_SLUG_UNSAFE
        meta_path = directory / "meta.json"
        if not meta_path.is_file():
            return {}, ISSUE_META_MISSING
        payload, error = _read_json(meta_path)
        if error is not None or not isinstance(payload, Mapping):
            return {}, ISSUE_META_CORRUPT
        return dict(payload), None

    def ir_path(self, slug: str) -> Path | None:
        directory = self.project_dir(slug)
        if directory is None:
            return None
        return directory / "reports" / "project_graph_ir.json"

    def load_ir(self, slug: str) -> tuple[dict[str, Any], str | None]:
        path = self.ir_path(slug)
        if path is None:
            return {}, ISSUE_SLUG_UNSAFE
        if not path.is_file():
            return {}, ISSUE_IR_MISSING
        payload, error = _read_json(path)
        if error is not None or not isinstance(payload, Mapping):
            return {}, ISSUE_IR_CORRUPT
        return dict(payload), None

    def summaries(self) -> list[ProjectSummary]:
        registry, registry_issues = self.load_registry()
        projects: Mapping[str, Any] = registry["projects"]
        out: list[ProjectSummary] = []
        for key, entry in projects.items():
            summary = self._build_summary(key, entry)
            summary.issues.extend(registry_issues)
            out.append(summary)
        out.sort(key=lambda item: (item.slug_base, item.slug))
        return out

    def _build_summary(self, key: str, entry: Mapping[str, Any]) -> ProjectSummary:
        slug = _text(entry.get("slug"), 64)
        summary = ProjectSummary(
            key=key,
            slug=slug,
            slug_base=slug_base(slug),
            original_path=_text(entry.get("original_path")),
            languages=_str_list(entry.get("languages")),
            health_score=max(0, min(100, _int(entry.get("health_score"), 0))),
            health_delta=_opt_int(entry.get("health_delta")),
            last_analyzed_at=_text(entry.get("last_analyzed_at"), 64),
            created_at=_text(entry.get("created_at"), 64),
        )
        if not is_safe_slug(slug):
            summary.issues.append(ISSUE_SLUG_UNSAFE)
            return summary

        meta, meta_issue = self.load_meta(slug)
        if meta_issue is not None:
            summary.issues.append(meta_issue)
        else:
            summary.has_meta = True
            summary.files_scanned = _int(meta.get("files_scanned"), 0)
            summary.hub_fallback = _bool(meta.get("hub_fallback"))
            if not summary.languages:
                summary.languages = _str_list(meta.get("languages"))
            if not summary.original_path:
                summary.original_path = _text(meta.get("original_path"))
            if meta.get("health_score") is not None:
                summary.health_score = max(0, min(100, _int(meta.get("health_score"), summary.health_score)))

        ir, ir_issue = self.load_ir(slug)
        if ir_issue is not None:
            summary.issues.append(ir_issue)
            return summary

        summary.has_ir = True
        summary.ir_schema_version = _text(ir.get("schema_version"), 32)
        if summary.ir_schema_version != IR_SCHEMA_VERSION:
            summary.issues.append(ISSUE_SCHEMA_MISMATCH)
        summary.health = HealthBreakdown.from_payload(ir.get("health"))
        if ir.get("health"):
            summary.health_score = summary.health.overall_score
        summary.counts = _counts(ir)
        if not summary.last_analyzed_at:
            summary.last_analyzed_at = _text(ir.get("analyzed_at"), 64)
        return summary

    # --------------------------------------------------------------- payloads

    def graph_payload(self, slug: str) -> dict[str, Any]:
        ir, issue = self.load_ir(slug)
        if issue is not None:
            return {"ok": False, "error": issue, "slug": slug}
        return {
            "ok": True,
            "slug": slug,
            "project_root": _text(ir.get("project_root")),
            "analyzed_at": _text(ir.get("analyzed_at"), 64),
            "languages": _str_list(ir.get("languages")),
            "nodes": _node_list(ir.get("nodes")),
            "edges": _edge_list(ir.get("edges")),
            "cycles": _cycles(ir.get("cycles")),
            "orphans": _str_list(ir.get("orphans")),
            "dead_exports": _str_list(ir.get("dead_exports")),
            "test_only": _str_list(ir.get("test_only")),
            "possible_dynamic": _str_list(ir.get("possible_dynamic")),
        }

    def audit_payload(self, slug: str) -> dict[str, Any]:
        ir, issue = self.load_ir(slug)
        if issue is not None:
            return {"ok": False, "error": issue, "slug": slug}
        return {
            "ok": True,
            "slug": slug,
            "code_smells": _code_smells(ir.get("code_smells")),
            "hotspots": _hotspots(ir.get("hotspots")),
            "untested_hotspots": _untested_hotspots(ir.get("untested_hotspots")),
            "god_files": _god_files(ir.get("god_files")),
            "unused_imports": _unused_imports(ir.get("unused_imports")),
            "duplicate_blocks": _duplicate_groups(ir.get("duplicate_blocks")),
            "layer_violations": _layer_violations(ir.get("layer_violations")),
            "secret_findings": redact_secret_findings(ir.get("secret_findings")),
        }

    def contracts_payload(self, slug: str) -> dict[str, Any]:
        ir, issue = self.load_ir(slug)
        if issue is not None:
            return {"ok": False, "error": issue, "slug": slug}
        return {
            "ok": True,
            "slug": slug,
            "entities": _entities(ir.get("entities")),
            "routes": _routes(ir.get("routes")),
            "config_keys": _config_keys(ir.get("config_keys")),
            "config_drift": _config_drift(ir.get("config_drift")),
            "external_systems": _external_systems(ir.get("external_systems")),
        }

    def diff_payload(self, slug: str) -> dict[str, Any]:
        ir, issue = self.load_ir(slug)
        if issue is not None:
            return {"ok": False, "error": issue, "slug": slug}
        delta = _mapping(ir.get("delta"))
        return {
            "ok": True,
            "slug": slug,
            "delta": {
                "baseline_only": _bool(delta.get("baseline_only")),
                "previous_analyzed_at": _text(delta.get("previous_analyzed_at"), 64),
                "analyzed_at": _text(ir.get("analyzed_at"), 64),
                "health_delta": _int(delta.get("health_delta"), 0),
                "added_files": _str_list(delta.get("added_files")),
                "removed_files": _str_list(delta.get("removed_files")),
                "new_cycles": _cycles(delta.get("new_cycles")),
                "resolved_cycles": _cycles(delta.get("resolved_cycles")),
                "new_orphans": _str_list(delta.get("new_orphans")),
                "resolved_orphans": _str_list(delta.get("resolved_orphans")),
                "new_dead_exports": _str_list(delta.get("new_dead_exports")),
                "added_contracts": _str_list(delta.get("added_contracts")),
                "removed_contracts": _str_list(delta.get("removed_contracts")),
                "new_env_keys": _str_list(delta.get("new_env_keys")),
                "new_secrets": redact_secret_labels(delta.get("new_secrets")),
            },
            "history": list_history(self.hub_root, slug),
        }

    def states_payload(self, slug: str) -> dict[str, Any]:
        ir, issue = self.load_ir(slug)
        if issue is not None:
            return {"ok": False, "error": issue, "slug": slug}
        models = []
        for raw in _as_list(ir.get("state_models")):
            data = _mapping(raw)
            models.append(
                {
                    "session_id": _text(data.get("session_id"), 128),
                    "target_id": _text(data.get("target_id"), 512),
                    "state_count": _int(data.get("state_count")),
                    "transition_count": _int(data.get("transition_count")),
                    "anomaly_count": _int(data.get("anomaly_count")),
                    "mermaid": _text(data.get("mermaid"), 20000),
                }
            )
        return {"ok": True, "slug": slug, "state_models": models}


# ------------------------------------------------------------------ list normalizers


def _as_list(value: Any) -> list[Any]:
    return value[:MAX_LIST_ITEMS] if isinstance(value, list) else []


def _counts(ir: Mapping[str, Any]) -> dict[str, int]:
    return {
        "nodes": len(_as_list(ir.get("nodes"))),
        "edges": len(_as_list(ir.get("edges"))),
        "cycles": len(_as_list(ir.get("cycles"))),
        "orphans": len(_as_list(ir.get("orphans"))),
        "dead_exports": len(_as_list(ir.get("dead_exports"))),
        "test_only": len(_as_list(ir.get("test_only"))),
        "possible_dynamic": len(_as_list(ir.get("possible_dynamic"))),
        "god_files": len(_as_list(ir.get("god_files"))),
        "code_smells": len(_as_list(ir.get("code_smells"))),
        "secret_findings": len(_as_list(ir.get("secret_findings"))),
        "untested_hotspots": len(_as_list(ir.get("untested_hotspots"))),
        "unused_imports": len(_as_list(ir.get("unused_imports"))),
        "duplicate_blocks": len(_as_list(ir.get("duplicate_blocks"))),
        "entities": len(_as_list(ir.get("entities"))),
        "routes": len(_as_list(ir.get("routes"))),
        "config_keys": len(_as_list(ir.get("config_keys"))),
        "state_models": len(_as_list(ir.get("state_models"))),
        "layer_violations": len(_as_list(ir.get("layer_violations"))),
        "external_systems": len(_as_list(ir.get("external_systems"))),
        "hotspots": len(_as_list(ir.get("hotspots"))),
    }


def _node_list(value: Any) -> list[dict[str, Any]]:
    out = []
    for raw in _as_list(value):
        data = _mapping(raw)
        out.append(
            {
                "id": _text(data.get("id"), 512),
                "label": _text(data.get("label"), 512),
                "kind": _text(data.get("kind"), 32),
                "language": _text(data.get("language"), 32),
                "file": _text(data.get("file"), 512),
                "line": _int(data.get("line")),
                "loc": _int(data.get("loc")),
                "wiring_status": _text(data.get("wiring_status"), 32),
                "exported": _bool(data.get("exported")),
                "has_docs": _bool(data.get("has_docs")),
                "has_tests": _bool(data.get("has_tests")),
                "complexity": _int(data.get("complexity")),
                "max_nesting": _int(data.get("max_nesting")),
                "fan_in": _int(data.get("fan_in")),
                "fan_out": _int(data.get("fan_out")),
                "runtime_verified": _bool(data.get("runtime_verified")),
                "covered_by_sessions": _str_list(data.get("covered_by_sessions")),
            }
        )
    return out


def _edge_list(value: Any) -> list[dict[str, Any]]:
    out = []
    for raw in _as_list(value):
        data = _mapping(raw)
        out.append(
            {
                "from": _text(data.get("from"), 512),
                "to": _text(data.get("to"), 512),
                "kind": _text(data.get("kind"), 32),
                "file": _text(data.get("file"), 512),
                "line": _int(data.get("line")),
                "in_cycle": _bool(data.get("in_cycle")),
                "layer_violation": _bool(data.get("layer_violation")),
                "runtime_verified": _bool(data.get("runtime_verified")),
            }
        )
    return out


def _cycles(value: Any) -> list[list[str]]:
    return [_str_list(item) for item in _as_list(value) if isinstance(item, list)]


def _code_smells(value: Any) -> list[dict[str, Any]]:
    return [
        {
            "rule_id": _text(_mapping(raw).get("rule_id"), 128),
            "severity": _text(_mapping(raw).get("severity"), 16),
            "file": _text(_mapping(raw).get("file"), 512),
            "line": _int(_mapping(raw).get("line")),
            "message": _text(_mapping(raw).get("message")),
        }
        for raw in _as_list(value)
    ]


def _hotspots(value: Any) -> list[str]:
    # The IR stores hotspots as pre-formatted strings.
    return _str_list(value)


def _untested_hotspots(value: Any) -> list[dict[str, Any]]:
    return [
        {
            "file": _text(_mapping(raw).get("file"), 512),
            "fan_in": _int(_mapping(raw).get("fan_in")),
            "max_complexity": _int(_mapping(raw).get("max_complexity")),
            "risk_score": _int(_mapping(raw).get("risk_score")),
        }
        for raw in _as_list(value)
    ]


def _god_files(value: Any) -> list[dict[str, Any]]:
    return [
        {
            "file": _text(_mapping(raw).get("file"), 512),
            "loc": _int(_mapping(raw).get("loc")),
            "fan_out": _int(_mapping(raw).get("fan_out")),
            "max_complexity": _int(_mapping(raw).get("max_complexity")),
        }
        for raw in _as_list(value)
    ]


def _unused_imports(value: Any) -> list[dict[str, Any]]:
    return [
        {
            "name": _text(_mapping(raw).get("name"), 256),
            "file": _text(_mapping(raw).get("file"), 512),
            "line": _int(_mapping(raw).get("line")),
        }
        for raw in _as_list(value)
    ]


def _duplicate_groups(value: Any) -> list[dict[str, Any]]:
    out = []
    for raw in _as_list(value):
        data = _mapping(raw)
        out.append(
            {
                "hash": _text(data.get("hash"), 128),
                "token_count": _int(data.get("token_count")),
                "occurrences": [
                    {
                        "file": _text(_mapping(item).get("file"), 512),
                        "symbol": _text(_mapping(item).get("symbol"), 256),
                        "line": _int(_mapping(item).get("line")),
                    }
                    for item in _as_list(data.get("occurrences"))
                ],
            }
        )
    return out


def _layer_violations(value: Any) -> list[dict[str, Any]]:
    return [
        {
            "from": _text(_mapping(raw).get("from"), 512),
            "to": _text(_mapping(raw).get("to"), 512),
            "rule": _text(_mapping(raw).get("rule"), 256),
        }
        for raw in _as_list(value)
    ]


def _entities(value: Any) -> list[dict[str, Any]]:
    out = []
    for raw in _as_list(value):
        data = _mapping(raw)
        out.append(
            {
                "id": _text(data.get("id"), 512),
                "name": _text(data.get("name"), 256),
                "kind": _text(data.get("kind"), 32),
                "language": _text(data.get("language"), 32),
                "file": _text(data.get("file"), 512),
                "line": _int(data.get("line")),
                "fields": [
                    {
                        "name": _text(_mapping(f).get("name"), 128),
                        "type_expr": _text(_mapping(f).get("type_expr"), 256),
                        "optional": _bool(_mapping(f).get("optional")),
                    }
                    for f in _as_list(data.get("fields"))
                ],
                "related_entities": _str_list(data.get("related_entities")),
            }
        )
    return out


def _routes(value: Any) -> list[dict[str, Any]]:
    return [
        {
            "method": _text(_mapping(raw).get("method"), 16),
            "path": _text(_mapping(raw).get("path"), 512),
            "handler": _text(_mapping(raw).get("handler"), 256),
            "language": _text(_mapping(raw).get("language"), 32),
            "file": _text(_mapping(raw).get("file"), 512),
            "line": _int(_mapping(raw).get("line")),
        }
        for raw in _as_list(value)
    ]


def _config_keys(value: Any) -> list[dict[str, Any]]:
    return [
        {
            "key": _text(_mapping(raw).get("key"), 256),
            "read_in_files": _str_list(_mapping(raw).get("read_in_files")),
            "in_env_template": _bool(_mapping(raw).get("in_env_template")),
            "in_docker": _bool(_mapping(raw).get("in_docker")),
        }
        for raw in _as_list(value)
    ]


def _config_drift(value: Any) -> dict[str, list[str]]:
    data = _mapping(value)
    keys = (
        "pyproject_files",
        "requirements_files",
        "package_json_files",
        "tsconfig_files",
        "env_template_files",
        "docker_files",
        "missing_in_env_example",
        "unused_in_env_example",
        "declared_unused_deps",
        "exposed_ports",
    )
    return {key: _str_list(data.get(key)) for key in keys}


def _external_systems(value: Any) -> list[dict[str, Any]]:
    return [
        {
            "id": _text(_mapping(raw).get("id"), 256),
            "name": _text(_mapping(raw).get("name"), 256),
            "category": _text(_mapping(raw).get("category"), 64),
            "detected_in": _str_list(_mapping(raw).get("detected_in")),
        }
        for raw in _as_list(value)
    ]


# --------------------------------------------------------------------- history


def list_history(hub_root: Path, slug: str) -> list[dict[str, Any]]:
    """List archived snapshot folders under ``<slug>/history/`` (newest first)."""
    directory = Path(hub_root) / slug / "history"
    if not directory.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    try:
        children: Iterator[Path] = iter(sorted(directory.iterdir(), reverse=True))
    except OSError:
        return []
    for child in children:
        if not child.is_dir():
            continue
        try:
            files = sum(1 for item in child.rglob("*") if item.is_file())
        except OSError:
            files = 0
        entries.append({"name": _text(child.name, 128), "files": files})
    return entries[:200]
