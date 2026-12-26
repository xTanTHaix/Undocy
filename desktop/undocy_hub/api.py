"""Single source of truth for every UI data call.

Both surfaces call the same methods:

* ``pywebview`` ``js_api`` (native window)
* ``GET /api/<method>`` (browser mode, headless tests)

Every method returns plain JSON-serializable data and never raises: failures
are reported as ``{"ok": false, "error": ...}`` so the UI can render an empty
state instead of a dead bridge.
"""

from __future__ import annotations

import os
import subprocess
import sys
import traceback
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import quote

from . import graph_api, reports
from .hub_paths import HubRoot, resolve_hub_root
from .redact import REDACTED
from .registry import IR_SCHEMA_VERSION, HubRegistry, is_safe_slug
from .version import app_version

PAGE_DEFAULT = 25
PAGE_MAX = 200


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _page(items: list[Any], page: int, size: int) -> dict[str, Any]:
    size = max(1, min(_int(size, PAGE_DEFAULT), PAGE_MAX))
    total = len(items)
    pages = max(1, (total + size - 1) // size)
    page = max(1, min(_int(page, 1), pages))
    start = (page - 1) * size
    return {
        "items": items[start : start + size],
        "page": page,
        "page_size": size,
        "total": total,
        "pages": pages,
    }


class HubApi:
    """Read-only facade over the workspace hub."""

    def __init__(self, hub: HubRoot, repo_root: Path | None = None) -> None:
        self.hub = hub
        self.repo_root = repo_root
        self.registry = HubRegistry(hub.path, fallback=hub.fallback)
        self.version = app_version(repo_root)

    # ------------------------------------------------------------------ status

    def get_hub_status(self) -> dict[str, Any]:
        summaries = self.registry.summaries()
        return {
            "ok": True,
            "hub_root": str(self.hub.path),
            "hub_source": self.hub.source,
            "hub_fallback": self.hub.fallback,
            "registry_present": self.registry.registry_path.is_file(),
            "schema_version": IR_SCHEMA_VERSION,
            "project_count": len(summaries),
            "app_version": self.version,
            "redaction_marker": REDACTED,
        }

    # ---------------------------------------------------------------- projects

    def list_projects(self) -> dict[str, Any]:
        summaries = self.registry.summaries()
        # Group collision suffixes so the UI can label `app-2` as a duplicate
        # of `app` while still showing the real slug and original path.
        grouped: dict[str, int] = {}
        for summary in summaries:
            grouped[summary.slug_base] = grouped.get(summary.slug_base, 0) + 1
        payload = []
        for summary in summaries:
            item = summary.as_dict()
            item["duplicate_group"] = grouped[summary.slug_base] > 1
            item["sibling_count"] = grouped[summary.slug_base]
            payload.append(item)
        return {
            "ok": True,
            "hub_root": str(self.hub.path),
            "hub_fallback": self.hub.fallback,
            "project_count": len(payload),
            "projects": payload,
        }

    def get_project(self, slug: str) -> dict[str, Any]:
        if not is_safe_slug(slug):
            return {"ok": False, "error": "slug_unsafe", "slug": slug}
        for summary in self.registry.summaries():
            if summary.slug == slug:
                return {"ok": True, "project": summary.as_dict()}
        return {"ok": False, "error": "not_found", "slug": slug}

    # ------------------------------------------------------------------- graph

    def get_graph(
        self,
        slug: str,
        scope: str = "macro",
        languages: list[str] | None = None,
        statuses: list[str] | None = None,
        runtime_only: bool = False,
        limit: int = graph_api.DEFAULT_NODE_LIMIT,
    ) -> dict[str, Any]:
        payload = self.registry.graph_payload(slug)
        if not payload.get("ok"):
            return payload
        nodes = graph_api.slice_graph(payload["nodes"], payload["edges"])
        edges = graph_api.slice_edges(payload["edges"])
        nodes = graph_api.filter_nodes(
            nodes,
            {
                "languages": languages or [],
                "statuses": statuses or [],
                "runtime_verified": runtime_only,
            },
        )
        kept_ids = {node["id"] for node in nodes}
        edges = [edge for edge in edges if edge["from"] in kept_ids and edge["to"] in kept_ids]
        kept_nodes, kept_edges, meta = graph_api.slice_by_limit(nodes, edges, limit)
        return {
            "ok": True,
            "slug": slug,
            "scope": scope if scope in {"macro", "meso", "micro"} else "macro",
            "project_root": payload.get("project_root", ""),
            "analyzed_at": payload.get("analyzed_at", ""),
            "languages": payload.get("languages", []),
            "nodes": kept_nodes,
            "edges": kept_edges,
            "cycles": payload.get("cycles", []),
            "orphans": payload.get("orphans", []),
            "dead_exports": payload.get("dead_exports", []),
            "test_only": payload.get("test_only", []),
            "possible_dynamic": payload.get("possible_dynamic", []),
            "meta": meta,
        }

    def get_node(self, slug: str, node_id: str, depth: int = 1) -> dict[str, Any]:
        payload = self.registry.graph_payload(slug)
        if not payload.get("ok"):
            return payload
        nodes = payload["nodes"]
        edges = payload["edges"]
        node = next((item for item in nodes if item.get("id") == node_id), None)
        if node is None:
            return {"ok": False, "error": "node_not_found", "slug": slug, "node_id": node_id}
        hood = graph_api.neighbourhood(nodes, edges, node_id, depth)
        return {
            "ok": True,
            "slug": slug,
            "project_root": payload.get("project_root", ""),
            "node": node,
            "upstream": hood["upstream"],
            "downstream": hood["downstream"],
            "cross_language": hood["cross_language"],
            "impacted_tests": graph_api.impacted_tests(nodes, edges, node_id),
        }

    def get_shortest_path(self, slug: str, source: str, target: str) -> dict[str, Any]:
        payload = self.registry.graph_payload(slug)
        if not payload.get("ok"):
            return payload
        result = graph_api.shortest_path(payload["nodes"], payload["edges"], source, target)
        if result is None:
            return {"ok": True, "slug": slug, "found": False, "path": [], "hops": 0}
        return {"ok": True, "slug": slug, "found": True, **result}

    def get_call_impact(self, slug: str, target: str, depth: int = 2) -> dict[str, Any]:
        payload = self.registry.graph_payload(slug)
        if not payload.get("ok"):
            return payload
        nodes = payload["nodes"]
        edges = payload["edges"]
        resolved = _resolve_target(nodes, target)
        if resolved is None:
            return {"ok": False, "error": "target_not_found", "slug": slug, "target": target}
        hood = graph_api.neighbourhood(nodes, edges, resolved, depth)
        return {
            "ok": True,
            "slug": slug,
            "target": target,
            "resolved": resolved,
            "upstream": hood["upstream"],
            "downstream": hood["downstream"],
            "cross_language": hood["cross_language"],
            "impacted_tests": graph_api.impacted_tests(nodes, edges, resolved),
        }

    def search(self, query: str, slug: str | None = None, limit: int = 40) -> dict[str, Any]:
        needle = (query or "").strip().lower()
        if not needle:
            return {"ok": True, "results": [], "query": ""}
        limit = max(1, min(_int(limit, 40), 200))
        results: list[dict[str, Any]] = []

        for summary in self.registry.summaries():
            haystack = f"{summary.slug} {summary.slug_base} {summary.original_path}".lower()
            if needle in haystack:
                results.append(
                    {
                        "kind": "project",
                        "slug": summary.slug,
                        "title": summary.slug,
                        "detail": summary.original_path,
                    }
                )

        if slug and is_safe_slug(slug):
            graph = self.registry.graph_payload(slug)
            if graph.get("ok"):
                for node in graph["nodes"]:
                    text = f"{node['id']} {node['file']} {node['label']}".lower()
                    if needle in text:
                        results.append(
                            {
                                "kind": "node",
                                "slug": slug,
                                "title": node["label"] or node["id"],
                                "detail": f"{node['file']}:{node['line']}",
                                "node_id": node["id"],
                            }
                        )
                    if len(results) >= limit:
                        break
            audit = self.registry.audit_payload(slug)
            if audit.get("ok"):
                for secret in audit["secret_findings"]:
                    text = f"{secret['rule_id']} {secret['file']} {secret['variable_name']}".lower()
                    if needle in text:
                        results.append(
                            {
                                "kind": "secret",
                                "slug": slug,
                                "title": secret["rule_id"],
                                "detail": f"{secret['file']}:{secret['line']} {REDACTED}",
                            }
                        )
            contracts = self.registry.contracts_payload(slug)
            if contracts.get("ok"):
                for entity in contracts["entities"]:
                    text = f"{entity['name']} {entity['file']}".lower()
                    if needle in text:
                        results.append(
                            {
                                "kind": "entity",
                                "slug": slug,
                                "title": entity["name"],
                                "detail": f"{entity['kind']} · {entity['file']}:{entity['line']}",
                            }
                        )
            if len(results) < limit:
                for report in reports.list_reports(self.hub.path, slug):
                    if needle in report["name"].lower():
                        results.append(
                            {
                                "kind": "report",
                                "slug": slug,
                                "title": report["name"],
                                "detail": f"{report['size']} B",
                            }
                        )
        return {"ok": True, "query": query, "results": results[:limit]}

    # ------------------------------------------------------------------ audit

    def get_audit(
        self,
        slug: str,
        category: str = "smells",
        severity: str = "",
        query: str = "",
        page: int = 1,
        page_size: int = PAGE_DEFAULT,
    ) -> dict[str, Any]:
        payload = self.registry.audit_payload(slug)
        if not payload.get("ok"):
            return payload
        rows, counts = _audit_rows(payload, category)
        if severity:
            rows = [row for row in rows if str(row.get("severity", "")).lower() == severity.lower()]
        needle = (query or "").strip().lower()
        if needle:
            rows = [
                row
                for row in rows
                if needle in " ".join(str(value) for value in row.values()).lower()
            ]
        paged = _page(rows, page, page_size)
        return {"ok": True, "slug": slug, "category": category, "counts": counts, **paged}

    # -------------------------------------------------------------- contracts

    def get_contracts(
        self,
        slug: str,
        category: str = "entities",
        query: str = "",
        page: int = 1,
        page_size: int = PAGE_DEFAULT,
    ) -> dict[str, Any]:
        payload = self.registry.contracts_payload(slug)
        if not payload.get("ok"):
            return payload
        counts = {
            "entities": len(payload["entities"]),
            "routes": len(payload["routes"]),
            "config_keys": len(payload["config_keys"]),
            "external_systems": len(payload["external_systems"]),
        }
        rows: list[dict[str, Any]]
        if category == "routes":
            rows = payload["routes"]
        elif category == "config_keys":
            rows = payload["config_keys"]
        elif category == "external_systems":
            rows = payload["external_systems"]
        else:
            category = "entities"
            rows = payload["entities"]
        needle = (query or "").strip().lower()
        if needle:
            rows = [
                row
                for row in rows
                if needle in " ".join(str(value) for value in row.values()).lower()
            ]
        return {
            "ok": True,
            "slug": slug,
            "category": category,
            "counts": counts,
            "config_drift": payload["config_drift"],
            **_page(rows, page, page_size),
        }

    def get_overview(self, slug: str) -> dict[str, Any]:
        project = self.get_project(slug)
        if not project.get("ok"):
            return project
        summary = project["project"]
        contracts = self.registry.contracts_payload(slug)
        audit = self.registry.audit_payload(slug)
        graph = self.registry.graph_payload(slug)
        hotspots = []
        if audit.get("ok"):
            hotspots = [graph_api.parse_hotspot(item) for item in audit["hotspots"]]
        return {
            "ok": True,
            "slug": slug,
            "project": summary,
            "counts": summary.get("counts", {}),
            "health": summary.get("health", {}),
            "hotspots": hotspots[:20],
            "external_systems": contracts.get("external_systems", []) if contracts.get("ok") else [],
            "languages": summary.get("languages", []),
            "nodes_total": len(graph.get("nodes", [])) if graph.get("ok") else 0,
            "edges_total": len(graph.get("edges", [])) if graph.get("ok") else 0,
        }

    # ------------------------------------------------------------------- misc

    def get_diff(self, slug: str) -> dict[str, Any]:
        return self.registry.diff_payload(slug)

    def get_state_models(self, slug: str) -> dict[str, Any]:
        return self.registry.states_payload(slug)

    def list_reports(self, slug: str) -> dict[str, Any]:
        if not is_safe_slug(slug):
            return {"ok": False, "error": "slug_unsafe", "slug": slug}
        project = self.get_project(slug)
        if not project.get("ok"):
            return project
        return {"ok": True, "slug": slug, "reports": reports.list_reports(self.hub.path, slug)}

    def read_report(self, slug: str, name: str) -> dict[str, Any]:
        if not is_safe_slug(slug):
            return {"ok": False, "error": "slug_unsafe", "slug": slug}
        return reports.read_report(self.hub.path, slug, name)

    def open_folder(self, path: str = "", sub: str = "", slug: str = "", kind: str = "") -> dict[str, Any]:
        """Open a directory in the OS file manager (never inside the webview)."""
        target: Path | None = None

        if slug:
            project = self.get_project(slug)
            if not project.get("ok"):
                return project
            target = self.hub.path / slug
            if kind == "reports":
                target = target / "reports"
            elif kind == "project":
                root = project["project"].get("original_path", "")
                if not root:
                    return {"ok": False, "error": "missing_original_path"}
                target = Path(root)
        elif path:
            candidate = Path(path).expanduser().resolve()
            allowed = self.hub.path.resolve()
            try:
                inside = candidate.is_relative_to(allowed)
            except (OSError, ValueError):
                inside = False
            if not inside:
                return {"ok": False, "error": "path_not_allowed"}
            target = candidate / sub if sub else candidate
        else:
            target = self.hub.path

        if target is None or not target.is_dir():
            return {"ok": False, "error": "not_a_directory"}

        opener = _folder_opener()
        if opener is None:
            return {"ok": False, "error": "unsupported_platform", "path": str(target)}
        try:
            opener(str(target))
        except OSError as exc:
            return {"ok": False, "error": "open_failed", "detail": str(exc)}
        return {"ok": True, "path": str(target)}

    def get_file_url(self, slug: str, rel_path: str, line: int = 0) -> dict[str, Any]:
        project = self.get_project(slug)
        if not project.get("ok"):
            return project
        root = project["project"].get("original_path", "")
        if not root or not rel_path:
            return {"ok": False, "error": "missing_path"}
        if "\x00" in rel_path or rel_path.startswith(("/", "\\")):
            return {"ok": False, "error": "path_not_allowed"}
        win_rel = PureWindowsPath(rel_path)
        if win_rel.is_absolute() or win_rel.drive or Path(rel_path).is_absolute():
            return {"ok": False, "error": "path_not_allowed"}
        normalized = rel_path.replace("\\", "/")
        if ".." in normalized.split("/"):
            return {"ok": False, "error": "path_not_allowed"}
        try:
            base = Path(root).resolve()
            candidate = (base / normalized).resolve()
            inside = candidate.is_relative_to(base)
        except (OSError, ValueError):
            inside = False
        if not inside:
            return {"ok": False, "error": "path_not_allowed"}
        suffix = f"#L{int(line)}" if line else ""
        return {"ok": True, "url": _path_to_file_url(candidate) + suffix}


def create_api(hub_override: str | None = None, repo_root: Path | None = None) -> HubApi:
    hub = resolve_hub_root(hub_override, app_file=repo_root / "desktop" / "hub_app.py" if repo_root else None)
    return HubApi(hub, repo_root=repo_root)


def safe_call(api: HubApi, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Dispatch with uniform error handling for the HTTP surface."""
    if not method.isidentifier() or method.startswith("_"):
        return {"ok": False, "error": "unknown_method", "method": method}
    handler = getattr(api, method, None)
    if handler is None or not callable(handler):
        return {"ok": False, "error": "unknown_method", "method": method}
    try:
        return handler(**(params or {}))
    except TypeError as exc:
        return {"ok": False, "error": "bad_arguments", "detail": str(exc)}
    except Exception as exc:  # noqa: BLE001 - bridge must never crash the UI
        traceback.print_exc()
        return {"ok": False, "error": "internal_error", "detail": type(exc).__name__}


# ------------------------------------------------------------------- helpers


def _resolve_target(nodes: list[Mapping[str, Any]], target: str) -> str | None:
    if not target:
        return None
    needle = target.strip()
    for node in nodes:
        if node.get("id") == needle or node.get("file") == needle:
            return str(node.get("id"))
    lowered = needle.lower()
    for node in nodes:
        if lowered in str(node.get("file", "")).lower() or lowered in str(node.get("id", "")).lower():
            return str(node.get("id"))
    return None


def _audit_rows(payload: Mapping[str, Any], category: str) -> tuple[list[dict[str, Any]], dict[str, int]]:
    smells = payload["code_smells"]
    counts = {
        "smells": len(smells),
        "hotspots": len(payload["hotspots"]),
        "untested_hotspots": len(payload["untested_hotspots"]),
        "god_files": len(payload["god_files"]),
        "unused_imports": len(payload["unused_imports"]),
        "duplicate_blocks": len(payload["duplicate_blocks"]),
        "layer_violations": len(payload["layer_violations"]),
        "secret_findings": len(payload["secret_findings"]),
    }
    if category == "hotspots":
        return [{"hotspot": item} for item in payload["hotspots"]], counts
    if category == "untested_hotspots":
        return list(payload["untested_hotspots"]), counts
    if category == "god_files":
        return list(payload["god_files"]), counts
    if category == "unused_imports":
        return list(payload["unused_imports"]), counts
    if category == "duplicate_blocks":
        rows = []
        for group in payload["duplicate_blocks"]:
            for occurrence in group["occurrences"]:
                rows.append(
                    {
                        "hash": group["hash"][:16],
                        "token_count": group["token_count"],
                        "file": occurrence["file"],
                        "symbol": occurrence["symbol"],
                        "line": occurrence["line"],
                    }
                )
        return rows, counts
    if category == "layer_violations":
        return list(payload["layer_violations"]), counts
    if category == "secret_findings":
        return list(payload["secret_findings"]), counts
    return list(smells), counts


def _folder_opener() -> Any:
    """Return a callable that opens a directory in the OS file manager."""
    if sys.platform == "win32":
        return lambda target: subprocess.Popen(["explorer", os.path.normpath(target)])
    if sys.platform == "darwin":
        return lambda target: subprocess.Popen(["open", target])
    return lambda target: subprocess.Popen(["xdg-open", target])


def _path_to_file_url(path: Path) -> str:
    parts = path.as_posix()
    if len(parts) > 1 and parts[1] == ":":
        drive = parts[:2]
        rest = quote(parts[2:], safe="/-_.~")
        return f"file:///{drive}{rest}"
    return "file://" + quote(parts, safe="/-_.~")
