"""Undocy Hub — offline desktop shell over the workspace hub."""

from __future__ import annotations

from .api import HubApi, create_api, safe_call
from .hub_paths import HubRoot, resolve_hub_root
from .redact import REDACTED
from .registry import IR_SCHEMA_VERSION, HubRegistry, is_safe_slug
from .version import app_version

__all__ = [
    "IR_SCHEMA_VERSION",
    "REDACTED",
    "HubApi",
    "HubRegistry",
    "HubRoot",
    "app_version",
    "create_api",
    "is_safe_slug",
    "resolve_hub_root",
    "safe_call",
]
