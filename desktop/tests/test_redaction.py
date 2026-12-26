"""Secret hygiene: no raw value may ever leave the backend."""

from __future__ import annotations

import json

from undocy_hub.api import HubApi
from undocy_hub.redact import REDACTED, redact_secret_finding, redact_secret_findings

LEAK_MARKERS = ["ghp_LEAKEDVALUEshouldNOTappear", "LEAK", "BEGIN PRIVATE KEY", "raw_should_never_leak"]


def test_allowlist_is_exhaustive():
    finding = {
        "rule_id": "github_token",
        "file": "a.py",
        "line": 3,
        "variable_name": "token",
        "length": 40,
        "masked_hint": "ghp_real",
        "raw_value": "ghp_real",
        "match": "ghp_real",
    }
    out = redact_secret_finding(finding)
    assert set(out) == {"rule_id", "file", "line", "variable_name", "length", "masked_hint"}
    assert out["masked_hint"] == REDACTED


def test_hint_is_never_trusted():
    out = redact_secret_finding({"rule_id": "x", "masked_hint": "SUPERSECRET"})
    assert out["masked_hint"] == REDACTED
    assert "SUPERSECRET" not in json.dumps(out)


def test_findings_batch_and_garbage():
    out = redact_secret_findings(
        [
            {"rule_id": "a", "masked_hint": "leak1"},
            "not-a-mapping",
            None,
            {"rule_id": "b", "masked_hint": "leak2"},
        ]
    )
    assert len(out) == 2
    assert all(item["masked_hint"] == REDACTED for item in out)


def test_audit_payload_leaks_nothing(api: HubApi):
    payload = api.get_audit("app-b", category="secret_findings", page_size=100)
    assert payload["ok"] is True
    serialized = json.dumps(payload)
    for marker in LEAK_MARKERS:
        assert marker not in serialized, f"leaked marker: {marker}"
    assert all(row["masked_hint"] == REDACTED for row in payload["items"])
    assert len(payload["items"]) == 2


def test_diff_new_secrets_redacted(api: HubApi):
    payload = api.get_diff("app-b")
    serialized = json.dumps(payload)
    for marker in LEAK_MARKERS:
        assert marker not in serialized
    assert payload["delta"]["new_secrets"]


def test_search_cannot_echo_raw_secret(api: HubApi):
    res = api.search("github_token", slug="app-b")
    serialized = json.dumps(res)
    for marker in LEAK_MARKERS:
        assert marker not in serialized
    details = [item for item in res["results"] if item["kind"] == "secret"]
    assert details
    assert all(REDACTED in item["detail"] for item in details)


def test_every_payload_method_is_clean(api: HubApi):
    calls = [
        ("list_projects", {}),
        ("get_project", {"slug": "app-b"}),
        ("get_overview", {"slug": "app-b"}),
        ("get_contracts", {"slug": "app-b", "category": "entities"}),
        ("get_state_models", {"slug": "app-b"}),
        ("get_graph", {"slug": "app-b", "limit": 100}),
        ("get_audit", {"slug": "app-b", "category": "smells"}),
    ]
    for method, params in calls:
        payload = getattr(api, method)(**params)
        serialized = json.dumps(payload)
        for marker in LEAK_MARKERS:
            assert marker not in serialized, f"{method} leaked {marker}"


def test_control_characters_stripped():
    out = redact_secret_finding({"rule_id": "a\u0000b\u001bc", "file": "x\ny"})
    assert "\u0000" not in out["rule_id"]
    assert "\u001b" not in out["rule_id"]
    assert "\n" in out["file"]


def test_huge_fields_truncated():
    out = redact_secret_finding({"rule_id": "r" * 5000, "file": "f" * 5000})
    assert len(out["rule_id"]) <= 128
    assert len(out["file"]) <= 1024
