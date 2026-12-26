//! Live MCP resources (`undocy://...`), resource templates, and push subscriptions.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use undocy_discover::{ArchaeologyManifest, ProjectGraphIR};

use crate::mcp_app::{HUB_APP_MIME, HUB_APP_URI, hub_app_resource_response};
use crate::session_store::SessionStore;

/// Static workspace manifest resource URI.
pub const MANIFEST_URI: &str = "undocy://workspace/manifest";
/// Static workspace wiring/audit resource URI.
pub const WIRING_URI: &str = "undocy://workspace/wiring";
/// Static workspace data/route/config contracts resource URI.
pub const CONTRACTS_URI: &str = "undocy://workspace/contracts";
/// Static workspace health breakdown and hub location resource URI.
pub const HEALTH_URI: &str = "undocy://workspace/health";

/// JSON-RPC application error code for missing MCP resource (per MCP spec).
pub const RESOURCE_NOT_FOUND_CODE: i64 = -32002;

/// Tracks active client subscriptions to `undocy://` resource URIs.
#[derive(Debug, Default)]
pub struct SubscriptionManager {
    subscribed_uris: BTreeSet<String>,
}

impl SubscriptionManager {
    /// Register interest in `uri` (idempotent).
    pub fn subscribe(&mut self, uri: impl Into<String>) {
        self.subscribed_uris.insert(uri.into());
    }

    /// Remove subscription for `uri`.
    pub fn unsubscribe(&mut self, uri: &str) {
        self.subscribed_uris.remove(uri);
    }

    /// Return true if `uri` currently has an active subscription.
    #[must_use]
    pub fn is_subscribed(&self, uri: &str) -> bool {
        self.subscribed_uris.contains(uri)
    }

    /// Build a `notifications/resources/updated` JSON-RPC notification frame if `uri` is subscribed.
    #[must_use]
    pub fn updated_notification(&self, uri: &str) -> Option<Value> {
        if !self.is_subscribed(uri) {
            return None;
        }
        Some(json!({
            "jsonrpc": "2.0",
            "method": "notifications/resources/updated",
            "params": {
                "uri": uri,
            }
        }))
    }
}

/// Build the `resources/list` payload advertising the 4 static workspace resources + live sessions.
#[must_use]
pub fn list_resources(sessions: &SessionStore) -> Value {
    let mut resources = vec![
        json!({
            "uri": MANIFEST_URI,
            "name": "workspace_manifest",
            "description": "Turn-0 full-project analysis manifest of the active workspace.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": WIRING_URI,
            "name": "workspace_wiring",
            "description": "Dependency/call wiring graph, SCC cycles, orphans, dead exports, possible_dynamic, and layer violations.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": CONTRACTS_URI,
            "name": "workspace_contracts",
            "description": "Extracted data contract entities, routes, config keys, config drift, and C4 external systems.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": HEALTH_URI,
            "name": "workspace_health",
            "description": "Deterministic health breakdown (0..=100), delta summary, centralized hub path, and project slug.",
            "mimeType": "application/json",
        }),
        json!({
            "uri": HUB_APP_URI,
            "name": "undocy_hub_app",
            "description": "Interactive Undocy Hub MCP App UI (SEP-1865) for Antigravity aux_pane and global views.",
            "mimeType": HUB_APP_MIME,
        }),
    ];
    for id in sessions.list_ids() {
        resources.push(json!({
            "uri": format!("undocy://session/{id}/automaton"),
            "name": format!("{id}_automaton"),
            "description": "Learned minimal Mealy state machine for this session.",
            "mimeType": "application/json",
        }));
        resources.push(json!({
            "uri": format!("undocy://session/{id}/anomalies"),
            "name": format!("{id}_anomalies"),
            "description": "Detected behavioral anomalies and repro sequences.",
            "mimeType": "application/json",
        }));
        resources.push(json!({
            "uri": format!("undocy://session/{id}/witnesses"),
            "name": format!("{id}_witnesses"),
            "description": "Shortest differential equivalence witnesses.",
            "mimeType": "application/json",
        }));
    }
    json!({ "resources": resources })
}

/// Build the `resources/templates/list` payload for parameterized session resources.
#[must_use]
pub fn list_resource_templates() -> Value {
    json!({
        "resourceTemplates": [
            {
                "uriTemplate": "undocy://session/{id}/automaton",
                "name": "session_automaton",
                "description": "Minimal canonical Mealy automaton learned for session {id}.",
                "mimeType": "application/json",
            },
            {
                "uriTemplate": "undocy://session/{id}/anomalies",
                "name": "session_anomalies",
                "description": "Anomalies detected in session {id}.",
                "mimeType": "application/json",
            },
            {
                "uriTemplate": "undocy://session/{id}/witnesses",
                "name": "session_witnesses",
                "description": "Differential witnesses associated with session {id}.",
                "mimeType": "application/json",
            }
        ]
    })
}

/// Resolve an `undocy://` resource read, returning `Err((code, message))` if unknown.
///
/// # Errors
/// Returns `(RESOURCE_NOT_FOUND_CODE, message)` when the URI, IR, or session ID does not exist.
pub fn read_resource(
    uri: &str,
    manifest: Option<&ArchaeologyManifest>,
    ir: Option<&ProjectGraphIR>,
    sessions: &SessionStore,
) -> Result<Value, (i64, String)> {
    match uri {
        HUB_APP_URI => {
            return Ok(hub_app_resource_response());
        }
        MANIFEST_URI => {
            let m = manifest.ok_or_else(|| {
                (
                    RESOURCE_NOT_FOUND_CODE,
                    "workspace manifest not yet ready".to_owned(),
                )
            })?;
            return wrap_json_resource(uri, m);
        }
        WIRING_URI => {
            let g = ir.ok_or_else(|| {
                (
                    RESOURCE_NOT_FOUND_CODE,
                    "workspace wiring graph not yet ready".to_owned(),
                )
            })?;
            let payload = json!({
                "project_slug": g.project_slug,
                "analyzed_at": g.analyzed_at,
                "nodes": g.nodes,
                "edges": g.edges,
                "cycles": g.cycles,
                "orphans": g.orphans,
                "dead_exports": g.dead_exports,
                "test_only": g.test_only,
                "possible_dynamic": g.possible_dynamic,
                "layer_violations": g.layer_violations,
                "untested_hotspots": g.untested_hotspots,
            });
            return wrap_json_resource(uri, &payload);
        }
        CONTRACTS_URI => {
            let g = ir.ok_or_else(|| {
                (
                    RESOURCE_NOT_FOUND_CODE,
                    "workspace contracts not yet ready".to_owned(),
                )
            })?;
            let payload = json!({
                "project_slug": g.project_slug,
                "analyzed_at": g.analyzed_at,
                "entities": g.entities,
                "routes": g.routes,
                "config_keys": g.config_keys,
                "config_drift": g.config_drift,
                "external_systems": g.external_systems,
            });
            return wrap_json_resource(uri, &payload);
        }
        HEALTH_URI => {
            let g = ir.ok_or_else(|| {
                (
                    RESOURCE_NOT_FOUND_CODE,
                    "workspace health metrics not yet ready".to_owned(),
                )
            })?;
            let payload = json!({
                "project_slug": g.project_slug,
                "hub_dir": g.hub_dir,
                "hub_fallback": g.hub_fallback,
                "analyzed_at": g.analyzed_at,
                "health": g.health,
                "delta": g.delta,
                "god_file_count": g.god_files.len(),
                "code_smell_count": g.code_smells.len(),
                "duplicate_block_count": g.duplicate_blocks.len(),
                "secret_finding_count": g.secret_findings.len(),
            });
            return wrap_json_resource(uri, &payload);
        }
        _ => {}
    }

    if let Some(rest) = uri.strip_prefix("undocy://session/")
        && let Some((session_id, leaf)) = rest.split_once('/')
    {
        let session = sessions.get(session_id).ok_or_else(|| {
            (
                RESOURCE_NOT_FOUND_CODE,
                format!("unknown session_id '{session_id}' for resource '{uri}'"),
            )
        })?;
        let payload = match leaf {
            "automaton" => json!({
                "session_id": session.session_id,
                "target_id": session.target_id,
                "converged": session.converged,
                "metrics": session.metrics,
                "automaton": session.automaton,
            }),
            "anomalies" => json!({
                "session_id": session.session_id,
                "target_id": session.target_id,
                "anomalies": session.anomalies,
            }),
            "witnesses" => json!({
                "session_id": session.session_id,
                "target_id": session.target_id,
                "witnesses": session.witnesses,
            }),
            _ => {
                return Err((
                    RESOURCE_NOT_FOUND_CODE,
                    format!("unknown resource leaf '{leaf}' in '{uri}'"),
                ));
            }
        };
        return wrap_json_resource(uri, &payload);
    }

    Err((
        RESOURCE_NOT_FOUND_CODE,
        format!("resource not found: '{uri}'"),
    ))
}

fn wrap_json_resource<T: serde::Serialize>(uri: &str, payload: &T) -> Result<Value, (i64, String)> {
    let text = serde_json::to_string(payload)
        .map_err(|e| (-32603, format!("failed serializing resource '{uri}': {e}")))?;
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": text,
        }]
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_static_resources_and_returns_32002_when_missing() {
        let mut subs = SubscriptionManager::default();
        assert!(subs.updated_notification(MANIFEST_URI).is_none());
        subs.subscribe(WIRING_URI);
        let note = subs.updated_notification(WIRING_URI).expect("notification");
        assert_eq!(note["method"], "notifications/resources/updated");
        subs.unsubscribe(WIRING_URI);
        assert!(subs.updated_notification(WIRING_URI).is_none());

        let dir = tempfile::tempdir().expect("tempdir");
        let store = SessionStore::new_in_dir(dir.path().to_path_buf());
        let listed = list_resources(&store);
        assert_eq!(listed["resources"].as_array().expect("arr").len(), 5);
        assert_eq!(
            list_resource_templates()["resourceTemplates"]
                .as_array()
                .expect("tpl")
                .len(),
            3
        );
        assert_eq!(
            read_resource(WIRING_URI, None, None, &store)
                .expect_err("missing ir")
                .0,
            RESOURCE_NOT_FOUND_CODE
        );
        assert_eq!(
            read_resource("undocy://session/missing/automaton", None, None, &store)
                .expect_err("must fail")
                .0,
            RESOURCE_NOT_FOUND_CODE
        );
    }
}
