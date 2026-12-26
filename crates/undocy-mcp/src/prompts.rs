//! Curated MCP prompt templates (`prompts/list` & `prompts/get`) — zero extra tool count.

use serde_json::{Value, json};

/// Return the 4 curated MCP prompts advertised via `prompts/list`.
#[must_use]
pub fn list_prompts() -> Value {
    json!({
        "prompts": [
            {
                "name": "analyze_project",
                "description": "End-to-end project overview, wiring map, quality/config drift check, and centralized report export.",
                "arguments": [
                    {
                        "name": "focus",
                        "description": "Optional focus filter: all, python, rust, js_ts, or pyo3.",
                        "required": false
                    }
                ]
            },
            {
                "name": "audit_wiring",
                "description": "Hunt circular dependencies, orphaned files, dead exports, untested hotspots, and redacted secret risks.",
                "arguments": [
                    {
                        "name": "focus",
                        "description": "Optional focus filter: all, python, rust, js_ts, or pyo3.",
                        "required": false
                    },
                    {
                        "name": "scope",
                        "description": "Optional diagram scope: macro, meso, or micro.",
                        "required": false
                    }
                ]
            },
            {
                "name": "impact_check",
                "description": "Trace upstream callers, downstream callees, cross-language hops, and impacted tests before editing a file or symbol.",
                "arguments": [
                    {
                        "name": "target",
                        "description": "File path, node ID, or symbol name to analyze.",
                        "required": true
                    },
                    {
                        "name": "direction",
                        "description": "Optional traversal direction: upstream, downstream, or both.",
                        "required": false
                    }
                ]
            },
            {
                "name": "export_docs",
                "description": "Generate Mermaid Markdown reports, AI_CONTEXT.md, PROJECT_DIFF.md, summary TXT, offline index.html, and project_graph_ir.json into the centralized workspace hub.",
                "arguments": [
                    {
                        "name": "scope",
                        "description": "Optional diagram scope: macro, meso, or micro.",
                        "required": false
                    },
                    {
                        "name": "focus_path",
                        "description": "Optional workspace-relative prefix/file for meso or micro scope.",
                        "required": false
                    }
                ]
            }
        ]
    })
}

/// Resolve one prompt by name and arguments (`prompts/get`).
///
/// # Errors
/// Returns `(-32602, message)` for unknown prompt names or missing required arguments.
pub fn get_prompt(name: &str, args: &Value) -> Result<Value, (i64, String)> {
    let get_str = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("").trim();

    let (description, user_text) = match name {
        "analyze_project" => {
            let focus = match get_str("focus") {
                "" => "all",
                other => other,
            };
            (
                "Analyze full project structure, wiring, health, and export reports.",
                format!(
                    "Analyze this project thoroughly using Undocy (focus={focus}). Start by reading `undocy://workspace/manifest` or calling `undocy_workspace_manifest`, then call `undocy_analyze_wiring(focus=\"{focus}\", scope=\"macro\")`, review `undocy://workspace/contracts` and `undocy://workspace/health`, and finish by exporting reports via `undocy_export_report()` so `.md`, `.txt`, offline `index.html`, and `project_graph_ir.json` are saved in the centralized workspace hub without touching the repo."
                ),
            )
        }
        "audit_wiring" => {
            let focus = match get_str("focus") {
                "" => "all",
                other => other,
            };
            let scope = match get_str("scope") {
                "" => "macro",
                other => other,
            };
            (
                "Audit dependency wiring, cycles, orphans, dead exports, drift, and masked secrets.",
                format!(
                    "Run a wiring and hygiene audit via `undocy_analyze_wiring(focus=\"{focus}\", scope=\"{scope}\")` and inspect `undocy://workspace/wiring`. Summarize circular dependencies, orphaned files (distinguishing `possible_dynamic`), dead exports, untested hotspots, config drift, God files, code smells, duplicate logic blocks, and strictly redacted secret findings."
                ),
            )
        }
        "impact_check" => {
            let target = get_str("target");
            if target.is_empty() {
                return Err((
                    -32602,
                    "prompt 'impact_check' requires non-empty 'target'".to_owned(),
                ));
            }
            let direction = match get_str("direction") {
                "" => "both",
                other => other,
            };
            (
                "Compute blast radius before modifying a module or symbol.",
                format!(
                    "Call `undocy_impact_analysis(target=\"{target}\", direction=\"{direction}\", max_depth=5)`. Report upstream callers that could break, downstream dependencies, cross-language PyO3/HTTP hops, and impacted test files to re-run."
                ),
            )
        }
        "export_docs" => {
            let scope = match get_str("scope") {
                "" => "macro",
                other => other,
            };
            let focus_path = get_str("focus_path");
            let fp_clause = if focus_path.is_empty() {
                String::new()
            } else {
                format!(", focus_path=\"{focus_path}\"")
            };
            (
                "Export complete offline Markdown, TXT, HTML SVG, and JSON IR report bundle.",
                format!(
                    "Call `undocy_export_report(formats=[\"markdown\",\"txt\",\"html\",\"json_ir\"], scope=\"{scope}\"{fp_clause}, fuse_runtime_sessions=true)`. Return the centralized `hub_dir`, `INDEX.md`, and `file:///` links to all exported artifacts including `AI_CONTEXT.md`, `PROJECT_DIFF.md`, and `index.html`."
                ),
            )
        }
        other => {
            return Err((-32602, format!("unknown prompt: '{other}'")));
        }
    };

    Ok(json!({
        "description": description,
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": user_text,
                }
            }
        ]
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_four_prompts_and_validates_required_target() {
        let listed = list_prompts();
        assert_eq!(listed["prompts"].as_array().expect("arr").len(), 4);
        assert!(get_prompt("analyze_project", &json!({})).is_ok());
        assert!(get_prompt("audit_wiring", &json!({"scope": "meso"})).is_ok());
        assert!(get_prompt("export_docs", &json!({"focus_path": "src"})).is_ok());
        assert!(get_prompt("impact_check", &json!({"target": "src/auth.rs"})).is_ok());
        assert_eq!(
            get_prompt("impact_check", &json!({}))
                .expect_err("missing target")
                .0,
            -32602
        );
        assert_eq!(
            get_prompt("nope", &json!({}))
                .expect_err("unknown prompt")
                .0,
            -32602
        );
    }
}
