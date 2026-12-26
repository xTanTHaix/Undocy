//! End-to-end integration suites 23–28 for Undocy `0.1.0b` Full-Project Analyzer,
//! Centralized `WorkspaceHub`, polyglot wiring/quality/drift/secrets/delta, and report renderers.

use std::fs;
use std::path::Path;

use tempfile::TempDir;
use undocy_discover::html_viewer::render_offline_html;
use undocy_discover::report_renderer::{
    MAX_AI_CONTEXT_BYTES, render_mermaid_wiring, render_report_bundle,
};
use undocy_discover::{
    RootSource, WiringStatus, WorkspaceHub, WorkspaceScanner, WorkspaceWatcher, is_relevant_source,
};

fn write_file(base: &Path, rel: &str, content: &str) {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(full, content).expect("write test file");
}

#[test]
fn suite_23_workspace_hub_idempotency_collisions_reserved_and_zero_pollution() {
    let tmp = TempDir::new().expect("tempdir");
    let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");

    let p1 = tmp.path().join("alpha").join("dup_app");
    let p2 = tmp.path().join("beta").join("dup_app");
    let p3 = tmp.path().join("gamma").join("dup_app");
    let p_con = tmp.path().join("delta").join("CON");
    for d in [&p1, &p2, &p3, &p_con] {
        write_file(d, "main.py", "def main():\n    return 1\n");
    }

    let w1 = hub.resolve_project(&p1).expect("resolve p1");
    let w1_repeat = hub.resolve_project(&p1).expect("resolve p1 repeat");
    let w2 = hub.resolve_project(&p2).expect("resolve p2");
    let w3 = hub.resolve_project(&p3).expect("resolve p3");
    let w_con = hub.resolve_project(&p_con).expect("resolve CON");

    assert_eq!(w1.slug, "dup-app");
    assert_eq!(w1_repeat.slug, "dup-app");
    assert_eq!(w2.slug, "dup-app-2");
    assert_eq!(w3.slug, "dup-app-3");
    assert_eq!(w_con.slug, "con-proj");

    for d in [&p1, &p2, &p3, &p_con] {
        assert!(!d.join(".undocy").exists(), "target repo must stay clean");
        assert!(
            fs::read_dir(d).expect("read dir").count() == 1,
            "only main.py should exist inside target repo"
        );
    }

    let index = fs::read_to_string(hub.index_md_path()).expect("read INDEX.md");
    assert!(index.contains("`dup-app`"));
    assert!(index.contains("`dup-app-2`"));
    assert!(index.contains("`dup-app-3`"));
    assert!(index.contains("`con-proj`"));
}

#[test]
fn suite_24_polyglot_wiring_cycles_orphans_dynamic_pyo3_http_and_c4() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // Python entrypoint + cycle + orphan + dynamic route + core->mcp layer violation.
    write_file(
        root,
        "app.py",
        "from pkg import cyc_a\nimport dyn_routes\nimport core.bad_dep\ndef main():\n    return cyc_a.go()\n",
    );
    write_file(
        root,
        "pkg/cyc_a.py",
        "from pkg import cyc_b\ndef go():\n    return cyc_b.step()\n",
    );
    write_file(
        root,
        "pkg/cyc_b.py",
        "from pkg import cyc_c\ndef step():\n    return cyc_c.back()\n",
    );
    write_file(
        root,
        "pkg/cyc_c.py",
        "from pkg import cyc_a\ndef back():\n    return 1\n",
    );
    write_file(root, "orphan.py", "def unused_helper():\n    return 42\n");
    write_file(
        root,
        "dyn_routes.py",
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/api/users')\ndef get_users():\n    return []\n",
    );
    write_file(
        root,
        "dynamic_plugin.py",
        "import importlib\ndef load(name):\n    return importlib.import_module(name)\n",
    );
    write_file(
        root,
        "core/bad_dep.py",
        "from mcp import handler\ndef run():\n    return handler.ping()\n",
    );
    write_file(root, "mcp/handler.py", "def ping():\n    return 'pong'\n");

    // TS/TSX frontend with tsconfig alias, barrel index.ts, and HTTP bridge call.
    write_file(
        root,
        "tsconfig.json",
        "{\n  // comment\n  \"compilerOptions\": { \"baseUrl\": \".\", \"paths\": { \"@/*\": [\"web/*\"] } }\n}\n",
    );
    write_file(root, "web/index.ts", "export * from './client';\n");
    write_file(
        root,
        "web/client.ts",
        "export async function loadUsers() { return fetch('/api/users'); }\n",
    );
    write_file(
        root,
        "web/App.tsx",
        "import { loadUsers } from '@/index';\nexport const App = () => { loadUsers(); return null; };\n",
    );
    write_file(
        root,
        "docker-compose.yml",
        "services:\n  db:\n    image: postgres:16\n  cache:\n    image: redis:7\n",
    );

    let mut scanner = WorkspaceScanner::new(root.to_path_buf(), RootSource::Explicit).expect("new");
    let manifest = scanner.scan_full().expect("scan_full");
    assert!(manifest.cycle_count >= 1, "expected 3-node cycle");
    assert!(manifest.orphan_count >= 1, "expected orphan.py");

    let ir = scanner.cached_ir().expect("cached ir");
    assert!(ir.cycles.iter().any(|c| c.len() == 3));
    assert!(ir.orphans.iter().any(|o| o == "orphan.py"));
    assert!(
        ir.nodes
            .iter()
            .any(|n| n.file == "dynamic_plugin.py"
                && n.wiring_status == WiringStatus::PossibleDynamic),
        "dynamic_plugin.py must be PossibleDynamic, not OrphanFile"
    );
    assert!(
        !ir.layer_violations.is_empty(),
        "expected core/bad_dep.py -> mcp/handler.py layer violation"
    );
    assert!(
        ir.external_systems
            .iter()
            .any(|e| e.id.contains("postgres")),
        "expected C4 postgres external system"
    );
    assert!(
        ir.external_systems.iter().any(|e| e.id.contains("redis")),
        "expected C4 redis external system"
    );
    assert!(
        ir.edges
            .iter()
            .any(|e| e.from == "file:web/client.ts" && e.to == "file:dyn_routes.py"),
        "expected HTTP bridge web/client.ts -> dyn_routes.py"
    );
    assert!(!root.join(".undocy").exists());
}

#[test]
fn suite_25_quality_config_drift_secrets_masked_and_real_env_skipped() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // Assemble synthetic secret strictly at runtime (B20).
    let fake_key = ["s", "k", "-", "8A7B6C5D4E3F2G1H0J9K8L7M"].concat();
    let real_env_val = ["REAL_", "ENV_", "SECRET_", "998877"].concat();

    write_file(root, ".env", &format!("TOP_SECRET={real_env_val}\n"));
    write_file(
        root,
        ".env.example",
        "USED_KEY=placeholder\nUNUSED_KEY=abc\n",
    );
    write_file(
        root,
        "pyproject.toml",
        "[project]\nname = \"demo\"\ndependencies = [\"requests\", \"ghostpkg\"]\n",
    );
    write_file(
        root,
        "service.py",
        &format!(
            "import os\nimport requests\nAPI_KEY = \"{fake_key}\"\n\ndef risky_a(items=[]):\n    val = os.getenv('USED_KEY')\n    miss = os.getenv('MISSING_IN_TEMPLATE')\n    total = 0\n    for x in items:\n        if x > 0:\n            total += x\n        else:\n            total -= x\n    try:\n        return (val, miss, total)\n    except:\n        pass\n\ndef risky_b(vals):\n    val = os.getenv('USED_KEY')\n    miss = os.getenv('MISSING_IN_TEMPLATE')\n    acc = 0\n    for y in vals:\n        if y > 0:\n            acc += y\n        else:\n            acc -= y\n    try:\n        return (val, miss, acc)\n    except:\n        pass\n"
        ),
    );
    write_file(
        root,
        "caller.py",
        "from service import risky_a\ndef main():\n    return risky_a()\n",
    );

    let mut scanner = WorkspaceScanner::new(root.to_path_buf(), RootSource::Explicit).expect("new");
    let _ = scanner.scan_full().expect("scan_full");
    let ir = scanner.cached_ir().expect("cached ir");

    assert!(
        ir.config_drift
            .missing_in_env_example
            .contains(&"MISSING_IN_TEMPLATE".to_owned())
    );
    assert!(
        ir.config_drift
            .unused_in_env_example
            .contains(&"UNUSED_KEY".to_owned())
    );
    assert!(
        ir.config_drift
            .declared_unused_deps
            .contains(&"ghostpkg".to_owned())
    );
    assert!(!ir.secret_findings.is_empty());
    assert!(!ir.duplicate_blocks.is_empty());
    assert!(!ir.untested_hotspots.is_empty());
    assert!(
        ir.code_smells
            .iter()
            .any(|s| s.rule_id == "py_bare_except" || s.rule_id == "py_mutable_default")
    );

    // Raw secret & real `.env` value must never appear anywhere in IR or rendered reports.
    let ir_json = serde_json::to_string(ir).expect("serialize IR");
    assert!(!ir_json.contains(&fake_key));
    assert!(!ir_json.contains(&real_env_val));
    assert!(!ir_json.contains("TOP_SECRET"));

    let mermaid = render_mermaid_wiring(ir, "macro", None);
    let bundle = render_report_bundle(ir, "macro", None);
    let html = render_offline_html(ir, &mermaid);
    for f in &bundle {
        assert!(!f.content.contains(&fake_key));
        assert!(!f.content.contains(&real_env_val));
    }
    assert!(!html.contains(&fake_key));
    assert!(!html.contains(&real_env_val));
}

#[test]
fn suite_26_impact_radius_contracts_and_health_monotonicity() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    write_file(
        root,
        "models.py",
        "from dataclasses import dataclass\n@dataclass\nclass Item:\n    id: int\n@dataclass\nclass Order:\n    items: list[Item]\n",
    );
    write_file(
        root,
        "repo.py",
        "from models import Order\ndef fetch_order() -> Order:\n    return Order(items=[])\n",
    );
    write_file(
        root,
        "app.py",
        "from repo import fetch_order\ndef main():\n    return fetch_order()\n",
    );
    write_file(
        root,
        "tests/test_repo.py",
        "from repo import fetch_order\ndef test_ok():\n    assert fetch_order() is not None\n",
    );

    let mut scanner = WorkspaceScanner::new(root.to_path_buf(), RootSource::Explicit).expect("new");
    let _ = scanner.scan_full().expect("scan_full");
    let impact = scanner
        .impact_analysis("repo.py", "both", 5)
        .expect("impact");
    assert!(
        impact.upstream_callers.iter().any(|u| u.contains("app.py"))
            || impact
                .upstream_callers
                .iter()
                .any(|u| u.contains("test_repo.py"))
    );
    assert!(
        impact
            .downstream_callees
            .iter()
            .any(|d| d.contains("models.py"))
    );
    assert!(
        impact
            .impacted_tests
            .iter()
            .any(|t| t.contains("test_repo.py"))
    );

    let ir = scanner.cached_ir().expect("cached ir");
    let order = ir
        .entities
        .iter()
        .find(|e| e.name == "Order")
        .expect("Order entity");
    assert!(order.related_entities.contains(&"Item".to_owned()));
    let clean_score = ir.health.overall_score;

    // Introduce an orphan file and verify health drops or stays <= clean.
    write_file(
        root,
        "orphan_bad.py",
        "def broken():\n    try:\n        return 1\n    except:\n        pass\n",
    );
    let _ = scanner.scan_full().expect("rescan");
    let fault_score = scanner.cached_ir().expect("ir2").health.overall_score;
    assert!(
        fault_score < clean_score,
        "expected {fault_score} < {clean_score}"
    );
}

#[test]
fn suite_27_renderers_bundle_budget_delta_runtime_green_and_offline_html_xss() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    write_file(
        root,
        "app.py",
        "from helper import run\ndef main():\n    return run()\n",
    );
    write_file(root, "helper.py", "def run():\n    return 1\n");

    let mut scanner = WorkspaceScanner::new(root.to_path_buf(), RootSource::Explicit).expect("new");
    let _ = scanner.scan_full().expect("scan 1");
    let mut ir1 = scanner.cached_ir().expect("ir1").clone();
    assert!(ir1.delta.as_ref().is_some_and(|d| d.baseline_only));

    WorkspaceScanner::fuse_runtime_coverage(
        &mut ir1,
        "sess-1",
        &["app.py".to_owned(), "helper.py".to_owned()],
        Vec::new(),
    );

    let mermaid = render_mermaid_wiring(&ir1, "macro", None);
    let bundle = render_report_bundle(&ir1, "macro", None);
    assert_eq!(bundle.len(), 9);
    let ai_ctx = bundle
        .iter()
        .find(|f| f.rel_path == "AI_CONTEXT.md")
        .expect("AI_CONTEXT.md");
    assert!(ai_ctx.content.len() <= MAX_AI_CONTEXT_BYTES);
    assert!(mermaid.contains("verified") || mermaid.contains("flowchart LR"));

    // Inject XSS string in a synthetic clone to ensure offline HTML neutralizes it completely.
    let mut xss_ir = ir1.clone();
    xss_ir.project_slug = "<script>alert(1)</script>".to_owned();
    let html = render_offline_html(&xss_ir, &mermaid);
    assert!(html.contains("<svg id=\"graph-svg\""));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(!html.contains("<script src="));
    assert!(!html.contains("<link href="));

    // Mutate workspace and verify PROJECT_DIFF.md detects new file.
    write_file(root, "extra_orphan.py", "def lonely():\n    return 0\n");
    let _ = scanner
        .scan_incremental(&[root.join("extra_orphan.py")])
        .expect("inc scan");
    let ir2 = scanner.cached_ir().expect("ir2");
    let bundle2 = render_report_bundle(ir2, "macro", None);
    let diff_md = bundle2
        .iter()
        .find(|f| f.rel_path == "PROJECT_DIFF.md")
        .expect("PROJECT_DIFF.md");
    assert!(diff_md.content.contains("extra_orphan.py"));
}

#[test]
fn suite_28_incremental_scan_and_watcher_ignore_js_build_and_env() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    write_file(root, "main.py", "def main():\n    return 1\n");
    write_file(root, "dist/bundle.js", "console.log('ignored');\n");
    write_file(root, ".env", "SECRET=nope\n");

    let watcher = WorkspaceWatcher::start(root).expect("start watcher");
    assert!(!is_relevant_source(&root.join("dist/bundle.js")));
    assert!(!is_relevant_source(&root.join(".env")));
    assert!(is_relevant_source(&root.join("src/index.ts")));

    watcher.mark_dirty(root.join("dist/bundle.js"));
    watcher.mark_dirty(root.join("new_mod.ts"));
    let drained = watcher.drain_dirty();
    assert_eq!(drained.len(), 1);

    let mut scanner = WorkspaceScanner::new(root.to_path_buf(), RootSource::Explicit).expect("new");
    let _ = scanner.scan_full().expect("full scan");
    assert!(
        !scanner
            .cached_ir()
            .expect("ir")
            .nodes
            .iter()
            .any(|n| n.file.contains("dist/bundle.js"))
    );

    write_file(
        root,
        "added.ts",
        "export function ping(): number { return 7; }\n",
    );
    let m2 = scanner
        .scan_incremental(&[root.join("added.ts")])
        .expect("incremental scan");
    assert_eq!(m2.files_scanned, 2);
}
