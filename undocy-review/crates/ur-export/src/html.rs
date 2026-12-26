//! Offline single-file XSS-safe HTML book renderer with strict byte-size bounding.
//!
//! Security invariants:
//! - Zero external URLs anywhere in the generated document (`http://` and
//!   `https://` are never emitted by templates and are defanged in user data).
//! - Strict HTML entity escaping on every interpolated string via [`escape_html`].
//! - Embedded `<script id="ur-data" type="application/json">` payload serialized
//!   strictly with [`ur_core::json::to_json_html_safe`].
//! - Client-side rendering uses DOM APIs (`createElement` + `textContent`) rather
//!   than `innerHTML`.
//! - Byte length is strictly bounded to `<= max_html_bytes`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ur_core::json::{JsonValue, to_json_html_safe};

use crate::json_artifacts::{js_f64, js_opt_str, js_str, js_u32, js_u64, js_usize};
use crate::redact_view::{RedactedBundle, RedactedFinding};

/// Maximum number of finding rows pre-rendered in static HTML so the bulk of
/// the size budget remains available for the interactive JSON dataset.
const MAX_STATIC_FINDING_ROWS: usize = 25;

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to entities.
#[must_use]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Defangs `http://` and `https://` case-insensitively so offline HTML reports
/// contain zero external URL substrings even when scanned source text includes them.
fn defang_urls(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut chunk_start = 0usize;

    while i < bytes.len() {
        if matches_ascii_icase(bytes, i, b"https://") {
            out.push_str(&input[chunk_start..i]);
            out.push_str(&input[i..i + 5]);
            out.push_str("[:]//");
            i += 8;
            chunk_start = i;
        } else if matches_ascii_icase(bytes, i, b"http://") {
            out.push_str(&input[chunk_start..i]);
            out.push_str(&input[i..i + 4]);
            out.push_str("[:]//");
            i += 7;
            chunk_start = i;
        } else {
            i += 1;
        }
    }

    if chunk_start < input.len() {
        out.push_str(&input[chunk_start..]);
    }
    out
}

fn matches_ascii_icase(haystack: &[u8], start: usize, needle_lower: &[u8]) -> bool {
    let end = start.saturating_add(needle_lower.len());
    let Some(slice) = haystack.get(start..end) else {
        return false;
    };
    slice
        .iter()
        .zip(needle_lower)
        .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

#[inline]
fn esc_safe(s: &str) -> String {
    escape_html(&defang_urls(s))
}

#[derive(Copy, Clone, Debug)]
struct HtmlLimits {
    findings: usize,
    hotspots: usize,
    cycles: usize,
    layer_violations: usize,
    clones: usize,
    notes: usize,
    snippet_cap: Option<usize>,
}

/// Renders an offline single-file HTML report strictly bounded to `<= bundle.max_html_bytes`.
pub(crate) fn render_html_from_redacted(bundle: &RedactedBundle) -> String {
    let max_bytes = bundle.max_html_bytes;
    let total_findings = bundle.findings.len();

    // Fast path: try full export first.
    let full = HtmlLimits {
        findings: total_findings,
        hotspots: bundle.hotspots.len(),
        cycles: bundle.graph.cycles.len(),
        layer_violations: bundle.graph.layer_violations.len(),
        clones: bundle.clones.len(),
        notes: bundle.verdict.degraded_notes.len(),
        snippet_cap: None,
    };
    let candidate = build_html_document(bundle, full);
    if candidate.len() <= max_bytes {
        return candidate;
    }

    // Progressive secondary-section caps so findings get priority under budget.
    let secondary_tiers: [(usize, usize, usize, usize, usize, Option<usize>); 4] = [
        (20, 20, 20, 20, 20, None),
        (10, 10, 10, 10, 10, Some(512)),
        (5, 5, 5, 5, 5, Some(256)),
        (0, 0, 0, 0, 0, Some(160)),
    ];

    for (hot_cap, cyc_cap, lv_cap, cln_cap, note_cap, snip_cap) in secondary_tiers {
        let base_limits = HtmlLimits {
            findings: 0,
            hotspots: bundle.hotspots.len().min(hot_cap),
            cycles: bundle.graph.cycles.len().min(cyc_cap),
            layer_violations: bundle.graph.layer_violations.len().min(lv_cap),
            clones: bundle.clones.len().min(cln_cap),
            notes: bundle.verdict.degraded_notes.len().min(note_cap),
            snippet_cap: snip_cap,
        };
        let zero_doc = build_html_document(bundle, base_limits);
        if zero_doc.len() > max_bytes {
            continue;
        }

        // Binary-search maximum count of highest-severity findings fitting in `max_bytes`.
        let mut lo = 0usize;
        let mut hi = total_findings;
        let mut best_doc = zero_doc;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let lim = HtmlLimits {
                findings: mid,
                ..base_limits
            };
            let doc = build_html_document(bundle, lim);
            if doc.len() <= max_bytes {
                best_doc = doc;
                if mid == usize::MAX {
                    break;
                }
                lo = mid + 1;
            } else if mid == 0 {
                break;
            } else {
                hi = mid - 1;
            }
        }
        return best_doc;
    }

    // Ultra-small budget fallback: keep output valid UTF-8 and strictly <= max_html_bytes.
    let minimal = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Undocy Review</title></head><body><p>Truncated ({total_findings} findings; budget {max_bytes} bytes).</p></body></html>"
    );
    if minimal.len() <= max_bytes {
        minimal
    } else {
        truncate_utf8(&minimal, max_bytes)
    }
}

fn build_html_document(bundle: &RedactedBundle, lim: HtmlLimits) -> String {
    let v = &bundle.verdict;
    let total_findings = bundle.findings.len();
    let included = lim.findings.min(total_findings);
    let omitted = total_findings.saturating_sub(included);
    let truncated = omitted > 0;
    let included_findings = &bundle.findings[..included];

    let json_payload = build_embedded_json(bundle, lim, included_findings, truncated, omitted);
    let json_safe = to_json_html_safe(&json_payload);

    let mut out = String::with_capacity(16 * 1024);
    out.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n");
    let _ = writeln!(
        out,
        "<title>Undocy Review — {}</title>",
        esc_safe(&v.repo_name)
    );
    out.push_str(HTML_STYLE);
    out.push_str("</head>\n<body>\n<main class=\"wrap\">\n");

    // Header
    let verdict_cls = match v.verdict {
        ur_core::VerdictLabel::Approve => "badge-ok",
        ur_core::VerdictLabel::ApproveWithNotes => "badge-warn",
        ur_core::VerdictLabel::RequestChanges => "badge-high",
        ur_core::VerdictLabel::Block => "badge-crit",
    };
    out.push_str("<header class=\"hero\">\n<div>\n<h1>Undocy Review Report</h1>\n");
    let _ = writeln!(
        out,
        "<p class=\"meta\">Repo: <strong>{}</strong> &middot; {} &middot; {} files &middot; {} SLOC</p>",
        esc_safe(&v.repo_name),
        esc_safe(&v.timestamp_rfc3339),
        v.files_scanned,
        v.sloc
    );
    out.push_str("</div>\n<div class=\"score-box\">\n");
    let _ = writeln!(
        out,
        "<div class=\"score\">{}<span>/100</span></div>",
        v.final_score
    );
    let _ = writeln!(
        out,
        "<span class=\"badge {verdict_cls}\">{}</span>",
        esc_safe(v.verdict.as_str())
    );
    out.push_str("</div>\n</header>\n");

    if let Some(reason) = &v.cap_reason {
        let _ = writeln!(
            out,
            "<div class=\"banner banner-crit\"><strong>Critical cap ({}):</strong> {}</div>",
            v.cap_applied,
            esc_safe(reason)
        );
    }
    if truncated {
        let _ = writeln!(
            out,
            "<div class=\"banner banner-warn\" id=\"trunc-banner\">Truncated: showing {included} of {total_findings} findings ({omitted} omitted due to {} byte offline budget).</div>",
            bundle.max_html_bytes
        );
    }

    // Summary stats
    out.push_str("<section class=\"grid\">\n");
    write_stat_card(&mut out, "Raw Score", &format!("{:.1}", v.raw_score));
    write_stat_card(&mut out, "Findings", &total_findings.to_string());
    write_stat_card(&mut out, "Critical", &v.critical_count.to_string());
    write_stat_card(&mut out, "Hotspots", &bundle.hotspots.len().to_string());
    write_stat_card(&mut out, "Cycles", &bundle.graph.cycles.len().to_string());
    write_stat_card(&mut out, "Clones", &bundle.clones.len().to_string());
    out.push_str("</section>\n");

    // Pillar scores
    if !v.pillars.is_empty() {
        out.push_str("<section class=\"card\"><h2>Pillar Scores</h2><div class=\"scroll\"><table><thead><tr><th>Pillar</th><th>Score</th><th>Weight</th><th>Penalty</th><th>Density</th><th>Findings</th></tr></thead><tbody>");
        for p in &v.pillars {
            let _ = write!(
                out,
                "<tr><td>{}</td><td>{:.2}</td><td>{:.2}</td><td>{:.2}</td><td>{:.4}</td><td>{}</td></tr>",
                esc_safe(p.pillar.as_str()),
                p.score,
                p.weight,
                p.raw_penalty,
                p.density,
                p.finding_count
            );
        }
        out.push_str("</tbody></table></div></section>\n");
    }

    // Interactive Findings section (with XSS-escaped static preview rows)
    out.push_str("<section class=\"card\"><h2>Findings</h2>\n");
    out.push_str("<div class=\"controls\">");
    out.push_str(
        "<input id=\"search\" type=\"search\" placeholder=\"Filter by file, rule, message...\">",
    );
    out.push_str("<select id=\"sev-filter\"><option value=\"all\">All severities</option><option value=\"critical\">Critical</option><option value=\"high\">High</option><option value=\"medium\">Medium</option><option value=\"low\">Low</option><option value=\"info\">Info</option></select>");
    let _ = write!(
        out,
        "<span id=\"match-count\" class=\"meta\">Showing {included} of {total_findings}</span>"
    );
    out.push_str("</div>\n");
    out.push_str("<div class=\"scroll\"><table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details</th></tr></thead><tbody id=\"findings-body\">");
    let static_count = included.min(MAX_STATIC_FINDING_ROWS);
    for f in &included_findings[..static_count] {
        let snippet_text = clip_snippet(&f.snippet, lim.snippet_cap);
        let _ = write!(
            out,
            "<tr><td><span class=\"pill sev-{sev}\">{sev_esc}</span></td><td><code>{rule}</code></td><td><code>{file}:{line}:{col}</code></td><td><strong>{title}</strong><div class=\"msg\">{msg}</div>",
            sev = f.severity.as_str(),
            sev_esc = esc_safe(f.severity.as_str()),
            rule = esc_safe(&f.rule_id),
            file = esc_safe(&f.span.file),
            line = f.span.start_line,
            col = f.span.start_col,
            title = esc_safe(&f.title),
            msg = esc_safe(&f.message),
        );
        if !snippet_text.trim().is_empty() {
            let _ = write!(out, "<pre>{}</pre>", esc_safe(&snippet_text));
        }
        out.push_str("</td></tr>");
    }
    if included == 0 {
        if truncated {
            out.push_str("<tr><td colspan=\"4\" class=\"meta\">All findings omitted to satisfy byte budget.</td></tr>");
        } else {
            out.push_str("<tr><td colspan=\"4\" class=\"meta\">No findings reported.</td></tr>");
        }
    }
    out.push_str("</tbody></table></div></section>\n");

    // Hotspots
    if lim.hotspots > 0 {
        out.push_str("<section class=\"card\"><h2>Top Hotspots</h2><div class=\"scroll\"><table><thead><tr><th>File</th><th>Index</th><th>Commits</th><th>Complexity</th><th>SLOC</th></tr></thead><tbody>");
        for h in &bundle.hotspots[..lim.hotspots] {
            let _ = write!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc_safe(&h.file),
                h.hotspot_index,
                h.commit_frequency,
                h.cognitive_complexity,
                h.sloc
            );
        }
        out.push_str("</tbody></table></div></section>\n");
    }

    // Cycles
    if lim.cycles > 0 || lim.layer_violations > 0 {
        out.push_str("<section class=\"card\"><h2>Architecture</h2>");
        if lim.cycles > 0 {
            out.push_str("<h3>Dependency Cycles</h3><ul>");
            for c in &bundle.graph.cycles[..lim.cycles] {
                let nodes = c
                    .nodes
                    .iter()
                    .map(|n| esc_safe(n))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = write!(
                    out,
                    "<li><strong>{}</strong>: <code>{nodes}</code>",
                    esc_safe(&c.scc_id)
                );
                if let Some(cut) = &c.recommended_cut {
                    let _ = write!(
                        out,
                        " &mdash; cut <code>{}</code> &rarr; <code>{}</code>",
                        esc_safe(&cut.from),
                        esc_safe(&cut.to)
                    );
                }
                out.push_str("</li>");
            }
            out.push_str("</ul>");
        }
        if lim.layer_violations > 0 {
            out.push_str("<h3>Layer Violations</h3><ul>");
            for lv in &bundle.graph.layer_violations[..lim.layer_violations] {
                let _ = write!(
                    out,
                    "<li><code>{}</code> ({}) &rarr; <code>{}</code> ({}) [{}]</li>",
                    esc_safe(&lv.from_file),
                    esc_safe(&lv.from_layer),
                    esc_safe(&lv.to_file),
                    esc_safe(&lv.to_layer),
                    esc_safe(&lv.rule)
                );
            }
            out.push_str("</ul>");
        }
        out.push_str("</section>\n");
    }

    // Clones
    if lim.clones > 0 {
        out.push_str("<section class=\"card\"><h2>Clone Clusters</h2><ul>");
        for cl in &bundle.clones[..lim.clones] {
            let members = cl
                .members
                .iter()
                .map(|m| {
                    format!(
                        "{}:{} ({})",
                        esc_safe(&m.file),
                        m.span.start_line,
                        esc_safe(&m.function)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let _ = write!(
                out,
                "<li><strong>{}</strong> ({:.1}%): <code>{members}</code></li>",
                esc_safe(&cl.cluster_id),
                cl.similarity * 100.0
            );
        }
        out.push_str("</ul></section>\n");
    }

    // Degraded notes
    if lim.notes > 0 {
        out.push_str("<section class=\"card\"><h2>Degraded Notes</h2><ul>");
        for note in &v.degraded_notes[..lim.notes] {
            let _ = write!(out, "<li>{}</li>", esc_safe(note));
        }
        out.push_str("</ul></section>\n");
    }

    out.push_str("</main>\n");
    out.push_str("<script id=\"ur-data\" type=\"application/json\">");
    out.push_str(&json_safe);
    out.push_str("</script>\n");
    out.push_str(HTML_SCRIPT);
    out.push_str("\n</body>\n</html>\n");
    out
}

fn write_stat_card(out: &mut String, label: &str, value: &str) {
    let _ = write!(
        out,
        "<div class=\"stat\"><div class=\"stat-val\">{}</div><div class=\"stat-lbl\">{}</div></div>",
        esc_safe(value),
        esc_safe(label)
    );
}

fn build_embedded_json(
    bundle: &RedactedBundle,
    lim: HtmlLimits,
    included_findings: &[RedactedFinding],
    truncated: bool,
    omitted: usize,
) -> JsonValue {
    let v = &bundle.verdict;
    let findings_arr: Vec<JsonValue> = included_findings
        .iter()
        .map(|f| {
            let mut m = BTreeMap::new();
            m.insert("col".to_owned(), js_u32(f.span.start_col));
            m.insert(
                "cwe".to_owned(),
                js_opt_str(
                    f.dossier
                        .as_ref()
                        .and_then(|d| d.cwe.as_deref())
                        .map(defang_urls)
                        .as_deref(),
                ),
            );
            m.insert("file".to_owned(), js_str(&defang_urls(&f.span.file)));
            m.insert(
                "fingerprint".to_owned(),
                js_str(&defang_urls(&f.fingerprint)),
            );
            m.insert("line".to_owned(), js_u32(f.span.start_line));
            m.insert("message".to_owned(), js_str(&defang_urls(&f.message)));
            m.insert("pillar".to_owned(), js_str(f.pillar.as_str()));
            m.insert(
                "remediation".to_owned(),
                js_opt_str(f.remediation.as_deref().map(defang_urls).as_deref()),
            );
            m.insert("rule_id".to_owned(), js_str(&defang_urls(&f.rule_id)));
            m.insert(
                "safe_fix".to_owned(),
                js_opt_str(
                    f.dossier
                        .as_ref()
                        .map(|d| defang_urls(&d.safe_fix_pattern))
                        .as_deref(),
                ),
            );
            m.insert("severity".to_owned(), js_str(f.severity.as_str()));
            let clipped = clip_snippet(&f.snippet, lim.snippet_cap);
            m.insert("snippet".to_owned(), js_str(&defang_urls(&clipped)));
            m.insert(
                "symbol".to_owned(),
                js_opt_str(f.symbol.as_deref().map(defang_urls).as_deref()),
            );
            m.insert("title".to_owned(), js_str(&defang_urls(&f.title)));
            JsonValue::Object(m)
        })
        .collect();

    let mut summary = BTreeMap::new();
    summary.insert("cap_applied".to_owned(), js_u32(v.cap_applied));
    summary.insert(
        "cap_reason".to_owned(),
        js_opt_str(v.cap_reason.as_deref().map(defang_urls).as_deref()),
    );
    summary.insert("critical_count".to_owned(), js_usize(v.critical_count));
    summary.insert("files_scanned".to_owned(), js_usize(v.files_scanned));
    summary.insert("final_score".to_owned(), js_u32(v.final_score));
    summary.insert("raw_score".to_owned(), js_f64(v.raw_score));
    summary.insert("repo_name".to_owned(), js_str(&defang_urls(&v.repo_name)));
    summary.insert("sloc".to_owned(), js_usize(v.sloc));
    summary.insert(
        "timestamp_rfc3339".to_owned(),
        js_str(&defang_urls(&v.timestamp_rfc3339)),
    );
    summary.insert("verdict".to_owned(), js_str(v.verdict.as_str()));

    let hotspots_arr: Vec<JsonValue> = bundle.hotspots[..lim.hotspots]
        .iter()
        .map(|h| {
            let mut m = BTreeMap::new();
            m.insert("complexity".to_owned(), js_u32(h.cognitive_complexity));
            m.insert("file".to_owned(), js_str(&defang_urls(&h.file)));
            m.insert("hotspot_index".to_owned(), js_u64(h.hotspot_index));
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert("findings".to_owned(), JsonValue::Array(findings_arr));
    root.insert("hotspots".to_owned(), JsonValue::Array(hotspots_arr));
    root.insert(
        "included_findings".to_owned(),
        js_usize(included_findings.len()),
    );
    root.insert("max_html_bytes".to_owned(), js_usize(bundle.max_html_bytes));
    root.insert("omitted_findings".to_owned(), js_usize(omitted));
    root.insert("summary".to_owned(), JsonValue::Object(summary));
    root.insert("total_findings".to_owned(), js_usize(bundle.findings.len()));
    root.insert("truncated".to_owned(), JsonValue::Bool(truncated));
    JsonValue::Object(root)
}

fn clip_snippet(s: &str, cap: Option<usize>) -> String {
    match cap {
        Some(limit) if s.len() > limit => {
            let mut out = truncate_utf8(s, limit);
            out.push_str("...");
            out
        }
        _ => s.to_owned(),
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

const HTML_STYLE: &str = r#"<style>
:root{color-scheme:dark;--bg:#0b1020;--card:#131b31;--line:#263252;--fg:#e5ebf8;--muted:#98a6c7;--ok:#22c55e;--warn:#f59e0b;--high:#f97316;--crit:#ef4444;--info:#38bdf8}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg);line-height:1.45}
.wrap{max-width:1180px;margin:0 auto;padding:24px}
.hero{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:16px;padding-bottom:16px;border-bottom:1px solid var(--line)}
h1{margin:0;font-size:1.6rem}h2{margin:0 0 12px;font-size:1.15rem}h3{margin:12px 0 6px;font-size:1rem}
.meta{color:var(--muted);font-size:.9rem;margin:4px 0 0}
.score-box{text-align:right}.score{font-size:2rem;font-weight:700}.score span{font-size:1rem;color:var(--muted)}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:.78rem;font-weight:700;letter-spacing:.04em}
.badge-ok{background:#14532d;color:#bbf7d0}.badge-warn{background:#78350f;color:#fde68a}.badge-high{background:#7c2d12;color:#fed7aa}.badge-crit{background:#7f1d1d;color:#fecaca}
.banner{margin:14px 0;padding:10px 14px;border-radius:8px;font-size:.92rem}
.banner-crit{background:#450a0a;border:1px solid #991b1b;color:#fecaca}
.banner-warn{background:#451a03;border:1px solid #b45309;color:#fde68a}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:16px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
.stat-val{font-size:1.35rem;font-weight:700}.stat-lbl{color:var(--muted);font-size:.82rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:16px 0}
.controls{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px}
input,select{background:#0b1224;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:7px 10px;font-size:.9rem}
input{flex:1;min-width:220px}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:.88rem}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.84rem;color:#c7d8ff}
pre{margin:6px 0 0;padding:8px;background:#080d1a;border:1px solid var(--line);border-radius:6px;overflow-x:auto;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.8rem;color:#dce6ff;white-space:pre-wrap;word-break:break-word}
.msg{color:var(--muted);margin-top:2px}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.75rem;font-weight:700;text-transform:uppercase}
.sev-critical{background:#7f1d1d;color:#fecaca}.sev-high{background:#7c2d12;color:#fed7aa}.sev-medium{background:#78350f;color:#fde68a}.sev-low{background:#0c4a6e;color:#bae6fd}.sev-info{background:#1e293b;color:#cbd5e1}
</style>
"#;

const HTML_SCRIPT: &str = r#"<script>
(function(){
var el=document.getElementById("ur-data");
var body=document.getElementById("findings-body");
var q=document.getElementById("search");
var sel=document.getElementById("sev-filter");
var cnt=document.getElementById("match-count");
if(!el||!body||!q||!sel||!cnt){return;}
var data=JSON.parse(el.textContent||"{}");
var items=Array.isArray(data.findings)?data.findings:[];
function render(){
var term=(q.value||"").toLowerCase();
var sev=sel.value||"all";
var frag=document.createDocumentFragment();
var shown=0;
for(var i=0;i<items.length;i++){
var f=items[i];
if(sev!=="all"&&f.severity!==sev){continue;}
var hay=(f.file+" "+f.rule_id+" "+f.title+" "+f.message+" "+(f.snippet||"")).toLowerCase();
if(term&&hay.indexOf(term)===-1){continue;}
shown++;
var tr=document.createElement("tr");
var tdS=document.createElement("td");
var pill=document.createElement("span");
pill.className="pill sev-"+f.severity;
pill.textContent=f.severity;
tdS.appendChild(pill);
var tdR=document.createElement("td");
var rc=document.createElement("code");
rc.textContent=f.rule_id;
tdR.appendChild(rc);
var tdL=document.createElement("td");
var lc=document.createElement("code");
lc.textContent=f.file+":"+f.line+":"+f.col;
tdL.appendChild(lc);
var tdD=document.createElement("td");
var st=document.createElement("strong");
st.textContent=f.title;
tdD.appendChild(st);
var mv=document.createElement("div");
mv.className="msg";
mv.textContent=f.message;
tdD.appendChild(mv);
if(f.snippet&&f.snippet.trim().length>0){
var pre=document.createElement("pre");
pre.textContent=f.snippet;
tdD.appendChild(pre);
}
tr.appendChild(tdS);tr.appendChild(tdR);tr.appendChild(tdL);tr.appendChild(tdD);
frag.appendChild(tr);
}
while(body.firstChild){body.removeChild(body.firstChild);}
if(shown===0){
var empty=document.createElement("tr");
var td=document.createElement("td");
td.colSpan=4;
td.className="meta";
td.textContent=data.truncated?"No matching findings in embedded subset.":"No matching findings.";
empty.appendChild(td);
frag.appendChild(empty);
}
body.appendChild(frag);
var total=typeof data.total_findings==="number"?data.total_findings:items.length;
cnt.textContent="Showing "+shown+" of "+total+(data.truncated?" (dataset truncated)":"");
}
q.addEventListener("input",render);
sel.addEventListener("change",render);
render();
})();
</script>"#;
