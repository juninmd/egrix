//! Self-contained HTML report for sharing or archiving a scan. No scripts,
//! no remote assets, and never a raw secret value: everything dynamic is
//! escaped and only redacted previews are rendered.

use super::repo_label;
use crate::model::{Host, Report, Secret, Severity, Verdict};
use crate::{rotate, time};
use std::collections::BTreeSet;
use std::fmt::Write;

pub fn render(report: &Report, include_allowed: bool) -> String {
    let open: Vec<&Secret> = report.open_secrets().collect();
    let hidden: Vec<&Secret> = report.secrets.iter().filter(|s| !s.is_open()).collect();
    let flagged: Vec<&Host> = report.flagged_hosts().collect();
    let unknown: Vec<&Host> = report.hosts.iter().filter(|h| h.verdict == Verdict::Unknown).collect();
    let allowed: Vec<&Host> = report.hosts.iter().filter(|h| h.verdict == Verdict::Allowed).collect();
    let live = open.iter().filter(|s| s.is_live()).count();
    let repos: BTreeSet<&str> = open.iter().map(|s| s.location.repo_name()).collect();
    let agents: Vec<&str> = report.agents.iter().map(|a| a.name()).collect();
    let version = env!("CARGO_PKG_VERSION");

    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>egrix report</title>\n<style>\n");
    out.push_str(STYLE);
    out.push_str("</style>\n</head>\n<body>\n<main>\n");

    let _ = writeln!(out, "<header><div><p class=\"eyebrow\">egrix · agent history scan</p><h1>Exposure report</h1>");
    let _ = writeln!(
        out,
        "<p class=\"muted\">Scanned {} from {} · generated {} · egrix v{}</p></div>",
        plural(report.scanned_files, "file"),
        if agents.is_empty() { "no agents".to_string() } else { agents.join(", ") },
        time::format(report.today),
        esc(version),
    );
    out.push_str("<p class=\"pill\">Redacted by default · offline</p></header>\n");

    if report.skipped_files > 0 {
        let _ = writeln!(
            out,
            "<p class=\"banner warn\">{} over the 50 MB cap not read: secrets in them are not listed.</p>",
            plural(report.skipped_files, "transcript")
        );
    }

    out.push_str("<section class=\"cards\">\n");
    card(
        &mut out,
        &plural(open.len(), "open secret"),
        &format!(
            "{} in {}",
            if new_count(&open) > 0 { format!("{} new, ", new_count(&open)) } else { String::new() },
            plural(repos.len(), "repo")
        ),
        open.is_empty(),
    );
    if live > 0 {
        card(&mut out, &format!("{live} still valid"), "the provider accepts these", false);
    }
    card(&mut out, &plural(flagged.len(), "flagged host"), "paste sites, tunnels, raw IPs", flagged.is_empty());
    card(&mut out, &plural(unknown.len(), "unknown host"), "not on either list yet", unknown.is_empty());
    out.push_str("</section>\n");

    if !open.is_empty() {
        let _ = writeln!(out, "<section><h2>Open secrets <span class=\"count\">{}</span></h2>", open.len());
        secret_table(&mut out, &open, report);
        out.push_str("</section>\n");
    }
    if !hidden.is_empty() {
        let _ = writeln!(out, "<details><summary>Resolved and ignored secrets <span class=\"count\">{}</span></summary>", hidden.len());
        secret_table(&mut out, &hidden, report);
        out.push_str("</details>\n");
    }
    if !flagged.is_empty() {
        let _ = writeln!(out, "<section><h2>Flagged hosts <span class=\"count\">{}</span></h2>", flagged.len());
        host_table(&mut out, &flagged, report);
        out.push_str("</section>\n");
    }
    if !unknown.is_empty() {
        let _ = writeln!(out, "<section><h2>Unknown hosts <span class=\"count\">{}</span></h2>", unknown.len());
        host_table(&mut out, &unknown, report);
        out.push_str("</section>\n");
    }
    if include_allowed && !allowed.is_empty() {
        let _ = writeln!(out, "<section><h2>Allowed hosts <span class=\"count\">{}</span></h2>", allowed.len());
        host_table(&mut out, &allowed, report);
        out.push_str("</section>\n");
    }

    out.push_str("<footer>Generated locally by egrix. Raw credential values are never written to this file; rotate open credentials and mask history with <code>egrix fix</code>.</footer>\n");
    out.push_str("</main>\n</body>\n</html>\n");
    out
}

fn new_count(open: &[&Secret]) -> usize {
    open.iter().filter(|s| s.new).count()
}

fn card(out: &mut String, value: &str, detail: &str, good: bool) {
    let class = if good { "card good" } else { "card bad" };
    let _ = writeln!(out, "<div class=\"{class}\"><strong>{}</strong><span>{}</span></div>", esc(value), esc(detail));
}

fn secret_table(out: &mut String, rows: &[&Secret], report: &Report) {
    out.push_str("<div class=\"scroll\"><table><thead><tr><th>Severity</th><th>Rule</th><th>Preview</th><th>Status</th><th>Repository</th><th>Agent</th><th>Last seen</th><th>ID</th></tr></thead><tbody>\n");
    for s in rows {
        let sev = match s.severity {
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        };
        let repo = repo_label(s.location.repo.as_ref(), false);
        let branch = s.location.branch.as_ref().map(|b| format!(" @ {b}")).unwrap_or_default();
        let _ = writeln!(
            out,
            "<tr><td><span class=\"badge sev-{sev}\">{} {}</span></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}{}</td><td>{}</td><td title=\"{}\">{} ({})</td><td><code>{}</code></td></tr>",
            s.severity.glyph(),
            esc(s.severity.name()),
            esc(&s.rule),
            esc(&s.preview),
            secret_status(s),
            esc(&repo),
            esc(&branch),
            esc(s.location.agent.name()),
            time::format(s.last_seen),
            time::format(s.last_seen),
            time::ago(s.last_seen, report.today),
            esc(&s.id[..s.id.len().min(12)]),
        );
    }
    out.push_str("</tbody></table></div>\n");
}

fn secret_status(s: &Secret) -> String {
    let mut tags = Vec::new();
    if s.progress.ignored {
        tags.push("<span class=\"badge neutral\">ignored</span>".to_string());
        return tags.join(" ");
    }
    if s.is_live() {
        tags.push("<span class=\"badge bad\">still valid</span>".to_string());
    }
    if s.new {
        tags.push("<span class=\"badge warn\">new</span>".to_string());
    }
    if s.progress.rotated {
        tags.push("<span class=\"badge ok\">rotated</span>".to_string());
    }
    if s.progress.masked {
        tags.push("<span class=\"badge ok\">masked</span>".to_string());
    }
    if tags.is_empty() {
        tags.push("<span class=\"badge neutral\">open</span>".to_string());
    }
    if let Some(page) = rotate::page(s).filter(|_| !s.progress.rotated) {
        tags.push(format!("<a href=\"{}\" target=\"_blank\" rel=\"noreferrer\">Rotate at {}</a>", esc(page.url), esc(page.provider)));
    }
    tags.join(" ")
}

fn host_table(out: &mut String, rows: &[&Host], report: &Report) {
    out.push_str("<div class=\"scroll\"><table><thead><tr><th>Verdict</th><th>Host</th><th>Reason</th><th>Sightings</th><th>Repository</th><th>Agent</th><th>Last seen</th></tr></thead><tbody>\n");
    for h in rows {
        let (class, _) = match h.verdict {
            Verdict::Flagged => ("bad", ""),
            Verdict::Unknown => ("warn", ""),
            Verdict::Allowed => ("ok", ""),
        };
        let agent = h.locations.first().map_or("", |l| l.agent.name());
        let _ = writeln!(
            out,
            "<tr><td><span class=\"badge {class}\">{} {}</span></td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td title=\"{}\">{} ({})</td></tr>",
            h.verdict.glyph(),
            esc(h.verdict.name()),
            esc(&h.host),
            esc(&h.reason),
            h.occurrences,
            esc(h.repo_name()),
            esc(agent),
            time::format(h.last_seen),
            time::format(h.last_seen),
            time::ago(h.last_seen, report.today),
        );
    }
    out.push_str("</tbody></table></div>\n");
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("{n} {word}")
    } else {
        format!("{n} {word}s")
    }
}

/// Escape text for both element content and quoted attribute values.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const STYLE: &str = r#"
:root { color-scheme: light dark; --bg: #f6f7f9; --panel: #fff; --text: #14171c; --muted: #5b6472; --line: #dfe3e8; --bad: #b42318; --bad-bg: #fee4e2; --warn: #b54708; --warn-bg: #fef0c7; --ok: #067647; --ok-bg: #dcfae6; --neutral-bg: #eef1f5; --accent: #3451b2; }
@media (prefers-color-scheme: dark) { :root { --bg: #0f1216; --panel: #171b21; --text: #e8ecf1; --muted: #9aa4b2; --line: #2a303a; --bad: #ff8a80; --bad-bg: #42201d; --warn: #ffc46b; --warn-bg: #3d2f16; --ok: #7ee2a8; --ok-bg: #173326; --neutral-bg: #252b34; --accent: #9db4ff; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 1180px; margin: 0 auto; padding: 32px 24px 48px; }
header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 24px; }
.eyebrow { margin: 0 0 4px; color: var(--accent); font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }
h1 { margin: 0; font-size: 30px; line-height: 1.2; }
h2 { font-size: 17px; margin: 0 0 10px; }
.muted { margin: 6px 0 0; color: var(--muted); }
.pill { margin: 4px 0 0; padding: 6px 10px; border: 1px solid var(--line); border-radius: 999px; background: var(--panel); color: var(--muted); font-size: 12px; white-space: nowrap; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 24px; }
.card { padding: 16px; border: 1px solid var(--line); border-radius: 10px; background: var(--panel); display: flex; flex-direction: column; gap: 4px; }
.card strong { font-size: 20px; }
.card span { color: var(--muted); font-size: 12px; }
.card.bad { border-left: 4px solid var(--bad); }
.card.good { border-left: 4px solid var(--ok); }
section, details { margin-top: 22px; }
summary { cursor: pointer; font-weight: 600; padding: 8px 0; }
.count { display: inline-block; margin-left: 6px; padding: 1px 8px; border-radius: 999px; background: var(--neutral-bg); color: var(--muted); font-size: 12px; font-weight: 600; }
.scroll { overflow-x: auto; border: 1px solid var(--line); border-radius: 10px; background: var(--panel); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { text-align: left; padding: 10px 12px; color: var(--muted); font-size: 11px; letter-spacing: .04em; text-transform: uppercase; border-bottom: 1px solid var(--line); white-space: nowrap; }
td { padding: 10px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
tr:last-child td { border-bottom: 0; }
code { font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 700; white-space: nowrap; }
.sev-high, .bad { background: var(--bad-bg); color: var(--bad); }
.sev-medium, .warn { background: var(--warn-bg); color: var(--warn); }
.sev-low, .neutral { background: var(--neutral-bg); color: var(--muted); }
a { color: var(--accent); white-space: nowrap; }
.ok { background: var(--ok-bg); color: var(--ok); }
.banner { padding: 10px 12px; border-radius: 8px; }
.banner.warn { background: var(--warn-bg); color: var(--warn); }
footer { margin-top: 32px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
@media print { body { background: #fff; } main { max-width: none; padding: 0; } .scroll { overflow: visible; } }
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Agent, Check, Location, Progress, Repo, Severity};
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn secret(id: &str, repo: &str, preview: &str) -> Secret {
        Secret {
            id: id.into(),
            rule: "github-token".into(),
            severity: Severity::High,
            preview: preview.into(),
            value: Some("ghp_do_not_render_this_value".into()),
            location: Location {
                agent: Agent::Claude,
                file: PathBuf::from("a.jsonl"),
                line: 1,
                repo: Some(Repo { name: repo.into(), path: "/src/repo".into(), remote: Some("github.com/acme/<shop>".into()) }),
                branch: Some("main<script>".into()),
                day: 0,
            },
            last_seen: 0,
            files: BTreeSet::new(),
            occurrences: 1,
            new: true,
            progress: Progress::default(),
            check: None,
        }
    }

    #[test]
    fn escapes_dynamic_text_and_never_prints_the_value() {
        let mut s = secret("aaaaaaaa00000001", "shop<script>alert(1)</script>", "ghp_****\"'&");
        s.check = Some(Check { live: true, provider: "github".into(), day: 0 });
        let report = Report {
            scanned_files: 1,
            agents: vec![Agent::Claude],
            secrets: vec![s],
            hosts: vec![Host {
                host: "evil.example".into(),
                verdict: Verdict::Flagged,
                reason: "<b>paste site</b>".into(),
                occurrences: 2,
                locations: Vec::new(),
                last_seen: 0,
                new: true,
            }],
            ..Report::default()
        };
        let out = render(&report, false);
        assert!(out.starts_with("<!DOCTYPE html>"), "{out}");
        assert!(!out.contains("<script>"), "unescaped script tag: {out}");
        assert!(!out.contains("<b>paste site</b>"), "unescaped host reason: {out}");
        assert!(!out.contains("ghp_do_not_render_this_value"), "raw value leaked: {out}");
        assert!(out.contains("shop&lt;script&gt;alert(1)&lt;/script&gt;"), "{out}");
        assert!(out.contains("main&lt;script&gt;"), "{out}");
        assert!(out.contains("ghp_****&quot;&#39;&amp;"), "{out}");
        assert!(out.contains("still valid") && out.contains("new"), "{out}");
    }

    #[test]
    fn allowed_hosts_are_hidden_unless_requested() {
        let report = Report {
            hosts: vec![Host {
                host: "cdn.internal".into(),
                verdict: Verdict::Allowed,
                reason: "your allow list".into(),
                occurrences: 1,
                locations: Vec::new(),
                last_seen: 0,
                new: false,
            }],
            ..Report::default()
        };
        assert!(!render(&report, false).contains("cdn.internal"));
        let with_all = render(&report, true);
        assert!(with_all.contains("Allowed hosts") && with_all.contains("cdn.internal"), "{with_all}");
    }
}
