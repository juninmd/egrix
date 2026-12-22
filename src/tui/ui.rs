//! Drawing. Reads the app, never changes it.

use super::app::{App, Modal, Tab, View, PERIODS};
use crate::model::{Host, Secret, Severity, Verdict};
use crate::report::{plural, repo_label};
use crate::verify::Outcome;
use crate::{fix, guard_setup, time};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

const ACCENT: Color = Color::Cyan;
const BAD: Color = Color::Red;
const WARN: Color = Color::Yellow;
const GOOD: Color = Color::Green;
const DIM: Color = Color::DarkGray;
/// Heading for false positives. Matched as a whole string, never by prefix, so
/// a repository named `ignored-…` keeps its own findings.
const IGNORED: &str = "ignored (false positives)";

fn fg(color: Color) -> Style {
    Style::default().fg(color)
}
fn dim(text: impl Into<String>) -> Span<'static> {
    Span::styled(text.into(), fg(DIM))
}
fn plain(text: impl Into<String>) -> Span<'static> {
    Span::raw(text.into())
}
fn colored(text: impl Into<String>, color: Color) -> Span<'static> {
    Span::styled(text.into(), fg(color))
}
fn bold(text: impl Into<String>, color: Color) -> Span<'static> {
    Span::styled(text.into(), fg(color).add_modifier(Modifier::BOLD))
}
fn heading(text: impl Into<String>) -> Line<'static> {
    Line::from(bold(text.into().to_uppercase(), DIM))
}
fn severity_color(s: Severity) -> Color {
    match s {
        Severity::High => BAD,
        Severity::Medium => WARN,
        Severity::Low => DIM,
    }
}
fn verdict_color(v: Verdict) -> Color {
    match v {
        Verdict::Flagged => BAD,
        Verdict::Unknown => WARN,
        Verdict::Allowed => GOOD,
    }
}
/// Pad or cut to exactly `width` characters, so columns line up.
fn cell(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count <= width {
        format!("{text}{}", " ".repeat(width - count))
    } else {
        format!("{}…", text.chars().take(width.saturating_sub(1)).collect::<String>())
    }
}

/// The frame shown while the scan runs, before the dashboard exists.
pub fn draw_boot(frame: &mut Frame, done: usize, total: usize) {
    let width = 46u16.min(frame.area().width.saturating_sub(2));
    let [_, middle, _] = Layout::vertical([Constraint::Fill(1), Constraint::Length(5), Constraint::Fill(1)]).areas(frame.area());
    let [middle] = Layout::horizontal([Constraint::Length(width)]).flex(ratatui::layout::Flex::Center).areas(middle);
    let filled = (done * 20).checked_div(total).unwrap_or(0).min(20);
    let bar = format!("{}{}", "#".repeat(filled), "-".repeat(20 - filled));
    let lines = vec![
        Line::from(bold(" egrix ", ACCENT)),
        Line::default(),
        Line::from(plain(if total == 0 {
            "Looking for agent transcripts…".to_string()
        } else {
            format!("[{bar}]  reading {done} of {total}")
        })),
        Line::from(dim("q or ctrl-c stops")),
    ];
    let block = Block::default().borders(Borders::ALL).border_style(fg(DIM));
    frame.render_widget(Paragraph::new(lines).alignment(Alignment::Center).block(block), middle);
}

pub fn draw(frame: &mut Frame, app: &App) {
    let filter_rows = u16::from(app.typing || app.is_filtered());
    let [header, body, filter, keys] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(3), Constraint::Length(filter_rows), Constraint::Length(1)])
            .areas(frame.area());

    draw_header(frame, app, header);
    match (&app.view, app.tab) {
        (Some(view), _) => draw_view(frame, view, body),
        (None, Tab::Summary) => draw_summary(frame, app, body),
        (None, Tab::Secrets) => draw_secrets(frame, app, body),
        (None, Tab::Egress) => draw_egress(frame, app, body),
    }
    if filter_rows > 0 {
        let cursor = if app.typing { "█" } else { "" };
        let hint = if app.typing { "  enter keeps it, esc clears it" } else { "  esc clears it" };
        let mut spans = Vec::new();
        if let Some(repo) = &app.repo {
            spans.extend([bold(" repository: ", WARN), plain(repo.clone()), plain(" ")]);
        }
        if app.typing || !app.filter.is_empty() {
            spans.extend([bold(" filter: ", WARN), plain(format!("{}{cursor}", app.filter))]);
        }
        spans.push(dim(hint));
        frame.render_widget(Paragraph::new(Line::from(spans)), filter);
    }
    draw_keys(frame, app, keys);
    if let Some(modal) = &app.modal {
        draw_modal(frame, modal);
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = vec![bold(" egrix ", ACCENT), plain(" ")];
    for (i, tab) in Tab::ALL.iter().enumerate() {
        let label = format!(" {} {} ", i + 1, tab.title());
        spans.push(if *tab == app.tab {
            Span::styled(label, Style::default().fg(Color::Black).bg(ACCENT).add_modifier(Modifier::BOLD))
        } else {
            plain(label)
        });
    }
    let room = (area.width as usize).saturating_sub(width(&spans));
    let status = header_status(app.open_secrets().count(), app.flagged_hosts().count(), PERIODS[app.period].1, room);
    let [left, right] = Layout::horizontal([Constraint::Min(10), Constraint::Length(width(&status) as u16)]).areas(area);
    let block = Block::default().borders(Borders::BOTTOM).border_style(fg(DIM));
    frame.render_widget(Paragraph::new(Line::from(spans)).block(block.clone()), left);
    frame.render_widget(Paragraph::new(Line::from(status)).block(block), right);
}

fn width(spans: &[Span]) -> usize {
    spans.iter().map(|s| s.content.chars().count()).sum()
}

/// The header's right side, as long as fits in `room` columns: the full line,
/// then without the period, then only the counts, then nothing. The tabs on
/// the left always stay readable.
fn header_status(open: usize, flagged: usize, period: &str, room: usize) -> Vec<Span<'static>> {
    let open_color = if open > 0 { BAD } else { GOOD };
    let flagged_color = if flagged > 0 { BAD } else { GOOD };
    let full = |period: Option<&str>| {
        let mut spans = period.map(|p| vec![dim(format!("period: {p} · "))]).unwrap_or_default();
        spans.extend([
            colored(format!("{} open", plural(open, "secret")), open_color),
            dim(" · "),
            colored(plural(flagged, "flagged host"), flagged_color),
            plain(" "),
        ]);
        spans
    };
    let short =
        vec![colored(format!("{open} open"), open_color), dim(" · "), colored(format!("{flagged} flagged"), flagged_color), plain(" ")];
    [full(Some(period)), full(None), short].into_iter().find(|s| width(s) < room).unwrap_or_default()
}

/// The key hints that fit in `room` columns. Screen-specific hints are dropped
/// from the end first; `?` (which lists every key) and `q` always stay.
fn fit_keys<'a>(mut keys: Vec<(&'a str, &'a str)>, room: usize) -> Vec<(&'a str, &'a str)> {
    let used = |keys: &[(&str, &str)]| 1 + keys.iter().map(|(k, l)| k.chars().count() + l.chars().count() + 3).sum::<usize>();
    while used(&keys) > room {
        let Some(i) = keys.iter().rposition(|(k, _)| !matches!(*k, "?" | "q" | "esc")) else { break };
        keys.remove(i);
    }
    keys
}

/// A scrolling list: `lines` with the line at `selected` highlighted and kept
/// in view.
fn draw_list(frame: &mut Frame, area: Rect, title: String, mut lines: Vec<Line<'static>>, selected: Option<usize>, empty: &str) {
    let inner = Rect { x: area.x + 1, y: area.y, width: area.width.saturating_sub(2), height: area.height };
    let [head, list] = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(inner);
    frame.render_widget(Paragraph::new(heading(title)), head);
    if lines.is_empty() {
        frame.render_widget(Paragraph::new(dim(empty.to_string())), list);
        return;
    }
    if let Some(i) = selected {
        lines[i] = std::mem::take(&mut lines[i]).patch_style(Style::default().add_modifier(Modifier::REVERSED));
    }
    let height = list.height as usize;
    let scroll = selected.map_or(0, |i| i.saturating_sub(height.saturating_sub(2)));
    frame.render_widget(Paragraph::new(lines).scroll((scroll as u16, 0)), list);
}

fn draw_detail(frame: &mut Frame, area: Rect, lines: Vec<Line<'static>>) {
    let block = Block::default().borders(Borders::LEFT).border_style(fg(DIM)).padding(ratatui::widgets::Padding::horizontal(1));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(block), area);
}

fn field(key: &str, value: Vec<Span<'static>>) -> Line<'static> {
    let mut spans = vec![dim(cell(key, 12))];
    spans.extend(value);
    Line::from(spans)
}

fn split(area: Rect) -> [Rect; 2] {
    if area.width < 90 {
        Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(area)
    } else {
        Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)]).areas(area)
    }
}

/// How many rows `lines` take once wrapped to `width` columns.
fn screen_rows(lines: &[Line], width: usize) -> usize {
    lines.iter().map(|l| l.width().div_ceil(width.max(1)).max(1)).sum()
}

/// `path` cut into pieces of at most `room` characters, after a `/` or a `-`
/// where there is one, so a long path does not break in the middle of a name.
fn path_pieces(path: &str, room: usize) -> Vec<String> {
    let room = room.max(1);
    let mut rest: Vec<char> = path.chars().collect();
    let mut out = Vec::new();
    while rest.len() > room {
        let at = |c: char| rest[..room].iter().rposition(|x| *x == c).filter(|i| *i > 1);
        let cut = at('/').or_else(|| at('-')).map_or(room, |i| i + 1);
        out.push(rest.drain(..cut).collect());
    }
    out.push(rest.into_iter().collect());
    out
}

fn draw_summary(frame: &mut Frame, app: &App, area: Rect) {
    let r = &app.report;
    let secrets: Vec<&Secret> = app.secrets_in_period().collect();
    let live = |f: fn(&&&Secret) -> bool| secrets.iter().filter(|s| !s.progress.ignored).filter(f).count();
    let (unrotated, unmasked) = (live(|s| !s.progress.rotated), live(|s| !s.progress.masked));
    let valid = live(|s| s.is_open() && s.is_live());
    let count = |v: Verdict| app.hosts_in_period().filter(|h| h.verdict == v).count();
    let agents: Vec<&str> = r.agents.iter().map(|a| a.name()).collect();
    let stat = |label: &str, value: String, color: Color| Line::from(vec![dim(cell(label, 30)), colored(value, color)]);
    let level = |n: usize, bad: Color| if n > 0 { bad } else { GOOD };

    let mut lines = vec![
        heading(format!("Last scan · {} · period: {}", time::format(r.today), PERIODS[app.period].1)),
        stat("files read", r.scanned_files.to_string(), Color::Reset),
        stat("files over 50 MB, not read", r.skipped_files.to_string(), level(r.skipped_files, WARN)),
        stat("agents", if agents.is_empty() { "none found".into() } else { agents.join(" ") }, Color::Reset),
        stat("open secrets", app.open_secrets().count().to_string(), level(app.open_secrets().count(), BAD)),
        stat("credential not rotated", unrotated.to_string(), level(unrotated, BAD)),
        stat("still valid at the provider", valid.to_string(), level(valid, BAD)),
        stat("history not masked", unmasked.to_string(), level(unmasked, WARN)),
        stat("backups of resolved secrets", r.resolved_backups.to_string(), level(r.resolved_backups, WARN)),
        stat("ignored (false positives)", secrets.iter().filter(|s| s.progress.ignored).count().to_string(), Color::Reset),
        Line::from({
            let mut spans = vec![dim(cell("guard (egrix guard --status)", 30))];
            if app.guard.is_empty() {
                spans.push(dim("no agent config found"));
            }
            for (i, (name, status)) in app.guard.iter().enumerate() {
                let color = match status {
                    guard_setup::Status::On => GOOD,
                    guard_setup::Status::Partial(_) => WARN,
                    _ => BAD,
                };
                spans.push(plain(format!("{}{name} ", if i > 0 { " " } else { "" })));
                spans.push(colored(status.label(), color));
            }
            spans
        }),
        stat("flagged hosts", count(Verdict::Flagged).to_string(), level(count(Verdict::Flagged), BAD)),
        stat("unknown hosts", count(Verdict::Unknown).to_string(), level(count(Verdict::Unknown), WARN)),
        Line::default(),
        heading("By repository"),
    ];
    let rows = app.repos();
    let title = if app.show_remote { "repository (remote)" } else { "repository (name)" };
    // Wide enough for the column title too, so it is never cut to `repository …`.
    let longest = rows.iter().map(|r| r.label.chars().count()).max().unwrap_or(0).max(title.chars().count());
    let width = longest.min((area.width as usize).saturating_sub(40)).max(10);
    lines.push(Line::from(vec![dim(cell(title, width + 2)), dim("   open   high  flagged  unknown")]));
    let first_row = lines.len();
    for row in &rows {
        let num = |n: usize, w: usize, color: Color| colored(format!("{n:>w$}"), if n > 0 { color } else { DIM });
        lines.push(Line::from(vec![
            plain(cell(&row.label, width + 2)),
            num(row.open, 7, BAD),
            num(row.high, 7, BAD),
            num(row.flagged, 9, BAD),
            num(row.unknown, 9, WARN),
        ]));
    }
    lines.push(Line::default());
    lines.push(if r.scanned_files == 0 {
        Line::from(dim("No agent history found on this machine."))
    } else if app.open_secrets().next().is_some() {
        Line::from(vec![
            bold("Next: ", Color::Reset),
            colored("enter", ACCENT),
            dim(" on a repository opens its secrets. Rotate the credentials, then mask the history."),
        ])
    } else {
        Line::from(dim("No open secrets. Review the unknown hosts on the Egress screen."))
    });

    let inner = Rect { x: area.x + 1, y: area.y, width: area.width.saturating_sub(2), height: area.height };
    let mut scroll = 0;
    if !rows.is_empty() {
        let i = first_row + app.cursor();
        lines[i] = std::mem::take(&mut lines[i]).patch_style(Style::default().add_modifier(Modifier::REVERSED));
        // Keep the selected row in view, and the next step with the last one.
        let last = if app.cursor() + 1 == rows.len() { lines.len() } else { i + 1 };
        scroll = screen_rows(&lines[..last], inner.width as usize).saturating_sub(inner.height as usize);
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((scroll as u16, 0)), inner);
}

fn draw_secrets(frame: &mut Frame, app: &App, area: Rect) {
    let [list, detail] = split(area);
    let rows = app.secrets();
    let (mut lines, mut selected, mut last) = (Vec::new(), None, None::<String>);
    for (n, &i) in rows.iter().enumerate() {
        let s = &app.report.secrets[i];
        let key = if s.progress.ignored { IGNORED.to_string() } else { app.group.key(s) };
        if last.as_ref() != Some(&key) {
            let members = rows.iter().filter(|&&j| {
                let o = &app.report.secrets[j];
                if o.progress.ignored {
                    key == IGNORED
                } else {
                    app.group.key(o) == key
                }
            });
            lines.push(Line::from(vec![
                bold(key.clone(), if s.progress.ignored { DIM } else { ACCENT }),
                dim(format!(" ({})", members.count())),
            ]));
            last = Some(key);
        }
        if n == app.cursor() {
            selected = Some(lines.len());
        }
        let (glyph, color) = if s.progress.ignored {
            ("–", DIM)
        } else if !s.is_open() {
            ("✓", GOOD)
        } else {
            (s.severity.glyph(), severity_color(s.severity))
        };
        let body = if s.is_open() { Color::Reset } else { DIM };
        lines.push(Line::from(vec![
            colored(format!(" {glyph} "), color),
            colored(cell(&s.rule, 26), body),
            colored("t", if s.progress.rotated { GOOD } else { DIM }),
            colored("m ", if s.progress.masked { GOOD } else { DIM }),
            dim(cell(app.display_value(s), 30)),
            dim(format!(
                " {}",
                if app.group == crate::cli::Group::Agent { s.location.repo_name().to_string() } else { s.location.agent.to_string() }
            )),
        ]));
    }
    draw_list(
        frame,
        list,
        format!("Secrets by {} · t rotated · m masked", app.group.name()),
        lines,
        selected,
        "Nothing matches this filter and period.",
    );

    let Some(s) = app.selected_secret() else { return draw_detail(frame, detail, vec![heading("Detail")]) };
    let loc = &s.location;
    let revealed = app.revealed.contains(&s.id);
    let mut lines = vec![
        heading("Detail"),
        field("rule", vec![plain(s.rule.clone())]),
        field("severity", vec![colored(format!("{} {}", s.severity.glyph(), s.severity.name()), severity_color(s.severity))]),
        field(
            "value",
            vec![
                colored(app.display_value(s).to_string(), if revealed { BAD } else { Color::Reset }),
                dim(match (s.value.is_some(), revealed) {
                    (false, _) => "",
                    (true, false) => "  r reveals",
                    (true, true) => "  r hides",
                }),
            ],
        ),
        field("validity", validity(app, s)),
        field("agent", vec![plain(loc.agent.to_string())]),
        field(
            "repository",
            vec![
                plain(repo_label(loc.repo.as_ref(), app.show_remote)),
                dim(loc.branch.as_ref().map(|b| format!(" @ {b}")).unwrap_or_default()),
            ],
        ),
    ];
    // The pane's border, padding and field name take 15 columns.
    let path = format!("{}:{}", app.env.paths.tilde(&loc.file), loc.line);
    let pieces = path_pieces(&path, (detail.width as usize).saturating_sub(15));
    lines.extend(pieces.into_iter().enumerate().map(|(i, piece)| field(if i == 0 { "file" } else { "" }, vec![plain(piece)])));
    lines.extend([field(
        "exposed",
        vec![
            plain(time::ago(loc.day, app.report.today)),
            dim(format!(" ({})", time::format(loc.day))),
            colored(if s.new { " new" } else { "" }, WARN),
        ],
    )]);
    if s.last_seen != loc.day {
        lines.push(field(
            "last seen",
            vec![plain(time::ago(s.last_seen, app.report.today)), dim(format!(" ({})", time::format(s.last_seen)))],
        ));
    }
    lines.extend([field("id", vec![dim(s.id.clone())]), Line::default()]);
    if s.progress.ignored {
        lines.push(Line::from(vec![dim("Marked as a false positive. "), colored("i", ACCENT), dim(" undoes it.")]));
    } else {
        let step = |done: bool, text: &str, key: &str| {
            Line::from(vec![
                colored(format!("[{}] {text} ", if done { "x" } else { " " }), if done { GOOD } else { Color::Reset }),
                colored(key.to_string(), ACCENT),
            ])
        };
        if s.rotation_confirmed() {
            let by = s.check.as_ref().map_or_else(String::new, |c| format!(" by {}", c.provider));
            lines.push(Line::from(vec![colored(format!("[x] 1. Rotated: confirmed{by} "), GOOD), colored("t", ACCENT)]));
        } else {
            lines.push(step(s.progress.rotated, "1. Rotate the credential at the provider", "t"));
        }
        lines.push(step(s.progress.masked, "2. Mask it in the history", if s.progress.masked { "u undoes" } else { "m" }));
        lines.push(Line::default());
        lines.push(Line::from(match (s.progress.rotated, s.progress.masked) {
            (true, true) if fix::has_backup(&app.env.state, &s.id) => vec![
                colored("Resolved. ", GOOD),
                dim("egrix's backup still holds the value: "),
                colored("egrix fix --forget", ACCENT),
                dim(" deletes it."),
            ],
            (true, true) => vec![colored("Resolved.", GOOD)],
            (false, true) => vec![colored("Masked, but the credential is still valid until you rotate it.", WARN)],
            _ => vec![colored("enter", ACCENT), dim(" shows the transcript. "), colored("i", ACCENT), dim(" marks a false positive.")],
        }));
    }
    draw_detail(frame, detail, lines);
}

/// What the provider said about a secret, or how to ask it.
fn validity(app: &App, s: &Secret) -> Vec<Span<'static>> {
    let provider = app.provider(s);
    if app.checking.as_deref() == Some(s.id.as_str()) {
        return vec![colored(format!("checking with {}…", provider.unwrap_or("the provider")), WARN)];
    }
    match (app.checks.get(&s.id), provider) {
        (Some(outcome), _) => {
            let color = match outcome {
                Outcome::Valid => BAD,
                Outcome::Invalid => GOOD,
                Outcome::Unknown(_) => WARN,
                Outcome::Unsupported => DIM,
            };
            vec![bold(outcome.label(), color), dim(format!("  {}", outcome.describe(provider)))]
        }
        // An answer from an earlier session, kept in the state.
        (None, _) if s.check.is_some() => {
            let c = s.check.as_ref().expect("checked above");
            let again = if provider.is_some() { "  v asks again" } else { "" };
            vec![
                bold(c.label(), if c.live { BAD } else { GOOD }),
                dim(format!("  {} said so {}{again}", c.provider, time::ago(c.day, app.report.today))),
            ]
        }
        (None, Some(p)) => vec![dim("not checked  "), colored("v", ACCENT), dim(format!(" asks {p}"))],
        (None, None) if s.value.is_none() => vec![dim("masked: nothing left to check")],
        (None, None) => vec![dim("no check for this kind of credential")],
    }
}

fn draw_egress(frame: &mut Frame, app: &App, area: Rect) {
    let [list, detail] = split(area);
    let rows = app.hosts();
    let (mut lines, mut selected, mut last) = (Vec::new(), None, None::<Verdict>);
    for (n, &i) in rows.iter().enumerate() {
        let h = &app.report.hosts[i];
        if last != Some(h.verdict) {
            let members = rows.iter().filter(|&&j| app.report.hosts[j].verdict == h.verdict).count();
            lines.push(Line::from(vec![
                bold(format!("{} {}", h.verdict.glyph(), h.verdict.name()), verdict_color(h.verdict)),
                dim(format!(" ({members})")),
            ]));
            last = Some(h.verdict);
        }
        if n == app.cursor() {
            selected = Some(lines.len());
        }
        lines.push(Line::from(vec![
            colored(format!(" {} ", h.verdict.glyph()), verdict_color(h.verdict)),
            plain(cell(&h.host, 28)),
            dim(cell(&h.reason, 18)),
            dim(format!("{:>5}x  {}", h.occurrences, h.repo_name())),
        ]));
    }
    draw_list(frame, list, "External destinations".into(), lines, selected, "No hosts match this filter and period.");

    let Some(h) = app.selected_host() else { return draw_detail(frame, detail, vec![heading("Detail")]) };
    let key = |k: &str| colored(k.to_string(), ACCENT);
    let advice = match h.verdict {
        Verdict::Unknown => vec![
            dim("Do you know this host? "),
            key("a"),
            dim(" allows it, "),
            key("d"),
            dim(" flags it. The choice holds for later scans."),
        ],
        Verdict::Flagged => vec![key("enter"), dim(" shows what was sent or fetched. "), key("a"), dim(" if it is a false positive.")],
        Verdict::Allowed => vec![dim("Allowed. "), key("d"), dim(" flags it instead.")],
    };
    draw_detail(frame, detail, host_detail(h, app, advice));
}

fn host_detail(h: &Host, app: &App, advice: Vec<Span<'static>>) -> Vec<Line<'static>> {
    let agents: std::collections::BTreeSet<&str> = h.locations.iter().map(|l| l.agent.name()).collect();
    vec![
        heading("Detail"),
        field("host", vec![plain(h.host.clone())]),
        field("verdict", vec![colored(format!("{} {}", h.verdict.glyph(), h.verdict.name()), verdict_color(h.verdict))]),
        field("reason", vec![plain(h.reason.clone())]),
        field("occurrences", vec![plain(h.occurrences.to_string())]),
        field("agents", vec![plain(agents.into_iter().collect::<Vec<_>>().join(" "))]),
        field("repository", vec![plain(repo_label(h.locations.first().and_then(|l| l.repo.as_ref()), app.show_remote))]),
        field("last seen", vec![plain(time::ago(h.last_seen, app.report.today)), dim(format!(" ({})", time::format(h.last_seen)))]),
        Line::default(),
        Line::from(advice),
    ]
}

/// Case-insensitive span of `needle` in `text`, as byte offsets into `text`.
/// ASCII folding only: both sides keep their byte lengths and char boundaries,
/// so the offsets can be used to slice the original text.
fn highlight_range(text: &str, needle: &str) -> Option<(usize, usize)> {
    if needle.is_empty() {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    let target = needle.to_ascii_lowercase();
    lower.find(&target).map(|at| (at, at + target.len()))
}

fn draw_view(frame: &mut Frame, view: &View, area: Rect) {
    let inner = Rect { x: area.x + 1, y: area.y, width: area.width.saturating_sub(2), height: area.height };
    let shown = view.pages.len();
    let more = if view.total > shown { format!(" (of {} in total)", view.total) } else { String::new() };
    let mut lines = vec![heading(format!("Transcript · {} · sighting {} of {shown}{more}", view.title, view.page + 1))];
    let Some(page) = view.pages.get(view.page) else {
        lines.push(Line::from(dim("The transcript file can no longer be read.")));
        return frame.render_widget(Paragraph::new(lines), inner);
    };
    lines.push(Line::from(dim(page.header.clone())));
    lines.push(Line::default());
    for l in &page.lines {
        let mut spans = vec![dim(format!("{:>6}  {} ", l.number, cell(&l.role, 10)))];
        let range = highlight_range(&l.text, &view.needle);
        if let Some((at, end)) = range {
            spans.push(plain(l.text[..at].to_string()));
            spans.push(Span::styled(l.text[at..end].to_string(), Style::default().fg(Color::Black).bg(WARN)));
            spans.push(plain(l.text[end..].to_string()));
        } else {
            spans.push(if l.hit { plain(l.text.clone()) } else { dim(l.text.clone()) });
        }
        lines.push(Line::from(spans));
    }
    if page.lines.is_empty() {
        lines.push(Line::from(dim("The transcript file can no longer be read.")));
    }
    lines.push(Line::default());
    lines.push(Line::from(dim("Read-only. Secrets in the excerpt are redacted.")));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_keys(frame: &mut Frame, app: &App, area: Rect) {
    let keys: Vec<(&str, &str)> = if app.view.is_some() {
        vec![("n", "next"), ("p", "previous"), ("esc", "back")]
    } else {
        let mut k = vec![("1-3", "screens"), ("↑↓", "move")];
        k.extend(match app.tab {
            Tab::Summary => vec![("enter", "open repository"), ("u", if app.show_remote { "show name" } else { "show remote" })],
            Tab::Secrets => {
                let shown = app.selected_secret().is_some_and(|s| app.revealed.contains(&s.id));
                vec![
                    ("enter", "transcript"),
                    ("r", if shown { "hide value" } else { "show value" }),
                    ("v", "verify"),
                    ("t", "rotated"),
                    ("m", "mask"),
                    ("M", "mask all"),
                    ("i", "ignore"),
                    ("/", "filter"),
                ]
            }
            Tab::Egress => vec![("enter", "transcript"), ("a", "allow"), ("d", "deny"), ("/", "filter")],
        });
        k.extend([("s", "period"), ("?", "help"), ("q", "quit")]);
        k
    };
    let mut spans = vec![plain(" ")];
    for (key, label) in fit_keys(keys, area.width as usize) {
        spans.push(bold(key, ACCENT));
        spans.push(dim(format!(" {label}  ")));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_modal(frame: &mut Frame, modal: &Modal) {
    let (title, lines, footer) = match modal {
        Modal::Confirm { lines, label, .. } => (" Confirm ".to_string(), lines, format!("enter {label}   esc cancel")),
        Modal::Info { title, lines } => (format!(" {title} "), lines, "esc close".to_string()),
    };
    let area = frame.area();
    let width = (lines.iter().map(|l| l.chars().count()).max().unwrap_or(20).max(footer.len()) as u16 + 4)
        .min(area.width.saturating_sub(4))
        .max(24);
    let wrapped: u16 = lines.iter().map(|l| (l.chars().count() as u16 / width.saturating_sub(4).max(1)) + 1).sum();
    let height = (wrapped + 4).min(area.height.saturating_sub(2));
    let rect =
        Rect { x: area.x + (area.width.saturating_sub(width)) / 2, y: area.y + (area.height.saturating_sub(height)) / 2, width, height };
    let mut text: Vec<Line> = lines.iter().map(|l| Line::from(plain(l.clone()))).collect();
    text.push(Line::default());
    text.push(Line::from(colored(footer, ACCENT)));
    let block =
        Block::default().borders(Borders::ALL).border_style(fg(ACCENT)).title(title).padding(ratatui::widgets::Padding::horizontal(1));
    frame.render_widget(Clear, rect);
    frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }).block(block), rect);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(spans: &[Span]) -> String {
        spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn a_long_path_breaks_after_a_separator() {
        assert_eq!(path_pieces("~/a/b.jsonl:1", 40), ["~/a/b.jsonl:1"]);
        assert_eq!(
            path_pieces("~/.claude/projects/-code-shop/8c1f2a7e-4b1d.jsonl:12", 32),
            ["~/.claude/projects/-code-shop/", "8c1f2a7e-4b1d.jsonl:12"]
        );
        assert_eq!(path_pieces("aaaaaa-bbbbbbbb", 8), ["aaaaaa-", "bbbbbbbb"]);
        assert_eq!(path_pieces("abcdefghij", 4), ["abcd", "efgh", "ij"]);
    }

    #[test]
    fn header_status_shrinks_to_leave_the_tabs_readable() {
        assert_eq!(text(&header_status(6, 7, "all time", 100)), "period: all time · 6 secrets open · 7 flagged hosts ");
        assert_eq!(text(&header_status(6, 7, "all time", 40)), "6 secrets open · 7 flagged hosts ");
        assert_eq!(text(&header_status(6, 7, "all time", 25)), "6 open · 7 flagged ");
        assert!(header_status(6, 7, "all time", 10).is_empty());
    }

    #[test]
    fn fit_keys_keeps_help_and_quit_on_a_narrow_terminal() {
        let keys =
            vec![("1-3", "screens"), ("↑↓", "move"), ("enter", "transcript"), ("m", "mask"), ("s", "period"), ("?", "help"), ("q", "quit")];
        assert_eq!(fit_keys(keys.clone(), 200), keys);
        let fitted = fit_keys(keys, 57);
        assert_eq!(fitted, [("1-3", "screens"), ("↑↓", "move"), ("enter", "transcript"), ("?", "help"), ("q", "quit")]);
        let used: usize = 1 + fitted.iter().map(|(k, l)| k.chars().count() + l.chars().count() + 3).sum::<usize>();
        assert!(used <= 57);
    }

    #[test]
    fn highlight_range_finds_ascii_case_insensitively() {
        let text = "visit HTTPS://EXAMPLE.COM/x";
        let (start, end) = highlight_range(text, "example.com").unwrap();
        assert_eq!(&text[start..end], "EXAMPLE.COM");
        assert_eq!(highlight_range(text, ""), None);
    }

    #[test]
    fn highlight_range_uses_ascii_folding_and_keeps_char_boundaries() {
        // `İ` grows when lowercased and `K` shrinks, so the total byte length
        // stays the same while Unicode offsets no longer line up.
        let text = "İİhttps://K.com/x";
        let (start, end) = highlight_range(text, "K.com").unwrap();
        assert_eq!(&text[start..end], "K.com");
    }
}
