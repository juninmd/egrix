//! Drawing. Reads the app, never changes it.
//!
//! The look follows opencode's TUI: a dark screen, panels told apart by their
//! background instead of boxes, one warm accent and a full-width selection.

use super::app::{App, Modal, Tab, View, KEYS, PERIODS};
use super::theme::{self, Depth, ACCENT, BAD, BASE, ELEMENT, GOOD, GROUP, LINE, MUTED, PANEL, TEXT, WARN};
use crate::model::{Host, Secret, Severity, Verdict};
use crate::report::{plural, repo_label};
use crate::verify::Outcome;
use crate::{fix, guard_setup, rotate, time};
use ratatui::layout::{Alignment, Constraint, Flex, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Padding, Paragraph, Wrap};
use ratatui::Frame;

/// The wordmark on the loading screen.
const LOGO: [&str; 3] = ["█▀▀█ █▀▀█ █▀▀ ▀ █ █", "█▀▀▀ ▀▀▀█ █   █ ▄▀▄", "▀▀▀▀ ▀▀▀▀ ▀   ▀ ▀ ▀"];
/// From this height on, the screen has room for blank rows around things.
const ROOMY: u16 = 28;
/// Heading for false positives. Matched as a whole string, never by prefix, so
/// a repository named `ignored-…` keeps its own findings.
const IGNORED: &str = "ignored (false positives)";

fn fg(color: Color) -> Style {
    Style::default().fg(color)
}
fn dim(text: impl Into<String>) -> Span<'static> {
    Span::styled(text.into(), fg(MUTED))
}
fn plain(text: impl Into<String>) -> Span<'static> {
    Span::styled(text.into(), fg(TEXT))
}
fn colored(text: impl Into<String>, color: Color) -> Span<'static> {
    Span::styled(text.into(), fg(color))
}
fn bold(text: impl Into<String>, color: Color) -> Span<'static> {
    Span::styled(text.into(), fg(color).add_modifier(Modifier::BOLD))
}
fn heading(text: impl Into<String>) -> Line<'static> {
    Line::from(bold(text, TEXT))
}
/// Fill `area` as a raised panel, with a colored bar on its left, and return
/// the room inside it.
fn panel(frame: &mut Frame, area: Rect, bar: Color, vertical: u16) -> Rect {
    let block = Block::new()
        .borders(Borders::LEFT)
        .border_type(BorderType::Thick)
        .border_style(fg(bar))
        .style(Style::new().bg(PANEL))
        .padding(Padding::symmetric(1, vertical));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    inner
}
/// `line` as the selected row: marked with `›`, so it also shows without
/// colors, and highlighted across `width` columns.
fn select(mut line: Line<'static>, width: usize) -> Line<'static> {
    if let Some(first) = line.spans.first_mut() {
        if let Some(rest) = first.content.strip_prefix(' ') {
            first.content = format!("›{rest}").into();
        }
    }
    let used = line.width();
    line.spans.push(plain(" ".repeat(width.saturating_sub(used))));
    let style = Style::new().fg(BASE).bg(ACCENT).add_modifier(Modifier::BOLD);
    line.spans.into_iter().map(|span| span.patch_style(style)).collect()
}
fn severity_color(s: Severity) -> Color {
    match s {
        Severity::High => BAD,
        Severity::Medium => WARN,
        Severity::Low => MUTED,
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
    frame.render_widget(Block::new().style(Style::new().bg(BASE)), frame.area());
    let [middle] = Layout::vertical([Constraint::Length(8)]).flex(Flex::Center).areas(frame.area());
    let filled = (done * 28).checked_div(total).unwrap_or(0).min(28);
    let mut lines: Vec<Line> = LOGO.iter().map(|row| Line::from(bold(*row, ACCENT))).collect();
    lines.extend([
        Line::default(),
        Line::from(vec![colored("■".repeat(filled), ACCENT), colored("·".repeat(28 - filled), LINE)]),
        Line::from(if total == 0 {
            plain("Looking for agent transcripts…")
        } else {
            plain(format!("reading {done} of {total} transcripts"))
        }),
        Line::default(),
        Line::from(vec![plain("q"), dim(" or "), plain("ctrl-c"), dim(" stops")]),
    ]);
    frame.render_widget(Paragraph::new(lines).alignment(Alignment::Center), middle);
    theme::adapt(frame.buffer_mut(), theme::depth());
}

pub fn draw(frame: &mut Frame, app: &App) {
    draw_screen(frame, app);
    theme::adapt(frame.buffer_mut(), theme::depth());
}

fn draw_screen(frame: &mut Frame, app: &App) {
    frame.render_widget(Block::new().style(Style::new().bg(BASE).fg(TEXT)), frame.area());
    let area = frame.area();
    let roomy = u16::from(area.height >= ROOMY);
    let area = area.inner(Margin { horizontal: u16::from(area.width >= 100), vertical: roomy });
    let filter_rows = if app.typing || app.is_filtered() { 1 + roomy } else { 0 };
    let [header, body, filter, _, keys] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(3),
        Constraint::Length(filter_rows),
        Constraint::Length(roomy),
        Constraint::Length(1),
    ])
    .areas(area);

    draw_header(frame, app, header);
    match (&app.view, app.tab) {
        (Some(view), _) => draw_view(frame, view, body),
        (None, Tab::Summary) => draw_summary(frame, app, body),
        (None, Tab::Secrets) => draw_secrets(frame, app, body),
        (None, Tab::Egress) => draw_egress(frame, app, body),
    }
    if filter_rows > 0 {
        let [row] = Layout::vertical([Constraint::Length(1)]).flex(Flex::End).areas(filter);
        draw_filter(frame, app, row);
    }
    draw_keys(frame, app, keys);
    if let Some(modal) = &app.modal {
        draw_modal(frame, modal);
    }
}

/// What narrows the lists, drawn like an input field.
fn draw_filter(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = vec![colored("┃ ", ACCENT)];
    if let Some(repo) = &app.repo {
        spans.extend([dim("repository "), bold(repo.clone(), TEXT), plain("  ")]);
    }
    if app.typing || !app.filter.is_empty() {
        spans.extend([dim("filter "), bold(app.filter.clone(), TEXT)]);
        spans.push(colored(if app.typing { "█  " } else { "  " }, ACCENT));
    }
    if app.typing {
        spans.extend([plain("enter"), dim(" keeps it  ")]);
    }
    spans.extend([plain("esc"), dim(" clears it")]);
    frame.render_widget(Paragraph::new(Line::from(spans)).style(Style::new().bg(ELEMENT)), area);
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = vec![bold(" egrix ", ACCENT), plain(" ")];
    for (i, tab) in Tab::ALL.iter().enumerate() {
        if *tab == app.tab {
            let style = Style::new().fg(BASE).bg(ACCENT).add_modifier(Modifier::BOLD);
            spans.push(Span::styled(format!(" {} {} ", i + 1, tab.title()), style));
        } else {
            spans.extend([dim(format!(" {} ", i + 1)), plain(format!("{} ", tab.title()))]);
        }
    }
    let room = (area.width as usize).saturating_sub(width(&spans));
    let status = header_status(app.open_secrets().count(), app.flagged_hosts().count(), PERIODS[app.period].1, room);
    let [left, right] = Layout::horizontal([Constraint::Min(10), Constraint::Length(width(&status) as u16)]).areas(area);
    frame.render_widget(Paragraph::new(Line::from(spans)), left);
    frame.render_widget(Paragraph::new(Line::from(status)), right);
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
    // The two blanks after the last hint may fall off the edge.
    let used = |keys: &[(&str, &str)]| keys.iter().map(|(k, l)| k.chars().count() + l.chars().count() + 3).sum::<usize>();
    while used(&keys) > room + 1 {
        let Some(i) = keys.iter().rposition(|(k, _)| !matches!(*k, "?" | "q" | "esc")) else { break };
        keys.remove(i);
    }
    keys
}

/// A scrolling list: `lines` with the line at `selected` highlighted and kept
/// in view.
fn draw_list(
    frame: &mut Frame,
    area: Rect,
    title: Vec<Span<'static>>,
    mut lines: Vec<Line<'static>>,
    selected: Option<usize>,
    empty: &str,
) {
    let inner = area.inner(Margin { horizontal: 1, vertical: 0 });
    let head_rows = 1 + u16::from(frame.area().height >= ROOMY);
    let [head, list] = Layout::vertical([Constraint::Length(head_rows), Constraint::Min(1)]).areas(inner);
    frame.render_widget(Paragraph::new(Line::from(title)), head);
    if lines.is_empty() {
        frame.render_widget(Paragraph::new(dim(empty.to_string())), list);
        return;
    }
    if let Some(i) = selected {
        lines[i] = select(std::mem::take(&mut lines[i]), list.width as usize);
    }
    let height = list.height as usize;
    let scroll = selected.map_or(0, |i| i.saturating_sub(height.saturating_sub(2)));
    frame.render_widget(Paragraph::new(lines).scroll((scroll as u16, 0)), list);
}

fn draw_detail(frame: &mut Frame, area: Rect, bar: Color, mut lines: Vec<Line<'static>>) {
    let roomy = frame.area().height >= ROOMY;
    let inner = panel(frame, area, bar, u16::from(roomy));
    if roomy && lines.len() > 1 {
        lines.insert(1, Line::default());
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn field(key: &str, value: Vec<Span<'static>>) -> Line<'static> {
    let mut spans = vec![dim(cell(key, 12))];
    spans.extend(value);
    Line::from(spans)
}

fn split(area: Rect) -> [Rect; 2] {
    if area.width < 90 {
        Layout::vertical([Constraint::Percentage(45), Constraint::Percentage(55)]).areas(area)
    } else {
        Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)]).areas(area)
    }
}

/// How many rows `lines` take once wrapped at words to `width` columns.
fn screen_rows(lines: &[Line], width: usize) -> usize {
    let width = width.max(1);
    let rows = |line: &Line| {
        let (mut rows, mut used) = (1, 0);
        for word in line.to_string().split_inclusive(' ') {
            let (full, bare) = (word.chars().count(), word.trim_end().chars().count());
            if used > 0 && used + bare > width {
                rows += 1;
                used = 0;
            }
            rows += bare.saturating_sub(1) / width;
            used += if bare > width { full % width } else { full };
        }
        rows
    };
    lines.iter().map(rows).sum()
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

/// The wordmark at the top of the Summary, where the screen has room for it.
fn draw_logo(frame: &mut Frame, area: Rect) {
    let aside = [
        Line::default(),
        Line::from(plain("What your AI agents leaked,")),
        Line::from(vec![plain("and where they sent it.  "), dim(concat!("v", env!("CARGO_PKG_VERSION")))]),
    ];
    let lines: Vec<Line> = LOGO
        .iter()
        .zip(aside)
        .map(|(row, text)| {
            let mut spans = vec![bold(cell(&format!(" {row}"), LOGO[0].chars().count() + 4), ACCENT)];
            spans.extend(text.spans);
            Line::from(spans)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_summary(frame: &mut Frame, app: &App, area: Rect) {
    let logo_rows = if area.height >= ROOMY - 6 { LOGO.len() as u16 + 1 } else { 0 };
    let [logo, area] = Layout::vertical([Constraint::Length(logo_rows), Constraint::Min(3)]).areas(area);
    if logo_rows > 0 {
        draw_logo(frame, logo);
    }
    let secrets: Vec<&Secret> = app.secrets_in_period().filter(|s| !s.progress.ignored).collect();
    let unrotated = secrets.iter().filter(|s| !s.progress.rotated).count();
    let unmasked = secrets.iter().filter(|s| !s.progress.masked).count();
    let cards = [
        (app.open_secrets().count(), "open secrets", BAD),
        (unrotated, "not rotated", BAD),
        (unmasked, "not masked", WARN),
        (app.flagged_hosts().count(), "flagged hosts", BAD),
    ];
    let pad = u16::from(logo_rows > 0);
    let gap = Constraint::Length(1);
    let main = if area.width < 110 {
        let facts = scan_facts(app);
        let rows = screen_rows(&facts, (area.width as usize).saturating_sub(3)) as u16;
        // The repositories come first when there is no room for both.
        let rows = if area.height >= rows + 10 { rows } else { 0 };
        let [main, _, side] = Layout::vertical([Constraint::Min(3), Constraint::Length(rows.min(1)), Constraint::Length(rows)]).areas(area);
        if rows > 0 {
            let inner = panel(frame, side, LINE, 0);
            frame.render_widget(Paragraph::new(facts).wrap(Wrap { trim: false }), inner);
        }
        main
    } else {
        let [main, _, side] = Layout::horizontal([Constraint::Fill(1), gap, Constraint::Length(38)]).areas(area);
        draw_scan(frame, app, side, pad);
        main
    };
    let [top, _, repos] = Layout::vertical([Constraint::Length(2 + 2 * pad), gap, Constraint::Min(1)]).areas(main);
    let slots: [Rect; 4] = Layout::horizontal([Constraint::Fill(1); 4]).spacing(1).areas(top);
    for ((n, label, color), slot) in cards.into_iter().zip(slots) {
        let color = if n > 0 { color } else { GOOD };
        let inner = panel(frame, slot, color, pad);
        frame.render_widget(Paragraph::new(vec![Line::from(bold(n.to_string(), color)), Line::from(dim(label))]), inner);
    }
    draw_repos(frame, app, repos);
}

/// The scan's numbers that are not on a card: label, value, color.
fn scan_numbers(app: &App) -> [(&'static str, usize, Color); 6] {
    let r = &app.report;
    let level = |n: usize, bad: Color| if n > 0 { bad } else { GOOD };
    let live = app.secrets_in_period().filter(|s| !s.progress.ignored && s.is_open() && s.is_live()).count();
    let ignored = app.secrets_in_period().filter(|s| s.progress.ignored).count();
    let unknown = app.hosts_in_period().filter(|h| h.verdict == Verdict::Unknown).count();
    [
        ("files read", r.scanned_files, TEXT),
        ("over 50 MB, not read", r.skipped_files, level(r.skipped_files, WARN)),
        ("still valid at provider", live, level(live, BAD)),
        ("backups of resolved", r.resolved_backups, level(r.resolved_backups, WARN)),
        ("ignored", ignored, TEXT),
        ("unknown hosts", unknown, level(unknown, WARN)),
    ]
}

fn agent_names(app: &App) -> String {
    let agents: Vec<&str> = app.report.agents.iter().map(|a| a.name()).collect();
    if agents.is_empty() {
        "none found".into()
    } else {
        agents.join(" ")
    }
}

fn guard_color(status: &guard_setup::Status) -> Color {
    match status {
        guard_setup::Status::On => GOOD,
        guard_setup::Status::Partial(_) => WARN,
        _ => BAD,
    }
}

/// The scan in a few wrapped lines, for narrow terminals.
fn scan_facts(app: &App) -> Vec<Line<'static>> {
    let mut numbers = vec![];
    for (label, n, color) in scan_numbers(app) {
        numbers.extend([dim(format!("{label} ")), colored(n.to_string(), color), plain("  ")]);
    }
    let mut guard = vec![dim("guard ")];
    if app.guard.is_empty() {
        guard.push(dim("no agent config found"));
    }
    for (name, status) in &app.guard {
        guard.extend([plain(format!("{name} ")), colored(status.label(), guard_color(status)), plain("  ")]);
    }
    let when = format!("{} · {}", time::format(app.report.today), PERIODS[app.period].1);
    vec![
        Line::from(vec![bold("Last scan ", TEXT), dim(when), dim("  agents "), plain(agent_names(app))]),
        Line::from(numbers),
        Line::from(guard),
    ]
}

/// The scan as a sidebar, for wide terminals.
fn draw_scan(frame: &mut Frame, app: &App, area: Rect, pad: u16) {
    let row = |label: &str, value: Span<'static>| Line::from(vec![dim(cell(label, 25)), value]);
    let mut lines =
        vec![heading("Last scan"), row("date", plain(time::format(app.report.today))), row("period", plain(PERIODS[app.period].1))];
    lines.extend(scan_numbers(app).into_iter().map(|(label, n, color)| row(label, colored(n.to_string(), color))));
    lines.extend([Line::default(), heading("Agents"), Line::from(plain(agent_names(app)))]);
    lines.extend([Line::default(), Line::from(vec![bold("Guard", TEXT), dim("  egrix guard --status")])]);
    if app.guard.is_empty() {
        lines.push(Line::from(dim("no agent config found")));
    }
    lines.extend(app.guard.iter().map(|(name, status)| {
        let color = guard_color(status);
        Line::from(vec![colored("• ", color), plain(format!("{name} ")), colored(status.label(), color)])
    }));
    let inner = panel(frame, area, LINE, pad);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_repos(frame: &mut Frame, app: &App, area: Rect) {
    let inner = area.inner(Margin { horizontal: 1, vertical: 0 });
    let head_rows = 1 + u16::from(frame.area().height >= ROOMY);
    let [head, list] = Layout::vertical([Constraint::Length(head_rows), Constraint::Min(1)]).areas(inner);
    let rows = app.repos();
    let title = if app.show_remote { "Repository (remote)" } else { "Repository (name)" };
    // The numbers line up at the right edge, unless that is too far to follow.
    let longest = rows.iter().map(|r| r.label.chars().count()).max().unwrap_or(0).max(title.chars().count());
    let width = (inner.width as usize).saturating_sub(36).min(longest.max(60)).max(10);
    frame.render_widget(
        Paragraph::new(Line::from(vec![bold(cell(&format!(" {title}"), width + 3), TEXT), dim("   open   high  flagged  unknown")])),
        head,
    );
    let mut lines: Vec<Line> = rows
        .iter()
        .map(|row| {
            let num = |n: usize, w: usize, color: Color| colored(format!("{n:>w$}"), if n > 0 { color } else { MUTED });
            Line::from(vec![
                plain(format!(" {}", cell(&row.label, width + 2))),
                num(row.open, 7, BAD),
                num(row.high, 7, BAD),
                num(row.flagged, 9, BAD),
                num(row.unknown, 9, WARN),
            ])
        })
        .collect();
    if !rows.is_empty() {
        lines.push(Line::default());
    }
    lines.push(if app.report.scanned_files == 0 {
        Line::from(dim(" No agent history found on this machine."))
    } else if app.open_secrets().next().is_some() {
        Line::from(vec![bold(" ● Next ", WARN), plain("enter"), dim(" opens the secrets. Rotate the credentials, then mask them.")])
    } else {
        Line::from(vec![bold(" ● ", GOOD), dim("No open secrets. Review the unknown hosts on the Egress screen.")])
    });
    let mut scroll = 0;
    if !rows.is_empty() {
        let i = app.cursor();
        lines[i] = select(std::mem::take(&mut lines[i]), list.width as usize);
        // Keep the selected row in view, and the next step with the last one.
        let last = if i + 1 == rows.len() { lines.len() } else { i + 1 };
        scroll = screen_rows(&lines[..last], list.width as usize).saturating_sub(list.height as usize).min(i);
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((scroll as u16, 0)), list);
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
                bold(key.clone(), if s.progress.ignored { MUTED } else { GROUP }),
                dim(format!(" ({})", members.count())),
            ]));
            last = Some(key);
        }
        if n == app.cursor() {
            selected = Some(lines.len());
        }
        let (glyph, color) = if s.progress.ignored {
            ("–", MUTED)
        } else if !s.is_open() {
            ("✓", GOOD)
        } else {
            (s.severity.glyph(), severity_color(s.severity))
        };
        let body = if s.is_open() { TEXT } else { MUTED };
        lines.push(Line::from(vec![
            colored(format!(" {glyph} "), color),
            colored(cell(&s.rule, 26), body),
            colored("t", if s.progress.rotated { GOOD } else { MUTED }),
            colored("m ", if s.progress.masked { GOOD } else { MUTED }),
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
        vec![bold(format!("Secrets by {}", app.group.name()), TEXT), dim("  t rotated  m masked")],
        lines,
        selected,
        "Nothing matches this filter and period.",
    );

    let Some(s) = app.selected_secret() else { return draw_detail(frame, detail, LINE, vec![heading("Detail")]) };
    let loc = &s.location;
    let revealed = app.revealed.contains(&s.id);
    let mut lines = vec![
        heading(s.rule.clone()),
        field("severity", vec![colored(format!("{} {}", s.severity.glyph(), s.severity.name()), severity_color(s.severity))]),
        field(
            "value",
            vec![
                colored(app.display_value(s).to_string(), if revealed { BAD } else { TEXT }),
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
    // The panel's bar, padding and field name take 15 columns.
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
                colored(format!("[{}] {text} ", if done { "✓" } else { " " }), if done { GOOD } else { TEXT }),
                colored(key.to_string(), ACCENT),
            ])
        };
        if s.rotation_confirmed() {
            let by = s.check.as_ref().map_or_else(String::new, |c| format!(" by {}", c.provider));
            lines.push(Line::from(vec![colored(format!("[✓] 1. Rotated: confirmed{by} "), GOOD), colored("t", ACCENT)]));
        } else {
            let page = rotate::page(s);
            let place = page.map_or("the provider", |p| p.provider);
            let mut rotate = step(s.progress.rotated, &format!("1. Rotate it at {place}"), "t");
            if let Some(page) = page.filter(|_| !s.progress.rotated) {
                let key = colored("o", ACCENT);
                if frame.area().height >= ROOMY {
                    let address = page.url.trim_start_matches("https://").trim_end_matches('/').to_string();
                    lines.push(rotate);
                    rotate = Line::from(vec![plain("       "), key, dim(" opens "), colored(address, GROUP)]);
                } else {
                    // One row, so the second step stays on a small screen.
                    rotate.spans.extend([plain("  "), key, dim(" opens the page")]);
                }
            }
            lines.push(rotate);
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
    let bar = if s.is_open() { severity_color(s.severity) } else { GOOD };
    draw_detail(frame, detail, if s.progress.ignored { LINE } else { bar }, lines);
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
                Outcome::Unsupported => MUTED,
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
    draw_list(frame, list, vec![bold("External destinations", TEXT)], lines, selected, "No hosts match this filter and period.");

    let Some(h) = app.selected_host() else { return draw_detail(frame, detail, LINE, vec![heading("Detail")]) };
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
    draw_detail(frame, detail, verdict_color(h.verdict), host_detail(h, app, advice));
}

fn host_detail(h: &Host, app: &App, advice: Vec<Span<'static>>) -> Vec<Line<'static>> {
    let agents: std::collections::BTreeSet<&str> = h.locations.iter().map(|l| l.agent.name()).collect();
    vec![
        heading(h.host.clone()),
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
    let inner = panel(frame, area, WARN, u16::from(frame.area().height >= ROOMY));
    let shown = view.pages.len();
    let more = if view.total > shown { format!(" (of {} in total)", view.total) } else { String::new() };
    let mut lines =
        vec![Line::from(vec![bold(view.title.clone(), TEXT), dim(format!("  transcript, sighting {} of {shown}{more}", view.page + 1))])];
    let Some(page) = view.pages.get(view.page) else {
        lines.push(Line::from(dim("The transcript file can no longer be read.")));
        return frame.render_widget(Paragraph::new(lines), inner);
    };
    lines.push(Line::from(dim(page.header.clone())));
    lines.push(Line::default());
    for l in &page.lines {
        let (number, role) = if l.hit { (WARN, TEXT) } else { (LINE, MUTED) };
        let mut spans = vec![colored(format!("{:>6}  ", l.number), number), colored(format!("{} ", cell(&l.role, 10)), role)];
        let range = highlight_range(&l.text, &view.needle);
        if let Some((at, end)) = range {
            spans.push(plain(l.text[..at].to_string()));
            spans.push(Span::styled(l.text[at..end].to_string(), Style::new().fg(BASE).bg(WARN)));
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
                    ("o", "rotate"),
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
        spans.push(bold(key, TEXT));
        spans.push(dim(format!(" {label}  ")));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_modal(frame: &mut Frame, modal: &Modal) {
    let (title, body, action) = match modal {
        Modal::Confirm { lines, label, .. } => ("Confirm", lines.iter().map(|l| Line::from(plain(l.clone()))).collect(), Some(*label)),
        Modal::Info { title, lines } => (*title, lines.iter().map(|l| Line::from(plain(l.clone()))).collect::<Vec<_>>(), None),
        Modal::Keys => ("Keys", KEYS.iter().map(|(k, v)| Line::from(vec![bold(cell(k, 12), ACCENT), dim(*v)])).collect(), None),
    };
    // Everything behind the dialog fades.
    let area = frame.area();
    frame.buffer_mut().set_style(area, Style::new().fg(LINE).bg(BASE).remove_modifier(Modifier::BOLD));

    let widest = body.iter().map(Line::width).max().unwrap_or(0).max(title.len() + 8).max(24) as u16;
    let width = (widest + 4).min(area.width.saturating_sub(4));
    let pad = u16::from(area.height >= ROOMY || theme::depth() == Depth::Basic);
    let footer = if action.is_some() { 2 } else { 0 };
    let rows = screen_rows(&body, width.saturating_sub(4) as usize) as u16;
    let text = Paragraph::new(body).wrap(Wrap { trim: false });
    let height = (rows + 2 + footer + 2 * pad).min(area.height);
    let [rect] = Layout::vertical([Constraint::Length(height)]).flex(Flex::Center).areas(area);
    let [rect] = Layout::horizontal([Constraint::Length(width)]).flex(Flex::Center).areas(rect);
    // Without background colors, only a border sets the dialog apart.
    let block = if theme::depth() == Depth::Basic {
        Block::bordered().border_style(fg(ACCENT)).padding(Padding::horizontal(1))
    } else {
        Block::new().padding(Padding::symmetric(2, pad))
    };
    let block = block.style(Style::new().bg(PANEL));
    let inner = block.inner(rect);
    frame.render_widget(Clear, rect);
    frame.render_widget(block, rect);
    let [head, _, middle, _, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(footer / 2),
        Constraint::Length(footer / 2),
    ])
    .areas(inner);
    let esc = if action.is_some() { "esc cancel" } else { "esc" };
    frame.render_widget(Paragraph::new(heading(title)), head);
    frame.render_widget(Paragraph::new(dim(esc)).alignment(Alignment::Right), head);
    frame.render_widget(text, middle);
    if let Some(label) = action {
        let button = Span::styled(format!(" {label} "), Style::new().fg(BASE).bg(ACCENT).add_modifier(Modifier::BOLD));
        frame.render_widget(Paragraph::new(Line::from(vec![dim("enter "), button])).alignment(Alignment::Right), foot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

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
    fn wrapped_rows_break_at_words() {
        let rows = |text: &'static str, width| screen_rows(&[Line::from(text)], width);
        assert_eq!(rows("", 10), 1);
        assert_eq!(rows("aaaa bbbb", 9), 1);
        assert_eq!(rows("aaaa bbbb cc", 6), 3);
        assert_eq!(rows("aaaaaaaaaaaa", 5), 3);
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

    fn rendered(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        terminal.backend().to_string()
    }

    fn sample(dir: &std::path::Path) -> App {
        let mut app = crate::tui::app::tests::sample(dir, 30);
        app.report.scanned_files = 3;
        app
    }

    #[test]
    fn every_screen_draws_at_any_size() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = sample(dir.path());
        for (width, height) in [(1, 1), (10, 4), (40, 10), (80, 24), (100, 20), (128, 34), (220, 60)] {
            for tab in Tab::ALL {
                app.go(tab);
                app.move_to_last();
                rendered(&app, width, height);
                app.open();
                rendered(&app, width, height);
                app.view = None;
                app.clear_filters();
                app.help();
                rendered(&app, width, height);
                app.modal = None;
            }
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal.draw(|frame| draw_boot(frame, 3, 9)).unwrap();
        }
    }

    #[test]
    fn the_selected_row_is_marked_and_stays_in_view() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = sample(dir.path());
        for (width, height) in [(80, 24), (128, 34)] {
            app.go(Tab::Summary);
            app.move_to_last();
            let screen = rendered(&app, width, height);
            assert!(screen.contains("› repo-29") || screen.contains("›repo-29"), "{screen}");
            assert!(screen.contains("● Next"), "{screen}");
            app.move_to_first();
            assert!(rendered(&app, width, height).contains("›repo-0"));
            app.go(Tab::Secrets);
            app.move_to_last();
            assert_eq!(rendered(&app, width, height).matches('›').count(), 1);
        }
    }

    #[test]
    fn the_logo_opens_the_summary_where_there_is_room() {
        let dir = tempfile::tempdir().unwrap();
        let app = sample(dir.path());
        assert!(rendered(&app, 128, 34).contains(LOGO[0]));
        assert!(!rendered(&app, 80, 24).contains(LOGO[0]), "a small screen keeps its rows for the findings");
    }

    #[test]
    fn the_detail_names_the_page_that_rotates_the_secret() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = sample(dir.path());
        app.go(Tab::Secrets);
        assert!(rendered(&app, 128, 34).contains("Rotate it at the provider"));
        app.report.secrets.iter_mut().for_each(|s| s.rule = "github-token".into());
        let screen = rendered(&app, 128, 34);
        assert!(screen.contains("Rotate it at GitHub") && screen.contains("o opens github.com/settings/tokens"), "{screen}");
        let small = rendered(&app, 80, 24);
        assert!(small.contains("o opens the page") && small.contains("2. Mask it") && small.contains("o rotate"), "{small}");
    }

    #[test]
    fn a_small_terminal_shows_the_whole_key_map() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = sample(dir.path());
        app.help();
        let screen = rendered(&app, 80, 24);
        assert!(KEYS.iter().all(|(_, what)| screen.contains(what)), "{screen}");
    }
}
