//! Dashboard state and the actions a key can trigger. No drawing here, and no
//! logic the commands do not also have: every action calls the same core.

use crate::cli::Group;
use crate::model::{Host, Report, Secret, Severity, Verdict};
use crate::record::{self, Excerpt};
use crate::report::{plural, repo_label};
use crate::scan::{self, Env, Options};
use crate::state::State;
use crate::verify::{self, Outcome};
use crate::{commands, fix, guard_setup, rotate, time};
use anyhow::Result;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

pub const PERIODS: [(Option<i64>, &str); 3] = [(None, "all time"), (Some(30), "30 days"), (Some(7), "7 days")];
/// The key map the help shows.
pub const KEYS: [(&str, &str); 18] = [
    ("1 2 3, tab", "switch screen"),
    ("↑ ↓, j k", "move; page up, page down, home and end jump"),
    ("enter", "Summary: open the repository. Elsewhere: show the transcript"),
    ("tab", "Transcript: switch between readable text and raw JSON"),
    ("/", "filter; esc clears it"),
    ("s", "period: all time, 30 days, 7 days"),
    ("b", "accept every current finding as the baseline"),
    ("u", "Summary: name or remote. Secrets: undo the mask on this one"),
    ("o", "Secrets: open the page where the provider rotates it"),
    ("t", "Secrets: mark the credential as rotated"),
    ("m, M", "Secrets: mask this one, or everything in the list"),
    ("U", "Secrets: undo every mask in the list"),
    ("i", "Secrets: mark or unmark a false positive"),
    ("r", "Secrets: reveal the value, or hide it again"),
    ("v", "Secrets: ask the provider if the credential still works"),
    ("g", "Secrets: change the grouping"),
    ("a, d", "Egress: allow or deny the host"),
    ("q", "quit"),
];
const EXCERPT_RADIUS: usize = 6;
const MAX_PAGES: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Summary,
    Secrets,
    Egress,
}

impl Tab {
    pub const ALL: [Tab; 3] = [Tab::Summary, Tab::Secrets, Tab::Egress];
    pub fn title(self) -> &'static str {
        match self {
            Tab::Summary => "Summary",
            Tab::Secrets => "Secrets",
            Tab::Egress => "Egress",
        }
    }
}

/// One repository on the summary screen.
pub struct RepoRow {
    pub name: String,
    pub label: String,
    pub open: usize,
    pub high: usize,
    pub flagged: usize,
    pub unknown: usize,
}

/// A transcript excerpt on screen: one page per sighting.
pub struct View {
    pub title: String,
    pub needle: String,
    pub pages: Vec<Page>,
    pub page: usize,
    pub total: usize,
    /// Show the record as stored instead of as conversation.
    pub raw: bool,
    /// First row on screen. `None` until drawn: only the drawing knows how the
    /// text wraps, so it finds the row that has the finding in view, and keeps
    /// the row within the text after a move.
    pub scroll: Cell<Option<usize>>,
}

impl View {
    fn new(title: String, needle: String, pages: Vec<Page>, total: usize) -> Self {
        Self { title, needle, pages, page: 0, total, raw: false, scroll: Cell::new(None) }
    }

    /// Move `delta` sightings, around the ends.
    pub fn turn(&mut self, delta: isize) {
        self.page = (self.page as isize + delta).rem_euclid(self.pages.len().max(1) as isize) as usize;
        self.scroll.set(None);
    }

    pub fn toggle_raw(&mut self) {
        self.raw = !self.raw;
        self.scroll.set(None);
    }

    pub fn scroll_by(&mut self, delta: isize) {
        self.scroll.set(Some(self.scroll.get().unwrap_or(0).saturating_add_signed(delta)));
    }
}

pub struct Page {
    pub header: String,
    pub excerpt: Excerpt,
}

/// Something that needs a yes before it happens.
pub enum Pending {
    Mask(Vec<String>),
    Unmask(Vec<String>),
    Reveal(String),
    Verify(String),
}

pub enum Modal {
    Confirm {
        lines: Vec<String>,
        label: &'static str,
        action: Pending,
    },
    Info {
        title: &'static str,
        lines: Vec<String>,
    },
    /// The key map.
    Keys,
}

pub struct App {
    pub env: Env,
    pub report: Report,
    pub tab: Tab,
    selected: [usize; 3],
    pub group: Group,
    pub filter: String,
    /// Opened from the Summary: only this repository, matched by its exact name.
    pub repo: Option<String>,
    /// The filter line has the keyboard.
    pub typing: bool,
    pub period: usize,
    pub show_remote: bool,
    pub revealed: HashSet<String>,
    /// What each provider said in this session, by secret id. Clear answers
    /// are also saved in the state and show up in the next session.
    pub checks: HashMap<String, Outcome>,
    /// A confirmed check, run after the next frame so "checking…" is on screen.
    pub checking: Option<String>,
    pub view: Option<View>,
    pub modal: Option<Modal>,
    pub quit: bool,
    /// Agents found on this machine, and whether `egrix guard` is on for each.
    pub guard: Vec<(&'static str, guard_setup::Status)>,
}

impl App {
    /// `report` is the result of the scan `tui` runs while the first frame is
    /// already on screen.
    pub fn new(env: Env, report: Report) -> Self {
        let env_paths = env.paths.clone();
        Self {
            env,
            report,
            tab: Tab::Summary,
            selected: [0; 3],
            group: Group::Repo,
            filter: String::new(),
            repo: None,
            typing: false,
            period: 0,
            show_remote: false,
            revealed: HashSet::new(),
            checks: HashMap::new(),
            checking: None,
            view: None,
            modal: None,
            quit: false,
            guard: guard_setup::ALL
                .into_iter()
                .map(|a| (guard_setup::name(a), guard_setup::status(a, &env_paths).0))
                .filter(|(_, s)| *s != guard_setup::Status::NoAgent)
                .collect(),
        }
    }

    // ---- what is on screen -------------------------------------------------

    fn in_period(&self, day: time::Day) -> bool {
        PERIODS[self.period].0.is_none_or(|n| day >= self.report.today - n)
    }

    pub fn period_days(&self) -> Option<i64> {
        PERIODS[self.period].0
    }

    pub fn secrets_in_period(&self) -> impl Iterator<Item = &Secret> {
        self.report.secrets_since(self.period_days())
    }

    pub fn hosts_in_period(&self) -> impl Iterator<Item = &Host> {
        self.report.hosts_since(self.period_days())
    }

    pub fn open_secrets(&self) -> impl Iterator<Item = &Secret> {
        self.report.open_secrets_since(self.period_days())
    }

    pub fn flagged_hosts(&self) -> impl Iterator<Item = &Host> {
        self.report.flagged_hosts_since(self.period_days())
    }

    fn matches(&self, fields: &[&str]) -> bool {
        let needle = self.filter.to_lowercase();
        needle.is_empty() || fields.iter().any(|f| f.to_lowercase().contains(&needle))
    }

    fn in_repo(&self, name: &str) -> bool {
        self.repo.as_ref().is_none_or(|r| r == name)
    }

    /// Indexes into `report.secrets`, in display order: grouped, worst first,
    /// false positives last.
    pub fn secrets(&self) -> Vec<usize> {
        let mut rows: Vec<usize> = (0..self.report.secrets.len())
            .filter(|&i| {
                let s = &self.report.secrets[i];
                let remote = repo_label(s.location.repo.as_ref(), true);
                self.in_period(s.last_seen)
                    && self.in_repo(s.location.repo_name())
                    && self.matches(&[&s.rule, s.location.repo_name(), &remote, s.location.agent.name(), &s.preview, &s.id])
            })
            .collect();
        rows.sort_by_key(|&i| {
            let s = &self.report.secrets[i];
            (s.progress.ignored, self.group.key(s), s.severity, s.rule.clone())
        });
        rows
    }

    /// Indexes into `report.hosts`; the report already sorts worst first.
    pub fn hosts(&self) -> Vec<usize> {
        (0..self.report.hosts.len())
            .filter(|&i| {
                let h = &self.report.hosts[i];
                self.in_period(h.last_seen) && self.in_repo(h.repo_name()) && self.matches(&[&h.host, &h.reason, h.repo_name()])
            })
            .collect()
    }

    pub fn repos(&self) -> Vec<RepoRow> {
        let secrets: Vec<&Secret> = self.report.secrets.iter().filter(|s| self.in_period(s.last_seen)).collect();
        let hosts: Vec<&Host> = self.report.hosts.iter().filter(|h| self.in_period(h.last_seen)).collect();
        let mut names: Vec<&str> = Vec::new();
        for n in secrets
            .iter()
            .map(|s| s.location.repo_name())
            .chain(hosts.iter().filter(|h| h.verdict != Verdict::Allowed).map(|h| h.repo_name()))
        {
            if !names.contains(&n) {
                names.push(n);
            }
        }
        names
            .into_iter()
            .map(|name| {
                let open: Vec<&&Secret> = secrets.iter().filter(|s| s.location.repo_name() == name && s.is_open()).collect();
                let repo = secrets
                    .iter()
                    .map(|s| &s.location)
                    .chain(hosts.iter().flat_map(|h| h.locations.first()))
                    .find(|l| l.repo_name() == name)
                    .and_then(|l| l.repo.as_ref());
                let count = |v: Verdict| hosts.iter().filter(|h| h.repo_name() == name && h.verdict == v).count();
                RepoRow {
                    name: name.to_string(),
                    label: repo_label(repo, self.show_remote),
                    open: open.len(),
                    high: open.iter().filter(|s| s.severity == Severity::High).count(),
                    flagged: count(Verdict::Flagged),
                    unknown: count(Verdict::Unknown),
                }
            })
            .collect()
    }

    pub fn row_count(&self) -> usize {
        match self.tab {
            Tab::Summary => self.repos().len(),
            Tab::Secrets => self.secrets().len(),
            Tab::Egress => self.hosts().len(),
        }
    }

    pub fn cursor(&self) -> usize {
        self.selected[self.tab as usize].min(self.row_count().saturating_sub(1))
    }

    pub fn selected_secret(&self) -> Option<&Secret> {
        self.secrets().get(self.cursor()).map(|&i| &self.report.secrets[i])
    }

    pub fn selected_host(&self) -> Option<&Host> {
        self.hosts().get(self.cursor()).map(|&i| &self.report.hosts[i])
    }

    /// The value to show for a secret: raw only after an explicit reveal.
    pub fn display_value<'a>(&self, s: &'a Secret) -> &'a str {
        match &s.value {
            Some(v) if self.revealed.contains(&s.id) => v,
            _ => &s.preview,
        }
    }

    // ---- navigation --------------------------------------------------------

    pub fn go(&mut self, tab: Tab) {
        self.tab = tab;
        self.view = None;
    }

    pub fn next_tab(&mut self) {
        self.go(Tab::ALL[(self.tab as usize + 1) % Tab::ALL.len()]);
    }

    pub fn move_by(&mut self, delta: isize) {
        let last = self.row_count().saturating_sub(1) as isize;
        self.selected[self.tab as usize] = (self.cursor() as isize + delta).clamp(0, last) as usize;
    }

    pub fn move_to_first(&mut self) {
        self.selected[self.tab as usize] = 0;
    }

    pub fn move_to_last(&mut self) {
        self.selected[self.tab as usize] = self.row_count().saturating_sub(1);
    }

    fn reset_cursor(&mut self) {
        self.selected = [0; 3];
    }

    pub fn cycle_period(&mut self) {
        self.period = (self.period + 1) % PERIODS.len();
        self.reset_cursor();
    }

    pub fn cycle_group(&mut self) {
        self.group = self.group.next();
        self.reset_cursor();
    }

    pub fn set_filter(&mut self, filter: String) {
        self.filter = filter;
        self.reset_cursor();
    }

    /// Whether the lists show less than everything in the period.
    pub fn is_filtered(&self) -> bool {
        self.repo.is_some() || !self.filter.is_empty()
    }

    pub fn clear_filters(&mut self) {
        self.repo = None;
        self.set_filter(String::new());
    }

    /// Enter: drill into whatever is selected.
    pub fn open(&mut self) {
        match self.tab {
            Tab::Summary => {
                if let Some(name) = self.repos().get(self.cursor()).map(|row| row.name.clone()) {
                    self.repo = Some(name);
                    self.filter.clear();
                    self.group = Group::Repo;
                    self.reset_cursor();
                    self.tab = Tab::Secrets;
                }
            }
            Tab::Secrets => self.view = self.selected_secret().map(|s| self.secret_view(s)),
            Tab::Egress => self.view = self.selected_host().map(|h| self.host_view(h)),
        }
    }

    fn page(&self, loc: &crate::model::Location, needle: &str) -> Page {
        Page {
            header: format!(
                "{}:{}  {}  {}  {}",
                self.env.paths.tilde(&loc.file),
                loc.line,
                loc.agent,
                loc.repo_name(),
                time::format(loc.day)
            ),
            excerpt: record::read(&loc.file, loc.line, needle, &self.env.policies.rules(loc.repo.as_ref()), EXCERPT_RADIUS)
                .unwrap_or_default(),
        }
    }

    fn secret_view(&self, s: &Secret) -> View {
        let needle = if s.progress.masked { fix::marker(&s.id) } else { s.preview.clone() };
        let pages = vec![self.page(&s.location, &needle)];
        View::new(s.rule.clone(), needle, pages, 1)
    }

    fn host_view(&self, h: &Host) -> View {
        let pages = h.locations.iter().take(MAX_PAGES).map(|l| self.page(l, &h.host)).collect();
        View::new(h.host.clone(), h.host.clone(), pages, h.occurrences)
    }

    // ---- actions -----------------------------------------------------------

    fn save(&mut self) -> Result<()> {
        self.env.save_state()
    }

    fn toggle(&mut self, pick: fn(&mut State) -> &mut std::collections::BTreeSet<String>) -> Result<()> {
        let Some(id) = self.selected_secret().map(|s| s.id.clone()) else { return Ok(()) };
        let on = State::toggle(pick(&mut self.env.state), &id);
        self.env.state.known.insert(id.clone());
        let state = &self.env.state;
        if let Some(s) = self.report.secrets.iter_mut().find(|s| s.id == id) {
            s.progress.rotated = state.rotated.contains(&id);
            s.progress.ignored = state.ignored.contains(&id);
            s.new = false;
        }
        let _ = on;
        self.save()
    }

    pub fn toggle_rotated(&mut self) -> Result<()> {
        if self.selected_secret().is_some_and(|s| s.progress.ignored) {
            return Ok(());
        }
        self.toggle(|s| &mut s.rotated)
    }

    /// Open the provider's page for the selected secret. The address is shown
    /// too: over SSH there is no browser to open.
    pub fn open_rotation(&mut self) {
        let Some((rule, page)) = self.selected_secret().map(|s| (s.rule.clone(), rotate::page(s))) else { return };
        let lines = match page {
            Some(page) => {
                let opened = if rotate::open(page) { "Opening in your browser:" } else { "Open this page in your browser:" };
                vec![
                    opened.into(),
                    page.url.into(),
                    String::new(),
                    format!("Create a new credential at {}, then revoke this one.", page.provider),
                    "Back here, t marks it as rotated.".into(),
                ]
            }
            None => vec![format!("egrix knows no page for {rule}."), "Replace it where it was created, then t marks it as rotated.".into()],
        };
        self.info("Rotate", lines);
    }

    pub fn toggle_ignored(&mut self) -> Result<()> {
        self.toggle(|s| &mut s.ignored)
    }

    pub fn ask_mask_selected(&mut self) {
        let Some(s) = self.selected_secret().filter(|s| s.value.is_some() && !s.progress.ignored) else { return };
        let mut lines = vec![
            format!("Mask {} in {}?", s.rule, plural(s.files.len(), "file")),
            String::new(),
            format!("A copy of each file is kept in {}. u undoes it.", self.env.paths.tilde(&self.env.paths.backup_dir())),
        ];
        if !s.progress.rotated {
            lines.push("This does not revoke the credential: rotate it at the provider.".into());
        }
        self.modal = Some(Modal::Confirm { lines, label: "Mask", action: Pending::Mask(vec![s.id.clone()]) });
    }

    pub fn ask_mask_all(&mut self) {
        let targets: Vec<&Secret> =
            self.secrets().into_iter().map(|i| &self.report.secrets[i]).filter(|s| s.value.is_some() && !s.progress.ignored).collect();
        if targets.is_empty() {
            self.info("Mask all", vec!["Nothing left to mask in this list.".into()]);
            return;
        }
        let files: HashSet<_> = targets.iter().flat_map(|s| s.files.iter()).collect();
        let scope = match (&self.repo, self.filter.as_str()) {
            (None, "") => "No filter is active: this is the whole list.".to_string(),
            (None, filter) => format!("Only what matches the filter \"{filter}\"."),
            (Some(repo), "") => format!("Only the repository {repo}."),
            (Some(repo), filter) => format!("Only the repository {repo}, matching the filter \"{filter}\"."),
        };
        let lines = vec![
            format!("Mask {} in {}?", plural(targets.len(), "secret"), plural(files.len(), "file")),
            scope,
            String::new(),
            format!("A copy of each file is kept in {}. U undoes it.", self.env.paths.tilde(&self.env.paths.backup_dir())),
            "This revokes nothing: rotate every credential at the provider.".into(),
        ];
        let ids = targets.iter().map(|s| s.id.clone()).collect();
        self.modal = Some(Modal::Confirm { lines, label: "Mask all", action: Pending::Mask(ids) });
    }

    pub fn unmask_selected(&mut self) -> Result<()> {
        match self.selected_secret().filter(|s| s.progress.masked).map(|s| s.id.clone()) {
            Some(id) => self.apply(Pending::Unmask(vec![id])),
            None => Ok(()),
        }
    }

    pub fn ask_unmask_all(&mut self) {
        let ids: Vec<String> = self
            .secrets()
            .into_iter()
            .map(|i| &self.report.secrets[i])
            .filter(|s| s.progress.masked && fix::has_backup(&self.env.state, &s.id))
            .map(|s| s.id.clone())
            .collect();
        if ids.is_empty() {
            self.info("Undo all", vec!["Nothing in this list is masked.".into()]);
            return;
        }
        let lines = vec![
            format!("Restore {}?", plural(ids.len(), "masked secret")),
            "The values go back into the transcripts in plain text.".into(),
        ];
        self.modal = Some(Modal::Confirm { lines, label: "Undo all", action: Pending::Unmask(ids) });
    }

    pub fn toggle_reveal(&mut self) {
        let Some(s) = self.selected_secret().filter(|s| s.value.is_some()) else { return };
        let id = s.id.clone();
        if !self.revealed.remove(&id) {
            let lines = vec!["Show the full value on screen?".into(), "Anyone watching or recording this terminal will see it.".into()];
            self.modal = Some(Modal::Confirm { lines, label: "Reveal", action: Pending::Reveal(id) });
        }
    }

    /// The provider that can check a secret, if egrix has a check for it.
    pub fn provider(&self, s: &Secret) -> Option<&'static str> {
        s.value.as_deref().and_then(|v| verify::provider(&s.rule, v))
    }

    pub fn ask_verify(&mut self) {
        let Some(s) = self.selected_secret().filter(|s| s.value.is_some()) else { return };
        let Some(provider) = self.provider(s) else {
            let rule = s.rule.clone();
            self.info(
                "Verify",
                vec![format!("egrix has no check for {rule}."), "Rotate it at the provider to be safe: o opens the page.".into()],
            );
            return;
        };
        let lines = vec![
            format!("Ask {provider} whether this credential still works?"),
            String::new(),
            format!("egrix sends it once to {provider}'s official API over HTTPS,"),
            "with a read-only request. Nothing else receives it and it is not stored.".into(),
        ];
        self.modal = Some(Modal::Confirm { lines, label: "Verify", action: Pending::Verify(s.id.clone()) });
    }

    /// Run the check confirmed on the previous frame. Blocks for a few seconds at most.
    pub fn run_check(&mut self) {
        let Some(id) = self.checking.take() else { return };
        let Some(s) = self.report.secrets.iter().find(|s| s.id == id) else { return };
        let outcome = match s.value.as_deref() {
            Some(value) => verify::check(&s.rule, value),
            None => Outcome::Unsupported,
        };
        let provider = s.value.as_deref().and_then(|v| verify::provider(&s.rule, v));
        let note = commands::record(&mut self.env.state, s, &outcome, provider, self.report.today);
        let state = &self.env.state;
        if let Some(s) = self.report.secrets.iter_mut().find(|s| s.id == id) {
            s.check = state.checks.get(&id).cloned();
            s.progress.rotated = state.rotated.contains(&id);
            s.new = false;
        }
        self.checks.insert(id, outcome);
        if let Err(e) = self.save() {
            self.info("Verify", vec![format!("The answer could not be saved: {e:#}")]);
        } else if let Some(note) = note {
            self.info("Verify", vec![note]);
        }
    }

    pub fn set_host(&mut self, allow: bool) -> Result<()> {
        let Some(host) = self.selected_host().map(|h| h.host.clone()) else { return Ok(()) };
        self.env.hosts.set(&host, allow);
        self.env.save_hosts()?;
        for h in &mut self.report.hosts {
            (h.verdict, h.reason) = self.env.hosts.verdict(&h.host);
            h.new = h.verdict == Verdict::Flagged && !self.env.state.known_hosts.contains(&h.host);
        }
        self.report.hosts.sort_by(|a, b| (a.verdict, b.occurrences, &a.host).cmp(&(b.verdict, a.occurrences, &b.host)));
        Ok(())
    }

    pub fn accept_baseline(&mut self) -> Result<()> {
        let added = commands::accept(&mut self.env.state, &self.report);
        self.save()?;
        self.rescan();
        self.info("Baseline", vec![format!("{} accepted.", plural(added, "finding")), "`egrix scan` now exits 1 only on new ones.".into()]);
        Ok(())
    }

    /// Run a confirmed action.
    pub fn apply(&mut self, action: Pending) -> Result<()> {
        match action {
            Pending::Reveal(id) => {
                self.revealed.insert(id);
            }
            Pending::Verify(id) => self.checking = Some(id),
            Pending::Mask(ids) => {
                let mut failure = None;
                for id in ids {
                    let Some(secret) = self.report.secrets.iter().find(|s| s.id == id).cloned() else { continue };
                    let result = fix::mask(&self.env.paths, &self.env.policies, &mut self.env.state, &secret);
                    self.env.state.known.insert(id.clone());
                    self.revealed.remove(&id);
                    if let Err(error) = result {
                        failure.get_or_insert(error);
                    }
                }
                self.save()?;
                self.rescan();
                if let Some(error) = failure {
                    return Err(error);
                }
            }
            Pending::Unmask(ids) => {
                let mut failure = None;
                for id in ids {
                    if let Err(error) = fix::unmask(&self.env.policies, &mut self.env.state, &id) {
                        failure.get_or_insert(error);
                    }
                }
                self.save()?;
                self.rescan();
                if let Some(error) = failure {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn rescan(&mut self) {
        self.report = scan::scan(&self.env, &Options::default());
    }

    pub fn info(&mut self, title: &'static str, lines: Vec<String>) {
        self.modal = Some(Modal::Info { title, lines });
    }

    pub fn help(&mut self) {
        self.modal = Some(Modal::Keys);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::hosts::HostLists;
    use crate::model::{Agent, Location, Progress, Repo};
    use crate::paths::Paths;
    use crate::policy::Policies;

    fn secret(repo: &str, day: time::Day, last_seen: time::Day) -> Secret {
        let repo = Repo { name: repo.into(), path: format!("/src/{repo}"), remote: None };
        Secret {
            id: format!("{}-0123456789", repo.name),
            rule: "rule".into(),
            severity: Severity::High,
            preview: "****".into(),
            value: Some("value".into()),
            location: Location { agent: Agent::Claude, file: "a.jsonl".into(), line: 1, repo: Some(repo), branch: None, day },
            last_seen,
            files: Default::default(),
            occurrences: 1,
            new: false,
            progress: Progress::default(),
            check: None,
        }
    }

    fn app(dir: &std::path::Path, secrets: Vec<Secret>) -> App {
        let env = Env {
            paths: Paths { home: dir.to_path_buf(), config: dir.join("config"), data: dir.join("data") },
            policies: Policies::bundled(),
            hosts: HostLists::default(),
            state: State::default(),
        };
        App::new(env, Report { today: 100, secrets, ..Report::default() })
    }

    /// An app with one open secret in each of `repos` repositories.
    pub fn sample(dir: &std::path::Path, repos: usize) -> App {
        app(dir, (0..repos).map(|i| secret(&format!("repo-{i}"), 90, 90)).collect())
    }

    #[test]
    fn opening_a_repository_lists_only_that_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = app(dir.path(), vec![secret("shop", 90, 90), secret("shop-api", 90, 90)]);
        app.open();
        assert_eq!(app.secrets(), [0], "shop-api only contains the name");
        app.ask_mask_all();
        let Some(Modal::Confirm { lines, .. }) = &app.modal else { panic!("mask all asks first") };
        assert!(lines[0].starts_with("Mask 1 secret") && lines[1].contains("shop"), "{lines:?}");
        app.clear_filters();
        assert_eq!(app.secrets().len(), 2);
    }

    #[test]
    fn the_period_counts_the_last_sighting() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = app(dir.path(), vec![secret("shop", 10, 99), secret("old", 10, 10)]);
        app.cycle_period();
        app.cycle_period();
        assert_eq!(app.secrets(), [0]);
        assert_eq!(app.repos().len(), 1);
    }

    #[test]
    fn first_and_last_jump_to_the_ends_of_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = app(dir.path(), (0..30).map(|i| secret(&format!("r{i}"), 90, 90)).collect());
        app.go(Tab::Secrets);
        app.move_to_last();
        assert_eq!(app.cursor(), 29);
        app.move_to_first();
        assert_eq!(app.cursor(), 0);
    }
}
