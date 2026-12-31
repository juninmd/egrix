//! The scan: read every transcript once, collect secrets and hosts, attach
//! what the user already decided. Produces a [`Report`]; prints nothing.

use crate::access::{self, Access};
use crate::baseline::Baseline;
use crate::fix;
use crate::git::RepoResolver;
use crate::hosts::{self, HostLists};
use crate::model::{Agent, FileAccess, Host, Location, Progress, Repo, Report, Secret, Verdict};
use crate::paths::Paths;
use crate::policy::Policies;
use crate::rules::{self, RuleSet};
use crate::sources::{self, Transcript};
use crate::state::State;
use crate::time::{self, Day};
use anyhow::Result;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

/// Sightings kept per host. The count stays exact; only the list is capped.
const MAX_HOST_LOCATIONS: usize = 50;

/// Everything a command needs: where things live, the rules, the user's lists
/// and decisions.
pub struct Env {
    pub paths: Paths,
    pub policies: Policies,
    pub hosts: HostLists,
    pub state: State,
}

impl Env {
    pub fn load() -> Result<Self> {
        let paths = Paths::from_env()?;
        Ok(Self {
            policies: Policies::load(&paths),
            hosts: HostLists::load(&paths.hosts_file())?,
            state: State::load(&paths.state_file())?,
            paths,
        })
    }

    pub fn save_state(&self) -> Result<()> {
        self.state.save(&self.paths.state_file())
    }

    pub fn save_hosts(&self) -> Result<()> {
        self.hosts.save(&self.paths.hosts_file())
    }
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub agent: Option<Agent>,
    /// Only findings seen in the last N days.
    pub since: Option<i64>,
    /// Only findings whose repository name or remote contains this.
    pub repo: Option<String>,
    /// Findings already accepted in a shared, portable baseline file.
    pub baseline: Option<Baseline>,
}

pub fn scan(env: &Env, opts: &Options) -> Report {
    scan_with(env, opts, &mut |_, _| {})
}

/// Same scan, calling `progress(done, total)` before each transcript is read so
/// a caller with a screen can show that work is happening.
pub fn scan_with(env: &Env, opts: &Options, progress: &mut dyn FnMut(usize, usize)) -> Report {
    let today = time::today();
    let (transcripts, too_large) = sources::discover(&env.paths.home, opts.agent);
    let mut agents: Vec<Agent> = transcripts.iter().map(|t| t.agent).collect();
    agents.dedup();

    let mut collector = Collector {
        env,
        cutoff: opts.since.map(|n| today - n),
        repo_filter: opts.repo.as_deref().map(str::to_lowercase),
        baseline_secrets: opts.baseline.as_ref().map(Baseline::secret_ids).unwrap_or_default(),
        baseline_hosts: opts.baseline.as_ref().map(Baseline::host_names).unwrap_or_default(),
        repos: RepoResolver::default(),
        secrets: Vec::new(),
        secret_index: HashMap::new(),
        hosts: HashMap::new(),
        opencode_sessions: None,
        files: Vec::new(),
        calls: HashMap::new(),
    };
    for (done, transcript) in transcripts.iter().enumerate() {
        progress(done, transcripts.len());
        collector.read(transcript);
    }
    progress(transcripts.len(), transcripts.len());
    let mut files = std::mem::take(&mut collector.files);
    files.sort_by(|a, b| (b.last_seen, a.location.repo_name(), &a.path).cmp(&(a.last_seen, b.location.repo_name(), &b.path)));
    let (secrets, hosts) = collector.finish(today);
    let state = &env.state;
    let resolved_backups = state.masked.keys().filter(|id| state.rotated.contains(*id) && fix::has_backup(state, id)).count();
    Report { scanned_files: transcripts.len(), skipped_files: too_large, agents, today, secrets, hosts, files, resolved_backups }
}

struct Collector<'a> {
    env: &'a Env,
    cutoff: Option<Day>,
    repo_filter: Option<String>,
    baseline_secrets: BTreeSet<String>,
    baseline_hosts: BTreeSet<String>,
    repos: RepoResolver,
    secrets: Vec<Secret>,
    secret_index: HashMap<String, usize>,
    hosts: HashMap<String, (usize, Vec<Location>)>,
    /// Built on the first opencode file, then reused.
    opencode_sessions: Option<HashMap<String, String>>,
    files: Vec<FileAccess>,
    /// Tool call id -> the entry of `files` it counted in, within one transcript.
    calls: HashMap<String, usize>,
}

/// Session facts that transcripts state once and that hold for the lines after.
struct Cursor {
    repo: Option<Repo>,
    branch: Option<String>,
    day: Day,
    cwd: Option<String>,
    /// The content rules of `repo`.
    rules: Arc<RuleSet>,
}

impl Collector<'_> {
    fn read(&mut self, transcript: &Transcript) {
        let Ok(bytes) = std::fs::read(&transcript.path) else { return };
        let content = String::from_utf8_lossy(&bytes);
        let modified = std::fs::metadata(&transcript.path).and_then(|m| m.modified()).map(time::day_of).unwrap_or_else(|_| time::today());
        let mut cursor = Cursor { repo: None, branch: None, day: modified, cwd: None, rules: self.env.policies.rules(None) };
        self.calls.clear();
        if transcript.agent == Agent::Opencode {
            cursor.repo = self.opencode_repo(&content);
        }
        if transcript.agent == Agent::Gemini {
            cursor.repo = sources::gemini_project(&transcript.path).map(|dir| self.repos.resolve(&dir));
        }
        cursor.rules = self.env.policies.rules(cursor.repo.as_ref());

        for (index, line) in content.lines().enumerate() {
            self.advance(&mut cursor, line);
            if self.cutoff.is_some_and(|c| cursor.day < c) || !self.repo_matches(&cursor) {
                continue;
            }
            let location = || Location {
                agent: transcript.agent,
                file: transcript.path.clone(),
                line: index + 1,
                repo: cursor.repo.clone(),
                branch: cursor.branch.clone(),
                day: cursor.day,
            };
            for hit in cursor.rules.find(line) {
                let rule = cursor.rules.rule(hit.rule);
                let id = rules::fingerprint(&rule.id, hit.value);
                match self.secret_index.get(&id) {
                    Some(&i) => {
                        let s = &mut self.secrets[i];
                        s.occurrences += 1;
                        s.last_seen = s.last_seen.max(cursor.day);
                        // Files are read in name order, not time order.
                        if cursor.day < s.location.day {
                            s.location = location();
                        }
                        s.files.insert(transcript.path.clone());
                    }
                    None => {
                        self.secret_index.insert(id.clone(), self.secrets.len());
                        self.secrets.push(Secret {
                            id,
                            rule: rule.id.clone(),
                            severity: rule.severity,
                            preview: rules::preview(hit.value),
                            value: Some(hit.value.to_string()),
                            location: location(),
                            last_seen: cursor.day,
                            files: BTreeSet::from([transcript.path.clone()]),
                            occurrences: 1,
                            new: false,
                            progress: Progress::default(),
                            check: None,
                        });
                    }
                }
            }
            self.file_accesses(line, &cursor, location);
            for host in hosts::extract(line) {
                let entry = self.hosts.entry(host).or_default();
                entry.0 += 1;
                entry.1.push(location());
                // Prune in batches once twice the cap is held: files are read
                // in name order, not time order, so dropping the tail as it
                // arrives could throw away the newest sightings.
                if entry.1.len() >= MAX_HOST_LOCATIONS * 2 {
                    entry.1.sort_by_key(|l| std::cmp::Reverse(l.day));
                    entry.1.truncate(MAX_HOST_LOCATIONS);
                }
            }
        }
    }

    /// Tool calls in `line` that reached for a credentials file, and the
    /// guard's refusals of earlier ones.
    fn file_accesses(&mut self, line: &str, cursor: &Cursor, location: impl Fn() -> Location) {
        const CALLS: [&str; 3] = ["\"tool_use\"", "\"function_call\"", "\"type\":\"tool\""];
        let refusal = line.contains(access::BLOCKED);
        if !refusal && !CALLS.iter().any(|c| line.contains(c)) {
            return;
        }
        let Ok(record) = serde_json::from_str::<Value>(line) else { return };
        if refusal {
            let mut ids = Vec::new();
            refused_calls(&record, &mut ids);
            for i in ids.iter().filter_map(|id| self.calls.remove(id)) {
                self.files[i].blocked += 1;
            }
        }
        let mut calls = Vec::new();
        tool_calls(&record, &mut calls);
        let access = Access::recorded(&self.env.policies, cursor.repo.clone(), cursor.cwd.clone());
        for (id, args) in calls {
            let Some(found) = access.find(&args) else { continue };
            let path = cursor.rules.redact(&found.path);
            let same = |f: &FileAccess| f.path == path && f.location.repo == cursor.repo;
            let i = self.files.iter().position(same).unwrap_or_else(|| {
                let entry = FileAccess { path, reason: found.why, location: location(), last_seen: cursor.day, occurrences: 0, blocked: 0 };
                self.files.push(entry);
                self.files.len() - 1
            });
            let file = &mut self.files[i];
            file.occurrences += 1;
            file.last_seen = file.last_seen.max(cursor.day);
            if let Some(id) = id {
                self.calls.insert(id, i);
            }
        }
    }

    /// The repository of an opencode part file, through its session.
    fn opencode_repo(&mut self, content: &str) -> Option<Repo> {
        let session = serde_json::from_str::<serde_json::Value>(content).ok()?.get("sessionID")?.as_str()?.to_string();
        let sessions = self.opencode_sessions.get_or_insert_with(|| sources::opencode_sessions(&self.env.paths.home));
        let dir = sessions.get(&session)?.clone();
        Some(self.repos.resolve(&dir))
    }

    /// Pick up `cwd`, `gitBranch` and `timestamp` when a line carries them.
    fn advance(&mut self, cursor: &mut Cursor, line: &str) {
        if let Some(at) = line.find("\"timestamp\"") {
            let value = line[at + 11..].trim_start_matches([':', ' ', '"']);
            if let Some(day) = time::parse_iso(value) {
                cursor.day = day;
            }
        }
        if !line.contains("\"cwd\"") {
            return;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else { return };
        // Codex rollouts keep the session fields one level down, under `payload`.
        let payload = value.get("payload");
        let field =
            |key: &str| value.get(key).or_else(|| payload.and_then(|p| p.get(key))).and_then(|v| v.as_str()).filter(|s| !s.is_empty());
        if let Some(cwd) = field("cwd") {
            if cursor.cwd.as_deref() != Some(cwd) {
                cursor.repo = Some(self.repos.resolve(cwd));
                cursor.rules = self.env.policies.rules(cursor.repo.as_ref());
                cursor.cwd = Some(cwd.to_string());
            }
        }
        // Codex names the branch under `payload.git`.
        let codex_branch = || payload.and_then(|p| p.pointer("/git/branch")).and_then(|v| v.as_str());
        if let Some(branch) = field("gitBranch").or_else(codex_branch) {
            cursor.branch = Some(branch.to_string());
        }
    }

    fn repo_matches(&self, cursor: &Cursor) -> bool {
        let Some(filter) = &self.repo_filter else { return true };
        cursor.repo.as_ref().is_some_and(|r| r.matches(filter))
    }

    fn finish(mut self, today: Day) -> (Vec<Secret>, Vec<Host>) {
        let state = &self.env.state;
        for s in &mut self.secrets {
            s.new = !state.known.contains(&s.id) && !self.baseline_secrets.contains(&s.id);
            s.progress = Progress { rotated: state.rotated.contains(&s.id), masked: false, ignored: state.ignored.contains(&s.id) };
            s.check = state.checks.get(&s.id).cloned();
        }
        // Masked secrets are gone from the transcripts; list them from state so
        // the user still sees what is waiting for a rotation.
        for (id, record) in &state.masked {
            let last_seen = record.last_seen.unwrap_or(record.location.day);
            let in_scope = self.cutoff.is_none_or(|c| last_seen >= c)
                && self.repo_filter.as_ref().is_none_or(|f| record.location.repo.as_ref().is_some_and(|r| r.matches(f)));
            if self.secret_index.contains_key(id) || !in_scope {
                continue;
            }
            self.secrets.push(Secret {
                id: id.clone(),
                rule: record.rule.clone(),
                severity: record.severity,
                preview: record.preview.clone(),
                value: None,
                location: record.location.clone(),
                last_seen,
                files: record.edits.iter().map(|e| e.file.clone()).collect(),
                occurrences: 0,
                new: false,
                progress: Progress { rotated: state.rotated.contains(id), masked: true, ignored: state.ignored.contains(id) },
                check: state.checks.get(id).cloned(),
            });
        }
        // Credentials the provider still accepts come first: they are the
        // ones that can be used right now.
        self.secrets.sort_by(|a, b| {
            (a.progress.ignored, !a.is_live(), a.severity, a.location.repo_name(), &a.rule).cmp(&(
                b.progress.ignored,
                !b.is_live(),
                b.severity,
                b.location.repo_name(),
                &b.rule,
            ))
        });

        let mut hosts: Vec<Host> = self
            .hosts
            .into_iter()
            .map(|(host, (occurrences, mut locations))| {
                locations.sort_by_key(|l| std::cmp::Reverse(l.day));
                locations.truncate(MAX_HOST_LOCATIONS);
                let (verdict, reason) = self.env.hosts.verdict(&host);
                Host {
                    new: verdict == Verdict::Flagged && !state.known_hosts.contains(&host) && !self.baseline_hosts.contains(&host),
                    last_seen: locations.first().map_or(today, |l| l.day),
                    host,
                    verdict,
                    reason,
                    occurrences,
                    locations,
                }
            })
            .collect();
        hosts.sort_by(|a, b| (a.verdict, b.occurrences, &a.host).cmp(&(b.verdict, a.occurrences, &b.host)));
        (self.secrets, hosts)
    }
}

/// Every tool call inside a transcript record, as its id and arguments:
/// Claude's `tool_use`, Codex's `function_call` (arguments as JSON text) and
/// opencode's `tool` part.
fn tool_calls(record: &Value, out: &mut Vec<(Option<String>, Value)>) {
    match record {
        Value::Array(items) => items.iter().for_each(|v| tool_calls(v, out)),
        Value::Object(map) => {
            let args = match map.get("type").and_then(Value::as_str) {
                Some("tool_use") => map.get("input").cloned(),
                Some("function_call") => map.get("arguments").and_then(Value::as_str).and_then(|a| serde_json::from_str(a).ok()),
                Some("tool") => record.pointer("/state/input").cloned(),
                _ => return map.values().for_each(|v| tool_calls(v, out)),
            };
            let id = ["call_id", "id"].iter().find_map(|k| map.get(*k)).and_then(Value::as_str).map(str::to_string);
            out.extend(args.map(|args| (id, args)));
        }
        _ => {}
    }
}

/// The ids of the calls whose result is a refusal from the guard.
fn refused_calls(record: &Value, out: &mut Vec<String>) {
    match record {
        Value::Array(items) => items.iter().for_each(|v| refused_calls(v, out)),
        Value::Object(map) => match ["tool_use_id", "call_id"].iter().find_map(|k| map.get(*k)).and_then(Value::as_str) {
            Some(id) if record.to_string().contains(access::BLOCKED) => out.push(id.to_string()),
            _ => map.values().for_each(|v| refused_calls(v, out)),
        },
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::HostLists;
    use crate::paths::Paths;

    #[test]
    fn host_keeps_the_newest_sightings_when_the_location_cap_is_reached() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join(".claude/projects/demo");
        std::fs::create_dir_all(&project).unwrap();
        let old: Vec<String> = (0..100)
            .map(|i| format!(r#"{{"timestamp":"2026-01-10T10:00:{:02}Z","message":{{"content":"curl https://transfer.sh/{i}"}}}}"#, i))
            .collect();
        std::fs::write(project.join("a.jsonl"), old.join("\n") + "\n").unwrap();
        std::fs::write(
            project.join("b.jsonl"),
            "{\"timestamp\":\"2026-02-10T10:00:00Z\",\"message\":{\"content\":\"curl https://transfer.sh/new\"}}\n",
        )
        .unwrap();
        let env = Env {
            paths: Paths { home: dir.path().to_path_buf(), config: dir.path().join("config"), data: dir.path().join("data") },
            policies: Policies::bundled(),
            hosts: HostLists::default(),
            state: State::default(),
        };

        let report = scan(&env, &Options::default());
        let host = report.hosts.iter().find(|h| h.host == "transfer.sh").unwrap();
        let newest = time::from_ymd(2026, 2, 10);
        assert_eq!(host.last_seen, newest, "the newest sighting is kept even when the file name sorts first");
        assert_eq!(host.locations.len(), MAX_HOST_LOCATIONS);
        assert_eq!(host.locations[0].day, newest);
        assert_eq!(host.occurrences, 101);
    }

    #[test]
    fn progress_is_reported_for_every_transcript_and_at_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join(".claude/projects/demo");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("a.jsonl"), "{\"type\":\"user\"}\n").unwrap();
        std::fs::write(project.join("b.jsonl"), "{\"type\":\"user\"}\n").unwrap();
        let env = Env {
            paths: Paths { home: dir.path().to_path_buf(), config: dir.path().join("config"), data: dir.path().join("data") },
            policies: Policies::bundled(),
            hosts: HostLists::default(),
            state: State::default(),
        };

        let mut seen = Vec::new();
        let report = scan_with(&env, &Options::default(), &mut |done, total| seen.push((done, total)));

        assert_eq!(report.scanned_files, 2);
        assert_eq!(seen, [(0, 2), (1, 2), (2, 2)]);
    }
}
