//! One function per command. Each loads what it needs, calls the core modules
//! and returns the process exit code; none of them contains scanning or
//! matching logic of its own.

use crate::access::Access;
use crate::baseline::Baseline;
use crate::cli::{Filter, Group, HostsAction, Output, RulesAction};
use crate::git::RepoResolver;
use crate::guard::{self, Hook};
use crate::guard_setup::{self, Status};
use crate::model::{Check, Repo, Report, Secret};
use crate::policy::{Policies, REPO_FILE};
use crate::report::{self, plural, Style};
use crate::scan::{self, Env, Options};
use crate::state::{Rotation, State};
use crate::{context, fix, hosts, rotate, time, verify};
use anyhow::{bail, Context, Result};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Lines of transcript shown on each side of a finding.
const EXCERPT_RADIUS: usize = 3;
/// Sightings printed by `egress --show`.
const MAX_SHOWN: usize = 5;

pub fn options(filter: &Filter, baseline: Option<Baseline>) -> Result<Options> {
    let since = match &filter.since {
        Some(span) => Some(time::parse_span(span).with_context(|| format!("`{span}` is not a period. Use 7d, 2w or 3m; 0d is today."))?),
        None => None,
    };
    Ok(Options { agent: filter.agent, since, repo: filter.repo.clone(), baseline })
}

fn load(filter: &Filter) -> Result<(Env, Report)> {
    load_with_baseline(filter, None)
}

fn load_with_baseline(filter: &Filter, baseline: Option<&Path>) -> Result<(Env, Report)> {
    let env = Env::load()?;
    let baseline = baseline.map(Baseline::load).transpose()?;
    let report = scan::scan(&env, &options(filter, baseline)?);
    // A repository's own rules are read during the scan.
    print_warnings(&env.policies);
    Ok((env, report))
}

fn print_warnings(policies: &Policies) {
    policies.take_warnings().iter().for_each(|w| eprintln!("egrix: warning: {w}"));
}

fn verdict(report: &Report) -> ExitCode {
    ExitCode::from(u8::from(report.has_new_findings()))
}

/// Print in the format the flags ask for; `text` renders the default one.
fn emit(report: &Report, output: &Output, text: impl FnOnce(Style) -> String, html: impl FnOnce() -> String) -> Result<ExitCode> {
    if output.json {
        println!("{}", report::json::render(report, output.reveal)?);
    } else if output.sarif {
        println!("{}", report::sarif::render(report)?);
    } else if output.html {
        print!("{}", html());
    } else {
        print!("{}", text(Style::detect()));
    }
    Ok(verdict(report))
}

pub fn scan(filter: &Filter, output: &Output, baseline: Option<&Path>) -> Result<ExitCode> {
    let (_, report) = load_with_baseline(filter, baseline)?;
    emit(&report, output, |st| report::text::summary(&report, output.reveal, st), || report::html::render(&report, false))
}

pub fn secrets(filter: &Filter, output: &Output, group: Group, show: Option<&str>, baseline: Option<&Path>) -> Result<ExitCode> {
    let (env, mut report) = load_with_baseline(filter, baseline)?;
    report.hosts.clear();
    if let Some(id) = show {
        let secret = find_secret(&report, id)?;
        let excerpt = context::excerpt(
            &secret.location.file,
            secret.location.line,
            &secret.preview,
            &env.policies.rules(secret.location.repo.as_ref()),
            EXCERPT_RADIUS,
        )
        .unwrap_or_default();
        print!("{}", report::text::secret_detail(secret, &report, &env.paths, &excerpt, output.reveal, Style::detect()));
        return Ok(ExitCode::SUCCESS);
    }
    emit(&report, output, |st| report::text::secrets(&report, group, output.reveal, st), || report::html::render(&report, false))
}

pub fn egress(filter: &Filter, output: &Output, show: Option<&str>, all: bool, baseline: Option<&Path>) -> Result<ExitCode> {
    let (env, mut report) = load_with_baseline(filter, baseline)?;
    report.secrets.clear();
    if let Some(name) = show {
        let name = hosts::normalize(name);
        let host =
            report.hosts.iter().find(|h| h.host == name).with_context(|| format!("{name} does not appear in the scanned history"))?;
        let excerpts: Vec<_> = host
            .locations
            .iter()
            .take(MAX_SHOWN)
            .map(|l| {
                context::excerpt(&l.file, l.line, &host.host, &env.policies.rules(l.repo.as_ref()), EXCERPT_RADIUS).unwrap_or_default()
            })
            .collect();
        print!("{}", report::text::host_detail(host, &report, &env.paths, &excerpts, Style::detect()));
        return Ok(ExitCode::SUCCESS);
    }
    emit(&report, output, |st| report::text::egress(&report, all, st), || report::html::render(&report, all))
}

pub fn fix(filter: &Filter, id: Option<&str>, undo: bool, yes: bool) -> Result<ExitCode> {
    let (mut env, report) = load(filter)?;
    let wanted = |s: &&Secret| !s.progress.ignored && s.progress.masked == undo && (!undo || fix::has_backup(&env.state, &s.id));
    let targets: Vec<&Secret> = match id {
        Some(id) => vec![find_secret(&report, id)?].into_iter().filter(wanted).collect(),
        None => report.secrets.iter().filter(wanted).collect(),
    };
    if targets.is_empty() {
        println!("Nothing to {}.", if undo { "restore" } else { "mask" });
        return Ok(ExitCode::SUCCESS);
    }
    let files: std::collections::BTreeSet<_> = targets.iter().flat_map(|s| s.files.iter()).collect();
    println!("{} {} in {}:", if undo { "Restore" } else { "Mask" }, plural(targets.len(), "secret"), plural(files.len(), "file"));
    for s in &targets {
        println!("  {} {}  {}  {}", &s.id[..8], s.rule, s.preview, s.location.repo_name());
    }
    if undo {
        println!("The values go back into the transcripts in plain text.");
    } else {
        println!("A copy of each file is kept in {}.", env.paths.tilde(&env.paths.backup_dir()));
        println!("Masking does not revoke anything: rotate these credentials at the provider.");
    }
    if !yes && !confirm("Proceed?")? {
        println!("Nothing changed.");
        return Ok(ExitCode::SUCCESS);
    }
    let mut done = 0;
    let mut failure = None;
    for s in targets {
        let result =
            if undo { fix::unmask(&env.policies, &mut env.state, &s.id) } else { fix::mask(&env.paths, &env.policies, &mut env.state, s) };
        match result {
            Ok(files) => done += usize::from(files > 0),
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
        env.state.known.insert(s.id.clone());
    }
    env.save_state()?;
    println!("{} {}.", if undo { "Restored" } else { "Masked" }, plural(done, "secret"));
    if let Some(error) = failure {
        return Err(error).context("some files could not be changed; what did change is saved");
    }
    Ok(ExitCode::SUCCESS)
}

/// `fix --forget`: delete the backups of resolved secrets, the last copies of
/// their values that egrix itself made.
pub fn forget(filter: &Filter, id: Option<&str>, yes: bool) -> Result<ExitCode> {
    let (mut env, report) = load(filter)?;
    let kept = |s: &&Secret| s.progress.masked && fix::has_backup(&env.state, &s.id);
    let targets: Vec<&Secret> = match id {
        Some(id) => {
            let s = find_secret(&report, id)?;
            if !s.progress.masked {
                bail!("{} is not masked, so there is no backup; run `egrix fix --id {id}` first", s.rule);
            }
            if !s.progress.rotated {
                bail!("{} is not rotated yet; its backup is the only way to undo the mask. Rotate it first", s.rule);
            }
            vec![s].into_iter().filter(kept).collect()
        }
        None => report.secrets.iter().filter(|s| s.progress.rotated).filter(kept).collect(),
    };
    if targets.is_empty() {
        println!("No backup of a resolved secret to delete.");
        return Ok(ExitCode::SUCCESS);
    }
    println!("Delete the backups of {}:", plural(targets.len(), "resolved secret"));
    for s in &targets {
        println!("  {} {}  {}  {}", &s.id[..8], s.rule, s.preview, s.location.repo_name());
    }
    println!("They hold the original values. Without them, `egrix fix --undo` cannot put these back.");
    if !yes && !confirm("Proceed?")? {
        println!("Nothing changed.");
        return Ok(ExitCode::SUCCESS);
    }
    let ids: Vec<String> = targets.iter().map(|s| s.id.clone()).collect();
    let result = fix::forget(&mut env.state, &ids);
    env.save_state()?;
    let files = result.context("some backups could not be deleted; the others are gone")?;
    println!("Deleted {} of {}.", plural(files, "backup file"), plural(ids.len(), "secret"));
    Ok(ExitCode::SUCCESS)
}

pub fn rotate(id: &str) -> Result<ExitCode> {
    let (_, report) = load(&Filter::default())?;
    let secret = find_secret(&report, id)?;
    let Some(page) = rotate::page(secret) else {
        bail!("egrix knows no page for {}. Replace it where it was created, then run `egrix mark {id} --rotated`.", secret.rule);
    };
    // Alone on standard output, so a script can use it.
    println!("{}", page.url);
    if std::io::stdout().is_terminal() {
        let opened = if rotate::open(page) { "Opening it in your browser" } else { "Open it in a browser" };
        eprintln!("{opened}. Replace the credential at {}, then run `egrix mark {id} --rotated`.", page.provider);
    }
    Ok(ExitCode::SUCCESS)
}

pub fn mark(id: &str, rotated: bool, ignored: bool, clear: bool) -> Result<ExitCode> {
    let (mut env, report) = load(&Filter::default())?;
    let secret = find_secret(&report, id)?;
    let (id, rule) = (secret.id.clone(), secret.rule.clone());
    match (rotated, ignored, clear) {
        (true, _, _) => {
            env.state.rotated.insert(id.clone());
            println!("{rule}: marked as rotated.{}", if secret.progress.masked { "" } else { " Run `egrix fix` to mask the history." });
        }
        (_, true, _) => {
            env.state.ignored.insert(id.clone());
            println!("{rule}: ignored as a false positive.");
        }
        (_, _, true) => {
            env.state.rotated.remove(&id);
            env.state.ignored.remove(&id);
            println!("{rule}: marks cleared.");
        }
        _ => bail!("say what to record: --rotated, --ignored or --clear"),
    }
    env.state.known.insert(id);
    env.save_state()?;
    Ok(ExitCode::SUCCESS)
}

pub fn verify(id: Option<&str>, all: bool, filter: &Filter) -> Result<ExitCode> {
    if id.is_none() && !all {
        bail!("say what to check: `egrix verify <id>` (ids are in `egrix secrets`) or `egrix verify --all`");
    }
    let (mut env, report) = load(filter)?;
    let checkable = |s: &&Secret| s.value.as_deref().is_some_and(|v| verify::provider(&s.rule, v).is_some());
    let (targets, skipped): (Vec<&Secret>, usize) = match id {
        Some(id) => (vec![find_secret(&report, id)?], 0),
        None => {
            let open: Vec<&Secret> = report.open_secrets().collect();
            let targets: Vec<&Secret> = open.iter().copied().filter(checkable).collect();
            let skipped = open.len() - targets.len();
            (targets, skipped)
        }
    };
    let rest = if skipped > 0 { format!("; {} not checkable, rotate those to be safe", plural(skipped, "other")) } else { String::new() };
    if all && targets.is_empty() {
        println!("No open secret here has a check{rest}.");
        return Ok(ExitCode::SUCCESS);
    }
    let mut valid = 0;
    for s in &targets {
        let outcome = match s.value.as_deref() {
            Some(value) => verify::check(&s.rule, value),
            None => verify::Outcome::Unknown("the value is no longer in the history (masked); nothing to check".into()),
        };
        valid += usize::from(outcome == verify::Outcome::Valid);
        let provider = s.value.as_deref().and_then(|v| verify::provider(&s.rule, v));
        println!("  {} {:<26} {:<14} {}", &s.id[..8], s.rule, outcome.label(), outcome.describe(provider));
        if let Some(note) = record(&mut env.state, s, &outcome, provider, report.today) {
            println!("  {:<8} {note}", "");
        }
    }
    env.save_state()?;
    if all {
        println!("{} checked, {valid} still valid{rest}.", plural(targets.len(), "secret"));
    }
    Ok(ExitCode::from(u8::from(valid > 0)))
}

/// Keep a clear answer from the provider and say what it changed about the
/// rotation mark. Unclear answers are not kept: they prove nothing.
pub fn record(state: &mut State, s: &Secret, outcome: &verify::Outcome, provider: Option<&str>, today: time::Day) -> Option<String> {
    let live = match outcome {
        verify::Outcome::Valid => true,
        verify::Outcome::Invalid => false,
        _ => return None,
    };
    let provider = provider.unwrap_or("the provider").to_string();
    let check = Check { live, provider: provider.clone(), day: today };
    match state.record_check(&s.id, check) {
        Rotation::Confirmed => Some(format!(
            "{provider} rejects it: marked as rotated.{}",
            if s.progress.masked { "" } else { " Run `egrix fix` to mask the history." }
        )),
        Rotation::Disproved => Some(format!("{provider} still accepts it: the rotated mark is removed. Rotate it at the provider.")),
        Rotation::Unchanged => None,
    }
}

pub fn hosts(action: &HostsAction) -> Result<ExitCode> {
    let mut env = Env::load()?;
    match action {
        HostsAction::List => {
            for (title, list) in [("allow", &env.hosts.allow), ("deny", &env.hosts.deny)] {
                println!("{title} ({})", list.len());
                list.iter().for_each(|h| println!("  {h}"));
            }
            return Ok(ExitCode::SUCCESS);
        }
        HostsAction::Allow { host } => {
            let host = host_target(host)?;
            env.hosts.set(&host, true);
            println!("{host} is allowed, with its subdomains.");
        }
        HostsAction::Deny { host } => {
            let host = host_target(host)?;
            env.hosts.set(&host, false);
            println!("{host} is flagged, with its subdomains.");
        }
        HostsAction::Remove { host } => {
            // No validity check: an entry saved before the check existed must
            // still be removable.
            let host = hosts::normalize(host);
            if !env.hosts.remove(&host) {
                bail!("{host} is on neither list");
            }
            println!("{host} removed from your lists.");
        }
    }
    env.save_hosts()?;
    Ok(ExitCode::SUCCESS)
}

/// Accept a host, a host:port or a URL and reduce it to the host list form.
fn host_target(input: &str) -> Result<String> {
    let host = hosts::normalize(input);
    if !hosts::is_valid(&host) {
        bail!("`{input}` is not a host. Give a name like example.com (it covers subdomains), an IP address or a URL.");
    }
    Ok(host)
}

/// The repository of the current folder.
fn here() -> Result<Repo> {
    Ok(RepoResolver::default().resolve(&std::env::current_dir()?.display().to_string()))
}

pub fn rules(action: &RulesAction) -> Result<ExitCode> {
    let env = Env::load()?;
    let repo = here()?;
    let result = match action {
        RulesAction::List => {
            let (set, base) = (env.policies.rules(Some(&repo)), env.policies.rules(None));
            for r in set.rules() {
                let everywhere = base.rules().iter().any(|b| b.id == r.id && b.pattern == r.pattern);
                let origin = if r.bundled {
                    "bundled"
                } else if everywhere {
                    "yours"
                } else {
                    "here"
                };
                println!("{:<7} {:<32} {:<8} {}", r.severity.name(), r.id, origin, r.pattern);
            }
            let files = env.policies.files(Some(&repo));
            for (what, list) in [("deny", &files.deny), ("allow", &files.allow)] {
                for r in list {
                    println!("{what:<7} {:<32} {:<8} {}", r.glob.text, "file", r.origin);
                }
            }
            println!(
                "{} and {} active in {}. Add your own in {}, or in {REPO_FILE} at the root of a repository.",
                plural(set.rules().len(), "rule"),
                plural(files.deny.len() + files.allow.len(), "file pattern"),
                repo.name,
                env.paths.tilde(&env.paths.rules_dir())
            );
            Ok(ExitCode::SUCCESS)
        }
        RulesAction::Test { file } => rules_test(&env, &repo, file),
        RulesAction::Check { path } => {
            match Access::live(&env.policies, &std::env::current_dir()?).path(path) {
                Some(blocked) => println!("blocked  {path}: {}", blocked.why),
                None => println!("allowed  {path}"),
            }
            Ok(ExitCode::SUCCESS)
        }
    };
    print_warnings(&env.policies);
    result
}

fn rules_test(env: &Env, repo: &Repo, file: &Path) -> Result<ExitCode> {
    let rules = env.policies.rules(Some(repo));
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let mut found = 0;
    for (i, line) in text.lines().enumerate() {
        for hit in rules.find(line) {
            let rule = rules.rule(hit.rule);
            println!("{}:{}  {}  {}", file.display(), i + 1, rule.id, crate::rules::preview(hit.value));
            found += 1;
        }
    }
    println!("{}.", plural(found, "match"));
    Ok(ExitCode::SUCCESS)
}

pub fn baseline(filter: &Filter, export: Option<&Path>) -> Result<ExitCode> {
    let (mut env, report) = load(filter)?;
    if let Some(path) = export {
        let baseline = Baseline::from_report(&report);
        let (secrets, hosts) = (baseline.secrets.len(), baseline.hosts.len());
        baseline.save(path)?;
        println!("Wrote {} and {} to {}.", plural(secrets, "secret"), plural(hosts, "flagged host"), path.display());
        println!("Commit or share it, then pass `--baseline {}` to `egrix scan`, `secrets` or `egress`.", path.display());
        return Ok(ExitCode::SUCCESS);
    }
    let added = accept(&mut env.state, &report);
    env.save_state()?;
    println!("Baseline updated: {} accepted. Scans now fail only on new ones.", plural(added, "finding"));
    Ok(ExitCode::SUCCESS)
}

/// Record every current finding as known. Returns how many were new.
pub fn accept(state: &mut State, report: &Report) -> usize {
    let secrets = report.secrets.iter().filter(|s| state.known.insert(s.id.clone())).count();
    let hosts = report.flagged_hosts().filter(|h| state.known_hosts.insert(h.host.clone())).count();
    secrets + hosts
}

fn find_secret<'a>(report: &'a Report, id: &str) -> Result<&'a Secret> {
    if id.is_empty() {
        bail!("the secret id is empty. List them with `egrix secrets`.");
    }
    let mut matches = report.secrets.iter().filter(|s| s.id.starts_with(id));
    match (matches.next(), matches.next()) {
        (Some(s), None) => Ok(s),
        (None, _) => bail!("no secret with id {id}. List them with `egrix secrets`."),
        (Some(_), Some(_)) => bail!("id {id} matches more than one secret; use more characters"),
    }
}

fn confirm(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("this changes files and there is no terminal to confirm on; pass --yes");
    }
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

/// What `egrix guard` was asked to do besides answering a hook.
pub enum GuardAction {
    Answer,
    PrintConfig,
    Install,
    Uninstall,
    Status,
}

impl GuardAction {
    pub fn from_flags(print_config: bool, install: bool, uninstall: bool, status: bool) -> Self {
        match (print_config, install, uninstall, status) {
            (true, _, _, _) => Self::PrintConfig,
            (_, true, _, _) => Self::Install,
            (_, _, true, _) => Self::Uninstall,
            (_, _, _, true) => Self::Status,
            _ => Self::Answer,
        }
    }
}

pub fn redact(file: Option<&Path>) -> Result<ExitCode> {
    let paths = crate::paths::Paths::from_env()?;
    let policies = Policies::load(&paths);
    let rules = policies.rules(Some(&here()?));
    print_warnings(&policies);
    let input = match file {
        Some(path) => std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?,
        None => {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input).context("cannot read from standard input")?;
            input
        }
    };
    let found = guard::findings(&rules, &input);
    print!("{}", guard::redact(&rules, &input));
    if !found.is_empty() {
        let mut names: Vec<&str> = found.iter().map(|f| f.rule.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        eprintln!("egrix: redacted {} ({})", plural(found.len(), "credential"), names.join(", "));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn guard(agent: Option<Hook>, action: GuardAction, yes: bool) -> Result<ExitCode> {
    if yes && !matches!(action, GuardAction::Install | GuardAction::Uninstall) {
        bail!("--yes goes with --install or --uninstall");
    }
    let agent = match (action, agent) {
        (GuardAction::Status, agent) => return guard_status(agent),
        (GuardAction::PrintConfig, Some(agent)) => {
            print!("{}", guard_setup::template(agent));
            return Ok(ExitCode::SUCCESS);
        }
        (GuardAction::Install, Some(agent)) => return guard_install(agent, yes),
        (GuardAction::Uninstall, Some(agent)) => return guard_uninstall(agent, yes),
        (_, Some(agent)) => agent,
        (_, None) => bail!("name the agent: claude, codex, gemini, copilot, opencode or antigravity"),
    };
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).context("cannot read the hook event from stdin")?;
    let event: serde_json::Value = serde_json::from_str(&input).context("the hook event on stdin is not JSON")?;
    let paths = crate::paths::Paths::from_env()?;
    let policies = Policies::load(&paths);
    let cwd = event.get("cwd").and_then(|v| v.as_str()).map(PathBuf::from).filter(|p| p.is_absolute());
    let access = Access::live(&policies, &cwd.map_or_else(std::env::current_dir, Ok)?);
    let rules = access.repo().map_or_else(|| policies.rules(None), |repo| policies.rules_with_values(repo, &access.env_values()));
    let answer = guard::answer(agent, &event, &rules, &access);
    print_warnings(&policies);
    if let Some(message) = answer.stderr {
        eprintln!("{message}");
    }
    if let Some(out) = answer.stdout {
        println!("{out}");
    }
    Ok(ExitCode::SUCCESS)
}

fn guard_status(only: Option<Hook>) -> Result<ExitCode> {
    let paths = crate::paths::Paths::from_env()?;
    for agent in guard_setup::ALL.into_iter().filter(|a| only.is_none_or(|o| o == *a)) {
        let name = guard_setup::name(agent);
        let (status, file) = guard_setup::status(agent, &paths);
        let what = match &status {
            Status::On => format!("prompts, tool calls and tool output ({})", paths.tilde(&file)),
            Status::Partial(missing) => {
                format!("missing {} in {}: `egrix guard {name} --install` adds it", missing.join(", "), paths.tilde(&file))
            }
            Status::Off => format!("`egrix guard {name} --install` turns it on"),
            Status::NoAgent => "agent not found on this machine".to_string(),
            Status::Unreadable(why) => format!("{} is not valid JSON: {why}", paths.tilde(&file)),
        };
        println!("  {name:<12} {:<11} {what}", status.label());
    }
    println!("Only user-wide files are read; a repository's own hook config is not counted.");
    Ok(ExitCode::SUCCESS)
}

fn guard_install(agent: Hook, yes: bool) -> Result<ExitCode> {
    let paths = crate::paths::Paths::from_env()?;
    let name = guard_setup::name(agent);
    let change = guard_setup::plan(agent, &paths)?;
    let file = paths.tilde(&change.file);
    if change.is_noop() {
        println!("The guard is already on for {name} ({file}).");
        return Ok(ExitCode::SUCCESS);
    }
    match &change.old {
        Some(_) => {
            println!("Add egrix's hooks for {name} to {file}. Everything else in it stays; the current file is kept as {file}.egrix-bak.")
        }
        None => println!("Create {file} with egrix's hooks for {name}."),
    }
    println!("The agent then runs `egrix guard {name}` on each prompt, tool call and tool output. Restart it to load the change.");
    if !yes && !confirm("Proceed?")? {
        println!("Nothing changed.");
        return Ok(ExitCode::SUCCESS);
    }
    guard_setup::apply(&change)?;
    println!("Guard on for {name}. Check with `egrix guard --status`.");
    if agent == Hook::Codex {
        println!("Codex runs a new hook only after you trust it: open Codex and approve egrix's hooks with /hooks.");
    }
    Ok(ExitCode::SUCCESS)
}

fn guard_uninstall(agent: Hook, yes: bool) -> Result<ExitCode> {
    let paths = crate::paths::Paths::from_env()?;
    let name = guard_setup::name(agent);
    let change = guard_setup::plan_remove(agent, &paths)?;
    let file = paths.tilde(&change.file);
    if change.is_noop() {
        println!("The guard is not on for {name} ({file}); nothing to remove.");
        return Ok(ExitCode::SUCCESS);
    }
    match &change.new {
        None => println!("Remove {file}. The current file is kept as {file}.egrix-bak."),
        Some(_) => {
            println!("Remove egrix's hooks for {name} from {file}. Everything else stays; the current file is kept as {file}.egrix-bak.")
        }
    }
    println!("Restart {name} to load the change.");
    if !yes && !confirm("Proceed?")? {
        println!("Nothing changed.");
        return Ok(ExitCode::SUCCESS);
    }
    guard_setup::apply(&change)?;
    println!("Guard off for {name}. Check with `egrix guard --status`.");
    Ok(ExitCode::SUCCESS)
}
