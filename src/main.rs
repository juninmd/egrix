//! egrix: find leaked credentials and suspicious network destinations in AI
//! agent transcripts.
//!
//! How the crate is laid out, from the outside in:
//!
//! - `cli`, `commands`: the command line and one function per command.
//! - `tui`: the dashboard. It calls the same core as the commands.
//! - `report`: text, HTML, JSON and SARIF renderings of one `Report`.
//! - `scan`: reads the transcripts and builds the `Report`.
//! - `guard`: answers agent hooks live, with the same rules a scan uses.
//! - `policy`, `access`: the user's and repositories' own rules, and which
//!   files a tool call may reach under them.
//! - `sources`, `git`, `rules`, `hosts`, `text`, `context`, `fix`: the pieces a scan
//!   and its follow-up actions are made of. Each is pure or owns one kind of
//!   I/O, and none depends on the layers above.
//! - `verify`: asks a credential's provider whether it still works, only when
//!   the user asks. The one network call besides the update check.
//! - `rotate`: the page where each provider replaces a credential.
//! - `model`, `state`, `paths`, `time`: shared types and persistence.

mod access;
mod baseline;
mod cli;
mod commands;
mod context;
mod fix;
mod git;
mod guard;
mod guard_setup;
mod hosts;
mod model;
mod paths;
mod policy;
#[cfg(feature = "tui")]
mod record;
mod report;
mod rotate;
mod rules;
mod scan;
mod sources;
mod state;
mod text;
mod time;
#[cfg(feature = "tui")]
mod tui;
mod update;
mod verify;

use clap::Parser;
use cli::{Cli, Command, Filter, Output};
use std::process::ExitCode;

/// Rust ignores SIGPIPE, so `egrix secrets | head` ended in a panic once `head`
/// closed the pipe. Restore the default: stop quietly, like other Unix tools.
#[cfg(unix)]
fn stop_on_closed_pipe() {
    // SAFETY: called first thing in `main`, before any other thread exists, and
    // it installs the system's own default action, not a handler.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn main() -> ExitCode {
    #[cfg(unix)]
    stop_on_closed_pipe();
    let cli = Cli::parse();
    // A hook runs on every prompt and tool call: it must stay fast and quiet,
    // so it never starts the background update check.
    let skip_update = matches!(cli.command, Some(Command::Update { .. } | Command::Guard { .. }));
    if let Ok(paths) = paths::Paths::from_env() {
        if !skip_update {
            update::on_startup(&paths);
        }
    }
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("egrix: {error:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        None => default_command(),
        Some(Command::Scan { filter, output, baseline }) => commands::scan(&filter, &output, baseline.baseline.as_deref()),
        Some(Command::Secrets { filter, output, group, show, baseline }) => {
            commands::secrets(&filter, &output, group, show.as_deref(), baseline.baseline.as_deref())
        }
        Some(Command::Egress { filter, output, show, all, baseline }) => {
            commands::egress(&filter, &output, show.as_deref(), all, baseline.baseline.as_deref())
        }
        Some(Command::Fix { filter, id, undo, forget, yes }) => {
            if forget {
                commands::forget(&filter, id.as_deref(), yes)
            } else {
                commands::fix(&filter, id.as_deref(), undo, yes)
            }
        }
        Some(Command::Mark { id, rotated, ignored, clear }) => commands::mark(&id, rotated, ignored, clear),
        Some(Command::Rotate { id }) => commands::rotate(&id),
        Some(Command::Verify { id, all, filter }) => commands::verify(id.as_deref(), all, &filter),
        Some(Command::Hosts { action }) => commands::hosts(&action),
        Some(Command::Rules { action }) => commands::rules(&action),
        Some(Command::Baseline { filter, export }) => commands::baseline(&filter, export.as_deref()),
        Some(Command::Redact { file }) => commands::redact(file.as_deref()),
        Some(Command::Guard { agent, print_config, install, uninstall, status, yes }) => {
            commands::guard(agent, commands::GuardAction::from_flags(print_config, install, uninstall, status), yes)
        }
        Some(Command::Update { check, enable_auto, disable_auto, check_background }) => {
            let paths = paths::Paths::from_env()?;
            let opts = update::Options { check, enable_auto, disable_auto };
            update::run(&paths, opts, check_background)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Bare `egrix`: the dashboard for a person at a terminal, a plain summary for
/// a script or an agent. The dashboard never opens on captured output, so it
/// cannot cost an agent tokens.
fn default_command() -> anyhow::Result<ExitCode> {
    #[cfg(feature = "tui")]
    {
        use std::io::IsTerminal;
        if std::io::stdout().is_terminal() && std::io::stdin().is_terminal() {
            return tui::run();
        }
    }
    commands::scan(&Filter::default(), &Output::default(), None)
}
