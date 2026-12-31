//! The command line, and nothing else: no behavior lives here.

use crate::guard::Hook;
use crate::model::Agent;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "egrix",
    version,
    about = "Find leaked credentials and suspicious network destinations in your AI agents' history.",
    long_about = "Find leaked credentials and suspicious network destinations in your AI agents' history.\n\nRuns locally, reads transcripts without sending them anywhere, and redacts every value it prints. The only network calls are the daily update check and `egrix verify`, which you run yourself.\nWith no command, opens the dashboard in a terminal and prints a summary otherwise.",
    after_help = "Exit codes: 0 no new findings, 1 new findings, 2 error."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Scan for secrets and network destinations and print a summary
    Scan {
        #[command(flatten)]
        filter: Filter,
        #[command(flatten)]
        output: Output,
        #[command(flatten)]
        baseline: BaselineArg,
    },
    /// List leaked credentials
    Secrets {
        #[command(flatten)]
        filter: Filter,
        #[command(flatten)]
        output: Output,
        #[command(flatten)]
        baseline: BaselineArg,
        /// How to group the list
        #[arg(long, value_enum, default_value = "repo")]
        group: Group,
        /// Show the transcript around one secret, by id
        #[arg(long, value_name = "ID", conflicts_with_all = ["json", "sarif"])]
        show: Option<String>,
    },
    /// List external hosts the agents touched
    Egress {
        #[command(flatten)]
        filter: Filter,
        #[command(flatten)]
        output: Output,
        #[command(flatten)]
        baseline: BaselineArg,
        /// Show the transcript around each sighting of one host
        #[arg(long, value_name = "HOST", conflicts_with_all = ["json", "sarif"])]
        show: Option<String>,
        /// Include allowed hosts in the list
        #[arg(long)]
        all: bool,
    },
    /// Mask found secrets inside the transcript files (keeps a backup)
    Fix {
        #[command(flatten)]
        filter: Filter,
        /// Only this secret, by id
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Put masked secrets back instead
        #[arg(long, conflicts_with = "forget")]
        undo: bool,
        /// Delete the backups of resolved secrets (rotated and masked); undo is then impossible
        #[arg(long)]
        forget: bool,
        /// Do not ask for confirmation
        #[arg(long, short)]
        yes: bool,
    },
    /// Record what you did about a secret
    Mark {
        /// Secret id, or a unique prefix of it
        id: String,
        /// The credential was rotated at the provider
        #[arg(long, group = "what")]
        rotated: bool,
        /// False positive: stop reporting it
        #[arg(long, group = "what")]
        ignored: bool,
        /// Clear both marks
        #[arg(long, group = "what")]
        clear: bool,
    },
    /// Open the provider's page where a credential is revoked and replaced
    #[command(
        long_about = "Open the provider's page where a credential is revoked and replaced.\n\nPrints the address and, in a terminal, opens it in your browser. The address is fixed in egrix and never holds the value. When you are done, `egrix mark <id> --rotated` records it."
    )]
    Rotate {
        /// Secret id, or a unique prefix of it
        id: String,
    },
    /// Ask each credential's provider whether it still works (the only scan-side network call)
    #[command(
        long_about = "Ask each credential's provider whether it still works.\n\nSends one read-only request per secret to the official API of the service that issued it (GitHub, OpenAI, Stripe, Slack…), over HTTPS with redirects off. The value goes nowhere else and is never stored; only the verdict is printed. Credentials with no known check are reported as such.",
        after_help = "Exit codes: 0 nothing checked is still valid, 1 at least one credential is still valid, 2 error."
    )]
    Verify {
        /// Secret id, or a unique prefix of it; or use --all
        id: Option<String>,
        /// Every open secret in the filter that has a check
        #[arg(long, conflicts_with = "id")]
        all: bool,
        #[command(flatten)]
        filter: Filter,
    },
    /// Manage your allow and deny lists
    Hosts {
        #[command(subcommand)]
        action: HostsAction,
    },
    /// Inspect the secret rules
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Accept the current findings, or export them to a shared baseline file
    Baseline {
        #[command(flatten)]
        filter: Filter,
        /// Write the current findings to this file to share or commit, leaving local state untouched
        #[arg(long, value_name = "FILE")]
        export: Option<PathBuf>,
    },
    /// Replace credentials in text with redaction markers, keeping the rest intact
    #[command(
        long_about = "Replace credentials in text with `[REDACTED:<rule>]`, keeping every other line intact.\n\nReads a file or standard input and writes the result to standard output, using the same bundled and user rules as `egrix scan` and `egrix guard`. The summary goes to standard error, so the output stays safe to pipe or redirect.",
        after_help = "Exit codes: 0 the text was written, 2 error."
    )]
    Redact {
        /// File to read; standard input when omitted
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,
    },
    /// Answer an AI agent's hook: block prompts that carry secrets and tool calls that read credential files
    #[command(
        long_about = "Answer an AI agent's hook: block prompts that carry secrets and tool calls that read credential files.\n\nReads the hook's JSON event on stdin and prints the agent's own decision format on stdout. Run it from the agent's hook configuration; `--print-config` prints one to start from.",
        after_help = "Exit codes: 0 the hook was answered (blocked or not, as the printed JSON says), 2 error. Most agents treat an error as a block."
    )]
    Guard {
        /// The agent whose hook is calling
        #[arg(value_enum, required_unless_present = "status")]
        agent: Option<Hook>,
        /// Print the hook configuration (or plugin) to install for this agent, and exit
        #[arg(long, conflicts_with_all = ["install", "status"])]
        print_config: bool,
        /// Merge that configuration into the agent's own user-wide config file, keeping a backup
        #[arg(long, conflicts_with = "status")]
        install: bool,
        /// Remove egrix's hooks from that file, keeping a backup and everything else
        #[arg(long, conflicts_with_all = ["print_config", "install", "status"])]
        uninstall: bool,
        /// Say for which agents the guard is on (all of them, or the one named)
        #[arg(long)]
        status: bool,
        /// Do not ask before changing the file
        #[arg(long, short)]
        yes: bool,
    },
    /// Check for a newer egrix, or install it
    Update {
        /// Only report whether a newer release exists
        #[arg(long)]
        check: bool,
        /// Install new releases on their own, in the background
        #[arg(long, conflicts_with = "disable_auto")]
        enable_auto: bool,
        /// Stop installing new releases on their own
        #[arg(long)]
        disable_auto: bool,
        /// Internal: the detached check started on launch
        #[arg(long, hide = true)]
        check_background: bool,
    },
}

#[derive(Subcommand)]
pub enum HostsAction {
    /// Trust a host and its subdomains
    Allow { host: String },
    /// Flag a host and its subdomains
    Deny { host: String },
    /// Take a host off both lists
    Remove { host: String },
    /// Print both lists
    List,
}

#[derive(Subcommand)]
pub enum RulesAction {
    /// Print every rule active in the current folder, yours and the repository's included
    List,
    /// Say whether the guard lets an agent open a file, and which rule decides
    Check { path: String },
    /// Run the rules over a file and print what they find
    Test { file: PathBuf },
}

#[derive(Args, Clone, Default)]
pub struct Filter {
    /// Only this agent's history
    #[arg(long, value_enum)]
    pub agent: Option<Agent>,
    /// Only the last period: 7d, 2w, 3m (0d is today, in UTC)
    #[arg(long, value_name = "SPAN")]
    pub since: Option<String>,
    /// Only repositories whose name or remote contains this
    #[arg(long, value_name = "NAME")]
    pub repo: Option<String>,
}

#[derive(Args, Clone, Default)]
pub struct BaselineArg {
    /// Read accepted findings from a shared baseline file (see `egrix baseline --export`)
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,
}

#[derive(Args, Clone, Default)]
pub struct Output {
    /// Machine-readable JSON
    #[arg(long, conflicts_with = "sarif")]
    pub json: bool,
    /// SARIF 2.1.0, for code-scanning tools
    #[arg(long)]
    pub sarif: bool,
    /// Self-contained HTML report to open or share (never includes raw values)
    #[arg(long, conflicts_with_all = ["json", "sarif"])]
    pub html: bool,
    /// Print raw secret values instead of redacted previews
    #[arg(long, conflicts_with_all = ["sarif", "html"])]
    pub reveal: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum Group {
    #[default]
    Repo,
    Remote,
    Rule,
    Agent,
}

// `next` and `name` drive the dashboard's grouping key.
#[cfg_attr(not(feature = "tui"), allow(dead_code))]
impl Group {
    pub fn next(self) -> Self {
        match self {
            Group::Repo => Group::Remote,
            Group::Remote => Group::Rule,
            Group::Rule => Group::Agent,
            Group::Agent => Group::Repo,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Group::Repo => "repository",
            Group::Remote => "remote",
            Group::Rule => "rule",
            Group::Agent => "agent",
        }
    }
    /// The heading a secret falls under.
    pub fn key(self, secret: &crate::model::Secret) -> String {
        let loc = &secret.location;
        match self {
            Group::Repo => loc.repo_name().to_string(),
            Group::Remote => crate::report::repo_label(loc.repo.as_ref(), true),
            Group::Rule => secret.rule.clone(),
            Group::Agent => loc.agent.name().to_string(),
        }
    }
}
