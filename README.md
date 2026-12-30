<p align="center">
  <img src="assets/banner.svg" alt="egrix: see what your AI agents leaked, and where they sent it" width="100%">
</p>

<p align="center">
  <a href="https://github.com/juninmd/egrix/actions/workflows/ci.yml"><img src="https://github.com/juninmd/egrix/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://crates.io/crates/egrix"><img src="https://img.shields.io/crates/v/egrix?color=f97316" alt="crates.io"></a>
  <img src="https://img.shields.io/badge/rust-1.88%2B-f97316" alt="Rust 1.88+">
  <img src="https://img.shields.io/badge/network-updates%20%26%20opt--in%20checks-22d3ee" alt="Network: updates and opt-in checks">
  <img src="https://img.shields.io/badge/license-MIT-818cf8" alt="MIT">
</p>

Coding agents keep a transcript of everything: the `.env` you pasted, the token
a command printed, every URL they fetched or uploaded to. Those files sit in
your home directory in plain text, for months.

**egrix** reads them and answers two questions:

1. **Which credentials are sitting in my agent history?**
2. **Which outside hosts did my agents talk to, and do any look wrong?**

Then it helps you clean up. It runs on your machine, reads your transcripts without
sending them anywhere, and redacts every value it prints unless you pass `--reveal`.
The scan never touches the network. egrix goes online for two things only: the
update check, which asks GitHub for the latest release once a day and, unless
turned off, installs it after verifying its SHA-256; and `egrix verify` (`v` on
the dashboard), which you run yourself to ask a credential's own provider
whether it still works.

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/dashboard-summary.png" alt="The egrix dashboard on the Summary screen" width="100%">
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/dashboard-secrets.png" alt="Leaked credentials, grouped by repository and redacted" width="49%">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/dashboard-egress.png" alt="External destinations, with flagged, unknown and allowed verdicts" width="49%">
</p>

<p align="center">
  <sub>Synthetic HOME, fake credentials. Every value is shown as egrix's redacted preview. More in <a href="#how-it-looks">How it looks</a>.</sub>
</p>

## Updates

egrix checks GitHub releases once a day in a background process and installs a
newer release, verified against `sha256sums.txt`. The result is announced on the
next run. Control it with:

```bash
egrix update                 # check and install now
egrix update --check         # only report
egrix update --disable-auto  # keep checking, never install on its own
```

Environment: `EGRIX_AUTO_UPDATE=0|notify|1` (`0` or `off` turns
update checks off, `notify` only reports a newer release, `1` checks and
installs) and `EGRIX_NO_UPDATE=1` (no checks at all; `CI=true` also skips them).

## Install

```sh
cargo install egrix
```

Needs Rust 1.88 or newer. For a build without the dashboard, add
`--no-default-features`.

Prebuilt binaries for Linux (x86_64, aarch64), macOS (Apple silicon) and
Windows are attached to each [release](https://github.com/juninmd/egrix/releases),
with checksums and build provenance:

```sh
gh attestation verify egrix-linux-x86_64 --repo juninmd/egrix
```

## Quick start

```sh
egrix            # dashboard in a terminal, plain summary when piped
egrix scan       # summary: secrets and hosts, grouped by repository
egrix secrets    # the credentials, with where and when each one leaked
egrix egress     # the hosts, worst first
egrix redact     # clean text on stdin before you paste it somewhere
```

A leaked credential takes two steps to fix, and egrix tracks both:

```sh
# 1. Rotate it at the provider. Only you can do that. Then record it:
egrix mark 3fa9c2d1 --rotated

# 2. Mask it in the transcripts, so it stops sitting on disk:
egrix fix --id 3fa9c2d1
```

A secret is resolved only when it is rotated **and** masked. Masking alone
revokes nothing.

Not sure a credential is still live? Ask the service that issued it:

```sh
egrix verify 3fa9c2d1     # one secret
egrix verify --all        # every open secret that has a check
```

Each check is one read-only "who am I" request to the provider's official API
(for example `api.github.com/user`, `api.openai.com/v1/models`, Slack's
`auth.test`), over HTTPS, to a host fixed in the source, with redirects off. The
value goes to nobody else, is not logged and is not stored; egrix prints only
`valid`, `invalid` or `unknown` with the reason. Supported today: GitHub,
GitLab.com, OpenAI, Anthropic, OpenRouter, Hugging Face, Replicate, Groq, xAI,
Stripe, Slack, Discord, Telegram, SendGrid, npm, Notion, DigitalOcean, Doppler
and Airtable. Anything else is reported as not checkable (`--all` counts those).
A generic `sk-` key goes to OpenAI only when its shape is one OpenAI issues. `verify` exits `1`
when at least one credential is still valid.

egrix keeps each clear answer (`valid` or `invalid`, the provider and the
day, never the value) in `state.json`, so the dashboard and `egrix secrets`
still show it after masking and in later sessions, with credentials that still
work listed first. A rejection is proof of rotation: the secret is marked as
rotated for you. An acceptance takes back a rotated mark, since the same value
still works. So the safest order is verify, rotate, verify again, then mask.

## The dashboard

Run `egrix` in a terminal. Three screens, one key each. The first frame shows
up right away and counts the transcripts as the scan reads them; `q` or `ctrl-c`
stops a long scan before the dashboard opens.

| Key | Where | What it does |
| --- | --- | --- |
| `1` `2` `3` | everywhere | Summary, Secrets, Egress |
| `enter` | Summary | open that repository's secrets |
| `enter` | Secrets, Egress | show the transcript around the finding (`n` / `p` step through sightings) |
| `/` | Secrets, Egress | filter; `esc` clears it |
| `s` | everywhere | period: all time, 30 days, 7 days |
| `u` | Summary | repository name or its remote (`github.com/owner/name`) |
| `t` | Secrets | mark the credential as rotated |
| `m` / `M` | Secrets | mask this one / everything in the list |
| `u` / `U` | Secrets | undo the mask on this one / on everything in the list |
| `i` | Secrets | mark a false positive |
| `r` | Secrets | show the value, after a confirmation; `r` again hides it |
| `v` | Secrets | ask the provider whether the credential still works, after a confirmation |
| `g` | Secrets | group by repository, remote, rule or agent |
| `a` / `d` | Egress | allow or deny the host, for this and later scans |
| `b` | everywhere | accept everything listed as the baseline |
| `?` `q` | everywhere | help, quit |

The dashboard paints its own dark screen, in 24-bit color when the terminal sets
`COLORTERM`, and in 256 or 16 colors elsewhere. `NO_COLOR` turns colors off: the
selected row keeps its `›`.

`M` respects the active filter and period, and says how many secrets and files
it will touch before doing anything.

## How it looks

Captured from v0.11.0 against a synthetic `HOME` with fake credentials; see
[`docs/screenshots`](https://github.com/juninmd/egrix/tree/main/docs/screenshots)
for the fixture and the script that regenerates them.

**A tour.** Summary, a repository's secrets, the transcript around a leak,
the outside hosts, then the period switch.

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/tour.gif" alt="Moving from the Summary to a repository's secrets, its transcript, the Egress screen and the 7-day period" width="100%">
</p>

**Fixing a leak.** `t` records the rotation, `m` masks the value in the
transcript after a confirmation, and the Summary counts one secret fewer.

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/resolve.gif" alt="Marking an AWS key as rotated, masking it, and the Summary dropping to 5 open secrets" width="100%">
</p>

**Filtering and grouping.** `/` filters the list; `g` groups it by
repository, remote, rule or agent.

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/filter.gif" alt="Filtering secrets by 'token', then grouping by remote, rule and agent" width="100%">
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/dashboard-transcript.png" alt="Transcript excerpt around a GitHub token, redacted" width="49%">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/dashboard-help.png" alt="The key map" width="49%">
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/dashboard-summary-7-days.png" alt="Summary for the last 7 days" width="49%">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/dashboard-secrets-resolved.png" alt="A credential rotated and masked, shown as resolved" width="49%">
</p>

## Share it without the secrets

`--html` writes the whole report as one file that opens offline in any browser.
Values stay redacted, so it can go to a teammate or an auditor:

```sh
egrix scan --html > egrix-report.html
```

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/html-report.png" alt="The HTML report: 6 open secrets, 6 flagged hosts and a table of findings with redacted values" width="100%">
</p>

`egrix redact` runs the same rules over any text, such as a log you are about to
paste into an issue. Everything else is kept byte for byte, and the count goes
to standard error. See [docs/redact.md](https://github.com/juninmd/egrix/blob/main/docs/redact.md).

```sh
egrix redact < debug.log > debug.safe.log
```

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/redact.png" alt="egrix redact replacing a Stripe key and a GitHub token with [REDACTED] markers" width="100%">
</p>

## Scripts, CI and agents

The dashboard opens only when both stdin and stdout are a terminal. Everywhere
else egrix prints plain text, so it is safe to call from a hook, a pipeline or
an agent.

```sh
egrix scan --json                 # machine-readable, values never included
egrix scan --sarif > egrix.sarif  # for code-scanning dashboards
egrix scan --since 7d --repo shop-api --agent claude
egrix baseline                    # accept what is there; fail only on new findings
egrix baseline --export .egrix-baseline.json   # commit a shared baseline for the team and CI
egrix scan --baseline .egrix-baseline.json     # fail only on findings missing from that file
```

`--export` writes fingerprints, rule ids, redacted previews and flagged host names, never raw values. `--baseline` works with `scan`, `secrets` and `egress` and leaves local state untouched.

| Exit code | Meaning |
| --- | --- |
| `0` | no new findings |
| `1` | new findings |
| `2` | something went wrong |

## Stop leaks before they happen

`egrix guard` plugs the same rules into your agents' hooks, so a credential is
stopped on the way in instead of found later:

- a **prompt** that holds a credential is blocked (or redacted, where the agent
  only allows that) before the model sees it;
- a **tool call** that reads a credentials file (`.env`, `.env.*` but not
  `.env.example`, SSH and PGP keys, `*.pem`/`*.key`, `~/.aws/credentials`,
  `~/.docker/config.json`, `~/.kube/config`, `.npmrc`, `.netrc`, …) is denied,
  whether it is a file read or a shell command such as `cat .env`.
- a **tool's output** that holds a credential, such as a command that printed
  a token, is redacted before the model reads it, and you are told to rotate it.

```sh
egrix guard --status                    # which agents have it on
egrix guard claude --install            # merge it into ~/.claude/settings.json, keeping a backup
```

`--install` adds egrix's hooks to the agent's user-wide file and keeps
everything else (the old file stays as `<name>.egrix-bak`); it asks first,
and refuses without a terminal unless you pass `--yes`. The dashboard's
Summary shows the same status. To set it up by hand, or per repository, print
the configuration instead:

```sh
egrix guard claude --print-config       # hooks + Read deny rules for settings.json
egrix guard codex --print-config        # ~/.codex/hooks.json
egrix guard gemini --print-config       # hooks for ~/.gemini/settings.json
egrix guard copilot --print-config      # ~/.copilot/hooks/egrix.json
egrix guard antigravity --print-config  # ~/.gemini/config/hooks.json or .agents/hooks.json
egrix guard opencode --print-config > ~/.config/opencode/plugins/egrix-guard.js
```

| Agent | Prompt with a secret | Tool reading a secrets file | Secret in tool output |
| --- | --- | --- | --- |
| Claude Code | blocked (`UserPromptSubmit`) | denied (`PreToolUse` + `Read` deny rules) | redacted (`PostToolUse`) |
| Codex CLI | blocked (`UserPromptSubmit`) | denied (`PreToolUse`) | redacted (`PostToolUse`) |
| Gemini CLI | blocked (`BeforeAgent`) | denied (`BeforeTool`) | redacted (`AfterTool`) |
| GitHub Copilot CLI | redacted (`userPromptTransformed`) | denied (`preToolUse`) | redacted (`postToolUse`) |
| opencode | redacted (`chat.message` plugin hook) | denied (`tool.execute.before`) | redacted (`tool.execute.after`) |
| Antigravity (`agy`) | model call stopped (`PreInvocation`) | denied (`PreToolUse`) | redacted (`PostToolUse`) |

Your own rules in `~/.config/egrix/rules/` apply here too. A hook never
touches the network or writes a file. See [docs/guard.md](https://github.com/juninmd/egrix/blob/main/docs/guard.md) for
setup per agent and what each one can and cannot stop.

## What it reads

| Agent | Location |
| --- | --- |
| Claude Code | `~/.claude/projects` |
| Codex CLI | `~/.codex/sessions` |
| Gemini CLI | `~/.gemini/tmp` (sessions, saved chats and typed prompts), `~/.gemini/history` |
| GitHub Copilot CLI | `~/.copilot/session-state`, `~/.copilot/logs` |
| Antigravity | `~/.gemini/antigravity` |
| opencode | `~/.local/share/opencode/storage` (JSON storage) |

Each finding is attributed to a repository through the working directory the
transcript recorded. The remote comes from reading `.git/config`: no `git`
process is started and nothing is fetched.

Not covered yet: Copilot Chat in VS Code and newer opencode versions, which
store history in a database rather than text files. For opencode, egrix reads
the JSON storage of the versions that wrote it, and finds each part's
repository through its session file.

## How masking works

`egrix fix` replaces each value in place with `[REDACTED:<id>]` and keeps a
private copy of the original file under `~/.local/share/egrix/backup`.
`egrix fix --undo` puts the values back.

- It asks before writing. Without a terminal it refuses, unless you pass `--yes`.
- Private keys are masked through the `END` line, not just the header. Each key
  is its own finding, told apart by its body.
- Close your agents first: one that is running may rewrite its transcript.
- The backup holds the original values. Masking a secret also takes its value
  out of the backups kept for other secrets, so each backup holds only the one
  it is for.
- Once a secret is resolved (rotated and masked), delete its backup with
  `egrix fix --forget` (or `--forget --id <id>`). The summary and dashboard
  count the resolved secrets whose backup is still on disk. After `--forget`,
  undo is no longer possible.

## Hosts

Every host gets one of three verdicts.

| Verdict | Meaning |
| --- | --- |
| `✗ flagged` | paste sites, file drops, tunnels, request catchers, raw IP addresses, or anything on your deny list |
| `? unknown` | no rule matches; yours to judge |
| `✓ allowed` | well-known developer hosts, or anything on your allow list |

```sh
egrix hosts allow cdn.mycompany.com
egrix hosts deny  suspicious.example
egrix egress --show transfer.sh     # what was sent or fetched
```

`allow` and `deny` take a bare host, a `host:port`, or a full URL; egrix stores
the bare host and matches it with its subdomains. IPv6 literals are accepted
with or without brackets.

A flagged host means "look at this", not "you were breached". egrix reads what
the agent wrote down; it does not watch the network.

## Rules

63 rules ship in the binary, covering cloud providers, source hosts, payment
and messaging services, private keys and common connection strings.

```sh
egrix rules list
egrix rules test some-file.txt
```

Add your own as `*.toml` in `~/.config/egrix/rules/`. A rule with a built-in id
replaces it.

```toml
[[rules]]
id = "acme-internal-token"
pattern = '''acme_[A-Za-z0-9]{32}'''
severity = "high"
```

Optional fields: `capture` (the group that holds the secret), `min_entropy`, and
`exclude`, a pattern for values that match but are not secret. The bundled AWS
rules use it to skip the keys in AWS's documentation (`AKIAIOSFODNN7EXAMPLE`).

Rules are read only from your own configuration directory, never from the
repository being scanned, so a cloned project cannot switch detection off.

## Files

| Path | Holds |
| --- | --- |
| `~/.config/egrix/hosts.toml` | your allow and deny lists |
| `~/.config/egrix/rules/*.toml` | your rules |
| `~/.config/egrix/state.json` | baseline, what you rotated, masked or ignored, and the providers' last answers |
| `~/.config/egrix/update.json` | last update check, latest release and the auto-install setting |
| `~/.local/share/egrix/backup/` | originals of masked files |

`XDG_CONFIG_HOME` and `XDG_DATA_HOME` are honored. State stores fingerprints
and previews, never values.

## Design

```mermaid
flowchart LR
  T["Agent transcripts<br/>sources.rs"] --> S["scan.rs"]
  R["secrets.toml + your rules<br/>rules.rs"] --> S
  H["hosts.toml<br/>hosts.rs"] --> S
  B["state.json or --baseline<br/>state.rs, baseline.rs"] --> S
  S --> P(["Report"])
  P --> D["Dashboard<br/>tui/"]
  P --> O["Text, JSON, SARIF, HTML<br/>report/"]
  P --> F["Mask and undo<br/>fix.rs"]
  R --> G["egrix guard<br/>guard.rs"]
  R --> X["egrix redact"]
```

The scan is a pure function from files to a `Report`. Every output, the
dashboard included, renders that same report. The module map is in
[AGENTS.md](https://github.com/juninmd/egrix/blob/main/AGENTS.md).

## Limits

- Pattern matching finds known credential shapes. It misses secrets with no
  recognizable format and it can flag look-alikes; `i` or
  `egrix mark <id> --ignored` handles those.
- It only sees what an agent wrote to disk. `egrix guard` catches a
  credential before that, but only in agents that have hooks and only in the
  shapes the rules know.
- Transcripts larger than 50 MB are skipped; the summary and dashboard say how many.

## Development

```sh
cargo run -- scan                                  # run it on your own history
cargo test --locked                                # unit and end-to-end tests
cargo fmt --check                                  # formatting, as CI checks it
cargo clippy --all-targets --locked -- -D warnings # lints, warnings fail
cargo clippy --all-targets --no-default-features --locked -- -D warnings  # the build without the dashboard
docs/screenshots/capture/capture.sh                # regenerate the pictures above
```

## Releasing

Merging to `main` releases automatically when the commits since the last tag
follow Conventional Commits: `fix:` and `perf:` bump the patch, `feat:` the
minor, `!` or `BREAKING CHANGE:` the major. The pipeline runs the checks, writes
the version, builds the binaries, creates the GitHub release and publishes to
crates.io through Trusted Publishing.

## License

MIT
