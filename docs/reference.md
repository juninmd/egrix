# egrix reference

The details behind the [README](../README.md).

- [Dashboard keys](#dashboard-keys)
- [Rotating a credential](#rotating-a-credential)
- [Checking a credential](#checking-a-credential)
- [How masking works](#how-masking-works)
- [Scripts and CI](#scripts-and-ci)
- [What it reads](#what-it-reads)
- [Hosts](#hosts)
- [Rules](#rules)
- [Updates](#updates)
- [Files](#files)
- [Design](#design)
- [Development and releases](#development-and-releases)

Guard and redact have their own pages: [guard.md](guard.md), [redact.md](redact.md).

## Dashboard keys

Run `egrix` in a terminal. Three screens, one key each. The first frame shows
up right away and counts the transcripts as the scan reads them; `q` or `ctrl-c`
stops a long scan before the dashboard opens.

| Key | Where | What it does |
| --- | --- | --- |
| `1` `2` `3` | everywhere | Summary, Secrets, Egress |
| `enter` | Summary | open that repository's secrets |
| `enter` | Secrets, Egress | show the transcript around the finding (`n` / `p` step through sightings) |
| `tab` | transcript | switch between Readable and Raw; `↑` `↓`, page up and page down scroll |
| `/` | Secrets, Egress | filter; `esc` clears it |
| `s` | everywhere | period: all time, 30 days, 7 days |
| `u` | Summary | repository name or its remote (`github.com/owner/name`) |
| `o` | Secrets | open the provider's page to rotate the credential |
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

The transcript opens as **Readable**: who spoke, the tool that ran and its text
with the original line breaks, the finding highlighted, and records without any
text folded into one row. **Raw** shows the record of the finding with every
field, as indented JSON. Both are read-only and redacted.

`M` respects the active filter and period, and says how many secrets and files
it will touch before doing anything.

## Rotating a credential

`o` on the Secrets screen, or `egrix rotate <id>`, opens the page where the
service that issued a credential revokes and replaces it. The address is fixed
in `src/rotate.rs` and never holds the value. It is also printed, so it works
over SSH, and it is the only thing on standard output when piped:

```sh
egrix rotate 3fa9c2d1            # opens the browser
egrix rotate 3fa9c2d1 | pbcopy   # only the address
```

Known today: AWS, Google Cloud, DigitalOcean, GitHub, GitLab.com, OpenRouter,
Anthropic, OpenAI, Hugging Face, Replicate, Groq, xAI, Stripe, Slack, Discord,
Telegram, SendGrid, npm, Docker, PyPI, RubyGems, New Relic, Sentry, Linear,
Notion, Airtable and Supabase. For npm and Docker it is their guide to revoking a
token. Credentials of self-hosted services, private keys and database URLs have
no page: replace those where they were created. `egrix secrets --show <id>` and
the HTML report show the same link.

## Checking a credential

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

## Scripts and CI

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

### For one repository

Two ways, and both count in the scan and in the guard:

- `repo = "github.com/acme/*"` on an entry in your own rules: a name, remote or
  path, `*` allowed.
- `.egrix.toml` at the root of the repository, committed for the whole team.

```toml
# .egrix.toml
[[rules]]
id = "acme-internal-token"
pattern = '''acme_[A-Za-z0-9]{32}'''

[[files]]
deny = ["config/prod/**"]
reason = "production credentials"
```

`.egrix.toml` can only add rules. It cannot replace one, or allow a file, so a
cloned project cannot switch detection off. `[[files]]` is described in
[guard.md](guard.md#your-own-files); `egrix rules list` shows what is active in
the current folder.

### Files the agents tried to open

`egrix scan` also lists the tool calls on record that named a credentials file,
and whether the guard refused them. It reads Claude Code, Codex and opencode
calls. An attempt does not change the exit code.

## Updates

egrix checks GitHub releases once a day in a background process and installs a
newer release, verified against `sha256sums.txt`. The new binary is started once
before it replaces the current one; if it does not run on your system, the
current one stays. The result is announced on the next run. Control it with:

```bash
egrix update                 # check and install now
egrix update --check         # only report
egrix update --disable-auto  # keep checking, never install on its own
```

Environment: `EGRIX_AUTO_UPDATE=0|notify|1` (`0` or `off` turns
update checks off, `notify` only reports a newer release, `1` checks and
installs) and `EGRIX_NO_UPDATE=1` (no checks at all; `CI=true` also skips them).

## Files

| Path | Holds |
| --- | --- |
| `~/.config/egrix/hosts.toml` | your allow and deny lists |
| `~/.config/egrix/rules/*.toml` | your rules |
| `.egrix.toml` in a repository | the team's rules, which only add protection |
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
[AGENTS.md](../AGENTS.md).

## Development and releases

```sh
cargo run -- scan                                  # run it on your own history
cargo test --locked                                # unit and end-to-end tests
cargo fmt --check                                  # formatting, as CI checks it
cargo clippy --all-targets --locked -- -D warnings # lints, warnings fail
cargo clippy --all-targets --no-default-features --locked -- -D warnings  # the build without the dashboard
docs/screenshots/capture/capture.sh                # regenerate the pictures
```

Merging to `main` releases automatically when the commits since the last tag
follow Conventional Commits: `fix:` and `perf:` bump the patch, `feat:` the
minor, `!` or `BREAKING CHANGE:` the major. The pipeline runs the checks, writes
the version, builds the binaries, creates the GitHub release and publishes to
crates.io through Trusted Publishing.
