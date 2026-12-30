<p align="center">
  <img src="assets/banner.svg" alt="egrix: see what your AI agents leaked, and where they sent it" width="100%">
</p>

<p align="center">
  <a href="https://github.com/juninmd/egrix/actions/workflows/ci.yml"><img src="https://github.com/juninmd/egrix/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://crates.io/crates/egrix"><img src="https://img.shields.io/crates/v/egrix?color=fab283" alt="crates.io"></a>
  <img src="https://img.shields.io/badge/scan-100%25%20offline-7fd88f" alt="The scan is offline">
  <img src="https://img.shields.io/badge/license-MIT-9d7cd8" alt="MIT">
</p>

<p align="center">
  <b>Your coding agent wrote down the <code>.env</code> you pasted. In plain text. Months ago.</b><br>
  egrix finds every credential in your agents' history, shows which hosts they talked to, and walks you through the cleanup.
</p>

```sh
# Linux and macOS
curl -fsSL https://raw.githubusercontent.com/juninmd/egrix/main/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/juninmd/egrix/main/install.ps1 | iex
```

Then run `egrix`.

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/tour.gif" alt="A tour of the dashboard: Summary, a repository's secrets, the transcript around a leak and the outside hosts" width="100%">
</p>

<p align="center">
  <b>Claude Code · Codex CLI · Gemini CLI · Copilot CLI · Antigravity · opencode</b>
</p>

## Fix a leak in three keys

`o` opens the provider's page to replace the credential, `t` records that you
did, and `m` masks the value in the transcript.

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/resolve.gif" alt="Opening the AWS page, marking the key as rotated and masking it; the Summary drops to 5 open secrets" width="100%">
</p>

The same steps outside the dashboard:

```sh
egrix rotate 3fa9c2d1            # open the provider's page
egrix mark 3fa9c2d1 --rotated    # record it
egrix fix --id 3fa9c2d1          # mask it on disk, with an undo
```

Masking alone revokes nothing, so a secret is resolved only when it is rotated
**and** masked. Not sure it still works? `egrix verify` asks the provider.

## What you get

| | |
| --- | --- |
| **Find** | 63 rules for cloud, AI, payment, messaging and source-host credentials, plus your own |
| **See where it went** | paste sites, file drops, tunnels and raw IPs are flagged; you allow or deny the rest |
| **Fix** | a link to rotate, a check with the provider, masking with backup and undo |
| **Prevent** | `egrix guard` stops credentials in prompts, files and tool output |
| **Share safely** | `egrix redact` cleans any text; `--html` writes a redacted report |
| **Automate** | JSON, SARIF, exit codes and a team baseline for CI |

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/dashboard-secrets.png" alt="Leaked credentials grouped by repository, with the page that rotates the selected one" width="49%">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/dashboard-egress.png" alt="External destinations, with flagged, unknown and allowed verdicts" width="49%">
</p>

## Stop the next one

Put the same rules in your agent's hooks, so a credential is caught on the way in:

```sh
egrix guard claude --install    # or codex, gemini, copilot, antigravity, opencode
egrix guard --status
```

It blocks or redacts prompts that hold a credential, denies tool calls that read
files such as `.env` or `~/.aws/credentials`, and redacts credentials in tool
output. What each agent supports is in
[docs/guard.md](https://github.com/juninmd/egrix/blob/main/docs/guard.md).

## Share without the secrets

```sh
egrix redact < debug.log > debug.safe.log
egrix scan --html > egrix-report.html
```

<p align="center">
  <img src="https://raw.githubusercontent.com/juninmd/egrix/main/docs/screenshots/html-report.png" alt="The HTML report, with redacted values and a link to rotate each open credential" width="100%">
</p>

## Private by design

- **The scan never touches the network.** egrix goes online only for its daily
  update check, which installs new releases unless you turn that off, and for
  `egrix verify`, which you run yourself.
- **Values stay redacted** everywhere unless you reveal them. egrix's own state
  holds fingerprints and previews, never values.
- **Masking keeps a backup** of the original file on your machine until you run
  `egrix fix --forget`.
- **Rules never come from the repository being scanned**, so a cloned project
  cannot switch detection off.

It finds known credential shapes in what agents wrote to disk, so it can miss
secrets with no recognizable format. Transcripts over 50 MB are skipped and counted.

## Install

| System | Command |
| --- | --- |
| Linux, macOS | `curl -fsSL https://raw.githubusercontent.com/juninmd/egrix/main/install.sh \| sh` |
| Windows (PowerShell) | `irm https://raw.githubusercontent.com/juninmd/egrix/main/install.ps1 \| iex` |
| Any, with Rust 1.88 or newer | `cargo install --locked egrix` |

The scripts ([sh](https://github.com/juninmd/egrix/blob/main/install.sh),
[PowerShell](https://github.com/juninmd/egrix/blob/main/install.ps1)) download the
latest release, check its SHA-256 and install it for your user only, without
`sudo` or administrator rights: in `~/.local/bin`, or
`%LOCALAPPDATA%\Programs\egrix` on Windows. Set `EGRIX_INSTALL_DIR` to choose
another directory. egrix then
[keeps itself up to date](https://github.com/juninmd/egrix/blob/main/docs/reference.md#updates).

You can also take the binary yourself from the
[releases](https://github.com/juninmd/egrix/releases), with checksums and build
provenance (`gh attestation verify egrix-linux-x86_64 --repo juninmd/egrix`).

## Learn more

- [Reference](https://github.com/juninmd/egrix/blob/main/docs/reference.md): dashboard keys, CI, rules, hosts, updates and files
- [Guard](https://github.com/juninmd/egrix/blob/main/docs/guard.md): setup and limits per agent
- [Redact](https://github.com/juninmd/egrix/blob/main/docs/redact.md): cleaning text before you share it
- [Contributing](https://github.com/juninmd/egrix/blob/main/AGENTS.md): code map, commands and conventions

<sub>The pictures use a synthetic home directory and fake credentials ([how they are made](https://github.com/juninmd/egrix/blob/main/docs/screenshots/README.md)).</sub>

## License

MIT
