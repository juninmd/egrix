# egrix guard: stop credentials before an agent sees them

`egrix scan` finds credentials that already sit in agent transcripts.
`egrix guard` runs inside the agent's own hooks and stops them earlier:

1. **Prompts.** A prompt that holds a credential, by the same rules `egrix scan`
   uses (bundled plus `~/.config/egrix/rules/*.toml`), is blocked or redacted
   before the model receives it.
2. **Tool calls.** A tool call is denied when one of its path arguments
   (`file_path`, `filePath`, `path`, `Path`, …) or a word of its shell command
   (`command`, `CommandLine`) names a file that usually holds credentials, or
   one [you or the repository listed](#your-own-files).
3. **Tool output.** When a tool's result holds a credential (a command that
   printed a token, a config file the path check does not know), each value is
   replaced with `[REDACTED:<rule>]` before the model reads it, and you get a
   warning to rotate it. The tool has already run and the value was on your
   screen, so this protects the model's context, not the credential: it may
   also be saved in the transcript, where `egrix scan` finds it.

The hook reads the agent's JSON event on stdin and prints the agent's own
decision format on stdout. It never touches the network, writes no file and
skips the update check, so it stays fast on every prompt.

Exit code: `0` whenever egrix answered, blocked or not (agents only read the
JSON on a zero exit); `2` on an error such as input that is not JSON. Claude
Code, Copilot CLI and Antigravity treat a failing `PreToolUse` hook as a deny;
Codex and Gemini CLI treat exit `2` as a block.

## What each agent supports

| Agent | Prompt with a secret | Tool reading a secrets file | Secret in tool output |
| --- | --- | --- | --- |
| Claude Code | blocked (`UserPromptSubmit`) | denied (`PreToolUse` + `Read` deny rules) | redacted (`PostToolUse`) |
| Codex CLI | blocked (`UserPromptSubmit`) | denied (`PreToolUse`) | redacted (`PostToolUse`) |
| Gemini CLI | blocked (`BeforeAgent`) | denied (`BeforeTool`) | redacted (`AfterTool`) |
| GitHub Copilot CLI | redacted (`userPromptTransformed`) | denied (`preToolUse`) | redacted (`postToolUse`) |
| opencode | redacted (`chat.message` plugin hook) | denied (`tool.execute.before`) | redacted (`tool.execute.after`) |
| Antigravity (`agy`) | model call stopped (`PreInvocation`) | denied (`PreToolUse`) | redacted (`PostToolUse`) |

## Install and check

```sh
egrix guard --status              # on, partial, off or not found, per agent
egrix guard <agent> --install     # merge egrix's config into the user-wide file
egrix guard <agent> --uninstall   # remove egrix's hooks and deny rules again
```

`--uninstall` is the reverse of `--install`: it removes the hook entries that
run `egrix guard` and, for Claude Code, the `Read` deny rules egrix added,
keeping every other hook, rule and setting. It deletes the files egrix owns
as a whole (`~/.copilot/hooks/egrix.json`, `~/.config/opencode/plugins/egrix-guard.js`).
It asks first (or takes `--yes`), keeps the previous file as `<name>.egrix-bak`
and never rewrites a file that is not valid JSON. Restart the agent after.

| Agent | File `--install` writes |
| --- | --- |
| Claude Code | `~/.claude/settings.json`: adds the missing egrix hook events and `Read` deny rules, keeps the rest |
| Codex CLI | `~/.codex/hooks.json`: adds the missing egrix hook events, keeps the rest. Codex runs them only after you trust them with `/hooks` |
| Gemini CLI | `~/.gemini/settings.json`: adds the missing egrix hook events, keeps the rest |
| Copilot CLI | `~/.copilot/hooks/egrix.json` (a file of egrix's own) |
| opencode | `~/.config/opencode/plugins/egrix-guard.js` (a file of egrix's own) |
| Antigravity | `~/.gemini/config/hooks.json`: sets the `egrix-guard` block, keeps the other keys |

The previous file is kept beside it as `<name>.egrix-bak`. A file that is not
valid JSON is never rewritten. `partial` means an older egrix config without
some hooks (for example the tool-output one): `--install` adds what is missing.
Only the user-wide files are read; a repository's own hook config does not
count. Restart the agent after installing.

## Files treated as credentials

| Kind | Matches |
| --- | --- |
| Environment files | `.env`, `.env.*`, `*.env`, `.dev.vars`; not `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `example.env`, `.envrc` |
| SSH and PGP | anything under `.ssh/` except `*.pub`, `known_hosts`, `config`, `authorized_keys`; `id_rsa`, `id_ed25519`, …; anything under `.gnupg/` |
| Key stores | `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.ppk`, `*.kdbx` |
| Terraform | `*.tfstate`, `*.tfstate.backup`, `*.tfvars`, `*.tfvars.json`, `.terraformrc`, `credentials.tfrc.json` |
| Agents' own logins | `.claude/.credentials.json`, `.codex/auth.json`, `opencode/auth.json`, `oauth_creds.json` |
| History and processes | `.bash_history`, `.zsh_history`, `fish_history`, `.psql_history`, `.mysql_history`, `/proc/*/environ` |
| Token files | `credentials.(yml\|yaml\|toml\|xml)`, service account and `client_secret*.json` keys, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.pgpass`, `.htpasswd`, `.vault-token`, `credentials.json`, `application_default_credentials.json`, `secrets.json`, `secrets.y(a)ml` |
| Cloud and registries | `.aws/credentials`, `.docker/config.json`, `.kube/config`, `gh/hosts.yml`, gcloud credential and token files, Azure token files |

Shell commands are split into words, so `cat .env`, `source .env.local` and
`curl -F f=@id_ed25519` are denied while `cp .env.example settings.txt` is not.
Quotes and backslashes inside a name do not hide it (`cat .en""v`), wildcards
are expanded against the disk (`cat .e*`), links are followed to the file they
lead to, and `cd` is taken into account. `.ssh`, `.gnupg` and `.aws` are
protected as whole folders, except for commands that only list names (`ls`). JavaScript's `process.env` and
`import.meta.env`, and `jq` field selectors such as `.data.key`, are not files
and go through. Copying onto a protected name (`cp .env.example .env`) is denied too: the hook
cannot tell a read from a write in a shell command.

## Your own files

Add `[[files]]` to any `*.toml` in `~/.config/egrix/rules/`, or to `.egrix.toml`
at the root of a repository:

```toml
[[files]]
deny = ["*.dump", "config/prod/**"]
reason = "production data"

[[files]]                          # only in your own rules, not in .egrix.toml
allow = [".env.test"]
repo = "github.com/acme/shop"      # name, remote or path; * is allowed
```

- Without a `/`, a pattern is a file or folder name at any depth. With one, it
  is a path: from the repository root in `.egrix.toml` and in entries with
  `repo`, at any depth otherwise. `~/` is your home. `*` stays inside a folder,
  `**` crosses them, and case does not matter.
- `allow` wins over every `deny`, the built-in list included. Claude Code's own
  `Read` deny rules, which `--install` adds, still apply: remove the matching
  one there too.
- `.egrix.toml` came with the clone, so it can only add protection. Its `allow`
  entries, and rules that reuse an existing id, are skipped with a warning.
- Agents may not open `~/.config/egrix`, so they cannot allow themselves a file.
- `egrix rules check <path>` says whether a file is blocked and by which rule.

## Values from `.env`

The guard reads the environment files at the repository root and in the current
folder, and hides their secret values wherever they show up: `printenv`,
`docker compose config`, a script that opens the file. It takes values of eight
characters or more whose key looks like a secret (`KEY`, `TOKEN`, `SECRET`,
`PASS`, …), and marks them `[REDACTED:env-file-value]`. Nothing is stored. A
file you `allow` is left out.

## Claude Code

```sh
egrix guard claude --print-config
```

Merge the output into `~/.claude/settings.json` (every project) or
`.claude/settings.json` (one repository). It adds:

- a `UserPromptSubmit` hook. On a credential it answers `decision: "block"`
  with `suppressOriginalPrompt: true`, so the prompt is not processed and the
  block message does not repeat it;
- a `PreToolUse` hook on every tool, answering `permissionDecision: "deny"`
  with a reason Claude reads;
- a `PostToolUse` hook on every tool. On a credential in `tool_response` it
  answers `updatedToolOutput` with the same object and every string in it
  redacted (for Bash: `stdout`, `stderr`, `interrupted`, `isImage`), plus
  `additionalContext` telling Claude why and a `systemMessage` for you;
- `permissions.deny` rules such as `Read(.env)` and `Read(~/.aws/credentials)`.
  Claude Code applies `Read` deny rules to Read, Grep, Glob and `@file`
  mentions on its own, a second layer that does not depend on the hook.

Limits, from Claude Code's documentation: a blocked prompt can still be
written to the local transcript and prompt history. Run `egrix scan` and
`egrix fix` to find and mask it there, and rotate the credential.

## Codex CLI

```sh
egrix guard codex --print-config   # ~/.codex/hooks.json, or .codex/hooks.json in a trusted project
```

Codex skips a hook until you review and trust it: open Codex, run `/hooks` and
approve egrix's. `egrix guard --status` reads the file, so it cannot tell
whether you did. Change the hook and Codex asks again.

- `UserPromptSubmit`: answers `decision: "block"` on a credential.
- `PreToolUse`: answers `permissionDecision: "deny"`. For `apply_patch`, only
  the files named in the patch headers count, not the text being written.
- `PostToolUse`: Codex cannot rewrite a tool's output, but the reason of a
  `decision: "block"` replaces it, so egrix sends the redacted output there.

## Gemini CLI

```sh
egrix guard gemini --print-config   # merge into ~/.gemini/settings.json
```

- `BeforeAgent`: answers `decision: "deny"`, which stops the turn and discards
  the prompt, so it does not reach Gemini's history either.
- `BeforeTool`: answers `decision: "deny"` for a credentials file.
- `AfterTool`: answers `decision: "deny"` with the redacted output as the
  reason, which Gemini gives the model in place of the result.

## GitHub Copilot CLI

```sh
mkdir -p ~/.copilot/hooks
egrix guard copilot --print-config > ~/.copilot/hooks/egrix.json
```

Or commit it as `.github/hooks/egrix.json` in a repository.

- `preToolUse`: denies with `permissionDecision: "deny"`. Copilot sends
  `toolArgs` as a JSON string; egrix parses it.
- `postToolUse`: on a credential in `toolResult.textResultForLlm`, answers
  `modifiedResult` with the text redacted. The reference documents
  `modifiedResult` as honored by config-file command hooks.
- Prompts: Copilot CLI cannot block a prompt from a config-file hook. The
  output of `userPromptSubmitted` command hooks is dropped (`modifiedPrompt`
  works only for SDK hooks). egrix therefore answers `userPromptTransformed`
  with `modifiedTransformedPrompt`, which the reference documents as replacing
  the content sent to the model and stored in session history, with each
  credential as `[REDACTED:<rule>]`. The reference does not say whether command
  hooks may use it, so check that your version honors it: send a fake token and
  look at the session. The `userPromptSubmitted` entry only logs a warning.
- Copilot CLI also reads `.claude/settings.json` in a repository; egrix answers
  that Claude-format input the Claude way.

## opencode

```sh
mkdir -p ~/.config/opencode/plugins
egrix guard opencode --print-config > ~/.config/opencode/plugins/egrix-guard.js
```

opencode has no command hooks, so egrix ships a small plugin (opencode V1
plugin API, `@opencode-ai/plugin` 1.19) that calls `egrix guard opencode`:

- `chat.message`: redacts credentials in the text parts of a new message
  before it is stored and sent, and shows a toast;
- `experimental.chat.messages.transform`: redacts the history sent on each
  model call, older messages included;
- `tool.execute.before`: throws, which refuses the tool call with egrix's reason;
- `tool.execute.after`: redacts `output.output`, the text the model reads, and
  shows a toast.

The plugin fails closed: if `egrix` cannot run, the message or tool call fails
with the error. Set `EGRIX_BIN` if `egrix` is not on opencode's `PATH`.

## Antigravity (`agy`)

```sh
egrix guard antigravity --print-config
```

Put the output in `~/.gemini/config/hooks.json` (every workspace) or
`.agents/hooks.json` (one workspace), merging with any hooks already there.

- Antigravity has no prompt-submit hook. `PreInvocation` runs before every
  model call with the latest prompt in `lastUserInput`; on a credential egrix
  answers `terminationBehavior: "terminate"` with an error message, so the call
  never happens.
- `PreToolUse`: answers `decision: "deny"` for a credentials file (for example
  `read_file` with `Path`, `run_command` with `CommandLine`) and
  `decision: "allow"` otherwise, which hands the call to the normal permission
  flow.
- `PostToolUse`: on a credential in `result`, answers `overwriteResult` with
  the text redacted. Antigravity documents it from App v2.38.0 and CLI v1.5.21.

Because `PreInvocation` stops every call while the last prompt holds the
credential, send a new prompt without it to continue.

## What this cannot do

- Rules find known credential shapes. A password with no recognizable shape
  goes through, unless it is in an environment file of the repository.
- The file check reads names. A command that builds the name while it runs
  (`python -c "open('.e' + 'nv')"`, a shell variable) gets past it; what it
  prints is still redacted, what it sends elsewhere is not seen.
- A hook sees only what the agent shows it. A secret that reaches the model
  some other way (a subagent, an agent without a tool-output hook) is caught
  later by `egrix scan`, not here.
- Output redaction runs after the tool. Whatever the command did with the
  credential is done, and the value may be in the transcript: rotate it.
- A blocked or redacted prompt can still land in local history depending on
  the agent. Rotate a credential you pasted, then mask it with `egrix fix`.

## Sources

Checked in December 2026:

- Claude Code hooks reference: https://code.claude.com/docs/en/hooks
- Claude Code permissions (`Read` deny rules): https://code.claude.com/docs/en/permissions
- Codex hooks: https://learn.chatgpt.com/docs/hooks
- Gemini CLI hooks reference: https://geminicli.com/docs/hooks/reference/
- GitHub Copilot CLI hooks reference: https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference
- GitHub Copilot CLI hooks tutorial: https://docs.github.com/en/copilot/tutorials/copilot-cli-hooks
- opencode plugins (V1): https://opencode.ai/docs/plugins/ and the `@opencode-ai/plugin` type definitions
- Antigravity hooks: https://antigravity.google/docs/hooks/
