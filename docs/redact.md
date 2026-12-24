# Redacting text before sharing it

`egrix redact` cleans a log, an issue body or any other snippet with the same
bundled and `~/.config/egrix/rules/*.toml` rules that `egrix scan` and
`egrix guard` use. Every recognized credential becomes `[REDACTED:<rule>]`;
the rest of the text is left byte-for-byte intact.

```sh
egrix redact < debug.log > debug.safe.log
egrix redact config-dump.txt         # or pass a file path
printf 'token=%s\n' "$GH_TOKEN" | egrix redact
```

A private key block is removed through its `END` line, not just the `BEGIN`
line. The summary of what was redacted goes to standard error, so standard
output can be piped, copied or redirected directly:

```text
$ printf 'Authorization: Bearer ghp_...\n' | egrix redact
Authorization: Bearer [REDACTED:github-token]
egrix: redacted 1 credential (github-token)
```

Exit code `0` means the text was written (whether or not anything matched);
`2` means the input could not be read. The input file is never modified.
