# Dashboard screenshots

Captured on Windows 11 (Windows Terminal via ConPTY, 120x36) from a release
build of the `homolog` integration branch, which merges PRs #4, #5, #6 and #7.

The transcripts behind them live in a throwaway `HOME` with synthetic data:

- two repositories, `shop-api` (Claude Code) and `billing` (Codex CLI);
- fake GitHub tokens and an AWS key, shaped like real credentials but generated
  for the fixture;
- destinations `transfer.sh`, `file.io`, `paste.ee`, `185.220.101.7`,
  `[2001:db8::7]` and one unknown internal host.

No real credential or real transcript is in these images, and every value is
shown through egrix's own redacted preview.

| File | Shows |
| --- | --- |
| `dashboard-summary.png` | Summary, all time: 4 open secrets, 5 flagged hosts, 2 repositories |
| `dashboard-summary-7-days.png` | Same data, 7-day period: 3 open secrets, 4 flagged hosts |
| `dashboard-secrets.png` | Secrets grouped by repository, Codex finding selected |
| `dashboard-secrets-masked.png` | After `egrix fix --yes`: masked, waiting for rotation |
| `dashboard-egress.png` | Flagged and unknown destinations, IPv6 included |
| `dashboard-transcript.png` | Read-only transcript excerpt around a sighting, redacted |
| `dashboard-help.png` | The key map |
| `dashboard-after-mask.png` | Summary after masking: "history not masked" reaches 0 |

Regenerate them with a release binary:

```sh
cargo build --release --locked
target/release/egrix   # dashboard in a terminal
```
