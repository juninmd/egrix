# Dashboard screenshots

Captured on Linux on 2026-12-30, with the version still at 0.11.0, in a 128x34 pseudo-terminal
rendered by xterm.js in headless Chromium. `capture/` holds everything that made
them, so they can be regenerated whenever the dashboard changes:

```sh
docs/screenshots/capture/capture.sh   # needs cargo, python3, node, ffmpeg, Playwright, JetBrains Mono
```

The transcripts behind them live in a throwaway `HOME` built by
`capture/fixture.py`, with synthetic data only:

- three repositories: `shop-api` and `storefront` (Claude Code) and `billing`
  (Codex CLI);
- fake GitHub, AWS, Stripe and Slack tokens and a Postgres URL, generated at
  random for the fixture and shaped like real ones so the rules match;
- destinations `transfer.sh`, `file.io`, `paste.ee`, an ngrok tunnel,
  `185.220.101.7`, `[2001:db8::7]` and two unknown hosts.

No real credential or real transcript is in these images, and every value is
shown through egrix's own redacted preview.

| File | Shows |
| --- | --- |
| `tour.gif` | Summary, a repository's secrets, a transcript, Egress, the period switch |
| `filter.gif` | Filtering the secrets and switching the grouping |
| `resolve.gif` | Opening the provider's page, rotating and masking one credential, then the Summary |
| `linkedin-showcase.gif` | 1200x900 (4:3) LinkedIn post showcase built from the real screenshots (`python3 docs/screenshots/capture/linkedin.py`, needs Pillow) |
| `dashboard-summary.png` | Summary, all time: 6 open secrets, 6 flagged hosts, 3 repositories |
| `dashboard-summary-7-days.png` | Same data, 7-day period |
| `dashboard-secrets.png` | Secrets grouped by repository, with the detail pane |
| `dashboard-rotate.png` | `o`: the page where the provider replaces the credential (no browser in the capture) |
| `dashboard-secrets-filter.png` | Secrets filtered by `token` |
| `dashboard-transcript.png` | Read-only transcript excerpt around a sighting, redacted |
| `dashboard-egress.png` | Flagged, unknown and allowed destinations, IPv6 included |
| `dashboard-help.png` | The key map |
| `dashboard-secrets-resolved.png` | A credential rotated and masked: resolved |
| `dashboard-after-resolve.png` | Summary after resolving it: 5 open secrets |
| `html-report.png` | `egrix scan --html`, opened from disk |
| `redact.png` | `egrix redact` cleaning two commands before they are shared |
