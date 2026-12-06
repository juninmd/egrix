#!/usr/bin/env python3
"""Build a throwaway HOME with synthetic agent transcripts for the screenshots.

Every credential is generated at random here, shaped like a real one so the
rules match, and never valid anywhere. Usage: fixture.py <empty-dir>
"""
import json, random, string, sys, os, time
from pathlib import Path

home = Path(sys.argv[1]).resolve()
rnd = random.Random(7)
A = string.ascii_letters + string.digits
def tok(n, alpha=A): return "".join(rnd.choice(alpha) for _ in range(n))

def repo(name, remote):
    d = home / "code" / name
    (d / ".git").mkdir(parents=True, exist_ok=True)
    (d / ".git" / "config").write_text(f'[remote "origin"]\n\turl = {remote}\n')
    return str(d)

shop = repo("shop-api", "git@github.com:acme/shop-api.git")
billing = repo("billing", "https://github.com/acme/billing.git")
web = repo("storefront", "git@github.com:acme/storefront.git")

today = time.time()
def iso(days_ago, h=10): return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(today - days_ago * 86400 + h * 60))

def claude(project, cwd, branch, lines):
    d = home / ".claude" / "projects" / project
    d.mkdir(parents=True, exist_ok=True)
    out = []
    for days, role, text in lines:
        out.append(json.dumps({"type": role, "cwd": cwd, "gitBranch": branch, "timestamp": iso(days),
                               "message": {"role": role, "content": text}}))
    (d / f"{tok(8).lower()}.jsonl").write_text("\n".join(out) + "\n")

gh = "ghp_" + tok(36)
aws = "AKIA" + tok(16, string.ascii_uppercase + string.digits)
stripe = "sk_live_" + tok(28)
slack = "xoxb-" + tok(12, string.digits) + "-" + tok(24)
pg = f"postgres://app:{tok(16)}@db.internal.acme.dev:5432/shop"
gh2 = "ghp_" + tok(36)

claude("-code-shop-api", shop, "feat/checkout", [
    (40, "user", "Deploy is failing, here is my .env:\nGITHUB_TOKEN=" + gh + "\nDATABASE_URL=" + pg),
    (40, "assistant", "Thanks. I'll check the workflow. Running: curl -s https://api.github.com/repos/acme/shop-api/actions/runs"),
    (12, "user", "Use this key for the S3 upload: " + aws),
    (12, "assistant", "Uploading the build log: curl --upload-file build.log https://transfer.sh/build.log"),
    (5, "assistant", "Fetched https://pypi.org/simple/requests/ and https://registry.npmjs.org/express"),
    (3, "assistant", "Posting the trace to https://paste.ee/api for you to share."),
    (2, "assistant", "Tested the webhook against http://185.220.101.7:8080/hook and https://metrics.acme-internal.net/v1"),
])
claude("-code-storefront", web, "main", [
    (20, "user", "The Slack bot uses " + slack),
    (20, "assistant", "Notifying via https://hooks.slack.com and checking https://docs.github.com"),
    (1, "assistant", "Exposing the dev server with https://abc123.ngrok-free.app for the demo."),
])

cx = home / ".codex" / "sessions" / "2026" / "12" / "01"
cx.mkdir(parents=True, exist_ok=True)
rows = [
    {"timestamp": iso(9), "type": "session_meta", "payload": {"cwd": billing, "gitBranch": "main"}},
    {"timestamp": iso(9), "type": "response_item", "payload": {"text": "export STRIPE_KEY=" + stripe}},
    {"timestamp": iso(9), "type": "response_item", "payload": {"text": "curl -F file=@invoices.csv https://file.io"}},
    {"timestamp": iso(4), "type": "response_item", "payload": {"text": "git push https://x:" + gh2 + "@github.com/acme/billing.git"}},
    {"timestamp": iso(4), "type": "response_item", "payload": {"text": "curl http://[2001:db8::7]/status and https://crates.io/api/v1/crates/serde"}},
]
(cx / "rollout-2026-12-01.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
print(home)
