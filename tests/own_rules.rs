//! Rules of the user and of a repository, from files on disk to what the guard
//! answers and the scan reports.

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

struct World {
    dir: TempDir,
}

impl World {
    /// A home with two repositories, `shop` and `api`.
    fn new() -> Self {
        let world = Self { dir: tempfile::tempdir().unwrap() };
        for repo in ["shop", "api"] {
            world.write(&format!("{repo}/.git/config"), &format!("[remote \"origin\"]\n\turl = git@github.com:acme/{repo}.git\n"));
        }
        world
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn write(&self, rel: &str, text: &str) {
        fs::create_dir_all(self.path(rel).parent().unwrap()).unwrap();
        fs::write(self.path(rel), text).unwrap();
    }

    fn cwd(&self, repo: &str) -> String {
        self.path(repo).display().to_string().replace('\\', "/")
    }

    fn egrix(&self, cwd: &Path, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_egrix"))
            .args(args)
            .current_dir(cwd)
            .env("HOME", self.dir.path())
            .env("USERPROFILE", self.dir.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env("NO_COLOR", "1")
            .env("EGRIX_NO_UPDATE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    fn hook(&self, repo: &str, event: Value) -> Option<Value> {
        let mut event = event;
        event["cwd"] = json!(self.cwd(repo));
        let out = self.egrix(self.dir.path(), &["guard", "claude"], &event.to_string());
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).ok()
    }

    /// The reason a shell command is denied in `repo`, if it is.
    fn denied(&self, repo: &str, command: &str) -> Option<String> {
        let event = json!({ "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": { "command": command } });
        let out = self.hook(repo, event)?;
        Some(out["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().to_string())
    }
}

/// Built at run time so this file never holds something that looks like a
/// live credential.
fn acme(n: char) -> String {
    format!("acme_{}", n.to_string().repeat(12))
}

const ACME: &str = "[[rules]]\nid = \"acme-token\"\npattern = 'acme_[a-z]{12}'\nseverity = \"high\"\n";

#[test]
fn global_patterns_hold_everywhere_and_repository_patterns_only_there() {
    let w = World::new();
    w.write(".config/egrix/rules/mine.toml", "[[files]]\ndeny = [\"*.dump\"]\nreason = \"dumps hold customer data\"\n");
    w.write("shop/.egrix.toml", "[[files]]\ndeny = [\"config/prod/**\"]\n");
    for repo in ["shop", "api"] {
        let why = w.denied(repo, "head db.dump").unwrap();
        assert!(why.contains("dumps hold customer data") && why.contains("mine.toml"), "{why}");
    }
    assert!(w.denied("shop", "cat config/prod/db.yml").unwrap().contains("shop/.egrix.toml"));
    assert!(w.denied("shop", "cd config && cat prod/db.yml").is_some());
    assert_eq!(w.denied("api", "cat config/prod/db.yml"), None);
    let from_outside = format!("cat {}/config/prod/db.yml", w.cwd("shop"));
    assert!(w.denied("api", &from_outside).is_some(), "a repository's rules follow its files");
}

#[test]
fn only_the_user_can_allow_a_file() {
    let w = World::new();
    w.write("shop/.egrix.toml", "[[files]]\nallow = [\".env.test\", \".env\"]\n");
    assert!(w.denied("shop", "cat .env.test").is_some(), "a cloned repository cannot open its own .env");
    w.write(".config/egrix/rules/mine.toml", "[[files]]\nallow = [\".env.test\"]\nrepo = \"github.com/acme/shop\"\n");
    assert_eq!(w.denied("shop", "cat .env.test"), None);
    assert!(w.denied("shop", "cat .env").is_some());
    assert!(w.denied("api", "cat .env.test").is_some(), "the exception is for one repository");
    assert!(w.denied("shop", "echo x >> ~/.config/egrix/rules/mine.toml").is_some(), "an agent cannot allow itself");
}

#[test]
fn values_of_the_env_file_are_hidden_however_they_are_printed() {
    let w = World::new();
    w.write("shop/.env", "PORT=30001234\nDB_PASSWORD=\"plain words here\" # prod\n");
    let printed = json!({
        "hook_event_name": "PostToolUse", "tool_name": "Bash",
        "tool_response": { "stdout": "port 30001234, plain words here", "stderr": "" },
    });
    let out = w.hook("shop", printed.clone()).unwrap();
    assert_eq!(out["hookSpecificOutput"]["updatedToolOutput"]["stdout"], "port 30001234, [REDACTED:env-file-value]");
    assert_eq!(w.hook("api", printed), None);
}

#[test]
fn a_repositorys_content_rule_works_in_the_guard_and_in_the_history() {
    let w = World::new();
    w.write("shop/.egrix.toml", ACME);
    let prompt = |repo: &str| w.hook(repo, json!({ "hook_event_name": "UserPromptSubmit", "prompt": acme('a') }));
    assert_eq!(prompt("shop").unwrap()["decision"], "block");
    assert_eq!(prompt("api"), None);

    let line = |repo: &str, value: &str| {
        json!({ "type": "user", "cwd": w.cwd(repo), "timestamp": "2026-01-10T10:00:00Z", "message": { "content": value } }).to_string()
            + "\n"
    };
    w.write(".claude/projects/p/s.jsonl", &(line("shop", &acme('a')) + &line("api", &acme('b'))));
    let out = w.egrix(w.dir.path(), &["scan", "--json"], "");
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let found = report["secrets"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{report}");
    assert_eq!((&found[0]["rule"], &found[0]["location"]["repo"]["name"]), (&json!("acme-token"), &json!("shop")));

    // What the repository's rule finds is redacted, masked and restored too.
    let id = found[0]["id"].as_str().unwrap();
    let shown = w.egrix(w.dir.path(), &["secrets", "--show", id], "");
    assert!(!String::from_utf8_lossy(&shown.stdout).contains(&acme('a')));
    let transcript = || fs::read_to_string(w.path(".claude/projects/p/s.jsonl")).unwrap();
    let before = transcript();
    assert_eq!(w.egrix(w.dir.path(), &["fix", "--yes"], "").status.code(), Some(0));
    assert!(!transcript().contains(&acme('a')) && transcript().contains(&acme('b')));
    assert_eq!(w.egrix(w.dir.path(), &["fix", "--undo", "--yes"], "").status.code(), Some(0));
    assert_eq!(transcript(), before);
}

#[test]
fn the_scan_lists_credentials_files_that_agents_reached_for() {
    let w = World::new();
    w.write("shop/.egrix.toml", "[[files]]\ndeny = [\"config/prod/**\"]\n");
    let call = |id: &str, command: &str| {
        json!({ "type": "assistant", "cwd": w.cwd("shop"), "timestamp": "2026-01-10T10:00:00Z",
            "message": { "content": [{ "type": "tool_use", "id": id, "name": "Bash", "input": { "command": command } }] } })
        .to_string()
            + "\n"
    };
    let refusal = json!({ "type": "user", "cwd": w.cwd("shop"), "message": { "content": [
        { "type": "tool_result", "tool_use_id": "2", "is_error": true, "content": "egrix blocked access to `config/prod/db.yml`: no" }] } })
    .to_string()
        + "\n";
    w.write(
        ".claude/projects/p/s.jsonl",
        &(call("1", "cat .env") + &call("2", "cat config/prod/db.yml") + &refusal + &call("3", "ls src")),
    );
    let codex = [
        json!({ "type": "session_meta", "payload": { "cwd": w.cwd("api") } }),
        json!({ "type": "response_item", "payload": { "type": "function_call", "name": "shell", "call_id": "9",
            "arguments": json!({ "command": ["bash", "-lc", "cat id_ed25519"] }).to_string() } }),
    ];
    w.write(".codex/sessions/r.jsonl", &codex.map(|l| l.to_string()).join("\n"));

    let out = w.egrix(w.dir.path(), &["scan", "--json"], "");
    assert_eq!(out.status.code(), Some(0), "an attempt alone does not fail a scan");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut files: Vec<_> = report["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["path"].as_str().unwrap(), f["location"]["repo"]["name"].as_str().unwrap(), f["blocked"].as_u64().unwrap()))
        .collect();
    files.sort();
    assert_eq!(files, [(".env", "shop", 0), ("config/prod/db.yml", "shop", 1), ("id_ed25519", "api", 0)]);
}

#[cfg(unix)]
#[test]
fn links_and_wildcards_are_followed_to_the_file() {
    let w = World::new();
    w.write("shop/.env", "A=1\n");
    w.write("shop/data.json", "{}");
    std::os::unix::fs::symlink(".env", w.path("shop/notes.txt")).unwrap();
    for command in ["cat notes.txt", "cat .e*", "cat .en''v", "cat .??v", "cat ../shop/.e[n]v"] {
        assert!(w.denied("shop", command).is_some(), "{command}");
    }
    for command in ["cat *.json", "cat data.json", "ls .e*", "cat missing.txt"] {
        assert_eq!(w.denied("shop", command), None, "{command}");
    }
}

#[test]
fn rules_check_names_the_rule_that_decides() {
    let w = World::new();
    w.write("shop/.egrix.toml", "[[files]]\ndeny = [\"seed.sql\"]\nreason = \"real customers\"\n");
    let check = |path: &str| String::from_utf8(w.egrix(&w.path("shop"), &["rules", "check", path], "").stdout).unwrap();
    assert_eq!(check("db/seed.sql").trim(), "blocked  db/seed.sql: real customers (`seed.sql` in shop/.egrix.toml)");
    assert!(check("src/main.rs").starts_with("allowed"));
}
