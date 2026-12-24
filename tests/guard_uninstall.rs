//! End-to-end runs of `egrix guard <agent> --uninstall`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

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

#[test]
fn uninstall_restores_claudes_user_config_and_keeps_a_backup() {
    let home = tempfile::tempdir().unwrap();
    let settings = home.path().join(".claude/settings.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let mine = r#"{
  "theme": "dark",
  "hooks": {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "my-linter"}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "notify"}]}]
  },
  "permissions": {"deny": ["Read(secrets.txt)"]}
}"#;
    fs::write(&settings, mine).unwrap();

    assert_eq!(egrix(home.path(), &["guard", "claude", "--install", "--yes"]).status.code(), Some(0));
    let installed: serde_json::Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
    assert!(installed["hooks"]["PostToolUse"].to_string().contains("egrix guard claude"));
    assert!(installed["permissions"]["deny"].to_string().contains("Read(.env)"));

    let refused = egrix(home.path(), &["guard", "claude", "--uninstall"]);
    assert_eq!(refused.status.code(), Some(2), "no terminal and no --yes");
    assert!(fs::read_to_string(&settings).unwrap().contains("egrix guard claude"));

    let out = egrix(home.path(), &["guard", "claude", "--uninstall", "--yes"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout(&out).contains("Guard off for claude"), "{}", stdout(&out));

    let removed: serde_json::Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(removed, serde_json::from_str::<serde_json::Value>(mine).unwrap());
    let backup = fs::read_to_string(home.path().join(".claude/settings.json.egrix-bak")).unwrap();
    assert!(backup.contains("egrix guard claude"), "backup holds the file as it was");
    assert!(stdout(&egrix(home.path(), &["guard", "--status"])).contains("claude       off"));

    let again = egrix(home.path(), &["guard", "claude", "--uninstall", "--yes"]);
    assert_eq!(again.status.code(), Some(0));
    assert!(stdout(&again).contains("nothing to remove"), "{}", stdout(&again));
}

#[test]
fn uninstall_deletes_owned_plugin_files() {
    let home = tempfile::tempdir().unwrap();
    let plugin = home.path().join(".config/opencode/plugins/egrix-guard.js");
    for agent in ["copilot", "opencode"] {
        assert_eq!(egrix(home.path(), &["guard", agent, "--install", "--yes"]).status.code(), Some(0));
    }
    assert!(plugin.exists());

    let status = stdout(&egrix(home.path(), &["guard", "--status"]));
    assert!(status.contains("copilot      on") && status.contains("opencode     on"), "{status}");

    assert_eq!(egrix(home.path(), &["guard", "copilot", "--uninstall", "--yes"]).status.code(), Some(0));
    assert_eq!(egrix(home.path(), &["guard", "opencode", "--uninstall", "--yes"]).status.code(), Some(0));
    assert!(!home.path().join(".copilot/hooks/egrix.json").exists());
    assert!(!plugin.exists());
    assert!(home.path().join(".copilot/hooks/egrix.json.egrix-bak").exists());
    assert!(home.path().join(".config/opencode/plugins/egrix-guard.js.egrix-bak").exists());

    let status = stdout(&egrix(home.path(), &["guard", "--status"]));
    assert!(status.contains("copilot      off") && status.contains("opencode     off"), "{status}");
}

#[test]
fn uninstall_keeps_other_agents_and_refuses_broken_json() {
    let home = tempfile::tempdir().unwrap();
    let gemini = home.path().join(".gemini/settings.json");
    fs::create_dir_all(gemini.parent().unwrap()).unwrap();
    let mine = r#"{"theme":"Dracula","hooks":{"BeforeTool":[{"hooks":[{"name":"mine","type":"command","command":"my-tool"}]}]}}"#;
    fs::write(&gemini, mine).unwrap();
    assert_eq!(egrix(home.path(), &["guard", "gemini", "--install", "--yes"]).status.code(), Some(0));
    assert_eq!(egrix(home.path(), &["guard", "gemini", "--uninstall", "--yes"]).status.code(), Some(0));
    let left: serde_json::Value = serde_json::from_str(&fs::read_to_string(&gemini).unwrap()).unwrap();
    assert_eq!(left, serde_json::from_str::<serde_json::Value>(mine).unwrap());

    let awkward = home.path().join(".codex/hooks.json");
    fs::create_dir_all(awkward.parent().unwrap()).unwrap();
    fs::write(&awkward, "{ broken").unwrap();
    let out = egrix(home.path(), &["guard", "codex", "--uninstall", "--yes"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&awkward).unwrap(), "{ broken");

    let misuse = egrix(home.path(), &["guard", "codex", "--yes"]);
    assert_eq!(misuse.status.code(), Some(2), "--yes only goes with --install or --uninstall");
}
