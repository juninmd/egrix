//! End-to-end tests for `egrix redact`.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

/// Built at run time so this file never holds something that looks like a
/// live credential.
fn token() -> String {
    format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
}

fn aws_key() -> String {
    format!("AKIA{}", "Q7RZ2MTX4KWP9VBN")
}

fn egrix(home: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_egrix"));
    command
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin.unwrap_or_default().as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn redacts_secrets_on_stdin_and_keeps_the_rest_intact() {
    let home = TempDir::new().unwrap();
    let raw = format!("GET /users\nAuthorization: Bearer {}\nstatus=ok", token());
    let out = egrix(home.path(), &["redact"], Some(&raw));
    assert_eq!(out.status.code(), Some(0));

    let text = stdout(&out);
    assert_eq!(text, "GET /users\nAuthorization: Bearer [REDACTED:github-token]\nstatus=ok");
    assert!(!text.contains(&token()));
    assert_eq!(stderr(&out), "egrix: redacted 1 credential (github-token)\n");
    assert!(!stderr(&out).contains(&token()));
}

#[test]
fn redacts_a_file_and_removes_the_whole_private_key_block() {
    let home = TempDir::new().unwrap();
    let begin = ["-----BEGIN", "RSA", "PRIVATE KEY-----"].join(" ");
    let end = ["-----END", "RSA", "PRIVATE KEY-----"].join(" ");
    let key = aws_key();
    let raw = format!("before\n{begin}\nMIIEowIBAAKCAQEAsecretbody\n{end}\nafter {key}\n");
    let file = home.path().join("dump.txt");
    fs::write(&file, &raw).unwrap();

    let out = egrix(home.path(), &["redact", file.to_str().unwrap()], None);
    assert_eq!(out.status.code(), Some(0));

    let text = stdout(&out);
    assert!(text.starts_with("before\n[REDACTED:private-key-block]\nafter [REDACTED:aws-access-key-id]\n"), "{text}");
    assert!(!text.contains("secretbody") && !text.contains(&key), "{text}");
    assert_eq!(stderr(&out), "egrix: redacted 2 credentials (aws-access-key-id, private-key-block)\n");
}

#[test]
fn clean_text_passes_through_byte_for_byte_without_a_summary() {
    let home = TempDir::new().unwrap();
    let raw = "plain text\n  with spaces\nno newline at end";
    let out = egrix(home.path(), &["redact"], Some(raw));
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), raw);
    assert_eq!(stderr(&out), "");
}

#[test]
fn user_rules_apply_to_redaction() {
    let home = TempDir::new().unwrap();
    let rules_dir = home.path().join(".config/egrix/rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(rules_dir.join("corp.toml"), "[[rules]]\nid = \"corp-token\"\npattern = \"CORP-[0-9]{8}\"\nseverity = \"high\"\n").unwrap();

    let out = egrix(home.path(), &["redact"], Some("token=CORP-12345678\n"));
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "token=[REDACTED:corp-token]\n");
    assert_eq!(stderr(&out), "egrix: redacted 1 credential (corp-token)\n");
}

#[test]
fn missing_file_fails_with_exit_two() {
    let home = TempDir::new().unwrap();
    let missing = home.path().join("does-not-exist.txt");
    let out = egrix(home.path(), &["redact", missing.to_str().unwrap()], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).starts_with("egrix: cannot read "), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
}
