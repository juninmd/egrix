//! Masking a secret inside the transcript files, and undoing it.
//!
//! Each masked value becomes `[REDACTED:<id>]`. The marker is what makes undo
//! safe on a transcript that kept growing: undo puts the original text back
//! where the marker is and touches nothing else, instead of restoring a whole
//! file from a stale copy.
//!
//! A backup is a whole transcript, so it can hold other secrets too. Masking a
//! secret also takes its value out of the backups kept for the others, and
//! `forget` deletes the backups of resolved secrets, so a cleanup does not
//! leave a second copy of the values behind.

use crate::model::Secret;
use crate::paths::Paths;
use crate::policy::Policies;
use crate::rules::{self, RuleSet};
use crate::state::{self, Edit, Masked, State};
use crate::text::blank_separators;
use anyhow::{anyhow, bail, Context, Result};
use std::ops::Range;
use std::path::{Path, PathBuf};

pub fn marker(id: &str) -> String {
    format!("[REDACTED:{}]", &id[..id.len().min(8)])
}

/// Mask `secret` in every file that holds it. Returns how many files changed.
/// A file that cannot be written does not discard the edits already made: they
/// are recorded in `state` and the first error is returned afterwards.
pub fn mask(paths: &Paths, policies: &Policies, state: &mut State, secret: &Secret) -> Result<usize> {
    let Some(value) = secret.value.as_deref() else { bail!("{} is already masked", secret.rule) };
    let mut edits = state.masked.get(&secret.id).map(|m| m.edits.clone()).unwrap_or_default();
    let (mut changed, mut failure) = (0, None);

    for file in &secret.files {
        let content = match read(file) {
            Ok(content) => content,
            Err(e) => {
                failure.get_or_insert(e);
                continue;
            }
        };
        let (masked, count) = replace(&content, value, &marker(&secret.id));
        if count == 0 {
            continue;
        }
        let pending = if edits.iter().any(|e| &e.file == file) {
            None
        } else {
            match backup(paths, secret, file, edits.len()) {
                Ok(edit) => Some(edit),
                Err(e) => {
                    failure.get_or_insert(e);
                    continue;
                }
            }
        };
        match write(file, &masked) {
            Ok(()) => {
                if let Some(edit) = pending {
                    edits.push(edit);
                }
                changed += 1;
            }
            Err(e) => {
                if let Some(edit) = pending {
                    let _ = std::fs::remove_file(&edit.backup);
                }
                failure.get_or_insert(e);
            }
        }
    }
    if changed > 0 {
        state.masked.insert(
            secret.id.clone(),
            Masked {
                rule: secret.rule.clone(),
                severity: secret.severity,
                preview: secret.preview.clone(),
                location: secret.location.clone(),
                last_seen: Some(secret.last_seen),
                edits,
                forgotten: false,
            },
        );
        if let Err(e) = scrub_backups(policies, state, &secret.id, value) {
            failure.get_or_insert(e);
        }
    }
    match failure {
        Some(error) => Err(error).context("some files could not be masked; the edits that succeeded are recorded"),
        None => Ok(changed),
    }
}

/// Take `value` out of the backups kept for the other masked secrets. Each
/// backup must still yield its own secret afterwards, or undo would break; a
/// backup where that is not so is left as it is.
fn scrub_backups(policies: &Policies, state: &State, id: &str, value: &str) -> Result<()> {
    let marker = marker(id);
    let mut failure = None;
    for (other, record) in state.masked.iter().filter(|(other, r)| other.as_str() != id && !r.forgotten) {
        let rules = policies.rules(record.location.repo.as_ref());
        for edit in &record.edits {
            let Ok(content) = read(&edit.backup) else { continue };
            let (scrubbed, count) = replace(&content, value, &marker);
            if count == 0 || originals(&rules, &scrubbed, other, 0).is_empty() {
                continue;
            }
            if let Err(e) = write(&edit.backup, &scrubbed) {
                failure.get_or_insert(e);
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

/// Whether a secret is masked with its backups still on disk.
pub fn has_backup(state: &State, id: &str) -> bool {
    state.masked.get(id).is_some_and(|r| !r.forgotten && r.edits.iter().any(|e| e.backup.exists()))
}

/// Delete the backups of these masked secrets. Their record stays, so they
/// are still listed as masked, but undo is no longer possible. Returns how
/// many files were deleted.
pub fn forget(state: &mut State, ids: &[String]) -> Result<usize> {
    let mut deleted = 0;
    let mut failure = None;
    for id in ids {
        let Some(record) = state.masked.get_mut(id) else { continue };
        let mut left = false;
        for edit in &record.edits {
            match std::fs::remove_file(&edit.backup) {
                Ok(()) => deleted += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    left = true;
                    failure.get_or_insert(anyhow!(e).context(format!("cannot delete {}", edit.backup.display())));
                }
            }
        }
        if let Some(dir) = record.edits.first().and_then(|e| e.backup.parent()) {
            let _ = std::fs::remove_dir(dir);
        }
        record.forgotten = !left;
    }
    failure.map_or(Ok(deleted), Err)
}

/// Copy a transcript aside before it is rewritten.
fn backup(paths: &Paths, secret: &Secret, file: &Path, index: usize) -> Result<Edit> {
    let backup_dir = paths.backup_dir().join(&secret.id);
    std::fs::create_dir_all(&backup_dir).with_context(|| format!("cannot create {}", backup_dir.display()))?;
    state::private(&backup_dir);
    let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let backup = backup_dir.join(format!("{index}-{name}"));
    std::fs::copy(file, &backup).with_context(|| format!("cannot back up {}", file.display()))?;
    state::private(&backup);
    Ok(Edit { file: file.to_path_buf(), backup })
}

/// Put a masked secret back. Returns how many files were restored. On an error
/// the record is kept, so a retry can finish the files that were not restored.
pub fn unmask(policies: &Policies, state: &mut State, id: &str) -> Result<usize> {
    let Some(record) = state.masked.get(id) else { bail!("nothing masked with id {id}") };
    if record.forgotten {
        bail!("the backup of {} was deleted with `egrix fix --forget`, so the value cannot be put back", &id[..id.len().min(8)]);
    }
    let rules = policies.rules(record.location.repo.as_ref());
    let marker = marker(id);
    let (mut restored, mut failure) = (0, None);
    for edit in &record.edits {
        let backup = match read(&edit.backup) {
            Ok(backup) => backup,
            Err(e) => {
                failure.get_or_insert(e);
                continue;
            }
        };
        let current = match read(&edit.file) {
            Ok(current) => current,
            Err(e) => {
                failure.get_or_insert(e);
                continue;
            }
        };
        let markers = current.matches(&marker).count();
        if markers == 0 {
            continue;
        }
        // The marker is still in the file, so the record must stay until the
        // original text is back. Dropping it here would leave `[REDACTED:…]` in
        // the transcript for good, with the backup deleted.
        let originals = originals(&rules, &backup, id, markers);
        let Some(last) = originals.last() else {
            failure.get_or_insert(anyhow!("{}: the backup no longer contains the secret, so it cannot be restored", edit.file.display()));
            continue;
        };
        // The text behind each marker can differ: one key read twice, once with
        // line numbers. Transcripts only grow, so the order still matches.
        let mut pieces = current.split(&marker);
        let mut text = pieces.next().unwrap_or_default().to_string();
        for (i, piece) in pieces.enumerate() {
            text.push_str(originals.get(i).unwrap_or(last));
            text.push_str(piece);
        }
        match write(&edit.file, &text) {
            Ok(()) => restored += 1,
            Err(e) => {
                failure.get_or_insert(e);
            }
        }
    }
    if let Some(error) = failure {
        return Err(error).context("some files could not be restored; the record is kept so you can retry");
    }
    let record = state.masked.remove(id).expect("checked above");
    for edit in &record.edits {
        let _ = std::fs::remove_file(&edit.backup);
    }
    if let Some(dir) = record.edits.first().and_then(|e| e.backup.parent()) {
        let _ = std::fs::remove_dir(dir);
    }
    Ok(restored)
}

/// The exact texts that `markers` markers replaced, in order, recovered from
/// the backup.
fn originals<'a>(rules: &RuleSet, backup: &'a str, id: &str, markers: usize) -> Vec<&'a str> {
    let recorded =
        |line: &'a str| rules.find_recorded(line).into_iter().find(|h| rules::fingerprint(&rules.rule(h.rule).id, h.value) == id);
    let Some(value) = backup.lines().find_map(recorded).map(|hit| hit.value) else { return Vec::new() };
    let mut spans = occurrences(backup, value);
    if rules::is_pem_header(value) && spans.len() < markers {
        // Versions up to 0.6 masked every key with the same header as one secret.
        let all: Vec<_> = backup.match_indices(value).map(|(start, _)| start..rules::span_end(backup, start, value)).collect();
        if all.len() == markers {
            spans = all;
        }
    }
    if spans.is_empty() {
        return vec![value];
    }
    spans.into_iter().map(|span| &backup[span]).collect()
}

/// Where `value` stands on its own. A value glued to identifier characters is
/// left alone, so masking a short secret cannot mangle an unrelated word that
/// happens to contain it.
fn occurrences(content: &str, value: &str) -> Vec<Range<usize>> {
    if value.is_empty() {
        return Vec::new();
    }
    if rules::is_pem_header(value) {
        return key_occurrences(content, value);
    }
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    // In a transcript the character before a value is often the `n` of an
    // escaped line break, which is not part of a word.
    let view = blank_separators(content);
    content
        .match_indices(value)
        .map(|(start, _)| start..start + value.len())
        .filter(|r| {
            view[..r.start].chars().next_back().is_none_or(|c| !is_ident(c)) && view[r.end..].chars().next().is_none_or(|c| !is_ident(c))
        })
        .collect()
}

/// The same for a private key: every copy of that key, however it was printed,
/// and no other key that shares its header.
fn key_occurrences(content: &str, value: &str) -> Vec<Range<usize>> {
    let header = &value[..value.find("KEY").and_then(|at| value[at..].find("-----").map(|n| at + n + 5)).unwrap_or(value.len())];
    let wanted = rules::identity(value);
    content
        .match_indices(header)
        .filter(|(start, _)| {
            let line = content[*start..].lines().next().unwrap_or_default();
            rules::identity(&line[..rules::span_end(line, 0, header)]) == wanted
        })
        .map(|(start, _)| start..rules::span_end(content, start, header))
        .collect()
}

/// Replace every occurrence of `value`; returns how many there were.
fn replace(content: &str, value: &str, marker: &str) -> (String, usize) {
    let spans = occurrences(content, value);
    let mut out = String::with_capacity(content.len());
    let mut cursor = 0;
    for span in &spans {
        out.push_str(&content[cursor..span.start]);
        out.push_str(marker);
        cursor = span.end;
    }
    out.push_str(&content[cursor..]);
    (out, spans.len())
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))
}

/// Write through a sibling temp file and rename, so a crash never leaves a
/// half-written transcript. Keeps the original permissions.
fn write(path: &Path, content: &str) -> Result<()> {
    let mut tmp: PathBuf = path.to_path_buf();
    tmp.set_extension(format!("{}egrix-tmp", path.extension().map(|e| format!("{}.", e.to_string_lossy())).unwrap_or_default()));
    std::fs::write(&tmp, content).with_context(|| format!("cannot write {}", tmp.display()))?;
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }
    std::fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Agent, Location, Secret, Severity};
    use std::collections::BTreeSet;

    #[test]
    fn replaces_only_standalone_occurrences() {
        let (out, n) = replace("key=s3cretvalue and fn s3cretvalueHandler()", "s3cretvalue", "[X]");
        assert_eq!((out.as_str(), n), ("key=[X] and fn s3cretvalueHandler()", 1));
    }

    #[test]
    fn replaces_a_value_that_follows_an_escaped_line_break() {
        let (out, n) = replace(r#"{"o":"a s3cretvalue\ns3cretvalue\tx"}"#, "s3cretvalue", "[X]");
        assert_eq!((out.as_str(), n), (r#"{"o":"a [X]\n[X]\tx"}"#, 2));
    }

    #[test]
    fn unmask_keeps_the_record_when_a_transcript_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("blocked.jsonl");
        let backup = dir.path().join("backup.jsonl");
        let value = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let id = rules::fingerprint("aws-access-key-id", &value);
        // A directory where the transcript path should be makes reading fail.
        std::fs::create_dir(&file).unwrap();
        std::fs::write(&backup, format!("key {value}\n")).unwrap();
        let mut state = State::default();
        state.masked.insert(
            id.clone(),
            state::Masked {
                rule: "aws-access-key-id".into(),
                severity: Severity::High,
                preview: rules::preview(&value),
                location: Location { agent: Agent::Claude, file: file.clone(), line: 1, repo: None, branch: None, day: 0 },
                last_seen: None,
                edits: vec![state::Edit { file, backup: backup.clone() }],
                forgotten: false,
            },
        );

        assert!(unmask(&Policies::bundled(), &mut state, &id).is_err(), "a file that cannot be read must fail the undo");
        assert!(state.masked.contains_key(&id), "the record is kept so a retry can finish");
        assert!(backup.exists(), "the only copy of the original value is not deleted");
    }

    #[test]
    fn undo_keeps_the_record_when_the_original_cannot_be_recovered() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.jsonl");
        let backup = dir.path().join("backup.jsonl");
        let id = "0123456789abcdef";
        std::fs::write(&file, format!("token {}\n", marker(id))).unwrap();
        // The backup no longer holds a secret the rules find, e.g. the rule was removed.
        std::fs::write(&backup, "nothing secret here\n").unwrap();
        let mut state = State::default();
        state.masked.insert(
            id.to_string(),
            state::Masked {
                rule: "test-token".into(),
                severity: Severity::High,
                preview: "****".into(),
                location: Location { agent: Agent::Claude, file: file.clone(), line: 1, repo: None, branch: None, day: 0 },
                last_seen: None,
                edits: vec![state::Edit { file: file.clone(), backup }],
                forgotten: false,
            },
        );

        assert!(unmask(&Policies::bundled(), &mut state, id).is_err());
        assert!(state.masked.contains_key(id), "the record is kept so a retry can finish");
        assert!(read(&file).unwrap().contains(&marker(id)), "the marker is not removed without the original");
    }

    #[test]
    fn an_empty_value_is_never_replaced() {
        assert_eq!(replace("abc", "", "[X]"), ("abc".to_string(), 0));
    }

    #[test]
    fn private_key_is_masked_through_the_footer() {
        let text = "a -----BEGIN RSA PRIVATE KEY-----\\nMIIEow\\n-----END RSA PRIVATE KEY----- b";
        let value = &text[2..text.len() - 2];
        assert_eq!(RuleSet::bundled().find(text)[0].value, value);
        assert_eq!(replace(text, value, "[X]"), ("a [X] b".to_string(), 1));
    }

    /// Records written up to 0.6 hold one id for every key with the same header.
    #[test]
    fn keys_masked_as_one_secret_come_back_in_order() {
        let rules = RuleSet::bundled();
        let kind = "RSA PRIVATE KEY";
        let header = &format!("-----BEGIN {kind}-----");
        let key = |body: &str| format!("{header}\\n{}\\n-----END {kind}-----", body.repeat(16));
        let (first, second) = (key("Aa1b"), key("Zz9y"));
        let backup = format!("{{\"a\":\"{first}\"}}\n{{\"b\":\"{second}\"}}\n");
        let id = rules::fingerprint("private-key-block", header);
        assert_eq!(originals(&rules, &backup, &id, 2), [first, second]);
    }

    #[test]
    fn original_text_is_recovered_from_a_backup() {
        let rules = RuleSet::bundled();
        let backup = "line one\nkey AKIAIOSFODNN7EXAMPLE end\n";
        let id = rules::fingerprint("aws-access-key-id", "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(originals(&rules, backup, &id, 1), ["AKIAIOSFODNN7EXAMPLE"]);
        assert!(originals(&rules, backup, "0000000000000000", 1).is_empty());
    }

    #[test]
    fn a_file_that_cannot_be_read_keeps_the_other_edits_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths { home: dir.path().to_path_buf(), config: dir.path().join("config"), data: dir.path().join("data") };
        let good = dir.path().join("a.jsonl");
        let missing = dir.path().join("missing.jsonl");
        let value = "abcdefghij1234567890";
        std::fs::write(&good, format!("token {value}\n")).unwrap();
        let files = BTreeSet::from([good.clone(), missing]);
        let secret = Secret {
            id: "0123456789abcdef".into(),
            rule: "test-token".into(),
            severity: Severity::High,
            preview: rules::preview(value),
            value: Some(value.into()),
            location: Location { agent: Agent::Claude, file: good.clone(), line: 1, repo: None, branch: None, day: 0 },
            last_seen: 0,
            files,
            occurrences: 1,
            new: false,
            progress: Default::default(),
            check: None,
        };
        let mut state = State::default();

        let error = mask(&paths, &Policies::bundled(), &mut state, &secret).unwrap_err();
        assert!(format!("{error:#}").contains("missing.jsonl"), "{error:#}");
        assert!(state.masked.contains_key(&secret.id), "the successful edit must be recorded");
        assert!(!read(&good).unwrap().contains(value));
        assert!(state.masked[&secret.id].edits.iter().any(|e| e.file == good));
    }
}
