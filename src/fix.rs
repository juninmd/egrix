//! Masking a secret inside the transcript files, and undoing it.
//!
//! Each masked value becomes `[REDACTED:<id>]`. The marker is what makes undo
//! safe on a transcript that kept growing: undo puts the original text back
//! where the marker is and touches nothing else, instead of restoring a whole
//! file from a stale copy.

use crate::model::Secret;
use crate::paths::Paths;
use crate::rules::{self, RuleSet};
use crate::state::{self, Edit, Masked, State};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub fn marker(id: &str) -> String {
    format!("[REDACTED:{}]", &id[..id.len().min(8)])
}

/// Mask `secret` in every file that holds it. Returns how many files changed.
pub fn mask(paths: &Paths, state: &mut State, secret: &Secret) -> Result<usize> {
    let Some(value) = secret.value.as_deref() else { bail!("{} is already masked", secret.rule) };
    let backup_dir = paths.backup_dir().join(&secret.id);
    let mut edits = state.masked.get(&secret.id).map(|m| m.edits.clone()).unwrap_or_default();
    let mut changed = 0;

    for file in &secret.files {
        let content = read(file)?;
        let (masked, count) = replace(&content, value, &marker(&secret.id));
        if count == 0 {
            continue;
        }
        if !edits.iter().any(|e| &e.file == file) {
            std::fs::create_dir_all(&backup_dir).with_context(|| format!("cannot create {}", backup_dir.display()))?;
            state::private(&backup_dir);
            let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let backup = backup_dir.join(format!("{}-{name}", edits.len()));
            std::fs::copy(file, &backup).with_context(|| format!("cannot back up {}", file.display()))?;
            state::private(&backup);
            edits.push(Edit { file: file.clone(), backup });
        }
        write(file, &masked)?;
        changed += 1;
    }
    if changed > 0 {
        state.masked.insert(
            secret.id.clone(),
            Masked {
                rule: secret.rule.clone(),
                severity: secret.severity,
                preview: secret.preview.clone(),
                location: secret.location.clone(),
                edits,
            },
        );
    }
    Ok(changed)
}

/// Put a masked secret back. Returns how many files were restored.
pub fn unmask(rules: &RuleSet, state: &mut State, id: &str) -> Result<usize> {
    let Some(record) = state.masked.get(id) else { bail!("nothing masked with id {id}") };
    let marker = marker(id);
    let mut restored = 0;
    for edit in &record.edits {
        let backup = read(&edit.backup).with_context(|| "the backup is gone, so the original text cannot be restored")?;
        let Some(original) = original_text(rules, &backup, id) else { continue };
        let Ok(current) = read(&edit.file) else { continue };
        if current.contains(&marker) {
            write(&edit.file, &current.replace(&marker, original))?;
            restored += 1;
        }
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

/// The exact text the marker replaced, recovered from the backup.
fn original_text<'a>(rules: &RuleSet, backup: &'a str, id: &str) -> Option<&'a str> {
    for line in backup.lines() {
        for hit in rules.find(line) {
            if rules::fingerprint(&rules.rule(hit.rule).id, hit.value) == id {
                let start = hit.value.as_ptr() as usize - backup.as_ptr() as usize;
                return Some(&backup[start..rules::span_end(backup, start, hit.value)]);
            }
        }
    }
    None
}

/// Replace every occurrence of `value` that stands on its own. A value glued to
/// identifier characters is left alone, so masking a short secret cannot mangle
/// an unrelated word that happens to contain it.
fn replace(content: &str, value: &str, marker: &str) -> (String, usize) {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = String::with_capacity(content.len());
    let (mut cursor, mut count) = (0, 0);
    while let Some(found) = content[cursor..].find(value) {
        let start = cursor + found;
        let end = rules::span_end(content, start, value);
        let standalone = rules::is_pem_header(value)
            || (content[..start].chars().next_back().is_none_or(|c| !is_ident(c))
                && content[end..].chars().next().is_none_or(|c| !is_ident(c)));
        out.push_str(&content[cursor..start]);
        if standalone {
            out.push_str(marker);
            count += 1;
        } else {
            out.push_str(&content[start..end]);
        }
        cursor = end;
    }
    out.push_str(&content[cursor..]);
    (out, count)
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

    #[test]
    fn replaces_only_standalone_occurrences() {
        let (out, n) = replace("key=s3cretvalue and fn s3cretvalueHandler()", "s3cretvalue", "[X]");
        assert_eq!((out.as_str(), n), ("key=[X] and fn s3cretvalueHandler()", 1));
    }

    #[test]
    fn private_key_is_masked_through_the_footer() {
        let text = "a -----BEGIN RSA PRIVATE KEY-----\\nMIIEow\\n-----END RSA PRIVATE KEY----- b";
        let (out, n) = replace(text, "-----BEGIN RSA PRIVATE KEY-----", "[X]");
        assert_eq!((out.as_str(), n), ("a [X] b", 1));
    }

    #[test]
    fn original_text_is_recovered_from_a_backup() {
        let rules = RuleSet::bundled();
        let backup = "line one\nkey AKIAIOSFODNN7EXAMPLE end\n";
        let id = rules::fingerprint("aws-access-key-id", "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(original_text(&rules, backup, &id), Some("AKIAIOSFODNN7EXAMPLE"));
        assert_eq!(original_text(&rules, backup, "0000000000000000"), None);
    }
}
