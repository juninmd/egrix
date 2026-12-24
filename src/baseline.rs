//! A portable list of accepted findings, meant to be committed and shared so
//! CI fails only on new secrets or flagged hosts. Holds fingerprints, rule ids
//! and redacted previews only: never a raw credential value.

use crate::hosts;
use crate::model::Report;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub rule: String,
    pub preview: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    #[serde(default)]
    pub secrets: Vec<Entry>,
    #[serde(default)]
    pub hosts: Vec<String>,
}

impl Baseline {
    /// The open findings and flagged hosts a scan would fail on today.
    pub fn from_report(report: &Report) -> Self {
        let mut secrets: Vec<Entry> =
            report.open_secrets().map(|s| Entry { id: s.id.clone(), rule: s.rule.clone(), preview: s.preview.clone() }).collect();
        secrets.sort_by(|a, b| a.id.cmp(&b.id));
        let mut hosts: Vec<String> = report.flagged_hosts().map(|h| h.host.clone()).collect();
        hosts.sort();
        hosts.dedup();
        Self { version: VERSION, secrets, hosts }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read baseline {}", path.display()))?;
        let baseline: Self = serde_json::from_str(&text).with_context(|| format!("{} is not a valid egrix baseline", path.display()))?;
        if baseline.version != VERSION {
            bail!("{} is baseline version {}; this egrix reads version {VERSION}", path.display(), baseline.version);
        }
        Ok(baseline)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        }
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let body = format!("{}\n", serde_json::to_string_pretty(self)?);
        std::fs::write(&tmp, body).with_context(|| format!("cannot write {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))?;
        Ok(())
    }

    pub fn secret_ids(&self) -> BTreeSet<String> {
        self.secrets.iter().map(|e| e.id.clone()).collect()
    }

    pub fn host_names(&self) -> BTreeSet<String> {
        self.hosts.iter().map(|h| hosts::normalize(h)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_a_temporary_file_and_normalizes_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/baseline.json");
        let baseline = Baseline {
            version: VERSION,
            secrets: vec![Entry { id: "abc123".into(), rule: "demo-rule".into(), preview: "demo_***".into() }],
            hosts: vec!["Transfer.Sh".into()],
        };
        baseline.save(&path).unwrap();
        let loaded = Baseline::load(&path).unwrap();
        assert_eq!(loaded, baseline);
        assert!(loaded.secret_ids().contains("abc123"));
        assert!(loaded.host_names().contains("transfer.sh"));
        assert!(!path.with_extension("json.tmp").exists());
    }

    #[test]
    fn refuses_unknown_versions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        std::fs::write(&path, r#"{"version":99,"secrets":[],"hosts":[]}"#).unwrap();
        let error = Baseline::load(&path).unwrap_err().to_string();
        assert!(error.contains("version 99"), "{error}");
    }
}
