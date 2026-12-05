//! Where egrix reads and writes. Nothing else in the crate builds a path under
//! the user's home, so this file is the whole filesystem contract.

use anyhow::{Context, Result};
use std::env;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Paths {
    /// The user's home: agent transcripts are discovered under it.
    pub home: PathBuf,
    /// `~/.config/egrix`: rules, host lists and finding state.
    pub config: PathBuf,
    /// `~/.local/share/egrix`: backups made before a transcript is edited.
    pub data: PathBuf,
}

impl Paths {
    pub fn from_env() -> Result<Self> {
        let home = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .context("cannot find your home directory (HOME is not set)")?;
        let base = |var: &str, fallback: &[&str]| xdg_dir(env::var_os(var), &home, fallback).join("egrix");
        Ok(Self { config: base("XDG_CONFIG_HOME", &[".config"]), data: base("XDG_DATA_HOME", &[".local", "share"]), home })
    }

    pub fn rules_dir(&self) -> PathBuf {
        self.config.join("rules")
    }
    pub fn hosts_file(&self) -> PathBuf {
        self.config.join("hosts.toml")
    }
    pub fn state_file(&self) -> PathBuf {
        self.config.join("state.json")
    }
    pub fn backup_dir(&self) -> PathBuf {
        self.data.join("backup")
    }

    /// Display form of a path: `~/…` when it lives under the home directory.
    pub fn tilde(&self, p: &Path) -> String {
        match p.strip_prefix(&self.home) {
            Ok(rest) => format!("~/{}", rest.display().to_string().replace('\\', "/")),
            Err(_) => p.display().to_string(),
        }
    }
}

/// The `XDG_*` directory when it holds an absolute path, else the fallback
/// under the home directory. The XDG spec says a relative value is invalid and
/// must be ignored; honoring it would write egrix's files relative to whatever
/// directory it was started in.
fn xdg_dir(value: Option<std::ffi::OsString>, home: &Path, fallback: &[&str]) -> PathBuf {
    match value.map(PathBuf::from).filter(|p| p.is_absolute()) {
        Some(dir) => dir,
        None => fallback.iter().fold(home.to_path_buf(), |p, s| p.join(s)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdg_values_must_be_absolute() {
        // `temp_dir` is absolute on every platform, so the test does not depend on
        // what a bare "/custom" means on Windows.
        let home = std::env::temp_dir().join("me");
        let custom = std::env::temp_dir().join("custom");
        assert_eq!(xdg_dir(Some("relative/dir".into()), &home, &[".config"]), home.join(".config"));
        assert_eq!(xdg_dir(Some("".into()), &home, &[".config"]), home.join(".config"));
        assert_eq!(xdg_dir(None, &home, &[".local", "share"]), home.join(".local").join("share"));
        assert_eq!(xdg_dir(Some(custom.clone().into()), &home, &[".config"]), custom);
    }

    #[test]
    fn tilde_display_uses_forward_slashes_inside_the_home() {
        let home = PathBuf::from("home");
        let paths = Paths { home: home.clone(), config: home.join("c"), data: home.join("d") };
        let shown = paths.tilde(&home.join(".claude").join("projects").join("s.jsonl"));
        assert_eq!(shown, "~/.claude/projects/s.jsonl");
    }
}
