//! The user's own rules: what else counts as a credential, by content
//! (`[[rules]]`) and by file name (`[[files]]`), for every repository or for
//! one. The scan and the guard read the same rules from here.
//!
//! Two sources, with different trust:
//! - `~/.config/egrix/rules/*.toml` is the user's. It can add rules, replace a
//!   bundled one and allow a file; `repo = "..."` limits an entry to one
//!   repository.
//! - `.egrix.toml` at the root of a repository is the team's. It came with a
//!   clone, so it can only add protection: an `allow`, or a rule that reuses
//!   an existing id, is skipped with a warning.

use crate::model::Repo;
use crate::paths::Paths;
use crate::rules::{self, RuleFile, RuleSet, RuleSpec};
use regex::Regex;
use serde::Deserialize;
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The rules a repository can carry, at its root.
pub const REPO_FILE: &str = ".egrix.toml";
/// Far above any real rule file; a bigger one is not read.
const MAX_REPO_FILE: u64 = 256 * 1024;

/// One `[[files]]` entry, as written.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSpec {
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
    pub reason: Option<String>,
    /// Only in this repository: its name, remote or path, `*` allowed.
    pub repo: Option<String>,
}

/// One pattern over file paths, in the style of `.gitignore`: without a `/` it
/// matches a file or folder name at any depth, with one it is a path. A match
/// covers everything below it. Case does not matter.
#[derive(Clone, Debug)]
pub struct Glob {
    re: Regex,
    pub text: String,
}

impl Glob {
    /// `root` is where a pattern with a `/` starts: the repository, or
    /// anywhere when there is none.
    fn new(text: &str, home: &str, root: Option<&str>) -> Result<Self, String> {
        let pattern = text.trim().trim_end_matches('/');
        if pattern.is_empty() || pattern.chars().all(|c| matches!(c, '*' | '/' | '.')) {
            return Err(format!("`{text}` matches every file"));
        }
        let prefix = |dir: &str| format!("^{}/", regex::escape(dir.trim_end_matches('/')));
        let (start, rest) = if let Some(rest) = pattern.strip_prefix("~/") {
            (prefix(home), rest)
        } else if !pattern.contains('/') {
            ("(?:^|/)".to_string(), pattern)
        } else if let Some(root) = root {
            (prefix(root), pattern.trim_start_matches("./").trim_start_matches('/'))
        } else if pattern.starts_with('/') {
            ("^".to_string(), pattern)
        } else {
            ("(?:^|/)".to_string(), pattern.trim_start_matches("./"))
        };
        let re = Regex::new(&format!("(?i){start}{}(?:/|$)", wildcard(rest))).map_err(|e| format!("`{text}`: {e}"))?;
        Ok(Self { re, text: text.to_string() })
    }

    pub fn matches(&self, path: &str) -> bool {
        self.re.is_match(path)
    }
}

/// `*` and `?` stay inside one path part, `**` crosses them.
pub fn wildcard(pattern: &str) -> String {
    let mut out = String::new();
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        if let Some(r) = rest.strip_prefix("**/") {
            out.push_str("(?:.*/)?");
            rest = r;
        } else if let Some(r) = rest.strip_prefix("**") {
            out.push_str(".*");
            rest = r;
        } else {
            match c {
                '*' => out.push_str("[^/]*"),
                '?' => out.push_str("[^/]"),
                c => out.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
            }
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// One file pattern in force, and the file it came from.
#[derive(Clone, Debug)]
pub struct FileRule {
    pub glob: Glob,
    pub reason: Option<String>,
    pub origin: String,
}

/// The file patterns in force in one place.
#[derive(Clone, Debug, Default)]
pub struct FileRules {
    pub deny: Vec<FileRule>,
    /// Only ever the user's own; wins over every deny.
    pub allow: Vec<FileRule>,
}

/// Every rule source, resolved per repository on demand.
pub struct Policies {
    pub home: PathBuf,
    config: PathBuf,
    /// The user's files, each with its display name.
    user: Vec<(String, RuleFile)>,
    /// The rules that hold everywhere. Built when first needed: compiling
    /// them is most of what a hook call costs.
    base: OnceCell<Arc<RuleSet>>,
    repo_files: RefCell<HashMap<String, Arc<RuleFile>>>,
    sets: RefCell<HashMap<String, Arc<RuleSet>>>,
    file_rules: RefCell<HashMap<String, Arc<FileRules>>>,
    warnings: RefCell<Vec<String>>,
}

impl Policies {
    /// Bundled rules plus every `*.toml` in the user's rules directory.
    pub fn load(paths: &Paths) -> Self {
        let (user, warnings) = rules::read_dir(&paths.rules_dir());
        let user = user.into_iter().map(|(path, file)| (paths.tilde(&path), file)).collect();
        Self::build(paths.home.clone(), paths.config.clone(), user, warnings)
    }

    #[cfg(test)]
    pub fn bundled() -> Self {
        Self::build(PathBuf::from("/home/me"), PathBuf::from("/home/me/.config/egrix"), Vec::new(), Vec::new())
    }

    fn build(home: PathBuf, config: PathBuf, user: Vec<(String, RuleFile)>, warnings: Vec<String>) -> Self {
        Self {
            home,
            config,
            user,
            base: OnceCell::new(),
            repo_files: RefCell::default(),
            sets: RefCell::default(),
            file_rules: RefCell::default(),
            warnings: RefCell::new(warnings),
        }
    }

    fn base(&self) -> &Arc<RuleSet> {
        self.base.get_or_init(|| {
            let set = RuleSet::with(self.everywhere());
            set.warnings.iter().for_each(|w| self.warn(w.clone()));
            Arc::new(set)
        })
    }

    /// Problems found in the rule files read so far, each once.
    pub fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut self.warnings.borrow_mut())
    }

    fn warn(&self, message: String) {
        self.warnings.borrow_mut().push(message);
    }

    /// The content rules in force in `repo`.
    pub fn rules(&self, repo: Option<&Repo>) -> Arc<RuleSet> {
        let Some(repo) = repo else { return self.base().clone() };
        if let Some(set) = self.sets.borrow().get(&repo.path) {
            return set.clone();
        }
        let set = match self.extra_specs(repo) {
            Some(specs) => {
                let set = RuleSet::with(specs);
                set.warnings.iter().filter(|w| !self.base().warnings.contains(w)).for_each(|w| self.warn(format!("{}: {w}", repo.name)));
                Arc::new(set)
            }
            None => self.base().clone(),
        };
        self.sets.borrow_mut().insert(repo.path.clone(), set.clone());
        set
    }

    /// The same rules, plus the exact values of the repository's own
    /// environment files: a password with no recognizable shape is still
    /// hidden when a command prints it. For the guard only.
    pub fn rules_with_values(&self, repo: &Repo, values: &[String]) -> Arc<RuleSet> {
        if values.is_empty() {
            return self.rules(Some(repo));
        }
        let mut specs = self.extra_specs(repo).unwrap_or_else(|| self.everywhere());
        specs.push(RuleSpec::literals("env-file-value", values));
        let set = RuleSet::with(specs);
        set.warnings.iter().for_each(|w| self.warn(w.clone()));
        Arc::new(set)
    }

    fn everywhere(&self) -> Vec<RuleSpec> {
        self.user.iter().flat_map(|(_, f)| &f.rules).filter(|r| r.repo.is_none()).cloned().collect()
    }

    /// The user's rules for `repo` and the repository's own, or `None` when it
    /// has nothing beyond the rules that hold everywhere.
    fn extra_specs(&self, repo: &Repo) -> Option<Vec<RuleSpec>> {
        let scoped: Vec<RuleSpec> = self
            .user
            .iter()
            .flat_map(|(_, f)| &f.rules)
            .filter(|r| r.repo.as_deref().is_some_and(|scope| self.in_scope(scope, repo)))
            .cloned()
            .collect();
        let own = self.repo_file(repo);
        if scoped.is_empty() && own.rules.is_empty() {
            return None;
        }
        let mut specs = self.everywhere();
        specs.extend(scoped);
        for rule in &own.rules {
            if self.base().rules().iter().any(|r| r.id == rule.id) || specs.iter().any(|s| s.id == rule.id) {
                self.warn(format!("{}/{REPO_FILE}: rule `{}` skipped: a repository cannot replace an existing rule", repo.name, rule.id));
            } else {
                specs.push(rule.clone());
            }
        }
        Some(specs)
    }

    /// The file patterns in force in `repo`.
    pub fn files(&self, repo: Option<&Repo>) -> Arc<FileRules> {
        let key = repo.map(|r| r.path.clone()).unwrap_or_default();
        if let Some(rules) = self.file_rules.borrow().get(&key) {
            return rules.clone();
        }
        let mut out = FileRules::default();
        let home = slashes(&self.home);
        for (origin, file) in &self.user {
            for spec in &file.files {
                let root = match (&spec.repo, repo) {
                    (None, _) => None,
                    (Some(scope), Some(repo)) if self.in_scope(scope, repo) => Some(repo.path.replace('\\', "/")),
                    _ => continue,
                };
                self.compile(&spec.deny, spec, origin, &home, root.as_deref(), &mut out.deny);
                self.compile(&spec.allow, spec, origin, &home, root.as_deref(), &mut out.allow);
            }
        }
        if let Some(repo) = repo {
            let origin = format!("{}/{REPO_FILE}", repo.name);
            let root = repo.path.replace('\\', "/");
            for spec in &self.repo_file(repo).files {
                self.compile(&spec.deny, spec, &origin, &home, Some(&root), &mut out.deny);
                if !spec.allow.is_empty() {
                    self.warn(format!("{origin}: `allow` ignored: only your own rules in {} can allow a file", self.shown_config()));
                }
            }
        }
        let out = Arc::new(out);
        self.file_rules.borrow_mut().insert(key, out.clone());
        out
    }

    fn compile(&self, patterns: &[String], spec: &FileSpec, origin: &str, home: &str, root: Option<&str>, out: &mut Vec<FileRule>) {
        for pattern in patterns {
            match Glob::new(pattern, home, root) {
                Ok(glob) => out.push(FileRule { glob, reason: spec.reason.clone(), origin: origin.to_string() }),
                Err(e) => self.warn(format!("{origin}: file pattern skipped: {e}")),
            }
        }
    }

    /// Whether `path` (absolute, `/` separators) is egrix's own configuration.
    /// An agent that could edit it could allow itself any file.
    pub fn is_own_config(&self, path: &str) -> bool {
        let own = slashes(&self.config);
        path.strip_prefix(&own).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }

    fn shown_config(&self) -> String {
        slashes(&self.config).replacen(&slashes(&self.home), "~", 1) + "/rules"
    }

    fn in_scope(&self, scope: &str, repo: &Repo) -> bool {
        let scope = scope.trim_end_matches('/');
        let scope = scope.strip_prefix("~/").map_or(scope.to_string(), |rest| format!("{}/{rest}", slashes(&self.home)));
        let Ok(re) = Regex::new(&format!("(?i)^{}$", wildcard(&scope))) else { return false };
        re.is_match(&repo.name) || repo.remote.as_deref().is_some_and(|r| re.is_match(r)) || re.is_match(&repo.path.replace('\\', "/"))
    }

    fn repo_file(&self, repo: &Repo) -> Arc<RuleFile> {
        if let Some(file) = self.repo_files.borrow().get(&repo.path) {
            return file.clone();
        }
        let path = Path::new(&repo.path).join(REPO_FILE);
        let file = match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() <= MAX_REPO_FILE => std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|text| rules::parse(&text, &format!("{}/{REPO_FILE}", repo.name)))
                .unwrap_or_else(|e| {
                    self.warn(e);
                    RuleFile::default()
                }),
            Ok(_) => {
                self.warn(format!("{}/{REPO_FILE} is not a regular file under 256 KB, so it was not read", repo.name));
                RuleFile::default()
            }
            Err(_) => RuleFile::default(),
        };
        let file = Arc::new(file);
        self.repo_files.borrow_mut().insert(repo.path.clone(), file.clone());
        file
    }
}

pub fn slashes(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glob(pattern: &str, root: Option<&str>) -> Glob {
        Glob::new(pattern, "/home/me", root).unwrap()
    }

    #[test]
    fn patterns_follow_gitignore_habits() {
        for (pattern, root, yes, no) in [
            ("*.tfvars", None, "/w/shop/prod.tfvars", "/w/shop/prod.tfvars.md"),
            ("vault", None, "/w/shop/vault/a.txt", "/w/shop/vaults/a.txt"),
            ("config/prod/**", Some("/w/shop"), "/w/shop/config/prod/a/b.yml", "/w/shop/x/config/prod/b.yml"),
            ("config/*.yml", Some("/w/shop"), "/w/shop/config/db.yml", "/w/shop/config/a/db.yml"),
            ("**/dump.sql", Some("/w/shop"), "/w/shop/a/b/dump.sql", "/w/api/dump.sql"),
            ("~/notes/*", None, "/home/me/notes/a", "/home/you/notes/a"),
            ("db/seed.sql", None, "/anywhere/db/seed.sql", "/anywhere/adb/seed.sql"),
        ] {
            assert!(glob(pattern, root).matches(yes), "{pattern} should match {yes}");
            assert!(!glob(pattern, root).matches(no), "{pattern} should not match {no}");
        }
    }

    #[test]
    fn a_pattern_that_matches_everything_is_refused() {
        for pattern in ["", "*", "**", "**/*", "/", "."] {
            assert!(Glob::new(pattern, "/home/me", None).is_err(), "{pattern:?}");
        }
    }

    /// A home with the user's `rules` and a repository with its own `.egrix.toml`.
    fn setup(user: &str, repo: &str) -> (tempfile::TempDir, Policies, Repo) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths { home: dir.path().into(), config: dir.path().join("cfg"), data: dir.path().join("data") };
        std::fs::create_dir_all(paths.rules_dir()).unwrap();
        std::fs::write(paths.rules_dir().join("mine.toml"), user).unwrap();
        let root = dir.path().join("shop");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(REPO_FILE), repo).unwrap();
        let repo = Repo { name: "shop".into(), path: root.display().to_string(), remote: Some("github.com/acme/shop".into()) };
        (dir, Policies::load(&paths), repo)
    }

    #[test]
    fn a_repository_adds_rules_but_cannot_weaken_them() {
        let (_dir, policies, repo) = setup(
            "",
            r#"
            [[rules]]
            id = "acme"
            pattern = 'acme_[a-z]{6}'
            [[rules]]
            id = "github-token"
            pattern = 'never'
            [[files]]
            deny = ["dump.sql"]
            allow = [".env"]
            "#,
        );
        let line = "acme_abcdef";
        assert_eq!(policies.rules(Some(&repo)).find(line).len(), 1);
        assert!(policies.rules(None).find(line).is_empty(), "the rule stays in its repository");
        let files = policies.files(Some(&repo));
        assert_eq!((files.deny.len(), files.allow.len()), (1, 0));
        let warnings = policies.take_warnings().join("\n");
        assert!(warnings.contains("github-token") && warnings.contains("`allow` ignored"), "{warnings}");
    }

    #[test]
    fn a_users_entry_can_be_limited_to_repositories() {
        let user = |scope: &str| {
            format!("[[rules]]\nid = \"acme\"\npattern = 'acme_[a-z]{{6}}'\nrepo = \"{scope}\"\n[[files]]\nallow = [\".env.test\"]\nrepo = \"{scope}\"\n")
        };
        for (scope, applies) in
            [("shop", true), ("github.com/acme/*", true), ("~/shop", true), ("sho", false), ("github.com/other/*", false)]
        {
            let (_dir, policies, repo) = setup(&user(scope), "");
            assert_eq!(policies.rules(Some(&repo)).find("acme_abcdef").len(), usize::from(applies), "{scope}");
            assert_eq!(policies.files(Some(&repo)).allow.len(), usize::from(applies), "{scope}");
            assert!(policies.files(None).allow.is_empty());
        }
    }

    #[test]
    fn a_misspelled_field_is_reported_instead_of_silently_protecting_nothing() {
        let (_dir, policies, repo) = setup("", "[[files]]\ndenny = [\"x\"]\n");
        policies.files(Some(&repo));
        assert!(policies.take_warnings()[0].contains("denny"));
    }
}
