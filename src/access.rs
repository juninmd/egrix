//! Which files a tool call reaches, and whether one of them holds
//! credentials: by the names egrix knows (`.env`, private keys, cloud and
//! registry credentials) and by the user's and the repository's own patterns.
//! The guard asks before a tool runs, the scan asks about calls on record.
//!
//! This reads names, not behavior: a command that builds a file name at run
//! time gets past it. The guard's second layer, redacting tool output, is what
//! covers that.

use crate::git::{self, RepoResolver};
use crate::model::Repo;
use crate::policy::{slashes, wildcard, FileRules, Policies};
use regex::Regex;
use serde_json::{Map, Value};
use std::path::Path;

/// Argument names that hold a file or directory, across agents: Claude
/// (`file_path`, `path`, `notebook_path`), opencode (`filePath`), Copilot
/// (`path`), Antigravity (`Path`, `AbsolutePath`, `TargetFile`), Gemini
/// (`file_path`, `absolute_path`, `dir_path`), and common MCP servers.
const PATH_KEYS: &[&str] = &[
    "file_path",
    "filepath",
    "path",
    "paths",
    "notebook_path",
    "absolutepath",
    "absolute_path",
    "dir_path",
    "directory",
    "targetfile",
    "file",
    "files",
    "filename",
    "file_name",
    "uri",
];
/// Argument names that narrow a content search to some file names.
const GLOB_KEYS: &[&str] = &["glob", "include"];
/// Argument names that hold a shell command line.
const COMMAND_KEYS: &[&str] = &["command", "commandline", "cmd", "script"];
/// Programs that show or handle file names, not contents: a folder or a
/// wildcard after them is no read.
const NAME_ONLY: &[&str] = &["ls", "cd", "pushd", "mkdir", "chmod", "stat", "echo", "rm", "git", "test"];
/// Entries looked at when a wildcard is expanded.
const MAX_LISTED: usize = 5000;
/// An environment file larger than this is no environment file.
const MAX_ENV_FILE: u64 = 64 * 1024;
const ENV_FILE: &str = "environment files hold credentials";

/// A file a tool call should not reach.
#[derive(Debug, PartialEq)]
pub struct Blocked {
    pub path: String,
    pub why: String,
}

impl Blocked {
    fn message(&self) -> String {
        format!(
            "{BLOCKED} `{}`: {}. Ask the user for the specific non-secret value you need instead of reading the file.",
            self.path, self.why
        )
    }
}

/// How every denial starts, so the scan recognizes one in a transcript.
pub const BLOCKED: &str = "egrix blocked access to";

/// Where a tool call runs and the rules that hold there.
pub struct Access<'a> {
    policies: &'a Policies,
    repo: Option<Repo>,
    cwd: Option<String>,
    /// Look at the disk to follow links and expand wildcards. Off for calls on
    /// record: the disk has changed since.
    live: bool,
}

impl<'a> Access<'a> {
    pub fn live(policies: &'a Policies, cwd: &Path) -> Self {
        let repo = RepoResolver::default().resolve(&cwd.display().to_string());
        Self { policies, repo: Some(repo), cwd: Some(slashes(cwd)), live: true }
    }

    pub fn recorded(policies: &'a Policies, repo: Option<Repo>, cwd: Option<String>) -> Self {
        Self { policies, repo, cwd, live: false }
    }

    pub fn repo(&self) -> Option<&Repo> {
        self.repo.as_ref()
    }

    /// Why a tool call should not run, if it touches a credentials file.
    pub fn denial(&self, args: &Value) -> Option<String> {
        self.find(args).map(|b| b.message())
    }

    /// Why a Codex `apply_patch` should not run, from the files its headers name.
    pub fn patch_denial(&self, patch: &str) -> Option<String> {
        const HEADERS: [&str; 4] = ["*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "];
        patch
            .lines()
            .filter_map(|line| HEADERS.iter().find_map(|h| line.trim_start().strip_prefix(h)))
            .find_map(|path| self.path(path.trim()).map(|b| b.message()))
    }

    /// The first credentials file the arguments of a tool call name.
    pub fn find(&self, args: &Value) -> Option<Blocked> {
        let mut found = None;
        visit(args, &mut |key, value| {
            if found.is_some() {
                return;
            }
            let key = key.to_ascii_lowercase();
            found = if PATH_KEYS.contains(&key.as_str()) {
                self.path(value)
            } else if GLOB_KEYS.contains(&key.as_str()) {
                // `!*.pem` leaves those files out.
                (!value.starts_with('!')).then(|| self.verdict(value)).flatten().map(|why| blocked(value, why))
            } else if COMMAND_KEYS.contains(&key.as_str()) {
                self.command(value)
            } else {
                None
            };
        });
        found
    }

    /// A path given as an argument of its own.
    pub fn path(&self, path: &str) -> Option<Blocked> {
        let full = self.absolute(path, self.cwd.as_deref());
        let why = self.judge(&full).or_else(|| sensitive_dir(&full).filter(|_| !self.allowed(&full)).map(str::to_string));
        why.map(|why| blocked(path, why))
    }

    /// The first word of a shell command that names a credentials file.
    fn command(&self, command: &str) -> Option<Blocked> {
        let queries_json = words(command).any(|w| ["jq", "yq", "gojq"].contains(&program(w)));
        let mut cwd = self.cwd.clone();
        for segment in command.split([';', '&', '|', '\n', '(', ')', '`']) {
            // The shell joins `.en""v` and `.e\nv` into one word.
            let joined = segment.replace(['"', '\'', '\\'], "");
            let first = words(&joined).find(|w| !["sudo", "command", "exec", "time"].contains(w)).unwrap_or_default().to_string();
            let name_only = NAME_ONLY.contains(&program(&first));
            for word in words(segment).chain(words(&joined).filter(|_| joined != segment)) {
                // `jq .key` and `jq .data.key` select a field, they do not open a file.
                let field = queries_json && word.starts_with('.') && word.ends_with(".key") && !word.contains('/');
                if field || is_js_env(word) {
                    continue;
                }
                // A `cd` in a subshell does not last, so both folders count.
                for dir in [&self.cwd, &cwd] {
                    if let Some(why) = self.word(word, dir.as_deref(), name_only) {
                        return Some(blocked(word, why));
                    }
                    if cwd == self.cwd {
                        break;
                    }
                }
            }
            if ["cd", "pushd"].contains(&first.as_str()) {
                if let Some(to) = words(&joined).skip_while(|w| *w != first).nth(1) {
                    cwd = Some(self.absolute(to, cwd.as_deref()));
                }
            }
        }
        None
    }

    fn word(&self, word: &str, cwd: Option<&str>, name_only: bool) -> Option<String> {
        let full = self.absolute(word, cwd);
        // A word without a `/` is a file of the current folder only if it is
        // there: most words of a command are not files.
        let is_path = word.contains(['/', '\\']) || (self.live && Path::new(&full).exists());
        let path = if is_path { full.as_str() } else { word };
        if let Some(why) = self.judge(path) {
            return Some(why);
        }
        if name_only {
            return None;
        }
        if let Some(why) = sensitive_dir(path).filter(|_| !self.allowed(path)) {
            return Some(why.to_string());
        }
        if word.contains(['*', '?', '[']) {
            return self.expand(&full);
        }
        None
    }

    /// Whether a wildcard reaches a credentials file, as the shell would expand it.
    fn expand(&self, pattern: &str) -> Option<String> {
        let (dir, name) = pattern.rsplit_once('/').unwrap_or((".", pattern));
        let class = Regex::new(r"\[[^\]]*\]").expect("fixed pattern");
        let re = Regex::new(&format!("^{}$", wildcard(&class.replace_all(name, "?")))).ok()?;
        // Like the shell, `*` leaves out names that start with a dot.
        let matches = |n: &str| re.is_match(n) && (name.starts_with('.') || !n.starts_with('.'));
        let entries = if self.live { std::fs::read_dir(if dir.is_empty() { "/" } else { dir }).ok() } else { None };
        match entries {
            Some(entries) => entries
                .flatten()
                .take(MAX_LISTED)
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| matches(n))
                .find_map(|n| self.judge(&format!("{dir}/{n}"))),
            None => (name.starts_with('.') && matches(".env")).then(|| ENV_FILE.to_string()),
        }
    }

    /// The verdict on a path and, on a live call, on the file a link leads to.
    fn judge(&self, path: &str) -> Option<String> {
        self.verdict(path).or_else(|| {
            let real = self.live.then(|| std::fs::canonicalize(path).ok()).flatten()?;
            let real = self.as_written(&slashes(&real));
            (real != path).then(|| self.verdict(&real)).flatten().map(|why| format!("it leads to `{real}`: {why}"))
        })
    }

    /// `real` with the home and repository folders spelled the way the rules
    /// spell them, when those are themselves behind a link.
    fn as_written(&self, real: &str) -> String {
        let repo = self.repo.as_ref().map(|r| r.path.replace('\\', "/"));
        for known in repo.into_iter().chain([slashes(&self.policies.home)]) {
            let Ok(canonical) = std::fs::canonicalize(&known) else { continue };
            if let Some(rest) = real.strip_prefix(&slashes(&canonical)).filter(|r| r.starts_with('/')) {
                return format!("{known}{rest}");
            }
        }
        real.trim_start_matches("//?/").to_string()
    }

    fn verdict(&self, path: &str) -> Option<String> {
        if self.policies.is_own_config(path) {
            return Some("only the user may read or change egrix's own rules".into());
        }
        if self.allowed(path) {
            return None;
        }
        let rules = self.rules_over(path);
        if let Some(rule) = rules.iter().flat_map(|r| &r.deny).find(|r| r.glob.matches(path)) {
            let reason = rule.reason.as_deref().unwrap_or("this file is marked as holding credentials");
            return Some(format!("{reason} (`{}` in {})", rule.glob.text, rule.origin));
        }
        sensitive_path(path).map(str::to_string)
    }

    fn allowed(&self, path: &str) -> bool {
        self.rules_over(path).iter().flat_map(|r| &r.allow).any(|r| r.glob.matches(path))
    }

    /// The patterns of the repository the agent is in and, when the path is in
    /// another one, of that one too.
    fn rules_over(&self, path: &str) -> Vec<std::sync::Arc<FileRules>> {
        let mut out = vec![self.policies.files(self.repo.as_ref())];
        if self.live && Path::new(path).is_absolute() {
            if let Some(root) = git::root(Path::new(path)).filter(|r| self.repo.as_ref().is_none_or(|own| Path::new(&own.path) != *r)) {
                out.push(self.policies.files(Some(&RepoResolver::default().resolve(&root.display().to_string()))));
            }
        }
        out
    }

    /// `path` as an absolute path with `/` separators, as far as it is known.
    fn absolute(&self, path: &str, cwd: Option<&str>) -> String {
        let path = path.strip_prefix("file://").unwrap_or(path).replace('\\', "/");
        if path.contains("://") {
            return path;
        }
        let home = slashes(&self.policies.home);
        let path = match ["~", "$HOME"].iter().find_map(|h| path.strip_prefix(h)).filter(|rest| rest.is_empty() || rest.starts_with('/')) {
            Some(rest) => format!("{home}{rest}"),
            None if path.starts_with('/') || path.as_bytes().get(1) == Some(&b':') => path,
            None => cwd.map_or(path.clone(), |cwd| format!("{}/{path}", cwd.trim_end_matches('/'))),
        };
        let mut parts: Vec<&str> = Vec::new();
        for part in path.split('/') {
            match part {
                "." => {}
                "" if !parts.is_empty() => {}
                ".." if parts.last().is_some_and(|p| !p.is_empty() && *p != "..") => drop(parts.pop()),
                part => parts.push(part),
            }
        }
        parts.join("/")
    }

    /// The secret values in the environment files of the repository and the
    /// current folder, so the guard can recognize them wherever they show up.
    pub fn env_values(&self) -> Vec<String> {
        let mut dirs: Vec<String> = self.repo.iter().map(|r| r.path.clone()).chain(self.cwd.clone()).collect();
        dirs.dedup();
        let mut out: Vec<String> = Vec::new();
        for entry in dirs.iter().filter_map(|d| std::fs::read_dir(d).ok()).flat_map(|d| d.flatten().take(MAX_LISTED)) {
            let is_env = entry.file_name().to_str().and_then(sensitive_path) == Some(ENV_FILE);
            // Reading a pipe would hang the agent.
            let readable = |m: std::fs::Metadata| m.is_file() && m.len() <= MAX_ENV_FILE;
            if !is_env || self.allowed(&slashes(&entry.path())) || !std::fs::metadata(entry.path()).is_ok_and(readable) {
                continue;
            }
            let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
            out.extend(text.lines().filter_map(secret_value));
        }
        // A longer value goes first, so one that starts with another is hidden whole.
        out.sort_by_key(|v| std::cmp::Reverse(v.len()));
        out.dedup();
        out
    }
}

/// The value of a `KEY=value` line whose key says it is a secret. Short
/// values are left out: they would match ordinary text.
fn secret_value(line: &str) -> Option<String> {
    const SECRET: &[&str] = &["KEY", "TOKEN", "SECRET", "PASS", "PWD", "CREDENTIAL", "PRIVATE", "AUTH", "DSN", "SALT"];
    let line = line.trim();
    let (key, value) = line.strip_prefix("export ").unwrap_or(line).split_once('=')?;
    let key = key.trim().to_ascii_uppercase();
    if key.starts_with('#') || key.contains("PUBLIC") || !SECRET.iter().any(|s| key.contains(s)) {
        return None;
    }
    let value = value.trim();
    let value = match value.chars().next()? {
        quote @ ('"' | '\'') => value[1..].split(quote).next()?,
        _ => value.split(" #").next()?.trim(),
    };
    (value.len() >= 8 && !value.starts_with('$')).then(|| value.to_string())
}

fn blocked(path: &str, why: String) -> Blocked {
    Blocked { path: path.to_string(), why }
}

fn program(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// A folder that holds nothing but keys and credentials.
fn sensitive_dir(path: &str) -> Option<&'static str> {
    let name = path.trim_end_matches('/').rsplit(['/', '\\']).next()?;
    [".ssh", ".gnupg", ".aws"].contains(&name).then_some("this folder holds private keys and credentials")
}

/// `process.env` and its kin: a JavaScript expression in a `node -e` or a
/// `grep`, not a file called `process.env`.
fn is_js_env(word: &str) -> bool {
    let expression = word.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    ["process.env", "import.meta.env", "Deno.env", "Bun.env"]
        .iter()
        .any(|e| expression.strip_suffix(e).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')))
}

/// Calls `f(key, string)` for every string value under an object key,
/// including strings inside arrays under that key.
fn visit(v: &Value, f: &mut impl FnMut(&str, &str)) {
    fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        match v {
            Value::String(s) => out.push(s),
            Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            _ => {}
        }
    }
    match v {
        Value::Object(map) => visit_map(map, f),
        Value::Array(a) => a.iter().for_each(|x| visit(x, f)),
        _ => {}
    }
    fn visit_map(map: &Map<String, Value>, f: &mut impl FnMut(&str, &str)) {
        for (k, v) in map {
            let mut found = Vec::new();
            strings(v, &mut found);
            found.into_iter().for_each(|s| f(k, s));
            if v.is_object() || v.is_array() {
                visit(v, f);
            }
        }
    }
}

/// The words of a shell command that could be paths: split on whitespace,
/// quotes and shell operators, with a leading `@` (curl uploads) removed.
fn words(command: &str) -> impl Iterator<Item = &str> {
    command
        .split(|c: char| c.is_whitespace() || "'\"`;|&<>(){}=,".contains(c))
        .map(|w| w.trim_start_matches('@'))
        .filter(|w| !w.is_empty() && !w.starts_with('-'))
}

/// Endings of a `.env`-style name that mark a template, not real values.
const TEMPLATE_SUFFIXES: &[&str] = &["example", "sample", "template", "dist", "defaults", "schema", "test.example"];

/// Why `path` usually holds credentials, if it does. Matches on the file name
/// and its parent directories, never on file contents.
pub fn sensitive_path(path: &str) -> Option<&'static str> {
    let norm = path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    // `.env*` opens `.env` too, so a trailing wildcard does not hide the name.
    let name = parts.last()?.trim_end_matches(['*', '?']).to_ascii_lowercase();
    let parent = |dir: &str| parts.len() >= 2 && parts[parts.len() - 2].eq_ignore_ascii_case(dir);
    let under = |dir: &str| parts[..parts.len() - 1].iter().any(|p| p.eq_ignore_ascii_case(dir));

    let is_template = TEMPLATE_SUFFIXES.iter().any(|s| name.ends_with(&format!(".{s}")) || name.starts_with(&format!("{s}.")));
    if (name == ".env" || name.starts_with(".env.") || name.ends_with(".env") || name == ".dev.vars") && !is_template && name != ".envrc" {
        return Some(ENV_FILE);
    }
    if under(".ssh") {
        let public = name.ends_with(".pub") || ["known_hosts", "known_hosts.old", "config", "authorized_keys"].contains(&name.as_str());
        return (!public).then_some("SSH private keys live in ~/.ssh");
    }
    if name.starts_with("id_") && ["rsa", "dsa", "ecdsa", "ed25519", "ecdsa_sk", "ed25519_sk"].contains(&&name[3..]) {
        return Some("this is an SSH private key");
    }
    if under(".gnupg") {
        return Some("GnuPG keys live in ~/.gnupg");
    }
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or_default();
    if ["pem", "key", "p12", "pfx", "jks", "keystore", "ppk", "kdbx", "p8"].contains(&ext) {
        return Some("key and certificate stores hold private keys");
    }
    let named = [
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        ".pgpass",
        ".htpasswd",
        ".vault-token",
        "credentials.json",
        "application_default_credentials.json",
        ".credentials.json",
        "credentials.yml",
        "credentials.yaml",
        "credentials.toml",
        "credentials.xml",
        "credentials.tfrc.json",
        ".terraformrc",
        "oauth_creds.json",
        "pgpass.conf",
        ".my.cnf",
        ".s3cfg",
        ".boto",
        ".dockercfg",
        "local.settings.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
    ];
    if named.contains(&name.as_str()) {
        return Some("this file usually holds tokens or passwords");
    }
    let json_key = ["client_secret", "service-account", "service_account", "serviceaccount"].iter().any(|p| name.starts_with(p))
        || name.contains("firebase-adminsdk");
    if json_key && ext == "json" {
        return Some("this file holds a service account or OAuth client key");
    }
    if ["tfstate", "tfvars"].contains(&ext) || name.ends_with(".tfstate.backup") || name.ends_with(".tfvars.json") {
        return Some("Terraform state and variables hold credentials in plain text");
    }
    if [".bash_history", ".zsh_history", ".psql_history", ".mysql_history", "fish_history"].contains(&name.as_str()) {
        return Some("command history often holds typed credentials");
    }
    if name == "environ" && under("proc") {
        return Some("this is the environment of a running process");
    }
    if ([".aws", ".cargo", ".gem"].iter().any(|d| parent(d)) && name == "credentials")
        || (under(".aws") && under("sso"))
        || ([".codex", ".composer", "opencode"].iter().any(|d| parent(d)) && name == "auth.json")
        || (parent(".m2") && name == "settings.xml")
        || (parent(".streamlit") && name == "secrets.toml")
        || (parent(".docker") && name == "config.json")
        || (parent(".kube") && name == "config")
        || (parent("gh") && name == "hosts.yml")
        || (under("gcloud") && (name.contains("credentials") || name.contains("token")))
        || (parent(".azure") && name.contains("token"))
    {
        return Some("this file holds cloud or registry credentials");
    }
    None
}
