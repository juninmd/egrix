//! Where each agent keeps the hook configuration that runs `egrix guard`:
//! reading it to say whether the guard is on (`egrix guard --status`),
//! merging egrix's own configuration into it (`egrix guard <agent> --install`)
//! and taking it out again (`egrix guard <agent> --uninstall`).
//!
//! The configurations come from `assets/guard/`, the same files
//! `--print-config` prints. A merge only adds: other hooks and settings in the
//! file stay as they are, and the previous file is kept beside it as
//! `<name>.egrix-bak`. A file egrix cannot parse is never rewritten.

use crate::guard::Hook;
use crate::paths::Paths;
use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// The configuration egrix prints and installs for an agent.
pub fn template(agent: Hook) -> &'static str {
    match agent {
        Hook::Claude => include_str!("../assets/guard/claude-settings.json"),
        Hook::Codex => include_str!("../assets/guard/codex-hooks.json"),
        Hook::Gemini => include_str!("../assets/guard/gemini-settings.json"),
        Hook::Copilot => include_str!("../assets/guard/copilot-hooks.json"),
        Hook::Opencode => include_str!("../assets/guard/opencode-plugin.js"),
        Hook::Antigravity => include_str!("../assets/guard/antigravity-hooks.json"),
    }
}

pub const ALL: [Hook; 6] = [Hook::Claude, Hook::Codex, Hook::Gemini, Hook::Copilot, Hook::Opencode, Hook::Antigravity];

pub fn name(agent: Hook) -> &'static str {
    match agent {
        Hook::Claude => "claude",
        Hook::Codex => "codex",
        Hook::Gemini => "gemini",
        Hook::Copilot => "copilot",
        Hook::Opencode => "opencode",
        Hook::Antigravity => "antigravity",
    }
}

/// The user-wide file egrix installs into, the folder that shows the agent is
/// installed at all, and the hook events the guard needs there.
struct Target {
    file: PathBuf,
    agent_dir: PathBuf,
    events: &'static [&'static str],
}

fn target(agent: Hook, home: &Path) -> Target {
    let at = |parts: &[&str]| parts.iter().fold(home.to_path_buf(), |p, s| p.join(s));
    match agent {
        Hook::Claude => Target {
            file: at(&[".claude", "settings.json"]),
            agent_dir: at(&[".claude"]),
            events: &["UserPromptSubmit", "PreToolUse", "PostToolUse"],
        },
        Hook::Codex => Target {
            file: at(&[".codex", "hooks.json"]),
            agent_dir: at(&[".codex"]),
            events: &["UserPromptSubmit", "PreToolUse", "PostToolUse"],
        },
        Hook::Gemini => Target {
            file: at(&[".gemini", "settings.json"]),
            agent_dir: at(&[".gemini"]),
            events: &["BeforeAgent", "BeforeTool", "AfterTool"],
        },
        Hook::Copilot => Target {
            file: at(&[".copilot", "hooks", "egrix.json"]),
            agent_dir: at(&[".copilot"]),
            events: &["userPromptTransformed", "preToolUse", "postToolUse"],
        },
        Hook::Opencode => Target {
            file: at(&[".config", "opencode", "plugins", "egrix-guard.js"]),
            agent_dir: at(&[".config", "opencode"]),
            events: &["chat.message", "tool.execute.before", "tool.execute.after"],
        },
        Hook::Antigravity => Target {
            file: at(&[".gemini", "config", "hooks.json"]),
            agent_dir: at(&[".gemini"]),
            events: &["PreInvocation", "PreToolUse", "PostToolUse"],
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// The agent's folder does not exist: probably not installed.
    NoAgent,
    Off,
    /// Some hooks are there, others are missing (an older egrix config).
    Partial(Vec<&'static str>),
    On,
    /// The file exists but egrix cannot read it as JSON.
    Unreadable(String),
}

impl Status {
    pub fn label(&self) -> &'static str {
        match self {
            Status::NoAgent => "not found",
            Status::Off => "off",
            Status::Partial(_) => "partial",
            Status::On => "on",
            Status::Unreadable(_) => "unreadable",
        }
    }
}

/// Whether the guard is on for `agent`, and the file that says so.
pub fn status(agent: Hook, paths: &Paths) -> (Status, PathBuf) {
    let t = target(agent, &paths.home);
    let text = match std::fs::read_to_string(&t.file) {
        Ok(text) => text,
        Err(_) if t.agent_dir.is_dir() => return (Status::Off, t.file),
        Err(_) => return (Status::NoAgent, t.file),
    };
    let present: Vec<bool> = if agent == Hook::Opencode {
        t.events.iter().map(|e| text.contains(&format!("\"{e}\"")) && text.contains("\"guard\"")).collect()
    } else {
        match serde_json::from_str::<Value>(&text) {
            Ok(json) => t.events.iter().map(|e| has_event(&json, e)).collect(),
            Err(e) => return (Status::Unreadable(e.to_string()), t.file),
        }
    };
    let missing: Vec<&'static str> = t.events.iter().zip(&present).filter(|(_, p)| !**p).map(|(e, _)| *e).collect();
    let status = match missing.len() {
        0 => Status::On,
        n if n == t.events.len() => Status::Off,
        _ => Status::Partial(missing),
    };
    (status, t.file)
}

/// Whether some object in `json` has `event` as a key with an `egrix guard`
/// command under it.
fn has_event(json: &Value, event: &str) -> bool {
    match json {
        Value::Object(map) => map.iter().any(|(k, v)| (k == event && v.to_string().contains("egrix guard")) || has_event(v, event)),
        Value::Array(items) => items.iter().any(|v| has_event(v, event)),
        _ => false,
    }
}

/// A file to write: what is there now and what will replace it.
pub struct Change {
    pub file: PathBuf,
    pub old: Option<String>,
    /// `None` deletes the file (one egrix owns as a whole).
    pub new: Option<String>,
}

impl Change {
    pub fn is_noop(&self) -> bool {
        self.old == self.new
    }
}

/// What installing the guard for `agent` would write. Reads, never writes.
pub fn plan(agent: Hook, paths: &Paths) -> Result<Change> {
    let t = target(agent, &paths.home);
    let old = match std::fs::read_to_string(&t.file) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", t.file.display())),
    };
    let new = match agent {
        // Files of egrix's own: the whole file is the template.
        Hook::Copilot | Hook::Opencode => template(agent).to_string(),
        Hook::Claude | Hook::Codex | Hook::Gemini | Hook::Antigravity => {
            let existing = match old.as_deref().map(str::trim) {
                None | Some("") => Value::Object(Map::new()),
                Some(text) => serde_json::from_str(text).with_context(|| {
                    format!(
                        "{} is not valid JSON, so egrix will not rewrite it. Fix it, or merge `egrix guard {} --print-config` by hand",
                        paths.tilde(&t.file),
                        name(agent)
                    )
                })?,
            };
            let template: Value = serde_json::from_str(template(agent)).expect("bundled guard configs are valid JSON");
            let merged =
                if agent == Hook::Antigravity { merge_antigravity(existing, &template)? } else { merge_settings(existing, &template)? };
            serde_json::to_string_pretty(&merged)? + "\n"
        }
    };
    Ok(Change { file: t.file, old, new: Some(new) })
}

/// What uninstalling the guard for `agent` would change. Reads, never writes.
/// Files egrix owns as a whole are deleted; merged files lose only egrix's
/// hooks and deny rules, keeping every other setting and hook.
pub fn plan_remove(agent: Hook, paths: &Paths) -> Result<Change> {
    let t = target(agent, &paths.home);
    let old = match std::fs::read_to_string(&t.file) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Change { file: t.file, old: None, new: None });
        }
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", t.file.display())),
    };
    let text = old.as_deref().unwrap_or_default();
    let new = match agent {
        // Files of egrix's own: the whole file goes.
        Hook::Copilot | Hook::Opencode => None,
        Hook::Claude | Hook::Codex | Hook::Gemini | Hook::Antigravity => {
            let mut json: Value = serde_json::from_str(text)
                .with_context(|| format!("{} is not valid JSON, so egrix will not rewrite it", paths.tilde(&t.file)))?;
            let changed = if agent == Hook::Antigravity {
                json.as_object_mut().context("the hooks file is not a JSON object")?.remove("egrix-guard").is_some()
            } else {
                strip_settings(&mut json, agent)?
            };
            Some(if changed { serde_json::to_string_pretty(&json)? + "\n" } else { text.to_string() })
        }
    };
    Ok(Change { file: t.file, old, new })
}

/// Remove every hook that runs `egrix guard` and, for Claude Code, the deny
/// rules egrix added. Returns whether anything changed.
fn strip_settings(json: &mut Value, agent: Hook) -> Result<bool> {
    let template: Value = serde_json::from_str(template(agent)).expect("bundled guard configs are valid JSON");
    let Some(root) = json.as_object_mut() else { bail!("the settings file is not a JSON object") };
    let mut changed = false;
    if let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) {
        let mut emptied = Vec::new();
        for (event, groups) in hooks.iter_mut() {
            let Some(list) = groups.as_array_mut() else { continue };
            if strip_list(list) {
                changed = true;
                if list.is_empty() {
                    emptied.push(event.clone());
                }
            }
        }
        for event in emptied {
            hooks.remove(&event);
        }
    }
    if let Some(rules) = template["permissions"]["deny"].as_array() {
        let mut emptied = false;
        if let Some(deny) = root.get_mut("permissions").and_then(|p| p.get_mut("deny")).and_then(Value::as_array_mut) {
            let before = deny.len();
            deny.retain(|rule| !rules.contains(rule));
            if deny.len() != before {
                changed = true;
                emptied = deny.is_empty();
            }
        }
        if emptied {
            if let Some(permissions) = root.get_mut("permissions").and_then(Value::as_object_mut) {
                permissions.remove("deny");
                if permissions.is_empty() {
                    root.remove("permissions");
                }
            }
        }
    }
    if changed {
        if root.get("hooks").and_then(Value::as_object).is_some_and(Map::is_empty) {
            root.remove("hooks");
        }
        if root.get("permissions").and_then(Value::as_object).is_some_and(Map::is_empty) {
            root.remove("permissions");
        }
    }
    Ok(changed)
}

/// Whether an object is a hook (or a group holding hooks) that runs egrix.
fn is_egrix_hook(hook: &Value) -> bool {
    hook.get("command").and_then(Value::as_str).is_some_and(|c| c.contains("egrix guard")) || hook.to_string().contains("egrix guard")
}

/// Drop egrix's entries from one hook event list, and any group left empty.
fn strip_list(list: &mut Vec<Value>) -> bool {
    let mut changed = false;
    let mut kept = Vec::with_capacity(list.len());
    for mut group in std::mem::take(list) {
        if let Some(hooks) = group.get_mut("hooks").and_then(Value::as_array_mut) {
            let before = hooks.len();
            hooks.retain(|h| !is_egrix_hook(h));
            if hooks.len() != before {
                changed = true;
                if hooks.is_empty() {
                    continue;
                }
            }
            kept.push(group);
        } else if is_egrix_hook(&group) {
            changed = true;
        } else {
            kept.push(group);
        }
    }
    *list = kept;
    changed
}

/// Settings in the shape Claude Code, Codex and Gemini CLI share: add each hook
/// event egrix needs that has no egrix command yet and, for Claude Code, the
/// `Read` deny rules that are missing. Nothing is removed.
fn merge_settings(mut settings: Value, template: &Value) -> Result<Value> {
    let Some(root) = settings.as_object_mut() else { bail!("the settings file is not a JSON object") };
    let hooks = root.entry("hooks").or_insert_with(|| Value::Object(Map::new()));
    let Some(hooks) = hooks.as_object_mut() else { bail!("`hooks` in the settings file is not an object") };
    for (event, groups) in template["hooks"].as_object().into_iter().flatten() {
        let list = hooks.entry(event.clone()).or_insert_with(|| Value::Array(Vec::new()));
        let Some(list) = list.as_array_mut() else { bail!("`hooks.{event}` in the settings file is not a list") };
        if !list.iter().any(|g| g.to_string().contains("egrix guard")) {
            list.extend(groups.as_array().into_iter().flatten().cloned());
        }
    }
    let Some(rules) = template["permissions"]["deny"].as_array() else { return Ok(settings) };
    let permissions = root.entry("permissions").or_insert_with(|| Value::Object(Map::new()));
    let Some(permissions) = permissions.as_object_mut() else { bail!("`permissions` in the settings file is not an object") };
    let deny = permissions.entry("deny").or_insert_with(|| Value::Array(Vec::new()));
    let Some(deny) = deny.as_array_mut() else { bail!("`permissions.deny` in the settings file is not a list") };
    for rule in rules {
        if !deny.contains(rule) {
            deny.push(rule.clone());
        }
    }
    Ok(settings)
}

/// Antigravity hooks: egrix's hooks live under their own `egrix-guard` key,
/// which is replaced as a whole; every other key stays.
fn merge_antigravity(mut hooks: Value, template: &Value) -> Result<Value> {
    let Some(root) = hooks.as_object_mut() else { bail!("the hooks file is not a JSON object") };
    for (key, block) in template.as_object().into_iter().flatten() {
        root.insert(key.clone(), block.clone());
    }
    Ok(hooks)
}

/// Write a planned change. The previous file, if any, is kept as
/// `<name>.egrix-bak`; returns its path.
pub fn apply(change: &Change) -> Result<Option<PathBuf>> {
    if let Some(dir) = change.file.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    // The settings file and its backup can hold credentials; keep the mode the
    // user chose instead of falling back to the process umask.
    let permissions = std::fs::metadata(&change.file).ok().map(|m| m.permissions());
    let backup = match &change.old {
        Some(old) => {
            let mut name = change.file.file_name().unwrap_or_default().to_os_string();
            name.push(".egrix-bak");
            let backup = change.file.with_file_name(name);
            std::fs::write(&backup, old).with_context(|| format!("cannot write {}", backup.display()))?;
            if let Some(p) = &permissions {
                let _ = std::fs::set_permissions(&backup, p.clone());
            }
            Some(backup)
        }
        None => None,
    };
    if let Some(new) = &change.new {
        let mut tmp = change.file.clone().into_os_string();
        tmp.push(".egrix-tmp");
        let tmp = PathBuf::from(tmp);
        std::fs::write(&tmp, new).with_context(|| format!("cannot write {}", tmp.display()))?;
        if let Some(p) = permissions {
            let _ = std::fs::set_permissions(&tmp, p);
        }
        std::fs::rename(&tmp, &change.file).with_context(|| format!("cannot replace {}", change.file.display()))?;
    } else if change.old.is_some() {
        std::fs::remove_file(&change.file).with_context(|| format!("cannot remove {}", change.file.display()))?;
    }
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn paths(home: &Path) -> Paths {
        Paths { home: home.to_path_buf(), config: home.join(".config/egrix"), data: home.join(".local/share/egrix") }
    }

    #[test]
    fn claude_merge_keeps_the_users_hooks_and_adds_only_what_is_missing() {
        let mine = json!({
            "model": "opus",
            "hooks": { "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "my-linter" }] }] },
            "permissions": { "deny": ["Read(.env)", "Bash(rm -rf *)"] },
        });
        let template: Value = serde_json::from_str(template(Hook::Claude)).unwrap();
        let merged = merge_settings(mine, &template).unwrap();
        assert_eq!(merged["model"], "opus");
        let pre = merged["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2, "the user's hook stays and egrix's is added");
        assert!(merged["hooks"]["PostToolUse"].to_string().contains("egrix guard claude"));
        let deny = merged["permissions"]["deny"].as_array().unwrap();
        assert_eq!(deny.iter().filter(|r| *r == "Read(.env)").count(), 1, "no duplicate rules");
        assert!(deny.contains(&json!("Bash(rm -rf *)")));

        let again = merge_settings(merged.clone(), &template).unwrap();
        assert_eq!(again, merged, "installing twice changes nothing");
    }

    #[test]
    fn status_tells_on_partial_off_and_missing_agents_apart() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        assert_eq!(status(Hook::Claude, &p).0, Status::NoAgent);
        std::fs::create_dir_all(dir.path().join(".claude")).unwrap();
        assert_eq!(status(Hook::Claude, &p).0, Status::Off);

        // A config from before PostToolUse was added.
        let old = json!({ "hooks": {
            "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "egrix guard claude" }] }],
            "PreToolUse": [{ "hooks": [{ "type": "command", "command": "egrix guard claude" }] }],
        }});
        std::fs::write(dir.path().join(".claude/settings.json"), old.to_string()).unwrap();
        assert_eq!(status(Hook::Claude, &p).0, Status::Partial(vec!["PostToolUse"]));

        let change = plan(Hook::Claude, &p).unwrap();
        let backup = apply(&change).unwrap().unwrap();
        assert_eq!(status(Hook::Claude, &p).0, Status::On);
        assert_eq!(std::fs::read_to_string(backup).unwrap(), old.to_string());
        assert!(plan(Hook::Claude, &p).unwrap().is_noop());
    }

    #[cfg(unix)]
    #[test]
    fn apply_keeps_the_permissions_of_the_settings_file_and_its_backup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let file = dir.path().join(".claude/settings.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, r#"{"env":{"TOKEN":"secret"}}"#).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let backup = apply(&plan(Hook::Claude, &p).unwrap()).unwrap().unwrap();

        for path in [&file, &backup] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} must stay owner-only", path.display());
        }
    }

    #[test]
    fn a_file_that_is_not_json_is_never_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".gemini/config/hooks.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "{ broken").unwrap();
        assert!(plan(Hook::Antigravity, &paths(dir.path())).is_err());
        assert!(matches!(status(Hook::Antigravity, &paths(dir.path())).0, Status::Unreadable(_)));
    }

    #[test]
    fn remove_strips_only_egrixs_hooks_and_rules() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let settings = dir.path().join(".claude/settings.json");
        std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
        let mine = json!({
            "model": "opus",
            "hooks": {
                "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "my-linter" }] }],
                "Stop": [{ "hooks": [{ "type": "command", "command": "notify" }] }],
            },
            "permissions": { "deny": ["Read(secrets.txt)"] },
        });
        std::fs::write(&settings, serde_json::to_string_pretty(&mine).unwrap()).unwrap();
        let before = std::fs::read_to_string(&settings).unwrap();

        let change = plan_remove(Hook::Claude, &p).unwrap();
        assert!(change.is_noop(), "nothing to remove before installing");
        assert_eq!(std::fs::read_to_string(&settings).unwrap(), before);

        apply(&plan(Hook::Claude, &p).unwrap()).unwrap();
        let change = plan_remove(Hook::Claude, &p).unwrap();
        assert!(!change.is_noop());
        apply(&change).unwrap();
        assert_eq!(status(Hook::Claude, &p).0, Status::Off);

        let removed: Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(removed, mine, "only egrix's hooks and deny rules are removed");
        assert!(dir.path().join(".claude/settings.json.egrix-bak").exists());
        assert!(plan_remove(Hook::Claude, &p).unwrap().is_noop());
    }

    #[test]
    fn remove_deletes_owned_files_and_keeps_the_antigravity_egrix_key_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        for agent in [Hook::Copilot, Hook::Opencode] {
            apply(&plan(agent, &p).unwrap()).unwrap();
            let change = plan_remove(agent, &p).unwrap();
            assert_eq!(change.new, None);
            apply(&change).unwrap();
            assert!(!change.file.exists(), "{}", change.file.display());
            assert!(plan_remove(agent, &p).unwrap().is_noop());
        }

        let file = dir.path().join(".gemini/config/hooks.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let mine = json!({ "my-hooks": { "enabled": true } });
        std::fs::write(&file, serde_json::to_string(&mine).unwrap()).unwrap();
        apply(&plan(Hook::Antigravity, &p).unwrap()).unwrap();
        apply(&plan_remove(Hook::Antigravity, &p).unwrap()).unwrap();
        let left: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(left, mine);
    }

    #[test]
    fn remove_never_rewrites_a_file_that_is_not_json() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".gemini/config/hooks.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "{ broken").unwrap();
        assert!(plan_remove(Hook::Antigravity, &paths(dir.path())).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{ broken");
    }

    #[test]
    fn antigravity_and_own_files_install_whole() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let file = dir.path().join(".gemini/config/hooks.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, json!({ "my-hooks": { "enabled": true } }).to_string()).unwrap();
        apply(&plan(Hook::Antigravity, &p).unwrap()).unwrap();
        let merged: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert!(merged["my-hooks"]["enabled"].as_bool().unwrap());
        assert_eq!(status(Hook::Antigravity, &p).0, Status::On);

        // Gemini CLI keeps its hooks inside the user's settings.
        let settings = dir.path().join(".gemini/settings.json");
        std::fs::write(&settings, json!({ "theme": "Dracula" }).to_string()).unwrap();
        apply(&plan(Hook::Gemini, &p).unwrap()).unwrap();
        let merged: Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(merged["theme"], "Dracula");
        assert!(merged.get("permissions").is_none(), "only Claude Code has deny rules");
        assert_eq!(status(Hook::Gemini, &p).0, Status::On);

        for agent in [Hook::Copilot, Hook::Opencode, Hook::Codex] {
            apply(&plan(agent, &p).unwrap()).unwrap();
            assert_eq!(status(agent, &p).0, Status::On, "{agent:?}");
        }
    }
}
