//! Where each agent keeps its conversation history. Adding an agent is one
//! entry in `roots`; nothing else in the crate knows a transcript path.

use crate::model::Agent;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Larger files are skipped: transcripts stay far below this, and the cap keeps
/// a stray multi-gigabyte blob out of memory.
const MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;

const TEXT_EXTENSIONS: &[&str] = &["jsonl", "json", "ndjson", "log", "md", "txt", "yaml", "yml"];

struct Root {
    dir: PathBuf,
    /// When set, only the files it accepts are transcripts in this root.
    only: Option<fn(&Path) -> bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Transcript {
    pub agent: Agent,
    pub path: PathBuf,
}

fn roots(agent: Agent, home: &Path) -> Vec<Root> {
    let root =
        |parts: &[&str], only: Option<fn(&Path) -> bool>| Root { dir: parts.iter().fold(home.to_path_buf(), |p, s| p.join(s)), only };
    match agent {
        Agent::Claude => vec![root(&[".claude", "projects"], None)],
        Agent::Codex => vec![root(&[".codex", "sessions"], None)],
        Agent::Gemini => vec![root(&[".gemini", "tmp"], Some(is_gemini_transcript)), root(&[".gemini", "history"], None)],
        Agent::Copilot => vec![root(&[".copilot", "session-state"], None), root(&[".copilot", "logs"], None)],
        Agent::Antigravity => vec![root(&[".gemini", "antigravity"], None)],
        // One JSON file per message part; the text lives there. Session and
        // message files hold metadata only.
        Agent::Opencode => vec![root(&OPENCODE_STORAGE.iter().copied().chain(["part"]).collect::<Vec<_>>(), None)],
    }
}

/// What Gemini CLI keeps per project under `tmp`: the typed prompts
/// (`logs.json`), saved chats (`checkpoint*.json`) and, since it saves every
/// session on its own, `chats/**/*.json` or `.jsonl`.
fn is_gemini_transcript(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let session = name.ends_with(".json") || name.ends_with(".jsonl");
    name == "logs.json"
        || (name.starts_with("checkpoint") && name.ends_with(".json"))
        || (session && path.ancestors().skip(1).any(|dir| dir.file_name().is_some_and(|n| n == "chats")))
}

/// The directory a Gemini CLI transcript belongs to. The transcript does not
/// say; a `.project_root` file in the project's folder does, in versions that
/// write one.
pub fn gemini_project(transcript: &Path) -> Option<String> {
    let root = transcript.ancestors().skip(1).take(4).find_map(|dir| std::fs::read_to_string(dir.join(".project_root")).ok())?;
    Some(root.trim().to_string()).filter(|r| !r.is_empty())
}

/// opencode's JSON storage, used before its SQLite database. The database is
/// not read.
const OPENCODE_STORAGE: [&str; 4] = [".local", "share", "opencode", "storage"];

/// opencode session id -> the directory the session ran in. A part file
/// names its session but not the directory, which only the session file has.
pub fn opencode_sessions(home: &Path) -> HashMap<String, String> {
    let dir = OPENCODE_STORAGE.iter().fold(home.to_path_buf(), |p, s| p.join(s)).join("session");
    let mut out = HashMap::new();
    for entry in WalkDir::new(dir).max_depth(2).follow_links(false).into_iter().flatten() {
        if !entry.file_type().is_file() || entry.path().extension().is_none_or(|e| e != "json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else { continue };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        if let (Some(id), Some(dir)) = (json["id"].as_str(), json["directory"].as_str()) {
            out.insert(id.to_string(), dir.to_string());
        }
    }
    out
}

/// Every transcript file of the selected agents, in a stable order, and how
/// many were left out for being over the size cap.
pub fn discover(home: &Path, only: Option<Agent>) -> (Vec<Transcript>, usize) {
    let mut out = Vec::new();
    let mut too_large = 0;
    for agent in Agent::ALL.into_iter().filter(|a| only.is_none_or(|o| o == *a)) {
        for root in roots(agent, home) {
            for entry in WalkDir::new(&root.dir).follow_links(false).into_iter().flatten() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path();
                let wanted = match root.only {
                    Some(accepts) => accepts(path),
                    None => path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| TEXT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str())),
                };
                let small = entry.metadata().is_ok_and(|m| m.len() <= MAX_FILE_BYTES);
                if wanted && small {
                    out.push(Transcript { agent, path: path.to_path_buf() });
                } else if wanted {
                    too_large += 1;
                }
            }
        }
    }
    out.sort();
    (out, too_large)
}
