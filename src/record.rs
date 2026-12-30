//! The transcript around one finding, for reading on screen: each record as the
//! conversation it holds, with its own line breaks, and the record of the
//! finding as indented JSON. Every secret is redacted before it leaves here.

use crate::context::Redactor;
use crate::rules::RuleSet;
use crate::text::{find_ignoring_case, strip_colors};
use anyhow::{Context, Result};
use serde_json::{Map, Value};
use std::path::Path;

/// Lines kept on each side of the finding, and characters kept of one line:
/// tool output can run to megabytes.
const MAX_LINES: usize = 300;
const MAX_CHARS: usize = 2000;
/// What a neighbouring record shows of itself.
const NEIGHBOUR_LINES: usize = 3;
const NEIGHBOUR_CHARS: usize = 240;

/// One record as conversation. Without `parts` it is bookkeeping.
#[derive(Debug, PartialEq)]
pub struct Record {
    /// Line of the file, 1-based.
    pub number: usize,
    /// Who spoke, or the kind of record.
    pub role: String,
    /// `HH:MM` in UTC, when the record says.
    pub time: String,
    pub parts: Vec<Part>,
    pub hit: bool,
}

/// One message, tool call or tool result.
#[derive(Debug, PartialEq)]
pub struct Part {
    pub label: String,
    pub lines: Vec<String>,
}

#[derive(Default)]
pub struct Excerpt {
    pub records: Vec<Record>,
    /// The record of the finding as it is stored, indented.
    pub raw: Vec<String>,
}

/// The record at `line` (1-based) with `radius` records around it. `needle` is
/// what stays in view when a text is cut: a host, or a secret's preview.
pub fn read(file: &Path, line: usize, needle: &str, rules: &RuleSet, radius: usize) -> Result<Excerpt> {
    let bytes = std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    let content = String::from_utf8_lossy(&bytes);
    let first = line.saturating_sub(radius).max(1);
    let lines: Vec<&str> = content.lines().skip(first - 1).take(line - first + radius + 1).collect();
    let redactor = Redactor::new(rules, &lines);
    let records = lines.iter().enumerate().map(|(i, raw)| record(raw, first + i, first + i == line, needle, &redactor)).collect();
    let raw = match lines.get(line - first) {
        Some(hit) => match serde_json::from_str::<Value>(hit) {
            Ok(value @ Value::Object(_)) => serde_json::to_string_pretty(&value)?,
            // A file that is one large JSON document, or plain text.
            _ => lines.join("\n"),
        },
        None => String::new(),
    };
    Ok(Excerpt { records, raw: fit(&redactor.clean(&raw), needle, MAX_LINES, MAX_CHARS) })
}

fn record(raw: &str, number: usize, hit: bool, needle: &str, redactor: &Redactor) -> Record {
    let value = serde_json::from_str::<Value>(raw).ok().filter(Value::is_object);
    let mut texts = Vec::new();
    let (mut role, mut time) = (String::new(), String::new());
    match &value {
        Some(value) => {
            // Claude keeps the turn in `message`; Codex rollouts keep it in `payload`.
            let message = value.get("message").or_else(|| value.get("payload")).filter(|m| !m.is_null()).unwrap_or(value);
            let name = ["role", "type", "kind"].iter().find_map(|k| message.get(k).or_else(|| value.get(k)).and_then(Value::as_str));
            role = name.unwrap_or_default().to_string();
            let stamp = value.get("timestamp").and_then(Value::as_str).unwrap_or_default();
            time = stamp.split_once('T').and_then(|(_, t)| t.get(..5)).unwrap_or_default().to_string();
            speech(message, &mut texts);
        }
        None => texts.extend(loose_line(raw)),
    }
    let clean = |(label, text): (String, String)| (redactor.clean(&label), redactor.clean(&text));
    let mut texts: Vec<(String, String)> = texts.into_iter().map(clean).filter(|(_, text)| !text.trim().is_empty()).collect();
    if let (true, Some(value)) = (hit, &value) {
        // The finding can sit outside the conversation, such as in the copy
        // Claude keeps of a tool's result. Say where, and show it.
        if !needle.is_empty() && !texts.iter().any(|(_, text)| find_ignoring_case(text, needle).is_some()) {
            let mut found = None;
            locate(value, String::new(), &mut |path, text| {
                let text = redactor.clean(text);
                let here = found.is_none() && find_ignoring_case(&text, needle).is_some();
                if here {
                    found = Some((redactor.clean(path), text));
                }
            });
            texts.extend(found);
        }
    }
    let (lines, chars) = if hit { (MAX_LINES, MAX_CHARS) } else { (NEIGHBOUR_LINES, NEIGHBOUR_CHARS) };
    let mut parts: Vec<Part> = texts.into_iter().map(|(label, text)| Part { label, lines: fit(&text, needle, lines, chars) }).collect();
    if !hit && parts.len() > NEIGHBOUR_LINES {
        parts.truncate(NEIGHBOUR_LINES);
    }
    Record { number, role: redactor.clean(&role), time, parts, hit }
}

/// What was said or done in a message: (label, text) for each piece.
fn speech(value: &Value, out: &mut Vec<(String, String)>) {
    let map = match value {
        Value::String(text) => return out.push((String::new(), text.clone())),
        Value::Array(items) => return items.iter().for_each(|v| speech(v, out)),
        Value::Object(map) => map,
        _ => return,
    };
    let field = |keys: &[&str]| keys.iter().find_map(|k| map.get(*k)).filter(|v| !v.is_null());
    let kind = map.get("type").and_then(Value::as_str).unwrap_or_default();
    // `tool_use` (Claude), `function_call` and friends (Codex, Gemini).
    if let Some(input) = field(&["input", "arguments", "args"]) {
        let name = map.get("name").and_then(Value::as_str).unwrap_or("tool call");
        return out.push((name.to_string(), arguments(input)));
    }
    if kind.ends_with("_output") || kind.ends_with("_result") {
        if let Some(result) = field(&["output", "content", "result"]) {
            let mut texts = Vec::new();
            speech(result, &mut texts);
            let text = if texts.is_empty() { arguments(result) } else { texts.into_iter().map(|(_, t)| t).collect::<Vec<_>>().join("\n") };
            return out.push(("result".into(), text));
        }
    }
    for (key, value) in map {
        match key.as_str() {
            "text" | "content" | "parts" | "output" | "stdout" | "stderr" | "prompt" | "query" | "body" | "url" | "description"
            | "file_path" => speech(value, out),
            "thinking" | "summary" => {
                let from = out.len();
                speech(value, out);
                out[from..].iter_mut().for_each(|(label, _)| *label = "thinking".into());
            }
            "command" => out.push(("command".into(), arguments(value))),
            // A tool's result, or opencode's `state`, one level down.
            "result" | "functionCall" | "functionResponse" | "response" | "state" | "message" => speech(value, out),
            _ => {}
        }
    }
}

/// The input of a tool, one `name: value` per line. A command stands alone.
fn arguments(value: &Value) -> String {
    match value {
        Value::String(text) => match serde_json::from_str::<Value>(text) {
            // Codex stores the arguments as JSON inside a string.
            Ok(nested @ (Value::Object(_) | Value::Array(_))) => arguments(&nested),
            _ => text.clone(),
        },
        Value::Array(items) if items.iter().all(Value::is_string) => items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "),
        Value::Object(map) => pairs(map),
        other => other.to_string(),
    }
}

fn pairs(map: &Map<String, Value>) -> String {
    let line = |(key, value): (&String, &Value)| {
        let text = arguments(value);
        if key == "command" || key == "cmd" {
            text
        } else if text.contains('\n') {
            format!("{key}:\n{text}")
        } else {
            format!("{key}: {text}")
        }
    };
    map.iter().map(line).collect::<Vec<_>>().join("\n")
}

/// A line that is not a record: plain text, or a piece of a file that is one
/// indented JSON document, where only a line with a text of its own says something.
fn loose_line(raw: &str) -> Option<(String, String)> {
    let line = raw.trim().trim_end_matches(',');
    if line.chars().all(|c| "{}[] ".contains(c)) || line.ends_with("\": {") || line.ends_with("\": [") {
        return None;
    }
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&format!("{{{line}}}")) {
        let (key, value) = map.iter().next()?;
        return Some((key.clone(), arguments(value)));
    }
    Some((String::new(), raw.to_string()))
}

/// Call `visit` with the path and text of every string in `value`.
fn locate(value: &Value, path: String, visit: &mut impl FnMut(&str, &str)) {
    let join = |key: &str| if path.is_empty() { key.to_string() } else { format!("{path}.{key}") };
    match value {
        Value::String(text) => visit(&path, text),
        Value::Array(items) => items.iter().enumerate().for_each(|(i, v)| locate(v, join(&i.to_string()), visit)),
        Value::Object(map) => map.iter().for_each(|(k, v)| locate(v, join(k), visit)),
        _ => {}
    }
}

/// `text` as lines a terminal can show, at most `max` on each side of `needle`
/// (or `max` from the top without it), each cut to `chars` characters.
fn fit(text: &str, needle: &str, max: usize, chars: usize) -> Vec<String> {
    let text = strip_colors(text);
    let lines: Vec<String> = text.trim_matches(['\n', '\r']).lines().map(|l| expand_tabs(l.trim_end())).collect();
    let at = lines.iter().position(|l| find_ignoring_case(l, needle).is_some());
    let start = at.map_or(0, |i| i.saturating_sub(max));
    let end = at.map_or(max, |i| i + max + 1).min(lines.len());
    let more = |n: usize| format!("… {n} more {}", if n == 1 { "line" } else { "lines" });
    let mut out = Vec::new();
    if start > 0 {
        out.push(more(start));
    }
    out.extend(lines[start..end].iter().map(|l| cut(l, needle, chars)));
    if end < lines.len() {
        out.push(more(lines.len() - end));
    }
    out
}

/// `line` with each tab filled up to the next multiple of four columns.
fn expand_tabs(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut column = 0;
    for c in line.chars() {
        let width = if c == '\t' { 4 - column % 4 } else { 1 };
        if c == '\t' {
            out.push_str(&"    "[..width]);
        } else {
            out.push(c);
        }
        column += width;
    }
    out
}

/// At most `max` characters of `line`, around `needle` when it holds it.
fn cut(line: &str, needle: &str, max: usize) -> String {
    let count = line.chars().count();
    if count <= max {
        return line.to_string();
    }
    let at = find_ignoring_case(line, needle).map_or(0, |(start, _)| line[..start].chars().count());
    let start = at.saturating_sub(max / 3).min(count - max);
    let body: String = line.chars().skip(start).take(max).collect();
    format!("{}{body}{}", if start > 0 { "…" } else { "" }, if start + max < count { "…" } else { "" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::preview;
    use serde_json::json;

    /// Built at run time so this file never holds something shaped like a key.
    fn value() -> String {
        ["Zx81", "kQ7m", "Lp29", "vTr4", "Bn6c"].concat()
    }

    fn excerpt(lines: &[String], line: usize, needle: &str) -> Excerpt {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.jsonl");
        std::fs::write(&file, lines.join("\n")).unwrap();
        read(&file, line, needle, &RuleSet::bundled(), 4).unwrap()
    }

    fn shown(e: &Excerpt) -> String {
        format!("{:?}\n{}", e.records, e.raw.join("\n"))
    }

    #[test]
    fn a_tool_result_keeps_its_lines_and_the_raw_record_its_fields() {
        let text = format!("admin:\n\texistingSecret: {}\n  userKey: admin-user", value());
        let hit = json!({"type": "user", "uuid": "u-1", "timestamp": "2026-12-10T04:48:24.465Z",
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": text}]}});
        let e = excerpt(&[json!({"type": "mode", "mode": "normal"}).to_string(), hit.to_string()], 2, &preview(&value()));
        assert!(e.records[0].parts.is_empty(), "bookkeeping says nothing");
        let r = &e.records[1];
        assert_eq!((r.number, r.role.as_str(), r.time.as_str(), r.hit), (2, "user", "04:48", true));
        let secret = format!("    existingSecret: {}", preview(&value()));
        assert_eq!(r.parts, [Part { label: "result".into(), lines: vec!["admin:".into(), secret, "  userKey: admin-user".into()] }]);
        assert!(e.raw.contains(&"  \"uuid\": \"u-1\",".to_string()), "{:?}", e.raw);
        assert!(!shown(&e).contains(&value()));
    }

    #[test]
    fn a_secret_known_only_by_its_key_stays_hidden_once_the_key_is_gone() {
        let nested = json!({"password": value(), "command": "deploy"}).to_string();
        for input in [json!({"password": value()}), json!(nested)] {
            let call = json!({"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "tool_use", "name": "Deploy", "input": input}, {"type": "text", "text": format!("used {}", value())}]}});
            let e = excerpt(&[call.to_string()], 1, &preview(&value()));
            assert!(!shown(&e).contains(&value()), "{}", shown(&e));
            assert_eq!(e.records[0].parts[0].label, "Deploy");
            assert!(e.records[0].parts[0].lines[0].contains(&preview(&value())), "{:?}", e.records);
        }
    }

    #[test]
    fn a_finding_outside_the_conversation_is_shown_with_its_path() {
        let hit = json!({"type": "user", "message": {"role": "user", "content": "done"},
            "toolUseResult": {"files": [{"original": "see https://file.io/x"}]}});
        let e = excerpt(&[hit.to_string()], 1, "file.io");
        let part = &e.records[0].parts[1];
        assert_eq!((part.label.as_str(), part.lines[0].as_str()), ("toolUseResult.files.0.original", "see https://file.io/x"));
    }

    #[test]
    fn codex_calls_and_indented_documents_read_as_text() {
        let call = json!({"type": "response_item", "payload": {"type": "function_call", "name": "shell",
            "arguments": "{\"command\":[\"ls\",\"-la\"],\"workdir\":\"/src\"}"}});
        let e = excerpt(&[call.to_string()], 1, "");
        assert_eq!(e.records[0].parts, [Part { label: "shell".into(), lines: vec!["ls -la".into(), "workdir: /src".into()] }]);
        let document = serde_json::to_string_pretty(&json!({"messages": [{"content": "a\nb"}]})).unwrap();
        let lines: Vec<String> = document.lines().map(String::from).collect();
        let e = excerpt(&lines, 4, "");
        assert_eq!(e.records[3].parts, [Part { label: "content".into(), lines: vec!["a".into(), "b".into()] }]);
        assert!(e.records[0].parts.is_empty() && e.records[1].parts.is_empty());
        assert_eq!(e.raw, lines);
    }

    #[test]
    fn long_texts_are_cut_around_the_finding() {
        let mut lines: Vec<String> = (0..1000).map(|i| format!("row {i}")).collect();
        lines[700] = format!("{}NEEDLE{}", "a".repeat(5000), "İ".repeat(5000));
        let out = fit(&lines.join("\n"), "needle", MAX_LINES, MAX_CHARS);
        assert_eq!(out[0], "… 400 more lines");
        assert!(out[1 + MAX_LINES].contains("NEEDLE") && out[1 + MAX_LINES].chars().count() <= MAX_CHARS + 2);
        assert_eq!(fit("a\nb\nc\nd", "", 3, 9), ["a", "b", "c", "… 1 more line"]);
        assert_eq!(fit("9\ta\n10\ta", "", 3, 9), ["9   a", "10  a"]);
        assert_eq!(fit("\x1b[1;31mred\x1b[0m", "", 3, 9), ["red"]);
    }
}
