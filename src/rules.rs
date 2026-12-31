//! Secret rules: loading, matching and redaction. Pure over text, so the whole
//! rule set is testable without touching the filesystem.

use crate::model::Severity;
use crate::policy::FileSpec;
use crate::text::blank_separators;
use regex::{Regex, RegexSet};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const BUNDLED: &str = include_str!("../assets/rules/secrets.toml");

/// One rule file, the user's or a repository's.
#[derive(Default, Deserialize)]
pub struct RuleFile {
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    #[serde(default)]
    pub files: Vec<FileSpec>,
}

#[derive(Clone, Deserialize)]
pub struct RuleSpec {
    pub id: String,
    pattern: String,
    #[serde(default)]
    severity: Severity,
    #[serde(default)]
    capture: usize,
    #[serde(default)]
    min_entropy: f64,
    exclude: Option<String>,
    /// Only in this repository, in the user's own files.
    pub repo: Option<String>,
}

impl RuleSpec {
    /// A rule that matches exactly these values.
    pub fn literals(id: &str, values: &[String]) -> Self {
        let pattern = values.iter().map(|v| regex::escape(v)).collect::<Vec<_>>().join("|");
        Self { id: id.to_string(), pattern, severity: Severity::High, capture: 0, min_entropy: 0.0, exclude: None, repo: None }
    }
}

pub struct Rule {
    pub id: String,
    pub severity: Severity,
    pub pattern: String,
    re: Regex,
    capture: usize,
    min_entropy: f64,
    /// Values that match but are no secret, such as a provider's documented example.
    exclude: Option<Regex>,
    pub bundled: bool,
}

/// One secret found in a line.
#[derive(Debug, PartialEq)]
pub struct Hit<'a> {
    pub rule: usize,
    pub value: &'a str,
}

pub struct RuleSet {
    rules: Vec<Rule>,
    /// Answers "does any rule match this line" in one pass, so the per-rule
    /// capture search only runs on the rare line that holds a candidate.
    prefilter: Option<RegexSet>,
    /// Problems found while loading user rules, for the caller to print.
    pub warnings: Vec<String>,
}

impl RuleSet {
    #[cfg(test)]
    pub fn bundled() -> Self {
        Self::with(Vec::new())
    }

    /// Bundled rules plus `user`. A user rule with a bundled id replaces it.
    pub fn with(user: Vec<RuleSpec>) -> Self {
        Self::build(parse(BUNDLED, "bundled rules").map(|f| f.rules).unwrap_or_default(), user, Vec::new())
    }

    fn build(bundled: Vec<RuleSpec>, user: Vec<RuleSpec>, mut warnings: Vec<String>) -> Self {
        let mut rules: Vec<Rule> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let tagged = bundled.into_iter().map(|s| (s, true)).chain(user.into_iter().map(|s| (s, false)));
        for (spec, is_bundled) in tagged {
            let re = match Regex::new(&spec.pattern) {
                Ok(re) => re,
                Err(e) => {
                    warnings.push(format!("rule `{}` skipped: invalid pattern ({e})", spec.id));
                    continue;
                }
            };
            if spec.capture >= re.captures_len() {
                warnings.push(format!("rule `{}` skipped: no capture group {}", spec.id, spec.capture));
                continue;
            }
            let exclude = match spec.exclude.as_deref().map(Regex::new).transpose() {
                Ok(exclude) => exclude,
                Err(e) => {
                    warnings.push(format!("rule `{}` skipped: invalid exclude ({e})", spec.id));
                    continue;
                }
            };
            let rule = Rule {
                id: spec.id.clone(),
                severity: spec.severity,
                pattern: spec.pattern,
                re,
                capture: spec.capture,
                min_entropy: spec.min_entropy,
                exclude,
                bundled: is_bundled,
            };
            match index.get(&spec.id) {
                Some(&i) => rules[i] = rule,
                None => {
                    index.insert(spec.id, rules.len());
                    rules.push(rule);
                }
            }
        }
        let prefilter = RegexSet::new(rules.iter().map(|r| r.re.as_str())).ok();
        Self { rules, prefilter, warnings }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn rule(&self, i: usize) -> &Rule {
        &self.rules[i]
    }

    /// Every secret in one line. Rule order is priority: when two rules match
    /// the same value, the earlier (more specific) one keeps it.
    pub fn find<'a>(&self, line: &'a str) -> Vec<Hit<'a>> {
        self.search(line, &blank_separators(line), false)
    }

    /// Every value a rule matches, whatever egrix thinks of it now: excluded
    /// examples, values read without blanking separators, as versions up to
    /// 0.5.2 recorded them, and values without the `-` or `=` they end in, as
    /// versions up to 0.9.0 did. For finding a value that was masked back then.
    pub fn find_recorded<'a>(&self, line: &'a str) -> Vec<Hit<'a>> {
        let mut hits = self.search(line, &blank_separators(line), true);
        hits.extend(self.search(line, line, true));
        let cut = |h: &Hit<'a>| Hit { rule: h.rule, value: h.value.trim_end_matches(['-', '=']) };
        hits.extend(hits.iter().filter(|h| h.value.ends_with(['-', '='])).map(cut).collect::<Vec<_>>());
        hits
    }

    /// Match against `view`, which has the same byte offsets as `line`, and
    /// return slices of `line`.
    fn search<'a>(&self, line: &'a str, view: &str, keep_excluded: bool) -> Vec<Hit<'a>> {
        let matched = self.prefilter.as_ref().map(|set| set.matches(view));
        if matched.as_ref().is_some_and(|m| !m.matched_any()) {
            return Vec::new();
        }
        let (mut hits, mut headers): (Vec<Hit<'a>>, Vec<Hit<'a>>) = (Vec::new(), Vec::new());
        for (i, rule) in self.rules.iter().enumerate() {
            if matched.as_ref().is_some_and(|m| !m.matched(i)) {
                continue;
            }
            for caps in rule.re.captures_iter(view) {
                let Some(m) = caps.get(rule.capture) else { continue };
                let mut value = &line[m.range()];
                // An empty capture is not a secret. It would also make
                // `fix::replace` loop forever, since an empty needle matches
                // at every position without advancing.
                if value.is_empty() || (rule.min_entropy > 0.0 && entropy(value) < rule.min_entropy) {
                    continue;
                }
                if !keep_excluded && rule.exclude.as_ref().is_some_and(|x| x.is_match(value)) {
                    continue;
                }
                if is_pem_header(value) {
                    headers.push(Hit { rule: i, value });
                    value = &line[m.start()..span_end(line, m.start(), value)];
                    // Base64 can hold something shaped like a token; it is part of the key.
                    hits.retain(|h| !value.contains(h.value));
                }
                if !hits.iter().any(|h| h.value.contains(value) || value.contains(h.value)) {
                    hits.push(Hit { rule: i, value });
                }
            }
        }
        if keep_excluded {
            // Versions up to 0.6 recorded a private key by its header alone.
            hits.append(&mut headers);
        }
        hits
    }

    /// Replace every secret in `text` with its preview. For anything egrix
    /// prints that came out of a transcript.
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for line in text.lines() {
            for hit in self.find(line) {
                let shown = preview(hit.value);
                while let Some(start) = out.find(hit.value) {
                    let end = span_end(&out, start, hit.value);
                    out.replace_range(start..end, &shown);
                    if shown.contains(hit.value) {
                        break;
                    }
                }
            }
        }
        out
    }
}

/// Every `*.toml` in the user's rules directory, in name order, and what was
/// wrong with the ones that could not be read.
pub fn read_dir(dir: &Path) -> (Vec<(PathBuf, RuleFile)>, Vec<String>) {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    paths.sort();
    let (mut files, mut warnings) = (Vec::new(), Vec::new());
    for path in paths {
        match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|c| parse(&c, &path.display().to_string())) {
            Ok(file) => files.push((path, file)),
            Err(e) => warnings.push(e),
        }
    }
    (files, warnings)
}

pub fn parse(content: &str, origin: &str) -> Result<RuleFile, String> {
    toml::from_str::<RuleFile>(content).map_err(|e| format!("{origin}: {}", e.message()))
}

/// Stable id for a secret: safe to store and print, useless for recovering it.
pub fn fingerprint(rule: &str, value: &str) -> String {
    let value = &*identity(value);
    let mut h = Sha256::new();
    h.update(rule.as_bytes());
    h.update([0]);
    h.update(value.as_bytes());
    h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// What makes two values the same secret: the value itself, or the key material
/// of a private key. The same key reads differently when a tool numbers its
/// lines or JSON is nested in JSON, and every key of a kind has the same header.
pub fn identity(value: &str) -> Cow<'_, str> {
    /// Shorter than any full line of a key, longer than what surrounds it.
    const KEY_LINE: usize = 40;
    if !is_pem_header(value) {
        return Cow::Borrowed(value);
    }
    let body: String = blank_separators(value)
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
        .filter(|run| run.len() >= KEY_LINE)
        .collect();
    if body.is_empty() {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(body)
    }
}

/// Short values are fully masked. Longer ones keep four leading and two
/// trailing characters, so two different leaks stay distinguishable.
pub fn preview(value: &str) -> String {
    if is_pem_header(value) {
        return "[private key hidden]".to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "*".repeat(chars.len());
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}{}{tail}", "*".repeat((chars.len() - 6).min(16)))
}

pub fn is_pem_header(value: &str) -> bool {
    value.trim_start().starts_with("-----BEGIN") && value.contains("PRIVATE KEY")
}

/// Where the text of a secret ends. A private key rule matches only the
/// `BEGIN` line, so the span runs through the `END` line of the same kind:
/// hiding the header alone would leave the key body in view. A header that is
/// only mentioned has no body, so the span stops short of another key and of
/// the next record of a transcript instead of swallowing what lies between.
pub fn span_end(content: &str, start: usize, value: &str) -> usize {
    let end = start + value.len();
    let footer = value.trim_start().replacen("BEGIN", "END", 1);
    if !is_pem_header(value) || value.contains("-----END") {
        return end;
    }
    let Some((body, _)) = content[end..].split_once(&footer) else { return end };
    if body.contains("-----BEGIN") || body.lines().skip(1).any(|l| l.trim_start().starts_with('{')) {
        return end;
    }
    end + body.len() + footer.len()
}

fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(set: &RuleSet, line: &str) -> Vec<String> {
        set.find(line).iter().map(|h| set.rule(h.rule).id.clone()).collect()
    }

    /// Built at run time so this file never holds something that looks like a
    /// live credential.
    fn aws_key() -> String {
        format!("AKIA{}", "Q7RZ2MTX4KWP9VBN")
    }

    #[test]
    fn finds_a_secret_at_the_start_of_an_escaped_line() {
        let set = RuleSet::bundled();
        let key = aws_key();
        for line in [
            format!(r#"{{"content":"output:\n{key}\n"}}"#),
            format!(r#"{{"content":"id\t{key}\tx"}}"#),
            format!(r#"{{"content":"{{\"o\":\"a\\n{key}\"}}"}}"#),
            format!(r#"{{"content":"\u001b[32m{key}\u001b[0m"}}"#),
        ] {
            assert_eq!(set.find(&line).iter().map(|h| h.value).collect::<Vec<_>>(), [key.as_str()], "{line}");
        }
    }

    /// A quote inside a transcript is `\"`, or `\\\"` in JSON nested in JSON.
    #[test]
    fn finds_quoted_values_in_a_json_line() {
        let set = RuleSet::bundled();
        let (generic, aws) = ("q8Zx2LmN7pR4tVw9Kc3Jd6Hf", format!("Zk7QpLw3VbN8xTf2YdRm{}", "5HsJc9GuEa4WiKo6PnXq"));
        for (text, rule, value) in [
            (format!(r#"api_key = "{generic}""#), "generic-secret-assignment", generic),
            (format!(r#"{{"client_secret": "{generic}"}}"#), "generic-secret-assignment", generic),
            (format!(r#"AWS_SECRET_ACCESS_KEY="{aws}""#), "aws-secret-access-key", aws.as_str()),
            (format!(r#"{{"SecretAccessKey": "{aws}"}}"#), "aws-secret-access-key", aws.as_str()),
        ] {
            let once = serde_json::to_string(&text).unwrap();
            let twice = serde_json::to_string(&once).unwrap();
            for line in [&text, &once, &twice] {
                let hits = set.find(line);
                assert_eq!(hits.iter().map(|h| h.value).collect::<Vec<_>>(), [value], "{line}");
                assert_eq!(set.rule(hits[0].rule).id, rule);
            }
        }
        // An empty value does not borrow the string after it.
        assert!(set.find(&serde_json::to_string(&format!(r#"password = "" + "{generic}""#)).unwrap()).is_empty());
    }

    #[test]
    fn documented_example_keys_are_not_secrets() {
        let set = RuleSet::bundled();
        assert!(set.find("aws_access_key_id = AKIAIOSFODNN7EXAMPLE").is_empty());
        assert!(set.find("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY").is_empty()); // gitleaks:allow
        assert_eq!(set.find_recorded("key AKIAIOSFODNN7EXAMPLE").first().map(|h| h.value), Some("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn bundled_rules_all_compile() {
        let set = RuleSet::bundled();
        assert!(set.warnings.is_empty(), "{:?}", set.warnings);
        assert!(set.rules().len() > 50);
    }

    /// One in 64 keys of a base64url alphabet ends in `-`, where `\b` never matches.
    #[test]
    fn finds_the_whole_value_when_it_ends_in_a_dash() {
        let set = RuleSet::bundled();
        let body = |n: usize| "a7Kx2QmZ9RtW4LpV".chars().cycle().take(n).collect::<String>();
        for (id, value) in [
            ("google-api-key", format!("AIza{}-", body(34))),
            ("gcp-oauth-client-secret", format!("GOCSPX-{}-", body(27))),
            ("gitlab-pat", format!("glpat-{}-", body(19))),
            ("gitlab-runner-token", format!("GR1348941{}-", body(19))),
            ("llm-api-key", format!("sk-ant-{}--", body(40))),
            ("slack-token", format!("xoxb-{}-", body(30))),
            ("telegram-bot-token", format!("123456789:{}-", body(34))),
            ("sendgrid-key", format!("SG.{}.{}-", body(22), body(42))),
            ("vault-service-token", format!("hvs.{}-", body(24))),
            ("jwt", format!("eyJ{}.{}.{}-", body(16), body(16), body(20))),
            ("grafana-cloud-token", format!("glc_{}==", body(40))),
        ] {
            for line in [value.clone(), format!("key={value}"), format!(r#"{{"o":"{value}\nnext"}}"#), format!("({value}) and {value}")] {
                let hits = set.find(&line);
                assert!(!hits.is_empty() && hits.iter().all(|h| h.value == value), "{id}: {line} -> {hits:?}");
                assert_eq!(set.rule(hits[0].rule).id, id);
            }
            let cut = value.trim_end_matches(['-', '=']);
            assert!(set.find_recorded(&value).iter().any(|h| h.value == cut), "{id}: undo needs the value older versions masked");
        }
        // A dash that follows a value of a known length is not part of it.
        let key = format!("AIza{}", body(35));
        assert_eq!(set.find(&format!("backup-{key}-old.json")).first().map(|h| h.value), Some(key.as_str()));
    }

    #[test]
    fn finds_provider_keys_with_their_own_label() {
        let set = RuleSet::bundled();
        assert_eq!(ids(&set, &format!("key {} here", aws_key())), ["aws-access-key-id"]);
        let token = format!("gh{}_{}", "p", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        assert_eq!(ids(&set, &format!("export GH_TOKEN={token}")), ["github-token"]);
        assert_eq!(ids(&set, "-----BEGIN RSA PRIVATE KEY-----"), ["private-key-block"]);
    }

    #[test]
    fn entropy_gate_rejects_placeholders() {
        let set = RuleSet::bundled();
        assert!(set.find("password = \"aaaaaaaaaaaaaaaaaaaaaaaa\"").is_empty());
        assert_eq!(ids(&set, "api_key = \"q8Zx2LmN7pR4tVw9Kc3Jd6Hf\""), ["generic-secret-assignment"]);
    }

    #[test]
    fn plain_text_has_no_findings() {
        let set = RuleSet::bundled();
        assert!(set.find("fn main() { println!(\"hello\"); }").is_empty());
    }

    #[test]
    fn preview_never_contains_the_middle() {
        let p = preview("AKIAIOSFODNN7EXAMPLE");
        assert!(p.starts_with("AKIA") && p.ends_with("LE") && !p.contains("IOSFODNN"));
        assert_eq!(preview("short"), "*****");
    }

    #[test]
    fn fingerprint_is_stable_and_rule_scoped() {
        assert_eq!(fingerprint("a", "v"), fingerprint("a", "v"));
        assert_ne!(fingerprint("a", "v"), fingerprint("b", "v"));
        assert_eq!(fingerprint("a", "v").len(), 16);
    }

    #[test]
    fn redact_masks_every_secret_in_a_text() {
        let set = RuleSet::bundled();
        let key = aws_key();
        let out = set.redact(&format!("one {key}\ntwo {key}"));
        assert!(!out.contains(&key));
        let pem = set.redact("a -----BEGIN RSA PRIVATE KEY-----\\nMIIbody\\n-----END RSA PRIVATE KEY----- b");
        assert_eq!(pem, "a [private key hidden] b");
    }

    const KEY_KIND: &str = "RSA PRIVATE KEY";

    #[test]
    fn a_private_key_is_told_apart_by_its_body() {
        let set = RuleSet::bundled();
        let id = |line: &str| {
            let hits = set.find(line);
            assert!(hits.len() == 1 && is_pem_header(hits[0].value), "{line}");
            fingerprint("private-key-block", hits[0].value)
        };
        let key = |body: &str| format!("-----BEGIN {KEY_KIND}-----\n{0}\n{0}\n-----END {KEY_KIND}-----", body.repeat(16));
        let numbered: String = key("Aa1b").lines().enumerate().map(|(i, l)| format!("{:6}\t{l}\n", i + 1)).collect();
        let json = |text: &str| serde_json::to_string(text).unwrap();
        let known = id(&json(&key("Aa1b")));
        assert_ne!(known, id(&json(&key("Zz9y"))), "another key with the same header");
        assert_eq!(known, id(&json(&numbered)), "the same key, printed with line numbers");
        assert_eq!(known, id(&json(&json(&key("Aa1b")))), "the same key, in JSON nested in JSON");
        // A rule that comes first can match a piece of the body; the key still wins.
        id(&json(&key(&format!("{}/", aws_key()))));
        // A mention of the header has no body and keeps the id it always had.
        let header = format!("-----BEGIN {KEY_KIND}-----");
        assert_eq!(set.find(&format!("grep '{header}' src"))[0].value, header);
    }

    #[test]
    fn a_mentioned_header_does_not_reach_an_unrelated_footer() {
        let (header, footer) = (&format!("-----BEGIN {KEY_KIND}-----"), format!("-----END {KEY_KIND}-----"));
        for rest in [
            "' src\n-----END CERTIFICATE-----".to_string(),
            format!("' src\"}}\n{{\"text\":\"{footer}"),
            format!("' src {header}\\nMII\\n{footer}"),
        ] {
            assert_eq!(span_end(&format!("{header}{rest}"), 0, header), header.len(), "{rest}");
        }
        let key = format!("{header}\nMII\n{footer}");
        assert_eq!(span_end(&format!("{key}\nafter"), 0, header), key.len(), "a plain text file breaks the lines of a key");
    }

    #[test]
    fn empty_captures_are_not_secrets() {
        let user = parse("[[rules]]\nid='maybe'\npattern='token=(\\w*)'\ncapture=1", "t").unwrap().rules;
        let set = RuleSet::build(Vec::new(), user, Vec::new());
        assert!(set.find("token=").is_empty());
        assert_eq!(set.find("token=abc").len(), 1);
    }

    #[test]
    fn user_rule_replaces_a_bundled_id_and_bad_rules_warn() {
        let user = parse("[[rules]]\nid='jwt'\npattern='NEVER'\n[[rules]]\nid='bad'\npattern='('", "t").unwrap().rules;
        let set = RuleSet::build(parse(BUNDLED, "b").unwrap().rules, user, Vec::new());
        assert_eq!(set.warnings.len(), 1);
        let jwt = set.rules().iter().find(|r| r.id == "jwt").unwrap();
        assert!(!jwt.bundled && jwt.pattern == "NEVER");
    }
}
