//! Asks a credential's own provider whether it still works.
//!
//! Besides the update check, this is the only code that uses the network, and
//! it runs only on an explicit request: `egrix verify` or `v` on the dashboard.
//! Each check is one read-only "who am I" request to the provider's official
//! API, over HTTPS, to a host fixed in this file, with redirects off, so the
//! value never goes anywhere but the service that issued it. The value is
//! never logged, stored or put in an error message; callers keep only the
//! outcome, keyed by the secret id.
//!
//! The request table (`probe`) and the reading of the answer (`judge`) are pure
//! and tested; `check` is the thin network part.

use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);
/// Only the small JSON bodies of Slack and xAI are read.
const MAX_BODY_BYTES: u64 = 64 * 1024;

/// What the provider said about a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The provider accepted it: the credential is live and must be rotated.
    Valid,
    /// The provider rejected it: revoked, expired or never real.
    Invalid,
    /// No clear answer (rate limit, permissions, network); the reason says why.
    Unknown(String),
    /// egrix has no check for this kind of credential.
    Unsupported,
}

impl Outcome {
    pub fn label(&self) -> &'static str {
        match self {
            Outcome::Valid => "valid",
            Outcome::Invalid => "invalid",
            Outcome::Unknown(_) => "unknown",
            Outcome::Unsupported => "not checkable",
        }
    }

    /// One line for a person: the verdict and what to do about it.
    pub fn describe(&self, provider: Option<&str>) -> String {
        let by = provider.map(|p| format!(" by {p}")).unwrap_or_default();
        match self {
            Outcome::Valid => format!("accepted{by}: the credential works. Rotate it now."),
            Outcome::Invalid => format!("rejected{by}: revoked, expired or never real."),
            Outcome::Unknown(why) => format!("could not tell: {why}."),
            Outcome::Unsupported => "egrix has no check for this kind of credential.".into(),
        }
    }
}

/// How to read a provider's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Judge {
    /// 2xx is valid, 401 is invalid.
    Status,
    /// Slack answers 200 with `{"ok": false, "error": …}` for a bad token.
    Slack,
    /// xAI answers 200 for a known key and says in the body if it is blocked.
    Xai,
}

/// One request to an official provider API.
#[derive(Debug)]
struct Probe {
    provider: &'static str,
    post: bool,
    url: String,
    headers: Vec<(&'static str, String)>,
    judge: Judge,
}

impl Probe {
    fn get(provider: &'static str, url: &str) -> Self {
        Probe { provider, post: false, url: url.into(), headers: Vec::new(), judge: Judge::Status }
    }
    fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
    fn bearer(self, value: &str) -> Self {
        self.header("Authorization", format!("Bearer {value}"))
    }
}

/// The provider a rule's credentials belong to, if egrix can check them.
pub fn provider(rule: &str, value: &str) -> Option<&'static str> {
    probe(rule, value).map(|p| p.provider)
}

/// The request that checks `value`, found by rule id. `None` when there is no
/// check for the rule, or when the value could not be sent safely.
fn probe(rule: &str, value: &str) -> Option<Probe> {
    // Header values must be visible ASCII; anything else is not a token these
    // rules match, and must not be pasted into a request.
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let probe = match rule {
        "github-token" | "github-pat-fine-grained" => Probe::get("GitHub", "https://api.github.com/user")
            .bearer(value)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28"),
        // gitlab.com only: a self-managed instance's address is not known.
        "gitlab-pat" => Probe::get("GitLab.com", "https://gitlab.com/api/v4/personal_access_tokens/self").header("PRIVATE-TOKEN", value),
        "openrouter-key" => Probe::get("OpenRouter", "https://openrouter.ai/api/v1/key").bearer(value),
        "llm-api-key" if value.starts_with("sk-ant-") => Probe::get("Anthropic", "https://api.anthropic.com/v1/models")
            .header("x-api-key", value)
            .header("anthropic-version", "2023-06-01"),
        // The rule also matches other vendors' `sk-` keys: only shapes OpenAI
        // issues go to OpenAI, so nobody receives a key it did not issue.
        "llm-api-key" if is_openai_key(value) => Probe::get("OpenAI", "https://api.openai.com/v1/models").bearer(value),
        "huggingface-token" => Probe::get("Hugging Face", "https://huggingface.co/api/whoami-v2").bearer(value),
        "replicate-token" => Probe::get("Replicate", "https://api.replicate.com/v1/account").bearer(value),
        "groq-key" => Probe::get("Groq", "https://api.groq.com/openai/v1/models").bearer(value),
        "xai-key" => Probe { judge: Judge::Xai, ..Probe::get("xAI", "https://api.x.ai/v1/api-key").bearer(value) },
        "stripe-secret-key" => Probe::get("Stripe", "https://api.stripe.com/v1/balance").bearer(value),
        "slack-token" => Probe { post: true, judge: Judge::Slack, ..Probe::get("Slack", "https://slack.com/api/auth.test").bearer(value) },
        "discord-bot-token" => {
            Probe::get("Discord", "https://discord.com/api/v10/users/@me").header("Authorization", format!("Bot {value}"))
        }
        // Telegram takes the token in the path, so only the characters its
        // tokens are made of are allowed there.
        "telegram-bot-token" if value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-:".contains(&b)) => {
            Probe::get("Telegram", &format!("https://api.telegram.org/bot{value}/getMe"))
        }
        "sendgrid-key" => Probe::get("SendGrid", "https://api.sendgrid.com/v3/scopes").bearer(value),
        "npm-token" => Probe::get("npm", "https://registry.npmjs.org/-/whoami").bearer(value),
        "notion-token" => Probe::get("Notion", "https://api.notion.com/v1/users/me").bearer(value).header("Notion-Version", "2022-06-28"),
        "digitalocean-token" => Probe::get("DigitalOcean", "https://api.digitalocean.com/v2/account").bearer(value),
        "doppler-token" => Probe::get("Doppler", "https://api.doppler.com/v3/me").bearer(value),
        "airtable-token" => Probe::get("Airtable", "https://api.airtable.com/v0/meta/whoami").bearer(value),
        _ => return None,
    };
    Some(probe)
}

/// Project, service-account and admin keys carry their prefix; legacy user keys
/// carry `T3BlbkFJ` (base64 of "OpenAI") in the middle.
pub fn is_openai_key(value: &str) -> bool {
    ["sk-proj-", "sk-svcacct-", "sk-admin-", "sk-None-"].iter().any(|p| value.starts_with(p)) || value.contains("T3BlbkFJ")
}

/// Read the provider's answer. Pure, so every provider's quirks are tested.
fn judge(judge: Judge, status: u16, body: &str) -> Outcome {
    match (judge, status) {
        (Judge::Slack, 200) => {
            let json: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            match (json["ok"].as_bool(), json["error"].as_str()) {
                (Some(true), _) => Outcome::Valid,
                (_, Some("invalid_auth" | "not_authed" | "token_revoked" | "token_expired" | "account_inactive")) => Outcome::Invalid,
                (_, Some(error)) => Outcome::Unknown(format!("Slack answered `{error}`")),
                _ => Outcome::Unknown("Slack sent an answer egrix does not understand".into()),
            }
        }
        (Judge::Xai, 200) => {
            // Fail closed: only an answer that states both flags counts as valid.
            let json: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let flags = ["api_key_blocked", "api_key_disabled", "team_blocked"].map(|k| json[k].as_bool());
            match flags {
                [Some(false), Some(false), team] if team != Some(true) => Outcome::Valid,
                _ if flags.contains(&Some(true)) => Outcome::Invalid,
                _ => Outcome::Unknown("xAI sent an answer egrix does not understand".into()),
            }
        }
        (_, 200..=299) => Outcome::Valid,
        (_, 401) => Outcome::Invalid,
        (_, 403) => {
            Outcome::Unknown("the provider refused this check (HTTP 403); the credential may still work with other permissions".into())
        }
        (_, 429) => Outcome::Unknown("rate limited by the provider; try again later".into()),
        (_, 500..=599) => Outcome::Unknown(format!("the provider had an error (HTTP {status})")),
        (_, _) => Outcome::Unknown(format!("unexpected answer (HTTP {status})")),
    }
}

/// Ask the provider. Blocks for at most a few seconds.
pub fn check(rule: &str, value: &str) -> Outcome {
    let Some(probe) = probe(rule, value) else { return Outcome::Unsupported };
    let agent = agent();
    let result = if probe.post {
        let mut request = agent.post(&probe.url);
        for (name, v) in &probe.headers {
            request = request.header(*name, v);
        }
        request.send_empty()
    } else {
        let mut request = agent.get(&probe.url);
        for (name, v) in &probe.headers {
            request = request.header(*name, v);
        }
        request.call()
    };
    // Errors are reduced to their kind: a transport error can quote the URL,
    // and Telegram's URL holds the token.
    let mut response = match result {
        Ok(response) => response,
        Err(ureq::Error::Timeout(_)) => return Outcome::Unknown(format!("{} did not answer in time", probe.provider)),
        Err(_) => return Outcome::Unknown(format!("could not reach {}", probe.provider)),
    };
    let status = response.status().as_u16();
    let body = match probe.judge {
        Judge::Status => String::new(),
        _ => response.body_mut().with_config().limit(MAX_BODY_BYTES).read_to_string().unwrap_or_default(),
    };
    judge(probe.judge, status, &body)
}

fn agent() -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig};
    ureq::Agent::config_builder()
        .user_agent(concat!("egrix/", env!("CARGO_PKG_VERSION")))
        .timeout_global(Some(TIMEOUT))
        .http_status_as_error(false)
        .https_only(true)
        // A redirect would send the credential to a host not listed here.
        .max_redirects(0)
        .max_redirects_will_error(false)
        .tls_config(TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build())
        .build()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic, built at run time so the source holds nothing token-shaped.
    fn fake(prefix: &str, len: usize) -> String {
        format!("{prefix}{}", "a1B2".repeat(len).chars().take(len).collect::<String>())
    }

    #[test]
    fn every_probe_is_https_to_a_fixed_official_host() {
        let cases = [
            ("github-token", fake("ghp_", 36), "api.github.com"),
            ("github-pat-fine-grained", fake("github_pat_", 82), "api.github.com"),
            ("gitlab-pat", fake("glpat-", 20), "gitlab.com"),
            ("openrouter-key", fake("sk-or-v1-", 64), "openrouter.ai"),
            ("llm-api-key", fake("sk-ant-", 40), "api.anthropic.com"),
            ("llm-api-key", fake("sk-proj-", 40), "api.openai.com"),
            ("huggingface-token", fake("hf_", 34), "huggingface.co"),
            ("replicate-token", fake("r8_", 37), "api.replicate.com"),
            ("groq-key", fake("gsk_", 40), "api.groq.com"),
            ("xai-key", fake("xai-", 80), "api.x.ai"),
            ("stripe-secret-key", fake("sk_live_", 24), "api.stripe.com"),
            ("slack-token", fake("xoxb-", 24), "slack.com"),
            ("discord-bot-token", fake("M", 24), "discord.com"),
            ("telegram-bot-token", format!("123456789:{}", fake("", 35)), "api.telegram.org"),
            ("sendgrid-key", fake("SG.", 40), "api.sendgrid.com"),
            ("npm-token", fake("npm_", 36), "registry.npmjs.org"),
            ("notion-token", fake("ntn_", 43), "api.notion.com"),
            ("digitalocean-token", fake("dop_v1_", 64), "api.digitalocean.com"),
            ("doppler-token", fake("dp.pt.", 40), "api.doppler.com"),
            ("airtable-token", fake("pat", 40), "api.airtable.com"),
        ];
        for (rule, value, host) in cases {
            let p = probe(rule, &value).unwrap_or_else(|| panic!("{rule} has no probe"));
            assert!(p.url.starts_with(&format!("https://{host}/")), "{rule}: {}", p.url);
            let carried = p.url.contains(&value) || p.headers.iter().any(|(_, v)| v.contains(&value));
            assert!(carried, "{rule}: the value is not sent");
        }
    }

    #[test]
    fn unknown_rules_and_unsafe_values_get_no_request() {
        assert!(probe("aws-access-key-id", &fake("AKIA", 16)).is_none());
        assert!(probe("llm-api-key", &fake("sk-", 48)).is_none(), "an `sk-` key of unknown origin goes to nobody");
        assert!(probe("llm-api-key", &format!("sk-{}T3BlbkFJ{}", fake("", 20), fake("", 20))).is_some(), "legacy OpenAI key");
        assert!(probe("github-token", "ghp_abc\r\nX-Evil: 1").is_none());
        assert!(probe("github-token", "").is_none());
        assert!(probe("telegram-bot-token", "123:abc/../x?y").is_none());
        assert_eq!(check("jwt", "anything"), Outcome::Unsupported);
    }

    #[test]
    fn status_codes_map_to_outcomes() {
        assert_eq!(judge(Judge::Status, 200, ""), Outcome::Valid);
        assert_eq!(judge(Judge::Status, 401, ""), Outcome::Invalid);
        assert!(matches!(judge(Judge::Status, 403, ""), Outcome::Unknown(_)));
        assert!(matches!(judge(Judge::Status, 429, ""), Outcome::Unknown(_)));
        assert!(matches!(judge(Judge::Status, 503, ""), Outcome::Unknown(_)));
        assert!(matches!(judge(Judge::Status, 302, ""), Outcome::Unknown(_)), "redirects are never followed");
    }

    #[test]
    fn slack_and_xai_are_read_from_the_body() {
        assert_eq!(judge(Judge::Slack, 200, r#"{"ok":true,"user":"x"}"#), Outcome::Valid);
        assert_eq!(judge(Judge::Slack, 200, r#"{"ok":false,"error":"invalid_auth"}"#), Outcome::Invalid);
        assert_eq!(
            judge(Judge::Slack, 200, r#"{"ok":false,"error":"ratelimited"}"#),
            Outcome::Unknown("Slack answered `ratelimited`".into())
        );
        assert!(matches!(judge(Judge::Slack, 200, "not json"), Outcome::Unknown(_)));
        assert_eq!(judge(Judge::Xai, 200, r#"{"api_key_blocked":false,"api_key_disabled":false}"#), Outcome::Valid);
        assert_eq!(judge(Judge::Xai, 200, r#"{"api_key_blocked":false,"api_key_disabled":true}"#), Outcome::Invalid);
        assert_eq!(judge(Judge::Xai, 401, ""), Outcome::Invalid);
        assert!(matches!(judge(Judge::Xai, 200, ""), Outcome::Unknown(_)), "an unreadable 200 is not proof");
        assert!(matches!(judge(Judge::Xai, 200, "{}"), Outcome::Unknown(_)));
    }

    #[test]
    fn descriptions_never_need_the_value() {
        assert!(Outcome::Valid.describe(Some("GitHub")).contains("Rotate"));
        assert!(Outcome::Invalid.describe(None).starts_with("rejected"));
    }
}
