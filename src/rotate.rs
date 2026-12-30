//! Where to rotate a credential: the page of the service that issued it, and a
//! way to open it in the browser. The pages are fixed in this file and never
//! carry the value; egrix itself sends nothing.

use crate::model::Secret;
use crate::verify;
use std::process::{Command, Stdio};

/// The page where a kind of credential is revoked and replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    pub provider: &'static str,
    pub url: &'static str,
}

/// The page for a secret, if egrix knows the service that issued it.
pub fn page(secret: &Secret) -> Option<Page> {
    find(&secret.rule, secret.value.as_deref().unwrap_or(&secret.preview))
}

/// Services that run on the user's own address (Vault, SonarQube, a self-managed
/// GitLab runner…) have no page here: egrix does not know where they live.
fn find(rule: &str, value: &str) -> Option<Page> {
    let (provider, url) = match rule {
        "aws-access-key-id" | "aws-secret-access-key" => ("AWS", "https://console.aws.amazon.com/iam/"),
        "google-api-key" | "gcp-oauth-client-secret" => ("Google Cloud", "https://console.cloud.google.com/apis/credentials"),
        "digitalocean-token" => ("DigitalOcean", "https://cloud.digitalocean.com/account/api/tokens"),
        "github-token" => ("GitHub", "https://github.com/settings/tokens"),
        "github-pat-fine-grained" => ("GitHub", "https://github.com/settings/personal-access-tokens"),
        "gitlab-pat" => ("GitLab.com", "https://gitlab.com/-/user_settings/personal_access_tokens"),
        "openrouter-key" => ("OpenRouter", "https://openrouter.ai/settings/keys"),
        "llm-api-key" if value.starts_with("sk-ant-") => ("Anthropic", "https://platform.claude.com/settings/keys"),
        "llm-api-key" if verify::is_openai_key(value) => ("OpenAI", "https://platform.openai.com/api-keys"),
        "huggingface-token" => ("Hugging Face", "https://huggingface.co/settings/tokens"),
        "replicate-token" => ("Replicate", "https://replicate.com/account/api-tokens"),
        "groq-key" => ("Groq", "https://console.groq.com/keys"),
        "xai-key" => ("xAI", "https://console.x.ai"),
        "stripe-secret-key" => ("Stripe", "https://dashboard.stripe.com/apikeys"),
        "stripe-webhook-secret" => ("Stripe", "https://dashboard.stripe.com/webhooks"),
        "slack-token" | "slack-app-token" | "slack-webhook" => ("Slack", "https://api.slack.com/apps"),
        "discord-bot-token" => ("Discord", "https://discord.com/developers/applications"),
        "telegram-bot-token" => ("Telegram", "https://t.me/BotFather"),
        "sendgrid-key" => ("SendGrid", "https://app.sendgrid.com/settings/api_keys"),
        // npm and Docker document the way there, not a fixed address.
        "npm-token" => ("npm", "https://docs.npmjs.com/revoking-access-tokens"),
        "dockerhub-pat" => ("Docker", "https://docs.docker.com/security/access-tokens/personal-access-tokens/"),
        "pypi-token" => ("PyPI", "https://pypi.org/manage/account/"),
        "rubygems-key" => ("RubyGems", "https://rubygems.org/profile/api_keys"),
        "newrelic-user-key" | "newrelic-license-key" => ("New Relic", "https://one.newrelic.com/api-keys"),
        "sentry-auth-token" => ("Sentry", "https://sentry.io/settings/account/api/auth-tokens/"),
        "linear-api-key" => ("Linear", "https://linear.app/settings/account/security"),
        "notion-token" => ("Notion", "https://app.notion.com/developers/connections"),
        "airtable-token" => ("Airtable", "https://airtable.com/create/tokens"),
        "supabase-token" => ("Supabase", "https://supabase.com/dashboard/account/tokens"),
        _ => return None,
    };
    Some(Page { provider, url })
}

/// Hand the page to the system's browser. `false` when there is none to hand it
/// to, such as over SSH; the caller always shows the address as well.
pub fn open(page: Page) -> bool {
    let Some((program, args)) = opener() else { return false };
    let mut command = Command::new(program);
    command.args(args).arg(page.url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    // Its own group: closing the terminal or ctrl-c must not take the browser along.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    match command.spawn() {
        Ok(mut child) => {
            // Collect it when it ends, without holding the dashboard.
            std::thread::spawn(move || child.wait());
            true
        }
        Err(_) => false,
    }
}

fn opener() -> Option<(&'static str, &'static [&'static str])> {
    let set = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    if cfg!(windows) {
        Some(("rundll32", &["url.dll,FileProtocolHandler"]))
    } else if cfg!(target_os = "macos") {
        Some(("open", &[]))
    } else if set("WSL_DISTRO_NAME") {
        Some(("explorer.exe", &[]))
    } else if set("DISPLAY") || set("WAYLAND_DISPLAY") {
        Some(("xdg-open", &[]))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleSet;

    #[test]
    fn pages_are_https_and_most_rules_have_one() {
        let rules = RuleSet::bundled();
        let pages: Vec<Page> = rules.rules().iter().filter_map(|r| find(&r.id, "sk-ant-x")).collect();
        assert_eq!(pages.len(), 33, "every id in `find` is a bundled rule");
        assert!(pages.iter().all(|p| p.url.starts_with("https://") && !p.url.contains(char::is_whitespace)));
    }

    #[test]
    fn a_generic_key_gets_a_page_only_when_its_issuer_is_clear() {
        assert_eq!(find("llm-api-key", "sk-ant-api03-x").unwrap().provider, "Anthropic");
        assert_eq!(find("llm-api-key", "sk-proj-x").unwrap().provider, "OpenAI");
        assert_eq!(find("llm-api-key", "sk-other"), None);
        assert_eq!(find("private-key-block", "x"), None);
    }
}
