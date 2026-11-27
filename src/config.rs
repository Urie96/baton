//! `~/.config/baton/baton.toml`: the socket to listen on and the actions the
//! remote side may ask for. Nothing else in the program knows about specific
//! programs — an action is just "a program, a tty policy, a timeout".

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Default, Clone, Deserialize)]
pub struct Config {
    /// Unix socket path. Defaults to `$XDG_RUNTIME_DIR/baton.sock`, else
    /// `/tmp/baton-<uid>.sock`.
    pub socket: Option<String>,
    /// JSONL audit trail. Defaults to `$XDG_STATE_HOME/baton/audit.jsonl`.
    pub audit: Option<String>,
    #[serde(default)]
    pub actions: BTreeMap<String, Action>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Action {
    /// Absolute path (after `~` expansion) to the program to run.
    pub program: String,
    #[serde(default)]
    pub tty: Tty,
    /// `30s`, `5m`, `1h`. Default 60s.
    pub timeout: Option<String>,
}

/// The server's policy for a tty. The client's `want_tty` is a *request*.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Tty {
    /// Must never get a tty: pipes stay usable, stderr stays separate, and
    /// programs do not switch to their interactive behaviour.
    Never,
    /// Give one when the client asks for it.
    #[default]
    Auto,
    /// Must get one; a client without a terminal is an error.
    Require,
}

impl Tty {
    /// Effective tty: the policy's veto or requirement wins over the request.
    pub fn decide(self, want: bool) -> Decision {
        match (self, want) {
            (Tty::Never, _) => Decision::No,
            (Tty::Require, false) => Decision::RefusedNeedsTty,
            (Tty::Require, true) | (Tty::Auto, true) => Decision::Yes,
            (Tty::Auto, false) => Decision::No,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Yes,
    No,
    RefusedNeedsTty,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn socket_path(&self) -> PathBuf {
        if let Some(p) = &self.socket {
            return PathBuf::from(expand(p));
        }
        if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
            return PathBuf::from(dir).join("baton.sock");
        }
        PathBuf::from(format!("/tmp/baton-{}.sock", uid()))
    }

    pub fn audit_path(&self) -> PathBuf {
        if let Some(p) = &self.audit {
            return PathBuf::from(expand(p));
        }
        if let Some(dir) = std::env::var_os("XDG_STATE_HOME") {
            return PathBuf::from(dir).join("baton/audit.jsonl");
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        home.join(".local/state/baton/audit.jsonl")
    }

    pub fn action(&self, name: &str) -> Result<&Action> {
        self.actions
            .get(name)
            .ok_or_else(|| anyhow!("unknown action `{name}`"))
    }
}

impl Action {
    pub fn program_path(&self) -> PathBuf {
        PathBuf::from(expand(&self.program))
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
            .as_deref()
            .and_then(parse_duration)
            .unwrap_or(Duration::from_secs(60))
    }
}

/// `~`, `$VAR`, and `${VAR}` in config values.
fn expand(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars().peekable();
    if value == "~" || value.starts_with("~/") {
        out.push_str(&std::env::var("HOME").unwrap_or_default());
        if value == "~" {
            return out;
        }
        chars.next();
    }
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        let mut name = String::new();
        if chars.peek() == Some(&'{') {
            chars.next();
            for c in chars.by_ref() {
                if c == '}' {
                    break;
                }
                name.push(c);
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_alphanumeric() || c == '_' {
                    name.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
        }
        if name.is_empty() {
            out.push('$');
        } else {
            out.push_str(&std::env::var(&name).unwrap_or_default());
        }
    }
    out
}

/// `90`, `30s`, `5m`, `1h`, `2h30m`. Deliberately tiny: no unit-less suffixes.
pub fn parse_duration(text: &str) -> Option<Duration> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut total = 0f64;
    let mut number = String::new();
    for c in text.chars() {
        if c.is_ascii_digit() || c == '.' {
            number.push(c);
            continue;
        }
        let n: f64 = number.parse().ok()?;
        number.clear();
        total += match c {
            's' => n,
            'm' => n * 60.0,
            'h' => n * 3600.0,
            'd' => n * 86400.0,
            _ => return None,
        };
    }
    if !number.is_empty() {
        // Bare number means seconds.
        total += number.parse::<f64>().ok()?;
    }
    (total > 0.0).then(|| Duration::from_secs_f64(total))
}

pub fn uid() -> u32 {
    unsafe { libc::getuid() }
}

pub fn config_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(dir).join("baton/baton.toml");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join(".config/baton/baton.toml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse_into_seconds() {
        assert_eq!(parse_duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration("5m"), Some(Duration::from_secs(300)));
        assert_eq!(parse_duration("2h30m"), Some(Duration::from_secs(9000)));
        assert_eq!(parse_duration("45"), Some(Duration::from_secs(45)));
        assert_eq!(parse_duration(""), None);
        assert_eq!(parse_duration("5x"), None);
    }

    #[test]
    fn the_policy_vetoes_or_requires_and_auto_obeys_the_client() {
        assert_eq!(Tty::Never.decide(true), Decision::No);
        assert_eq!(Tty::Require.decide(false), Decision::RefusedNeedsTty);
        assert_eq!(Tty::Require.decide(true), Decision::Yes);
        assert_eq!(Tty::Auto.decide(true), Decision::Yes);
        assert_eq!(Tty::Auto.decide(false), Decision::No);
    }
}
