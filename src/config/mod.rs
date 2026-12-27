//! Strict OpenSSH client configuration subset. Parsing and planning never
//! invoke programs, look up identities, write an agent or open connections.
//! See [ssh_config(5)](https://man.openbsd.org/ssh_config).
//!
//! Unknown directives are errors, including Include and Match. Host stanzas
//! use case-insensitive ASCII matching with *, ? and !. Scalar values use
//! the first applicable occurrence. IdentityFile and CertificateFile accumulate.
//! ProxyCommand is returned as data only, never passed to a shell.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;

mod route;
pub use route::{Connected, HopDialer, Jump, Route};

const MAX_INPUT: usize = 1024 * 1024;
const MAX_LINE: usize = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("SSH config I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("SSH config line {line}: {reason}")]
    Invalid { line: usize, reason: &'static str },
    #[error("SSH config input exceeds the size limit")]
    TooLarge,
    #[error("invalid SSH destination")]
    Target,
    #[error("ProxyJump cycle")]
    Loop,
    #[error("ProxyJump limit exceeded")]
    Depth,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostChecking {
    #[default]
    Strict,
    /// Host approval is required before trusting a new key.
    Ask,
    /// Request explicit first-use enrollment. Never replace changed keys.
    AcceptNew,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AddKeys {
    #[default]
    No,
    Yes,
    Ask,
    Confirm,
}

/// Untrusted data. A host can inspect these arguments to choose a preapproved
/// transport. Do not join them into a shell command.
#[derive(Clone, PartialEq, Eq)]
pub enum Proxy {
    Direct,
    Jump(Vec<Jump>),
    Command(Vec<String>),
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct => f.write_str("Direct"),
            Self::Jump(hops) => f.debug_tuple("Jump").field(hops).finish(),
            Self::Command(_) => f.write_str("Command(<redacted>)"),
        }
    }
}

/// Source of an applied setting. Line numbers start at one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub directive: String,
    pub line: usize,
}

#[derive(Clone, Debug)]
pub struct Host {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: Option<String>,
    pub identity_files: Vec<PathBuf>,
    pub certificate_files: Vec<PathBuf>,
    pub identity_agent: Option<String>,
    pub identities_only: bool,
    pub add_keys_to_agent: AddKeys,
    pub known_hosts_files: Vec<PathBuf>,
    pub strict_host_key_checking: HostChecking,
    pub proxy: Proxy,
    pub source: Option<PathBuf>,
    pub origins: Vec<Origin>,
}

struct Entry {
    name: String,
    line: usize,
    args: Vec<String>,
}

impl Entry {
    fn invalid(&self, reason: &'static str) -> Error {
        Error::Invalid {
            line: self.line,
            reason,
        }
    }
    fn value(&self) -> &str {
        &self.args[0]
    }
}

/// One configuration file. Its contents are never executed.
pub struct Config {
    entries: Vec<Entry>,
    source: Option<PathBuf>,
    home: Option<PathBuf>,
}

impl FromStr for Config {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        Self::parse(text)
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_INPUT {
            return Err(Error::TooLarge);
        }
        let mut entries = Vec::new();
        for (index, input) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            if input.len() > MAX_LINE {
                return Err(Error::TooLarge);
            }
            let line = index + 1;
            let input = input.trim_start();
            if input.is_empty() || input.starts_with('#') {
                continue;
            }
            let end = input
                .find(|c: char| c.is_whitespace() || c == '=')
                .unwrap_or(input.len());
            let name = input[..end].to_ascii_lowercase();
            let rest = input[end..].trim_start();
            let rest = rest.strip_prefix('=').unwrap_or(rest);
            let args = split(rest, line)?;
            let entry = Entry { name, line, args };
            if entry.args.is_empty() || entry.args[0].is_empty() {
                return Err(entry.invalid("missing value"));
            }
            match entry.name.as_str() {
                "host" | "proxycommand" | "userknownhostsfile" => {}
                "hostname"
                | "user"
                | "port"
                | "identityfile"
                | "certificatefile"
                | "identityagent"
                | "identitiesonly"
                | "addkeystoagent"
                | "stricthostkeychecking"
                | "proxyjump" => {
                    if entry.args.len() != 1 {
                        return Err(entry.invalid("single value required"));
                    }
                }
                _ => return Err(entry.invalid("unsupported directive")),
            }
            entries.push(entry);
        }
        Ok(Self {
            entries,
            source: None,
            home: None,
        })
    }

    /// Synchronous read of only the specified file, bounded to one MiB.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        let mut text = String::new();
        std::fs::File::open(path.as_ref())?
            .take(MAX_INPUT as u64 + 1)
            .read_to_string(&mut text)?;
        let mut config = Self::parse(&text)?;
        config.source = Some(path.as_ref().to_owned());
        Ok(config)
    }

    pub fn from_home(home: impl AsRef<Path>) -> Result<Self> {
        Ok(Self::from_path(home.as_ref().join(".ssh/config"))?.with_home(home))
    }

    /// Supply an explicit home for ~ and %d. No environment lookup.
    pub fn with_home(mut self, home: impl AsRef<Path>) -> Self {
        self.home = Some(home.as_ref().to_owned());
        self
    }

    /// Accept a hostname or `[user@]host[:port]`. Explicit user and port win.
    pub fn resolve(&self, target: &str) -> Result<Host> {
        self.resolve_jump(&Jump::parse(target)?)
    }

    fn resolve_jump(&self, jump: &Jump) -> Result<Host> {
        let alias = &jump.host;
        let mut active = true;
        let mut seen = std::collections::BTreeSet::new();
        if jump.user.is_some() {
            seen.insert("user");
        }
        if jump.port.is_some() {
            seen.insert("port");
        }
        let mut selected = Vec::new();
        for entry in &self.entries {
            let key = entry.name.as_str();
            if key == "host" {
                active = matches_host(&entry.args, alias);
                continue;
            }
            if !active {
                continue;
            }
            let slot = if matches!(key, "proxyjump" | "proxycommand") {
                "proxy"
            } else {
                key
            };
            if matches!(key, "identityfile" | "certificatefile") || seen.insert(slot) {
                selected.push(entry);
            }
        }
        let mut host = Host {
            alias: alias.clone(),
            hostname: alias.clone(),
            port: jump.port.unwrap_or(22),
            user: jump.user.clone(),
            identity_files: Vec::new(),
            certificate_files: Vec::new(),
            identity_agent: None,
            identities_only: false,
            add_keys_to_agent: AddKeys::No,
            known_hosts_files: Vec::new(),
            strict_host_key_checking: HostChecking::Strict,
            proxy: Proxy::Direct,
            source: self.source.clone(),
            origins: Vec::new(),
        };
        for e in &selected {
            host.origins.push(Origin {
                directive: e.name.clone(),
                line: e.line,
            });
            match e.name.as_str() {
                "hostname" => {
                    let value = expand(e.value(), &host, None, e)?;
                    if !valid_host(&value) {
                        return Err(e.invalid("invalid HostName"));
                    }
                    host.hostname = value;
                }
                "port" => host.port = parse_port(e.value()).ok_or(e.invalid("invalid port"))?,
                "user" => {
                    if !valid_user(e.value()) {
                        return Err(e.invalid("invalid user"));
                    }
                    host.user = Some(e.value().to_owned());
                }
                _ => {}
            }
        }
        // Resolve tokens against final destination fields regardless of file order.
        for e in selected {
            let lower = e.value().to_ascii_lowercase();
            match e.name.as_str() {
                "identityfile" | "certificatefile" if lower != "none" => {
                    let path = expand_path(e.value(), &host, self.home.as_deref(), e)?;
                    if e.name == "identityfile" {
                        host.identity_files.push(path);
                    } else {
                        host.certificate_files.push(path);
                    }
                }
                "identityagent" => {
                    host.identity_agent = Some(expand(e.value(), &host, self.home.as_deref(), e)?)
                }
                "identitiesonly" => {
                    host.identities_only = match lower.as_str() {
                        "yes" => true,
                        "no" => false,
                        _ => return Err(e.invalid("invalid IdentitiesOnly")),
                    }
                }
                "userknownhostsfile" => {
                    for arg in &e.args {
                        if arg.eq_ignore_ascii_case("none") {
                            return Err(e.invalid("disabling known hosts is unsupported"));
                        }
                        host.known_hosts_files.push(expand_path(
                            arg,
                            &host,
                            self.home.as_deref(),
                            e,
                        )?);
                    }
                }
                "stricthostkeychecking" => {
                    host.strict_host_key_checking = match lower.as_str() {
                        "yes" => HostChecking::Strict,
                        "ask" => HostChecking::Ask,
                        "accept-new" => HostChecking::AcceptNew,
                        _ => return Err(e.invalid("unverified or invalid host key policy")),
                    }
                }
                "addkeystoagent" => {
                    host.add_keys_to_agent = match lower.as_str() {
                        "no" => AddKeys::No,
                        "yes" => AddKeys::Yes,
                        "ask" => AddKeys::Ask,
                        "confirm" => AddKeys::Confirm,
                        _ => return Err(e.invalid("unsupported AddKeysToAgent value")),
                    }
                }
                "proxyjump" if lower != "none" => {
                    let jumps = expand(e.value(), &host, None, e)?;
                    host.proxy = Proxy::Jump(
                        jumps
                            .split(',')
                            .map(Jump::parse)
                            .collect::<Result<_>>()
                            .map_err(|_| e.invalid("invalid ProxyJump"))?,
                    );
                }
                "proxycommand" if lower != "none" => {
                    host.proxy = Proxy::Command(
                        e.args
                            .iter()
                            .map(|v| expand(v, &host, None, e))
                            .collect::<Result<_>>()?,
                    );
                }
                _ => {}
            }
        }
        Ok(host)
    }
}

fn split(input: &str, line: usize) -> Result<Vec<String>> {
    let mut chars = input.chars().peekable();
    let mut args = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    while let Some(c) = chars.next() {
        match c {
            '\0' => {
                return Err(Error::Invalid {
                    line,
                    reason: "NUL in directive",
                });
            }
            '#' if quote.is_none() => break,
            '"' | '\'' if quote.is_none() => {
                quote = Some(c);
                started = true;
            }
            _ if Some(c) == quote => quote = None,
            '\\' if chars
                .peek()
                .is_some_and(|v| matches!(v, ' ' | '"' | '\'' | '#' | '\\')) =>
            {
                if let Some(next) = chars.next() {
                    word.push(next);
                    started = true;
                }
            }
            _ if quote.is_none() && c.is_whitespace() => {
                if started {
                    args.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            _ => {
                word.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err(Error::Invalid {
            line,
            reason: "unterminated quote",
        });
    }
    if started {
        args.push(word);
    }
    Ok(args)
}

fn matches_host(patterns: &[String], name: &str) -> bool {
    let mut matched = false;
    for pattern in patterns {
        let (negative, pattern) = match pattern.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, pattern.as_str()),
        };
        if glob(pattern.as_bytes(), name.as_bytes()) {
            if negative {
                return false;
            }
            matched = true;
        }
    }
    matched
}

// Remember only the most recent star. No recursive wildcard expansion.
fn glob(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star = None;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                p += 1;
                star = Some((p, n));
            }
            Some(byte) if *byte == b'?' || byte.eq_ignore_ascii_case(&name[n]) => {
                p += 1;
                n += 1;
            }
            _ => match star {
                Some((resume, start)) => {
                    p = resume;
                    n = start + 1;
                    star = Some((p, n));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|v| *v == b'*')
}

fn expand(value: &str, host: &Host, home: Option<&Path>, entry: &Entry) -> Result<String> {
    let mut chars = value.chars();
    let mut result = String::new();
    while let Some(c) = chars.next() {
        if c != '%' {
            result.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => result.push('%'),
            Some('h') => result.push_str(&host.hostname),
            _ if entry.name == "hostname" => return Err(entry.invalid("invalid HostName token")),
            Some('n') => result.push_str(&host.alias),
            Some('p') => result.push_str(&host.port.to_string()),
            Some('r') => result.push_str(
                host.user
                    .as_deref()
                    .ok_or(entry.invalid("missing user for %r"))?,
            ),
            Some('d') => result.push_str(
                home.and_then(Path::to_str)
                    .ok_or(entry.invalid("home directory required"))?,
            ),
            _ => return Err(entry.invalid("unsupported token")),
        }
        if result.len() > MAX_LINE {
            return Err(Error::TooLarge);
        }
    }
    Ok(result)
}

fn expand_path(value: &str, host: &Host, home: Option<&Path>, entry: &Entry) -> Result<PathBuf> {
    let text = expand(value, host, home, entry)?;
    if let Some(home) = home {
        if let Some(suffix) = text.strip_prefix("~/") {
            return Ok(home.join(suffix));
        }
        if text == "~" {
            return Ok(home.to_owned());
        }
    }
    Ok(PathBuf::from(text))
}

fn parse_port(s: &str) -> Option<u16> {
    if !s.bytes().all(|v| v.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|p| *p != 0)
}

fn valid_host(host: &str) -> bool {
    if host.contains(':') {
        return host.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && host.len() <= 255
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
}

fn valid_user(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('-')
        && !name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | ',' | '/' | ':'))
}

#[cfg(test)]
mod tests;
