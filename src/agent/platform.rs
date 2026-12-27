#[cfg(any(unix, windows))]
use super::{Client, Error, Result};

#[cfg(unix)]
impl Client<tokio::net::UnixStream> {
    pub async fn connect(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Ok(Self::new(tokio::net::UnixStream::connect(path).await?))
    }

    /// Resolve SSH_AUTH_SOCK only when explicitly requested by the host.
    pub async fn from_env() -> Result<Self> {
        let path =
            std::env::var_os("SSH_AUTH_SOCK").ok_or(Error::Config("missing SSH_AUTH_SOCK"))?;
        if !std::path::Path::new(&path).is_absolute() {
            return Err(Error::Config("agent socket must be absolute"));
        }
        Self::connect(path).await
    }
}

#[cfg(windows)]
impl Client<tokio::net::windows::named_pipe::NamedPipeClient> {
    /// Only local pipe names are accepted. No remote SMB connections.
    pub fn connect_pipe(path: &str) -> Result<Self> {
        let name = path
            .strip_prefix(r"\\.\pipe\")
            .ok_or(Error::Config("local agent pipe required"))?;
        if name.is_empty() || name.contains(['/', '\\', '\0']) || name == "." || name == ".." {
            return Err(Error::Config("invalid agent pipe name"));
        }
        Ok(Self::new(
            tokio::net::windows::named_pipe::ClientOptions::new().open(path)?,
        ))
    }

    pub fn from_env() -> Result<Self> {
        let path =
            std::env::var("SSH_AUTH_SOCK").map_err(|_| Error::Config("missing SSH_AUTH_SOCK"))?;
        Self::connect_pipe(&path)
    }

    /// Connect to Pageant's OpenSSH-compatible local pipe. Supply the single
    /// IdentityAgent directive produced by Pageant's --openssh-config option.
    /// No Include, shell, path lookup or environment expansion is performed.
    #[cfg(feature = "pageant")]
    pub fn pageant(config: &str) -> Result<Self> {
        let mut lines = config
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'));
        let (keyword, arg) = lines
            .next()
            .and_then(|s| s.split_once(char::is_whitespace))
            .ok_or(Error::Config("expected Pageant IdentityAgent"))?;
        if !keyword.eq_ignore_ascii_case("IdentityAgent") || lines.next().is_some() {
            return Err(Error::Config("expected only Pageant IdentityAgent"));
        }
        let path = arg.trim().trim_matches('"').replace('/', "\\");
        let path = if path.starts_with(r"\\\\.") {
            path.replace(r"\\", r"\")
        } else {
            path
        };
        Self::connect_pipe(&path)
    }
}
