use std::fmt;

/// Categories for matching failures independently of diagnostic text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorKind {
    Config,
    Transport,
    Crypto,
    Protocol,
    HostTrust,
    Auth,
    Denied,
    Limit,
    TimedOut,
    Cancelled,
    Closed,
    PeerClosed,
    Incomplete,
}

/// Operation active when the error was observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Stage {
    Configuration,
    Connect,
    Handshake,
    HostVerification,
    Authentication,
    ChannelOpen,
    ChannelRequest,
    GlobalRequest,
    Execution,
    Transfer,
    Rekey,
    Shutdown,
    Driver,
}

/// What is known about the requested operation. For commands this refers
/// to the exec request itself, independently of opening its SSH channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submission {
    /// The requested operation has not been handed to the transport.
    NotSubmitted,
    /// The remote outcome is unknown. Automatic replay may duplicate work.
    Unconfirmed,
    /// The operation was refused.
    Rejected,
    /// Acceptance was observed. It does not imply a successful exit.
    Accepted,
}

/// Final connection state, when known. Channel failures need not end the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Termination {
    Local,
    Remote(u32),
    Io(std::io::ErrorKind, Option<i32>),
    Transport,
    Protocol,
    Deadline,
    Cancelled,
}

/// Failures deliberately omit application data and secret inputs.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("I/O error ({:?})", .0.kind())]
    Io(std::io::Error),
    #[error("SSH protocol error: {0}")]
    Protocol(&'static str),
    #[error("cryptographic operation failed: {0}")]
    Crypto(&'static str),
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    #[error("SSH connection closed")]
    Closed,
    #[error("resource limit exceeded: {0}")]
    Limit(&'static str),
    #[error("deadline expired: {0}")]
    Timeout(&'static str),
    #[error("untrusted host identity")]
    HostKey,
    #[error("authentication failed")]
    Authentication,
    #[error("request denied: {0}")]
    Denied(&'static str),
    #[error("channel open refused (reason {0})")]
    OpenFailure(u32),
    #[error("operation cancelled")]
    Cancelled,
    #[error("peer disconnected (reason {0})")]
    PeerClosed(u32),
    #[error("incomplete operation: {0}")]
    Incomplete(&'static str),
}
pub type Result<T> = std::result::Result<T, Error>;

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // An arbitrary supplied stream may include payloads in its error.
        if let Self::Io(err) = self {
            return f
                .debug_tuple("Io")
                .field(&err.kind())
                .field(&err.raw_os_error())
                .finish();
        }
        fmt::Display::fmt(self, f)
    }
}

impl Error {
    /// Stable category for handling an error without parsing its display string.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Io(_) => ErrorKind::Transport,
            Self::Protocol(_) => ErrorKind::Protocol,
            Self::Crypto(_) => ErrorKind::Crypto,
            Self::Config(_) => ErrorKind::Config,
            Self::Closed => ErrorKind::Closed,
            Self::Limit(_) => ErrorKind::Limit,
            Self::Timeout(_) => ErrorKind::TimedOut,
            Self::HostKey => ErrorKind::HostTrust,
            Self::Authentication => ErrorKind::Auth,
            Self::Denied(_) | Self::OpenFailure(_) => ErrorKind::Denied,
            Self::Cancelled => ErrorKind::Cancelled,
            Self::PeerClosed(_) => ErrorKind::PeerClosed,
            Self::Incomplete(_) => ErrorKind::Incomplete,
        }
    }

    /// SSH disconnect or channel-open reason. Interpret in the context of the kind.
    pub fn peer_code(&self) -> Option<u32> {
        match self {
            Self::OpenFailure(code) | Self::PeerClosed(code) => Some(*code),
            _ => None,
        }
    }
}

/// An operation error with its stage, submission status and any observed
/// connection termination. Display and Debug contain only bounded metadata.
/// Use [`Self::into_error`] to recover the original low-level error.
pub struct Failure {
    pub stage: Stage,
    pub submission: Submission,
    pub termination: Option<Termination>,
    error: Error,
}

impl Failure {
    pub fn new(error: Error, stage: Stage, submission: Submission) -> Self {
        let termination = match &error {
            Error::PeerClosed(code) => Some(Termination::Remote(*code)),
            _ => None,
        };
        Self {
            stage,
            submission,
            termination,
            error,
        }
    }
    /// Attach the most recent driver termination, leaving an explicit peer
    /// disconnect intact if no snapshot is available.
    #[must_use]
    pub fn with_termination(mut self, termination: Option<Termination>) -> Self {
        self.termination = self.termination.or(termination);
        self
    }
    pub fn kind(&self) -> ErrorKind {
        self.error.kind()
    }
    pub fn peer_code(&self) -> Option<u32> {
        self.error.peer_code().or(match self.termination {
            Some(Termination::Remote(code)) => Some(code),
            _ => None,
        })
    }
    pub fn error(&self) -> &Error {
        &self.error
    }
    pub fn into_error(self) -> Error {
        self.error
    }

    #[cfg(any(feature = "server", feature = "client"))]
    pub(crate) fn login(error: Error, stage: Stage) -> Self {
        let submission = match (stage, &error) {
            (Stage::Authentication, Error::Authentication) => Submission::Rejected,
            (Stage::Authentication, _) => Submission::Unconfirmed,
            _ => Submission::NotSubmitted,
        };
        Self::new(error, stage, submission)
    }
}

impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Failure")
            .field("kind", &self.kind())
            .field("stage", &self.stage)
            .field("submission", &self.submission)
            .field("termination", &self.termination)
            .field("peer_code", &self.peer_code())
            .finish()
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SSH {:?} failed ({:?}, {:?})",
            self.stage,
            self.kind(),
            self.submission
        )
    }
}
impl std::error::Error for Failure {}
