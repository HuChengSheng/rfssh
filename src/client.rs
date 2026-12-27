//! Client convenience and caller-owned driver entry points.
use crate::{
    Channel, ChannelEvent, ClientAuth, Connection, Driver, Error, Handle, HostTrust, Limits,
    Policy, Pty, Request, Result, auth, connection, transport,
};
use crate::{Failure, Stage, Termination};
use bytes::Bytes;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

#[derive(Clone)]
pub struct Client(Arc<ClientBuilder>);
#[derive(Default)]
pub struct ClientBuilder {
    #[cfg(feature = "observe")]
    observer: Option<crate::observe::Observer>,
    extensions: Vec<String>,
    user: String,
    auth: Option<ClientAuth>,
    trust: Option<HostTrust>,
    policy: Policy,
    limits: Limits,
}
impl ClientBuilder {
    #[cfg(feature = "observe")]
    pub fn observe(mut self, observer: crate::observe::Observer) -> Self {
        self.observer = Some(observer);
        self
    }
    /// Permit applications to decide on a specific vendor channel type.
    pub fn register_channel(mut self, name: impl Into<String>) -> Self {
        self.extensions.push(name.into());
        self
    }
    pub fn username(mut self, name: impl Into<String>) -> Self {
        self.user = name.into();
        self
    }
    pub fn identity(mut self, auth: ClientAuth) -> Self {
        self.auth = Some(auth);
        self
    }
    pub fn trust(mut self, trust: HostTrust) -> Self {
        self.trust = Some(trust);
        self
    }
    pub fn policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }
    pub fn build(self) -> Result<Client> {
        if self.extensions.iter().any(|n| {
            n.len() > 255
                || !n.contains('@')
                || n.ends_with("@openssh.com")
                || !n.bytes().all(|b| b.is_ascii_graphic())
        }) {
            return Err(Error::Config("invalid vendor channel name"));
        }
        if self.user.is_empty() || self.user.len() > 255 || self.user.contains('\0') {
            return Err(Error::Config("username"));
        }
        if self.auth.is_none() || self.trust.is_none() {
            return Err(Error::Config("identity and host trust are required"));
        }
        self.limits.validate()?;
        self.policy.validate()?;
        Ok(Client(Arc::new(self)))
    }
}
impl Client {
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }
    /// The deadline covers DNS, connection setup, host verification and login.
    #[cfg(feature = "net")]
    pub async fn connect<H: AsRef<str>>(&self, addr: (H, u16)) -> Result<Connection> {
        self.connect_detailed(addr)
            .await
            .map_err(Failure::into_error)
    }

    /// Connect with one deadline covering all stages. The failure stage
    /// identifies whether SSH credentials could already have been submitted.
    #[cfg(feature = "net")]
    pub async fn connect_detailed<H: AsRef<str>>(
        &self,
        addr: (H, u16),
    ) -> std::result::Result<Connection, Failure> {
        let (host, port) = addr;
        let mut stage = Stage::Configuration;
        let result = timeout(self.0.limits.handshake, async {
            if host.as_ref().is_empty() || port == 0 {
                return Err(Error::Config("expected peer"));
            }
            stage = Stage::Connect;
            let socket = tokio::net::TcpStream::connect((host.as_ref(), port)).await?;
            socket.set_nodelay(true)?;
            let (conn, driver) = self.login(socket, host.as_ref(), port, &mut stage).await?;
            Ok(conn.start(driver))
        })
        .await
        .unwrap_or(Err(Error::Timeout("connect")));
        result.map_err(|error| Failure::login(error, stage))
    }
    pub async fn attach<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
        host: &str,
        port: u16,
    ) -> Result<(Connection, Driver)> {
        self.attach_detailed(stream, host, port)
            .await
            .map_err(Failure::into_error)
    }

    /// Verify and login on a supplied stream and return the unspawned driver.
    pub async fn attach_detailed<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
        host: &str,
        port: u16,
    ) -> std::result::Result<(Connection, Driver), Failure> {
        let mut stage = Stage::Configuration;
        let result = timeout(
            self.0.limits.handshake,
            self.login(stream, host, port, &mut stage),
        )
        .await
        .unwrap_or(Err(Error::Timeout("handshake and login")));
        result.map_err(|error| Failure::login(error, stage))
    }

    async fn login<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
        host: &str,
        port: u16,
        stage: &mut Stage,
    ) -> Result<(Connection, Driver)> {
        *stage = Stage::Configuration;
        if host.is_empty() || port == 0 {
            return Err(Error::Config("expected peer"));
        }
        let trust = self.0.trust.as_ref().ok_or(Error::HostKey)?;
        let mut policy = self.0.policy.clone();
        if trust.supports_certificates() {
            policy = policy.accept_host_certificates(trust.requires_certificate())
        }
        #[cfg(feature = "observe")]
        let trace = crate::observe::Trace::new(self.0.observer.clone());
        *stage = Stage::Handshake;
        let mut io = transport::client(stream, policy).await?;
        *stage = Stage::HostVerification;
        #[cfg(feature = "observe")]
        trace.mark(crate::observe::Phase::HostVerification);
        match io.host_certificate() {
            Some(cert) => trust.verify_certificate(host, port, cert)?,
            None => trust.verify(host, port, io.host_key())?,
        }
        *stage = Stage::Authentication;
        #[cfg(feature = "observe")]
        trace.mark(crate::observe::Phase::Authentication);
        auth::client(
            &mut io,
            &self.0.user,
            self.0.auth.as_ref().ok_or(Error::Authentication)?,
        )
        .await?;
        connection::attach(
            io,
            self.0.limits.clone(),
            None,
            None,
            None,
            self.0.extensions.clone(),
            #[cfg(feature = "observe")]
            trace,
        )
    }
    pub async fn connect_stream<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
        host: &str,
        port: u16,
    ) -> Result<Connection> {
        self.connect_stream_detailed(stream, host, port)
            .await
            .map_err(Failure::into_error)
    }
    /// Like [`Self::attach_detailed`], with driver ownership held by the connection.
    pub async fn connect_stream_detailed<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
        host: &str,
        port: u16,
    ) -> std::result::Result<Connection, Failure> {
        let (conn, driver) = self.attach_detailed(stream, host, port).await?;
        Ok(conn.start(driver))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitStatus {
    Code(u32),
    Signal {
        signal: String,
        core_dumped: bool,
        message: String,
        language: String,
    },
    Missing,
}
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub truncated: bool,
    pub status: ExitStatus,
}
pub use crate::error::Submission;
/// Preserves partial output, any observed exit information, and the failure
/// stage. No automatic retry is safe for an unconfirmed non-idempotent request.
pub struct CommandReport {
    pub submission: Submission,
    /// The last operation reached, including commands that return an exit code.
    pub stage: Stage,
    /// A known driver termination. An active connection has no termination.
    pub termination: Option<Termination>,
    pub output: Output,
    pub error: Option<Error>,
}
impl CommandReport {
    /// Consume the report and return an operation-level result. Inspect
    /// [`Self::output`] first if partial output on failure is important.
    pub fn into_result(self) -> std::result::Result<Output, Failure> {
        match self.error {
            Some(error) => {
                Err(Failure::new(error, self.stage, self.submission)
                    .with_termination(self.termination))
            }
            None => Ok(self.output),
        }
    }
}
pub enum OutputEvent {
    Stdout(Bytes),
    Stderr(Bytes),
    Extended(u32, Bytes),
}
pub struct Process {
    pub channel: Channel,
    status: ExitStatus,
    ended: bool,
}
impl Process {
    pub async fn next_event(&mut self) -> Result<Option<OutputEvent>> {
        if self.ended {
            return Ok(None);
        }
        loop {
            match self.channel.next_event().await {
                Some(ChannelEvent::Data(b)) => return Ok(Some(OutputEvent::Stdout(b))),
                Some(ChannelEvent::Extended { code: 1, data }) => {
                    return Ok(Some(OutputEvent::Stderr(data)));
                }
                Some(ChannelEvent::Extended { code, data }) => {
                    return Ok(Some(OutputEvent::Extended(code, data)));
                }
                Some(ChannelEvent::Request(r)) => match r.request {
                    Request::ExitStatus(code) => self.status = ExitStatus::Code(code),
                    Request::ExitSignal {
                        signal,
                        core_dumped,
                        message,
                        language,
                    } => {
                        self.status = ExitStatus::Signal {
                            signal,
                            core_dumped,
                            message,
                            language,
                        }
                    }
                    _ => {}
                },
                Some(ChannelEvent::Eof) => continue,
                Some(ChannelEvent::Closed) | None => {
                    self.ended = true;
                    if self.channel.incomplete() {
                        return Err(Error::Incomplete("command transport ended"));
                    }
                    return Ok(None);
                }
            }
        }
    }
    pub async fn wait(mut self) -> Result<ExitStatus> {
        while self.next_event().await?.is_some() {}
        Ok(self.status)
    }
    pub fn signal(&mut self, signal: impl Into<String>) -> Result<()> {
        self.channel.notify(Request::Signal(signal.into()))
    }
    pub fn resize(&mut self, cols: u32, rows: u32) -> Result<()> {
        self.channel.notify(Request::Resize {
            cols,
            rows,
            width: 0,
            height: 0,
        })
    }
}
pub struct Command {
    handle: Handle,
    command: Bytes,
    limit: usize,
    deadline: Option<tokio::time::Instant>,
    abort: bool,
}
impl Command {
    pub fn timeout(self, d: Duration) -> Self {
        self.deadline(tokio::time::Instant::now() + d)
    }
    pub fn deadline(mut self, until: tokio::time::Instant) -> Self {
        self.deadline = Some(until);
        self
    }
    pub fn capture_limit(mut self, n: usize) -> Self {
        self.limit = n;
        self
    }
    pub fn abort_on_limit(mut self, abort: bool) -> Self {
        self.abort = abort;
        self
    }
    pub async fn start(self) -> Result<Process> {
        self.start_detailed().await.map_err(Failure::into_error)
    }
    /// Start an exec request and retain its stage and submission outcome if
    /// the operation fails. Unconfirmed requests must never be replayed blindly.
    pub async fn start_detailed(self) -> std::result::Result<Process, Failure> {
        let mut submission = Submission::NotSubmitted;
        let mut stage = Stage::ChannelOpen;
        let start = Self::submit(&self.handle, self.command, &mut submission, &mut stage);
        let result = if let Some(d) = self.deadline {
            tokio::time::timeout_at(d, start)
                .await
                .unwrap_or(Err(Error::Timeout("exec request")))
        } else {
            start.await
        };
        result.map_err(|error| {
            Failure::new(error, stage, submission)
                .with_termination(self.handle.snapshot().termination)
        })
    }
    async fn submit(
        handle: &Handle,
        command: Bytes,
        submission: &mut Submission,
        stage: &mut Stage,
    ) -> Result<Process> {
        // Opening a channel by itself never submits the requested command.
        let mut channel = handle.open_session().await?;
        *stage = Stage::ChannelRequest;
        // If an enclosing deadline drops the request future, do not claim
        // it was unsent unless the request queue explicitly rejected it.
        *submission = Submission::Unconfirmed;
        if let Err(failure) = channel.request_detailed(Request::Exec(command)).await {
            *submission = failure.submission;
            if failure.submission == Submission::Rejected {
                *stage = Stage::Shutdown;
                channel.close().await?;
                *stage = Stage::ChannelRequest;
            }
            return Err(failure.into_error());
        }
        *submission = Submission::Accepted;
        *stage = Stage::Execution;
        Ok(Process {
            channel,
            status: ExitStatus::Missing,
            ended: false,
        })
    }
    pub async fn output(self) -> Result<Output> {
        self.output_detailed().await.map_err(Failure::into_error)
    }
    /// Return bounded output with a typed failure. Use [`Self::report`] to
    /// retain output received before a timeout or transport error.
    pub async fn output_detailed(self) -> std::result::Result<Output, Failure> {
        self.report().await.into_result()
    }
    pub async fn report(self) -> CommandReport {
        let cap = self.limit;
        let abort = self.abort;
        let deadline = self.deadline;
        let mut submission = Submission::NotSubmitted;
        let mut stage = Stage::ChannelOpen;
        let mut output = Output {
            stdout: vec![],
            stderr: vec![],
            stdout_bytes: 0,
            stderr_bytes: 0,
            truncated: false,
            status: ExitStatus::Missing,
        };
        let mut proc = None;
        let collect = async {
            let process = proc.insert(
                Self::submit(&self.handle, self.command, &mut submission, &mut stage).await?,
            );
            stage = Stage::Transfer;
            process.channel.shutdown().await?;
            stage = Stage::Execution;
            let mut remaining = cap;
            while let Some(event) = process.next_event().await? {
                let (buf, count, chunk) = match event {
                    OutputEvent::Stdout(b) => (&mut output.stdout, &mut output.stdout_bytes, b),
                    OutputEvent::Stderr(b) => (&mut output.stderr, &mut output.stderr_bytes, b),
                    OutputEvent::Extended(_, _) => continue,
                };
                *count = count.saturating_add(chunk.len() as u64);
                let used = remaining.min(chunk.len());
                buf.extend_from_slice(&chunk[..used]);
                remaining -= used;
                if used < chunk.len() {
                    output.truncated = true;
                    if abort {
                        process.channel.abort();
                        return Err(Error::Limit("command capture"));
                    }
                }
            }
            Ok(())
        };
        let result = if let Some(d) = deadline {
            tokio::time::timeout_at(d, collect)
                .await
                .unwrap_or(Err(Error::Timeout("command outcome unknown")))
        } else {
            collect.await
        };
        if let Some(mut process) = proc {
            if result.is_err() {
                process.channel.abort()
            }
            output.status = process.status;
        }
        CommandReport {
            submission,
            stage,
            termination: self.handle.snapshot().termination,
            output,
            error: result.err(),
        }
    }
}
impl Handle {
    pub fn exec(&self, command: impl AsRef<[u8]>) -> Command {
        Command {
            handle: self.clone(),
            command: Bytes::from_owner(zeroize::Zeroizing::new(command.as_ref().to_vec())),
            limit: 1024 * 1024,
            deadline: None,
            abort: false,
        }
    }
    pub async fn terminal(&self, pty: Pty) -> Result<Process> {
        let mut channel = self.open_session().await?;
        channel.request(Request::Pty(pty)).await?;
        channel.request(Request::Shell).await?;
        Ok(Process {
            channel,
            status: ExitStatus::Missing,
            ended: false,
        })
    }
    pub async fn subsystem(&self, name: impl Into<String>) -> Result<Channel> {
        let mut ch = self.open_session().await?;
        ch.request(Request::Subsystem(name.into())).await?;
        Ok(ch)
    }
}
