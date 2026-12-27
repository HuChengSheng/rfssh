//! An embeddable server. Services must be explicitly enabled.
mod source;
pub use source::SourceLimits;

use crate::{
    Capacity, Channel, ChannelEvent, ChannelKind, Connection, Driver, Error, GlobalRequest, Handle,
    Incoming, Limits, Policy, Principal, Pty, Request, Result, ServerAuth, auth, connection,
    transport,
};
use crate::{Failure, Stage};
use bytes::Bytes;
use ssh_key::PrivateKey;
use std::{collections::HashMap, future::Future, net::IpAddr, pin::Pin, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::OwnedSemaphorePermit,
    task::JoinSet,
    time::timeout,
};

type Job = Pin<Box<dyn Future<Output = Result<()>> + Send>>;
type SessionService = Arc<dyn Fn(Session, Channel) -> Job + Send + Sync>;
type GlobalService = Arc<dyn Fn(Principal, Handle, GlobalRequest) -> Job + Send + Sync>;
type Authorizer = Arc<dyn Fn(&Principal, &Request) -> Option<Permit> + Send + Sync>;
/// Application-owned grant. Revocation stops all service futures using it.
#[derive(Clone)]
pub struct Permit(tokio::sync::watch::Sender<bool>);
impl Permit {
    pub fn grant() -> Self {
        Self(tokio::sync::watch::channel(true).0)
    }
    pub fn revoke(&self) {
        self.0.send_replace(false);
    }
    pub fn is_active(&self) -> bool {
        *self.0.borrow()
    }
    pub async fn revoked(&self) {
        let mut state = self.0.subscribe();
        while *state.borrow_and_update() {
            if state.changed().await.is_err() {
                break;
            }
        }
    }
}

pub struct Session {
    pub user: Principal,
    pub command: Option<Bytes>,
    pub pty: Option<Pty>,
    pub environment: HashMap<String, Bytes>,
}
#[derive(Default)]
pub struct ServerBuilder {
    #[cfg(feature = "observe")]
    observer: Option<crate::observe::Observer>,
    authorize: Option<Authorizer>,
    key: Option<Arc<PrivateKey>>,
    auth: Option<ServerAuth>,
    policy: Policy,
    limits: Limits,
    capacity: Option<Capacity>,
    sources: Option<Arc<source::Gate>>,
    exec: Option<SessionService>,
    shell: Option<SessionService>,
    subsystems: HashMap<String, SessionService>,
    globals: HashMap<String, GlobalService>,
    env: Vec<String>,
    pty: bool,
}
#[derive(Clone)]
pub struct Server(Arc<ServerBuilder>, Option<IpAddr>);

struct Admission {
    slot: OwnedSemaphorePermit,
    _handshake: OwnedSemaphorePermit,
    source: Option<source::Lease>,
}
fn service<F, Fut>(f: F) -> SessionService
where
    F: Fn(Session, Channel) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    Arc::new(move |sess, ch| Box::pin(f(sess, ch)))
}
impl ServerBuilder {
    #[cfg(feature = "observe")]
    pub fn observe(mut self, observer: crate::observe::Observer) -> Self {
        self.observer = Some(observer);
        self
    }
    /// Provide a per-operation decision for registered session services.
    pub fn authorize(
        mut self,
        f: impl Fn(&Principal, &Request) -> Option<Permit> + Send + Sync + 'static,
    ) -> Self {
        self.authorize = Some(Arc::new(f));
        self
    }
    pub fn host_identity(mut self, key: impl Into<crate::identity::KeyPair>) -> Self {
        self.key = Some(key.into().into_inner());
        self
    }
    pub fn public_key_auth(self, auth: ServerAuth) -> Self {
        self.authentication(auth)
    }
    pub fn authentication(mut self, auth: ServerAuth) -> Self {
        self.auth = Some(auth);
        self
    }
    pub fn policy(mut self, p: Policy) -> Self {
        self.policy = p;
        self
    }
    pub fn limits(mut self, l: Limits) -> Self {
        self.limits = l;
        self
    }
    pub fn capacity(mut self, c: Capacity) -> Self {
        self.capacity = Some(c);
        self
    }
    /// Enable per-IP admission before SSH processing. TCP listeners obtain the
    /// address from the socket. For caller-owned streams use [`Server::for_source`]
    /// with an address established by the trusted acceptor.
    pub fn source_limits(mut self, limits: SourceLimits) -> Self {
        self.sources = Some(Arc::new(source::Gate::new(limits)));
        self
    }
    pub fn allow_pty(mut self) -> Self {
        self.pty = true;
        self
    }
    pub fn allow_env(mut self, name: impl Into<String>) -> Self {
        self.env.push(name.into());
        self
    }
    /// Register an explicit handler for raw command bytes. No process is started by this library.
    pub fn exec_service<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(Session, Channel) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        self.exec = Some(service(f));
        self
    }
    pub fn shell_service<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(Session, Channel) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        self.shell = Some(service(f));
        self
    }
    pub fn subsystem<F, Fut>(mut self, name: impl Into<String>, f: F) -> Self
    where
        F: Fn(Session, Channel) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        self.subsystems.insert(name.into(), service(f));
        self
    }
    pub fn global_service<F, Fut>(mut self, name: impl Into<String>, f: F) -> Self
    where
        F: Fn(Principal, Handle, GlobalRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        self.globals
            .insert(name.into(), Arc::new(move |p, h, g| Box::pin(f(p, h, g))));
        self
    }
    pub fn build(mut self) -> Result<Server> {
        if self.key.is_none() || self.auth.is_none() {
            return Err(Error::Config(
                "host identity and authentication are required",
            ));
        }
        self.limits.validate()?;
        if let Some(gate) = &self.sources {
            gate.validate()?;
        }
        self.policy
            .validate_host(self.key.as_deref().ok_or(Error::Config("host identity"))?)?;
        if self.capacity.is_none() {
            self.capacity = Some(Capacity::new(256, 32, 2048)?)
        }
        Ok(Server(Arc::new(self), None))
    }
}

impl Server {
    pub fn builder() -> ServerBuilder {
        ServerBuilder::default()
    }
    /// Bind a trusted source IP for `attach`, `accept` or `serve_stream`.
    /// All clones share quotas. Never use an address supplied by the SSH user.
    /// The built-in TCP listener always uses the socket peer instead.
    #[must_use]
    pub fn for_source(&self, ip: IpAddr) -> Self {
        Self(self.0.clone(), Some(ip))
    }

    fn admit(&self, peer: Option<IpAddr>) -> Result<Admission> {
        let cap = self
            .0
            .capacity
            .as_ref()
            .ok_or(Error::Config("missing capacity"))?;
        let slot = cap
            .connections
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Limit("connections"))?;
        let handshake = cap
            .handshakes
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Limit("handshakes"))?;
        let source = match &self.0.sources {
            Some(gate) => Some(gate.admit(peer.ok_or(Error::Config("missing source IP"))?)?),
            None => None,
        };
        Ok(Admission {
            slot,
            _handshake: handshake,
            source,
        })
    }

    pub async fn attach<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
    ) -> Result<(Connection, Driver)> {
        self.attach_detailed(stream)
            .await
            .map_err(Failure::into_error)
    }

    /// Receive a login on an existing stream and return a caller-owned
    /// driver. The failure stage distinguishes capacity, handshake and
    /// user-authentication errors under the same connection deadline.
    pub async fn attach_detailed<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
    ) -> std::result::Result<(Connection, Driver), Failure> {
        let admission = self.admit(self.1).map_err(|error| {
            let stage = if matches!(error, Error::Config(_)) {
                Stage::Configuration
            } else {
                Stage::Connect
            };
            Failure::login(error, stage)
        })?;
        self.login(stream, admission).await
    }

    async fn login<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
        mut admission: Admission,
    ) -> std::result::Result<(Connection, Driver), Failure> {
        let mut stage = Stage::Handshake;
        let result = timeout(self.0.limits.handshake, async {
            let key = self
                .0
                .key
                .clone()
                .ok_or(Error::Config("missing host identity"))?;
            #[cfg(feature = "observe")]
            let trace = crate::observe::Trace::new(self.0.observer.clone());
            let mut io = transport::server(stream, self.0.policy.clone(), key).await?;
            stage = Stage::Authentication;
            #[cfg(feature = "observe")]
            trace.mark(crate::observe::Phase::Authentication);
            let auth = self
                .0
                .auth
                .as_ref()
                .ok_or(Error::Config("missing authentication"))?;
            let principal = auth::server(&mut io, auth).await.inspect_err(|err| {
                if matches!(err, Error::Authentication)
                    && let Some(lease) = &mut admission.source
                {
                    lease.reject();
                }
            })?;
            connection::attach(
                io,
                self.0.limits.clone(),
                Some(principal),
                self.0.capacity.clone(),
                Some(admission.slot),
                Vec::new(),
                #[cfg(feature = "observe")]
                trace,
            )
        })
        .await
        .unwrap_or(Err(Error::Timeout("server login")));
        result.map_err(|error| Failure::login(error, stage))
    }
    /// Low-level mode. Caller decides every inbound open and service request.
    pub async fn accept<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
    ) -> Result<Connection> {
        self.accept_detailed(stream)
            .await
            .map_err(Failure::into_error)
    }

    /// Authenticate the peer and start a supervised connection with staged errors.
    pub async fn accept_detailed<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
    ) -> std::result::Result<Connection, Failure> {
        let (conn, driver) = self.attach_detailed(stream).await?;
        Ok(conn.start(driver))
    }
    async fn session(&self, user: Principal, mut channel: Channel) -> Result<()> {
        let mut sess = Session {
            user,
            command: None,
            pty: None,
            environment: HashMap::new(),
        };
        let wait = async {
            loop {
                let Some(ChannelEvent::Request(req)) = channel.next_event().await else {
                    return Err(Error::Closed);
                };
                let grant = match self.0.authorize.as_ref() {
                    Some(rule) => match rule(&sess.user, &req.request) {
                        Some(p) if p.is_active() => Some(p),
                        _ => {
                            req.respond(false)?;
                            continue;
                        }
                    },
                    None => None,
                };
                let handler = match &req.request {
                    Request::Pty(pty)
                        if self.0.pty && sess.user.permits_pty() && sess.pty.is_none() =>
                    {
                        sess.pty = Some(pty.clone());
                        req.respond(true)?;
                        continue;
                    }
                    Request::Env(name, val)
                        if self.0.env.contains(name) && sess.environment.len() < 32 =>
                    {
                        sess.environment.insert(name.clone(), val.clone());
                        req.respond(true)?;
                        continue;
                    }
                    Request::Exec(c) => {
                        sess.command = Some(c.clone());
                        self.0.exec.as_ref()
                    }
                    Request::Shell => self.0.shell.as_ref(),
                    Request::Subsystem(n) => self.0.subsystems.get(n),
                    _ => None,
                };
                match handler {
                    Some(handler) => {
                        req.respond(true)?;
                        return Ok((handler.clone(), grant));
                    }
                    None => {
                        req.respond(false)?;
                    }
                }
            }
        };
        let (handler, grant) = timeout(self.0.limits.request, wait)
            .await
            .map_err(|_| Error::Timeout("session service"))??;
        match grant {
            Some(permit) => tokio::select! {
                biased;
                _=permit.revoked()=>Err(Error::Denied("operation revoked")),
                result=handler(sess,channel)=>result,
            },
            None => handler(sess, channel).await,
        }
    }
    /// Drive registered services. Unregistered inbound requests are refused.
    pub async fn serve_stream<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
    ) -> Result<()> {
        let admission = self.admit(self.1)?;
        self.serve_admitted(stream, admission).await
    }

    async fn serve_admitted<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        &self,
        stream: S,
        admission: Admission,
    ) -> Result<()> {
        let (mut conn, mut driver) = self
            .login(stream, admission)
            .await
            .map_err(Failure::into_error)?;
        let user = conn.principal().ok_or(Error::Authentication)?.clone();
        let mut jobs = JoinSet::<Result<()>>::new();
        // Global handlers may change the same external resource. A bounded
        // per-connection worker preserves side effect order independently of sessions.
        let (global_tx, mut global_rx) =
            tokio::sync::mpsc::channel::<GlobalRequest>(self.0.limits.queue_slots);
        let control = conn.handle();
        let global_worker = async {
            while let Some(req) = global_rx.recv().await {
                if let Some(handler) = self.0.globals.get(&req.name) {
                    let _ = timeout(
                        self.0.limits.request,
                        handler(user.clone(), control.clone(), req),
                    )
                    .await;
                }
            }
        };
        tokio::pin!(global_worker);
        loop {
            tokio::select! {
                outcome=&mut driver=>{
                    jobs.shutdown().await;
                    return match outcome{Err(Error::PeerClosed(11))=>Ok(()),other=>other}
                }
                _=&mut global_worker=>return Err(Error::Closed),
                event=conn.incoming()=>match event{
                    Some(Incoming::Channel(req))=>{
                        if req.kind!=ChannelKind::Session||jobs.len()>=self.0.limits.max_channels
                            ||(self.0.exec.is_none()&&self.0.shell.is_none()&&self.0.subsystems.is_empty()){
                            let _=req.reject();continue
                        }
                        if let Ok(ch)=req.accept(){
                            let srv=self.clone();let user=user.clone();
                            jobs.spawn(async move{srv.session(user,ch).await});
                        }
                    }
                    Some(Incoming::Global(req))=>{
                        let _=global_tx.try_send(req);
                    }
                    None=>return Ok(()),
                },
                Some(done)=jobs.join_next(),if !jobs.is_empty()=>{
                    if done.is_err(){return Err(Error::Incomplete("service task failed"))}
                }
            }
        }
    }
    #[cfg(feature = "net")]
    pub async fn listen(&self, addr: impl tokio::net::ToSocketAddrs) -> Result<()> {
        self.serve(tokio::net::TcpListener::bind(addr).await?).await
    }
    #[cfg(feature = "net")]
    pub async fn serve(&self, listener: tokio::net::TcpListener) -> Result<()> {
        let mut jobs = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                Some(_)=jobs.join_next(),if !jobs.is_empty()=>{}
                result=listener.accept()=>{
                    let (stream,peer)=result?;
                    let admission = match self.admit(Some(peer.ip())) {
                        Ok(permit) => permit,
                        Err(Error::Limit(_)) => continue,
                        Err(e) => return Err(e),
                    };
                    stream.set_nodelay(true)?;
                    let server=self.clone();
                    jobs.spawn(async move{server.serve_admitted(stream, admission).await});
                }
            }
        }
    }
}
