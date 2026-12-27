use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use signature::{Signer as _, Verifier};
use ssh_key::{PrivateKey, PublicKey, Signature};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Method, Signer, codec::*};
use crate::{Error, Result, identity, transport::Transport};

struct Local(Arc<PrivateKey>);

impl Signer for Local {
    fn sign<'a>(&'a self, algorithm: &'a str, message: &'a [u8]) -> super::AuthFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if !identity::accepts_algorithm(self.0.public_key(), algorithm) {
                return Err(Error::Config("signature algorithm and key disagree"));
            }
            #[cfg(feature = "rsa")]
            if let Some(rsa) = self.0.key_data().rsa() {
                let hash = if algorithm == "rsa-sha2-256" {
                    ssh_key::HashAlg::Sha256
                } else {
                    ssh_key::HashAlg::Sha512
                };
                let sig: Signature = (rsa, Some(hash))
                    .try_sign(message)
                    .map_err(|_| Error::Crypto("RSA signing failed"))?;
                return sig
                    .try_into()
                    .map_err(|_| Error::Crypto("signature encoding"));
            }
            let sig: Signature = self
                .0
                .try_sign(message)
                .map_err(|_| Error::Crypto("user signing failed"))?;
            sig.try_into()
                .map_err(|_| Error::Crypto("signature encoding"))
        })
    }
}

#[derive(Clone)]
struct PublicIdentity {
    key: PublicKey,
    signer: Arc<dyn Signer>,
    certificate: Option<Arc<ssh_key::Certificate>>,
    algorithm: Option<String>,
    direct: bool,
}

#[derive(Clone)]
enum Credential {
    Public(Box<PublicIdentity>),
    #[cfg(feature = "password")]
    Password(Arc<identity::SecretBytes>),
    #[cfg(feature = "interactive")]
    Interactive(Arc<dyn super::ChallengeResponder>),
    #[cfg(feature = "gssapi-client")]
    Gssapi(Arc<dyn super::GssProvider>),
}

impl Credential {
    fn public_mut(&mut self) -> Option<&mut PublicIdentity> {
        match self {
            Self::Public(key) => Some(key),
            #[cfg(any(
                feature = "password",
                feature = "interactive",
                feature = "gssapi-client"
            ))]
            _ => None,
        }
    }

    fn method(&self) -> Method {
        match self {
            Self::Public(_) => Method::PublicKey,
            #[cfg(feature = "password")]
            Self::Password(_) => Method::Password,
            #[cfg(feature = "interactive")]
            Self::Interactive(_) => Method::Interactive,
            #[cfg(feature = "gssapi-client")]
            Self::Gssapi(_) => Method::Gssapi,
        }
    }
}

type BannerHandler = dyn Fn(&str, &str) + Send + Sync;
type MethodsHandler = dyn Fn(&AuthMethods) + Send + Sync;

/// The server's current offer in wire order. An offered method may still
/// be denied for this user. A partial success is not a completed login.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthMethods {
    pub remaining: Vec<String>,
    pub partial_success: bool,
}

/// A reusable, ordered authentication plan. Additional credentials are sent
/// only when the server reports their method and the plan permits that step.
#[derive(Clone)]
pub struct ClientAuth {
    attempts: Vec<(Credential, usize)>,
    probe_methods: bool,
    timeout: Duration,
    banner: Option<Arc<BannerHandler>>,
    methods: Option<Arc<MethodsHandler>>,
    signer_timeout: Option<Duration>,
    retry_signer: bool,
}

impl ClientAuth {
    fn new(credential: Credential) -> Self {
        Self {
            attempts: vec![(credential, 0)],
            probe_methods: false,
            timeout: Duration::from_secs(60),
            banner: None,
            methods: None,
            signer_timeout: None,
            retry_signer: false,
        }
    }

    pub fn public_key(key: impl Into<identity::KeyPair>) -> Self {
        let key = key.into().into_inner();
        Self::external(key.public_key().clone(), Arc::new(Local(key)))
    }

    pub fn external(key: impl Into<identity::PublicIdentity>, signer: Arc<dyn Signer>) -> Self {
        let key = key.into().0;
        Self::new(Credential::Public(Box::new(PublicIdentity {
            key,
            signer,
            certificate: None,
            algorithm: None,
            direct: false,
        })))
    }

    /// Omit the unsigned public-key offer on explicitly configured key attempts.
    pub fn direct(mut self) -> Self {
        for (item, _) in &mut self.attempts {
            if let Some(key) = item.public_mut() {
                key.direct = true;
            }
        }
        self
    }

    fn key_mut(&mut self) -> Result<&mut PublicIdentity> {
        match self.attempts.last_mut() {
            Some((Credential::Public(key), _)) => Ok(key),
            _ => Err(Error::Config("expected public-key identity")),
        }
    }

    /// Select a signature algorithm explicitly, e.g. rsa-sha2-256.
    pub fn with_algorithm(mut self, name: &str) -> Result<Self> {
        let key = self.key_mut()?;
        if !identity::accepts_algorithm(&key.key, name) {
            return Err(Error::Config("signature algorithm and key disagree"));
        }
        key.algorithm = Some(name.to_owned());
        Ok(self)
    }

    #[cfg(feature = "cert")]
    pub fn with_certificate(
        mut self,
        cert: impl Into<identity::OpenSshCertificate>,
    ) -> Result<Self> {
        let cert = cert.into().0;
        let key = self.key_mut()?;
        if !cert.cert_type().is_user() || cert.public_key() != key.key.key_data() {
            return Err(Error::Config("expected a matching user certificate"));
        }
        key.certificate = Some(cert);
        Ok(self)
    }

    #[cfg(feature = "password")]
    pub fn password(value: impl AsRef<[u8]>) -> Self {
        Self::password_owned(identity::SecretBytes::new(value.as_ref().to_vec()))
    }

    /// Transfer ownership without copying the supplied password. Cloned
    /// authentication plans share the same secret until the last drop.
    #[cfg(feature = "password")]
    pub fn password_owned(value: identity::SecretBytes) -> Self {
        Self::new(Credential::Password(Arc::new(value)))
    }

    #[cfg(feature = "interactive")]
    pub fn interactive(handler: impl super::ChallengeResponder + 'static) -> Self {
        Self::new(Credential::Interactive(Arc::new(handler)))
    }

    #[cfg(feature = "gssapi-client")]
    pub fn gssapi(provider: impl super::GssProvider + 'static) -> Self {
        Self::new(Credential::Gssapi(Arc::new(provider)))
    }

    /// Send a discovery request before offering any credential. A successful
    /// reply to discovery is rejected to prevent silent anonymous login.
    pub fn probe_methods(mut self) -> Self {
        self.probe_methods = true;
        self
    }

    /// Report discovery, partial success and denial without disclosing
    /// credentials. The observer must not block the connection.
    pub fn on_methods(mut self, observer: impl Fn(&AuthMethods) + Send + Sync + 'static) -> Self {
        self.probe_methods = true;
        self.methods = Some(Arc::new(observer));
        self
    }

    /// Probe a dedicated transport without offering credentials or opening
    /// an application connection. The transport is consumed even on error.
    pub async fn probe<S>(
        mut io: Transport<S>,
        trust: &identity::HostTrust,
        host: &str,
        port: u16,
        user: &str,
    ) -> Result<AuthMethods>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !valid_user(user) {
            return Err(Error::Config("invalid SSH username"));
        }
        match io.host_certificate() {
            Some(cert) => trust.verify_certificate(host, port, cert)?,
            None => trust.verify(host, port, io.host_key())?,
        }
        tokio::time::timeout(Duration::from_secs(15), async {
            start_service(&mut io).await?;
            discover(&mut io, user, None).await
        })
        .await
        .map_err(|_| Error::Timeout("authentication discovery"))?
    }

    /// Apply a separate deadline to each signing operation.
    pub fn signer_timeout(mut self, deadline: Duration) -> Self {
        self.signer_timeout = Some(deadline);
        self
    }

    /// Permit an explicitly configured alternative in the same authentication
    /// stage if the local signer is unavailable or times out. Cancellation,
    /// an approval refusal or an invalid signature always terminates login.
    pub fn retry_signer_failures(mut self) -> Self {
        self.retry_signer = true;
        self
    }

    /// Append a factor to be attempted only after partial success.
    pub fn then(self, next: Self) -> Self {
        self.append(next, 1)
    }

    /// Permit another attempt after an ordinary denial. Local signer errors
    /// require explicit opt-in via [`Self::retry_signer_failures`].
    pub fn or_else(self, next: Self) -> Self {
        self.append(next, 0)
    }

    fn append(mut self, next: Self, advance: usize) -> Self {
        let stage = self.attempts.last().map_or(0, |(_, stage)| *stage) + advance;
        self.attempts.extend(
            next.attempts
                .into_iter()
                .map(|(credential, offset)| (credential, stage + offset)),
        );
        self
    }

    pub fn timeout(mut self, duration: Duration) -> Self {
        self.timeout = duration;
        self
    }

    /// The callback receives untrusted text. It must not block or render
    /// terminal control sequences without sanitizing them first.
    pub fn on_banner(mut self, callback: impl Fn(&str, &str) + Send + Sync + 'static) -> Self {
        self.banner = Some(Arc::new(callback));
        self
    }
}

pub(crate) async fn client<S>(io: &mut Transport<S>, user: &str, auth: &ClientAuth) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if !valid_user(user) || auth.attempts.len() > 16 {
        return Err(Error::Config("invalid username or authentication plan"));
    }
    tokio::time::timeout(auth.timeout, login(io, user, auth))
        .await
        .map_err(|_| Error::Timeout("client authentication"))?
}

fn denial(msg: &[u8]) -> Result<AuthMethods> {
    let mut r = Reader(msg);
    if r.byte()? != FAILURE {
        return Err(Error::Authentication);
    }
    let methods = r.text(1024)?;
    let partial_success = r.flag()?;
    r.end()?;
    let mut remaining = Vec::new();
    if !methods.is_empty() {
        for method in methods.split(',') {
            if method.is_empty()
                || method.len() > 128
                || !method.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(Error::Protocol("invalid authentication method name"));
            }
            remaining.push(method.to_owned());
        }
    }
    Ok(AuthMethods {
        remaining,
        partial_success,
    })
}

pub(super) async fn next_reply<S>(io: &mut Transport<S>, auth: &ClientAuth) -> Result<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    next_message(io, auth.banner.as_deref()).await
}

async fn next_message<S>(io: &mut Transport<S>, callback: Option<&BannerHandler>) -> Result<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    for _ in 0..8 {
        let msg = receive(io).await?;
        let mut r = Reader(&msg);
        if r.byte()? != BANNER {
            return Ok(msg);
        }
        let banner = r.text(MAX_BANNER)?;
        let language = r.text(64)?;
        r.end()?;
        if let Some(callback) = callback {
            callback(banner, language);
        }
    }
    Err(Error::Limit("authentication banners"))
}

async fn start_service<S>(io: &mut Transport<S>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    io.send(&service(SERVICE_REQUEST)?).await?;
    if receive(io).await? != service(SERVICE_ACCEPT)? {
        return Err(Error::Protocol("expected ssh-userauth service acceptance"));
    }
    Ok(())
}

async fn discover<S>(
    io: &mut Transport<S>,
    user: &str,
    callback: Option<&BannerHandler>,
) -> Result<AuthMethods>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    io.send(&request(user, "none")?).await?;
    let discovery = denial(&next_message(io, callback).await?)?;
    if discovery.partial_success {
        return Err(Error::Authentication);
    }
    Ok(discovery)
}

async fn login<S>(io: &mut Transport<S>, user: &str, auth: &ClientAuth) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    start_service(io).await?;
    let mut last = None;
    let mut signer_failure = None;
    if auth.probe_methods {
        let discovery = discover(io, user, auth.banner.as_deref()).await?;
        if let Some(callback) = &auth.methods {
            callback(&discovery);
        }
        last = Some(discovery);
    }
    let mut stage = 0;
    for (credential, required_stage) in &auth.attempts {
        let method = credential.method().name();
        if stage != *required_stage
            || last
                .as_ref()
                .is_some_and(|d| !d.remaining.iter().any(|m| m == method))
        {
            continue;
        }
        let response = match credential {
            Credential::Public(identity) => match public_key(io, user, identity, auth).await? {
                KeyReply::Message(msg) => msg,
                KeyReply::Unavailable(error) => {
                    signer_failure = Some(error);
                    continue;
                }
            },
            #[cfg(feature = "password")]
            Credential::Password(secret) => {
                if secret.as_bytes().len() > MAX_SECRET {
                    return Err(Error::Limit("password length"));
                }
                let mut msg = request(user, method)?;
                msg.reserve_exact(5 + secret.as_bytes().len());
                msg.push(0);
                binary(&mut msg, secret.as_bytes())?;
                io.send(&msg).await?;
                next_reply(io, auth).await?
            }
            #[cfg(feature = "interactive")]
            Credential::Interactive(responder) => {
                super::interactive::client(io, user, auth, &**responder).await?
            }
            #[cfg(feature = "gssapi-client")]
            Credential::Gssapi(provider) => {
                super::gssapi::authenticate(io, user, auth, &**provider).await?
            }
        };
        if response.as_ref() == [SUCCESS] {
            return Ok(());
        }
        let denied = denial(&response)?;
        signer_failure = None;
        if let Some(callback) = &auth.methods {
            callback(&denied);
        }
        if denied.partial_success {
            stage += 1;
        }
        last = Some(denied);
    }
    Err(signer_failure.unwrap_or(Error::Authentication))
}

enum KeyReply {
    Message(Bytes),
    Unavailable(Error),
}

/// The raw key still carries the ssh-rsa label. The negotiated user
/// signature must be a separately allowed SHA-2 name (RFC 8332).
pub(super) fn select_signature<'a>(
    default: &'a str,
    explicit: Option<&'a str>,
    advertised: Option<&str>,
) -> Option<&'a str> {
    if default != "rsa-sha2-512" {
        return Some(explicit.unwrap_or(default));
    }
    ["rsa-sha2-512", "rsa-sha2-256"]
        .into_iter()
        .find(|candidate| {
            explicit.is_none_or(|wanted| wanted == *candidate)
                && advertised.is_none_or(|list| list.split(',').any(|name| name == *candidate))
        })
}

async fn public_key<S>(
    io: &mut Transport<S>,
    user: &str,
    identity: &PublicIdentity,
    auth: &ClientAuth,
) -> Result<KeyReply>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let default = identity::default_signature(&identity.key)?;
    let Some(algorithm) = select_signature(
        &default,
        identity.algorithm.as_deref(),
        io.server_signatures(),
    ) else {
        return Ok(KeyReply::Unavailable(Error::Denied(
            "no permitted RSA signature",
        )));
    };
    let permitted = io.policy().signatures();
    if !permitted.contains(&algorithm)
        || identity
            .certificate
            .as_ref()
            .is_some_and(|cert| !permitted.contains(&cert.signature().algorithm().as_str()))
    {
        return Ok(KeyReply::Unavailable(Error::Denied(
            "identity outside signature policy",
        )));
    }
    let (wire_name, blob) = if let Some(cert) = &identity.certificate {
        (format!("{algorithm}{CERT_SUFFIX}"), cert.to_bytes())
    } else {
        (algorithm.to_owned(), identity.key.to_bytes())
    };
    let blob = blob.map_err(|_| Error::Config("public identity encoding"))?;
    let mut payload = request(user, "publickey")?;
    let flag = payload.len();
    payload.push(u8::from(identity.direct));
    binary(&mut payload, wire_name.as_bytes())?;
    binary(&mut payload, &blob)?;
    if !identity.direct {
        io.send(&payload).await?;
        let reply = next_reply(io, auth).await?;
        let mut r = Reader(&reply);
        match r.byte()? {
            FAILURE if !denial(&reply)?.partial_success => return Ok(KeyReply::Message(reply)),
            METHOD_REPLY if r.text(128)? == wire_name && r.bytes(MAX_BLOB)? == blob => r.end()?,
            _ => {
                return Err(Error::Protocol(
                    "expected matching public-key offer response",
                ));
            }
        }
        payload[flag] = 1;
    }
    let signed = transcript(io.session_id(), &payload)?;
    let signing = identity.signer.sign(algorithm, &signed);
    let result = match auth.signer_timeout {
        Some(limit) => tokio::time::timeout(limit, signing)
            .await
            .unwrap_or(Err(Error::Timeout("user signing"))),
        None => signing.await,
    };
    let bytes = match result {
        Ok(bytes) => bytes,
        Err(
            e @ (Error::Io(_)
            | Error::Closed
            | Error::Timeout(_)
            | Error::Crypto(_)
            | Error::Incomplete(_)),
        ) if auth.retry_signer => return Ok(KeyReply::Unavailable(e)),
        Err(e) => return Err(e),
    };
    if bytes.len() > MAX_BLOB {
        return Err(Error::Limit("external signature"));
    }
    let signature =
        Signature::try_from(bytes.as_slice()).map_err(|_| Error::Crypto("signature encoding"))?;
    if signature.algorithm().as_str() != algorithm
        || Verifier::verify(&identity.key, &signed, &signature).is_err()
    {
        return Err(Error::Crypto("signer returned an invalid signature"));
    }
    binary(&mut payload, &bytes)?;
    io.send(&payload).await?;
    next_reply(io, auth).await.map(KeyReply::Message)
}
