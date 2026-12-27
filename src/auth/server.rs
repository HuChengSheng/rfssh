#[cfg(any(feature = "password", feature = "interactive"))]
use std::sync::Arc;
use std::time::Duration;

use signature::Verifier;
use ssh_key::{HashAlg, PublicKey, Signature};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Method, Principal, codec::*};
use crate::{Error, Result, identity, transport::Transport};

/// Application-owned password verifier. Implementations should avoid
/// blocking the executor, retaining passwords or logging either argument.
///
/// Return `Ok(false)` for both an unknown account and an incorrect password.
/// Use comparable bounded work in both cases. The rejection delay cannot
/// hide a slower backend. Reserve errors for failures that must abort login.
#[cfg(feature = "password")]
pub trait PasswordVerifier: Send + Sync {
    fn verify<'a>(&'a self, username: &'a str, password: &'a [u8]) -> super::AuthFuture<'a, bool>;
}

#[cfg(feature = "password")]
struct PasswordFn<F>(F);

#[cfg(feature = "password")]
impl<F: Fn(&str, &[u8]) -> bool + Send + Sync> PasswordVerifier for PasswordFn<F> {
    fn verify<'a>(&'a self, username: &'a str, password: &'a [u8]) -> super::AuthFuture<'a, bool> {
        Box::pin(async move { Ok((self.0)(username, password)) })
    }
}

/// Per-listener authentication policy. The default policy denies every login.
#[derive(Clone)]
pub struct ServerAuth {
    keys: Vec<(String, PublicKey)>,
    #[cfg(feature = "cert")]
    authorities: Vec<(String, PublicKey)>,
    #[cfg(feature = "cert")]
    revoked: Vec<PublicKey>,
    #[cfg(feature = "password")]
    password: Option<Arc<dyn PasswordVerifier>>,
    #[cfg(feature = "interactive")]
    interactive: Option<Arc<dyn super::ChallengeVerifier>>,
    all: bool,
    banner: Option<String>,
    attempts: u16,
    timeout: Duration,
    delay: Duration,
}

impl Default for ServerAuth {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            #[cfg(feature = "cert")]
            authorities: Vec::new(),
            #[cfg(feature = "cert")]
            revoked: Vec::new(),
            #[cfg(feature = "password")]
            password: None,
            #[cfg(feature = "interactive")]
            interactive: None,
            all: false,
            banner: None,
            attempts: 6,
            timeout: Duration::from_secs(60),
            delay: Duration::from_millis(200),
        }
    }
}

impl ServerAuth {
    pub fn authorized(user: impl Into<String>, key: impl Into<identity::PublicIdentity>) -> Self {
        Self::default().authorize(user, key)
    }

    pub fn authorize(
        mut self,
        user: impl Into<String>,
        key: impl Into<identity::PublicIdentity>,
    ) -> Self {
        self.keys.push((user.into(), key.into().0));
        self
    }

    /// Trust this CA for one account only. The certificate must explicitly
    /// name that account and carry no unenforced critical restrictions.
    #[cfg(feature = "cert")]
    pub fn trust_user_ca(
        mut self,
        account: impl Into<String>,
        ca: impl Into<identity::PublicIdentity>,
    ) -> Self {
        self.authorities.push((account.into(), ca.into().0));
        self
    }

    #[cfg(feature = "cert")]
    pub fn revoke(mut self, key: impl Into<identity::PublicIdentity>) -> Self {
        self.revoked.push(key.into().0);
        self
    }

    #[cfg(feature = "password")]
    pub fn password(verifier: impl PasswordVerifier + 'static) -> Self {
        Self::default().with_password(verifier)
    }

    /// Synchronous verifier for short, nonblocking checks. Return `false` for
    /// both unknown accounts and incorrect passwords. Use [`PasswordVerifier`]
    /// for asynchronous backends.
    #[cfg(feature = "password")]
    pub fn password_fn(f: impl Fn(&str, &[u8]) -> bool + Send + Sync + 'static) -> Self {
        Self::password(PasswordFn(f))
    }

    #[cfg(feature = "password")]
    pub fn with_password(mut self, verifier: impl PasswordVerifier + 'static) -> Self {
        self.password = Some(Arc::new(verifier));
        self
    }

    /// Adds a verifier with the same contract as [`Self::password_fn`].
    #[cfg(feature = "password")]
    pub fn with_password_fn(self, f: impl Fn(&str, &[u8]) -> bool + Send + Sync + 'static) -> Self {
        self.with_password(PasswordFn(f))
    }

    #[cfg(feature = "interactive")]
    pub fn interactive(mut self, verifier: impl super::ChallengeVerifier + 'static) -> Self {
        self.interactive = Some(Arc::new(verifier));
        self
    }

    /// Require every configured authentication method for the same account.
    /// Multiple authorized public keys are alternatives for one factor.
    pub fn require_all(mut self) -> Self {
        self.all = true;
        self
    }

    pub fn banner(mut self, text: impl Into<String>) -> Self {
        self.banner = Some(text.into());
        self
    }

    pub fn timeout(mut self, duration: Duration) -> Self {
        self.timeout = duration;
        self
    }

    /// Maximum failed attempts per connection, default 6. The initial `none`
    /// discovery request is exempt. Changing accounts never resets the count.
    pub fn attempts(mut self, attempts: u16) -> Self {
        self.attempts = attempts;
        self
    }

    /// Minimum processing time for an ordinary rejection, default 200 ms.
    /// This includes verifier work. Initial `none` discovery, fatal errors,
    /// and connection deadlines are outside this timing guarantee.
    pub fn rejection_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    fn has_keys(&self) -> bool {
        #[cfg(feature = "cert")]
        if !self.authorities.is_empty() {
            return true;
        }
        !self.keys.is_empty()
    }

    fn remaining(&self, complete: &[Method]) -> Vec<Method> {
        let mut methods = Vec::new();
        if self.has_keys() {
            methods.push(Method::PublicKey);
        }
        #[cfg(feature = "password")]
        if self.password.is_some() {
            methods.push(Method::Password);
        }
        #[cfg(feature = "interactive")]
        if self.interactive.is_some() {
            methods.push(Method::Interactive);
        }
        methods.retain(|m| !complete.contains(m));
        methods
    }
}

struct Candidate {
    key: PublicKey,
    restrictions: Option<Vec<String>>,
}

fn authorized_key(
    auth: &ServerAuth,
    user: &str,
    name: &str,
    blob: &[u8],
    allowed: &[&str],
) -> Option<Candidate> {
    if !allowed.contains(&name.strip_suffix(CERT_SUFFIX).unwrap_or(name)) {
        return None;
    }
    if let Some(_base) = name.strip_suffix(CERT_SUFFIX) {
        #[cfg(feature = "cert")]
        {
            let cert = ssh_key::Certificate::from_bytes(blob).ok()?;
            let key = PublicKey::new(cert.public_key().clone(), "");
            if !allowed.contains(&cert.signature().algorithm().as_str())
                || !identity::accepts_algorithm(&key, _base)
                || auth.revoked.iter().any(|k| {
                    k.key_data() == cert.public_key() || k.key_data() == cert.signature_key()
                })
            {
                return None;
            }
            let at = identity::now().ok()?;
            if !auth.authorities.iter().any(|(account, ca)| {
                account == user && identity::valid_certificate(&cert, false, user, ca, at)
            }) {
                return None;
            }
            let extensions = cert
                .extensions()
                .iter()
                .filter(|(_, value)| value.is_empty())
                .map(|(name, _)| name.to_owned())
                .collect();
            return Some(Candidate {
                key,
                restrictions: Some(extensions),
            });
        }
        #[cfg(not(feature = "cert"))]
        return None;
    }
    let key = PublicKey::from_bytes(blob).ok()?;
    #[cfg(feature = "cert")]
    if auth.revoked.iter().any(|k| k.key_data() == key.key_data()) {
        return None;
    }
    if identity::accepts_algorithm(&key, name)
        && auth
            .keys
            .iter()
            .any(|(account, allowed)| account == user && allowed.key_data() == key.key_data())
    {
        Some(Candidate {
            key,
            restrictions: None,
        })
    } else {
        None
    }
}

enum Decision {
    Offer(Vec<u8>),
    Verified(Candidate),
    #[cfg(any(feature = "password", feature = "interactive"))]
    Factor(Method),
    Rejected,
}

fn key_request(
    auth: &ServerAuth,
    policy: &crate::Policy,
    user: &str,
    session_id: &[u8],
    msg: &[u8],
    mut r: Reader<'_>,
) -> Result<Decision> {
    let signed = r.flag()?;
    let name = r.text(128)?;
    let blob = r.bytes(MAX_BLOB)?;
    let signed_prefix_len = msg
        .len()
        .checked_sub(r.0.len())
        .ok_or(Error::Protocol("bad request length"))?;
    let raw_signature = if signed {
        Some(r.bytes(MAX_BLOB)?)
    } else {
        None
    };
    r.end()?;
    // Decode the whole request, including the signature envelope, before
    // consulting account policy. Offers carry no signature.
    let signature = if let Some(raw) = raw_signature {
        let Ok(signature) = Signature::try_from(raw) else {
            return Ok(Decision::Rejected);
        };
        if signature.algorithm().as_str() != name.strip_suffix(CERT_SUFFIX).unwrap_or(name) {
            return Ok(Decision::Rejected);
        }
        Some(signature)
    } else {
        None
    };
    let Some(candidate) = authorized_key(auth, user, name, blob, &policy.signatures()) else {
        return Ok(Decision::Rejected);
    };
    let Some(signature) = signature else {
        let mut reply = vec![METHOD_REPLY];
        binary(&mut reply, name.as_bytes())?;
        binary(&mut reply, blob)?;
        return Ok(Decision::Offer(reply));
    };
    let data = transcript(session_id, &msg[..signed_prefix_len])?;
    if Verifier::verify(&candidate.key, &data, &signature).is_err() {
        return Ok(Decision::Rejected);
    }
    Ok(Decision::Verified(candidate))
}

fn failure(methods: &[Method], partial: bool) -> Result<Vec<u8>> {
    let list = methods
        .iter()
        .map(|m| m.name())
        .collect::<Vec<_>>()
        .join(",");
    let mut reply = vec![FAILURE];
    binary(&mut reply, list.as_bytes())?;
    reply.push(u8::from(partial));
    Ok(reply)
}

pub(crate) async fn server<S>(io: &mut Transport<S>, auth: &ServerAuth) -> Result<Principal>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if auth.attempts == 0 || auth.banner.as_ref().is_some_and(|b| b.len() > MAX_BANNER) {
        return Err(Error::Config("invalid authentication limits"));
    }
    tokio::time::timeout(auth.timeout, login(io, auth))
        .await
        .map_err(|_| Error::Timeout("server authentication"))?
}

async fn login<S>(io: &mut Transport<S>, auth: &ServerAuth) -> Result<Principal>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if receive(io).await? != service(SERVICE_REQUEST)? {
        return Err(Error::Protocol("expected ssh-userauth service request"));
    }
    io.send(&service(SERVICE_ACCEPT)?).await?;
    if let Some(message) = &auth.banner {
        let mut packet = vec![BANNER];
        binary(&mut packet, message.as_bytes())?;
        binary(&mut packet, b"")?;
        io.send(&packet).await?;
    }

    let mut identity = Principal {
        username: String::new(),
        methods: Vec::new(),
        fingerprint: None,
        restrictions: None,
    };
    let mut failures = 0;
    // Bound repeated successful offers as well as rejected attempts.
    for index in 0..(usize::from(auth.attempts) * 2 + 8) {
        let msg = receive(io).await?;
        let started = tokio::time::Instant::now();
        let mut r = Reader(&msg);
        if r.byte()? != REQUEST {
            return Err(Error::Protocol("expected userauth request"));
        }
        let user = r.text(256)?;
        if !valid_user(user) || r.bytes(64)? != CONNECTION {
            return Err(Error::Authentication);
        }
        if user != identity.username {
            identity.username = user.to_owned();
            identity.methods.clear();
            identity.fingerprint = None;
            identity.restrictions = None;
        }
        let method = r.text(128)?;
        let allowed = auth.remaining(&identity.methods);
        let decision = match method {
            "none" => {
                r.end()?;
                Decision::Rejected
            }
            "publickey" if allowed.contains(&Method::PublicKey) => {
                key_request(auth, io.policy(), user, io.session_id(), &msg, r)?
            }
            #[cfg(feature = "password")]
            "password" if allowed.contains(&Method::Password) => {
                let change = r.flag()?;
                let secret = r.bytes(MAX_SECRET)?;
                if change {
                    r.bytes(MAX_SECRET)?;
                }
                r.end()?;
                let verifier = auth.password.as_ref().ok_or(Error::Authentication)?;
                if !change && verifier.verify(user, secret).await? {
                    Decision::Factor(Method::Password)
                } else {
                    Decision::Rejected
                }
            }
            #[cfg(feature = "interactive")]
            "keyboard-interactive" if allowed.contains(&Method::Interactive) => {
                r.bytes(64)?;
                let submethods = r.text(256)?;
                r.end()?;
                let verifier = auth.interactive.as_ref().ok_or(Error::Authentication)?;
                if super::interactive::server(io, user, submethods, &**verifier).await? {
                    Decision::Factor(Method::Interactive)
                } else {
                    Decision::Rejected
                }
            }
            _ => Decision::Rejected,
        };
        match decision {
            Decision::Offer(reply) => {
                io.send(&reply).await?;
                continue;
            }
            Decision::Rejected => {
                if index != 0 || method != "none" {
                    failures += 1;
                    tokio::time::sleep_until(started + auth.delay.min(auth.timeout)).await;
                }
                io.send(&failure(&allowed, false)?).await?;
                if failures >= auth.attempts {
                    return Err(Error::Authentication);
                }
                continue;
            }
            Decision::Verified(candidate) => {
                identity.fingerprint = Some(candidate.key.fingerprint(HashAlg::Sha256).to_string());
                identity.restrictions = candidate.restrictions;
                identity.methods.push(Method::PublicKey);
            }
            #[cfg(any(feature = "password", feature = "interactive"))]
            Decision::Factor(factor) => identity.methods.push(factor),
        }
        let remaining = auth.remaining(&identity.methods);
        if !auth.all || remaining.is_empty() {
            io.send(&[SUCCESS]).await?;
            return Ok(identity);
        }
        io.send(&failure(&remaining, true)?).await?;
    }
    Err(Error::Limit("authentication exchanges"))
}
