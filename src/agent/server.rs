use super::*;
use signature::Signer;
use ssh_key::{PrivateKey, Signature};
use std::{
    future::Future,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::time::Instant;

type Extension = Box<dyn Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync>;
type Rule = Box<dyn Fn(&Identity, &[SessionBinding], &[u8]) -> bool + Send + Sync>;
#[cfg(feature = "agent-admin")]
type Rules = BTreeMap<String, (usize, Box<dyn Fn(&[u8]) -> Result<Rule> + Send + Sync>)>;

/// Approval is awaited without holding the store lock. The server rechecks
/// expiry, lock state and identity generation before returning a signature.
pub trait Approval: Send + Sync {
    fn confirm<'a>(
        &'a self,
        identity: &'a Identity,
        bindings: &'a [SessionBinding],
    ) -> impl Future<Output = bool> + Send + 'a;
}

pub struct DenyConfirmation;
impl Approval for DenyConfirmation {
    async fn confirm(&self, _: &Identity, _: &[SessionBinding]) -> bool {
        false
    }
}

struct Entry {
    key: Arc<PrivateKey>,
    identity: Identity,
    expires: Option<Instant>,
    confirm: bool,
    rules: Vec<Rule>,
}

#[derive(Default)]
struct State {
    keys: Vec<Arc<Entry>>,
    #[cfg(feature = "agent-admin")]
    locked: Option<Arc<Lock>>,
}

/// In-memory keys owned by the host. Clones share lock state and removals.
/// Expired keys are purged on access. Drop all store handles to release keys.
#[derive(Clone, Default)]
pub struct Store(Arc<Mutex<State>>);

impl Store {
    fn active(&self) -> Result<MutexGuard<'_, State>> {
        let mut state = self.0.lock().map_err(|_| Error::Closed)?;
        let now = Instant::now();
        state
            .keys
            .retain(|entry| entry.expires.is_none_or(|until| now < until));
        #[cfg(feature = "agent-admin")]
        if state.locked.is_some() {
            return Err(Error::Denied("agent locked"));
        }
        Ok(state)
    }

    pub fn insert(
        &self,
        key: impl Into<crate::identity::KeyPair>,
        comment: &str,
        constraints: Constraints,
    ) -> Result<()> {
        let key = key.into().into_inner();
        let blob = key
            .public_key()
            .to_bytes()
            .map_err(|_| Error::Protocol(FORMAT))?;
        self.store(
            key,
            Identity::from_blob(&blob, comment)?,
            constraints,
            Vec::new(),
        )
    }

    #[cfg(feature = "cert")]
    pub fn insert_certificate(
        &self,
        key: impl Into<crate::identity::KeyPair>,
        cert: impl Into<OpenSshCertificate>,
        comment: &str,
        constraints: Constraints,
    ) -> Result<()> {
        let key = key.into().into_inner();
        let cert = cert.into().0;
        if key.public_key().key_data() != cert.public_key() {
            return Err(Error::Denied("certificate identity mismatch"));
        }
        let blob = cert.to_bytes().map_err(|_| Error::Protocol(FORMAT))?;
        self.store(
            key,
            Identity::from_blob(&blob, comment)?,
            constraints,
            Vec::new(),
        )
    }

    fn store(
        &self,
        key: Arc<PrivateKey>,
        identity: Identity,
        limits: Constraints,
        rules: Vec<Rule>,
    ) -> Result<()> {
        if key.is_encrypted() {
            return Err(Error::Denied("encrypted agent identity"));
        }
        supported(&key)?;
        let mut state = self.active()?;
        let mut capacity = 5usize;
        let mut count = 0;
        for entry in &state.keys {
            if entry.identity.blob == identity.blob {
                continue;
            }
            capacity += entry.identity.blob.len() + entry.identity.comment.len() + 8;
            count += 1;
        }
        if count >= MAX_IDENTITIES
            || capacity + identity.blob.len() + identity.comment.len() + 8 > MAX_FRAME
        {
            return Err(Error::Limit("agent identity capacity"));
        }
        let expires = limits
            .lifetime
            .map(|v| Instant::now() + Duration::from_secs(v.get().into()));
        state
            .keys
            .retain(|entry| entry.identity.blob != identity.blob);
        state.keys.push(Arc::new(Entry {
            key,
            identity,
            expires,
            confirm: limits.confirm,
            rules,
        }));
        Ok(())
    }

    fn find(&self, blob: &[u8]) -> Result<Arc<Entry>> {
        self.active()?
            .keys
            .iter()
            .find(|key| key.identity.blob == blob)
            .cloned()
            .ok_or(Error::Denied("unknown agent identity"))
    }

    fn list(&self) -> Result<Vec<u8>> {
        let state = self.active()?;
        let mut result = vec![IDENTITIES];
        result.extend((state.keys.len() as u32).to_be_bytes());
        for entry in &state.keys {
            string(&mut result, &entry.identity.blob)?;
            string(&mut result, entry.identity.comment.as_bytes())?;
        }
        Ok(result)
    }
}

/// One server can serve multiple host-provided local streams. The caller must
/// restrict access to the listener and decide which peers may use management.
pub struct Server<P = DenyConfirmation> {
    store: Store,
    approval: P,
    extensions: BTreeMap<String, (usize, Extension)>,
    #[cfg(feature = "agent-admin")]
    constraints: Rules,
    #[cfg(feature = "agent-admin")]
    admin: bool,
}

impl Server {
    pub fn new(store: Store) -> Self {
        Self {
            store,
            approval: DenyConfirmation,
            extensions: BTreeMap::new(),
            #[cfg(feature = "agent-admin")]
            constraints: BTreeMap::new(),
            #[cfg(feature = "agent-admin")]
            admin: false,
        }
    }
}

impl<P: Approval> Server<P> {
    pub fn with_approval<A: Approval>(self, approval: A) -> Server<A> {
        Server {
            store: self.store,
            approval,
            extensions: self.extensions,
            #[cfg(feature = "agent-admin")]
            constraints: self.constraints,
            #[cfg(feature = "agent-admin")]
            admin: self.admin,
        }
    }

    /// Register a bounded local extension. The callback runs synchronously,
    /// outside the store lock, and is not offered on a bound connection.
    pub fn register_extension<F>(&mut self, name: &str, limit: usize, handler: F) -> Result<()>
    where
        F: Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync + 'static,
    {
        register(&mut self.extensions, name, limit, Box::new(handler))
    }

    /// Decode and validate the extension-specific SSH string once on add.
    /// The resulting rule stays attached to the identity even if other local
    /// endpoints share this store. Every rule must approve every signature.
    /// This registration does not enable the management endpoint.
    #[cfg(feature = "agent-admin")]
    pub fn register_constraint<F, C>(&mut self, name: &str, limit: usize, decode: F) -> Result<()>
    where
        F: Fn(&[u8]) -> Result<C> + Send + Sync + 'static,
        C: Fn(&Identity, &[SessionBinding], &[u8]) -> bool + Send + Sync + 'static,
    {
        register(
            &mut self.constraints,
            name,
            limit,
            Box::new(move |arg| Ok(Box::new(decode(arg)?))),
        )
    }

    /// Opt in for a trusted local management endpoint only.
    #[cfg(feature = "agent-admin")]
    pub fn with_admin(mut self) -> Self {
        self.admin = true;
        self
    }

    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: S) -> Result<()> {
        let mut bindings = Vec::new();
        while let Some(msg) = receive(&mut stream).await? {
            let response = self
                .handle(&msg, &mut bindings)
                .await
                .map(Zeroizing::new)
                .unwrap_or_else(|_| Zeroizing::new(vec![FAILURE]));
            send(&mut stream, &response).await?;
        }
        Ok(())
    }

    async fn handle(&self, data: &[u8], bindings: &mut Vec<SessionBinding>) -> Result<Vec<u8>> {
        let mut req = Fields(data);
        match req.byte()? {
            LIST => {
                req.end()?;
                self.store.list()
            }
            SIGN => {
                let identity = req.string()?;
                let message = req.string()?;
                let flags = req.number()?;
                req.end()?;
                self.sign(identity, message, flags, bindings).await
            }
            EXTENSION => match req.text()? {
                "query" => {
                    req.end()?;
                    let mut reply = vec![EXTENSION_RESPONSE];
                    for name in ["query", BIND] {
                        string(&mut reply, name.as_bytes())?;
                    }
                    if bindings.is_empty() && self.store.active().is_ok() {
                        for name in self.extensions.keys() {
                            string(&mut reply, name.as_bytes())?;
                        }
                    }
                    Ok(reply)
                }
                BIND => Ok(vec![if bind(req, bindings).is_ok() {
                    SUCCESS
                } else {
                    EXTENSION_FAILURE
                }]),
                name if bindings.is_empty() && self.extensions.contains_key(name) => {
                    let (limit, handle) =
                        self.extensions.get(name).ok_or(Error::Protocol(FORMAT))?;
                    if req.0.len() > *limit || self.store.active().is_err() {
                        return Ok(vec![EXTENSION_FAILURE]);
                    }
                    let Ok(data) = handle(req.0) else {
                        return Ok(vec![EXTENSION_FAILURE]);
                    };
                    let data = Zeroizing::new(data);
                    if data.len() > *limit || self.store.active().is_err() {
                        return Ok(vec![EXTENSION_FAILURE]);
                    }
                    let mut reply = Vec::with_capacity(5 + name.len() + data.len());
                    reply.push(EXTENSION_RESPONSE);
                    string(&mut reply, name.as_bytes())?;
                    reply.extend_from_slice(&data);
                    Ok(reply)
                }
                _ => Ok(vec![FAILURE]),
            },
            #[cfg(feature = "agent-admin")]
            op if self.admin && bindings.is_empty() => {
                self.store.manage(op, req, &self.constraints).await?;
                Ok(vec![SUCCESS])
            }
            _ => Ok(vec![FAILURE]),
        }
    }

    async fn sign(
        &self,
        blob: &[u8],
        msg: &[u8],
        flags: u32,
        bindings: &[SessionBinding],
    ) -> Result<Vec<u8>> {
        let entry = self.store.find(blob)?;
        let forwarded = bindings.iter().any(|b| b.purpose == Purpose::Forwarding);
        if bindings
            .last()
            .is_some_and(|b| b.purpose == Purpose::Forwarding)
        {
            return Err(Error::Denied(
                "forwarded request missing authentication binding",
            ));
        }
        let algorithm = entry.key.algorithm();
        let name = match flags {
            0 => algorithm.as_str(),
            2 => "rsa-sha2-256",
            4 => "rsa-sha2-512",
            _ => return Err(Error::Denied("agent flags")),
        };
        if entry.identity.flags(name)? != flags {
            return Err(Error::Denied("agent flags"));
        }
        if !entry
            .rules
            .iter()
            .all(|rule| rule(&entry.identity, bindings, msg))
        {
            return Err(Error::Denied("agent key constraint"));
        }
        if (entry.confirm || forwarded) && !self.approval.confirm(&entry.identity, bindings).await {
            return Err(Error::Denied("agent confirmation"));
        }
        if !Arc::ptr_eq(&entry, &self.store.find(blob)?) {
            return Err(Error::Denied("identity changed"));
        }
        let key = entry.clone();
        let msg = Zeroizing::new(msg.to_vec());
        let signature = tokio::task::spawn_blocking(move || -> Result<Signature> {
            #[cfg(feature = "rsa")]
            if let Some(rsa) = key.key.key_data().rsa() {
                let hash = if flags == 2 {
                    ssh_key::HashAlg::Sha256
                } else {
                    ssh_key::HashAlg::Sha512
                };
                return (rsa, Some(hash))
                    .try_sign(&msg)
                    .map_err(|_| Error::Crypto("agent RSA signature"));
            }
            key.key
                .try_sign(&msg)
                .map_err(|_| Error::Crypto("agent signature"))
        })
        .await
        .map_err(|_| Error::Closed)??;
        if !Arc::ptr_eq(&entry, &self.store.find(blob)?) {
            return Err(Error::Denied("identity changed"));
        }
        let mut output = vec![SIGNATURE];
        string(
            &mut output,
            &Vec::<u8>::try_from(signature).map_err(|_| Error::Protocol(FORMAT))?,
        )?;
        Ok(output)
    }
}

fn bind(mut req: Fields<'_>, bindings: &mut Vec<SessionBinding>) -> Result<()> {
    let host = req.string()?;
    let id = req.string()?;
    let signature = req.string()?;
    let purpose = match req.byte()? {
        0 => Purpose::Authentication,
        1 => Purpose::Forwarding,
        _ => return Err(Error::Protocol(FORMAT)),
    };
    req.end()?;
    if bindings.len() >= 16
        || bindings
            .iter()
            .any(|b| b.session_id == id || b.purpose == Purpose::Authentication)
    {
        return Err(Error::Denied("conflicting agent binding"));
    }
    bindings.push(SessionBinding::new(host, id, signature, purpose)?);
    Ok(())
}

#[cfg(feature = "agent-admin")]
struct Lock {
    salt: [u8; 16],
    derived: Zeroizing<[u8; 32]>,
}

#[cfg(feature = "agent-admin")]
impl Store {
    async fn manage(&self, op: u8, mut req: Fields<'_>, registry: &Rules) -> Result<()> {
        use ssh_encoding::{Decode, Decoder};
        use ssh_key::private::KeypairData;
        match op {
            17 | 25 => {
                drop(self.active()?);
                let mut decoder =
                    Decoder::from_bytes(req.0).map_err(|_| Error::Protocol(FORMAT))?;
                let key = KeypairData::decode(&mut decoder).map_err(|_| Error::Protocol(FORMAT))?;
                req.take(req.0.len() - decoder.remaining_len())?;
                let comment = req.text()?;
                let mut constraints = Constraints::default();
                let mut rules = Vec::new();
                let mut seen = std::collections::BTreeSet::new();
                if op == 25 {
                    while !req.0.is_empty() {
                        match req.byte()? {
                            1 if constraints.lifetime.is_none() => {
                                constraints.lifetime = Some(
                                    std::num::NonZeroU32::new(req.number()?)
                                        .ok_or(Error::Protocol("zero lifetime"))?,
                                );
                            }
                            2 if !constraints.confirm => constraints.confirm = true,
                            255 => {
                                let name = req.text()?;
                                let (limit, decode) = registry
                                    .get(name)
                                    .ok_or(Error::Denied("unknown agent constraint"))?;
                                if !seen.insert(name) {
                                    return Err(Error::Denied("duplicate agent constraint"));
                                }
                                let value = req.string()?;
                                if value.len() > *limit {
                                    return Err(Error::Limit("agent constraint payload"));
                                }
                                rules.push(decode(value)?);
                            }
                            _ => return Err(Error::Denied("unsupported agent constraint")),
                        }
                    }
                }
                req.end()?;
                let key = PrivateKey::try_from(key).map_err(|_| Error::Protocol(FORMAT))?;
                let blob = key
                    .public_key()
                    .to_bytes()
                    .map_err(|_| Error::Protocol(FORMAT))?;
                self.store(
                    Arc::new(key),
                    Identity::from_blob(&blob, comment)?,
                    constraints,
                    rules,
                )
            }
            18 => {
                let blob = req.string()?;
                req.end()?;
                let mut state = self.active()?;
                let pos = state
                    .keys
                    .iter()
                    .position(|k| k.identity.blob == blob)
                    .ok_or(Error::Denied("agent identity not found"))?;
                state.keys.remove(pos);
                Ok(())
            }
            19 => {
                req.end()?;
                self.active()?.keys.clear();
                Ok(())
            }
            22 | 23 => {
                let secret = req.string()?;
                req.end()?;
                if secret.is_empty() || secret.len() > 4096 {
                    return Err(Error::Limit("agent passphrase"));
                }
                self.change_lock(op == 22, Zeroizing::new(secret.to_vec()))
                    .await
            }
            _ => Err(Error::Denied("unsupported agent request")),
        }
    }

    async fn change_lock(&self, lock: bool, secret: Zeroizing<Vec<u8>>) -> Result<()> {
        use ring::{
            pbkdf2,
            rand::{SecureRandom, SystemRandom},
        };
        let current = self.0.lock().map_err(|_| Error::Closed)?.locked.clone();
        if lock == current.is_some() {
            return Err(Error::Denied("invalid lock state"));
        }
        let expected = current.clone();
        let next = tokio::task::spawn_blocking(move || -> Result<Option<Arc<Lock>>> {
            let rounds =
                std::num::NonZeroU32::new(120_000).ok_or(Error::Config("agent lock rounds"))?;
            let alg = pbkdf2::PBKDF2_HMAC_SHA256;
            if let Some(stored) = expected {
                pbkdf2::verify(alg, rounds, &stored.salt, &secret, &stored.derived[..])
                    .map_err(|_| Error::Denied("agent unlock failed"))?;
                Ok(None)
            } else {
                let mut salt = [0; 16];
                SystemRandom::new()
                    .fill(&mut salt)
                    .map_err(|_| Error::Crypto("agent lock salt"))?;
                let mut derived = Zeroizing::new([0; 32]);
                pbkdf2::derive(alg, rounds, &salt, &secret, &mut derived[..]);
                Ok(Some(Arc::new(Lock { salt, derived })))
            }
        })
        .await
        .map_err(|_| Error::Closed)??;
        let mut state = self.0.lock().map_err(|_| Error::Closed)?;
        if !match (&current, &state.locked) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        } {
            return Err(Error::Denied("agent lock changed"));
        }
        state.locked = next;
        Ok(())
    }
}
