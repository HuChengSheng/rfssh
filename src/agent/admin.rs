use super::*;
use crate::identity::KeyRef;
use ssh_encoding::Encode;

/// Explicit authority over a separate management stream. Never created by
/// parsing AddKeysToAgent, nor handed to an external authentication signer.
pub struct Admin<S>(Client<S>, BTreeMap<String, (usize, ())>);

#[cfg(all(windows, feature = "pageant"))]
impl Admin<tokio::net::windows::named_pipe::NamedPipeClient> {
    /// Explicit management connection to a local Pageant instance.
    pub fn pageant(config: &str) -> Result<Self> {
        Ok(Self(Client::pageant(config)?, BTreeMap::new()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Admin<S> {
    pub fn new(stream: S) -> Self {
        Self(Client::new(stream), BTreeMap::new())
    }

    /// Irreversibly discard management access to this connection.
    pub fn into_client(self) -> Client<S> {
        self.0
    }

    async fn apply(&mut self, msg: &[u8]) -> Result<()> {
        if self.0.exchange(msg).await?.as_slice() != [SUCCESS] {
            return Err(Error::Protocol(FORMAT));
        }
        Ok(())
    }

    pub async fn add<'a>(
        &mut self,
        key: impl Into<KeyRef<'a>>,
        comment: &str,
        limits: &Constraints,
    ) -> Result<()> {
        self.add_constrained(key, comment, limits, &[]).await
    }

    /// Allow a vendor constraint whose extension-specific data is one SSH
    /// string. The peer must be configured for the same name and format.
    pub fn allow_constraint(&mut self, name: &str, limit: usize) -> Result<()> {
        register(&mut self.1, name, limit, ())
    }

    /// The extension list augments the requested lifetime and confirmation.
    pub async fn add_constrained<'a>(
        &mut self,
        key: impl Into<KeyRef<'a>>,
        comment: &str,
        limits: &Constraints,
        extensions: &[(&str, &[u8])],
    ) -> Result<()> {
        let key = key.into().0;
        if key.is_encrypted() {
            return Err(Error::Denied("encrypted agent identity"));
        }
        supported(key)?;
        let key_len = key
            .key_data()
            .encoded_len()
            .map_err(|_| Error::Protocol(FORMAT))?;
        // Preflight the envelope before copying any extension payload.
        let extra_len = extensions.iter().try_fold(0usize, |len, (name, payload)| {
            let next = len
                .saturating_add(name.len())
                .saturating_add(payload.len())
                .saturating_add(9);
            if next > MAX_FRAME {
                Err(Error::Limit("agent constraints"))
            } else {
                Ok(next)
            }
        })?;
        let mut extra = Zeroizing::new(Vec::with_capacity(extra_len));
        let mut seen = std::collections::BTreeSet::new();
        for &(name, data) in extensions {
            let &(limit, ()) = self
                .1
                .get(name)
                .ok_or(Error::Denied("agent constraint disabled"))?;
            if !seen.insert(name) {
                return Err(Error::Config("duplicate agent constraint"));
            }
            if data.len() > limit {
                return Err(Error::Limit("agent constraint payload"));
            }
            extra.push(255);
            string(&mut extra, name.as_bytes())?;
            string(&mut extra, data)?;
        }
        let capacity = key_len
            .saturating_add(comment.len())
            .saturating_add(11 + extra.len());
        if capacity > MAX_FRAME {
            return Err(Error::Limit("agent identity"));
        }
        let mut msg = Zeroizing::new(Vec::with_capacity(capacity));
        msg.push(if limits == &Constraints::default() && extra.is_empty() {
            17
        } else {
            25
        });
        key.key_data()
            .encode(&mut *msg)
            .map_err(|_| Error::Protocol(FORMAT))?;
        string(&mut msg, comment.as_bytes())?;
        if let Some(seconds) = limits.lifetime {
            msg.push(1);
            msg.extend(seconds.get().to_be_bytes());
        }
        if limits.confirm {
            msg.push(2);
        }
        msg.extend_from_slice(&extra);
        self.apply(&msg).await
    }

    pub async fn remove(&mut self, identity: &Identity) -> Result<()> {
        let mut msg = vec![18];
        string(&mut msg, identity.blob())?;
        self.apply(&msg).await
    }

    pub async fn remove_all(&mut self) -> Result<()> {
        self.apply(&[19]).await
    }

    pub async fn lock(&mut self, secret: &[u8]) -> Result<()> {
        self.password(22, secret).await
    }
    pub async fn unlock(&mut self, secret: &[u8]) -> Result<()> {
        self.password(23, secret).await
    }

    async fn password(&mut self, op: u8, secret: &[u8]) -> Result<()> {
        if secret.is_empty() || secret.len() > 4096 {
            return Err(Error::Limit("agent passphrase"));
        }
        let mut msg = Zeroizing::new(Vec::with_capacity(secret.len() + 5));
        msg.push(op);
        string(&mut msg, secret)?;
        self.apply(&msg).await
    }
}
