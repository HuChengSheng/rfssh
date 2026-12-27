use super::*;

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// Bridge one explicitly authorized remote agent channel. Only the listed
    /// identities are visible. Each signature needs a verified destination
    /// binding, an SSH user-auth transcript and a positive host policy decision.
    /// The host must check the destination key against its own trust policy.
    /// Management, arbitrary data signing and unrecognized extensions are denied.
    pub async fn forward<T, F>(
        mut self,
        binding: &SessionBinding,
        mut stream: T,
        allowed: &[Identity],
        mut approve: F,
    ) -> Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin,
        F: FnMut(&Identity, &SessionBinding, &str) -> bool,
    {
        if binding.purpose != Purpose::Forwarding
            || allowed.is_empty()
            || allowed.len() > MAX_IDENTITIES
        {
            return Err(Error::Denied("agent forwarding not authorized"));
        }
        self.bind(binding).await?;
        let mut destination = None;
        while let Some(bytes) = receive(&mut stream).await? {
            let mut fields = Fields(&bytes);
            let response = match fields.byte()? {
                LIST => {
                    fields.end()?;
                    let mut out = vec![IDENTITIES];
                    out.extend((allowed.len() as u32).to_be_bytes());
                    for id in allowed {
                        string(&mut out, id.blob())?;
                        string(&mut out, id.comment.as_bytes())?;
                    }
                    Zeroizing::new(out)
                }
                EXTENSION if fields.text()? == BIND && destination.is_none() => {
                    let key = fields.string()?;
                    let id = fields.string()?;
                    let signature = fields.string()?;
                    fields.expect(0)?;
                    fields.end()?;
                    let bound = SessionBinding::new(key, id, signature, Purpose::Authentication)?;
                    self.bind(&bound).await?;
                    destination = Some(bound);
                    Zeroizing::new(vec![SUCCESS])
                }
                SIGN => {
                    let Some(bound) = &destination else {
                        send(&mut stream, &[FAILURE]).await?;
                        continue;
                    };
                    if authorized(fields, bound, allowed, &mut approve).is_ok() {
                        match self.exchange(&bytes).await {
                            Ok(reply) => reply,
                            Err(Error::Denied(_)) => Zeroizing::new(vec![FAILURE]),
                            Err(other) => return Err(other),
                        }
                    } else {
                        Zeroizing::new(vec![FAILURE])
                    }
                }
                _ => Zeroizing::new(vec![FAILURE]),
            };
            send(&mut stream, &response).await?;
        }
        Ok(())
    }
}

fn authorized(
    mut request: Fields<'_>,
    binding: &SessionBinding,
    allowed: &[Identity],
    approve: &mut impl FnMut(&Identity, &SessionBinding, &str) -> bool,
) -> Result<()> {
    let blob = request.string()?;
    let mut data = Fields(request.string()?);
    let flags = request.number()?;
    request.end()?;
    let identity = allowed
        .iter()
        .find(|id| id.blob() == blob)
        .ok_or(Error::Denied("forwarded identity"))?;
    if data.string()? != binding.session_id() {
        return Err(Error::Denied("session mismatch"));
    }
    data.expect(50)?;
    let user = data.text()?;
    if user.is_empty() || user.len() > 255 || data.text()? != "ssh-connection" {
        return Err(Error::Denied("agent service"));
    }
    let method = data.text()?;
    data.expect(1)?;
    let algorithm = data.text()?;
    let algorithm = if identity.certificate().is_some() {
        algorithm
            .strip_suffix("-cert-v01@openssh.com")
            .ok_or(Error::Protocol(FORMAT))?
    } else {
        algorithm
    };
    if identity.flags(algorithm)? != flags || data.string()? != blob {
        return Err(Error::Denied("forwarded signature mismatch"));
    }
    match method {
        "publickey" => (),
        "publickey-hostbound-v00@openssh.com" if data.string()? == binding.host_key() => (),
        _ => return Err(Error::Denied("agent authentication method")),
    }
    data.end()?;
    if !approve(identity, binding, user) {
        return Err(Error::Denied("forwarded destination"));
    }
    Ok(())
}
