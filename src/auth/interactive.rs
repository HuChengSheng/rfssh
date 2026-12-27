//! RFC 4256. Server-side conversation state belongs to one attempt.
use super::{AuthFuture, codec::*};
#[cfg(feature = "client")]
use super::{ClientAuth, Method, client::next_reply};
use crate::{Error, Result, transport::Transport};
#[cfg(feature = "client")]
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

const RESPONSE: u8 = 61;
const MAX_ROUNDS: usize = 8;
const MAX_PROMPTS: usize = 16;
const MAX_EXCHANGE: usize = 65536;

#[derive(Clone)]
pub struct Prompt {
    pub text: String,
    pub echo: bool,
}

#[derive(Clone)]
pub struct Challenge {
    pub name: String,
    pub instruction: String,
    pub language: String,
    pub prompts: Vec<Prompt>,
}

/// No Debug or Display implementation. Answers are wiped on release.
pub struct Responses(Vec<Zeroizing<String>>);

impl Responses {
    pub fn new(values: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut answers = Vec::new();
        for value in values {
            let answer = Zeroizing::new(value);
            if answer.len() > MAX_SECRET || answers.len() >= MAX_PROMPTS {
                return Err(Error::Limit("keyboard-interactive answers"));
            }
            answers.push(answer);
        }
        Ok(Self(answers))
    }

    pub fn get(&self, index: usize) -> Option<&str> {
        self.0.get(index).map(|s| s.as_str())
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &str> {
        self.0.iter().map(|s| s.as_str())
    }
}

pub trait ChallengeResponder: Send + Sync {
    fn respond<'a>(
        &'a self,
        username: &'a str,
        challenge: &'a Challenge,
    ) -> AuthFuture<'a, Responses>;
}

/// Keep the prompt sequence and expected processing time consistent for
/// unknown accounts and invalid responses. Never accept an unknown account.
/// Return [`ChallengeStep::Rejected`] from the session for ordinary denials.
/// Errors from either callback abort authentication.
pub trait ChallengeVerifier: Send + Sync {
    fn begin<'a>(
        &'a self,
        username: &'a str,
        submethods: &'a str,
    ) -> AuthFuture<'a, Box<dyn ChallengeSession>>;
}

pub trait ChallengeSession: Send {
    /// The first call supplies None. Subsequent calls supply the answers to
    /// exactly the previous challenge. No other login sees this conversation.
    fn next<'a>(&'a mut self, previous: Option<&'a Responses>) -> AuthFuture<'a, ChallengeStep>;
}

pub enum ChallengeStep {
    Ask(Challenge),
    Accepted,
    Rejected,
}

fn charge(remaining: &mut usize, n: usize) -> Result<()> {
    *remaining = remaining
        .checked_sub(n)
        .ok_or(Error::Limit("keyboard-interactive exchange"))?;
    Ok(())
}

impl Challenge {
    #[cfg(feature = "server")]
    fn encode(&self) -> Result<Vec<u8>> {
        if self.prompts.len() > MAX_PROMPTS
            || self.name.len() > 1024
            || self.language.len() > 64
            || self.instruction.len() > MAX_BANNER
            || self.prompts.iter().any(|p| p.text.len() > MAX_SECRET)
        {
            return Err(Error::Limit("keyboard-interactive challenge"));
        }
        let mut msg = vec![METHOD_REPLY];
        binary(&mut msg, self.name.as_bytes())?;
        binary(&mut msg, self.instruction.as_bytes())?;
        binary(&mut msg, self.language.as_bytes())?;
        msg.extend_from_slice(&(self.prompts.len() as u32).to_be_bytes());
        for p in &self.prompts {
            binary(&mut msg, p.text.as_bytes())?;
            msg.push(u8::from(p.echo));
        }
        Ok(msg)
    }

    #[cfg(feature = "client")]
    fn decode(packet: &[u8]) -> Result<Self> {
        let mut r = Reader(packet);
        if r.byte()? != METHOD_REPLY {
            return Err(Error::Protocol("expected keyboard challenge"));
        }
        let name = r.text(1024)?.to_owned();
        let instruction = r.text(MAX_BANNER)?.to_owned();
        let language = r.text(64)?.to_owned();
        let count = r.number()? as usize;
        if count > MAX_PROMPTS {
            return Err(Error::Limit("keyboard-interactive prompt count"));
        }
        let mut prompts = Vec::with_capacity(count);
        for _ in 0..count {
            prompts.push(Prompt {
                text: r.text(MAX_SECRET)?.to_owned(),
                echo: r.flag()?,
            });
        }
        r.end()?;
        Ok(Self {
            name,
            instruction,
            language,
            prompts,
        })
    }
}

#[cfg(feature = "client")]
pub(super) async fn client<S>(
    io: &mut Transport<S>,
    user: &str,
    auth: &ClientAuth,
    responder: &dyn ChallengeResponder,
) -> Result<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut req = request(user, Method::Interactive.name())?;
    binary(&mut req, b"")?;
    binary(&mut req, b"")?;
    io.send(&req).await?;
    let mut remaining = MAX_EXCHANGE;
    for round in 0..=MAX_ROUNDS {
        let msg = next_reply(io, auth).await?;
        if msg.first() != Some(&METHOD_REPLY) {
            if round == 0 && msg.as_ref() == [SUCCESS] {
                return Err(Error::Authentication);
            }
            return Ok(msg);
        }
        if round == MAX_ROUNDS {
            break;
        }
        charge(&mut remaining, msg.len())?;
        let challenge = Challenge::decode(&msg)?;
        let responses = responder.respond(user, &challenge).await?;
        if responses.0.len() != challenge.prompts.len() {
            return Err(Error::Config("keyboard-interactive answer count"));
        }
        let mut payload = Zeroizing::new(Vec::with_capacity(
            5 + responses.iter().map(|s| 4 + s.len()).sum::<usize>(),
        ));
        payload.push(RESPONSE);
        payload.extend_from_slice(&(responses.0.len() as u32).to_be_bytes());
        for response in responses.iter() {
            binary(&mut payload, response.as_bytes())?;
        }
        charge(&mut remaining, payload.len())?;
        io.send(&payload).await?;
    }
    Err(Error::Limit("keyboard-interactive rounds"))
}

#[cfg(feature = "server")]
pub(super) async fn server<S>(
    io: &mut Transport<S>,
    user: &str,
    submethods: &str,
    verifier: &dyn ChallengeVerifier,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut remaining = MAX_EXCHANGE;
    let mut session = verifier.begin(user, submethods).await?;
    let mut previous = None;
    let mut answered = false;
    for round in 0..=MAX_ROUNDS {
        let challenge = match session.next(previous.as_ref()).await? {
            ChallengeStep::Accepted => return Ok(answered),
            ChallengeStep::Rejected => return Ok(false),
            ChallengeStep::Ask(challenge) => challenge,
        };
        if round == MAX_ROUNDS {
            break;
        }
        let request = challenge.encode()?;
        charge(&mut remaining, request.len())?;
        io.send(&request).await?;
        let msg = receive(io).await?;
        charge(&mut remaining, msg.len())?;
        let mut r = Reader(&msg);
        if r.byte()? != RESPONSE || r.number()? as usize != challenge.prompts.len() {
            return Err(Error::Protocol("unexpected keyboard-interactive response"));
        }
        let mut values = Vec::new();
        for _ in &challenge.prompts {
            values.push(Zeroizing::new(r.text(MAX_SECRET)?.to_owned()));
        }
        r.end()?;
        answered |= !values.is_empty();
        previous = Some(Responses(values));
    }
    Err(Error::Limit("keyboard-interactive rounds"))
}
