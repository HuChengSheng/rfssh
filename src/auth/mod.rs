//! SSH user authentication (RFC 4252). Callers obtain a connection only
//! after host verification and completion of all required factors.
//!
//! A public-key offer is not proof of possession. Both direct and two-step
//! login pass through the same signature verification and account policy.

#[cfg(feature = "client")]
mod client;
#[cfg(any(feature = "client", feature = "server"))]
mod codec;
#[cfg(feature = "gssapi-client")]
mod gssapi;
#[cfg(all(feature = "interactive", any(feature = "client", feature = "server")))]
mod interactive;
#[cfg(feature = "server")]
mod server;

#[cfg(feature = "client")]
pub(crate) use client::client;
#[cfg(feature = "client")]
pub use client::{AuthMethods, ClientAuth};
#[cfg(feature = "gssapi-client")]
pub use gssapi::{GssContext, GssProvider, GssStep};
#[cfg(all(feature = "interactive", any(feature = "client", feature = "server")))]
pub use interactive::{
    Challenge, ChallengeResponder, ChallengeSession, ChallengeStep, ChallengeVerifier, Prompt,
    Responses,
};
#[cfg(all(feature = "password", feature = "server"))]
pub use server::PasswordVerifier;
#[cfg(feature = "server")]
pub use server::ServerAuth;
#[cfg(feature = "server")]
pub(crate) use server::server;

use crate::Result;
use std::{future::Future, pin::Pin};

pub type AuthFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Sign the session-bound authentication transcript. Return an SSH signature
/// blob (the algorithm string and the signature string, without the outer
/// length prefix). Dropping the future cancels this approval request.
pub trait Signer: Send + Sync {
    fn sign<'a>(&'a self, algorithm: &'a str, message: &'a [u8]) -> AuthFuture<'a, Vec<u8>>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Method {
    PublicKey,
    #[cfg(feature = "password")]
    Password,
    #[cfg(feature = "interactive")]
    Interactive,
    #[cfg(feature = "gssapi-client")]
    Gssapi,
}

impl Method {
    pub fn name(self) -> &'static str {
        match self {
            Self::PublicKey => "publickey",
            #[cfg(feature = "password")]
            Self::Password => "password",
            #[cfg(feature = "interactive")]
            Self::Interactive => "keyboard-interactive",
            #[cfg(feature = "gssapi-client")]
            Self::Gssapi => "gssapi-with-mic",
        }
    }
}

/// A successful login. Certificate extensions can only narrow the services
/// configured by the application. They never grant a service on their own.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Principal {
    pub username: String,
    pub methods: Vec<Method>,
    pub fingerprint: Option<String>,
    restrictions: Option<Vec<String>>,
}

impl Principal {
    fn permits(&self, name: &str) -> bool {
        self.restrictions
            .as_ref()
            .is_none_or(|list| list.iter().any(|s| s == name))
    }

    pub fn permits_pty(&self) -> bool {
        self.permits("permit-pty")
    }
    pub fn permits_forwarding(&self) -> bool {
        self.permits("permit-port-forwarding")
    }
    pub fn permits_agent_forwarding(&self) -> bool {
        self.permits("permit-agent-forwarding")
    }
    pub fn permits_x11(&self) -> bool {
        self.permits("permit-X11-forwarding")
    }
}

#[cfg(all(test, feature = "client", feature = "server"))]
mod tests;
