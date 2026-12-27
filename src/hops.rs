//! Connect a configured chain of jump hosts with independent trust per hop.
use crate::config::{HopDialer, Host, HostChecking, Proxy};
use crate::{Client, ClientAuth, Connection, Error, HostTrust, Result};
use std::net::SocketAddr;

/// The closure selects a credential and trust policy for exactly one destination.
/// A command proxy requires a separate, explicitly approved stream provider.
pub struct JumpDialer<F> {
    resolve: F,
    last: Option<(String, u16)>,
}
impl<F> JumpDialer<F> {
    pub fn new(resolve: F) -> Self {
        Self {
            resolve,
            last: None,
        }
    }
    pub fn current_target(&self) -> Option<(&str, u16)> {
        self.last.as_ref().map(|(h, p)| (h.as_str(), *p))
    }
}
impl<F> HopDialer for JumpDialer<F>
where
    F: FnMut(&Host) -> Result<Client> + Send,
{
    type Connection = Connection;
    async fn connect<'a>(
        &'a mut self,
        hop: &'a Host,
        via: Option<&'a mut Connection>,
    ) -> Result<Connection> {
        self.last = Some((hop.hostname.clone(), hop.port));
        if matches!(hop.proxy, Proxy::Command(_)) {
            return Err(Error::Config("external transport must be approved by host"));
        }
        let client = (self.resolve)(hop)?;
        let endpoint = (hop.hostname.as_str(), hop.port);
        match via {
            None => client.connect(endpoint).await,
            Some(prior) => {
                let io = prior
                    .direct_tcpip(
                        endpoint.0,
                        endpoint.1,
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                    )
                    .await?;
                client.connect_stream(io, endpoint.0, endpoint.1).await
            }
        }
    }
    async fn close(&mut self, conn: Connection) {
        let _ = conn.close().await;
    }
}
impl Host {
    /// Use only with a trusted configuration. Multiple trust files and first-use
    /// enrollment require an explicit application decision, never implicit trust.
    pub fn strict_client(&self, identity: ClientAuth) -> Result<Client> {
        if self.strict_host_key_checking != HostChecking::Strict {
            return Err(Error::Config("explicit host enrollment approval required"));
        }
        let [path] = self.known_hosts_files.as_slice() else {
            return Err(Error::Config("one trusted UserKnownHostsFile required"));
        };
        Client::builder()
            .username(self.user.as_deref().ok_or(Error::Config("missing user"))?)
            .identity(identity)
            .trust(HostTrust::known_hosts(path)?)
            .build()
    }
}
