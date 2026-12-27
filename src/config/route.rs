use super::*;
use std::collections::BTreeSet;
use std::future::Future;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jump {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl Jump {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.strip_prefix("ssh://").unwrap_or(input);
        let (user, endpoint) = match input.rsplit_once('@') {
            Some((user, endpoint)) if valid_user(user) => (Some(user.to_owned()), endpoint),
            Some(_) => return Err(Error::Target),
            None => (None, input),
        };
        let (host, port) = if let Some(rest) = endpoint.strip_prefix('[') {
            let (ip, rest) = rest.split_once(']').ok_or(Error::Target)?;
            if ip.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(Error::Target);
            }
            (
                ip,
                if rest.is_empty() {
                    None
                } else {
                    Some(rest.strip_prefix(':').ok_or(Error::Target)?)
                },
            )
        } else if endpoint.matches(':').count() == 1 {
            let (host, port) = endpoint.split_once(':').ok_or(Error::Target)?;
            (host, Some(port))
        } else {
            (endpoint, None)
        };
        if !valid_host(host) {
            return Err(Error::Target);
        }
        let port = port
            .map(|value| parse_port(value).ok_or(Error::Target))
            .transpose()?;
        Ok(Self {
            user,
            host: host.to_owned(),
            port,
        })
    }
}

/// Ordered path including the destination as the final hop.
#[derive(Debug)]
pub struct Route {
    hops: Vec<Host>,
}

impl Config {
    /// Expand jump host aliases independently. The hard maximum is 32 jumps.
    pub fn route(&self, target: &str, max_jumps: usize) -> Result<Route> {
        let mut stack = vec![(Jump::parse(target)?, None)];
        let mut visited = BTreeSet::new();
        let mut hops = Vec::new();
        let limit = max_jumps.min(32) + 1;
        while let Some((jump, ready)) = stack.pop() {
            if let Some(host) = ready {
                hops.push(host);
                continue;
            }
            if visited.len() >= limit {
                return Err(Error::Depth);
            }
            let host = self.resolve_jump(&jump)?;
            let name = host
                .hostname
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| host.hostname.trim_end_matches('.').to_ascii_lowercase());
            if !visited.insert((name, host.port)) {
                return Err(Error::Loop);
            }
            if let Proxy::Jump(proxies) = &host.proxy {
                if proxies.len() > limit - visited.len() {
                    return Err(Error::Depth);
                }
                let proxies = proxies.clone();
                stack.push((jump, Some(host)));
                stack.extend(proxies.into_iter().rev().map(|j| (j, None)));
            } else {
                hops.push(host);
            }
        }
        Ok(Route { hops })
    }
}

/// Implementations verify each hop's own server identity and authenticate it
/// with its own credentials. With a previous hop, open a direct-tcpip channel
/// on that hop and use it as the next transport. Command proxies require an
/// explicitly approved caller-supplied stream. Never execute config text.
pub trait HopDialer {
    type Connection: Send;
    fn connect<'a>(
        &'a mut self,
        hop: &'a Host,
        via: Option<&'a mut Self::Connection>,
    ) -> impl Future<Output = crate::Result<Self::Connection>> + Send + 'a;
    fn close(&mut self, connection: Self::Connection) -> impl Future<Output = ()> + Send;
}

impl Route {
    pub fn hops(&self) -> &[Host] {
        &self.hops
    }

    pub async fn connect<D: HopDialer>(
        &self,
        dialer: &mut D,
    ) -> crate::Result<Connected<D::Connection>> {
        let mut connections = Connected(Vec::with_capacity(self.hops.len()));
        for hop in &self.hops {
            match dialer.connect(hop, connections.0.last_mut()).await {
                Ok(conn) => connections.0.push(conn),
                Err(err) => {
                    connections.close(dialer).await;
                    return Err(err);
                }
            }
        }
        Ok(connections)
    }
}

/// Connections are owned for the lifetime of the destination. Explicit close
/// awaits cleanup in reverse order. Cancellation drops handles in that order.
pub struct Connected<C>(Vec<C>);

impl<C> Connected<C> {
    pub fn destination(&self) -> &C {
        &self.0[self.0.len() - 1]
    }
    pub fn destination_mut(&mut self) -> &mut C {
        let position = self.0.len() - 1;
        &mut self.0[position]
    }
    pub async fn close<D: HopDialer<Connection = C>>(mut self, dialer: &mut D) {
        while let Some(conn) = self.0.pop() {
            dialer.close(conn).await;
        }
    }
}

impl<C> Drop for Connected<C> {
    fn drop(&mut self) {
        while let Some(conn) = self.0.pop() {
            drop(conn);
        }
    }
}
