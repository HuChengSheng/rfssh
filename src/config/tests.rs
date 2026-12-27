use super::*;

#[test]
fn precedence_patterns_and_origins() -> Result<()> {
    let cfg = Config::parse(
        "Host app? beta !app2\n User A\n Port = 2222\n IdentityFile \"~/id #1\" # note\n\
         Host *\n User B\n Port 22\n IdentityFile ~/id2\n AddKeysToAgent confirm\n\
         HostName %h.internal\n StrictHostKeyChecking yes\n UserKnownHostsFile ~/.ssh/known %d/backup")?
         .with_home("sandbox");
    let h = cfg.resolve("APP1")?;
    assert_eq!(h.user.as_deref(), Some("A"));
    assert_eq!(h.hostname, "APP1.internal");
    assert_eq!(h.port, 2222);
    assert_eq!(h.origins[0].line, 2);
    assert_eq!(
        h.identity_files,
        [PathBuf::from("sandbox/id #1"), PathBuf::from("sandbox/id2")]
    );
    assert_eq!(h.known_hosts_files.len(), 2);
    assert_eq!(h.add_keys_to_agent, AddKeys::Confirm);
    assert_eq!(cfg.resolve("app2")?.user.as_deref(), Some("B"));
    assert_eq!(cfg.resolve("override@beta:23")?.port, 23);
    Ok(())
}

#[test]
fn proxy_commands_are_data_and_unsafe_policies_fail() -> Result<()> {
    let cfg = Config::parse(
        "ProxyCommand helper -z 'long argument' %h %p %r %n %%\nProxyJump other\n\
        User guest\nHostName internal\nPort=2201",
    )?;
    let h = cfg.resolve("alias")?;
    assert_eq!(
        h.proxy,
        Proxy::Command(
            [
                "helper",
                "-z",
                "long argument",
                "internal",
                "2201",
                "guest",
                "alias",
                "%"
            ]
            .map(str::to_owned)
            .to_vec()
        )
    );
    assert!(!format!("{h:?}").contains("long argument"));
    assert!(
        Config::parse("StrictHostKeyChecking no")?
            .resolve("app")
            .is_err()
    );
    assert!(
        Config::parse("UserKnownHostsFile none")?
            .resolve("app")
            .is_err()
    );
    assert!(Config::parse("Match exec \"anything\"").is_err());
    assert!(Config::parse("IdentityFile \"bad").is_err());
    assert!(Config::parse("Port 0")?.resolve("app").is_err());
    Ok(())
}

#[test]
fn aliases_are_independent_and_cycles_are_bounded() -> Result<()> {
    let cfg = Config::parse(
        "Host dst\n ProxyJump user@one:23,ssh://two\n User final\n\
         Host one\n HostName 192.0.2.1\n User aaa\n\
         Host two\n HostName 192.0.2.2\n StrictHostKeyChecking ask",
    )?;
    let route = cfg.route("dst", 2)?;
    assert_eq!(route.hops().len(), 3);
    assert_eq!(route.hops()[0].user.as_deref(), Some("user"));
    assert_eq!(route.hops()[1].user, None);
    assert_eq!(route.hops()[2].user.as_deref(), Some("final"));
    assert_eq!(route.hops()[1].strict_host_key_checking, HostChecking::Ask);
    assert!(matches!(cfg.route("dst", 1), Err(Error::Depth)));
    assert!(matches!(
        Config::parse("Host one\nProxyJump two\nHost two\nProxyJump one")?.route("one", 4),
        Err(Error::Loop)
    ));
    assert_eq!(Jump::parse("a@[::1]:2222")?.host, "::1");
    Ok(())
}

struct Fake {
    fail: bool,
    closed: Vec<String>,
}

impl HopDialer for Fake {
    type Connection = String;
    async fn connect(&mut self, host: &Host, via: Option<&mut String>) -> crate::Result<String> {
        if self.fail && host.alias == "end" {
            return Err(crate::Error::HostKey);
        }
        if host.alias == "middle" {
            assert_eq!(via.map(|c| c.as_str()), Some("start"));
        }
        Ok(host.alias.clone())
    }
    async fn close(&mut self, connection: String) {
        self.closed.push(connection);
    }
}

#[tokio::test]
async fn close_or_failure_unwinds_in_reverse_order()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let route = Config::parse("Host end\nProxyJump start,middle")?.route("end", 2)?;
    let mut dialer = Fake {
        fail: true,
        closed: Vec::new(),
    };
    assert!(route.connect(&mut dialer).await.is_err());
    assert_eq!(dialer.closed, ["middle", "start"]);
    dialer.fail = false;
    dialer.closed.clear();
    let live = route.connect(&mut dialer).await?;
    assert_eq!(live.destination(), "end");
    live.close(&mut dialer).await;
    assert_eq!(dialer.closed, ["end", "middle", "start"]);
    Ok(())
}
