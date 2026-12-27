use super::*;
use ssh_key::private::Ed25519Keypair;

fn key() -> PrivateKey {
    Ed25519Keypair::random(&mut rand::rng()).into()
}

#[test]
fn strict_public_key_formats_and_pin() -> Result<()> {
    let private = key();
    let k = private.public_key();
    let text = k.to_openssh().map_err(|_| Error::Config("test key"))?;
    let binary = k.to_bytes().map_err(|_| Error::Config("test key"))?;
    for bytes in [
        binary.clone(),
        Base64::encode_string(&binary).into_bytes(),
        text.clone().into_bytes(),
    ] {
        let parsed = parse_public_key(&bytes)?;
        HostTrust::pinned(k.clone()).verify("host", 22, &parsed)?;
        HostTrust::fingerprint(&k.fingerprint(HashAlg::Sha256).to_string())?
            .verify("host", 22, &parsed)?;
    }
    assert!(parse_public_key(format!("{text}\n{text}").as_bytes()).is_err());
    assert!(parse_public_key(&binary[1..]).is_err());
    assert!(
        HostTrust::pinned(k.clone())
            .verify("host", 22, key().public_key())
            .is_err()
    );
    assert!(!allowed_signature("ssh-rsa"));
    assert!(!allowed_signature("ssh-dss"));
    Ok(())
}

#[test]
fn openssh_key_round_trip() -> Result<()> {
    let key = key();
    let encoded = encode_private_key(&key, None)?;
    let decoded = parse_private_key(encoded.as_bytes(), None)?;
    assert_eq!(
        decoded.public_identity(),
        PublicIdentity::from(key.public_key())
    );
    Ok(())
}

#[cfg(feature = "known-hosts")]
#[test]
fn host_reports_identify_the_exact_decision_source()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let folder = tempfile::tempdir()?;
    let path = folder.path().join("known_hosts");
    let private = key();
    let expected = private.public_key();
    let pem = expected.to_openssh()?;
    std::fs::write(
        &path,
        format!("# approved\njumper {pem}\n[dest]:2222 {pem}\n@revoked [dest]:2222 {pem}\n"),
    )?;
    let (tx, rx) = std::sync::mpsc::channel();
    let trust = HostTrust::known_hosts(&path)?.on_verification(move |report| {
        let _ = tx.send(report.clone());
    });
    trust.verify("jumper", 22, expected)?;
    assert!(trust.verify("jumper", 22, key().public_key()).is_err());
    assert!(trust.verify("dest", 22, expected).is_err());
    assert!(trust.verify("dest", 2222, expected).is_err());
    let reports = rx.try_iter().collect::<Vec<_>>();
    assert_eq!(reports.len(), 4);
    let mut actual = reports.iter().map(|r| (r.status, r.line));
    assert_eq!(actual.next(), Some((HostStatus::Trusted, Some(2))));
    assert_eq!(actual.next(), Some((HostStatus::Changed, Some(2))));
    assert_eq!(actual.next(), Some((HostStatus::Unknown, None)));
    assert_eq!(actual.next(), Some((HostStatus::Revoked, Some(4))));
    for report in reports {
        assert_eq!(report.source, TrustSource::KnownHosts);
        assert_eq!(report.file.as_deref(), Some(path.as_path()));
        assert!(!format!("{report:?}").contains(&report.host));
    }
    let report = HostTrust::pinned(expected.clone()).diagnose(
        "dest",
        2222,
        PresentedIdentity::Key(&PublicIdentity::from(expected)),
    )?;
    assert_eq!(report.source, TrustSource::PinnedKey);
    assert!(report.file.is_none());
    Ok(())
}

#[cfg(feature = "key-encryption")]
#[test]
fn encrypted_key_requires_correct_passphrase() -> Result<()> {
    let key = key();
    let bytes = encode_private_key(&key, Some(b"test passphrase"))?;
    assert!(matches!(
        parse_private_key(bytes.as_bytes(), None),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        parse_private_key(bytes.as_bytes(), Some(b"wrong")),
        Err(Error::Crypto(_))
    ));
    assert_eq!(
        parse_private_key(bytes.as_bytes(), Some(b"test passphrase"))?.public_identity(),
        PublicIdentity::from(key.public_key())
    );
    Ok(())
}

#[cfg(feature = "known-hosts")]
#[test]
fn host_records_apply_negation_and_revocation_before_acceptance() -> Result<()> {
    let k = key();
    let pem = k
        .public_key()
        .to_openssh()
        .map_err(|_| Error::Config("test key"))?;
    let hosts = KnownHosts::parse(&format!(
        "# comment\n*.dev,host,!omit.dev {pem}\n[db]:2200 {pem}\n@revoked bad.dev {pem}\n"
    ))?;
    for name in ["HOST", "api.dev"] {
        assert_eq!(hosts.check(name, 22, k.public_key())?, HostStatus::Trusted);
    }
    assert_eq!(
        hosts.check("omit.dev", 22, k.public_key())?,
        HostStatus::Unknown
    );
    assert_eq!(
        hosts.check("api.dev", 22, key().public_key())?,
        HostStatus::Changed
    );
    assert_eq!(
        hosts.check("bad.dev", 22, k.public_key())?,
        HostStatus::Revoked
    );
    assert!(hosts.keys_for("bad.dev", 22)?.is_empty());
    assert_eq!(
        hosts.check("db", 2200, k.public_key())?,
        HostStatus::Trusted
    );
    assert_eq!(hosts.check("db", 22, k.public_key())?, HostStatus::Unknown);
    assert!(KnownHosts::parse("db bogus").is_err());
    Ok(())
}

#[cfg(feature = "known-hosts")]
#[test]
fn hashed_records_match_qualified_host() -> Result<()> {
    use ring::hmac;
    let k = key();
    let salt = [37; 20];
    let hmac = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
    let hash = hmac::sign(&hmac, b"[db]:2222");
    let label = format!(
        "|1|{}|{}",
        Base64::encode_string(&salt),
        Base64::encode_string(hash.as_ref())
    );
    let pem = k
        .public_key()
        .to_openssh()
        .map_err(|_| Error::Config("test key"))?;
    let trust = HostTrust::known_hosts_text(&format!("{label} {pem}"))?;
    trust.verify("db", 2222, k.public_key())?;
    assert!(trust.verify("db", 22, k.public_key()).is_err());
    Ok(())
}

#[cfg(feature = "known-hosts")]
#[test]
fn append_requires_new_host_and_cannot_inject_records() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("known_hosts");
    let mut k = key().public_key().clone();
    k.set_comment("foreign\nother.host text");
    KnownHosts::append_approved(&path, "db", 2222, &k)?;
    KnownHosts::append_approved(&path, "db", 2222, &k)?;
    assert_eq!(std::fs::read_to_string(&path)?.lines().count(), 1);
    assert!(KnownHosts::append_approved(&path, "db", 2222, key().public_key()).is_err());
    assert!(KnownHosts::append_approved(&path, "bad\n*.dev", 22, &k).is_err());
    Ok(())
}

#[cfg(feature = "cert")]
#[test]
fn certificate_trust_constrains_role_name_time_and_authority()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use ssh_key::certificate::{Builder, CertType};
    let ca = key();
    let leaf = key();
    let mut builder = Builder::new(
        vec![1; 32],
        leaf.public_key().key_data().clone(),
        5,
        u64::MAX,
    )?;
    builder
        .cert_type(CertType::Host)?
        .valid_principal("example.net")?;
    let certificate = builder.sign(&ca)?;
    let policy = HostTrust::authority(ca.public_key().clone());
    assert!(policy.requires_certificate());
    policy.verify_certificate("example.net", 22, &certificate)?;
    assert!(
        policy
            .verify_certificate("other.net", 22, &certificate)
            .is_err()
    );
    assert!(policy.verify("example.net", 22, leaf.public_key()).is_err());
    assert!(!valid_certificate(
        &certificate,
        false,
        "example.net",
        ca.public_key(),
        6
    ));
    assert!(!valid_certificate(
        &certificate,
        true,
        "example.net",
        ca.public_key(),
        4
    ));
    assert!(!valid_certificate(
        &certificate,
        true,
        "example.net",
        ca.public_key(),
        u64::MAX
    ));
    assert!(!valid_certificate(
        &certificate,
        true,
        "example.net",
        key().public_key(),
        6
    ));
    #[cfg(feature = "known-hosts")]
    {
        let line = format!("@cert-authority *.net {}", ca.public_key().to_openssh()?);
        HostTrust::known_hosts_text(&line)?.verify_certificate("example.net", 22, &certificate)?;
        let revoked = format!(
            "{line}\n@revoked example.net {}",
            leaf.public_key().to_openssh()?
        );
        assert!(
            HostTrust::known_hosts_text(&revoked)?
                .verify_certificate("example.net", 22, &certificate)
                .is_err()
        );
    }
    Ok(())
}

#[cfg(feature = "key-formats")]
#[test]
fn pkcs8_round_trip_and_reject_legacy_encryption()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use ssh_key::EcdsaCurve;
    for algorithm in [
        Algorithm::Ed25519,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        },
    ] {
        let k = PrivateKey::random(&mut rand::rng(), algorithm)?;
        let plain = encode_pkcs8(&k, None)?;
        assert_eq!(
            parse_private_key(plain.as_bytes(), None)?.public_identity(),
            PublicIdentity::from(k.public_key())
        );
    }
    let k = key();
    let encrypted = encode_pkcs8(&k, Some(b"sample"))?;
    assert_eq!(
        parse_private_key(encrypted.as_bytes(), Some(b"sample"))?.public_identity(),
        PublicIdentity::from(k.public_key())
    );
    assert!(parse_private_key(b"Proc-Type: 4,ENCRYPTED", Some(b"sample")).is_err());
    Ok(())
}
