//! TLS for RTSPS: TLS 1.3 only, hybrid post-quantum key exchange (X25519MLKEM768).

use std::path::Path;
use std::sync::Arc;

use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// Name of the post-quantum hybrid group, for logs and the UI.
pub const PQ_GROUP: &str = "X25519MLKEM768";

/// Self-signed ECDSA P-256 certificate, created once (valid until 2045).
pub fn ensure_cert(cert: &Path, key: &Path) -> Result<(), String> {
    if cert.exists() && key.exists() {
        return Ok(());
    }
    let mut params =
        rcgen::CertificateParams::new(vec!["QuantumGate".to_string(), "localhost".to_string()])
            .map_err(|e| e.to_string())?;
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2045, 1, 1);
    let key_pair = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let c = params.self_signed(&key_pair).map_err(|e| e.to_string())?;
    std::fs::write(key, key_pair.serialize_pem()).map_err(|e| e.to_string())?;
    crate::settings::restrict_permissions(key);
    std::fs::write(cert, c.pem()).map_err(|e| e.to_string())
}

/// Crypto provider with post-quantum key exchange first; with `pq_only`, nothing else.
pub fn provider(pq_only: bool) -> CryptoProvider {
    let mut p = aws_lc_rs::default_provider();
    if pq_only {
        p.kx_groups
            .retain(|g| g.name() == NamedGroup::X25519MLKEM768);
    } else {
        // make sure the hybrid group is preferred
        p.kx_groups
            .sort_by_key(|g| g.name() != NamedGroup::X25519MLKEM768);
    }
    p
}

pub fn server_config(
    cert: &Path,
    key: &Path,
    pq_only: bool,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("certificate: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("certificate: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("private key: {e}"))?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider(pq_only)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Move TLS records from `a` to `b`.
    fn pump(a: &mut rustls::Connection, b: &mut rustls::Connection) -> Result<(), rustls::Error> {
        let mut buf = Vec::new();
        while a.wants_write() {
            a.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            b.read_tls(&mut &buf[..]).unwrap();
            b.process_new_packets()?;
        }
        Ok(())
    }

    /// Full TLS handshake in memory; returns the server's negotiated group or the error.
    fn handshake(
        tag: &str,
        client_groups: Option<NamedGroup>,
    ) -> Result<NamedGroup, rustls::Error> {
        let dir =
            std::env::temp_dir().join(format!("quantumgate-tls-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("tls.crt"), dir.join("tls.key"));
        ensure_cert(&cert, &key).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(&cert).unwrap() {
            roots.add(c.unwrap()).unwrap();
        }
        let mut client_provider = provider(false);
        if let Some(g) = client_groups {
            client_provider.kx_groups.retain(|k| k.name() == g);
        }
        let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = rustls::Connection::Client(
            rustls::ClientConnection::new(Arc::new(client_cfg), "localhost".try_into().unwrap())
                .unwrap(),
        );
        let mut server = rustls::Connection::Server(
            rustls::ServerConnection::new(server_config(&cert, &key, true).unwrap()).unwrap(),
        );
        for _ in 0..10 {
            pump(&mut client, &mut server)?;
            pump(&mut server, &mut client)?;
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        Ok(server
            .negotiated_key_exchange_group()
            .expect("handshake finished")
            .name())
    }

    #[test]
    fn negotiates_post_quantum_key_exchange() {
        assert_eq!(handshake("pq", None).unwrap(), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn pq_only_refuses_classic_clients() {
        assert!(handshake("classic", Some(NamedGroup::X25519)).is_err());
    }

    #[test]
    fn pq_only_provider_has_only_mlkem() {
        let names: Vec<_> = provider(true).kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, vec![NamedGroup::X25519MLKEM768]);
        assert_eq!(
            provider(false).kx_groups[0].name(),
            NamedGroup::X25519MLKEM768
        );
    }
}
