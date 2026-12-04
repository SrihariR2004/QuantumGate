//! qg-probe: post-quantum RTSPS test client.
//!
//! Connects with TLS 1.3 offering ONLY X25519MLKEM768, logs in (Digest), plays the
//! stream over TCP and reports the negotiated key exchange and how much media arrived.
//!
//!     cargo run --example qg_probe -- "rtsps://viewer:PASS@host:8322/camera" 10
//!
//! The server certificate is not verified (QuantumGate uses a self-signed one);
//! this tool is for testing, not for watching.

use std::sync::Arc;
use std::time::{Duration, Instant};

use md5::{Digest, Md5};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, NamedGroup, SignatureScheme};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let url = args
        .next()
        .ok_or("usage: qg_probe rtsps://user:pass@host:port/camera [seconds]")?;
    let secs: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(10);

    let rest = url
        .strip_prefix("rtsps://")
        .ok_or("URL must start with rtsps://")?;
    let (auth, hostpath) = rest.split_once('@').ok_or("URL needs user:password@")?;
    let (user, pass) = auth.split_once(':').ok_or("URL needs user:password@")?;
    let (hostport, path) = hostpath.split_once('/').unwrap_or((hostpath, ""));
    let host = hostport
        .rsplit_once(':')
        .map(|h| h.0)
        .unwrap_or(hostport)
        .trim_matches(['[', ']']);
    let uri = format!("rtsps://{hostport}/{path}");

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|g| g.name() == NamedGroup::X25519MLKEM768);
    let provider = Arc::new(provider);
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(hostport).await?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(host.to_string())?, tcp)
        .await?;
    let (_, conn) = tls.get_ref();
    println!(
        "TLS: {:?}, key exchange: {:?}",
        conn.protocol_version().unwrap(),
        conn.negotiated_key_exchange_group()
            .map(|g| g.name())
            .unwrap()
    );

    let (rd, mut wr) = tokio::io::split(tls);
    let mut rd = BufReader::new(rd);
    let mut cseq = 0;
    let mut nonce = String::new();
    let mut session = String::new();

    // Request/response helper (only used before PLAY).
    macro_rules! request {
        ($method:expr, $uri:expr, $extra:expr) => {{
            let mut resp_headers;
            let mut body;
            let mut attempt = 0;
            loop {
                cseq += 1;
                let mut req = format!("{} {} RTSP/1.0\r\nCSeq: {cseq}\r\n", $method, $uri);
                if !nonce.is_empty() {
                    let ha1 = md5_hex(&format!("{user}:QuantumGate:{pass}"));
                    let ha2 = md5_hex(&format!("{}:{}", $method, $uri));
                    let r = md5_hex(&format!("{ha1}:{nonce}:{ha2}"));
                    req += &format!("Authorization: Digest username=\"{user}\", realm=\"QuantumGate\", nonce=\"{nonce}\", uri=\"{}\", response=\"{r}\"\r\n", $uri);
                }
                if !session.is_empty() { req += &format!("Session: {session}\r\n"); }
                req += $extra;
                req += "\r\n";
                wr.write_all(req.as_bytes()).await?;
                let mut status = String::new();
                rd.read_line(&mut status).await?;
                resp_headers = Vec::new();
                let mut len = 0usize;
                loop {
                    let mut l = String::new();
                    rd.read_line(&mut l).await?;
                    let l = l.trim_end().to_string();
                    if l.is_empty() { break; }
                    if let Some(v) = l.strip_prefix("Content-Length: ") { len = v.parse()?; }
                    resp_headers.push(l);
                }
                body = vec![0u8; len];
                rd.read_exact(&mut body).await?;
                if status.contains(" 401 ") && attempt == 0 {
                    attempt += 1;
                    let h = resp_headers.iter().find(|h| h.starts_with("WWW-Authenticate: Digest")).ok_or("no digest challenge")?;
                    nonce = h.split("nonce=\"").nth(1).and_then(|r| r.split('"').next()).unwrap_or("").to_string();
                    continue;
                }
                if !status.contains(" 200 ") { return Err(format!("{} failed: {}", $method, status.trim()).into()); }
                break;
            }
            (resp_headers, body)
        }};
    }

    let (_, sdp) = request!("DESCRIBE", &uri, "Accept: application/sdp\r\n");
    let tracks = String::from_utf8_lossy(&sdp).matches("m=").count();
    for t in 0..tracks {
        let (h, _) = request!(
            "SETUP",
            &format!("{uri}/trackID={t}"),
            &format!(
                "Transport: RTP/AVP/TCP;unicast;interleaved={}-{}\r\n",
                2 * t,
                2 * t + 1
            )
        );
        if session.is_empty() {
            session = h
                .iter()
                .find_map(|l| l.strip_prefix("Session: "))
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .to_string();
        }
    }
    request!("PLAY", &uri, "Range: npt=0.000-\r\n");
    println!("playing {tracks} track(s) for {secs}s…");

    let (mut packets, mut bytes) = (0u64, 0u64);
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        let mut hdr = [0u8; 4];
        match tokio::time::timeout_at(end.into(), rd.read_exact(&mut hdr)).await {
            Ok(Ok(_)) if hdr[0] == b'$' => {
                let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
                let mut buf = vec![0u8; len];
                rd.read_exact(&mut buf).await?;
                packets += 1;
                bytes += len as u64;
            }
            Ok(Ok(_)) => {
                let mut l = String::new();
                rd.read_line(&mut l).await?;
            }
            _ => break,
        }
    }
    println!("received {packets} RTP packets, {bytes} bytes");
    Ok(())
}
