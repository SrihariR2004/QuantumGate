//! Minimal RTSP 1.0 building blocks: message framing (incl. `$` interleaved RTP),
//! URL parsing, Digest/Basic auth and SDP rewriting.

pub mod client;
pub mod server;

use std::io;

use base64::Engine as _;
use bytes::Bytes;
use md5::{Digest, Md5};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

const MAX_LINE: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_BODY: usize = 256 * 1024;

/// Either an RTSP request/response or an interleaved binary packet.
#[derive(Debug)]
pub enum Message {
    Rtsp(Rtsp),
    Frame { channel: u8, data: Bytes },
}

#[derive(Debug, Default)]
pub struct Rtsp {
    /// "DESCRIBE rtsp://... RTSP/1.0" or "RTSP/1.0 200 OK"
    pub start: String,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl Rtsp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// For requests: (method, uri).
    pub fn request_line(&self) -> Option<(&str, &str)> {
        let mut it = self.start.split_whitespace();
        let (m, u, v) = (it.next()?, it.next()?, it.next()?);
        v.starts_with("RTSP/").then_some((m, u))
    }

    /// For responses: status code.
    pub fn status(&self) -> Option<u16> {
        let mut it = self.start.split_whitespace();
        it.next().filter(|v| v.starts_with("RTSP/"))?;
        it.next()?.parse().ok()
    }
}

/// Read one message. Returns Ok(None) on clean EOF.
pub async fn read_message<R: AsyncBufRead + Unpin>(r: &mut R) -> io::Result<Option<Message>> {
    // skip stray CR/LF between messages
    loop {
        let buf = r.fill_buf().await?;
        match buf.first() {
            None => return Ok(None),
            Some(b'\r') | Some(b'\n') => r.consume(1),
            Some(_) => break,
        }
    }
    if r.fill_buf().await?[0] == b'$' {
        let mut hdr = [0u8; 4];
        r.read_exact(&mut hdr).await?;
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let mut data = vec![0u8; len];
        r.read_exact(&mut data).await?;
        return Ok(Some(Message::Frame {
            channel: hdr[1],
            data: Bytes::from(data),
        }));
    }

    let mut msg = Rtsp::default();
    let mut line = Vec::new();
    let mut first = true;
    loop {
        line.clear();
        let n = read_line_limited(r, &mut line).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed mid-message",
            ));
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end_matches(['\r', '\n']);
        if first {
            msg.start = text.to_string();
            first = false;
            continue;
        }
        if text.is_empty() {
            break;
        }
        if msg.headers.len() >= MAX_HEADERS {
            return Err(bad("too many headers"));
        }
        if let Some((k, v)) = text.split_once(':') {
            msg.headers
                .push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let len: usize = msg
        .header("Content-Length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if len > MAX_BODY {
        return Err(bad("body too large"));
    }
    if len > 0 {
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await?;
        msg.body = Bytes::from(body);
    }
    Ok(Some(Message::Rtsp(msg)))
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(
    r: &mut R,
    out: &mut Vec<u8>,
) -> io::Result<usize> {
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Ok(out.len());
        }
        if let Some(i) = buf.iter().position(|&b| b == b'\n') {
            out.extend_from_slice(&buf[..=i]);
            r.consume(i + 1);
            return Ok(out.len());
        }
        let n = buf.len();
        out.extend_from_slice(buf);
        r.consume(n);
        if out.len() > MAX_LINE {
            return Err(bad("line too long"));
        }
    }
}

pub fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// `$` + channel + length + payload.
pub fn frame(channel: u8, data: &[u8]) -> Bytes {
    let mut v = Vec::with_capacity(4 + data.len());
    v.push(b'$');
    v.push(channel);
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    Bytes::from(v)
}

// ---------------------------------------------------------------------------------- URLs

#[derive(Clone, Debug, PartialEq)]
pub struct Url {
    pub host: String,
    pub port: u16,
    /// path + query, always starting with '/'
    pub path: String,
    pub user: Option<String>,
    pub pass: Option<String>,
}

impl Url {
    pub fn parse(s: &str) -> Option<Url> {
        let rest = s.strip_prefix("rtsp://")?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (userinfo, hostport) = match authority.rfind('@') {
            Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
            None => (None, authority),
        };
        let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
            let (h, p) = h.split_once(']')?;
            (
                h.to_string(),
                p.strip_prefix(':')
                    .map(|p| p.parse().ok())
                    .unwrap_or(Some(554))?,
            )
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().ok()?),
                None => (hostport.to_string(), 554),
            }
        };
        if host.is_empty() {
            return None;
        }
        let (user, pass) = match userinfo {
            Some(ui) => match ui.split_once(':') {
                Some((u, p)) => (Some(pct_decode(u)), Some(pct_decode(p))),
                None => (Some(pct_decode(ui)), None),
            },
            None => (None, None),
        };
        Some(Url {
            host,
            port,
            path: path.to_string(),
            user,
            pass,
        })
    }

    /// The URL without credentials, as sent on the wire.
    pub fn wire(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("rtsp://{host}:{}{}", self.port, self.path)
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(hi << 4 | lo);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Resolve a control attribute against a base URL (RFC 2326 C.1.1).
pub fn resolve(base: &str, control: &str) -> String {
    if control.starts_with("rtsp://") {
        return control.to_string();
    }
    if control == "*" || control.is_empty() {
        return base.to_string();
    }
    if base.ends_with('/') {
        format!("{base}{control}")
    } else {
        format!("{base}/{control}")
    }
}

// ---------------------------------------------------------------------------------- auth

fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}

/// Parse `key="value", key=value` parameter lists.
pub fn auth_params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else { break };
        let key = rest[..eq]
            .trim()
            .trim_start_matches(',')
            .trim()
            .to_ascii_lowercase();
        rest = rest[eq + 1..].trim_start();
        let value;
        if let Some(r) = rest.strip_prefix('"') {
            let end = r.find('"').unwrap_or(r.len());
            value = r[..end].to_string();
            rest = r.get(end + 1..).unwrap_or("");
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            value = rest[..end].trim().to_string();
            rest = &rest[end..];
        }
        rest = rest.trim_start().trim_start_matches(',').trim_start();
        out.push((key, value));
    }
    out
}

fn param<'a>(p: &'a [(String, String)], k: &str) -> Option<&'a str> {
    p.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str())
}

/// Client side: answer a camera's `WWW-Authenticate` challenge.
#[derive(Clone, Debug)]
pub enum Challenge {
    Basic,
    Digest {
        realm: String,
        nonce: String,
        opaque: Option<String>,
        qop_auth: bool,
    },
}

impl Challenge {
    /// Pick the best challenge from all WWW-Authenticate headers (prefer Digest).
    pub fn from_headers(msg: &Rtsp) -> Option<Challenge> {
        let mut basic = false;
        for (k, v) in &msg.headers {
            if !k.eq_ignore_ascii_case("WWW-Authenticate") {
                continue;
            }
            let (scheme, rest) = v.split_once(' ').unwrap_or((v, ""));
            if scheme.eq_ignore_ascii_case("Digest") {
                let p = auth_params(rest);
                let algo = param(&p, "algorithm").unwrap_or("MD5");
                if !algo.eq_ignore_ascii_case("MD5") {
                    continue;
                }
                return Some(Challenge::Digest {
                    realm: param(&p, "realm").unwrap_or("").into(),
                    nonce: param(&p, "nonce").unwrap_or("").into(),
                    opaque: param(&p, "opaque").map(Into::into),
                    qop_auth: param(&p, "qop")
                        .map(|q| q.split(',').any(|x| x.trim() == "auth"))
                        .unwrap_or(false),
                });
            }
            if scheme.eq_ignore_ascii_case("Basic") {
                basic = true;
            }
        }
        basic.then_some(Challenge::Basic)
    }

    pub fn authorization(
        &self,
        user: &str,
        pass: &str,
        method: &str,
        uri: &str,
        nc: u32,
    ) -> String {
        match self {
            Challenge::Basic => format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
            ),
            Challenge::Digest {
                realm,
                nonce,
                opaque,
                qop_auth,
            } => {
                let ha1 = md5_hex(&format!("{user}:{realm}:{pass}"));
                let ha2 = md5_hex(&format!("{method}:{uri}"));
                let mut h = format!(
                    r#"Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}""#
                );
                if *qop_auth {
                    let cnonce = crate::settings::random_hex(8);
                    let nc = format!("{nc:08x}");
                    let resp = md5_hex(&format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"));
                    h.push_str(&format!(
                        r#", response="{resp}", qop=auth, nc={nc}, cnonce="{cnonce}""#
                    ));
                } else {
                    let resp = md5_hex(&format!("{ha1}:{nonce}:{ha2}"));
                    h.push_str(&format!(r#", response="{resp}""#));
                }
                if let Some(o) = opaque {
                    h.push_str(&format!(r#", opaque="{o}""#));
                }
                h.push_str(", algorithm=MD5");
                h
            }
        }
    }
}

/// Server side: check a viewer's `Authorization` header.
/// Basic is only accepted on TLS connections (otherwise the password would travel in clear text).
pub fn check_auth(
    header: Option<&str>,
    method: &str,
    realm: &str,
    nonce: &str,
    user: &str,
    pass: &str,
    allow_basic: bool,
) -> bool {
    let Some(h) = header else { return false };
    let (scheme, rest) = h.split_once(' ').unwrap_or((h, ""));
    if scheme.eq_ignore_ascii_case("Basic") {
        if !allow_basic {
            return false;
        }
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(rest.trim()) else {
            return false;
        };
        let expected = format!("{user}:{pass}");
        return ct_eq(&raw, expected.as_bytes());
    }
    if !scheme.eq_ignore_ascii_case("Digest") {
        return false;
    }
    let p = auth_params(rest);
    let (Some(u), Some(r), Some(n), Some(uri), Some(resp)) = (
        param(&p, "username"),
        param(&p, "realm"),
        param(&p, "nonce"),
        param(&p, "uri"),
        param(&p, "response"),
    ) else {
        return false;
    };
    if u != user || r != realm || n != nonce {
        return false;
    }
    let ha1 = md5_hex(&format!("{user}:{realm}:{pass}"));
    let ha2 = md5_hex(&format!("{method}:{uri}"));
    let expected = match (param(&p, "qop"), param(&p, "nc"), param(&p, "cnonce")) {
        (Some("auth"), Some(nc), Some(cn)) => {
            md5_hex(&format!("{ha1}:{nonce}:{nc}:{cn}:auth:{ha2}"))
        }
        _ => md5_hex(&format!("{ha1}:{nonce}:{ha2}")),
    };
    ct_eq(expected.as_bytes(), resp.to_ascii_lowercase().as_bytes())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------------------------------------------------------------------------------- SDP

/// Parsed camera SDP: media sections with their control attribute.
#[derive(Clone, Debug)]
pub struct Sdp {
    pub session: Vec<String>,
    pub media: Vec<Vec<String>>,
}

impl Sdp {
    pub fn parse(text: &str) -> Sdp {
        let mut session = Vec::new();
        let mut media: Vec<Vec<String>> = Vec::new();
        for line in text.lines().map(str::trim_end).filter(|l| !l.is_empty()) {
            if line.starts_with("m=") {
                media.push(vec![line.to_string()]);
            } else if let Some(m) = media.last_mut() {
                m.push(line.to_string());
            } else {
                session.push(line.to_string());
            }
        }
        Sdp { session, media }
    }

    pub fn control(&self, i: usize) -> Option<&str> {
        self.media
            .get(i)?
            .iter()
            .find_map(|l| l.strip_prefix("a=control:"))
    }

    /// SDP for viewers: our own control names (`trackID=N`), nothing that points at the camera.
    pub fn for_viewers(&self) -> String {
        let mut out = String::new();
        for l in &self.session {
            if l.starts_with("a=control:") || l.starts_with("a=range:") {
                continue;
            }
            out.push_str(l);
            out.push_str("\r\n");
        }
        out.push_str("a=control:*\r\n");
        for (i, m) in self.media.iter().enumerate() {
            for l in m {
                if !l.starts_with("a=control:") {
                    out.push_str(l);
                    out.push_str("\r\n");
                }
            }
            out.push_str(&format!("a=control:trackID={i}\r\n"));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls() {
        let u = Url::parse("rtsp://admin:p%40ss@192.168.1.64:8554/Streaming/101?x=1").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("192.168.1.64", 8554, "/Streaming/101?x=1")
        );
        assert_eq!(
            (u.user.as_deref(), u.pass.as_deref()),
            (Some("admin"), Some("p@ss"))
        );
        assert_eq!(u.wire(), "rtsp://192.168.1.64:8554/Streaming/101?x=1");
        let v = Url::parse("rtsp://cam").unwrap();
        assert_eq!((v.port, v.path.as_str()), (554, "/"));
        assert!(Url::parse("http://x").is_none());
        // non-ASCII and malformed escapes must not panic
        let w = Url::parse("rtsp://ü:p%zz%4@h/x").unwrap();
        assert_eq!(
            (w.user.as_deref(), w.pass.as_deref()),
            (Some("ü"), Some("p%zz%4"))
        );
    }

    #[test]
    fn digest_roundtrip() {
        let ch = Challenge::Digest {
            realm: "R".into(),
            nonce: "N".into(),
            opaque: None,
            qop_auth: false,
        };
        let h = ch.authorization("viewer", "secret", "DESCRIBE", "rtsp://h/cam", 1);
        assert!(check_auth(
            Some(&h),
            "DESCRIBE",
            "R",
            "N",
            "viewer",
            "secret",
            false
        ));
        assert!(!check_auth(
            Some(&h),
            "DESCRIBE",
            "R",
            "N",
            "viewer",
            "wrong",
            false
        ));
        assert!(!check_auth(
            Some(&h),
            "DESCRIBE",
            "R",
            "OTHER",
            "viewer",
            "secret",
            false
        ));
        let ch = Challenge::Digest {
            realm: "R".into(),
            nonce: "N".into(),
            opaque: None,
            qop_auth: true,
        };
        let h = ch.authorization("viewer", "secret", "PLAY", "rtsp://h/cam", 3);
        assert!(check_auth(
            Some(&h),
            "PLAY",
            "R",
            "N",
            "viewer",
            "secret",
            false
        ));
    }

    #[test]
    fn basic_only_with_tls() {
        let h = Challenge::Basic.authorization("viewer", "secret", "DESCRIBE", "/", 1);
        assert!(!check_auth(
            Some(&h),
            "DESCRIBE",
            "R",
            "N",
            "viewer",
            "secret",
            false
        ));
        assert!(check_auth(
            Some(&h),
            "DESCRIBE",
            "R",
            "N",
            "viewer",
            "secret",
            true
        ));
    }

    #[test]
    fn rewrites_sdp() {
        let s = Sdp::parse(
            "v=0\r\no=- 1 1 IN IP4 192.168.1.64\r\ns=cam\r\na=control:rtsp://192.168.1.64/x\r\n\
                            m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\n\
                            m=audio 0 RTP/AVP 0\r\na=control:track2\r\n",
        );
        assert_eq!(s.control(1), Some("track2"));
        let v = s.for_viewers();
        assert!(v.contains("a=control:trackID=0") && v.contains("a=control:trackID=1"));
        assert!(!v.contains("track1") && !v.contains("a=control:rtsp://"));
    }

    #[test]
    fn resolves_controls() {
        assert_eq!(resolve("rtsp://h/x/", "track1"), "rtsp://h/x/track1");
        assert_eq!(resolve("rtsp://h/x", "track1"), "rtsp://h/x/track1");
        assert_eq!(resolve("rtsp://h/x/", "rtsp://h/y"), "rtsp://h/y");
    }

    #[tokio::test]
    async fn reads_mixed_stream() {
        let mut data = b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 3\r\n\r\nabc".to_vec();
        data.extend_from_slice(&frame(2, b"xyz"));
        let mut r = tokio::io::BufReader::new(&data[..]);
        match read_message(&mut r).await.unwrap().unwrap() {
            Message::Rtsp(m) => {
                assert_eq!(m.status(), Some(200));
                assert_eq!(&m.body[..], b"abc");
            }
            _ => panic!(),
        }
        match read_message(&mut r).await.unwrap().unwrap() {
            Message::Frame { channel, data } => assert_eq!((channel, &data[..]), (2, &b"xyz"[..])),
            _ => panic!(),
        }
        assert!(read_message(&mut r).await.unwrap().is_none());
    }
}
