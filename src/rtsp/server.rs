//! RTSP/RTSPS server for viewers. TCP-interleaved only (works through any NAT/firewall).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, mpsc, watch};
use tokio_rustls::TlsAcceptor;

use super::{Message, check_auth, frame, read_message};
use crate::hub::{Feed, Hub, ViewerGuard};
use crate::settings::random_hex;

const REALM: &str = "QuantumGate";
const MAX_CONNECTIONS: usize = 2000;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const BAN_AFTER: u32 = 10;
const BAN_WINDOW: Duration = Duration::from_secs(600);
/// Frames queued per viewer; beyond this the viewer is too slow and packets are dropped.
const VIEWER_QUEUE: usize = 2048;

pub struct ServerCtx {
    pub hub: Arc<Hub>,
    pub user: String,
    pub pass: String,
    pub max_viewers: usize,
    pub log: crate::hub::Log,
    pub bytes_out: Arc<AtomicU64>,
    pub shutdown: watch::Receiver<bool>,
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    slots: Arc<Semaphore>,
}

impl ServerCtx {
    pub fn new(
        hub: Arc<Hub>,
        user: String,
        pass: String,
        max_viewers: usize,
        log: crate::hub::Log,
        bytes_out: Arc<AtomicU64>,
        shutdown: watch::Receiver<bool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            hub,
            user,
            pass,
            max_viewers,
            log,
            bytes_out,
            shutdown,
            failures: Mutex::new(HashMap::new()),
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    fn banned(&self, ip: IpAddr) -> bool {
        let mut f = self.failures.lock().unwrap();
        match f.get(&ip) {
            Some((n, since)) if since.elapsed() < BAN_WINDOW => *n >= BAN_AFTER,
            Some(_) => {
                f.remove(&ip);
                false
            }
            None => false,
        }
    }

    fn failed(&self, ip: IpAddr) {
        let mut f = self.failures.lock().unwrap();
        if f.len() > 10_000 {
            f.retain(|_, (_, t)| t.elapsed() < BAN_WINDOW);
        }
        let e = f.entry(ip).or_insert((0, Instant::now()));
        if e.1.elapsed() >= BAN_WINDOW {
            *e = (0, Instant::now());
        }
        e.0 += 1;
        if e.0 == BAN_AFTER {
            (self.log)(format!(
                "blocked {ip} for 10 minutes after {BAN_AFTER} wrong passwords"
            ));
        }
    }
}

/// Accept viewers until shutdown. `tls` = RTSPS.
pub async fn serve(listener: TcpListener, tls: Option<TlsAcceptor>, ctx: Arc<ServerCtx>) {
    let mut shutdown = ctx.shutdown.clone();
    loop {
        let (tcp, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(_) => { tokio::time::sleep(Duration::from_millis(100)).await; continue; }
            },
            _ = shutdown.changed() => return,
        };
        if ctx.banned(peer.ip()) {
            continue; // drop the socket
        }
        let Ok(permit) = ctx.slots.clone().try_acquire_owned() else {
            continue; // too many connections
        };
        let _ = tcp.set_nodelay(true);
        let ctx = ctx.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match tls {
                Some(acc) => {
                    if let Ok(Ok(s)) =
                        tokio::time::timeout(Duration::from_secs(10), acc.accept(tcp)).await
                    {
                        handle(s, peer, true, ctx).await;
                    }
                }
                None => handle(tcp, peer, false, ctx).await,
            }
        });
    }
}

/// Path segment of the camera and optional track number from a request URI.
fn parse_target(uri: &str) -> (String, Option<usize>) {
    let path = match uri.find("://") {
        Some(i) => uri[i + 3..]
            .find('/')
            .map(|j| &uri[i + 3 + j..])
            .unwrap_or("/"),
        None => uri,
    };
    let path = path.split('?').next().unwrap_or("");
    let mut segs = path.split('/').filter(|s| !s.is_empty());
    let cam = segs.next().unwrap_or("").to_string();
    let track = segs
        .find_map(|s| s.strip_prefix("trackID="))
        .and_then(|n| n.parse().ok());
    (cam, track)
}

fn response(code: u16, reason: &str, cseq: &str, headers: &[(&str, String)], body: &str) -> Bytes {
    let mut r = format!("RTSP/1.0 {code} {reason}\r\nCSeq: {cseq}\r\nServer: QuantumGate\r\n");
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        r.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    r.push_str("\r\n");
    r.push_str(body);
    Bytes::from(r)
}

async fn handle<S>(stream: S, peer: SocketAddr, secure: bool, ctx: Arc<ServerCtx>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = BufReader::with_capacity(16 * 1024, rd);
    let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(VIEWER_QUEUE);

    let bytes_out = ctx.bytes_out.clone();
    let writer = tokio::spawn(async move {
        while let Some(b) = out_rx.recv().await {
            if wr.write_all(&b).await.is_err() {
                break;
            }
            bytes_out.fetch_add(b.len() as u64, Ordering::Relaxed);
        }
        let _ = wr.shutdown().await;
    });

    let nonce = random_hex(16);
    let session_id = random_hex(8);
    let mut authed = false;
    let mut feed: Option<Arc<Feed>> = None;
    // track -> (rtp channel, rtcp channel)
    let mut tracks: HashMap<usize, (u8, u8)> = HashMap::new();
    let mut forwarder: Option<tokio::task::JoinHandle<()>> = None;
    let mut guard: Option<ViewerGuard> = None;
    let mut shutdown = ctx.shutdown.clone();

    loop {
        let msg = tokio::select! {
            m = tokio::time::timeout(if guard.is_some() { Duration::from_secs(365 * 86400) } else { IDLE_TIMEOUT }, read_message(&mut rd)) => m,
            _ = shutdown.changed() => break,
        };
        let req = match msg {
            Ok(Ok(Some(Message::Rtsp(r)))) => r,
            Ok(Ok(Some(Message::Frame { .. }))) => continue, // viewer RTCP reports
            _ => break,                                      // EOF, error or idle timeout
        };
        let Some((method, uri)) = req
            .request_line()
            .map(|(m, u)| (m.to_string(), u.to_string()))
        else {
            break;
        };
        let cseq = req.header("CSeq").unwrap_or("0").to_string();
        let send = |b: Bytes| out_tx.send(b);

        if method == "OPTIONS" {
            let _ = send(response(
                200,
                "OK",
                &cseq,
                &[(
                    "Public",
                    "OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, GET_PARAMETER, SET_PARAMETER".into(),
                )],
                "",
            ))
            .await;
            continue;
        }

        if !authed {
            if check_auth(
                req.header("Authorization"),
                &method,
                REALM,
                &nonce,
                &ctx.user,
                &ctx.pass,
                secure,
            ) {
                authed = true;
            } else {
                if req.header("Authorization").is_some() {
                    ctx.failed(peer.ip());
                    if ctx.banned(peer.ip()) {
                        break;
                    }
                }
                let mut h = vec![(
                    "WWW-Authenticate",
                    format!(r#"Digest realm="{REALM}", nonce="{nonce}", algorithm=MD5"#),
                )];
                if secure {
                    h.push(("WWW-Authenticate", format!(r#"Basic realm="{REALM}""#)));
                }
                let _ = send(response(401, "Unauthorized", &cseq, &h, "")).await;
                continue;
            }
        }

        match method.as_str() {
            "DESCRIBE" => {
                let (cam, _) = parse_target(&uri);
                let Some(f) = ctx.hub.get(&cam) else {
                    let _ = send(response(404, "Not Found", &cseq, &[], "")).await;
                    continue;
                };
                f.ensure_running();
                let Some(sdp) = f.wait_sdp(Duration::from_secs(15)).await else {
                    let _ = send(response(503, "Service Unavailable", &cseq, &[], "")).await;
                    continue;
                };
                let base = if uri.ends_with('/') {
                    uri.clone()
                } else {
                    format!("{uri}/")
                };
                let body = sdp.for_viewers();
                let _ = send(response(
                    200,
                    "OK",
                    &cseq,
                    &[
                        ("Content-Type", "application/sdp".into()),
                        ("Content-Base", base),
                    ],
                    &body,
                ))
                .await;
                feed = Some(f);
            }
            "SETUP" => {
                let (cam, track) = parse_target(&uri);
                let f = match (&feed, ctx.hub.get(&cam)) {
                    (Some(f), _) if f.path == cam || cam.is_empty() => f.clone(),
                    (_, Some(f)) => f,
                    _ => {
                        let _ = send(response(404, "Not Found", &cseq, &[], "")).await;
                        continue;
                    }
                };
                let ntracks = f.sdp.borrow().as_ref().map(|s| s.media.len()).unwrap_or(0);
                let track = track.unwrap_or(0);
                if track >= ntracks {
                    let _ = send(response(404, "Not Found", &cseq, &[], "")).await;
                    continue;
                }
                let transport = req.header("Transport").unwrap_or("");
                if !transport.to_ascii_uppercase().contains("TCP") {
                    // ask the player to retry over TCP (VLC and FFmpeg do this automatically)
                    let _ = send(response(461, "Unsupported Transport", &cseq, &[], "")).await;
                    continue;
                }
                if guard.is_none() && ctx.max_viewers > 0 && f.viewers() >= ctx.max_viewers {
                    let _ = send(response(453, "Not Enough Bandwidth", &cseq, &[], "")).await;
                    continue;
                }
                let (a, b) = transport
                    .split(';')
                    .find_map(|p| p.trim().strip_prefix("interleaved="))
                    .and_then(|r| {
                        let (a, b) = r.split_once('-').unwrap_or((r, ""));
                        let a: u8 = a.parse().ok()?;
                        Some((a, b.parse().unwrap_or(a.saturating_add(1))))
                    })
                    .unwrap_or(((track * 2) as u8, (track * 2 + 1) as u8));
                tracks.insert(track, (a, b));
                feed = Some(f);
                let _ = send(response(
                    200,
                    "OK",
                    &cseq,
                    &[
                        (
                            "Transport",
                            format!("RTP/AVP/TCP;unicast;interleaved={a}-{b}"),
                        ),
                        ("Session", format!("{session_id};timeout=60")),
                    ],
                    "",
                ))
                .await;
            }
            "PLAY" => {
                let Some(f) = feed.clone().filter(|_| !tracks.is_empty()) else {
                    let _ = send(response(
                        455,
                        "Method Not Valid In This State",
                        &cseq,
                        &[],
                        "",
                    ))
                    .await;
                    continue;
                };
                let _ = send(response(
                    200,
                    "OK",
                    &cseq,
                    &[
                        ("Session", session_id.clone()),
                        ("Range", "npt=0.000-".into()),
                    ],
                    "",
                ))
                .await;
                if forwarder.is_none() {
                    guard = Some(f.add_viewer());
                    (ctx.log)(format!("viewer {} watching {}", peer.ip(), f.path));
                    let mut rx = f.tx.subscribe();
                    let tx = out_tx.clone();
                    let map = tracks.clone();
                    forwarder = Some(tokio::spawn(async move {
                        loop {
                            match rx.recv().await {
                                Ok(p) => {
                                    if let Some(&(rtp, rtcp)) = map.get(&p.track) {
                                        let ch = if p.rtcp { rtcp } else { rtp };
                                        // a full queue means a slow viewer: drop, don't stall others
                                        if let Err(mpsc::error::TrySendError::Closed(_)) =
                                            tx.try_send(frame(ch, &p.data))
                                        {
                                            break;
                                        }
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }));
                }
            }
            "TEARDOWN" => {
                let _ = send(response(
                    200,
                    "OK",
                    &cseq,
                    &[("Session", session_id.clone())],
                    "",
                ))
                .await;
                break;
            }
            "GET_PARAMETER" | "SET_PARAMETER" => {
                let _ = send(response(
                    200,
                    "OK",
                    &cseq,
                    &[("Session", session_id.clone())],
                    "",
                ))
                .await;
            }
            _ => {
                let _ = send(response(501, "Not Implemented", &cseq, &[], "")).await;
            }
        }
    }

    if let Some(f) = forwarder {
        f.abort();
    }
    if guard.take().is_some()
        && let Some(f) = &feed
    {
        (ctx.log)(format!("viewer {} left {}", peer.ip(), f.path));
    }
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(
            parse_target("rtsp://1.2.3.4:8554/gate"),
            ("gate".into(), None)
        );
        assert_eq!(
            parse_target("rtsp://h:1/gate/trackID=1"),
            ("gate".into(), Some(1))
        );
        assert_eq!(parse_target("/yard/trackID=0?x"), ("yard".into(), Some(0)));
    }
}
