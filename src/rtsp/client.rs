//! Pull one camera over RTSP (TCP interleaved) and publish its RTP packets to the feed.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;

use super::{Challenge, Message, Rtsp, Sdp, Url, read_message, resolve};
use crate::hub::{Feed, Packet};

const UA: &str = concat!("QuantumGate/", env!("CARGO_PKG_VERSION"));
const NO_DATA_TIMEOUT: Duration = Duration::from_secs(20);

/// Request numbering, session and camera credentials.
struct ReqState {
    cseq: u32,
    session: Option<String>,
    challenge: Option<Challenge>,
    nc: u32,
    user: Option<String>,
    pass: Option<String>,
}

struct Conn {
    wr: OwnedWriteHalf,
    rd: BufReader<OwnedReadHalf>,
    st: ReqState,
}

impl ReqState {
    fn build(&mut self, method: &str, uri: &str, extra: &[(&str, &str)]) -> String {
        self.cseq += 1;
        let mut req = format!(
            "{method} {uri} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: {UA}\r\n",
            self.cseq
        );
        if let Some(s) = &self.session {
            req.push_str(&format!("Session: {s}\r\n"));
        }
        if let (Some(ch), Some(u)) = (&self.challenge, &self.user) {
            self.nc += 1;
            let auth =
                ch.authorization(u, self.pass.as_deref().unwrap_or(""), method, uri, self.nc);
            req.push_str(&format!("Authorization: {auth}\r\n"));
        }
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req
    }
}

impl Conn {
    /// Send a request and wait for its response (only used before PLAY, so no media yet).
    async fn request(
        &mut self,
        method: &str,
        uri: &str,
        extra: &[(&str, &str)],
    ) -> Result<Rtsp, String> {
        for attempt in 0..2 {
            let req = self.st.build(method, uri, extra);
            self.wr
                .write_all(req.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            let resp = loop {
                let msg = tokio::time::timeout(Duration::from_secs(10), read_message(&mut self.rd))
                    .await
                    .map_err(|_| format!("{method}: camera did not answer"))?
                    .map_err(|e| e.to_string())?
                    .ok_or("camera closed the connection")?;
                if let Message::Rtsp(m) = msg
                    && m.status().is_some()
                {
                    break m;
                }
            };
            if resp.status() == Some(401) && attempt == 0 && self.st.user.is_some() {
                self.st.challenge = Challenge::from_headers(&resp);
                if self.st.challenge.is_some() {
                    continue;
                }
            }
            return Ok(resp);
        }
        unreachable!()
    }
}

fn expect_ok(resp: &Rtsp, what: &str) -> Result<(), String> {
    match resp.status() {
        Some(200) => Ok(()),
        Some(401) => Err("camera rejected the username/password".into()),
        Some(404) => Err("camera says the stream path does not exist".into()),
        _ => Err(format!("{what} failed: {}", resp.start)),
    }
}

/// Runs until the camera disconnects (Err), the feed goes idle (Ok) or the app shuts down (Ok).
pub async fn pull(feed: &Arc<Feed>) -> Result<(), String> {
    let url = Url::parse(&feed.url).ok_or("invalid camera address")?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((url.host.as_str(), url.port)),
    )
    .await
    .map_err(|_| format!("cannot reach {}:{} (timeout)", url.host, url.port))?
    .map_err(|e| format!("cannot reach {}:{} ({e})", url.host, url.port))?;
    let _ = tcp.set_nodelay(true);
    let (rd, wr) = tcp.into_split();
    let mut c = Conn {
        wr,
        rd: BufReader::with_capacity(256 * 1024, rd),
        st: ReqState {
            cseq: 0,
            session: None,
            challenge: None,
            nc: 0,
            user: url.user.clone(),
            pass: url.pass.clone(),
        },
    };
    let base_uri = url.wire();

    let resp = c
        .request("DESCRIBE", &base_uri, &[("Accept", "application/sdp")])
        .await?;
    expect_ok(&resp, "DESCRIBE")?;
    let content_base = resp
        .header("Content-Base")
        .or_else(|| resp.header("Content-Location"))
        .map(str::to_string)
        .unwrap_or_else(|| base_uri.clone());
    let sdp = Sdp::parse(&String::from_utf8_lossy(&resp.body));
    if sdp.media.is_empty() {
        return Err("camera sent no media tracks".into());
    }

    // channel -> (track, is_rtcp)
    let mut channels: [Option<(usize, bool)>; 256] = [None; 256];
    let mut session_timeout = 60u64;
    for i in 0..sdp.media.len() {
        let setup_uri = resolve(&content_base, sdp.control(i).unwrap_or("*"));
        let transport = format!("RTP/AVP/TCP;unicast;interleaved={}-{}", 2 * i, 2 * i + 1);
        let resp = c
            .request("SETUP", &setup_uri, &[("Transport", &transport)])
            .await?;
        expect_ok(&resp, "SETUP")?;
        if c.st.session.is_none() {
            let raw = resp.header("Session").ok_or("camera sent no session id")?;
            let mut parts = raw.split(';');
            c.st.session = Some(parts.next().unwrap_or("").trim().to_string());
            for p in parts {
                if let Some(t) = p.trim().strip_prefix("timeout=") {
                    session_timeout = t.parse().unwrap_or(60).clamp(10, 600);
                }
            }
        }
        let (rtp, rtcp) = resp
            .header("Transport")
            .and_then(|t| {
                t.split(';')
                    .find_map(|p| p.trim().strip_prefix("interleaved="))
            })
            .and_then(|r| {
                let (a, b) = r.split_once('-')?;
                Some((a.parse::<u8>().ok()?, b.parse::<u8>().ok()?))
            })
            .unwrap_or(((2 * i) as u8, (2 * i + 1) as u8));
        channels[rtp as usize] = Some((i, false));
        channels[rtcp as usize] = Some((i, true));
    }

    let resp = c
        .request("PLAY", &content_base, &[("Range", "npt=0.000-")])
        .await?;
    expect_ok(&resp, "PLAY")?;
    (feed.log)(format!(
        "camera {}: connected ({} track(s))",
        feed.path,
        sdp.media.len()
    ));
    feed.sdp.send_replace(Some(Arc::new(sdp)));

    // From here the reader runs on its own task (reads are not cancellation-safe).
    let Conn { mut wr, rd, mut st } = c;
    let last_data = Arc::new(AtomicU64::new(0));
    let started = Instant::now();
    let (end_tx, mut end_rx) = mpsc::channel::<String>(1);
    let reader = {
        let feed = feed.clone();
        let last_data = last_data.clone();
        let mut rd = rd;
        tokio::spawn(async move {
            let why = loop {
                match read_message(&mut rd).await {
                    Ok(Some(Message::Frame { channel, data })) => {
                        last_data.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                        if let Some((track, rtcp)) = channels[channel as usize] {
                            let _ = feed.tx.send(Arc::new(Packet { track, rtcp, data }));
                        }
                    }
                    Ok(Some(Message::Rtsp(_))) => {} // keep-alive replies
                    Ok(None) => break "camera closed the connection".to_string(),
                    Err(e) => break format!("connection error: {e}"),
                }
            };
            let _ = end_tx.send(why).await;
        })
    };

    let mut keepalive = tokio::time::interval(Duration::from_secs(session_timeout / 2));
    keepalive.tick().await;
    let mut check = tokio::time::interval(Duration::from_secs(2));
    let mut shutdown = feed.shutdown.clone();
    let result = loop {
        tokio::select! {
            why = end_rx.recv() => break Err(why.unwrap_or_default()),
            _ = keepalive.tick() => {
                let req = st.build("OPTIONS", &content_base, &[]);
                if wr.write_all(req.as_bytes()).await.is_err() {
                    break Err("connection lost".into());
                }
            }
            _ = check.tick() => {
                let since = started.elapsed().as_millis() as u64 - last_data.load(Ordering::Relaxed);
                if since > NO_DATA_TIMEOUT.as_millis() as u64 {
                    break Err("camera stopped sending video".into());
                }
                if feed.idle() {
                    break Ok(());
                }
            }
            _ = shutdown.changed() => break Ok(()),
        }
    };
    reader.abort();
    let req = st.build("TEARDOWN", &content_base, &[]);
    let _ = tokio::time::timeout(Duration::from_secs(2), wr.write_all(req.as_bytes())).await;
    result
}
