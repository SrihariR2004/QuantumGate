//! The app core: settings, relay lifecycle, router ports, live stats and log.
//! The web layer only calls the public methods here.

use std::collections::VecDeque;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::hub::{Hub, Log};
use crate::router::Router;
use crate::rtsp::server::{self, ServerCtx};
use crate::settings::{self, Camera, MAX_CAMERAS, Settings, mask, stream_names};
use crate::tls;

const LOG_LINES: usize = 1000;
/// Settings the web panel may change (cameras and password have their own calls).
const EDITABLE: &[&str] = &[
    "viewer_user",
    "rtsp",
    "rtsps",
    "pq_only",
    "rtsp_port",
    "rtsps_port",
    "upnp",
    "on_demand",
    "max_viewers",
    "autostart",
];

#[derive(Clone, Debug)]
pub struct Paths {
    pub data: PathBuf,
    pub settings: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl Paths {
    pub fn new(data: Option<PathBuf>) -> std::io::Result<Self> {
        let data = data
            .or_else(|| std::env::var_os("QUANTUMGATE_HOME").map(PathBuf::from))
            .unwrap_or_else(|| {
                dirs::data_local_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join(if cfg!(windows) {
                        "QuantumGate"
                    } else {
                        "quantumgate"
                    })
            });
        std::fs::create_dir_all(&data)?;
        Ok(Self {
            settings: data.join("settings.json"),
            cert: data.join("tls.crt"),
            key: data.join("tls.key"),
            data,
        })
    }
}

#[derive(Clone, Default, Serialize)]
pub struct Stats {
    pub cameras: usize,
    pub live: usize,
    pub viewers: usize,
    pub upload_bps: f64,
}

#[derive(Default)]
struct Live {
    running: bool,
    status: String,
    error: String,
    public_ip: String,
    lan_ip: String,
    forwarded: Vec<u16>,
    stats: Option<Stats>,
}

/// What exists while sharing is on.
struct Running {
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    hub: Arc<Hub>,
    bytes_out: Arc<AtomicU64>,
}

#[derive(Clone, Copy)]
pub enum Job {
    Start,
    Stop,
    Restart,
}

pub struct App {
    pub paths: Paths,
    http: reqwest::Client,
    settings: Mutex<Settings>,
    live: Mutex<Live>,
    logs: Mutex<VecDeque<(u64, String)>>,
    seq: AtomicU64,
    busy: AtomicBool,
    running: AsyncMutex<Option<Running>>,
    /// Read-only view of the live hub for status/metrics (no async lock needed).
    current: Mutex<Option<(Arc<Hub>, Arc<AtomicU64>)>>,
    last_bytes: Mutex<Option<(Instant, u64)>>,
    /// Fixed host name for viewer links (e.g. a DDNS name); skips public-IP detection.
    public_host: Option<String>,
    pub quit: Notify,
}

impl App {
    pub fn new(paths: Paths, public_host: Option<String>) -> Arc<Self> {
        let s = settings::load(&paths.settings);
        let _ = settings::save(&paths.settings, &s);
        let http = reqwest::Client::builder()
            .user_agent(concat!("QuantumGate/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("HTTP client");
        Arc::new(Self {
            paths,
            http,
            settings: Mutex::new(s),
            live: Mutex::new(Live::default()),
            logs: Mutex::new(VecDeque::new()),
            seq: AtomicU64::new(0),
            busy: AtomicBool::new(false),
            running: AsyncMutex::new(None),
            current: Mutex::new(None),
            last_bytes: Mutex::new(None),
            public_host,
            quit: Notify::new(),
        })
    }

    // ------------------------------------------------------------------ log & state

    pub fn log(&self, text: impl AsRef<str>) {
        let line = mask(text.as_ref().trim_end());
        if line.is_empty() {
            return;
        }
        let id = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let mut logs = self.logs.lock().unwrap();
        logs.push_back((id, line));
        while logs.len() > LOG_LINES {
            logs.pop_front();
        }
    }

    fn logger(self: &Arc<Self>) -> Log {
        let me = Arc::downgrade(self);
        Arc::new(move |t: String| {
            if let Some(app) = me.upgrade() {
                app.log(t)
            }
        })
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    pub fn is_running(&self) -> bool {
        self.live.lock().unwrap().running
    }

    fn set_status(&self, text: impl Into<String>) {
        self.live.lock().unwrap().status = text.into();
    }

    pub fn links(s: &Settings, ip: &str, path: &str) -> Vec<(&'static str, String)> {
        let ip = if ip.is_empty() { "YOUR-PUBLIC-IP" } else { ip };
        let host = if ip.contains(':') {
            format!("[{ip}]")
        } else {
            ip.to_string()
        };
        let (u, p) = (&s.viewer_user, &s.viewer_pass);
        let mut out = Vec::new();
        if s.rtsps {
            out.push((
                "RTSPS (encrypted)",
                format!("rtsps://{u}:{p}@{host}:{}/{path}", s.rtsps_port),
            ));
        }
        if s.rtsp {
            out.push((
                "RTSP (not encrypted)",
                format!("rtsp://{u}:{p}@{host}:{}/{path}", s.rtsp_port),
            ));
        }
        out
    }

    pub fn state(&self, after: u64) -> Value {
        let s = self.settings();
        let feeds = self
            .current
            .lock()
            .unwrap()
            .as_ref()
            .map(|(hub, _)| hub.status())
            .unwrap_or_default();
        let live = self.live.lock().unwrap();
        let cameras: Vec<Value> = stream_names(&s.cameras)
            .iter()
            .zip(&s.cameras)
            .map(|(path, c)| {
                let links: Vec<Value> = Self::links(&s, &live.public_ip, path)
                    .into_iter()
                    .map(|(label, url)| json!({"label": label, "url": url}))
                    .collect();
                let (is_live, viewers) = feeds.get(path).copied().unwrap_or((false, 0));
                json!({"name": c.name, "path": path, "source": mask(&c.url), "links": links,
                       "live": is_live, "viewers": viewers})
            })
            .collect();
        let mut editable = serde_json::to_value(&s).unwrap();
        if let Value::Object(m) = &mut editable {
            m.retain(|k, _| EDITABLE.contains(&k.as_str()));
        }
        let logs: Vec<Value> = self
            .logs
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| *id > after)
            .map(|(id, text)| json!({"id": id, "text": text}))
            .collect();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "running": live.running,
            "busy": self.busy.load(Ordering::Relaxed),
            "status": live.status,
            "error": live.error,
            "public_ip": live.public_ip,
            "lan_ip": live.lan_ip,
            "forwarded": live.forwarded,
            "settings": editable,
            "viewer_pass": s.viewer_pass,
            "pq_group": tls::PQ_GROUP,
            "cameras": cameras,
            "stats": live.stats,
            "log": logs,
        })
    }

    // ------------------------------------------------------------------ jobs

    /// Run start/stop/restart in the background; refuses while another job runs.
    pub fn run(self: &Arc<Self>, job: Job) -> Result<(), String> {
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err("Please wait, still working…".into());
        }
        self.live.lock().unwrap().error.clear();
        let me = self.clone();
        tokio::spawn(async move {
            let result = match job {
                Job::Start => me.start().await,
                Job::Stop => {
                    me.stop().await;
                    Ok(())
                }
                Job::Restart => {
                    me.stop().await;
                    if me.settings().cameras.is_empty() {
                        Ok(())
                    } else {
                        me.start().await
                    }
                }
            };
            if let Err(e) = result {
                me.log(format!("error: {e}"));
                me.stop().await;
                me.live.lock().unwrap().error = e;
            }
            me.set_status("");
            me.busy.store(false, Ordering::SeqCst);
        });
        Ok(())
    }

    async fn start(self: &Arc<Self>) -> Result<(), String> {
        let mut running = self.running.lock().await;
        if running.is_some() {
            return Ok(());
        }
        let s = self.settings();
        s.validate()?;
        if s.cameras.is_empty() {
            return Err("Add at least one camera first.".into());
        }
        self.set_status("Starting…");

        let (shutdown, shutdown_rx) = watch::channel(false);
        let log = self.logger();
        let hub = Arc::new(Hub::new(
            &s.cameras,
            s.on_demand,
            log.clone(),
            shutdown_rx.clone(),
        ));
        let bytes_out = Arc::new(AtomicU64::new(0));
        let ctx = ServerCtx::new(
            hub.clone(),
            s.viewer_user.clone(),
            s.viewer_pass.clone(),
            s.max_viewers as usize,
            log,
            bytes_out.clone(),
            shutdown_rx,
        );
        let mut tasks = Vec::new();

        if s.rtsps {
            tls::ensure_cert(&self.paths.cert, &self.paths.key)?;
            let acceptor = TlsAcceptor::from(tls::server_config(
                &self.paths.cert,
                &self.paths.key,
                s.pq_only,
            )?);
            for l in bind(s.rtsps_port)? {
                tasks.push(tokio::spawn(server::serve(
                    l,
                    Some(acceptor.clone()),
                    ctx.clone(),
                )));
            }
            self.log(format!(
                "RTSPS on port {} — TLS 1.3, key exchange {}{}",
                s.rtsps_port,
                tls::PQ_GROUP,
                if s.pq_only {
                    " only (post-quantum)"
                } else {
                    " preferred"
                }
            ));
        }
        if s.rtsp {
            for l in bind(s.rtsp_port)? {
                tasks.push(tokio::spawn(server::serve(l, None, ctx.clone())));
            }
            self.log(format!("RTSP on port {} — not encrypted", s.rtsp_port));
        }
        if !s.on_demand {
            hub.start_all();
        }
        for (path, cam) in stream_names(&s.cameras).iter().zip(&s.cameras) {
            self.log(format!("camera {path}: {}", cam.url));
        }
        *self.current.lock().unwrap() = Some((hub.clone(), bytes_out.clone()));
        *running = Some(Running {
            shutdown,
            tasks,
            hub,
            bytes_out,
        });
        *self.last_bytes.lock().unwrap() = None;
        self.live.lock().unwrap().running = true;
        drop(running);

        if s.upnp {
            self.set_status("Opening router ports…");
            match Router::find().await {
                Ok(r) => {
                    let ext = r
                        .external_ip()
                        .await
                        .map(|ip| ip.to_string())
                        .unwrap_or_default();
                    let mut opened = Vec::new();
                    for p in s.public_ports() {
                        match r.add(p).await {
                            Ok(()) => opened.push(p),
                            Err(e) => self.log(format!("router: {e}")),
                        }
                    }
                    self.log(format!("router: opened TCP {opened:?} -> {}", r.lan_ip));
                    let mut live = self.live.lock().unwrap();
                    if !ext.is_empty() && self.public_host.is_none() {
                        live.public_ip = ext;
                    }
                    live.lan_ip = r.lan_ip.to_string();
                    live.forwarded = opened;
                }
                Err(e) => self.log(format!(
                    "router: {e}. Forward TCP {:?} to this computer manually.",
                    s.public_ports()
                )),
            }
        }
        Ok(())
    }

    async fn stop(&self) {
        let mut running = self.running.lock().await;
        *self.current.lock().unwrap() = None;
        if let Some(r) = running.take() {
            let _ = r.shutdown.send(true);
            r.hub.stop_all();
            for t in &r.tasks {
                t.abort();
            }
            self.log("stopped");
        }
        drop(running);
        let forwarded = std::mem::take(&mut self.live.lock().unwrap().forwarded);
        if !forwarded.is_empty() {
            match Router::find().await {
                Ok(r) => {
                    for p in &forwarded {
                        r.remove(*p).await;
                    }
                    self.log("router: closed ports");
                }
                Err(e) => self.log(format!("router: could not close ports ({e})")),
            }
        }
        let mut live = self.live.lock().unwrap();
        live.running = false;
        live.stats = None;
    }

    /// Prometheus text exposition format.
    pub fn metrics(&self) -> String {
        use std::fmt::Write;
        fn family(m: &mut String, name: &str, kind: &str, help: &str) {
            let _ = writeln!(m, "# HELP {name} {help}");
            let _ = writeln!(m, "# TYPE {name} {kind}");
        }
        let mut m = String::new();
        let cur = self.current.lock().unwrap().clone();
        family(&mut m, "quantumgate_up", "gauge", "1 while sharing is on.");
        let _ = writeln!(m, "quantumgate_up {}", cur.is_some() as u8);
        let Some((hub, bytes)) = cur else { return m };

        for (name, kind, help, value) in [
            (
                "quantumgate_cameras",
                "gauge",
                "Configured cameras.",
                hub.len() as u64,
            ),
            (
                "quantumgate_cameras_live",
                "gauge",
                "Cameras currently connected.",
                hub.live() as u64,
            ),
            (
                "quantumgate_viewers",
                "gauge",
                "Viewers currently watching.",
                hub.viewers() as u64,
            ),
            (
                "quantumgate_sent_bytes_total",
                "counter",
                "Bytes sent to viewers.",
                bytes.load(Ordering::Relaxed),
            ),
        ] {
            family(&mut m, name, kind, help);
            let _ = writeln!(m, "{name} {value}");
        }

        let mut status: Vec<_> = hub.status().into_iter().collect();
        status.sort();
        family(
            &mut m,
            "quantumgate_camera_live",
            "gauge",
            "1 if the camera is connected.",
        );
        for (p, (live, _)) in &status {
            let _ = writeln!(
                m,
                "quantumgate_camera_live{{camera=\"{p}\"}} {}",
                *live as u8
            );
        }
        family(
            &mut m,
            "quantumgate_camera_viewers",
            "gauge",
            "Viewers per camera.",
        );
        for (p, (_, v)) in &status {
            let _ = writeln!(m, "quantumgate_camera_viewers{{camera=\"{p}\"}} {v}");
        }
        m
    }

    pub async fn shutdown(&self) {
        self.stop().await;
    }

    // ------------------------------------------------------------------ edits

    fn changed(self: &Arc<Self>) -> Result<(), String> {
        let s = self.settings();
        settings::save(&self.paths.settings, &s).map_err(|e| e.to_string())?;
        if self.is_running() && !self.busy.load(Ordering::SeqCst) {
            self.log("applying changes…");
            let _ = self.run(Job::Restart);
        }
        Ok(())
    }

    pub fn add_cameras(self: &Arc<Self>, cams: Vec<Camera>) -> Result<usize, String> {
        {
            let mut s = self.settings.lock().unwrap();
            if s.cameras.len() + cams.len() > MAX_CAMERAS {
                return Err(format!("At most {MAX_CAMERAS} cameras."));
            }
            let cams: Vec<Camera> = cams
                .iter()
                .map(|c| Camera {
                    name: c.name.trim().into(),
                    url: c.url.trim().into(),
                })
                .collect();
            for c in &cams {
                settings::validate_camera(c)?;
            }
            s.cameras.extend(cams);
        }
        self.changed()?;
        Ok(cams.len())
    }

    pub fn remove_camera(self: &Arc<Self>, index: usize) -> Result<(), String> {
        {
            let mut s = self.settings.lock().unwrap();
            if index >= s.cameras.len() {
                return Err("No such camera.".into());
            }
            s.cameras.remove(index);
        }
        self.changed()
    }

    pub fn update_settings(self: &Arc<Self>, patch: &Value) -> Result<(), String> {
        {
            let mut s = self.settings.lock().unwrap();
            let mut merged = serde_json::to_value(&*s).unwrap();
            if let (Value::Object(dst), Value::Object(src)) = (&mut merged, patch) {
                for key in EDITABLE {
                    if let Some(v) = src.get(*key) {
                        dst.insert((*key).into(), v.clone());
                    }
                }
            }
            let new: Settings =
                serde_json::from_value(merged).map_err(|e| format!("Invalid value: {e}"))?;
            new.validate()?;
            *s = new;
        }
        self.changed()
    }

    pub fn new_password(self: &Arc<Self>) -> Result<(), String> {
        self.settings.lock().unwrap().viewer_pass = settings::random_pass(20);
        self.changed()
    }

    // ------------------------------------------------------------------ background tasks

    pub async fn detect_network(self: Arc<Self>) {
        if let Some(host) = &self.public_host {
            let lan = crate::router::local_ip_towards("192.0.2.1:9".parse().unwrap())
                .map(|ip| ip.to_string())
                .unwrap_or_default();
            let mut live = self.live.lock().unwrap();
            live.public_ip = host.clone();
            live.lan_ip = lan;
            return;
        }
        let (mut public, mut lan) = (String::new(), String::new());
        match Router::find().await {
            Ok(r) => {
                lan = r.lan_ip.to_string();
                public = r
                    .external_ip()
                    .await
                    .map(|ip| ip.to_string())
                    .unwrap_or_default();
            }
            Err(e) => self.log(format!("router: {e}")),
        }
        if lan.is_empty() {
            lan = crate::router::local_ip_towards("192.0.2.1:9".parse().unwrap())
                .map(|ip| ip.to_string())
                .unwrap_or_default();
        }
        if public.is_empty()
            && let Ok(r) = self
                .http
                .get("https://api.ipify.org")
                .timeout(Duration::from_secs(8))
                .send()
                .await
        {
            public = r.text().await.unwrap_or_default().trim().to_string();
        }
        let mut live = self.live.lock().unwrap();
        live.public_ip = public;
        live.lan_ip = lan;
    }

    pub async fn stats_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let stats = {
                let running = self.running.lock().await;
                running.as_ref().map(|r| {
                    (
                        r.hub.len(),
                        r.hub.live(),
                        r.hub.viewers(),
                        r.bytes_out.load(Ordering::Relaxed),
                    )
                })
            };
            let Some((cameras, live_n, viewers, sent)) = stats else {
                continue;
            };
            let now = Instant::now();
            let mut bps = 0.0;
            {
                let mut last = self.last_bytes.lock().unwrap();
                if let Some((t, b)) = *last {
                    let dt = now.duration_since(t).as_secs_f64();
                    if dt > 0.0 {
                        bps = sent.saturating_sub(b) as f64 * 8.0 / dt;
                    }
                }
                *last = Some((now, sent));
            }
            let mut live = self.live.lock().unwrap();
            if live.running {
                live.stats = Some(Stats {
                    cameras,
                    live: live_n,
                    viewers,
                    upload_bps: bps,
                });
            }
        }
    }
}

/// Listen on IPv4 and, when available, IPv6 too.
fn bind(port: u16) -> Result<Vec<TcpListener>, String> {
    let v4 = std::net::TcpListener::bind(("0.0.0.0", port)).map_err(|e| {
        format!(
            "Port {port} is not available ({e}). Close the program using it or pick another port."
        )
    })?;
    let mut out = vec![v4];
    if let Ok(v6) = bind_v6_only(port) {
        out.push(v6);
    }
    out.into_iter()
        .map(|l| {
            l.set_nonblocking(true).map_err(|e| e.to_string())?;
            TcpListener::from_std(l).map_err(|e| e.to_string())
        })
        .collect()
}

fn bind_v6_only(port: u16) -> std::io::Result<std::net::TcpListener> {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    s.set_only_v6(true)?;
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    s.listen(1024)?;
    Ok(s.into())
}
