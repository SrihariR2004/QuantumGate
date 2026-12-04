//! One `Feed` per camera: a single upstream connection fanned out to any number of viewers.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use crate::rtsp::{Sdp, client};
use crate::settings::{Camera, stream_names};

/// Packets buffered per camera for slow viewers before they start dropping.
const FANOUT_BUFFER: usize = 4096;
/// With on-demand, disconnect the camera this long after the last viewer left.
pub const IDLE_AFTER: Duration = Duration::from_secs(20);

pub type Log = Arc<dyn Fn(String) + Send + Sync>;

pub struct Packet {
    pub track: usize,
    pub rtcp: bool,
    pub data: Bytes,
}

pub struct Feed {
    pub path: String,
    pub url: String,
    pub on_demand: bool,
    pub tx: broadcast::Sender<Arc<Packet>>,
    pub sdp: watch::Sender<Option<Arc<Sdp>>>,
    viewers: AtomicUsize,
    last_viewer: Mutex<Instant>,
    task: Mutex<Option<JoinHandle<()>>>,
    pub log: Log,
    pub shutdown: watch::Receiver<bool>,
}

impl Feed {
    pub fn viewers(&self) -> usize {
        self.viewers.load(Ordering::Relaxed)
    }

    pub fn is_live(&self) -> bool {
        self.sdp.borrow().is_some()
    }

    /// True when an on-demand feed has had no viewers for `IDLE_AFTER`.
    pub fn idle(&self) -> bool {
        self.on_demand
            && self.viewers() == 0
            && self.last_viewer.lock().unwrap().elapsed() >= IDLE_AFTER
    }

    /// Make sure the camera connection is running (or reconnecting).
    pub fn ensure_running(self: &Arc<Self>) {
        let mut task = self.task.lock().unwrap();
        if task.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        *self.last_viewer.lock().unwrap() = Instant::now(); // grace period for the first viewer
        let me = self.clone();
        *task = Some(tokio::spawn(async move { me.pull_loop().await }));
    }

    pub async fn wait_sdp(&self, timeout: Duration) -> Option<Arc<Sdp>> {
        let mut rx = self.sdp.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(s) = rx.borrow_and_update().clone() {
                return Some(s);
            }
            if tokio::time::timeout_at(deadline, rx.changed())
                .await
                .map(|r| r.is_err())
                .unwrap_or(true)
            {
                return None;
            }
        }
    }

    pub fn add_viewer(self: &Arc<Self>) -> ViewerGuard {
        self.viewers.fetch_add(1, Ordering::Relaxed);
        self.ensure_running();
        ViewerGuard(self.clone())
    }

    async fn pull_loop(self: Arc<Self>) {
        let mut backoff = Duration::from_secs(1);
        let mut shutdown = self.shutdown.clone();
        loop {
            if *shutdown.borrow() {
                break;
            }
            let started = Instant::now();
            let result = client::pull(&self).await;
            self.sdp.send_replace(None);
            match result {
                Ok(()) => {
                    (self.log)(format!("camera {}: disconnected (no viewers)", self.path));
                    break;
                }
                Err(e) => (self.log)(format!("camera {}: {e}", self.path)),
            }
            if self.idle() || *shutdown.borrow() {
                break;
            }
            if started.elapsed() > Duration::from_secs(60) {
                backoff = Duration::from_secs(1); // it was working; retry quickly
            }
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = shutdown.changed() => break,
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    fn stop(&self) {
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
        self.sdp.send_replace(None);
    }
}

pub struct ViewerGuard(Arc<Feed>);

impl Drop for ViewerGuard {
    fn drop(&mut self) {
        self.0.viewers.fetch_sub(1, Ordering::Relaxed);
        *self.0.last_viewer.lock().unwrap() = Instant::now();
    }
}

pub struct Hub {
    feeds: HashMap<String, Arc<Feed>>,
}

impl Hub {
    pub fn new(
        cameras: &[Camera],
        on_demand: bool,
        log: Log,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        let feeds = stream_names(cameras)
            .into_iter()
            .zip(cameras)
            .map(|(path, cam)| {
                let feed = Arc::new(Feed {
                    path: path.clone(),
                    url: cam.url.clone(),
                    on_demand,
                    tx: broadcast::channel(FANOUT_BUFFER).0,
                    sdp: watch::channel(None).0,
                    viewers: AtomicUsize::new(0),
                    last_viewer: Mutex::new(Instant::now()),
                    task: Mutex::new(None),
                    log: log.clone(),
                    shutdown: shutdown.clone(),
                });
                (path, feed)
            })
            .collect();
        Hub { feeds }
    }

    pub fn get(&self, path: &str) -> Option<Arc<Feed>> {
        self.feeds.get(path).cloned()
    }

    pub fn start_all(&self) {
        self.feeds.values().for_each(|f| f.ensure_running());
    }

    pub fn stop_all(&self) {
        self.feeds.values().for_each(|f| f.stop());
    }

    pub fn len(&self) -> usize {
        self.feeds.len()
    }

    pub fn live(&self) -> usize {
        self.feeds.values().filter(|f| f.is_live()).count()
    }

    pub fn viewers(&self) -> usize {
        self.feeds.values().map(|f| f.viewers()).sum()
    }

    /// path -> (live, viewers)
    pub fn status(&self) -> HashMap<String, (bool, usize)> {
        self.feeds
            .iter()
            .map(|(p, f)| (p.clone(), (f.is_live(), f.viewers())))
            .collect()
    }
}
