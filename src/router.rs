//! Home-router port forwarding through UPnP IGD.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use igd_next::aio::Gateway;
use igd_next::aio::tokio::{Tokio, search_gateway};
use igd_next::{PortMappingProtocol, SearchOptions};

const DESCRIPTION: &str = "QuantumGate";

pub struct Router {
    gw: Gateway<Tokio>,
    pub lan_ip: IpAddr,
}

impl Router {
    pub async fn find() -> Result<Self, String> {
        let mut opts = SearchOptions::default();
        opts.timeout = Some(Duration::from_secs(4));
        let gw = search_gateway(opts)
            .await
            .map_err(|e| format!("no UPnP router found ({e})"))?;
        let lan_ip =
            local_ip_towards(gw.addr).ok_or("cannot determine this computer's LAN address")?;
        Ok(Self { gw, lan_ip })
    }

    pub async fn external_ip(&self) -> Result<IpAddr, String> {
        self.gw.get_external_ip().await.map_err(|e| e.to_string())
    }

    pub async fn add(&self, port: u16) -> Result<(), String> {
        self.gw
            .add_port(
                PortMappingProtocol::TCP,
                port,
                SocketAddr::new(self.lan_ip, port),
                0,
                &format!("{DESCRIPTION}-{port}"),
            )
            .await
            .map_err(|e| format!("port {port}: {e}"))
    }

    pub async fn remove(&self, port: u16) {
        let _ = self.gw.remove_port(PortMappingProtocol::TCP, port).await;
    }
}

/// The local address the OS would use to reach `target` (no packet is sent).
pub fn local_ip_towards(target: SocketAddr) -> Option<IpAddr> {
    let sock = UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .ok()?;
    sock.connect(target).ok()?;
    Some(sock.local_addr().ok()?.ip())
}
