# Changelog

## 0.1.0 — first release

* RTSP relay: one upstream connection per camera, fan-out to any number of viewers, no re-encoding.
* RTSPS with TLS 1.3 and hybrid post-quantum key exchange (X25519MLKEM768); "post-quantum only" mode.
* Digest authentication, random viewer password, IP ban after repeated failures, per-camera viewer limits.
* On-demand camera connections.
* Web control panel: cameras (single and bulk import), viewer links, access, settings, activity log.
* UPnP port forwarding, public-IP detection, `--public-host` for DDNS names, IPv4 + IPv6.
* Prometheus `/metrics`, headless mode, auto-start.
* `qg_probe` post-quantum test client.
