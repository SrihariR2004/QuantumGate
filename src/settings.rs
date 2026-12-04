//! User settings, camera list helpers and validation.

use std::path::Path;

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

pub const MAX_CAMERAS: usize = 1000;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Camera {
    pub name: String,
    pub url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub cameras: Vec<Camera>,
    pub viewer_user: String,
    pub viewer_pass: String,
    /// Plain RTSP (works with every player; video is not encrypted).
    pub rtsp: bool,
    /// RTSP over TLS 1.3 (encrypted).
    pub rtsps: bool,
    /// RTSPS: accept only post-quantum (X25519MLKEM768) key exchange.
    pub pq_only: bool,
    pub rtsp_port: u16,
    pub rtsps_port: u16,
    /// Open the ports on the home router automatically (UPnP).
    pub upnp: bool,
    /// Connect to a camera only while somebody is watching it.
    pub on_demand: bool,
    /// Max RTSP/RTSPS viewers per camera, 0 = unlimited.
    pub max_viewers: u32,
    /// Start sharing as soon as the app starts.
    pub autostart: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            cameras: Vec::new(),
            viewer_user: "viewer".into(),
            viewer_pass: String::new(),
            // Plain RTSP is not encrypted, so it is off unless the user turns it on.
            rtsp: false,
            rtsps: true,
            pq_only: true,
            rtsp_port: 8554,
            rtsps_port: 8322,
            upnp: true,
            on_demand: true,
            max_viewers: 0,
            autostart: false,
        }
    }
}

impl Settings {
    /// Ports that must be reachable from the internet.
    pub fn public_ports(&self) -> Vec<u16> {
        [(self.rtsp, self.rtsp_port), (self.rtsps, self.rtsps_port)]
            .into_iter()
            .filter_map(|(on, p)| on.then_some(p))
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.rtsp_port == 0 || self.rtsps_port == 0 {
            return Err("Ports must be between 1 and 65535.".into());
        }
        if self.rtsp_port == self.rtsps_port {
            return Err("RTSP and RTSPS need different ports.".into());
        }
        let user_ok = !self.viewer_user.is_empty()
            && self.viewer_user.len() <= 32
            && self
                .viewer_user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
            && self.viewer_user != "any";
        if !user_ok {
            return Err("Username may contain letters, digits and _ . - only.".into());
        }
        if self.viewer_pass.len() < 8
            || !self.viewer_pass.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Err("Password must be at least 8 letters/digits.".into());
        }
        if !(self.rtsp || self.rtsps) {
            return Err("Enable at least one way to watch.".into());
        }
        if self.cameras.len() > MAX_CAMERAS {
            return Err(format!("At most {MAX_CAMERAS} cameras."));
        }
        for c in &self.cameras {
            validate_camera(c)?;
        }
        Ok(())
    }
}

pub fn validate_camera(c: &Camera) -> Result<(), String> {
    if c.name.trim().is_empty() || c.name.len() > 64 {
        return Err("Every camera needs a name (max 64 characters).".into());
    }
    if !is_rtsp_url(&c.url) {
        return Err(format!("Invalid RTSP address: {}", mask(&c.url)));
    }
    Ok(())
}

/// Camera address. Only plain `rtsp://` sources for now (cameras on the LAN).
pub fn is_rtsp_url(u: &str) -> bool {
    let rest = u.strip_prefix("rtsp://");
    match rest {
        Some(r) => {
            let host = r.split('/').next().unwrap_or("");
            let host = host.rsplit('@').next().unwrap_or("");
            !host.is_empty()
                && u.len() <= 2048
                && !u
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\'')
        }
        None => false,
    }
}

pub fn load(path: &Path) -> Settings {
    let mut s: Settings = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    s.cameras.retain(|c| validate_camera(c).is_ok());
    if s.viewer_pass.len() < 8 {
        s.viewer_pass = random_pass(20);
    }
    s
}

pub fn save(path: &Path, s: &Settings) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(s)?)?;
    restrict_permissions(&tmp);
    std::fs::rename(&tmp, path)
}

/// Owner-only file (it holds passwords). On Windows the per-user AppData folder already is.
pub fn restrict_permissions(_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(_path, std::fs::Permissions::from_mode(0o600));
    }
}

/// Random letters+digits from the OS CSPRNG (rejection sampling, no modulo bias).
pub fn random_pass(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let rng = SystemRandom::new();
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        rng.fill(&mut buf).expect("OS random generator failed");
        for &b in &buf {
            if (b as usize) < 248 && out.len() < len {
                out.push(ALPHABET[b as usize % 62] as char);
            }
        }
    }
    out
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    SystemRandom::new()
        .fill(&mut buf)
        .expect("OS random generator failed");
    hex::encode(buf)
}

/// Hide passwords in `rtsp://user:pass@host` URLs anywhere in `text`.
pub fn mask(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("rtsp://").or_else(|| rest.find("rtsps://")) {
        // pick whichever scheme occurs first
        let pos = match (rest.find("rtsp://"), rest.find("rtsps://")) {
            (Some(a), Some(b)) => a.min(b),
            _ => pos,
        };
        let scheme_end = pos + rest[pos..].find("://").unwrap() + 3;
        out.push_str(&rest[..scheme_end]);
        rest = &rest[scheme_end..];
        let auth_end = rest
            .find(|c: char| c == '/' || c.is_whitespace())
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at) = authority.rfind('@') {
            let userinfo = &authority[..at];
            match userinfo.find(':') {
                Some(colon) => {
                    out.push_str(&userinfo[..colon]);
                    out.push_str(":***");
                }
                None => out.push_str(userinfo),
            }
            out.push_str(&authority[at..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[auth_end..];
    }
    out.push_str(rest);
    out
}

pub fn slug(name: &str) -> String {
    let mut s = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            s.push(c);
        } else if !s.ends_with('-') {
            s.push('-');
        }
    }
    let s = s.trim_matches('-').to_string();
    if s.is_empty() { "camera".into() } else { s }
}

/// Unique URL path for each camera, in order.
pub fn stream_names(cams: &[Camera]) -> Vec<String> {
    let mut taken = std::collections::HashSet::new();
    cams.iter()
        .map(|c| {
            let base = slug(&c.name);
            let mut name = base.clone();
            let mut i = 2;
            while !taken.insert(name.clone()) {
                name = format!("{base}-{i}");
                i += 1;
            }
            name
        })
        .collect()
}

/// Bulk import: one camera per line, `name, rtsp://...` or just `rtsp://...`. `#` starts a comment.
pub fn parse_camera_list(text: &str) -> (Vec<Camera>, Vec<String>) {
    let mut cams = Vec::new();
    let mut errors = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let start = match (line.find("rtsp://"), line.find("rtsps://")) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let Some(start) = start else {
            errors.push(format!("line {}: no rtsp:// address", n + 1));
            continue;
        };
        let url: String = line[start..]
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("")
            .trim_end_matches([',', ';'])
            .to_string();
        let mut name = line[..start]
            .trim()
            .trim_end_matches([',', ';', '\t', ' '])
            .trim_matches(['"', '\''])
            .to_string();
        if name.is_empty() {
            // fall back to the host name
            let after = url.split("://").nth(1).unwrap_or("");
            let authority = after.split('/').next().unwrap_or("");
            let host = authority.rsplit('@').next().unwrap_or("");
            name = host.split(':').next().unwrap_or("camera").to_string();
        }
        let cam = Camera { name, url };
        match validate_camera(&cam) {
            Ok(()) => cams.push(cam),
            Err(e) => errors.push(format!("line {}: {e}", n + 1)),
        }
    }
    (cams, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_passwords() {
        assert_eq!(
            mask("rtsp://admin:secret@10.0.0.5:554/x"),
            "rtsp://admin:***@10.0.0.5:554/x"
        );
        assert_eq!(
            mask("a rtsps://u:p@h/x and rtsp://h2/y"),
            "a rtsps://u:***@h/x and rtsp://h2/y"
        );
        assert_eq!(mask("no url"), "no url");
        assert_eq!(mask("rtsp://user@h/x"), "rtsp://user@h/x");
    }

    #[test]
    fn validates_urls() {
        assert!(is_rtsp_url("rtsp://192.168.1.10:554/stream1"));
        assert!(is_rtsp_url("rtsp://a:b@cam.local/live"));
        assert!(!is_rtsp_url("rtsps://a:b@cam.local/live"));
        assert!(!is_rtsp_url("http://x"));
        assert!(!is_rtsp_url("rtsp://"));
        assert!(!is_rtsp_url("rtsp://a b"));
    }

    #[test]
    fn unique_names() {
        let c = |n: &str| Camera {
            name: n.into(),
            url: "rtsp://h/x".into(),
        };
        assert_eq!(
            stream_names(&[c("Front Door"), c("front door"), c("!!")]),
            ["front-door", "front-door-2", "camera"]
        );
    }

    #[test]
    fn bulk_import() {
        let (cams, errs) = parse_camera_list(
            "# list\nGate, rtsp://admin:x@10.0.0.2:554/s1\nrtsp://10.0.0.3/live\nbad line\n\"Yard\"; rtsp://h/x;",
        );
        assert_eq!(cams.len(), 3);
        assert_eq!(cams[0].name, "Gate");
        assert_eq!(cams[1].name, "10.0.0.3");
        assert_eq!(
            cams[2],
            Camera {
                name: "Yard".into(),
                url: "rtsp://h/x".into()
            }
        );
        assert_eq!(errs.len(), 1);
    }

    #[test]
    fn secure_defaults() {
        let s = Settings::default();
        assert!(!s.rtsp && s.rtsps && s.pq_only);
        assert_eq!(s.public_ports(), vec![8322]);
    }

    #[test]
    fn passwords_are_random() {
        let a = random_pass(20);
        assert_eq!(a.len(), 20);
        assert_ne!(a, random_pass(20));
    }
}
