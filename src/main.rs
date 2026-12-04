// Release builds on Windows run without a console window; the browser is the UI.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod engine;
mod hub;
mod router;
mod rtsp;
mod settings;
mod tls;
mod web;

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;

use engine::{App, Job, Paths};

/// Share RTSP cameras on your public IP, with post-quantum encryption, from a simple web panel.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Port of the control panel (only reachable from this computer)
    #[arg(long, default_value_t = 8080)]
    port: u16,
    /// Don't open the browser (for servers; reach the panel through an SSH tunnel)
    #[arg(long)]
    no_browser: bool,
    /// Start sharing immediately
    #[arg(long)]
    start: bool,
    /// Host name or IP to put in viewer links (e.g. a dynamic-DNS name) instead of the detected public IP
    #[arg(long, value_name = "HOST")]
    public_host: Option<String>,
    /// Folder for settings and the TLS certificate
    #[arg(long, value_name = "DIR")]
    data: Option<PathBuf>,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    // Post-quantum hybrid key exchange (X25519MLKEM768) for every TLS connection we make.
    let _ = tls::provider(false).install_default();
    let panel = format!("http://127.0.0.1:{}/", args.port);

    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", args.port)).await {
        Ok(l) => l,
        Err(e) => {
            // Already running? Then just show it.
            if is_quantumgate(args.port).await {
                if !args.no_browser {
                    let _ = open::that(&panel);
                }
                println!("QuantumGate is already running: {panel}");
                return;
            }
            fail(&format!(
                "Cannot use port {}: {e}. Try --port 8090.",
                args.port
            ));
        }
    };

    let paths =
        Paths::new(args.data).unwrap_or_else(|e| fail(&format!("Cannot create data folder: {e}")));
    let app = App::new(paths, args.public_host);
    tokio::spawn(app.clone().detect_network());
    tokio::spawn(app.clone().stats_loop());
    if args.start || app.settings().autostart {
        let _ = app.run(Job::Start);
    }

    println!(
        "QuantumGate {} — control panel: {panel}",
        env!("CARGO_PKG_VERSION")
    );
    println!("Data folder: {}", app.paths.data.display());
    if !args.no_browser {
        let _ = open::that(&panel);
    }

    let token = settings::random_hex(32);
    let shutdown = {
        let app = app.clone();
        async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = app.quit.notified() => {}
            }
        }
    };
    let server = axum::serve(listener, web::router(app.clone(), token, args.port))
        .with_graceful_shutdown(shutdown);
    if let Err(e) = server.await {
        eprintln!("web server error: {e}");
    }
    println!("Stopping…");
    let _ = tokio::time::timeout(Duration::from_secs(15), app.shutdown()).await;
}

async fn is_quantumgate(port: u16) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
    else {
        return false;
    };
    match client
        .get(format!("http://127.0.0.1:{port}/api/ping"))
        .send()
        .await
    {
        Ok(r) => r.text().await.map(|t| t == "QuantumGate").unwrap_or(false),
        Err(_) => false,
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    #[cfg(windows)]
    {
        // No console in release builds: show the error in a message box.
        let _ = std::process::Command::new("mshta")
            .arg(format!(
                "javascript:alert({:?});close()",
                format!("QuantumGate: {msg}")
            ))
            .spawn();
    }
    std::process::exit(1);
}
