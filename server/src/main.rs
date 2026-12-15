#![forbid(unsafe_code)]
use easyauthrust::{EasyAuth, Settings};
use std::{env, fs::OpenOptions, io::Write, path::Path, time::Duration};
mod demo;

const USAGE: &str = "easyauthrust-server [--config FILE | --init-config FILE | --demo | --help]
No arguments: environment only. Values in the environment override the file.
--init-config creates a NEW file. Fill in DB, origin and SMTP settings before launch.
--demo needs local PostgreSQL tools on PATH and ignores production settings.";
fn init_config(path: &Path) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options
        .open(path)
        .map_err(|_| "Cannot create a new file. Check directory and existing files.")?;
    let mut data = include_str!("../config.example").to_string();
    for (key, n) in [
        ("JWT_SECRET", 64),
        ("CSRF_SECRET", 32),
        ("PROFILE_SECRET", 32),
        ("CSRF_SALT", 16),
        ("PROFILE_SALT", 16),
    ] {
        let token = (0..n)
            .map(|_| format!("{:02x}", rand::random::<u8>()))
            .collect::<String>();
        data = data.replace(&format!("{key}=\n"), &format!("{key}={token}\n"));
    }
    f.write_all(data.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|_| "Cannot save configuration")?;
    println!(
        "Created private configuration. Set PUBLIC_ORIGIN, SMTP_* and DB_BACKEND. Configure PostgreSQL (DB_*) or ScyllaDB (SCYLLA_*)."
    );
    Ok(())
}
fn settings(path: Option<&str>) -> Result<Settings, String> {
    let mut settings = Settings::new();
    if let Some(path) = path {
        let iter = dotenvy::from_path_iter(path).map_err(|_| "Cannot open configuration")?;
        for entry in iter {
            let (key, value) = entry.map_err(|_| "Invalid configuration syntax")?;
            if settings.insert(key, value).is_some() {
                return Err("Duplicate configuration key".into());
            }
        }
    }
    for (k, v) in env::vars_os() {
        if let (Ok(k), Ok(v)) = (k.into_string(), v.into_string()) {
            settings.insert(k, v);
        }
    }
    Ok(settings)
}
fn main() {
    if let Err(e) = start() {
        eprintln!("EasyAuth failed: {e}");
        std::process::exit(1);
    }
}
fn start() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();
    let demo = args.as_slice() == ["--demo"];
    let config = match args.as_slice() {
        [] => settings(None)?,
        [k] if k == "--help" || k == "-h" => {
            println!("{USAGE}");
            return Ok(());
        }
        [k, f] if k == "--init-config" => return init_config(Path::new(f)),
        [k, f] if k == "--config" => settings(Some(f))?,
        [_] if demo => Settings::new(),
        _ => return Err(USAGE.into()),
    };
    let threads = config
        .get("WORKER_THREADS")
        .map(String::as_str)
        .unwrap_or("2")
        .parse::<usize>()
        .ok()
        .filter(|v| (1..=64).contains(v))
        .ok_or("WORKER_THREADS must be 1..64")?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .map_err(|_| "Runtime initialization failed")?
        .block_on(serve(config, demo))
}
async fn serve(config: Settings, demo: bool) -> Result<(), String> {
    let port = config
        .get("SERVER_PORT")
        .map(String::as_str)
        .unwrap_or("8080")
        .parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or("Invalid SERVER_PORT")?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|_| "Cannot listen. Check SERVER_PORT.")?;
    let _cluster;
    let app = if demo {
        let (cluster, pg_port, password) = demo::start()?;
        _cluster = cluster;
        EasyAuth::demo(pg_port, password, include_str!("../db/postgresql.sql")).await?
    } else {
        EasyAuth::connect(&config).await?
    };
    let janitor = app.clone();
    tokio::spawn(async move {
        // Expiration is checked on every request. Reclaim old rows in small batches.
        loop {
            let pause = match janitor.clean_expired().await {
                Ok(1000) => 1,
                Ok(_) => 3600,
                Err(_) => {
                    eprintln!("Expired session cleanup failed. Check database health.");
                    60
                }
            };
            tokio::time::sleep(Duration::from_secs(pause)).await;
        }
    });
    println!("EasyAuth listening at http://127.0.0.1:{port}");
    axum::serve(listener, app.router())
        .with_graceful_shutdown(shutdown())
        .await
        .map_err(|_| "HTTP server failed")?;
    app.close().await;
    Ok(())
}
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {_ = tokio::signal::ctrl_c()=>{}, _=term.recv()=>{}}
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
