//! A real, disposable loopback-only PostgreSQL cluster. Never use a supplied data directory.
use std::{
    fs,
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    time::Duration,
};
pub struct Cluster(tempfile::TempDir);
impl Drop for Cluster {
    fn drop(&mut self) {
        let result = Command::new("pg_ctl")
            .arg("-D")
            .arg(self.0.path().join("db"))
            .args(["-m", "fast", "-w", "stop"])
            .stdout(Stdio::null())
            .status();
        if !result.is_ok_and(|s| s.success()) {
            eprintln!("Check demo PostgreSQL shutdown.")
        }
    }
}
pub fn start() -> Result<(Cluster, u16, String), String> {
    let dir = tempfile::Builder::new()
        .prefix("easyauthrust-")
        .tempdir()
        .map_err(|_| "Cannot create demo directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .map_err(|_| "Cannot secure demo directory")?;
    }
    let db = dir.path().join("db");
    let pw = dir.path().join("pwd");
    let password = format!(
        "{:032x}{:032x}",
        rand::random::<u128>(),
        rand::random::<u128>()
    );
    fs::write(&pw, &password).map_err(|_| "Cannot initialize demo password")?;
    let init = Command::new("initdb")
        .arg("-D")
        .arg(&db)
        .args([
            "-U",
            "eademo",
            "-E",
            "UTF8",
            "--locale=C",
            "--auth=scram-sha-256",
            "--pwfile",
        ])
        .arg(&pw)
        .stdout(Stdio::null())
        .status()
        .map_err(|_| "Install PostgreSQL and put initdb and pg_ctl on PATH")?;
    if !init.success() {
        return Err("initdb failed. Run as an ordinary user.".into());
    }
    fs::remove_file(pw).map_err(|_| "Cannot remove demo password file")?;
    let port = TcpListener::bind(("127.0.0.1", 0))
        .and_then(|s| s.local_addr())
        .map_err(|_| "Cannot select demo port")?
        .port();
    fs::write(db.join("postgresql.auto.conf"),format!("port={port}\nlisten_addresses='127.0.0.1'\nunix_socket_directories=''\nshared_buffers='8MB'\nmax_connections=16\ntimezone='UTC'\n")).map_err(|_|"Demo config failed")?;
    let start = Command::new("pg_ctl")
        .arg("-D")
        .arg(&db)
        .arg("-l")
        .arg(dir.path().join("server.log"))
        .args(["-w", "start"])
        .stdout(Stdio::null())
        .status()
        .map_err(|_| "Missing pg_ctl")?;
    if !start.success() {
        return Err("Temporary PostgreSQL did not start".into());
    }
    let cluster = Cluster(dir);
    TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(2))
        .map_err(|_| "PostgreSQL unavailable")?;
    Ok((cluster, port, password))
}
