// src/main.rs
// Wires everything together:
//   - Parse first CLI arg as bind address (default 127.0.0.1:8085)
//   - Open / migrate SQLite database under %LOCALAPPDATA%\connmon\dns.db
//   - Spawn ETW consumer thread (combined system-logger session)
//   - Auto-prune background task (every 5 min)
//   - Serve axum on the parsed bind address

mod api;
mod etw;
mod processes;
mod util;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::processes::ProcessTable;
use sqlite_mini::Db;

const SCHEMA: &str = r#"
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA temp_store=MEMORY;
PRAGMA mmap_size=268435456;

CREATE TABLE IF NOT EXISTS resolutions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            INTEGER NOT NULL,
    pid           INTEGER,
    process_name  TEXT,
    command_line  TEXT,
    domain        TEXT NOT NULL COLLATE NOCASE,
    qtype         INTEGER,
    status        INTEGER,
    ip            TEXT
);
CREATE INDEX IF NOT EXISTS ix_res_ts        ON resolutions(ts);
CREATE INDEX IF NOT EXISTS ix_res_domain    ON resolutions(domain);
CREATE INDEX IF NOT EXISTS ix_res_ip        ON resolutions(ip);
CREATE INDEX IF NOT EXISTS ix_res_pid       ON resolutions(pid);
CREATE INDEX IF NOT EXISTS ix_res_proc      ON resolutions(process_name);
-- Composite for /api/connections?annotate=domain join.
CREATE INDEX IF NOT EXISTS ix_res_pid_ip_ts ON resolutions(pid, ip, ts);

CREATE TABLE IF NOT EXISTS connections (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            INTEGER NOT NULL,
    pid           INTEGER,
    process_name  TEXT,
    command_line  TEXT,
    family        INTEGER NOT NULL,
    src_ip        TEXT,
    src_port      INTEGER,
    dst_ip        TEXT NOT NULL,
    dst_port      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_conn_ts   ON connections(ts);
CREATE INDEX IF NOT EXISTS ix_conn_dst  ON connections(dst_ip);
CREATE INDEX IF NOT EXISTS ix_conn_pid  ON connections(pid);
CREATE INDEX IF NOT EXISTS ix_conn_proc ON connections(process_name);
"#;

// Auto-prune defaults.
const PRUNE_INTERVAL_SECS: u64 = 5 * 60;
const CONN_KEEP_MS: i64 = 24 * 60 * 60 * 1000;       // 24 h
const RES_KEEP_MS: i64 = 7 * 24 * 60 * 60 * 1000;    // 7 days

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr = parse_bind_addr_or_exit();

    let db_path = data_dir()?.join("dns.db");
    eprintln!("[connmon] sqlite version {}", Db::version());
    eprintln!("[connmon] database: {}", db_path.display());

    let db = Arc::new(Db::open(db_path.to_string_lossy().as_ref())?);
    db.exec(SCHEMA)?;

    let procs = Arc::new(ProcessTable::new());

    let session = match etw::start(db.clone(), procs.clone()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[connmon] ETW could not start: {e}");
            eprintln!("[connmon] (DNS+TCP capture disabled — UI will still serve historic data.)");
            return serve_with_prune(db, procs, bind_addr).await;
        }
    };
    let session_arc = Arc::new(session);
    let session_thread = session_arc.clone();
    let etw_thread = std::thread::Builder::new()
        .name("etw-consumer".into())
        .spawn(move || {
            eprintln!("[connmon] ETW consumer running");
            etw::run(&*session_thread);
            eprintln!("[connmon] ETW consumer exited");
        })?;

    let serve_result = serve_with_prune(db.clone(), procs.clone(), bind_addr).await;

    eprintln!("[connmon] shutting down...");
    if let Ok(s) = Arc::try_unwrap(session_arc) {
        s.stop();
    }
    let _ = etw_thread.join();
    serve_result
}

async fn serve_with_prune(
    db: Arc<Db>,
    procs: Arc<ProcessTable>,
    bind_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    // Spawn auto-prune background task.
    let db_for_prune = db.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(PRUNE_INTERVAL_SECS));
        // Skip the immediate first tick.
        tick.tick().await;
        loop {
            tick.tick().await;
            let db = db_for_prune.clone();
            let _ = tokio::task::spawn_blocking(move || api::auto_prune(&db, CONN_KEEP_MS, RES_KEEP_MS)).await;
        }
    });

    serve(db, procs, bind_addr).await
}

async fn serve(
    db: Arc<Db>,
    procs: Arc<ProcessTable>,
    bind_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = api::AppState { db, procs };
    let app = api::router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    eprintln!("[connmon] serving http://{bind_addr}");
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("[connmon] received Ctrl+C");
    };
    axum::serve(listener, app).with_graceful_shutdown(shutdown).await?;
    Ok(())
}

fn parse_bind_addr_or_exit() -> SocketAddr {
    const DEFAULT: &str = "127.0.0.1:8085";
    let args: Vec<String> = std::env::args().collect();
    let exe = args.first().map(String::as_str).unwrap_or("connmon.exe");
    match args.get(1).map(String::as_str) {
        None => DEFAULT.parse().expect("default bind addr is valid"),
        Some("-h") | Some("--help") | Some("/?") => {
            print_usage(exe);
            std::process::exit(0);
        }
        Some(addr) => match addr.parse::<SocketAddr>() {
            Ok(a) => a,
            Err(e) => {
                eprintln!("connmon: invalid bind address '{addr}': {e}");
                eprintln!();
                print_usage(exe);
                std::process::exit(2);
            }
        },
    }
}

fn print_usage(exe: &str) {
    eprintln!("Usage: {exe} [BIND_ADDR]");
    eprintln!();
    eprintln!("  BIND_ADDR   ip:port for the local web UI / JSON API.");
    eprintln!("              Defaults to 127.0.0.1:8085.");
    eprintln!();
    eprintln!("Examples:");
    eprintln!("  {exe}                       # default — localhost only");
    eprintln!("  {exe} 127.0.0.1:8085        # localhost only (explicit)");
    eprintln!("  {exe} 0.0.0.0:8085          # listen on every interface");
    eprintln!("  {exe} 192.168.1.10:9000     # specific IP and port");
    eprintln!();
    eprintln!("Live DNS + TCP capture requires Administrator (real-time ETW");
    eprintln!("kernel session). Without admin, connmon still serves the");
    eprintln!("historic SQLite log via the web UI but records no new events.");
    eprintln!("Launch from an elevated terminal to enable capture.");
}
fn data_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("connmon");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}
