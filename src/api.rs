// src/api.rs
// Axum router + JSON handlers + DB query helpers.
// All SQLite work is wrapped in spawn_blocking (SQLite is sync).

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::processes::ProcessTable;
use sqlite_mini::{Db, SqliteError, Stmt};

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    #[allow(dead_code)] // currently only used by the ETW thread; reserved for future live-process endpoints
    pub procs: Arc<ProcessTable>,
}

const INDEX_HTML: &str = include_str!("../web/index.html");

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/health", get(api_health))
        .route("/api/stats", get(api_stats))
        .route("/api/resolutions", get(api_resolutions))
        .route("/api/domain/{name}", get(api_domain))
        .route("/api/process/{name}", get(api_process))
        .route("/api/processes", get(api_processes))
        .route("/api/connections", get(api_connections))
        .route("/api/search", get(api_search))
        .route("/api/prune", post(api_prune))
        .with_state(state)
}

async fn index() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        INDEX_HTML,
    )
}

async fn api_health(State(s): State<AppState>) -> Json<Value> {
    let v = Db::version();
    let counts = run_blocking(s.db.clone(), |db| {
        let mut a = db.prepare("SELECT COUNT(*) FROM resolutions")?;
        a.step()?;
        let res = a.col_int64(0);
        let mut b = db.prepare("SELECT COUNT(*) FROM connections")?;
        b.step()?;
        let conn = b.col_int64(0);
        Ok::<(i64, i64), SqliteError>((res, conn))
    })
    .await
    .unwrap_or((0, 0));
    Json(json!({
        "ok": true,
        "sqlite_version": v,
        "resolutions_total": counts.0,
        "connections_total": counts.1,
    }))
}

async fn api_stats(State(s): State<AppState>) -> Result<Json<Value>, AppError> {
    let res = run_blocking(s.db.clone(), |db| {
        let mut totals = db.prepare(
            "SELECT COUNT(*), COUNT(DISTINCT domain), COUNT(DISTINCT ip), \
                    COUNT(DISTINCT process_name) FROM resolutions",
        )?;
        totals.step()?;
        let total = totals.col_int64(0);
        let distinct_domains = totals.col_int64(1);
        let distinct_ips = totals.col_int64(2);
        let distinct_processes = totals.col_int64(3);

        let mut conn_totals = db.prepare(
            "SELECT COUNT(*), COUNT(DISTINCT dst_ip), COUNT(DISTINCT process_name) FROM connections",
        )?;
        conn_totals.step()?;
        let conn_total = conn_totals.col_int64(0);
        let conn_distinct_ips = conn_totals.col_int64(1);
        let conn_distinct_procs = conn_totals.col_int64(2);

        let top_domains = collect_pairs(db.prepare(
            "SELECT domain, COUNT(*) AS n FROM resolutions \
             GROUP BY domain ORDER BY n DESC LIMIT 10",
        )?)?;
        let top_processes = collect_pairs(db.prepare(
            "SELECT COALESCE(process_name,'(unknown)'), COUNT(*) AS n FROM resolutions \
             GROUP BY process_name ORDER BY n DESC LIMIT 10",
        )?)?;
        let top_dst_ips = collect_pairs(db.prepare(
            "SELECT dst_ip, COUNT(*) AS n FROM connections \
             GROUP BY dst_ip ORDER BY n DESC LIMIT 10",
        )?)?;
        let top_dst_procs = collect_pairs(db.prepare(
            "SELECT COALESCE(process_name,'(unknown)'), COUNT(*) AS n FROM connections \
             GROUP BY process_name ORDER BY n DESC LIMIT 10",
        )?)?;
        Ok::<_, SqliteError>(json!({
            "total": total,
            "distinct_domains": distinct_domains,
            "distinct_ips": distinct_ips,
            "distinct_processes": distinct_processes,
            "connections_total": conn_total,
            "connections_distinct_ips": conn_distinct_ips,
            "connections_distinct_processes": conn_distinct_procs,
            "top_domains": top_domains,
            "top_processes": top_processes,
            "top_dst_ips": top_dst_ips,
            "top_dst_processes": top_dst_procs,
        }))
    })
    .await?;
    Ok(Json(res))
}

#[derive(Deserialize, Default, Clone)]
pub struct ResolutionFilter {
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub domain: Option<String>,
    pub ip: Option<String>,
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub limit: Option<i64>,
}

async fn api_resolutions(
    State(s): State<AppState>,
    Query(f): Query<ResolutionFilter>,
) -> Result<Json<Value>, AppError> {
    let res = run_blocking(s.db.clone(), move |db| query_resolutions(db, &f)).await?;
    Ok(Json(json!({ "resolutions": res })))
}

async fn api_domain(
    State(s): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<Value>, AppError> {
    let res = run_blocking(s.db.clone(), move |db| {
        let mut summary = db.prepare(
            "SELECT COUNT(*), MIN(ts), MAX(ts) FROM resolutions WHERE domain = ?1 COLLATE NOCASE",
        )?;
        summary.bind_text(1, &name)?;
        summary.step()?;
        let count = summary.col_int64(0);
        let first_ts = if summary.col_int64(0) == 0 { None } else { Some(summary.col_int64(1)) };
        let last_ts = if summary.col_int64(0) == 0 { None } else { Some(summary.col_int64(2)) };

        let ips = collect_pairs(
            {
                let mut s = db.prepare(
                    "SELECT ip, COUNT(*) FROM resolutions \
                     WHERE domain = ?1 COLLATE NOCASE AND ip IS NOT NULL \
                     GROUP BY ip ORDER BY 2 DESC",
                )?;
                s.bind_text(1, &name)?;
                s
            },
        )?;
        let processes = collect_pairs(
            {
                let mut s = db.prepare(
                    "SELECT COALESCE(process_name,'(unknown)'), COUNT(*) FROM resolutions \
                     WHERE domain = ?1 COLLATE NOCASE \
                     GROUP BY process_name ORDER BY 2 DESC",
                )?;
                s.bind_text(1, &name)?;
                s
            },
        )?;

        let recent = collect_resolutions(
            {
                let mut s = db.prepare(
                    "SELECT id, ts, pid, process_name, command_line, domain, qtype, status, ip \
                     FROM resolutions WHERE domain = ?1 COLLATE NOCASE \
                     ORDER BY ts DESC LIMIT 200",
                )?;
                s.bind_text(1, &name)?;
                s
            },
        )?;

        Ok::<_, SqliteError>(json!({
            "domain": name,
            "ever_resolved": count > 0,
            "count": count,
            "first_ts": first_ts,
            "last_ts": last_ts,
            "ips": ips,
            "processes": processes,
            "recent": recent,
        }))
    })
    .await?;
    Ok(Json(res))
}

async fn api_process(
    State(s): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<Value>, AppError> {
    let res = run_blocking(s.db.clone(), move |db| {
        let mut summary = db.prepare(
            "SELECT COUNT(*), MIN(ts), MAX(ts) FROM resolutions WHERE process_name = ?1 COLLATE NOCASE",
        )?;
        summary.bind_text(1, &name)?;
        summary.step()?;
        let count = summary.col_int64(0);

        let domains = collect_pairs({
            let mut s = db.prepare(
                "SELECT domain, COUNT(*) FROM resolutions \
                 WHERE process_name = ?1 COLLATE NOCASE \
                 GROUP BY domain ORDER BY 2 DESC LIMIT 200",
            )?;
            s.bind_text(1, &name)?;
            s
        })?;
        let recent = collect_resolutions({
            let mut s = db.prepare(
                "SELECT id, ts, pid, process_name, command_line, domain, qtype, status, ip \
                 FROM resolutions WHERE process_name = ?1 COLLATE NOCASE \
                 ORDER BY ts DESC LIMIT 200",
            )?;
            s.bind_text(1, &name)?;
            s
        })?;

        Ok::<_, SqliteError>(json!({
            "process": name,
            "count": count,
            "domains": domains,
            "recent": recent,
        }))
    })
    .await?;
    Ok(Json(res))
}

async fn api_processes(State(s): State<AppState>) -> Result<Json<Value>, AppError> {
    let res = run_blocking(s.db.clone(), |db| {
        let stmt = db.prepare(
            "SELECT COALESCE(process_name,'(unknown)'), COUNT(*), \
                    COUNT(DISTINCT domain), MIN(ts), MAX(ts) \
             FROM resolutions GROUP BY process_name ORDER BY 2 DESC",
        )?;
        let mut s = stmt;
        let mut out = Vec::new();
        while s.step()? {
            out.push(json!({
                "process": s.col_text(0),
                "resolutions": s.col_int64(1),
                "distinct_domains": s.col_int64(2),
                "first_ts": s.col_int64(3),
                "last_ts": s.col_int64(4),
            }));
        }
        Ok::<_, SqliteError>(out)
    })
    .await?;
    Ok(Json(json!({ "processes": res })))
}

#[derive(Deserialize)]
pub struct SearchParams {
    q: Option<String>,
    limit: Option<i64>,
}

async fn api_search(
    State(s): State<AppState>,
    Query(p): Query<SearchParams>,
) -> Result<Json<Value>, AppError> {
    let q = p.q.unwrap_or_default();
    if q.is_empty() {
        return Ok(Json(json!({ "domains": [] })));
    }
    let limit = p.limit.unwrap_or(200).clamp(1, 5000);
    let res = run_blocking(s.db.clone(), move |db| {
        let mut s = db.prepare(
            "SELECT domain, COUNT(*) FROM resolutions \
             WHERE domain LIKE ?1 ESCAPE '\\' COLLATE NOCASE \
             GROUP BY domain ORDER BY 2 DESC LIMIT ?2",
        )?;
        s.bind_text(1, &format!("%{}%", escape_like(&q)))?;
        s.bind_int64(2, limit)?;
        let mut out = Vec::new();
        while s.step()? {
            out.push(json!({ "domain": s.col_text(0), "count": s.col_int64(1) }));
        }
        Ok::<_, SqliteError>(out)
    })
    .await?;
    Ok(Json(json!({ "domains": res })))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn collect_pairs(mut stmt: Stmt<'_>) -> Result<Vec<Value>, SqliteError> {
    let mut out = Vec::new();
    while stmt.step()? {
        out.push(json!({ "key": stmt.col_text(0), "count": stmt.col_int64(1) }));
    }
    Ok(out)
}

fn collect_resolutions(mut stmt: Stmt<'_>) -> Result<Vec<Value>, SqliteError> {
    let mut out = Vec::new();
    while stmt.step()? {
        out.push(json!({
            "id": stmt.col_int64(0),
            "ts": stmt.col_int64(1),
            "pid": stmt.col_int64(2),
            "process_name": stmt.col_text(3),
            "command_line": stmt.col_text(4),
            "domain": stmt.col_text(5),
            "qtype": stmt.col_int64(6),
            "status": stmt.col_int64(7),
            "ip": stmt.col_text(8),
        }));
    }
    Ok(out)
}

fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn query_resolutions(db: &Db, f: &ResolutionFilter) -> Result<Vec<Value>, SqliteError> {
    let mut sql = String::from(
        "SELECT id, ts, pid, process_name, command_line, domain, qtype, status, ip \
         FROM resolutions WHERE 1=1",
    );
    let mut args: Vec<Param> = Vec::new();
    if let Some(v) = f.from { sql.push_str(" AND ts >= ?"); args.push(Param::I(v)); }
    if let Some(v) = f.to   { sql.push_str(" AND ts <= ?"); args.push(Param::I(v)); }
    if let Some(d) = f.domain.as_deref().filter(|s| !s.is_empty()) {
        sql.push_str(" AND domain LIKE ? ESCAPE '\\' COLLATE NOCASE");
        args.push(Param::S(format!("%{}%", escape_like(d))));
    }
    if let Some(ip) = f.ip.as_deref().filter(|s| !s.is_empty()) {
        sql.push_str(" AND ip LIKE ? ESCAPE '\\'");
        args.push(Param::S(format!("%{}%", escape_like(ip))));
    }
    if let Some(p) = f.pid {
        sql.push_str(" AND pid = ?");
        args.push(Param::I(p));
    }
    if let Some(p) = f.process.as_deref().filter(|s| !s.is_empty()) {
        sql.push_str(" AND process_name LIKE ? ESCAPE '\\' COLLATE NOCASE");
        args.push(Param::S(format!("%{}%", escape_like(p))));
    }
    sql.push_str(" ORDER BY ts DESC LIMIT ?");
    let limit = f.limit.unwrap_or(500).clamp(1, 50_000);
    args.push(Param::I(limit));

    let mut stmt = db.prepare(&sql)?;
    for (i, a) in args.iter().enumerate() {
        let idx = (i + 1) as i32;
        match a {
            Param::I(v) => stmt.bind_int64(idx, *v)?,
            Param::S(s) => stmt.bind_text(idx, s)?,
        }
    }
    let mut out = Vec::new();
    while stmt.step()? {
        out.push(json!({
            "id": stmt.col_int64(0),
            "ts": stmt.col_int64(1),
            "pid": stmt.col_int64(2),
            "process_name": stmt.col_text(3),
            "command_line": stmt.col_text(4),
            "domain": stmt.col_text(5),
            "qtype": stmt.col_int64(6),
            "status": stmt.col_int64(7),
            "ip": stmt.col_text(8),
        }));
    }
    Ok(out)
}

enum Param { I(i64), S(String) }

// ---------------------------------------------------------------------------
// Connections
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default, Clone)]
pub struct ConnectionFilter {
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub family: Option<i64>,
    pub limit: Option<i64>,
    pub annotate: Option<String>, // "domain" enables DNS-correlation column
}

async fn api_connections(
    State(s): State<AppState>,
    Query(f): Query<ConnectionFilter>,
) -> Result<Json<Value>, AppError> {
    let res = run_blocking(s.db.clone(), move |db| query_connections(db, &f)).await?;
    Ok(Json(json!({ "connections": res })))
}

fn query_connections(db: &Db, f: &ConnectionFilter) -> Result<Vec<Value>, SqliteError> {
    let annotate = matches!(f.annotate.as_deref(), Some("domain"));
    let mut sql = String::from(
        "SELECT c.id, c.ts, c.pid, c.process_name, c.command_line, c.family, \
                c.src_ip, c.src_port, c.dst_ip, c.dst_port",
    );
    if annotate {
        // Most-recent same-pid resolution for the same IP within 5 min before the connect.
        sql.push_str(
            ", (SELECT r.domain FROM resolutions r \
               WHERE r.pid = c.pid AND r.ip = c.dst_ip AND r.ts <= c.ts AND r.ts > c.ts - 300000 \
               ORDER BY r.ts DESC LIMIT 1) AS domain",
        );
    }
    sql.push_str(" FROM connections c WHERE 1=1");
    let mut args: Vec<Param> = Vec::new();
    if let Some(v) = f.from { sql.push_str(" AND c.ts >= ?"); args.push(Param::I(v)); }
    if let Some(v) = f.to   { sql.push_str(" AND c.ts <= ?"); args.push(Param::I(v)); }
    if let Some(p) = f.pid  { sql.push_str(" AND c.pid = ?"); args.push(Param::I(p)); }
    if let Some(p) = f.process.as_deref().filter(|s| !s.is_empty()) {
        sql.push_str(" AND c.process_name LIKE ? ESCAPE '\\' COLLATE NOCASE");
        args.push(Param::S(format!("%{}%", escape_like(p))));
    }
    if let Some(d) = f.dst_ip.as_deref().filter(|s| !s.is_empty()) {
        sql.push_str(" AND c.dst_ip LIKE ? ESCAPE '\\'");
        args.push(Param::S(format!("%{}%", escape_like(d))));
    }
    if let Some(p) = f.dst_port { sql.push_str(" AND c.dst_port = ?"); args.push(Param::I(p)); }
    if let Some(fam) = f.family { sql.push_str(" AND c.family = ?"); args.push(Param::I(fam)); }
    sql.push_str(" ORDER BY c.ts DESC LIMIT ?");
    let limit = f.limit.unwrap_or(500).clamp(1, 50_000);
    args.push(Param::I(limit));

    let mut stmt = db.prepare(&sql)?;
    for (i, a) in args.iter().enumerate() {
        let idx = (i + 1) as i32;
        match a {
            Param::I(v) => stmt.bind_int64(idx, *v)?,
            Param::S(s) => stmt.bind_text(idx, s)?,
        }
    }
    let mut out = Vec::new();
    while stmt.step()? {
        let mut row = json!({
            "id": stmt.col_int64(0),
            "ts": stmt.col_int64(1),
            "pid": stmt.col_int64(2),
            "process_name": stmt.col_text(3),
            "command_line": stmt.col_text(4),
            "family": stmt.col_int64(5),
            "src_ip": stmt.col_text(6),
            "src_port": stmt.col_int64(7),
            "dst_ip": stmt.col_text(8),
            "dst_port": stmt.col_int64(9),
        });
        if annotate {
            row["domain"] = json!(stmt.col_text(10));
        }
        out.push(row);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Prune
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct PruneParams {
    pub table: Option<String>,             // "connections" | "resolutions" | "all"
    pub older_than_seconds: Option<i64>,   // omit/0 → delete all rows in scope
}

async fn api_prune(
    State(s): State<AppState>,
    Query(p): Query<PruneParams>,
) -> Result<Json<Value>, AppError> {
    let scope = p.table.unwrap_or_else(|| String::from("all"));
    let cutoff = p.older_than_seconds.map(|secs| {
        if secs <= 0 {
            i64::MAX // delete everything
        } else {
            crate::util::now_ms() - secs * 1000
        }
    });
    let report = run_blocking(s.db.clone(), move |db| {
        let mut deleted_conn: usize = 0;
        let mut deleted_res: usize = 0;
        if scope == "connections" || scope == "all" {
            deleted_conn = prune_one(db, "connections", cutoff)?;
        }
        if scope == "resolutions" || scope == "all" {
            deleted_res = prune_one(db, "resolutions", cutoff)?;
        }
        // Reclaim WAL space.
        let _ = db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok::<_, SqliteError>(json!({
            "deleted_connections": deleted_conn,
            "deleted_resolutions": deleted_res,
        }))
    })
    .await?;
    Ok(Json(report))
}

fn prune_one(db: &Db, table: &str, cutoff_ms: Option<i64>) -> Result<usize, SqliteError> {
    let n = match cutoff_ms {
        Some(cut) if cut != i64::MAX => {
            let mut stmt = db.prepare(&format!("DELETE FROM {table} WHERE ts < ?"))?;
            stmt.bind_int64(1, cut)?;
            stmt.execute()?
        }
        _ => {
            // delete everything
            let stmt = db.prepare(&format!("DELETE FROM {table}"))?;
            stmt.execute()?
        }
    };
    Ok(n)
}

/// Called by the auto-prune background task in main.rs.
pub fn auto_prune(db: &Db, conn_keep_ms: i64, res_keep_ms: i64) {
    let now = crate::util::now_ms();
    let _ = prune_one(db, "connections", Some(now - conn_keep_ms));
    let _ = prune_one(db, "resolutions", Some(now - res_keep_ms));
    let _ = db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
}

// ---------------------------------------------------------------------------
// spawn_blocking helper + error type
// ---------------------------------------------------------------------------

async fn run_blocking<F, T>(db: Arc<Db>, f: F) -> Result<T, AppError>
where
    F: FnOnce(&Db) -> Result<T, SqliteError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || f(&db))
        .await
        .map_err(|e| AppError::internal(format!("blocking task join error: {e}")))?
        .map_err(AppError::from)
}

#[derive(Debug, Serialize)]
pub struct AppError {
    pub status: u16,
    pub error: String,
}

impl AppError {
    fn internal(msg: impl Into<String>) -> Self {
        Self { status: 500, error: msg.into() }
    }
}
impl From<SqliteError> for AppError {
    fn from(e: SqliteError) -> Self { Self::internal(e.to_string()) }
}
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let code = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (code, Json(json!({ "error": self.error }))).into_response()
    }
}
