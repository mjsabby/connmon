// src/etw.rs
//
// One real-time ETW system-logger session combining:
//   * Kernel MOF events via EnableFlags (only possible when the session is
//     created with EVENT_TRACE_SYSTEM_LOGGER_MODE - Windows 8+):
//        - Process events (Provider {3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c}):
//             opcodes 1=Start, 2=End, 3=DCStart (rundown), 4=DCEnd
//             payload includes ProcessId, ImageFileName (ANSI), CommandLine (UTF-16)
//        - TcpIp events (Provider {9a280ac0-c8e0-11d1-84e2-00c04fb998a2}):
//             opcodes 12=Connect (IPv4) and 28=ConnectIPV6
//   * Microsoft-Windows-DNS-Client manifest provider (event 3008).
//
// Wnode.ClientContext = 2 (SystemTime), so EventHeader.TimeStamp is a Windows
// FILETIME we convert directly to unix-epoch ms.
//
// FFI is via `windows-sys` (raw u32/struct types, no newtype wrappers).

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::mem::{size_of, MaybeUninit};
use std::ptr;
use std::sync::Arc;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_PROPERTY_INFO, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
    EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    PROPERTY_DATA_DESCRIPTOR, TRACE_EVENT_INFO, WNODE_FLAG_TRACED_GUID,
};

use crate::processes::ProcessTable;
use crate::util::filetime_to_ms;
use sqlite_mini::Db;

const SESSION_NAME_W: &[u16] = &[
    b'C' as u16, b'o' as u16, b'n' as u16, b'n' as u16, b'm' as u16, b'o' as u16,
    b'n' as u16, b'S' as u16, b'e' as u16, b's' as u16, b's' as u16, b'i' as u16,
    b'o' as u16, b'n' as u16, 0,
];

// Provider GUIDs.
const DNS_CLIENT_GUID: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
const PROCESS_MOF_GUID: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
const TCPIP_MOF_GUID: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);

// Our own Wnode.Guid for the private system-logger session - any unique GUID.
const SESSION_GUID: GUID = GUID::from_u128(0xdeadbeef_4242_4242_4242_d0a5c0e0d4e7);

// MOF opcodes.
const OPCODE_PROC_START: u8 = 1;
const OPCODE_PROC_END: u8 = 2;
const OPCODE_PROC_DCSTART: u8 = 3;
const OPCODE_PROC_DCEND: u8 = 4;
const OPCODE_TCPIP_CONNECT_V4: u8 = 12;
const OPCODE_TCPIP_CONNECT_V6: u8 = 28;

// DNS-Client manifest event id.
const EVENT_DNS_QUERY_COMPLETED: u16 = 3008;

// Session flags.
const EVENT_TRACE_SYSTEM_LOGGER_MODE: u32 = 0x0200_0000;
const EVENT_TRACE_FLAG_PROCESS: u32 = 0x0000_0001;
const EVENT_TRACE_FLAG_NETWORK_TCPIP: u32 = 0x0001_0000;

const TRACE_LEVEL_INFORMATION: u8 = 4;

// TDH InType values (subset we care about).
const TDH_INTYPE_UNICODESTRING: u16 = 1;
const TDH_INTYPE_ANSISTRING: u16 = 2;
const TDH_INTYPE_COUNTEDSTRING: u16 = 300;
const TDH_INTYPE_COUNTEDANSISTRING: u16 = 301;

// EVENT_TRACE_PROPERTIES + LoggerName buffer.
#[repr(C)]
struct SessionProps {
    base: EVENT_TRACE_PROPERTIES,
    logger_name: [u16; 64],
}

pub struct EtwSession {
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    _ctx: *mut Context,
}

unsafe impl Send for EtwSession {}
unsafe impl Sync for EtwSession {}

struct Context {
    db: Arc<Db>,
    procs: Arc<ProcessTable>,
    insert_dns_sql: &'static str,
    insert_conn_sql: &'static str,
}

unsafe impl Send for Context {}
unsafe impl Sync for Context {}

pub fn start(db: Arc<Db>, procs: Arc<ProcessTable>) -> Result<EtwSession, String> {
    // 1. Stop any prior session of the same name.
    let _ = stop_existing_session();

    // 2. Build EVENT_TRACE_PROPERTIES for a private system-logger session.
    let buf_size = size_of::<SessionProps>() as u32;
    let mut props_box: Box<SessionProps> = unsafe { Box::new(MaybeUninit::zeroed().assume_init()) };
    let p = props_box.as_mut() as *mut SessionProps;
    unsafe {
        (*p).base.Wnode.BufferSize = buf_size;
        (*p).base.Wnode.Guid = SESSION_GUID;
        (*p).base.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*p).base.Wnode.ClientContext = 2; // 2 = SystemTime (FILETIME) timestamps
        (*p).base.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        (*p).base.EnableFlags = EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_NETWORK_TCPIP;
        (*p).base.BufferSize = 256; // KB per buffer
        (*p).base.MinimumBuffers = 8;
        (*p).base.MaximumBuffers = 64;
        (*p).base.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (*p).base.LogFileNameOffset = 0;
    }

    let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };
    let status = unsafe {
        StartTraceW(&mut session_handle, SESSION_NAME_W.as_ptr(), &mut (*p).base)
    };
    if status != ERROR_SUCCESS {
        if status == ERROR_ALREADY_EXISTS {
            return Err(format!(
                "ETW session already exists; failed to clean it up. Try: logman stop ConnmonSession -ets"
            ));
        }
        return Err(format!(
            "StartTraceW failed: {} ({})",
            status,
            describe_status(status)
        ));
    }

    // 3. Enable DNS-Client manifest provider on the same session.
    if let Err(e) = enable_provider(session_handle, &DNS_CLIENT_GUID, 0) {
        unsafe {
            ControlTraceW(
                session_handle,
                ptr::null(),
                &mut (*p).base,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
        return Err(e);
    }

    // 4. Build context and OpenTrace.
    let ctx = Box::into_raw(Box::new(Context {
        db,
        procs,
        insert_dns_sql:
            "INSERT INTO resolutions \
             (ts, pid, process_name, command_line, domain, qtype, status, ip) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        insert_conn_sql:
            "INSERT INTO connections \
             (ts, pid, process_name, command_line, family, src_ip, src_port, dst_ip, dst_port) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    }));

    let mut log: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
    log.LoggerName = SESSION_NAME_W.as_ptr() as *mut u16;
    log.Anonymous1 = EVENT_TRACE_LOGFILEW_0 {
        ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
    };
    log.Anonymous2 = EVENT_TRACE_LOGFILEW_1 {
        EventRecordCallback: Some(event_callback),
    };
    log.Context = ctx as *mut c_void;

    let trace_handle = unsafe { OpenTraceW(&mut log) };
    if trace_handle.Value == u64::MAX {
        unsafe {
            ControlTraceW(
                session_handle,
                ptr::null(),
                &mut (*p).base,
                EVENT_TRACE_CONTROL_STOP,
            );
            drop(Box::from_raw(ctx));
        }
        return Err(format!("OpenTraceW failed: {}", unsafe { GetLastError() }));
    }

    drop(props_box);
    Ok(EtwSession { session_handle, trace_handle, _ctx: ctx })
}

pub fn run(session: &EtwSession) {
    let handles = [session.trace_handle];
    unsafe {
        let _ = ProcessTrace(handles.as_ptr(), handles.len() as u32, ptr::null(), ptr::null());
    }
}

impl EtwSession {
    pub fn stop(self) {
        unsafe {
            CloseTrace(self.trace_handle);
            let mut props_box: Box<SessionProps> =
                Box::new(MaybeUninit::zeroed().assume_init());
            (*props_box).base.Wnode.BufferSize = size_of::<SessionProps>() as u32;
            (*props_box).base.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
            ControlTraceW(
                self.session_handle,
                ptr::null(),
                &mut (*props_box).base,
                EVENT_TRACE_CONTROL_STOP,
            );
            if !self._ctx.is_null() {
                drop(Box::from_raw(self._ctx));
            }
        }
    }
}

fn enable_provider(session: CONTROLTRACE_HANDLE, provider: &GUID, match_any_keyword: u64) -> Result<(), String> {
    let status = unsafe {
        EnableTraceEx2(
            session,
            provider,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION,
            match_any_keyword,
            0,
            0,
            ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!(
            "EnableTraceEx2 for {} failed: {} ({})",
            guid_str(provider), status, describe_status(status)
        ));
    }
    Ok(())
}

fn stop_existing_session() -> Result<(), ()> {
    unsafe {
        let mut props_box: Box<SessionProps> = Box::new(MaybeUninit::zeroed().assume_init());
        (*props_box).base.Wnode.BufferSize = size_of::<SessionProps>() as u32;
        (*props_box).base.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        let status = ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            SESSION_NAME_W.as_ptr(),
            &mut (*props_box).base,
            EVENT_TRACE_CONTROL_STOP,
        );
        if status == ERROR_SUCCESS { Ok(()) } else { Err(()) }
    }
}

fn describe_status(code: u32) -> &'static str {
    match code {
        5 => "ERROR_ACCESS_DENIED (run as Administrator)",
        87 => "ERROR_INVALID_PARAMETER",
        183 => "ERROR_ALREADY_EXISTS",
        2 => "ERROR_FILE_NOT_FOUND",
        1450 => "ERROR_NO_SYSTEM_RESOURCES (too many system loggers, max 8)",
        _ => "(see Win32 error code)",
    }
}

// ---------------------------------------------------------------------------
// Event dispatch - early opcode filter BEFORE any TDH parsing.
// ---------------------------------------------------------------------------

unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
    // The two raw-pointer derefs below are the only intrinsically-unsafe
    // operations in this function; everything from here on uses safe
    // references and calls only safe `fn`s.
    if record.is_null() { return; }
    let er: &EVENT_RECORD = unsafe { &*record };
    let ctx_ptr = er.UserContext as *const Context;
    if ctx_ptr.is_null() { return; }
    let ctx: &Context = unsafe { &*ctx_ptr };

    let provider = er.EventHeader.ProviderId;
    let opcode = er.EventHeader.EventDescriptor.Opcode;
    let event_id = er.EventHeader.EventDescriptor.Id;
    let ts_ms = filetime_to_ms(er.EventHeader.TimeStamp as u64);

    if guid_eq(&provider, &TCPIP_MOF_GUID) {
        // FAST PATH: drop everything except connect events before doing any work.
        match opcode {
            OPCODE_TCPIP_CONNECT_V4 => handle_tcpip_connect(er, ctx, 4, ts_ms),
            OPCODE_TCPIP_CONNECT_V6 => handle_tcpip_connect(er, ctx, 6, ts_ms),
            _ => {}
        }
    } else if guid_eq(&provider, &PROCESS_MOF_GUID) {
        match opcode {
            OPCODE_PROC_START | OPCODE_PROC_DCSTART => handle_process_start(er, ctx, ts_ms),
            OPCODE_PROC_END | OPCODE_PROC_DCEND => handle_process_stop(er, ctx, ts_ms),
            _ => {}
        }
    } else if guid_eq(&provider, &DNS_CLIENT_GUID) {
        if event_id == EVENT_DNS_QUERY_COMPLETED {
            handle_dns_query_completed(er, ctx, ts_ms);
        }
    }
}

// windows-sys's GUID does not implement PartialEq, so compare by raw fields.
#[inline]
fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

// windows-sys's GUID also lacks Debug; render it ourselves for error messages.
fn guid_str(g: &GUID) -> String {
    let d4 = g.data4;
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1, g.data2, g.data3,
        d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7],
    )
}

// ---------------------------------------------------------------------------
// DNS-Client event 3008 - query completed.
// ---------------------------------------------------------------------------

fn handle_dns_query_completed(record: &EVENT_RECORD, ctx: &Context, ts_ms: i64) {
    let pid = record.EventHeader.ProcessId;

    let info = match TdhEventInfo::load(record) {
        Some(i) => i,
        None => return,
    };

    let mut query_name: Option<String> = None;
    let mut query_results: Option<String> = None;
    let mut qtype: Option<u32> = None;
    let mut qstatus: Option<u32> = None;

    for i in 0..info.property_count() {
        let prop = info.property(i);
        let name = info.property_name(prop);
        match name.as_str() {
            "QueryName" => query_name = info.read_string(record, prop),
            "QueryResults" => query_results = info.read_string(record, prop),
            "QueryType" => qtype = info.read_u32(record, prop),
            "QueryStatus" => qstatus = info.read_u32(record, prop),
            _ => {}
        }
    }

    let domain = match query_name.as_deref() {
        Some(s) if !s.is_empty() => s.trim_end_matches('.').to_string(),
        _ => return,
    };

    let proc_info = if pid != 0 && pid != u32::MAX {
        // Race-safe: if we don't know this PID yet, the row is written with
        // NULL process_name/command_line. backfill_recent_unknowns will UPDATE
        // it as soon as ProcessStart/DCStart arrives.
        ctx.procs.lookup(pid)
    } else { None };
    let proc_name = proc_info.as_ref().map(|p| p.name.clone());
    let proc_cmd = proc_info.as_ref().and_then(|p| p.command_line.clone());

    let ips = parse_results(query_results.as_deref().unwrap_or(""));
    let qt = qtype.map(|v| v as i32);
    let qs = qstatus.map(|v| v as i32);

    let insert_one = |ip: Option<&str>| {
        if let Ok(mut stmt) = ctx.db.prepare(ctx.insert_dns_sql) {
            let _ = stmt.bind_int64(1, ts_ms);
            let _ = if pid != 0 && pid != u32::MAX {
                stmt.bind_int64(2, pid as i64)
            } else {
                stmt.bind_null(2)
            };
            let _ = stmt.bind_text_opt(3, proc_name.as_deref());
            let _ = stmt.bind_text_opt(4, proc_cmd.as_deref());
            let _ = stmt.bind_text(5, &domain);
            let _ = match qt { Some(v) => stmt.bind_int(6, v), None => stmt.bind_null(6) };
            let _ = match qs { Some(v) => stmt.bind_int(7, v), None => stmt.bind_null(7) };
            let _ = stmt.bind_text_opt(8, ip);
            let _ = stmt.execute();
        }
    };

    if ips.is_empty() {
        insert_one(None);
    } else {
        for ip in &ips {
            insert_one(Some(ip));
        }
    }
}

// QueryResults from DNS-Client is a ';'-delimited list. IPv4 addresses come
// as IPv4-mapped IPv6 ("::ffff:1.2.3.4") which we strip so they match the raw
// IPv4 form we get from TcpIp Connect events for DNS-vs-connection joins.
fn parse_results(s: &str) -> Vec<String> {
    s.split(';')
        .map(|t| t.trim())
        .filter(|t| !t.is_empty() && !t.starts_with("type:") && !t.contains(' '))
        .map(canonicalize_ip)
        .collect()
}

fn canonicalize_ip(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("::ffff:") {
        if rest.contains('.') { return rest.to_string(); }
    }
    if let Some(rest) = s.strip_prefix("::FFFF:") {
        if rest.contains('.') { return rest.to_string(); }
    }
    s.to_string()
}

// ---------------------------------------------------------------------------
// Process MOF events - Start, End, DCStart, DCEnd.
// ---------------------------------------------------------------------------

fn handle_process_start(record: &EVENT_RECORD, ctx: &Context, ts_ms: i64) {
    let info = match TdhEventInfo::load(record) {
        Some(i) => i,
        None => return,
    };
    let mut pid: Option<u32> = None;
    let mut image: Option<String> = None;
    let mut cmdline: Option<String> = None;
    for i in 0..info.property_count() {
        let prop = info.property(i);
        let name = info.property_name(prop);
        match name.as_str() {
            "ProcessId" | "ProcessID" => pid = info.read_u32(record, prop),
            "ImageFileName" => image = info.read_string(record, prop),
            "CommandLine" => cmdline = info.read_string(record, prop),
            _ => {}
        }
    }
    if let Some(pid) = pid {
        let name = image.as_deref().map(extract_basename);
        ctx.procs.observe_start_full(pid, name.clone(), cmdline.clone(), ts_ms);
        // Backfill any rows we already wrote for this PID in the last 30s
        // where the process info was unknown (DNS/TCP event raced ahead of
        // ProcessStart/DCStart). The 30s window keeps us safe from PID reuse.
        backfill_recent_unknowns(ctx, pid, name.as_deref(), cmdline.as_deref(), ts_ms);
    }
}

fn handle_process_stop(record: &EVENT_RECORD, ctx: &Context, ts_ms: i64) {
    let info = match TdhEventInfo::load(record) {
        Some(i) => i,
        None => return,
    };
    let mut pid: Option<u32> = None;
    for i in 0..info.property_count() {
        let prop = info.property(i);
        let name = info.property_name(prop);
        if name == "ProcessId" || name == "ProcessID" {
            pid = info.read_u32(record, prop);
            break;
        }
    }
    if let Some(pid) = pid {
        ctx.procs.observe_stop(pid, ts_ms);
    }
}

fn backfill_recent_unknowns(
    ctx: &Context,
    pid: u32,
    name: Option<&str>,
    cmd: Option<&str>,
    ts_ms: i64,
) {
    if name.is_none() && cmd.is_none() {
        return;
    }
    let cutoff = ts_ms.saturating_sub(30_000);
    for table in ["resolutions", "connections"] {
        let sql = format!(
            "UPDATE {table} \
             SET process_name = COALESCE(?1, process_name), \
                 command_line = COALESCE(?2, command_line) \
             WHERE pid = ?3 AND ts >= ?4 \
               AND (process_name IS NULL OR process_name = '(unknown)' \
                    OR command_line IS NULL)"
        );
        if let Ok(mut stmt) = ctx.db.prepare(&sql) {
            let _ = stmt.bind_text_opt(1, name);
            let _ = stmt.bind_text_opt(2, cmd);
            let _ = stmt.bind_int64(3, pid as i64);
            let _ = stmt.bind_int64(4, cutoff);
            let _ = stmt.execute();
        }
    }
}

fn extract_basename(s: &str) -> String {
    let s = s.trim_end_matches('\0');
    let p = std::path::Path::new(s);
    p.file_name().map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| s.to_string())
}

// ---------------------------------------------------------------------------
// TcpIp Connect / ConnectIPV6.
// ---------------------------------------------------------------------------

fn handle_tcpip_connect(record: &EVENT_RECORD, ctx: &Context, family: u8, ts_ms: i64) {
    let info = match TdhEventInfo::load(record) {
        Some(i) => i,
        None => return,
    };
    let mut pid: Option<u32> = None;
    let mut daddr: Option<Vec<u8>> = None;
    let mut saddr: Option<Vec<u8>> = None;
    let mut dport: Option<u16> = None;
    let mut sport: Option<u16> = None;

    for i in 0..info.property_count() {
        let prop = info.property(i);
        let name = info.property_name(prop);
        match name.as_str() {
            "PID" | "ProcessId" => pid = info.read_u32(record, prop),
            "daddr" => daddr = info.read_bytes(record, prop),
            "saddr" => saddr = info.read_bytes(record, prop),
            "dport" => dport = info.read_be_u16(record, prop),
            "sport" => sport = info.read_be_u16(record, prop),
            _ => {}
        }
    }

    let pid = pid.unwrap_or(0);
    let dst_ip = daddr.as_deref().and_then(|b| format_ip(b, family));
    let src_ip = saddr.as_deref().and_then(|b| format_ip(b, family));

    let dst_ip = match dst_ip { Some(s) => s, None => return };
    let dport_val = dport.unwrap_or(0) as i32;

    let proc_info = if pid != 0 && pid != u32::MAX {
        ctx.procs.lookup(pid)
    } else { None };
    let proc_name = proc_info.as_ref().map(|p| p.name.clone());
    let proc_cmd = proc_info.as_ref().and_then(|p| p.command_line.clone());

    if let Ok(mut stmt) = ctx.db.prepare(ctx.insert_conn_sql) {
        let _ = stmt.bind_int64(1, ts_ms);
        let _ = if pid != 0 && pid != u32::MAX {
            stmt.bind_int64(2, pid as i64)
        } else {
            stmt.bind_null(2)
        };
        let _ = stmt.bind_text_opt(3, proc_name.as_deref());
        let _ = stmt.bind_text_opt(4, proc_cmd.as_deref());
        let _ = stmt.bind_int(5, family as i32);
        let _ = stmt.bind_text_opt(6, src_ip.as_deref());
        let _ = match sport { Some(v) => stmt.bind_int(7, v as i32), None => stmt.bind_null(7) };
        let _ = stmt.bind_text(8, &dst_ip);
        let _ = stmt.bind_int(9, dport_val);
        let _ = stmt.execute();
    }
}

fn format_ip(bytes: &[u8], family: u8) -> Option<String> {
    match family {
        4 => {
            if bytes.len() < 4 { return None; }
            Some(format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]))
        }
        6 => {
            if bytes.len() < 16 { return None; }
            let addr = std::net::Ipv6Addr::new(
                u16::from_be_bytes([bytes[0],  bytes[1]]),
                u16::from_be_bytes([bytes[2],  bytes[3]]),
                u16::from_be_bytes([bytes[4],  bytes[5]]),
                u16::from_be_bytes([bytes[6],  bytes[7]]),
                u16::from_be_bytes([bytes[8],  bytes[9]]),
                u16::from_be_bytes([bytes[10], bytes[11]]),
                u16::from_be_bytes([bytes[12], bytes[13]]),
                u16::from_be_bytes([bytes[14], bytes[15]]),
            );
            Some(addr.to_string())
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// TDH helpers - load TRACE_EVENT_INFO and read properties by name.
// ---------------------------------------------------------------------------

struct TdhEventInfo {
    buf: Vec<u8>,
}

impl TdhEventInfo {
    fn load(record: &EVENT_RECORD) -> Option<Self> {
        let mut size: u32 = 0;
        // Probe call - returns ERROR_INSUFFICIENT_BUFFER (122).
        unsafe {
            let _ = TdhGetEventInformation(
                record,
                0, ptr::null(),
                ptr::null_mut(),
                &mut size,
            );
        }
        if size == 0 { return None; }
        let mut buf = vec![0u8; size as usize];
        let status = unsafe {
            TdhGetEventInformation(
                record,
                0, ptr::null(),
                buf.as_mut_ptr() as *mut TRACE_EVENT_INFO,
                &mut size,
            )
        };
        if status != 0 { return None; }
        Some(Self { buf })
    }

    fn info(&self) -> *const TRACE_EVENT_INFO { self.buf.as_ptr() as *const TRACE_EVENT_INFO }
    fn property_count(&self) -> u32 { unsafe { (*self.info()).PropertyCount } }

    fn property(&self, idx: u32) -> &EVENT_PROPERTY_INFO {
        unsafe {
            let arr = (*self.info()).EventPropertyInfoArray.as_ptr();
            &*arr.add(idx as usize)
        }
    }

    fn property_name(&self, prop: &EVENT_PROPERTY_INFO) -> String {
        unsafe {
            let base = self.buf.as_ptr();
            let name_ptr = base.add(prop.NameOffset as usize) as *const u16;
            let mut len = 0;
            while *name_ptr.add(len) != 0 { len += 1; }
            let slice = std::slice::from_raw_parts(name_ptr, len);
            String::from_utf16_lossy(slice)
        }
    }

    fn in_type(&self, prop: &EVENT_PROPERTY_INFO) -> u16 {
        unsafe { prop.Anonymous1.nonStructType.InType }
    }

    fn pdd_for(&self, prop: &EVENT_PROPERTY_INFO) -> PROPERTY_DATA_DESCRIPTOR {
        let base = self.buf.as_ptr();
        let name_ptr = unsafe { base.add(prop.NameOffset as usize) as *const u16 };
        PROPERTY_DATA_DESCRIPTOR {
            PropertyName: name_ptr as u64,
            ArrayIndex: 0,
            Reserved: 0,
        }
    }

    /// Read a string property. Decodes per InType: UTF-16 for UNICODESTRING /
    /// COUNTEDSTRING, ANSI (lossy UTF-8) for ANSISTRING / COUNTEDANSISTRING.
    fn read_string(
        &self,
        record: &EVENT_RECORD,
        prop: &EVENT_PROPERTY_INFO,
    ) -> Option<String> {
        let pdd = self.pdd_for(prop);
        let mut size: u32 = 0;
        let status = unsafe { TdhGetPropertySize(record, 0, ptr::null(), 1, &pdd, &mut size) };
        if status != 0 || size == 0 { return None; }
        let mut buf = vec![0u8; size as usize];
        let pdd = self.pdd_for(prop);
        let status = unsafe {
            TdhGetProperty(
                record, 0, ptr::null(),
                1, &pdd,
                buf.len() as u32, buf.as_mut_ptr(),
            )
        };
        if status != 0 { return None; }

        let in_type = self.in_type(prop);
        let s = match in_type {
            TDH_INTYPE_UNICODESTRING | TDH_INTYPE_COUNTEDSTRING => {
                let count = buf.len() / 2;
                let wide = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u16, count) };
                let trimmed: Vec<u16> = wide.iter().take_while(|&&c| c != 0).copied().collect();
                String::from_utf16_lossy(&trimmed)
            }
            TDH_INTYPE_ANSISTRING | TDH_INTYPE_COUNTEDANSISTRING => {
                let trimmed: &[u8] = match buf.iter().position(|&b| b == 0) {
                    Some(n) => &buf[..n],
                    None => &buf[..],
                };
                String::from_utf8_lossy(trimmed).into_owned()
            }
            _ => return None,
        };
        if s.is_empty() { Some(String::new()) } else { Some(s) }
    }

    fn read_u32(
        &self,
        record: &EVENT_RECORD,
        prop: &EVENT_PROPERTY_INFO,
    ) -> Option<u32> {
        let pdd = self.pdd_for(prop);
        let mut tmp = [0u8; 4];
        let status = unsafe {
            TdhGetProperty(
                record, 0, ptr::null(),
                1, &pdd,
                tmp.len() as u32, tmp.as_mut_ptr(),
            )
        };
        if status != 0 { return None; }
        Some(u32::from_le_bytes(tmp))
    }

    /// Read a u16 property whose raw bytes are in network (big-endian) byte
    /// order, e.g. TcpIp ports.
    fn read_be_u16(
        &self,
        record: &EVENT_RECORD,
        prop: &EVENT_PROPERTY_INFO,
    ) -> Option<u16> {
        let pdd = self.pdd_for(prop);
        let mut tmp = [0u8; 2];
        let status = unsafe {
            TdhGetProperty(
                record, 0, ptr::null(),
                1, &pdd,
                tmp.len() as u32, tmp.as_mut_ptr(),
            )
        };
        if status != 0 { return None; }
        Some(u16::from_be_bytes(tmp))
    }

    /// Read a property's raw bytes (for IP addresses).
    fn read_bytes(
        &self,
        record: &EVENT_RECORD,
        prop: &EVENT_PROPERTY_INFO,
    ) -> Option<Vec<u8>> {
        let pdd = self.pdd_for(prop);
        let mut size: u32 = 0;
        let status = unsafe { TdhGetPropertySize(record, 0, ptr::null(), 1, &pdd, &mut size) };
        if status != 0 || size == 0 { return None; }
        let mut buf = vec![0u8; size as usize];
        let pdd = self.pdd_for(prop);
        let status = unsafe {
            TdhGetProperty(
                record, 0, ptr::null(),
                1, &pdd,
                buf.len() as u32, buf.as_mut_ptr(),
            )
        };
        if status != 0 { return None; }
        Some(buf)
    }
}
