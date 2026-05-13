// src/processes.rs
//
// In-memory pid -> ProcInfo map, populated entirely from ETW MOF Process
// events:
//   * Opcode 1 (Start)   - new process
//   * Opcode 3 (DCStart) - rundown for processes alive at session start
//   * Opcode 2 (End)     - process exit (we keep the entry, just stamp stop_ts)
//   * Opcode 4 (DCEnd)   - rundown end on session stop
//
// The MOF payload carries both ImageFileName AND CommandLine, so there is no
// need for OpenProcess / NtQueryInformationProcess. When a DNS or TCP event
// arrives for a PID we haven't seen yet (race), the inserted DB row simply
// has NULL process_name/command_line; ProcessStart/DCStart will arrive shortly
// after and `etw::backfill_recent_unknowns` will UPDATE the row in place.

use std::collections::HashMap;
use std::sync::RwLock;

#[derive(Clone, Debug)]
#[allow(dead_code)] // pid + start_ts_ms are kept for diagnostics / future endpoints
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub command_line: Option<String>,
    pub start_ts_ms: i64,
    pub stop_ts_ms: Option<i64>,
}

pub struct ProcessTable {
    inner: RwLock<HashMap<u32, ProcInfo>>,
}

impl ProcessTable {
    pub fn new() -> Self {
        Self { inner: RwLock::new(HashMap::new()) }
    }

    /// Called from ETW MOF Process events 1 (Start) and 3 (DCStart).
    /// MOF payload provides both name and command_line directly.
    pub fn observe_start_full(
        &self,
        pid: u32,
        name: Option<String>,
        command_line: Option<String>,
        ts_ms: i64,
    ) {
        let info = ProcInfo {
            pid,
            name: name.unwrap_or_else(|| String::from("(unknown)")),
            command_line: command_line.filter(|s| !s.is_empty()),
            start_ts_ms: ts_ms,
            stop_ts_ms: None,
        };
        self.inner.write().unwrap().insert(pid, info);
    }

    pub fn observe_stop(&self, pid: u32, stop_ts_ms: i64) {
        if let Some(p) = self.inner.write().unwrap().get_mut(&pid) {
            p.stop_ts_ms = Some(stop_ts_ms);
        }
    }

    /// Returns process info if we know about this PID. If not, returns None
    /// and the caller should bind NULL — backfill will fix the row when
    /// ProcessStart/DCStart eventually arrives.
    pub fn lookup(&self, pid: u32) -> Option<ProcInfo> {
        self.inner.read().unwrap().get(&pid).cloned()
    }
}
