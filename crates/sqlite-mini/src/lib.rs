// src/sqlite.rs
// Minimal hand-written FFI bindings to the statically-linked SQLite,
// plus a tiny safe wrapper sufficient for this app.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;
use std::sync::Mutex;

pub const SQLITE_OK: c_int = 0;
pub const SQLITE_ROW: c_int = 100;
pub const SQLITE_DONE: c_int = 101;

pub const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
pub const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
pub const SQLITE_OPEN_URI: c_int = 0x0000_0040;
pub const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;

pub const SQLITE_INTEGER: c_int = 1;
pub const SQLITE_FLOAT: c_int = 2;
pub const SQLITE_TEXT: c_int = 3;
pub const SQLITE_BLOB: c_int = 4;
pub const SQLITE_NULL: c_int = 5;

#[repr(C)]
pub struct sqlite3 {
    _private: [u8; 0],
}
#[repr(C)]
pub struct sqlite3_stmt {
    _private: [u8; 0],
}

pub type sqlite3_destructor_type = Option<extern "C" fn(*mut c_void)>;

// SQLITE_TRANSIENT == ((sqlite3_destructor_type)-1)
fn sqlite_transient() -> sqlite3_destructor_type {
    unsafe { std::mem::transmute::<isize, sqlite3_destructor_type>(-1_isize) }
}

#[link(name = "sqlite3", kind = "static")]
extern "C" {
    pub fn sqlite3_libversion() -> *const c_char;
    pub fn sqlite3_threadsafe() -> c_int;

    pub fn sqlite3_open_v2(
        filename: *const c_char,
        ppDb: *mut *mut sqlite3,
        flags: c_int,
        zVfs: *const c_char,
    ) -> c_int;
    pub fn sqlite3_close_v2(db: *mut sqlite3) -> c_int;
    pub fn sqlite3_errmsg(db: *mut sqlite3) -> *const c_char;
    pub fn sqlite3_busy_timeout(db: *mut sqlite3, ms: c_int) -> c_int;
    pub fn sqlite3_changes(db: *mut sqlite3) -> c_int;
    pub fn sqlite3_last_insert_rowid(db: *mut sqlite3) -> i64;

    pub fn sqlite3_exec(
        db: *mut sqlite3,
        sql: *const c_char,
        callback: Option<extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    pub fn sqlite3_free(p: *mut c_void);

    pub fn sqlite3_prepare_v2(
        db: *mut sqlite3,
        zSql: *const c_char,
        nByte: c_int,
        ppStmt: *mut *mut sqlite3_stmt,
        pzTail: *mut *const c_char,
    ) -> c_int;
    pub fn sqlite3_finalize(stmt: *mut sqlite3_stmt) -> c_int;
    pub fn sqlite3_reset(stmt: *mut sqlite3_stmt) -> c_int;
    pub fn sqlite3_clear_bindings(stmt: *mut sqlite3_stmt) -> c_int;
    pub fn sqlite3_step(stmt: *mut sqlite3_stmt) -> c_int;

    pub fn sqlite3_bind_int(stmt: *mut sqlite3_stmt, idx: c_int, val: c_int) -> c_int;
    pub fn sqlite3_bind_int64(stmt: *mut sqlite3_stmt, idx: c_int, val: i64) -> c_int;
    pub fn sqlite3_bind_null(stmt: *mut sqlite3_stmt, idx: c_int) -> c_int;
    pub fn sqlite3_bind_text(
        stmt: *mut sqlite3_stmt,
        idx: c_int,
        text: *const c_char,
        n: c_int,
        destructor: sqlite3_destructor_type,
    ) -> c_int;

    pub fn sqlite3_column_count(stmt: *mut sqlite3_stmt) -> c_int;
    pub fn sqlite3_column_type(stmt: *mut sqlite3_stmt, idx: c_int) -> c_int;
    pub fn sqlite3_column_int(stmt: *mut sqlite3_stmt, idx: c_int) -> c_int;
    pub fn sqlite3_column_int64(stmt: *mut sqlite3_stmt, idx: c_int) -> i64;
    pub fn sqlite3_column_text(stmt: *mut sqlite3_stmt, idx: c_int) -> *const u8;
    pub fn sqlite3_column_bytes(stmt: *mut sqlite3_stmt, idx: c_int) -> c_int;
    pub fn sqlite3_column_name(stmt: *mut sqlite3_stmt, idx: c_int) -> *const c_char;
}

// ---------------------------------------------------------------------------
// Safe wrappers
// ---------------------------------------------------------------------------

pub struct Db {
    raw: *mut sqlite3,
    lock: Mutex<()>,
}

unsafe impl Send for Db {}
unsafe impl Sync for Db {}

#[derive(Debug)]
pub struct SqliteError {
    pub code: c_int,
    pub message: String,
}

impl std::fmt::Display for SqliteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sqlite error {}: {}", self.code, self.message)
    }
}
impl std::error::Error for SqliteError {}

pub type Result<T> = std::result::Result<T, SqliteError>;

impl Db {
    pub fn open(path: &str) -> Result<Self> {
        let cpath = CString::new(path).unwrap();
        let mut raw: *mut sqlite3 = ptr::null_mut();
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
        let rc = unsafe { sqlite3_open_v2(cpath.as_ptr(), &mut raw, flags, ptr::null()) };
        if rc != SQLITE_OK {
            let msg = if raw.is_null() {
                format!("open failed (code {})", rc)
            } else {
                err_msg(raw)
            };
            unsafe { sqlite3_close_v2(raw) };
            return Err(SqliteError { code: rc, message: msg });
        }
        unsafe { sqlite3_busy_timeout(raw, 5_000) };
        Ok(Self { raw, lock: Mutex::new(()) })
    }

    pub fn version() -> String {
        unsafe {
            let p = sqlite3_libversion();
            if p.is_null() { return String::new(); }
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }

    pub fn exec(&self, sql: &str) -> Result<()> {
        let _g = self.lock.lock().unwrap();
        let csql = CString::new(sql).unwrap();
        let mut errmsg: *mut c_char = ptr::null_mut();
        let rc = unsafe {
            sqlite3_exec(self.raw, csql.as_ptr(), None, ptr::null_mut(), &mut errmsg)
        };
        if rc != SQLITE_OK {
            let m = if errmsg.is_null() {
                err_msg(self.raw)
            } else {
                let s = unsafe { CStr::from_ptr(errmsg) }.to_string_lossy().into_owned();
                unsafe { sqlite3_free(errmsg as *mut c_void) };
                s
            };
            return Err(SqliteError { code: rc, message: m });
        }
        Ok(())
    }

    pub fn prepare(&self, sql: &str) -> Result<Stmt<'_>> {
        let _g = self.lock.lock().unwrap();
        let csql = CString::new(sql).unwrap();
        let mut stmt: *mut sqlite3_stmt = ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.raw,
                csql.as_ptr(),
                csql.as_bytes().len() as c_int,
                &mut stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK {
            return Err(SqliteError { code: rc, message: err_msg(self.raw) });
        }
        Ok(Stmt { raw: stmt, db: self, _owned: Vec::new() })
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { sqlite3_close_v2(self.raw) };
        }
    }
}

fn err_msg(db: *mut sqlite3) -> String {
    unsafe {
        let p = sqlite3_errmsg(db);
        if p.is_null() {
            return String::from("(no error message)");
        }
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

pub struct Stmt<'db> {
    raw: *mut sqlite3_stmt,
    db: &'db Db,
    _owned: Vec<CString>,
}

impl<'db> Stmt<'db> {
    pub fn bind_text(&mut self, idx: c_int, val: &str) -> Result<()> {
        let s = CString::new(val.as_bytes()).map_err(|_| SqliteError {
            code: -1,
            message: "text contains NUL byte".into(),
        })?;
        let rc = unsafe {
            sqlite3_bind_text(
                self.raw,
                idx,
                s.as_ptr(),
                s.as_bytes().len() as c_int,
                sqlite_transient(),
            )
        };
        self._owned.push(s);
        if rc != SQLITE_OK {
            return Err(SqliteError { code: rc, message: err_msg(self.db.raw) });
        }
        Ok(())
    }

    pub fn bind_text_opt(&mut self, idx: c_int, val: Option<&str>) -> Result<()> {
        match val {
            Some(s) => self.bind_text(idx, s),
            None => self.bind_null(idx),
        }
    }

    pub fn bind_int64(&mut self, idx: c_int, val: i64) -> Result<()> {
        let rc = unsafe { sqlite3_bind_int64(self.raw, idx, val) };
        if rc != SQLITE_OK {
            return Err(SqliteError { code: rc, message: err_msg(self.db.raw) });
        }
        Ok(())
    }

    pub fn bind_int64_opt(&mut self, idx: c_int, val: Option<i64>) -> Result<()> {
        match val {
            Some(v) => self.bind_int64(idx, v),
            None => self.bind_null(idx),
        }
    }

    pub fn bind_int(&mut self, idx: c_int, val: c_int) -> Result<()> {
        let rc = unsafe { sqlite3_bind_int(self.raw, idx, val) };
        if rc != SQLITE_OK {
            return Err(SqliteError { code: rc, message: err_msg(self.db.raw) });
        }
        Ok(())
    }

    pub fn bind_null(&mut self, idx: c_int) -> Result<()> {
        let rc = unsafe { sqlite3_bind_null(self.raw, idx) };
        if rc != SQLITE_OK {
            return Err(SqliteError { code: rc, message: err_msg(self.db.raw) });
        }
        Ok(())
    }

    pub fn execute(self) -> Result<usize> {
        let _g = self.db.lock.lock().unwrap();
        let rc = unsafe { sqlite3_step(self.raw) };
        if rc != SQLITE_DONE && rc != SQLITE_ROW {
            return Err(SqliteError { code: rc, message: err_msg(self.db.raw) });
        }
        let n = unsafe { sqlite3_changes(self.db.raw) } as usize;
        Ok(n)
    }

    pub fn step(&mut self) -> Result<bool> {
        let rc = unsafe { sqlite3_step(self.raw) };
        match rc {
            SQLITE_ROW => Ok(true),
            SQLITE_DONE => Ok(false),
            _ => Err(SqliteError { code: rc, message: err_msg(self.db.raw) }),
        }
    }

    pub fn col_count(&self) -> c_int {
        unsafe { sqlite3_column_count(self.raw) }
    }
    pub fn col_name(&self, idx: c_int) -> String {
        unsafe {
            let p = sqlite3_column_name(self.raw, idx);
            if p.is_null() { String::new() }
            else { CStr::from_ptr(p).to_string_lossy().into_owned() }
        }
    }
    pub fn col_type(&self, idx: c_int) -> c_int {
        unsafe { sqlite3_column_type(self.raw, idx) }
    }
    pub fn col_int64(&self, idx: c_int) -> i64 {
        unsafe { sqlite3_column_int64(self.raw, idx) }
    }
    pub fn col_text(&self, idx: c_int) -> Option<String> {
        unsafe {
            if sqlite3_column_type(self.raw, idx) == SQLITE_NULL {
                return None;
            }
            let p = sqlite3_column_text(self.raw, idx);
            let n = sqlite3_column_bytes(self.raw, idx);
            if p.is_null() || n <= 0 {
                return Some(String::new());
            }
            let slice = std::slice::from_raw_parts(p, n as usize);
            Some(String::from_utf8_lossy(slice).into_owned())
        }
    }
}

impl<'db> Drop for Stmt<'db> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { sqlite3_finalize(self.raw) };
        }
    }
}

unsafe impl<'db> Send for Stmt<'db> {}
