// build.rs
// Compiles the SQLite C amalgamation through clang -> textual LLVM IR -> object -> static lib,
// so the final Rust executable contains SQLite statically with no runtime dependency.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const SQLITE_URL: &str = "https://sqlite.org/2026/sqlite-amalgamation-3530100.zip";
const SQLITE_ZIP: &str = "sqlite-amalgamation-3530100.zip";
const SQLITE_DIR: &str = "sqlite-amalgamation-3530100";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let cache = out_dir.join("sqlite-cache");
    fs::create_dir_all(&cache).unwrap();

    let zip_path = cache.join(SQLITE_ZIP);
    let src_dir = cache.join(SQLITE_DIR);
    let sqlite_c = src_dir.join("sqlite3.c");
    let sqlite_h = src_dir.join("sqlite3.h");

    if !sqlite_c.exists() || !sqlite_h.exists() {
        if !zip_path.exists() {
            download(SQLITE_URL, &zip_path);
        }
        unzip(&zip_path, &cache);
        if !sqlite_c.exists() {
            panic!(
                "sqlite3.c not found after unzip at {}",
                sqlite_c.display()
            );
        }
    }

    let clang = locate_clang();
    let llvm_ar = locate_llvm_ar();

    let ll_path = out_dir.join("sqlite3.ll");
    let obj_path = out_dir.join("sqlite3.obj");
    let lib_path = out_dir.join("sqlite3.lib");

    let needs_rebuild = !lib_path.exists()
        || mtime(&sqlite_c) > mtime(&lib_path)
        || mtime(&PathBuf::from("build.rs")) > mtime(&lib_path);

    if needs_rebuild {
        // Step 1: C -> textual LLVM IR (.ll)
        let defines = [
            "-DSQLITE_THREADSAFE=1",
            "-DSQLITE_DEFAULT_FOREIGN_KEYS=1",
            "-DSQLITE_DQS=0",
            "-DSQLITE_ENABLE_FTS5",
            "-DSQLITE_ENABLE_JSON1",
            "-DSQLITE_OMIT_DEPRECATED",
            "-DSQLITE_OMIT_LOAD_EXTENSION",
            "-DSQLITE_USE_URI=1",
            "-DSQLITE_DEFAULT_MEMSTATUS=0",
            "-DSQLITE_DEFAULT_WAL_SYNCHRONOUS=1",
            "-DSQLITE_LIKE_DOESNT_MATCH_BLOBS",
            "-DSQLITE_MAX_EXPR_DEPTH=0",
            "-DSQLITE_OMIT_PROGRESS_CALLBACK",
            "-DSQLITE_OMIT_SHARED_CACHE",
            "-DSQLITE_USE_ALLOCA",
        ];

        eprintln!("[connmon-build] clang -S -emit-llvm sqlite3.c -> sqlite3.ll");
        let status = Command::new(&clang)
            .args([
                "-S",
                "-emit-llvm",
                "-O2",
                "-fno-stack-protector",
                "-target",
                "x86_64-pc-windows-msvc",
            ])
            .args(defines)
            .arg(sqlite_c.as_os_str())
            .arg("-o")
            .arg(&ll_path)
            .status()
            .expect("failed to invoke clang for IR generation");
        if !status.success() {
            panic!("clang -emit-llvm failed: {:?}", status);
        }

        // Step 2: LLVM IR (.ll) -> object (.obj) via clang (which drives LLVM backend).
        eprintln!("[connmon-build] clang -c sqlite3.ll -> sqlite3.obj");
        let status = Command::new(&clang)
            .args([
                "-c",
                "-O2",
                "-target",
                "x86_64-pc-windows-msvc",
            ])
            .arg(&ll_path)
            .arg("-o")
            .arg(&obj_path)
            .status()
            .expect("failed to invoke clang for object generation");
        if !status.success() {
            panic!("clang IR -> obj failed: {:?}", status);
        }

        // Step 3: archive into static library .lib using llvm-ar.
        eprintln!("[connmon-build] llvm-ar rcs sqlite3.lib sqlite3.obj");
        if lib_path.exists() {
            fs::remove_file(&lib_path).ok();
        }
        let status = Command::new(&llvm_ar)
            .arg("rcs")
            .arg(&lib_path)
            .arg(&obj_path)
            .status()
            .expect("failed to invoke llvm-ar");
        if !status.success() {
            panic!("llvm-ar failed: {:?}", status);
        }
    }

    // Tell rustc to statically link our sqlite3.lib.
    println!(
        "cargo:rustc-link-search=native={}",
        out_dir.display()
    );
    println!("cargo:rustc-link-lib=static=sqlite3");

    // Make the include directory available to anything that wants it (we won't use bindgen).
    println!("cargo:include={}", src_dir.display());
}

fn mtime(p: &Path) -> std::time::SystemTime {
    fs::metadata(p)
        .and_then(|m| m.modified())
        .unwrap_or(std::time::UNIX_EPOCH)
}

fn locate_clang() -> PathBuf {
    if let Ok(p) = env::var("CLANG") {
        return PathBuf::from(p);
    }
    let candidates = [
        r"C:\Program Files\LLVM\bin\clang.exe",
        r"C:\Program Files (x86)\LLVM\bin\clang.exe",
    ];
    for c in candidates {
        if Path::new(c).exists() {
            return PathBuf::from(c);
        }
    }
    // Try PATH.
    if let Ok(out) = Command::new("where").arg("clang.exe").output() {
        if out.status.success() {
            if let Some(line) = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
            {
                let p = line.trim();
                if !p.is_empty() {
                    return PathBuf::from(p);
                }
            }
        }
    }
    panic!(
        "clang.exe not found. Install LLVM (https://github.com/llvm/llvm-project/releases) \
         or set CLANG env var."
    );
}

fn locate_llvm_ar() -> PathBuf {
    if let Ok(p) = env::var("LLVM_AR") {
        return PathBuf::from(p);
    }
    let candidates = [
        r"C:\Program Files\LLVM\bin\llvm-ar.exe",
        r"C:\Program Files (x86)\LLVM\bin\llvm-ar.exe",
    ];
    for c in candidates {
        if Path::new(c).exists() {
            return PathBuf::from(c);
        }
    }
    if let Ok(out) = Command::new("where").arg("llvm-ar.exe").output() {
        if out.status.success() {
            if let Some(line) = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
            {
                let p = line.trim();
                if !p.is_empty() {
                    return PathBuf::from(p);
                }
            }
        }
    }
    panic!("llvm-ar.exe not found. Install LLVM or set LLVM_AR env var.");
}

fn download(url: &str, dst: &Path) {
    eprintln!("[connmon-build] downloading {}", url);
    // Use PowerShell to keep zero crate deps in build.rs.
    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "$ProgressPreference='SilentlyContinue'; Invoke-WebRequest -Uri '{}' -OutFile '{}' -UseBasicParsing",
                url,
                dst.display()
            ),
        ])
        .status()
        .expect("failed to invoke powershell for download");
    if !status.success() {
        panic!("download of {} failed", url);
    }
}

fn unzip(zip: &Path, dst_dir: &Path) {
    eprintln!("[connmon-build] unzipping {}", zip.display());
    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
                zip.display(),
                dst_dir.display()
            ),
        ])
        .status()
        .expect("failed to invoke powershell for unzip");
    if !status.success() {
        panic!("unzip of {} failed", zip.display());
    }
}

// keep these traits used in case we later swap to in-process unzip
#[allow(dead_code)]
fn _io_keep(_r: &mut dyn Read, _w: &mut dyn Write) {}
