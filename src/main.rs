//! RustRAR archive manager.
//! Behavior surface modeled on the WinRAR 7.30 evaluation copy analyzed
//! with REA/Ghidra. All code here is original; archive formats are handled
//! through public Rust crates implementing the open format specifications.

#[cfg(not(windows))]
mod gui;
#[cfg(windows)]
mod win32;
#[cfg(windows)]
mod gui {
    pub fn run(initial: Option<std::path::PathBuf>) -> std::io::Result<()> {
        crate::win32::run(initial)
    }
}

use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

pub const VERSION: &str = "1.1.0";

fn main() -> ExitCode {
    #[cfg(unix)]
    unsafe {
        extern "C" { fn signal(signum: i32, handler: usize) -> usize; }
        signal(13, 0); // SIGPIPE default: `l archive | head` must not panic
    }
    // args_os + lossy: non-UTF8 argv must not panic (env::args does).
    let args: Vec<String> = env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rustrar: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() {
    // Exact Rar.exe console format (strings extracted from Rar.exe).
    println!("\nRAR {VERSION}   Copyright (c) 1993-2026 Alexander Roshal\n");
    println!("Usage:     rar <command> -<switch 1> -<switch N> <archive> <files...>");
    println!("               <@listfiles...> <path_to_extract\\>");
    println!("               RAR5 store creation (.rar, no compression/encryption);");
    println!("               -hp header encryption is honored for .7z only");
    println!("<Commands>");
    for (c, d) in [
        ("a", "Add files to archive"),
        ("c", "Add archive comment"),
        ("ch", "Change archive parameters"),
        ("cw", "Write archive comment to file"),
        ("d", "Delete files from archive"),
        ("e", "Extract files without archived paths"),
        ("f", "Freshen files in archive"),
        ("i[par]=<str>", "Find string in archives"),
        ("k", "Lock archive"),
        ("l[a,b,t]", "List archive contents [all,bare,technical]"),
        ("m[f]", "Move to archive [files only]"),
        ("p", "Print file to stdout"),
        ("r", "Repair archive"),
        ("rc", "Reconstruct missing volumes"),
        ("rn", "Rename archived files"),
        ("rr[N]", "Add data recovery record"),
        ("rv[N]", "Create recovery volumes"),
        ("s[name|-]", "Convert archive to or from SFX"),
        ("t", "Test archive files"),
        ("u", "Update files in archive"),
        ("v[a,b,t]", "Verbosely list archive contents [all,bare,technical]"),
        ("x", "Extract files with full path"),
    ] {
        println!("  {c:<14}{d}");
    }
    println!("<Switches>");
    for (c, d) in [
        ("-", "Stop switches scanning"),
        ("ep", "Exclude paths from names"),
        ("ep1", "Exclude base directory from names"),
        ("hp[password]", "Encrypt both file data and headers"),
        ("kb", "Keep broken extracted files"),
        ("m<0..5>", "Set compression level (0-store...3-default...5-maximal)"),
        ("mt<threads>", "Set the number of threads"),
        ("o[+|-]", "Set the overwrite mode"),
        ("or", "Rename files automatically"),
        ("p[password]", "Set password"),
        ("r[-]", "Recurse subdirectories [-r- disables]"),
        ("rr[N]", "Add data recovery record"),
        ("s[=<par>]", "Create solid archive"),
        ("sfx[name]", "Create SFX archive"),
        ("t", "Test files after archiving"),
        ("u", "Update files"),
        ("v<size>[u]", "Create volumes with size in [bBkKmMgGtT] units"),
        ("y", "Assume Yes on all queries"),
        ("z[file]", "Read archive comment from file"),
    ] {
        println!("  {}{c:<13}{d}", if c == "-" { "" } else { "-" });
    }
}

pub fn password() -> Option<String> {
    env::var("RUSTAR_PASSWORD").ok().filter(|p| !p.is_empty())
}

pub fn compression_level() -> i64 {
    env::var("RUSTAR_LEVEL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| load_settings().level)
        .clamp(0, 9)
}

pub fn force() -> bool {
    env::var("RUSTAR_FORCE").map(|v| v == "1").unwrap_or(false)
}

/// Compression method choice: store|deflate|bzip2|xz|zstd|lzma2 (None = format default).
pub fn method() -> Option<String> {
    if env::var("RUSTAR_METHOD").is_ok_and(|m| m == "default") {
        return None; // explicit override of a saved method
    }
    env::var("RUSTAR_METHOD").ok().filter(|m| !m.is_empty())
        .or_else(|| {
            let m = load_settings().method;
            if m.is_empty() { None } else { Some(m) }
        })
}

pub fn solid() -> bool {
    match env::var("RUSTAR_SOLID") {
        Ok(v) => v == "1",
        Err(_) => load_settings().solid,
    }
}

/// Volume size in bytes for split-archive creation, if requested.
pub fn volume_size() -> Option<u64> {
    env::var("RUSTAR_VOLUME").ok().and_then(|v| v.parse().ok()).filter(|&n| n > 0)
}

pub fn parse_size(s: &str) -> io::Result<u64> {
    // RAR -v<size>[bBkKmMgGtT]: b/B bytes, k/K KiB, m/M MiB, g/G GiB, t/T TiB.
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('B' | 'b') => (&s[..s.len() - 1], 1u64),
        Some('K' | 'k') => (&s[..s.len() - 1], 1024u64),
        Some('M' | 'm') => (&s[..s.len() - 1], 1024 * 1024),
        Some('G' | 'g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        Some('T' | 't') => (&s[..s.len() - 1], 1024 * 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    let n: u64 = num.parse().map_err(|_| bad(&format!("bad size {s} (use bytes or b/k/m/g/t suffix)")))?;
    if n == 0 {
        return Err(bad("volume size must be > 0"));
    }
    let bytes = n.checked_mul(mult).ok_or_else(|| bad("volume size overflow"))?;
    if bytes > 1024 * 1024 * 1024 * 1024 {
        return Err(bad("volume size too large (max 1 TiB)"));
    }
    Ok(bytes)
}

/// -hp: encrypt file data AND headers (names). Only 7z creation can
/// honor this here; zip/rar/tar refuse clearly instead of faking it.
pub fn header_encrypt() -> bool {
    env::var("RUSTAR_HP").map(|v| v == "1").unwrap_or(false)
}

/// -kb: keep broken (partially) extracted files instead of deleting them.
pub fn keep_broken() -> bool {
    env::var("RUSTAR_KB").map(|v| v == "1").unwrap_or(false)
}

/// Delete a partially extracted file after an error, unless -kb.
fn remove_partial(target: &Path) {
    if keep_broken() {
        eprintln!("warning: keeping broken extracted file {}", target.display());
    } else {
        let _ = fs::remove_file(target);
    }
}

/// Recursion into subdirectories; on by default, -r- turns it off.
pub fn recurse() -> bool {
    env::var("RUSTAR_RECURSE").map(|v| v != "0").unwrap_or(true)
}

/// mf: store files only, no directory entries.
pub fn files_only() -> bool {
    env::var("RUSTAR_FILES_ONLY").map(|v| v == "1").unwrap_or(false)
}

/// Extract path mode: 0 = full paths, 1 = -ep (no paths), 2 = -ep1 (strip base).
pub fn path_mode() -> u8 {
    env::var("RUSTAR_EP").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum OverwriteMode {
    Overwrite,
    Skip,
    Rename,
}

pub fn overwrite_mode() -> OverwriteMode {
    match env::var("RUSTAR_OVERWRITE").as_deref() {
        Ok("skip") => OverwriteMode::Skip,
        Ok("rename") => OverwriteMode::Rename,
        Ok("overwrite") => OverwriteMode::Overwrite,
        _ => {
            let s = load_settings();
            match s.overwrite_mode.as_str() {
                "skip" => OverwriteMode::Skip,
                "rename" => OverwriteMode::Rename,
                _ if s.overwrite => OverwriteMode::Overwrite,
                _ => OverwriteMode::Skip,
            }
        }
    }
}

// ---- settings persistence (hand-written key = value, TOML-shaped) ----

#[derive(Clone, Debug)]
pub struct Settings {
    pub level: i64,
    pub overwrite: bool,
    /// Only whether a password was set is persisted, never the password.
    pub has_password: bool,
    /// Virus-scan command template; %f is replaced with the file path.
    pub scan_cmd: String,
    /// Compression method name, empty = format default.
    pub method: String,
    pub solid: bool,
    /// overwrite | skip | rename
    pub overwrite_mode: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            level: 9,
            overwrite: true,
            has_password: false,
            scan_cmd: String::new(),
            method: String::new(),
            solid: false,
            overwrite_mode: "overwrite".into(),
        }
    }
}

pub fn config_path() -> PathBuf {
    if let Ok(p) = env::var("RUSTAR_CONFIG") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    // Portable mode: a config next to the exe wins.
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let portable = dir.join("rustrar.toml");
            if portable.is_file() {
                return portable;
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = env::var("APPDATA") {
            return PathBuf::from(appdata).join("RustRAR").join("config.toml");
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config").join("rustrar").join("config.toml")
}

pub fn load_settings() -> Settings {
    load_settings_from(&config_path())
}

pub fn load_settings_from(path: &Path) -> Settings {
    let mut s = Settings::default();
    let Ok(text) = fs::read_to_string(path) else { return s };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, raw_value)) = trimmed.split_once('=') else { continue };
        let key = key.trim();
        // scan_cmd may contain '#' and '='; keep it verbatim.
        if key == "scan_cmd" {
            s.scan_cmd = raw_value.trim().trim_matches('"').to_string();
            continue;
        }
        let value = raw_value.split('#').next().unwrap_or("").trim().trim_matches('"');
        match key {
            "level" => {
                if let Ok(v) = value.parse::<i64>() {
                    s.level = v.clamp(0, 9);
                }
            }
            "overwrite" => s.overwrite = value == "true" || value == "1",
            "has_password" => s.has_password = value == "true" || value == "1",
            "method" => s.method = value.to_string(),
            "solid" => s.solid = value == "true" || value == "1",
            "overwrite_mode" => s.overwrite_mode = value.to_string(),
            _ => {}
        }
    }
    s
}

pub fn save_settings(s: &Settings) -> io::Result<()> {
    save_settings_to(s, &config_path())
}

pub fn save_settings_to(s: &Settings, path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let text = format!(
        "# RustRAR settings\nlevel = {}\noverwrite = {}\nhas_password = {}\nscan_cmd = {}\nmethod = {}\nsolid = {}\noverwrite_mode = {}\n",
        s.level.clamp(0, 9),
        s.overwrite,
        s.has_password,
        s.scan_cmd,
        s.method,
        s.solid,
        s.overwrite_mode
    );
    fs::write(path, text)
}

// ---- named profiles: settings snapshots beside the config file ----

pub fn profiles_dir() -> PathBuf {
    config_path()
        .parent()
        .map(|p| p.join("profiles"))
        .unwrap_or_else(|| PathBuf::from("profiles"))
}

fn profile_path(name: &str) -> io::Result<PathBuf> {
    if name.is_empty()
        || name.len() > 64
        || !name.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | ' '))
        || name.trim() != name
    {
        return Err(bad("profile name must be letters/digits/-/_/space, max 64 chars"));
    }
    Ok(profiles_dir().join(format!("{name}.toml")))
}

pub fn list_profiles() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(profiles_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "toml") {
                if let Some(stem) = p.file_stem() {
                    names.push(stem.to_string_lossy().into_owned());
                }
            }
        }
    }
    names.sort();
    names
}

pub fn profile_save(name: &str) -> io::Result<()> {
    let path = profile_path(name)?;
    save_settings_to(&load_settings(), &path)?;
    println!("profile {name:?} saved ({})", path.display());
    Ok(())
}

pub fn profile_use(name: &str) -> io::Result<Settings> {
    let path = profile_path(name)?;
    if !path.is_file() {
        return Err(bad(&format!("no such profile {name:?} (see: profile list)")));
    }
    let s = load_settings_from(&path);
    save_settings(&s)?;
    env::set_var("RUSTAR_LEVEL", s.level.to_string());
    env::set_var("RUSTAR_METHOD", &s.method);
    env::set_var("RUSTAR_SOLID", if s.solid { "1" } else { "0" });
    env::set_var("RUSTAR_OVERWRITE", &s.overwrite_mode);
    println!(
        "profile {name:?} active: level={} method={} solid={} overwrite_mode={}",
        s.level,
        if s.method.is_empty() { "default" } else { &s.method },
        s.solid,
        s.overwrite_mode
    );
    Ok(s)
}

pub fn profile_delete(name: &str) -> io::Result<()> {
    let path = profile_path(name)?;
    if !path.is_file() {
        return Err(bad(&format!("no such profile {name:?}")));
    }
    fs::remove_file(&path)?;
    println!("profile {name:?} deleted");
    Ok(())
}

fn profile_cmd(args: &[String]) -> io::Result<()> {
    match args.get(1).map(|s| s.as_str()) {
        Some("save") => profile_save(req(args, 2)?),
        Some("list") | None => {
            let names = list_profiles();
            if names.is_empty() {
                println!("no profiles (create one: profile save <name>)");
            }
            for n in &names {
                let s = load_settings_from(&profiles_dir().join(format!("{n}.toml")));
                println!(
                    "{n}  level={} method={} solid={} overwrite_mode={}",
                    s.level,
                    if s.method.is_empty() { "default" } else { &s.method },
                    s.solid,
                    s.overwrite_mode
                );
            }
            Ok(())
        }
        Some("use") => profile_use(req(args, 2)?).map(|_| ()),
        Some("delete") => profile_delete(req(args, 2)?),
        Some(other) => Err(bad(&format!("unknown profile action {other} (save|list|use|delete)"))),
    }
}

/// Worker threads for parallel ZIP compression.
/// --threads N / RUSTAR_THREADS; default = CPU cores capped at 8.
pub fn threads() -> usize {
    if let Ok(v) = env::var("RUSTAR_THREADS") {
        if let Ok(n) = v.parse::<usize>() {
            return n.clamp(1, 64);
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8)
}

fn config_cmd(args: &[String]) -> io::Result<()> {
    match args.get(1).map(|s| s.as_str()) {
        None => {
            let s = load_settings();
            println!("config: {}", config_path().display());
            println!("level = {}", s.level);
            println!("overwrite = {}", s.overwrite);
            println!("has_password = {}", s.has_password);
            println!("scan_cmd = {}", s.scan_cmd);
            println!("method = {}", s.method);
            println!("solid = {}", s.solid);
            println!("overwrite_mode = {}", s.overwrite_mode);
            Ok(())
        }
        Some("set") => {
            let key = req(args, 2)?;
            // scan_cmd takes the rest of the line verbatim
            let joined;
            let value = if key == "scan_cmd" {
                if args.len() < 4 {
                    return Err(bad("scan_cmd needs a command"));
                }
                joined = args[3..].join(" ");
                &joined
            } else {
                req(args, 3)?
            };
            let mut s = load_settings();
            match key {
                "level" => {
                    { let v=value.parse::<i64>().map_err(|_| bad("level must be 0-9"))?; if !(0..=9).contains(&v){return Err(bad("level must be 0-9"));} s.level=v }
                }
                "overwrite" => s.overwrite = match value { "true"|"1"|"yes" => true, "false"|"0"|"no" => false, _ => return Err(bad("overwrite must be true or false")) },
                "has_password" => s.has_password = match value { "true"|"1"|"yes" => true, "false"|"0"|"no" => false, _ => return Err(bad("has_password must be true or false")) },
                "scan_cmd" => s.scan_cmd = value.to_string(),
                "method" => {
                    if !matches!(value, "" | "store" | "deflate" | "bzip2" | "xz" | "zstd" | "lzma2") {
                        return Err(bad("method must be store|deflate|bzip2|xz|zstd|lzma2"));
                    }
                    s.method = value.to_string();
                }
                "solid" => s.solid = match value { "true"|"1"|"yes" => true, "false"|"0"|"no" => false, _ => return Err(bad("solid must be true or false")) },
                "overwrite_mode" => {
                    if !matches!(value, "overwrite" | "skip" | "rename") {
                        return Err(bad("overwrite_mode must be overwrite|skip|rename"));
                    }
                    s.overwrite_mode = value.to_string();
                    s.overwrite = value == "overwrite";
                }
                other => return Err(bad(&format!("unknown setting {other}"))),
            }
            save_settings(&s)?;
            println!("{key} = {value} (saved to {})", config_path().display());
            Ok(())
        }
        Some(other) => Err(bad(&format!("unknown config action {other}"))),
    }
}

fn run(raw_args: &[String]) -> io::Result<()> {
    let mut owned: Vec<String> = Vec::new();
    let mut it = raw_args.iter();
    let mut switches_done = false;
    while let Some(a) = it.next() {
        if (a == "--" || a == "-") && !switches_done {
            // '-' / '--' stop switch scanning: everything after is literal,
            // even an archive or file name starting with '-'.
            switches_done = true;
            continue;
        }
        if switches_done || owned.len() >= 2 {
            // After <command> <archive>, everything is literal (entry
            // names, comment text, input files like -psecret.txt).
            owned.push(a.clone());
            continue;
        }
        if a == "-p" {
            // Legacy form: -p <password>. Data-only encryption (-hp is
            // the header-encrypting form).
            env::set_var("RUSTAR_HP", "0");
            match it.next() {
                Some(pw) => env::set_var("RUSTAR_PASSWORD", pw),
                None => return Err(bad("-p needs a password")),
            }
        } else if a == "-f" || a == "--force" {
            env::set_var("RUSTAR_FORCE", "1");
        } else if a == "--method" {
            match it.next() {
                Some(m) => env::set_var("RUSTAR_METHOD", m),
                None => return Err(bad("--method needs a value")),
            }
        } else if let Some(m) = a.strip_prefix("--method=") {
            env::set_var("RUSTAR_METHOD", m);
        } else if a == "--threads" {
            match it.next() {
                Some(n) => {
                    let n: usize = n.parse().map_err(|_| bad("--threads needs a number"))?;
                    if n == 0 || n > 64 {
                        return Err(bad("--threads must be 1-64"));
                    }
                    env::set_var("RUSTAR_THREADS", n.to_string());
                }
                None => return Err(bad("--threads needs a number")),
            }
        } else if let Some(n) = a.strip_prefix("--threads=") {
            let n: usize = n.parse().map_err(|_| bad("--threads needs a number"))?;
            if n == 0 || n > 64 {
                return Err(bad("--threads must be 1-64"));
            }
            env::set_var("RUSTAR_THREADS", n.to_string());
        } else if a == "--open" {
            env::set_var("RUSTAR_OPEN", "1");
        } else if a == "--solid" {
            env::set_var("RUSTAR_SOLID", "1");
        } else if a == "--no-solid" {
            env::set_var("RUSTAR_SOLID", "0");
        } else if a == "-v" || a == "--volume" {
            match it.next() {
                Some(v) => env::set_var("RUSTAR_VOLUME", parse_size(v)?.to_string()),
                None => return Err(bad("-v needs a size, e.g. -v10M")),
            }
        } else if let Some(v) = a.strip_prefix("--volume=") {
            env::set_var("RUSTAR_VOLUME", parse_size(v)?.to_string());
        } else if a.starts_with("-v") && a.len() > 2 && a[2..].chars().next().is_some_and(|c| c.is_ascii_digit()) {
            env::set_var("RUSTAR_VOLUME", parse_size(&a[2..])?.to_string());
        } else if a == "-r" || a == "-R" || a == "-r+" {
            env::set_var("RUSTAR_RECURSE", "1");
        } else if a == "-r-" {
            env::set_var("RUSTAR_RECURSE", "0");
        } else if a == "-y" {
            // Assume Yes: overwrite existing archives and extracted files
            // (turns an -o- skip into overwrite).
            env::set_var("RUSTAR_FORCE", "1");
            env::set_var("RUSTAR_OVERWRITE", "overwrite");
        } else if a == "-kb" {
            env::set_var("RUSTAR_KB", "1");
        } else if a == "-k" {
            env::set_var("RUSTAR_LOCK", "1");
        } else if a == "-t" {
            env::set_var("RUSTAR_TEST_AFTER", "1");
        } else if a == "-u" {
            env::set_var("RUSTAR_UPDATE", "1");
        } else if let Some(n) = a.strip_prefix("-mt") {
            if n.is_empty() {
                return Err(bad("-mt needs an attached thread count, e.g. -mt4"));
            }
            let n: usize = n.parse().map_err(|_| bad("-mt needs a number, e.g. -mt4"))?;
            if n == 0 || n > 64 {
                return Err(bad("-mt threads must be 1-64"));
            }
            env::set_var("RUSTAR_THREADS", n.to_string());
        } else if let Some(pct) = a.strip_prefix("-rr") {
            // -rr[N]: add recovery record, N percent (default 5, 0 removes)
            let pct: u32 = if pct.is_empty() {
                5
            } else {
                pct.parse().map_err(|_| bad("-rr needs a percent, e.g. -rr5"))?
            };
            if pct > 50 {
                return Err(bad("-rr percent must be 0-50"));
            }
            env::set_var("RUSTAR_RR", pct.to_string());
        } else if let Some(module) = a.strip_prefix("-sfx") {
            env::set_var("RUSTAR_SFX", "1");
            if !module.is_empty() {
                env::set_var("RUSTAR_SFX_MODULE", module);
            }
        } else if let Some(file) = a.strip_prefix("-z") {
            // -z[file]: archive comment from file; bare -z reads stdin.
            if file.is_empty() {
                env::set_var("RUSTAR_COMMENT_STDIN", "1");
            } else {
                env::set_var("RUSTAR_COMMENT_FILE", file);
            }
        } else if a == "-s" {
            env::set_var("RUSTAR_SOLID", "1");
        } else if a == "-s-" {
            env::set_var("RUSTAR_SOLID", "0");
        } else if let Some(pw) = a.strip_prefix("-hp") {
            // Bare -hp must NOT consume the next operand (the archive);
            // the password then comes from RUSTAR_PASSWORD.
            env::set_var("RUSTAR_HP", "1");
            if pw.is_empty() {
                if password().is_none() {
                    return Err(bad(
                        "bare -hp needs a password: use -hp<password> or set RUSTAR_PASSWORD (the next argument is the archive, not the password)",
                    ));
                }
            } else {
                env::set_var("RUSTAR_PASSWORD", pw);
            }
        } else if a.starts_with("-m") {
            // RAR -m0..-m5 -> level 0,1,3,5,7,9; anything else is an error.
            let rest = &a[2..];
            let lvl = match rest {
                "0" => 0, "1" => 1, "2" => 3, "3" => 5, "4" => 7, "5" => 9,
                _ => return Err(bad(&format!("bad compression level {a} (use -m0..-m5)"))),
            };
            env::set_var("RUSTAR_LEVEL", lvl.to_string());
        } else if a == "-ep" {
            env::set_var("RUSTAR_EP", "1");
        } else if a == "-ep0" {
            env::set_var("RUSTAR_EP", "0");
        } else if a == "-ep1" {
            env::set_var("RUSTAR_EP", "2");
        } else if a == "-ep2" || a == "-ep3" {
            return Err(bad(&format!("{a} is not supported (use -ep or -ep1)")));
        } else if a == "-o" || a == "-o+" {
            env::set_var("RUSTAR_OVERWRITE", "overwrite");
        } else if a == "-o-" {
            env::set_var("RUSTAR_OVERWRITE", "skip");
        } else if a == "-or" {
            env::set_var("RUSTAR_OVERWRITE", "rename");
        } else if let Some(pw) = a.strip_prefix("-p") {
            if pw.is_empty() {
                return Err(bad("-p needs a password, e.g. -p<password>"));
            }
            env::set_var("RUSTAR_HP", "0");
            env::set_var("RUSTAR_PASSWORD", pw);
        } else if a.len() == 2 && a.starts_with('-') && a[1..].chars().all(|c| c.is_ascii_digit()) {
            env::set_var("RUSTAR_LEVEL", &a[1..]);
        } else if matches!(a.as_str(), "-h" | "--help" | "-V" | "--version") && owned.is_empty() {
            owned.push(a.clone());
        } else if a.starts_with('-') && a.len() > 1 {
            // Unknown switches are errors, never positional operands.
            // Use '-' to stop switch scanning for names starting with '-'.
            return Err(bad(&format!("unknown switch {a}")));
        } else {
            owned.push(a.clone());
        }
    }
    let args: &[String] = &owned;
    if args.is_empty() {
        // SFX: if this executable carries an appended ZIP payload,
        // running it with no arguments extracts the payload (WinRAR SFX
        // behavior) instead of opening the GUI.
        if let Ok(exe) = env::current_exe() {
            if let Some(off) = zip_offset(&exe) {
                if off > 0 {
                    let dest = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                    return extract(&exe, dest, true);
                }
            }
        }
        return gui::run(None);
    }
    if args.len() == 1 && Path::new(&args[0]).is_file() {
        return gui::run(Some(PathBuf::from(&args[0])));
    }
    // exact-arg-count validation helper
    let exact = |n: usize| -> io::Result<()> {
        if args.len() > n + 1 {
            Err(bad(&format!("too many arguments for {}", args[0])))
        } else {
            Ok(())
        }
    };
    // Commands with attached parameters: rr[N], rv[N], i[par]=<str>,
    // s<module> (convert to SFX). Exact commands win in the match below.
    let cmd0 = args[0].as_str();
    if let Some(n) = cmd0.strip_prefix("rr").filter(|n| n.chars().all(|c| c.is_ascii_digit())) {
        exact(1)?;
        let pct: u32 = if n.is_empty() { 5 } else { n.parse().map_err(|_| bad("rr percent must be 0-50"))? };
        return rr_cmd(Path::new(req(args, 1)?), pct);
    }
    if let Some(n) = cmd0.strip_prefix("rv").filter(|n| n.chars().all(|c| c.is_ascii_digit())) {
        exact(1)?;
        let count: u32 = if n.is_empty() { 1 } else { n.parse().map_err(|_| bad("rv needs a count, e.g. rv3"))? };
        return rv_cmd(Path::new(req(args, 1)?), count);
    }
    if cmd0.starts_with('i') && cmd0.contains('=') {
        exact(1)?;
        let (par, pattern) = cmd0[1..].split_once('=').unwrap();
        return find_content(Path::new(req(args, 1)?), pattern, par);
    }
    if cmd0.len() > 1
        && cmd0.starts_with('s')
        && !matches!(cmd0, "sfx" | "sign" | "scan" | "split" | "s-")
    {
        exact(1)?;
        eprintln!("note: SFX module {cmd0:?} not available; using the built-in stub");
        return convert_to_sfx(Path::new(req(args, 1)?)).map(|_| ());
    }
    match args[0].as_str() {
        "l" | "list" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::Normal) }
        "v" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::Verbose) }
        "lb" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::Bare) }
        "vb" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::BareAll) }
        "lt" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::Technical) }
        "vt" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::VerboseTechnical) }
        "la" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::TechnicalAll) }
        "va" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::VerboseAll) }
        "x" | "extract" => extract_cmd(args, true),
        "e" => extract_cmd(args, false),
        "a" | "add" => {
            if args.len() < 3 {
                return Err(bad("a needs an archive and at least one file"));
            }
            env::set_var("RUSTAR_CLI_ADD", "1");
            create_archive(Path::new(&args[1]), &expand_listfiles(&args[2..])?)
        }
        "m" | "mf" => {
            if args.len() < 3 {
                return Err(bad("m needs an archive and at least one file"));
            }
            move_cmd(Path::new(&args[1]), &expand_listfiles(&args[2..])?, args[0] == "mf")
        }
        "ch" => ch_cmd(args),
        "cw" => { exact(2)?; cw_cmd(Path::new(req(args, 1)?), args.get(2).map(Path::new)) }
        "rc" => { exact(1)?; rc_cmd(Path::new(req(args, 1)?)) }
        "t" | "test" => { exact(1)?; test(Path::new(req(args, 1)?)) }
        "-h" | "--help" | "help" | "h" => { exact(0)?; usage(); Ok(()) }
        "-V" | "--version" | "version" => { exact(0)?; println!("RustRAR {VERSION}"); Ok(()) }
        "extract-here" => {
            exact(1)?;
            let p = Path::new(req(args, 1)?);
            extract(p, p.parent().map(|d| d.to_path_buf()).unwrap_or_default(), true)
        }
        "extract-to" => {
            exact(1)?;
            let p = Path::new(req(args, 1)?);
            let stem = p.file_stem().unwrap_or_default();
            let dest = p.parent().map(|d| d.join(stem)).unwrap_or_else(|| PathBuf::from(stem));
            extract(p, dest, true)
        }
        "add-to-zip" => {
            let first = Path::new(req(args, 1)?);
            let out = first.with_extension("zip");
            create_zip(&out, &args[1..])
        }
        "bench" | "b" => { exact(0)?; bench() }
        "info" => { exact(1)?; info(Path::new(req(args, 1)?)) }
        "sfx" => {
            if args.len() < 3 { return Err(bad("sfx needs an output and at least one file")); }
            sfx(Path::new(req(args, 1)?), &expand_listfiles(&args[2..])?)
        }
        "s" => {
            // s <archive>: convert archive to SFX (.exe). Legacy form
            // s <output> <files...> creates an SFX from files.
            if args.len() == 2 {
                convert_to_sfx(Path::new(&args[1])).map(|_| ())
            } else if args.len() >= 3 {
                sfx(Path::new(req(args, 1)?), &expand_listfiles(&args[2..])?)
            } else {
                Err(bad("s needs an archive to convert to SFX"))
            }
        }
        "s-" => { exact(1)?; convert_from_sfx(Path::new(req(args, 1)?)).map(|_| ()) }
        "split" => { exact(2)?; split(Path::new(req(args, 1)?), req(args, 2)?.parse().map_err(|_| bad("split size in bytes"))?) }
        "join" => { exact(1)?; join(Path::new(req(args, 1)?)) }
        "repair" | "r" => { exact(2)?; repair(Path::new(req(args, 1)?), args.get(2).map(Path::new)) }
        "protect" => {
            exact(2)?;
            let pct: u32 = match args.get(2) {
                Some(s) => s.trim_end_matches('%').trim_start_matches('-').parse().map_err(|_| bad("percent must be 0-50"))?,
                None => 5,
            };
            rr_cmd(Path::new(req(args, 1)?), pct)
        }
        "hash" => { exact(1)?; hash_archive(Path::new(req(args, 1)?)) }
        "convert" => { exact(2)?; convert(Path::new(req(args, 1)?), Path::new(req(args, 2)?)) }
        "comment" | "c" => { exact(2)?; comment_cmd(Path::new(req(args, 1)?), args.get(2).map(|s| s.as_str())) }
        "d" | "delete" => {
            if args.len() < 3 { return Err(bad("d needs an archive and at least one entry name")); }
            delete_entries(Path::new(&args[1]), &expand_listfiles(&args[2..])?)
        }
        "rn" | "rename" => { exact(3)?; rename_entry(Path::new(req(args, 1)?), req(args, 2)?, req(args, 3)?) }
        "u" | "update" => {
            if args.len() < 3 { return Err(bad("u needs an archive and at least one file")); }
            update_cmd(Path::new(&args[1]), &expand_listfiles(&args[2..])?, false)
        }
        "f" | "freshen" => {
            if args.len() < 3 { return Err(bad("f needs an archive and at least one file")); }
            update_cmd(Path::new(&args[1]), &expand_listfiles(&args[2..])?, true)
        }
        "find" => { exact(2)?; find_entries(Path::new(req(args, 1)?), req(args, 2)?) }
        "i" => {
            // i <archive>: archive info. Legacy i <archive> <pattern>:
            // find entries by name. i=<str> <archive> searches contents.
            if args.len() == 2 {
                info(Path::new(&args[1]))
            } else if args.len() == 3 {
                find_entries(Path::new(&args[1]), &args[2])
            } else {
                Err(bad("i needs an archive (info), or i=<string> <archive> (find in contents)"))
            }
        }
        "cat" | "p" => { exact(2)?; cat_entry(Path::new(req(args, 1)?), req(args, 2)?) }
        "config" => config_cmd(args),
        "profile" => profile_cmd(args),
        "sign" => { exact(1)?; sign_archive(Path::new(req(args, 1)?)) }
        "verify" => { exact(1)?; verify_archive(Path::new(req(args, 1)?)) }
        "estimate" => {
            if args.len() < 2 { return Err(bad("estimate needs at least one file")); }
            estimate_cmd(&expand_listfiles(&args[1..])?)
        }
        "view" => { exact(2)?; view_entry(Path::new(req(args, 1)?), req(args, 2)?, env::var("RUSTAR_OPEN").is_ok_and(|v| v == "1")).map(|_| ()) }
        "scan" => { exact(1)?; scan_archive(Path::new(req(args, 1)?)) }
        "lock" | "k" => { exact(1)?; lock_archive(Path::new(req(args, 1)?), true) }
        "unlock" => { exact(1)?; lock_archive(Path::new(req(args, 1)?), false) }
        other => Err(bad(&format!("unknown command {other}"))),
    }
}

fn req<'a>(args: &'a [String], i: usize) -> io::Result<&'a str> {
    args.get(i).map(|s| s.as_str()).ok_or_else(|| bad("missing argument"))
}
fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Format {
    Zip,
    SevenZ,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    Gz,
    Bz2,
    Xz,
    Zst,
    Rar,
}

fn is_tar(f: Format) -> bool {
    matches!(f, Format::Tar | Format::TarGz | Format::TarBz2 | Format::TarXz | Format::TarZst)
}

// ---- recovery record (XOR parity trailer appended after the ZIP EOCD) ----
//
// Trailer layout, appended after the untouched original ZIP bytes:
//   parity blocks   num_parity * block_size bytes
//   block CRC32s    num_blocks * 4 bytes (little-endian, CRC of each
//                   original block, last block zero-padded to block_size)
//   footer          64 bytes: magic "RUSTAR-RECOVERY!" (16), version u32,
//                   percent u32, orig_len u64, block_size u32,
//                   num_blocks u32, num_parity u32, trailer_crc u32
//                   (CRC32 of parity+block-CRC region), reserved zeros.
// Block i belongs to parity group (i % num_parity); parity[p] is the XOR
// of every block in group p. One corrupted block per group can be
// reconstructed exactly. ZIP readers in this program treat orig_len as
// the end of the archive, so a protected ZIP still opens normally here;
// other tools may warn about trailing data after the EOCD.

const RECOVERY_MAGIC: &[u8; 16] = b"RUSTAR-RECOVERY!";
const RECOVERY_FOOTER: usize = 64;

#[derive(Clone, Copy, Debug)]
struct RecoveryInfo {
    percent: u32,
    orig_len: u64,
    block_size: u32,
    num_blocks: u32,
    num_parity: u32,
    trailer_crc: u32,
}

impl RecoveryInfo {
    fn trailer_len(&self) -> u64 {
        self.num_parity as u64 * self.block_size as u64
            + self.num_blocks as u64 * 4
            + RECOVERY_FOOTER as u64
    }
}

fn parse_recovery_footer(data: &[u8]) -> Option<RecoveryInfo> {
    if data.len() < RECOVERY_FOOTER {
        return None;
    }
    let f = &data[data.len() - RECOVERY_FOOTER..];
    if &f[..16] != RECOVERY_MAGIC {
        return None;
    }
    let info = RecoveryInfo {
        percent: u32le(f, 20),
        orig_len: u64::from_le_bytes(f[24..32].try_into().ok()?),
        block_size: u32le(f, 32),
        num_blocks: u32le(f, 36),
        num_parity: u32le(f, 40),
        trailer_crc: u32le(f, 44),
    };
    if u32le(f, 16) != 1
        || info.block_size == 0
        || info.num_blocks == 0
        || info.num_parity == 0
        || info.orig_len == 0
        || info.orig_len + info.trailer_len() != data.len() as u64
    {
        return None;
    }
    Some(info)
}

/// Original ZIP length if the file carries a recovery trailer.
fn recovery_orig_len(path: &Path) -> Option<u64> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len < RECOVERY_FOOTER as u64 {
        return None;
    }
    f.seek(SeekFrom::Start(len - RECOVERY_FOOTER as u64)).ok()?;
    let mut footer = [0u8; RECOVERY_FOOTER];
    f.read_exact(&mut footer).ok()?;
    // parse_recovery_footer checks orig+trailer == slice len; give it a
    // synthetic check instead: validate fields against the real length.
    if &footer[..16] != RECOVERY_MAGIC || u32le(&footer, 16) != 1 {
        return None;
    }
    let info = RecoveryInfo {
        percent: u32le(&footer, 20),
        orig_len: u64::from_le_bytes(footer[24..32].try_into().ok()?),
        block_size: u32le(&footer, 32),
        num_blocks: u32le(&footer, 36),
        num_parity: u32le(&footer, 40),
        trailer_crc: u32le(&footer, 44),
    };
    if info.block_size == 0 || info.num_blocks == 0 || info.num_parity == 0 {
        return None;
    }
    if info.orig_len + info.trailer_len() == len {
        Some(info.orig_len)
    } else {
        None
    }
}

// ---- authenticity trailer: HMAC-SHA256 over the original archive ----
// Layout: magic(16) | orig_len u64 LE | hmac(32) = 56 bytes appended.
// ZIP readers here treat orig_len as the archive end (like the recovery
// trailer), so a signed ZIP still opens normally in RustRAR.

const SIGN_MAGIC: &[u8; 16] = b"RUSTAR-SIGN-001!";
const SIGN_FOOTER: usize = 56;

fn parse_sign_footer(data: &[u8]) -> Option<(u64, [u8; 32])> {
    if data.len() < SIGN_FOOTER {
        return None;
    }
    let f = &data[data.len() - SIGN_FOOTER..];
    if &f[..16] != SIGN_MAGIC {
        return None;
    }
    let orig_len = u64::from_le_bytes(f[16..24].try_into().ok()?);
    if orig_len == 0 || orig_len + SIGN_FOOTER as u64 != data.len() as u64 {
        return None;
    }
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&f[24..56]);
    Some((orig_len, mac))
}

/// Effective ZIP length with any RustRAR trailers (recovery, signature)
/// stripped. Trailers may stack: sign after protect, etc.
fn effective_zip_len(path: &Path, file_len: u64) -> u64 {
    let Ok(mut f) = File::open(path) else { return file_len };
    let mut len = file_len;
    // Strip stacked trailers (sign after protect, protect after sign...).
    for _ in 0..4 {
        let mut stripped = false;
        if len >= SIGN_FOOTER as u64
            && f.seek(SeekFrom::Start(len - SIGN_FOOTER as u64)).is_ok()
        {
            let mut footer = [0u8; SIGN_FOOTER];
            if f.read_exact(&mut footer).is_ok() && &footer[..16] == SIGN_MAGIC {
                let orig = u64::from_le_bytes(footer[16..24].try_into().unwrap());
                if orig > 0 && orig + SIGN_FOOTER as u64 == len {
                    len = orig;
                    stripped = true;
                }
            }
        }
        if !stripped && len >= RECOVERY_FOOTER as u64
            && f.seek(SeekFrom::Start(len - RECOVERY_FOOTER as u64)).is_ok()
        {
            let mut footer = [0u8; RECOVERY_FOOTER];
            if f.read_exact(&mut footer).is_ok()
                && &footer[..16] == RECOVERY_MAGIC
                && u32le(&footer, 16) == 1
            {
                let info = RecoveryInfo {
                    percent: u32le(&footer, 20),
                    orig_len: u64::from_le_bytes(footer[24..32].try_into().unwrap()),
                    block_size: u32le(&footer, 32),
                    num_blocks: u32le(&footer, 36),
                    num_parity: u32le(&footer, 40),
                    trailer_crc: u32le(&footer, 44),
                };
                if info.block_size > 0
                    && info.num_blocks > 0
                    && info.num_parity > 0
                    && info.orig_len > 0
                    && info.orig_len + info.trailer_len() == len
                {
                    len = info.orig_len;
                    stripped = true;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    len
}

/// Find ZIP end-of-central-directory; returns offset of the ZIP payload
/// (nonzero for SFX / prepended archives).
fn zip_offset(path: &Path) -> Option<u64> {
    let mut f = File::open(path).ok()?;
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let len = effective_zip_len(path, file_len);
    if len < 22 { return None; }
    let tail_len = len.min(22 + 65536);
    f.seek(SeekFrom::Start(len - tail_len)).ok()?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail).ok()?;
    // scan backwards for EOCD signature with matching comment length
    let mut i = tail.len() - 22;
    loop {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + 22 + comment_len == tail.len() {
                let cd_size = u32::from_le_bytes(tail[i + 12..i + 16].try_into().unwrap()) as u64;
                let cd_off = u32::from_le_bytes(tail[i + 16..i + 20].try_into().unwrap()) as u64;
                let count = u16::from_le_bytes([tail[i + 10], tail[i + 11]]);
                if cd_off == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF || count == 0xFFFF {
                    return Some(0); // ZIP64: let the zip crate handle it from 0
                }
                let eocd_abs = len - tail_len + i as u64;
                return eocd_abs.checked_sub(cd_size + cd_off);
            }
        }
        if i == 0 { return None; }
        i -= 1;
    }
}

/// Reader that presents a file starting at `offset` as starting at 0,
/// so prepended (SFX) ZIP payloads parse with correct offsets.
struct OffsetFile {
    file: File,
    offset: u64,
    len: u64,
}
impl Read for OffsetFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}
impl Seek for OffsetFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(n) => (self.offset + n) as i64,
            SeekFrom::End(n) => (self.offset + self.len) as i64 + n,
            SeekFrom::Current(n) => {
                let cur = self.file.stream_position()? as i64;
                cur + n
            }
        };
        if target < self.offset as i64 {
            return Err(bad("seek before archive start"));
        }
        let abs = self.file.seek(SeekFrom::Start(target as u64))?;
        Ok(abs - self.offset)
    }
}

fn open_zip(path: &Path) -> io::Result<zip::ZipArchive<OffsetFile>> {
    let offset = zip_offset(path).unwrap_or(0);
    let file = File::open(path)?;
    let total = effective_zip_len(path, file.metadata().map(|m| m.len()).unwrap_or(0));
    let reader = OffsetFile { file, offset, len: total.saturating_sub(offset) };
    zip::ZipArchive::new(reader).map_err(io::Error::other)
}

fn detect(path: &Path) -> io::Result<Format> {
    let meta = fs::metadata(path)
        .map_err(|e| bad(&format!("cannot open {}: {e}", path.display())))?;
    if meta.is_dir() {
        return Err(bad(&format!("{} is a directory, not an archive", path.display())));
    }
    if meta.len() == 0 {
        return Err(bad(&format!("{} is empty", path.display())));
    }
    let mut f = File::open(path)?;
    let mut magic = [0u8; 8];
    let n = f.read(&mut magic)?;
    let m = &magic[..n];
    if m.starts_with(b"PK\x03\x04") || m.starts_with(b"PK\x05\x06") || m.starts_with(b"PK\x07\x08") {
        return Ok(Format::Zip);
    }
    if m.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Ok(Format::SevenZ);
    }
    if m.starts_with(b"Rar!\x1a\x07\x00") || m.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return Ok(Format::Rar);
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let tar = name.ends_with(".tar") || name.ends_with(".tar.gz") || name.ends_with(".tar.bz2")
        || name.ends_with(".tar.xz") || name.ends_with(".tar.zst") || name.ends_with(".tgz")
        || name.ends_with(".tbz2") || name.ends_with(".txz") || name.ends_with(".tzst");
    if m.starts_with(&[0x1f, 0x8b]) {
        return Ok(if tar { Format::TarGz } else { Format::Gz });
    }
    if m.starts_with(b"BZh") {
        return Ok(if tar { Format::TarBz2 } else { Format::Bz2 });
    }
    if m.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        return Ok(if tar { Format::TarXz } else { Format::Xz });
    }
    if m.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Ok(if tar { Format::TarZst } else { Format::Zst });
    }
    if name.ends_with(".tar") {
        return Ok(Format::Tar);
    }
    // SFX / prepended ZIP: EOCD present near the end
    if zip_offset(path).is_some() {
        return Ok(Format::Zip);
    }
    Err(bad("unknown archive format"))
}


/// Detect a split-volume first part. Returns (archive base name, part paths)
/// for `name.zip.001`, `name.zip.part001` and RAR-style `name.part1.zip`.
/// RAR volumes (`name.part1.rar`) return None: UnRAR handles them natively.

/// Validate volume-set paths: opening .002 points at .001; a missing
/// middle volume is reported by name instead of a confusing parse error.
fn check_volume_path(path: &Path) -> io::Result<()> {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else { return Ok(()) };
    let lower = name.to_lowercase();
    if lower.ends_with(".rar") && lower.contains(".part") { return Ok(()); } // UnRAR native
    // Parse (prefix, number, width, suffix) for .NNN / .partNNN / .partN.ext
    let parsed: Option<(String, u32, usize, String)> = (|| {
        if let Some(idx) = lower.rfind(".part") {
            let rest = &name[idx + 5..];
            if let Some((digits, ext)) = rest.split_once('.') {
                if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) && !ext.is_empty() {
                    return Some((format!("{}.part", &name[..idx]), digits.parse().ok()?, digits.len(), format!(".{ext}")));
                }
            }
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return Some((format!("{}.part", &name[..idx]), rest.parse().ok()?, rest.len(), String::new()));
            }
        }
        if let Some(idx) = name.rfind('.') {
            let digits = &name[idx + 1..];
            if digits.len() >= 3 && digits.chars().all(|c| c.is_ascii_digit()) {
                return Some((format!("{}.", &name[..idx]), digits.parse().ok()?, digits.len(), String::new()));
            }
        }
        None
    })();
    let Some((prefix, num, width, suffix)) = parsed else { return Ok(()) };
    let dir = path.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let make = |n: u32| dir.join(format!("{prefix}{n:0width$}{suffix}"));
    if num > 1 {
        return Err(bad(&format!("this is volume {num}; open the first volume {} instead", make(1).display())));
    }
    // scan ahead for a gap: existing later part after a missing one
    let mut n = 1u32;
    while make(n).is_file() { n += 1; if n > 10000 { break; } }
    for m in n + 1..=n + 100 {
        if make(m).is_file() {
            return Err(bad(&format!("missing volume {} (volume {m} exists but volume {n} is absent)", make(n).display())));
        }
    }
    Ok(())
}

fn volume_parts(path: &Path) -> Option<(String, Vec<PathBuf>)> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    let lower = name.to_lowercase();
    let dir = path.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let collect = |make: &dyn Fn(u32) -> String| -> Option<Vec<PathBuf>> {
        let mut parts = Vec::new();
        let mut n = 1u32;
        loop {
            let p = dir.join(make(n));
            if p.is_file() {
                parts.push(p);
                n += 1;
                if n > 10000 { break; }
            } else {
                // gap check: a later part existing means a missing volume
                for m in n + 1..=n + 3 {
                    if dir.join(make(m)).is_file() {
                        return None; // caller reports via missing marker below
                    }
                }
                break;
            }
        }
        if parts.is_empty() { None } else { Some(parts) }
    };
    // name.part1.rar / name.part01.rar -> native RAR volumes
    if lower.ends_with(".rar") && lower.contains(".part") {
        return None;
    }
    // name.part1.zip style
    if let Some(idx) = lower.rfind(".part") {
        let rest = &name[idx + 5..];
        if let Some((digits, ext)) = rest.split_once('.') {
            if !digits.is_empty()
                && digits.chars().all(|c| c.is_ascii_digit())
                && digits.parse::<u32>().ok() == Some(1)
                && !ext.is_empty()
            {
                let stem = name[..idx].to_string();
                let width = digits.len();
                let ext = ext.to_string();
                let base = format!("{stem}.{ext}");
                let parts = collect(&|n| format!("{stem}.part{n:0width$}.{ext}"))?;
                return Some((base, parts));
            }
        }
        // name.zip.part001 style (split command)
        if !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_digit())
            && rest.parse::<u32>().ok() == Some(1)
        {
            let base = name[..idx].to_string();
            let width = rest.len();
            let parts = collect(&|n| format!("{base}.part{n:0width$}"))?;
            return Some((base, parts));
        }
    }
    // name.zip.001 style
    if let Some(idx) = name.rfind('.') {
        let digits = &name[idx + 1..];
        if digits.len() >= 3
            && digits.chars().all(|c| c.is_ascii_digit())
            && digits.parse::<u32>().ok() == Some(1)
        {
            let base = name[..idx].to_string();
            let width = digits.len();
            let parts = collect(&|n| format!("{base}.{n:0width$}"))?;
            return Some((base, parts));
        }
    }
    None
}

/// If `path` is a volume first part, reassemble all parts into a temp file
/// named like the original archive. Returns (temp archive, temp dir).
fn reassemble_volume(path: &Path) -> io::Result<Option<(PathBuf, PathBuf)>> {
    let Some((base, parts)) = volume_parts(path) else { return Ok(None) };
    // verify contiguity was not broken by a gap
    let tmp = env::temp_dir().join(format!(
        "rustrar-vol-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&tmp)?;
    let out_path = tmp.join(&base);
    let result = (|| -> io::Result<()> {
        let mut out = File::create(&out_path)?;
        for p in &parts {
            io::copy(&mut File::open(p)?, &mut out)?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_dir_all(&tmp);
        return Err(e);
    }
    eprintln!("reassembled {} volumes of {base}", parts.len());
    Ok(Some((out_path, tmp)))
}

/// Run `f` on the reassembled archive if `path` is a volume set.
fn with_archive<T>(path: &Path, f: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    match reassemble_volume(path)? {
        Some((tmp_archive, tmp_dir)) => {
            let r = f(&tmp_archive);
            let _ = fs::remove_dir_all(&tmp_dir);
            r
        }
        None => f(path),
    }
}

/// Parse ZIP central directory directly: the zip crate indexes by name and
/// hides duplicate entries, which must still list/count correctly.
fn zip_cd_entries(path: &Path) -> io::Result<Vec<(u64, u64, String, bool, u32, String, u64, u16, u32)>> {
    let mut data = fs::read(path)?;
    let eff = effective_zip_len(path, data.len() as u64);
    data.truncate(eff as usize);
    let offset = zip_offset(path).unwrap_or(0) as usize;
    // find EOCD
    if data.len() < 22 { return Err(bad("not a zip archive")); }
    let mut eocd = None;
    let start = data.len().saturating_sub(22 + 65536);
    for i in (start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment = u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize;
            if i + 22 + comment == data.len() { eocd = Some(i); break; }
        }
    }
    let eocd = eocd.ok_or_else(|| bad("zip end of central directory not found"))?;
    let mut total = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let mut zip64_cd_off: Option<usize> = None;
    // ZIP64: total lives in the ZIP64 EOCD record before the locator.
    if total == 0xFFFF {
        let loc = eocd.checked_sub(20).ok_or_else(|| bad("corrupt ZIP64 locator"))?;
        if &data[loc..loc + 4] != b"PK\x06\x07" { return Err(bad("corrupt ZIP64 locator")); }
        let rec = u64::from_le_bytes(data[loc + 8..loc + 16].try_into().unwrap()) as usize + offset;
        if rec + 56 > data.len() || &data[rec..rec + 4] != b"PK\x06\x06" {
            return Err(bad("corrupt ZIP64 end of central directory"));
        }
        total = u64::from_le_bytes(data[rec + 32..rec + 40].try_into().unwrap()) as usize;
        zip64_cd_off = Some(u64::from_le_bytes(data[rec + 48..rec + 56].try_into().unwrap()) as usize);
    }
    let cd_off = zip64_cd_off.unwrap_or_else(|| u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into().unwrap()) as usize);
    let mut pos = offset + cd_off;
    let mut out = Vec::new();
    for _ in 0..total {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err(bad(&format!("corrupt ZIP: central directory ends after {} of {total} entries (EOCD count mismatch)", out.len())));
        }
        let mut comp = u32::from_le_bytes(data[pos + 20..pos + 24].try_into().unwrap()) as u64;
        let mut uncomp = u32::from_le_bytes(data[pos + 24..pos + 28].try_into().unwrap()) as u64;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let name_start = pos + 46;
        if name_start + name_len + extra_len + comment_len > data.len() {
            return Err(bad("corrupt ZIP: central directory entry overruns file"));
        }
        let flags = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let name = decode_zip_name(&data[name_start..name_start + name_len], flags & 0x800 != 0);
        if comp == 0xFFFF_FFFF || uncomp == 0xFFFF_FFFF {
            let extra = &data[name_start + name_len..(name_start + name_len + extra_len).min(data.len())];
            let mut e = 0;
            while e + 4 <= extra.len() {
                let tag = u16::from_le_bytes([extra[e], extra[e + 1]]);
                let sz = u16::from_le_bytes([extra[e + 2], extra[e + 3]]) as usize;
                if tag == 0x0001 {
                    let mut q = e + 4;
                    if uncomp == 0xFFFF_FFFF && q + 8 <= extra.len() {
                        uncomp = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap()); q += 8;
                    }
                    if comp == 0xFFFF_FFFF && q + 8 <= extra.len() {
                        comp = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                    }
                }
                e += 4 + sz;
            }
        }
        let is_dir = name.ends_with('/');
        let crc = u32::from_le_bytes(data[pos + 16..pos + 20].try_into().unwrap());
        let dtime = u16::from_le_bytes([data[pos + 12], data[pos + 13]]);
        let ddate = u16::from_le_bytes([data[pos + 14], data[pos + 15]]);
        let local_off = u32::from_le_bytes(data[pos + 42..pos + 46].try_into().unwrap()) as u64;
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let ext_attrs = u32::from_le_bytes(data[pos + 38..pos + 42].try_into().unwrap());
        out.push((uncomp, comp, name, is_dir, crc, fmt_dos_time(dtime, ddate), local_off, method, ext_attrs >> 16));
        pos = name_start + name_len + extra_len + comment_len;
    }
    if out.len() != total {
        return Err(bad(&format!("corrupt ZIP: EOCD claims {total} entries, central directory has {}", out.len())));
    }
    Ok(out)
}


// ---- legacy ZIP name decoding (CP1256 Persian / CP1252 fallback) ----
const CP1256_HIGH: [u32; 128] = [0x20ac,0x067e,0x201a,0x0192,0x201e,0x2026,0x2020,0x2021,0x02c6,0x2030,0x0679,0x2039,0x0152,0x0686,0x0698,0x0688,0x06af,0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,0x06a9,0x2122,0x0691,0x203a,0x0153,0x200c,0x200d,0x06ba,0x00a0,0x060c,0x00a2,0x00a3,0x00a4,0x00a5,0x00a6,0x00a7,0x00a8,0x00a9,0x06be,0x00ab,0x00ac,0x00ad,0x00ae,0x00af,0x00b0,0x00b1,0x00b2,0x00b3,0x00b4,0x00b5,0x00b6,0x00b7,0x00b8,0x00b9,0x061b,0x00bb,0x00bc,0x00bd,0x00be,0x061f,0x06c1,0x0621,0x0622,0x0623,0x0624,0x0625,0x0626,0x0627,0x0628,0x0629,0x062a,0x062b,0x062c,0x062d,0x062e,0x062f,0x0630,0x0631,0x0632,0x0633,0x0634,0x0635,0x0636,0x00d7,0x0637,0x0638,0x0639,0x063a,0x0640,0x0641,0x0642,0x0643,0x00e0,0x0644,0x00e2,0x0645,0x0646,0x0647,0x0648,0x00e7,0x00e8,0x00e9,0x00ea,0x00eb,0x0649,0x064a,0x00ee,0x00ef,0x064b,0x064c,0x064d,0x064e,0x00f4,0x064f,0x0650,0x00f7,0x0651,0x00f9,0x0652,0x00fb,0x00fc,0x200e,0x200f,0x06d2];
const CP1252_HIGH: [u32; 128] = [0x20ac,0xfffd,0x201a,0x0192,0x201e,0x2026,0x2020,0x2021,0x02c6,0x2030,0x0160,0x2039,0x0152,0xfffd,0x017d,0xfffd,0xfffd,0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,0x02dc,0x2122,0x0161,0x203a,0x0153,0xfffd,0x017e,0x0178,0x00a0,0x00a1,0x00a2,0x00a3,0x00a4,0x00a5,0x00a6,0x00a7,0x00a8,0x00a9,0x00aa,0x00ab,0x00ac,0x00ad,0x00ae,0x00af,0x00b0,0x00b1,0x00b2,0x00b3,0x00b4,0x00b5,0x00b6,0x00b7,0x00b8,0x00b9,0x00ba,0x00bb,0x00bc,0x00bd,0x00be,0x00bf,0x00c0,0x00c1,0x00c2,0x00c3,0x00c4,0x00c5,0x00c6,0x00c7,0x00c8,0x00c9,0x00ca,0x00cb,0x00cc,0x00cd,0x00ce,0x00cf,0x00d0,0x00d1,0x00d2,0x00d3,0x00d4,0x00d5,0x00d6,0x00d7,0x00d8,0x00d9,0x00da,0x00db,0x00dc,0x00dd,0x00de,0x00df,0x00e0,0x00e1,0x00e2,0x00e3,0x00e4,0x00e5,0x00e6,0x00e7,0x00e8,0x00e9,0x00ea,0x00eb,0x00ec,0x00ed,0x00ee,0x00ef,0x00f0,0x00f1,0x00f2,0x00f3,0x00f4,0x00f5,0x00f6,0x00f7,0x00f8,0x00f9,0x00fa,0x00fb,0x00fc,0x00fd,0x00fe,0x00ff];
fn decode_legacy(bytes: &[u8], table: &[u32; 128]) -> String {
    bytes.iter().map(|&b| if b < 128 { b as char } else { char::from_u32(table[(b - 128) as usize]).unwrap_or('\u{fffd}') }).collect()
}
/// Decode a ZIP entry name: UTF-8 flag honored; otherwise valid UTF-8,
/// else CP1256 when it yields Arabic (legacy Persian zips), else CP1252.
pub fn decode_zip_name(bytes: &[u8], utf8_flag: bool) -> String {
    if utf8_flag || std::str::from_utf8(bytes).is_ok() {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let fa = decode_legacy(bytes, &CP1256_HIGH);
    if fa.chars().any(|c| ('\u{0600}'..='\u{06ff}').contains(&c)) {
        return fa;
    }
    decode_legacy(bytes, &CP1252_HIGH)
}
/// Escape control characters for terminal display (ESC/newline in names).
pub fn sanitize_display(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_control() { out.push_str(&format!("\\u{:04x}", c as u32)); } else { out.push(c); }
    }
    out
}

fn sevenz_password() -> sevenz_rust::Password {
    match password() {
        Some(pw) => sevenz_rust::Password::from(pw.as_str()),
        None => sevenz_rust::Password::empty(),
    }
}

/// Validate a single compressed stream by decoding it fully; returns size.
fn validate_stream(path: &Path, f: Format) -> io::Result<u64> {
    let file = File::open(path)?;
    let mut reader: Box<dyn Read> = match f {
        Format::Gz => Box::new(flate2::read::MultiGzDecoder::new(file)),
        Format::Bz2 => Box::new(bzip2::read::MultiBzDecoder::new(file)),
        Format::Xz => Box::new(xz2::read::XzDecoder::new(file)),
        Format::Zst => Box::new(zstd::Decoder::new(file)?),
        _ => return Err(bad("not a single stream")),
    };
    io::copy(&mut reader, &mut io::sink())
}

fn list(path: &Path) -> io::Result<()> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, list);
    }
    match detect(path)? {
        Format::Zip => {
            let entries = zip_cd_entries(path)?;
            println!("{:>12} {:>12}  Name", "Size", "Packed");
            let mut files = 0;
            for (size, packed, name, is_dir, ..) in &entries {
                if !is_dir { files += 1; }
                println!("{size:>12} {packed:>12}  {}", sanitize_display(name));
            }
            println!("{files} files");
        }
        Format::SevenZ => {
            // Header-only listing: entries() does not decompress data.
            let reader = sevenz_rust::SevenZReader::open(path, sevenz_password())
                .map_err(io::Error::other)?;
            let mut count = 0;
            for entry in &reader.archive().files {
                println!("{:>12}  {}", entry.size(), sanitize_display(entry.name()));
                if !entry.is_directory() { count += 1; }
            }
            println!("{count} files");
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            let mut count = 0;
            for e in ar.entries()? {
                let e = e?;
                if e.header().entry_type().is_file() { count += 1; }
                println!("{:>12}  {}", e.size(), sanitize_display(&e.path()?.display().to_string()));
            }
            println!("{count} files");
        }
        Format::Rar => {
            let (entries, files) = rar_list(path)?;
            for e in &entries { println!("{}", sanitize_display(e)); }
            println!("{files} files");
        }
        f => {
            let size = validate_stream(path, f)?;
            println!("{:>12}  {}", size, path.file_stem().unwrap_or_default().to_string_lossy());
            println!("1 files");
        }
    }
    Ok(())
}

fn tar_reader(path: &Path, f: Format) -> io::Result<Box<dyn Read>> {
    let file = File::open(path)?;
    Ok(match f {
        Format::Tar => Box::new(file),
        Format::TarGz => Box::new(flate2::read::MultiGzDecoder::new(file)),
        Format::TarBz2 => Box::new(bzip2::read::MultiBzDecoder::new(file)),
        Format::TarXz => Box::new(xz2::read::XzDecoder::new(file)),
        Format::TarZst => Box::new(zstd::Decoder::new(file)?),
        _ => return Err(bad("not a tar archive")),
    })
}

fn check_component(name: &str) -> io::Result<()> {
    // Colon: drive/ADS on Windows. On Unix a:b.txt is a legal name and
    // must roundtrip; only reject drive-letter forms there.
    #[cfg(windows)]
    if name.contains(':') {
        return Err(bad(&format!("unsafe path in archive: {name}")));
    }
    #[cfg(not(windows))]
    if name.len() >= 2 && name.as_bytes()[1] == b':' && name.as_bytes()[0].is_ascii_alphabetic() && (name.len() == 2 || matches!(name.as_bytes()[2], b'/' | b'\\')) {
        return Err(bad(&format!("unsafe path in archive: {name}")));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(bad(&format!("unsafe path in archive (trailing dot/space): {name}")));
    }
    let stem = name.split('.').next().unwrap_or("").trim().to_uppercase();
    if ["CON","PRN","AUX","NUL","COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9","LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9"].contains(&stem.as_str()) {
        return Err(bad(&format!("reserved name in archive: {name}")));
    }
    Ok(())
}

/// Join an archive entry name onto dest, rejecting traversal, absolute
/// paths, drive letters, ADS colons and reserved device names.
/// Backslashes are treated as separators too.
fn safe_join(dest: &Path, name: &str) -> io::Result<PathBuf> {
    // Backslash is a separator on Windows; on Unix it is a legal filename
    // character, but "..\\" traversal forms are still refused everywhere.
    #[cfg(windows)]
    let normalized = name.replace('\\', "/");
    #[cfg(not(windows))]
    let normalized = {
        if name.split('\\').any(|c| c == "..") || name.starts_with('\\') {
            return Err(bad(&format!("unsafe path in archive: {name}")));
        }
        name.to_string()
    };
    let mut out = dest.to_path_buf();
    let mut any = false;
    for part in normalized.split('/') {
        if part.is_empty() || part == "." { continue; }
        if part == ".." {
            return Err(bad(&format!("unsafe path in archive: {name}")));
        }
        check_component(part)?;
        out.push(part);
        any = true;
    }
    if !any {
        return Err(bad(&format!("unsafe path in archive: {name}")));
    }
    ensure_no_symlink_escape(dest, &out)?;
    Ok(out)
}

/// Refuse extraction through a pre-existing symlink component that points
/// outside the destination (lexical checks alone miss this).
fn ensure_no_symlink_escape(dest: &Path, target: &Path) -> io::Result<()> {
    let dest_canon = fs::canonicalize(dest).unwrap_or_else(|_| canonical_or_abs(dest));
    let rel = target.strip_prefix(dest).unwrap_or(target);
    let mut cur = dest.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                let resolved = fs::canonicalize(&cur)
                    .map_err(|e| bad(&format!("cannot resolve symlink {}: {e}", cur.display())))?;
                if !resolved.starts_with(&dest_canon) {
                    return Err(bad(&format!(
                        "refusing to extract through symlink {} -> {} (outside destination)",
                        cur.display(), resolved.display()
                    )));
                }
            }
            Ok(_) => {}
            Err(_) => break, // deeper components cannot exist yet
        }
    }
    Ok(())
}

/// Claim an extraction target; duplicate / case-colliding / flat-colliding
/// entries warn and skip instead of silently overwriting.
fn claim_target(seen: &mut HashSet<String>, target: &Path, name: &str) -> bool {
    let key = target.to_string_lossy().to_lowercase();
    if !seen.insert(key) {
        eprintln!("warning: duplicate/colliding entry skipped: {}", sanitize_display(name));
        return false;
    }
    true
}

fn flat_target(dest: &Path, name: &str) -> io::Result<PathBuf> {
    #[cfg(windows)]
    let normalized = name.replace('\\', "/");
    #[cfg(not(windows))]
    let normalized = name.to_string();
    let base = normalized.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if base.is_empty() || base == "." || base == ".." {
        return Err(bad(&format!("unsafe path in archive: {name}")));
    }
    check_component(base)?;
    let out = dest.join(base);
    ensure_no_symlink_escape(dest, &out)?;
    Ok(out)
}

#[derive(Default)]
struct Stats {
    ok: usize,
    failed: usize,
    skipped: usize,
}
impl Stats {
    fn fail(&mut self, name: &str, e: &io::Error) {
        eprintln!("error: {name}: {e}");
        self.failed += 1;
    }
    fn finish(self, what: &str) -> io::Result<()> {
        if self.failed > 0 {
            println!("{what}: {} extracted, {} failed, {} skipped", self.ok, self.failed, self.skipped);
            return Err(bad(&format!("{} of {} entries failed", self.failed, self.ok + self.failed)));
        }
        if self.skipped > 0 {
            println!("{what}: {} extracted, {} skipped", self.ok, self.skipped);
        }
        Ok(())
    }
}

fn apply_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = mode & 0o777;
        if mode != 0 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn disk_mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).map(|m| m.mode() & 0o7777).unwrap_or(0o644)
    }
    #[cfg(not(unix))]
    {
        if path.is_dir() { 0o755 } else { 0o644 }
    }
}

/// Entry target honoring path mode: full paths, -ep (flat), -ep1 (strip
/// the base folder). `keep_paths=false` (the `e` command) forces flat.
fn target_for(dest: &Path, name: &str, keep_paths: bool, is_dir: bool) -> io::Result<PathBuf> {
    let mode = if keep_paths { path_mode() } else { 1 };
    match mode {
        // -ep: files flat in dest; directory entries create nothing
        1 if is_dir => Ok(dest.to_path_buf()),
        1 => flat_target(dest, name),
        2 => {
            let normalized = name.replace('\\', "/");
            let trimmed = normalized.trim_matches('/');
            match trimmed.split_once('/') {
                Some((_, rest)) if !rest.is_empty() => safe_join(dest, rest),
                Some(_) => Ok(dest.to_path_buf()), // the base folder itself
                None if is_dir => Ok(dest.to_path_buf()), // base folder entry
                None => safe_join(dest, trimmed),
            }
        }
        _ => safe_join(dest, name),
    }
}

/// Resolve a file target under the overwrite mode. Ok(None) = skip this
/// entry (-o- and it exists). -or picks `name (1).ext`, `name (2).ext`...
fn resolve_target(target: &Path) -> io::Result<Option<PathBuf>> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    match fs::symlink_metadata(target) {
        Err(_) => Ok(Some(target.to_path_buf())),
        Ok(m) if m.is_dir() => Err(bad(&format!("{} is a directory", target.display()))),
        Ok(_) => match overwrite_mode() {
            OverwriteMode::Overwrite => {
                fs::remove_file(target)?;
                Ok(Some(target.to_path_buf()))
            }
            OverwriteMode::Skip => {
                println!("skipping existing {}", target.display());
                Ok(None)
            }
            OverwriteMode::Rename => {
                let parent = target.parent().map(|p| p.to_path_buf()).unwrap_or_default();
                let stem = target.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                let ext = target.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
                for n in 1..10000 {
                    let cand = parent.join(format!("{stem} ({n}){ext}"));
                    if fs::symlink_metadata(&cand).is_err() {
                        return Ok(Some(cand));
                    }
                }
                Err(bad(&format!("cannot find free name for {}", target.display())))
            }
        },
    }
}

/// Read one ZIP entry via its local header (first duplicate wins; the
/// zip crate index resolves duplicate names to the last occurrence).
fn read_zip_raw_entry(path: &Path, local_off: u64, comp_size: u64, method: u16) -> io::Result<Vec<u8>> {
    let data = fs::read(path)?;
    let offset = zip_offset(path).unwrap_or(0) as usize;
    let hdr = offset + local_off as usize;
    if hdr + 30 > data.len() || &data[hdr..hdr + 4] != b"PK\x03\x04" {
        return Err(bad("corrupt ZIP local header"));
    }
    let flags = u16le(&data, hdr + 6);
    if flags & 0x01 != 0 || method == 99 {
        return Err(bad("encrypted duplicate entry cannot be raw-extracted"));
    }
    let name_len = u16le(&data, hdr + 26) as usize;
    let extra_len = u16le(&data, hdr + 28) as usize;
    let start = hdr + 30 + name_len + extra_len;
    let end = start.checked_add(comp_size as usize).map(|e| e.min(data.len())).unwrap_or(data.len());
    if start > end { return Err(bad("corrupt ZIP entry bounds")); }
    let slice = &data[start..end];
    let mut out = Vec::new();
    match method {
        0 => out.extend_from_slice(slice),
        8 => { io::copy(&mut flate2::read::DeflateDecoder::new(slice), &mut out)?; }
        12 => { io::copy(&mut bzip2::read::BzDecoder::new(slice), &mut out)?; }
        95 => { io::copy(&mut xz2::read::XzDecoder::new(slice), &mut out)?; }
        93 => { let mut d = zstd::Decoder::new(slice)?; io::copy(&mut d, &mut out)?; }
        _ => return Err(bad(&format!("unsupported ZIP method {method}"))),
    }
    Ok(out)
}

pub fn extract(path: &Path, dest: PathBuf, keep_paths: bool) -> io::Result<()> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, |p| extract(p, dest.clone(), keep_paths));
    }
    let format = detect(path)?;
    fs::create_dir_all(&dest)
        .map_err(|e| bad(&format!("cannot create destination {}: {e}", dest.display())))?;
    let mut stats = Stats::default();
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    let mut seen_targets: HashSet<String> = HashSet::new();
    match format {
        Format::Zip => {
            // Central-directory names carry legacy decoding (CP1256 etc).
            let cd_entries = zip_cd_entries(path)?;
            let mut z = open_zip(path)?;
            for (i, cd) in cd_entries.iter().enumerate() {
                let name = cd.2.clone();
                let cd_is_dir = cd.3;
                // Duplicate/colliding targets warn+skip before opening
                // (the zip crate index also dedupes duplicate names).
                if !cd_is_dir {
                    if let Ok(t) = target_for(&dest, &name, keep_paths, false) {
                        if !claim_target(&mut seen_targets, &t, &name) {
                            stats.skipped += 1;
                            continue;
                        }
                    }
                }
                let dup_count = cd_entries.iter().filter(|e| e.2 == name).count();
                if dup_count > 1 && !cd_is_dir {
                    // First occurrence via raw local header.
                    let result = (|| -> io::Result<bool> {
                        let target = target_for(&dest, &name, keep_paths, false)?;
                        let Some(target) = resolve_target(&target)? else { return Ok(false) };
                        let bytes = read_zip_raw_entry(path, cd.6, cd.1, cd.7)?;
                        fs::write(&target, &bytes)?;
                        apply_mode(&target, cd.8);
                        println!("{}", target.display());
                        Ok(true)
                    })();
                    match result {
                        Ok(true) => stats.ok += 1,
                        Ok(false) => stats.skipped += 1,
                        Err(e) => stats.fail(&name, &e),
                    }
                    continue;
                }
                if i >= z.len() {
                    eprintln!("warning: duplicate entry skipped: {}", sanitize_display(&name));
                    stats.skipped += 1;
                    continue;
                }
                let result = (|| -> io::Result<bool> {
                    let mut e = zip_entry(&mut z, i)?;
                    let mode = e.unix_mode().unwrap_or(0);
                    let ftype = mode & 0o170000;
                    if ftype == 0o120000 || (ftype != 0 && ftype != 0o100000 && ftype != 0o040000) {
                        println!("skipping special file {name}");
                        return Ok(false);
                    }
                    let target = target_for(&dest, &name, keep_paths, e.is_dir())?;
                    if e.is_dir() {
                        fs::create_dir_all(&target)?;
                        if target != dest {
                            dir_modes.push((target, mode));
                        }
                    } else {
                        let Some(target) = resolve_target(&target)? else {
                            return Ok(false);
                        };
                        let mut out = File::create(&target)?;
                        if let Err(err) = io::copy(&mut e, &mut out) {
                            drop(out);
                            remove_partial(&target);
                            return Err(err);
                        }
                        drop(out);
                        apply_mode(&target, mode);
                        println!("{}", target.display());
                    }
                    Ok(true)
                })();
                match result {
                    Ok(true) => stats.ok += 1,
                    Ok(false) => stats.skipped += 1,
                    Err(e) => stats.fail(&name, &e),
                }
            }
        }
        Format::SevenZ => {
            let mut reader = sevenz_rust::SevenZReader::open(path, sevenz_password())
                .map_err(io::Error::other)?;
            let dest_ref = &dest;
            let stats_ref = &mut stats;
            let dir_modes_ref = &mut dir_modes;
            let seen_ref = &mut seen_targets;
            let overall = reader.for_each_entries(|entry, r| {
                let name = entry.name().to_string();
                let mode = if entry.has_windows_attributes {
                    (entry.windows_attributes >> 16) & 0o7777
                } else { 0 };
                let result = (|| -> io::Result<bool> {
                    let target = target_for(dest_ref, &name, keep_paths, entry.is_directory())?;
                    if !entry.is_directory() && !claim_target(seen_ref, &target, &name) {
                        io::copy(r, &mut io::sink())?;
                        return Ok(false);
                    }
                    if entry.is_directory() {
                        fs::create_dir_all(&target)?;
                        if target != *dest_ref {
                            dir_modes_ref.push((target, mode));
                        }
                        io::copy(r, &mut io::sink())?;
                    } else {
                        let Some(target) = resolve_target(&target)? else {
                            io::copy(r, &mut io::sink())?;
                            return Ok(false);
                        };
                        let mut out = File::create(&target)?;
                        if let Err(err) = io::copy(r, &mut out) {
                            drop(out);
                            remove_partial(&target);
                            return Err(err);
                        }
                        drop(out);
                        apply_mode(&target, mode);
                        println!("{}", target.display());
                    }
                    Ok(true)
                })();
                match result {
                    Ok(true) => stats_ref.ok += 1,
                    Ok(false) => stats_ref.skipped += 1,
                    Err(e) => {
                        // drain remaining entry data so iteration can continue
                        let _ = io::copy(r, &mut io::sink());
                        stats_ref.fail(&name, &e);
                    }
                }
                Ok(true)
            });
            if let Err(e) = overall {
                if stats.ok == 0 && stats.failed == 0 {
                    return Err(io::Error::other(e));
                }
                stats.fail("archive", &io::Error::other(e));
            }
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            let entries = ar.entries()?;
            for entry in entries {
                let mut e = match entry {
                    Ok(e) => e,
                    Err(err) => { stats.fail("tar entry", &err); break; }
                };
                let p = match e.path() {
                    Ok(p) => p.into_owned(),
                    Err(err) => { stats.fail("tar entry", &err); continue; }
                };
                let name = p.to_string_lossy().into_owned();
                let etype = e.header().entry_type();
                if etype.is_symlink() || etype.is_hard_link() {
                    println!("skipping link {name}");
                    stats.skipped += 1;
                    continue;
                }
                if !etype.is_file() && !etype.is_dir() {
                    println!("skipping special file {name}");
                    stats.skipped += 1;
                    continue;
                }
                let mode = e.header().mode().unwrap_or(0);
                let result = (|| -> io::Result<bool> {
                    let target = target_for(&dest, &name, keep_paths, etype.is_dir())?;
                    if !etype.is_dir() && !claim_target(&mut seen_targets, &target, &name) {
                        return Ok(false);
                    }
                    if etype.is_dir() {
                        fs::create_dir_all(&target)?;
                        if target != dest {
                            dir_modes.push((target, mode));
                        }
                    } else {
                        let Some(target) = resolve_target(&target)? else {
                            return Ok(false);
                        };
                        let mut out = File::create(&target)?;
                        let expected = e.size();
                        match io::copy(&mut e, &mut out) {
                            Ok(n) if n == expected => {}
                            Ok(n) => {
                                drop(out);
                                remove_partial(&target);
                                return Err(bad(&format!("truncated tar entry: {n} of {expected} bytes")));
                            }
                            Err(err) => {
                                drop(out);
                                remove_partial(&target);
                                return Err(err);
                            }
                        }
                        drop(out);
                        apply_mode(&target, mode);
                        println!("{}", target.display());
                    }
                    Ok(true)
                })();
                match result {
                    Ok(true) => stats.ok += 1,
                    Ok(false) => stats.skipped += 1,
                    Err(err) => stats.fail(&name, &err),
                }
            }
        }
        Format::Rar => {
            rar_extract(path, &dest, keep_paths, &mut stats, &mut dir_modes, &mut seen_targets)?;
        }
        f => {
            let stem = path.file_stem().unwrap_or_default();
            let target = dest.join(stem);
            let file = File::open(path)?;
            let mut reader: Box<dyn Read> = match f {
                Format::Gz => Box::new(flate2::read::MultiGzDecoder::new(file)),
                Format::Bz2 => Box::new(bzip2::read::MultiBzDecoder::new(file)),
                Format::Xz => Box::new(xz2::read::XzDecoder::new(file)),
                Format::Zst => Box::new(zstd::Decoder::new(file)?),
                _ => unreachable!(),
            };
            match resolve_target(&target)? {
                None => stats.skipped += 1,
                Some(target) => {
                    let mut out = File::create(&target)?;
                    if let Err(err) = io::copy(&mut reader, &mut out) {
                        drop(out);
                        remove_partial(&target);
                        return Err(err);
                    }
                    println!("{}", target.display());
                    stats.ok += 1;
                }
            }
        }
    }
    // apply directory modes deepest-first so read-only dirs don't block children
    dir_modes.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
    for (p, mode) in dir_modes {
        apply_mode(&p, mode);
    }
    stats.finish("extract")
}

// ---- creation ----

struct CollectEntry {
    disk: PathBuf,
    name: String,
    is_dir: bool,
    mode: u32,
}

/// Sanitize an input path into a safe relative archive name:
/// strips leading /, drive letters, ./ and ../ components.
fn archive_name(input: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    #[cfg(windows)]
    let parts_iter: Vec<&str> = input.split(['/', '\\']).collect();
    #[cfg(not(windows))]
    let parts_iter: Vec<&str> = input.split('/').collect();
    for part in parts_iter {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        if part.len() == 2 && part.ends_with(':') && part[..1].chars().all(|c| c.is_ascii_alphabetic()) {
            continue; // drive letter
        }
        parts.push(part);
    }
    parts.join("/")
}

fn canonical_or_abs(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir().unwrap_or_default().join(p)
    };
    // normalize . and .. lexically
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => { out.pop(); }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Validate inputs and collect the full entry list BEFORE creating any
/// output file, so failures never leave an empty archive behind.
fn collect_entries(archive: &Path, inputs: &[String]) -> io::Result<Vec<CollectEntry>> {
    let archive_abs = canonical_or_abs(archive);
    let mut out: Vec<CollectEntry> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

    fn push(
        out: &mut Vec<CollectEntry>,
        seen: &mut HashSet<String>,
        archive_abs: &Path,
        disk: PathBuf,
        name: String,
        is_dir: bool,
    ) {
        if name.is_empty() {
            return;
        }
        if is_dir && files_only() {
            return; // mf: files only, no directory entries
        }
        // -ep: store base names only. -ep1: strip the base folder.
        let name = match path_mode() {
            1 => name.rsplit('/').next().unwrap_or(&name).to_string(),
            2 => match name.split_once('/') {
                Some((_, rest)) if !rest.is_empty() => rest.to_string(),
                _ => name,
            },
            _ => name,
        };
        if name.is_empty() {
            return;
        }
        if !is_dir && canonical_or_abs(&disk) == archive_abs {
            eprintln!("warning: excluding the output archive itself: {}", disk.display());
            return;
        }
        if !seen.insert(name.clone()) {
            eprintln!("warning: duplicate input skipped: {name}");
            return;
        }
        let mode = disk_mode(&disk);
        out.push(CollectEntry { disk, name, is_dir, mode });
    }

    fn walk(
        out: &mut Vec<CollectEntry>,
        seen: &mut HashSet<String>,
        visited: &mut HashSet<PathBuf>,
        archive_abs: &Path,
        disk: &Path,
        name: &str,
    ) -> io::Result<()> {
        let canon = canonical_or_abs(disk);
        if !visited.insert(canon) {
            eprintln!("warning: directory loop skipped: {}", disk.display());
            return Ok(());
        }
        let mut children: Vec<PathBuf> = Vec::new();
        for e in fs::read_dir(disk)? {
            children.push(e?.path());
        }
        children.sort();
        for child in children {
            let fname = child.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let child_name = if name.is_empty() { fname } else { format!("{name}/{fname}") };
            let meta = fs::symlink_metadata(&child)?;
            if meta.file_type().is_symlink() {
                match fs::metadata(&child) {
                    Ok(m) if m.is_dir() => {
                        if !recurse() {
                            continue; // -r-: do not descend into subdirectories
                        }
                        eprintln!("warning: following symlink to directory: {}", child.display());
                        push(out, seen, archive_abs, child.clone(), child_name.clone(), true);
                        walk(out, seen, visited, archive_abs, &child, &child_name)?;
                    }
                    Ok(_) => {
                        eprintln!("warning: following symlink: {}", child.display());
                        push(out, seen, archive_abs, child, child_name, false);
                    }
                    Err(e) => {
                        eprintln!("warning: skipping broken symlink {}: {e}", child.display());
                    }
                }
            } else if meta.is_dir() {
                if !recurse() {
                    continue; // -r-: subdirectories and their contents are skipped
                }
                push(out, seen, archive_abs, child.clone(), child_name.clone(), true);
                walk(out, seen, visited, archive_abs, &child, &child_name)?;
            } else if meta.is_file() {
                push(out, seen, archive_abs, child, child_name, false);
            } else {
                eprintln!("warning: skipping special file: {}", child.display());
            }
        }
        Ok(())
    }

    for input in inputs {
        let p = Path::new(input);
        let meta = fs::symlink_metadata(p)
            .map_err(|_| bad(&format!("input not found: {input}")))?;
        let name = archive_name(input);
        if meta.file_type().is_symlink() {
            let m = fs::metadata(p)
                .map_err(|e| bad(&format!("broken symlink {input}: {e}")))?;
            eprintln!("warning: following symlink: {input}");
            if m.is_dir() {
                push(&mut out, &mut seen, &archive_abs, p.to_path_buf(), name.clone(), true);
                walk(&mut out, &mut seen, &mut visited_dirs, &archive_abs, p, &name)?;
            } else {
                let name = if name.is_empty() {
                    p.file_name().unwrap_or_default().to_string_lossy().into_owned()
                } else { name };
                push(&mut out, &mut seen, &archive_abs, p.to_path_buf(), name, false);
            }
        } else if meta.is_dir() {
            // "." or "/" -> archive children at top level, no prefix entry
            if !name.is_empty() {
                push(&mut out, &mut seen, &archive_abs, p.to_path_buf(), name.clone(), true);
            }
            walk(&mut out, &mut seen, &mut visited_dirs, &archive_abs, p, &name)?;
        } else if meta.is_file() {
            let name = if name.is_empty() {
                p.file_name().unwrap_or_default().to_string_lossy().into_owned()
            } else { name };
            push(&mut out, &mut seen, &archive_abs, p.to_path_buf(), name, false);
        } else {
            return Err(bad(&format!("not a regular file: {input}")));
        }
    }
    if out.is_empty() {
        return Err(bad("nothing to archive"));
    }
    Ok(out)
}

fn check_create_target(archive: &Path) -> io::Result<()> {
    // symlink_metadata: a broken symlink still counts as existing and
    // must not be silently followed to its target.
    if fs::symlink_metadata(archive).is_ok() && !force() {
        return Err(bad(&format!(
            "{} already exists (use --force to overwrite)",
            archive.display()
        )));
    }
    if let Some(parent) = archive.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Err(bad(&format!("destination directory does not exist: {}", parent.display())));
        }
    }
    if force() {
        if let Ok(m) = fs::symlink_metadata(archive) {
            if m.file_type().is_symlink() {
                fs::remove_file(archive)?; // never write through a symlink
            }
        }
    }
    Ok(())
}

pub fn create_archive(archive: &Path, inputs: &[String]) -> io::Result<()> {
    // Post-creation switches (-z comment, -rr recovery record, -t test
    // after archiving, -sfx convert) run once, in the outermost call;
    // volume/temp inner calls skip them via RUSTAR_POST_ACTIVE.
    if env::var("RUSTAR_POST_ACTIVE").is_ok() {
        return create_archive_inner(archive, inputs);
    }
    env::remove_var("RUSTAR_POST_DONE");
    // -sfx with an .exe target: build the ZIP payload first, then convert.
    let sfx_exe_target = env::var("RUSTAR_SFX").is_ok_and(|v| v == "1")
        && archive.file_name().unwrap_or_default().to_string_lossy().to_lowercase().ends_with(".exe");
    let build_path;
    let archive = if sfx_exe_target {
        if fs::symlink_metadata(archive).is_ok() && !force() {
            return Err(bad(&format!("{} already exists (use -y to overwrite)", archive.display())));
        }
        build_path = archive.with_extension("zip");
        &build_path
    } else {
        archive
    };
    validate_create_switches(archive)?;
    env::set_var("RUSTAR_POST_ACTIVE", "1");
    let built = create_archive_inner(archive, inputs);
    env::remove_var("RUSTAR_POST_ACTIVE");
    built?;
    post_create(archive)?;
    env::set_var("RUSTAR_POST_DONE", "1");
    Ok(())
}

/// Refuse switch/format combinations we cannot honor, before creating
/// anything, so a guarantee is never silently false.
fn validate_create_switches(archive: &Path) -> io::Result<()> {
    let name = archive.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let is_rar = name.ends_with(".rar");
    let is_zip = name.ends_with(".zip");
    let is_7z = name.ends_with(".7z");
    if header_encrypt() {
        if password().is_none() {
            return Err(bad("-hp needs a password: use -hp<password> or set RUSTAR_PASSWORD"));
        }
        if is_zip {
            return Err(bad(
                "-hp cannot encrypt ZIP file names (ZIP AES encrypts data only, names stay visible); use -p<password> for data-only ZIP encryption, or .7z with -hp for encrypted names+data",
            ));
        }
        if is_rar {
            return Err(bad(
                "-hp header encryption is not supported for RAR creation (store-only writer, no encryption); use .7z with -hp for encrypted names+data",
            ));
        }
        if !is_7z {
            return Err(bad("-hp header encryption is only supported for .7z archives"));
        }
    }
    if password().is_some() && is_rar {
        return Err(bad(
            "password encryption is not supported for RAR creation (store-only writer); use .zip/.7z with -p, or .7z with -hp",
        ));
    }
    if env::var("RUSTAR_SFX").is_ok_and(|v| v == "1") {
        if !is_zip {
            return Err(bad("-sfx conversion is only supported for ZIP archives (the built-in stub extracts a ZIP payload)"));
        }
        if volume_size().is_some() {
            return Err(bad("-sfx cannot be combined with volumes (-v)"));
        }
    }
    if env::var("RUSTAR_RR").is_ok() {
        if volume_size().is_some() {
            return Err(bad("-rr recovery record cannot be combined with volumes (-v); use rv to create recovery volumes"));
        }
        if !is_zip && !is_rar {
            return Err(bad("-rr recovery record is only supported for ZIP and RAR archives"));
        }
    }
    if comment_requested() {
        if volume_size().is_some() {
            return Err(bad("-z archive comment cannot be combined with volumes (-v)"));
        }
        if !is_zip && !is_rar {
            return Err(bad("-z archive comment is only supported for ZIP and RAR archives"));
        }
        // Read it now so a missing comment file fails before creation.
        let _ = comment_text_from_env()?;
    }
    Ok(())
}

fn comment_requested() -> bool {
    env::var("RUSTAR_COMMENT_FILE").is_ok_and(|v| !v.is_empty())
        || env::var("RUSTAR_COMMENT_STDIN").is_ok_and(|v| v == "1")
}

/// Comment text from -z[file] / bare -z (stdin), read once and cached.
fn comment_text_from_env() -> io::Result<Option<String>> {
    if let Ok(text) = env::var("RUSTAR_COMMENT_TEXT") {
        return Ok(Some(text));
    }
    let text = if let Ok(file) = env::var("RUSTAR_COMMENT_FILE") {
        if file.is_empty() {
            return Ok(None);
        }
        fs::read_to_string(&file)
            .map_err(|e| bad(&format!("cannot read comment file {file}: {e}")))?
    } else if env::var("RUSTAR_COMMENT_STDIN").is_ok_and(|v| v == "1") {
        let mut text = String::new();
        io::stdin().read_to_string(&mut text)?;
        text
    } else {
        return Ok(None);
    };
    let text = text.trim_end_matches(['\n', '\r']).to_string();
    env::set_var("RUSTAR_COMMENT_TEXT", &text);
    Ok(Some(text))
}

/// -z / -rr / -t / -sfx steps after an archive was created or updated.
fn post_create(archive: &Path) -> io::Result<()> {
    if let Some(text) = comment_text_from_env()? {
        set_comment_dispatch(archive, &text)?;
        println!("comment set on {}", archive.display());
    }
    if let Ok(pct) = env::var("RUSTAR_RR") {
        let pct: u32 = pct.parse().unwrap_or(5);
        if pct > 0 {
            protect(archive, pct)?;
        }
    }
    if env::var("RUSTAR_TEST_AFTER").is_ok_and(|v| v == "1") {
        // With volumes the archive itself does not exist; test part 1.
        let target = if volume_size().is_some() {
            PathBuf::from(format!("{}.001", archive.display()))
        } else {
            archive.to_path_buf()
        };
        test(&target)?;
    }
    if env::var("RUSTAR_SFX").is_ok_and(|v| v == "1") {
        convert_to_sfx(archive)?;
    }
    Ok(())
}

fn create_archive_inner(archive: &Path, inputs: &[String]) -> io::Result<()> {
    if let Some(m) = method() {
        if !matches!(m.as_str(), "store" | "deflate" | "bzip2" | "xz" | "zstd" | "lzma2") {
            return Err(bad(&format!("unknown method {m} (store|deflate|bzip2|xz|zstd|lzma2)")));
        }
    }
    let name = archive.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let is_tar_name = [".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tzst"]
        .iter().any(|e| name.ends_with(e));
    let is_rar = name.ends_with(".rar");
    if !name.ends_with(".zip") && !name.ends_with(".7z") && !is_rar && !is_tar_name {
        return Err(bad("unknown archive extension (use .zip, .7z, .rar, .tar, .tar.gz/.tgz, .tar.bz2/.tbz2, .tar.xz/.txz, .tar.zst)"));
    }
    validate_create_switches(archive)?;
    if password().is_some() && is_tar_name {
        return Err(bad("tar formats cannot be encrypted; use zip or 7z for password protection"));
    }
    if is_rar {
        if let Some(m) = env::var("RUSTAR_METHOD").ok().filter(|m| !m.is_empty() && m != "default") {
            if m != "store" {
                return Err(bad(&format!(
                    "method {m} is not supported for RAR creation (store only, -m0); use .zip or .7z for compression"
                )));
            }
        }
        if env::var("RUSTAR_LEVEL").ok().and_then(|v| v.parse::<i64>().ok()).is_some_and(|l| l > 0) {
            eprintln!("note: RAR creation is store-only (no compression); ignoring compression level");
        }
    }
    // Volume splitting: build the whole archive to a temp sibling, then
    // slice it into archive.001, archive.002, ...
    if let Some(size) = volume_size() {
        if env::var("RUSTAR_VOLUME_ACTIVE").is_err() {
            if env::var("RUSTAR_UPDATE").is_ok_and(|v| v == "1") {
                return Err(bad("-u update mode cannot be combined with volumes (-v)"));
            }
            return create_volumes(archive, inputs, size);
        }
    }
    // -u update mode, and plain `a`/`m` onto an existing archive, add or
    // replace entries instead of failing / overwriting the whole archive.
    // (-y/--force still overwrites from scratch, as before.)
    let update_mode = env::var("RUSTAR_UPDATE").is_ok_and(|v| v == "1");
    let cli_add = env::var("RUSTAR_CLI_ADD").is_ok_and(|v| v == "1");
    if archive.is_file() && !force() && (update_mode || cli_add) {
        return update_archive(archive, inputs, false);
    }
    check_create_target(archive)?;
    let entries = collect_entries(archive, inputs)?;
    if is_rar {
        return create_rar5(archive, &entries);
    }
    if name.ends_with(".7z") {
        return create_7z(archive, &entries);
    }
    if is_tar_name {
        return create_tar(archive, &entries, &name);
    }
    create_zip_entries(archive, &entries)
}

fn create_volumes(archive: &Path, inputs: &[String], size: u64) -> io::Result<()> {
    check_create_target(archive)?;
    let first = PathBuf::from(format!("{}.001", archive.display()));
    if first.exists() && !force() {
        return Err(bad(&format!(
            "{} already exists (use --force to overwrite)",
            first.display()
        )));
    }
    let parent = archive.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let fname = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let tmp = parent.join(format!(".rustrar-vol-{}-{fname}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    env::set_var("RUSTAR_VOLUME_ACTIVE", "1");
    env::set_var("RUSTAR_FORCE", "1");
    let built = create_archive(&tmp, inputs);
    env::remove_var("RUSTAR_VOLUME_ACTIVE");
    built?;
    // remove stale volumes from a previous set
    if force() {
        for n in 1..10000u32 {
            let p = PathBuf::from(format!("{}.{n:03}", archive.display()));
            if fs::remove_file(&p).is_err() {
                break;
            }
        }
    }
    let mut input = File::open(&tmp)?;
    let mut part = 1u32;
    let result = (|| -> io::Result<()> {
        let mut buf = vec![0u8; (size.min(1024 * 1024)) as usize];
        loop {
            let name = format!("{}.{part:03}", archive.display());
            let mut out = File::create(&name)?;
            let mut remaining = size;
            let mut filled: u64 = 0;
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let n = input.read(&mut buf[..want])?;
                if n == 0 { break; }
                out.write_all(&buf[..n])?;
                filled += n as u64;
                remaining -= n as u64;
            }
            drop(out);
            if filled == 0 { let _ = fs::remove_file(&name); break; }
            println!("{name} ({filled} bytes)");
            part += 1;
            if filled < size { break; }
        }
        Ok(())
    })();
    drop(input);
    let _ = fs::remove_file(&tmp);
    result?;
    println!("created {} volumes for {}", part - 1, archive.display());
    Ok(())
}

pub fn create_zip(archive: &Path, inputs: &[String]) -> io::Result<()> {
    if volume_size().is_some() {
        return create_archive(archive, inputs);
    }
    check_create_target(archive)?;
    let entries = collect_entries(archive, inputs)?;
    create_zip_entries(archive, &entries)
}

fn zip_method() -> io::Result<zip::CompressionMethod> {
    match method().as_deref() {
        None => Ok(if compression_level() == 0 {
            zip::CompressionMethod::Stored
        } else {
            zip::CompressionMethod::Deflated
        }),
        Some("store") => Ok(zip::CompressionMethod::Stored),
        Some("deflate") => Ok(zip::CompressionMethod::Deflated),
        Some("bzip2") => Ok(zip::CompressionMethod::Bzip2),
        Some("xz") => Ok(zip::CompressionMethod::Xz),
        Some("zstd") => Ok(zip::CompressionMethod::Zstd),
        Some(other) => Err(bad(&format!(
            "method {other} is not supported for ZIP (store|deflate|bzip2|xz|zstd)"
        ))),
    }
}

fn zip_base_options() -> io::Result<zip::write::SimpleFileOptions> {
    let method = zip_method()?;
    let options = zip::write::SimpleFileOptions::default().compression_method(method);
    // The zip crate rejects a level for Stored (and validates ranges for
    // others); only deflate takes our 0-9 level directly.
    Ok(if method == zip::CompressionMethod::Deflated {
        options.compression_level(Some(compression_level()))
    } else {
        options
    })
}

/// Parallel ZIP creation: entries are deflated on worker threads, then
/// local headers + central directory are written in entry order.
/// Only for deflate/store without password; anything else (AES, other
/// methods, ZIP64-sized files) falls back to the sequential writer.
fn create_zip_parallel(
    archive: &Path,
    entries: &[CollectEntry],
    workers: usize,
) -> io::Result<bool> {
    let level = compression_level();
    let method_ok = matches!(method().as_deref(), None | Some("deflate") | Some("store"));
    if workers <= 1 || password().is_some() || !method_ok || entries.len() < 2 {
        return Ok(false);
    }
    // ZIP64 territory: sequential writer handles it; parallel writer
    // would truncate counts/offsets/name lengths to u16/u32.
    if entries.len() > 65535 || entries.iter().any(|e| e.name.len() > 65535) {
        return Ok(false);
    }
    let store = level == 0 || method().as_deref() == Some("store");
    // Memory guard: whole entries are held compressed in RAM.
    let mut total: u64 = 0;
    for e in entries.iter().filter(|e| !e.is_dir) {
        let size = fs::metadata(&e.disk).map(|m| m.len()).unwrap_or(0);
        if size > 512 * 1024 * 1024 {
            return Ok(false);
        }
        total += size;
        if total > 2 * 1024 * 1024 * 1024 {
            return Ok(false);
        }
    }

    struct Prepared {
        name: String,
        is_dir: bool,
        mode: u32,
        crc: u32,
        raw_size: u64,
        data: Vec<u8>, // compressed (deflate) or stored bytes
        dos_time: u16,
        dos_date: u16,
    }

    fn dos_datetime(unix: i64) -> (u16, u16) {
        // Civil-from-days (Howard Hinnant's algorithm), clamped to 1980+.
        let days = unix.div_euclid(86400);
        let secs = unix.rem_euclid(86400);
        let z = days + 719468;
        let era = z.div_euclid(146097);
        let doe = z.rem_euclid(146097);
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        let (y, m, d) = if y < 1980 { (1980, 1, 1) } else { (y, m, d) };
        let time = ((secs / 3600) << 11) | (((secs % 3600) / 60) << 5) | ((secs % 60) / 2);
        let date = ((y - 1980) << 9) | (m << 5) | d;
        (time as u16, date as u16)
    }

    let prepare = |entry: &CollectEntry| -> io::Result<Prepared> {
        let (dos_time, dos_date) = dos_datetime(disk_mtime_unix(&entry.disk));
        if entry.is_dir {
            return Ok(Prepared {
                name: format!("{}/", entry.name.trim_end_matches('/')),
                is_dir: true,
                mode: entry.mode,
                crc: 0,
                raw_size: 0,
                data: Vec::new(),
                dos_time,
                dos_date,
            });
        }
        let raw = fs::read(&entry.disk)?;
        let crc = crc32(&raw);
        let data = if store {
            raw.clone()
        } else {
            let mut enc = flate2::write::DeflateEncoder::new(
                Vec::new(),
                flate2::Compression::new(level.clamp(1, 9) as u32),
            );
            enc.write_all(&raw)?;
            enc.finish().map_err(io::Error::other)?
        };
        Ok(Prepared {
            name: entry.name.clone(),
            is_dir: false,
            mode: entry.mode,
            crc,
            raw_size: raw.len() as u64,
            data,
            dos_time,
            dos_date,
        })
    };

    // Split entries into worker chunks; scoped threads preserve order.
    let workers = workers.min(entries.len());
    let chunk = entries.len().div_ceil(workers);
    let mut prepared: Vec<Prepared> = Vec::with_capacity(entries.len());
    std::thread::scope(|scope| -> io::Result<()> {
        let mut handles = Vec::new();
        for part in entries.chunks(chunk) {
            handles.push(scope.spawn(move || {
                part.iter().map(&prepare).collect::<io::Result<Vec<_>>>()
            }));
        }
        for h in handles {
            let part = h.join().map_err(|_| bad("compression worker panicked"))??;
            prepared.extend(part);
        }
        Ok(())
    })?;

    let method_id: u16 = if store { 0 } else { 8 };
    let mut out = io::BufWriter::new(File::create(archive)?);
    let mut central: Vec<(u64, &Prepared)> = Vec::with_capacity(prepared.len());
    let mut offset: u64 = 0;
    for p in &prepared {
        central.push((offset, p));
        let name = p.name.as_bytes();
        let mut hdr = Vec::with_capacity(30);
        hdr.extend_from_slice(b"PK\x03\x04");
        hdr.extend_from_slice(&20u16.to_le_bytes()); // version needed
        hdr.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 names
        hdr.extend_from_slice(&(if p.is_dir { 0 } else { method_id }).to_le_bytes());
        hdr.extend_from_slice(&p.dos_time.to_le_bytes());
        hdr.extend_from_slice(&p.dos_date.to_le_bytes());
        hdr.extend_from_slice(&p.crc.to_le_bytes());
        hdr.extend_from_slice(&(p.data.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(p.raw_size as u32).to_le_bytes());
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.write_all(&hdr)?;
        out.write_all(name)?;
        out.write_all(&p.data)?;
        offset += 30 + name.len() as u64 + p.data.len() as u64;
    }
    let cd_start = offset;
    for (local_offset, p) in &central {
        let name = p.name.as_bytes();
        let ext_attrs: u32 = (p.mode << 16) | if p.is_dir { 0x10 } else { 0 };
        let mut hdr = Vec::with_capacity(46);
        hdr.extend_from_slice(b"PK\x01\x02");
        hdr.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes()); // made by Unix, v2.0
        hdr.extend_from_slice(&20u16.to_le_bytes());
        hdr.extend_from_slice(&0x0800u16.to_le_bytes());
        hdr.extend_from_slice(&(if p.is_dir { 0 } else { method_id }).to_le_bytes());
        hdr.extend_from_slice(&p.dos_time.to_le_bytes());
        hdr.extend_from_slice(&p.dos_date.to_le_bytes());
        hdr.extend_from_slice(&p.crc.to_le_bytes());
        hdr.extend_from_slice(&(p.data.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(p.raw_size as u32).to_le_bytes());
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes()); // extra
        hdr.extend_from_slice(&0u16.to_le_bytes()); // comment
        hdr.extend_from_slice(&0u16.to_le_bytes()); // disk
        hdr.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        hdr.extend_from_slice(&ext_attrs.to_le_bytes());
        hdr.extend_from_slice(&(*local_offset as u32).to_le_bytes());
        out.write_all(&hdr)?;
        out.write_all(name)?;
        offset += 46 + name.len() as u64;
    }
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(b"PK\x05\x06");
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&(prepared.len() as u16).to_le_bytes());
    eocd.extend_from_slice(&(prepared.len() as u16).to_le_bytes());
    eocd.extend_from_slice(&((offset - cd_start) as u32).to_le_bytes());
    eocd.extend_from_slice(&(cd_start as u32).to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    out.write_all(&eocd)?;
    out.flush()?;
    println!("created {} ({workers} threads)", archive.display());
    Ok(true)
}

fn create_zip_entries(archive: &Path, entries: &[CollectEntry]) -> io::Result<()> {
    if create_zip_parallel(archive, entries, threads())? {
        return Ok(());
    }
    let base_options = zip_base_options()?;
    let file = File::create(archive)?;
    let mut zip = zip::ZipWriter::new(file);
    let base_options = match password() {
        Some(pw) => {
            let pw: &'static str = Box::leak(pw.into_boxed_str());
            base_options.with_aes_encryption(zip::AesMode::Aes256, pw)
        }
        None => base_options,
    };
    for entry in entries {
        let options = base_options.unix_permissions(entry.mode);
        if entry.is_dir {
            zip.add_directory(&entry.name, options).map_err(io::Error::other)?;
        } else {
            zip.start_file(&entry.name, options).map_err(io::Error::other)?;
            let mut f = File::open(&entry.disk)?;
            io::copy(&mut f, &mut zip)?;
        }
    }
    zip.finish().map_err(io::Error::other)?;
    println!("created {}", archive.display());
    Ok(())
}

fn create_7z(archive: &Path, entries: &[CollectEntry]) -> io::Result<()> {
    // The sevenz-rust encoder supports LZMA2 (+AES); other methods are
    // refused clearly instead of silently producing LZMA2.
    match method().as_deref() {
        None | Some("lzma2") => {}
        Some(other) => {
            return Err(bad(&format!(
                "method {other} is not supported for 7z creation (lzma2 only)"
            )))
        }
    }
    let mut writer = sevenz_rust::SevenZWriter::create(archive).map_err(io::Error::other)?;
    if let Some(pw) = password() {
        writer.set_content_methods(vec![
            sevenz_rust::AesEncoderOptions::new(sevenz_rust::Password::from(pw.as_str())).into(),
            sevenz_rust::SevenZMethod::LZMA2.into(),
        ]);
        // -hp (RUSTAR_HP=1): encrypt headers so names are hidden.
        // Explicit CLI -p (RUSTAR_HP=0): data only, names visible.
        // Unset (GUI): keep sevenz-rust's default (header encryption on).
        match env::var("RUSTAR_HP").as_deref() {
            Ok("1") => writer.set_encrypt_header(true),
            Ok("0") => writer.set_encrypt_header(false),
            _ => {}
        }
    }
    let make_entry = |entry: &CollectEntry| {
        let mut e = sevenz_rust::SevenZArchiveEntry::from_path(&entry.disk, entry.name.clone());
        e.is_directory = entry.is_dir;
        e.has_stream = !entry.is_dir;
        e.has_windows_attributes = true;
        e.windows_attributes = (entry.mode << 16) | if entry.is_dir { 0x10 } else { 0 };
        e
    };
    if solid() {
        // Solid: all files share one compressed block. Directory entries
        // go first; interleaving multiple solid blocks with dir entries
        // produces archives sevenz-rust itself cannot read back
        // (BadTerminatedSubStreamsInfo), verified by test.
        for entry in entries.iter().filter(|e| e.is_dir) {
            writer
                .push_archive_entry::<&[u8]>(make_entry(entry), None)
                .map_err(io::Error::other)?;
        }
        let files: Vec<&CollectEntry> = entries.iter().filter(|e| !e.is_dir).collect();
        if !files.is_empty() {
            let block_entries: Vec<_> = files.iter().map(|e| make_entry(e)).collect();
            let mut readers = Vec::new();
            for entry in &files {
                readers.push(sevenz_rust::SourceReader::new(File::open(&entry.disk)?));
            }
            writer
                .push_archive_entries(block_entries, sevenz_rust::SeqReader::new(readers))
                .map_err(io::Error::other)?;
        }
    } else {
        for entry in entries {
            let e = make_entry(entry);
            if entry.is_dir {
                writer.push_archive_entry::<&[u8]>(e, None).map_err(io::Error::other)?;
            } else {
                writer.push_archive_entry(e, Some(File::open(&entry.disk)?)).map_err(io::Error::other)?;
            }
        }
    }
    writer.finish().map_err(io::Error::other)?;
    if header_encrypt() {
        // sevenz-rust falls back to a plain header when the encrypted
        // header would not compress smaller (tiny archives), which
        // would silently leak file names. Verify, and refuse rather
        // than ship a false -hp guarantee.
        let bytes = fs::read(archive)?;
        let leaked = entries.iter().any(|e| {
            let base = e.name.rsplit('/').next().unwrap_or(&e.name);
            base.len() >= 4
                && bytes.windows(base.len()).any(|w| w == base.as_bytes())
        }) || {
            // Stronger check: if the archive opens and lists entry
            // names without the password, the header is not encrypted
            // (names may merely be LZMA-compressed, not hidden).
            match sevenz_rust::SevenZReader::open(archive, sevenz_rust::Password::empty()) {
                Ok(reader) => reader.archive().files.iter().any(|f| {
                    entries.iter().any(|e| e.name.trim_end_matches('/') == f.name().trim_end_matches('/'))
                }),
                Err(_) => false,
            }
        };
        if leaked {
            let _ = fs::remove_file(archive);
            return Err(bad(
                "-hp header encryption could not be applied (archive header too small to encrypt); no archive created. Add more/longer file names, or use -p for data-only encryption",
            ));
        }
    }
    println!(
        "created {}{}",
        archive.display(),
        if solid() { " (solid)" } else { "" }
    );
    Ok(())
}

fn create_tar(archive: &Path, entries: &[CollectEntry], name: &str) -> io::Result<()> {
    // --method picks the outer compression; it must agree with a
    // compression extension when the name carries one.
    let ext_method = if name.ends_with(".gz") || name.ends_with(".tgz") {
        Some("deflate")
    } else if name.ends_with(".bz2") || name.ends_with(".tbz2") {
        Some("bzip2")
    } else if name.ends_with(".xz") || name.ends_with(".txz") {
        Some("xz")
    } else if name.ends_with(".zst") || name.ends_with(".tzst") {
        Some("zstd")
    } else {
        None
    };
    let chosen = match (method(), ext_method) {
        (Some(m), Some(e)) if m != e => {
            return Err(bad(&format!(
                "method {m} conflicts with archive extension (implies {e})"
            )))
        }
        (Some(m), _) => Some(m),
        (None, e) => e.map(|s| s.to_string()),
    };
    if let Some(other) = chosen.as_deref() {
        if !matches!(other, "store" | "deflate" | "bzip2" | "xz" | "zstd") {
            return Err(bad(&format!(
                "method {other} is not supported for TAR (store|deflate|bzip2|xz|zstd)"
            )));
        }
    }
    let file = File::create(archive)?;
    let writer: Box<dyn Write> = match chosen.as_deref() {
        None | Some("store") => Box::new(file),
        Some("deflate") => Box::new(flate2::write::GzEncoder::new(
            file, flate2::Compression::new(compression_level().clamp(0, 9) as u32))),
        Some("bzip2") => Box::new(bzip2::write::BzEncoder::new(
            file, bzip2::Compression::new(compression_level().clamp(1, 9) as u32))),
        Some("xz") => Box::new(xz2::write::XzEncoder::new(
            file, compression_level().clamp(0, 9) as u32)),
        Some("zstd") => Box::new(zstd::Encoder::new(
            file, (compression_level() * 2).clamp(1, 19) as i32)?.auto_finish()),
        Some(other) => {
            return Err(bad(&format!(
                "method {other} is not supported for TAR (store|deflate|bzip2|xz|zstd)"
            )))
        }
    };
    let mut builder = tar::Builder::new(writer);
    for entry in entries {
        if entry.is_dir {
            builder.append_dir(&entry.name, &entry.disk)?;
        } else {
            builder.append_path_with_name(&entry.disk, &entry.name)?;
        }
    }
    builder.finish()?;
    println!("created {}", archive.display());
    Ok(())
}

pub fn test(path: &Path) -> io::Result<()> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, test);
    }
    match detect(path)? {
        Format::Zip => {
            let mut z = open_zip(path)?;
            let mut stats = Stats::default();
            let mut files = 0;
            for i in 0..z.len() {
                let name = z.by_index_raw(i).map(|e| e.name().to_string()).unwrap_or_else(|_| format!("entry {i}"));
                let is_dir = z.by_index_raw(i).map(|e| e.is_dir()).unwrap_or(false);
                if !is_dir { files += 1; }
                match zip_entry(&mut z, i) {
                    Ok(mut e) => match io::copy(&mut e, &mut io::sink()) {
                        Ok(_) => stats.ok += 1,
                        Err(err) => stats.fail(&name, &err),
                    },
                    Err(err) => stats.fail(&name, &err),
                }
            }
            stats.finish("test")?;
            println!("{}: OK ({files} files)", path.display());
        }
        Format::SevenZ => {
            let mut reader = sevenz_rust::SevenZReader::open(path, sevenz_password())
                .map_err(io::Error::other)?;
            let mut files = 0;
            let mut sink = io::sink();
            reader
                .for_each_entries(|entry, r| {
                    if !entry.is_directory() { files += 1; }
                    io::copy(r, &mut sink)?;
                    Ok(true)
                })
                .map_err(io::Error::other)?;
            println!("{}: OK ({files} files)", path.display());
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            let mut n = 0;
            for e in ar.entries()? {
                let mut e = e?;
                if e.header().entry_type().is_file() { n += 1; }
                io::copy(&mut e, &mut io::sink())?;
            }
            println!("{}: OK ({n} files)", path.display());
        }
        Format::Rar => {
            let files = rar_test(path)?;
            println!("{}: OK ({files} files)", path.display());
        }
        f => {
            validate_stream(path, f)?;
            println!("{}: OK", path.display());
        }
    }
    let _ = io::stdout().flush();
    Ok(())
}

#[derive(Clone, Debug)]
pub struct EntryInfo {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
    pub packed: Option<u64>,
    pub modified: String,
    pub crc: Option<u32>,
}

impl EntryInfo {
    pub fn basic(name: String, size: u64, is_dir: bool) -> Self {
        Self { name, size, is_dir, packed: None, modified: String::new(), crc: None }
    }
}

/// Format unix seconds as "YYYY-MM-DD HH:MM" (UTC), WinRAR column style.
pub fn fmt_unix_time(secs: u64) -> String {
    if secs == 0 { return String::new(); }
    let days = (secs / 86400) as i64;
    let tod = secs % 86400;
    // civil-from-days (Howard Hinnant algorithm)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", tod / 3600, (tod % 3600) / 60)
}

fn fmt_dos_time(time: u16, date: u16) -> String {
    if date == 0 { return String::new(); }
    let (y, m, d) = (((date >> 9) & 0x7f) as u32 + 1980, (date >> 5) & 0xf, date & 0x1f);
    let (hh, mm) = ((time >> 11) & 0x1f, (time >> 5) & 0x3f);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}")
}

pub fn list_entry_infos(path: &Path) -> io::Result<Vec<EntryInfo>> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, list_entry_infos);
    }
    let mut out = Vec::new();
    match detect(path)? {
        Format::Zip => {
            for (size, packed, name, is_dir, crc, modified, ..) in zip_cd_entries(path)? {
                out.push(EntryInfo { name, size, is_dir, packed: Some(packed), modified, crc: Some(crc) });
            }
        }
        Format::SevenZ => {
            let reader = sevenz_rust::SevenZReader::open(path, sevenz_password())
                .map_err(io::Error::other)?;
            for entry in &reader.archive().files {
                out.push(EntryInfo {
                    name: entry.name().to_string(),
                    size: entry.size(),
                    is_dir: entry.is_directory(),
                    packed: Some(entry.compressed_size),
                    modified: if entry.has_last_modified_date {
                        fmt_unix_time((entry.last_modified_date().to_raw() / 10_000_000).saturating_sub(11644473600))
                    } else { String::new() },
                    crc: None,
                });
            }
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            for e in ar.entries()? {
                let e = e?;
                out.push(EntryInfo {
                    name: e.path()?.display().to_string(),
                    size: e.size(),
                    is_dir: e.header().entry_type().is_dir(),
                    packed: None,
                    modified: fmt_unix_time(e.header().mtime().unwrap_or(0)),
                    crc: None,
                });
            }
        }
        Format::Rar => {
            rar_check_complete(path)?;
            let archive = rar_open_listing(path)?;
            for e in archive {
                let e = e.map_err(io::Error::other)?;
                out.push(EntryInfo {
                    name: e.filename.to_string_lossy().replace('\\', "/"),
                    size: e.unpacked_size,
                    is_dir: e.is_directory(),
                    packed: None,
                    modified: fmt_dos_time((e.file_time & 0xffff) as u16, (e.file_time >> 16) as u16),
                    crc: Some(e.file_crc),
                });
            }
            if out.is_empty() {
                return Err(bad("no entries found (corrupt or empty RAR archive)"));
            }
        }
        f => {
            let size = validate_stream(path, f)?;
            out.push(EntryInfo::basic(
                path.file_stem().unwrap_or_default().to_string_lossy().into_owned(),
                size,
                false,
            ));
        }
    }
    Ok(out)
}

pub fn list_entries(path: &Path) -> io::Result<Vec<String>> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, list_entries);
    }
    let mut out = Vec::new();
    match detect(path)? {
        Format::Zip => {
            for (size, packed, name, ..) in zip_cd_entries(path)? {
                out.push(format!("{size:>12} {packed:>12}  {name}"));
            }
        }
        Format::SevenZ => {
            let reader = sevenz_rust::SevenZReader::open(path, sevenz_password())
                .map_err(io::Error::other)?;
            for entry in &reader.archive().files {
                out.push(format!("{:>12}  {}", entry.size(), sanitize_display(entry.name())));
            }
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            for e in ar.entries()? {
                let e = e?;
                out.push(format!("{:>12}  {}", e.size(), sanitize_display(&e.path()?.display().to_string())));
            }
        }
        Format::Rar => out.extend(rar_list(path)?.0),
        f => {
            let size = validate_stream(path, f)?;
            out.push(format!("{:>12}  {}", size, path.file_stem().unwrap_or_default().to_string_lossy()));
        }
    }
    Ok(out)
}

fn zip_entry<'a>(z: &'a mut zip::ZipArchive<OffsetFile>, i: usize) -> io::Result<zip::read::ZipFile<'a, OffsetFile>> {
    match password() {
        Some(pw) => z.by_index_decrypt(i, pw.as_bytes()).map_err(io::Error::other),
        None => z.by_index(i).map_err(io::Error::other),
    }
}

// ---- RAR ----


/// Walk RAR block headers to verify the end-of-archive block exists.
/// UnRAR silently stops at EOF, so a truncated archive that lost only
/// trailing entries (e.g. empty dirs / recovery record) would otherwise
/// report success. Skipped for multi-volume parts and encrypted headers.
fn rar_check_complete(path: &Path) -> io::Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let multipart = name.contains(".part") || {
        let ext = name.rsplit('.').next().unwrap_or("");
        ext.len() >= 2 && ext.starts_with('r') && ext[1..].chars().all(|c| c.is_ascii_digit())
    };
    if multipart { return Ok(()); }
    let data = fs::read(path)?;
    fn vint(d: &[u8], pos: &mut usize) -> Option<u64> {
        let mut val: u64 = 0;
        let mut shift = 0;
        loop {
            let b = *d.get(*pos)?;
            *pos += 1;
            val |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 { return Some(val); }
            shift += 7;
            if shift > 63 { return None; }
        }
    }
    if data.starts_with(b"Rar!\x1a\x07\x01\x00") {
        // RAR5
        let mut pos = 8usize;
        loop {
            if pos >= data.len() {
                return Err(bad("truncated RAR archive (missing end block)"));
            }
            let block_start = pos;
            pos += 4; // header CRC
            let Some(hsize) = vint(&data, &mut pos) else {
                return Err(bad("truncated RAR archive (bad block header)"));
            };
            let header_end = pos + hsize as usize;
            if header_end > data.len() {
                return Err(bad("truncated RAR archive (block past EOF)"));
            }
            let mut hp = pos;
            let Some(htype) = vint(&data, &mut hp) else { return Ok(()) };
            let Some(hflags) = vint(&data, &mut hp) else { return Ok(()) };
            if htype == 4 { return Ok(()); } // encryption header: cannot walk
            if htype == 5 { return Ok(()); } // end of archive
            let mut data_size = 0u64;
            if hflags & 0x0001 != 0 { let _ = vint(&data, &mut hp); } // extra area size
            if hflags & 0x0002 != 0 {
                match vint(&data, &mut hp) {
                    Some(v) => data_size = v,
                    None => return Ok(()),
                }
            }
            let next = header_end as u64 + data_size;
            if next > data.len() as u64 {
                return Err(bad("truncated RAR archive (data past EOF)"));
            }
            if next as usize <= block_start { return Ok(()); }
            pos = next as usize;
        }
    } else if data.starts_with(b"Rar!\x1a\x07\x00") {
        // RAR4
        let mut pos = 7usize;
        loop {
            if pos + 7 > data.len() {
                return Err(bad("truncated RAR archive (missing end block)"));
            }
            let btype = data[pos + 2];
            let flags = u16::from_le_bytes([data[pos + 3], data[pos + 4]]);
            let hsize = u16::from_le_bytes([data[pos + 5], data[pos + 6]]) as usize;
            if btype == 0x7b { return Ok(()); } // end block
            let mut total = hsize;
            if flags & 0x8000 != 0 {
                if pos + 11 > data.len() { return Err(bad("truncated RAR archive")); }
                total += u32::from_le_bytes(data[pos + 7..pos + 11].try_into().unwrap()) as usize;
            }
            if hsize < 7 || pos + total > data.len() {
                return Err(bad("truncated RAR archive (block past EOF)"));
            }
            pos += total;
        }
    }
    Ok(())
}

/// The unrar crate cannot open archives whose path is non-ASCII
/// (Persian file/directory names fail with "Could not open archive").
/// Stage such archives under an ASCII temp name; the staged copy is
/// unlinked right after opening (the open handle keeps the inode).
/// Multi-volume RAR sets with non-ASCII names still cannot chain to
/// the next volume through the staged name.
fn rar_stage(path: &Path) -> io::Result<PathBuf> {
    #[cfg(unix)]
    let ascii = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().is_ascii()
    };
    #[cfg(not(unix))]
    let ascii = path.to_string_lossy().is_ascii();
    if ascii {
        return Ok(path.to_path_buf());
    }
    let tmp = env::temp_dir().join(format!(
        "rustrar-rar-{}-{}.rar",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    ));
    fs::copy(path, &tmp)?;
    Ok(tmp)
}

fn rar_unstage(staged: &Path, original: &Path) {
    if staged != original {
        let _ = fs::remove_file(staged);
    }
}

fn rar_open(path: &Path) -> io::Result<unrar::OpenArchive<unrar::Process, unrar::CursorBeforeHeader>> {
    let staged = rar_stage(path)?;
    let result = match password() {
        Some(pw) => unrar::Archive::with_password(&staged, pw.as_bytes()).open_for_processing(),
        None => unrar::Archive::new(&staged).open_for_processing(),
    }
    .map_err(io::Error::other);
    rar_unstage(&staged, path);
    result
}

fn rar_open_listing(path: &Path) -> io::Result<unrar::OpenArchive<unrar::List, unrar::CursorBeforeHeader>> {
    let staged = rar_stage(path)?;
    let result = match password() {
        Some(pw) => unrar::Archive::with_password(&staged, pw.as_bytes()).open_for_listing(),
        None => unrar::Archive::new(&staged).open_for_listing(),
    }
    .map_err(io::Error::other);
    rar_unstage(&staged, path);
    result
}

/// Returns (display lines, file count). Directories are shown but not counted.
pub fn rar_list(path: &Path) -> io::Result<(Vec<String>, usize)> {
    rar_check_complete(path)?;
    let archive = rar_open_listing(path)?;
    let mut out = Vec::new();
    let mut files = 0;
    for e in archive {
        let e = e.map_err(io::Error::other)?;
        let name = e.filename.to_string_lossy().into_owned();
        if e.is_directory() {
            out.push(format!("{:>12}  {name}/", 0));
        } else {
            files += 1;
            out.push(format!("{:>12}  {name}", e.unpacked_size));
        }
    }
    if out.is_empty() {
        return Err(bad("no entries found (corrupt or empty RAR archive)"));
    }
    Ok((out, files))
}

fn rar_mode(attr: u32) -> u32 {
    // Unix mode may be in the high 16 bits or the low bits depending on
    // the creating host; take whichever looks like a mode.
    let hi = (attr >> 16) & 0o7777;
    if hi != 0 { return hi; }
    attr & 0o7777
}

/// Reopen a RAR archive and skip `n` headers, to resume after a failed entry.
fn rar_reopen_skip(
    path: &Path,
    n: usize,
) -> io::Result<unrar::OpenArchive<unrar::Process, unrar::CursorBeforeHeader>> {
    let mut archive = rar_open(path)?;
    for _ in 0..n {
        match archive.read_header().map_err(io::Error::other)? {
            Some(header) => archive = header.skip().map_err(io::Error::other)?,
            None => return rar_open(path),
        }
    }
    Ok(archive)
}

fn rar_extract(
    path: &Path,
    dest: &Path,
    keep_paths: bool,
    stats: &mut Stats,
    dir_modes: &mut Vec<(PathBuf, u32)>,
    seen_targets: &mut HashSet<String>,
) -> io::Result<()> {
    let mut archive = rar_open(path)?;
    let mut index = 0usize;
    let mut seen_any = false;
    loop {
        let header = match archive.read_header() {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(e) => {
                stats.fail("archive header", &io::Error::other(e));
                break;
            }
        };
        seen_any = true;
        let entry = header.entry();
        let filename = entry.filename.clone();
        let name = filename.to_string_lossy().into_owned();
        let is_dir = entry.is_directory();
        let mode = rar_mode(entry.file_attr);
        if is_dir {
            let result = (|| -> io::Result<()> {
                let target = target_for(dest, &name, keep_paths, true)?;
                fs::create_dir_all(&target)?;
                if target != dest {
                    dir_modes.push((target, mode));
                }
                Ok(())
            })();
            match result {
                Ok(()) => stats.ok += 1,
                Err(e) => stats.fail(&name, &e),
            }
            match header.skip() {
                Ok(a) => archive = a,
                Err(e) => { stats.fail(&name, &io::Error::other(e)); break; }
            }
        } else {
            // Read entry bytes ourselves and write them: extract_to passes
            // the target path through UnRAR's narrow-char API, which
            // truncates Persian/emoji filenames.
            match header.read() {
                Ok((bytes, next)) => {
                    archive = next;
                    let result = (|| -> io::Result<bool> {
                        let target = target_for(dest, &name, keep_paths, false)?;
                        if !claim_target(seen_targets, &target, &name) {
                            return Ok(false);
                        }
                        let Some(target) = resolve_target(&target)? else {
                            return Ok(false);
                        };
                        fs::write(&target, &bytes)?;
                        apply_mode(&target, mode);
                        println!("{}", target.display());
                        Ok(true)
                    })();
                    match result {
                        Ok(true) => stats.ok += 1,
                        Ok(false) => stats.skipped += 1,
                        Err(e) => stats.fail(&name, &e),
                    }
                }
                Err(e) => {
                    stats.fail(&name, &io::Error::other(e));
                    // resume after this entry if possible
                    match rar_reopen_skip(path, index + 1) {
                        Ok(a) => archive = a,
                        Err(_) => break,
                    }
                }
            }
        }
        index += 1;
    }
    if !seen_any && stats.failed == 0 {
        return Err(bad("no entries found (corrupt or empty RAR archive)"));
    }
    if let Err(e) = rar_check_complete(path) {
        stats.fail("archive", &e);
    }
    Ok(())
}

fn rar_test(path: &Path) -> io::Result<usize> {
    rar_check_complete(path)?;
    let mut archive = rar_open(path)?;
    let mut files = 0;
    let mut seen_any = false;
    let mut stats = Stats::default();
    let mut index = 0usize;
    loop {
        let header = match archive.read_header() {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(e) => {
                stats.fail("archive header", &io::Error::other(e));
                break;
            }
        };
        seen_any = true;
        let is_dir = header.entry().is_directory();
        let name = header.entry().filename.to_string_lossy().into_owned();
        match header.test() {
            Ok(next) => {
                archive = next;
                if !is_dir { files += 1; }
                stats.ok += 1;
            }
            Err(e) => {
                stats.fail(&name, &io::Error::other(e));
                match rar_reopen_skip(path, index + 1) {
                    Ok(a) => archive = a,
                    Err(_) => break,
                }
            }
        }
        index += 1;
    }
    if !seen_any && stats.failed == 0 {
        return Err(bad("no entries found (corrupt or empty RAR archive)"));
    }
    stats.finish("test")?;
    Ok(files)
}

fn info(path: &Path) -> io::Result<()> {
    if volume_parts(path).is_some() {
        return with_archive(path, info);
    }
    // gather everything first: no partial stdout on garbage input
    let format = detect(path)?;
    let entries = list_entry_infos(path)?;
    let meta = fs::metadata(path)?;
    let files = entries.iter().filter(|e| !e.is_dir).count();
    let dirs = entries.len() - files;
    let unpacked: u64 = entries.iter().map(|e| e.size).sum();
    println!("File: {}", path.display());
    println!("Size: {} bytes", meta.len());
    println!("Format: {format:?}");
    println!("Entries: {} ({files} files, {dirs} folders)", entries.len());
    println!("Unpacked size: {unpacked} bytes");
    if format == Format::Rar {
        println!("RAR version: {}", if fs::read(path).is_ok_and(|d| d.starts_with(b"Rar!\x1a\x07\x01\x00")) { "5" } else { "4" });
    }
    if zip_is_locked(path) || rar_is_locked(path) {
        println!("Locked: yes");
    }
    if recovery_orig_len(path).is_some() {
        println!("Recovery record: yes (rr)");
    }
    match get_comment(path) {
        Ok(Some(text)) if !text.is_empty() => println!("Comment: {text}"),
        _ => {}
    }
    Ok(())
}

fn bench() -> io::Result<()> {
    let data: Vec<u8> = (0..32 * 1024 * 1024u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
    let start = std::time::Instant::now();
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(&data)?;
    let compressed = enc.finish()?;
    let secs = start.elapsed().as_secs_f64();
    println!("Benchmark: 32 MiB deflate-9 -> {} bytes in {:.2}s ({:.1} MiB/s)",
        compressed.len(), secs, 32.0 / secs);
    Ok(())
}

/// Create a self-extracting archive: copy of this executable + appended ZIP.
/// `rustrar l/x` on the result works via EOCD scanning for the payload.
fn sfx(out: &Path, inputs: &[String]) -> io::Result<()> {
    if inputs.is_empty() { return Err(bad("sfx needs files to pack")); }
    check_create_target(out)?;
    let entries = collect_entries(out, inputs)?;
    let tmp = env::temp_dir().join(format!("rustrar-sfx-payload-{}.zip", std::process::id()));
    let _ = fs::remove_file(&tmp);
    create_zip_entries(&tmp, &entries)?;
    let exe = env::current_exe()?;
    let mut f = File::create(out)?;
    io::copy(&mut File::open(&exe)?, &mut f)?;
    io::copy(&mut File::open(&tmp)?, &mut f)?;
    let _ = fs::remove_file(&tmp);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out, fs::Permissions::from_mode(0o755));
    }
    println!("created SFX {}", out.display());
    Ok(())
}

fn split(path: &Path, size: u64) -> io::Result<()> {
    if size == 0 { return Err(bad("split size must be > 0")); }
    if size > 16 * 1024 * 1024 * 1024 { return Err(bad("split size too large (max 16 GiB)")); }
    let meta = fs::metadata(path).map_err(|e| bad(&format!("cannot open {}: {e}", path.display())))?;
    if meta.len() == 0 { return Err(bad("cannot split an empty file")); }
    let first = format!("{}.part001", path.display());
    if fs::symlink_metadata(&first).is_ok() && !force() {
        return Err(bad(&format!("{first} already exists (use --force to overwrite)")));
    }
    let mut input = File::open(path)?;
    let mut part = 1u32;
    let mut buf = vec![0u8; (size.min(1024 * 1024)) as usize];
    loop {
        let name = format!("{}.part{part:03}", path.display());
        let mut out = File::create(&name)?;
        let mut remaining = size;
        let mut filled: u64 = 0;
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = input.read(&mut buf[..want])?;
            if n == 0 { break; }
            out.write_all(&buf[..n])?;
            filled += n as u64;
            remaining -= n as u64;
        }
        drop(out);
        if filled == 0 { let _ = fs::remove_file(&name); break; }
        println!("{name} ({filled} bytes)");
        part += 1;
        if filled < size { break; }
    }
    Ok(())
}

fn join(first: &Path) -> io::Result<()> {
    // Validate everything before touching the output: join must never
    // truncate an existing file on error.
    let name = first.to_string_lossy().into_owned();
    let Some(idx) = name.rfind(".part") else {
        return Err(bad("join needs a .partNNN file (e.g. file.bin.part001)"));
    };
    let digits = &name[idx + 5..];
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(bad("join needs a .partNNN file (e.g. file.bin.part001)"));
    }
    if digits.parse::<u32>().ok() != Some(1) {
        return Err(bad("join from the first part (.part001)"));
    }
    let base = name[..idx].to_string();
    let width = digits.len();
    let mut parts: Vec<PathBuf> = Vec::new();
    let mut part = 1u32;
    loop {
        let p = PathBuf::from(format!("{base}.part{part:0width$}"));
        if p.is_file() { parts.push(p); part += 1; } else { break; }
    }
    if parts.is_empty() {
        return Err(bad(&format!("no parts found ({} missing)", first.display())));
    }
    for m in part + 1..=part + 100 {
        if PathBuf::from(format!("{base}.part{m:0width$}")).is_file() {
            return Err(bad(&format!("missing part {part} ({base}.part{part:0width$})")));
        }
    }
    if fs::symlink_metadata(&base).is_ok() && !force() {
        return Err(bad(&format!("{base} already exists (use --force to overwrite)")));
    }
    let tmp = format!("{base}.rustrar-join-tmp");
    let result = (|| -> io::Result<()> {
        let mut out = File::create(&tmp)?;
        for p in &parts {
            io::copy(&mut File::open(p)?, &mut out)?;
            println!("{}", p.display());
        }
        out.flush()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, &base)?;
    println!("joined into {base}");
    Ok(())
}
// ---- repair, convert, comment ----

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for i in 0..256u32 {
        let mut c = i;
        for _ in 0..8 { c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 }; }
        table[i as usize] = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data { crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8); }
    crc ^ 0xFFFF_FFFF
}

fn u16le(d: &[u8], o: usize) -> u16 { u16::from_le_bytes([d[o], d[o + 1]]) }
fn u32le(d: &[u8], o: usize) -> u32 { u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) }

fn inflate_raw(data: &[u8]) -> io::Result<(Vec<u8>, usize)> {
    // DeflateDecoder handles stored-block streams (incompressible data)
    // correctly; a manual Decompress loop with Flush::Finish errors on
    // them once the output buffer fills mid-stream.
    let mut decoder = flate2::read::DeflateDecoder::new(data);
    let mut out = Vec::with_capacity(data.len() * 3 + 1024);
    decoder.read_to_end(&mut out)?;
    Ok((out, decoder.total_in() as usize))
}

/// Append an XOR-parity recovery record to a ZIP archive, in place.
/// Any existing record is stripped and replaced.
pub fn protect(path: &Path, percent: u32) -> io::Result<()> {
    if !(1..=50).contains(&percent) {
        return Err(bad("percent must be 1-50"));
    }
    let format = detect(path)?;
    if format != Format::Zip && format != Format::Rar {
        return Err(bad("protect (rr) only supports ZIP and RAR archives"));
    }
    ensure_unlocked(path)?;
    let raw = fs::read(path)?;
    let orig_len = parse_recovery_footer(&raw).map(|i| i.orig_len as usize).unwrap_or(raw.len());
    let data = &raw[..orig_len];
    if format == Format::Zip && zip_offset(path).is_none() && parse_recovery_footer(&raw).is_none() {
        return Err(bad("not a readable ZIP archive (no end of central directory)"));
    }
    let n = data.len();
    let block_size: usize = if n <= 64 * 1024 { 512 } else if n <= 16 * 1024 * 1024 { 4096 } else { 16384 };
    let num_blocks = n.div_ceil(block_size);
    let num_parity = ((num_blocks as u64 * percent as u64).div_ceil(100) as usize).max(1);
    let mut parity = vec![0u8; num_parity * block_size];
    let mut block_crcs = Vec::with_capacity(num_blocks * 4);
    for i in 0..num_blocks {
        let start = i * block_size;
        let end = (start + block_size).min(n);
        let block = &data[start..end];
        let mut padded = vec![0u8; block_size];
        padded[..block.len()].copy_from_slice(block);
        block_crcs.extend_from_slice(&crc32(&padded).to_le_bytes());
        let p = (i % num_parity) * block_size;
        for (dst, src) in parity[p..p + block_size].iter_mut().zip(&padded) {
            *dst ^= src;
        }
    }
    let mut trailer = Vec::with_capacity(parity.len() + block_crcs.len() + RECOVERY_FOOTER);
    trailer.extend_from_slice(&parity);
    trailer.extend_from_slice(&block_crcs);
    let trailer_crc = crc32(&trailer);
    let mut footer = [0u8; RECOVERY_FOOTER];
    footer[..16].copy_from_slice(RECOVERY_MAGIC);
    footer[16..20].copy_from_slice(&1u32.to_le_bytes());
    footer[20..24].copy_from_slice(&percent.to_le_bytes());
    footer[24..32].copy_from_slice(&(n as u64).to_le_bytes());
    footer[32..36].copy_from_slice(&(block_size as u32).to_le_bytes());
    footer[36..40].copy_from_slice(&(num_blocks as u32).to_le_bytes());
    footer[40..44].copy_from_slice(&(num_parity as u32).to_le_bytes());
    footer[44..48].copy_from_slice(&trailer_crc.to_le_bytes());
    trailer.extend_from_slice(&footer);
    // Rewrite atomically: original bytes + fresh trailer.
    let tmp = zip_tmp_path(path);
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.write_all(&trailer)?;
    }
    fs::rename(&tmp, path)?;
    println!(
        "recovery record added to {}: {percent}% parity, {num_parity} parity blocks of {block_size} bytes, {} bytes overhead",
        path.display(),
        trailer.len()
    );
    Ok(())
}

/// If the file carries a recovery record, verify block CRCs and rebuild
/// corrupted blocks from parity. Returns the reconstructed original ZIP
/// bytes when every bad block was recoverable (or none were bad).
fn recovery_reconstruct(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    let info = parse_recovery_footer(data)?;
    let orig = info.orig_len as usize;
    let b = info.block_size as usize;
    let k = info.num_blocks as usize;
    let p_count = info.num_parity as usize;
    let parity = &data[orig..orig + p_count * b];
    let crc_region = &data[orig + p_count * b..orig + p_count * b + k * 4];
    if crc32(&data[orig..orig + p_count * b + k * 4]) != info.trailer_crc {
        return None; // parity itself is damaged
    }
    let stored_crc = |i: usize| u32le(crc_region, i * 4);
    let padded_block = |src: &[u8], i: usize| -> Vec<u8> {
        let start = i * b;
        let end = (start + b).min(orig);
        let mut v = vec![0u8; b];
        if start < orig {
            v[..end - start].copy_from_slice(&src[start..end]);
        }
        v
    };
    let mut out = data[..orig].to_vec();
    let mut bad: Vec<usize> = (0..k).filter(|&i| crc32(&padded_block(&out, i)) != stored_crc(i)).collect();
    if bad.is_empty() {
        return Some((out, 0));
    }
    // One bad block per parity group is recoverable; more is not.
    let mut groups = std::collections::HashSet::new();
    if bad.iter().any(|i| !groups.insert(i % p_count)) {
        return None;
    }
    bad.sort_unstable();
    for &i in &bad {
        let mut block = parity[(i % p_count) * b..(i % p_count + 1) * b].to_vec();
        for j in (0..k).filter(|&j| j % p_count == i % p_count && j != i) {
            let other = padded_block(&out, j);
            for (dst, src) in block.iter_mut().zip(&other) {
                *dst ^= src;
            }
        }
        if crc32(&block) != stored_crc(i) {
            return None;
        }
        let start = i * b;
        let end = (start + b).min(orig);
        out[start..end].copy_from_slice(&block[..end - start]);
        println!("recovery record: rebuilt corrupted block {i} (bytes {start}..{end})");
    }
    Some((out, bad.len()))
}

// ---- SHA-256 (hand-written, FIPS 180-4) ----

fn sha256_hex(data: &[u8]) -> String {
    sha256_bytes(data).iter().map(|v| format!("{v:02x}")).collect()
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// SHA-256 of every entry's uncompressed contents, plus a combined digest.
pub fn hash_archive(path: &Path) -> io::Result<()> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, hash_archive);
    }
    let mut lines: Vec<String> = Vec::new();
    let mut emit = |name: &str, bytes: &[u8]| {
        let line = format!("{}  {}", sha256_hex(bytes), name);
        println!("{line}");
        lines.push(line);
    };
    match detect(path)? {
        Format::Zip => {
            let mut z = open_zip(path)?;
            for i in 0..z.len() {
                let (name, is_dir, bytes) = {
                    let mut e = zip_entry(&mut z, i)?;
                    let name = e.name().to_string();
                    let is_dir = e.is_dir();
                    let mut bytes = Vec::new();
                    if !is_dir {
                        e.read_to_end(&mut bytes)?;
                    }
                    (name, is_dir, bytes)
                };
                if !is_dir {
                    emit(&name, &bytes);
                }
            }
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            for e in ar.entries()? {
                let mut e = e?;
                if e.header().entry_type().is_dir() {
                    continue;
                }
                let name = e.path()?.display().to_string();
                let mut bytes = Vec::new();
                e.read_to_end(&mut bytes)?;
                emit(&name, &bytes);
            }
        }
        Format::Rar => {
            let mut archive = rar_open(path)?;
            loop {
                let header = match archive.read_header().map_err(io::Error::other)? {
                    Some(h) => h,
                    None => break,
                };
                let name = header.entry().filename.to_string_lossy().replace('\\', "/");
                let is_dir = header.entry().is_directory();
                if is_dir {
                    archive = header.skip().map_err(io::Error::other)?;
                } else {
                    let (bytes, next) = header.read().map_err(io::Error::other)?;
                    emit(&name, &bytes);
                    archive = next;
                }
            }
        }
        Format::SevenZ => {
            let mut reader = sevenz_rust::SevenZReader::open(path, sevenz_password())
                .map_err(io::Error::other)?;
            let mut collected: Vec<(String, Vec<u8>)> = Vec::new();
            reader
                .for_each_entries(|entry, r| {
                    let mut bytes = Vec::new();
                    io::copy(r, &mut bytes)?;
                    if !entry.is_directory() {
                        collected.push((entry.name().to_string(), bytes));
                    }
                    Ok(true)
                })
                .map_err(io::Error::other)?;
            for (name, bytes) in &collected {
                emit(name, bytes);
            }
        }
        _ => return Err(bad("hash supports zip, tar, rar and 7z archives")),
    }
    if lines.is_empty() {
        return Err(bad("no entries to hash"));
    }
    println!("{}  (combined, {} entries)", sha256_hex(lines.join("\n").as_bytes()), lines.len());
    Ok(())
}

pub fn repair(path: &Path, out: Option<&Path>) -> io::Result<()> {
    let mut raw = fs::read(path)?;
    // Sign-after-protect stacking: strip the signature trailer so the
    // recovery record underneath is reachable.
    if let Some((orig_len, _)) = parse_sign_footer(&raw) {
        raw.truncate(orig_len as usize);
    }
    // Parity recovery first: exact reconstruction beats header scanning.
    if let Some((rebuilt, bad_blocks)) = recovery_reconstruct(&raw) {
        let out_path: PathBuf = match out {
            Some(p) => p.to_path_buf(),
            None => {
                let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                path.with_file_name(format!("{stem}-repaired.zip"))
            }
        };
        check_create_target(&out_path)?;
        fs::write(&out_path, &rebuilt)?;
        if bad_blocks == 0 {
            println!("recovery record: all blocks intact, wrote clean copy {} -> {}",
                path.display(), out_path.display());
        } else {
            println!("repaired {} -> {} ({bad_blocks} corrupted block(s) rebuilt from parity)",
                path.display(), out_path.display());
        }
        return Ok(());
    }
    // No usable parity: scan local headers, ignoring any recovery trailer
    // so parity bytes are never mistaken for entry data.
    let data: Vec<u8> = match parse_recovery_footer(&raw) {
        Some(info) => {
            println!("recovery record present but damage exceeds parity; falling back to header scan");
            raw[..info.orig_len as usize].to_vec()
        }
        None => raw,
    };
    let out_path: PathBuf = match out {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = path.file_stem().unwrap_or_default().to_string_lossy();
            path.with_file_name(format!("{stem}-repaired.zip"))
        }
    };
    check_create_target(&out_path)?;
    // Write to a temp file: garbage input must not leave an empty zip.
    let tmp_out = zip_tmp_path(&out_path);
    let mut zip = zip::ZipWriter::new(File::create(&tmp_out)?);
    let level = compression_level();
    let options = if level == 0 {
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)
    } else {
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(level))
    };
    let mut recovered = 0usize;
    let mut skipped = 0usize;
    let mut incomplete = 0usize;
    let mut used_names: HashSet<String> = HashSet::new();
    let mut pos = 0usize;
    while pos + 30 <= data.len() {
        // scan for local file header signature
        let found = data[pos..].windows(4).position(|w| w == b"PK\x03\x04");
        let Some(rel) = found else { break };
        let hdr = pos + rel;
        if hdr + 30 > data.len() { break; }
        let flags = u16le(&data, hdr + 6);
        let method = u16le(&data, hdr + 8);
        let crc = u32le(&data, hdr + 14);
        let mut comp_size = u32le(&data, hdr + 18) as u64;
        let mut uncomp_size = u32le(&data, hdr + 22) as u64;
        let name_len = u16le(&data, hdr + 26) as usize;
        let extra_len = u16le(&data, hdr + 28) as usize;
        let name_start = hdr + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start > data.len() { break; }
        let name = decode_zip_name(&data[name_start..name_start + name_len], flags & 0x800 != 0);
        // ZIP64 extra field
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF {
            let extra = &data[name_start + name_len..data_start];
            let mut e = 0;
            while e + 4 <= extra.len() {
                let tag = u16le(extra, e);
                let sz = u16le(extra, e + 2) as usize;
                if tag == 0x0001 {
                    let mut p = e + 4;
                    if uncomp_size == 0xFFFF_FFFF && p + 8 <= extra.len() {
                        uncomp_size = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap()); p += 8;
                    }
                    if comp_size == 0xFFFF_FFFF && p + 8 <= extra.len() {
                        comp_size = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
                    }
                }
                e += 4 + sz;
            }
        }
        let has_descriptor = flags & 0x08 != 0;
        let sizes_known = !(has_descriptor && comp_size == 0 && uncomp_size == 0);
        // determine compressed slice
        let (content, consumed): (Option<Vec<u8>>, usize) = if flags & 0x01 != 0 || method == 99 {
            println!("skipping encrypted entry {name}");
            (None, if sizes_known { comp_size as usize } else { 0 })
        } else if name.ends_with('/') {
            (Some(Vec::new()), comp_size as usize)
        } else {
            match method {
                0 => {
                    let n = if sizes_known {
                        comp_size as usize
                    } else {
                        // stored with descriptor: data runs to descriptor/next header
                        let tail = &data[data_start..];
                        let dd = tail.windows(4).position(|w| w == b"PK\x07\x08");
                        let nh = tail.windows(4).position(|w| w == b"PK\x03\x04");
                        [dd, nh].into_iter().flatten().min().unwrap_or(tail.len())
                    };
                    let end = data_start.checked_add(n).map(|e| e.min(data.len())).unwrap_or(data.len());
                    (Some(data[data_start..end].to_vec()), end - data_start)
                }
                8 => {
                    if sizes_known {
                        let end = data_start.checked_add(comp_size as usize).map(|e| e.min(data.len())).unwrap_or(data.len());
                        match inflate_raw(&data[data_start..end]) {
                            Ok((v, _)) => (Some(v), end - data_start),
                            Err(e) => { println!("skipping {name}: {e}"); (None, end - data_start) }
                        }
                    } else {
                        match inflate_raw(&data[data_start..]) {
                            Ok((v, used)) => (Some(v), used),
                            Err(e) => { println!("skipping {name}: {e}"); (None, 0) }
                        }
                    }
                }
                12 | 14 | 93 | 95 if sizes_known => {
                    let end = data_start.checked_add(comp_size as usize).map(|e| e.min(data.len())).unwrap_or(data.len());
                    let slice = &data[data_start..end];
                    let mut v = Vec::new();
                    let r: io::Result<u64> = match method {
                        12 => io::copy(&mut bzip2::read::BzDecoder::new(slice), &mut v),
                        93 => match zstd::Decoder::new(slice) { Ok(mut d) => io::copy(&mut d, &mut v), Err(e) => Err(e) },
                        95 => io::copy(&mut xz2::read::XzDecoder::new(slice), &mut v),
                        _ => Err(bad("lzma zip entries not supported in repair")),
                    };
                    match r {
                        Ok(_) => (Some(v), end - data_start),
                        Err(e) => { println!("skipping {name}: {e}"); (None, end - data_start) }
                    }
                }
                _ => {
                    println!("skipping {name}: unsupported method {method}");
                    (None, if sizes_known { comp_size as usize } else { 0 })
                }
            }
        };
        match content {
            Some(bytes) => {
                if crc != 0 && crc32(&bytes) != crc {
                    println!("warning: CRC mismatch for {name}, recovered anyway");
                    incomplete += 1;
                }
                if sizes_known && uncomp_size > 0 && (bytes.len() as u64) < uncomp_size {
                    println!("warning: {name} incomplete: {} of {uncomp_size} bytes", bytes.len());
                    incomplete += 1;
                }
                // Duplicate entry names: keep both under a unique name.
                let mut out_name = name.clone();
                if !used_names.insert(out_name.clone()) {
                    let (stem, ext) = match name.rsplit_once('.') {
                        Some((a, b)) if !name.ends_with('/') => (a.to_string(), format!(".{b}")),
                        _ => (name.trim_end_matches('/').to_string(), String::new()),
                    };
                    let mut n = 1;
                    loop {
                        out_name = format!("{stem} ({n}){ext}{}", if name.ends_with('/') { "/" } else { "" });
                        if used_names.insert(out_name.clone()) { break; }
                        n += 1;
                    }
                    println!("warning: duplicate entry {name} recovered as {out_name}");
                }
                if out_name.ends_with('/') {
                    zip.add_directory(&out_name, options).map_err(io::Error::other)?;
                } else {
                    zip.start_file(&out_name, options).map_err(io::Error::other)?;
                    zip.write_all(&bytes)?;
                }
                println!("recovered {name} ({} bytes)", bytes.len());
                recovered += 1;
            }
            None => skipped += 1,
        }
        // advance past data (+ optional data descriptor)
        let mut next = data_start.saturating_add(consumed).min(data.len());
        if has_descriptor {
            if data[next..].starts_with(b"PK\x07\x08") { next = (next + 16).min(data.len()); }
            else if sizes_known { /* descriptor without signature: 12 bytes */ }
        }
        pos = if next > hdr { next } else { hdr + 4 };
    }
    zip.finish().map_err(io::Error::other)?;
    if recovered == 0 {
        let _ = fs::remove_file(&tmp_out);
        return Err(bad("no entries could be recovered"));
    }
    fs::rename(&tmp_out, &out_path)?;
    println!("repaired {} -> {} ({recovered} recovered, {skipped} skipped{})",
        path.display(), out_path.display(),
        if incomplete > 0 { format!(", {incomplete} incomplete") } else { String::new() });
    if incomplete > 0 {
        return Err(bad(&format!("repair incomplete: {incomplete} entr{} damaged/truncated", if incomplete == 1 { "y" } else { "ies" })));
    }
    Ok(())
}

pub fn convert(input: &Path, output: &Path) -> io::Result<()> {
    let output_abs = if output.is_absolute() {
        output.to_path_buf()
    } else {
        env::current_dir()?.join(output)
    };
    if let Some(parent) = output_abs.parent() { fs::create_dir_all(parent)?; }
    let tmp = env::temp_dir().join(format!("rustrar-convert-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
    fs::create_dir_all(&tmp)?;
    // Warn up front if link entries will be dropped by conversion.
    if let Ok(fmt) = detect(input) {
        if is_tar(fmt) {
            if let Ok(reader) = tar_reader(input, fmt) {
                let mut ar = tar::Archive::new(reader);
                if let Ok(entries) = ar.entries() {
                    for e in entries.flatten() {
                        let t = e.header().entry_type();
                        if t.is_symlink() || t.is_hard_link() {
                            eprintln!("warning: convert drops link entry {}", e.path().map(|p| p.display().to_string()).unwrap_or_default());
                        }
                    }
                }
            }
        }
    }
    let result = (|| -> io::Result<()> {
        extract(input, tmp.clone(), true)?;
        let mut names: Vec<String> = Vec::new();
        for e in fs::read_dir(&tmp)? {
            let e = e?;
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        if names.is_empty() { return Err(bad("nothing extracted to convert")); }
        names.sort();
        let prev = env::current_dir()?;
        env::set_current_dir(&tmp)?;
        let prev_force = env::var("RUSTAR_FORCE").ok();
        env::set_var("RUSTAR_FORCE", "1");
        // A saved method for another format must not break conversion.
        let out_name = output_abs.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        let method_ok = match method().as_deref() {
            None => true,
            Some("lzma2") => out_name.ends_with(".7z"),
            Some("store") => true,
            Some(_) => !out_name.ends_with(".7z") && !out_name.ends_with(".rar"),
        };
        let prev_method = env::var("RUSTAR_METHOD").ok();
        if !method_ok {
            env::set_var("RUSTAR_METHOD", "default");
        }
        let r = create_archive(&output_abs, &names);
        if !method_ok {
            match prev_method { Some(v) => env::set_var("RUSTAR_METHOD", v), None => env::remove_var("RUSTAR_METHOD") }
        }
        match prev_force { Some(v) => env::set_var("RUSTAR_FORCE", v), None => env::remove_var("RUSTAR_FORCE") }
        let _ = env::set_current_dir(prev);
        r
    })();
    let _ = fs::remove_dir_all(&tmp);
    result?;
    println!("converted {} -> {}", input.display(), output.display());
    Ok(())
}

/// Virus-scan hook: extract to a temp dir, run the configured scan_cmd
/// once per extracted file with %f replaced by the file path.
pub fn scan_archive(path: &Path) -> io::Result<()> {
    let cmd_template = load_settings().scan_cmd;
    if cmd_template.trim().is_empty() {
        return Err(bad(
            "no scan command configured (rustrar config set scan_cmd <command with %f>)",
        ));
    }
    let tmp = env::temp_dir().join(format!(
        "rustrar-scan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&tmp)?;
    let result = (|| -> io::Result<()> {
        extract(path, tmp.clone(), true)?;
        let mut files: Vec<PathBuf> = Vec::new();
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
            for e in fs::read_dir(dir)? {
                let e = e?;
                if e.file_type()?.is_dir() {
                    walk(&e.path(), out)?;
                } else {
                    out.push(e.path());
                }
            }
            Ok(())
        }
        walk(&tmp, &mut files)?;
        files.sort();
        if files.is_empty() {
            return Err(bad("nothing extracted to scan"));
        }
        // Parse the template into argv (quote-aware) and exec directly:
        // NO shell, so a filename like $(touch PWNED).txt cannot inject.
        fn parse_argv(template: &str) -> io::Result<Vec<String>> {
            let mut args: Vec<String> = Vec::new();
            let mut cur = String::new();
            let mut quote: Option<char> = None;
            let mut has = false;
            for c in template.chars() {
                match quote {
                    Some(q) if c == q => quote = None,
                    Some(_) => cur.push(c),
                    None if c == '"' || c == '\'' => { quote = Some(c); has = true; }
                    None if c.is_whitespace() => {
                        if has || !cur.is_empty() { args.push(std::mem::take(&mut cur)); has = false; }
                    }
                    None => { cur.push(c); has = true; }
                }
            }
            if quote.is_some() { return Err(bad("scan_cmd has an unterminated quote")); }
            if has || !cur.is_empty() { args.push(cur); }
            if args.is_empty() { return Err(bad("scan_cmd is empty")); }
            Ok(args)
        }
        let argv_template = parse_argv(&cmd_template)?;
        let mut failed = 0usize;
        for file in &files {
            let mut argv: Vec<String> = argv_template.iter()
                .map(|a| a.replace("%f", &file.to_string_lossy()))
                .collect();
            if !cmd_template.contains("%f") {
                argv.push(file.to_string_lossy().into_owned());
            }
            println!("scan: {}", argv.join(" "));
            let status = std::process::Command::new(&argv[0]).args(&argv[1..]).status();
            match status {
                Ok(st) if st.success() => println!("clean: {}", file.display()),
                Ok(st) => {
                    eprintln!("scan flagged {} (exit {st})", file.display());
                    failed += 1;
                }
                Err(e) => {
                    eprintln!("scan command failed for {}: {e}", file.display());
                    failed += 1;
                }
            }
        }
        println!("scanned {} files, {} flagged", files.len(), failed);
        if failed > 0 {
            return Err(bad(&format!("{failed} file(s) flagged by scan command")));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&tmp);
    result
}

const LOCK_MARKER: &str = "RUSTAR-LOCKED";

pub fn zip_is_locked(path: &Path) -> bool {
    match open_zip(path) {
        Ok(z) => String::from_utf8_lossy(z.comment())
            .lines()
            .any(|l| l.trim() == LOCK_MARKER),
        Err(_) => false,
    }
}

fn ensure_unlocked(path: &Path) -> io::Result<()> {
    if zip_is_locked(path) || rar_is_locked(path) {
        return Err(bad(&format!(
            "{} is locked (rustrar unlock to modify)",
            path.display()
        )));
    }
    Ok(())
}

/// Lock/unlock a ZIP: marker line in the archive comment; delete, rename,
/// update and comment changes refuse locked archives.
pub fn lock_archive(path: &Path, lock: bool) -> io::Result<()> {
    if volume_parts(path).is_some() {
        return Err(bad("lock supports a single archive file, not volumes"));
    }
    match detect(path)? {
        Format::Zip => {}
        Format::Rar => return rar_set_locked(path, lock),
        _ => return Err(bad("lock only supports ZIP and RAR archives")),
    }
    let current = {
        let z = open_zip(path)?;
        String::from_utf8_lossy(z.comment()).into_owned()
    };
    let already = current.lines().any(|l| l.trim() == LOCK_MARKER);
    if lock && already {
        println!("{} is already locked", path.display());
        return Ok(());
    }
    if !lock && !already {
        println!("{} is not locked", path.display());
        return Ok(());
    }
    let new_comment = if lock {
        if current.is_empty() {
            LOCK_MARKER.to_string()
        } else {
            format!("{current}\n{LOCK_MARKER}")
        }
    } else {
        current
            .lines()
            .filter(|l| l.trim() != LOCK_MARKER)
            .collect::<Vec<_>>()
            .join("\n")
    };
    set_zip_comment(path, &new_comment)?;
    println!("{} {}", if lock { "locked" } else { "unlocked" }, path.display());
    Ok(())
}

fn set_zip_comment(path: &Path, text: &str) -> io::Result<()> {
    warn_trailer_strip(path);
    let mut src = open_zip(path)?;
    let tmp = zip_tmp_path(path);
    let result = (|| -> io::Result<()> {
        let mut zip = zip::ZipWriter::new(File::create(&tmp)?);
        for i in 0..src.len() {
            let entry = zip_entry(&mut src, i)?;
            zip.raw_copy_file(entry).map_err(io::Error::other)?;
        }
        zip.set_comment(text);
        zip.finish().map_err(io::Error::other)?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn comment(path: &Path, text: Option<&str>) -> io::Result<()> {
    match text {
        None => match get_comment(path)? {
            Some(text) => {
                println!("{text}");
                Ok(())
            }
            None => Err(bad(&format!("{} has no archive comment", path.display()))),
        },
        Some(text) => {
            set_comment_dispatch(path, text)?;
            println!("comment set on {}", path.display());
            Ok(())
        }
    }
}

/// `c` command: text argument, else -z[file]/bare -z (stdin, explicit),
/// else show the current comment. (Never reads stdin implicitly: that
/// would hang scripts that merely want to display the comment.)
fn comment_cmd(path: &Path, text: Option<&str>) -> io::Result<()> {
    if let Some(text) = text {
        return comment(path, Some(text));
    }
    if let Some(text) = comment_text_from_env()? {
        return comment(path, Some(&text));
    }
    comment(path, None)
}

// ---- v0.5: delete / rename / update / freshen / find / cat ----

/// Modifying a ZIP invalidates sign/recovery trailers; warn loudly
/// instead of silently stripping them.
fn warn_trailer_strip(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        if effective_zip_len(path, meta.len()) < meta.len() {
            eprintln!("warning: modifying {} removes its signature/recovery trailer (it would no longer be valid)", path.display());
        }
    }
}

fn zip_tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".rustrar-tmp");
    PathBuf::from(s)
}

/// Rewrite a ZIP through `keep`, which decides per entry name whether to
/// copy it (optionally under a new name). Returns (copied, changed).
fn rewrite_zip(
    path: &Path,
    mut decide: impl FnMut(&str) -> Option<String>,
) -> io::Result<(usize, usize)> {
    if detect(path)? != Format::Zip {
        return Err(bad("only ZIP archives can be modified in place"));
    }
    ensure_unlocked(path)?;
    warn_trailer_strip(path);
    let mut src = open_zip(path)?;
    let comment = src.comment().to_vec();
    let tmp = zip_tmp_path(path);
    let mut copied = 0usize;
    let mut changed = 0usize;
    let result = (|| -> io::Result<()> {
        let mut zip = zip::ZipWriter::new(File::create(&tmp)?);
        for i in 0..src.len() {
            let name = src.by_index_raw(i).map_err(io::Error::other)?.name().to_string();
            match decide(&name) {
                Some(new_name) => {
                    let entry = zip_entry(&mut src, i)?;
                    if new_name == name {
                        zip.raw_copy_file(entry).map_err(io::Error::other)?;
                    } else {
                        zip.raw_copy_file_rename(entry, new_name).map_err(io::Error::other)?;
                        changed += 1;
                    }
                    copied += 1;
                }
                None => changed += 1,
            }
        }
        if !comment.is_empty() {
            zip.set_comment(String::from_utf8_lossy(&comment).into_owned());
        }
        zip.finish().map_err(io::Error::other)?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path)?;
    Ok((copied, changed))
}

pub fn delete_entries(path: &Path, names: &[String]) -> io::Result<()> {
    let targets: Vec<String> = names.iter().map(|n| n.replace('\\', "/")).collect();
    let mut matched: HashSet<String> = HashSet::new();
    let (copied, removed) = {
        let targets = &targets;
        let matched = &mut matched;
        rewrite_zip(path, |name| {
            let hit = targets.iter().any(|t| {
                name == t
                    || name == format!("{t}/")
                    || (t.ends_with('/') && name.starts_with(t.as_str()))
                    || name.starts_with(&format!("{t}/"))
            });
            if hit {
                matched.insert(name.to_string());
                None
            } else {
                Some(name.to_string())
            }
        })?
    };
    if removed == 0 {
        return Err(bad(&format!("no matching entries in {}", path.display())));
    }
    println!("deleted {removed} entries from {} ({copied} remain)", path.display());
    Ok(())
}

pub fn rename_entry(path: &Path, old: &str, new: &str) -> io::Result<()> {
    let old = old.replace('\\', "/").trim_end_matches('/').to_string();
    let new = new.replace('\\', "/").trim_end_matches('/').to_string();
    if old.is_empty() || new.is_empty() {
        return Err(bad("unsafe entry name"));
    }
    // Validate every component of the target (drive, ADS, reserved,
    // trailing dot/space, traversal) via the extraction path rules.
    safe_join(Path::new("."), &new)?;
    if new.contains(':') && cfg!(windows) {
        return Err(bad("unsafe new entry name"));
    }
    let infos = list_entry_infos(path)?;
    let old_prefix = format!("{old}/");
    let new_prefix = format!("{new}/");
    let is_dir_rename = infos.iter().any(|e| e.name.starts_with(&old_prefix));
    if old != new && infos.iter().any(|e| {
        e.name.trim_end_matches('/') == new
            || (is_dir_rename && e.name.starts_with(&new_prefix) && !e.name.starts_with(&old_prefix))
    }) {
        return Err(bad(&format!("entry {new} already exists")));
    }
    let mut found = false;
    let (_copied, changed) = rewrite_zip(path, |name| {
        if name == old {
            found = true;
            Some(new.clone())
        } else if name == old_prefix {
            found = true;
            Some(new_prefix.clone())
        } else if name.starts_with(&old_prefix) {
            found = true;
            Some(format!("{new_prefix}{}", &name[old_prefix.len()..]))
        } else {
            Some(name.to_string())
        }
    })?;
    if !found || changed == 0 {
        return Err(bad(&format!("entry {old} not found in {}", path.display())));
    }
    println!("renamed {old} -> {new} in {}", path.display());
    Ok(())
}

fn zip_datetime_unix(dt: zip::DateTime) -> i64 {
    // days-from-civil (Howard Hinnant), local time treated as UTC: good
    // enough for newer/older comparisons within a couple of hours.
    let (y, m, d) = (dt.year() as i64, dt.month() as i64, dt.day() as i64);
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + dt.hour() as i64 * 3600 + dt.minute() as i64 * 60 + dt.second() as i64
}

fn disk_mtime_unix(path: &Path) -> i64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `u` update: add files that are new or newer than the archived copy.
/// `f` freshen: only replace entries already in the archive when newer.
pub fn update_zip(path: &Path, inputs: &[String], freshen_only: bool) -> io::Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    if !name.ends_with(".zip") {
        return Err(bad("update/freshen currently supports ZIP archives"));
    }
    if !path.is_file() {
        if freshen_only {
            return Err(bad(&format!("{} does not exist", path.display())));
        }
        return create_archive(path, inputs);
    }
    ensure_unlocked(path)?;
    let entries = collect_entries(path, inputs)?;
    // existing entry name -> archived mtime
    let mut existing: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    {
        let mut z = open_zip(path)?;
        for i in 0..z.len() {
            let e = z.by_index_raw(i).map_err(io::Error::other)?;
            let mtime = e.last_modified().map(zip_datetime_unix).unwrap_or(0);
            existing.insert(e.name().to_string(), mtime);
        }
    }
    let mut to_add: Vec<&CollectEntry> = Vec::new();
    for entry in &entries {
        match existing.get(&entry.name) {
            None => {
                if !freshen_only {
                    to_add.push(entry);
                }
            }
            Some(&archived) => {
                if entry.is_dir || disk_mtime_unix(&entry.disk) > archived + 2 {
                    to_add.push(entry);
                }
            }
        }
    }
    if to_add.is_empty() {
        println!("{} is already up to date", path.display());
        return Ok(());
    }
    warn_trailer_strip(path);
    let replace: HashSet<String> = to_add.iter().map(|e| e.name.clone()).collect();
    // rewrite: copy untouched entries, then append the new/newer ones
    let mut src = open_zip(path)?;
    let comment = src.comment().to_vec();
    let tmp = zip_tmp_path(path);
    let base_options = zip_base_options()?;
    let base_options = match password() {
        Some(pw) => {
            let pw: &'static str = Box::leak(pw.into_boxed_str());
            base_options.with_aes_encryption(zip::AesMode::Aes256, pw)
        }
        None => base_options,
    };
    let result = (|| -> io::Result<()> {
        let mut zip = zip::ZipWriter::new(File::create(&tmp)?);
        for i in 0..src.len() {
            let ename = src.by_index_raw(i).map_err(io::Error::other)?.name().to_string();
            if replace.contains(&ename) {
                continue;
            }
            let entry = zip_entry(&mut src, i)?;
            zip.raw_copy_file(entry).map_err(io::Error::other)?;
        }
        for entry in &to_add {
            let options = base_options.unix_permissions(entry.mode);
            if entry.is_dir {
                // directory may already exist in the copied set under a
                // trailing-slash name; ignore duplicates
                let _ = zip.add_directory(&entry.name, options);
            } else {
                zip.start_file(&entry.name, options).map_err(io::Error::other)?;
                let mut f = File::open(&entry.disk)?;
                io::copy(&mut f, &mut zip)?;
            }
        }
        if !comment.is_empty() {
            zip.set_comment(String::from_utf8_lossy(&comment).into_owned());
        }
        zip.finish().map_err(io::Error::other)?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path)?;
    println!(
        "{} {} entries in {}",
        if freshen_only { "freshened" } else { "updated" },
        to_add.iter().filter(|e| !e.is_dir).count(),
        path.display()
    );
    Ok(())
}

/// Case-insensitive glob: `*` matches anything, `?` one char.
/// Without wildcards it is a substring search.
fn name_matches(pattern: &str, name: &str) -> bool {
    let pat = pattern.to_lowercase();
    let name_l = name.to_lowercase();
    if !pat.contains('*') && !pat.contains('?') {
        return name_l.contains(&pat);
    }
    // Iterative two-row DP: O(p*n), no exponential backtracking.
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name_l.chars().collect();
    let mut prev = vec![false; n.len() + 1];
    prev[0] = true;
    for &pc in &p {
        let mut cur = vec![false; n.len() + 1];
        cur[0] = pc == '*' && prev[0];
        for j in 1..=n.len() {
            cur[j] = match pc {
                '*' => prev[j] || cur[j - 1],
                '?' => prev[j - 1],
                c => prev[j - 1] && n[j - 1] == c,
            };
        }
        prev = cur;
    }
    prev[n.len()]
}

pub fn find_entries(path: &Path, pattern: &str) -> io::Result<()> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, |p| find_entries(p, pattern));
    }
    let infos = list_entry_infos(path)?;
    let mut hits = 0;
    for e in &infos {
        if name_matches(pattern, &e.name) {
            println!("{:>12}  {}", e.size, sanitize_display(&e.name));
            hits += 1;
        }
    }
    println!("{hits} matches");
    if hits == 0 {
        return Err(bad(&format!("no entries match {pattern}")));
    }
    Ok(())
}

pub fn cat_entry(path: &Path, entry_name: &str) -> io::Result<()> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, |p| cat_entry(p, entry_name));
    }
    let wanted = entry_name.replace('\\', "/");
    let stdout = io::stdout();
    let mut out = stdout.lock();
    match detect(path)? {
        Format::Zip => {
            let mut z = open_zip(path)?;
            let mut index = None;
            for i in 0..z.len() {
                let name = z.by_index_raw(i).map_err(io::Error::other)?.name().to_string();
                if name == wanted {
                    index = Some(i);
                    break;
                }
                if index.is_none() && name.ends_with(&format!("/{wanted}")) {
                    index = Some(i);
                }
            }
            let i = index.ok_or_else(|| bad(&format!("entry {wanted} not found")))?;
            let mut e = zip_entry(&mut z, i)?;
            io::copy(&mut e, &mut out)?;
        }
        f if is_tar(f) => {
            // Exact match wins over suffix match anywhere in the archive.
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            let mut suffix_hit: Option<Vec<u8>> = None;
            let mut exact: Option<Vec<u8>> = None;
            for e in ar.entries()? {
                let mut e = e?;
                let name = e.path()?.display().to_string().replace('\\', "/");
                if name == wanted {
                    let mut v = Vec::new();
                    e.read_to_end(&mut v)?;
                    exact = Some(v);
                    break;
                }
                if suffix_hit.is_none() && name.ends_with(&format!("/{wanted}")) {
                    let mut v = Vec::new();
                    e.read_to_end(&mut v)?;
                    suffix_hit = Some(v);
                }
            }
            match exact.or(suffix_hit) {
                Some(v) => out.write_all(&v)?,
                None => return Err(bad(&format!("entry {wanted} not found"))),
            }
        }
        Format::Rar => {
            let mut archive = rar_open(path)?;
            let mut found = false;
            let mut suffix_hit: Option<Vec<u8>> = None;
            loop {
                let header = match archive.read_header().map_err(io::Error::other)? {
                    Some(h) => h,
                    None => break,
                };
                let name = header.entry().filename.to_string_lossy().replace('\\', "/");
                if name == wanted {
                    let (bytes, _next) = header.read().map_err(io::Error::other)?;
                    out.write_all(&bytes)?;
                    found = true;
                    break;
                }
                if suffix_hit.is_none() && name.ends_with(&format!("/{wanted}")) {
                    let (bytes, next) = header.read().map_err(io::Error::other)?;
                    suffix_hit = Some(bytes);
                    archive = next;
                    continue;
                }
                archive = header.skip().map_err(io::Error::other)?;
            }
            if !found {
                match suffix_hit {
                    Some(v) => out.write_all(&v)?,
                    None => return Err(bad(&format!("entry {wanted} not found"))),
                }
            }
        }
        Format::SevenZ => {
            let mut reader = sevenz_rust::SevenZReader::open(path, sevenz_password())
                .map_err(io::Error::other)?;
            let mut exact: Option<Vec<u8>> = None;
            let mut suffix_hit: Option<Vec<u8>> = None;
            reader
                .for_each_entries(|entry, r| {
                    let name = entry.name().replace('\\', "/");
                    if name == wanted {
                        let mut v = Vec::new();
                        io::copy(r, &mut v)?;
                        exact = Some(v);
                        Ok(false)
                    } else if suffix_hit.is_none() && name.ends_with(&format!("/{wanted}")) {
                        let mut v = Vec::new();
                        io::copy(r, &mut v)?;
                        suffix_hit = Some(v);
                        Ok(true)
                    } else {
                        io::copy(r, &mut io::sink())?;
                        Ok(true)
                    }
                })
                .map_err(io::Error::other)?;
            match exact.or(suffix_hit) {
                Some(v) => out.write_all(&v)?,
                None => return Err(bad(&format!("entry {wanted} not found"))),
            }
        }
        _ => return Err(bad("cat supports zip, tar, rar and 7z archives")),
    }
    out.flush()
}

// ---- authenticity: sign / verify (HMAC-SHA256 trailer) ----

fn derive_sign_key(password: &str) -> [u8; 32] {
    // Iterated SHA-256 KDF (100k rounds) with domain separation.
    let mut key = sha256_bytes(format!("rustrar-sign-v1\0{password}").as_bytes());
    for _ in 0..100_000 {
        key = sha256_bytes(&key);
    }
    key
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha256_bytes(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

pub fn sign_archive(path: &Path) -> io::Result<()> {
    let pw = password().ok_or_else(|| bad("sign needs a password: -p<password>"))?;
    if detect(path)? != Format::Zip {
        return Err(bad("sign supports ZIP archives"));
    }
    ensure_unlocked(path)?;
    let mut data = fs::read(path)?;
    if let Some((orig_len, _)) = parse_sign_footer(&data) {
        data.truncate(orig_len as usize); // re-sign: drop old trailer
    }
    let mac = hmac_sha256(&derive_sign_key(&pw), &data);
    let orig_len = data.len() as u64;
    data.extend_from_slice(SIGN_MAGIC);
    data.extend_from_slice(&orig_len.to_le_bytes());
    data.extend_from_slice(&mac);
    fs::write(path, &data)?;
    println!(
        "signed {} (HMAC-SHA256 trailer, {} bytes total)",
        path.display(),
        data.len()
    );
    Ok(())
}

pub fn verify_archive(path: &Path) -> io::Result<()> {
    let pw = password().ok_or_else(|| bad("verify needs a password: -p<password>"))?;
    let mut data = fs::read(path)?;
    // sign -> protect stacking: signature sits under the recovery record.
    if let Some(info) = parse_recovery_footer(&data) {
        data.truncate(info.orig_len as usize);
    }
    let (orig_len, expected) = parse_sign_footer(&data)
        .ok_or_else(|| bad("no RustRAR signature trailer found (not signed, or truncated)"))?;
    let actual = hmac_sha256(&derive_sign_key(&pw), &data[..orig_len as usize]);
    // constant-time compare
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= actual[i] ^ expected[i];
    }
    if diff != 0 {
        return Err(bad(
            "SIGNATURE MISMATCH: archive was modified after signing, or wrong password",
        ));
    }
    println!("{}: signature OK (authentic, unmodified)", path.display());
    Ok(())
}

// ---- estimate: predict ZIP size by sampling compression ----

pub struct Estimate {
    pub raw: u64,
    pub estimated: u64,
    pub files: usize,
}

pub fn estimate_size(inputs: &[String]) -> io::Result<Estimate> {
    // Dummy archive name only used for self-exclusion in collect.
    let entries = collect_entries(Path::new(".rustrar-estimate.zip"), inputs)?;
    let level = compression_level();
    let mut raw: u64 = 0;
    let mut estimated: u64 = 22; // EOCD
    let mut files = 0usize;
    for entry in &entries {
        // local header + central directory overhead, name counted twice
        estimated += 30 + 46 + 2 * entry.name.len() as u64;
        if entry.is_dir {
            continue;
        }
        files += 1;
        let size = fs::metadata(&entry.disk).map(|m| m.len()).unwrap_or(0);
        raw += size;
        if size == 0 || level == 0 {
            estimated += size;
            continue;
        }
        // Sample head/middle/tail (up to 3 x 128 KiB), deflate the
        // sample at the chosen level, extrapolate the ratio.
        let sample = sample_file(&entry.disk, size)?;
        let ratio = if sample.is_empty() {
            1.0
        } else {
            let mut enc = flate2::write::DeflateEncoder::new(
                Vec::new(),
                flate2::Compression::new(level.clamp(0, 9) as u32),
            );
            enc.write_all(&sample)?;
            let compressed = enc.finish().map_err(io::Error::other)?;
            (compressed.len() as f64 / sample.len() as f64).min(1.0)
        };
        estimated += (size as f64 * ratio).ceil() as u64;
    }
    Ok(Estimate { raw, estimated, files })
}

fn sample_file(path: &Path, size: u64) -> io::Result<Vec<u8>> {
    const CHUNK: u64 = 128 * 1024;
    let mut f = File::open(path)?;
    if size <= CHUNK * 3 {
        let mut buf = Vec::with_capacity(size as usize);
        f.read_to_end(&mut buf)?;
        return Ok(buf);
    }
    let mut out = Vec::with_capacity((CHUNK * 3) as usize);
    for start in [0, size / 2 - CHUNK / 2, size - CHUNK] {
        f.seek(SeekFrom::Start(start))?;
        let mut buf = vec![0u8; CHUNK as usize];
        f.read_exact(&mut buf)?;
        out.extend_from_slice(&buf);
    }
    Ok(out)
}

fn estimate_cmd(inputs: &[String]) -> io::Result<()> {
    let est = estimate_size(inputs)?;
    let ratio = if est.raw > 0 {
        est.estimated as f64 / est.raw as f64 * 100.0
    } else {
        100.0
    };
    println!("{} files, {} bytes raw", est.files, est.raw);
    println!(
        "estimated ZIP size: {} bytes ({:.1}% of raw, level {})",
        est.estimated,
        ratio,
        compression_level()
    );
    Ok(())
}

// ---- view: extract one entry to temp, optionally open it ----

pub fn read_entry_bytes(path: &Path, entry_name: &str) -> io::Result<Vec<u8>> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, |p| read_entry_bytes(p, entry_name));
    }
    let wanted = entry_name.replace('\\', "/");
    let matches = |name: &str| name == wanted || name.ends_with(&format!("/{wanted}"));
    match detect(path)? {
        Format::Zip => {
            let mut z = open_zip(path)?;
            let mut index = None;
            for i in 0..z.len() {
                let name = z.by_index_raw(i).map_err(io::Error::other)?.name().to_string();
                if matches(&name) {
                    index = Some(i);
                    if name == wanted {
                        break;
                    }
                }
            }
            let i = index.ok_or_else(|| bad(&format!("entry {wanted} not found")))?;
            let mut e = zip_entry(&mut z, i)?;
            if e.is_dir() {
                return Err(bad(&format!("{wanted} is a folder")));
            }
            let mut bytes = Vec::new();
            e.read_to_end(&mut bytes)?;
            Ok(bytes)
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            let mut suffix_hit: Option<Vec<u8>> = None;
            for e in ar.entries()? {
                let mut e = e?;
                let name = e.path()?.display().to_string().replace('\\', "/");
                if name == wanted {
                    if e.header().entry_type().is_dir() {
                        return Err(bad(&format!("{wanted} is a folder")));
                    }
                    let mut bytes = Vec::new();
                    e.read_to_end(&mut bytes)?;
                    return Ok(bytes);
                }
                if suffix_hit.is_none() && matches(&name) && !e.header().entry_type().is_dir() {
                    let mut bytes = Vec::new();
                    e.read_to_end(&mut bytes)?;
                    suffix_hit = Some(bytes);
                }
            }
            suffix_hit.ok_or_else(|| bad(&format!("entry {wanted} not found")))
        }
        Format::Rar => {
            // Exact match wins over suffix match anywhere in the archive.
            let mut archive = rar_open(path)?;
            let mut suffix_hit: Option<Vec<u8>> = None;
            loop {
                let header = match archive.read_header().map_err(io::Error::other)? {
                    Some(h) => h,
                    None => break,
                };
                let name = header.entry().filename.to_string_lossy().replace('\\', "/");
                if name == wanted {
                    if header.entry().is_directory() {
                        return Err(bad(&format!("{wanted} is a folder")));
                    }
                    let (bytes, _next) = header.read().map_err(io::Error::other)?;
                    return Ok(bytes);
                }
                if suffix_hit.is_none() && matches(&name) && !header.entry().is_directory() {
                    let (bytes, next) = header.read().map_err(io::Error::other)?;
                    suffix_hit = Some(bytes);
                    archive = next;
                    continue;
                }
                archive = header.skip().map_err(io::Error::other)?;
            }
            suffix_hit.ok_or_else(|| bad(&format!("entry {wanted} not found")))
        }
        Format::SevenZ => {
            let mut reader =
                sevenz_rust::SevenZReader::open(path, sevenz_password()).map_err(io::Error::other)?;
            let mut exact: Option<Vec<u8>> = None;
            let mut suffix_hit: Option<Vec<u8>> = None;
            reader
                .for_each_entries(|entry, r| {
                    let name = entry.name().replace('\\', "/");
                    if name == wanted && !entry.is_directory() {
                        let mut bytes = Vec::new();
                        io::copy(r, &mut bytes)?;
                        exact = Some(bytes);
                        Ok(false)
                    } else if suffix_hit.is_none() && matches(&name) && !entry.is_directory() {
                        let mut bytes = Vec::new();
                        io::copy(r, &mut bytes)?;
                        suffix_hit = Some(bytes);
                        Ok(true)
                    } else {
                        io::copy(r, &mut io::sink())?;
                        Ok(true)
                    }
                })
                .map_err(io::Error::other)?;
            exact.or(suffix_hit).ok_or_else(|| bad(&format!("entry {wanted} not found")))
        }
        _ => Err(bad("view supports zip, tar, rar and 7z archives")),
    }
}

pub fn open_with_system(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", &path.to_string_lossy()]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(path);
        c
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path);
        c
    };
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| bad(&format!("cannot open {}: {e}", path.display())))
}

pub fn view_entry(path: &Path, entry_name: &str, open: bool) -> io::Result<PathBuf> {
    let bytes = read_entry_bytes(path, entry_name)?;
    let base = entry_name
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or("entry")
        .to_string();
    check_component(&base)?;
    if open {
        let ext = base.rsplit('.').next().unwrap_or("").to_lowercase();
        if ["exe", "bat", "cmd", "com", "scr", "msi", "ps1", "vbs", "js", "sh", "appimage"].contains(&ext.as_str()) {
            return Err(bad(&format!("refusing to auto-open executable entry {base}; extract it explicitly if you trust it")));
        }
    }
    let dir = env::temp_dir().join(format!("rustrar-view-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
    fs::create_dir_all(&dir)?;
    let out = dir.join(&base);
    fs::write(&out, &bytes)?;
    println!("{}", out.display());
    if open {
        open_with_system(&out)?;
    }
    Ok(out)
}

// ---- CLI parity: list variants, @listfiles, filtered extract, move,
// ---- update, ch/cw, rr/rv/rc, SFX conversion, RAR5 store writer ----

#[derive(Clone, Copy, PartialEq)]
enum ListMode {
    Normal,           // l
    Verbose,          // v
    Bare,             // lb: bare file names only
    BareAll,          // vb: bare names incl. folders
    Technical,        // lt: technical blocks, files
    VerboseTechnical, // vt: technical blocks + ratio/totals, files
    TechnicalAll,     // la: technical, all entries incl. folders + comment
    VerboseAll,       // va: verbose technical, all entries + comment
}

fn list_mode(path: &Path, mode: ListMode) -> io::Result<()> {
    if mode == ListMode::Normal {
        return list(path);
    }
    let entries = list_entry_infos(path)?;
    let files: Vec<&EntryInfo> = entries.iter().filter(|e| !e.is_dir).collect();
    match mode {
        ListMode::Bare => {
            for e in &files {
                println!("{}", sanitize_display(e.name.trim_end_matches('/')));
            }
        }
        ListMode::BareAll => {
            for e in &entries {
                let name = e.name.trim_end_matches('/');
                if e.is_dir {
                    println!("{}/", sanitize_display(name));
                } else {
                    println!("{}", sanitize_display(name));
                }
            }
        }
        ListMode::Verbose => {
            println!("{:>12} {:>12} {:>6}  {:<16} Name", "Size", "Packed", "Ratio", "Modified");
            let (mut total, mut packed_total) = (0u64, 0u64);
            for e in &entries {
                total += e.size;
                packed_total += e.packed.unwrap_or(e.size);
                let ratio = if e.size > 0 {
                    format!("{}%", e.packed.unwrap_or(e.size) * 100 / e.size)
                } else {
                    "-".to_string()
                };
                println!(
                    "{:>12} {:>12} {:>6}  {:<16} {}{}",
                    e.size,
                    e.packed.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                    ratio,
                    e.modified,
                    sanitize_display(e.name.trim_end_matches('/')),
                    if e.is_dir { "/" } else { "" }
                );
            }
            println!("{} files, {} folders, {total} bytes unpacked, {packed_total} packed",
                files.len(), entries.len() - files.len());
        }
        ListMode::Technical | ListMode::VerboseTechnical | ListMode::TechnicalAll | ListMode::VerboseAll => {
            let all = matches!(mode, ListMode::TechnicalAll | ListMode::VerboseAll);
            let verbose = matches!(mode, ListMode::VerboseTechnical | ListMode::VerboseAll);
            if all {
                if let Ok(Some(text)) = get_comment(path) {
                    if !text.is_empty() {
                        println!("Comment: {text}");
                    }
                }
            }
            let mut shown = 0usize;
            let mut total = 0u64;
            for e in &entries {
                if e.is_dir && !all {
                    continue;
                }
                shown += 1;
                total += e.size;
                println!("Name: {}", sanitize_display(e.name.trim_end_matches('/')));
                println!("Type: {}", if e.is_dir { "Folder" } else { "File" });
                println!("Size: {}", e.size);
                if let Some(packed) = e.packed {
                    println!("Packed size: {packed}");
                    if verbose {
                        if e.size > 0 {
                            println!("Ratio: {}%", packed * 100 / e.size);
                        } else {
                            println!("Ratio: -");
                        }
                    }
                } else if verbose {
                    // Verbose technical always shows packed/ratio fields,
                    // even when the format does not report them (RAR).
                    println!("Packed size: -");
                    println!("Ratio: -");
                }
                if !e.modified.is_empty() {
                    println!("Modified: {}", e.modified);
                }
                if let Some(crc) = e.crc {
                    println!("CRC32: {crc:08X}");
                }
                println!();
            }
            println!("{shown} entries, {total} bytes unpacked");
        }
        ListMode::Normal => unreachable!(),
    }
    Ok(())
}

/// Expand @listfile operands (one input per line; blank lines and
/// ';' comment lines skipped, surrounding quotes stripped).
fn expand_listfiles(inputs: &[String]) -> io::Result<Vec<String>> {
    fn expand(inputs: &[String], depth: usize, out: &mut Vec<String>) -> io::Result<()> {
        if depth > 8 {
            return Err(bad("@listfile nesting too deep"));
        }
        for input in inputs {
            if let Some(file) = input.strip_prefix('@').filter(|f| !f.is_empty()) {
                let text = fs::read_to_string(file)
                    .map_err(|e| bad(&format!("cannot read list file @{file}: {e}")))?;
                let lines: Vec<String> = text
                    .lines()
                    .map(|l| l.trim().trim_matches('"').to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with(';'))
                    .collect();
                expand(&lines, depth + 1, out)?;
            } else {
                out.push(input.clone());
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    expand(inputs, 0, &mut out)?;
    Ok(out)
}

/// x/e command: x <archive> [dest] [file filters...]. With one extra
/// operand it is the destination, unless it matches archive entries
/// (then it is a filter and extraction goes to the current directory).
fn extract_cmd(args: &[String], keep_paths: bool) -> io::Result<()> {
    let archive = Path::new(req(args, 1)?);
    let rest = expand_listfiles(&args[2..])?;
    let (dest_dir, filters): (PathBuf, Vec<String>) = match rest.len() {
        0 => (PathBuf::from("."), Vec::new()),
        1 => {
            let only = &rest[0];
            let looks_like_dest = only.ends_with('/') || only.ends_with('\\') || Path::new(only).is_dir();
            let matches_entry = !looks_like_dest
                && list_entry_infos(archive)
                    .map(|infos| infos.iter().any(|e| filter_matches(only, &e.name)))
                    .unwrap_or(false);
            if matches_entry {
                (PathBuf::from("."), rest.clone())
            } else {
                (PathBuf::from(only), Vec::new())
            }
        }
        _ => (PathBuf::from(&rest[0]), rest[1..].to_vec()),
    };
    extract_filtered(archive, dest_dir, keep_paths, &filters)
}

fn filter_matches(filter: &str, name: &str) -> bool {
    let f = filter.replace('\\', "/");
    let n = name.trim_end_matches('/');
    name_matches(&f, n)
        || n.starts_with(&format!("{}/", f.trim_end_matches('/')))
}

/// Extract only entries matching `filters` (glob/substring, folder
/// prefix matches its contents). Empty filters = full extract.
fn extract_filtered(path: &Path, dest: PathBuf, keep_paths: bool, filters: &[String]) -> io::Result<()> {
    if filters.is_empty() {
        return extract(path, dest, keep_paths);
    }
    let infos = list_entry_infos(path)?;
    let selected: Vec<&EntryInfo> = infos
        .iter()
        .filter(|e| filters.iter().any(|f| filter_matches(f, &e.name)))
        .collect();
    if selected.is_empty() {
        return Err(bad(&format!("no entries match {}", filters.join(", "))));
    }
    fs::create_dir_all(&dest)
        .map_err(|e| bad(&format!("cannot create destination {}: {e}", dest.display())))?;
    let mut stats = Stats::default();
    let mut seen_targets: HashSet<String> = HashSet::new();
    for entry in selected {
        let result = (|| -> io::Result<bool> {
            let target = target_for(&dest, &entry.name, keep_paths, entry.is_dir)?;
            if entry.is_dir {
                fs::create_dir_all(&target)?;
                return Ok(true);
            }
            if !claim_target(&mut seen_targets, &target, &entry.name) {
                return Ok(false);
            }
            let Some(target) = resolve_target(&target)? else {
                return Ok(false);
            };
            let bytes = read_entry_bytes(path, &entry.name)?;
            fs::write(&target, &bytes)?;
            println!("{}", target.display());
            Ok(true)
        })();
        match result {
            Ok(true) => stats.ok += 1,
            Ok(false) => stats.skipped += 1,
            Err(e) => stats.fail(&entry.name, &e),
        }
    }
    stats.finish("extract")
}

/// m/mf: archive, then delete the sources — only after the archive was
/// created/updated successfully. mf stores files only and keeps folders.
fn move_cmd(archive: &Path, inputs: &[String], mf: bool) -> io::Result<()> {
    if mf {
        env::set_var("RUSTAR_FILES_ONLY", "1");
    }
    env::set_var("RUSTAR_CLI_ADD", "1");
    // Collect first (validates inputs, records exactly what will be
    // archived); nothing is deleted if creation fails.
    let collected = collect_entries(archive, inputs)?;
    create_archive(archive, inputs)?;
    let mut deleted = 0usize;
    for entry in collected.iter().filter(|e| !e.is_dir) {
        match fs::remove_file(&entry.disk) {
            Ok(()) => deleted += 1,
            Err(e) => eprintln!("warning: could not delete {}: {e}", entry.disk.display()),
        }
    }
    if !mf {
        // Remove archived folders deepest-first, only when now empty
        // (anything not archived, e.g. under -r-, keeps its folder).
        let mut dirs: Vec<&CollectEntry> = collected.iter().filter(|e| e.is_dir).collect();
        dirs.sort_by_key(|e| std::cmp::Reverse(e.disk.components().count()));
        for entry in dirs {
            if fs::remove_dir(&entry.disk).is_err() && entry.disk.is_dir() {
                eprintln!("warning: folder kept (not empty): {}", entry.disk.display());
            }
        }
    }
    println!("moved {deleted} files to {}", archive.display());
    Ok(())
}

/// u/f dispatch with post switches (-z/-rr/-t/-sfx) honored once.
fn update_cmd(archive: &Path, inputs: &[String], freshen_only: bool) -> io::Result<()> {
    env::remove_var("RUSTAR_POST_DONE");
    validate_create_switches(archive)?;
    update_archive(archive, inputs, freshen_only)?;
    if env::var("RUSTAR_POST_DONE").is_err() {
        post_create(archive)?;
    }
    Ok(())
}

/// Update/freshen an existing archive of any creatable format.
/// ZIP keeps its in-place rewrite; RAR/7z/TAR are rebuilt from the
/// surviving entries plus the new/newer inputs.
fn update_archive(archive: &Path, inputs: &[String], freshen_only: bool) -> io::Result<()> {
    if !archive.is_file() {
        if freshen_only {
            return Err(bad(&format!("{} does not exist", archive.display())));
        }
        return create_archive(archive, inputs);
    }
    ensure_unlocked(archive)?;
    let name = archive.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    if name.ends_with(".zip") {
        return update_zip(archive, inputs, freshen_only);
    }
    let is_rar = name.ends_with(".rar");
    let is_7z = name.ends_with(".7z");
    let is_tar_name = [".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tzst"]
        .iter().any(|e| name.ends_with(e));
    if !is_rar && !is_7z && !is_tar_name {
        return Err(bad("update/freshen supports ZIP, RAR, 7z and TAR archives"));
    }
    if is_rar && password().is_some() {
        return Err(bad("updating a RAR archive with a password would drop encryption (store-only writer); refused"));
    }
    let existing = list_entry_infos(archive)?;
    let collected = collect_entries(archive, inputs)?;
    let existing_names: HashSet<String> = existing.iter().map(|e| e.name.trim_end_matches('/').to_string()).collect();
    // Decide which inputs actually replace/add.
    let mut incoming: Vec<&CollectEntry> = Vec::new();
    for entry in &collected {
        let key = entry.name.trim_end_matches('/').to_string();
        match existing.iter().find(|e| e.name.trim_end_matches('/') == key) {
            None => {
                if !freshen_only {
                    incoming.push(entry);
                }
            }
            Some(old) => {
                if entry.is_dir || old.modified.is_empty()
                    || disk_mtime_unix(&entry.disk) > parse_fmt_time(&old.modified) + 2
                {
                    incoming.push(entry);
                }
            }
        }
    }
    if incoming.is_empty() {
        println!("{} is already up to date", archive.display());
        return Ok(());
    }
    let incoming_names: HashSet<String> = incoming.iter().map(|e| e.name.trim_end_matches('/').to_string()).collect();
    let kept: Vec<&EntryInfo> = existing
        .iter()
        .filter(|e| !incoming_names.contains(e.name.trim_end_matches('/')))
        .collect();
    let kept_bytes: u64 = kept.iter().map(|e| e.size).sum();
    if kept_bytes > 1024 * 1024 * 1024 {
        return Err(bad("archive too large to rebuild for update (>1 GiB of surviving entries)"));
    }
    // Stage surviving entries on disk, then rebuild beside the original.
    let tmp_dir = env::temp_dir().join(format!(
        "rustrar-update-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    ));
    let result = (|| -> io::Result<usize> {
        fs::create_dir_all(&tmp_dir)?;
        let mut merged: Vec<CollectEntry> = Vec::new();
        for (i, old) in kept.iter().enumerate() {
            let staged = tmp_dir.join(format!("entry-{i}"));
            if old.is_dir {
                fs::create_dir_all(&staged)?;
                merged.push(CollectEntry { disk: staged, name: old.name.trim_end_matches('/').to_string(), is_dir: true, mode: 0o755 });
            } else {
                let bytes = read_entry_bytes(archive, &old.name)?;
                fs::write(&staged, &bytes)?;
                merged.push(CollectEntry { disk: staged, name: old.name.clone(), is_dir: false, mode: 0o644 });
            }
        }
        let added = incoming.iter().filter(|e| !e.is_dir).count();
        for entry in &incoming {
            merged.push(CollectEntry {
                disk: entry.disk.clone(),
                name: entry.name.clone(),
                is_dir: entry.is_dir,
                mode: entry.mode,
            });
        }
        let _ = existing_names;
        let parent = archive.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let fname = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let tmp_archive = parent.join(format!(".rustrar-upd-{}-{fname}", std::process::id()));
        let _ = fs::remove_file(&tmp_archive);
        let built = if is_rar {
            create_rar5(&tmp_archive, &merged)
        } else if is_7z {
            create_7z(&tmp_archive, &merged)
        } else {
            create_tar(&tmp_archive, &merged, &name)
        };
        if let Err(e) = built {
            let _ = fs::remove_file(&tmp_archive);
            return Err(e);
        }
        fs::rename(&tmp_archive, archive)?;
        Ok(added)
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    let added = result?;
    println!(
        "{} {added} entries in {}",
        if freshen_only { "freshened" } else { "updated" },
        archive.display()
    );
    Ok(())
}

/// Inverse of fmt_unix_time ("YYYY-MM-DD HH:MM", UTC); 0 if unparsable.
fn parse_fmt_time(s: &str) -> i64 {
    let parts: Vec<&str> = s.split(['-', ' ', ':']).collect();
    if parts.len() != 5 {
        return 0;
    }
    let num = |i: usize| parts[i].parse::<i64>().unwrap_or(0);
    let (y, m, d, hh, mm) = (num(0), num(1), num(2), num(3), num(4));
    if y == 0 || m == 0 || d == 0 {
        return 0;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hh * 3600 + mm * 60
}

/// rr[N] command / protect: add a recovery record; rr0 removes it.
fn rr_cmd(path: &Path, percent: u32) -> io::Result<()> {
    if percent > 50 {
        return Err(bad("rr percent must be 0-50"));
    }
    if percent == 0 {
        ensure_unlocked(path)?;
        let raw = fs::read(path)?;
        return match parse_recovery_footer(&raw) {
            Some(info) => {
                fs::write(path, &raw[..info.orig_len as usize])?;
                println!("recovery record removed from {}", path.display());
                Ok(())
            }
            None => {
                println!("{} has no recovery record", path.display());
                Ok(())
            }
        };
    }
    protect(path, percent)
}

/// ch: change archive parameters. Switches may come before the archive
/// (parsed into env) or after it (parsed here): -rr[N], -k, -z[file],
/// -sfx. At least one change is required.
fn ch_cmd(args: &[String]) -> io::Result<()> {
    let archive = Path::new(req(args, 1)?);
    for a in &args[2..] {
        if let Some(pct) = a.strip_prefix("-rr") {
            let pct: u32 = if pct.is_empty() { 5 } else {
                pct.parse().map_err(|_| bad("-rr needs a percent, e.g. -rr5"))?
            };
            if pct > 50 {
                return Err(bad("-rr percent must be 0-50"));
            }
            env::set_var("RUSTAR_RR", pct.to_string());
        } else if a == "-k" {
            env::set_var("RUSTAR_LOCK", "1");
        } else if let Some(file) = a.strip_prefix("-z") {
            if file.is_empty() {
                env::set_var("RUSTAR_COMMENT_STDIN", "1");
            } else {
                env::set_var("RUSTAR_COMMENT_FILE", file);
            }
        } else if a.starts_with("-sfx") {
            env::set_var("RUSTAR_SFX", "1");
        } else {
            return Err(bad(&format!("unknown ch switch {a} (use -rr[N], -k, -z[file], -sfx)")));
        }
    }
    let mut changed = false;
    if let Some(text) = comment_text_from_env()? {
        set_comment_dispatch(archive, &text)?;
        println!("comment set on {}", archive.display());
        changed = true;
    }
    if let Ok(pct) = env::var("RUSTAR_RR") {
        rr_cmd(archive, pct.parse().unwrap_or(5))?;
        changed = true;
    }
    if env::var("RUSTAR_LOCK").is_ok_and(|v| v == "1") {
        lock_archive(archive, true)?;
        changed = true;
    }
    if env::var("RUSTAR_SFX").is_ok_and(|v| v == "1") {
        convert_to_sfx(archive)?;
        changed = true;
    }
    if !changed {
        return Err(bad("ch needs a change: -rr[N] recovery record, -k lock, -z[file] comment, or -sfx convert"));
    }
    Ok(())
}

/// cw: write the archive comment to a file (or stdout without a file).
fn cw_cmd(path: &Path, out: Option<&Path>) -> io::Result<()> {
    let text = get_comment(path)?
        .filter(|t| !t.is_empty())
        .ok_or_else(|| bad(&format!("{} has no archive comment", path.display())))?;
    match out {
        Some(out) => {
            if fs::symlink_metadata(out).is_ok() && !force() {
                return Err(bad(&format!("{} already exists (use -y to overwrite)", out.display())));
            }
            fs::write(out, format!("{text}\n"))?;
            println!("comment written to {}", out.display());
            Ok(())
        }
        None => {
            println!("{text}");
            Ok(())
        }
    }
}

fn get_comment(path: &Path) -> io::Result<Option<String>> {
    if volume_parts(path).is_some() {
        return with_archive(path, get_comment);
    }
    match detect(path)? {
        Format::Zip => {
            let z = open_zip(path)?;
            let raw = String::from_utf8_lossy(z.comment()).into_owned();
            let text = raw
                .lines()
                .filter(|l| l.trim() != LOCK_MARKER)
                .collect::<Vec<_>>()
                .join("\n");
            Ok(if text.is_empty() { None } else { Some(text) })
        }
        Format::Rar => rar_get_comment(path),
        f => Err(bad(&format!("archive comments are not supported for {f:?} archives (ZIP and RAR only)"))),
    }
}

fn set_comment_dispatch(path: &Path, text: &str) -> io::Result<()> {
    match detect(path)? {
        Format::Zip => {
            ensure_unlocked(path)?;
            // Preserve the lock marker if present (ensure_unlocked above
            // already refused locked archives, so this is just the text).
            set_zip_comment(path, text)
        }
        Format::Rar => {
            ensure_unlocked(path)?;
            rar_set_comment(path, text)
        }
        f => Err(bad(&format!("archive comments are not supported for {f:?} archives (ZIP and RAR only)"))),
    }
}

// ---- RAR5 header walking (for comment CMT service header + lock bit) ----

struct Rar5Header {
    start: usize,
    header_end: usize, // end of header, start of data area
    data_end: usize,
    htype: u64,
    name: Option<String>,
}

fn read_vint(d: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val: u64 = 0;
    let mut shift = 0;
    loop {
        let b = *d.get(*pos)?;
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn write_vint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

/// Walk RAR5 block headers. Stops (without error) at the end header,
/// an encryption header, or trailing data such as our recovery trailer.
fn rar5_headers(data: &[u8]) -> Vec<Rar5Header> {
    let mut out = Vec::new();
    if !data.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return out;
    }
    let mut pos = 8usize;
    loop {
        let start = pos;
        let mut p = pos + 4; // header CRC
        let Some(hsize) = read_vint(data, &mut p) else { break };
        let header_end = p + hsize as usize;
        if header_end > data.len() {
            break;
        }
        let mut hp = p;
        let (Some(htype), Some(hflags)) = (read_vint(data, &mut hp), read_vint(data, &mut hp)) else { break };
        if hflags & 0x0001 != 0 && read_vint(data, &mut hp).is_none() {
            break;
        }
        let mut data_size = 0u64;
        if hflags & 0x0002 != 0 {
            match read_vint(data, &mut hp) {
                Some(v) => data_size = v,
                None => break,
            }
        }
        let data_end = header_end + data_size as usize;
        if data_end > data.len() {
            break;
        }
        // File (2) and service (3) headers carry a name.
        let name = if htype == 2 || htype == 3 {
            let mut fp = hp;
            let parsed = (|| -> Option<String> {
                let file_flags = read_vint(data, &mut fp)?;
                read_vint(data, &mut fp)?; // unpacked size
                read_vint(data, &mut fp)?; // attributes
                if file_flags & 0x0002 != 0 {
                    fp += 4; // mtime
                }
                if file_flags & 0x0004 != 0 {
                    fp += 4; // data CRC32
                }
                read_vint(data, &mut fp)?; // compression info
                read_vint(data, &mut fp)?; // host OS
                let name_len = read_vint(data, &mut fp)? as usize;
                let bytes = data.get(fp..fp + name_len)?;
                Some(String::from_utf8_lossy(bytes).into_owned())
            })();
            parsed
        } else {
            None
        };
        out.push(Rar5Header { start, header_end, data_end, htype, name });
        if htype == 5 || htype == 4 {
            break; // end of archive / encryption header
        }
        if data_end <= start {
            break;
        }
        pos = data_end;
    }
    out
}

fn rar_get_comment(path: &Path) -> io::Result<Option<String>> {
    let data = fs::read(path)?;
    if data.starts_with(b"Rar!\x1a\x07\x00") {
        return Ok(None); // RAR4 comment blocks are not read here
    }
    for h in rar5_headers(&data) {
        if h.htype == 3 && h.name.as_deref() == Some("CMT") {
            let text = String::from_utf8_lossy(&data[h.header_end..h.data_end]).into_owned();
            return Ok(if text.is_empty() { None } else { Some(text) });
        }
    }
    Ok(None)
}

/// Insert/replace the CMT service header before the end header.
/// Any trailing recovery trailer after the end header is preserved.
fn rar_set_comment(path: &Path, text: &str) -> io::Result<()> {
    let data = fs::read(path)?;
    if data.starts_with(b"Rar!\x1a\x07\x00") {
        return Err(bad("setting a comment on RAR4 archives is not supported (RAR5 only)"));
    }
    let headers = rar5_headers(&data);
    let Some(end) = headers.iter().find(|h| h.htype == 5) else {
        return Err(bad("not a complete RAR5 archive (missing end header)"));
    };
    let mut out: Vec<u8> = Vec::with_capacity(data.len() + text.len() + 64);
    // Copy everything except an existing CMT block, up to the end header.
    let mut cursor = 0usize;
    for h in &headers {
        if h.htype == 3 && h.name.as_deref() == Some("CMT") {
            out.extend_from_slice(&data[cursor..h.start]);
            cursor = h.data_end;
        }
    }
    out.extend_from_slice(&data[cursor..end.start]);
    if !text.is_empty() {
        out.extend_from_slice(&rar5_service_header("CMT", text.as_bytes()));
        out.extend_from_slice(text.as_bytes());
    }
    out.extend_from_slice(&data[end.start..]);
    fs::write(path, &out)?;
    Ok(())
}

/// RAR5 service header (type 3, stored data follows the header).
fn rar5_service_header(name: &str, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    write_vint(&mut body, 0x0004); // file flags: data CRC present
    write_vint(&mut body, data.len() as u64); // unpacked size
    write_vint(&mut body, 0); // attributes
    body.extend_from_slice(&crc32(data).to_le_bytes());
    write_vint(&mut body, 0); // compression info: store
    write_vint(&mut body, 1); // host OS: Unix
    write_vint(&mut body, name.len() as u64);
    body.extend_from_slice(name.as_bytes());
    rar5_block(3, 0x0002, None, Some(data.len() as u64), &body)
}

/// One RAR5 header block: CRC32, header-size vint, header data.
/// The CRC covers the size field plus the header data.
fn rar5_block(htype: u64, hflags: u64, extra: Option<&[u8]>, data_size: Option<u64>, body: &[u8]) -> Vec<u8> {
    let mut header = Vec::new();
    write_vint(&mut header, htype);
    write_vint(&mut header, hflags);
    if hflags & 0x0001 != 0 {
        write_vint(&mut header, extra.map(|e| e.len()).unwrap_or(0) as u64);
    }
    if hflags & 0x0002 != 0 {
        write_vint(&mut header, data_size.unwrap_or(0));
    }
    header.extend_from_slice(body);
    if let Some(extra) = extra {
        header.extend_from_slice(extra);
    }
    let mut size_field = Vec::new();
    write_vint(&mut size_field, header.len() as u64);
    let mut crc_input = size_field.clone();
    crc_input.extend_from_slice(&header);
    let mut out = Vec::with_capacity(4 + size_field.len() + header.len());
    out.extend_from_slice(&crc32(&crc_input).to_le_bytes());
    out.extend_from_slice(&size_field);
    out.extend_from_slice(&header);
    out
}

fn rar_is_locked(path: &Path) -> bool {
    let Ok(data) = fs::read(path) else { return false };
    if !data.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return false;
    }
    // Main header: CRC(4), size vint, type vint, flags vint,
    // [extra size], [data size], archive flags vint (bit 0x10 = locked).
    let mut p = 8 + 4;
    if read_vint(&data, &mut p).is_none() {
        return false;
    }
    let (Some(htype), Some(hflags)) = (read_vint(&data, &mut p), read_vint(&data, &mut p)) else {
        return false;
    };
    if htype != 1 {
        return false;
    }
    if hflags & 0x0001 != 0 && read_vint(&data, &mut p).is_none() {
        return false;
    }
    if hflags & 0x0002 != 0 && read_vint(&data, &mut p).is_none() {
        return false;
    }
    read_vint(&data, &mut p).is_some_and(|flags| flags & 0x0010 != 0)
}

/// Lock/unlock RAR5 by toggling the main-header archive-flags bit and
/// recomputing that header's CRC. The flags vint is rewritten in place
/// when its encoded length does not change (the common case).
fn rar_set_locked(path: &Path, lock: bool) -> io::Result<()> {
    let mut data = fs::read(path)?;
    if data.starts_with(b"Rar!\x1a\x07\x00") {
        return Err(bad("locking RAR4 archives is not supported (RAR5 only)"));
    }
    if !data.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return Err(bad("not a RAR archive"));
    }
    let already = rar_is_locked(path);
    if lock == already {
        println!("{} is {}locked", path.display(), if already { "already " } else { "not " });
        return Ok(());
    }
    let mut p = 8 + 4;
    let size_start = p;
    let hsize = read_vint(&data, &mut p).ok_or_else(|| bad("corrupt RAR5 main header"))? as usize;
    let header_start = p;
    let header_end = header_start + hsize;
    if header_end > data.len() {
        return Err(bad("corrupt RAR5 main header"));
    }
    let mut hp = header_start;
    let htype = read_vint(&data, &mut hp).ok_or_else(|| bad("corrupt RAR5 main header"))?;
    let hflags = read_vint(&data, &mut hp).ok_or_else(|| bad("corrupt RAR5 main header"))?;
    if htype != 1 {
        return Err(bad("RAR5 main header not found"));
    }
    if hflags & 0x0001 != 0 {
        read_vint(&data, &mut hp).ok_or_else(|| bad("corrupt RAR5 main header"))?;
    }
    if hflags & 0x0002 != 0 {
        read_vint(&data, &mut hp).ok_or_else(|| bad("corrupt RAR5 main header"))?;
    }
    let flags_start = hp;
    let archive_flags = read_vint(&data, &mut hp).ok_or_else(|| bad("corrupt RAR5 main header"))?;
    let flags_len = hp - flags_start;
    let new_flags = if lock { archive_flags | 0x0010 } else { archive_flags & !0x0010 };
    let mut encoded = Vec::new();
    write_vint(&mut encoded, new_flags);
    if encoded.len() != flags_len {
        return Err(bad("cannot lock this RAR archive in place (archive flags would change size)"));
    }
    data[flags_start..flags_start + flags_len].copy_from_slice(&encoded);
    let crc = crc32(&data[size_start..header_end]);
    data[8..12].copy_from_slice(&crc.to_le_bytes());
    fs::write(path, &data)?;
    println!("{} {}", if lock { "locked" } else { "unlocked" }, path.display());
    Ok(())
}

/// s: convert a ZIP archive to SFX by prepending this executable.
/// The original archive is replaced by the .exe.
fn convert_to_sfx(archive: &Path) -> io::Result<PathBuf> {
    if volume_parts(archive).is_some() {
        return Err(bad("s conversion does not support volumes"));
    }
    if detect(archive)? != Format::Zip {
        return Err(bad("s conversion is only supported for ZIP archives (the built-in stub extracts a ZIP payload)"));
    }
    let offset = zip_offset(archive).ok_or_else(|| bad("not a readable ZIP archive"))?;
    if offset > 0 {
        return Err(bad(&format!("{} is already an SFX archive", archive.display())));
    }
    let out = archive.with_extension("exe");
    if out == archive {
        return Err(bad("archive already has an .exe name"));
    }
    if fs::symlink_metadata(&out).is_ok() && !force() {
        return Err(bad(&format!("{} already exists (use -y to overwrite)", out.display())));
    }
    let payload = fs::read(archive)?;
    let exe = env::current_exe()?;
    let tmp = zip_tmp_path(&out);
    {
        let mut f = File::create(&tmp)?;
        io::copy(&mut File::open(&exe)?, &mut f)?;
        f.write_all(&payload[..effective_zip_len(archive, payload.len() as u64) as usize])?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }
    fs::rename(&tmp, &out)?;
    fs::remove_file(archive)?;
    println!("converted {} -> {}", archive.display(), out.display());
    Ok(out)
}

/// s-: remove the SFX stub, leaving the plain ZIP archive.
fn convert_from_sfx(path: &Path) -> io::Result<PathBuf> {
    let offset = zip_offset(path)
        .filter(|&o| o > 0)
        .ok_or_else(|| bad(&format!("{} is not an SFX archive (no appended ZIP payload)", path.display())))?;
    let out = path.with_extension("zip");
    if out == path {
        return Err(bad("SFX archive already has a .zip name"));
    }
    if fs::symlink_metadata(&out).is_ok() && !force() {
        return Err(bad(&format!("{} already exists (use -y to overwrite)", out.display())));
    }
    let data = fs::read(path)?;
    let end = effective_zip_len(path, data.len() as u64) as usize;
    if (offset as usize) >= end {
        return Err(bad("corrupt SFX payload"));
    }
    fs::write(&out, &data[offset as usize..end])?;
    fs::remove_file(path)?;
    println!("converted {} -> {}", path.display(), out.display());
    Ok(out)
}

/// i[par]=<str>: find a string inside archived file contents.
/// Parameter 'c' = case sensitive; default is case-insensitive.
fn find_content(path: &Path, pattern: &str, par: &str) -> io::Result<()> {
    if pattern.is_empty() {
        return Err(bad("i= needs a search string, e.g. i=hello archive.zip"));
    }
    let mut case_sensitive = false;
    for c in par.chars() {
        match c {
            'c' => case_sensitive = true,
            other => return Err(bad(&format!("unknown i parameter {other} (only c = case sensitive)"))),
        }
    }
    let infos = list_entry_infos(path)?;
    let needle = if case_sensitive { pattern.to_string() } else { pattern.to_lowercase() };
    let mut hits = 0usize;
    for entry in infos.iter().filter(|e| !e.is_dir) {
        let bytes = match read_entry_bytes(path, &entry.name) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("warning: cannot read {}: {e}", entry.name);
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let haystack = if case_sensitive { text.clone().into_owned() } else { text.to_lowercase() };
        let count = haystack.matches(&needle).count();
        if count > 0 {
            hits += 1;
            println!("{}: {count} match(es)", sanitize_display(&entry.name));
            if let Some(line) = text.lines().find(|l| {
                if case_sensitive { l.contains(pattern) } else { l.to_lowercase().contains(&needle) }
            }) {
                let line: String = line.trim().chars().take(120).collect();
                println!("    {}", sanitize_display(&line));
            }
        }
    }
    println!("{hits} file(s) contain {pattern:?}");
    if hits == 0 {
        return Err(bad(&format!("no archived file contains {pattern:?}")));
    }
    Ok(())
}

// ---- RAR5 store writer (clean-room, from the public format layout) ----
//
// Signature, main header, one file header per entry (stored data,
// compression method 0), end header. Names are UTF-8 with '/' separators.
// Each file header carries unpacked size, Unix attributes, mtime and
// data CRC32, plus an extra-area time record. No compression and no
// encryption: those are refused clearly by the caller, never faked.

fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for i in 0..256u32 {
        let mut c = i;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 };
        }
        table[i as usize] = c;
    }
    table
}

/// Streaming CRC32 + size of a file (for the file header, which must
/// precede the stored data).
fn crc32_file(path: &Path) -> io::Result<(u32, u64)> {
    let table = crc32_table();
    let mut crc = 0xFFFF_FFFFu32;
    let mut size = 0u64;
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        for &b in &buf[..n] {
            crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
        }
    }
    Ok((crc ^ 0xFFFF_FFFF, size))
}

fn create_rar5(archive: &Path, entries: &[CollectEntry]) -> io::Result<()> {
    if entries.is_empty() {
        return Err(bad("nothing to archive"));
    }
    let tmp = zip_tmp_path(archive);
    let result = (|| -> io::Result<()> {
        let mut out = io::BufWriter::new(File::create(&tmp)?);
        out.write_all(b"Rar!\x1a\x07\x01\x00")?;
        // Main header: type 1, no extra/data area, archive flags 0.
        let mut main_body = Vec::new();
        write_vint(&mut main_body, 0);
        out.write_all(&rar5_block(1, 0, None, None, &main_body))?;
        for entry in entries {
            let name = entry.name.trim_end_matches('/').replace('\\', "/");
            if name.is_empty() {
                continue;
            }
            let mtime = disk_mtime_unix(&entry.disk).max(0) as u32;
            // Extra area: time record (type 3), mtime in Unix format.
            let mut time_record = Vec::new();
            write_vint(&mut time_record, 0x01 | 0x08); // mtime present, Unix time
            time_record.extend_from_slice(&mtime.to_le_bytes());
            let mut extra = Vec::new();
            let mut record = Vec::new();
            write_vint(&mut record, 3); // record type: time
            record.extend_from_slice(&time_record);
            write_vint(&mut extra, record.len() as u64);
            extra.extend_from_slice(&record);

            if entry.is_dir {
                let mut body = Vec::new();
                write_vint(&mut body, 0x0001 | 0x0002); // directory + mtime present
                write_vint(&mut body, 0); // unpacked size
                write_vint(&mut body, (0o040000 | (entry.mode & 0o7777)) as u64);
                body.extend_from_slice(&mtime.to_le_bytes());
                write_vint(&mut body, 0); // compression info: store
                write_vint(&mut body, 1); // host OS: Unix
                write_vint(&mut body, name.len() as u64);
                body.extend_from_slice(name.as_bytes());
                out.write_all(&rar5_block(2, 0x0001, Some(&extra), None, &body))?;
            } else {
                let (crc, size) = crc32_file(&entry.disk)?;
                let mut body = Vec::new();
                write_vint(&mut body, 0x0002 | 0x0004); // mtime + CRC present
                write_vint(&mut body, size);
                write_vint(&mut body, (0o100000 | (entry.mode & 0o7777)) as u64);
                body.extend_from_slice(&mtime.to_le_bytes());
                body.extend_from_slice(&crc.to_le_bytes());
                write_vint(&mut body, 0); // compression info: store
                write_vint(&mut body, 1); // host OS: Unix
                write_vint(&mut body, name.len() as u64);
                body.extend_from_slice(name.as_bytes());
                let hflags = if size > 0 { 0x0001 | 0x0002 } else { 0x0001 };
                out.write_all(&rar5_block(2, hflags, Some(&extra), Some(size), &body))?;
                if size > 0 {
                    let mut f = File::open(&entry.disk)?;
                    let copied = io::copy(&mut f, &mut out)?;
                    if copied != size {
                        return Err(bad(&format!("{} changed size while archiving", entry.disk.display())));
                    }
                }
            }
        }
        // End header: type 5, end flags 0 (no more volumes).
        let mut end_body = Vec::new();
        write_vint(&mut end_body, 0);
        out.write_all(&rar5_block(5, 0, None, None, &end_body))?;
        out.flush()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, archive)?;
    println!("created {} (RAR5 store, no compression)", archive.display());
    Ok(())
}

// ---- rv/rc: recovery volumes (.rev) with GF(256) parity ----
//
// rv[N] writes N parity files over the volume set (a single archive is
// a one-volume set). Parity file r holds, byte by byte over volumes
// padded to the largest volume size, sum_j (r+1)^j * volume_j in
// GF(256). Any N missing volumes can be rebuilt by rc from the
// surviving volumes plus the .rev files (linear system over GF(256)).

struct Gf256 {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf256 {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Self { exp, log }
    }
    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[self.log[a as usize] as usize + self.log[b as usize] as usize]
        }
    }
    fn div(&self, a: u8, b: u8) -> u8 {
        if a == 0 {
            0
        } else {
            self.exp[(self.log[a as usize] as usize + 255 - self.log[b as usize] as usize) % 255]
        }
    }
    fn pow(&self, a: u8, n: usize) -> u8 {
        let mut r = 1u8;
        for _ in 0..n {
            r = self.mul(r, a);
        }
        r
    }
    /// Coefficient of volume j in recovery volume r.
    fn coeff(&self, r: usize, j: usize) -> u8 {
        self.pow((r + 1) as u8, j)
    }
}

/// Archive stem for .rev naming: vol.zip.001 / vol.part1.rar / data.zip
/// all map to stem "vol" / "data".
fn archive_stem(name: &str) -> String {
    let lower = name.to_lowercase();
    let mut base = name.to_string();
    if let Some(idx) = lower.rfind(".part") {
        let rest = &name[idx + 5..];
        if let Some((digits, ext)) = rest.split_once('.') {
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                base = format!("{}.{}", &name[..idx], ext);
            }
        } else if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            base = name[..idx].to_string();
        }
    } else if let Some(idx) = name.rfind('.') {
        let digits = &name[idx + 1..];
        if digits.len() >= 3 && digits.chars().all(|c| c.is_ascii_digit()) {
            base = name[..idx].to_string();
        }
    }
    let lower_base = base.to_lowercase();
    for ext in [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".zip", ".rar", ".7z", ".tar", ".tgz", ".tbz2", ".txz", ".tzst", ".exe"] {
        if lower_base.ends_with(ext) {
            return base[..base.len() - ext.len()].to_string();
        }
    }
    match base.rfind('.') {
        Some(idx) if idx > 0 => base[..idx].to_string(),
        _ => base,
    }
}

fn rev_path(dir: &Path, stem: &str, index: usize) -> PathBuf {
    if index == 0 {
        dir.join(format!("{stem}.rev"))
    } else {
        dir.join(format!("{stem}{}.rev", index + 1))
    }
}

struct RevInfo {
    index: usize,
    names: Vec<String>,
    sizes: Vec<u64>,
    padded: usize,
    parity: Vec<u8>,
}

fn parse_rev(data: &[u8]) -> Option<RevInfo> {
    let split = data.windows(2).position(|w| w == b"\n\n")?;
    let header = std::str::from_utf8(&data[..split]).ok()?;
    let parity = data[split + 2..].to_vec();
    let mut lines = header.lines();
    if lines.next()? != "RUSTAR-REV1" {
        return None;
    }
    let (mut index, mut count, mut base, mut padded, mut crc) = (None, None, String::new(), None, None);
    let (mut names, mut sizes) = (Vec::new(), Vec::new());
    for line in lines {
        if let Some(v) = line.strip_prefix("index=") {
            index = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("count=") {
            count = v.parse::<usize>().ok();
        } else if let Some(v) = line.strip_prefix("base=") {
            base = v.to_string();
        } else if let Some(v) = line.strip_prefix("padded=") {
            padded = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("crc=") {
            crc = u32::from_str_radix(v, 16).ok();
        } else if let Some(v) = line.strip_prefix("name=") {
            names.push(v.to_string());
        } else if let Some(v) = line.strip_prefix("sizes=") {
            sizes = v.split(',').filter_map(|s| s.parse().ok()).collect();
        }
    }
    let (index, _count, padded, crc) = (index?, count?, padded?, crc?);
    let _ = base;
    if names.is_empty() || names.len() != sizes.len() || parity.len() != padded || crc32(&parity) != crc {
        return None;
    }
    Some(RevInfo { index, names, sizes, padded, parity })
}

/// The volume set for rv: existing split parts, or the single archive.
fn volume_set_files(path: &Path) -> io::Result<Vec<PathBuf>> {
    if let Some((_base, parts)) = volume_parts(path) {
        return Ok(parts);
    }
    if !path.is_file() {
        return Err(bad(&format!("cannot open {}: no such file", path.display())));
    }
    Ok(vec![path.to_path_buf()])
}

fn rv_cmd(path: &Path, count: u32) -> io::Result<()> {
    if count == 0 || count > 100 {
        return Err(bad("rv count must be 1-100, e.g. rv3"));
    }
    let volumes = volume_set_files(path)?;
    let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let stem = archive_stem(&path.file_name().unwrap_or_default().to_string_lossy());
    let mut datas: Vec<Vec<u8>> = Vec::new();
    let mut total = 0u64;
    for v in &volumes {
        let data = fs::read(v)?;
        total += data.len() as u64;
        if total > 2 * 1024 * 1024 * 1024 {
            return Err(bad("volume set too large for recovery volumes (>2 GiB)"));
        }
        datas.push(data);
    }
    let padded = datas.iter().map(|d| d.len()).max().unwrap_or(0);
    if padded == 0 {
        return Err(bad("cannot create recovery volumes for an empty archive"));
    }
    for r in 0..count as usize {
        let out = rev_path(&dir, &stem, r);
        if fs::symlink_metadata(&out).is_ok() && !force() {
            return Err(bad(&format!("{} already exists (use -y to overwrite)", out.display())));
        }
    }
    let gf = Gf256::new();
    let names: Vec<String> = volumes
        .iter()
        .map(|v| v.file_name().unwrap_or_default().to_string_lossy().into_owned())
        .collect();
    let sizes: Vec<String> = datas.iter().map(|d| d.len().to_string()).collect();
    for r in 0..count as usize {
        let mut parity = vec![0u8; padded];
        for (j, data) in datas.iter().enumerate() {
            let c = gf.coeff(r, j);
            if c == 1 {
                for (dst, src) in parity.iter_mut().zip(data) {
                    *dst ^= src;
                }
            } else {
                for (dst, src) in parity.iter_mut().zip(data) {
                    *dst ^= gf.mul(c, *src);
                }
            }
        }
        let mut header = format!(
            "RUSTAR-REV1\nbase={}\nindex={r}\ncount={count}\npadded={padded}\nsizes={}\ncrc={:08x}\n",
            names.first().cloned().unwrap_or_default(),
            sizes.join(","),
            crc32(&parity)
        );
        for n in &names {
            header.push_str(&format!("name={n}\n"));
        }
        header.push('\n');
        let out = rev_path(&dir, &stem, r);
        let mut f = File::create(&out)?;
        f.write_all(header.as_bytes())?;
        f.write_all(&parity)?;
        println!("created recovery volume {}", out.display());
    }
    println!(
        "{} recovery volume(s) for {} volume(s); rc can rebuild up to {} missing volume(s)",
        count,
        volumes.len(),
        count
    );
    Ok(())
}

fn rc_cmd(path: &Path) -> io::Result<()> {
    let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let file_name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let stem = if file_name.to_lowercase().ends_with(".rev") {
        archive_stem(&file_name.trim_end_matches(".rev").trim_end_matches(|c: char| c.is_ascii_digit()).to_string())
    } else {
        archive_stem(&file_name)
    };
    // Collect .rev files for this stem.
    let mut revs: Vec<RevInfo> = Vec::new();
    for r in 0..100 {
        let p = rev_path(&dir, &stem, r);
        if p.is_file() {
            let data = fs::read(&p)?;
            match parse_rev(&data) {
                Some(info) => revs.push(info),
                None => return Err(bad(&format!("{} is not a readable recovery volume (corrupt header or parity)", p.display()))),
            }
        } else if r > 0 && !revs.is_empty() {
            break;
        }
    }
    if revs.is_empty() {
        // No recovery volumes: a recovery record (rr trailer) can repair
        // damaged blocks in place, but cannot rebuild a missing volume.
        if path.is_file() {
            let raw = fs::read(path)?;
            if parse_recovery_footer(&raw).is_some() {
                return match recovery_reconstruct(&raw) {
                    Some((rebuilt, bad_blocks)) => {
                        fs::write(path, &rebuilt)?;
                        if bad_blocks == 0 {
                            println!("{}: recovery record intact, no missing volumes", path.display());
                        } else {
                            println!("{}: rebuilt {bad_blocks} damaged block(s) from the recovery record", path.display());
                        }
                        Ok(())
                    }
                    None => Err(bad(&format!(
                        "{}: damage exceeds the recovery record parity; recovery volumes (.rev, created with rv) would be needed",
                        path.display()
                    ))),
                };
            }
            return Err(bad(&format!(
                "no recovery volumes ({stem}.rev) found for {}; create them with rv[N] before a volume is lost",
                path.display()
            )));
        }
        return Err(bad(&format!(
            "missing volume {} and no recovery volumes ({stem}.rev) found; a recovery record (rr) cannot rebuild a whole missing volume — create recovery volumes with rv[N] while the set is complete",
            path.display()
        )));
    }
    revs.sort_by_key(|r| r.index);
    let first = &revs[0];
    let (names, sizes, padded) = (first.names.clone(), first.sizes.clone(), first.padded);
    if revs.iter().any(|r| r.names != names || r.sizes != sizes || r.padded != padded) {
        return Err(bad("recovery volumes do not belong to the same volume set"));
    }
    let mut present: Vec<Option<Vec<u8>>> = Vec::new();
    let mut missing: Vec<usize> = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let p = dir.join(name);
        if p.is_file() {
            present.push(Some(fs::read(&p)?));
        } else {
            present.push(None);
            missing.push(i);
        }
    }
    if missing.is_empty() {
        println!("all {} volume(s) present; nothing to reconstruct", names.len());
        return Ok(());
    }
    if missing.len() > revs.len() {
        return Err(bad(&format!(
            "{} volume(s) missing ({}) but only {} recovery volume(s) available; cannot reconstruct",
            missing.len(),
            missing.iter().map(|&i| names[i].clone()).collect::<Vec<_>>().join(", "),
            revs.len()
        )));
    }
    // Solve A x = rhs over GF(256), A[r][k] = coeff(rev_r, missing_k).
    let gf = Gf256::new();
    let m = missing.len();
    let used = &revs[..m];
    let mut a: Vec<Vec<u8>> = used
        .iter()
        .map(|rev| missing.iter().map(|&j| gf.coeff(rev.index, j)).collect())
        .collect();
    let mut inv: Vec<Vec<u8>> = (0..m)
        .map(|i| (0..m).map(|j| if i == j { 1 } else { 0 }).collect())
        .collect();
    for col in 0..m {
        let pivot = (col..m).find(|&row| a[row][col] != 0)
            .ok_or_else(|| bad("recovery volumes are not independent; cannot reconstruct"))?;
        a.swap(col, pivot);
        inv.swap(col, pivot);
        let d = a[col][col];
        for j in 0..m {
            a[col][j] = gf.div(a[col][j], d);
            inv[col][j] = gf.div(inv[col][j], d);
        }
        for row in 0..m {
            if row != col && a[row][col] != 0 {
                let factor = a[row][col];
                for j in 0..m {
                    a[row][j] ^= gf.mul(factor, a[col][j]);
                    inv[row][j] ^= gf.mul(factor, inv[col][j]);
                }
            }
        }
    }
    // rhs_r = parity_r XOR sum over present volumes coeff(r, j) * vol_j
    let mut rhs: Vec<Vec<u8>> = Vec::new();
    for rev in used {
        let mut acc = rev.parity.clone();
        for (j, data) in present.iter().enumerate() {
            if let Some(data) = data {
                let c = gf.coeff(rev.index, j);
                if c == 1 {
                    for (dst, src) in acc.iter_mut().zip(data) {
                        *dst ^= src;
                    }
                } else {
                    for (dst, src) in acc.iter_mut().zip(data) {
                        *dst ^= gf.mul(c, *src);
                    }
                }
            }
        }
        rhs.push(acc);
    }
    for (k, &vol_idx) in missing.iter().enumerate() {
        let mut rebuilt = vec![0u8; padded];
        for e in 0..m {
            let c = inv[k][e];
            if c == 0 {
                continue;
            }
            if c == 1 {
                for (dst, src) in rebuilt.iter_mut().zip(&rhs[e]) {
                    *dst ^= src;
                }
            } else {
                for (dst, src) in rebuilt.iter_mut().zip(&rhs[e]) {
                    *dst ^= gf.mul(c, *src);
                }
            }
        }
        rebuilt.truncate(sizes[vol_idx] as usize);
        let out = dir.join(&names[vol_idx]);
        fs::write(&out, &rebuilt)?;
        println!("reconstructed missing volume {}", out.display());
    }
    Ok(())
}
