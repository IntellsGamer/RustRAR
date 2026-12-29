#![cfg_attr(windows, windows_subsystem = "windows")]
//! RustRAR archive manager.
//! All code here is original; archive formats are handled through
//! public Rust crates implementing the open format specifications,
//! RAR reading uses the built-in native decoder.

#[allow(dead_code)] // legacy formats not yet wired into dispatch
mod batch2;
mod legacy;
mod mainui;
mod passwords;
mod rar4_decode;
mod rar5_compress;
mod rar5_decode;
mod rar5_service;
mod rev_rar5;
mod wizard_settings;
pub use passwords::{
    master_from_env_or_stdin, passwords_cmd, vault_add, vault_change_master, vault_delete,
    vault_exists, vault_get, vault_list, vault_path,
};

#[cfg(not(windows))]
mod gui;
#[cfg(windows)]
mod win32;

#[cfg(windows)]
fn run_gui(initial: Option<PathBuf>) -> io::Result<()> {
    win32::run(initial)
}
#[cfg(not(windows))]
fn run_gui(initial: Option<PathBuf>) -> io::Result<()> {
    gui::run(initial)
}
#[cfg(windows)]
fn run_gui_action(action: &str, files: Vec<PathBuf>) -> io::Result<()> {
    let initial = files.first().cloned();
    win32::run_action(initial, action, files)
}
#[cfg(not(windows))]
fn run_gui_action(_action: &str, files: Vec<PathBuf>) -> io::Result<()> {
    gui::run(files.into_iter().next())
}

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---- message control: -idq / -inul / -idc ----
//
// -idq (quiet): only error messages. -inul: no messages at all,
// errors included (the exit code still reports failure). -idc drops
// the copyright banner from usage; -idd/-idp disable the done /
// percentage messages, which this CLI never emits. The macros below
// shadow println!/eprintln! for the whole of this file so every CLI
// message site honors the switches; data written straight to stdout
// (the p/cat command) is not a message and is never suppressed.
static QUIET_LEVEL: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(u8::MAX);

pub fn quiet_level() -> u8 {
    // Set once by main() from argv/env so the per-file println! path
    // does not re-read two environment variables for every entry.
    // Unset (tests, library-style calls) falls back to the env, so
    // flipping the variables mid-process still works there.
    let cached = QUIET_LEVEL.load(std::sync::atomic::Ordering::Relaxed);
    if cached != u8::MAX {
        return cached;
    }
    if env::var("RUSTAR_INUL").is_ok_and(|v| v == "1") {
        2
    } else if env::var("RUSTAR_QUIET").is_ok_and(|v| v == "1") {
        1
    } else {
        0
    }
}

fn init_quiet_level(args: &[String]) {
    let mut level = quiet_level();
    for a in args {
        if a == "-inul" {
            level = 2;
        } else if let Some(flags) = a.strip_prefix("-id") {
            if flags.contains('q') {
                level = level.max(1);
            }
        }
    }
    QUIET_LEVEL.store(level, std::sync::atomic::Ordering::Relaxed);
}

thread_local! {
    /// Per-file messages to a pipe/file: one write syscall per
    /// entry dominated small extract/create. Buffer 64 KiB when
    /// stdout is not a terminal; interactive use stays unbuffered
    /// so prompts appear in order. Flushed at main() exit.
    static STDOUT_BUF: std::cell::RefCell<Option<io::BufWriter<io::Stdout>>> =
        const { std::cell::RefCell::new(None) };
}

fn stdout_line(msg: &str) {
    use io::IsTerminal;
    if io::stdout().is_terminal() {
        std::println!("{msg}");
        return;
    }
    STDOUT_BUF.with(|cell| {
        let mut slot = cell.borrow_mut();
        let writer = slot.get_or_insert_with(|| {
            io::BufWriter::with_capacity(64 * 1024, io::stdout())
        });
        let _ = writer.write_all(msg.as_bytes());
        let _ = writer.write_all(b"\n");
    });
}

fn flush_stdout() {
    STDOUT_BUF.with(|cell| {
        if let Some(writer) = cell.borrow_mut().as_mut() {
            let _ = writer.flush();
        }
    });
}

macro_rules! println {
    () => {
        if quiet_level() == 0 {
            stdout_line("")
        }
    };
    ($($arg:tt)*) => {
        if quiet_level() == 0 {
            stdout_line(&format!($($arg)*))
        }
    };
}

macro_rules! eprintln {
    () => {
        if quiet_level() == 0 {
            std::eprintln!()
        }
    };
    ($($arg:tt)*) => {{
        let msg = format!($($arg)*);
        // Quiet keeps errors, drops warnings/notes; -inul drops all.
        if quiet_level() == 0
            || (quiet_level() == 1
                && (msg.starts_with("error") || msg.starts_with("rustrar:")))
        {
            std::eprintln!("{msg}");
        }
    }};
}

/// Validate -id<flags>: any of c (copyright), d (done), p
/// (percentage), q (quiet), at least one, no repeats needed.
fn parse_id_flags(flags: &str) -> io::Result<()> {
    if flags.is_empty() || !flags.chars().all(|c| matches!(c, 'c' | 'd' | 'p' | 'q' | 'n')) {
        return Err(bad("-id needs flags from c,d,n,p,q, e.g. -idq"));
    }
    Ok(())
}

/// RAR exit codes: 0 ok,1 nonfatal,2 fatal,3 checksum,4 locked,
/// 5 write,6 open,7 usage,8 memory,9 create,10 no match,
/// 11 password,12 read,13 bad archive,14 delete,15 limit,255 stopped.
fn exit_code_for(e: &io::Error) -> u8 {
    let m = e.to_string().to_ascii_lowercase();
    let has = |p: &[&str]| p.iter().any(|x| m.contains(x));
    if has(&["cancel", "stopped", "interrupted", "user abort"]) { 255 }
    else if has(&["wrong password", "bad password", "password required", "password is incorrect", "decrypt"]) { 11 }
    else if has(&["locked archive", "archive is locked", "is locked"]) { 4 }
    else if has(&["header corrupt"]) { 13 }
    else if has(&["crc", "checksum", "hash mismatch"]) { 3 }
    else if has(&["limit exceeded", "user limit", "-lim"]) { 15 }
    else if has(&["out of memory", "memory limit", "allocation"]) { 8 }
    else if has(&["no files", "no matching", "not found in archive", "no such entry", "nothing to"]) { 10 }
    else if has(&["unknown switch", "unknown command", "needs a", "needs an", "too many arguments", "bad switch", "bad compression", "must be", "only applies", "cannot be combined", "usage"]) { 7 }
    else if has(&["already exists"]) { 9 }
    else if has(&["bad archive", "corrupt", "not an archive", "invalid archive", "truncated", "unexpected end", "unknown archive format"]) { 13 }
    else if e.kind() == io::ErrorKind::NotFound { 6 }
    else if has(&["create", "creating"]) { 9 }
    else if has(&["delete", "deleting", "remove"]) { 14 }
    else if has(&["write", "writing"]) { 5 }
    else if has(&["read", "reading"]) { 12 }
    else if has(&["open", "opening"]) { 6 }
    else if e.kind() == io::ErrorKind::InvalidInput { 7 }
    else { 2 }
}

/// Largest volume size accepted, matching the cap parse_size
/// (GUI / --volume) has always enforced.
const MAX_VOLUME_SIZE: u64 = 1024 * 1024 * 1024 * 1024;

/// RAR -v size: no unit=1000s, K=1000s,k=KiB,M=millions,m=MiB,
/// G=10^9,g=GiB,T=10^12,t=TiB, decimals allowed. Exact decimal
/// arithmetic, never f64: an overflowing size must be an error,
/// not a saturating cast that silently creates one huge volume.
/// Exponents, signs, inf/nan and
/// sub-byte results are rejected too.
fn parse_volume_size(s: &str) -> io::Result<u64> {
    let s = s.trim();
    let (num, mult): (&str, u64) = match s.chars().last() {
        Some('B') => (&s[..s.len() - 1], 1),
        Some('b') => (&s[..s.len() - 1], 512),
        Some('K') => (&s[..s.len() - 1], 1_000),
        Some('k') => (&s[..s.len() - 1], 1024),
        Some('M') => (&s[..s.len() - 1], 1_000_000),
        Some('m') => (&s[..s.len() - 1], 1024 * 1024),
        Some('G') => (&s[..s.len() - 1], 1_000_000_000),
        Some('g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        Some('T') => (&s[..s.len() - 1], 1_000_000_000_000),
        Some('t') => (&s[..s.len() - 1], 1024 * 1024 * 1024 * 1024),
        _ => (s, 1000),
    };
    let bad_size = || bad(&format!("bad volume size {s}"));
    let (int_part, frac_part) = match num.split_once('.') {
        Some((i, f)) => (i, f),
        None => (num, ""),
    };
    if (int_part.is_empty() && frac_part.is_empty())
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(bad_size());
    }
    // Integer part alone past the cap is too large whatever the
    // unit (every multiplier is >= 1); parse with overflow check
    // so a 30-digit size errors instead of wrapping/saturating.
    let int_val: u64 = if int_part.is_empty() {
        0
    } else {
        int_part
            .parse()
            .map_err(|_| bad("volume size too large (max 1 TiB)"))?
    };
    let mut bytes = int_val
        .checked_mul(mult)
        .ok_or_else(|| bad("volume size too large (max 1 TiB)"))?;
    if !frac_part.is_empty() {
        // First 12 fractional digits are exact enough for byte
        // sizes; the rest cannot change the floored result at
        // any multiplier we accept.
        let frac_digits = &frac_part[..frac_part.len().min(12)];
        let frac_val: u128 = frac_digits.parse().map_err(|_| bad_size())?;
        let denom = 10u128.pow(frac_digits.len() as u32);
        bytes = bytes
            .checked_add((frac_val * mult as u128 / denom) as u64)
            .ok_or_else(|| bad("volume size too large (max 1 TiB)"))?;
    }
    if bytes == 0 {
        return Err(bad("volume size must be > 0"));
    }
    if bytes > MAX_VOLUME_SIZE {
        return Err(bad("volume size too large (max 1 TiB)"));
    }
    Ok(bytes)
}

fn split_time_selector(s: &str) -> (&str, &str) {
    if s.len() > 1 && matches!(&s[..1], "m"|"c"|"a"|"o") && s[1..].chars().next().is_some_and(|c| c.is_ascii_digit()) {
        (&s[..1], &s[1..])
    } else { ("m", s) }
}

/// -md size: no unit = MB.
fn parse_dict_size(s: &str) -> io::Result<u64> {
    if s.chars().last().is_some_and(|c| c.is_ascii_digit()) {
        let n: u64 = s.parse().map_err(|_| bad("bad -md size"))?;
        n.checked_mul(1024*1024).ok_or_else(|| bad("-md overflow"))
    } else { parse_size(s) }
}

/// Parse -ri<priority>[:<sleep-ms>]: priority 0 (lowest) .. 15
/// (highest), 1 is the normal default; sleep is milliseconds to
/// pause between copy chunks.
fn parse_priority(spec: &str) -> io::Result<(u32, u64)> {
    let (prio, sleep) = match spec.split_once(':') {
        Some((p, s)) => (p, s),
        None => (spec, "0"),
    };
    let prio: u32 = prio
        .parse()
        .map_err(|_| bad("-ri needs a priority 0-15, e.g. -ri0 or -ri3:10"))?;
    if prio > 15 {
        return Err(bad("-ri priority must be 0-15"));
    }
    let sleep: u64 = sleep
        .parse()
        .map_err(|_| bad("-ri sleep must be milliseconds, e.g. -ri1:10"))?;
    if sleep > 1000 {
        return Err(bad("-ri sleep must be 0-1000 ms"));
    }
    Ok((prio, sleep))
}

/// Apply -ri to this process. Best-effort: raising priority may be
/// refused by the OS, which is not an archiving failure.
fn apply_priority() {
    let Ok(spec) = env::var("RUSTAR_RI") else { return };
    let Ok((prio, _)) = parse_priority(&spec) else { return };
    #[cfg(unix)]
    unsafe {
        extern "C" {
            fn setpriority(which: i32, who: u32, prio: i32) -> i32;
        }
        // RAR scale: 0 lowest, 1 normal, 15 highest.
        let nice = match prio {
            0 => 19,
            1 => 0,
            p => -((p - 1) as i32).min(14),
        };
        setpriority(0, 0, nice);
    }
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn GetCurrentProcess() -> isize;
            fn SetPriorityClass(process: isize, class: u32) -> i32;
        }
        let class = match prio {
            0 => 0x0000_0040,      // IDLE
            1 => 0x0000_0020,      // NORMAL
            2..=7 => 0x0000_8000,  // ABOVE_NORMAL
            8..=14 => 0x0000_0080, // HIGH
            _ => 0x0000_0100,      // REALTIME
        };
        SetPriorityClass(GetCurrentProcess(), class);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = prio;
}

/// Work directory for temporary files: -w<path> when given (created
/// and validated at switch parse time), else the system temp dir.
pub fn work_dir() -> PathBuf {
    match env::var("RUSTAR_WORKDIR") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => env::temp_dir(),
    }
}

/// Append one result line to the -ilog<file> log, if requested.
/// Log failures never fail the operation itself.
fn write_ilog(args: &[String], result: &io::Result<()>) {
    let Ok(path) = env::var("RUSTAR_ILOG") else { return };
    if path.is_empty() {
        return;
    }
    let status = match result {
        Ok(()) => "ok".to_string(),
        Err(e) => format!("error: {e}"),
    };
    // Never log a password switch value.
    let shown: Vec<String> = args
        .iter()
        .map(|a| {
            if (a.starts_with("-p") || a.starts_with("-hp")) && a.len() > 2 {
                format!("{}***", &a[..2])
            } else {
                a.clone()
            }
        })
        .collect();
    let line = format!("{} rustrar {} -> {status}\n", now_unix(), shown.join(" "));
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        // -scg charset for the log; lossy for ANSI (a log line must
        // never fail the operation), UTF-16 BOM only on a new log.
        let mut bytes = encode_sc(&line, 'G', true).unwrap_or_else(|_| line.into_bytes());
        if sc_charset('G') == Some('U')
            && f.metadata().is_ok_and(|m| m.len() > 0)
            && bytes.starts_with(&[0xff, 0xfe])
        {
            bytes.drain(..2);
        }
        let _ = f.write_all(&bytes);
    }
}

fn main() -> ExitCode {
    // GUI subsystem: no console window on double-click. CLI use from a
    // terminal reattaches to the parent console so output still shows.
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn AttachConsole(process_id: u32) -> i32;
            fn GetStdHandle(n_std_handle: u32) -> isize;
        }
        // Only attach when stdout is not already a valid
        // handle: attaching over a redirected stdout (pipe /
        // file, e.g. -so extraction) would replace it with
        // the console and lose the data.
        let stdout_handle = GetStdHandle(0xFFFF_FFF5); // STD_OUTPUT_HANDLE
        if stdout_handle == 0 || stdout_handle == -1 {
            AttachConsole(u32::MAX); // ATTACH_PARENT_PROCESS
        }
    }
    #[cfg(unix)]
    unsafe {
        extern "C" { fn signal(signum: i32, handler: usize) -> usize; }
        signal(13, 0); // SIGPIPE default: `l archive | head` must not panic
    }
    // args_os + legacy decode: non-UTF8 argv must not panic
    // (env::args does) nor become replacement characters; CP1256/
    // CP1252 names decode to the same form used for entry names.
    let args: Vec<String> = env::args_os()
        .skip(1)
        .map(|a| decode_raw_name(&os_bytes(&a)))
        .collect();
    init_quiet_level(&args);
    if args.iter().any(|a| a == "-ibck") && env::var("RUSTAR_IBCK_CHILD").is_err() {
        let child_args: Vec<String> = args.iter().filter(|a| *a != "-ibck").cloned().collect();
        match env::current_exe().and_then(|exe| {
            std::process::Command::new(exe)
                .args(&child_args)
                .env("RUSTAR_IBCK_CHILD", "1")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
        }) {
            Ok(child) => {
                println!("running in background (pid {})", child.id());
                flush_stdout();
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("rustrar: could not start background process: {e}");
                return ExitCode::from(2);
            }
        }
    }
    let result = run(&args);
    if let Err(e) = &result {
        // -ierr = messages to stderr (original). Email is -ieml.
        if env::var("RUSTAR_IERR_STDERR").is_ok() {
            eprintln!("rustrar: {e}");
        }
    }
    if result.is_ok() && args.iter().any(|a| a == "-isnd") {
        play_done_sound();
    }
    write_ilog(&args, &result);
    flush_stdout();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if !env::var("RUSTAR_IERR_STDERR").is_ok() {
                eprintln!("rustrar: {e}");
            }
            ExitCode::from(exit_code_for(&e))
        }
    }
}

fn play_done_sound() {
    #[cfg(windows)]
    unsafe {
        #[link(name = "user32")]
        extern "system" { fn MessageBeep(u_type: u32) -> i32; }
        MessageBeep(0);
    }
    #[cfg(not(windows))]
    {
        eprint!("\x07");
        let _ = io::stderr().flush();
    }
}

fn usage() {
    if !env::var("RUSTAR_IDC").is_ok_and(|v| v == "1") {
        println!("\nRustRAR {VERSION}   Copyright (c) 2026 RustRAR contributors\n");
    }
    println!("Usage:     rar <command> -<switch 1> -<switch N> <archive> <files...>");
    println!("               <@listfiles...> <path_to_extract\\>");
    println!("               RAR5 creation (.rar, methods -m0 store to -m5 best, -p/-hp encryption);");
    println!("               -hp header encryption is honored for .rar and .7z");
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
        ("rr[N]", "Add data recovery record (N percent, 0-1000)"),
        ("rv[N[%]]", "Create recovery volumes (N count, or N% of the volume set)"),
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
        ("ac", "Clear Archive attribute after archiving or extracting"),
        ("ad", "Append archive name to destination path"),
        ("ao", "Add files with Archive attribute set"),
        ("ag[format]", "Generate archive name using the current date and time"),
        ("ai", "Ignore file attributes"),
        ("ap<path>", "Set path inside archive"),
        ("as", "Synchronize archive contents"),
        ("c-", "Disable comments show"),
        ("cfg-", "Ignore configuration file"),
        ("cl", "Convert file names to lower case"),
        ("cu", "Convert file names to upper case"),
        ("df", "Delete files after archiving"),
        ("dh", "Open shared files"),
        ("dr", "Delete files to Recycle Bin after archiving"),
        ("ds", "Disable name sort while adding to a solid archive"),
        ("dw", "Wipe files after archiving"),
        ("ed", "Do not add empty directories"),
        ("en", "Do not add end of archive block (RAR)"),
        ("ep", "Exclude paths from names"),
        ("ep1", "Exclude base directory from names"),
        ("ep2", "Expand paths to full"),
        ("ep3", "Expand paths to full including the drive letter"),
        ("f", "Freshen existing files only"),
        ("hp[password]", "Encrypt both file data and headers"),
        ("id[c,d,p,q]", "Disable messages [copyright,done,percentage,quiet]"),
        ("ieml[address]", "Send archive by email"),
        ("ibck", "Run RustRAR in background"),
        ("oi[0-4][:size]", "Save identical files as references"),
        ("ierr", "Send all messages to stderr"),
        ("ilog[file]", "Log errors to file (default rar.log)"),
        ("iver", "Print version and quit"),
        ("da", "Delete archive after extraction"),
        ("ep4<path>", "Exclude path prefix"),
        ("ht[b|c]", "Checksum type BLAKE2/CRC32"),
        ("lim<d|m|t><size>", "Disk/memory/time limits"),
        ("log[fmt][=name]", "Log archive/file names"),
        ("mc<par>", "Advanced compression parameters"),
        ("me[par]", "Encryption parameters"),
        ("om", "Mark-of-the-Web propagation"),
        ("oni", "Allow incompatible names"),
        ("qo[-|+]", "Quick-open information"),
        ("r0", "Recurse wildcard-matched directories only"),
        ("af<type>", "Archive format"),
        ("cp<name>", "Compression profile"),
        ("ma[4|5]", "RAR format version"),
        ("? ", "Show help"),
        ("inul", "Disable all messages"),
        ("isnd", "Play sound when operation is finished"),
        ("kb", "Keep broken extracted files"),
        ("m<0..5>", "Set compression level (0-store...3-default...5-maximal)"),
        ("md<size>", "Set dictionary size"),
        ("mes", "Skip encrypted files when extracting"),
        ("ms<list>", "Specify file types to store (e.g. -ms*.jpg;*.png)"),
        ("mt<threads>", "Set the number of threads"),
        ("n<mask>", "Include only files matching mask (@file = list)"),
        ("o[+|-]", "Set the overwrite mode"),
        ("oc", "Set NTFS Compressed attribute"),
        ("oh", "Save hard links as links instead of files (TAR/RAR)"),
        ("os", "Save NTFS alternate data streams (Windows, ZIP/RAR)"),
        ("ow", "Save/restore file owner and group (Unix uid/gid, ZIP/TAR)"),
        ("ol[a|-]", "Process symbolic links as links [absolute paths|skip links]"),
        ("op<path>", "Set output path for extracted files"),
        ("or", "Rename files automatically"),
        ("p[password]", "Set password"),
        ("pm<name>", "Use saved password <name> from the password manager (passwords list|add|delete)"),
        ("r[-]", "Recurse subdirectories [-r- disables]"),
        ("ri<p>[:<s>]", "Set priority (0-lowest..1-normal..15-highest) and sleep ms"),
        ("rr[N]", "Add data recovery record (N percent, 0-1000)"),
        ("rv[N[%]]", "Create recovery volumes (.rev) after archiving (N count, or N% of the volume set)"),
        ("s[=<par>]", "Create solid archive [e=group by extension, N=files per block]"),
        ("se", "Solid groups by extension"),
        ("sc<chr>[obj]", "Specify character set [U-UTF16,F-UTF8,A-ANSI] for [g-log,l-list,c-comment]"),
        ("sfx[name]", "Create SFX archive"),
        ("--sfx-title=<t>", "SFX dialog title (stored in the SFX script)"),
        ("--sfx-text=<t>", "SFX dialog text (\\n for line breaks)"),
        ("--sfx-path=<dir>", "SFX default extraction path"),
        ("--sfx-setup=<cmd>", "Run command after SFX extraction"),
        ("--sfx-silent", "SFX extracts without messages"),
        ("--sfx-overwrite=<m>", "SFX overwrite mode: ask|overwrite|skip"),
        ("--sfx-license=<t>", "SFX license text shown before extraction (\\n breaks)"),
        ("--sfx-license-title=<t>", "SFX license dialog title"),
        ("--sfx-shortcut=<spec>", "SFX shortcut D|P|T|S,src[,folder,description,name,icon] (repeatable)"),
        ("--sfx-icon=<file.ico>", "SFX icon file (stub icon on Windows, shortcut icon elsewhere)"),
        ("--sfx-tempmode[=<q>,<t>]", "SFX extracts to a temp folder, runs Setup, deletes it"),
        ("--sfx-format=<zip|rar>", "SFX payload format for the sfx command (default zip)"),
        ("si[name]", "Read data from standard input (stdin)"),
        ("so", "Extract files to standard output (stdout)"),
        ("sl<size>", "Process files with size less than specified"),
        ("sm<size>", "Process files with size more than specified"),
        ("t", "Test files after archiving"),
        ("tk", "Keep original archive time"),
        ("ta<date>", "Process files modified after date (YYYYMMDD[HHMM[SS]])"),
        ("tb<date>", "Process files modified before date"),
        ("tl", "Set archive time to latest file time"),
        ("tn<time>", "Process files newer than period (e.g. 10d, 2h30m)"),
        ("to<time>", "Process files older than period"),
        ("ts[m,c,a][+,-,1]", "Save or restore file time [modification,creation,access]"),
        ("tsp", "Preserve source file access time while archiving"),
        ("u", "Update files"),
        ("v<size>[u]", "Create volumes with size in [bBkKmMgGtT] units"),
        ("vp", "Pause before each volume"),
        ("vn", "Use old volume naming scheme (.rar, .r00, .r01, ...)"),
        ("ver[n]", "Keep previous file versions (name;1, name;2, ...)"),
        ("w<path>", "Assign work directory for temporary files"),
        ("x<mask>", "Exclude files matching mask (@file = list)"),
        ("y", "Assume Yes on all queries"),
        ("z[file]", "Read archive comment from file"),
    ] {
        println!("  {}{c:<13}{d}", if c == "-" { "" } else { "-" });
    }
}

// ---- cooperative cancellation + in-memory password store ----
//
// Cancellation is a process-global flag the GUI/Win32 layer (or a
// signal handler) can set from another thread; long copy loops poll
// it between chunks via copy_cancel/check_cancel and abort with an
// Interrupted error. run() resets it at startup; callers driving the
// library functions directly should reset_cancel() before an operation.
//
// The password lives only in this in-memory store, never in the
// process environment (where child processes and /proc would expose
// it). RUSTAR_PASSWORD is still accepted as input: run() scrubs it
// from the environment into the store at startup and removes it;
// password() never reads the environment, so a later env write by
// any code path cannot re-inject or leak it to children.
static CANCEL_REQUESTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static PASSWORD_STORE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

static PAUSE_REQUESTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_paused(paused: bool) {
    PAUSE_REQUESTED.store(paused, std::sync::atomic::Ordering::SeqCst);
}

pub fn request_cancel() {
    // Cancel wakes paused workers so they can abort.
    PAUSE_REQUESTED.store(false, std::sync::atomic::Ordering::SeqCst);
    CANCEL_REQUESTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub fn reset_cancel() {
    CANCEL_REQUESTED.store(false, std::sync::atomic::Ordering::SeqCst);
}

pub fn cancel_requested() -> bool {
    CANCEL_REQUESTED.load(std::sync::atomic::Ordering::SeqCst)
}

#[derive(Clone, Default)]
pub struct Progress {
    pub done: u64,
    pub total: u64,
    pub current: String,
    pub action: String,
}
static PROGRESS: std::sync::Mutex<Progress> = std::sync::Mutex::new(Progress {
    done: 0,
    total: 0,
    current: String::new(),
    action: String::new(),
});
pub fn progress_begin(total: u64, action: &str) {
    if let Ok(mut p) = PROGRESS.lock() {
        *p = Progress { done: 0, total, current: String::new(), action: action.into() };
    }
}
pub fn progress_set_total(total: u64) {
    if let Ok(mut p) = PROGRESS.lock() { p.total = total; }
}
pub fn progress_file(name: &str) {
    if let Ok(mut p) = PROGRESS.lock() { p.current = name.into(); }
}
pub fn progress_add(n: u64) {
    if let Ok(mut p) = PROGRESS.lock() {
        p.done = p.done.saturating_add(n);
        if p.total > 0 && p.done > p.total { p.done = p.total; }
    }
}
pub fn progress_done() {
    if let Ok(mut p) = PROGRESS.lock() {
        if p.total > 0 { p.done = p.total; }
    }
}
pub fn progress_snapshot() -> Progress {
    PROGRESS.lock().map(|p| p.clone()).unwrap_or_default()
}
pub fn progress_percent(done: u64, total: u64) -> u64 {
    if total == 0 { 0 } else { (done.saturating_mul(100) / total).min(100) }
}

pub fn check_cancel() -> io::Result<()> {
    // Cooperative pause: every worker/child thread polling
    // here waits; cancel clears pause and aborts. Replaces
    // SuspendThread (partial under -mt, cancel-while-paused
    // hang, frozen locks).
    while PAUSE_REQUESTED.load(std::sync::atomic::Ordering::SeqCst)
        && !cancel_requested()
    {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if cancel_requested() {
        Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"))
    } else {
        Ok(())
    }
}

/// Chunked copy that polls the cancel flag between chunks; replaces
/// io::copy on every long-running path. Returns bytes copied.
fn copy_cancel<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<u64> {
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        check_cancel()?;
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted && !cancel_requested() => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        total += n as u64;
        progress_add(n as u64);
        // -ri<p>:<sleep>: throttle between chunks. Cached: env
        // lookup per chunk is a lock + allocation on Windows.
        static RI_SLEEP: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        let ms = *RI_SLEEP.get_or_init(|| {
            env::var("RUSTAR_RI_SLEEP").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
        });
        if ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
    }
    check_cancel()?;
    Ok(total)
}

/// copy_cancel with a hard cap on ACTUAL bytes: a stream that
/// decompresses past `limit` (declared size / quota) fails closed
/// after writing at most `limit` bytes, instead of filling the
/// disk/RAM first and being caught by a size check afterwards.
fn copy_cancel_limited<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    limit: u64,
    what: &str,
) -> io::Result<u64> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        check_cancel()?;
        let want = ((limit - total).min(buf.len() as u64 - 1) + 1) as usize;
        let n = match reader.read(&mut buf[..want]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted && !cancel_requested() => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        if total + n as u64 > limit {
            let keep = (limit - total) as usize;
            if keep > 0 {
                writer.write_all(&buf[..keep])?;
            }
            return Err(bad(&format!(
                "{what}: decompressed data exceeds declared/quota limit of {limit} bytes (possible archive bomb)"
            )));
        }
        writer.write_all(&buf[..n])?;
        total += n as u64;
        progress_add(n as u64);
    }
    check_cancel()?;
    Ok(total)
}

/// Writer wrapper enforcing the same actual-bytes cap for paths
/// that stream through a `dyn Write` (in-memory entry reads).
struct LimitWriter<'a> {
    inner: &'a mut dyn Write,
    limit: u64,
    written: u64,
    what: String,
}
impl Write for LimitWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written + buf.len() as u64 > self.limit {
            let keep = (self.limit - self.written) as usize;
            if keep > 0 {
                self.inner.write_all(&buf[..keep])?;
                self.written += keep as u64;
            }
            return Err(bad(&format!(
                "{}: decompressed data exceeds declared/quota limit of {} bytes (possible archive bomb)",
                self.what, self.limit
            )));
        }
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Optional total actual-bytes quota for extraction-like work,
/// RUSTAR_MAX_TOTAL_BYTES. Enforced per entry against declared
/// sizes in zip_cd_records and on actual bytes while copying.
fn max_total_bytes() -> Option<u64> {
    env::var("RUSTAR_MAX_TOTAL_BYTES").ok()?.parse().ok()
}

/// Set (or clear, with None/empty) the in-memory password. This is the
/// only supported way to provide a password programmatically; the
/// value is never written to the process environment.
/// Overwrite a password buffer before it is dropped so the plaintext
/// does not linger in freed heap memory.
pub(crate) fn wipe_string(s: &mut String) {
    // SAFETY: writing zero bytes keeps the buffer valid UTF-8 (NUL is
    // a valid scalar) and length is unchanged.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

pub fn set_password(pw: Option<String>) {
    let pw = pw.filter(|p| !p.is_empty());
    if let Ok(mut store) = PASSWORD_STORE.lock() {
        if let Some(mut old) = store.take() {
            wipe_string(&mut old);
        }
        *store = pw;
    }
}

/// Bare -p/-hp: prompt on stderr, read one line from stdin.
fn prompt_password() -> io::Result<String> {
    if let Some(pw) = password() { return Ok(pw); }
    eprint!("Enter password: ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let pw = line.trim_end_matches(['\r','\n']).to_string();
    if pw.is_empty() { return Err(bad("wrong password: empty password")); }
    Ok(pw)
}

pub fn password() -> Option<String> {
    if let Ok(store) = PASSWORD_STORE.lock() {
        if let Some(pw) = store.as_ref() {
            return Some(pw.clone());
        }
    }
    None
}

/// Move RUSTAR_PASSWORD from the environment into the in-memory store
/// and scrub it from the environment so child processes never inherit
/// it. Called once at run() startup.
fn scrub_env_password() {
    if let Ok(pw) = env::var("RUSTAR_PASSWORD") {
        if !pw.is_empty() {
            if let Ok(mut store) = PASSWORD_STORE.lock() {
                if store.is_none() {
                    *store = Some(pw);
                }
            }
        }
        env::remove_var("RUSTAR_PASSWORD");
    }
}

pub fn compression_level() -> i64 {
    env::var("RUSTAR_LEVEL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| load_settings().level)
        .clamp(0, 9)
}

pub fn force() -> bool {
    // -y/--force and -o+ (overwrite) both authorize replacing an
    // existing output (join/convert/create); -o+ was ignored by
    // join, which then refused with "already exists".
    env::var("RUSTAR_FORCE").map(|v| v == "1").unwrap_or(false)
        || env::var("RUSTAR_OVERWRITE").map(|v| v == "overwrite").unwrap_or(false)
}

/// Rename tmp over dest, replacing an existing dest. Plain
/// fs::rename refuses to overwrite on Windows.
fn replace_file(tmp: &Path, dest: &Path) -> io::Result<()> {
    match fs::rename(tmp, dest) {
        Ok(()) => Ok(()),
        Err(e) => {
            if dest.exists() {
                fs::remove_file(dest)?;
                fs::rename(tmp, dest)
            } else {
                Err(e)
            }
        }
    }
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

/// Per-volume sizes from repeated -v switches: the first sizes
/// apply to the first volumes, the last one repeats. A single
/// -v (or --volume / GUI) is a one-element list. The list was
/// recorded but never read, so repeated -v was last-wins.
pub fn volume_sizes() -> Vec<u64> {
    if let Ok(list) = env::var("RUSTAR_VOLUME_LIST") {
        let sizes: Vec<u64> = list
            .split(',')
            .filter_map(|v| v.parse().ok())
            .filter(|&n| n > 0)
            .collect();
        if !sizes.is_empty() {
            return sizes;
        }
    }
    volume_size().into_iter().collect()
}

/// Size for volume `part` (1-based) from a per-volume list.
fn volume_size_for(sizes: &[u64], part: u32) -> u64 {
    sizes
        .get((part.max(1) - 1) as usize)
        .copied()
        .unwrap_or_else(|| *sizes.last().unwrap_or(&0))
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

/// Add dialog dictionary/split editable combos: a typed number plus
/// a KB/MB/GB unit combo. Empty text = no value (split off).
/// Decimals allowed ("1.5" GB); result is whole bytes, > 0.
pub fn parse_unit_size(text: &str, unit: &str) -> io::Result<Option<u64>> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let mult: f64 = match unit.trim().to_ascii_uppercase().as_str() {
        "B" => 1.0,
        "KB" => 1024.0,
        "MB" => 1024.0 * 1024.0,
        "GB" => 1024.0 * 1024.0 * 1024.0,
        other => return Err(bad(&format!("bad size unit {other} (use KB, MB or GB)"))),
    };
    let n: f64 = text
        .parse()
        .map_err(|_| bad(&format!("bad size {text} (type a number, e.g. 1536)")))?;
    if !(n > 0.0) || !n.is_finite() {
        return Err(bad("size must be > 0"));
    }
    let bytes = (n * mult).round();
    if bytes < 1.0 || bytes > (1u64 << 40) as f64 {
        return Err(bad("size out of range (max 1 TiB)"));
    }
    Ok(Some(bytes as u64))
}

/// Add dialog "Additional switches" (Options tab): parse the typed
/// switches into the same RUSTAR_* env pairs the CLI switch parser
/// sets, so the dialog worker honors them exactly like the CLI.
/// Unknown switches are an error, never silently ignored.
pub fn parse_additional_switches(text: &str) -> io::Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |out: &mut Vec<(String, String)>, k: &str, v: String| {
        out.retain(|(key, _)| key != k);
        out.push((k.to_string(), v));
    };
    for tok in text.split_whitespace() {
        let t = tok.trim_matches('"');
        let one = |out: &mut Vec<(String, String)>, k: &str| push(out, k, "1".into());
        match t {
            "-s" => one(&mut out, "RUSTAR_SOLID"),
            "-s-" => push(&mut out, "RUSTAR_SOLID", "0".into()),
            "-os" => one(&mut out, "RUSTAR_OS"),
            "-ow" => one(&mut out, "RUSTAR_OW"),
            "-ol" => push(&mut out, "RUSTAR_OL", "link".into()),
            "-ola" => push(&mut out, "RUSTAR_OL", "abs".into()),
            "-ol-" => push(&mut out, "RUSTAR_OL", "skip".into()),
            "-oh" => one(&mut out, "RUSTAR_OH"),
            "-ao" => one(&mut out, "RUSTAR_AO"),
            "-ac" => one(&mut out, "RUSTAR_AC"),
            "-dh" => one(&mut out, "RUSTAR_DH"),
            "-dr" => push(&mut out, "RUSTAR_DELETE_MODE", "recycle".into()),
            "-dw" => push(&mut out, "RUSTAR_DELETE_MODE", "wipe".into()),
            "-df" => one(&mut out, "RUSTAR_DF"),
            "-qo" | "-qo+" => one(&mut out, "RUSTAR_QO"),
            "-qo-" => push(&mut out, "RUSTAR_QO", "0".into()),
            "-en" => one(&mut out, "RUSTAR_EN"),
            "-ed" => one(&mut out, "RUSTAR_ED"),
            "-tl" => one(&mut out, "RUSTAR_TL"),
            "-tk" => one(&mut out, "RUSTAR_TK"),
            "-vp" => one(&mut out, "RUSTAR_VP"),
            "-vn" => one(&mut out, "RUSTAR_VN"),
            "-k" => one(&mut out, "RUSTAR_LOCK"),
            "-t" => one(&mut out, "RUSTAR_TEST_AFTER"),
            "-ep" => push(&mut out, "RUSTAR_EP", "1".into()),
            "-ep0" => push(&mut out, "RUSTAR_EP", "0".into()),
            "-ep1" => push(&mut out, "RUSTAR_EP", "2".into()),
            "-ep2" => push(&mut out, "RUSTAR_EP", "3".into()),
            "-ep3" => push(&mut out, "RUSTAR_EP", "4".into()),
            _ if t.starts_with("-m") && t.len() == 3 && t[2..].chars().all(|c| c.is_ascii_digit()) => {
                // CLI -m0..-m5 levels map to the dialog level values.
                let lvl = match &t[2..] {
                    "0" => 0,
                    "1" => 1,
                    "2" => 2,
                    "3" => 5,
                    "4" => 7,
                    "5" => 9,
                    _ => return Err(bad(&format!("bad compression level {t} (use -m0 to -m5)"))),
                };
                push(&mut out, "RUSTAR_LEVEL", lvl.to_string());
            }
            _ if t.starts_with("-md") && t.len() > 3 => {
                push(&mut out, "RUSTAR_DICTIONARY", parse_dict_size(&t[3..])?.to_string());
            }
            _ if t.starts_with("-v") && t.len() > 2 => {
                push(&mut out, "RUSTAR_VOLUME", parse_volume_size(&t[2..])?.to_string());
            }
            _ if t.starts_with("-x") && t.len() > 2 => {
                let prev = out.iter().find(|(k, _)| k == "RUSTAR_XCL").map(|(_, v)| v.clone());
                let v = match prev {
                    Some(p) => format!("{p}\n{}", &t[2..]),
                    None => t[2..].to_string(),
                };
                push(&mut out, "RUSTAR_XCL", v);
            }
            _ if t.starts_with("-n") && t.len() > 2 => {
                let prev = out.iter().find(|(k, _)| k == "RUSTAR_INCL").map(|(_, v)| v.clone());
                let v = match prev {
                    Some(p) => format!("{p}\n{}", &t[2..]),
                    None => t[2..].to_string(),
                };
                push(&mut out, "RUSTAR_INCL", v);
            }
            _ if t.starts_with("-ms") && t.len() > 3 => {
                push(&mut out, "RUSTAR_MS", t[3..].to_string());
            }
            _ if t.starts_with("-oi") => {
                let rest = &t[3..];
                if rest == "-" {
                    push(&mut out, "RUSTAR_OI_MODE", String::new());
                } else {
                    let (mode, min) = match rest.split_once(':') {
                        Some((m, s)) => (m, Some(s)),
                        None => (rest, None),
                    };
                    if !mode.is_empty() && !matches!(mode, "0" | "1" | "2" | "3" | "4") {
                        return Err(bad("-oi mode must be 0-4, e.g. -oi1:1024"));
                    }
                    push(&mut out, "RUSTAR_OI_MODE", if mode.is_empty() { "1".into() } else { mode.into() });
                    if let Some(s) = min {
                        push(&mut out, "RUSTAR_OI_MIN", parse_size(s)?.to_string());
                    }
                }
            }
            _ if t.starts_with("-ht") => {
                let v = &t[3..];
                if !matches!(v, "" | "b" | "c") {
                    return Err(bad("-ht must be -htb or -htc"));
                }
                push(&mut out, "RUSTAR_HT", if v.is_empty() { "b".into() } else { v.into() });
            }
            _ if t.starts_with("-rr") => {
                push(&mut out, "RUSTAR_RR", rr_percent(&t[3..])?.to_string());
            }
            _ if t.starts_with("-rv") && t.len() > 3 => {
                push(&mut out, "RUSTAR_RV", t[3..].to_string());
            }
            _ if t.starts_with("-ts") => {
                push(&mut out, "RUSTAR_TS", t[3..].to_string());
            }
            _ if t.starts_with("-mt") && t.len() > 3 => {
                let n: usize = t[3..].parse().map_err(|_| bad("-mt needs a number, e.g. -mt4"))?;
                if n == 0 || n > 64 {
                    return Err(bad("-mt threads must be 1-64"));
                }
                push(&mut out, "RUSTAR_THREADS", n.to_string());
            }
            _ if t.starts_with("-ieml") && t.len() > 5 => {
                push(&mut out, "RUSTAR_IEML", t[5..].to_string());
            }
            _ => {
                return Err(bad(&format!(
                    "additional switch {t} is not supported here (supported: -m0..-m5 -md -v -s -ep -x -n -ms -oi -os -ow -ol -oh -ao -ac -dh -dr -dw -df -qo -ht -en -ed -tl -tk -ts -rr -rv -vp -vn -k -t -mt -ieml)"
                )));
            }
        }
    }
    Ok(out)
}

/// Files tab "Put each file to separate archive": archive path for
/// one input in `dir`. Double extensions keep the file extension
/// (file.txt.rar), otherwise it is replaced (file.rar).
pub fn separate_archive_name(input: &Path, dir: &Path, double_ext: bool, ext: &str) -> PathBuf {
    let file_name = input
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    let stem = if double_ext {
        file_name.clone()
    } else {
        Path::new(&file_name)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or(file_name)
    };
    dir.join(format!("{stem}.{ext}"))
}

/// -hp: encrypt file data AND headers (names). RAR and 7z creation
/// honor this; ZIP (data-only AES) and TAR refuse clearly instead
/// of faking it.
pub fn header_encrypt() -> bool {
    // Native-volume builds keep the temp archive's headers plain
    // so the volume writer can parse and re-encrypt them per
    // volume (RUSTAR_HENC_PLAIN_TMP, set only for that build).
    env::var("RUSTAR_HP").map(|v| v == "1").unwrap_or(false)
        && env::var("RUSTAR_HENC_PLAIN_TMP").map(|v| v != "1").unwrap_or(true)
}

/// -htb: BLAKE2sp file hash instead of CRC32 (RAR5 creation).
/// -htc / unset keeps CRC32.
pub fn blake2_active() -> bool {
    env::var("RUSTAR_HT").map(|v| v == "b").unwrap_or(false)
}

/// -mes: skip encrypted entries when extracting instead of failing
/// on them (ZIP/RAR entries; 7z encryption is archive-wide).
pub fn mes_active() -> bool {
    env::var("RUSTAR_MES").map(|v| v == "1").unwrap_or(false)
}

/// -rr[N] percent: bare = 5, 0 removes the record, cap 1000
/// (parity may exceed the archive size tenfold).
fn rr_percent(spec: &str) -> io::Result<u32> {
    let pct: u32 = if spec.is_empty() {
        5
    } else {
        spec.parse()
            .map_err(|_| bad("-rr needs a percent, e.g. -rr5"))?
    };
    if pct > 1000 {
        return Err(bad("-rr percent must be 0-1000"));
    }
    Ok(pct)
}

/// -rv spec -> recovery-volume count: bare = 1, `N` = count,
/// `N%` = N percent of the volume set (rounded up, at least 1).
fn rv_count(spec: &str, volumes: usize) -> io::Result<u32> {
    let count = if spec.is_empty() {
        1
    } else if let Some(pct) = spec.strip_suffix('%') {
        let pct: u32 = pct
            .parse()
            .map_err(|_| bad("-rv needs a count or percent, e.g. -rv2 or -rv50%"))?;
        if pct == 0 || pct > 1000 {
            return Err(bad("-rv percent must be 1-1000, e.g. -rv50%"));
        }
        ((volumes as u64 * pct as u64).div_ceil(100) as u32).max(1)
    } else {
        spec.parse()
            .map_err(|_| bad("-rv needs a count or percent, e.g. -rv2 or -rv50%"))?
    };
    if count == 0 || count > 100 {
        return Err(bad("-rv count must be 1-100, e.g. -rv2"));
    }
    Ok(count)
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

/// Path mode: 0 = relative paths, 1 = -ep (no paths), 2 = -ep1 (strip
/// base), 3 = -ep2 (store full paths without drive/root), 4 = -ep3
/// (store full paths including drive as `C_`; on extraction, restore
/// entries to their original absolute locations).
pub fn path_mode() -> u8 {
    env::var("RUSTAR_EP").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}

// ---- file-selection switches (-x/-n/-sl/-sm/-ta/-tb/-tn/-to/-ap/-ed/-tl) ----
// Passed through the environment like the other switches so the GUI
// layers can clear them in their env snapshots; CLI-only in effect
// (run() refuses them for non-archiving commands instead of ignoring).

fn env_masks(key: &str) -> Vec<String> {
    env::var(key)
        .map(|v| v.lines().filter(|l| !l.is_empty()).map(str::to_string).collect())
        .unwrap_or_default()
}

// ---- -sc<charset>[objects]: character set for text files ----
//
// RAR -sc: charset U = UTF-16 (BOM picks endianness, little-endian
// assumed without one), F = UTF-8, A = ANSI single-byte, O = OEM.
// Objects: G = -ilog log file, L = list files (@list, -x@/-n@),
// C = comment files (-z[file], cw output), R = redirected messages
// (Windows only). No objects = all of G/L/C. Switches accumulate;
// the last one wins per object.
//
// ANSI here is CP1256, the ANSI code page of a Persian Windows:
// -sca decodes/encodes exactly CP1256 (Persian plus the Latin-1
// letters CP1256 carries), never the CP1256/CP1252 heuristic used
// for legacy names, so a -sca round-trip is byte-exact. OEM has no
// single code page to honor, and R is a Windows console concept;
// both are refused loudly instead of silently approximated.
// Without -sc, list files keep the legacy decode (UTF-8, else
// CP1256/CP1252) and comment files stay strict UTF-8.

fn sc_env_key(object: char) -> &'static str {
    match object {
        'G' => "RUSTAR_SC_G",
        'L' => "RUSTAR_SC_L",
        _ => "RUSTAR_SC_C",
    }
}

fn sc_charset(object: char) -> Option<char> {
    env::var(sc_env_key(object))
        .ok()
        .and_then(|v| v.chars().next())
        .filter(|c| matches!(c, 'U' | 'F' | 'A'))
}

/// Apply one `-sc...` switch (the part after "-sc").
fn apply_sc_switch(spec: &str) -> io::Result<()> {
    let mut chars = spec.chars();
    let charset = match chars.next() {
        Some(c) => c.to_ascii_uppercase(),
        None => {
            return Err(bad(
                "-sc needs a charset: -scu (UTF-16), -scf (UTF-8) or -sca (ANSI), e.g. -scul",
            ))
        }
    };
    match charset {
        'U' | 'F' | 'A' => {}
        'O' => {
            return Err(bad(
                "-sco OEM charset is not supported (no single OEM code page); use -sca, -scf or -scu",
            ))
        }
        _ => {
            return Err(bad(&format!(
                "bad -sc charset in -sc{spec} (use u, f or a, e.g. -scul)"
            )))
        }
    }
    let objects: Vec<char> = chars.map(|c| c.to_ascii_uppercase()).collect();
    for o in &objects {
        match o {
            'G' | 'L' | 'C' => {}
            'R' => {
                return Err(bad(
                    "-scr redirected-output charset is Windows-only and not supported",
                ))
            }
            _ => {
                return Err(bad(&format!(
                    "bad -sc object in -sc{spec} (objects are g, l, c, e.g. -sculc)"
                )))
            }
        }
    }
    let targets: &[char] = if objects.is_empty() {
        &['G', 'L', 'C']
    } else {
        &objects
    };
    for o in targets {
        env::set_var(sc_env_key(*o), charset.to_string());
    }
    Ok(())
}

fn decode_utf16(bytes: &[u8], what: &str) -> io::Result<String> {
    let (bytes, big_endian) = match bytes {
        [0xff, 0xfe, rest @ ..] => (rest, false),
        [0xfe, 0xff, rest @ ..] => (rest, true),
        _ => (bytes, false),
    };
    if bytes.len() % 2 != 0 {
        return Err(bad(&format!(
            "{what}: odd byte count, not valid UTF-16 (-scu)"
        )));
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|p| {
            if big_endian {
                u16::from_be_bytes([p[0], p[1]])
            } else {
                u16::from_le_bytes([p[0], p[1]])
            }
        })
        .collect();
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| bad(&format!("{what}: unpaired surrogate, not valid UTF-16 (-scu)")))
}

/// Decode a list/comment file under its -sc charset. Without -sc:
/// strict UTF-8 for comment files, legacy name decode for lists.
fn decode_sc(bytes: &[u8], object: char, what: &str) -> io::Result<String> {
    // A UTF-16 BOM is unambiguous (interop listfile-utf16: the
    // original accepts it without -scl): sniff it before the
    // charset default, whatever object it labels.
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        return decode_utf16(bytes, what);
    }
    match sc_charset(object) {
        Some('U') => decode_utf16(bytes, what),
        Some('F') => {
            let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
            String::from_utf8(bytes.to_vec())
                .map_err(|_| bad(&format!("{what}: not valid UTF-8 (-scf)")))
        }
        Some('A') => Ok(decode_legacy(bytes, &CP1256_HIGH)),
        _ if object == 'C' => {
            let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
            String::from_utf8(bytes.to_vec())
                .map_err(|_| bad(&format!("{what}: not valid UTF-8 (use -sca or -scu for a legacy/UTF-16 comment file)")))
        }
        _ => {
            let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
            Ok(decode_raw_name(bytes))
        }
    }
}

fn encode_cp1256(text: &str, lossy: bool) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        if (c as u32) < 128 {
            out.push(c as u8);
        } else if c == '\u{06cc}' {
            // Persian yeh has no CP1256 slot; Windows best-fit maps
            // it to 0xED (Arabic yeh), exactly as RustRAR's ANSI
            // conversion does. Decoding 0xED yields U+064A.
            out.push(0xed);
        } else if let Some(i) = CP1256_HIGH.iter().position(|&u| u == c as u32) {
            out.push(128 + i as u8);
        } else if lossy {
            out.push(b'?');
        } else {
            return Err(bad(&format!(
                "character {c:?} cannot be represented in ANSI/CP1256 (-sca); use -scf or -scu"
            )));
        }
    }
    Ok(out)
}

/// Encode comment/log output under its -sc charset. UTF-16 output
/// carries a little-endian BOM, as RAR writes it.
fn encode_sc(text: &str, object: char, lossy: bool) -> io::Result<Vec<u8>> {
    match sc_charset(object) {
        Some('U') => {
            let mut out = vec![0xff, 0xfe];
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            Ok(out)
        }
        Some('A') => encode_cp1256(text, lossy),
        _ => Ok(text.as_bytes().to_vec()),
    }
}

/// -x<mask> / -x@listfile: masks from the switch or a list file
/// (one per line, blank lines and ;-comments ignored).
fn read_mask_list(mask: &str, switch: &str) -> io::Result<Vec<String>> {
    match mask.strip_prefix('@') {
        Some(file) => {
            let raw = fs::read(file)
                .map_err(|e| bad(&format!("{switch}@{file}: {e}")))?;
            let text = decode_sc(&raw, 'L', &format!("{switch}@{file}"))?;
            let masks: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with(';'))
                .map(str::to_string)
                .collect();
            if masks.is_empty() {
                return Err(bad(&format!("{switch}@{file}: no masks in list file")));
            }
            Ok(masks)
        }
        None => Ok(vec![mask.to_string()]),
    }
}

fn append_env_masks(key: &str, masks: &[String]) {
    let mut all = env_masks(key);
    all.extend(masks.iter().cloned());
    env::set_var(key, all.join("\n"));
}

fn env_u64(key: &str) -> Option<u64> {
    env::var(key).ok().and_then(|v| v.parse().ok())
}

fn env_i64(key: &str) -> Option<i64> {
    env::var(key).ok().and_then(|v| v.parse().ok())
}

/// Any selection switch active? (For the non-archiving guard.)
fn selection_switches_active() -> bool {
    [
        "RUSTAR_XCL", "RUSTAR_INCL", "RUSTAR_SL", "RUSTAR_SM", "RUSTAR_TA",
        "RUSTAR_TB", "RUSTAR_AP", "RUSTAR_ED", "RUSTAR_TL",
    ]
    .iter()
    .any(|k| env::var(k).is_ok_and(|v| !v.is_empty() && v != "0"))
}

/// Archiving-only switches (-df/-dr/-dw/-cl/-cu/-tk/-ms) active?
fn archiving_switches_active() -> bool {
    [
        "RUSTAR_DF", "RUSTAR_DELETE_MODE", "RUSTAR_CASE", "RUSTAR_TK", "RUSTAR_MS",
        "RUSTAR_AS", "RUSTAR_DS", "RUSTAR_EN", "RUSTAR_VP", "RUSTAR_VN", "RUSTAR_AC", "RUSTAR_AO", "RUSTAR_DH",
    ]
        .iter()
        .any(|k| env::var(k).is_ok_and(|v| !v.is_empty() && v != "0"))
}

/// -si[name]: entry name for stdin data. A single path component
/// (default "stdin"); anything extraction would refuse is refused
/// here too, before stdin is consumed.
fn validate_si_name(name: &str) -> io::Result<String> {
    if name.is_empty() {
        return Ok("stdin".to_string());
    }
    if name.contains(['/', '\\']) {
        return Err(bad("-si name must be a single file name, e.g. -sireport.txt"));
    }
    check_component_create(name).map_err(|e| bad(&format!("bad -si name: {e}")))?;
    Ok(name.to_string())
}

fn stdin_switch_active() -> bool {
    env::var("RUSTAR_SI").is_ok_and(|v| !v.is_empty())
}

/// -ol / -ola / -ol-: symbolic-link handling. Archiving: -ol/-ola
/// store links as links in every format (default: only RAR/TAR,
/// ZIP/7z follow them); -ol- skips links instead of following them.
/// Extracting: -ol creates link entries whose target is relative
/// and stays inside the destination (default: only RAR does this,
/// ZIP/7z/TAR link entries are skipped); -ola creates them exactly
/// as written, absolute targets included; -ol- skips every link.
fn ol_mode() -> Option<String> {
    env::var("RUSTAR_OL").ok().filter(|v| !v.is_empty())
}

/// May link entries be created on extraction? `default` is the
/// no-switch behavior of the format being extracted.
fn extract_links_allowed(default: bool) -> bool {
    match ol_mode().as_deref() {
        Some("skip") => false,
        Some("link") | Some("abs") => true,
        _ => default,
    }
}

/// A link target that cannot point outside the destination: relative,
/// no `..` component, no drive/UNC prefix. (Stricter than necessary
/// for `a/../b`, matching the existing RAR extraction rule.)
fn link_target_safe(link: &str) -> bool {
    if link.is_empty() || link.starts_with(['/', '\\']) {
        return false;
    }
    let bytes = link.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return false; // Windows drive-absolute target
    }
    !link.split(['/', '\\']).any(|c| c == "..")
}

/// May this link target be created as written? -ola is the explicit
/// opt-in for absolute/escaping targets; every other mode (including
/// the RAR default) requires a safe relative target.
fn link_target_allowed(link: &str) -> bool {
    ol_mode().as_deref() == Some("abs") || link_target_safe(link)
}

/// Create a symbolic link at `target` pointing to `link` (as written).
/// Windows needs the file/dir distinction (and usually a privilege);
/// other non-Unix platforms get a plain file holding the target text,
/// matching the existing RAR fallback.
fn create_symlink(link: &str, target: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(link, target)
    }
    #[cfg(windows)]
    {
        let resolved = target
            .parent()
            .map(|p| p.join(link))
            .unwrap_or_else(|| PathBuf::from(link));
        if resolved.is_dir() {
            std::os::windows::fs::symlink_dir(link, target)
        } else {
            std::os::windows::fs::symlink_file(link, target)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut out = create_new_file(target)?;
        out.write_all(link.as_bytes())
    }
}

/// Create an extracted symlink at `target` (already claimed against
/// duplicates). The target-safety check runs before resolve_target,
/// so an unsafe link never deletes an existing file under -o+.
/// Ok(false) = skipped (unsafe target or -o- existing file).
fn finish_link_extract(
    dest: &Path,
    target: &Path,
    link: &str,
    name: &str,
) -> io::Result<bool> {
    if !link_target_allowed(link) {
        println!("skipping unsafe symlink {name} -> {link}");
        return Ok(false);
    }
    let Some(target) = resolve_target(target)? else {
        return Ok(false);
    };
    ensure_no_symlink_escape(dest, &target)?;
    create_symlink(link, &target)?;
    println!("{}", target.display());
    Ok(true)
}

/// -oh: save hard links as links instead of duplicate file data.
/// Archiving only; extraction always recreates hard-link entries
/// (TAR/RAR) unless -ol- skips links.
/// -as: synchronize archive contents: entries whose names are not
/// in the collected input set are removed during a/m/u/f.
fn as_active() -> bool {
    env::var("RUSTAR_AS").is_ok_and(|v| v == "1")
}

/// -ai: ignore file attributes: archiving stores default modes
/// (0644 files / 0755 dirs), extraction does not restore modes.
fn ai_active() -> bool {
    env::var("RUSTAR_AI").is_ok_and(|v| v == "1")
}

fn oh_active() -> bool {
    env::var("RUSTAR_OH").is_ok_and(|v| v == "1")
}

fn en_active() -> bool {
    env::var("RUSTAR_EN").is_ok_and(|v| v == "1")
}

fn vn_active() -> bool {
    env::var("RUSTAR_VN").is_ok_and(|v| v == "1")
}

#[cfg_attr(not(windows), allow(dead_code))]
fn dh_active() -> bool { env::var("RUSTAR_DH").is_ok_and(|v| v == "1") }

fn open_source(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    if dh_active() {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | WRITE | DELETE: archive files other
        // processes hold open.
        return fs::OpenOptions::new().read(true).share_mode(0x7).open(path);
    }
    File::open(path)
}

fn oc_active() -> bool { env::var("RUSTAR_OC").is_ok_and(|v| v == "1") }

/// -os: save NTFS alternate data streams. Archiving stores each
/// named stream as its own entry `file:stream` (the classic form);
/// extracting with -os writes those entries back as streams of the
/// base file. Windows/NTFS only: other platforms refuse loudly
/// (there is no stream to save or restore there), and without -os
/// stream entries keep being refused as unsafe ADS names.
fn os_active() -> bool { env::var("RUSTAR_OS").is_ok_and(|v| v == "1") }

/// -ow: save/restore file owner and group. Unix uid/gid are stored
/// in the TAR header uid/gid fields and the ZIP Info-ZIP Unix
/// UID/GID extra field (0x7875), and restored with chown on
/// extraction (which needs privilege for other users' ids; a
/// failure is reported, never faked). Windows owner SIDs have no
/// uid/gid form, so -ow refuses loudly there instead of storing
/// nothing and claiming success.
fn ow_active() -> bool { env::var("RUSTAR_OW").is_ok_and(|v| v == "1") }

/// Owner/group of a disk path (0,0 when unknown / not Unix).
fn disk_owner(path: &Path) -> (u32, u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(path)
            .map(|m| (m.uid(), m.gid()))
            .unwrap_or((0, 0))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        (0, 0)
    }
}

/// Restore owner/group on an extracted path. Ok(false) = nothing
/// stored. A chown failure is an error the caller reports.
fn apply_owner(path: &Path, uid: Option<u32>, gid: Option<u32>) -> io::Result<bool> {
    if uid.is_none() && gid.is_none() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| bad("path contains NUL"))?;
        unsafe {
            extern "C" {
                fn lchown(path: *const u8, owner: u32, group: u32) -> i32;
            }
            // u32::MAX is (uid_t)-1: leave that side unchanged.
            if lchown(c_path.as_ptr() as *const u8, uid.unwrap_or(u32::MAX), gid.unwrap_or(u32::MAX)) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(bad("-ow owner/group restore is not available on this platform"))
    }
}

/// Named NTFS streams of a file (excluding the unnamed :$DATA main
/// stream), as (stream name, disk path `file:stream`). Windows
/// only; empty elsewhere (callers refuse -os there first).
#[cfg(windows)]
fn ntfs_streams(path: &Path) -> Vec<(String, PathBuf)> {
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)]
    struct FindStreamData {
        size: i64,
        name: [u16; 296],
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut out = Vec::new();
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn FindFirstStreamW(
                name: *const u16,
                level: u32,
                data: *mut FindStreamData,
                flags: u32,
            ) -> *mut u8;
            fn FindNextStreamW(handle: *mut u8, data: *mut FindStreamData) -> i32;
            fn FindClose(handle: *mut u8) -> i32;
        }
        let mut data = FindStreamData { size: 0, name: [0; 296] };
        // FindStreamInfoStandard = 0.
        let handle = FindFirstStreamW(wide.as_ptr(), 0, &mut data, 0);
        if handle as isize == -1 {
            return out;
        }
        loop {
            let len = data.name.iter().position(|&c| c == 0).unwrap_or(296);
            // Names come back as ":stream:$DATA" (main: "::$DATA").
            let raw = String::from_utf16_lossy(&data.name[..len]);
            let stream = raw
                .strip_prefix(':')
                .and_then(|r| r.strip_suffix(":$DATA"))
                .unwrap_or("")
                .to_string();
            if !stream.is_empty() {
                let mut disk = path.as_os_str().to_os_string();
                disk.push(format!(":{stream}"));
                out.push((stream, PathBuf::from(disk)));
            }
            if FindNextStreamW(handle, &mut data) == 0 {
                break;
            }
        }
        FindClose(handle);
    }
    out
}
#[cfg(not(windows))]
fn ntfs_streams(_path: &Path) -> Vec<(String, PathBuf)> {
    Vec::new()
}

/// Is `name` a stream entry (`dir/file:stream`) that -os may
/// extract? Exactly one colon, in the final component, with a
/// non-empty base and stream, and no other unsafe characters.
/// Drive forms (`C:file`, `C:/file`) never qualify.
#[cfg_attr(not(windows), allow(dead_code))]
fn stream_entry_parts(name: &str) -> Option<(&str, &str)> {
    let base = name.rsplit('/').next().unwrap_or(name);
    let (file, stream) = base.split_once(':')?;
    if file.is_empty()
        || stream.is_empty()
        || stream.contains(':')
        || file.len() == 1
        || stream.chars().any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*') || c.is_control())
        || stream.ends_with(['.', ' '])
    {
        return None;
    }
    Some((file, stream))
}

#[cfg(windows)]
fn set_ntfs_compressed(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateFileW(name: *const u16, access: u32, share: u32, sec: *mut u8, disp: u32, flags: u32, tmpl: *mut u8) -> *mut u8;
            fn DeviceIoControl(h: *mut u8, code: u32, inp: *const u8, in_len: u32, out: *mut u8, out_len: u32, ret: *mut u32, ov: *mut u8) -> i32;
            fn CloseHandle(h: *mut u8) -> i32;
        }
        // GENERIC_READ|WRITE, share all, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS
        let h = CreateFileW(wide.as_ptr(), 0xC0000000, 0x7, std::ptr::null_mut(), 3, 0x02000000, std::ptr::null_mut());
        if h as isize != -1 {
            let level: u16 = 1; // COMPRESSION_FORMAT_DEFAULT
            let mut ret = 0u32;
            DeviceIoControl(h, 0x9C040, &level as *const u16 as *const u8, 2, std::ptr::null_mut(), 0, &mut ret, std::ptr::null_mut());
            CloseHandle(h);
        }
    }
}
#[cfg(not(windows))]
fn set_ntfs_compressed(_path: &Path) {}

fn ac_active() -> bool { env::var("RUSTAR_AC").is_ok_and(|v| v == "1") }
fn ao_active() -> bool { env::var("RUSTAR_AO").is_ok_and(|v| v == "1") }

#[cfg(windows)]
fn archive_bit(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        #[link(name = "kernel32")]
        extern "system" { fn GetFileAttributesW(name: *const u16) -> u32; }
        let attrs = GetFileAttributesW(wide.as_ptr());
        attrs != u32::MAX && attrs & 0x20 != 0
    }
}
#[cfg(not(windows))]
fn archive_bit(_path: &Path) -> bool { false }

#[cfg(windows)]
fn clear_archive_bit(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileAttributesW(name: *const u16) -> u32;
            fn SetFileAttributesW(name: *const u16, attrs: u32) -> i32;
        }
        let attrs = GetFileAttributesW(wide.as_ptr());
        if attrs != u32::MAX && attrs & 0x20 != 0 {
            SetFileAttributesW(wide.as_ptr(), attrs & !0x20);
        }
    }
}
#[cfg(not(windows))]
fn clear_archive_bit(_path: &Path) {}

/// Old volume naming (-vn): part 1 is `name.rar`, then `name.r00`,
/// `name.r01`, ... (part n>1 -> .r{n-2:02}).
fn old_volume_path(archive: &Path, part: u32) -> PathBuf {
    if part <= 1 {
        archive.to_path_buf()
    } else {
        archive.with_extension(format!("r{:02}", part - 2))
    }
}

/// Native RAR volume naming: `name.rar` with -v creates
/// `name.part1.rar`, `name.part2.rar`, ... (unpadded, as the
/// format note names them; readers parse the number).
fn rar_part_path(archive: &Path, part: u32) -> PathBuf {
    // -vn old naming on native RAR volumes: set.rar + set.r00
    // (byte-splitting a RAR5 archive, the old behaviour, gave
    // parts the original cannot chain: interop wild r00).
    if vn_active() && env::var("RUSTAR_SFX").map(|v| v != "1").unwrap_or(true) {
        return old_volume_path(archive, part);
    }
    let dir = archive.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let stem = archive_stem(&archive.file_name().unwrap_or_default().to_string_lossy());
    // SFX volume set: part 1 carries the stub as .part1.exe,
    // later parts stay .partN.rar (interop sfx-vol layout).
    if part == 1 && env::var("RUSTAR_SFX").is_ok_and(|v| v == "1") {
        return dir.join(format!("{stem}.part1.exe"));
    }
    dir.join(format!("{stem}.part{part}.rar"))
}

/// True when -v on this archive writes native RAR volumes
/// rather than byte-split parts. -vn only changes the naming
/// (set.rar/set.r00), never the volume structure.
fn native_rar_volumes(archive: &Path) -> bool {
    let name = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    ends_with_ci(&name, ".rar")
}

/// First volume file of a -v set for `archive`: part1 for native
/// RAR, the archive name itself for -vn, `archive.001` otherwise.
fn first_volume_path(archive: &Path) -> PathBuf {
    if native_rar_volumes(archive) {
        rar_part_path(archive, 1)
    } else if vn_active() {
        archive.to_path_buf()
    } else {
        PathBuf::from(format!("{}.001", archive.display()))
    }
}

/// Numbers of existing native RAR parts (`stem.partN.rar`) beside
/// `archive`, including stale/gapped parts from an older set.
fn existing_rar_part_numbers(archive: &Path) -> Vec<u32> {
    let dir = archive.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let scan = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir };
    let stem = archive_stem(&archive.file_name().unwrap_or_default().to_string_lossy());
    let prefix = format!("{}.part", stem.to_lowercase());
    let mut nums = Vec::new();
    if let Ok(rd) = fs::read_dir(&scan) {
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().into_owned();
            let lower = fname.to_lowercase();
            if let Some(digits) = lower.strip_prefix(&prefix).and_then(|rest| {
                rest.strip_suffix(".rar").or_else(|| rest.strip_suffix(".exe"))
            }) {
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(n) = digits.parse::<u32>() {
                        nums.push(n);
                    }
                }
            }
        }
    }
    nums.sort_unstable();
    nums.dedup();
    nums
}

/// Every existing file of the volume set for `archive`, across
/// all namings a previous set may have used: byte-split
/// `name.ext.NNN`, native `stem.partN.rar`/`stem.part1.exe`,
/// old naming `stem.rNN`, and recovery `stem[N].rev` (the last
/// three only for RAR archives). Recreating a set smaller, or
/// with a different naming (-vn toggled), must not leave the
/// old tail behind as stale parts; scanning only the current
/// naming did exactly that. Returns actual paths so removal
/// never reconstructs a name in the wrong scheme.
pub fn existing_volume_files(archive: &Path) -> Vec<PathBuf> {
    let dir = archive.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let scan = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir };
    let fname = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let stem = archive_stem(&fname);
    let native = native_rar_volumes(archive);
    let split_prefix = format!("{}.", fname.to_lowercase());
    let part_prefix = format!("{}.part", stem.to_lowercase());
    let stem_lower = stem.to_lowercase();
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(&scan) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let lower = name.to_lowercase();
            let byte_split = lower
                .strip_prefix(&split_prefix)
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
                // Foreign split namings for the same base
                // (`vol.zip.part001`, `vol.part1.zip`): a stale
                // tail in either scheme must go with the set.
                || parse_volume_name(&name)
                    .is_some_and(|(_, _, _, _, base)| base.eq_ignore_ascii_case(&fname));
            let native_part = native
                && lower.strip_prefix(&part_prefix).is_some_and(|rest| {
                    rest.strip_suffix(".rar")
                        .or_else(|| rest.strip_suffix(".exe"))
                        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                });
            let old_part = native
                && is_old_volume_part(&name)
                && e.path()
                    .file_stem()
                    .is_some_and(|s| s.to_string_lossy().to_lowercase() == stem_lower);
            let recovery = native
                && lower.strip_prefix(&stem_lower).is_some_and(|rest| {
                    rest.strip_suffix(".rev")
                        .is_some_and(|d| d.bytes().all(|b| b.is_ascii_digit()))
                });
            if byte_split || native_part || old_part || recovery {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

/// -ver[n]: file version control. When an archiving update replaces
/// an entry, or extraction overwrites an existing file, the previous
/// copy is kept as `name;1`, the one before as `name;2`, and so on.
/// Bare -ver keeps every version; -ver<n> keeps at most n.
/// RUSTAR_VER holds "0" for unlimited or the cap. None = switch off.
fn ver_cap() -> Option<Option<u32>> {
    match env::var("RUSTAR_VER") {
        Ok(v) if v == "0" => Some(None),
        Ok(v) => v.parse::<u32>().ok().filter(|&n| n > 0).map(Some),
        Err(_) => None,
    }
}

fn ver_active() -> bool {
    ver_cap().is_some()
}

/// -ts[m,c,a][+,-,1] / -tsp: save or restore file times
/// (modification, creation, access). Default: modification only,
/// matching RAR. Naming a kind adds it (`-tsa` = m+a); `-ts` alone
/// means all three; a trailing `-` removes the named kinds (`-ts-`
/// = none, `-tsm-` = no modification time); `+`/`1` are the RAR
/// precision markers (times here are stored at 1-second precision,
/// so both are accepted and equivalent). `-tsp` preserves the
/// source files' access time while archiving. Multiple -ts
/// switches accumulate, later ones win per kind. RUSTAR_TS holds
/// "m,c,a,p" as 0/1 digits once any -ts switch was given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct TsConfig {
    m: bool,
    c: bool,
    a: bool,
    preserve_atime: bool,
    specified: bool,
}

impl Default for TsConfig {
    fn default() -> Self {
        TsConfig { m: true, c: false, a: false, preserve_atime: false, specified: false }
    }
}

fn ts_config() -> TsConfig {
    match env::var("RUSTAR_TS") {
        Ok(v) => {
            let mut it = v.split(',').map(|s| s == "1");
            TsConfig {
                m: it.next().unwrap_or(true),
                c: it.next().unwrap_or(false),
                a: it.next().unwrap_or(false),
                preserve_atime: it.next().unwrap_or(false),
                specified: true,
            }
        }
        Err(_) => TsConfig::default(),
    }
}

/// Apply one `-ts...` switch (the part after "-ts") to `cfg`.
fn apply_ts_switch(cfg: &mut TsConfig, rest: &str) -> io::Result<()> {
    cfg.specified = true;
    let (kinds, sign) = match rest.chars().last() {
        Some('+') => (&rest[..rest.len() - 1], true),
        Some('-') => (&rest[..rest.len() - 1], false),
        Some('1') => (&rest[..rest.len() - 1], true),
        _ => (rest, true),
    };
    if kinds.is_empty() {
        cfg.m = sign;
        cfg.c = sign;
        cfg.a = sign;
        return Ok(());
    }
    for ch in kinds.chars() {
        match ch {
            'm' => cfg.m = sign,
            'c' => cfg.c = sign,
            'a' => cfg.a = sign,
            // -tsp: preserve source access time; a trailing '-'
            // (-tsp-) turns preservation back off.
            'p' => cfg.preserve_atime = sign,
            _ => {
                return Err(bad(&format!(
                    "bad -ts switch -ts{rest} (use -ts[m,c,a][+,-,1] or -tsp)"
                )))
            }
        }
    }
    Ok(())
}

fn store_ts_config(cfg: &TsConfig) {
    env::set_var(
        "RUSTAR_TS",
        format!(
            "{},{},{},{}",
            cfg.m as u8, cfg.c as u8, cfg.a as u8, cfg.preserve_atime as u8
        ),
    );
}

/// Split `name;3` into ("name", 3). A trailing `;` plus digits only;
/// `name;0` and `name;x` are ordinary names, not versions.
fn parse_version_suffix(name: &str) -> Option<(&str, u32)> {
    let (base, num) = name.rsplit_once(';')?;
    if base.is_empty() || num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let k: u32 = num.parse().ok()?;
    (k > 0).then_some((base, k))
}

fn version_name(name: &str, k: u32) -> String {
    format!("{name};{k}")
}

/// Rotate an existing extracted file into the version chain before
/// it is overwritten: `name` -> `name;1`, old `name;1` -> `name;2`,
/// ... Versions past the cap are deleted. A version slot occupied
/// by a directory is an error before anything is touched.
fn rotate_disk_versions(target: &Path, cap: Option<u32>) -> io::Result<()> {
    let mut existing: Vec<u32> = Vec::new();
    for k in 1..=9999u32 {
        let cand = PathBuf::from(version_name(&target.to_string_lossy(), k));
        match fs::symlink_metadata(&cand) {
            Ok(m) if m.is_dir() => {
                return Err(bad(&format!(
                    "cannot keep previous version: {} is a directory",
                    cand.display()
                )));
            }
            Ok(_) => existing.push(k),
            Err(_) => {
                // Stop scanning after a long gap past the last hit,
                // so an ordinary overwrite does not stat 9999 names.
                if existing.last().is_none_or(|&last| k > last + 64) && k > 64 {
                    break;
                }
            }
        }
    }
    // Highest first, so a shift never clobbers a version not yet moved.
    for &k in existing.iter().rev() {
        let from = PathBuf::from(version_name(&target.to_string_lossy(), k));
        if cap.is_some_and(|n| k >= n) {
            fs::remove_file(&from)?;
        } else {
            let to = PathBuf::from(version_name(&target.to_string_lossy(), k + 1));
            if fs::symlink_metadata(&to).is_ok() {
                fs::remove_file(&to)?;
            }
            fs::rename(&from, &to)?;
        }
    }
    let first = PathBuf::from(version_name(&target.to_string_lossy(), 1));
    fs::rename(target, &first)?;
    println!("kept previous version {}", first.display());
    Ok(())
}

/// Identity of a multiply-linked regular file, for -oh: two paths
/// with the same identity are hard links to one inode. None for
/// singly-linked files (nothing to deduplicate) and on platforms
/// without a stable file identity here.
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(path).ok()?;
        if !m.is_file() || m.nlink() < 2 {
            return None;
        }
        Some((m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        #[derive(Default)]
        struct ByHandleFileInformation {
            file_attributes: u32,
            creation_time: [u32; 2],
            last_access_time: [u32; 2],
            last_write_time: [u32; 2],
            volume_serial_number: u32,
            file_size_high: u32,
            file_size_low: u32,
            number_of_links: u32,
            file_index_high: u32,
            file_index_low: u32,
        }
        extern "system" {
            fn GetFileInformationByHandle(
                file: isize,
                info: *mut ByHandleFileInformation,
            ) -> i32;
        }
        let f = File::open(path).ok()?;
        if !f.metadata().ok()?.is_file() {
            return None;
        }
        let mut info = ByHandleFileInformation::default();
        let ok = unsafe {
            GetFileInformationByHandle(f.as_raw_handle() as isize, &mut info)
        };
        if ok == 0 || info.number_of_links < 2 {
            return None;
        }
        let index = ((info.file_index_high as u64) << 32) | info.file_index_low as u64;
        Some((info.volume_serial_number as u64, index))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// Create an extracted hard link at `target` pointing at the already
/// extracted entry `link` (an archive-internal name, resolved under
/// the same destination/flattening as other entries). The link name
/// must be a safe relative path and the source must already exist
/// as a regular file inside the destination: a hard link can never
/// reach outside it, not even with -ola. The safety checks run
/// before resolve_target, so a refused link never deletes an
/// existing file under -o+. Ok(false) = skipped (unsafe link name,
/// -ol-, -o- existing file, or source not extracted yet — callers
/// retry deferred links after the remaining entries).
fn finish_hard_link_extract(
    dest: &Path,
    target: &Path,
    link: &str,
    name: &str,
    keep_paths: bool,
) -> io::Result<bool> {
    if ol_mode().as_deref() == Some("skip") {
        println!("skipping link {name}");
        return Ok(false);
    }
    if !link_target_safe(link) {
        println!("skipping unsafe hard link {name} -> {link}");
        return Ok(false);
    }
    let source = target_for(dest, link, keep_paths, false)?;
    match fs::symlink_metadata(&source) {
        Ok(m) if m.is_file() && !m.file_type().is_symlink() => {}
        _ => return Ok(false), // source not extracted (yet)
    }
    ensure_no_symlink_escape(dest, &source)?;
    let Some(target) = resolve_target(target)? else {
        return Ok(false);
    };
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    ensure_no_symlink_escape(dest, &target)?;
    fs::hard_link(&source, &target)?;
    println!("{}", target.display());
    Ok(true)
}

/// Is the hard-link source entry already extracted as a regular
/// file? Callers defer the link (without claiming its target)
/// when it is not, and retry after the remaining entries.
fn hard_link_source_ready(dest: &Path, link: &str, keep_paths: bool) -> bool {
    if !link_target_safe(link) {
        return true; // refused outright, never deferred
    }
    match target_for(dest, link, keep_paths, false) {
        Ok(source) => fs::symlink_metadata(&source)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()),
        Err(_) => true,
    }
}

/// Retry hard links deferred because their source entry had not
/// been extracted yet. A source that never landed is a failure,
/// never a silent skip.
fn retry_deferred_hard_links(
    dest: &Path,
    keep_paths: bool,
    deferred: Vec<(String, String)>,
    seen_targets: &mut HashSet<u64>,
    stats: &mut Stats,
) {
    for (name, link) in deferred {
        let result = (|| -> io::Result<bool> {
            let target = target_for(dest, &name, keep_paths, false)?;
            if !claim_target(seen_targets, &target, &name) {
                return Ok(false);
            }
            if !hard_link_source_ready(dest, &link, keep_paths) {
                return Err(bad(&format!(
                    "hard link source {link} was not extracted"
                )));
            }
            finish_hard_link_extract(dest, &target, &link, &name, keep_paths)
        })();
        match result {
            Ok(true) => stats.ok += 1,
            Ok(false) => stats.skipped += 1,
            Err(err) => stats.fail(&name, &err),
        }
    }
}

/// RAR5 file-copy redirection (kind 5): duplicate the
/// already-extracted source entry's bytes at `target`.
/// Same source-safety rules as hard links; Ok(false)
/// when the source has not landed yet (caller defers).
fn finish_file_copy_extract(
    dest: &Path,
    target: &Path,
    link: &str,
    name: &str,
    keep_paths: bool,
) -> io::Result<bool> {
    if !link_target_safe(link) {
        println!("skipping unsafe file copy {name} -> {link}");
        return Ok(false);
    }
    let source = target_for(dest, link, keep_paths, false)?;
    match fs::symlink_metadata(&source) {
        Ok(m) if m.is_file() && !m.file_type().is_symlink() => {}
        _ => return Ok(false),
    }
    ensure_no_symlink_escape(dest, &source)?;
    let Some(target) = resolve_target(target)? else {
        return Ok(false);
    };
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    ensure_no_symlink_escape(dest, &target)?;
    let mut input = File::open(&source)?;
    let mut output = create_new_file(&target)?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        check_cancel()?;
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        output.write_all(&buf[..n])?;
    }
    drop(output);
    println!("{}", target.display());
    Ok(true)
}

/// -ad: destination subfolder name from the archive file name
/// (backup.tar.gz -> backup, vol.part1.rar -> vol).
fn archive_dest_name(archive: &Path) -> String {
    let name = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    let lower = name.to_lowercase();
    for ext in [
        ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz",
        ".tzst", ".tar", ".zip", ".jar", ".epub", ".docx", ".apk", ".7z", ".rar",
        ".gz", ".bz2", ".xz", ".zst", ".exe",
    ] {
        if lower.ends_with(ext) && name.len() > ext.len() {
            let stem = &name[..name.len() - ext.len()];
            // vol.part1 -> vol; backup.001 -> backup
            if let Some(idx) = ascii_ci_rfind(stem, ".part") {
                let rest = &stem[idx + 5..];
                if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                    return stem[..idx].to_string();
                }
            }
            return stem.to_string();
        }
    }
    if let Some((stem, ext)) = name.rsplit_once('.') {
        if !stem.is_empty() && ext.len() >= 2 && ext.chars().all(|c| c.is_ascii_digit()) {
            return stem.to_string();
        }
    }
    name
}

/// Entry content source for writers that store content bytes: a link
/// entry's content is its target path, never the followed file.
fn entry_source(entry: &CollectEntry) -> io::Result<Box<dyn Read>> {
    match &entry.link_target {
        Some(target) => Ok(Box::new(io::Cursor::new(target.clone().into_bytes()))),
        None => Ok(Box::new(open_source(&entry.disk)?)),
    }
}

/// Materialize -si stdin into a private temp file (streamed, never
/// whole-input RAM) and append it to the archiving inputs. The temp
/// file's base name is the entry name, so collect_entries stores it
/// under exactly that name. Temp dir is removed on every exit.
fn with_stdin_input<T>(
    inputs: Vec<String>,
    f: impl FnOnce(&[String]) -> io::Result<T>,
) -> io::Result<T> {
    let Ok(name) = env::var("RUSTAR_SI") else {
        return f(&inputs);
    };
    if env::var("RUSTAR_COMMENT_STDIN").is_ok_and(|v| v == "1") {
        return Err(bad("-si and bare -z both read stdin; give -z a comment file"));
    }
    let dir = unique_temp_dir("rustrar-stdin")?;
    let result = (|| -> io::Result<T> {
        let file = dir.join(&name);
        let mut out = create_private_file(&file)?;
        let stdin = io::stdin();
        let mut locked = stdin.lock();
        copy_cancel(&mut locked, &mut out)?;
        out.flush()?;
        drop(out);
        let mut inputs = inputs;
        inputs.push(file.to_string_lossy().into_owned());
        f(&inputs)
    })();
    let _ = fs::remove_dir_all(&dir);
    result
}

/// -cl/-cu: convert a stored entry name's case (Unicode-aware, so
/// Persian names pass through unchanged).
fn apply_name_case(name: String) -> String {
    match env::var("RUSTAR_CASE").as_deref() {
        Ok("lower") => name.to_lowercase(),
        Ok("upper") => name.to_uppercase(),
        _ => name,
    }
}

/// -ms<list>: file types stored without compression. The list is
/// semicolon-separated masks (-ms*.jpg;*.png); a bare extension
/// (-msjpg;png) means *.jpg. Matches the entry name or base name.
fn store_type_matches(name: &str) -> bool {
    let Ok(list) = env::var("RUSTAR_MS") else { return false };
    list.split(';').map(str::trim).filter(|m| !m.is_empty()).any(|m| {
        let mask = if m.contains(['*', '?', '.', '/', '\\']) {
            m.to_string()
        } else {
            format!("*.{m}")
        };
        selection_mask_matches(&mask, name)
    })
}

/// Mask match against the archive name or its base name; a mask
/// naming a folder matches everything under it.
fn selection_mask_matches(mask: &str, name: &str) -> bool {
    let m = mask.replace('\\', "/");
    let m = m.trim_end_matches('/');
    let n = name.trim_end_matches('/');
    let base = n.rsplit('/').next().unwrap_or(n);
    name_matches(m, n)
        || name_matches(m, base)
        || n.to_lowercase().starts_with(&format!("{}/", m.to_lowercase()))
}

/// Entry-side selection switches active? These filter archiving,
/// extraction, testing and listing. (-ap/-ed/-tl stay archiving-only.)
fn entry_selection_active() -> bool {
    [
        "RUSTAR_XCL", "RUSTAR_INCL", "RUSTAR_SL", "RUSTAR_SM", "RUSTAR_TA",
        "RUSTAR_TB",
    ]
    .iter()
    .any(|k| env::var(k).is_ok_and(|v| !v.is_empty() && v != "0"))
}

/// Core selection predicate over entry metadata, shared by archiving
/// (disk files) and extraction/testing (archive entries). Directories
/// are only subject to -x (children are judged on their own), so
/// -n*.txt still descends into folders.
fn entry_selection_accepts(name: &str, is_dir: bool, size: u64, mtime: i64) -> bool {
    if env_masks("RUSTAR_XCL").iter().any(|m| selection_mask_matches(m, name)) {
        return false;
    }
    if is_dir {
        return true;
    }
    let incl = env_masks("RUSTAR_INCL");
    if !incl.is_empty() && !incl.iter().any(|m| selection_mask_matches(m, name)) {
        return false;
    }
    if let Some(sl) = env_u64("RUSTAR_SL") {
        if size >= sl {
            return false;
        }
    }
    if let Some(sm) = env_u64("RUSTAR_SM") {
        if size <= sm {
            return false;
        }
    }
    if let Some(ta) = env_i64("RUSTAR_TA") {
        if mtime <= ta {
            return false;
        }
    }
    if let Some(tb) = env_i64("RUSTAR_TB") {
        if mtime >= tb {
            return false;
        }
    }
    true
}

/// Filter listed entries by the selection switches (list modes).
/// Directories follow the same rule as extraction: only -x can
/// drop them, so -n*.txt still shows the folders it descends into
/// in the modes that show folders at all.
fn filter_entries_by_selection(entries: Vec<EntryInfo>) -> Vec<EntryInfo> {
    if !entry_selection_active() {
        return entries;
    }
    entries
        .into_iter()
        .filter(|e| entry_selection_accepts(&e.name, e.is_dir, e.size, e.mtime))
        .collect()
}

/// Does this collected disk entry pass the selection switches?
fn selection_accepts(name: &str, is_dir: bool, disk: &Path, link: bool) -> bool {
    let size = fs::metadata(disk).map(|m| m.len()).unwrap_or(0);
    let mtime = if link {
        fs::symlink_metadata(disk)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    } else {
        disk_mtime_unix(disk)
    };
    entry_selection_accepts(name, is_dir, size, mtime)
}

/// Size for -sl/-sm: like parse_size but 0 is allowed.
fn parse_filter_size(s: &str) -> io::Result<u64> {
    if s.trim() == "0" {
        return Ok(0);
    }
    parse_size(s)
}

/// Days from civil date (Howard Hinnant's algorithm), inverse of
/// the date half of civil_parts.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// -ta/-tb date: YYYYMMDD, YYYYMMDDHHMM or YYYYMMDDHHMMSS (UTC).
fn parse_rar_date(s: &str) -> io::Result<i64> {
    let bad_date = || bad(&format!("bad date {s} (use YYYYMMDD[HHMM[SS]])"));
    if !matches!(s.len(), 8 | 12 | 14) || !s.chars().all(|c| c.is_ascii_digit()) {
        return Err(bad_date());
    }
    let num = |a: usize, b: usize| s[a..b].parse::<i64>().map_err(|_| bad_date());
    let (y, mo, d) = (num(0, 4)?, num(4, 6)?, num(6, 8)?);
    let (h, mi, sec) = if s.len() >= 12 {
        (num(8, 10)?, num(10, 12)?, if s.len() == 14 { num(12, 14)? } else { 0 })
    } else {
        (0, 0, 0)
    };
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 59 {
        return Err(bad_date());
    }
    let days = days_from_civil(y, mo as u32, d as u32);
    // Round-trip rejects overflow dates like Feb 31.
    let (ry, rmo, rd, _, _, _) = civil_parts(days * 86_400);
    if (ry, rmo as i64, rd as i64) != (y, mo, d) {
        return Err(bad_date());
    }
    Ok(days * 86_400 + h * 3600 + mi * 60 + sec)
}

/// Add dialog Time tab date/time edits: "YYYY-MM-DD HH:MM" (UTC,
/// matching the archive-time handling) to unix seconds.
pub fn parse_dialog_datetime(s: &str) -> Option<i64> {
    let compact: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if compact.len() != 12 {
        return None;
    }
    parse_rar_date(&compact).ok()
}

/// -tn/-to period: compound units, e.g. 10d, 2h30m, 45s, 1w; a bare
/// number is days (RAR treats a bare -tn value as days).
fn parse_rar_period(s: &str) -> io::Result<i64> {
    let bad_period = || bad(&format!("bad period {s} (use e.g. 10d, 2h30m, 1w)"));
    if s.is_empty() {
        return Err(bad_period());
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        let days: i64 = s.parse().map_err(|_| bad_period())?;
        return days.checked_mul(86_400).ok_or_else(bad_period);
    }
    let mut total: i64 = 0;
    let mut num = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let mult = match c {
            'w' | 'W' => 7 * 86_400,
            'd' | 'D' => 86_400,
            'h' | 'H' => 3600,
            'm' | 'M' => 60,
            's' | 'S' => 1,
            _ => return Err(bad_period()),
        };
        let n: i64 = num.parse().map_err(|_| bad_period())?;
        total = total.checked_add(n.checked_mul(mult).ok_or_else(bad_period)?).ok_or_else(bad_period)?;
        num.clear();
    }
    if !num.is_empty() {
        return Err(bad_period());
    }
    Ok(total)
}

/// Civil date/time parts (UTC) for unix seconds.
fn civil_parts(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        m,
        d,
        (tod / 3600) as u32,
        ((tod % 3600) / 60) as u32,
        (tod % 60) as u32,
    )
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Expand a GUI archive-name mask: %Y year, %M month, %D day,
/// %H hour, %N minute, %S second (UTC).
pub fn expand_name_mask(mask: &str) -> String {
    expand_name_mask_at(mask, now_unix())
}

pub fn expand_name_mask_at(mask: &str, secs: i64) -> String {
    let (y, mo, d, h, mi, s) = civil_parts(secs);
    mask.replace("%Y", &format!("{y:04}"))
        .replace("%M", &format!("{mo:02}"))
        .replace("%D", &format!("{d:02}"))
        .replace("%H", &format!("{h:02}"))
        .replace("%N", &format!("{mi:02}"))
        .replace("%S", &format!("{s:02}"))
}

/// Expand a RAR -ag format string at `secs` (UTC). Tokens: YYYY, YY,
/// MMM (month name), MM (month, or minute after HH), M, DD, D, HH, H,
/// SS, S, WW (week), A (weekday, Monday=1), NN/N (archive number).
/// `{...}` is literal text. Empty format = YYYYMMDDHHMMSS.
pub fn expand_ag_format(format: &str, secs: i64, number: u32) -> String {
    let format = if format.is_empty() { "YYYYMMDDHHMMSS" } else { format };
    let (y, mo, d, h, mi, s) = civil_parts(secs);
    let days = secs.div_euclid(86_400);
    // 1970-01-01 was a Thursday; weekday Monday=1..Sunday=7.
    let weekday = (days + 3).rem_euclid(7) + 1;
    // ISO-ish week: day-of-year / 7 + 1 (RAR uses calendar week).
    let jan1_days = {
        // days_from_civil(y,1,1)
        let yy = y - 1;
        let era = yy.div_euclid(400);
        let yoe = yy.rem_euclid(400);
        era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * 10 + 2) / 5 - 719_468
    };
    let week = ((days - jan1_days) / 7 + 1) as u32;
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
        "Nov", "Dec",
    ];
    let mut out = String::new();
    let mut rest = format;
    let mut seen_hour = false;
    while !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix('{') {
            match inner.find('}') {
                Some(end) => {
                    out.push_str(&inner[..end]);
                    rest = &inner[end + 1..];
                }
                None => {
                    out.push_str(inner);
                    break;
                }
            }
            continue;
        }
        let (token, text): (&str, String) = if rest.starts_with("YYYY") {
            ("YYYY", format!("{y:04}"))
        } else if rest.starts_with("YY") {
            ("YY", format!("{:02}", y.rem_euclid(100)))
        } else if rest.starts_with("MMM") {
            ("MMM", MONTHS[(mo.max(1).min(12) - 1) as usize].to_string())
        } else if rest.starts_with("MM") {
            ("MM", format!("{:02}", if seen_hour { mi } else { mo }))
        } else if rest.starts_with("DD") {
            ("DD", format!("{d:02}"))
        } else if rest.starts_with("HH") {
            seen_hour = true;
            ("HH", format!("{h:02}"))
        } else if rest.starts_with("SS") {
            ("SS", format!("{s:02}"))
        } else if rest.starts_with("WW") {
            ("WW", format!("{week:02}"))
        } else if rest.starts_with("NN") {
            ("NN", format!("{number:02}"))
        } else if rest.starts_with('Y') {
            ("Y", format!("{y}"))
        } else if rest.starts_with('M') {
            ("M", format!("{}", if seen_hour { mi } else { mo }))
        } else if rest.starts_with('D') {
            ("D", format!("{d}"))
        } else if rest.starts_with('H') {
            seen_hour = true;
            ("H", format!("{h}"))
        } else if rest.starts_with('S') {
            ("S", format!("{s}"))
        } else if rest.starts_with('W') {
            ("W", format!("{week}"))
        } else if rest.starts_with('A') {
            ("A", format!("{weekday}"))
        } else if rest.starts_with('N') {
            ("N", format!("{number}"))
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
            continue;
        };
        out.push_str(&text);
        rest = &rest[token.len()..];
    }
    out
}

/// Apply -ag (RUSTAR_AG) to an archive path being created: the date
/// string is appended to the stem (before the extension), prepended
/// with -ag+, or substituted for `*` in the name. NN picks the first
/// unused archive number. No -ag = path unchanged.
pub fn ag_archive_path(path: &Path) -> PathBuf {
    let Ok(format) = env::var("RUSTAR_AG") else {
        return path.to_path_buf();
    };
    let before = env::var("RUSTAR_AG_BEFORE").is_ok_and(|v| v == "1");
    let secs = now_unix();
    let parent = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Compound extensions keep both parts after the date string.
    let lower = file_name.to_lowercase();
    let (stem, ext) = [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"]
        .iter()
        .find(|e| lower.ends_with(**e))
        .map(|e| {
            (
                file_name[..file_name.len() - e.len()].to_string(),
                file_name[file_name.len() - e.len()..].to_string(),
            )
        })
        .unwrap_or_else(|| match file_name.rfind('.') {
            Some(i) if i > 0 => (
                file_name[..i].to_string(),
                file_name[i..].to_string(),
            ),
            _ => (file_name.clone(), String::new()),
        });
    let build = |number: u32| -> PathBuf {
        let date = expand_ag_format(&format, secs, number);
        let name = if stem.contains('*') {
            format!("{}{ext}", stem.replace('*', &date))
        } else if before {
            format!("{date}{stem}{ext}")
        } else {
            format!("{stem}{date}{ext}")
        };
        parent.join(name)
    };
    if format.contains('N') {
        for n in 1..10000 {
            let cand = build(n);
            if cand.symlink_metadata().is_err() {
                return cand;
            }
        }
    }
    build(1)
}

/// Stored name for -ep2/-ep3: full disk path with `/` separators.
/// -ep2 drops the drive/root; -ep3 keeps the drive as `C_` and a UNC
/// share as `__server/share` (RAR convention, restored by -ep3 extract).
pub fn full_path_name(disk: &Path, mode: u8) -> String {
    let abs = canonical_or_abs(disk);
    let mut s = abs.to_string_lossy().replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/") {
        s = rest.to_string();
    }
    if mode == 4 {
        if let Some(rest) = s.strip_prefix("UNC/") {
            // Canonicalized UNC \\?\UNC\server\share -> __server/share
            return format!("__{rest}");
        }
        if let Some(rest) = s.strip_prefix("//") {
            // UNC \\server\share\... -> __server/share/...
            return format!("__{}", rest.trim_start_matches('/'));
        }
        let bytes = s.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            return format!("{}_/{}", bytes[0] as char, s[2..].trim_start_matches('/'));
        }
        return s.trim_start_matches('/').to_string();
    }
    // -ep2: drop drive letter and leading separator.
    if let Some(rest) = s.strip_prefix("UNC/") {
        return rest.to_string();
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        s = s[2..].to_string();
    }
    s.trim_start_matches('/').to_string()
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum OverwriteMode {
    Overwrite,
    Skip,
    Rename,
    Ask,
}

pub fn overwrite_mode() -> OverwriteMode {
    match env::var("RUSTAR_OVERWRITE").as_deref() {
        Ok("skip") => OverwriteMode::Skip,
        Ok("rename") => OverwriteMode::Rename,
        Ok("ask") => OverwriteMode::Ask,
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

/// Archive formats offered by both Add dialogs: label, file
/// extension (compound for compressed TAR), persisted
/// `default_format` value. One table so Win32 and egui agree.
pub const ADD_FORMATS: [(&str, &str, &str); 8] = [
    ("RAR", "rar", "RAR"),
    ("ZIP", "zip", "ZIP"),
    ("7z", "7z", "7z"),
    ("TAR", "tar", "TAR"),
    ("TAR.GZ", "tar.gz", "TAR.GZ"),
    ("TAR.BZ2", "tar.bz2", "TAR.BZ2"),
    ("TAR.XZ", "tar.xz", "TAR.XZ"),
    ("TAR.ZST", "tar.zst", "TAR.ZST"),
];
pub const ADD_FORMAT_LABELS: [&str; 8] =
    ["RAR", "ZIP", "7z", "TAR", "TAR.GZ", "TAR.BZ2", "TAR.XZ", "TAR.ZST"];

/// Index into ADD_FORMATS for a persisted default_format value;
/// unknown/unset is RAR, the original default.
pub fn add_format_index(setting: &str) -> usize {
    let s = setting.trim().trim_start_matches('.').to_ascii_uppercase();
    ADD_FORMATS
        .iter()
        .position(|(_, ext, value)| {
            s == *value || s == ext.to_ascii_uppercase()
        })
        .unwrap_or(0)
}

/// Index into ADD_FORMATS matching an archive name's extension,
/// compound TAR extensions first.
pub fn add_format_index_for_name(name: &str) -> Option<usize> {
    let lower = name.trim().trim_matches('"').to_ascii_lowercase();
    ADD_FORMATS
        .iter()
        .enumerate()
        .rev()
        .find(|(_, (_, ext, _))| lower.ends_with(&format!(".{ext}")))
        .map(|(i, _)| i)
}

/// Replace a known archive extension with the chosen format's,
/// append when the name has none (or an unknown one).
pub fn with_add_format_extension(name: &str, format: usize) -> String {
    let ext = ADD_FORMATS[format.min(ADD_FORMATS.len() - 1)].1;
    let lower = name.to_ascii_lowercase();
    for (_, known, _) in ADD_FORMATS.iter().rev() {
        if lower.ends_with(&format!(".{known}")) {
            return format!("{}.{ext}", &name[..name.len() - known.len() - 1]);
        }
    }
    format!("{name}.{ext}")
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
    /// Named profile applied by default in the Add dialog (empty = none).
    pub default_profile: String,
    /// Default archive format name (RAR/ZIP/7z/TAR/...), empty = RAR.
    pub default_format: String,
    /// Dictionary size bytes, 0 = format default (32 MiB).
    pub dictionary: u64,
    /// Worker threads, 0 = CPU cores capped at 8.
    pub threads: usize,
    /// Add-dialog update mode: 0 replace, 1 update, 2 freshen, 3 synchronize.
    pub update_mode: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            level: 5,
            overwrite: true,
            has_password: false,
            scan_cmd: String::new(),
            method: String::new(),
            solid: false,
            overwrite_mode: "overwrite".into(),
            default_profile: String::new(),
            default_format: String::new(),
            dictionary: 0,
            threads: 0,
            update_mode: 0,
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

static SETTINGS_CACHE: std::sync::Mutex<Option<Settings>> = std::sync::Mutex::new(None);

pub fn load_settings() -> Settings {
    // Cached: per-file callers re-read the config file thousands
    // of times. save_settings clears the cache.
    if let Ok(cache) = SETTINGS_CACHE.lock() {
        if let Some(s) = &*cache {
            return s.clone();
        }
    }
    // -cfg-: ignore the configuration file for this operation.
    let s = if env::var("RUSTAR_CFG_OFF").is_ok_and(|v| v == "1") {
        Settings::default()
    } else {
        load_settings_from(&config_path())
    };
    if let Ok(mut cache) = SETTINGS_CACHE.lock() {
        *cache = Some(s.clone());
    }
    s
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
            "default_profile" => s.default_profile = value.to_string(),
            "default_format" => s.default_format = value.to_string(),
            "dictionary" => s.dictionary = value.parse().unwrap_or(0),
            "threads" => s.threads = value.parse::<usize>().unwrap_or(0).min(64),
            "update_mode" => s.update_mode = value.parse::<usize>().unwrap_or(0).min(3),
            _ => {}
        }
    }
    s
}

pub fn save_settings(s: &Settings) -> io::Result<()> {
    if let Ok(mut cache) = SETTINGS_CACHE.lock() {
        *cache = None;
    }
    save_settings_to(s, &config_path())
}

pub fn save_settings_to(s: &Settings, path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let text = format!(
        "# RustRAR settings\nlevel = {}\noverwrite = {}\nhas_password = {}\nscan_cmd = {}\nmethod = {}\nsolid = {}\noverwrite_mode = {}\ndefault_profile = {}\ndefault_format = {}\ndictionary = {}\nthreads = {}\nupdate_mode = {}\n",
        s.level.clamp(0, 9),
        s.overwrite,
        s.has_password,
        s.scan_cmd,
        s.method,
        s.solid,
        s.overwrite_mode,
        s.default_profile,
        s.default_format,
        s.dictionary,
        s.threads.min(64),
        s.update_mode.min(3)
    );
    // Atomic rename over a 0600 sibling temp: never writes through a
    // planted symlink at the config path, and the settings (scan_cmd
    // included) are not world-readable. The password itself is never
    // persisted, only has_password.
    atomic_write(path, text.as_bytes())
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

fn profile_order_path() -> PathBuf {
    profiles_dir().join("order.txt")
}

fn save_profile_order(names: &[String]) -> io::Result<()> {
    fs::create_dir_all(profiles_dir())?;
    atomic_write(&profile_order_path(), names.join("\n").as_bytes())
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
    // Organized order (profile move / GUI Organize) wins; profiles
    // not in the order file append alphabetically.
    if let Ok(text) = fs::read_to_string(profile_order_path()) {
        let mut ordered: Vec<String> = Vec::new();
        for line in text.lines() {
            let n = line.trim().to_string();
            if names.contains(&n) && !ordered.contains(&n) {
                ordered.push(n);
            }
        }
        for n in names {
            if !ordered.contains(&n) {
                ordered.push(n);
            }
        }
        return ordered;
    }
    names
}

/// Move a profile in the organized order. delta -1 = up, +1 = down.
pub fn profile_move(name: &str, delta: i32) -> io::Result<()> {
    let mut names = list_profiles();
    let Some(i) = names.iter().position(|n| n == name) else {
        return Err(bad(&format!("no such profile {name:?}")));
    };
    let j = i as i32 + delta;
    if j < 0 || j as usize >= names.len() {
        return Ok(());
    }
    names.swap(i, j as usize);
    save_profile_order(&names)
}

pub fn profile_rename(old: &str, new: &str) -> io::Result<()> {
    let src = profile_path(old)?;
    let dst = profile_path(new)?;
    if !src.is_file() {
        return Err(bad(&format!("no such profile {old:?}")));
    }
    if dst.exists() {
        return Err(bad(&format!("profile {new:?} already exists")));
    }
    fs::rename(&src, &dst)?;
    let names: Vec<String> = list_profiles()
        .into_iter()
        .map(|n| if n == old { new.to_string() } else { n })
        .collect();
    save_profile_order(&names)?;
    let mut s = load_settings();
    if s.default_profile == old {
        s.default_profile = new.to_string();
        save_settings(&s)?;
    }
    println!("profile {old:?} renamed to {new:?}");
    Ok(())
}

/// Mark (or clear, with "") the default profile applied in Add.
pub fn profile_set_default(name: &str) -> io::Result<()> {
    if !name.is_empty() && !profile_path(name)?.is_file() {
        return Err(bad(&format!("no such profile {name:?}")));
    }
    let mut s = load_settings();
    s.default_profile = name.to_string();
    save_settings(&s)?;
    println!("default profile: {}", if name.is_empty() { "(none)" } else { name });
    Ok(())
}

fn config_dir() -> PathBuf {
    config_path()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// GUI extra files folded into a full profile snapshot.
const PROFILE_EXTRAS: [(&str, &str); 2] = [
    ("extra_win32", "win32-extra.txt"),
    ("extra_gui", "gui-extra.txt"),
];

/// Overlay switches already parsed into env (e.g. `-m5 -s profile
/// save x`) onto a settings snapshot. Without this the snapshot
/// silently kept file defaults (level 5 = -m3, solid=false).
fn overlay_env_switches(s: &mut Settings) {
    if let Ok(v) = env::var("RUSTAR_LEVEL") {
        if let Ok(n) = v.parse::<i64>() {
            s.level = n.clamp(0, 9);
        }
    }
    if let Ok(v) = env::var("RUSTAR_SOLID") {
        s.solid = v == "1";
    }
    if let Ok(v) = env::var("RUSTAR_METHOD") {
        if !v.is_empty() {
            s.method = v;
        }
    }
    if let Ok(v) = env::var("RUSTAR_OVERWRITE") {
        if !v.is_empty() {
            s.overwrite_mode = v;
        }
    }
    if let Ok(v) = env::var("RUSTAR_DICT") {
        if let Ok(n) = v.parse::<u64>() {
            s.dictionary = n;
        }
    }
    if let Ok(v) = env::var("RUSTAR_THREADS") {
        if let Ok(n) = v.parse::<usize>() {
            s.threads = n.min(64);
        }
    }
}

/// Parse trailing switches on `profile save <name> -m5 -s ...`.
/// The profile command is literal-operand, so the main switch
/// parser never sees these; dropping them silently saved defaults.
fn profile_save_switches(s: &mut Settings, args: &[String]) -> io::Result<()> {
    for a in args {
        match a.as_str() {
            "-s" | "--solid" => s.solid = true,
            "-s-" | "--no-solid" => s.solid = false,
            "-o+" => s.overwrite_mode = "overwrite".into(),
            "-o-" => s.overwrite_mode = "skip".into(),
            "-or" => s.overwrite_mode = "rename".into(),
            _ if a.starts_with("-m") && a.len() == 3 => {
                s.level = match &a[2..] {
                    "0" => 0, "1" => 1, "2" => 3, "3" => 5, "4" => 7, "5" => 9,
                    _ => return Err(bad(&format!("bad compression level {a} (use -m0..-m5)"))),
                };
            }
            _ if a.starts_with("-md") && a.len() > 3 => {
                s.dictionary = parse_dict_size(&a[3..])?;
            }
            _ if a.starts_with("-mt") && a.len() > 3 => {
                s.threads = a[3..].parse::<usize>()
                    .map_err(|_| bad("-mt needs a number, e.g. -mt4"))?.min(64);
            }
            _ if a.starts_with("--method=") => {
                s.method = a["--method=".len()..].to_string();
            }
            _ => return Err(bad(&format!(
                "unsupported profile save switch {a} (use -m0..-m5, -s/-s-, -md<size>, -mt<n>, --method=<name>, -o+/-o-/-or)"
            ))),
        }
    }
    Ok(())
}

pub fn profile_save(name: &str) -> io::Result<()> {
    profile_save_args(name, &[])
}

pub fn profile_save_args(name: &str, switches: &[String]) -> io::Result<()> {
    let path = profile_path(name)?;
    let mut snapshot = load_settings();
    overlay_env_switches(&mut snapshot);
    profile_save_switches(&mut snapshot, switches)?;
    save_settings_to(&snapshot, &path)?;
    // Full snapshot: append both GUI extra files (default format,
    // dictionary text, dialog options, ...) as prefixed lines.
    let mut text = fs::read_to_string(&path).unwrap_or_default();
    for (prefix, file) in PROFILE_EXTRAS {
        if let Ok(extra) = fs::read_to_string(config_dir().join(file)) {
            for line in extra.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    let k = k.trim();
                    if !k.is_empty()
                        && k.chars().all(|c| c.is_alphanumeric() || c == '_')
                    {
                        text.push_str(&format!("{prefix}.{k} = {}\n", v.trim()));
                    }
                }
            }
        }
    }
    atomic_write(&path, text.as_bytes())?;
    println!("profile {name:?} saved ({})", path.display());
    Ok(())
}

/// Apply a profile's settings to the process env (no persistence).
pub fn apply_profile_env(s: &Settings) {
    env::set_var("RUSTAR_LEVEL", s.level.to_string());
    env::set_var("RUSTAR_METHOD", &s.method);
    env::set_var("RUSTAR_SOLID", if s.solid { "1" } else { "0" });
    env::set_var("RUSTAR_OVERWRITE", &s.overwrite_mode);
    if s.dictionary > 0 {
        env::set_var("RUSTAR_DICTIONARY", s.dictionary.to_string());
    }
    if s.threads > 0 {
        env::set_var("RUSTAR_THREADS", s.threads.to_string());
    }
    // default_format is a GUI/Add-dialog choice, not RUSTAR_AF:
    // -af means recreate in that format, which would break update.
}

pub fn profile_use(name: &str) -> io::Result<Settings> {
    profile_apply(name, true)
}

/// Apply a profile. persist=true (GUI/CLI use) writes core settings
/// and GUI extras back; persist=false (-cp<name>) only sets env for
/// this operation and leaves the saved configuration untouched.
pub fn profile_apply(name: &str, persist: bool) -> io::Result<Settings> {
    let path = profile_path(name)?;
    if !path.is_file() {
        return Err(bad(&format!("no such profile {name:?} (see: profile list)")));
    }
    let mut s = load_settings_from(&path);
    // Keep the current default-profile choice unless the snapshot
    // itself names one.
    if s.default_profile.is_empty() {
        s.default_profile = load_settings().default_profile;
    }
    if persist {
        save_settings(&s)?;
        // Restore GUI extras captured in the snapshot.
        if let Ok(text) = fs::read_to_string(&path) {
            for (prefix, file) in PROFILE_EXTRAS {
                let mut lines: Vec<String> = Vec::new();
                for line in text.lines() {
                    if let Some(rest) = line.trim().strip_prefix(&format!("{prefix}.")) {
                        if let Some((k, v)) = rest.split_once('=') {
                            lines.push(format!("{}={}", k.trim(), v.trim()));
                        }
                    }
                }
                if !lines.is_empty() {
                    let _ = atomic_write(
                        &config_dir().join(file),
                        lines.join("\n").as_bytes(),
                    );
                }
            }
        }
    }
    apply_profile_env(&s);
    println!(
        "profile {name:?} active: level={} method={} solid={} overwrite_mode={} format={} update_mode={}",
        s.level,
        if s.method.is_empty() { "default" } else { &s.method },
        s.solid,
        s.overwrite_mode,
        if s.default_format.is_empty() { "RAR" } else { &s.default_format },
        s.update_mode
    );
    Ok(s)
}

pub fn profile_delete(name: &str) -> io::Result<()> {
    let path = profile_path(name)?;
    if !path.is_file() {
        return Err(bad(&format!("no such profile {name:?}")));
    }
    fs::remove_file(&path)?;
    let names: Vec<String> = list_profiles().into_iter().filter(|n| n != name).collect();
    let _ = save_profile_order(&names);
    let mut s = load_settings();
    if s.default_profile == name {
        s.default_profile.clear();
        let _ = save_settings(&s);
    }
    println!("profile {name:?} deleted");
    Ok(())
}

fn profile_cmd(args: &[String]) -> io::Result<()> {
    match args.get(1).map(|s| s.as_str()) {
        Some("save") => profile_save_args(req(args, 2)?, &args[3.min(args.len())..]),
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
        Some("rename") => profile_rename(req(args, 2)?, req(args, 3)?),
        Some("default") => profile_set_default(args.get(2).map(|s| s.as_str()).unwrap_or("")),
        Some("up") => profile_move(req(args, 2)?, -1),
        Some("down") => profile_move(req(args, 2)?, 1),
        Some(other) => Err(bad(&format!(
            "unknown profile action {other} (save|list|use|delete|rename|default|up|down)"
        ))),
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
    let configured = load_settings().threads;
    if configured > 0 {
        return configured.clamp(1, 64);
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

/// Archive stem stripping compound extensions (a.tar.gz -> a,
/// a.part1.rar -> a) for Extract-to-<stem> / Add-to-<name>.
pub fn shell_stem(p: &Path) -> String {
    let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let lower = name.to_lowercase();
    for suf in [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tzst"] {
        if lower.ends_with(suf) { return name[..name.len() - suf.len()].to_string(); }
    }
    if let Some(i) = lower.find(".part") {
        if lower[i..].ends_with(".rar") { return name[..i].to_string(); }
    }
    p.file_stem().unwrap_or_default().to_string_lossy().into_owned()
}
pub fn unique_out(mut out: PathBuf) -> PathBuf {
    if !out.exists() { return out; }
    let stem = out.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let ext = out.extension().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
    for n in 1..1000 {
        out.set_file_name(if ext.is_empty() { format!("{stem} ({n})") } else { format!("{stem} ({n}).{ext}") });
        if !out.exists() { return out; }
    }
    out
}

fn run(raw_args: &[String]) -> io::Result<()> {
    reset_cancel();
    scrub_env_password();
    // rar.ini switches= / RARINISWITCHES defaults (unless -cfg-).
    let mut with_defaults: Vec<String> = Vec::new();
    if !raw_args.iter().any(|a| a == "-cfg-") {
        if let Ok(s) = env::var("RARINISWITCHES") {
            with_defaults.extend(s.split_whitespace().map(str::to_string));
        }
        for ini in ["rar.ini", "rustrar.ini"] {
            if let Ok(text) = fs::read_to_string(ini) {
                for line in text.lines() {
                    if let Some(v) = line.trim().strip_prefix("switches=") {
                        with_defaults.extend(v.split_whitespace().map(str::to_string));
                    }
                }
            }
        }
    }
    with_defaults.extend(raw_args.iter().cloned());
    let raw_args: &[String] = &with_defaults;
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
        if switches_done {
            owned.push(a.clone());
            continue;
        }
        if owned.len() >= 2 {
            // Switches may also appear after the archive (RAR style:
            // `a archive.zip -r files`, `x archive.zip -o- dest`).
            // Commands whose operands are literal entry names / text
            // keep everything literal; use '-' to stop switch scanning
            // for input files whose names look like switches.
            let literal_cmd = matches!(
                owned[0].as_str(),
                "c" | "comment" | "rn" | "rename" | "d" | "delete" | "cat" | "p" | "find"
                    | "i" | "config" | "profile" | "cw"
            );
            let is_switch = matches!(
                a.as_str(),
                "-p" | "-f" | "--force" | "--method" | "--threads" | "--open" | "--solid"
                    | "--no-solid" | "-v" | "--volume" | "-r" | "-R" | "-r+" | "-r-" | "-y"
                    | "-kb" | "-k" | "-t" | "-u" | "-s" | "-s-" | "-ep" | "-ep0" | "-ep1"
                    | "-ep2" | "-ep3" | "-o" | "-o+" | "-o-" | "-or" | "-ed" | "-tl"
                    | "-df" | "-dr" | "-dw" | "-cl" | "-cu" | "-tk" | "-cfg-" | "-inul" | "-c-" | "-so"
                    | "-ol" | "-ola" | "-ol-" | "-oh" | "-os" | "-ow" | "-ad" | "-ver" | "-en" | "-vp" | "-vn" | "-isnd" | "-ac" | "-ao" | "-dh" | "-oc" | "-mes"
            ) || ["--method=", "--threads=", "--volume=", "-mt", "-md", "-ms", "-rr", "-rv", "-sfx", "-z", "-hp", "-s=", "-ag", "-x", "-n", "-ap", "-sl", "-sm", "-ta", "-tb", "-tn", "-to", "-ts", "-id", "-ilog", "-ieml", "-ierr", "-ri", "-w", "-si", "-op", "-sc", "-se", "-ai", "-as", "-ds", "-oi", "-pm", "-ad", "-ed", "-tk", "-ep4", "-ht", "-lim", "-log", "-mc", "-me", "-om", "-af", "-cp", "-ma", "-qo", "-r0", "-sv", "-da", "-oni", "-vd", "-am", "-e", "--sfx-"]
                .iter()
                .any(|p| a.starts_with(p))
                || (a.starts_with("-ver") && a.len() > 4 && a[4..].chars().all(|c| c.is_ascii_digit()))
                || (a.starts_with("-v") && a.len() > 2 && a[2..].chars().next().is_some_and(|c| c.is_ascii_digit()))
                || (a.starts_with("-m") && a.len() == 3 && a[2..].chars().all(|c| c.is_ascii_digit()))
                || (a.starts_with("-p") && a.len() > 2);
            // After the archive, a password-shaped token that is an
            // existing file (`a arc.zip -psecret normal`) is that
            // file, archived like any other input; it must never be
            // silently swallowed as a password and omitted. Before
            // the archive `-psecret` stays a password switch even
            // when such a file exists.
            let password_file = (a.starts_with("-p") || a.starts_with("-hp"))
                && a.len() > 2
                && Path::new(a).is_file();
            if literal_cmd || !is_switch || password_file {
                owned.push(a.clone());
                continue;
            }
        }
        if a == "-p" {
            // Bare -p prompts / reads stdin, never consumes archive.
            env::set_var("RUSTAR_HP", "0");
            set_password(Some(prompt_password()?));
        } else if a == "-f" {
            // -f is freshen (existing files only, archive copy must
            // be newer), not force: it was aliased to --force, so
            // `x -f` overwrote even newer destination files.
            env::set_var("RUSTAR_FRESHEN", "1");
        } else if a == "--force" {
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
        } else if a == "-v" {
            // Bare -v: autodetect / list all volumes.
            env::set_var("RUSTAR_VOLUME_AUTO", "1");
        } else if a == "--volume" {
            // Invented long form keeps its original byte semantics
            // (parse_size: no unit = bytes, binary suffixes); only
            // the original's -v<size> uses thousands/decimals.
            // Switching --volume to -v units silently made every
            // scripted --volume 100 a single 100 KB volume.
            match it.next() {
                Some(v) => env::set_var("RUSTAR_VOLUME", parse_size(v)?.to_string()),
                None => return Err(bad("--volume needs a size")),
            }
        } else if let Some(v) = a.strip_prefix("--volume=") {
            env::set_var("RUSTAR_VOLUME", parse_size(v)?.to_string());
        } else if a.starts_with("-v") && a.len() > 2 && a[2..].chars().next().is_some_and(|c| c.is_ascii_digit()) {
            // Multiple -v: per-volume sizes list.
            let prev = env::var("RUSTAR_VOLUME_LIST").unwrap_or_default();
            let sz = parse_volume_size(&a[2..])?;
            env::set_var("RUSTAR_VOLUME_LIST", if prev.is_empty() { sz.to_string() } else { format!("{prev},{sz}") });
            env::set_var("RUSTAR_VOLUME", sz.to_string());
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
        } else if a == "-ai" {
            env::set_var("RUSTAR_AI", "1");
        } else if a == "-as" {
            env::set_var("RUSTAR_AS", "1");
        } else if a == "-ds" {
            env::set_var("RUSTAR_DS", "1");
        } else if let Some(n) = a
            .strip_prefix("-ver")
            .filter(|n| n.chars().all(|c| c.is_ascii_digit()))
        {
            // -ver[n]: keep previous file versions. Bare = unlimited.
            if n.is_empty() {
                env::set_var("RUSTAR_VER", "0");
            } else {
                let cap: u32 = n
                    .parse()
                    .map_err(|_| bad("-ver needs a version count, e.g. -ver3"))?;
                if cap == 0 || cap > 9999 {
                    return Err(bad("-ver version count must be 1-9999"));
                }
                env::set_var("RUSTAR_VER", cap.to_string());
            }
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
            // -rr[N]: add recovery record, N percent (default 5,
            // 0 removes, cap 1000).
            env::set_var("RUSTAR_RR", rr_percent(pct)?.to_string());
        } else if let Some(n) = a.strip_prefix("-rv") {
            // -rv[N|N%|Np]: recovery volumes (.rev) after archiving,
            // bare = 10% of the volume set. Percent resolves once
            // the set exists, so store the spec; validate shape now.
            let spec = if n.is_empty() {
                "10%".to_string()
            } else if let Some(p) = n.strip_suffix('p') {
                format!("{p}%")
            } else {
                n.to_string()
            };
            rv_count(&spec, 1)?;
            env::set_var("RUSTAR_RV", spec);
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
        } else if a == "-c-" {
            env::set_var("RUSTAR_C_OFF", "1");
        } else if a == "-so" {
            env::set_var("RUSTAR_SO", "1");
        } else if let Some(name) = a.strip_prefix("-si") {
            // -si[name]: archive stdin as one entry (default "stdin").
            if env::var("RUSTAR_SI").is_ok() {
                return Err(bad("-si can be used only once"));
            }
            env::set_var("RUSTAR_SI", validate_si_name(name)?);
        } else if let Some(spec) = a.strip_prefix("-sc") {
            // -sc<charset>[objects]: U=UTF-16, F=UTF-8, A=ANSI
            // (CP1256); objects g=log, l=list, c=comment.
            apply_sc_switch(spec)?;
        } else if a == "-s" {
            env::set_var("RUSTAR_SOLID", "1");
            env::remove_var("RUSTAR_SOLID_PAR");
        } else if let Some(par) = a.strip_prefix("-s=") {
            // -s=<par>: solid grouping. e = one solid block per file
            // extension, d = dependent/continuous (single block),
            // <N> = reset the solid block after every N files.
            let ok = par == "e"
                || par == "d"
                || par
                    .parse::<usize>()
                    .is_ok_and(|n| (1..=100_000).contains(&n));
            if !ok {
                return Err(bad(&format!(
                    "bad solid parameter {a} (use -s, -s=e, -s=d or -s=<files per block>)"
                )));
            }
            env::set_var("RUSTAR_SOLID", "1");
            env::set_var("RUSTAR_SOLID_PAR", par);
        } else if a == "-s-" {
            env::set_var("RUSTAR_SOLID", "0");
            env::remove_var("RUSTAR_SOLID_PAR");
        } else if let Some(pw) = a.strip_prefix("-hp") {
            // Bare -hp must NOT consume the next operand (the archive);
            // the password then comes from RUSTAR_PASSWORD.
            env::set_var("RUSTAR_HP", "1");
            if pw.is_empty() {
                set_password(Some(prompt_password()?));
            } else {
                set_password(Some(pw.to_string()));
            }
        } else if a == "-mes" {
            // Before -m<level>: skip encrypted entries on extract.
            env::set_var("RUSTAR_MES", "1");
        } else if let Some(list) = a.strip_prefix("-ms") {
            // Bare -ms = default store set.
            let list = if list.is_empty() { "*.jpg;*.jpeg;*.png;*.gif;*.mp3;*.mp4;*.zip;*.rar;*.7z" } else { list };
            env::set_var("RUSTAR_MS", list);
        } else if let Some(size) = a.strip_prefix("-mdx") {
            if size.is_empty() { return Err(bad("-mdx needs a size, e.g. -mdx1g")); }
            env::set_var("RUSTAR_DICT_X", parse_dict_size(size)?.to_string());
        } else if let Some(size) = a.strip_prefix("-md") {
            if size.is_empty() {
                return Err(bad("-md needs a size, e.g. -md32m"));
            }
            let bytes = parse_dict_size(size)?;
            if !(64 * 1024..=64u64*1024*1024*1024).contains(&bytes) {
                return Err(bad("-md dictionary must be 64k..64g"));
            }
            env::set_var("RUSTAR_DICT", bytes.to_string());
        } else if a.starts_with("-m") {
            // RAR -m0..-m5 -> level 0,1,3,5,7,9; anything else is an error.
            let rest = &a[2..];
            let lvl = match rest {
                "0" => 0, "1" => 1, "2" => 3, "3" => 5, "4" => 7, "5" => 9,
                _ => return Err(bad(&format!("bad compression level {a} (use -m0..-m5)"))),
            };
            env::set_var("RUSTAR_LEVEL", lvl.to_string());
        } else if a == "-ag" || a.starts_with("-ag+") || a.starts_with("-ag") && a.len() > 3 {
            // -ag[format]: generate archive name from date/time.
            // -ag+<format> puts the date before the archive name.
            let rest = &a[3..];
            let (before, format) = match rest.strip_prefix('+') {
                Some(f) => (true, f),
                None => (false, rest),
            };
            env::set_var("RUSTAR_AG", format);
            env::set_var("RUSTAR_AG_BEFORE", if before { "1" } else { "0" });
        } else if a == "-ep" {
            env::set_var("RUSTAR_EP", "1");
        } else if a == "-ep0" {
            env::set_var("RUSTAR_EP", "0");
        } else if a == "-ep1" {
            env::set_var("RUSTAR_EP", "2");
        } else if a == "-ep2" {
            env::set_var("RUSTAR_EP", "3");
        } else if a == "-ep3" {
            env::set_var("RUSTAR_EP", "4");
        } else if a == "-oi" || a.starts_with("-oi") {
            // -oi[0-4][:<minsize>] identical files as references.
            // -oi- disables. Unix mode restore moved to -ow.
            let rest = &a[3..];
            if rest == "-" { env::remove_var("RUSTAR_OI_MODE"); }
            else {
                let (mode, min) = match rest.split_once(':') {
                    Some((m, s)) => (m, Some(s)),
                    None => (rest, None),
                };
                if !(mode.is_empty() || matches!(mode, "0"|"1"|"2"|"3"|"4")) {
                    return Err(bad("-oi mode must be 0-4, e.g. -oi1:1024"));
                }
                env::set_var("RUSTAR_OI_MODE", if mode.is_empty() { "1" } else { mode });
                if let Some(s) = min { env::set_var("RUSTAR_OI_MIN", parse_size(s)?.to_string()); }
            }
        } else if a == "-ibck" {
        } else if a == "-ierr" {
            env::set_var("RUSTAR_IERR_STDERR", "1");
        } else if a == "-se" {
            // Solid groups by extension.
            env::set_var("RUSTAR_SOLID", "1");
            env::set_var("RUSTAR_SOLID_PAR", "e");
        } else if a.starts_with("-se") && a.len() > 3 {
            return Err(bad("-se is solid-by-extension; extension filter is -n*.<ext>"));
        } else if a == "-ieml" || a.starts_with("-ieml") {
            let addr = a[5..].trim_start_matches('=').to_string();
            env::set_var("RUSTAR_IEML", addr);
        } else if a == "-oc" {
            env::set_var("RUSTAR_OC", "1");
        } else if a == "-dh" {
            env::set_var("RUSTAR_DH", "1");
        } else if a == "-ac" {
            env::set_var("RUSTAR_AC", "1");
        } else if a == "-ao" {
            env::set_var("RUSTAR_AO", "1");
        } else if a == "-isnd" {
            env::set_var("RUSTAR_ISND", "1");
        } else if a == "-isnd-" {
            env::remove_var("RUSTAR_ISND");
        } else if a == "-vn" {
            env::set_var("RUSTAR_VN", "1");
        } else if a == "-vp" {
            env::set_var("RUSTAR_VP", "1");
        } else if a == "-en" {
            env::set_var("RUSTAR_EN", "1");
        } else if a == "-ed" {
            env::set_var("RUSTAR_ED", "1");
        } else if a == "-ed1" {
            env::set_var("RUSTAR_ED", "empty");
        } else if a == "-tl" {
            env::set_var("RUSTAR_TL", "1");
        } else if let Some(rest) = a.strip_prefix("-ts") {
            // -ts[m,c,a][+,-,1] / -tsp: accumulate across switches.
            let mut cfg = ts_config();
            apply_ts_switch(&mut cfg, rest)?;
            store_ts_config(&cfg);
        } else if a == "-df" {
            env::set_var("RUSTAR_DF", "1");
        } else if a == "-dr" {
            // -dr: delete to Recycle Bin after archiving (implies
            // deletion like -df; also modifies the m command).
            // Last of -dr/-dw wins.
            env::set_var("RUSTAR_DELETE_MODE", "recycle");
        } else if a == "-dw" {
            // -dw: wipe file data before deleting after archiving.
            env::set_var("RUSTAR_DELETE_MODE", "wipe");
        } else if a == "-cl" {
            env::set_var("RUSTAR_CASE", "lower");
        } else if a == "-cu" {
            env::set_var("RUSTAR_CASE", "upper");
        } else if a == "-tk" {
            env::set_var("RUSTAR_TK", "1");
        } else if let Some(d) = a.strip_prefix("-tk") {
            env::set_var("RUSTAR_TK_DATE", parse_rar_date(d)?.to_string());
        } else if a == "-cfg-" {
            env::set_var("RUSTAR_CFG_OFF", "1");
        } else if let Some(mask) = a.strip_prefix("-x").filter(|m| !m.is_empty()) {
            // -x<mask> exclude; -x@file reads masks, one per line.
            let masks = read_mask_list(mask, "-x")?;
            append_env_masks("RUSTAR_XCL", &masks);
        } else if let Some(mask) = a.strip_prefix("-n").filter(|m| !m.is_empty()) {
            let masks = read_mask_list(mask, "-n")?;
            append_env_masks("RUSTAR_INCL", &masks);
        } else if let Some(size) = a.strip_prefix("-sl") {
            if size.is_empty() {
                return Err(bad("-sl needs a size, e.g. -sl10k"));
            }
            env::set_var("RUSTAR_SL", parse_filter_size(size)?.to_string());
        } else if let Some(size) = a.strip_prefix("-sm") {
            if size.is_empty() {
                return Err(bad("-sm needs a size, e.g. -sm10k"));
            }
            env::set_var("RUSTAR_SM", parse_filter_size(size)?.to_string());
        } else if let Some(date) = a.strip_prefix("-ta") {
            let (sel, date) = split_time_selector(date);
            env::set_var("RUSTAR_TIME_SEL", sel);
            if date.is_empty() { return Err(bad("-ta needs a date, e.g. -ta20260101")); }
            env::set_var("RUSTAR_TA", parse_rar_date(date)?.to_string());
        } else if let Some(date) = a.strip_prefix("-tb") {
            let (sel, date) = split_time_selector(date);
            env::set_var("RUSTAR_TIME_SEL", sel);
            if date.is_empty() { return Err(bad("-tb needs a date, e.g. -tb20260101")); }
            env::set_var("RUSTAR_TB", parse_rar_date(date)?.to_string());
        } else if let Some(period) = a.strip_prefix("-tn") {
            let (sel, period) = split_time_selector(period);
            env::set_var("RUSTAR_TIME_SEL", sel);
            if period.is_empty() { return Err(bad("-tn needs a period, e.g. -tn10d")); }
            env::set_var("RUSTAR_TA", (now_unix() - parse_rar_period(period)?).to_string());
        } else if let Some(period) = a.strip_prefix("-to") {
            let (sel, period) = split_time_selector(period);
            env::set_var("RUSTAR_TIME_SEL", sel);
            if period.is_empty() { return Err(bad("-to needs a period, e.g. -to10d")); }
            env::set_var("RUSTAR_TB", (now_unix() - parse_rar_period(period)?).to_string());
        } else if let Some(path) = a.strip_prefix("-ap") {
            // -ap<path>: archive-internal destination path.
            let path = path.trim_matches(|c| c == '/' || c == '\\');
            if path.is_empty() {
                return Err(bad("-ap needs a path, e.g. -apbackup/2026"));
            }
            for part in path.split(['/', '\\']) {
                if part == ".." || part == "." {
                    return Err(bad("-ap path must be relative without . or .."));
                }
                check_component(part).map_err(|e| bad(&format!("bad -ap path: {e}")))?;
            }
            env::set_var("RUSTAR_AP", path.replace('\\', "/"));
        } else if a == "-inul" {
            env::set_var("RUSTAR_INUL", "1");
        } else if let Some(flags) = a.strip_prefix("-id") {
            parse_id_flags(flags)?;
            if flags.contains('c') {
                env::set_var("RUSTAR_IDC", "1");
            }
            if flags.contains('q') {
                env::set_var("RUSTAR_QUIET", "1");
            }
            if flags.contains('n') {
                env::set_var("RUSTAR_IDN", "1");
            }
            // d/p: done/percentage messages are never emitted.
        } else if let Some(file) = a.strip_prefix("-ilog") {
            let file = file.strip_prefix('=').unwrap_or(file);
            env::set_var("RUSTAR_ILOG", if file.is_empty() { "rar.log" } else { file });
        } else if let Some(spec) = a.strip_prefix("-ri") {
            if spec.is_empty() {
                return Err(bad("-ri needs a priority, e.g. -ri0 or -ri3:10"));
            }
            let (prio, sleep) = parse_priority(spec)?;
            env::set_var("RUSTAR_RI", format!("{prio}:{sleep}"));
            env::set_var("RUSTAR_RI_SLEEP", sleep.to_string());
        } else if let Some(path) = a.strip_prefix("-w") {
            // -w<path>: work directory for temporary files. Created
            // if missing; a file at that path is an error, never a
            // silent fall-back to the system temp dir.
            if path.is_empty() {
                return Err(bad("-w needs a path, e.g. -w/tmp/work"));
            }
            fs::create_dir_all(path)
                .map_err(|e| bad(&format!("-w work directory {path}: {e}")))?;
            if !Path::new(path).is_dir() {
                return Err(bad(&format!("-w work directory {path} is not a directory")));
            }
            env::set_var("RUSTAR_WORKDIR", path);
        } else if a == "-os" {
            env::set_var("RUSTAR_OS", "1");
        } else if a == "-ow" {
            env::set_var("RUSTAR_OW", "1");
        } else if a == "--sfx-silent" {
            env::set_var("RUSTAR_SFX_SILENT", "1");
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-title=") {
            env::set_var("RUSTAR_SFX_TITLE", v);
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-text=") {
            env::set_var("RUSTAR_SFX_TEXT", v.replace("\\n", "\n"));
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-path=") {
            if v.is_empty() { return Err(bad("--sfx-path needs a directory")); }
            env::set_var("RUSTAR_SFX_PATH", v);
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-setup=") {
            if v.is_empty() { return Err(bad("--sfx-setup needs a command")); }
            env::set_var("RUSTAR_SFX_SETUP", v);
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-overwrite=") {
            if !matches!(v, "ask" | "overwrite" | "skip") {
                return Err(bad("--sfx-overwrite must be ask, overwrite or skip"));
            }
            env::set_var("RUSTAR_SFX_OVERWRITE", v);
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-license-title=") {
            if v.is_empty() { return Err(bad("--sfx-license-title needs a title")); }
            env::set_var("RUSTAR_SFX_LICENSE_TITLE", v);
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-license=") {
            if v.is_empty() { return Err(bad("--sfx-license needs license text")); }
            env::set_var("RUSTAR_SFX_LICENSE", v.replace("\\n", "\n"));
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-shortcut=") {
            if parse_sfx_shortcut(v).is_none() {
                return Err(bad("--sfx-shortcut must be D|P|T|S,src[,folder,description,name,icon]"));
            }
            let prev = env::var("RUSTAR_SFX_SHORTCUTS").unwrap_or_default();
            env::set_var(
                "RUSTAR_SFX_SHORTCUTS",
                if prev.is_empty() { v.to_string() } else { format!("{prev}\n{v}") },
            );
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-icon=") {
            if v.is_empty() { return Err(bad("--sfx-icon needs an .ico file")); }
            env::set_var("RUSTAR_SFX_ICON", v);
            env::set_var("RUSTAR_SFX", "1");
        } else if a == "--sfx-tempmode" || a == "--sfx-temp-mode" {
            env::set_var("RUSTAR_SFX_TEMPMODE", "1");
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a
            .strip_prefix("--sfx-tempmode=")
            .or_else(|| a.strip_prefix("--sfx-temp-mode="))
        {
            env::set_var("RUSTAR_SFX_TEMPMODE", "1");
            if !v.is_empty() {
                match v.rsplit_once(',') {
                    Some((q, t)) if !q.trim().is_empty() && !t.trim().is_empty() => {
                        env::set_var("RUSTAR_SFX_TEMP_QUESTION", q.trim());
                        env::set_var("RUSTAR_SFX_TEMP_TITLE", t.trim());
                    }
                    _ => env::set_var("RUSTAR_SFX_TEMP_QUESTION", v),
                }
            }
            env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("--sfx-format=") {
            if !matches!(v, "zip" | "rar") {
                return Err(bad("--sfx-format must be zip or rar"));
            }
            env::set_var("RUSTAR_SFX_FORMAT", v);
            env::set_var("RUSTAR_SFX", "1");
        } else if a == "-oh" {
            env::set_var("RUSTAR_OH", "1");
        } else if a == "-iver" {
            println!("RustRAR {VERSION}");
            env::set_var("RUSTAR_IVER", "1");
            owned.push("version".into());
        } else if a == "-?" {
            owned.push("-h".into());
        } else if a == "-da" {
            env::set_var("RUSTAR_DA", "1");
        } else if let Some(p) = a.strip_prefix("-ep4") {
            if p.is_empty() { return Err(bad("-ep4 needs a path prefix")); }
            env::set_var("RUSTAR_EP4", p);
        } else if let Some(v) = a.strip_prefix("-ht") {
            if !matches!(v, "" | "b" | "c") { return Err(bad("-ht must be -htb or -htc")); }
            env::set_var("RUSTAR_HT", if v.is_empty() { "b" } else { v });
        } else if let Some(v) = a.strip_prefix("-ioff") {
            env::set_var("RUSTAR_IOFF", if v.is_empty() { "1" } else { v });
        } else if let Some(v) = a.strip_prefix("-lim") {
            if v.len() < 2 || !matches!(&v[..1], "d"|"m"|"t") { return Err(bad("-lim needs d|m|t<size>, e.g. -limm100m")); }
            env::set_var("RUSTAR_LIM", v);
        } else if let Some(v) = a.strip_prefix("-log") {
            env::set_var("RUSTAR_LOG", v.trim_start_matches('='));
        } else if let Some(v) = a.strip_prefix("-mc") {
            env::set_var("RUSTAR_MC", v);
        } else if let Some(v) = a.strip_prefix("-me") {
            env::set_var("RUSTAR_ME", v);
        } else if a == "-mlp" {
            env::set_var("RUSTAR_MLP", "1");
        } else if let Some(v) = a.strip_prefix("-om") {
            env::set_var("RUSTAR_OM", v);
        } else if a == "-oni" {
            env::set_var("RUSTAR_ONI", "1");
        } else if a == "-vd" {
            env::set_var("RUSTAR_VD", "1");
        } else if let Some(v) = a.strip_prefix("-am") {
            if !matches!(v, "" | "s" | "r") { return Err(bad("-am must be -ams or -amr")); }
            env::set_var("RUSTAR_AM", if v.is_empty() { "s" } else { v });
        } else if a == "-qo" || a == "-qo+" || a == "-qo-" || a == "-QO" {
            env::set_var("RUSTAR_QO", if a.ends_with('-') { "0" } else { "1" });
        } else if a == "-r0" {
            env::set_var("RUSTAR_RECURSE", "wildcard");
        } else if a == "-sv" || a == "-sv-" {
            env::set_var("RUSTAR_SOLID", "1");
            env::set_var("RUSTAR_SV", if a.ends_with('-') { "dependent" } else { "independent" });
        } else if a.starts_with("-s") && a.len() > 2 && a[2..].chars().all(|c| c.is_ascii_digit()) {
            env::set_var("RUSTAR_SOLID", "1");
            env::set_var("RUSTAR_SOLID_PAR", &a[2..]);
        } else if a == "-ad1" || a == "-ad2" {
            env::set_var("RUSTAR_AD", &a[3..]);
        } else if a == "-ad" {
            env::set_var("RUSTAR_AD", "1");
        } else if a == "-ol" {
            env::set_var("RUSTAR_OL", "link");
        } else if a == "-ola" {
            env::set_var("RUSTAR_OL", "abs");
        } else if a == "-ol-" {
            env::set_var("RUSTAR_OL", "skip");
        } else if let Some(path) = a.strip_prefix("-op") {
            // -op<path>: output directory for extracted files. The
            // extraction operands then are entry filters only.
            if path.is_empty() {
                return Err(bad("-op needs a path, e.g. -opdest"));
            }
            if Path::new(path).is_file() {
                return Err(bad(&format!("-op output path {path} is a file, not a directory")));
            }
            env::set_var("RUSTAR_OP", path);
        } else if let Some(v) = a.strip_prefix("-af") {
            if v.is_empty() { return Err(bad("-af needs a format, e.g. -afzip")); }
            env::set_var("RUSTAR_AF", v.to_ascii_lowercase());
        } else if let Some(v) = a.strip_prefix("-cp") {
            if v.is_empty() { return Err(bad("-cp needs a profile name")); }
            env::set_var("RUSTAR_CP", v);
            // Apply now, transiently: switches after -cp override
            // profile values, saved configuration is untouched.
            // -cfg- still wins for settings reads; an explicit -cp
            // is an explicit request, so it applies either way.
            profile_apply(v, false)?;
        } else if let Some(v) = a.strip_prefix("-ma") {
            if !matches!(v, "" | "4" | "5") { return Err(bad("-ma must be -ma4 or -ma5")); }
            env::set_var("RUSTAR_MA", if v.is_empty() { "5" } else { v });
        } else if a == "-iadm" {
            env::set_var("RUSTAR_IADM", "1"); env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("-iicon") {
            env::set_var("RUSTAR_IICON", v); env::set_var("RUSTAR_SFX", "1");
        } else if let Some(v) = a.strip_prefix("-iimg") {
            env::set_var("RUSTAR_IIMG", v); env::set_var("RUSTAR_SFX", "1");
        } else if a == "-@" || a == "-@+" {
            env::set_var("RUSTAR_LISTFILES", "1");
        } else if a == "-@-" {
            env::set_var("RUSTAR_LISTFILES", "0");
        } else if a.starts_with("-e") && a.len() > 2 && !a.starts_with("-ep") && !a.starts_with("-ed") && !a.starts_with("-en") {
            // -e[+]<attr> attribute mask D,S,H,A,R or numeric.
            env::set_var("RUSTAR_EATTR", &a[2..]);
        } else if a == "-o" {
            env::set_var("RUSTAR_OVERWRITE", "ask");
        } else if a == "-o+" {
            env::set_var("RUSTAR_OVERWRITE", "overwrite");
        } else if a == "-o-" {
            env::set_var("RUSTAR_OVERWRITE", "skip");
        } else if a == "-or" {
            env::set_var("RUSTAR_OVERWRITE", "rename");
        } else if let Some(name) = a.strip_prefix("-pm") {
            // -pm<name>: use a saved password from the password
            // manager. Master password from RUSTAR_MASTER_PASSWORD
            // or stdin; wrong master fails closed before any work.
            if name.is_empty() {
                return Err(bad("-pm needs a saved-password name, e.g. -pmwork"));
            }
            let master = master_from_env_or_stdin()?;
            let saved = vault_get(&master, name)?;
            env::set_var("RUSTAR_HP", "0");
            set_password(Some(saved));
        } else if let Some(pw) = a.strip_prefix("-p") {
            if pw.is_empty() {
                return Err(bad("-p needs a password, e.g. -p<password>"));
            }
            env::set_var("RUSTAR_HP", "0");
            set_password(Some(pw.to_string()));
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
    apply_priority();
    // Batch2: dead switches implement or clear-error, never silent.
    if let Some(e) = batch2::unsupported_switch(&|k| env::var(k).ok()) {
        return Err(bad(&e));
    }
    if let Ok(v) = env::var("RUSTAR_LIM") {
        let (kind, n) = batch2::parse_limit(&v).map_err(|e| bad(&e))?;
        match kind {
            'm' => { // memory cap: dictionary may not exceed it
                let dict: u64 = env::var("RUSTAR_DICT").ok().and_then(|s| s.parse().ok()).unwrap_or(32*1024*1024);
                if dict > n { env::set_var("RUSTAR_DICT", n.to_string()); }
                env::set_var("RUSTAR_LIM_MEM", n.to_string());
            }
            't' => env::set_var("RUSTAR_LIM_DEADLINE", (now_unix() + n as i64).to_string()),
            _ => env::set_var("RUSTAR_LIM_DISK", n.to_string()),
        }
    }
    if env::var("RUSTAR_VD").is_ok_and(|v| v=="1") && !owned.iter().any(|a| matches!(a.as_str(),"x"|"e"|"extract")) {
        return Err(bad("-vd (delete destination files before extraction) only applies when extracting (x/e)"));
    }
    if env::var("RUSTAR_AM").is_ok() && !owned.iter().any(|a| matches!(a.as_str(),"a"|"u"|"f"|"m"|"add"|"update"|"freshen")) {
        return Err(bad("-am only applies when archiving (a/u/f/m)"));
    }
    if env::var("RUSTAR_SV").is_ok() { env::set_var("RUSTAR_SOLID","1"); }
    if let Ok(v) = env::var("RUSTAR_EATTR") {
        if !v.trim_start_matches('+').chars().all(|c| "DSHARdshar0123456789".contains(c)) || v.is_empty() {
            return Err(bad("-e needs an attribute mask using D,S,H,A,R, e.g. -e+SH"));
        }
    }
    for (k, label) in [("RUSTAR_IICON","-iicon"),("RUSTAR_IIMG","-iimg")] {
        if let Ok(v) = env::var(k) {
            if v.is_empty() || !Path::new(&v).is_file() { return Err(bad(&format!("{label} file not found: {v}"))); }
            env::set_var("RUSTAR_SFX_ICON", &v);
        }
    }
    if env::var("RUSTAR_IADM").is_ok_and(|v| v=="1") { env::set_var("RUSTAR_SFX_ADMIN","1"); }
    if let Ok(log) = env::var("RUSTAR_LOG") {
        let path = if log.is_empty() { "rustrar.log".to_string() } else { log };
        let _ = fs::OpenOptions::new().create(true).append(true).open(&path)
            .and_then(|mut f| { use std::io::Write as _; writeln!(f, "rustrar {} {}", VERSION, owned.join(" ")) });
    }
    // Commands case-insensitive (original).
    if !owned.is_empty() && owned[0].len() <= 3 && !owned[0].starts_with('-') {
        owned[0] = owned[0].to_ascii_lowercase();
    }
    let args: &[String] = &owned;
    if args.is_empty() {
        // SFX: if this executable carries an appended ZIP or RAR
        // payload, running it with no arguments extracts the
        // payload (RustRAR SFX behavior) instead of opening the GUI.
        if let Ok(exe) = env::current_exe() {
            let zip_sfx = zip_offset(&exe).is_some_and(|o| o > 0);
            if zip_sfx || rar_offset(&exe).is_some_and(|o| o > 0) {
                return run_sfx_stub(&exe);
            }
        }
        return run_gui(None);
    }
    if args.len() == 1 && Path::new(&args[0]).is_file() {
        return run_gui(Some(PathBuf::from(&args[0])));
    }
    // exact-arg-count validation helper
    let exact = |n: usize| -> io::Result<()> {
        if args.len() > n + 1 {
            Err(bad(&format!("too many arguments for {}", args[0])))
        } else {
            Ok(())
        }
    };
    // -si/-so/-c- guards (before attached-parameter commands, so
    // e.g. `rr -si` cannot slip past): refuse instead of ignoring.
    if stdin_switch_active()
        && !matches!(
            args[0].as_str(),
            "a" | "add" | "u" | "update" | "f" | "freshen" | "sfx" | "s"
        )
    {
        return Err(bad("-si only applies when archiving (a/u/f/sfx)"));
    }
    if env::var("RUSTAR_SO").is_ok_and(|v| v == "1")
        && !matches!(args[0].as_str(), "x" | "extract" | "e")
    {
        return Err(bad("-so only applies when extracting (x/e)"));
    }
    if env::var("RUSTAR_C_OFF").is_ok_and(|v| v == "1")
        && !matches!(
            args[0].as_str(),
            "l" | "list" | "v" | "lb" | "vb" | "lt" | "vt" | "la" | "va" | "info" | "i"
                | "c" | "comment"
        )
    {
        return Err(bad("-c- only applies when listing or showing archive info"));
    }
    // -op/-ol guards: refuse instead of silently ignoring.
    if env::var("RUSTAR_OP").is_ok_and(|v| !v.is_empty()) {
        if env::var("RUSTAR_SO").is_ok_and(|v| v == "1") {
            return Err(bad("-op cannot be combined with -so (stdout has no output path)"));
        }
        if !matches!(args[0].as_str(), "x" | "extract" | "e") {
            return Err(bad("-op only applies when extracting (x/e)"));
        }
    }
    if ol_mode().is_some()
        && !matches!(
            args[0].as_str(),
            "a" | "add" | "m" | "mf" | "u" | "update" | "f" | "freshen" | "add-to-zip"
                | "sfx" | "s" | "x" | "extract" | "e" | "extract-here" | "extract-to"
        )
    {
        return Err(bad("-ol/-ola/-ol- only apply when archiving (a/m/u/f) or extracting (x/e)"));
    }
    if oh_active()
        && !matches!(
            args[0].as_str(),
            "a" | "add" | "m" | "mf" | "u" | "update" | "f" | "freshen" | "add-to-zip"
                | "sfx" | "s"
        )
    {
        return Err(bad(
            "-oh only applies when archiving (a/m/u/f); hard-link entries are recreated on extraction by default (-ol- skips them)",
        ));
    }
    if en_active()
        && !matches!(
            args[0].as_str(),
            "a" | "add" | "m" | "mf" | "u" | "update" | "f" | "freshen" | "add-to-zip"
        )
    {
        return Err(bad("-en only applies when archiving a RAR archive (a/m/u/f)"));
    }
    if env::var("RUSTAR_AD").is_ok_and(|v| v == "1") {
        if env::var("RUSTAR_SO").is_ok_and(|v| v == "1") {
            return Err(bad("-ad cannot be combined with -so (stdout has no destination path)"));
        }
        if !matches!(args[0].as_str(), "x" | "extract" | "e" | "extract-here" | "extract-to") {
            return Err(bad("-ad only applies when extracting (x/e)"));
        }
    }
    if ai_active()
        && !matches!(
            args[0].as_str(),
            "a" | "add" | "m" | "mf" | "u" | "update" | "f" | "freshen" | "add-to-zip"
                | "sfx" | "s" | "x" | "extract" | "e" | "extract-here" | "extract-to"
        )
    {
        return Err(bad("-ai only applies when archiving (a/m/u/f) or extracting (x/e)"));
    }
    if ver_active() {
        if env::var("RUSTAR_SO").is_ok_and(|v| v == "1") {
            return Err(bad("-ver cannot be combined with -so (stdout overwrites nothing)"));
        }
        if as_active() {
            return Err(bad(
                "-ver cannot be combined with -as (synchronize removes stale entries; versioning them would keep what -as deletes)",
            ));
        }
        if !matches!(
            args[0].as_str(),
            "a" | "add" | "m" | "mf" | "u" | "update" | "f" | "freshen" | "add-to-zip"
                | "sfx" | "s" | "x" | "extract" | "e" | "extract-here" | "extract-to"
        ) {
            return Err(bad("-ver only applies when archiving (a/m/u/f) or extracting (x/e)"));
        }
    }
    if ts_config().specified {
        if env::var("RUSTAR_SO").is_ok_and(|v| v == "1") {
            return Err(bad("-ts cannot be combined with -so (stdout has no file times)"));
        }
        if !matches!(
            args[0].as_str(),
            "a" | "add" | "m" | "mf" | "u" | "update" | "f" | "freshen" | "add-to-zip"
                | "sfx" | "s" | "x" | "extract" | "e" | "extract-here" | "extract-to"
        ) {
            return Err(bad("-ts only applies when archiving (a/m/u/f) or extracting (x/e)"));
        }
        if ts_config().preserve_atime
            && matches!(args[0].as_str(), "x" | "extract" | "e" | "extract-here" | "extract-to")
        {
            return Err(bad("-tsp only applies when archiving (a/m/u/f)"));
        }
    }
    // Commands with attached parameters: rr[N], rv[N], i[par]=<str>,
    // s<module> (convert to SFX). Exact commands win in the match below.
    let cmd0 = args[0].as_str();
    if let Some(n) = cmd0.strip_prefix("rr").filter(|n| n.chars().all(|c| c.is_ascii_digit())) {
        exact(1)?;
        return rr_cmd(Path::new(req(args, 1)?), rr_percent(n)?);
    }
    if let Some(n) = cmd0.strip_prefix("rv").filter(|n| {
        n.strip_suffix('%').unwrap_or(n).chars().all(|c| c.is_ascii_digit())
    }) {
        exact(1)?;
        return rv_cmd_spec(Path::new(req(args, 1)?), n);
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
        // Only known SFX module names convert (and delete the source
        // archive); a typo like `save archive.zip` must never do that.
        if matches!(
            cmd0.to_ascii_lowercase().as_str(),
            "sdefault" | "szip" | "swincon" | "sdefault64" | "szip64" | "swincon64"
        ) {
            exact(1)?;
            eprintln!("note: SFX module {cmd0:?} not available; using the built-in stub");
            return convert_to_sfx(Path::new(req(args, 1)?)).map(|_| ());
        }
        return Err(bad(&format!(
            "unknown command {cmd0} (to convert an archive to SFX use: s <archive>)"
        )));
    }
    // Selection switches: -x/-n/-sl/-sm/-ta/-tb/-tn/-to also filter
    // extraction, testing and listing; -ap/-ed/-tl are archiving-only.
    // Refuse them elsewhere instead of silently ignoring a filter.
    if selection_switches_active()
        && !matches!(
            args[0].as_str(),
            "a" | "add" | "m" | "mf" | "u" | "update" | "f" | "freshen" | "add-to-zip"
                | "sfx" | "s"
        )
        && !(entry_selection_active()
            && !["RUSTAR_AP", "RUSTAR_ED", "RUSTAR_TL"]
                .iter()
                .any(|k| env::var(k).is_ok_and(|v| !v.is_empty() && v != "0"))
            && matches!(
                args[0].as_str(),
                "x" | "extract" | "e" | "t" | "test" | "l" | "list" | "v" | "lb" | "vb"
                    | "lt" | "vt" | "la" | "va"
            ))
    {
        return Err(bad(
            "-x/-n/-sl/-sm/-ta/-tb/-tn/-to apply when archiving (a/m/u/f), extracting (x/e), testing (t) or listing (l/v/lb/vb/lt/vt/la/va); -ap/-ed/-tl only when archiving",
        ));
    }
    // -df/-cl/-cu/-tk/-ms only make sense when archiving; refuse
    // them elsewhere instead of silently ignoring the switch.
    if archiving_switches_active()
        && !matches!(
            args[0].as_str(),
            "a" | "add" | "m" | "mf" | "u" | "update" | "f" | "freshen" | "add-to-zip"
                | "sfx" | "s"
        )
    {
        return Err(bad("-df/-dr/-dw/-cl/-cu/-tk/-ms/-as/-ds only apply when archiving (a/m/u/f)"));
    }
    match args[0].as_str() {
        "l" | "list" => { for a in &args[1..] { list_mode(Path::new(a), ListMode::Normal)?; } Ok(()) }
        "v" => { for a in &args[1..] { list_mode(Path::new(a), ListMode::Verbose)?; } Ok(()) }
        "lb" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::Bare) }
        "vb" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::BareAll) }
        "lt" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::Technical) }
        "vt" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::VerboseTechnical) }
        "la" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::TechnicalAll) }
        "va" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::VerboseAll) }
        "lat" | "lta" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::TechnicalAll) }
        "vat" | "vta" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::VerboseAll) }
        "lbt" | "ltb" => { exact(1)?; list_mode(Path::new(req(args, 1)?), ListMode::Bare) }
        "cv" => { exact(2)?; convert(Path::new(req(args, 1)?), Path::new(req(args, 2)?)) }
        "x" | "extract" => extract_cmd(args, true),
        "e" => extract_cmd(args, false),
        "a" | "add" => {
            if args.len() < 2 {
                return Err(bad("a needs an archive"));
            }
            env::set_var("RUSTAR_CLI_ADD", "1");
            let archive = ag_archive_path(Path::new(&args[1]));
            let default_inputs;
            let input_args: &[String] = if args.len() < 3 && !stdin_switch_active() {
                default_inputs = vec!["*.*".to_string()];
                &default_inputs
            } else { &args[2..] };
            let inputs = expand_listfiles(input_args)?;
            with_stdin_input(inputs, |inputs| {
                archive_maybe_delete(&archive, inputs, || create_archive(&archive, inputs))
            })
        }
        "m" | "mf" => {
            if args.len() < 3 {
                return Err(bad("m needs an archive and at least one file"));
            }
            move_cmd(&ag_archive_path(Path::new(&args[1])), &expand_listfiles(&args[2..])?, args[0] == "mf")
        }
        "ch" => ch_cmd(args),
        "cw" => { exact(2)?; cw_cmd(Path::new(req(args, 1)?), args.get(2).map(Path::new)) }
        "rc" => { exact(1)?; rc_cmd(Path::new(req(args, 1)?)) }
        "t" | "test" => { for a in &args[1..] { test(Path::new(a))?; } Ok(()) }
        "-h" | "--help" | "help" | "h" => { exact(0)?; usage(); Ok(()) }
        "-V" | "--version" | "version" => { exact(0)?; println!("RustRAR {VERSION}"); Ok(()) }
        "extract-here" => {
            exact(1)?;
            let p = Path::new(req(args, 1)?);
            extract(p, p.parent().map(|d| d.to_path_buf()).unwrap_or_default(), true)
        }
        "extract-to" => {
            // Batch: every archive, one process.
            let mut first_err = None;
            for a in &args[1..] {
                let p = Path::new(a);
                let stem = shell_stem(p);
                let dest = p.parent().map(|d| d.join(&stem)).unwrap_or_else(|| PathBuf::from(&stem));
                if let Err(e) = extract(p, dest, true) { first_err.get_or_insert(e); }
            }
            first_err.map_or(Ok(()), Err)
        }
        "extract-each" => {
            // Extract each archive to separate folder (same as
            // extract-to batch, named for the context item).
            let mut first_err = None;
            for a in &args[1..] {
                let p = Path::new(a);
                let stem = shell_stem(p);
                let dest = p.parent().map(|d| d.join(&stem)).unwrap_or_else(|| PathBuf::from(&stem));
                if let Err(e) = extract(p, dest, true) { first_err.get_or_insert(e); }
            }
            first_err.map_or(Ok(()), Err)
        }
        "extract-here-batch" => {
            let mut first_err = None;
            for a in &args[1..] {
                let p = Path::new(a);
                if let Err(e) = extract(p, p.parent().map(|d| d.to_path_buf()).unwrap_or_default(), true) {
                    first_err.get_or_insert(e);
                }
            }
            first_err.map_or(Ok(()), Err)
        }
        "add-to-zip" => {
            let first = Path::new(req(args, 1)?);
            let out = unique_out(first.with_extension("zip"));
            create_zip(&out, &args[1..])
        }
        "add-to-rar" => {
            let first = Path::new(req(args, 1)?);
            let stem = if first.is_dir() {
                first.file_name().unwrap_or_default().to_string_lossy().into_owned()
            } else { shell_stem(first) };
            let parent = first.parent().map(|d| d.to_path_buf()).unwrap_or_default();
            let out = unique_out(parent.join(format!("{stem}.rar")));
            create_archive(&out, &args[1..])
        }
        "add-to" => {
            // Hidden shell command: files dropped on an archive
            // icon are added to that existing archive (same
            // in-place update path as `a <existing> <files...>`).
            if args.len() < 3 {
                return Err(bad("add-to needs an archive and at least one file"));
            }
            let archive = Path::new(&args[1]);
            if !archive.is_file() {
                return Err(bad(&format!(
                    "add-to target {} does not exist",
                    archive.display()
                )));
            }
            env::set_var("RUSTAR_CLI_ADD", "1");
            create_archive(archive, &args[2..])
        }
        "compress-email" | "compress-rar-email" => {
            let first = Path::new(req(args, 1)?);
            let stem = if first.is_dir() {
                first.file_name().unwrap_or_default().to_string_lossy().into_owned()
            } else { shell_stem(first) };
            let parent = first.parent().map(|d| d.to_path_buf()).unwrap_or_default();
            let ext = if args[0].contains("rar") { "rar" } else { "zip" };
            let out = unique_out(parent.join(format!("{stem}.{ext}")));
            if ext == "rar" { create_archive(&out, &args[1..])?; } else { create_zip(&out, &args[1..])?; }
            send_archive_email(&out, "")
        }
        "gui-extract" => run_gui_action("extract", args[1..].iter().map(PathBuf::from).collect()),
        "gui-extract-here" => run_gui_action("extract-here", args[1..].iter().map(PathBuf::from).collect()),
        "gui-extract-to" => run_gui_action("extract-to", args[1..].iter().map(PathBuf::from).collect()),
        "gui-extract-each" => run_gui_action("extract-each", args[1..].iter().map(PathBuf::from).collect()),
        "gui-add" => run_gui_action("add", args[1..].iter().map(PathBuf::from).collect()),
        "gui-add-to-rar" => run_gui_action("add-to-rar", args[1..].iter().map(PathBuf::from).collect()),
        "gui-add-to-zip" => run_gui_action("add-to-zip", args[1..].iter().map(PathBuf::from).collect()),
        "gui-compress-email" => run_gui_action("compress-email", args[1..].iter().map(PathBuf::from).collect()),
        "gui-compress-rar-email" => run_gui_action("compress-rar-email", args[1..].iter().map(PathBuf::from).collect()),
        "gui-convert" => run_gui_action("convert", args[1..].iter().map(PathBuf::from).collect()),
        "gui-test" => run_gui_action("test", args[1..].iter().map(PathBuf::from).collect()),
        "bench" | "b" => { exact(0)?; bench() }
        "info" => { exact(1)?; info(Path::new(req(args, 1)?)) }
        "sfx" => {
            if args.len() < 3 && !stdin_switch_active() { return Err(bad("sfx needs an output and at least one file (or -si)")); }
            let out = Path::new(req(args, 1)?).to_path_buf();
            with_stdin_input(expand_listfiles(&args[2..])?, |inputs| sfx(&out, inputs))
        }
        "s" => {
            // s <archive>: convert archive to SFX (.exe). Legacy form
            // s <output> <files...> creates an SFX from files. With
            // -si, s <output> creates an SFX from stdin.
            if args.len() == 2 && !stdin_switch_active() {
                convert_to_sfx(Path::new(&args[1])).map(|_| ())
            } else if args.len() >= 3 || (args.len() == 2 && stdin_switch_active()) {
                let out = Path::new(req(args, 1)?).to_path_buf();
                with_stdin_input(expand_listfiles(&args[2..])?, |inputs| sfx(&out, inputs))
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
                Some(s) => rr_percent(s.trim_end_matches('%').trim_start_matches('-'))?,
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
        "rn" | "rename" => {
            if args.len() < 4 || args.len() % 2 != 0 { return Err(bad("rn needs archive and old/new pairs")); }
            for pair in args[2..].chunks(2) { rename_entry(Path::new(&args[1]), &pair[0], &pair[1])?; }
            Ok(())
        }
        "u" | "update" => {
            if args.len() < 3 && !stdin_switch_active() { return Err(bad("u needs an archive and at least one file (or -si)")); }
            if args.len() < 2 { return Err(bad("u needs an archive")); }
            let archive = ag_archive_path(Path::new(&args[1]));
            let inputs = expand_listfiles(&args[2..])?;
            with_stdin_input(inputs, |inputs| {
                archive_maybe_delete(&archive, inputs, || update_cmd(&archive, inputs, false))
            })
        }
        "f" | "freshen" => {
            if args.len() < 3 && !stdin_switch_active() { return Err(bad("f needs an archive and at least one file (or -si)")); }
            if args.len() < 2 { return Err(bad("f needs an archive")); }
            let archive = ag_archive_path(Path::new(&args[1]));
            let inputs = expand_listfiles(&args[2..])?;
            with_stdin_input(inputs, |inputs| {
                archive_maybe_delete(&archive, inputs, || update_cmd(&archive, inputs, true))
            })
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
        "cat" | "p" => {
            if args.len() < 3 { return Err(bad("p needs an archive and entry mask")); }
            for mask in &args[2..] { cat_entry(Path::new(&args[1]), mask)?; }
            Ok(())
        }
        "config" => config_cmd(args),
        "profile" => profile_cmd(args),
        "passwords" => passwords_cmd(args),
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

// ---- shared safety helpers ----

/// Byte index of an ASCII needle, ASCII-case-insensitive. Unlike
/// `to_lowercase().find(..)`, indices always match the original string,
/// so Unicode names (İ, K, ﬀ) cannot shift slices or panic.
fn ascii_ci_find(hay: &str, needle: &str) -> Option<usize> {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

fn ascii_ci_rfind(hay: &str, needle: &str) -> Option<usize> {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).rposition(|w| w.eq_ignore_ascii_case(n))
}

fn ends_with_ci(name: &str, suffix: &str) -> bool {
    name.len() >= suffix.len()
        && name.as_bytes()[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// ZIP-container extensions that are created/updated as ZIP.
fn is_zip_name(name: &str) -> bool {
    [".zip", ".jar", ".war", ".ear", ".epub", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".apk", ".cbz", ".xpi"]
        .iter()
        .any(|e| ends_with_ci(name, e))
}

fn is_tar_name(name: &str) -> bool {
    [".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tzst"]
        .iter()
        .any(|e| ends_with_ci(name, e))
}

fn unique_suffix() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}-{n}", std::process::id())
}

/// Create a brand-new file, refusing to follow a pre-planted symlink
/// or truncate an existing file (O_EXCL semantics on every platform).
fn create_new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(long_path(path))
}

/// Windows MAX_PATH bypass: verbatim `\\?\` prefix for long
/// absolute paths (manifest longPathAware alone still needs the
/// LongPathsEnabled policy, interop spaces-long-path). No-op
/// elsewhere and for short/relative/already-verbatim paths.
fn long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        // Relative paths count too: a relative walk can cross
        // MAX_PATH once cwd is prepended (interop
        // spaces-long-path create rc7), and canonicalize on the
        // over-long relative path itself already fails.
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        };
        let s = abs.to_string_lossy().replace('/', "\\");
        // 200, not 240: directory APIs fail near 248 and
        // children append components after this check.
        if s.len() > 200 && !s.starts_with(r"\\?\") {
            if let Some(rest) = s.strip_prefix(r"\\") {
                return PathBuf::from(format!(r"\\?\UNC\{rest}"));
            }
            return PathBuf::from(format!(r"\\?\{s}"));
        }
    }
    path.to_path_buf()
}

/// create_dir_all through the long-path prefix.
fn create_dir_all_long(path: &Path) -> io::Result<()> {
    fs::create_dir_all(long_path(path))
}

/// Move a file, falling back to copy+remove across volumes
/// (repack staging lives in %TEMP% on C:, archives may be on
/// another drive; plain rename fails there, interop rename rc2).
fn move_file(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::copy(src, dst)?;
            fs::remove_file(src)
        }
    }
}

/// Like create_new_file but owner-only (0600 on Unix) from the first
/// byte: temp staging holds decrypted/plaintext archive contents, so
/// it must never be world-readable even briefly under a loose umask.
fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Unique temp file beside `anchor`, created with create_new so a
/// planted symlink at a predictable name is never followed.
fn sibling_temp_file(anchor: &Path) -> io::Result<(PathBuf, File)> {
    let parent = anchor.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let base = anchor.file_name().unwrap_or_default().to_string_lossy().into_owned();
    for _ in 0..100 {
        let cand = parent.join(format!(".{base}.rustrar-tmp-{}", unique_suffix()));
        match create_private_file(&cand) {
            Ok(f) => return Ok((cand, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(bad("cannot create a unique temporary file"))
}

/// Unique temp directory, created (not create_dir_all) so a planted
/// symlink at the path is never followed.
fn unique_temp_dir(prefix: &str) -> io::Result<PathBuf> {
    for _ in 0..100 {
        let cand = work_dir().join(format!("{prefix}-{}", unique_suffix()));
        match fs::create_dir(&cand) {
            Ok(()) => {
                // Owner-only: staged plaintext (view/convert/RAR entry
                // temps) must not be readable by other local users.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&cand, fs::Permissions::from_mode(0o700));
                }
                return Ok(cand);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(bad("cannot create a unique temporary directory"))
}

fn unique_temp_file(prefix: &str, suffix: &str) -> io::Result<(PathBuf, File)> {
    for _ in 0..100 {
        let cand = work_dir().join(format!("{prefix}-{}{suffix}", unique_suffix()));
        match create_private_file(&cand) {
            Ok(f) => return Ok((cand, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(bad("cannot create a unique temporary file"))
}

/// Open an archive output for writing without following a symlink:
/// a symlink target is unlinked and replaced, a regular file is
/// truncated, a missing file is created with create_new.
fn prepare_output_file(path: &Path) -> io::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            fs::remove_file(path)?;
            create_new_file(path)
        }
        Ok(m) if m.is_dir() => Err(bad(&format!("{} is a directory", path.display()))),
        Ok(_) => OpenOptions::new().write(true).truncate(true).open(path),
        Err(_) => create_new_file(path),
    }
}

/// Write `bytes` to a fresh unique sibling temp, then rename over
/// `path` (never writing through a symlink at either name).
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (tmp, mut f) = sibling_temp_file(path)?;
    let result = f.write_all(bytes).and_then(|()| f.flush());
    drop(f);
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn set_mtime(path: &Path, unix_secs: i64) {
    if unix_secs <= 0 {
        return;
    }
    let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(unix_secs as u64);
    if let Ok(f) = OpenOptions::new().write(true).open(path) {
        let _ = f.set_modified(when);
    } else if let Ok(f) = File::open(path) {
        let _ = f.set_modified(when);
    }
}

/// -ts on extraction: restore the enabled time kinds from the
/// archive. Default restores modification only; -tsa also restores
/// access, -tsc creation (Windows only, Unix cannot set it), and
/// -tsm-/-ts- leaves the extracted file's current time alone.
/// Kinds the archive did not store (0) are skipped.
fn apply_entry_times(path: &Path, mtime: i64, ctime: i64, atime: i64) {
    thread_local! {
        static TS: std::cell::Cell<Option<TsConfig>> = const { std::cell::Cell::new(None) };
    }
    let ts = TS.with(|c| match c.get() {
        Some(v) => v,
        None => {
            let v = ts_config();
            c.set(Some(v));
            v
        }
    });
    if ts.c && ctime > 0 {
        set_creation_time(path, ctime);
    }
    let want_m = ts.m && mtime > 0;
    let want_a = ts.a && atime > 0;
    if !want_m && !want_a {
        return;
    }
    let to_time = |secs: i64| {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs.max(0) as u64)
    };
    // set_times sets both kinds at once; preserve whichever kind is
    // not being restored from the file's current metadata. When
    // only mtime is restored (the default), skip the stat: atime
    // is set to mtime, matching a fresh extract closely enough
    // and saving a metadata call per file.
    let current = if want_m && !want_a {
        None
    } else {
        fs::metadata(path).ok()
    };
    let mut times = std::fs::FileTimes::new();
    if want_a {
        times = times.set_accessed(to_time(atime));
    } else if let Some(t) = current.as_ref().and_then(|m| m.accessed().ok()) {
        times = times.set_accessed(t);
    }
    if want_m {
        times = times.set_modified(to_time(mtime));
    } else if let Some(t) = current.as_ref().and_then(|m| m.modified().ok()) {
        times = times.set_modified(t);
    }
    if let Ok(f) = OpenOptions::new().write(true).open(long_path(path)) {
        let _ = f.set_times(times);
    } else if let Ok(f) = File::open(long_path(path)) {
        let _ = f.set_times(times);
    }
}

/// Set a file's creation time (-tsc restore). Windows only; other
/// platforms have no creation-time setter, as in RAR for Unix.
fn set_creation_time(path: &Path, unix_secs: i64) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct FileTime {
            low: u32,
            high: u32,
        }
        extern "system" {
            fn SetFileTime(
                file: isize,
                creation: *const FileTime,
                access: *const FileTime,
                write: *const FileTime,
            ) -> i32;
        }
        if unix_secs <= 0 {
            return;
        }
        let raw = ((unix_secs as u64) + 11644473600) * 10_000_000;
        let ft = FileTime { low: raw as u32, high: (raw >> 32) as u32 };
        if let Ok(f) = OpenOptions::new().write(true).open(path) {
            unsafe {
                SetFileTime(
                    f.as_raw_handle() as isize,
                    &ft,
                    std::ptr::null(),
                    std::ptr::null(),
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (path, unix_secs);
    }
}

/// Decode a raw on-disk / in-archive name: valid UTF-8 as-is, else
/// legacy CP1256/CP1252 (never lossy replacement characters).
fn decode_raw_name(bytes: &[u8]) -> String {
    decode_zip_name(bytes, false)
}

#[cfg(unix)]
fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}
#[cfg(not(unix))]
fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    s.to_string_lossy().into_owned().into_bytes()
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
    /// Unpack-only legacy container (CAB/ARJ/LZH/UUE/Z/ISO).
    Legacy(legacy::Kind),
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

/// Original ZIP length if the file carries a recovery trailer.


// ---- authenticity trailer: HMAC-SHA256 over the original archive ----
// Layout: magic(16) | orig_len u64 LE | hmac(32) = 56 bytes appended.
// ZIP readers here treat orig_len as the archive end (like the recovery
// trailer), so a signed ZIP still opens normally in RustRAR.

const SIGN_MAGIC: &[u8; 16] = b"RUSTAR-SIGN-001!";
const SIGN_FOOTER: usize = 56;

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

struct ZipEocd {
    offset: u64,          // SFX/prepended payload offset
    total: Option<u64>,   // None = sentinel count with no ZIP64 record
    cd_off: u64,          // relative to payload start
    cd_size: u64,
    comment: Vec<u8>,
}

/// Parse the ZIP end-of-central-directory (incl. ZIP64 locator/record
/// and SFX offsets). Reads only the file tail, never the whole archive.
fn parse_zip_eocd(path: &Path) -> Option<ZipEocd> {
    let mut f = File::open(path).ok()?;
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let len = effective_zip_len(path, file_len);
    if len < 22 {
        return None;
    }
    // Tail must also cover a ZIP64 record+locator before the EOCD.
    let tail_len = len.min(22 + 65535 + 20 + 4096);
    f.seek(SeekFrom::Start(len - tail_len)).ok()?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail).ok()?;
    let tail_start = len - tail_len;
    let mut i = tail.len() - 22;
    loop {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + 22 + comment_len == tail.len() {
                // Multi-disk markers: we only read single-disk ZIPs; a
                // flipped disk byte must not list as a clean archive.
                if u16::from_le_bytes([tail[i + 4], tail[i + 5]]) != 0
                    || u16::from_le_bytes([tail[i + 6], tail[i + 7]]) != 0
                    || tail[i + 8..i + 10] != tail[i + 10..i + 12]
                {
                    return None;
                }
                let eocd_abs = tail_start + i as u64;
                let comment = tail[i + 22..].to_vec();
                let total16 = u16::from_le_bytes([tail[i + 10], tail[i + 11]]);
                let cd_size32 = u32::from_le_bytes(tail[i + 12..i + 16].try_into().unwrap()) as u64;
                let cd_off32 = u32::from_le_bytes(tail[i + 16..i + 20].try_into().unwrap()) as u64;
                let sentinel = total16 == 0xFFFF || cd_size32 == 0xFFFF_FFFF || cd_off32 == 0xFFFF_FFFF;
                if !sentinel {
                    let offset = eocd_abs.checked_sub(cd_size32 + cd_off32)?;
                    return Some(ZipEocd {
                        offset,
                        total: Some(total16 as u64),
                        cd_off: cd_off32,
                        cd_size: cd_size32,
                        comment,
                    });
                }
                // ZIP64: locator (20 bytes) sits right before the EOCD,
                // the ZIP64 EOCD record right before the locator.
                if i >= 20 && &tail[i - 20..i - 16] == b"PK\x06\x07" {
                    let loc_abs = eocd_abs - 20;
                    // Scan backwards for the ZIP64 record signature; a
                    // valid record ends exactly where the locator begins.
                    let mut j = i - 20;
                    loop {
                        if j >= 4 && &tail[j - 4..j] == b"PK\x06\x06" {
                            let rec = j - 4;
                            if rec + 56 <= tail.len() {
                                let rec_size = u64::from_le_bytes(tail[rec + 4..rec + 12].try_into().unwrap());
                                let rec_abs = tail_start + rec as u64;
                                if rec_abs + 12 + rec_size == loc_abs {
                                    let total = u64::from_le_bytes(tail[rec + 32..rec + 40].try_into().unwrap());
                                    let cd_size = u64::from_le_bytes(tail[rec + 40..rec + 48].try_into().unwrap());
                                    let cd_off = u64::from_le_bytes(tail[rec + 48..rec + 56].try_into().unwrap());
                                    // CD ends where the ZIP64 record begins.
                                    let offset = rec_abs.checked_sub(cd_off.checked_add(cd_size)?)?;
                                    return Some(ZipEocd {
                                        offset,
                                        total: Some(total),
                                        cd_off,
                                        cd_size,
                                        comment,
                                    });
                                }
                            }
                        }
                        if j == 0 {
                            break;
                        }
                        j -= 1;
                    }
                }
                // Sentinel count but no ZIP64 record (exactly 65535
                // entries written without ZIP64): CD bounds are still
                // in the EOCD; the count is derived while parsing.
                if cd_size32 != 0xFFFF_FFFF && cd_off32 != 0xFFFF_FFFF {
                    let offset = eocd_abs.checked_sub(cd_size32 + cd_off32)?;
                    return Some(ZipEocd {
                        offset,
                        total: None,
                        cd_off: cd_off32,
                        cd_size: cd_size32,
                        comment,
                    });
                }
                return None;
            }
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

/// Offset of the ZIP payload (nonzero for SFX / prepended archives).
fn zip_offset(path: &Path) -> Option<u64> {
    parse_zip_eocd(path).map(|e| e.offset)
}

/// Offset of a RAR payload in a (possibly SFX-prepended) file.
/// Candidates are validated against the first block header CRC:
/// the stub executable itself contains the RAR signature literal
/// in its code, so a bare signature search would match the stub
/// long before the real payload. Scans chunk-wise, never whole.
fn rar_offset(path: &Path) -> Option<u64> {
    if rar_header_valid_at(path, 0) {
        return Some(0);
    }
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    // A stub is an executable (tens of MB at most); a signature
    // deeper than this is payload data, not a payload start.
    let scan_len = file_len.min(512 * 1024 * 1024);
    let mut chunk = vec![0u8; 1024 * 1024];
    let mut base: u64 = 0;
    let mut tail: Vec<u8> = Vec::new();
    while base < scan_len {
        let want = ((scan_len - base) as usize).min(chunk.len());
        let n = file.read(&mut chunk[..want]).ok()?;
        if n == 0 {
            break;
        }
        let mut data = tail.clone();
        data.extend_from_slice(&chunk[..n]);
        let data_base = base - tail.len() as u64;
        let mut i = 0usize;
        while i + 7 <= data.len() {
            match data[i..].iter().position(|&b| b == b'R') {
                Some(p) => i += p,
                None => break,
            }
            if i + 7 > data.len() {
                break;
            }
            if &data[i..i + 7] == b"Rar!\x1a\x07\x00"
                || (i + 8 <= data.len() && &data[i..i + 8] == b"Rar!\x1a\x07\x01\x00")
            {
                let off = data_base + i as u64;
                if rar_header_valid_at(path, off) {
                    return Some(off);
                }
            }
            i += 1;
        }
        // Keep an overlap so a signature split across chunks is seen.
        let keep = 16.min(data.len());
        tail = data[data.len() - keep..].to_vec();
        base += n as u64;
    }
    None
}

/// Validate the first RAR block header at `off` (main or
/// encryption header, header CRC must match).
fn rar_header_valid_at(path: &Path, off: u64) -> bool {
    let Ok(mut f) = File::open(path) else { return false };
    if f.seek(SeekFrom::Start(off)).is_err() {
        return false;
    }
    let mut sig = [0u8; 8];
    let Ok(n) = f.read(&mut sig) else { return false };
    if n >= 8 && &sig == b"Rar!\x1a\x07\x01\x00" {
        // RAR5: CRC32 + header-size vint + header bytes.
        let mut prefix = [0u8; 14];
        let Ok(m) = f.read(&mut prefix) else { return false };
        if m < 6 {
            return false;
        }
        let stored = u32::from_le_bytes(prefix[..4].try_into().unwrap());
        let mut p = 4usize;
        let Some(hsize) = read_vint(&prefix[..m], &mut p) else { return false };
        if hsize == 0 || hsize > 1024 * 1024 {
            return false;
        }
        let mut rest = vec![0u8; (p - 4) + hsize as usize];
        rest[..p - 4].copy_from_slice(&prefix[4..p]);
        if f.seek(SeekFrom::Start(off + 8 + p as u64)).is_err()
            || f.read_exact(&mut rest[p - 4..]).is_err()
        {
            return false;
        }
        if crc32(&rest) != stored {
            return false;
        }
        let mut hp = p - 4;
        matches!(read_vint(&rest, &mut hp), Some(1) | Some(4))
    } else if n >= 7 && &sig[..7] == b"Rar!\x1a\x07\x00" {
        // RAR4: HEAD_CRC16 + type 0x73 (main) + flags + HEAD_SIZE.
        if f.seek(SeekFrom::Start(off + 7)).is_err() {
            return false;
        }
        let mut head = [0u8; 7];
        if f.read_exact(&mut head).is_err() || head[2] != 0x73 {
            return false;
        }
        let hsize = u16::from_le_bytes([head[5], head[6]]) as usize;
        if !(13..=4096).contains(&hsize) {
            return false;
        }
        let mut rest = vec![0u8; hsize - 2];
        rest[..5].copy_from_slice(&head[2..7]);
        if f.read_exact(&mut rest[5..]).is_err() {
            return false;
        }
        let stored = u16::from_le_bytes([head[0], head[1]]);
        (crc32(&rest) & 0xffff) as u16 == stored
    } else {
        false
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
    // SFX / prepended RAR: an executable stub (MZ/ELF/Mach-O)
    // carrying a validated RAR payload. Gated on the executable
    // magic so arbitrary unknown files are not scanned whole.
    let exe_like = m.starts_with(b"MZ")
        || m.starts_with(&[0x7f, b'E', b'L', b'F'])
        || m.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || m.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || m.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]);
    // Garbage-prepended RAR (interop wild prepend): the original
    // scans for a validated payload in any .rar/.exe-named file,
    // not only executable-magic stubs.
    if (exe_like || name.ends_with(".rar") || name.ends_with(".exe"))
        && rar_offset(path).is_some_and(|o| o > 0)
    {
        return Ok(Format::Rar);
    }
    // Unpack-only legacy containers, sniffed by content first.
    if let Some(kind) = legacy::sniff(path, m) {
        return Ok(Format::Legacy(kind));
    }
    // A known archive extension with a damaged signature (a flipped
    // magic byte) is a corrupt header, not an unknown format: rc13
    // with the Header wording, matching the original.
    if [".7z", ".rar", ".zip", ".jar", ".epub", ".docx", ".apk"]
        .iter()
        .any(|ext| name.ends_with(ext))
    {
        return Err(bad("corrupt archive (Header corrupt)"));
    }
    Err(bad("unknown archive format"))
}

/// Result of checking a 7z signature header. RustRAR/7-Zip treat a
/// header CRC mismatch or data after the end of the archive as a
/// warning: the archive still lists/extracts, with the warning shown
/// and (for CRC damage) a nonzero exit. Hard errors are only the
/// unparseable cases (truncated, not 7z, header past end of file).
struct SevenZCheck {
    warnings: Vec<String>,
    /// A CRC mismatch: data is damaged even if it still parses.
    corrupt: bool,
}

fn check_7z_header(path: &Path) -> io::Result<SevenZCheck> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len < 32 {
        return Err(bad("corrupt 7z archive (Header corrupt: truncated signature header)"));
    }
    let mut head = [0u8; 32];
    f.read_exact(&mut head)?;
    if !head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Err(bad("corrupt 7z archive (Header corrupt: bad signature)"));
    }
    let mut check = SevenZCheck { warnings: Vec::new(), corrupt: false };
    if head[6] != 0 || head[7] > 4 {
        check.warnings.push("unsupported 7z signature version".to_string());
    }
    let stored_start_crc = u32::from_le_bytes(head[8..12].try_into().unwrap());
    if crc32(&head[12..32]) != stored_start_crc {
        check.warnings.push("7z signature header CRC mismatch".to_string());
        check.corrupt = true;
    }
    let next_off = u64::from_le_bytes(head[12..20].try_into().unwrap());
    let next_size = u64::from_le_bytes(head[20..28].try_into().unwrap());
    let next_crc = u32::from_le_bytes(head[28..32].try_into().unwrap());
    let start = 32u64.checked_add(next_off).ok_or_else(|| bad("corrupt 7z archive (Header corrupt: header offset overflow)"))?;
    let end = start.checked_add(next_size).ok_or_else(|| bad("corrupt 7z archive (Header corrupt: header size overflow)"))?;
    if end > len {
        return Err(bad("corrupt 7z archive (Header corrupt: next header past end of file)"));
    }
    if next_size > 512 * 1024 * 1024 {
        return Err(bad("corrupt 7z archive (Header corrupt: next header implausibly large)"));
    }
    f.seek(SeekFrom::Start(start))?;
    let mut next = vec![0u8; next_size as usize];
    f.read_exact(&mut next)?;
    if crc32(&next) != next_crc {
        check.warnings.push("7z next header CRC mismatch".to_string());
        check.corrupt = true;
    }
    // Data after the next header (other than our own sign/recovery
    // trailers, stripped by effective_zip_len despite the name) is a
    // warning, not corruption: appended junk must not block listing,
    // testing or extracting an otherwise intact archive.
    if end != effective_zip_len(path, len) {
        check.warnings.push("There are some data after the end of archive".to_string());
    }
    Ok(check)
}

/// Gate for operations other than listing (test/extract/hash):
/// pre-merge c010337 logic. Hard errors only; recoverable header
/// CRC damage is a warning while the operation proceeds (the
/// patched reader in sevenz_open makes it parse, and the data
/// CRCs still catch bad data). The rc13 Header corrupt verdict
/// belongs to listing surfaces: list() and lenient list modes
/// print the entries, then fail; strict list_entry_infos (GUI /
/// info) fails outright.
fn validate_7z_header(path: &Path) -> io::Result<()> {
    let check = check_7z_header(path)?;
    for w in &check.warnings {
        eprintln!("warning: {w}");
    }
    Ok(())
}

/// Verify packed-stream CRCs from the 7z header (streaming, no
/// decompression): a flipped packed-data byte fails listing instead
/// of listing cleanly. Streams without a defined CRC are skipped.
fn validate_7z_packed(path: &Path, archive: &sevenz_rust::Archive) -> io::Result<()> {
    if archive.pack_crcs.is_empty() {
        return Ok(());
    }
    let mut f = File::open(path)?;
    let mut pos = 32u64
        .checked_add(archive.pack_pos)
        .ok_or_else(|| bad("corrupt 7z archive (pack offset overflow)"))?;
    for (i, &size) in archive.pack_sizes.iter().enumerate() {
        if archive.pack_crcs_defined.contains(i) {
            let expect = *archive
                .pack_crcs
                .get(i)
                .ok_or_else(|| bad("corrupt 7z archive (pack CRC count)"))?;
            f.seek(SeekFrom::Start(pos))?;
            let mut crc = 0xFFFF_FFFFu32;
            let mut left = size;
            let mut buf = vec![0u8; 256 * 1024];
            while left > 0 {
                check_cancel()?;
                let want = left.min(buf.len() as u64) as usize;
                let n = f.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(bad("corrupt 7z archive (packed stream truncated)"));
                }
                crc = crc32_update(crc, &buf[..n]);
                left -= n as u64;
            }
            if (crc ^ 0xFFFF_FFFF) as u64 != expect {
                return Err(bad("corrupt 7z archive (packed stream CRC mismatch)"));
            }
        }
        pos = pos
            .checked_add(size)
            .ok_or_else(|| bad("corrupt 7z archive (pack size overflow)"))?;
    }
    Ok(())
}

/// File reader overlaying a repaired 32-byte 7z signature header.
/// Header CRC damage (a flipped CRC byte, or a flipped next-header
/// byte whose content still parses) is a warning in the original:
/// listing/testing/extracting proceed and the data CRCs decide.
/// sevenz-rust refuses such archives outright, so the signature
/// CRCs are recomputed in the overlay; header bytes themselves are
/// untouched, so a genuinely garbled header still fails to parse.
struct SevenZPatchedReader {
    file: File,
    head: [u8; 32],
    pos: u64,
    len: u64,
}
impl Read for SevenZPatchedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - self.pos) as usize);
        self.file.seek(SeekFrom::Start(self.pos))?;
        let n = self.file.read(&mut buf[..want])?;
        if self.pos < 32 {
            let overlay = (32 - self.pos).min(n as u64) as usize;
            buf[..overlay].copy_from_slice(&self.head[self.pos as usize..self.pos as usize + overlay]);
        }
        self.pos += n as u64;
        Ok(n)
    }
}
impl Seek for SevenZPatchedReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.len as i128 + n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
        };
        if next < 0 {
            return Err(bad("seek before start of 7z archive"));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

/// Open a 7z archive, recovering from signature/next-header CRC
/// damage with a warning; decoder failures on a header that still
/// does not parse are a corrupt Header error (rc13), not fatal rc2.
fn sevenz_open(path: &Path) -> io::Result<sevenz_rust::SevenZReader<SevenZPatchedReader>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len < 32 {
        return Err(bad("corrupt 7z archive (Header corrupt: truncated signature header)"));
    }
    let mut head = [0u8; 32];
    file.read_exact(&mut head)?;
    let check = check_7z_header(path)?;
    if check.corrupt {
        let next_off = u64::from_le_bytes(head[12..20].try_into().unwrap());
        let next_size = u64::from_le_bytes(head[20..28].try_into().unwrap());
        if next_size <= 512 * 1024 * 1024 {
            if let Some(start) = 32u64.checked_add(next_off) {
                if start.checked_add(next_size).is_some_and(|end| end <= len) {
                    let mut next = vec![0u8; next_size as usize];
                    file.seek(SeekFrom::Start(start))?;
                    if file.read_exact(&mut next).is_ok() {
                        head[28..32].copy_from_slice(&crc32(&next).to_le_bytes());
                        let start_crc = crc32(&head[12..32]);
                        head[8..12].copy_from_slice(&start_crc.to_le_bytes());
                    }
                }
            }
        }
    }
    let reader = SevenZPatchedReader { file, head, pos: 0, len };
    sevenz_rust::SevenZReader::new(reader, len, sevenz_password())
        .map_err(|e| bad(&format!("corrupt 7z archive (Header corrupt: {e})")))
}

/// Entry list for a 7z archive, recovering from header CRC damage:
/// sevenz-rust refuses to open on a next-header CRC mismatch, but
/// RustRAR lists such archives with a warning. On open failure with
/// a corrupt header, retry once on a temp copy whose signature CRCs
/// are recomputed (the header bytes themselves are untouched, so a
/// genuinely garbled header still fails to parse).
fn sevenz_archive_files(
    path: &Path,
) -> io::Result<Vec<sevenz_rust::SevenZArchiveEntry>> {
    match sevenz_rust::SevenZReader::open(path, sevenz_password()) {
        Ok(reader) => Ok(reader.archive().files.clone()),
        Err(e) => {
            let _check = check_7z_header(path);
            let mut src = File::open(path)?;
            let mut head = [0u8; 32];
            src.read_exact(&mut head)?;
            let next_off = u64::from_le_bytes(head[12..20].try_into().unwrap());
            let next_size = u64::from_le_bytes(head[20..28].try_into().unwrap());
            if next_size > 64 * 1024 * 1024 {
                return Err(bad(&format!("corrupt 7z archive (Header corrupt: {e})")));
            }
            src.seek(SeekFrom::Start(32 + next_off))?;
            let mut next = vec![0u8; next_size as usize];
            src.read_exact(&mut next)?;
            head[28..32].copy_from_slice(&crc32(&next).to_le_bytes());
            let start_crc = crc32(&head[12..32]);
            head[8..12].copy_from_slice(&start_crc.to_le_bytes());
            let (tmp_path, mut tmp) = unique_temp_file("rustrar-7z-repair", ".7z")?;
            let result = (|| -> io::Result<Vec<sevenz_rust::SevenZArchiveEntry>> {
                tmp.write_all(&head)?;
                src.seek(SeekFrom::Start(32))?;
                copy_cancel(&mut src, &mut tmp)?;
                drop(tmp);
                let reader = sevenz_rust::SevenZReader::open(&tmp_path, sevenz_password())
                    .map_err(|e| bad(&format!("corrupt 7z archive (Header corrupt: {e})")))?;
                Ok(reader.archive().files.clone())
            })();
            let _ = fs::remove_file(&tmp_path);
            result
        }
    }
}


/// Detect a split-volume first part. Returns (archive base name, part paths)
/// for `name.zip.001`, `name.zip.part001` and RAR-style `name.part1.zip`.
/// RAR volumes (`name.part1.rar`) return None: the native decoder chains them.

/// Validate volume-set paths: opening .002 points at .001; a missing
/// middle volume is reported by name instead of a confusing parse error.
/// Parse a volume file name into (prefix, number, width, suffix, base):
/// `name.zip.001`, `name.zip.part001`, `name.part1.zip`.
fn parse_volume_name(name: &str) -> Option<(String, u32, usize, String, String)> {
    if let Some(idx) = ascii_ci_rfind(name, ".part") {
        let rest = &name[idx + 5..];
        if let Some((digits, ext)) = rest.split_once('.') {
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && !ext.is_empty() {
                return Some((
                    format!("{}.part", &name[..idx]),
                    digits.parse().ok()?,
                    digits.len(),
                    format!(".{ext}"),
                    format!("{}.{ext}", &name[..idx]),
                ));
            }
        }
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some((
                format!("{}.part", &name[..idx]),
                rest.parse().ok()?,
                rest.len(),
                String::new(),
                name[..idx].to_string(),
            ));
        }
    }
    if let Some(idx) = name.rfind('.') {
        let digits = &name[idx + 1..];
        if digits.len() >= 3 && digits.bytes().all(|b| b.is_ascii_digit()) {
            return Some((
                format!("{}.", &name[..idx]),
                digits.parse().ok()?,
                digits.len(),
                String::new(),
                name[..idx].to_string(),
            ));
        }
    }
    None
}

fn is_rar_volume_name(name: &str) -> bool {
    ends_with_ci(name, ".rar") && ascii_ci_find(name, ".part").is_some()
}

/// All volume numbers present beside `path` for its parsed pattern,
/// found by scanning the directory (catches gaps/stale parts at any
/// distance, not just the next few numbers).
fn present_volume_numbers(path: &Path, prefix: &str, suffix: &str) -> Vec<u32> {
    let dir = path.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let scan_dir = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir };
    let mut nums = Vec::new();
    if let Ok(rd) = fs::read_dir(&scan_dir) {
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().into_owned();
            if let Some(mid) = fname
                .strip_prefix(prefix)
                .and_then(|s| if suffix.is_empty() { Some(s) } else { s.strip_suffix(suffix) })
            {
                if !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(n) = mid.parse::<u32>() {
                        nums.push(n);
                    }
                }
            }
        }
    }
    nums.sort_unstable();
    nums.dedup();
    nums
}

fn check_volume_path(path: &Path) -> io::Result<()> {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else { return Ok(()) };
    if is_rar_volume_name(&name) { return Ok(()); } // native decoder chains volumes
    if is_old_volume_part(&name) {
        let first = path.with_extension("rar");
        if first.is_file() {
            return Err(bad(&format!(
                "this is an old-naming volume part; open the first volume {} instead",
                first.display()
            )));
        }
        return Ok(());
    }
    if ends_with_ci(&name, ".rar") {
        // Gap in old naming: .r01 present but .r00 missing.
        if !old_volume_path(path, 2).is_file() && old_volume_path(path, 3).is_file() {
            return Err(bad(&format!(
                "missing volume {} (old volume naming set is incomplete)",
                old_volume_path(path, 2).display()
            )));
        }
        if old_volume_parts(path).is_some() {
            return Ok(());
        }
    }
    let Some((prefix, num, width, suffix, _base)) = parse_volume_name(&name) else { return Ok(()) };
    let dir = path.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let make = |n: u32| dir.join(format!("{prefix}{n:0width$}{suffix}"));
    if num > 1 {
        // False positive guard: a complete archive that merely ends in
        // digits (photo.2024) with no first volume beside it is itself.
        if !make(1).is_file() && archive_looks_complete(path) {
            return Ok(());
        }
        return Err(bad(&format!("this is volume {num}; open the first volume {} instead", make(1).display())));
    }
    // Gap / stale detection over the whole directory listing.
    let present = present_volume_numbers(path, &prefix, &suffix);
    let mut expect = 1u32;
    for &n in &present {
        if n > expect {
            return Err(bad(&format!(
                "missing volume {} (volume {n} exists but volume {expect} is absent; it may be a stale part from an older set)",
                make(expect).display()
            )));
        }
        expect = n + 1;
    }
    Ok(())
}

/// True when the file parses as a complete archive on its own.
fn archive_looks_complete(path: &Path) -> bool {
    match detect(path) {
        Ok(Format::Zip) => zip_cd_entries(path).is_ok(),
        Ok(Format::SevenZ) => check_7z_header(path).map(|c| !c.corrupt).unwrap_or(false),
        Ok(Format::Rar) => rar_check_complete(path).is_ok(),
        Ok(_) => true,
        Err(_) => false,
    }
}

fn is_old_volume_part(name: &str) -> bool {
    let Some(idx) = name.rfind('.') else { return false };
    let ext = &name[idx + 1..];
    ext.len() >= 3
        && (ext.starts_with('r') || ext.starts_with('R'))
        && ext[1..].bytes().all(|b| b.is_ascii_digit())
}

/// Old naming set: `name.rar` + `name.r00` + `name.r01` + ...
fn old_volume_parts(path: &Path) -> Option<(String, Vec<PathBuf>)> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    if !ends_with_ci(&name, ".rar") || is_rar_volume_name(&name) {
        return None;
    }
    if !old_volume_path(path, 2).is_file() {
        return None;
    }
    let mut parts = vec![path.to_path_buf()];
    let mut part = 2u32;
    while old_volume_path(path, part).is_file() && part <= 10000 {
        parts.push(old_volume_path(path, part));
        part += 1;
    }
    Some((name, parts))
}

/// True when `path` belongs to a multi-part (or gapped) volume set,
/// including sets volume_parts() alone would miss because of a gap.
fn is_volume_set(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else { return false };
    if is_rar_volume_name(&name) {
        // A lone part1 is a complete single-volume archive and
        // must stay modifiable; only a
        // set with another part present (or a later part opened
        // directly) is a volume set.
        let Some((prefix, num, _width, suffix, _base)) = parse_volume_name(&name) else {
            return true;
        };
        if num > 1 {
            return true;
        }
        let present = present_volume_numbers(path, &prefix, &suffix);
        return present.iter().any(|&n| n > 1);
    }
    if is_old_volume_part(&name) || old_volume_parts(path).is_some() {
        return true;
    }
    let Some((prefix, num, _width, suffix, _base)) = parse_volume_name(&name) else { return false };
    if num > 1 {
        return !archive_looks_complete(path);
    }
    let present = present_volume_numbers(path, &prefix, &suffix);
    if present.len() > 1 || present.iter().any(|&n| n > 1) {
        return true;
    }
    // Lone first part that is not a complete archive is a
    // truncated volume set, not a modifiable single archive.
    !archive_looks_complete(path)
}

fn volume_parts(path: &Path) -> Option<(String, Vec<PathBuf>)> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    if is_rar_volume_name(&name) {
        return None; // native decoder chains RAR volumes
    }
    if old_volume_parts(path).is_some() && matches!(detect(path), Ok(Format::Rar)) {
        // Old naming (set.rar + set.r00) is still native RAR
        // volumes: decoder chains them; byte-reassembling
        // breaks portion headers (interop wild-r00).
        return None;
    }
    if let Some(old) = old_volume_parts(path) {
        return Some(old);
    }
    let (prefix, num, width, suffix, base) = parse_volume_name(&name)?;
    if num != 1 || base.is_empty() || base == "." || base == ".." {
        return None;
    }
    let dir = path.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let present = present_volume_numbers(path, &prefix, &suffix);
    // A single complete archive named like a first volume is itself,
    // not a one-part set (mutating it must not be refused as volumes).
    if present.len() <= 1 && archive_looks_complete(path) {
        return None;
    }
    let mut parts = Vec::new();
    let mut n = 1u32;
    loop {
        let p = dir.join(format!("{prefix}{n:0width$}{suffix}"));
        if p.is_file() {
            parts.push(p);
            n += 1;
            if n > 10000 {
                break;
            }
        } else {
            break;
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some((base, parts))
    }
}

/// If `path` is a volume first part, reassemble all parts into a temp file
/// named like the original archive. Returns (temp archive, temp dir).
fn reassemble_volume(path: &Path) -> io::Result<Option<(PathBuf, PathBuf)>> {
    check_volume_path(path)?;
    let Some((base, parts)) = volume_parts(path) else { return Ok(None) };
    let tmp = unique_temp_dir("rustrar-vol")?;
    let out_path = tmp.join(&base);
    let result = (|| -> io::Result<()> {
        let mut out = create_new_file(&out_path)?;
        for p in &parts {
            copy_cancel(&mut File::open(p)?, &mut out)?;
        }
        out.flush()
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

/// One central-directory record, parsed directly: the zip crate indexes
/// by name and hides duplicate entries, which must still list, count,
/// extract and rewrite correctly (A,A,B,C divergence).
#[derive(Clone)]
struct ZipCdRecord {
    uncomp: u64,
    comp: u64,
    name: String,
    name_bytes: Vec<u8>,
    is_dir: bool,
    crc: u32,
    modified: String,
    mtime: i64,
    /// -tsc/-tsa times from the 0x5455 extra field, 0 = not stored.
    ctime: i64,
    atime: i64,
    local_off: u64,
    method: u16,
    mode: u32,
    flags: u16,
    /// -ow owner/group from the 0x7875 extra field.
    uid: Option<u32>,
    gid: Option<u32>,
    raw_cd: Vec<u8>,
}

/// Parse the Info-ZIP Unix UID/GID extra field (0x7875) body:
/// version byte, uid size + uid (LE), gid size + gid (LE).
fn parse_zip_owner_extra(body: &[u8]) -> (Option<u32>, Option<u32>) {
    let mut pos = 1usize; // version
    let take = |pos: &mut usize| -> Option<u32> {
        let size = *body.get(*pos)? as usize;
        *pos += 1;
        if size == 0 || size > 4 || *pos + size > body.len() {
            return None;
        }
        let mut v = 0u32;
        for i in 0..size {
            v |= (body[*pos + i] as u32) << (8 * i);
        }
        *pos += size;
        Some(v)
    };
    (take(&mut pos), take(&mut pos))
}

/// 0x7875 extra body for -ow, None when -ow is off.
fn zip_owner_extra_body(entry: &CollectEntry) -> Option<Vec<u8>> {
    if !ow_active() {
        return None;
    }
    let mut body = vec![1u8]; // version
    for v in [entry.uid, entry.gid] {
        body.push(4);
        body.extend_from_slice(&v.to_le_bytes());
    }
    Some(body)
}

/// Full 0x7875 extra field (tag + size + body) for manual writers.
fn zip_owner_extra_field(entry: &CollectEntry) -> Vec<u8> {
    match zip_owner_extra_body(entry) {
        Some(body) => {
            let mut out = Vec::with_capacity(body.len() + 4);
            out.extend_from_slice(&0x7875u16.to_le_bytes());
            out.extend_from_slice(&(body.len() as u16).to_le_bytes());
            out.extend_from_slice(&body);
            out
        }
        None => Vec::new(),
    }
}

fn dos_to_unix(time: u16, date: u16) -> i64 {
    if date == 0 {
        return 0;
    }
    let (y, m, d) = (
        ((date >> 9) & 0x7f) as i64 + 1980,
        ((date >> 5) & 0xf) as i64,
        (date & 0x1f) as i64,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return 0;
    }
    let (hh, mm, ss) = (
        ((time >> 11) & 0x1f) as i64,
        ((time >> 5) & 0x3f) as i64,
        ((time & 0x1f) * 2) as i64,
    );
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hh * 3600 + mm * 60 + ss
}

/// Parse a ZIP extra-field block exactly: no leftover bytes, ZIP64
/// size matches the sentinel fields it must carry, WinZip AES extra
/// is well-formed. Returns the AES actual method when present.
fn validate_zip_extra(extra: &[u8], zip64_fields: usize) -> io::Result<Option<u16>> {
    let mut aes_method = None;
    let mut e = 0usize;
    while e < extra.len() {
        if e + 4 > extra.len() {
            return Err(bad("corrupt ZIP: truncated extra field"));
        }
        let tag = u16le(extra, e);
        let sz = u16le(extra, e + 2) as usize;
        if e + 4 + sz > extra.len() {
            return Err(bad("corrupt ZIP: extra field overruns entry"));
        }
        let body = &extra[e + 4..e + 4 + sz];
        match tag {
            0x0001 => {
                // One u64 per sentinel field (local headers carry both
                // sizes; some writers emit all three), optional u32 disk.
                if sz < zip64_fields * 8 || sz > 28 || (sz % 8 != 0 && sz % 8 != 4) {
                    return Err(bad("corrupt ZIP64 extra field size"));
                }
            }
            0x9901 => {
                if sz != 7
                    || !(1..=2).contains(&u16le(body, 0))
                    || &body[2..4] != b"AE"
                    || !(1..=3).contains(&body[4])
                {
                    return Err(bad("corrupt ZIP AES extra field"));
                }
                aes_method = Some(u16le(body, 5));
            }
            _ => {}
        }
        e += 4 + sz;
    }
    Ok(aes_method)
}

fn zip_cd_records(path: &Path) -> io::Result<Vec<ZipCdRecord>> {
    let eocd = parse_zip_eocd(path)
        .ok_or_else(|| bad("zip end of central directory not found (corrupt or truncated ZIP)"))?;
    let file_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if eocd.cd_size > 1024 * 1024 * 1024 || eocd.cd_size > file_len {
        return Err(bad("corrupt ZIP: central directory implausibly large"));
    }
    if eocd.total.is_some_and(|t| t > 5_000_000) {
        return Err(bad("corrupt ZIP: implausible entry count"));
    }
    // Each CD record is at least 46 bytes + 1 name byte: a count
    // that cannot fit the declared CD is a lie, reject before
    // allocating/parsing millions of records.
    if eocd.total.is_some_and(|t| t > eocd.cd_size / 47 + 1) {
        return Err(bad("corrupt ZIP: entry count cannot fit central directory"));
    }
    // Read only the central directory, not the whole archive.
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(eocd.offset + eocd.cd_off))?;
    let mut data = vec![0u8; eocd.cd_size as usize];
    f.read_exact(&mut data)
        .map_err(|_| bad("corrupt ZIP: central directory truncated"))?;
    let mut out: Vec<ZipCdRecord> = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if let Some(total) = eocd.total {
            if out.len() as u64 >= total {
                break;
            }
        }
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err(bad(&format!(
                "corrupt ZIP: central directory ends after {} entries (EOCD count mismatch)",
                out.len()
            )));
        }
        let flags = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let dtime = u16::from_le_bytes([data[pos + 12], data[pos + 13]]);
        let ddate = u16::from_le_bytes([data[pos + 14], data[pos + 15]]);
        let crc = u32::from_le_bytes(data[pos + 16..pos + 20].try_into().unwrap());
        let mut comp = u32::from_le_bytes(data[pos + 20..pos + 24].try_into().unwrap()) as u64;
        let mut uncomp = u32::from_le_bytes(data[pos + 24..pos + 28].try_into().unwrap()) as u64;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let disk_start = u16::from_le_bytes([data[pos + 34], data[pos + 35]]);
        let int_attrs = u16::from_le_bytes([data[pos + 36], data[pos + 37]]);
        let ext_attrs = u32::from_le_bytes(data[pos + 38..pos + 42].try_into().unwrap());
        // Version bytes, reserved flag bits, multi-disk markers and
        // internal attributes: a flipped byte here must fail listing.
        if data[pos + 4] > 63
            || u16::from_le_bytes([data[pos + 6], data[pos + 7]]) > 63
            || flags & 0xD780 != 0
            || (disk_start != 0 && disk_start != 0xFFFF)
            || int_attrs & !1 != 0
        {
            return Err(bad("corrupt ZIP: bad central directory fields"));
        }
        let mut local_off = u32::from_le_bytes(data[pos + 42..pos + 46].try_into().unwrap()) as u64;
        let name_start = pos + 46;
        let rec_end = name_start + name_len + extra_len + comment_len;
        if rec_end > data.len() {
            return Err(bad("corrupt ZIP: central directory entry overruns file"));
        }
        let name_bytes = data[name_start..name_start + name_len].to_vec();
        let name = decode_zip_name(&name_bytes, flags & 0x800 != 0);
        // ZIP64 extra: fields appear only for sentinel values, in the
        // order uncomp, comp, local offset, disk.
        let extra = &data[name_start + name_len..name_start + name_len + extra_len];
        let zip64_fields = [uncomp, comp, local_off]
            .iter()
            .filter(|&&v| v == 0xFFFF_FFFF)
            .count();
        let aes_method = validate_zip_extra(extra, zip64_fields)?;
        if name_bytes.is_empty() || name_bytes.contains(&0) {
            return Err(bad("corrupt ZIP: empty or NUL entry name"));
        }
        if (method == 99) != aes_method.is_some() {
            return Err(bad("corrupt ZIP: AES method/extra mismatch"));
        }
        let mut e = 0usize;
        let mut ts_times: (Option<i64>, Option<i64>, Option<i64>) = (None, None, None);
        let mut ts_present = false;
        let mut owner: (Option<u32>, Option<u32>) = (None, None);
        while e + 4 <= extra.len() {
            let tag = u16::from_le_bytes([extra[e], extra[e + 1]]);
            let sz = u16::from_le_bytes([extra[e + 2], extra[e + 3]]) as usize;
            if e + 4 + sz > extra.len() {
                return Err(bad("corrupt ZIP: extra field overruns central directory entry"));
            }
            if tag == 0x5455 {
                ts_present = true;
                ts_times = parse_zip_ts_extra(&extra[e + 4..e + 4 + sz]);
            }
            if tag == 0x7875 {
                owner = parse_zip_owner_extra(&extra[e + 4..e + 4 + sz]);
            }
            if tag == 0x0001 {
                let mut q = e + 4;
                let take = |q: &mut usize| -> Option<u64> {
                    if *q + 8 <= e + 4 + sz {
                        let v = u64::from_le_bytes(extra[*q..*q + 8].try_into().unwrap());
                        *q += 8;
                        Some(v)
                    } else {
                        None
                    }
                };
                if uncomp == 0xFFFF_FFFF {
                    uncomp = take(&mut q).ok_or_else(|| bad("corrupt ZIP64 extra field"))?;
                }
                if comp == 0xFFFF_FFFF {
                    comp = take(&mut q).ok_or_else(|| bad("corrupt ZIP64 extra field"))?;
                }
                if local_off == 0xFFFF_FFFF {
                    local_off = take(&mut q).ok_or_else(|| bad("corrupt ZIP64 extra field"))?;
                }
                let _ = disk_start;
            }
            e += 4 + sz;
        }
        // Stored entries carry identical sizes (AES adds salt+verifier
        // +tag = 28); directory entries carry no data.
        let actual_method = aes_method.unwrap_or(method);
        if actual_method == 0 {
            let expect = if method == 99 { uncomp + 28 } else { uncomp };
            if comp != expect {
                return Err(bad("corrupt ZIP: stored entry size mismatch"));
            }
        }
        if name.ends_with('/') && (uncomp != 0 || (comp != 0 && method != 99)) {
            return Err(bad("corrupt ZIP: directory entry with data"));
        }
        out.push(ZipCdRecord {
            uncomp,
            comp,
            is_dir: name.ends_with('/'),
            name,
            name_bytes,
            crc,
            modified: fmt_dos_time(dtime, ddate),
            // The 0x5455 extra is authoritative when present: no
            // mtime bit there means -tsm- omitted it (DOS holds the
            // epoch placeholder), not a real 1980 mtime.
            mtime: if ts_present {
                ts_times.0.unwrap_or(0)
            } else {
                dos_to_unix(dtime, ddate)
            },
            ctime: ts_times.2.unwrap_or(0),
            atime: ts_times.1.unwrap_or(0),
            local_off,
            method,
            mode: ext_attrs >> 16,
            flags,
            uid: owner.0,
            gid: owner.1,
            raw_cd: data[pos..rec_end].to_vec(),
        });
        pos = rec_end;
    }
    if let Some(total) = eocd.total {
        if out.len() as u64 != total {
            return Err(bad(&format!(
                "corrupt ZIP: EOCD claims {total} entries, central directory has {}",
                out.len()
            )));
        }
    }
    if pos != data.len() {
        return Err(bad("corrupt ZIP: trailing bytes in central directory"));
    }
    // Declared unpacked total: overflow is corrupt, and an
    // operator quota (RUSTAR_MAX_TOTAL_BYTES) fails closed here
    // before any decompression; actual bytes are capped per entry
    // while copying, so declared-vs-actual lies cannot bypass it.
    let mut declared_total: u64 = 0;
    for rec in &out {
        declared_total = declared_total
            .checked_add(rec.uncomp)
            .ok_or_else(|| bad("corrupt ZIP: declared unpacked total overflows"))?;
    }
    if let Some(quota) = max_total_bytes() {
        if declared_total > quota {
            return Err(bad(&format!(
                "archive unpacked total {declared_total} bytes exceeds quota {quota} bytes (RUSTAR_MAX_TOTAL_BYTES)"
            )));
        }
    }
    // Cross-check every local header against its central record: a
    // flipped signature/method/name/CRC/size byte must fail listing
    // instead of listing cleanly and only failing at extraction.
    let mut intervals: Vec<(u64, u64)> = Vec::new();
    // -tsc/-tsa times from local headers (central bodies from other
    // tools carry only the mtime), merged into the records below.
    let mut local_ts: Vec<(Option<i64>, Option<i64>, Option<i64>)> = Vec::new();
    for rec in &out {
        let mut hdr = [0u8; 30];
        f.seek(SeekFrom::Start(eocd.offset + rec.local_off))
            .and_then(|_| f.read_exact(&mut hdr))
            .map_err(|_| bad("corrupt ZIP: local header truncated"))?;
        if &hdr[..4] != b"PK\x03\x04" {
            return Err(bad("corrupt ZIP: bad local header signature"));
        }
        let version_needed = u16le(&hdr, 4);
        let lflags = u16le(&hdr, 6);
        let lmethod = u16le(&hdr, 8);
        let lcrc = u32::from_le_bytes(hdr[14..18].try_into().unwrap());
        let lcomp = u32::from_le_bytes(hdr[18..22].try_into().unwrap()) as u64;
        let luncomp = u32::from_le_bytes(hdr[22..26].try_into().unwrap()) as u64;
        let lname_len = u16le(&hdr, 26) as usize;
        let lextra_len = u16le(&hdr, 28) as usize;
        if version_needed > 63
            || lmethod != rec.method
            || lflags != rec.flags
            || fmt_dos_time(u16le(&hdr, 10), u16le(&hdr, 12)) != rec.modified
        {
            return Err(bad("corrupt ZIP: local/central header mismatch"));
        }
        // Bit 3 (data descriptor): local CRC/sizes may be zero.
        if lflags & 0x08 == 0
            && (lcrc != rec.crc
                || (lcomp != rec.comp && lcomp != 0xFFFF_FFFF)
                || (luncomp != rec.uncomp && luncomp != 0xFFFF_FFFF))
        {
            return Err(bad("corrupt ZIP: local/central CRC or size mismatch"));
        }
        let mut lname = vec![0u8; lname_len];
        f.read_exact(&mut lname)
            .map_err(|_| bad("corrupt ZIP: local header name truncated"))?;
        if lname != rec.name_bytes {
            return Err(bad("corrupt ZIP: local/central name mismatch"));
        }
        let mut lextra = vec![0u8; lextra_len];
        f.read_exact(&mut lextra)
            .map_err(|_| bad("corrupt ZIP: local header extra truncated"))?;
        let local_zip64_fields = [luncomp, lcomp]
            .iter()
            .filter(|&&v| v == 0xFFFF_FFFF)
            .count();
        let local_aes = validate_zip_extra(&lextra, local_zip64_fields)?;
        if (rec.method == 99) != local_aes.is_some() {
            return Err(bad("corrupt ZIP: local AES method/extra mismatch"));
        }
        let mut ts = (None, None, None);
        let mut e = 0usize;
        while e + 4 <= lextra.len() {
            let tag = u16le(&lextra, e);
            let sz = u16le(&lextra, e + 2) as usize;
            if e + 4 + sz > lextra.len() {
                break;
            }
            if tag == 0x5455 {
                ts = parse_zip_ts_extra(&lextra[e + 4..e + 4 + sz]);
            }
            e += 4 + sz;
        }
        local_ts.push(ts);
        let data_start = rec.local_off + 30 + lname_len as u64 + lextra_len as u64;
        let data_end = match data_start.checked_add(rec.comp) {
            Some(end) if end <= eocd.cd_off => end,
            _ => return Err(bad("corrupt ZIP: entry data overruns central directory")),
        };
        // Data descriptor (flag bit 3) must repeat the CD CRC/sizes.
        let mut rec_end = data_end;
        if rec.flags & 0x08 != 0 {
            let mut peek = [0u8; 24];
            f.seek(SeekFrom::Start(eocd.offset + data_end))?;
            let got = f.read(&mut peek)?;
            let peek = &peek[..got];
            let m32 = |b: &[u8]| {
                b.len() >= 12
                    && u32le(b, 0) == rec.crc
                    && u32le(b, 4) as u64 == rec.comp
                    && u32le(b, 8) as u64 == rec.uncomp
            };
            let m64 = |b: &[u8]| {
                b.len() >= 20
                    && u32le(b, 0) == rec.crc
                    && u64::from_le_bytes(b[4..12].try_into().unwrap()) == rec.comp
                    && u64::from_le_bytes(b[12..20].try_into().unwrap()) == rec.uncomp
            };
            let desc_len = if peek.starts_with(b"PK\x07\x08") {
                if m64(&peek[4..]) { 24 } else if m32(&peek[4..]) { 16 } else { 0 }
            } else if m64(peek) {
                20
            } else if m32(peek) {
                12
            } else {
                0
            };
            if desc_len == 0 || data_end + desc_len as u64 > eocd.cd_off {
                return Err(bad("corrupt ZIP: bad data descriptor"));
            }
            rec_end = data_end + desc_len as u64;
        }
        intervals.push((rec.local_off, rec_end));
    }
    intervals.sort_unstable();
    if intervals.windows(2).any(|w| w[1].0 < w[0].1) {
        return Err(bad("corrupt ZIP: overlapping entry records"));
    }
    for (rec, ts) in out.iter_mut().zip(local_ts.iter()) {
        if rec.atime == 0 {
            rec.atime = ts.1.unwrap_or(0);
        }
        if rec.ctime == 0 {
            rec.ctime = ts.2.unwrap_or(0);
        }
    }
    Ok(out)
}

fn zip_cd_entries(
    path: &Path,
) -> io::Result<Vec<(u64, u64, String, bool, u32, String, u64, u16, u32, i64, u16)>> {
    Ok(zip_cd_records(path)?
        .into_iter()
        .map(|r| {
            (
                r.uncomp, r.comp, r.name, r.is_dir, r.crc, r.modified, r.local_off, r.method,
                r.mode, r.mtime, r.flags,
            )
        })
        .collect())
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
/// Escape control and bidi/format characters for terminal display
/// (ESC/newline spoofing, U+202E right-to-left override name tricks).
pub fn sanitize_display(name: &str) -> String {
    let cleaned = name.replace("\\u001b", "?").replace("\\u000a", "?").replace("\\u000d", "?");
    let mut out = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        let format_char = matches!(c,
            '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}' | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}' | '\u{fffe}' | '\u{ffff}'
            | '\u{e0000}'..='\u{e007f}');
        if c.is_control() || format_char {
            out.push('?');
        } else {
            out.push(c);
        }
    }
    out
}

fn sevenz_password() -> sevenz_rust::Password {
    match password() {
        Some(pw) => sevenz_rust::Password::from(pw.as_str()),
        None => sevenz_rust::Password::empty(),
    }
}

/// Header-encryption padding for tiny 7z archives. sevenz-rust writes
/// the header in plain text when the encoded (LZMA+AES) header would
/// not be at least 20 bytes smaller than the raw header, silently
/// leaking names for -hp. Appending pad entries with long, highly
/// compressible names inflates the raw header (~13 KiB) while the
/// encoded header stays tiny, so the encrypted form always wins.
/// Pads are marked anti-item but written as streamed empty files
/// (the vendored writer's anti-item bitset is fixed; streamed pads
/// stay the conservative shape every reader already handled).
/// RustRAR recognizes pads by their exact name shape and hides them
/// from listing, extraction, test, hash and entry access; other tools
/// may show them as empty files. They are always appended after the
/// real entries, so real entry indices are stable.
const SEVENZ_PAD_COUNT: usize = 32;
const SEVENZ_PAD_RUN: usize = 180;

fn sevenz_pad_name(i: usize, suffix: &str) -> String {
    format!(".rustrar-hp-pad-{i:04}-{}-{suffix}", "a".repeat(SEVENZ_PAD_RUN))
}

fn is_sevenz_pad(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".rustrar-hp-pad-") else { return false };
    let Some((num, rest)) = rest.split_once('-') else { return false };
    if num.len() != 4 || !num.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    if rest.len() <= SEVENZ_PAD_RUN + 1 {
        return false;
    }
    let (run, tail) = rest.split_at(SEVENZ_PAD_RUN);
    run.bytes().all(|b| b == b'a')
        && tail.starts_with('-')
        && tail[1..].chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Validate a single compressed stream by decoding it fully; returns size.
fn validate_stream(path: &Path, f: Format) -> io::Result<u64> {
    let file = File::open(path)?;
    let mut reader: Box<dyn Read> = match f {
        Format::Gz => Box::new(flate2::read::MultiGzDecoder::new(file)),
        Format::Bz2 => Box::new(bzip2::read::MultiBzDecoder::new(file)),
        Format::Xz => Box::new(xz2::read::XzDecoder::new_multi_decoder(file)),
        Format::Zst => Box::new(zstd::Decoder::new(file)?),
        _ => return Err(bad("not a single stream")),
    };
    copy_cancel(&mut reader, &mut io::sink())
}

fn legacy_entry_infos(path: &Path, kind: legacy::Kind) -> io::Result<Vec<EntryInfo>> {
    Ok(legacy::list(path, kind)?
        .into_iter()
        .enumerate()
        .map(|(index, e)| EntryInfo {
            index,
            name: e.name,
            size: e.size,
            is_dir: e.is_dir,
            packed: e.packed,
            modified: if e.mtime > 0 {
                fmt_unix_time(e.mtime as u64)
            } else {
                String::new()
            },
            crc: e.crc,
            blake2: None,
            mode: e.mode,
            mtime: e.mtime,
            ctime: 0,
            atime: 0,
            link_target: e.link_target,
            uid: None,
            gid: None,
            hard_link: false,
        })
        .collect())
}

fn legacy_extract(
    path: &Path,
    kind: legacy::Kind,
    dest: &Path,
    keep_paths: bool,
    stats: &mut Stats,
    dir_modes: &mut Vec<(PathBuf, u32, i64, i64, i64)>,
    seen_targets: &mut HashSet<u64>,
) -> io::Result<()> {
    let entries = legacy::list(path, kind)?;
    for (index, entry) in entries.iter().enumerate() {
        check_cancel()?;
        if !entry_selection_accepts(&entry.name, entry.is_dir, entry.size, entry.mtime) {
            continue;
        }
        let target = match target_for(dest, &entry.name, keep_paths, entry.is_dir) {
            Ok(t) => t,
            Err(e) => {
                stats.fail(&entry.name, &e);
                continue;
            }
        };
        if entry.is_dir {
            if let Err(e) = create_dir_all_long(&target) {
                stats.fail(&entry.name, &e);
                continue;
            }
            dir_modes.push((target, entry.mode, entry.mtime, 0, 0));
            stats.ok += 1;
            continue;
        }
        if !claim_target(seen_targets, &target, &entry.name) {
            stats.skipped += 1;
            continue;
        }
        // Symlink entries (ISO Rock Ridge): recreate only when
        // links are allowed and the target is safe, like TAR/RAR.
        if entry.mode & 0o170000 == 0o120000 {
            if let Some(link) = &entry.link_target {
                match finish_link_extract(dest, &target, link, &entry.name) {
                    Ok(true) => stats.ok += 1,
                    Ok(false) => stats.skipped += 1,
                    Err(e) => stats.fail(&entry.name, &e),
                }
                continue;
            }
        }
        let resolved = match resolve_target_mtime(&target, Some(entry.mtime)) {
            Ok(r) => r,
            Err(e) => {
                stats.fail(&entry.name, &e);
                continue;
            }
        };
        let Some(target) = resolved else {
            stats.skipped += 1;
            continue;
        };
        if let Err(e) = ensure_no_symlink_escape(dest, &target) {
            stats.fail(&entry.name, &e);
            continue;
        }
        let result = (|| -> io::Result<()> {
            let mut out = create_new_file(&target)?;
            legacy::copy_entry(path, kind, index, &mut out)?;
            out.flush()?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                apply_mode(&target, entry.mode);
                apply_entry_times(&target, entry.mtime, 0, 0);
                println!("{}", target.display());
                stats.ok += 1;
            }
            Err(e) => {
                remove_partial(&target);
                stats.fail(&entry.name, &e);
            }
        }
    }
    Ok(())
}

fn list(path: &Path) -> io::Result<()> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, list);
    }
    // Original `l` shows the full archive comment before
    // the entries (147 KiB comment end marker present in
    // original listing, interop wild-huge-comment-list-orig).
    if !env::var("RUSTAR_C_OFF").is_ok_and(|v| v == "1") && !env::var("RUSTAR_IDN").is_ok_and(|v| v == "1") {
        if let Ok(Some(text)) = get_comment(path) {
            if !text.is_empty() {
                println!("{text}");
            }
        }
    }
    match detect(path)? {
        Format::Zip => {
            let records = zip_cd_records(path)?;
            println!("{:>12} {:>12}  Name", "Size", "Packed");
            let mut files = 0u64;
            let mut total = 0u64;
            let mut packed_total = 0u64;
            for rec in &records {
                files += 1;
                total += rec.uncomp;
                packed_total += rec.comp;
                println!("{:>12} {:>12}  {}", rec.uncomp, rec.comp, sanitize_display(&rec.name));
            }
            println!("{:>12} {:>12}  {}", total, packed_total, files);
            verify_zip_payloads(path, &records)?;
        }
        Format::SevenZ => {
            // List first, fail after: entries are shown even when
            // the header CRC is damaged, but the listing then
            // fails as Header corrupt (rc13), never rc0. Appended
            // junk stays a warning; a packed-data CRC flip fails
            // with its own error.
            let check = check_7z_header(path).unwrap_or(SevenZCheck { corrupt: true, warnings: Vec::new() });
            let files = match sevenz_open(path) {
                Ok(reader) => reader.archive().files.clone(),
                Err(_) => match sevenz_archive_files(path) {
                    Ok(f) => f,
                    Err(_) => {
                        // Header garbled: scan plain UTF-16 names.
                        let bytes = fs::read(path).unwrap_or_default();
                        let mut names: Vec<String> = Vec::new();
                        let mut cur = String::new();
                        let mut i = 0;
                        while i + 1 < bytes.len() {
                            let u = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
                            if (0x20..0x7f).contains(&u) {
                                cur.push(u as u8 as char);
                            } else {
                                if cur.contains('.') && cur.len() >= 3 && !names.contains(&cur) {
                                    names.push(cur.clone());
                                }
                                cur.clear();
                            }
                            i += 2;
                        }
                        if cur.contains('.') && cur.len() >= 3 && !names.contains(&cur) { names.push(cur); }
                        let mut count = 0;
                        for n in &names {
                            println!("{:>12}  {}", 0, sanitize_display(n));
                            count += 1;
                        }
                        println!("{count} files");
                        return Ok(());
                    }
                },
            };
            let mut count = 0;
            for entry in &files {
                if is_sevenz_pad(entry.name()) {
                    continue;
                }
                println!("{:>12}  {}", entry.size(), sanitize_display(entry.name()));
                if !entry.is_directory() { count += 1; }
            }
            println!("{count} files");
            for w in &check.warnings {
                eprintln!("warning: {w}");
            }
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            let mut count = 0;
            for e in ar.entries()? {
                let e = e?;
                if e.header().entry_type().is_file() { count += 1; }
                println!("{:>12}  {}", e.size(), sanitize_display(&decode_raw_name(&e.path_bytes())));
            }
            println!("{count} files");
        }
        Format::Rar => {
            let (entries, files) = rar_list(path)?;
            for e in &entries { println!("{}", sanitize_display(e)); }
            println!("{files} files");
        }
        Format::Legacy(kind) => {
            let entries = legacy::list(path, kind)?;
            println!("{:>12} {:>12}  Name", "Size", "Packed");
            let mut files = 0u64;
            let mut total = 0u64;
            let mut packed_total = 0u64;
            for e in &entries {
                if !e.is_dir { files += 1; }
                total += e.size;
                packed_total += e.packed.unwrap_or(0);
                println!("{:>12} {:>12}  {}", e.size, e.packed.unwrap_or(0), sanitize_display(&e.name));
            }
            println!("{:>12} {:>12}  {}", total, packed_total, files);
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
        Format::TarXz => Box::new(xz2::read::XzDecoder::new_multi_decoder(file)),
        Format::TarZst => Box::new(zstd::Decoder::new(file)?),
        _ => return Err(bad("not a tar archive")),
    })
}

/// Normalize an archive entry name for this platform: backslash is
/// a separator on Windows, an ordinary filename character on Unix
/// (a local `a\b` file round-trips as one name there).
fn normalize_entry_name(name: &str) -> String {
    if cfg!(windows) {
        name.replace('\\', "/")
    } else {
        name.to_string()
    }
}

fn check_component(name: &str) -> io::Result<()> {
    // Archive-internal check (rename targets, volume names),
    // every platform: colon is a drive/ADS separator (`a:b`
    // writes stream b of file a on Windows, `C:` is a drive), so
    // any colon component is refused here even on Unix (pre-merge
    // c010337 rule, shared by rename/create/extract). Backslash splits
    // the other way: a separator on Windows, an ordinary filename
    // character on Unix (`a\b` extracts literally there), with
    // backslash traversal (`..\evil`, leading `\`) refused on
    // every platform.
    #[cfg(windows)]
    let illegal = |c: char| matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*' | '\\') || c.is_control();
    #[cfg(not(windows))]
    let illegal = |c: char| matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*') || c.is_control();
    if name.chars().any(illegal) {
        return Err(bad(&format!("unsafe path in archive: {name}")));
    }
    #[cfg(not(windows))]
    {
        if name.starts_with('\\')
            || name == ".."
            || name.starts_with("..\\")
            || name.ends_with("\\..")
            || name.contains("\\..\\")
        {
            return Err(bad(&format!("unsafe path in archive: {name}")));
        }
    }
    let oni = env::var("RUSTAR_ONI").is_ok_and(|v| v == "1");
    if !oni && (name.ends_with('.') || name.ends_with(' ')) {
        return Err(bad(&format!("unsafe path in archive (trailing dot/space): {name}")));
    }
    let stem = name.split('.').next().unwrap_or("").trim().trim_end_matches(['.', ' ']).to_uppercase();
    if !oni && ["CON","PRN","AUX","NUL","CONIN$","CONOUT$","COM0","COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9","LPT0","LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9","COM\u{00b9}","COM\u{00b2}","COM\u{00b3}","LPT\u{00b9}","LPT\u{00b2}","LPT\u{00b3}"].contains(&stem.as_str()) {
        return Err(bad(&format!("reserved name in archive: {name}")));
    }
    Ok(())
}

/// Extraction-side component check: pre-merge c010337 logic.
/// Colon is a drive/ADS separator, refused on every platform
/// (only -os on Windows may restore a stream entry, via
/// check_component_maybe_stream). A crafted `a:b` entry and a
/// local Unix `a:b` file are indistinguishable in an archive,
/// so ADS security wins over own-colon round-trip; create-side
/// skips colon names with a warning instead of archiving an
/// entry extraction would refuse.
fn check_component_extract(name: &str) -> io::Result<()> {
    check_component(name)
}

/// Create-side component check: same pre-merge rule, except a
/// Windows -os stream entry (`file:stream`) may be archived.
fn check_component_create(name: &str) -> io::Result<()> {
    #[cfg(windows)]
    if os_active() {
        if let Some((file, _stream)) = stream_entry_parts(name) {
            return check_component(file);
        }
    }
    check_component(name)
}

/// Extraction component check that also accepts a final
/// `file:stream` NTFS stream component, but only under -os on
/// Windows (where writing that path really writes the stream).
/// Elsewhere check_component_extract applies: any colon is
/// refused as ADS/drive, exactly as pre-merge.
fn check_component_maybe_stream(part: &str, is_final: bool) -> io::Result<()> {
    #[cfg(windows)]
    if is_final && os_active() {
        if let Some((file, _stream)) = stream_entry_parts(part) {
            return check_component(file);
        }
    }
    let _ = is_final;
    check_component_extract(part)
}

/// Join an archive entry name onto dest, rejecting traversal, absolute
/// paths, drive letters, ADS colons and reserved device names.
/// Backslash is a separator on Windows, literal on Unix (`a\b`
/// extracts as one file there, never `a/b`).
fn safe_join(dest: &Path, name: &str) -> io::Result<PathBuf> {
    let normalized = normalize_entry_name(name);
    if normalized.starts_with('/') {
        return Err(bad(&format!("unsafe path in archive: {name}")));
    }
    let mut out = dest.to_path_buf();
    let mut any = false;
    let parts: Vec<&str> = normalized.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || *part == "." { continue; }
        if *part == ".." {
            return Err(bad(&format!("unsafe path in archive: {name}")));
        }
        check_component_maybe_stream(part, i + 1 == parts.len())?;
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
    // -ep3 restore deliberately writes outside dest; the containment
    // root is then the restored path's filesystem root.
    let root;
    let dest = if path_mode() == 4 && target.is_absolute() && !target.starts_with(dest) {
        root = target
            .ancestors()
            .last()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("/"));
        &root
    } else {
        dest
    };
    thread_local! {
        static DEST_CANON: std::cell::RefCell<Option<(PathBuf, PathBuf)>> =
            const { std::cell::RefCell::new(None) };
    }
    let dest_canon = DEST_CANON.with(|c| {
        let mut c = c.borrow_mut();
        if let Some((d, canon)) = c.as_ref() {
            if d == dest {
                return canon.clone();
            }
        }
        let canon = fs::canonicalize(dest).unwrap_or_else(|_| canonical_or_abs(dest));
        *c = Some((dest.to_path_buf(), canon.clone()));
        canon
    });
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
fn claim_target(seen: &mut HashSet<u64>, target: &Path, name: &str) -> bool {
    // Explicit -o+ overwrite: duplicate entries overwrite each
    // other in archive order, last wins, like the original
    // (interop rename-collide duplicate). Default stays
    // first-wins so hostile duplicates cannot clobber.
    if env::var("RUSTAR_OVERWRITE").is_ok_and(|v| v == "overwrite") {
        let _ = claim_target_quiet(seen, target);
        return true;
    }
    if !claim_target_quiet(seen, target) {
        eprintln!("warning: duplicate/colliding entry skipped: {}", sanitize_display(name));
        return false;
    }
    true
}

/// Claim without the warning; parallel extraction replays
/// duplicate warnings in archive order after workers join.
fn claim_target_quiet(seen: &mut HashSet<u64>, target: &Path) -> bool {
    // Hash the lowercased path streaming, no allocation per entry.
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for ch in target.to_string_lossy().chars() {
        for lower in ch.to_lowercase() {
            lower.hash(&mut hasher);
        }
    }
    seen.insert(hasher.finish())
}

fn flat_target(dest: &Path, name: &str) -> io::Result<PathBuf> {
    let normalized = normalize_entry_name(name);
    let base = normalized.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if base.is_empty() || base == "." || base == ".." {
        return Err(bad(&format!("unsafe path in archive: {name}")));
    }
    check_component_maybe_stream(base, true)?;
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
        if ai_active() {
            return; // -ai: do not restore stored attributes
        }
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
    if ai_active() {
        return if path.is_dir() { 0o755 } else { 0o644 };
    }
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

/// -ep3 extraction target: restore the entry to its original absolute
/// location. `C_/path` -> `C:\path` on Windows, `/path` elsewhere;
/// `__server/share/path` -> UNC on Windows, `/server/share/path`
/// elsewhere; a plain full path restores under the filesystem root
/// (or the destination's drive on Windows). `..` is still refused.
pub(crate) fn absolute_target(dest: &Path, name: &str) -> io::Result<PathBuf> {
    #[cfg(not(windows))]
    let _ = dest;
    let normalized = normalize_entry_name(name);
    let mut parts = normalized
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .peekable();
    let first = parts.peek().copied().unwrap_or("");
    let mut out: PathBuf;
    if first.len() == 2 && first.ends_with('_') && first.as_bytes()[0].is_ascii_alphabetic() {
        parts.next();
        #[cfg(windows)]
        {
            out = PathBuf::from(format!("{}:\\", &first[..1]));
        }
        #[cfg(not(windows))]
        {
            out = PathBuf::from("/");
        }
    } else if let Some(server) = first.strip_prefix("__") {
        if server.is_empty() {
            return Err(bad(&format!("unsafe path in archive: {name}")));
        }
        parts.next();
        #[cfg(windows)]
        {
            out = PathBuf::from(format!("\\\\{server}"));
        }
        #[cfg(not(windows))]
        {
            out = PathBuf::from("/").join(server);
        }
    } else {
        #[cfg(windows)]
        {
            // Keep the destination's drive/root for drive-less paths.
            out = dest
                .ancestors()
                .last()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("\\"));
        }
        #[cfg(not(windows))]
        {
            out = PathBuf::from("/");
        }
    }
    let mut any = false;
    for part in parts {
        if part == ".." {
            return Err(bad(&format!("unsafe path in archive: {name}")));
        }
        check_component_extract(part)?;
        out.push(part);
        any = true;
    }
    if !any {
        return Err(bad(&format!("unsafe path in archive: {name}")));
    }
    Ok(out)
}

/// Entry target honoring path mode: relative paths, -ep (flat), -ep1
/// (strip the base folder), -ep3 (restore absolute). `keep_paths=false`
/// (the `e` command) forces flat.
fn target_for(dest: &Path, name: &str, keep_paths: bool, is_dir: bool) -> io::Result<PathBuf> {
    let mode = if keep_paths { path_mode() } else { 1 };
    let target = match mode {
        4 => absolute_target(dest, name),
        // -ep: files flat in dest; directory entries create nothing
        1 if is_dir => Ok(dest.to_path_buf()),
        1 => flat_target(dest, name),
        2 => {
            let normalized = normalize_entry_name(name);
            let trimmed = normalized.trim_matches('/');
            match trimmed.split_once('/') {
                Some((_, rest)) if !rest.is_empty() => safe_join(dest, rest),
                Some(_) => Ok(dest.to_path_buf()), // the base folder itself
                None if is_dir => Ok(dest.to_path_buf()), // base folder entry
                None => safe_join(dest, trimmed),
            }
        }
        _ => safe_join(dest, name),
    }?;
    // Deep entries past MAX_PATH get the verbatim prefix so
    // create_dir_all/create_new_file work without the
    // LongPathsEnabled policy (interop spaces-long-path).
    let abs = if target.is_absolute() {
        target.clone()
    } else {
        env::current_dir().unwrap_or_default().join(&target)
    };
    Ok(if abs.to_string_lossy().len() > 240 {
        long_path(&abs)
    } else {
        target
    })
}

/// Extraction update gate from -u/-f, armed only for x/e commands
/// (extract_cmd sets RUSTAR_EXTRACT_GATE) so internal extraction
/// during repack/update never inherits it. Some(true) = freshen
/// (existing destination only), Some(false) = update (missing or
/// older destination). Freshen wins when both switches are given.
fn extract_gate() -> Option<bool> {
    if !env::var("RUSTAR_EXTRACT_GATE").is_ok_and(|v| v == "1") {
        return None;
    }
    if env::var("RUSTAR_FRESHEN").is_ok_and(|v| v == "1") {
        Some(true)
    } else if env::var("RUSTAR_UPDATE").is_ok_and(|v| v == "1") {
        Some(false)
    } else {
        None
    }
}

fn dest_mtime_secs(m: &fs::Metadata) -> i64 {
    match m.modified() {
        Ok(t) => match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        },
        Err(_) => i64::MAX,
    }
}

/// True when the -u/-f gate refuses this entry: freshen with no
/// existing destination, or an existing destination that is not
/// older than the archive copy (newer/equal destination is kept).
/// Unknown archive mtime (None, links) only applies the
/// existing-only half of freshen.
fn extract_gate_skips(target: &Path, entry_mtime: Option<i64>) -> bool {
    let Some(freshen_only) = extract_gate() else {
        return false;
    };
    match fs::symlink_metadata(target) {
        Err(_) => {
            if freshen_only {
                println!("skipping {} (freshen: not existing)", target.display());
            }
            freshen_only
        }
        Ok(m) if m.is_dir() => false,
        Ok(m) => match entry_mtime {
            Some(t) if t <= dest_mtime_secs(&m) => {
                println!(
                    "skipping {} (destination is newer or equal)",
                    target.display()
                );
                true
            }
            _ => false,
        },
    }
}

/// Resolve a file target under the overwrite mode. Ok(None) = skip this
/// entry (-o- and it exists). -or picks `name (1).ext`, `name (2).ext`...
fn resolve_target(target: &Path) -> io::Result<Option<PathBuf>> {
    resolve_target_mtime(target, None)
}

fn resolve_target_mtime(
    target: &Path,
    entry_mtime: Option<i64>,
) -> io::Result<Option<PathBuf>> {
    // Gate first: a skipped entry creates no parent directories
    // and never touches the newer destination file.
    if extract_gate_skips(target, entry_mtime) {
        return Ok(None);
    }
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            thread_local! {
                static PARENTS: std::cell::RefCell<HashSet<PathBuf>> =
                    std::cell::RefCell::new(HashSet::new());
            }
            let known = PARENTS.with(|p| p.borrow().contains(parent));
            if !known {
                fs::create_dir_all(parent)?;
                PARENTS.with(|p| {
                    p.borrow_mut().insert(parent.to_path_buf());
                });
            }
        }
    }
    match fs::symlink_metadata(target) {
        Err(_) => Ok(Some(target.to_path_buf())),
        Ok(m) if m.is_dir() => Err(bad(&format!("{} is a directory", target.display()))),
        Ok(_) if ver_active()
            && extract_gate().is_none()
            && overwrite_mode() != OverwriteMode::Overwrite =>
        {
            Err(bad(
                "-ver keeps previous versions instead of overwriting; it cannot be combined with -o- (skip) or -or (rename)",
            ))
        }
        // Gate passed (destination older): -u/-f themselves are
        // the overwrite decision, like the GUI update modes;
        // -o-/ask/rename do not re-decide it.
        Ok(_) if extract_gate().is_some() => {
            if let Some(cap) = ver_cap() {
                rotate_disk_versions(target, cap)?;
            } else {
                fs::remove_file(target)?;
            }
            Ok(Some(target.to_path_buf()))
        }
        Ok(_) => match overwrite_mode() {
            OverwriteMode::Overwrite => {
                // -ver: keep the previous copy as name;1 instead of
                // deleting it. Rotation happens here, before the new
                // data is written; if extraction then fails, the old
                // copy still survives in the version chain.
                if let Some(cap) = ver_cap() {
                    rotate_disk_versions(target, cap)?;
                } else {
                    fs::remove_file(target)?;
                }
                Ok(Some(target.to_path_buf()))
            }
            OverwriteMode::Ask => {
                eprint!("{} exists. Overwrite? [y]es/[n]o/[a]ll/[r]ename: ", target.display());
                let _ = io::stderr().flush();
                let mut line = String::new();
                io::stdin().read_line(&mut line)?;
                match line.trim().to_ascii_lowercase().as_str() {
                    "y" | "yes" => { fs::remove_file(target)?; Ok(Some(target.to_path_buf())) }
                    "a" | "all" => { env::set_var("RUSTAR_OVERWRITE","overwrite"); fs::remove_file(target)?; Ok(Some(target.to_path_buf())) }
                    "r" | "rename" => { env::set_var("RUSTAR_OVERWRITE","rename"); resolve_target(target) }
                    _ => Ok(None),
                }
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

struct CrcWriter<W: Write> {
    inner: W,
    table: [u32; 256],
    crc: u32,
    written: u64,
}
impl<W: Write> CrcWriter<W> {
    fn new(inner: W) -> Self {
        Self { inner, table: crc32_table(), crc: 0xFFFF_FFFF, written: 0 }
    }
    fn crc(&self) -> u32 {
        self.crc ^ 0xFFFF_FFFF
    }
}
impl<W: Write> Write for CrcWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        for &b in &buf[..n] {
            self.crc = self.table[((self.crc ^ b as u32) & 0xFF) as usize] ^ (self.crc >> 8);
        }
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Stream one ZIP entry via its local header to `out`, verifying size
/// and CRC. This is the duplicate/legacy-name-safe path: the zip
/// crate index resolves duplicate names to the last occurrence and
/// shifts every following entry (A,A,B,C corrupts B and drops C).
fn copy_zip_raw_entry<W: Write>(path: &Path, rec: &ZipCdRecord, out: W) -> io::Result<u64> {
    if rec.flags & 0x01 != 0 && rec.method != 99 {
        return Err(bad("traditional ZipCrypto entry cannot be raw-extracted"));
    }
    let offset = zip_offset(path).unwrap_or(0);
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset + rec.local_off))?;
    let mut hdr = [0u8; 30];
    f.read_exact(&mut hdr)
        .map_err(|_| bad("corrupt ZIP local header (truncated)"))?;
    if &hdr[..4] != b"PK\x03\x04" {
        return Err(bad("corrupt ZIP local header"));
    }
    let name_len = u16le(&hdr, 26) as usize;
    let extra_len = u16le(&hdr, 28) as usize;
    let mut name_extra = vec![0u8; name_len + extra_len];
    f.read_exact(&mut name_extra)
        .map_err(|_| bad("corrupt ZIP local header (truncated name/extra)"))?;
    // WinZip AES: decrypt to a private temp first (verifier + HMAC
    // checked), then decompress the actual method from there. The
    // zip crate's LZMA decoder expects an .lzma-alone header, not
    // the ZIP LZMA prefix, so crate decryption cannot read AES+LZMA.
    let mut aes_tmp: Option<PathBuf> = None;
    let (method, mut limited): (u16, Box<dyn Read>) = if rec.method == 99 {
        let extra = &name_extra[name_len..];
        let mut actual = None;
        let mut strength = 0u8;
        let mut pos = 0usize;
        while pos + 4 <= extra.len() {
            let id = u16le(extra, pos);
            let len = u16le(extra, pos + 2) as usize;
            if pos + 4 + len > extra.len() {
                break;
            }
            if id == 0x9901 && len == 7 {
                strength = extra[pos + 4 + 4];
                actual = Some(u16le(extra, pos + 4 + 5));
            }
            pos += 4 + len;
        }
        let actual = actual.ok_or_else(|| bad("corrupt ZIP AES entry (no AES extra field)"))?;
        let pw = password()
            .ok_or_else(|| bad("encrypted entry cannot be extracted (password required)"))?;
        let (tmp, tmp_file) = unique_temp_file("rustrar-aes", ".bin")?;
        let result = decrypt_winzip_aes(
            &mut f.take(rec.comp),
            &pw,
            strength,
            io::BufWriter::new(tmp_file),
        );
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let plain_len = fs::metadata(&tmp)?.len();
        aes_tmp = Some(tmp.clone());
        (actual, Box::new(File::open(&tmp)?.take(plain_len)))
    } else {
        (rec.method, Box::new(f.take(rec.comp)))
    };
    let mut crc_out = CrcWriter::new(out);
    let copied_result = (|| -> io::Result<u64> {
        Ok(match method {
        0 => copy_cancel_limited(&mut { limited }, &mut crc_out, rec.uncomp, &format!("corrupt ZIP entry {}", rec.name))?,
        8 => copy_cancel_limited(&mut flate2::read::DeflateDecoder::new(limited), &mut crc_out, rec.uncomp, &format!("corrupt ZIP entry {}", rec.name))?,
        9 => copy_cancel_limited(&mut legacy::Deflate64Decoder::new(limited), &mut crc_out, rec.uncomp, &format!("corrupt ZIP entry {}", rec.name))?,
        12 => copy_cancel_limited(&mut bzip2::read::BzDecoder::new(limited), &mut crc_out, rec.uncomp, &format!("corrupt ZIP entry {}", rec.name))?,
        14 => {
            // ZIP LZMA: version(2) + props-size(2)=5 + props(5) +
            // raw LZMA1 stream. Rebuild the .lzma-alone header
            // (props + unknown size) for the xz2 decoder.
            let mut prefix = [0u8; 9];
            limited
                .read_exact(&mut prefix)
                .map_err(|_| bad("corrupt ZIP LZMA entry (truncated header)"))?;
            if u16le(&prefix, 2) != 5 {
                return Err(bad("corrupt ZIP LZMA entry (bad properties size)"));
            }
            let mut alone = Vec::with_capacity(13);
            alone.extend_from_slice(&prefix[4..9]);
            alone.extend_from_slice(&[0xFF; 8]);
            let chained = io::Cursor::new(alone).chain(limited);
            let stream = xz2::stream::Stream::new_lzma_decoder(256 * 1024 * 1024)
                .map_err(io::Error::other)?;
            let mut decoder =
                xz2::bufread::XzDecoder::new_stream(io::BufReader::new(chained), stream);
            copy_cancel_limited(&mut decoder, &mut crc_out, rec.uncomp, &format!("corrupt ZIP entry {}", rec.name))?
        }
        95 => copy_cancel_limited(&mut xz2::read::XzDecoder::new_multi_decoder(limited), &mut crc_out, rec.uncomp, &format!("corrupt ZIP entry {}", rec.name))?,
        93 => {
            let mut d = zstd::Decoder::new(limited)?;
            copy_cancel_limited(&mut d, &mut crc_out, rec.uncomp, &format!("corrupt ZIP entry {}", rec.name))?
        }
        _ => return Err(bad(&format!("unsupported ZIP method {}", method))),
        })
    })();
    if let Some(tmp) = &aes_tmp {
        let _ = fs::remove_file(tmp);
    }
    let copied = copied_result?;
    crc_out.flush()?;
    if copied != rec.uncomp {
        return Err(bad(&format!(
            "corrupt ZIP entry {}: {} of {} bytes",
            rec.name, copied, rec.uncomp
        )));
    }
    if rec.crc != 0 && crc_out.crc() != rec.crc {
        return Err(bad(&format!("CRC mismatch for {}", rec.name)));
    }
    Ok(copied)
}



pub fn extract(path: &Path, dest: PathBuf, keep_paths: bool) -> io::Result<()> {
    #[cfg(not(windows))]
    if os_active() {
        return Err(bad("-os restores NTFS alternate data streams and is not available on this platform"));
    }
    #[cfg(not(unix))]
    if ow_active() {
        return Err(bad("-ow restores the Unix owner/group (uid/gid) and is not available on this platform"));
    }
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, |p| extract(p, dest.clone(), keep_paths));
    }
    let format = detect(path)?;
    fs::create_dir_all(&dest)
        .map_err(|e| bad(&format!("cannot create destination {}: {e}", dest.display())))?;
    let mut stats = Stats::default();
    let mut dir_modes: Vec<(PathBuf, u32, i64, i64, i64)> = Vec::new();
    let mut seen_targets: HashSet<u64> = HashSet::new();
    match format {
        Format::Zip => {
            // Walk central-directory records in order (legacy CP1256/
            // CP1252 names, duplicates): first duplicate wins, later
            // duplicates warn+skip, following entries are unaffected.
            let records = zip_cd_records(path)?;
            let mut name_counts: HashMap<String, usize> = HashMap::new();
            for r in &records {
                *name_counts.entry(r.name.clone()).or_default() += 1;
            }
            // Crate index by name, only needed to decrypt AES entries.
            let mut z = open_zip(path).ok();
            let mut crate_index: HashMap<String, usize> = HashMap::new();
            if let Some(z) = z.as_mut() {
                for i in 0..z.len() {
                    if let Ok(e) = z.by_index_raw(i) {
                        crate_index.entry(e.name().to_string()).or_insert(i);
                    }
                }
            }
            for (rec_index, rec) in records.iter().enumerate() {
                check_cancel()?;
                let name = rec.name.clone();
                if mes_active() && !rec.is_dir && (rec.flags & 0x01 != 0 || rec.method == 99) {
                    // -mes: skip encrypted entries (before claiming
                    // the target, so a later plain duplicate can win).
                    println!("skipping encrypted entry {name}");
                    stats.skipped += 1;
                    continue;
                }
                if !rec.is_dir {
                    if let Ok(t) = target_for(&dest, &name, keep_paths, false) {
                        if !claim_target(&mut seen_targets, &t, &name) {
                            stats.skipped += 1;
                            continue;
                        }
                    }
                }
                let encrypted = rec.flags & 0x01 != 0 || rec.method == 99;
                let result = (|| -> io::Result<bool> {
                    let ftype = rec.mode & 0o170000;
                    if ftype == 0o120000 {
                        // ZIP symlink: target is the entry content.
                        // Default/-ol- skip it; -ol creates safe
                        // relative links, -ola any target as written.
                        if !extract_links_allowed(false) {
                            println!("skipping link {name}");
                            return Ok(false);
                        }
                        if rec.uncomp > 64 * 1024 {
                            println!("skipping oversized symlink {name} ({} bytes)", rec.uncomp);
                            return Ok(false);
                        }
                        let mut bytes = Vec::new();
                        {
                            let mut lw = LimitWriter { inner: &mut bytes, limit: 64 * 1024, written: 0, what: format!("symlink {name}") };
                            copy_entry_by_index(path, rec_index, &mut lw)?;
                        }
                        let link = String::from_utf8_lossy(&bytes).into_owned();
                        let target = target_for(&dest, &name, keep_paths, false)?;
                        return finish_link_extract(&dest, &target, &link, &name);
                    }
                    if ftype != 0 && ftype != 0o100000 && ftype != 0o040000 {
                        println!("skipping special file {name}");
                        return Ok(false);
                    }
                    let target = target_for(&dest, &name, keep_paths, rec.is_dir)?;
                    if rec.is_dir {
                        fs::create_dir_all(&target)?;
                        if target != dest {
                            dir_modes.push((target, rec.mode, rec.mtime, rec.ctime, rec.atime));
                        }
                        return Ok(true);
                    }
                    let Some(target) = resolve_target_mtime(&target, Some(rec.mtime))? else {
                        return Ok(false);
                    };
                    // Re-check symlink escape after parent creation,
                    // then create_new so a planted symlink is not followed.
                    ensure_no_symlink_escape(&dest, &target)?;
                    let mut out = create_new_file(&target)?;
                    let copy_result = if rec.method == 99 {
                        // WinZip AES via the raw path (duplicates and
                        // AES+LZMA both work; crate index hides dupes
                        // and its LZMA decoder rejects the ZIP prefix).
                        copy_zip_raw_entry(path, rec, &mut out).map(|_| ())
                    } else if encrypted {
                        if name_counts.get(&name).copied().unwrap_or(0) > 1 {
                            Err(bad("encrypted duplicate entry cannot be extracted (first occurrence is hidden by the ZIP index)"))
                        } else if let (Some(z), Some(&i)) = (z.as_mut(), crate_index.get(&name)) {
                            match zip_entry(z, i) {
                                Ok(mut e) => copy_cancel_limited(&mut e, &mut out, rec.uncomp, &format!("corrupt ZIP entry {}", rec.name)).map(|_| ()),
                                Err(e) => Err(e),
                            }
                        } else {
                            Err(bad("encrypted entry cannot be extracted (password required)"))
                        }
                    } else {
                        copy_zip_raw_entry(path, rec, &mut out).map(|_| ())
                    };
                    if let Err(err) = copy_result {
                        drop(out);
                        remove_partial(&target);
                        return Err(err);
                    }
                    drop(out);
                    apply_mode(&target, rec.mode);
                    apply_entry_times(&target, rec.mtime, rec.ctime, rec.atime);
                    println!("{}", target.display());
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
            validate_7z_header(path)?;
            let mut reader = sevenz_open(path)?;
            let dest_ref = &dest;
            let stats_ref = &mut stats;
            let dir_modes_ref = &mut dir_modes;
            let seen_ref = &mut seen_targets;
            let overall = reader.for_each_entries(|entry, r| {
                if is_sevenz_pad(entry.name()) {
                    copy_cancel(r, &mut io::sink())?;
                    return Ok(true); // -hp padding: not extracted, not counted
                }
                check_cancel()?;
                let name = entry.name().to_string();
                let mode = if entry.has_windows_attributes {
                    entry.windows_attributes >> 16
                } else { 0 };
                let filetime_unix = |raw: u64| {
                    ((raw / 10_000_000).saturating_sub(11644473600)) as i64
                };
                let mtime = if entry.has_last_modified_date {
                    filetime_unix(entry.last_modified_date().to_raw())
                } else {
                    0
                };
                let ctime = if entry.has_creation_date {
                    filetime_unix(entry.creation_date().to_raw())
                } else {
                    0
                };
                let atime = if entry.has_access_date {
                    filetime_unix(entry.access_date().to_raw())
                } else {
                    0
                };
                let result = (|| -> io::Result<bool> {
                    let target = target_for(dest_ref, &name, keep_paths, entry.is_directory())?;
                    if !entry.is_directory() && !claim_target(seen_ref, &target, &name) {
                        copy_cancel(r, &mut io::sink())?;
                        return Ok(false);
                    }
                    if entry.is_directory() {
                        fs::create_dir_all(&target)?;
                        if target != *dest_ref {
                            dir_modes_ref.push((target, mode, mtime, ctime, atime));
                        }
                        copy_cancel(r, &mut io::sink())?;
                    } else if mode & 0o170000 == 0o120000 {
                        // 7z symlink: target is the entry content.
                        if !extract_links_allowed(false) {
                            println!("skipping link {name}");
                            copy_cancel(r, &mut io::sink())?;
                            return Ok(false);
                        }
                        if entry.size() > 64 * 1024 {
                            println!("skipping oversized symlink {name} ({} bytes)", entry.size());
                            copy_cancel(r, &mut io::sink())?;
                            return Ok(false);
                        }
                        let mut bytes = Vec::new();
                        copy_cancel_limited(r, &mut bytes, 64 * 1024, &format!("symlink {name}"))?;
                        let link = String::from_utf8_lossy(&bytes).into_owned();
                        return finish_link_extract(dest_ref, &target, &link, &name);
                    } else {
                        let Some(target) = resolve_target_mtime(&target, Some(mtime))? else {
                            copy_cancel(r, &mut io::sink())?;
                            return Ok(false);
                        };
                        ensure_no_symlink_escape(dest_ref, &target)?;
                        let mut out = create_new_file(&target)?;
                        if let Err(err) = copy_cancel(r, &mut out) {
                            drop(out);
                            remove_partial(&target);
                            return Err(err);
                        }
                        drop(out);
                        apply_mode(&target, mode);
                        apply_entry_times(&target, mtime, ctime, atime);
                        println!("{}", target.display());
                    }
                    Ok(true)
                })();
                match result {
                    Ok(true) => stats_ref.ok += 1,
                    Ok(false) => stats_ref.skipped += 1,
                    Err(e) => {
                        // drain remaining entry data so iteration can continue
                        // (unless cancelled: stop instead of draining)
                        if cancel_requested() {
                            return Err(e.into());
                        }
                        let _ = copy_cancel(r, &mut io::sink());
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
            let mut deferred_hard_links: Vec<(String, String)> = Vec::new();
            for entry in entries {
                check_cancel()?;
                let mut e = match entry {
                    Ok(e) => e,
                    Err(err) => { stats.fail("tar entry", &err); break; }
                };
                let name = decode_raw_name(&e.path_bytes());
                let etype = e.header().entry_type();
                if etype.is_hard_link() {
                    let link = e
                        .link_name_bytes()
                        .map(|b| decode_raw_name(&b))
                        .unwrap_or_default();
                    if ol_mode().as_deref() != Some("skip")
                        && !hard_link_source_ready(&dest, &link, keep_paths)
                    {
                        // Source entry may come later in the archive:
                        // retry once after the remaining entries.
                        deferred_hard_links.push((name.clone(), link));
                        continue;
                    }
                    let result = (|| -> io::Result<bool> {
                        let target = target_for(&dest, &name, keep_paths, false)?;
                        if !claim_target(&mut seen_targets, &target, &name) {
                            return Ok(false);
                        }
                        finish_hard_link_extract(&dest, &target, &link, &name, keep_paths)
                    })();
                    match result {
                        Ok(true) => stats.ok += 1,
                        Ok(false) => stats.skipped += 1,
                        Err(err) => stats.fail(&name, &err),
                    }
                    continue;
                }
                if etype.is_symlink() {
                    if !extract_links_allowed(false) {
                        println!("skipping link {name}");
                        stats.skipped += 1;
                        continue;
                    }
                    let link = e
                        .link_name_bytes()
                        .map(|b| decode_raw_name(&b))
                        .unwrap_or_default();
                    let result = (|| -> io::Result<bool> {
                        let target = target_for(&dest, &name, keep_paths, false)?;
                        if !claim_target(&mut seen_targets, &target, &name) {
                            return Ok(false);
                        }
                        finish_link_extract(&dest, &target, &link, &name)
                    })();
                    match result {
                        Ok(true) => stats.ok += 1,
                        Ok(false) => stats.skipped += 1,
                        Err(err) => stats.fail(&name, &err),
                    }
                    continue;
                }
                if !etype.is_file() && !etype.is_dir() {
                    println!("skipping special file {name}");
                    stats.skipped += 1;
                    continue;
                }
                let mode = e.header().mode().unwrap_or(0);
                let mtime = e.header().mtime().unwrap_or(0) as i64;
                let (ctime, atime) = match e.header().as_gnu() {
                    Some(gnu) => (
                        gnu.ctime().unwrap_or(0) as i64,
                        gnu.atime().unwrap_or(0) as i64,
                    ),
                    None => (0, 0),
                };
                let result = (|| -> io::Result<bool> {
                    let target = target_for(&dest, &name, keep_paths, etype.is_dir())?;
                    if !etype.is_dir() && !claim_target(&mut seen_targets, &target, &name) {
                        return Ok(false);
                    }
                    if etype.is_dir() {
                        fs::create_dir_all(&target)?;
                        if target != dest {
                            dir_modes.push((target, mode, mtime, ctime, atime));
                        }
                    } else {
                        let Some(target) = resolve_target_mtime(&target, Some(mtime))? else {
                            return Ok(false);
                        };
                        ensure_no_symlink_escape(&dest, &target)?;
                        let mut out = create_new_file(&target)?;
                        let expected = e.size();
                        match copy_cancel(&mut e, &mut out) {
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
                        apply_entry_times(&target, mtime, ctime, atime);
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
            retry_deferred_hard_links(
                &dest,
                keep_paths,
                deferred_hard_links,
                &mut seen_targets,
                &mut stats,
            );
        }
        Format::Rar => {
            rar_extract(path, &dest, keep_paths, &mut stats, &mut dir_modes, &mut seen_targets)?;
        }
        Format::Legacy(kind) => {
            legacy_extract(path, kind, &dest, keep_paths, &mut stats, &mut dir_modes, &mut seen_targets)?;
        }
        f => {
            let stem = path.file_stem().unwrap_or_default();
            let target = dest.join(stem);
            let file = File::open(path)?;
            let mut reader: Box<dyn Read> = match f {
                Format::Gz => Box::new(flate2::read::MultiGzDecoder::new(file)),
                Format::Bz2 => Box::new(bzip2::read::MultiBzDecoder::new(file)),
                Format::Xz => Box::new(xz2::read::XzDecoder::new_multi_decoder(file)),
                Format::Zst => Box::new(zstd::Decoder::new(file)?),
                _ => unreachable!(),
            };
            let archive_mtime = fs::metadata(path).map(|m| dest_mtime_secs(&m)).ok();
            match resolve_target_mtime(&target, archive_mtime)? {
                None => stats.skipped += 1,
                Some(target) => {
                    ensure_no_symlink_escape(&dest, &target)?;
                    let mut out = create_new_file(&target)?;
                    if let Err(err) = copy_cancel(&mut reader, &mut out) {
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
    dir_modes.sort_by_key(|(p, _, _, _, _)| std::cmp::Reverse(p.components().count()));
    for (p, mode, mtime, ctime, atime) in dir_modes {
        apply_mode(&p, mode);
        apply_entry_times(&p, mtime, ctime, atime);
    }
    stats.finish("extract")
}

// ---- creation ----

struct CollectEntry {
    disk: PathBuf,
    name: String,
    is_dir: bool,
    mode: u32,
    mtime: i64,
    /// -tsc/-tsa: creation / last-access times (unix seconds, 0 =
    /// unknown). Always collected; writers store them only when the
    /// matching -ts kind is enabled.
    ctime: i64,
    atime: i64,
    link_target: Option<String>,
    /// -ow: owner/group uid/gid (0 = unknown / not Unix). Writers
    /// store them only when -ow is given.
    uid: u32,
    gid: u32,
    /// -oh: archive name of the first entry with the same inode;
    /// this entry is stored as a hard link to it (TAR/RAR only).
    hard_link: Option<String>,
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

/// Archive name for an input: absolute (or ../) inputs under the
/// current directory store their cwd-relative path, so
/// `a arc.zip /cwd/move.txt` updates `move.txt`, not `cwd/move.txt`.
fn archive_name_for(p: &Path, input: &str) -> String {
    let needs_relative = p.is_absolute()
        || input.split('/').any(|c| c == "..")
        || input.starts_with("./");
    if needs_relative {
        let canon = canonical_or_abs(p);
        let cwd = env::current_dir()
            .map(|d| canonical_or_abs(&d))
            .unwrap_or_default();
        if let Ok(rel) = canon.strip_prefix(&cwd) {
            if !rel.as_os_str().is_empty() {
                return rel
                    .components()
                    .map(|c| decode_raw_name(&os_bytes(c.as_os_str())))
                    .collect::<Vec<_>>()
                    .join("/");
            }
            return String::new();
        }
        if p.is_absolute() {
            // Outside cwd: store just the final component.
            return p
                .file_name()
                .map(|n| decode_raw_name(&os_bytes(n)))
                .unwrap_or_default();
        }
    }
    archive_name(input)
}

fn canonical_or_abs(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(long_path(p)) {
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
    let archive_file_name = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    // RAR5 and TAR store symlinks as links; ZIP/7z follow them.
    // -ol/-ola store links as links in every format; -ol- skips
    // links entirely instead of following them.
    let skip_links = ol_mode().as_deref() == Some("skip");
    let preserve_links = !skip_links
        && (matches!(ol_mode().as_deref(), Some("link") | Some("abs"))
            || ends_with_ci(&archive_file_name, ".rar")
            || is_tar_name(&archive_file_name));
    let mut out: Vec<CollectEntry> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    fn push(
        out: &mut Vec<CollectEntry>,
        seen: &mut HashSet<String>,
        archive_abs: &Path,
        disk: PathBuf,
        name: String,
        is_dir: bool,
        link_target: Option<String>,
    ) {
        // Verbatim form once cwd+relative crosses MAX_PATH,
        // even when the relative path alone looks short.
        let disk = long_path(&disk);
        if name.is_empty() {
            return;
        }
        if is_dir && files_only() {
            return; // mf: files only, no directory entries
        }
        if let Ok(exts) = env::var("RUSTAR_SE") {
            if !is_dir {
                let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
                let ok = exts.split([';', ',']).any(|e| e.trim().trim_start_matches('.').to_lowercase() == ext);
                if !ok { return; }
            }
        }
        if ao_active() && !is_dir && link_target.is_none() && !archive_bit(&disk) {
            return; // -ao: only files with Archive attribute set
        }
        if !selection_accepts(&name, is_dir, &disk, link_target.is_some()) {
            return; // -x/-n/-sl/-sm/-ta/-tb/-tn/-to filtered it out
        }
        // -ep: store base names only. -ep1: strip the base folder.
        // -ep2/-ep3: store the full disk path.
        let name = match path_mode() {
            1 => name.rsplit('/').next().unwrap_or(&name).to_string(),
            2 => match name.split_once('/') {
                Some((_, rest)) if !rest.is_empty() => rest.to_string(),
                _ => name,
            },
            mode @ (3 | 4) => {
                let full = full_path_name(&disk, mode);
                if is_dir && !full.ends_with('/') {
                    format!("{full}/")
                } else {
                    full
                }
            }
            _ => name,
        };
        // -cl/-cu: convert the stored name's case (the -ap prefix
        // below is kept as given).
        let name = apply_name_case(name);
        // -ap<path>: store everything under this archive-internal path.
        let name = match env::var("RUSTAR_AP") {
            Ok(ap) if !ap.is_empty() => format!("{}/{name}", ap.trim_end_matches('/')),
            _ => name,
        };
        if name.is_empty() {
            return;
        }
        // Never create an entry our own extraction would refuse
        // (any colon/ADS, Windows-illegal <>\"|?*, controls,
        // trailing dot/space, reserved device names): warn and
        // skip it loudly instead of archiving rc0 and failing at
        // extract time.
        for part in name.trim_end_matches('/').split('/') {
            if let Err(e) = check_component_create(part) {
                eprintln!(
                    "warning: skipping {} ({}); rename it to archive it",
                    sanitize_display(&name),
                    e
                );
                return;
            }
        }
        if !is_dir
            && link_target.is_none()
            && disk.file_name() == archive_abs.file_name()
            && canonical_or_abs(&disk) == archive_abs
        {
            eprintln!("warning: excluding the output archive itself: {}", disk.display());
            return;
        }
        if !seen.insert(name.to_lowercase()) {
            eprintln!("warning: duplicate input skipped: {name}");
            return;
        }
        // One stat for mode/mtime/ctime/atime/owner (was four).
        let meta = if link_target.is_some() {
            fs::symlink_metadata(&disk)
        } else {
            fs::metadata(&disk)
        }
        .ok();
        let mtime = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mode = if link_target.is_some() {
            0o120777
        } else if ai_active() {
            if is_dir { 0o755 } else { 0o644 }
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                meta.as_ref().map(|m| m.mode() & 0o7777).unwrap_or(0o644)
            }
            #[cfg(not(unix))]
            {
                if is_dir { 0o755 } else { 0o644 }
            }
        };
        let (ctime, atime) = match &meta {
            Some(m) => (
                m.created().map(system_time_unix).unwrap_or(0),
                m.accessed().map(system_time_unix).unwrap_or(0),
            ),
            None => (0, 0),
        };
        #[cfg(unix)]
        let (uid, gid) = {
            use std::os::unix::fs::MetadataExt;
            meta.as_ref().map(|m| (m.uid(), m.gid())).unwrap_or((0, 0))
        };
        #[cfg(not(unix))]
        let (uid, gid) = (0, 0);
        out.push(CollectEntry { disk, name, is_dir, mode, mtime, ctime, atime, link_target, uid, gid, hard_link: None });
    }

    // Iterative walker (deep trees cannot overflow the stack). Loop
    // detection is per-branch (ancestor chain), so the same directory
    // reached via two sibling paths is archived under both names.
    fn walk(
        out: &mut Vec<CollectEntry>,
        seen: &mut HashSet<String>,
        archive_abs: &Path,
        preserve_links: bool,
        disk: &Path,
        name: &str,
    ) -> io::Result<()> {
        let mut stack: Vec<(PathBuf, String, Vec<PathBuf>)> =
            vec![(disk.to_path_buf(), name.to_string(), vec![canonical_or_abs(disk)])];
        while let Some((dir, dir_name, ancestors)) = stack.pop() {
            // Long paths: canonicalize yields the \\?\ verbatim
            // form children inherit (interop spaces-long-path).
            let dir = long_path(&dir);
            let mut children: Vec<PathBuf> = Vec::new();
            for e in fs::read_dir(long_path(&dir))? {
                children.push(e?.path());
            }
            if !env::var("RUSTAR_DS").is_ok_and(|v| v == "1") {
                children.sort();
            }
            let mut subdirs: Vec<(PathBuf, String, Vec<PathBuf>)> = Vec::new();
            for child in children {
                let fname = child
                    .file_name()
                    .map(|n| decode_raw_name(&os_bytes(n)))
                    .unwrap_or_default();
                let child_name = if dir_name.is_empty() {
                    fname
                } else {
                    format!("{dir_name}/{fname}")
                };
                let meta = fs::symlink_metadata(long_path(&child))?;
                if meta.file_type().is_symlink() {
                    if ol_mode().as_deref() == Some("skip") {
                        eprintln!("warning: skipping symlink (-ol-): {}", child.display());
                        continue;
                    }
                    if preserve_links {
                        let target = fs::read_link(&child)
                            .map(|t| t.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        push(out, seen, archive_abs, child, child_name, false, Some(target));
                        continue;
                    }
                    match fs::metadata(&child) {
                        Ok(m) if m.is_dir() => {
                            if !recurse() {
                                continue;
                            }
                            let canon = canonical_or_abs(&child);
                            if ancestors.contains(&canon) {
                                eprintln!("warning: directory loop skipped: {}", child.display());
                                continue;
                            }
                            eprintln!("warning: following symlink to directory: {}", child.display());
                            push(out, seen, archive_abs, child.clone(), child_name.clone(), true, None);
                            let mut anc = ancestors.clone();
                            anc.push(canon);
                            subdirs.push((child, child_name, anc));
                        }
                        Ok(_) => {
                            eprintln!("warning: following symlink: {}", child.display());
                            push(out, seen, archive_abs, child, child_name, false, None);
                        }
                        Err(e) => {
                            eprintln!("warning: skipping broken symlink {}: {e}", child.display());
                        }
                    }
                } else if meta.is_dir() {
                    if !recurse() {
                        continue;
                    }
                    let canon = canonical_or_abs(&child);
                    if ancestors.contains(&canon) {
                        eprintln!("warning: directory loop skipped: {}", child.display());
                        continue;
                    }
                    push(out, seen, archive_abs, child.clone(), child_name.clone(), true, None);
                    let mut anc = ancestors.clone();
                    anc.push(canon);
                    subdirs.push((child, child_name, anc));
                } else if meta.is_file() {
                    push(out, seen, archive_abs, child, child_name, false, None);
                } else {
                    eprintln!("warning: skipping special file: {}", child.display());
                }
            }
            // Preserve sorted order of subdirectory expansion.
            for item in subdirs.into_iter().rev() {
                stack.push(item);
            }
        }
        Ok(())
    }

    for input in inputs {
        let p = Path::new(input);
        let meta = fs::symlink_metadata(p)
            .map_err(|_| bad(&format!("input not found: {input}")))?;
        let name = archive_name_for(p, input);
        if meta.file_type().is_symlink() && skip_links {
            eprintln!("warning: skipping symlink (-ol-): {input}");
            continue;
        }
        if meta.file_type().is_symlink() && preserve_links {
            let target = fs::read_link(p)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_default();
            let name = if name.is_empty() {
                p.file_name().map(|n| decode_raw_name(&os_bytes(n))).unwrap_or_default()
            } else {
                name
            };
            push(&mut out, &mut seen, &archive_abs, p.to_path_buf(), name, false, Some(target));
        } else if meta.file_type().is_symlink() {
            let m = fs::metadata(p)
                .map_err(|e| bad(&format!("broken symlink {input}: {e}")))?;
            eprintln!("warning: following symlink: {input}");
            if m.is_dir() {
                push(&mut out, &mut seen, &archive_abs, p.to_path_buf(), name.clone(), true, None);
                walk(&mut out, &mut seen, &archive_abs, preserve_links, p, &name)?;
            } else {
                let name = if name.is_empty() {
                    p.file_name().map(|n| decode_raw_name(&os_bytes(n))).unwrap_or_default()
                } else {
                    name
                };
                push(&mut out, &mut seen, &archive_abs, p.to_path_buf(), name, false, None);
            }
        } else if meta.is_dir() {
            // "." or "/" -> archive children at top level, no prefix entry
            if !name.is_empty() {
                push(&mut out, &mut seen, &archive_abs, p.to_path_buf(), name.clone(), true, None);
            }
            walk(&mut out, &mut seen, &archive_abs, preserve_links, p, &name)?;
        } else if meta.is_file() {
            let name = if name.is_empty() {
                p.file_name().map(|n| decode_raw_name(&os_bytes(n))).unwrap_or_default()
            } else {
                name
            };
            push(&mut out, &mut seen, &archive_abs, p.to_path_buf(), name, false, None);
        } else {
            return Err(bad(&format!("not a regular file: {input}")));
        }
    }
    // -ed: drop directory entries with no file/link descendants.
    if env::var("RUSTAR_ED").is_ok_and(|v| v == "1") {
        let file_names: Vec<String> =
            out.iter().filter(|e| !e.is_dir).map(|e| e.name.clone()).collect();
        out.retain(|e| {
            !e.is_dir
                || file_names
                    .iter()
                    .any(|n| n.starts_with(&format!("{}/", e.name.trim_end_matches('/'))))
        });
    }
    if out.is_empty() {
        return Err(bad("nothing to archive"));
    }
    // -oh: later entries sharing an inode with an earlier regular
    // file become hard-link entries naming that first entry.
    if oh_active() {
        let mut first_by_identity: HashMap<(u64, u64), String> = HashMap::new();
        for entry in out.iter_mut() {
            if entry.is_dir || entry.link_target.is_some() {
                continue;
            }
            if let Some(id) = file_identity(&entry.disk) {
                match first_by_identity.get(&id) {
                    Some(first) if *first != entry.name => {
                        entry.hard_link = Some(first.clone());
                    }
                    _ => {
                        first_by_identity.entry(id).or_insert_with(|| entry.name.clone());
                    }
                }
            }
        }
    }
    // -os: each named NTFS stream becomes its own `file:stream`
    // entry right after its base file. Windows only (validated
    // before creation); ntfs_streams is empty elsewhere.
    if os_active() {
        let bases: Vec<CollectEntry> = out
            .iter()
            .filter(|e| !e.is_dir && e.link_target.is_none() && e.hard_link.is_none())
            .map(|e| CollectEntry {
                disk: e.disk.clone(),
                name: e.name.clone(),
                is_dir: false,
                mode: e.mode,
                mtime: e.mtime,
                ctime: e.ctime,
                atime: e.atime,
                link_target: None,
                uid: e.uid,
                gid: e.gid,
                hard_link: None,
            })
            .collect();
        for base in bases {
            for (stream, disk) in ntfs_streams(&base.disk) {
                let name = format!("{}:{stream}", base.name);
                if !seen.insert(name.to_lowercase()) {
                    eprintln!("warning: duplicate stream skipped: {name}");
                    continue;
                }
                out.push(CollectEntry {
                    disk,
                    name,
                    is_dir: false,
                    mode: base.mode,
                    mtime: base.mtime,
                    ctime: base.ctime,
                    atime: base.atime,
                    link_target: None,
                    uid: base.uid,
                    gid: base.gid,
                    hard_link: None,
                });
            }
        }
    }
    // -tl: remember the latest archived file time for create/update.
    if let Some(latest) = out.iter().filter(|e| !e.is_dir).map(|e| e.mtime).max() {
        env::set_var("RUSTAR_TL_MTIME", latest.to_string());
    }
    // -tsp: remember source access times; reading the files during
    // archiving bumps them, restore_tsp_sources puts them back.
    if ts_config().preserve_atime {
        if let Ok(mut stash) = TSP_SOURCES.lock() {
            for e in out.iter().filter(|e| !e.is_dir && e.link_target.is_none()) {
                stash.push((e.disk.clone(), e.mtime, e.atime));
            }
        }
    }
    Ok(out)
}

/// -tsp source (path, mtime, atime) collected for restoration.
static TSP_SOURCES: std::sync::Mutex<Vec<(PathBuf, i64, i64)>> =
    std::sync::Mutex::new(Vec::new());

/// -tsp: put back the source files' original access times after
/// archiving read them. No-op when -tsp was not given.
fn restore_tsp_sources() {
    let Ok(mut stash) = TSP_SOURCES.lock() else { return };
    for (path, mtime, atime) in stash.drain(..) {
        if atime <= 0 {
            continue;
        }
        let to_time = |secs: i64| {
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs.max(0) as u64)
        };
        let mut times = std::fs::FileTimes::new().set_accessed(to_time(atime));
        if mtime > 0 {
            times = times.set_modified(to_time(mtime));
        }
        if let Ok(f) = OpenOptions::new().write(true).open(&path) {
            let _ = f.set_times(times);
        }
    }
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

/// SFX payload format: RAR unless ZIP was explicitly chosen
/// (--sfx-format=zip / -afzip; the GUI passes its radio choice).
/// The original's SFX payload is RAR, so a ZIP default made
/// original extraction of our .exe fail (interop sfx rc3) and
/// broke -sfx -s solid.
fn sfx_rar_payload() -> bool {
    !env::var("RUSTAR_SFX_FORMAT").is_ok_and(|v| v == "zip")
        && !env::var("RUSTAR_AF").is_ok_and(|v| v == "zip")
}

pub fn create_archive(archive: &Path, inputs: &[String]) -> io::Result<()> {
    // Post-creation switches (-z comment, -rr recovery record, -t test
    // after archiving, -sfx convert) run once, in the outermost call;
    // volume/temp inner calls skip them via RUSTAR_POST_ACTIVE.
    if env::var("RUSTAR_POST_ACTIVE").is_ok() {
        return create_archive_inner(archive, inputs);
    }
    env::remove_var("RUSTAR_POST_DONE");
    // -sfx with an .exe target: build the payload first (RAR by
    // default like the original; ZIP only when explicitly
    // requested via --sfx-format=zip / -afzip, which the GUI
    // sets from its format radio), then convert.
    let sfx_exe_target = env::var("RUSTAR_SFX").is_ok_and(|v| v == "1")
        && archive.file_name().unwrap_or_default().to_string_lossy().to_lowercase().ends_with(".exe");
    let build_path;
    let archive = if sfx_exe_target {
        if fs::symlink_metadata(archive).is_ok() && !force() {
            return Err(bad(&format!("{} already exists (use -y to overwrite)", archive.display())));
        }
        let rar_payload = sfx_rar_payload();
        build_path = archive.with_extension(if rar_payload { "rar" } else { "zip" });
        // The payload is built at the .zip/.rar sibling and then
        // converted (which deletes it): never merge into, or
        // delete, an archive the user already has there. -y
        // authorizes overwriting the .exe, not its sibling.
        if fs::symlink_metadata(&build_path).is_ok() {
            return Err(bad(&format!(
                "SFX payload path {} already exists; rename it or choose another SFX name",
                build_path.display()
            )));
        }
        &build_path
    } else {
        archive
    };
    validate_create_switches(archive)?;
    capture_preserve_service(archive);
    // -tk: remember the existing archive's time, restore it after.
    let tk_mtime = if env::var("RUSTAR_TK").is_ok_and(|v| v == "1") && archive.is_file() {
        Some(disk_mtime_unix(archive))
    } else {
        None
    };
    // -hp with comment/QO: build with plain headers so the
    // post-steps can parse/rebuild, then encrypt headers (and
    // CMT/QO service data) in post_create before any SFX step.
    let henc_service = header_encrypt()
        && volume_size().is_none()
        && archive
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase()
            .ends_with(".rar")
        && (comment_requested()
            || env::var("RUSTAR_QO").is_ok_and(|v| v == "1")
            || env::var("RUSTAR_LOCK").is_ok_and(|v| v == "1"));
    if henc_service {
        env::set_var("RUSTAR_HENC_PLAIN_TMP", "1");
    }
    env::set_var("RUSTAR_POST_ACTIVE", "1");
    let built = create_archive_inner(archive, inputs);
    env::remove_var("RUSTAR_POST_ACTIVE");
    env::remove_var("RUSTAR_HENC_PLAIN_TMP");
    restore_tsp_sources();
    built?;
    if henc_service {
        env::set_var("RUSTAR_HENC_ENCRYPT_AFTER_POST", "1");
    }
    let posted = post_create(archive);
    env::remove_var("RUSTAR_HENC_ENCRYPT_AFTER_POST");
    posted?;
    // -tl: archive time = latest archived file time. With an SFX
    // .exe target the payload zip was converted; stamp the .exe too.
    if env::var("RUSTAR_TL").is_ok_and(|v| v == "1") && !env::var("RUSTAR_DA").is_ok_and(|v| v == "1") {
        if let Some(latest) = env_i64("RUSTAR_TL_MTIME") {
            if archive.exists() {
                set_mtime(archive, latest);
            }
            let exe = archive.with_extension("exe");
            if sfx_exe_target && exe.exists() {
                set_mtime(&exe, latest);
            }
        }
    }
    if let Some(mtime) = tk_mtime {
        if archive.exists() {
            set_mtime(archive, mtime);
        }
    }
    env::set_var("RUSTAR_POST_DONE", "1");
    Ok(())
}

/// Refuse switch/format combinations we cannot honor, before creating
/// anything, so a guarantee is never silently false.
fn validate_create_switches(archive: &Path) -> io::Result<()> {
    let name = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    // -af<format> overrides the extension's format.
    let af = env::var("RUSTAR_AF").unwrap_or_default();
    let is_rar = af == "rar" || (af.is_empty() && ends_with_ci(&name, ".rar"));
    let is_zip = af == "zip" || (af.is_empty() && is_zip_name(&name));
    let is_7z = af == "7z" || (af.is_empty() && ends_with_ci(&name, ".7z"));
    // -s solid is honored by the 7z and RAR writers; never silently
    // ignore an explicit -s for ZIP/TAR. (A saved solid setting only
    // applies where supported, as before.)
    if env::var("RUSTAR_SOLID").is_ok_and(|v| v == "1") && !is_7z && !is_rar {
        // Documented per format: ZIP entries are independently
        // compressed by spec (no solid block concept a standard
        // reader would honor); TAR is an uncompressed container.
        let why = if is_zip {
            "-s solid is not a ZIP format feature: ZIP entries are independently compressed, use .7z or .rar for solid"
        } else {
            "-s solid archives are only supported for .7z and .rar creation (TAR is an uncompressed container)"
        };
        return Err(bad(why));
    }
    // -s with -m0 is valid (interop m0-solid forward):
    // solid flag set, entries stored, chain breaks per
    // stored entry like the original.
    if env::var("RUSTAR_LOCK").is_ok_and(|v| v == "1") {
        if volume_size().is_some() && !native_rar_volumes(archive) {
            return Err(bad("-k lock cannot be combined with volumes (-v)"));
        }
        if !is_zip && !is_rar {
            return Err(bad("-k lock is only supported for ZIP and RAR archives"));
        }
    }
    if header_encrypt() {
        if password().is_none() {
            return Err(bad("-hp needs a password: use -hp<password> or set RUSTAR_PASSWORD"));
        }
        if is_zip {
            return Err(bad(
                "-hp cannot encrypt ZIP file names (ZIP AES encrypts data only, names stay visible); use -p<password> for data-only ZIP encryption, or .rar/.7z with -hp for encrypted names+data",
            ));
        }
        if !is_7z && !is_rar {
            return Err(bad("-hp header encryption is only supported for .7z and .rar archives"));
        }
    }
    if env::var("RUSTAR_SFX").is_ok_and(|v| v == "1") {
        if !is_zip && !is_rar {
            return Err(bad("-sfx conversion is only supported for ZIP and RAR archives (the built-in stub extracts a ZIP or RAR payload)"));
        }
        if volume_size().is_some() && !native_rar_volumes(archive) {
            return Err(bad("-sfx cannot be combined with volumes (-v)"));
        }
        // Fail before creating anything when the SFX icon is
        // missing or a shortcut spec is malformed, not after the
        // payload archive has been built.
        if let Ok(icon) = env::var("RUSTAR_SFX_ICON") {
            if !icon.is_empty() && !Path::new(&icon).is_file() {
                return Err(bad(&format!("SFX icon {icon} not found")));
            }
        }
        if let Ok(specs) = env::var("RUSTAR_SFX_SHORTCUTS") {
            for line in specs.lines().filter(|l| !l.trim().is_empty()) {
                if parse_sfx_shortcut(line.trim()).is_none() {
                    return Err(bad(&format!(
                        "bad SFX shortcut spec {line:?} (want D|P|T|S,src[,folder,description,name,icon])"
                    )));
                }
            }
        }
    }
    if env::var("RUSTAR_RR").is_ok() {
        if volume_size().is_some() && !native_rar_volumes(archive) {
            return Err(bad("-rr recovery record cannot be combined with volumes (-v); use rv to create recovery volumes"));
        }
        if !is_zip && !is_rar {
            return Err(bad("-rr recovery record is only supported for ZIP and RAR archives"));
        }
    }
    if blake2_active() && !is_rar {
        return Err(bad("-htb BLAKE2 checksum is only supported for RAR archives"));
    }
    if env::var("RUSTAR_QO").is_ok_and(|v| v == "1") {
        if !is_rar {
            return Err(bad("-qo quick-open information is only supported for RAR archives"));
        }
        if volume_size().is_some() && !native_rar_volumes(archive) {
            return Err(bad("-qo quick-open cannot be combined with volumes (-v)"));
        }
    }
    if env::var("RUSTAR_MS").is_ok_and(|v| !v.is_empty()) {
        // Per-entry store types need a per-entry method choice: ZIP
        // has it, RAR creation honors it per entry. 7z/TAR would
        // silently compress the listed types, so refuse loudly.
        if !is_zip && !is_rar {
            return Err(bad("-ms store types are only supported for ZIP and RAR archives"));
        }
        if is_zip && method().as_deref() == Some("lzma2") {
            return Err(bad("-ms cannot be combined with --method=lzma2 (manual LZMA writer has no per-entry store)"));
        }
    }
    #[cfg(not(windows))]
    if ac_active() || ao_active() {
        return Err(bad("-ac/-ao use the Windows Archive attribute and are not available on this platform"));
    }
    if env::var("RUSTAR_VP").is_ok_and(|v| v == "1") && volume_size().is_none() {
        return Err(bad("-vp (pause before each volume) requires volumes (-v<size>)"));
    }
    if vn_active() {
        if volume_size().is_none() {
            return Err(bad("-vn (old volume naming) requires volumes (-v<size>)"));
        }
        if !is_rar {
            return Err(bad("-vn (old volume naming .rar/.r00) is only supported for RAR archives"));
        }
    }
    if en_active() {
        if !is_rar {
            return Err(bad("-en (no end of archive block) is only supported for RAR archives"));
        }
        if volume_size().is_some() {
            return Err(bad("-en cannot be combined with volumes (-v)"));
        }
        if env::var("RUSTAR_RR").is_ok_and(|v| v != "0") {
            return Err(bad("-en cannot be combined with -rr (the recovery record follows the end block)"));
        }
        if comment_requested() {
            return Err(bad("-en cannot be combined with -z (the comment service header is placed before the end block)"));
        }
    }
    if oh_active() && !is_rar && !is_tar_name(&name) {
        // ZIP/7z have no hard-link entry type; storing copies would
        // silently ignore -oh, so refuse instead.
        return Err(bad(
            "-oh hard links are only supported for TAR and RAR archives (ZIP/7z have no hard-link entries)",
        ));
    }
    if os_active() {
        #[cfg(not(windows))]
        return Err(bad("-os saves NTFS alternate data streams and is not available on this platform"));
        #[cfg(windows)]
        if !is_zip && !is_rar {
            return Err(bad("-os NTFS streams are only supported for ZIP and RAR archives"));
        }
    }
    if ow_active() {
        #[cfg(not(unix))]
        return Err(bad("-ow saves the Unix owner/group (uid/gid) and is not available on this platform"));
        #[cfg(unix)]
        if !is_zip && !is_tar_name(&name) {
            return Err(bad("-ow owner/group is only supported for ZIP and TAR archives (7z/RAR have no uid/gid field in this writer)"));
        }
    }
    if env::var("RUSTAR_TK").is_ok_and(|v| v == "1")
        && env::var("RUSTAR_TL").is_ok_and(|v| v == "1")
    {
        return Err(bad("-tk (keep archive time) and -tl (latest file time) conflict"));
    }
    if ver_active() && volume_size().is_some() {
        return Err(bad(
            "-ver cannot be combined with volumes (-v); a fresh volume set replaces no entries",
        ));
    }
    if ver_active() && as_active() {
        return Err(bad(
            "-ver cannot be combined with -as (synchronize removes stale entries; versioning them would keep what -as deletes)",
        ));
    }
    if comment_requested() {
        if volume_size().is_some() && !native_rar_volumes(archive) {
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
    // Cache in-process, never in an env var: Windows caps env
    // values at 32767 chars, silently truncating a huge
    // comment (interop wild-huge-comment).
    static CACHE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    if let Some(cached) = CACHE.get() {
        return Ok(cached.clone());
    }
    if let Ok(text) = env::var("RUSTAR_COMMENT_TEXT") {
        return Ok(Some(text));
    }
    let text = if let Ok(file) = env::var("RUSTAR_COMMENT_FILE") {
        if file.is_empty() {
            return Ok(None);
        }
        let raw = fs::read(&file)
            .map_err(|e| bad(&format!("cannot read comment file {file}: {e}")))?;
        decode_sc(&raw, 'C', &format!("comment file {file}"))?
    } else if env::var("RUSTAR_COMMENT_STDIN").is_ok_and(|v| v == "1") {
        let mut raw = Vec::new();
        io::stdin().read_to_end(&mut raw)?;
        decode_sc(&raw, 'C', "comment from stdin")?
    } else {
        return Ok(None);
    };
    let text = text.trim_end_matches(['\n', '\r']).to_string();
    let _ = CACHE.set(Some(text.clone()));
    Ok(Some(text))
}

/// Remember an existing RAR archive's quick-open / recovery
/// settings before an update recreates it, so post_create can
/// regenerate them (the original keeps both across updates).
/// A forced overwrite starts fresh and inherits nothing.
fn capture_preserve_service(archive: &Path) {
    env::remove_var("RUSTAR_PRESERVE_QO");
    env::remove_var("RUSTAR_PRESERVE_RR");
    if force() || !archive.is_file() {
        return;
    }
    let info = rar5_service::service_info(archive);
    if info.qo_present {
        env::set_var("RUSTAR_PRESERVE_QO", "1");
    }
    if let Some(pct) = info.rr_percent.filter(|&p| p > 0) {
        env::set_var("RUSTAR_PRESERVE_RR", pct.to_string());
    }
}

/// -z / -rr / -t / -sfx steps after an archive was created or updated.
fn post_create(archive: &Path) -> io::Result<()> {
    // Native RAR volumes: comment/QO/RR/lock were applied to
    // the temp archive before splitting (RUSTAR_VOLUME_TMP_POST
    // marks that inner call, which must not test/convert/mail);
    // the outer call on the volume-set name skips them and the
    // SFX conversion (the volume writer emits the stub).
    let tmp_post = env::var("RUSTAR_VOLUME_TMP_POST").is_ok_and(|v| v == "1");
    // A finished volume set has no plain archive file (byte-split
    // ZIP/7z/TAR parts, native RAR partN): comment/RR/lock were
    // applied to the reassembled temp before splitting, so the
    // outer call must not apply them to the missing base name
    // (rc7 after a successful split) or to part 1 (corruption).
    let volume_set = !tmp_post
        && ((volume_size().is_some() && native_rar_volumes(archive))
            || (!archive.is_file() && first_volume_path(archive).is_file()));
    if !volume_set {
        if let Some(text) = comment_text_from_env()? {
            set_comment_dispatch(archive, &text)?;
            println!("comment set on {}", archive.display());
        }
    }
    // -qo / -rr on a fresh RAR5 archive go through one native
    // service-block rebuild (QO first, RR protecting it too, as
    // the original orders them). ZIP -rr keeps the trailer form
    // via protect(); RAR -rr alone also routes through protect(),
    // which writes the native RR block.
    let preserve_qo = env::var("RUSTAR_PRESERVE_QO").is_ok_and(|v| v == "1");
    let preserve_rr = env::var("RUSTAR_PRESERVE_RR")
        .ok()
        .and_then(|v| v.parse::<u32>().ok());
    env::remove_var("RUSTAR_PRESERVE_QO");
    env::remove_var("RUSTAR_PRESERVE_RR");
    let qo = env::var("RUSTAR_QO")
        .ok()
        .map(|v| v == "1")
        .or(if preserve_qo { Some(true) } else { None });
    let rr_env = env::var("RUSTAR_RR").ok();
    let rr_pct = rr_env
        .as_ref()
        .map(|v| v.parse::<u32>().unwrap_or(5))
        .filter(|&p| p > 0)
        .or(if rr_env.is_none() { preserve_rr } else { None });
    let is_rar_name = archive
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase()
        .ends_with(".rar");
    if !volume_set
        && is_rar_name
        && (qo == Some(true) || (preserve_rr.is_some() && rr_env.is_none()))
    {
        ensure_unlocked(archive)?;
        let outcome = rar5_service::rebuild(
            archive,
            &rar5_service::ServicePlan {
                qo,
                rr: rr_pct.map(Some),
                comment: None,
                lock: None,
            },
        )?;
        if outcome.qo {
            println!("quick-open information added to {}", archive.display());
        }
        if let Some(pct) = outcome.rr_percent {
            println!(
                "recovery record added to {}: {pct}% (native RAR5 RR, {} bytes)",
                archive.display(),
                outcome.rr_data_len
            );
        }
    } else if !volume_set {
        if let Some(pct) = rr_pct {
            protect(archive, pct)?;
        }
    }
    if !tmp_post && env::var("RUSTAR_TEST_AFTER").is_ok_and(|v| v == "1") {
        // With volumes the archive itself does not exist; test part 1.
        let target = if volume_size().is_some()
            || (!archive.is_file() && first_volume_path(archive).is_file())
        {
            first_volume_path(archive)
        } else {
            archive.to_path_buf()
        };
        test(&target)?;
    }
    if !volume_set && env::var("RUSTAR_LOCK").is_ok_and(|v| v == "1") {
        // -k: lock the finished archive (before any SFX conversion,
        // so the payload carries the lock marker).
        lock_archive(archive, true)?;
    }
    if env::var("RUSTAR_HENC_ENCRYPT_AFTER_POST").is_ok_and(|v| v == "1") {
        encrypt_rar5_headers(archive)?;
    }
    if !tmp_post && !volume_set && env::var("RUSTAR_SFX").is_ok_and(|v| v == "1") {
        convert_to_sfx(archive)?;
    }
    if !tmp_post {
        if let Ok(n) = env::var("RUSTAR_RV") {
        // -rv[N[%]]: recovery volumes over the finished set. With -v
        // the archive name itself does not exist; point at part 1
        // (old -vn naming keeps part 1 at the archive name). After
        // SFX the .exe is the finished file. A percent spec resolves
        // against the finished set's volume count in rv_cmd_spec.
        let exe = archive.with_extension("exe");
        let target = if volume_size().is_some()
            || (!archive.is_file() && first_volume_path(archive).is_file())
        {
            first_volume_path(archive)
        } else if env::var("RUSTAR_SFX").is_ok_and(|v| v == "1") && exe.is_file() {
            exe
        } else {
            archive.to_path_buf()
        };
        rv_cmd_spec(&target, &n)?;
        }
    }
    if !tmp_post {
        if let Ok(addr) = env::var("RUSTAR_IEML") {
            send_archive_email(archive, &addr)?;
        }
    }
    Ok(())
}

fn send_error_email(addr: &str, error: &str) -> io::Result<()> {
    let enc = |s: &str| s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect::<String>();
    let url = format!("mailto:{}?subject={}&body={}", enc(addr), enc("RustRAR error log"), enc(error));
    #[cfg(not(windows))]
    {
        let status = std::process::Command::new("xdg-open").arg(&url).status();
        match status { Ok(s) if s.success() => Ok(()), _ => Err(bad("could not open mail client for -ierr")) }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = std::ffi::OsStr::new(&url).encode_wide().chain([0]).collect();
        let open: Vec<u16> = std::ffi::OsStr::new("open").encode_wide().chain([0]).collect();
        unsafe {
            #[link(name = "shell32")]
            extern "system" { fn ShellExecuteW(hwnd: *mut u8, op: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize; }
            if ShellExecuteW(std::ptr::null_mut(), open.as_ptr(), wide.as_ptr(), std::ptr::null(), std::ptr::null(), 1) <= 32 {
                return Err(bad("could not open mail client for -ierr"));
            }
        }
        Ok(())
    }
}

pub fn send_archive_email(archive: &Path, addr: &str) -> io::Result<()> {
    let name = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let subject = format!("Archive {name}");
    let body = format!("Archive created: {}", archive.display());
    let enc = |s: &str| s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect::<String>();
    let url = format!("mailto:{}?subject={}&body={}", enc(addr), enc(&subject), enc(&body));
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = std::ffi::OsStr::new(&url).encode_wide().chain([0]).collect();
        let open: Vec<u16> = std::ffi::OsStr::new("open").encode_wide().chain([0]).collect();
        unsafe {
            #[link(name = "shell32")]
            extern "system" { fn ShellExecuteW(hwnd: *mut u8, op: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize; }
            let r = ShellExecuteW(std::ptr::null_mut(), open.as_ptr(), wide.as_ptr(), std::ptr::null(), std::ptr::null(), 1);
            if r <= 32 { return Err(bad("could not open the default mail client for -ieml")); }
        }
    }
    #[cfg(not(windows))]
    {
        let status = std::process::Command::new("xdg-open").arg(&url).status();
        match status {
            Ok(s) if s.success() => {}
            _ => return Err(bad("could not open the default mail client for -ieml (xdg-open failed)")),
        }
    }
    println!("opened mail client for {name} (-ieml; attach the archive file)");
    Ok(())
}

fn create_archive_inner(archive: &Path, inputs: &[String]) -> io::Result<()> {
    if let Some(m) = method() {
        if !matches!(m.as_str(), "store" | "deflate" | "bzip2" | "xz" | "zstd" | "lzma2") {
            return Err(bad(&format!("unknown method {m} (store|deflate|bzip2|xz|zstd|lzma2)")));
        }
    }
    let name = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let tar_name = is_tar_name(&name);
    // -af<format> overrides the extension: -afzip on a .rar name
    // creates ZIP, -afrar on a .zip name creates RAR5.
    let af = env::var("RUSTAR_AF").unwrap_or_default();
    if !af.is_empty() && !matches!(af.as_str(), "zip" | "rar" | "7z") {
        return Err(bad(&format!("unknown -af format {af} (zip|rar|7z)")));
    }
    let is_rar = af == "rar" || (af.is_empty() && ends_with_ci(&name, ".rar"));
    let is_7z = af == "7z" || (af.is_empty() && ends_with_ci(&name, ".7z"));
    let is_zip = af == "zip" || (af.is_empty() && is_zip_name(&name));
    if !is_zip && !is_7z && !is_rar && !tar_name {
        return Err(bad("unknown archive extension (use .zip/.jar/.epub/.docx/.apk, .7z, .rar, .tar, .tar.gz/.tgz, .tar.bz2/.tbz2, .tar.xz/.txz, .tar.zst)"));
    }
    validate_create_switches(archive)?;
    if password().is_some() && tar_name {
        return Err(bad("tar formats cannot be encrypted; use rar, zip or 7z for password protection"));
    }
    if is_rar {
        if let Some(m) = env::var("RUSTAR_METHOD").ok().filter(|m| !m.is_empty() && m != "default") {
            if m != "store" {
                return Err(bad(&format!(
                    "method {m} is not a RAR method; RAR compression is chosen with -m0 (store) to -m5 (best)"
                )));
            }
        }
    }
    // Volume splitting: build the whole archive to a temp sibling,
    // then write native partN volumes for RAR, byte-split
    // archive.001, archive.002, ... for other formats.
    if volume_size().is_some() {
        if env::var("RUSTAR_VOLUME_ACTIVE").is_err() {
            if as_active() {
                return Err(bad("-as synchronize cannot be combined with volumes (-v)"));
            }
            let freshen = env::var("RUSTAR_FRESHEN").is_ok_and(|v| v == "1");
            if freshen || env::var("RUSTAR_UPDATE").is_ok_and(|v| v == "1") {
                // -u/-f with -v: gated update of the existing
                // set, repacked at the requested volume size
                // (stale tail removed by the repack), or a
                // fresh volume set when none exists yet. This
                // used to refuse outright, so the only way to
                // shrink a set was a full recreate.
                let first = first_volume_path(archive);
                let existing = if first.is_file() {
                    Some(first)
                } else if archive.is_file() {
                    Some(archive.to_path_buf())
                } else {
                    existing_volume_files(archive)
                        .into_iter()
                        .find(|p| p.is_file())
                };
                match existing {
                    Some(set) if is_rar => {
                        return append_rar_repack_gated(&set, inputs, Some(freshen));
                    }
                    Some(_) => {
                        // Byte-split set (ZIP/7z/TAR .001...):
                        // reassemble, gated-update, resplit at
                        // the requested size, stale tail removed.
                        // Refusing here left .zip.001-.011 stale
                        // with rc7 on every -u/-f shrink.
                        return update_split_volume_set(archive, inputs, freshen);
                    }
                    None if freshen => {
                        return Err(bad(&format!("{} does not exist", archive.display())));
                    }
                    None => {}
                }
            }
            return create_volumes(archive, inputs, &volume_sizes());
        }
    }
    // -u update mode, and plain `a`/`m` onto an existing archive, add or
    // replace entries instead of failing / overwriting the whole archive.
    // (-y/--force still overwrites from scratch, as before.)
    let freshen_mode = env::var("RUSTAR_FRESHEN").is_ok_and(|v| v == "1");
    let update_mode = freshen_mode || env::var("RUSTAR_UPDATE").is_ok_and(|v| v == "1");
    let cli_add = env::var("RUSTAR_CLI_ADD").is_ok_and(|v| v == "1");
    if ver_active() && archive.is_file() && force() {
        // -y/--force recreates the archive from scratch; every old
        // entry (and its version chain) would vanish, silently
        // defeating -ver. Refuse instead of pretending to keep them.
        return Err(bad(
            "-ver cannot be combined with -y/--force on an existing archive (force recreates it and drops all previous versions); drop -y to update in place",
        ));
    }
    // A symlink at the archive name is never followed, updated
    // through, or silently replaced: without --force creation is
    // refused (the victim stays intact); with --force only the
    // link itself is unlinked and a fresh archive takes its place
    // (victim still intact). This must run before the update and
    // stale-format paths below, which otherwise bypass
    // check_create_target and replace the link with rc0.
    if let Ok(m) = fs::symlink_metadata(archive) {
        if m.file_type().is_symlink() {
            if !force() {
                return Err(bad(&format!(
                    "{} already exists (use --force to overwrite)",
                    archive.display()
                )));
            }
            fs::remove_file(archive)?;
        }
    }
    // Existing regular file whose actual format differs from the
    // name (ZIP/tar/stream bytes in a .rar name, or a stale
    // garbage / empty placeholder that detects as nothing):
    // `a`/`m` create the named format fresh (RAR5 for .rar) and
    // stale entries are not carried into the product; `u`/`f`
    // update keeps the existing format and its entries. An
    // explicit -af<format> on `a`/`m` also recreates fresh even
    // when the stale archive already is that format (`-afrar`
    // over a stale RAR must not keep its stale entries).
    // Same-format archives without -af still update in place on
    // `a`/`m`, preserving their other entries. A direct create
    // (neither `a`/`m` nor `u`/`f`/`-as`: GUI/API create, convert
    // output) always builds the named format fresh, so a stale
    // archive at the target never leaks entries into the product.
    let existing_regular = fs::symlink_metadata(archive)
        .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink());
    let detect_mismatch = existing_regular
        && match detect(archive) {
            Ok(Format::Zip) => !is_zip,
            Ok(Format::Rar) => !is_rar,
            Ok(Format::SevenZ) => !is_7z,
            Ok(f) if is_tar(f) => !tar_name,
            Ok(_) => true,
            Err(_) => true,
        };
    let direct_create = !cli_add
        && !update_mode
        && !as_active()
        && !matches!(
            env::var("RUSTAR_OVERWRITE").as_deref(),
            Ok("skip") | Ok("ask")
        );
    let format_mismatch = existing_regular
        && !update_mode
        && (direct_create
            || (cli_add && (!af.is_empty() || detect_mismatch))
            || (!af.is_empty() && detect_mismatch));
    // Appending to a header-encrypted archive without the
    // password is refused by the original (interop wild append):
    // a plain entry bolted onto encrypted headers would leak
    // and break the header chain.
    if archive.is_file()
        && is_rar
        && password().is_none()
        && rar5_service::service_info(archive).header_encrypted
    {
        return Err(bad(
            "archive headers are encrypted; appending needs the password (-p<password>)",
        ));
    }
    // Solid/encrypted/volume RAR append/update goes through
    // repack even under -y (assume-yes, not recreate).
    if archive.is_file()
        && is_rar
        && !format_mismatch
        && (update_mode || cli_add)
        && (is_volume_set(archive)
            || rar5_service::service_info(archive).main_flags & 0x0004 != 0
            || password().is_some())
    {
        return append_rar_repack_gated(
            archive,
            inputs,
            update_mode.then_some(freshen_mode),
        );
    }
    if archive.is_file() && !format_mismatch && (update_mode || cli_add || as_active()) {
        // Plain `a`/`m` always add/replace the given files, even when
        // their mtime is older than the archived copy; only `u`/`-u`
        // and `f`/`-f` are mtime-gated. (Otherwise `m` deleted
        // unarchived sources.)
        if cli_add && !update_mode {
            env::set_var("RUSTAR_FORCE_ADD", "1");
            let r = update_archive(archive, inputs, false);
            env::remove_var("RUSTAR_FORCE_ADD");
            return r;
        }
        return update_archive(archive, inputs, freshen_mode);
    }
    if !format_mismatch {
        check_create_target(archive)?;
    }
    let entries = collect_entries(archive, inputs)?;
    if is_rar {
        return create_rar5(archive, &entries);
    }
    if is_7z {
        return create_7z(archive, &entries);
    }
    if tar_name {
        return create_tar(archive, &entries, &name.to_lowercase());
    }
    create_zip_entries(archive, &entries)
}

fn create_volumes(archive: &Path, inputs: &[String], sizes: &[u64]) -> io::Result<()> {
    // Repeated -v: per-volume sizes, last repeats. Native header
    // fit is checked against the smallest size in the list.
    let size = *sizes.iter().min().unwrap_or(&0);
    check_create_target(archive)?;
    let user_force = force();
    // Any pre-existing part (even a stale higher part with no
    // first part, or a set written in another naming scheme)
    // blocks creation without --force, and is removed with it,
    // so recreating smaller never leaves a stale tail.
    let fname = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let existing_files = existing_volume_files(archive);
    if !existing_files.is_empty() && !user_force {
        return Err(bad(&format!(
            "volume parts already exist for {} (e.g. {}; use --force to overwrite the whole set)",
            archive.display(),
            existing_files[0].display()
        )));
    }
    let native = native_rar_volumes(archive);
    // Unique temp archive beside the target, reserved with create_new.
    // Keep the real extension so format dispatch works.
    let (tmp, _placeholder) = {
        let parent = archive.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let mut made = None;
        for _ in 0..100 {
            let cand = parent.join(format!(".rustrar-vol-{}-{fname}", unique_suffix()));
            match create_new_file(&cand) {
                Ok(f) => {
                    made = Some((cand, f));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        made.ok_or_else(|| bad("cannot create a unique temporary file"))?
    };
    drop(_placeholder);
    let prev_force = env::var("RUSTAR_FORCE").ok();
    env::set_var("RUSTAR_VOLUME_ACTIVE", "1");
    env::set_var("RUSTAR_FORCE", "1");
    if native && header_encrypt() {
        env::set_var("RUSTAR_HENC_PLAIN_TMP", "1");
    }
    let built = create_archive(&tmp, inputs);
    env::remove_var("RUSTAR_HENC_PLAIN_TMP");
    env::remove_var("RUSTAR_VOLUME_ACTIVE");
    // FORCE must not leak into later operations.
    match prev_force {
        Some(v) => env::set_var("RUSTAR_FORCE", v),
        None => env::remove_var("RUSTAR_FORCE"),
    }
    if let Err(e) = built {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    {
        // Comment/QO/RR/lock go on the temp archive before
        // splitting (native: the volume writer carries the
        // service blocks into the set; byte-split: reassembling
        // the parts yields the finished archive). Applying them
        // in the outer post_create instead targeted the missing
        // plain name for ZIP sets and failed rc7 after the parts
        // were already written. Headers are still plain here
        // even under -hp, so service rebuilds can parse them.
        env::set_var("RUSTAR_VOLUME_TMP_POST", "1");
        let posted = post_create(&tmp).and_then(|()| {
            if native && env::var("RUSTAR_SFX").is_ok_and(|v| v == "1") {
                apply_sfx_options(&tmp)
            } else {
                Ok(())
            }
        });
        env::remove_var("RUSTAR_VOLUME_TMP_POST");
        if let Err(e) = posted {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    // Native RAR: validate the built archive can be volumed at
    // this size before touching any previous set.
    if native {
        if let Err(e) = check_native_rar_volume_size(&tmp, size) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    // Remove the whole previous set (including stale/gapped parts)
    // only now that the new archive built successfully.
    if user_force {
        // Actual scanned paths, every naming scheme: removing
        // reconstructed names in the current scheme left the
        // previous scheme's parts stale.
        for p in &existing_files {
            let _ = fs::remove_file(p);
        }
        // The set replaces the plain archive name in every
        // scheme: a stale plain vol.zip beside new .zip.001
        // parts (or name.rar beside partN, ambiguous for .rev
        // discovery) would shadow the recreated smaller set.
        let _ = fs::remove_file(archive);
    }
    if native {
        let result = write_native_rar_volumes(&tmp, archive, sizes);
        let _ = fs::remove_file(&tmp);
        let count = result?;
        println!("created {count} volumes for {}", archive.display());
        return Ok(());
    }
    let mut input = File::open(&tmp)?;
    let mut part = 1u32;
    let result = (|| -> io::Result<()> {
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let size = volume_size_for(sizes, part);
            if env::var("RUSTAR_VP").is_ok_and(|v| v == "1")
                && !force()
                && input.stream_position()? < input.metadata()?.len()
            {
                eprint!("Insert disk for volume {part} and press Enter to continue (Ctrl+C to abort)... ");
                let _ = io::stderr().flush();
                let mut line = String::new();
                if io::stdin().read_line(&mut line)? == 0 {
                    return Err(bad("aborted at volume pause (EOF on stdin)"));
                }
            }
            let name = if vn_active() {
                old_volume_path(archive, part).display().to_string()
            } else {
                format!("{}.{part:03}", archive.display())
            };
            // create_new: a planted symlink part is never followed.
            let mut out = create_new_file(Path::new(&name))?;
            let mut remaining = size;
            let mut filled: u64 = 0;
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let n = input.read(&mut buf[..want])?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                filled += n as u64;
                remaining -= n as u64;
            }
            out.flush()?;
            drop(out);
            if filled == 0 {
                let _ = fs::remove_file(&name);
                break;
            }
            println!("{name} ({filled} bytes)");
            part += 1;
            if filled < size {
                break;
            }
        }
        Ok(())
    })();
    drop(input);
    let _ = fs::remove_file(&tmp);
    result?;
    println!("created {} volumes for {}", part - 1, archive.display());
    Ok(())
}

// ---- Native RAR5 multi-volume writing ----
//
// Clean-room from the published RAR5 header layout: every volume
// is signature + main header (archive flag 0x0001 volume, plus
// 0x0002 and a volume-number field on every volume after the
// first; solid and other archive flags carried over) + file /
// service blocks + end header (flag 0x0001 when more volumes
// follow). A file whose data crosses a volume boundary repeats
// its header in the next volume: header flag 0x0010 marks data
// continuing in the next volume, 0x0008 marks data continuing
// from the previous one, each part's data-size field holds only
// that volume's portion, and every part but the last carries
// the CRC32 of its packed portion in place of the unpacked-data
// CRC (the last part keeps the unpacked CRC). Readers chain
// stem.part1.rar, stem.part2.rar, ... by name.

struct RarBlockInfo {
    htype: u64,
    hflags: u64,
    extra: Vec<u8>,
    data_size: u64,
    body: Vec<u8>,
    data_off: u64,
}

/// Parse the block headers of a built single RAR5 archive,
/// seeking over data areas. Returns (main archive flags, blocks)
/// with main/end headers excluded.
fn parse_rar5_blocks(path: &Path) -> io::Result<(u64, Vec<RarBlockInfo>)> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let mut sig = [0u8; 8];
    f.read_exact(&mut sig)?;
    if &sig != b"Rar!\x1a\x07\x01\x00" {
        return Err(bad("built archive is not RAR5; cannot write native volumes"));
    }
    let mut pos = 8u64;
    let mut main_flags: Option<u64> = None;
    let mut blocks = Vec::new();
    while pos < file_len {
        // Header: CRC32, size vint (<=3 bytes per spec), then
        // header-size bytes. Read a bounded prefix first.
        let mut prefix = [0u8; 7];
        let want = ((file_len - pos).min(prefix.len() as u64)) as usize;
        read_exact_at(&mut f, pos, &mut prefix[..want])?;
        if want < 5 {
            return Err(bad("truncated RAR5 header in built archive"));
        }
        let mut p = 4usize;
        let hsize = read_vint(&prefix, &mut p)
            .ok_or_else(|| bad("corrupt RAR5 header size in built archive"))?;
        if hsize > 2 * 1024 * 1024 {
            return Err(bad("RAR5 header too large in built archive"));
        }
        let header_start = pos + p as u64;
        let header_end = header_start
            .checked_add(hsize)
            .filter(|&e| e <= file_len)
            .ok_or_else(|| bad("truncated RAR5 header in built archive"))?;
        let mut header = vec![0u8; hsize as usize];
        read_exact_at(&mut f, header_start, &mut header)?;
        // Header CRC covers the size field plus the header.
        let stored_crc = u32::from_le_bytes(prefix[..4].try_into().unwrap());
        let mut crc_input = prefix[4..p].to_vec();
        crc_input.extend_from_slice(&header);
        if crc32(&crc_input) != stored_crc {
            return Err(bad("corrupt RAR5 header CRC in built archive"));
        }
        let mut hp = 0usize;
        let htype = read_vint(&header, &mut hp)
            .ok_or_else(|| bad("corrupt RAR5 header in built archive"))?;
        let hflags = read_vint(&header, &mut hp)
            .ok_or_else(|| bad("corrupt RAR5 header in built archive"))?;
        let extra_size = if hflags & 0x0001 != 0 {
            read_vint(&header, &mut hp)
                .ok_or_else(|| bad("corrupt RAR5 header in built archive"))?
        } else {
            0
        };
        let data_size = if hflags & 0x0002 != 0 {
            read_vint(&header, &mut hp)
                .ok_or_else(|| bad("corrupt RAR5 header in built archive"))?
        } else {
            0
        };
        if extra_size as usize > header.len().saturating_sub(hp) {
            return Err(bad("corrupt RAR5 extra area in built archive"));
        }
        let body_end = header.len() - extra_size as usize;
        let body = header[hp..body_end].to_vec();
        let extra = header[body_end..].to_vec();
        let data_off = header_end;
        let next = data_off
            .checked_add(data_size)
            .filter(|&e| e <= file_len)
            .ok_or_else(|| bad("truncated RAR5 data area in built archive"))?;
        match htype {
            1 => {
                if main_flags.is_some() || !blocks.is_empty() {
                    return Err(bad("unexpected second main header in built archive"));
                }
                let mut bp = 0usize;
                main_flags = Some(
                    read_vint(&body, &mut bp)
                        .ok_or_else(|| bad("corrupt RAR5 main header in built archive"))?,
                );
            }
            2 | 3 => {
                if main_flags.is_none() {
                    return Err(bad("RAR5 file block before main header in built archive"));
                }
                blocks.push(RarBlockInfo {
                    htype,
                    hflags,
                    extra,
                    data_size,
                    body,
                    data_off,
                });
            }
            5 => {
                if next != file_len {
                    return Err(bad("trailing data after RAR5 end header in built archive"));
                }
            }
            _ => {
                return Err(bad(&format!(
                    "RAR5 header type {htype} cannot be written to native volumes"
                )));
            }
        }
        pos = next;
    }
    let main_flags = main_flags.ok_or_else(|| bad("no RAR5 main header in built archive"))?;
    Ok((main_flags, blocks))
}

fn rar_main_volume_header(main_flags: u64, part: u32) -> Vec<u8> {
    // Archive flags: volume always; volume-number field present
    // on every volume after the first (1 for the second, ...).
    // Other flags (solid, locked, ...) carry over. Any main extra
    // area (locator offsets) is dropped: offsets would not hold
    // per volume, and our writer emits none.
    let mut flags = (main_flags & !0x0002) | 0x0001;
    let mut body = Vec::new();
    if part > 1 {
        flags |= 0x0002;
        write_vint(&mut body, flags);
        write_vint(&mut body, (part - 1) as u64);
    } else {
        write_vint(&mut body, flags);
    }
    rar5_block(1, 0, None, None, &body)
}

fn rar_end_volume_header(more: bool) -> Vec<u8> {
    let mut body = Vec::new();
    write_vint(&mut body, if more { 1 } else { 0 });
    rar5_block(5, 0, None, None, &body)
}

/// Packed-portion checksum for a non-final volume part: CRC32
/// field in CRC mode, BLAKE2sp of the packed portion in the hash
/// extra record in -htb mode.
#[derive(Clone, Copy)]
enum PackedChecksum {
    Crc(u32),
    Blake([u8; 32]),
}

fn block_has_blake(block: &RarBlockInfo) -> bool {
    // Extra records: size vint, type vint, body. Hash = type 2.
    let mut ep = 0usize;
    while ep < block.extra.len() {
        let Some(rec_size) = read_vint(&block.extra, &mut ep) else { break };
        let rec_end = ep.saturating_add(rec_size as usize);
        if rec_end > block.extra.len() {
            break;
        }
        let mut rp = ep;
        if read_vint(&block.extra, &mut rp) == Some(2) {
            return true;
        }
        ep = rec_end;
    }
    false
}

fn dummy_packed_checksum(block: &RarBlockInfo) -> PackedChecksum {
    if block_has_blake(block) {
        PackedChecksum::Blake([0; 32])
    } else {
        PackedChecksum::Crc(0)
    }
}

/// Clear the checksum-tweak bit (0x0002) in the encryption
/// extra record (type 1), rebuilding the extra area.
fn clear_encryption_tweak(extra: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ep = 0usize;
    while ep < extra.len() {
        let rec_start = ep;
        let Some(rec_size) = read_vint(extra, &mut ep) else {
            out.extend_from_slice(&extra[rec_start..]);
            break;
        };
        let rec_end = ep.saturating_add(rec_size as usize);
        if rec_end > extra.len() {
            out.extend_from_slice(&extra[rec_start..]);
            break;
        }
        let mut rp = ep;
        if read_vint(extra, &mut rp) == Some(1) {
            if let Some(version) = read_vint(extra, &mut rp) {
                if let Some(flags) = read_vint(extra, &mut rp) {
                    let mut record = Vec::new();
                    write_vint(&mut record, 1);
                    write_vint(&mut record, version);
                    write_vint(&mut record, flags & !0x0002);
                    record.extend_from_slice(&extra[rp..rec_end]);
                    write_vint(&mut out, record.len() as u64);
                    out.extend_from_slice(&record);
                    ep = rec_end;
                    continue;
                }
            }
        }
        out.extend_from_slice(&extra[rec_start..rec_end]);
        ep = rec_end;
    }
    out
}

/// Rebuild a file/service header for one volume portion.
/// `packed` replaces the unpacked-data checksum for every part
/// but the last, per the format layout.
fn rar_portion_header(
    block: &RarBlockInfo,
    hflags: u64,
    portion: u64,
    packed: Option<PackedChecksum>,
) -> io::Result<Vec<u8>> {
    let mut body = block.body.clone();
    let mut extra = block.extra.clone();
    if packed.is_some() {
        // Non-final portion: packed checksum is plain, so the
        // encryption record's tweak bit clears here and returns
        // on the final portion header (interop enc-vol).
        extra = clear_encryption_tweak(&extra);
    }
    if let Some(PackedChecksum::Blake(digest)) = packed {
        // Replace the digest inside the hash extra record.
        let mut ep = 0usize;
        let mut replaced = false;
        while ep < extra.len() {
            let Some(rec_size) = read_vint(&extra, &mut ep) else { break };
            let rec_end = ep.saturating_add(rec_size as usize);
            if rec_end > extra.len() {
                break;
            }
            let mut rp = ep;
            if read_vint(&extra, &mut rp) == Some(2)
                && read_vint(&extra, &mut rp) == Some(0)
                && rp + 32 <= rec_end
            {
                extra[rp..rp + 32].copy_from_slice(&digest);
                replaced = true;
                break;
            }
            ep = rec_end;
        }
        if !replaced {
            return Err(bad(
                "split RAR entry has no BLAKE2 hash record; cannot write native volumes",
            ));
        }
    }
    if let Some(PackedChecksum::Crc(crc)) = packed {
        // Locate the data CRC field: file flags, unpacked size,
        // attributes, optional mtime, then CRC32.
        let mut p = 0usize;
        let file_flags = read_vint(&body, &mut p)
            .ok_or_else(|| bad("corrupt RAR5 file header in built archive"))?;
        read_vint(&body, &mut p)
            .ok_or_else(|| bad("corrupt RAR5 file header in built archive"))?;
        read_vint(&body, &mut p)
            .ok_or_else(|| bad("corrupt RAR5 file header in built archive"))?;
        if file_flags & 0x0002 != 0 {
            p += 4;
        }
        if file_flags & 0x0004 != 0 && p + 4 <= body.len() {
            body[p..p + 4].copy_from_slice(&crc.to_le_bytes());
        }
        // No checksum field at all (hash mode none): the
        // portion header simply carries no packed checksum,
        // like the final header carries no unpacked one.
        // Refusing made volume creation fail rc7 for such
        // entries even though the layout allows splitting.
    }
    Ok(rar5_block(
        block.htype,
        hflags | 0x0002,
        Some(&extra),
        Some(portion),
        &body,
    ))
}

/// Header-encryption crypto for native volumes, when -hp is on.
/// The temp archive was built with plain headers (data still
/// encrypted per entry); the volume writer encrypts every
/// header it emits and prepends an encryption header to each
/// volume, matching the original's henc volume layout.
fn volume_header_crypto() -> io::Result<Option<Rar5Crypto>> {
    if !header_encrypt() {
        return Ok(None);
    }
    let Some(pw) = password() else {
        return Ok(None);
    };
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(io::Error::other)?;
    let (key, hash_key, check) = rar5_keys(&pw, &salt, 15);
    Ok(Some(Rar5Crypto { key, hash_key, check, salt, headers: true }))
}

fn rar5_encryption_header(c: &Rar5Crypto) -> Vec<u8> {
    let mut body = Vec::new();
    write_vint(&mut body, 0);
    write_vint(&mut body, 1);
    body.push(15);
    body.extend_from_slice(&c.salt);
    body.extend_from_slice(&c.check);
    rar5_block(4, 0, None, None, &body)
}

/// On-disk length of a header block in a volume: IV + AES-CBC
/// ciphertext padded to 16 when header encryption is on.
fn volume_header_len(crypto: &Option<Rar5Crypto>, block_len: usize) -> u64 {
    if crypto.is_some() {
        (16 + block_len.div_ceil(16) * 16) as u64
    } else {
        block_len as u64
    }
}

fn write_volume_header(
    out: &mut impl Write,
    crypto: &Option<Rar5Crypto>,
    block: &[u8],
) -> io::Result<()> {
    match crypto {
        Some(c) => c.write_header(out, block),
        None => out.write_all(block),
    }
}

/// Smallest fresh-volume capacity a block needs: signature, main
/// header, end header, its own header, and at least one data
/// byte when it has data. Errors clearly when -v is too small,
/// before any previous set is touched.
fn check_native_rar_volume_size(tmp: &Path, size: u64) -> io::Result<()> {
    let (main_flags, blocks) = parse_rar5_blocks(tmp)?;
    // Volume numbers grow the main header by a vint; allow for a
    // large part number so a late volume cannot overflow.
    let crypto = volume_header_crypto()?;
    let overhead = 8
        + crypto.as_ref().map_or(0, |c| rar5_encryption_header(c).len() as u64)
        + volume_header_len(&crypto, rar_main_volume_header(main_flags, 10000).len())
        + volume_header_len(&crypto, rar_end_volume_header(true).len());
    for block in &blocks {
        if block.data_size > 0 && block.htype != 3 {
            // A split part needs a checksum field to hold the
            // packed portion checksum; refuse before writing.
            // Service blocks move whole between volumes instead.
            rar_portion_header(block, block.hflags | 0x0010, 1, Some(dummy_packed_checksum(block)))?;
        }
        let header = rar_portion_header(block, block.hflags | 0x0008 | 0x0010, block.data_size, None)?;
        let need = overhead + volume_header_len(&crypto, header.len()) + u64::from(block.data_size > 0);
        if size < need {
            return Err(bad(&format!(
                "volume size {size} is too small for native RAR volumes (a single entry header needs at least {need} bytes per volume); use a larger -v size"
            )));
        }
    }
    if size <= overhead {
        return Err(bad(&format!(
            "volume size {size} is too small for native RAR volumes (needs more than {overhead} bytes per volume); use a larger -v size"
        )));
    }
    Ok(())
}

/// CRC32 of `len` bytes of `f` starting at `off`, streamed.
fn crc32_range(f: &mut File, off: u64, len: u64) -> io::Result<u32> {
    let mut state = 0xFFFF_FFFFu32;
    let mut pos = off;
    let mut buf = vec![0u8; 256 * 1024];
    while pos < off + len {
        check_cancel()?;
        let want = ((off + len - pos).min(buf.len() as u64)) as usize;
        read_exact_at(f, pos, &mut buf[..want])?;
        state = crc32_update(state, &buf[..want]);
        pos += want as u64;
    }
    Ok(state ^ 0xFFFF_FFFF)
}

/// Copy `len` bytes of `src` starting at `off` to `out`, streamed.
fn copy_range(src: &mut File, off: u64, len: u64, out: &mut impl Write) -> io::Result<()> {
    let mut pos = off;
    let mut buf = vec![0u8; 256 * 1024];
    while pos < off + len {
        check_cancel()?;
        let want = ((off + len - pos).min(buf.len() as u64)) as usize;
        read_exact_at(src, pos, &mut buf[..want])?;
        out.write_all(&buf[..want])?;
        pos += want as u64;
    }
    Ok(())
}

/// Write the built single RAR archive `tmp` as native volumes
/// `stem.part1.rar`, `stem.part2.rar`, ... of at most `size`
/// bytes each. Returns the volume count. On error, volumes
/// created by this call are removed.
fn write_native_rar_volumes(tmp: &Path, archive: &Path, sizes: &[u64]) -> io::Result<u32> {
    let (main_flags, mut blocks) = parse_rar5_blocks(tmp)?;
    let mut src = File::open(tmp)?;
    let crypto = volume_header_crypto()?;
    // Under -hp, CMT/QO service data is encrypted (headers are
    // encrypted per volume below); ciphertext may split across
    // volumes like any entry data.
    let mut service_data: Vec<Option<Vec<u8>>> = Vec::new();
    for block in &mut blocks {
        let data = match &crypto {
            Some(c) => encrypt_service_block(block, &mut src, c)?,
            None => None,
        };
        service_data.push(data);
    }
    let sfx = env::var("RUSTAR_SFX").is_ok_and(|v| v == "1");
    let end_len = volume_header_len(&crypto, rar_end_volume_header(true).len());
    let mut created: Vec<PathBuf> = Vec::new();
    let result = (|| -> io::Result<u32> {
        let mut part = 1u32;
        // Open one volume: pause hook, create_new (a planted
        // symlink part is never followed), signature + main header.
        let open_volume = |part: u32,
                           created: &mut Vec<PathBuf>|
         -> io::Result<(io::BufWriter<File>, PathBuf, u64)> {
            if part > 10000 {
                return Err(bad("too many volumes (>10000); use a larger -v size"));
            }
            if env::var("RUSTAR_VP").is_ok_and(|v| v == "1") && !force() {
                eprint!("Insert disk for volume {part} and press Enter to continue (Ctrl+C to abort)... ");
                let _ = io::stderr().flush();
                let mut line = String::new();
                if io::stdin().read_line(&mut line)? == 0 {
                    return Err(bad("aborted at volume pause (EOF on stdin)"));
                }
            }
            let path = rar_part_path(archive, part);
            let file = create_new_file(&path)?;
            created.push(path.clone());
            let mut out = io::BufWriter::new(file);
            if sfx && part == 1 {
                // Stub prefix; the volume size budget counts
                // archive bytes only, as in the original.
                let (stub, stub_tmp) = sfx_stub_source()?;
                let copied = copy_cancel(&mut File::open(&stub)?, &mut out);
                if let Some(t) = &stub_tmp {
                    let _ = fs::remove_file(t);
                }
                copied?;
            }
            out.write_all(b"Rar!\x1a\x07\x01\x00")?;
            let mut written = 8u64;
            if let Some(c) = &crypto {
                let enc = rar5_encryption_header(c);
                written += enc.len() as u64;
                out.write_all(&enc)?;
            }
            let main = rar_main_volume_header(main_flags, part);
            written += volume_header_len(&crypto, main.len());
            write_volume_header(&mut out, &crypto, &main)?;
            Ok((out, path, written))
        };
        let (mut out, mut path, mut written) = open_volume(part, &mut created)?;
        let mut fresh = true;
        for (block_index, block) in blocks.iter().enumerate() {
            check_cancel()?;
            let mut done = 0u64; // data bytes already placed
            let mut continued = false;
            loop {
                let left = block.data_size - done;
                let base_flags = block.hflags | if continued { 0x0008 } else { 0 };
                // Per-volume sizes: this part's size, last repeats.
                let size = volume_size_for(sizes, part);
                let remaining = size.saturating_sub(written + end_len);
                let header = rar_portion_header(block, base_flags, left, None)?;
                if volume_header_len(&crypto, header.len()) + left <= remaining {
                    write_volume_header(&mut out, &crypto, &header)?;
                    match &service_data[block_index] {
                        Some(data) => out.write_all(
                            &data[done as usize..(done + left) as usize],
                        )?,
                        None => copy_range(
                            &mut src,
                            block.data_off + done,
                            left,
                            &mut out,
                        )?,
                    }
                    written += volume_header_len(&crypto, header.len()) + left;
                    fresh = false;
                    break;
                }
                if block.htype == 3 && !fresh && done == 0 {
                    // Service blocks (QO/RR have no data-CRC field
                    // to carry a packed-portion checksum) move
                    // whole to the next volume instead of
                    // splitting, when they fit there at all.
                    if volume_header_len(&crypto, header.len()) + left
                        <= volume_size_for(sizes, part + 1)
                    {
                        write_volume_header(
                            &mut out,
                            &crypto,
                            &rar_end_volume_header(true),
                        )?;
                        out.flush()?;
                        println!("{} ({} bytes)", path.display(), written + end_len);
                        part += 1;
                        let (o, p, w) = open_volume(part, &mut created)?;
                        out = o;
                        path = p;
                        written = w;
                        fresh = true;
                        continue;
                    }
                }
                if left == 0 {
                    // Header alone does not fit here; retry it in
                    // the next volume (no data to split, and dir /
                    // link headers carry no CRC field to replace).
                    if fresh {
                        return Err(bad(&format!(
                            "volume size {size} is too small for native RAR volumes (an entry header does not fit); use a larger -v size"
                        )));
                    }
                    write_volume_header(&mut out, &crypto, &rar_end_volume_header(true))?;
                    out.flush()?;
                    println!("{} ({} bytes)", path.display(), written + end_len);
                    part += 1;
                    let (o, p, w) = open_volume(part, &mut created)?;
                    out = o;
                    path = p;
                    written = w;
                    fresh = true;
                    continue;
                }
                // Split: fill this volume with a data portion.
                // Portion size and header length (data-size vint)
                // depend on each other; iterate to a fixed point.
                let split_flags = base_flags | 0x0010;
                let mut portion = remaining.saturating_sub(volume_header_len(
                    &crypto,
                    rar_portion_header(block, split_flags, left, Some(dummy_packed_checksum(block)))?
                        .len(),
                ));
                for _ in 0..3 {
                    let hlen = volume_header_len(
                        &crypto,
                        rar_portion_header(
                            block,
                            split_flags,
                            portion,
                            Some(dummy_packed_checksum(block)),
                        )?
                        .len(),
                    );
                    portion = remaining.saturating_sub(hlen);
                }
                if portion == 0 {
                    if fresh {
                        return Err(bad(&format!(
                            "volume size {size} is too small for native RAR volumes (an entry header does not fit); use a larger -v size"
                        )));
                    }
                    // Close this volume and retry the block (or its
                    // continuation) in the next one.
                    write_volume_header(&mut out, &crypto, &rar_end_volume_header(true))?;
                    out.flush()?;
                    println!("{} ({} bytes)", path.display(), written + end_len);
                    part += 1;
                    let (o, p, w) = open_volume(part, &mut created)?;
                    out = o;
                    path = p;
                    written = w;
                    fresh = true;
                    continue;
                }
                // Packed-portion checksums are stored plain
                // (tweak bit cleared in the portion header);
                // only the final header's unpacked checksum is
                // tweaked, matching the original (interop
                // enc-vol).
                let packed = if block_has_blake(block) {
                    let digest = match &service_data[block_index] {
                        Some(data) => {
                            let mut h = rar5_service::Blake2sp::new();
                            h.update(
                                &data[done as usize..(done + portion) as usize],
                            );
                            h.finalize()
                        }
                        None => rar5_service::blake2sp_range(
                            &mut src,
                            block.data_off + done,
                            portion,
                        )?,
                    };
                    PackedChecksum::Blake(digest)
                } else {
                    let crc = match &service_data[block_index] {
                        Some(data) => crc32(
                            &data[done as usize..(done + portion) as usize],
                        ),
                        None => {
                            crc32_range(&mut src, block.data_off + done, portion)?
                        }
                    };
                    PackedChecksum::Crc(crc)
                };
                let header = rar_portion_header(block, split_flags, portion, Some(packed))?;
                write_volume_header(&mut out, &crypto, &header)?;
                match &service_data[block_index] {
                    Some(data) => out.write_all(
                        &data[done as usize..(done + portion) as usize],
                    )?,
                    None => {
                        copy_range(&mut src, block.data_off + done, portion, &mut out)?
                    }
                }
                written += volume_header_len(&crypto, header.len()) + portion;
                done += portion;
                continued = true;
                write_volume_header(&mut out, &crypto, &rar_end_volume_header(true))?;
                out.flush()?;
                println!("{} ({} bytes)", path.display(), written + end_len);
                part += 1;
                let (o, p, w) = open_volume(part, &mut created)?;
                out = o;
                path = p;
                written = w;
                fresh = true;
            }
        }
        write_volume_header(&mut out, &crypto, &rar_end_volume_header(false))?;
        out.flush()?;
        println!("{} ({} bytes)", path.display(), written + end_len);
        Ok(part)
    })();
    if result.is_err() {
        for p in &created {
            let _ = fs::remove_file(p);
        }
    }
    result
}

/// Entry/service name from a parsed block body, if present.
fn rar_block_name(block: &RarBlockInfo) -> Option<String> {
    let mut p = 0usize;
    let file_flags = read_vint(&block.body, &mut p)?;
    read_vint(&block.body, &mut p)?; // unpacked size
    read_vint(&block.body, &mut p)?; // attributes
    if file_flags & 0x0002 != 0 {
        p += 4; // mtime
    }
    if file_flags & 0x0004 != 0 {
        p += 4; // data CRC
    }
    read_vint(&block.body, &mut p)?; // compression info
    read_vint(&block.body, &mut p)?; // host OS
    let name_len = read_vint(&block.body, &mut p)? as usize;
    let name = block.body.get(p..p + name_len)?;
    Some(String::from_utf8_lossy(name).into_owned())
}

/// Encrypt CMT/QO service data in place in a parsed block:
/// adds the encryption extra record and returns the padded
/// ciphertext (block.data_size updated to its length). Under
/// header encryption the original encrypts service data too;
/// plain CMT/QO would leak the comment and every file name.
fn encrypt_service_block(
    block: &mut RarBlockInfo,
    src: &mut File,
    crypto: &Rar5Crypto,
) -> io::Result<Option<Vec<u8>>> {
    if block.htype != 3 {
        return Ok(None);
    }
    let name = rar_block_name(block).unwrap_or_default();
    if name != "CMT" && name != "QO" {
        return Ok(None);
    }
    if block.data_size > 512 * 1024 * 1024 {
        return Err(bad("service block too large to encrypt"));
    }
    let mut plain = vec![0u8; block.data_size as usize];
    read_exact_at(src, block.data_off, &mut plain)?;
    let mut iv = [0u8; 16];
    getrandom::fill(&mut iv).map_err(io::Error::other)?;
    let cipher = aes256_cbc_encrypt(&crypto.key, &iv, &plain);
    block.extra.extend_from_slice(&crypto.extra_record(&iv));
    block.hflags |= 0x0001;
    block.data_size = cipher.len() as u64;
    Ok(Some(cipher))
}

/// Rewrite a plain-header RAR5 archive with header encryption:
/// encryption header prepended, every header AES-CBC encrypted,
/// CMT/QO service data encrypted. Used after comment/QO
/// post-steps that need plain headers to parse (interop
/// comment-henc / qo-henc). Main-header locator offsets are
/// dropped; readers scan service blocks when no locator exists.
fn encrypt_rar5_headers(path: &Path) -> io::Result<()> {
    let (main_flags, mut blocks) = parse_rar5_blocks(path)?;
    let crypto = volume_header_crypto()?
        .ok_or_else(|| bad("header encryption requested without a password"))?;
    let mut src = File::open(path)?;
    let mut service_data: Vec<Option<Vec<u8>>> = Vec::new();
    for block in &mut blocks {
        service_data.push(encrypt_service_block(block, &mut src, &crypto)?);
    }
    let (tmp, tmp_file) = sibling_temp_file(path)?;
    let result = (|| -> io::Result<()> {
        let mut out = io::BufWriter::new(tmp_file);
        out.write_all(b"Rar!\x1a\x07\x01\x00")?;
        out.write_all(&rar5_encryption_header(&crypto))?;
        let mut main_body = Vec::new();
        write_vint(&mut main_body, main_flags);
        let main = rar5_block(1, 0, None, None, &main_body);
        write_volume_header(&mut out, &Some(crypto.clone_keys()), &main)?;
        for (block, data) in blocks.iter().zip(&service_data) {
            let header =
                rar_portion_header(block, block.hflags, block.data_size, None)?;
            write_volume_header(&mut out, &Some(crypto.clone_keys()), &header)?;
            match data {
                Some(cipher) => out.write_all(cipher)?,
                None => {
                    copy_range(&mut src, block.data_off, block.data_size, &mut out)?
                }
            }
        }
        let end = rar_end_volume_header(false);
        write_volume_header(&mut out, &Some(crypto.clone_keys()), &end)?;
        out.flush()
    })();
    match result {
        Ok(()) => fs::rename(&tmp, path).map_err(io::Error::from),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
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
        // ZIP method 14. The plain path uses our streaming manual
        // writer; the crate path (password AES, updates) uses the
        // zip crate's LZMA encoder, same on-disk format.
        Some("lzma2") => Ok(zip::CompressionMethod::Lzma),
        Some(other) => Err(bad(&format!(
            "method {other} is not supported for ZIP (store|deflate|bzip2|xz|zstd|lzma2)"
        ))),
    }
}

fn zip_base_options() -> io::Result<zip::write::FullFileOptions<'static>> {
    let method = zip_method()?;
    let options = zip::write::FullFileOptions::default().compression_method(method);
    // The zip crate rejects a level for Stored (and validates ranges for
    // others); only deflate takes our 0-9 level directly.
    Ok(if method == zip::CompressionMethod::Deflated {
        options.compression_level(Some(compression_level()))
    } else {
        options
    })
}

/// Unix seconds -> DOS (time, date), clamped to the DOS range.
fn dos_datetime_unix(unix: i64) -> (u16, u16) {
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
    let (y, m, d) = if y < 1980 {
        (1980, 1, 1)
    } else if y > 2107 {
        (2107, 12, 31)
    } else {
        (y, m, d)
    };
    let time = ((secs / 3600) << 11) | (((secs % 3600) / 60) << 5) | ((secs % 60) / 2);
    let date = ((y - 1980) << 9) | (m << 5) | d;
    (time as u16, date as u16)
}

/// DOS (time, date) for an entry being archived: the mtime, or the
/// DOS epoch (1980-01-01) when -tsm- omits modification times.
fn entry_dos_time(entry: &CollectEntry) -> (u16, u16) {
    if ts_config().m {
        dos_datetime_unix(entry.mtime)
    } else {
        (0, (1 << 5) | 1)
    }
}

/// ZIP extended-timestamp extra field (0x5455) body for -tsc/-tsa:
/// flags byte (bit0 mtime, bit1 atime, bit2 ctime) then one u32
/// unix time per set bit. None when no creation/access time is
/// being stored (the DOS time already carries the mtime).
fn zip_ts_extra_body(entry: &CollectEntry) -> Option<Vec<u8>> {
    let ts = ts_config();
    let mut flags = 0u8;
    let mut body = vec![0u8];
    let mut push = |bit: u8, value: i64, body: &mut Vec<u8>| {
        if value > 0 {
            flags |= bit;
            body.extend_from_slice(&(value.min(u32::MAX as i64) as u32).to_le_bytes());
        }
    };
    // Values must follow flag-bit order: mtime, atime, ctime.
    let mut values = Vec::new();
    if ts.m {
        push(0x01, entry.mtime, &mut values);
    }
    if ts.a {
        push(0x02, entry.atime, &mut values);
    }
    if ts.c {
        push(0x04, entry.ctime, &mut values);
    }
    if flags & 0x06 == 0 {
        return None;
    }
    body[0] = flags;
    body.extend_from_slice(&values);
    Some(body)
}

/// Full 0x5455 extra field (tag + size + body) for manual writers.
fn zip_ts_extra_field(entry: &CollectEntry) -> Vec<u8> {
    match zip_ts_extra_body(entry) {
        Some(body) => {
            let mut out = Vec::with_capacity(body.len() + 4);
            out.extend_from_slice(&0x5455u16.to_le_bytes());
            out.extend_from_slice(&(body.len() as u16).to_le_bytes());
            out.extend_from_slice(&body);
            out
        }
        None => Vec::new(),
    }
}

/// Parse a 0x5455 extra body into (mtime, atime, ctime); kinds the
/// flags omit, or that a short central-directory body does not
/// carry, stay None.
fn parse_zip_ts_extra(body: &[u8]) -> (Option<i64>, Option<i64>, Option<i64>) {
    let Some(&flags) = body.first() else {
        return (None, None, None);
    };
    let mut pos = 1usize;
    let mut take = |bit: u8| -> Option<i64> {
        if flags & bit == 0 {
            return None;
        }
        let v = body.get(pos..pos + 4)?;
        pos += 4;
        Some(u32::from_le_bytes(v.try_into().unwrap()) as i64)
    };
    (take(0x01), take(0x02), take(0x04))
}

/// ZIP writer options carrying the entry's mode and times. The
/// lifetime ties AES options to the caller's password String, so the
/// password is never leaked to 'static to satisfy the zip crate.
fn zip_entry_options<'a>(
    base: zip::write::FileOptions<'a, zip::write::ExtendedFileOptions>,
    entry: &CollectEntry,
) -> zip::write::FileOptions<'a, zip::write::ExtendedFileOptions> {
    let (time, date) = entry_dos_time(entry);
    // large_file (ZIP64 extra) when this entry alone can cross 4 GiB;
    // the crate adds the ZIP64 EOCD itself for counts/offsets.
    let large = !entry.is_dir
        && fs::metadata(&entry.disk).map(|m| m.len() >= 0xFFFF_FFFF).unwrap_or(false);
    let options = base
        .unix_permissions(if entry.link_target.is_some() {
            0o120777
        } else {
            entry.mode & 0o7777
        })
        .large_file(large);
    let mut options = match zip::DateTime::try_from((date, time)) {
        Ok(dt) => options.last_modified_time(dt),
        Err(_) => options,
    };
    // -tsc/-tsa: extended-timestamp extra field (local + central).
    if let Some(body) = zip_ts_extra_body(entry) {
        let _ = options.add_extra_data(0x5455, body.into_boxed_slice(), false);
    }
    // -ow: Info-ZIP Unix UID/GID extra field (local + central).
    if let Some(body) = zip_owner_extra_body(entry) {
        let _ = options.add_extra_data(0x7875, body.into_boxed_slice(), false);
    }
    options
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
    if workers <= 1 || password().is_some() || !method_ok || entries.len() < 2
        || env::var("RUSTAR_MS").is_ok_and(|v| !v.is_empty())
        || entries.iter().any(|e| e.link_target.is_some())
    {
        // -ms needs per-entry methods and link entries store their
        // target as content; the sequential writer handles both.
        return Ok(false);
    }
    // ZIP64 territory: sequential writer handles it; parallel writer
    // would truncate counts/offsets/name lengths to u16/u32. Exactly
    // 65535 is already the ZIP64 sentinel count, so it must fall back.
    if entries.len() >= 65535 || entries.iter().any(|e| e.name.len() > 65535) {
        return Ok(false);
    }
    let store = level == 0 || method().as_deref() == Some("store");
    // Memory guard: whole entries are held raw+compressed in RAM, so
    // cap the total well below available memory; larger sets stream
    // through the sequential writer.
    let mut total: u64 = 0;
    for e in entries.iter().filter(|e| !e.is_dir) {
        let size = fs::metadata(&e.disk).map(|m| m.len()).unwrap_or(0);
        if size > 256 * 1024 * 1024 {
            return Ok(false);
        }
        total += size;
        if total > 512 * 1024 * 1024 {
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
        extra: Vec<u8>, // -tsc/-tsa extended-timestamp field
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
        let (dos_time, dos_date) = if ts_config().m { dos_datetime(entry.mtime) } else { (0, (1 << 5) | 1) };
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
                extra: [zip_ts_extra_field(entry), zip_owner_extra_field(entry)].concat(),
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
            extra: [zip_ts_extra_field(entry), zip_owner_extra_field(entry)].concat(),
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
    let mut out = io::BufWriter::new(prepare_output_file(archive)?);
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
        hdr.extend_from_slice(&(p.extra.len() as u16).to_le_bytes());
        out.write_all(&hdr)?;
        out.write_all(name)?;
        out.write_all(&p.extra)?;
        out.write_all(&p.data)?;
        offset += 30 + name.len() as u64 + p.extra.len() as u64 + p.data.len() as u64;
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
        hdr.extend_from_slice(&(p.extra.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes()); // comment
        hdr.extend_from_slice(&0u16.to_le_bytes()); // disk
        hdr.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        hdr.extend_from_slice(&ext_attrs.to_le_bytes());
        hdr.extend_from_slice(&(*local_offset as u32).to_le_bytes());
        out.write_all(&hdr)?;
        out.write_all(name)?;
        out.write_all(&p.extra)?;
        offset += 46 + name.len() as u64 + p.extra.len() as u64;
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

/// Write one WinZip AES-256 entry body: salt(16) + verifier(2) +
/// AES-CTR ciphertext of (prefix + stream) + HMAC-SHA1 tag(10).
/// Keys: PBKDF2-HMAC-SHA1(password, salt, 1000, 66 bytes) split as
/// encryption(32) + MAC(32) + verifier(2). CTR counter is a 128-bit
/// little-endian integer starting at 1 (WinZip spec, not NIST CTR).
/// PBKDF2-HMAC-SHA1(password, salt, 1000) -> 2*key_len+2 bytes:
/// encryption key, MAC key, 2-byte password verifier.
fn winzip_aes_derive(password: &str, salt: &[u8], key_len: usize) -> io::Result<Vec<u8>> {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    type HmacSha1 = Hmac<Sha1>;
    let mut dk = vec![0u8; 2 * key_len + 2];
    let mut block_idx = 1u32;
    let mut filled = 0usize;
    while filled < dk.len() {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(password.as_bytes())
            .map_err(io::Error::other)?;
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..1000 {
            let mut mac = <HmacSha1 as Mac>::new_from_slice(password.as_bytes())
                .map_err(io::Error::other)?;
            mac.update(&u);
            u = mac.finalize().into_bytes();
            for i in 0..20 {
                t[i] ^= u[i];
            }
        }
        let take = (dk.len() - filled).min(20);
        dk[filled..filled + take].copy_from_slice(&t[..take]);
        filled += take;
        block_idx += 1;
    }
    Ok(dk)
}

fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) }
    }
}

/// Decrypt one WinZip AES entry body (salt+verifier+ciphertext+tag)
/// from `input` (exactly the entry's compressed size) to `out`,
/// verifying the password verifier and HMAC-SHA1 auth tag.
/// Strength: 1=AES-128 (salt 8), 2=AES-192 (salt 12), 3=AES-256 (16).
fn decrypt_winzip_aes<R: Read, W: Write>(
    input: &mut R,
    password: &str,
    strength: u8,
    mut out: W,
) -> io::Result<()> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    type HmacSha1 = Hmac<Sha1>;
    let (key_len, salt_len) = match strength {
        1 => (16, 8),
        2 => (24, 12),
        3 => (32, 16),
        _ => return Err(bad(&format!("unsupported ZIP AES strength {strength}"))),
    };
    let mut salt = vec![0u8; salt_len];
    input
        .read_exact(&mut salt)
        .map_err(|_| bad("corrupt ZIP AES entry (truncated salt)"))?;
    let mut verifier = [0u8; 2];
    input
        .read_exact(&mut verifier)
        .map_err(|_| bad("corrupt ZIP AES entry (truncated verifier)"))?;
    let mut dk = winzip_aes_derive(password, &salt, key_len)?;
    let result = (|| -> io::Result<()> {
        if dk[2 * key_len..] != verifier {
            return Err(bad("provided password is incorrect"));
        }
        let enc_key = &dk[..key_len];
        let mac_key = &dk[key_len..2 * key_len];
        let encrypt_block: Box<dyn Fn(&[u8; 16]) -> [u8; 16]> = match strength {
            1 => {
                let c = aes::Aes128::new_from_slice(enc_key).map_err(io::Error::other)?;
                Box::new(move |b| {
                    let mut block =
                        aes::cipher::generic_array::GenericArray::clone_from_slice(b);
                    c.encrypt_block(&mut block);
                    block.into()
                })
            }
            2 => {
                let c = aes::Aes192::new_from_slice(enc_key).map_err(io::Error::other)?;
                Box::new(move |b| {
                    let mut block =
                        aes::cipher::generic_array::GenericArray::clone_from_slice(b);
                    c.encrypt_block(&mut block);
                    block.into()
                })
            }
            _ => {
                let c = aes::Aes256::new_from_slice(enc_key).map_err(io::Error::other)?;
                Box::new(move |b| {
                    let mut block =
                        aes::cipher::generic_array::GenericArray::clone_from_slice(b);
                    c.encrypt_block(&mut block);
                    block.into()
                })
            }
        };
        let mut hmac = <HmacSha1 as Mac>::new_from_slice(mac_key).map_err(io::Error::other)?;
        // Ciphertext is everything except the trailing 10-byte tag;
        // hold back the last 10 bytes while streaming.
        let mut counter: u128 = 1;
        let mut keystream = [0u8; 16];
        let mut ks_pos = 16usize;
        let mut hold: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            check_cancel()?;
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hold.extend_from_slice(&buf[..n]);
            if hold.len() > 10 {
                let take = hold.len() - 10;
                let chunk: Vec<u8> = hold.drain(..take).collect();
                hmac.update(&chunk);
                let mut plain = vec![0u8; chunk.len()];
                for (i, &b) in chunk.iter().enumerate() {
                    if ks_pos == 16 {
                        keystream = encrypt_block(&counter.to_le_bytes());
                        counter += 1;
                        ks_pos = 0;
                    }
                    plain[i] = b ^ keystream[ks_pos];
                    ks_pos += 1;
                }
                out.write_all(&plain)?;
            }
        }
        if hold.len() != 10 {
            return Err(bad("corrupt ZIP AES entry (truncated auth tag)"));
        }
        let tag = hmac.finalize().into_bytes();
        if tag[..10] != hold[..] {
            return Err(bad("ZIP AES authentication failed (corrupt entry or wrong password)"));
        }
        out.flush()
    })();
    wipe_bytes(&mut dk);
    result
}

fn write_winzip_aes256<W: Write, R: Read>(
    out: &mut W,
    password: &str,
    prefix: &[u8],
    stream: &mut R,
) -> io::Result<()> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    type HmacSha1 = Hmac<Sha1>;
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(io::Error::other)?;
    let mut dk = winzip_aes_derive(password, &salt, 32)?;
    let (enc_key, rest) = dk.split_at(32);
    let (mac_key, verifier) = rest.split_at(32);
    let cipher = aes::Aes256::new_from_slice(enc_key).map_err(io::Error::other)?;
    let mut hmac = <HmacSha1 as Mac>::new_from_slice(mac_key).map_err(io::Error::other)?;
    out.write_all(&salt)?;
    out.write_all(&verifier[..2])?;
    let mut counter: u128 = 1;
    let mut keystream = [0u8; 16];
    let mut ks_pos = 16usize; // force first block generation
    let mut encrypt_chunk = |out: &mut W,
                             hmac: &mut HmacSha1,
                             data: &[u8]|
     -> io::Result<()> {
        let mut buf = vec![0u8; data.len()];
        for (i, &b) in data.iter().enumerate() {
            if ks_pos == 16 {
                let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(
                    &counter.to_le_bytes(),
                );
                cipher.encrypt_block(&mut block);
                keystream.copy_from_slice(&block);
                counter += 1;
                ks_pos = 0;
            }
            buf[i] = b ^ keystream[ks_pos];
            ks_pos += 1;
        }
        hmac.update(&buf);
        out.write_all(&buf)
    };
    encrypt_chunk(out, &mut hmac, prefix)?;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        check_cancel()?;
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        encrypt_chunk(out, &mut hmac, &buf[..n])?;
    }
    let tag = hmac.finalize().into_bytes();
    out.write_all(&tag[..10])?;
    wipe_bytes(&mut dk);
    Ok(())
}

/// ZIP with LZMA entries (method 14, the ZIP form of --method=lzma2;
/// the zip crate has no LZMA writer). Each file is compressed to a
/// sibling temp first so CRC/sizes are known for the local header,
/// streaming throughout. ZIP64 extra fields / EOCD64 are emitted
/// when sizes, offsets, or the entry count cross the classic limits.
/// With a password each file entry is WinZip AES-256 (AE-2, method
/// 99, actual method 14 in the 0x9901 extra): PBKDF2-HMAC-SHA1
/// 1000 iterations, 16-byte salt, 2-byte verifier, AES-CTR with a
/// little-endian counter starting at 1, 10-byte HMAC-SHA1 auth tag.
/// The zip crate cannot write LZMA at all, hence this manual path
/// for both plain and encrypted entries; the crate reads both back.
fn create_zip_lzma(archive: &Path, entries: &[CollectEntry]) -> io::Result<()> {
    let pw = password();
    struct CrcReader<R: Read> {
        inner: R,
        table: [u32; 256],
        crc: u32,
        read: u64,
    }
    impl<R: Read> Read for CrcReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            for &b in &buf[..n] {
                self.crc = self.table[((self.crc ^ b as u32) & 0xFF) as usize] ^ (self.crc >> 8);
            }
            self.read += n as u64;
            Ok(n)
        }
    }
    let level = compression_level().clamp(0, 9) as u32;
    let mut out = io::BufWriter::new(prepare_output_file(archive)?);
    let mut central: Vec<Vec<u8>> = Vec::new();
    let mut offset: u64 = 0;
    for entry in entries {
        check_cancel()?;
        let (dos_time, dos_date) = entry_dos_time(entry);
        let name = if entry.is_dir {
            format!("{}/", entry.name.trim_end_matches('/'))
        } else {
            entry.name.clone()
        };
        let (method_id, crc, raw_size, comp_size, tmp_path) = if entry.is_dir {
            (0u16, 0u32, 0u64, 0u64, None)
        } else {
            let (tmp, tmp_file) = sibling_temp_file(archive)?;
            let result = (|| -> io::Result<(u32, u64, u64)> {
                let options = xz2::stream::LzmaOptions::new_preset(level)
                    .map_err(io::Error::other)?;
                let stream = xz2::stream::Stream::new_lzma_encoder(&options)
                    .map_err(io::Error::other)?;
                let raw = CrcReader {
                    inner: entry_source(entry)?,
                    table: crc32_table(),
                    crc: 0xFFFF_FFFF,
                    read: 0,
                };
                let mut encoder = xz2::bufread::XzEncoder::new_stream(
                    io::BufReader::new(raw),
                    stream,
                );
                let mut sink = io::BufWriter::new(tmp_file);
                copy_cancel(&mut encoder, &mut sink)?;
                sink.flush()?;
                let raw = encoder.into_inner().into_inner();
                let alone_len = fs::metadata(&tmp)?.len();
                if alone_len < 13 {
                    return Err(bad("LZMA encoder produced no stream"));
                }
                Ok((raw.crc ^ 0xFFFF_FFFF, raw.read, alone_len - 4))
            })();
            match result {
                Ok((crc, raw_size, comp_size)) => (14u16, crc, raw_size, comp_size, Some(tmp)),
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
            }
        };
        if name.len() > 0xFFFF {
            if let Some(tmp) = &tmp_path {
                let _ = fs::remove_file(tmp);
            }
            return Err(bad("entry name too long for ZIP (over 65535 bytes)"));
        }
        let local_offset = offset;
        let encrypted = pw.is_some() && !entry.is_dir;
        // Stored compressed size includes salt+verifier+auth tag.
        let stored_comp = if encrypted { comp_size + 28 } else { comp_size };
        let stored_method = if encrypted { 99 } else { method_id };
        let flags: u16 = if encrypted { 0x0801 } else { 0x0800 };
        let stored_crc = if encrypted { 0 } else { crc }; // AE-2: CRC is zero
        let aes_extra = |extra: &mut Vec<u8>| {
            if encrypted {
                extra.extend_from_slice(&0x9901u16.to_le_bytes());
                extra.extend_from_slice(&7u16.to_le_bytes());
                extra.extend_from_slice(&2u16.to_le_bytes()); // AE-2
                extra.extend_from_slice(b"AE");
                extra.push(3); // AES-256
                extra.extend_from_slice(&14u16.to_le_bytes()); // actual method LZMA
            }
        };
        // ZIP64 extra (0x0001) in the local header carries both sizes
        // when either crosses 4 GiB; header fields become sentinels.
        let local_zip64 = raw_size >= 0xFFFF_FFFF || stored_comp >= 0xFFFF_FFFF;
        let mut local_extra = Vec::new();
        if local_zip64 {
            local_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            local_extra.extend_from_slice(&16u16.to_le_bytes());
            local_extra.extend_from_slice(&raw_size.to_le_bytes());
            local_extra.extend_from_slice(&stored_comp.to_le_bytes());
        }
        aes_extra(&mut local_extra);
        local_extra.extend_from_slice(&zip_ts_extra_field(entry));
        local_extra.extend_from_slice(&zip_owner_extra_field(entry));
        let clamp32 = |v: u64| v.min(0xFFFF_FFFF) as u32;
        let mut hdr = Vec::with_capacity(30);
        hdr.extend_from_slice(b"PK\x03\x04");
        hdr.extend_from_slice(&63u16.to_le_bytes()); // version needed (LZMA > ZIP64 45)
        hdr.extend_from_slice(&flags.to_le_bytes());
        hdr.extend_from_slice(&stored_method.to_le_bytes());
        hdr.extend_from_slice(&dos_time.to_le_bytes());
        hdr.extend_from_slice(&dos_date.to_le_bytes());
        hdr.extend_from_slice(&stored_crc.to_le_bytes());
        hdr.extend_from_slice(&clamp32(stored_comp).to_le_bytes());
        hdr.extend_from_slice(&clamp32(raw_size).to_le_bytes());
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
        out.write_all(&hdr)?;
        out.write_all(name.as_bytes())?;
        out.write_all(&local_extra)?;
        offset += 30 + name.len() as u64 + local_extra.len() as u64;
        if let Some(tmp) = &tmp_path {
            let mut alone = File::open(tmp)?;
            let mut head = [0u8; 13];
            alone.read_exact(&mut head)?;
            // Plaintext entry stream: ZIP LZMA prefix (version 9.4,
            // props size 5, props) + raw LZMA1 stream.
            let mut prefix = Vec::with_capacity(9);
            prefix.extend_from_slice(&[9, 4, 5, 0]);
            prefix.extend_from_slice(&head[..5]);
            if encrypted {
                write_winzip_aes256(&mut out, pw.as_deref().unwrap(), &prefix, &mut alone)?;
            } else {
                out.write_all(&prefix)?;
                copy_cancel(&mut alone, &mut out)?;
            }
            offset += stored_comp;
            let _ = fs::remove_file(tmp);
        }
        let ext_attrs: u32 = (entry.mode << 16) | if entry.is_dir { 0x10 } else { 0 };
        // CD ZIP64 extra: values in spec order (raw, comp, offset),
        // present only for fields holding the 0xFFFFFFFF sentinel.
        let mut cd_extra = Vec::new();
        let mut cd_zip64_vals = Vec::new();
        if raw_size >= 0xFFFF_FFFF {
            cd_zip64_vals.extend_from_slice(&raw_size.to_le_bytes());
        }
        if stored_comp >= 0xFFFF_FFFF {
            cd_zip64_vals.extend_from_slice(&stored_comp.to_le_bytes());
        }
        if local_offset >= 0xFFFF_FFFF {
            cd_zip64_vals.extend_from_slice(&local_offset.to_le_bytes());
        }
        if !cd_zip64_vals.is_empty() {
            cd_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            cd_extra.extend_from_slice(&(cd_zip64_vals.len() as u16).to_le_bytes());
            cd_extra.extend_from_slice(&cd_zip64_vals);
        }
        aes_extra(&mut cd_extra);
        cd_extra.extend_from_slice(&zip_ts_extra_field(entry));
        cd_extra.extend_from_slice(&zip_owner_extra_field(entry));
        let mut cd = Vec::with_capacity(46 + name.len() + cd_extra.len());
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&((3u16 << 8) | 63).to_le_bytes());
        cd.extend_from_slice(&63u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&stored_method.to_le_bytes());
        cd.extend_from_slice(&dos_time.to_le_bytes());
        cd.extend_from_slice(&dos_date.to_le_bytes());
        cd.extend_from_slice(&stored_crc.to_le_bytes());
        cd.extend_from_slice(&clamp32(stored_comp).to_le_bytes());
        cd.extend_from_slice(&clamp32(raw_size).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(cd_extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&ext_attrs.to_le_bytes());
        cd.extend_from_slice(&clamp32(local_offset).to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
        cd.extend_from_slice(&cd_extra);
        central.push(cd);
    }
    let cd_start = offset;
    for cd in &central {
        out.write_all(cd)?;
        offset += cd.len() as u64;
    }
    let cd_size = offset - cd_start;
    let count = central.len() as u64;
    if count >= 0xFFFF || cd_size >= 0xFFFF_FFFF || cd_start >= 0xFFFF_FFFF {
        // ZIP64 EOCD record + locator, then a sentinel EOCD.
        let mut rec = Vec::with_capacity(56);
        rec.extend_from_slice(b"PK\x06\x06");
        rec.extend_from_slice(&44u64.to_le_bytes()); // record size after this field
        rec.extend_from_slice(&((3u16 << 8) | 63).to_le_bytes());
        rec.extend_from_slice(&63u16.to_le_bytes());
        rec.extend_from_slice(&0u32.to_le_bytes());
        rec.extend_from_slice(&0u32.to_le_bytes());
        rec.extend_from_slice(&count.to_le_bytes());
        rec.extend_from_slice(&count.to_le_bytes());
        rec.extend_from_slice(&cd_size.to_le_bytes());
        rec.extend_from_slice(&cd_start.to_le_bytes());
        out.write_all(&rec)?;
        let mut loc = Vec::with_capacity(20);
        loc.extend_from_slice(b"PK\x06\x07");
        loc.extend_from_slice(&0u32.to_le_bytes());
        loc.extend_from_slice(&offset.to_le_bytes()); // EOCD64 offset
        loc.extend_from_slice(&1u32.to_le_bytes());
        out.write_all(&loc)?;
    }
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(b"PK\x05\x06");
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&(count.min(0xFFFF) as u16).to_le_bytes());
    eocd.extend_from_slice(&(count.min(0xFFFF) as u16).to_le_bytes());
    eocd.extend_from_slice(&(cd_size.min(0xFFFF_FFFF) as u32).to_le_bytes());
    eocd.extend_from_slice(&(cd_start.min(0xFFFF_FFFF) as u32).to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    out.write_all(&eocd)?;
    out.flush()?;
    println!("created {}", archive.display());
    Ok(())
}

/// The zip crate masks unix_permissions to 0o777 and stamps regular
/// file type bits, so it cannot write a symlink entry. After it
/// finishes, patch the central-directory external attributes of the
/// link entries to the full symlink mode (content is already the
/// target path). Local headers carry no mode, so nothing else moves.
fn patch_zip_link_modes(archive: &Path, entries: &[&CollectEntry]) -> io::Result<()> {
    let links: HashSet<&[u8]> = entries
        .iter()
        .filter(|e| e.link_target.is_some())
        .map(|e| e.name.as_bytes())
        .collect();
    if links.is_empty() {
        return Ok(());
    }
    let eocd = parse_zip_eocd(archive)
        .ok_or_else(|| bad("cannot patch ZIP link modes: no end of central directory"))?;
    let mut f = OpenOptions::new().read(true).write(true).open(archive)?;
    let mut pos = eocd.offset + eocd.cd_off;
    let cd_end = pos + eocd.cd_size;
    let mut patched = 0usize;
    while pos + 46 <= cd_end {
        let mut hdr = [0u8; 46];
        read_exact_at(&mut f, pos, &mut hdr)?;
        if &hdr[0..4] != b"PK\x01\x02" {
            return Err(bad("cannot patch ZIP link modes: bad central directory"));
        }
        let name_len = u16::from_le_bytes([hdr[28], hdr[29]]) as u64;
        let extra_len = u16::from_le_bytes([hdr[30], hdr[31]]) as u64;
        let comment_len = u16::from_le_bytes([hdr[32], hdr[33]]) as u64;
        let mut name = vec![0u8; name_len as usize];
        read_exact_at(&mut f, pos + 46, &mut name)?;
        if links.contains(name.as_slice()) {
            f.seek(SeekFrom::Start(pos + 38))?;
            f.write_all(&(0o120777u32 << 16).to_le_bytes())?;
            patched += 1;
        }
        pos += 46 + name_len + extra_len + comment_len;
    }
    if patched != links.len() {
        return Err(bad(&format!(
            "cannot patch ZIP link modes: {patched} of {} link entries found",
            links.len()
        )));
    }
    f.flush()
}

fn create_zip_entries(archive: &Path, entries: &[CollectEntry]) -> io::Result<()> {
    // LZMA streams through the manual writer (ZIP64 + WinZip AES-256
    // included); the zip crate cannot write LZMA entries.
    if method().as_deref() == Some("lzma2") {
        return create_zip_lzma(archive, entries);
    }
    if create_zip_parallel(archive, entries, threads())? {
        return Ok(());
    }
    let base_options = zip_base_options()?;
    let file = prepare_output_file(archive)?;
    let mut zip = zip::ZipWriter::new(file);
    let pw = password();
    let base_options = match pw.as_deref() {
        Some(pw) => base_options.with_aes_encryption(zip::AesMode::Aes256, pw),
        None => base_options,
    };
    for entry in entries {
        check_cancel()?;
        let mut options = zip_entry_options(base_options.clone(), entry);
        if !entry.is_dir && store_type_matches(&entry.name) {
            // -ms: store this type without compression.
            options = options
                .compression_method(zip::CompressionMethod::Stored)
                .compression_level(None);
        }
        if entry.is_dir {
            zip.add_directory(&entry.name, options).map_err(io::Error::other)?;
        } else if let Some(target) = &entry.link_target {
            // ZIP symlink: target path as content; the symlink mode
            // bits are patched into the central directory afterwards
            // (the crate masks unix_permissions to 0o777).
            zip.start_file(&entry.name, options).map_err(io::Error::other)?;
            zip.write_all(target.as_bytes())?;
        } else {
            zip.start_file(&entry.name, options).map_err(io::Error::other)?;
            let mut f = open_source(&entry.disk)?;
            copy_cancel(&mut f, &mut zip)?;
        }
    }
    zip.finish().map_err(io::Error::other)?;
    patch_zip_link_modes(archive, &entries.iter().collect::<Vec<_>>())?;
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
    // Reserve/replace the output without following a symlink; the
    // writer then truncates this regular placeholder file.
    drop(prepare_output_file(archive)?);
    let mut writer = sevenz_rust::SevenZWriter::create(archive).map_err(io::Error::other)?;
    // Header encryption is effective with a password unless -p
    // explicitly turned it off (RUSTAR_HP=0); unset = writer default on.
    let encrypt_header =
        password().is_some() && env::var("RUSTAR_HP").as_deref() != Ok("0");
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
        // Link entries carry the full symlink mode in the high bits
        // and the target path as content (see entry_source).
        e.windows_attributes = ((if entry.link_target.is_some() {
            0o120777
        } else {
            entry.mode & 0o7777
        }) << 16)
            | if entry.is_dir { 0x10 } else { 0 };
        // -ts: from_path stamps all three dates from the disk file;
        // keep only the enabled kinds, with the collected (source/
        // staged) values rather than the staging file's.
        let ts = ts_config();
        let filetime = |secs: i64| (((secs as u64) + 11644473600) * 10_000_000).into();
        e.has_last_modified_date = ts.m && entry.mtime > 0;
        if e.has_last_modified_date {
            e.last_modified_date = filetime(entry.mtime);
        }
        e.has_creation_date = ts.c && entry.ctime > 0;
        if e.has_creation_date {
            e.creation_date = filetime(entry.ctime);
        }
        e.has_access_date = ts.a && entry.atime > 0;
        if e.has_access_date {
            e.access_date = filetime(entry.atime);
        }
        e
    };
    if solid() {
        // Solid: files share compressed blocks. Directory entries go
        // first; interleaving solid blocks with dir entries produces
        // archives sevenz-rust itself cannot read back
        // (BadTerminatedSubStreamsInfo), verified by test.
        // Grouping (-s=<par>): default/-s=d one block for everything,
        // -s=e one block per extension (files sorted by extension,
        // then name, unless -ds), -s=<N> a fresh block every N files.
        // Smaller blocks lose a little compression but bound the
        // damage a corrupt block can do.
        for entry in entries.iter().filter(|e| e.is_dir) {
            writer
                .push_archive_entry::<&[u8]>(make_entry(entry), None)
                .map_err(io::Error::other)?;
        }
        let mut files: Vec<&CollectEntry> =
            entries.iter().filter(|e| !e.is_dir).collect();
        let par = env::var("RUSTAR_SOLID_PAR").unwrap_or_default();
        let ext_of = |e: &CollectEntry| {
            e.name
                .rsplit('/')
                .next()
                .and_then(|n| n.rsplit_once('.'))
                .map(|(_, x)| x.to_lowercase())
                .unwrap_or_default()
        };
        if par == "e" && !env::var("RUSTAR_DS").is_ok_and(|v| v == "1") {
            files.sort_by(|a, b| {
                ext_of(a).cmp(&ext_of(b)).then_with(|| a.name.cmp(&b.name))
            });
        }
        let mut blocks: Vec<Vec<&CollectEntry>> = Vec::new();
        if par == "e" {
            for entry in files {
                match blocks.last_mut() {
                    Some(block) if ext_of(block[0]) == ext_of(entry) => {
                        block.push(entry)
                    }
                    _ => blocks.push(vec![entry]),
                }
            }
        } else if let Ok(n) = par.parse::<usize>() {
            for chunk in files.chunks(n.max(1)) {
                blocks.push(chunk.to_vec());
            }
        } else if !files.is_empty() {
            blocks.push(files);
        }
        for block in blocks {
            check_cancel()?;
            let block_entries: Vec<_> = block.iter().map(|e| make_entry(e)).collect();
            let mut readers = Vec::new();
            for entry in &block {
                readers.push(sevenz_rust::SourceReader::new(entry_source(entry)?));
            }
            writer
                .push_archive_entries(block_entries, sevenz_rust::SeqReader::new(readers))
                .map_err(io::Error::other)?;
        }
    } else {
        for entry in entries {
            check_cancel()?;
            let e = make_entry(entry);
            if entry.is_dir {
                writer.push_archive_entry::<&[u8]>(e, None).map_err(io::Error::other)?;
            } else {
                writer.push_archive_entry(e, Some(entry_source(entry)?)).map_err(io::Error::other)?;
            }
        }
    }
    if encrypt_header {
        // Anti-item padding (see sevenz_pad_name): inflates the raw
        // header with compressible names so sevenz-rust's encoded
        // header always beats its plain-header fallback, even for a
        // one-tiny-file archive. Appended last; hidden on read.
        let suffix = unique_suffix();
        for i in 0..SEVENZ_PAD_COUNT {
            let mut pad = sevenz_rust::SevenZArchiveEntry::new();
            pad.name = sevenz_pad_name(i, &suffix);
            pad.is_anti_item = true;
            pad.is_directory = false;
            // Streamed (empty) rather than empty-stream anti-item:
            // the shape every reader already handled for pads.
            pad.has_stream = true;
            pad.has_windows_attributes = true;
            pad.windows_attributes = 0;
            writer
                .push_archive_entry(pad, Some(&[][..]))
                .map_err(io::Error::other)?;
        }
    }
    check_cancel()?;
    writer.finish().map_err(io::Error::other)?;
    if header_encrypt() {
        // With padding above the encrypted header must always win;
        // verify anyway and refuse rather than ship a false -hp
        // guarantee if the writer ever changes its fallback.
        // Authoritative check: an encrypted header must not open with
        // an empty password. (A substring scan of the file bytes is
        // not used: it false-positives on names appearing in content
        // and reads the whole archive into RAM.)
        let leaked =
            sevenz_rust::SevenZReader::open(archive, sevenz_rust::Password::empty()).is_ok();
        if leaked {
            let _ = fs::remove_file(archive);
            return Err(bad(
                "-hp header encryption could not be applied; no archive created. Use -p for data-only encryption",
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
    let file = prepare_output_file(archive)?;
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
        check_cancel()?;
        // Manual headers preserve mode/mtime (append_path_with_name
        // stamps the staging file's metadata on update rebuilds).
        let mut header = tar::Header::new_gnu();
        header.set_mode(entry.mode & 0o7777);
        // -ow: owner/group in the header uid/gid fields. Without
        // -ow they stay 0 (root), as before.
        if ow_active() {
            header.set_uid(entry.uid as u64);
            header.set_gid(entry.gid as u64);
        }
        // -ts: GNU header carries atime/ctime beside the mtime;
        // kinds not enabled are stored as 0 / omitted.
        let ts = ts_config();
        header.set_mtime(if ts.m { entry.mtime.max(0) as u64 } else { 0 });
        if let Some(gnu) = header.as_gnu_mut() {
            if ts.specified && ts.a && entry.atime > 0 {
                gnu.set_atime(entry.atime as u64);
            }
            if ts.specified && ts.c && entry.ctime > 0 {
                gnu.set_ctime(entry.ctime as u64);
            }
        }
        if entry.is_dir {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            builder.append_data(&mut header, format!("{}/", entry.name.trim_end_matches('/')), io::empty())?;
        } else if let Some(target) = &entry.link_target {
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_link_name(target)?;
            builder.append_data(&mut header, &entry.name, io::empty())?;
        } else if let Some(target) = &entry.hard_link {
            header.set_entry_type(tar::EntryType::Link);
            header.set_size(0);
            header.set_link_name(target)?;
            builder.append_data(&mut header, &entry.name, io::empty())?;
        } else {
            let mut f = open_source(&entry.disk)?;
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(f.metadata()?.len());
            builder.append_data(&mut header, &entry.name, &mut f)?;
        }
    }
    builder.into_inner()?.flush()?;
    println!("created {}", archive.display());
    Ok(())
}

pub fn test(path: &Path) -> io::Result<()> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, test);
    }
    if entry_selection_active() {
        // Test only entries passing -x/-n/-sl/-sm/-ta/-tb/-tn/-to,
        // streaming each by index (CRC verified by the copy paths).
        let infos = list_entry_infos(path)?;
        let mut stats = Stats::default();
        let mut files = 0usize;
        for e in infos.iter().filter(|e| {
            !e.is_dir && entry_selection_accepts(&e.name, e.is_dir, e.size, e.mtime)
        }) {
            files += 1;
            match copy_entry_by_index(path, e.index, &mut io::sink()) {
                Ok(_) => stats.ok += 1,
                Err(err) => stats.fail(&e.name, &err),
            }
        }
        if files == 0 {
            return Err(bad("no entries match the selection switches"));
        }
        stats.finish("test")?;
        println!("{}: OK ({files} files)", path.display());
        let _ = io::stdout().flush();
        return Ok(());
    }
    match detect(path)? {
        Format::Zip => {
            // Test every central-directory record, duplicates included.
            let records = zip_cd_records(path)?;
            let mut stats = Stats::default();
            let mut files = 0;
            let mut z = open_zip(path).ok();
            let mut crate_index: HashMap<String, usize> = HashMap::new();
            if let Some(z) = z.as_mut() {
                for i in 0..z.len() {
                    if let Ok(e) = z.by_index_raw(i) {
                        crate_index.entry(e.name().to_string()).or_insert(i);
                    }
                }
            }
            for rec in &records {
                if !rec.is_dir {
                    files += 1;
                }
                let encrypted = rec.flags & 0x01 != 0 || rec.method == 99;
                let result = if rec.is_dir {
                    Ok(())
                } else if rec.method == 99 {
                    copy_zip_raw_entry(path, rec, io::sink()).map(|_| ())
                } else if encrypted {
                    match (z.as_mut(), crate_index.get(&rec.name)) {
                        (Some(z), Some(&i)) => match zip_entry(z, i) {
                            Ok(mut e) => copy_cancel(&mut e, &mut io::sink()).map(|_| ()),
                            Err(e) => Err(e),
                        },
                        _ => Err(bad("encrypted entry (password required)")),
                    }
                } else {
                    copy_zip_raw_entry(path, rec, io::sink()).map(|_| ())
                };
                match result {
                    Ok(()) => stats.ok += 1,
                    Err(err) => stats.fail(&rec.name, &err),
                }
            }
            stats.finish("test")?;
            println!("{}: OK ({files} files)", path.display());
        }
        Format::SevenZ => {
            validate_7z_header(path)?;
            let mut reader = sevenz_open(path)?;
            let mut files = 0;
            let mut sink = io::sink();
            reader
                .for_each_entries(|entry, r| {
                    if !entry.is_directory() && !is_sevenz_pad(entry.name()) { files += 1; }
                    copy_cancel(r, &mut sink)?;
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
                copy_cancel(&mut e, &mut io::sink())?;
            }
            println!("{}: OK ({n} files)", path.display());
        }
        Format::Rar => {
            let files = rar_test(path)?;
            println!("{}: OK ({files} files)", path.display());
        }
        Format::Legacy(kind) => {
            let files = legacy::test_all(path, kind)?;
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
    /// Position in the archive's entry sequence (0-based), as set by
    /// list_entry_infos. Duplicate names get distinct indices, so
    /// copy_entry_by_index can address each occurrence. Synthetic
    /// rows built with basic() carry index 0.
    pub index: usize,
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
    pub packed: Option<u64>,
    pub modified: String,
    pub crc: Option<u32>,
    /// BLAKE2sp digest when the entry stores one instead of a
    /// CRC32 (RAR5 -htb); crc is None then.
    pub blake2: Option<[u8; 32]>,
    pub mode: u32,
    pub mtime: i64,
    /// Creation / last-access times when the archive stores them
    /// (-tsc/-tsa), unix seconds, 0 = not stored.
    pub ctime: i64,
    pub atime: i64,
    /// Symlink/hard-link target when the format stores it in the
    /// header (TAR, RAR5 redirection). ZIP/7z store it as entry
    /// content instead: mode carries the symlink type bits and
    /// link_target stays None until the content is read.
    pub link_target: Option<String>,
    /// -ow: stored owner/group uid/gid when the format carries them
    /// (TAR header, ZIP 0x7875 extra); None = not stored.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// True when link_target names another archive entry this entry
    /// is a hard link to (TAR typeflag 1, RAR5 redirection type 4),
    /// as opposed to a symlink target path.
    pub hard_link: bool,
}

impl EntryInfo {
    pub fn basic(name: String, size: u64, is_dir: bool) -> Self {
        Self {
            index: 0,
            name,
            size,
            is_dir,
            packed: None,
            modified: String::new(),
            crc: None,
            blake2: None,
            mode: 0,
            mtime: 0,
            ctime: 0,
            atime: 0,
            link_target: None,
            uid: None,
            gid: None,
            hard_link: false,
        }
    }
}

/// Format unix seconds as "YYYY-MM-DD HH:MM" (UTC), RustRAR column style.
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

/// Verify ZIP entry payloads by streaming decompression (discarded),
/// checking CRC and size. Encrypted entries without a password and
/// unsupported methods are metadata-only, as in RustRAR.
fn verify_zip_payloads(path: &Path, records: &[ZipCdRecord]) -> io::Result<()> {
    for rec in records {
        if rec.is_dir || !matches!(rec.method, 0 | 8 | 9 | 12 | 14 | 93 | 95 | 99) {
            continue;
        }
        if rec.flags & 0x01 != 0 && !(rec.method == 99 && password().is_some()) {
            continue;
        }
        copy_zip_raw_entry(path, rec, io::sink())?;
    }
    Ok(())
}

/// list_entry_infos plus payload CRC verification for ZIP, so a
/// corrupt-payload archive fails to open in the GUI instead of
/// listing clean and only failing at extract/test time. Other
/// formats already validate on list (7z packed CRCs, tar/stream
/// decode, RAR completeness).
pub fn list_entry_infos_verified(path: &Path) -> io::Result<Vec<EntryInfo>> {
    let infos = list_entry_infos(path)?;
    if volume_parts(path).is_none() && matches!(detect(path)?, Format::Zip) {
        verify_zip_payloads(path, &zip_cd_records(path)?)?;
    }
    Ok(infos)
}

pub fn list_entry_infos(path: &Path) -> io::Result<Vec<EntryInfo>> {
    list_entry_infos_inner(path, true).map(|(infos, _)| infos)
}

/// Strict listing (GUI) fails on CRC damage. Lenient listing (CLI
/// list modes) returns the entries plus a corruption message to
/// report after printing, RustRAR-style; warnings print immediately.
fn list_entry_infos_inner(
    path: &Path,
    strict: bool,
) -> io::Result<(Vec<EntryInfo>, Option<String>)> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, |p| list_entry_infos_inner(p, strict));
    }
    let mut corrupt_msg: Option<String> = None;
    let mut out = Vec::new();
    match detect(path)? {
        Format::Zip => {
            for (index, r) in zip_cd_records(path)?.into_iter().enumerate() {
                out.push(EntryInfo {
                    index,
                    name: r.name,
                    size: r.uncomp,
                    is_dir: r.is_dir,
                    packed: Some(r.comp),
                    modified: r.modified,
                    crc: Some(r.crc),
                    blake2: None,
                    mode: r.mode,
                    mtime: r.mtime,
                    ctime: r.ctime,
                    atime: r.atime,
                    link_target: None,
                    uid: r.uid,
                    gid: r.gid,
                    hard_link: false,
                });
            }
        }
        Format::SevenZ => {
            // Pre-merge c010337 split: strict listing (GUI/info)
            // fails on header CRC damage as Header corrupt rc13;
            // lenient CLI listing returns the entries plus the
            // corruption to report after printing. Packed-stream
            // CRC damage likewise fails strict, lenient after.
            // Test/extract/hash proceed with a warning instead
            // (validate_7z_header).
            let check = check_7z_header(path)?;
            for w in &check.warnings {
                eprintln!("warning: {w}");
            }
            if check.corrupt && strict {
                return Err(bad("corrupt 7z archive (Header corrupt)"));
            }
            let files = match sevenz_open(path) {
                Ok(reader) => {
                    if let Err(e) = validate_7z_packed(path, reader.archive()) {
                        if strict {
                            return Err(e);
                        }
                    }
                    reader.archive().files.clone()
                }
                Err(e) => {
                    if strict {
                        return Err(e);
                    }
                    sevenz_archive_files(path)?
                }
            };
            for (index, entry) in files.iter().enumerate() {
                if is_sevenz_pad(entry.name()) {
                    continue; // -hp header padding, not a real entry
                }
                let filetime_unix = |raw: u64| {
                    ((raw / 10_000_000).saturating_sub(11644473600)) as i64
                };
                let mtime = if entry.has_last_modified_date {
                    filetime_unix(entry.last_modified_date().to_raw())
                } else {
                    0
                };
                let ctime = if entry.has_creation_date {
                    filetime_unix(entry.creation_date().to_raw())
                } else {
                    0
                };
                let atime = if entry.has_access_date {
                    filetime_unix(entry.access_date().to_raw())
                } else {
                    0
                };
                out.push(EntryInfo {
                    index,
                    name: entry.name().to_string(),
                    size: entry.size(),
                    is_dir: entry.is_directory(),
                    packed: Some(entry.compressed_size),
                    modified: if mtime > 0 { fmt_unix_time(mtime as u64) } else { String::new() },
                    crc: None,
                    blake2: None,
                    // Full mode incl. type bits (symlink detection);
                    // permission-only consumers mask with 0o7777.
                    mode: if entry.has_windows_attributes {
                        entry.windows_attributes >> 16
                    } else {
                        0
                    },
                    mtime,
                    ctime,
                    atime,
                    link_target: None,
                    uid: None,
                    gid: None,
                    hard_link: false,
                });
            }
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            for (index, e) in ar.entries()?.enumerate() {
                let e = e?;
                let mtime = e.header().mtime().unwrap_or(0) as i64;
                // -tsc/-tsa live in the GNU header's atime/ctime
                // fields; other header flavors reuse those bytes.
                let (ctime, atime) = match e.header().as_gnu() {
                    Some(gnu) => (
                        gnu.ctime().unwrap_or(0) as i64,
                        gnu.atime().unwrap_or(0) as i64,
                    ),
                    None => (0, 0),
                };
                let etype = e.header().entry_type();
                let perm = e.header().mode().unwrap_or(0) & 0o7777;
                out.push(EntryInfo {
                    index,
                    name: decode_raw_name(&e.path_bytes()),
                    size: e.size(),
                    is_dir: etype.is_dir(),
                    packed: None,
                    modified: fmt_unix_time(mtime.max(0) as u64),
                    crc: None,
                    blake2: None,
                    // Type bits for links so filtered extraction can
                    // tell a symlink (mode 0o120000) from a hard link
                    // (regular type + header link target).
                    mode: if etype.is_symlink() {
                        0o120000 | perm
                    } else if etype.is_hard_link() {
                        0o100000 | perm
                    } else {
                        perm
                    },
                    mtime,
                    ctime,
                    atime,
                    link_target: e
                        .link_name_bytes()
                        .map(|b| decode_raw_name(&b)),
                    uid: e.header().uid().ok().map(|v| v as u32),
                    gid: e.header().gid().ok().map(|v| v as u32),
                    hard_link: etype.is_hard_link(),
                });
            }
        }
        Format::Rar => {
            // Quick-open first: when the locator points at a valid
            // QO record, listing reads the cached headers at the
            // end of the archive instead of walking every block.
            if let Some(qo) = rar5_service::qo_entries(path) {
                for (index, e) in qo.into_iter().enumerate() {
                    out.push(EntryInfo {
                        index,
                        hard_link: e.hard_link,
                        link_target: e.link_target,
                        name: e.name,
                        size: e.size,
                        is_dir: e.is_dir,
                        packed: Some(e.packed),
                        modified: if e.mtime > 0 {
                            fmt_unix_time(e.mtime as u64)
                        } else {
                            String::new()
                        },
                        crc: e.crc,
                        blake2: e.blake2,
                        mode: rar_full_mode(e.attr),
                        mtime: e.mtime,
                        ctime: e.ctime,
                        atime: e.atime,
                        uid: None,
                        gid: None,
                    });
                }
            } else {
                if strict { rar_check_complete(path)?; }
                out.extend(rar_entry_infos_native(path)?);
            }
            if out.is_empty() {
                return Err(bad("no entries found (corrupt or empty RAR archive)"));
            }
        }
        Format::Legacy(kind) => {
            out.extend(legacy_entry_infos(path, kind)?);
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
    // Hard-link entries store no data; report the target entry's
    // size so listing/selection/-df verification see the real size.
    let sizes: HashMap<String, u64> = out
        .iter()
        .filter(|e| !e.hard_link)
        .map(|e| (e.name.trim_end_matches('/').to_string(), e.size))
        .collect();
    for e in out.iter_mut().filter(|e| e.hard_link && e.size == 0) {
        if let Some(target) = &e.link_target {
            if let Some(size) = sizes.get(target.trim_end_matches('/')) {
                e.size = *size;
            }
        }
    }
    Ok((out, corrupt_msg))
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
            // Entry recovery for GUI/API callers: header CRC
            // damage still yields the parsed entry list (with the
            // warning printed). The rc13 Header corrupt verdict
            // belongs to listing surfaces (list modes after
            // printing, strict list_entry_infos/info outright);
            // test/extract/hash proceed with the warning.
            let check = check_7z_header(path)?;
            for w in &check.warnings {
                eprintln!("warning: {w}");
            }
            let files = match sevenz_open(path) {
                Ok(reader) => reader.archive().files.clone(),
                Err(_) => sevenz_archive_files(path)?,
            };
            for entry in &files {
                if is_sevenz_pad(entry.name()) {
                    continue;
                }
                out.push(format!("{:>12}  {}", entry.size(), sanitize_display(entry.name())));
            }
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            for e in ar.entries()? {
                let e = e?;
                out.push(format!("{:>12}  {}", e.size(), sanitize_display(&decode_raw_name(&e.path_bytes()))));
            }
        }
        Format::Rar => out.extend(rar_list(path)?.0),
        Format::Legacy(kind) => {
            for e in legacy::list(path, kind)? {
                out.push(format!("{:>12} {:>12}  {}", e.size, e.packed.unwrap_or(0), sanitize_display(&e.name)));
            }
        }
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


/// Walk RAR block headers to verify the archive ends cleanly: either
/// an end-of-archive block, or EOF exactly on a block boundary (the
/// -en form, which omits the end block). A truncation inside a block
/// or its data still fails. Skipped for multi-volume parts and
/// encrypted headers.
fn rar_check_complete(path: &Path) -> io::Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let multipart = name.contains(".part") || {
        let ext = name.rsplit('.').next().unwrap_or("");
        ext.len() >= 2 && ext.starts_with('r') && ext[1..].chars().all(|c| c.is_ascii_digit())
    };
    if multipart { return Ok(()); }
    // Stream block headers only; never load the whole archive.
    // An SFX stub prefix is skipped via the validated payload offset.
    let payload_off = rar_offset(path).unwrap_or(0);
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    file.seek(SeekFrom::Start(payload_off))?;
    let mut magic = [0u8; 8];
    let magic_len = file.read(&mut magic)?;
    let read_at = |file: &mut File, pos: u64, buf: &mut [u8]| -> io::Result<()> {
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(buf)
    };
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
    if magic_len >= 8 && &magic == b"Rar!\x1a\x07\x01\x00" {
        // RAR5
        let mut pos = payload_off + 8;
        let mut seen_block = false;
        let mut header: Vec<u8> = Vec::new();
        loop {
            if pos >= file_len {
                if seen_block && pos == file_len {
                    return Ok(()); // -en: EOF on a block boundary
                }
                return Err(bad("truncated RAR archive (missing end block)"));
            }
            seen_block = true;
            // Header: CRC32 + size vint + header bytes (bounded).
            let mut prefix = [0u8; 14];
            let want = ((file_len - pos).min(14)) as usize;
            read_at(&mut file, pos, &mut prefix[..want])
                .map_err(|_| bad("truncated RAR archive (bad block header)"))?;
            let mut p = 4usize;
            let Some(hsize) = vint(&prefix[..want], &mut p) else {
                return Err(bad("truncated RAR archive (bad block header)"));
            };
            if hsize > 1024 * 1024 {
                return Err(bad("corrupt RAR archive (implausible header size)"));
            }
            let header_start = pos + p as u64;
            let header_end = header_start + hsize;
            if header_end > file_len {
                return Err(bad("truncated RAR archive (block past EOF)"));
            }
            header.clear();
            header.resize(hsize as usize, 0);
            read_at(&mut file, header_start, &mut header)?;
            let mut hp = 0usize;
            let Some(htype) = vint(&header, &mut hp) else { return Ok(()) };
            let Some(hflags) = vint(&header, &mut hp) else { return Ok(()) };
            if htype == 4 { return Ok(()); } // encryption header: cannot walk
            if htype == 5 { return Ok(()); } // end of archive
            let mut data_size = 0u64;
            if hflags & 0x0001 != 0 { let _ = vint(&header, &mut hp); }
            if hflags & 0x0002 != 0 {
                match vint(&header, &mut hp) {
                    Some(v) => data_size = v,
                    None => return Ok(()),
                }
            }
            let next = header_end + data_size;
            if next > file_len {
                return Err(bad("truncated RAR archive (data past EOF)"));
            }
            if next <= pos { return Ok(()); }
            pos = next;
        }
    } else if magic_len >= 7 && &magic[..7] == b"Rar!\x1a\x07\x00" {
        // RAR4
        let mut pos = payload_off + 7;
        let mut seen_block = false;
        loop {
            if pos == file_len && seen_block {
                return Ok(()); // -en form
            }
            if pos + 7 > file_len {
                return Err(bad("truncated RAR archive (missing end block)"));
            }
            seen_block = true;
            let mut head = [0u8; 11];
            let want = ((file_len - pos).min(11)) as usize;
            read_at(&mut file, pos, &mut head[..want])?;
            let btype = head[2];
            let flags = u16::from_le_bytes([head[3], head[4]]);
            let hsize = u16::from_le_bytes([head[5], head[6]]) as u64;
            if btype == 0x7b { return Ok(()); } // end block
            if btype == 0x73 && flags & 0x0080 != 0 {
                // Header-encrypted archive: every following
                // header is salt + AES-CBC, so a plain walk
                // reads ciphertext as sizes and reports a
                // phantom truncation after a clean extract
                // (interop rar4-henc). The decoder itself
                // validates the decrypted end block.
                return Ok(());
            }
            let mut total = hsize;
            if flags & 0x8000 != 0 {
                if pos + 11 > file_len { return Err(bad("truncated RAR archive")); }
                total += u32::from_le_bytes(head[7..11].try_into().unwrap()) as u64;
            }
            if hsize < 7 || pos + total > file_len {
                return Err(bad("truncated RAR archive (block past EOF)"));
            }
            pos += total;
        }
    }
    Ok(())
}





/// Native decoder (RAR5 container/LZ/encryption/
/// volumes/BLAKE2sp/redirection, RAR4 container/LZSS/
/// PPMd/VM filters/AES/volumes/comments) is the only
/// RAR reading path. SFX prefixes are located with a
/// validated offset scan. Volume sets chain inside the
/// decoder from the first volume's name.
/// Opening a later volume part redirects to the first volume
/// when it sits beside it (original behavior, interop sfx-vol:
/// part2.rar opens part1.exe). Returns the path to open.
fn resolve_first_volume(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    if !(lower.ends_with(".rar") || lower.ends_with(".exe")) {
        return path.to_path_buf();
    }
    let Some(idx) = lower.rfind(".part") else {
        return path.to_path_buf();
    };
    let digits = &name[idx + 5..name.len() - 4];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return path.to_path_buf();
    }
    let Ok(num) = digits.parse::<u32>() else {
        return path.to_path_buf();
    };
    if num <= 1 {
        return path.to_path_buf();
    }
    let dir = path.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let prefix = &name[..idx + 5];
    for ext in [".rar", ".exe"] {
        let first = dir.join(format!("{prefix}{:0width$}{ext}", 1, width = digits.len()));
        if first.is_file() {
            return first;
        }
        let first = dir.join(format!("{prefix}1{ext}"));
        if first.is_file() {
            return first;
        }
    }
    path.to_path_buf()
}

fn native_format(path: &Path) -> Option<(bool, u64, PathBuf)> {
    let path = resolve_first_volume(path);
    let offset = rar_offset(&path)?;
    if rar4_decode::is_rar4_at(&path, offset) {
        Some((true, offset, path))
    } else if rar5_decode::is_rar5_at(&path, offset) {
        Some((false, offset, path))
    } else {
        None
    }
}


trait NativeEntry: Clone + Send {
    fn name_bytes(&self) -> &[u8];
    fn is_dir(&self) -> bool;
    fn unpacked_size(&self) -> u64;
    fn attributes(&self) -> u64;
    fn mtime(&self) -> Option<u32>;
    /// Solid entries depend on predecessor decoder state and
    /// must stay on the sequential path.
    fn solid(&self) -> bool;
    /// Declared dictionary window, for the parallel memory cap.
    fn dictionary_size(&self) -> u64;
    /// RAR5 redirection record: (kind, target, flags).
    /// Kinds 1-3 symlink/junction, 4 hard link,
    /// 5 file copy. RAR4 entries have none.
    fn redirection(&self) -> Option<(u64, String, u64)> {
        None
    }
    fn packed_size(&self) -> u64;
    fn data_crc32(&self) -> Option<u32>;
    fn blake2sp(&self) -> Option<[u8; 32]> {
        None
    }
}

trait NativeArchive {
    type Entry: NativeEntry + Sync;
    fn next_entry(&mut self) -> io::Result<Option<Self::Entry>>;
    fn extract_to(&mut self, entry: &Self::Entry, out: &mut dyn Write) -> io::Result<u64>;
    fn test_entry(&mut self, entry: &Self::Entry) -> io::Result<()>;
}

impl NativeEntry for rar5_decode::Entry {
    fn name_bytes(&self) -> &[u8] { &self.name_bytes }
    fn is_dir(&self) -> bool { self.is_dir }
    fn unpacked_size(&self) -> u64 { self.unpacked_size }
    fn attributes(&self) -> u64 { self.attributes }
    fn mtime(&self) -> Option<u32> { self.mtime }
    fn solid(&self) -> bool { self.solid }
    fn dictionary_size(&self) -> u64 { self.dictionary_size }
    fn redirection(&self) -> Option<(u64, String, u64)> {
        self.redirection
            .as_ref()
            .map(|r| (r.kind, r.target.clone(), r.flags))
    }
    fn packed_size(&self) -> u64 { self.packed_size }
    fn data_crc32(&self) -> Option<u32> { self.data_crc32 }
    fn blake2sp(&self) -> Option<[u8; 32]> { self.blake2sp }
}

impl NativeArchive for rar5_decode::Archive {
    type Entry = rar5_decode::Entry;
    fn next_entry(&mut self) -> io::Result<Option<Self::Entry>> {
        rar5_decode::Archive::next_entry(self)
    }
    fn extract_to(&mut self, entry: &Self::Entry, out: &mut dyn Write) -> io::Result<u64> {
        rar5_decode::Archive::extract_to(self, entry, out)
    }
    fn test_entry(&mut self, entry: &Self::Entry) -> io::Result<()> {
        rar5_decode::Archive::test_entry(self, entry)
    }
}

impl NativeEntry for rar4_decode::Entry {
    fn name_bytes(&self) -> &[u8] { &self.name_bytes }
    fn is_dir(&self) -> bool { self.is_dir }
    fn unpacked_size(&self) -> u64 { self.unpacked_size }
    fn attributes(&self) -> u64 { self.attributes }
    fn mtime(&self) -> Option<u32> { self.mtime }
    fn solid(&self) -> bool { self.solid }
    fn dictionary_size(&self) -> u64 { self.dictionary_size }
    fn packed_size(&self) -> u64 { self.packed_size }
    fn data_crc32(&self) -> Option<u32> { self.data_crc32 }
}

impl NativeArchive for rar4_decode::Archive {
    type Entry = rar4_decode::Entry;
    fn next_entry(&mut self) -> io::Result<Option<Self::Entry>> {
        rar4_decode::Archive::next_entry(self)
    }
    fn extract_to(&mut self, entry: &Self::Entry, out: &mut dyn Write) -> io::Result<u64> {
        rar4_decode::Archive::extract_to(self, entry, out)
    }
    fn test_entry(&mut self, entry: &Self::Entry) -> io::Result<()> {
        rar4_decode::Archive::test_entry(self, entry)
    }
}

fn rar_entry_infos_native(path: &Path) -> io::Result<Vec<EntryInfo>> {
    let (is_rar4, offset, resolved) =
        native_format(path).ok_or_else(|| bad("not a RAR archive (bad archive)"))?;
    let path = &resolved;
    if is_rar4 {
        let archive = rar4_decode::Archive::open_at_offset(path, password(), offset)?;
        rar_entry_infos_native_impl(path, archive)
    } else {
        let archive = rar5_decode::Archive::open_at_offset(path, password(), offset)?;
        rar_entry_infos_native_impl(path, archive)
    }
}

fn rar_entry_infos_native_impl<A: NativeArchive>(
    path: &Path,
    mut archive: A,
) -> io::Result<Vec<EntryInfo>> {
    let link_targets = rar5_link_targets(path);
    let entry_times = rar5_entry_times(path);
    let mut out = Vec::new();
    loop {
        let Some(e) = archive.next_entry()? else { break };
        let index = out.len();
        let name = normalize_entry_name(&decode_raw_name(e.name_bytes()));
        let link = link_targets.get(&name).cloned().or_else(|| {
            e.redirection().and_then(|(kind, target, _)| {
                (kind == 4).then_some((target, true))
            })
        });
        let times = entry_times.get(&name).copied();
        let blake2 = e.blake2sp();
        // Scanned (0,c,a) must not shadow header mtime; this
        // path missed merged_times in the previous fix.
        let (mtime, ctime, atime) = merged_times(times, e.mtime());
        out.push(EntryInfo {
            index,
            hard_link: link.as_ref().is_some_and(|(_, hard)| *hard),
            link_target: link.map(|(target, _)| target),
            name,
            size: e.unpacked_size(),
            is_dir: e.is_dir(),
            packed: Some(e.packed_size()),
            modified: if mtime > 0 {
                fmt_unix_time(mtime as u64)
            } else {
                String::new()
            },
            crc: if blake2.is_some() { None } else { e.data_crc32() },
            blake2,
            mode: rar_full_mode(e.attributes() as u32),
            mtime,
            ctime,
            atime,
            uid: None,
            gid: None,
        });
    }
    Ok(out)
}

fn rar_hash_native(path: &Path, emit: &mut dyn FnMut(&str, [u8; 32])) -> io::Result<()> {
    let (is_rar4, offset, resolved) =
        native_format(path).ok_or_else(|| bad("not a RAR archive (bad archive)"))?;
    let path = &resolved;
    if is_rar4 {
        let archive = rar4_decode::Archive::open_at_offset(path, password(), offset)?;
        rar_hash_native_impl(archive, emit)
    } else {
        let archive = rar5_decode::Archive::open_at_offset(path, password(), offset)?;
        rar_hash_native_impl(archive, emit)
    }
}

fn rar_hash_native_impl<A: NativeArchive>(
    mut archive: A,
    emit: &mut dyn FnMut(&str, [u8; 32]),
) -> io::Result<()> {
    loop {
        let Some(e) = archive.next_entry()? else { break };
        if e.is_dir() {
            continue;
        }
        let name = normalize_entry_name(&decode_raw_name(e.name_bytes()));
        let mut hasher = Sha256::new();
        archive.extract_to(&e, &mut hasher)?;
        emit(&name, hasher.finalize());
    }
    Ok(())
}

fn rar_copy_index_native(
    path: &Path,
    index: usize,
    out: &mut dyn Write,
) -> io::Result<u64> {
    let link_targets = rar5_link_targets(path);
    let mut want_index = Some(index);
    let mut want_name: Option<String> = None;
    for _ in 0..16 {
        let (is_rar4, offset, resolved) =
            native_format(path).ok_or_else(|| bad("not a RAR archive (bad archive)"))?;
        let path = &resolved;
        let found = if is_rar4 {
            let archive = rar4_decode::Archive::open_at_offset(path, password(), offset)?;
            rar_copy_index_native_impl(archive, &link_targets, want_index, &want_name, out)?
        } else {
            let archive = rar5_decode::Archive::open_at_offset(path, password(), offset)?;
            rar_copy_index_native_impl(archive, &link_targets, want_index, &want_name, out)?
        };
        match found {
            RarCopyOutcome::Copied(n) => return Ok(n),
            RarCopyOutcome::HardLink(target) => {
                want_name = Some(target);
                want_index = None;
            }
            RarCopyOutcome::NotFound => break,
        }
    }
    Err(bad(&format!("entry index {index} out of range")))
}

enum RarCopyOutcome {
    Copied(u64),
    HardLink(String),
    NotFound,
}

fn rar_copy_index_native_impl<A: NativeArchive>(
    mut archive: A,
    link_targets: &HashMap<String, (String, bool)>,
    want_index: Option<usize>,
    want_name: &Option<String>,
    out: &mut dyn Write,
) -> io::Result<RarCopyOutcome> {
    let mut i = 0usize;
    loop {
        let Some(e) = archive.next_entry()? else {
            return Ok(RarCopyOutcome::NotFound);
        };
        let name = normalize_entry_name(&decode_raw_name(e.name_bytes()));
        let mine = want_index == Some(i)
            || want_name.as_deref() == Some(name.trim_end_matches('/'));
        if mine {
            if e.is_dir() {
                return Err(bad("entry is a directory"));
            }
            if let Some((target, true)) = link_targets.get(&name) {
                return Ok(RarCopyOutcome::HardLink(
                    target.trim_end_matches('/').to_string(),
                ));
            }
            if let Some((4, target, _)) = e.redirection() {
                return Ok(RarCopyOutcome::HardLink(
                    target.trim_end_matches('/').to_string(),
                ));
            }
            return Ok(RarCopyOutcome::Copied(archive.extract_to(&e, out)?));
        }
        i += 1;
        check_cancel()?;
    }
}

fn rar_list_native(path: &Path) -> io::Result<(Vec<String>, usize)> {
    let (is_rar4, offset, resolved) =
        native_format(path).ok_or_else(|| bad("not a RAR archive (bad archive)"))?;
    let path = &resolved;
    if is_rar4 {
        let archive = rar4_decode::Archive::open_at_offset(path, password(), offset)?;
        rar_list_native_impl(archive)
    } else {
        let archive = rar5_decode::Archive::open_at_offset(path, password(), offset)?;
        rar_list_native_impl(archive)
    }
}

fn rar_list_native_impl<A: NativeArchive>(
    mut archive: A,
) -> io::Result<(Vec<String>, usize)> {
    let mut out = Vec::new();
    let mut files = 0;
    loop {
        match archive.next_entry() {
            Ok(Some(e)) => {
                let name = decode_raw_name(e.name_bytes());
                if e.is_dir() {
                    out.push(format!("{:>12}  {name}/", 0));
                } else {
                    files += 1;
                    out.push(format!("{:>12}  {name}", e.unpacked_size()));
                }
            }
            Ok(None) => break,
            Err(e) if !out.is_empty() => {
                eprintln!("error: archive header: {e}");
                break;
            }
            Err(e) => return Err(e),
        }
    }
    if out.is_empty() {
        return Err(bad("no entries found (corrupt or empty RAR archive)"));
    }
    Ok((out, files))
}

fn rar_test_native(path: &Path) -> io::Result<usize> {
    let (is_rar4, offset, resolved) =
        native_format(path).ok_or_else(|| bad("not a RAR archive (bad archive)"))?;
    let path = &resolved;
    rar_check_complete(path)?;
    if is_rar4 {
        let archive = rar4_decode::Archive::open_at_offset(path, password(), offset)?;
        rar_test_native_impl(archive)
    } else {
        let archive = rar5_decode::Archive::open_at_offset(path, password(), offset)?;
        rar_test_native_impl(archive)
    }
}

fn rar_test_native_impl<A: NativeArchive>(mut archive: A) -> io::Result<usize> {
    let mut files = 0;
    let mut seen_any = false;
    let mut stats = Stats::default();
    loop {
        check_cancel()?;
        match archive.next_entry() {
            Ok(Some(e)) => {
                seen_any = true;
                let name = decode_raw_name(e.name_bytes());
                match archive.test_entry(&e) {
                    Ok(()) => {
                        if !e.is_dir() {
                            files += 1;
                        }
                        stats.ok += 1;
                    }
                    Err(err) => stats.fail(&name, &err),
                }
            }
            Ok(None) => break,
            Err(e) => {
                stats.fail("archive header", &e);
                break;
            }
        }
    }
    if !seen_any && stats.failed == 0 {
        return Err(bad("no entries found (corrupt or empty RAR archive)"));
    }
    stats.finish("test")?;
    Ok(files)
}

/// Merge extra-area times with the header mtime: original
/// -tsmca stores c/a in the time record and mtime only in
/// the file header, so a scanned (0,c,a) must not shadow it
/// (interop wild-timestamps-years).
fn merged_times(
    scanned: Option<(i64, i64, i64)>,
    header_mtime: Option<u32>,
) -> (i64, i64, i64) {
    let (m, c, a) = scanned.unwrap_or((0, 0, 0));
    // Header mtime may also be absent when only c/a are in
    // the time record (original -tsmca): original extraction
    // still restores a year, so fall back to ctime/atime
    // rather than leaving extraction time (2026 in interop).
    let m = if m > 0 {
        m
    } else if header_mtime.unwrap_or(0) > 0 {
        header_mtime.unwrap_or(0) as i64
    } else if c > 0 {
        c
    } else {
        a
    };
    (m, c, a)
}

fn rar_extract_native(
    path: &Path,
    dest: &Path,
    keep_paths: bool,
    stats: &mut Stats,
    dir_modes: &mut Vec<(PathBuf, u32, i64, i64, i64)>,
    seen_targets: &mut HashSet<u64>,
) -> io::Result<()> {
    let (is_rar4, offset, resolved) =
        native_format(path).ok_or_else(|| bad("not a RAR archive (bad archive)"))?;
    let path = &resolved;
    if is_rar4 {
        let archive = rar4_decode::Archive::open_at_offset(path, password(), offset)?;
        let reopen = || rar4_decode::Archive::open_at_offset(path, password(), offset);
        rar_extract_native_impl(path, archive, &reopen, dest, keep_paths, stats, dir_modes, seen_targets)
    } else {
        let archive = rar5_decode::Archive::open_at_offset(path, password(), offset)?;
        let reopen = || rar5_decode::Archive::open_at_offset(path, password(), offset);
        rar_extract_native_impl(path, archive, &reopen, dest, keep_paths, stats, dir_modes, seen_targets)
    }
}

/// Worker count for parallel native extraction: honor
/// `-mt`/`--threads` (via `threads()`), never more workers
/// than jobs, and cap total dictionary memory. Each worker
/// owns a decoder whose window grows toward the declared
/// dictionary, so a forged/huge dictionary must not multiply
/// into an OOM: budget 1 GiB of windows across workers.
fn native_parallel_workers(requested: usize, jobs: usize, max_dictionary: u64) -> usize {
    if jobs == 0 {
        return 0;
    }
    let per_worker = max_dictionary.clamp(16 * 1024 * 1024, 1024 * 1024 * 1024);
    let by_memory = (1024 * 1024 * 1024 / per_worker).max(1) as usize;
    requested.max(1).min(jobs).min(by_memory)
}

/// One entry's extraction result, replayed in archive order
/// after workers join so stdout, warnings, errors and stats
/// are identical regardless of completion order.
enum NativeOutcome {
    /// Extracted file: print target, count ok.
    File(PathBuf),
    /// Directory created: count ok, no print.
    Dir,
    /// Skipped; optional message printed on replay.
    Skipped(Option<String>),
    /// Duplicate/colliding target warning, count skipped.
    Duplicate(String),
    Failed(String, io::Error),
}

struct NativeJob<E> {
    index: usize,
    name: String,
    entry: E,
    target: PathBuf,
    mode: u32,
    times: (i64, i64, i64),
    /// Existing target to remove/rotate just before writing
    /// (overwrite mode), mirroring `resolve_target`.
    replace: bool,
}

/// Parallel extraction of a fully pre-scanned non-solid
/// archive. Planning (target claims, directory creation,
/// overwrite decisions) runs sequentially in archive order;
/// only the decode+write of regular files is parallel, each
/// worker with its own archive handle and decoder state.
/// Returns Ok(false) when the archive shape is not eligible
/// (solid/redirection/ask/rename/colliding paths), leaving
/// `seen_targets`/`dir_modes`/`stats` untouched so the
/// caller can run the sequential path over the same entries.
#[allow(clippy::too_many_arguments)]
fn rar_extract_native_parallel<A, F>(
    path: &Path,
    entries: Vec<A::Entry>,
    header_err: Option<io::Error>,
    reopen: &F,
    dest: &Path,
    keep_paths: bool,
    entry_times: &HashMap<String, (i64, i64, i64)>,
    stats: &mut Stats,
    dir_modes: &mut Vec<(PathBuf, u32, i64, i64, i64)>,
    seen_targets: &mut HashSet<u64>,
) -> io::Result<bool>
where
    A: NativeArchive,
    F: Fn() -> io::Result<A> + Sync,
{
    // Eligibility: solid chains depend on predecessor state;
    // redirections depend on source-entry order; ask/rename
    // overwrite modes depend on on-disk state at each step.
    if entries
        .iter()
        .any(|e| e.solid() || e.redirection().is_some())
    {
        return Ok(false);
    }
    if matches!(overwrite_mode(), OverwriteMode::Ask | OverwriteMode::Rename) {
        return Ok(false);
    }
    let file_count = entries.iter().filter(|e| !e.is_dir()).count();
    if file_count < 2 {
        return Ok(false);
    }
    // Resolve every target up front (no side effects) and
    // refuse shapes where order matters on disk: a file/dir
    // target equal to, or an ancestor of, another target.
    struct Planned<E> {
        entry: E,
        name: String,
        mode: u32,
        full_mode: u32,
        target: io::Result<PathBuf>,
    }
    let planned: Vec<Planned<A::Entry>> = entries
        .into_iter()
        .map(|entry| {
            let name = normalize_entry_name(&decode_raw_name(entry.name_bytes()));
            let mode = rar_mode(entry.attributes() as u32);
            let full_mode = rar_full_mode(entry.attributes() as u32);
            let target = target_for(dest, &name, keep_paths, entry.is_dir());
            Planned {
                entry,
                name,
                mode,
                full_mode,
                target,
            }
        })
        .collect();
    let targets: Vec<&Path> = planned
        .iter()
        .filter_map(|p| p.target.as_ref().ok().map(|t| t.as_path()))
        .collect();
    // Ancestor/equal checks via a target set: O(depth) per
    // target, not O(n^2) on many-small-file archives.
    // A regular-file target that is an ancestor of another
    // target makes order decide success; directory ancestors
    // are the normal nested-archive shape and stay eligible.
    let file_targets: HashSet<String> = planned
        .iter()
        .filter(|p| !p.entry.is_dir())
        .filter_map(|p| p.target.as_ref().ok())
        .map(|t| t.to_string_lossy().to_lowercase())
        .collect();
    let mut target_counts: HashMap<&Path, usize> = HashMap::new();
    for t in &targets {
        *target_counts.entry(t).or_default() += 1;
    }
    let dir_targets: HashSet<&Path> = planned
        .iter()
        .filter(|p| p.entry.is_dir())
        .filter_map(|p| p.target.as_ref().ok().map(|t| t.as_path()))
        .collect();
    for p in &planned {
        let Ok(target) = &p.target else { continue };
        // A target under another entry's target: extraction
        // order would decide success, so stay sequential.
        let mut ancestor = target.parent();
        while let Some(a) = ancestor {
            if file_targets.contains(&a.to_string_lossy().to_lowercase()) {
                return Ok(false);
            }
            ancestor = a.parent();
        }
        // Equal targets are eligible only as duplicate regular
        // files (later ones skip in order); a dir sharing a
        // file's target is order-dependent.
        if target_counts.get(target.as_path()).copied().unwrap_or(0) > 1
            && dir_targets.contains(target.as_path())
        {
            return Ok(false);
        }
        // Duplicate targets under -o+ are last-wins sequential.
        if target_counts.get(target.as_path()).copied().unwrap_or(0) > 1
            && env::var("RUSTAR_OVERWRITE").is_ok_and(|v| v == "overwrite")
        {
            return Ok(false);
        }
    }
    // Sequential planning: claims, dirs, overwrite decisions.
    let mut outcomes: Vec<Option<NativeOutcome>> = (0..planned.len()).map(|_| None).collect();
    let mut jobs: Vec<NativeJob<A::Entry>> = Vec::new();
    let mut max_dictionary = 0u64;
    for (index, p) in planned.into_iter().enumerate() {
        check_cancel()?;
        let target = match p.target {
            Ok(t) => t,
            Err(err) => {
                outcomes[index] = Some(NativeOutcome::Failed(p.name, err));
                continue;
            }
        };
        if p.full_mode & 0o170000 == 0o120000 {
            outcomes[index] = Some(NativeOutcome::Failed(
                p.name,
                bad("symlink entry without redirection record (bad archive)"),
            ));
            continue;
        }
        if p.entry.is_dir() {
            match fs::create_dir_all(&target) {
                Ok(()) => {
                    if target != dest {
                        let (m, c, a) = merged_times(
                            entry_times.get(&p.name).copied(),
                            p.entry.mtime(),
                        );
                        dir_modes.push((target, p.mode, m, c, a));
                    }
                    outcomes[index] = Some(NativeOutcome::Dir);
                }
                Err(err) => {
                    outcomes[index] = Some(NativeOutcome::Failed(p.name, err));
                }
            }
            continue;
        }
        if !claim_target_quiet(seen_targets, &target) {
            outcomes[index] = Some(NativeOutcome::Duplicate(p.name));
            continue;
        }
        let times = merged_times(entry_times.get(&p.name).copied(), p.entry.mtime());
        if extract_gate_skips(&target, Some(times.0)) {
            outcomes[index] = Some(NativeOutcome::Skipped(None));
            continue;
        }
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(err) = fs::create_dir_all(parent) {
                    outcomes[index] = Some(NativeOutcome::Failed(p.name, err));
                    continue;
                }
            }
        }
        let mut replace = false;
        match fs::symlink_metadata(&target) {
            Err(_) => {}
            Ok(m) if m.is_dir() => {
                outcomes[index] = Some(NativeOutcome::Failed(
                    p.name,
                    bad(&format!("{} is a directory", target.display())),
                ));
                continue;
            }
            Ok(_) if ver_active()
                && extract_gate().is_none()
                && overwrite_mode() != OverwriteMode::Overwrite =>
            {
                outcomes[index] = Some(NativeOutcome::Failed(
                    p.name,
                    bad("-ver keeps previous versions instead of overwriting; it cannot be combined with -o- (skip) or -or (rename)"),
                ));
                continue;
            }
            Ok(_) if extract_gate().is_some() => replace = true,
            Ok(_) => match overwrite_mode() {
                OverwriteMode::Skip => {
                    outcomes[index] = Some(NativeOutcome::Skipped(Some(format!(
                        "skipping existing {}",
                        target.display()
                    ))));
                    continue;
                }
                _ => replace = true,
            },
        }
        max_dictionary = max_dictionary.max(p.entry.dictionary_size());
        jobs.push(NativeJob {
            index,
            name: p.name,
            entry: p.entry,
            target,
            mode: p.mode,
            times,
            replace,
        });
    }
    // Work-stealing workers, each with its own archive handle.
    let workers = native_parallel_workers(threads(), jobs.len(), max_dictionary);
    if workers > 0 {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let done: std::sync::Mutex<Vec<(usize, NativeOutcome)>> = std::sync::Mutex::new(Vec::new());
        let jobs_ref = &jobs;
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    // A worker that cannot open its own archive
                    // handle just exits; surviving workers steal
                    // its share. If every worker fails, the
                    // missing-outcome fill below fails the jobs.
                    let mut archive = reopen().ok();
                    let Some(archive) = archive.as_mut() else {
                        return;
                    };
                    loop {
                        if cancel_requested() {
                            break;
                        }
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= jobs_ref.len() {
                            break;
                        }
                        let job = &jobs_ref[i];
                        let result = (|| -> io::Result<PathBuf> {
                            check_cancel()?;
                            if job.replace {
                                if let Some(cap) = ver_cap() {
                                    rotate_disk_versions(&job.target, cap)?;
                                } else {
                                    fs::remove_file(&job.target)?;
                                }
                            }
                            let mut out = io::BufWriter::with_capacity(
                                256 * 1024,
                                create_new_file(&job.target)?,
                            );
                            if let Err(err) = archive.extract_to(&job.entry, &mut out) {
                                drop(out);
                                remove_partial(&job.target);
                                return Err(err);
                            }
                            out.flush()?;
                            drop(out);
                            apply_mode(&job.target, job.mode);
                            apply_entry_times(&job.target, job.times.0, job.times.1, job.times.2);
                            Ok(job.target.clone())
                        })();
                        let outcome = match result {
                            Ok(target) => NativeOutcome::File(target),
                            Err(err) => NativeOutcome::Failed(job.name.clone(), err),
                        };
                        done.lock().unwrap().push((job.index, outcome));
                    }
                });
            }
        });
        for (index, outcome) in done.into_inner().unwrap() {
            outcomes[index] = Some(outcome);
        }
        // Jobs no worker ran (every reopen failed) fail
        // explicitly instead of vanishing from stats; on
        // cancel they stay uncounted like the sequential loop.
        if !cancel_requested() {
            for job in &jobs {
                if outcomes[job.index].is_none() {
                    outcomes[job.index] = Some(NativeOutcome::Failed(
                        job.name.clone(),
                        bad("extraction worker could not open archive"),
                    ));
                }
            }
        }
    }
    // Replay in archive order: identical output/stats to the
    // sequential path regardless of completion order. Jobs
    // never started (cancel) stay uncounted, like the
    // sequential loop breaking on check_cancel.
    let seen_any = !outcomes.is_empty();
    for outcome in outcomes.into_iter().flatten() {
        match outcome {
            NativeOutcome::File(target) => {
                println!("{}", target.display());
                stats.ok += 1;
            }
            NativeOutcome::Dir => stats.ok += 1,
            NativeOutcome::Skipped(msg) => {
                if let Some(msg) = msg {
                    println!("{msg}");
                }
                stats.skipped += 1;
            }
            NativeOutcome::Duplicate(name) => {
                eprintln!(
                    "warning: duplicate/colliding entry skipped: {}",
                    sanitize_display(&name)
                );
                stats.skipped += 1;
            }
            NativeOutcome::Failed(name, err) => stats.fail(&name, &err),
        }
    }
    if cancel_requested() {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
    }
    if let Some(err) = header_err {
        stats.fail("archive header", &err);
    }
    if !seen_any && stats.failed == 0 {
        return Err(bad("no entries found (corrupt or empty RAR archive)"));
    }
    if let Err(e) = rar_check_complete(path) {
        stats.fail("archive", &e);
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn rar_extract_native_impl<A, F>(
    path: &Path,
    mut archive: A,
    reopen: &F,
    dest: &Path,
    keep_paths: bool,
    stats: &mut Stats,
    dir_modes: &mut Vec<(PathBuf, u32, i64, i64, i64)>,
    seen_targets: &mut HashSet<u64>,
) -> io::Result<()>
where
    A: NativeArchive,
    F: Fn() -> io::Result<A> + Sync,
{
    let (_link_targets, entry_times) = rar5_scan_metadata(path);
    // Parallel path: pre-scan headers once (no extraction
    // begun, so solid predecessors are not sink-decoded),
    // then decode non-solid entries across workers. Solid,
    // redirection and order-dependent shapes fall back to
    // the sequential loop below over the collected entries;
    // `-mt1` skips the pre-scan entirely. The collect is
    // capped: past the cap the sequential loop streams the
    // remainder from the archive after the collected prefix.
    const PRESCAN_CAP: usize = 1_000_000;
    let mut precollected: Option<(
        std::collections::VecDeque<A::Entry>,
        Option<io::Error>,
        bool, // stream the remainder after the prefix
    )> = None;
    if threads() > 1 {
        let mut entries: Vec<A::Entry> = Vec::new();
        let mut header_err: Option<io::Error> = None;
        let mut stream_rest = false;
        loop {
            check_cancel()?;
            match archive.next_entry() {
                Ok(Some(e)) => {
                    entries.push(e);
                    if entries.len() >= PRESCAN_CAP {
                        stream_rest = true;
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    header_err = Some(err);
                    break;
                }
            }
        }
        if !stream_rest
            && rar_extract_native_parallel(
                path,
                entries.clone(),
                header_err.as_ref().map(|e| {
                    io::Error::new(e.kind(), e.to_string())
                }),
                reopen,
                dest,
                keep_paths,
                &entry_times,
                stats,
                dir_modes,
                seen_targets,
            )?
        {
            return Ok(());
        }
        precollected = Some((entries.into(), header_err, stream_rest));
    }
    let mut seen_any = false;
    // Hard-link / file-copy redirections whose source
    // entry has not landed yet: (name, target, kind).
    let mut deferred_links: Vec<(String, String, u64)> = Vec::new();
    loop {
        check_cancel()?;
        let e = match &mut precollected {
            Some((queue, header_err, stream_rest)) => {
                if let Some(e) = queue.pop_front() {
                    e
                } else if *stream_rest {
                    match archive.next_entry() {
                        Ok(Some(e)) => e,
                        Ok(None) => break,
                        Err(err) => {
                            stats.fail("archive header", &err);
                            break;
                        }
                    }
                } else {
                    if let Some(err) = header_err.take() {
                        stats.fail("archive header", &err);
                    }
                    break;
                }
            }
            None => match archive.next_entry() {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(err) => {
                    stats.fail("archive header", &err);
                    break;
                }
            },
        };
        seen_any = true;
        let name = normalize_entry_name(&decode_raw_name(e.name_bytes()));
        let mode = rar_mode(e.attributes() as u32);
        let full_mode = rar_full_mode(e.attributes() as u32);
        // RAR5 redirection records materialise as links
        // or file copies; the entry carries no data of
        // its own. Kinds 1-3 symlink/junction, 4 hard
        // link, 5 file copy.
        if let Some((kind, link, _flags)) = e.redirection() {
            let result = (|| -> io::Result<Option<bool>> {
                // Validate the record shape through the
                // decoder first (kind/target checks).
                let mut sink = io::sink();
                archive.extract_to(&e, &mut sink)?;
                if (kind == 4 || kind == 5)
                    && !hard_link_source_ready(dest, &link, keep_paths)
                {
                    return Ok(None); // defer, unclaimed
                }
                let target = target_for(dest, &name, keep_paths, false)?;
                if !claim_target(seen_targets, &target, &name) {
                    return Ok(Some(false));
                }
                let done = match kind {
                    1..=3 => finish_link_extract(dest, &target, &link, &name)?,
                    4 => finish_hard_link_extract(dest, &target, &link, &name, keep_paths)?,
                    5 => finish_file_copy_extract(dest, &target, &link, &name, keep_paths)?,
                    _ => {
                        return Err(bad(&format!(
                            "unsupported redirection kind {kind} (bad archive)"
                        )))
                    }
                };
                Ok(Some(done))
            })();
            match result {
                Ok(Some(true)) => stats.ok += 1,
                Ok(Some(false)) => stats.skipped += 1,
                Ok(None) => deferred_links.push((name, link, kind)),
                Err(err) => stats.fail(&name, &err),
            }
            continue;
        }
        if full_mode & 0o170000 == 0o120000 {
            stats.fail(
                &name,
                &bad("symlink entry without redirection record (bad archive)"),
            );
            continue;
        }
        if e.is_dir() {
            match target_for(dest, &name, keep_paths, true)
                .and_then(|target| {
                    fs::create_dir_all(&target)?;
                    Ok(target)
                }) {
                Ok(target) => {
                    if target != dest {
                        let (m, c, a) =
                            merged_times(entry_times.get(&name).copied(), e.mtime());
                        dir_modes.push((target, mode, m, c, a));
                    }
                    stats.ok += 1;
                }
                Err(err) => stats.fail(&name, &err),
            }
            continue;
        }
        let result = (|| -> io::Result<bool> {
            let target = target_for(dest, &name, keep_paths, false)?;
            if !claim_target(seen_targets, &target, &name) {
                return Ok(false);
            }
            let (m, c, a) = merged_times(entry_times.get(&name).copied(), e.mtime());
            let Some(target) = resolve_target_mtime(&target, Some(m))? else {
                return Ok(false);
            };
            let mut out = io::BufWriter::with_capacity(256 * 1024, create_new_file(&target)?);
            if let Err(err) = archive.extract_to(&e, &mut out) {
                drop(out);
                remove_partial(&target);
                return Err(err);
            }
            out.flush()?;
            drop(out);
            apply_mode(&target, mode);
            apply_entry_times(&target, m, c, a);
            println!("{}", target.display());
            Ok(true)
        })();
        match result {
            Ok(true) => stats.ok += 1,
            Ok(false) => stats.skipped += 1,
            Err(err) => stats.fail(&name, &err),
        }
    }
    // Deferred hard links / file copies: a source that
    // never landed is a failure, never a silent skip.
    for (name, link, kind) in deferred_links {
        let result = (|| -> io::Result<bool> {
            let target = target_for(dest, &name, keep_paths, false)?;
            if !claim_target(seen_targets, &target, &name) {
                return Ok(false);
            }
            if !hard_link_source_ready(dest, &link, keep_paths) {
                return Err(bad(&format!(
                    "link source {link} was not extracted (bad archive)"
                )));
            }
            if kind == 4 {
                finish_hard_link_extract(dest, &target, &link, &name, keep_paths)
            } else {
                finish_file_copy_extract(dest, &target, &link, &name, keep_paths)
            }
        })();
        match result {
            Ok(true) => stats.ok += 1,
            Ok(false) => stats.skipped += 1,
            Err(err) => stats.fail(&name, &err),
        }
    }
    if !seen_any && stats.failed == 0 {
        return Err(bad("no entries found (corrupt or empty RAR archive)"));
    }
    if let Err(e) = rar_check_complete(path) {
        stats.fail("archive", &e);
    }
    Ok(())
}


/// Returns (display lines, file count). Directories are shown but not counted.
pub fn rar_list(path: &Path) -> io::Result<(Vec<String>, usize)> {
    rar_list_native(path)
}

fn rar_extract(
    path: &Path,
    dest: &Path,
    keep_paths: bool,
    stats: &mut Stats,
    dir_modes: &mut Vec<(PathBuf, u32, i64, i64, i64)>,
    seen_targets: &mut HashSet<u64>,
) -> io::Result<()> {
    rar_extract_native(path, dest, keep_paths, stats, dir_modes, seen_targets)
}

fn rar_test(path: &Path) -> io::Result<usize> {
    rar_test_native(path)
}

fn rar_mode(attr: u32) -> u32 {
    // Unix mode may be in the high 16 bits or the low bits depending on
    // the creating host; take whichever looks like a mode.
    let hi = (attr >> 16) & 0o7777;
    if hi != 0 { return hi; }
    attr & 0o7777
}

/// Full Unix mode including file-type bits (symlink detection).
fn rar_full_mode(attr: u32) -> u32 {
    let hi = attr >> 16;
    if hi & 0o170000 != 0 {
        return hi;
    }
    if attr & 0o170000 != 0 {
        return attr;
    }
    rar_mode(attr)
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
    let unpacked: u64 = entries.iter().fold(0u64, |a, e| a.saturating_add(e.size));
    println!("File: {}", path.display());
    println!("Size: {} bytes", meta.len());
    match format {
        Format::Legacy(kind) => println!("Format: {} (unpack only)", kind.label()),
        f => println!("Format: {f:?}"),
    }
    println!("Entries: {} ({files} files, {dirs} folders)", entries.len());
    println!("Unpacked size: {unpacked} bytes");
    if format == Format::Rar {
        let mut sig = [0u8; 8];
        let is_rar5 = File::open(path)
            .and_then(|mut f| f.read_exact(&mut sig))
            .is_ok_and(|()| &sig == b"Rar!\x1a\x07\x01\x00");
        println!("RAR version: {}", if is_rar5 { "5" } else { "4" });
    }
    if zip_is_locked(path) || rar_is_locked(path) {
        println!("Locked: yes");
    }
    let file_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let service = rar5_service::service_info(path);
    if let Some(pct) = service.rr_percent {
        println!("Recovery record: yes (native RAR5 RR, {pct}%)");
    } else if recovery_info_at(path, file_len).is_some()
        || sign_orig_len_at(path, file_len)
            .is_some_and(|n| recovery_info_at(path, n).is_some())
    {
        println!("Recovery record: yes (rr)");
    }
    if service.qo_present {
        println!("Quick-open information: yes (-qo)");
    }
    if service.blake_entries > 0 {
        println!("Checksum: BLAKE2sp (-htb, {} entr{})", service.blake_entries, if service.blake_entries == 1 { "y" } else { "ies" });
    }
    if !env::var("RUSTAR_C_OFF").is_ok_and(|v| v == "1") {
        match get_comment(path) {
            Ok(Some(text)) if !text.is_empty() => println!("Comment: {text}"),
            _ => {}
        }
    }
    // CLI info is a strict surface like list/test/extract: a 7z
    // header CRC mismatch is reported (entries already shown
    // above, warning already printed by list_entry_infos) as
    // Header corrupt rc13, never rc0. GUI entry recovery stays
    // in list_entry_infos/list_entries.
    if format == Format::SevenZ && check_7z_header(path)?.corrupt {
        return Err(bad("corrupt 7z archive (Header corrupt)"));
    }
    Ok(())
}

/// Dictionary size from -md<size> (RAR switch), default 32 MiB.
/// GUI/Add dialog export RUSTAR_DICTIONARY; CLI -md sets
/// RUSTAR_DICT. Both must be read or the GUI choice is dead
/// (audit 2026-12-27).
pub fn dictionary_size() -> u64 {
    env::var("RUSTAR_DICT")
        .or_else(|_| env::var("RUSTAR_DICTIONARY"))
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n| (64 * 1024..=64 * 1024 * 1024 * 1024).contains(&n))
        .unwrap_or_else(|| {
            let configured = load_settings().dictionary;
            if (64 * 1024..=64 * 1024 * 1024 * 1024).contains(&configured) {
                configured
            } else {
                32 * 1024 * 1024
            }
        })
}

pub struct BenchmarkResult {
    pub processed: u64,
    pub compressed: u64,
    pub secs: f64,
    pub threads: usize,
    pub dictionary: u64,
}

impl BenchmarkResult {
    pub fn kb_per_sec(&self) -> f64 {
        self.processed as f64 / self.secs.max(0.001) / 1024.0
    }
}

/// RustRAR-style benchmark: compress + decompress a deterministic
/// mixed corpus in memory across worker threads, verifying every
/// round-trip, until at least `target` bytes are processed.
/// Dictionary size (-md) sets the zstd window; level (-m) the effort.
pub fn run_benchmark(target: u64) -> io::Result<BenchmarkResult> {
    // 8 MiB corpus: repeated Persian/English text with xorshift
    // variation, so it compresses like real documents, not noise.
    let mut corpus = Vec::with_capacity(8 * 1024 * 1024);
    let seed_text = "سلام دنیا، این یک آزمون فشرده‌سازی است. The quick brown fox jumps over the lazy dog. 0123456789\n";
    let mut state: u32 = 0x9e37_79b9;
    while corpus.len() < 8 * 1024 * 1024 {
        corpus.extend_from_slice(seed_text.as_bytes());
        for _ in 0..64 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            corpus.extend_from_slice(&state.to_le_bytes());
        }
    }
    corpus.truncate(8 * 1024 * 1024);
    let corpus = std::sync::Arc::new(corpus);
    let workers = threads();
    let dict = dictionary_size();
    let window_log = (63 - dict.leading_zeros()).clamp(10, 30);
    let level = compression_level().clamp(1, 19) as i32;
    let per_worker = target.div_ceil(workers as u64).max(corpus.len() as u64);
    let start = std::time::Instant::now();
    let handles: Vec<_> = (0..workers)
        .map(|_| {
            let corpus = corpus.clone();
            std::thread::spawn(move || -> io::Result<(u64, u64)> {
                let (mut processed, mut compressed) = (0u64, 0u64);
                while processed < per_worker {
                    check_cancel()?;
                    let mut enc = zstd::bulk::Compressor::new(level)?;
                    enc.window_log(window_log)?;
                    let packed = enc.compress(&corpus)?;
                    let back = zstd::bulk::decompress(&packed, corpus.len())?;
                    if back != *corpus {
                        return Err(bad("benchmark round-trip verification failed"));
                    }
                    processed += corpus.len() as u64;
                    compressed += packed.len() as u64;
                }
                Ok((processed, compressed))
            })
        })
        .collect();
    let (mut processed, mut compressed) = (0u64, 0u64);
    for h in handles {
        let (p, c) = h.join().map_err(|_| bad("benchmark worker panicked"))??;
        processed += p;
        compressed += c;
    }
    Ok(BenchmarkResult {
        processed,
        compressed,
        secs: start.elapsed().as_secs_f64(),
        threads: workers,
        dictionary: dict,
    })
}

fn bench() -> io::Result<()> {
    println!("Benchmarking...");
    let r = run_benchmark(128 * 1024 * 1024)?;
    println!(
        "Dictionary: {} KiB, threads: {}",
        r.dictionary / 1024,
        r.threads
    );
    println!(
        "Processed: {} bytes -> {} bytes ({:.1}%) in {:.2}s",
        r.processed,
        r.compressed,
        r.compressed as f64 * 100.0 / r.processed as f64,
        r.secs
    );
    println!("Result: {:.0} KB/s", r.kb_per_sec());
    Ok(())
}

/// SFX options, stored as a script in the payload comment (ZIP
/// comment or RAR5 CMT service header), in the classic SFX script
/// form:
///   ;RustRAR SFX script
///   Title=<dialog title>
///   Text=<dialog text, \n for line breaks>  (or Text={...} block)
///   License=<license dialog title>{<license text>}
///   Path=<default extraction path>
///   Setup=<command run after extraction>
///   Silent=1
///   Overwrite=ask|overwrite|skip   (classic 0|1|2 also read)
///   TempMode[=<question>,<title>]
///   Shortcut=<D|P|T|S>,<src>,<dest folder>,<description>,<name>[,<icon>]
///   Icon=<icon file>
/// The stub (this executable run with no arguments) reads the
/// script from its own payload and honors it: on Windows a flat
/// themed dialog (license first, then destination), elsewhere a
/// console prompt. Silent= skips every prompt including the
/// license; TempMode extracts to a fresh temp folder, runs Setup
/// there and deletes the folder afterwards. Unknown script lines
/// are ignored on read and never written by us.
#[derive(Default, Clone, Debug, PartialEq)]
struct SfxShortcut {
    /// D=Desktop, P=Start Menu/Programs, T=Startup, S=Start Menu.
    dest_type: char,
    src: String,
    dest_folder: String,
    description: String,
    name: String,
    icon: String,
}

#[derive(Default, Clone, Debug, PartialEq)]
struct SfxOptions {
    title: Option<String>,
    text: Option<String>,
    license_title: Option<String>,
    license: Option<String>,
    path: Option<String>,
    setup: Option<String>,
    silent: bool,
    overwrite: Option<String>,
    temp_mode: bool,
    temp_question: Option<String>,
    temp_title: Option<String>,
    shortcuts: Vec<SfxShortcut>,
    icon: Option<String>,
}

/// Split one Shortcut= value: comma-separated, a field containing
/// a comma is double-quoted, a quote inside a quoted field is
/// doubled. Only dest type and source are required.
fn parse_sfx_shortcut(value: &str) -> Option<SfxShortcut> {
    let mut fields: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = value.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(c),
        }
    }
    fields.push(cur.trim().to_string());
    let dest_type = fields.first()?.chars().next()?.to_ascii_uppercase();
    if !matches!(dest_type, 'D' | 'P' | 'T' | 'S') {
        return None;
    }
    let src = fields.get(1).cloned().unwrap_or_default();
    if src.is_empty() {
        return None;
    }
    let get = |i: usize| fields.get(i).cloned().unwrap_or_default();
    Some(SfxShortcut {
        dest_type,
        src,
        dest_folder: get(2),
        description: get(3),
        name: get(4),
        icon: get(5),
    })
}

fn sfx_shortcut_line(s: &SfxShortcut) -> String {
    let q = |v: &str| {
        if v.contains([',', '"']) {
            format!("\"{}\"", v.replace('"', "\"\""))
        } else {
            v.to_string()
        }
    };
    let mut parts = vec![
        s.dest_type.to_string(),
        q(&s.src),
        q(&s.dest_folder),
        q(&s.description),
        q(&s.name),
    ];
    if !s.icon.is_empty() {
        parts.push(q(&s.icon));
    }
    format!("Shortcut={}", parts.join(","))
}

impl SfxOptions {
    fn any(&self) -> bool {
        self.title.is_some()
            || self.text.is_some()
            || self.license.is_some()
            || self.path.is_some()
            || self.setup.is_some()
            || self.silent
            || self.overwrite.is_some()
            || self.temp_mode
            || !self.shortcuts.is_empty()
            || self.icon.is_some()
    }
    fn from_env() -> SfxOptions {
        let get = |k: &str| env::var(k).ok().filter(|v| !v.is_empty());
        let shortcuts = get("RUSTAR_SFX_SHORTCUTS")
            .map(|v| {
                v.lines()
                    .filter_map(|l| parse_sfx_shortcut(l.trim()))
                    .collect()
            })
            .unwrap_or_default();
        SfxOptions {
            title: get("RUSTAR_SFX_TITLE"),
            text: get("RUSTAR_SFX_TEXT"),
            license_title: get("RUSTAR_SFX_LICENSE_TITLE"),
            license: get("RUSTAR_SFX_LICENSE"),
            path: get("RUSTAR_SFX_PATH"),
            setup: get("RUSTAR_SFX_SETUP"),
            silent: env::var("RUSTAR_SFX_SILENT").is_ok_and(|v| v == "1"),
            overwrite: get("RUSTAR_SFX_OVERWRITE"),
            temp_mode: env::var("RUSTAR_SFX_TEMPMODE").is_ok_and(|v| v == "1"),
            temp_question: get("RUSTAR_SFX_TEMP_QUESTION"),
            temp_title: get("RUSTAR_SFX_TEMP_TITLE"),
            shortcuts,
            icon: get("RUSTAR_SFX_ICON"),
        }
    }
    /// Env pairs carrying these options into create/convert, for
    /// the GUI paths (which clear every SFX var by default so a
    /// session value can never leak into an unrelated archive).
    fn env_pairs(&self) -> Vec<(&'static str, Option<String>)> {
        let shortcuts = if self.shortcuts.is_empty() {
            None
        } else {
            Some(
                self.shortcuts
                    .iter()
                    .map(|s| {
                        sfx_shortcut_line(s)
                            .strip_prefix("Shortcut=")
                            .unwrap_or_default()
                            .to_string()
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        };
        vec![
            ("RUSTAR_SFX_TITLE", self.title.clone()),
            ("RUSTAR_SFX_TEXT", self.text.clone()),
            ("RUSTAR_SFX_PATH", self.path.clone()),
            ("RUSTAR_SFX_SETUP", self.setup.clone()),
            (
                "RUSTAR_SFX_SILENT",
                if self.silent { Some("1".into()) } else { None },
            ),
            ("RUSTAR_SFX_OVERWRITE", self.overwrite.clone()),
            ("RUSTAR_SFX_LICENSE", self.license.clone()),
            ("RUSTAR_SFX_LICENSE_TITLE", self.license_title.clone()),
            ("RUSTAR_SFX_SHORTCUTS", shortcuts),
            ("RUSTAR_SFX_ICON", self.icon.clone()),
            (
                "RUSTAR_SFX_TEMPMODE",
                if self.temp_mode { Some("1".into()) } else { None },
            ),
            ("RUSTAR_SFX_TEMP_QUESTION", self.temp_question.clone()),
            ("RUSTAR_SFX_TEMP_TITLE", self.temp_title.clone()),
        ]
    }
    fn script_lines(&self) -> Vec<String> {
        let mut lines = vec![";RustRAR SFX script".to_string()];
        if let Some(v) = &self.title {
            lines.push(format!("Title={}", v.replace(['\n', '\r'], " ")));
        }
        if let Some(v) = &self.text {
            lines.push(format!("Text={}", v.replace('\r', "").replace('\n', "\\n")));
        }
        if let Some(v) = &self.license {
            // Classic brace block; a lone } line ends it, so the
            // license text itself must not contain one.
            let title = self
                .license_title
                .as_deref()
                .unwrap_or("License")
                .replace(['\n', '\r', '{', '}'], " ");
            lines.push(format!("License={title}{{"));
            for l in v.replace('\r', "").lines() {
                lines.push(if l.trim() == "}" { " }".to_string() } else { l.to_string() });
            }
            lines.push("}".to_string());
        }
        if let Some(v) = &self.path {
            lines.push(format!("Path={}", v.replace(['\n', '\r'], " ")));
        }
        if let Some(v) = &self.setup {
            lines.push(format!("Setup={}", v.replace(['\n', '\r'], " ")));
        }
        if self.silent {
            lines.push("Silent=1".to_string());
        }
        if let Some(v) = &self.overwrite {
            lines.push(format!("Overwrite={v}"));
        }
        if self.temp_mode {
            match (&self.temp_question, &self.temp_title) {
                (Some(q), Some(t)) => lines.push(format!(
                    "TempMode={},{}",
                    q.replace(['\n', '\r'], " "),
                    t.replace(['\n', '\r'], " ")
                )),
                (Some(q), None) => {
                    lines.push(format!("TempMode={}", q.replace(['\n', '\r'], " ")))
                }
                _ => lines.push("TempMode".to_string()),
            }
        }
        for s in &self.shortcuts {
            lines.push(sfx_shortcut_line(s));
        }
        if let Some(v) = &self.icon {
            lines.push(format!("Icon={}", v.replace(['\n', '\r'], " ")));
        }
        lines
    }
    fn parse(comment: &str) -> SfxOptions {
        let mut opts = SfxOptions::default();
        let mut lines = comment.lines().peekable();
        while let Some(raw) = lines.next() {
            let line = raw.trim();
            if line.eq_ignore_ascii_case("TempMode") {
                opts.temp_mode = true;
                continue;
            }
            let Some((key, value)) = line.split_once('=') else { continue };
            let key = key.trim();
            let value = value.trim().to_string();
            // Brace blocks: License=<title>{ ... } and Text={ ... },
            // the block may start on the same line and ends at a
            // lone } (or a trailing } on the last text line).
            if (key.eq_ignore_ascii_case("License") || key.eq_ignore_ascii_case("Text"))
                && value.contains('{')
            {
                let (head, rest) = value.split_once('{').unwrap();
                let mut body: Vec<String> = Vec::new();
                let mut rest = rest.trim().to_string();
                loop {
                    if let Some(stripped) = rest.strip_suffix('}') {
                        let stripped = stripped.trim_end();
                        if !stripped.is_empty() {
                            body.push(stripped.to_string());
                        }
                        break;
                    }
                    if !rest.is_empty() || !body.is_empty() {
                        body.push(rest.clone());
                    }
                    match lines.next() {
                        Some(next) => rest = next.trim_end().to_string(),
                        None => break,
                    }
                    if rest.trim() == "}" {
                        break;
                    }
                }
                let text = body.join("\n").trim().to_string();
                if key.eq_ignore_ascii_case("License") {
                    let head = head.trim();
                    if !head.is_empty() {
                        opts.license_title = Some(head.to_string());
                    }
                    opts.license = Some(text);
                } else {
                    opts.text = Some(text);
                }
                continue;
            }
            match key {
                _ if key.eq_ignore_ascii_case("Title") => opts.title = Some(value),
                _ if key.eq_ignore_ascii_case("Text") => {
                    opts.text = Some(value.replace("\\n", "\n"))
                }
                _ if key.eq_ignore_ascii_case("License") => {
                    opts.license = Some(value.replace("\\n", "\n"))
                }
                _ if key.eq_ignore_ascii_case("Path") => opts.path = Some(value),
                _ if key.eq_ignore_ascii_case("Setup") => opts.setup = Some(value),
                _ if key.eq_ignore_ascii_case("Silent") => {
                    // Classic: 1 hides dialog+progress, 2 hides the
                    // start dialog only. Both skip our prompts.
                    opts.silent = matches!(value.as_str(), "1" | "2")
                        || value.eq_ignore_ascii_case("true")
                }
                _ if key.eq_ignore_ascii_case("Overwrite") => {
                    // Classic numeric form: 0 ask, 1 overwrite, 2 skip.
                    let v = match value.to_lowercase().as_str() {
                        "0" => "ask".to_string(),
                        "1" => "overwrite".to_string(),
                        "2" => "skip".to_string(),
                        other => other.to_string(),
                    };
                    if matches!(v.as_str(), "ask" | "overwrite" | "skip") {
                        opts.overwrite = Some(v);
                    }
                }
                _ if key.eq_ignore_ascii_case("TempMode") => {
                    opts.temp_mode = true;
                    if !value.is_empty() {
                        // TempMode=<question>,<title>: the title is
                        // the short tail after the last comma.
                        match value.rsplit_once(',') {
                            Some((q, t)) if !q.trim().is_empty() && !t.trim().is_empty() => {
                                opts.temp_question = Some(q.trim().to_string());
                                opts.temp_title = Some(t.trim().to_string());
                            }
                            _ => opts.temp_question = Some(value),
                        }
                    }
                }
                _ if key.eq_ignore_ascii_case("Shortcut") => {
                    if let Some(s) = parse_sfx_shortcut(&value) {
                        opts.shortcuts.push(s);
                    }
                }
                _ if key.eq_ignore_ascii_case("Icon") => opts.icon = Some(value),
                _ => {}
            }
        }
        opts
    }
}

/// Drop any previous SFX script from a payload comment, keeping
/// the rest verbatim (brace-block bodies included in the drop).
fn strip_sfx_script(comment: &str) -> Vec<String> {
    const KEYS: [&str; 10] = [
        "Title=", "Text=", "License=", "Path=", "Setup=", "Silent=", "Overwrite=",
        "Shortcut=", "Icon=", "TempMode",
    ];
    let mut kept = Vec::new();
    let mut in_brace = false;
    for raw in comment.lines() {
        let l = raw.trim();
        if in_brace {
            if l == "}" || l.ends_with('}') {
                in_brace = false;
            }
            continue;
        }
        let is_script = l == ";RustRAR SFX script"
            || KEYS.iter().any(|k| {
                l.len() >= k.len() && l[..k.len()].eq_ignore_ascii_case(k)
            });
        if is_script {
            if (l.to_lowercase().starts_with("license=")
                || l.to_lowercase().starts_with("text="))
                && l.contains('{')
                && !l.trim_end().ends_with('}')
            {
                in_brace = true;
            }
            continue;
        }
        kept.push(raw.to_string());
    }
    kept
}

/// Merge the env SFX options into a payload's comment (ZIP or
/// RAR5), preserving any existing comment text and lock marker.
/// No options in env = comment untouched.
fn apply_sfx_options(payload: &Path) -> io::Result<()> {
    if let Ok(specs) = env::var("RUSTAR_SFX_SHORTCUTS") {
        for line in specs.lines().filter(|l| !l.trim().is_empty()) {
            if parse_sfx_shortcut(line.trim()).is_none() {
                return Err(bad(&format!(
                    "bad SFX shortcut spec {line:?} (want D|P|T|S,src[,folder,description,name,icon])"
                )));
            }
        }
    }
    let opts = SfxOptions::from_env();
    // RUSTAR_SFX_CLEAR: the GUI options dialog is authoritative,
    // so clearing every field strips a script already stored in
    // the payload instead of silently keeping it.
    let clear = env::var("RUSTAR_SFX_CLEAR").is_ok_and(|v| v == "1");
    if !opts.any() && !clear {
        return Ok(());
    }
    match detect(payload)? {
        Format::Zip => {
            let current = {
                let z = open_zip(payload)?;
                String::from_utf8_lossy(z.comment()).into_owned()
            };
            let mut lines = strip_sfx_script(&current);
            if opts.any() {
                lines.extend(opts.script_lines());
            }
            set_zip_comment(payload, &lines.join("\n"))
        }
        Format::Rar => {
            // RAR4 has no CMT service header we can write: the
            // payload converts without a script, said out loud
            // instead of failing the whole conversion.
            let mut sig = [0u8; 7];
            if File::open(payload)
                .and_then(|mut f| f.read_exact(&mut sig))
                .is_ok()
                && &sig == b"Rar!\x1a\x07\x00"
            {
                eprintln!(
                    "warning: SFX script options cannot be stored in a RAR4 payload; \
                     converting without them"
                );
                return Ok(());
            }
            let current = rar_get_comment(payload)?.unwrap_or_default();
            let mut lines = strip_sfx_script(&current);
            if opts.any() {
                lines.extend(opts.script_lines());
            }
            rar_set_comment(payload, &lines.join("\n"))
        }
        f => Err(bad(&format!(
            "SFX script options are only supported for ZIP and RAR payloads, not {f:?}"
        ))),
    }
}

/// Expand %VAR% environment references in SFX script values
/// (classic behavior: Path=%temp%\myapp). Unknown names stay
/// literal so a typo is visible instead of silently empty.
fn expand_sfx_vars(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match env::var(name) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Console yes/no prompt (non-Windows fallback). EOF or anything
/// but y/yes is a no: a license/question must never auto-accept
/// because stdin was closed.
fn sfx_console_confirm(question: &str) -> bool {
    flush_stdout();
    print!("{question} [y/N] ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
        return false;
    }
    matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

/// Create one Shortcut= after extraction. Windows makes a real
/// .lnk (IShellLink); elsewhere a symlink in the matching user
/// folder (Desktop / applications / autostart) is the honest
/// equivalent. Failures warn, they do not fail the extraction.
fn create_sfx_shortcut(s: &SfxShortcut, dest: &Path, default_icon: Option<&Path>) {
    let src = dest.join(expand_sfx_vars(&s.src).replace('\\', "/"));
    if !src.exists() {
        eprintln!("warning: SFX shortcut source {} not found, skipped", src.display());
        return;
    }
    let icon_rel = if s.icon.is_empty() {
        default_icon.map(|p| p.to_path_buf())
    } else {
        let p = dest.join(expand_sfx_vars(&s.icon).replace('\\', "/"));
        if p.is_file() { Some(p) } else { None }
    };
    #[cfg(windows)]
    {
        match win32::create_sfx_shortcut(s, &src, icon_rel.as_deref()) {
            Ok(p) => println!("shortcut {}", p.display()),
            Err(e) => eprintln!("warning: SFX shortcut {} failed: {e}", s.src),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = icon_rel;
        let home = env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        let base = match s.dest_type {
            'D' => home.join("Desktop"),
            'T' => home.join(".config/autostart"),
            _ => home.join(".local/share/applications"),
        };
        let folder = if s.dest_folder.is_empty() {
            base
        } else {
            base.join(expand_sfx_vars(&s.dest_folder).replace('\\', "/"))
        };
        let name = if s.name.is_empty() {
            src.file_name().unwrap_or_default().to_string_lossy().into_owned()
        } else {
            s.name.clone()
        };
        let link = folder.join(&name);
        let result = fs::create_dir_all(&folder).and_then(|()| {
            #[cfg(unix)]
            {
                if link.symlink_metadata().is_ok() {
                    fs::remove_file(&link)?;
                }
                std::os::unix::fs::symlink(&src, &link)
            }
            #[cfg(not(unix))]
            {
                Err(bad("SFX shortcuts are not supported on this platform"))
            }
        });
        match result {
            Ok(()) => println!("shortcut {}", link.display()),
            Err(e) => eprintln!("warning: SFX shortcut {} failed: {e}", s.src),
        }
    }
}

/// Run this executable as an SFX stub: read the script from the
/// payload comment (ZIP or RAR), show the license/dialog (GUI on
/// Windows, console elsewhere; Silent= skips all prompts),
/// extract to Path= (or cwd, or a temp folder in TempMode),
/// create Shortcut= links, then run Setup= in the destination.
fn run_sfx_stub(exe: &Path) -> io::Result<()> {
    let comment = match detect(exe) {
        Ok(Format::Rar) => rar_get_comment(exe).ok().flatten().unwrap_or_default(),
        _ => parse_zip_eocd(exe)
            .map(|e| decode_raw_name(&e.comment))
            .unwrap_or_default(),
    };
    let opts = SfxOptions::parse(&comment);
    let default_dest = match &opts.path {
        Some(p) => {
            let p = PathBuf::from(expand_sfx_vars(p));
            if p.is_absolute() {
                p
            } else {
                env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(p)
            }
        }
        None => env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    // Prompt phase. Returns the chosen destination.
    let dest = if opts.silent {
        if opts.temp_mode {
            sfx_temp_dir()?
        } else {
            default_dest
        }
    } else {
        #[cfg(windows)]
        {
            match win32::sfx_stub_dialog(&opts, &default_dest) {
                Some(d) => d,
                None => return Err(bad("cancelled")),
            }
        }
        #[cfg(not(windows))]
        {
            if let Some(title) = &opts.title {
                println!("{title}");
            }
            if let Some(text) = &opts.text {
                println!("{text}");
            }
            if let Some(license) = &opts.license {
                println!(
                    "{}\n{license}",
                    opts.license_title.as_deref().unwrap_or("License")
                );
                if !sfx_console_confirm("Accept the license and continue?") {
                    return Err(bad("cancelled"));
                }
            }
            if opts.temp_mode {
                let q = opts
                    .temp_question
                    .as_deref()
                    .unwrap_or("Extract to a temporary folder and run setup?");
                if !sfx_console_confirm(q) {
                    return Err(bad("cancelled"));
                }
                sfx_temp_dir()?
            } else {
                default_dest
            }
        }
    };
    // Overwrite mode maps onto the extraction overwrite switch;
    // "ask" keeps the default (existing files are skipped with a
    // warning by resolve_target, never silently replaced).
    match opts.overwrite.as_deref() {
        Some("overwrite") => {
            env::set_var("RUSTAR_FORCE", "1");
            env::set_var("RUSTAR_OVERWRITE", "overwrite");
        }
        Some("skip") => env::set_var("RUSTAR_OVERWRITE", "skip"),
        _ => {}
    }
    let result = (|| -> io::Result<()> {
        extract(exe, dest.clone(), true)?;
        let default_icon = opts.icon.as_ref().and_then(|i| {
            let p = dest.join(expand_sfx_vars(i).replace('\\', "/"));
            if p.is_file() { Some(p) } else { None }
        });
        for s in &opts.shortcuts {
            create_sfx_shortcut(s, &dest, default_icon.as_deref());
        }
        if let Some(setup) = &opts.setup {
            let setup = expand_sfx_vars(setup);
            if !opts.silent {
                println!("Running setup: {setup}");
            }
            let mut parts = setup.split_whitespace();
            let program = parts.next().unwrap_or_default();
            if program.is_empty() {
                return Err(bad("SFX Setup command is empty"));
            }
            // A relative program name resolves inside the destination
            // first (the classic Setup=app.exe form).
            let in_dest = dest.join(program);
            let program_path = if in_dest.is_file() { in_dest } else { PathBuf::from(program) };
            let status = std::process::Command::new(&program_path)
                .args(parts)
                .current_dir(&dest)
                .status()
                .map_err(|e| bad(&format!("SFX Setup {setup}: {e}")))?;
            if !status.success() {
                return Err(bad(&format!("SFX Setup {setup} exited with {status}")));
            }
        }
        Ok(())
    })();
    if opts.temp_mode {
        // Classic TempMode: the temp folder is deleted once Setup
        // has run (or extraction failed), never left behind.
        let _ = fs::remove_dir_all(&dest);
    } else if result.is_ok() && !opts.silent {
        println!("Extracted to {}", dest.display());
    }
    result
}

/// Fresh unique temp folder for TempMode extraction.
fn sfx_temp_dir() -> io::Result<PathBuf> {
    for _ in 0..100 {
        let dir = env::temp_dir().join(format!("rustrar-sfx-{}", unique_suffix()));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(bad("cannot create a temporary folder for SFX TempMode"))
}

/// The stub executable to prepend. With Icon= / --sfx-icon= on
/// Windows the icon resource of a temp copy is replaced BEFORE
/// the payload is appended (a resource update rewrites the PE
/// and would drop an already-appended payload). Elsewhere the
/// icon is recorded in the script and used for shortcuts; the
/// stub keeps its own icon and that is said out loud.
/// Returns (stub path, temp copy to delete afterwards).
fn sfx_stub_source() -> io::Result<(PathBuf, Option<PathBuf>)> {
    let exe = env::current_exe()?;
    let Some(icon) = SfxOptions::from_env().icon else {
        return Ok((exe, None));
    };
    let icon_path = PathBuf::from(&icon);
    if !icon_path.is_file() {
        return Err(bad(&format!("SFX icon {} not found", icon_path.display())));
    }
    #[cfg(windows)]
    {
        let (tmp, tmp_file) = unique_temp_file("rustrar-sfx-stub", ".exe")?;
        drop(tmp_file);
        let result = fs::copy(&exe, &tmp)
            .map_err(io::Error::from)
            .and_then(|_| win32::replace_exe_icon(&tmp, &icon_path));
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok((tmp.clone(), Some(tmp)))
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "note: SFX Icon={icon} is stored in the script (shortcut icon); \
             replacing the stub icon needs Windows"
        );
        Ok((exe, None))
    }
}

/// Verify an assembled SFX file's payload parses (ZIP central
/// directory, or RAR block walk from the payload offset).
fn verify_sfx_payload(path: &Path, format: Format) -> bool {
    match format {
        Format::Zip => zip_cd_records(path).is_ok(),
        Format::Rar => {
            rar_offset(path).is_some_and(|o| o > 0) && rar_check_complete(path).is_ok()
        }
        _ => false,
    }
}

/// Create a self-extracting archive: copy of this executable +
/// appended ZIP payload (RAR payload with --sfx-format=rar or
/// -afrar). `rustrar l/x` on the result works via payload
/// scanning; running it with no arguments extracts it.
fn sfx(out: &Path, inputs: &[String]) -> io::Result<()> {
    if inputs.is_empty() { return Err(bad("sfx needs files to pack")); }
    check_create_target(out)?;
    let exe = env::current_exe()?;
    if fs::canonicalize(out).ok().is_some()
        && fs::canonicalize(out).ok() == fs::canonicalize(&exe).ok()
    {
        return Err(bad("refusing to overwrite the running executable"));
    }
    let rar_payload = sfx_rar_payload();
    let format = if rar_payload { Format::Rar } else { Format::Zip };
    let entries = collect_entries(out, inputs)?;
    let (tmp, tmp_file) =
        unique_temp_file("rustrar-sfx-payload", if rar_payload { ".rar" } else { ".zip" })?;
    drop(tmp_file);
    let payload_result = if rar_payload {
        create_rar5(&tmp, &entries)
    } else {
        create_zip_entries(&tmp, &entries)
    }
    .and_then(|()| apply_sfx_options(&tmp));
    restore_tsp_sources();
    if let Err(e) = payload_result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let (stub, stub_tmp) = match sfx_stub_source() {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    let (out_tmp, out_file) = sibling_temp_file(out)?;
    let result = (|| -> io::Result<()> {
        let mut f = io::BufWriter::new(out_file);
        copy_cancel(&mut File::open(&stub)?, &mut f)?;
        copy_cancel(&mut File::open(&tmp)?, &mut f)?;
        f.flush()
    })();
    let _ = fs::remove_file(&tmp);
    if let Some(t) = &stub_tmp {
        let _ = fs::remove_file(t);
    }
    if let Err(e) = result {
        let _ = fs::remove_file(&out_tmp);
        return Err(e);
    }
    if !verify_sfx_payload(&out_tmp, format) {
        let _ = fs::remove_file(&out_tmp);
        return Err(bad("SFX creation failed verification"));
    }
    fs::rename(&out_tmp, out)?;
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
    // Any existing part (including stale higher parts) blocks
    // without force; with force the whole old set is removed after
    // the new set is written, so no stale tail survives.
    let parent = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let base_name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let mut existing_parts: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(if parent.as_os_str().is_empty() { Path::new(".") } else { &parent }) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(rest) = n.strip_prefix(&format!("{base_name}.part")) {
                if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                    existing_parts.push(e.path());
                }
            }
        }
    }
    if !existing_parts.is_empty() && !force() {
        return Err(bad(&format!(
            "split parts already exist ({}); use --force to overwrite the whole set",
            existing_parts[0].display()
        )));
    }
    let mut input = File::open(path)?;
    let mut part = 1u32;
    let mut written_parts: Vec<PathBuf> = Vec::new();
    let mut buf = vec![0u8; (size.min(1024 * 1024)) as usize];
    loop {
        let name = format!("{}.part{part:03}", path.display());
        // create_new via prepare: unlink symlink, never follow it.
        let mut out = prepare_output_file(Path::new(&name))?;
        written_parts.push(PathBuf::from(&name));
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
    // Remove stale parts from a previous larger split.
    for old in &existing_parts {
        if !written_parts.contains(old) {
            let _ = fs::remove_file(old);
        }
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
    // Gap detection by directory scan (any later part, however far).
    {
        let base_path = Path::new(&base);
        let parent = base_path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let base_name = base_path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if let Ok(rd) = fs::read_dir(if parent.as_os_str().is_empty() { Path::new(".") } else { &parent }) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(rest) = n.strip_prefix(&format!("{base_name}.part")) {
                    if let Ok(num) = rest.parse::<u32>() {
                        if num >= part {
                            return Err(bad(&format!(
                                "missing part {part} ({base}.part{part:0width$})"
                            )));
                        }
                    }
                }
            }
        }
    }
    // Join reconstructs the base file from its parts; an existing
    // base (usually the original the parts were split from) is
    // replaced by default. Everything is validated above and the
    // result is built in a sibling temp first, so a failed join
    // never truncates the existing file.
    let (tmp, tmp_file) = sibling_temp_file(Path::new(&base))?;
    let result = (|| -> io::Result<()> {
        let mut out = tmp_file;
        for p in &parts {
            copy_cancel(&mut File::open(p)?, &mut out)?;
            println!("{}", p.display());
        }
        out.flush()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    replace_file(&tmp, Path::new(&base))?;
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

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    let table = crc32_table();
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// Copy the first `len` bytes of `path` to `out`, streaming.
fn copy_file_prefix(path: &Path, len: u64, out: &mut dyn Write) -> io::Result<u64> {
    let mut f = File::open(path)?;
    copy_cancel(&mut Read::by_ref(&mut f).take(len), out)
}

/// Add a recovery record. Plain-header single-volume RAR5 gets
/// the native RR service block (Reed-Solomon, locator, main flag)
/// that other RAR tools repair from. ZIP keeps the XOR-parity
/// trailer after the EOCD; RAR4, header-encrypted and volume
/// RAR keep that trailer too, labeled as such, because the
/// native block needs plain headers in one volume. An existing
/// outermost trailer record is replaced; a signature trailer is
/// kept and covered by new ZIP parity, so sign+protect stack in
/// either order there (native RAR RR refuses to silently
/// invalidate a signature). Fully streamed.
pub fn protect(path: &Path, percent: u32) -> io::Result<()> {
    if !(1..=1000).contains(&percent) {
        return Err(bad("percent must be 1-1000"));
    }
    let format = detect(path)?;
    if format != Format::Zip && format != Format::Rar {
        return Err(bad("protect (rr) only supports ZIP and RAR archives"));
    }
    ensure_unlocked(path)?;
    if format == Format::Rar {
        let info = rar5_service::service_info(path);
        if info.is_rar5 && !info.header_encrypted && !info.volume {
            let file_len = fs::metadata(path)?.len();
            if sign_orig_len_at(path, file_len).is_some() {
                return Err(bad(
                    "archive carries a signature trailer; adding a native recovery record would invalidate it (remove the signature first)",
                ));
            }
            // Drop a legacy RustRAR trailer record first so the
            // native block replaces it instead of stacking.
            if let Some(trailer) = recovery_info_at(path, file_len) {
                eprintln!("warning: existing recovery record replaced");
                let (tmp, tmp_file) = sibling_temp_file(path)?;
                let result = (|| -> io::Result<()> {
                    let mut out = io::BufWriter::new(tmp_file);
                    copy_file_prefix(path, trailer.orig_len, &mut out)?;
                    out.flush()
                })();
                if let Err(e) = result {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
                fs::rename(&tmp, path)?;
            }
            let outcome = rar5_service::rebuild(
                path,
                &rar5_service::ServicePlan {
                    qo: None,
                    rr: Some(Some(percent)),
                    comment: None,
                    lock: None,
                },
            )?;
            println!(
                "recovery record added to {}: {percent}% (native RAR5 RR, {} bytes protecting {} bytes)",
                path.display(),
                outcome.rr_data_len,
                outcome.protected_len
            );
            return Ok(());
        }
        eprintln!(
            "warning: {} is not plain-header single-volume RAR5; using the RustRAR parity trailer instead of a native RR block",
            path.display()
        );
    }
    let file_len = fs::metadata(path)?.len();
    // Replace only an outermost recovery record. A signature (with
    // or without recovery under it) stays: parity covers it, and
    // verify strips this recovery layer to find the signature.
    let n = recovery_info_at(path, file_len).map_or(file_len, |i| i.orig_len);
    if n < file_len {
        eprintln!("warning: existing recovery record replaced");
    }
    if format == Format::Zip && zip_offset(path).is_none() {
        return Err(bad("not a readable ZIP archive (no end of central directory)"));
    }
    if n == 0 {
        return Err(bad("cannot protect an empty archive"));
    }
    let block_size: usize = if n <= 64 * 1024 { 512 } else if n <= 16 * 1024 * 1024 { 4096 } else { 16384 };
    let num_blocks = (n as usize).div_ceil(block_size);
    let num_parity = ((num_blocks as u64 * percent as u64).div_ceil(100) as usize).max(1);
    // Parity in a temp file (random-access XOR), CRCs streamed.
    let (parity_path, parity_tmp) = sibling_temp_file(path)?;
    drop(parity_tmp);
    // Parity needs random-access read+write (create_new is write-only).
    let mut parity_file = OpenOptions::new().read(true).write(true).open(&parity_path)?;
    let result = (|| -> io::Result<u64> {
        parity_file.set_len((num_parity * block_size) as u64)?;
        let mut block_crcs: Vec<u8> = Vec::with_capacity(num_blocks * 4);
        let mut src = File::open(path)?;
        let mut remaining = n;
        let mut i = 0usize;
        while remaining > 0 {
            check_cancel()?;
            let want = (block_size as u64).min(remaining) as usize;
            let mut padded = vec![0u8; block_size];
            src.read_exact(&mut padded[..want])?;
            remaining -= want as u64;
            block_crcs.extend_from_slice(&crc32(&padded).to_le_bytes());
            let p_off = ((i % num_parity) * block_size) as u64;
            let mut parity_block = vec![0u8; block_size];
            parity_file.seek(SeekFrom::Start(p_off))?;
            parity_file.read_exact(&mut parity_block)?;
            for (dst, s) in parity_block.iter_mut().zip(&padded) {
                *dst ^= s;
            }
            parity_file.seek(SeekFrom::Start(p_off))?;
            parity_file.write_all(&parity_block)?;
            i += 1;
        }
        // Trailer CRC over parity + block CRCs, streamed.
        let mut crc_state = 0xFFFF_FFFFu32;
        parity_file.seek(SeekFrom::Start(0))?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let read = parity_file.read(&mut buf)?;
            if read == 0 {
                break;
            }
            crc_state = crc32_update(crc_state, &buf[..read]);
        }
        crc_state = crc32_update(crc_state, &block_crcs);
        let trailer_crc = crc_state ^ 0xFFFF_FFFF;
        let mut footer = [0u8; RECOVERY_FOOTER];
        footer[..16].copy_from_slice(RECOVERY_MAGIC);
        footer[16..20].copy_from_slice(&1u32.to_le_bytes());
        footer[20..24].copy_from_slice(&percent.to_le_bytes());
        footer[24..32].copy_from_slice(&n.to_le_bytes());
        footer[32..36].copy_from_slice(&(block_size as u32).to_le_bytes());
        footer[36..40].copy_from_slice(&(num_blocks as u32).to_le_bytes());
        footer[40..44].copy_from_slice(&(num_parity as u32).to_le_bytes());
        footer[44..48].copy_from_slice(&trailer_crc.to_le_bytes());
        // Atomic rewrite: original prefix + parity + CRCs + footer.
        let (tmp, tmp_file) = sibling_temp_file(path)?;
        let write_result = (|| -> io::Result<()> {
            let mut out = io::BufWriter::new(tmp_file);
            copy_file_prefix(path, n, &mut out)?;
            parity_file.seek(SeekFrom::Start(0))?;
            copy_cancel(&mut parity_file, &mut out)?;
            out.write_all(&block_crcs)?;
            out.write_all(&footer)?;
            out.flush()
        })();
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        fs::rename(&tmp, path)?;
        Ok((num_parity * block_size + block_crcs.len() + RECOVERY_FOOTER) as u64)
    })();
    let _ = fs::remove_file(&parity_path);
    let overhead = result?;
    println!(
        "recovery record added to {}: {percent}% parity, {num_parity} parity blocks of {block_size} bytes, {overhead} bytes overhead",
        path.display()
    );
    Ok(())
}

/// If the file carries a recovery record, verify block CRCs and rebuild
/// corrupted blocks from parity. Returns the reconstructed original ZIP
/// bytes when every bad block was recoverable (or none were bad).
/// Read exactly `buf.len()` bytes at `pos` (seek + read_exact).
fn read_exact_at(file: &mut File, pos: u64, buf: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(pos))?;
    file.read_exact(buf)
}

/// Recovery-record footer at the end of the first `len` bytes, if any.
/// Sanity caps are generous (streaming makes RAM a non-issue) but keep
/// a forged footer from claiming absurd block geometry.
fn recovery_info_at(path: &Path, len: u64) -> Option<RecoveryInfo> {
    if len < RECOVERY_FOOTER as u64 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut footer = [0u8; RECOVERY_FOOTER];
    read_exact_at(&mut f, len - RECOVERY_FOOTER as u64, &mut footer).ok()?;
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
    if info.percent == 0
        || info.percent > 1000
        || info.block_size == 0
        || info.block_size > 16 * 1024 * 1024
        || info.num_blocks == 0
        || info.num_parity == 0
        || info.num_parity as u64 > info.num_blocks as u64 * 10
        || info.orig_len == 0
        || info.orig_len.checked_add(info.trailer_len()) != Some(len)
        || info.num_blocks as u64 != info.orig_len.div_ceil(info.block_size as u64)
    {
        return None;
    }
    Some(info)
}

/// Original length if a signature trailer ends at `len`, else None.
fn sign_orig_len_at(path: &Path, len: u64) -> Option<u64> {
    if len < SIGN_FOOTER as u64 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut footer = [0u8; SIGN_FOOTER];
    read_exact_at(&mut f, len - SIGN_FOOTER as u64, &mut footer).ok()?;
    if &footer[..16] != SIGN_MAGIC {
        return None;
    }
    let orig_len = u64::from_le_bytes(footer[16..24].try_into().ok()?);
    if orig_len == 0 || orig_len + SIGN_FOOTER as u64 != len {
        return None;
    }
    Some(orig_len)
}

/// If the first `effective_len` bytes of `src` carry a recovery
/// record, verify block CRCs and rebuild corrupted blocks from
/// parity, streaming throughout (seek/chunked reads, one block in
/// RAM at a time). On success returns (temp file beside `out_anchor`
/// holding the reconstructed original, bad block count); the caller
/// renames it into place. Ok(None) = no usable parity (absent,
/// damaged, or damage beyond one block per parity group).
fn recovery_reconstruct_stream(
    src: &Path,
    effective_len: u64,
    out_anchor: &Path,
) -> io::Result<Option<(PathBuf, usize)>> {
    let Some(info) = recovery_info_at(src, effective_len) else {
        return Ok(None);
    };
    let orig = info.orig_len;
    let b = info.block_size as usize;
    let k = info.num_blocks as usize;
    let p_count = info.num_parity as usize;
    let parity_off = orig;
    let crc_off = orig + info.num_parity as u64 * info.block_size as u64;
    let mut file = File::open(src)?;
    // Trailer CRC over parity + block-CRC region, streamed.
    {
        let mut crc_state = 0xFFFF_FFFFu32;
        let mut pos = parity_off;
        let end = effective_len - RECOVERY_FOOTER as u64;
        let mut buf = vec![0u8; 256 * 1024];
        while pos < end {
            check_cancel()?;
            let want = ((end - pos).min(buf.len() as u64)) as usize;
            read_exact_at(&mut file, pos, &mut buf[..want])?;
            crc_state = crc32_update(crc_state, &buf[..want]);
            pos += want as u64;
        }
        if crc_state ^ 0xFFFF_FFFF != info.trailer_crc {
            return Ok(None); // parity itself is damaged
        }
    }
    let stored_crc = |file: &mut File, i: usize| -> io::Result<u32> {
        let mut raw = [0u8; 4];
        read_exact_at(file, crc_off + i as u64 * 4, &mut raw)?;
        Ok(u32::from_le_bytes(raw))
    };
    // Read block i zero-padded to block_size into `block`.
    fn read_block(
        file: &mut File,
        orig: u64,
        b: usize,
        i: usize,
        block: &mut [u8],
    ) -> io::Result<()> {
        block.fill(0);
        let start = i as u64 * b as u64;
        if start < orig {
            let want = ((orig - start).min(b as u64)) as usize;
            read_exact_at(file, start, &mut block[..want])?;
        }
        Ok(())
    }
    let mut block = vec![0u8; b];
    let mut bad: Vec<usize> = Vec::new();
    for i in 0..k {
        check_cancel()?;
        read_block(&mut file, orig, b, i, &mut block)?;
        if crc32(&block) != stored_crc(&mut file, i)? {
            bad.push(i);
            if bad.len() > p_count {
                return Ok(None); // pigeonhole: some group has 2+ bad
            }
        }
    }
    // One bad block per parity group is recoverable; more is not.
    let mut groups = HashSet::new();
    if bad.iter().any(|i| !groups.insert(i % p_count)) {
        return Ok(None);
    }
    // Write the original prefix to a sibling temp, then patch bad
    // blocks in place by seeking. Any failure removes the temp.
    let (tmp, tmp_file) = sibling_temp_file(out_anchor)?;
    let result = (|| -> io::Result<Option<usize>> {
        let mut out = io::BufWriter::new(tmp_file);
        copy_file_prefix(src, orig, &mut out)?;
        out.flush()?;
        let mut out = out.into_inner().map_err(|e| e.into_error())?;
        let mut messages = Vec::new();
        let mut other = vec![0u8; b];
        for &i in &bad {
            check_cancel()?;
            read_exact_at(
                &mut file,
                parity_off + (i % p_count) as u64 * b as u64,
                &mut block,
            )?;
            let mut j = i % p_count;
            while j < k {
                if j != i {
                    read_block(&mut file, orig, b, j, &mut other)?;
                    for (dst, s) in block.iter_mut().zip(&other) {
                        *dst ^= s;
                    }
                }
                j += p_count;
            }
            if crc32(&block) != stored_crc(&mut file, i)? {
                return Ok(None);
            }
            let start = i as u64 * b as u64;
            let end = (start + b as u64).min(orig);
            out.seek(SeekFrom::Start(start))?;
            out.write_all(&block[..(end - start) as usize])?;
            messages.push(format!(
                "recovery record: rebuilt corrupted block {i} (bytes {start}..{end})"
            ));
        }
        out.flush()?;
        for m in messages {
            println!("{m}");
        }
        Ok(Some(bad.len()))
    })();
    match result {
        Ok(Some(n)) => Ok(Some((tmp, n))),
        Ok(None) => {
            let _ = fs::remove_file(&tmp);
            Ok(None)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

// ---- SHA-256 (hand-written, FIPS 180-4) ----

fn sha256_hex(data: &[u8]) -> String {
    sha256_bytes(data).iter().map(|v| format!("{v:02x}")).collect()
}

/// Incremental SHA-256 so hashing/signing never loads whole entries
/// or archives into RAM.
struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}
impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total: 0,
        }
    }
    fn compress(&mut self, chunk: &[u8]) {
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
            (self.h[0], self.h[1], self.h[2], self.h[3], self.h[4], self.h[5], self.h[6], self.h[7]);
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
        for (hi, v) in self.h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let want = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + want].copy_from_slice(&data[..want]);
            self.buf_len += want;
            data = &data[want..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append length without counting it in total.
        let len_bytes = bit_len.to_be_bytes();
        self.buf[56..64].copy_from_slice(&len_bytes);
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, v) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }
}
impl Write for Sha256 {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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
    let mut emit = |name: &str, digest: [u8; 32]| {
        let hex: String = digest.iter().map(|v| format!("{v:02x}")).collect();
        let line = format!("{hex}  {name}");
        println!("{line}");
        lines.push(line);
    };
    match detect(path)? {
        Format::Zip => {
            // Every CD record, duplicates included, streamed.
            for rec in zip_cd_records(path)? {
                if rec.is_dir {
                    continue;
                }
                let mut hasher = Sha256::new();
                if rec.flags & 0x01 != 0 || rec.method == 99 {
                    copy_entry_to_writer(path, &rec.name, &mut hasher)?;
                } else {
                    copy_zip_raw_entry(path, &rec, &mut hasher)?;
                }
                emit(&rec.name, hasher.finalize());
            }
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            for e in ar.entries()? {
                let mut e = e?;
                if e.header().entry_type().is_dir() {
                    continue;
                }
                let name = decode_raw_name(&e.path_bytes());
                let mut hasher = Sha256::new();
                copy_cancel(&mut e, &mut hasher)?;
                emit(&name, hasher.finalize());
            }
        }
        Format::Rar => {
            rar_hash_native(path, &mut emit)?;
        }
        Format::SevenZ => {
            validate_7z_header(path)?;
            let mut reader = sevenz_open(path)?;
            let mut collected: Vec<(String, [u8; 32])> = Vec::new();
            reader
                .for_each_entries(|entry, r| {
                    let mut hasher = Sha256::new();
                    copy_cancel(r, &mut hasher)?;
                    if !entry.is_directory() && !is_sevenz_pad(entry.name()) {
                        collected.push((entry.name().to_string(), hasher.finalize()));
                    }
                    Ok(true)
                })
                .map_err(io::Error::other)?;
            for (name, digest) in &collected {
                emit(name, *digest);
            }
        }
        Format::Legacy(kind) => {
            for (index, e) in legacy::list(path, kind)?.iter().enumerate() {
                if e.is_dir {
                    continue;
                }
                let mut hasher = Sha256::new();
                legacy::copy_entry(path, kind, index, &mut hasher)?;
                emit(&e.name, hasher.finalize());
            }
        }
        _ => return Err(bad("hash supports zip, tar, rar, 7z and legacy archives")),
    }
    if lines.is_empty() {
        return Err(bad("no entries to hash"));
    }
    println!("{}  (combined, {} entries)", sha256_hex(lines.join("\n").as_bytes()), lines.len());
    Ok(())
}

/// Find a 4-byte signature in `file[from..limit]`, chunked with a
/// 3-byte overlap so signatures straddling chunks are found.
fn find_signature(
    file: &mut File,
    from: u64,
    limit: u64,
    sig: &[u8; 4],
) -> io::Result<Option<u64>> {
    let mut pos = from;
    let mut buf = vec![0u8; 256 * 1024];
    let mut carry: Vec<u8> = Vec::new();
    while pos < limit {
        check_cancel()?;
        let want = ((limit - pos).min(buf.len() as u64)) as usize;
        read_exact_at(file, pos, &mut buf[..want])?;
        let mut window = carry.clone();
        window.extend_from_slice(&buf[..want]);
        if let Some(rel) = window.windows(4).position(|w| w == sig) {
            return Ok(Some(pos - carry.len() as u64 + rel as u64));
        }
        let keep = window.len().min(3);
        carry = window[window.len() - keep..].to_vec();
        pos += want as u64;
    }
    Ok(None)
}

/// Repair for non-ZIP archives (RAR/7z/TAR/...): salvage every entry
/// that still decodes into a rebuilt ZIP, skipping (and reporting)
/// entries whose data is damaged. Entry contents spool through a
/// temp file with CRC/size verification, so a half-decoded entry
/// never lands in the output. Header damage that prevents listing
/// at all is reported honestly; parity (.rev/rr) is the fix there.
fn repair_salvage(path: &Path, out_path: &Path) -> io::Result<()> {
    let infos = list_entry_infos(path).map_err(|e| {
        bad(&format!(
            "cannot list {} for repair ({e}); header damage needs recovery volumes (.rev) or a recovery record",
            path.display()
        ))
    })?;
    check_create_target(out_path)?;
    let (tmp_out, tmp_file) = sibling_temp_file(out_path)?;
    let (spool_path, spool_file) = sibling_temp_file(out_path)?;
    drop(spool_file);
    let mut spool = OpenOptions::new().read(true).write(true).open(&spool_path)?;
    let mut zip = zip::ZipWriter::new(tmp_file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(compression_level().max(1)));
    let (mut recovered, mut skipped) = (0usize, 0usize);
    let mut used_names: HashSet<String> = HashSet::new();
    let result = (|| -> io::Result<()> {
        for entry in &infos {
            check_cancel()?;
            if entry.is_dir {
                let name = if entry.name.ends_with('/') {
                    entry.name.clone()
                } else {
                    format!("{}/", entry.name)
                };
                if used_names.insert(name.clone()) {
                    zip.add_directory(&name, options).map_err(io::Error::other)?;
                }
                continue;
            }
            if entry.link_target.is_some() || entry.mode & 0o170000 == 0o120000 {
                println!("skipping link entry {}", entry.name);
                skipped += 1;
                continue;
            }
            spool.set_len(0)?;
            spool.seek(SeekFrom::Start(0))?;
            let copied = {
                let mut crc_out = CrcWriter::new(&mut spool);
                match copy_entry_by_index(path, entry.index, &mut crc_out) {
                    Ok(_) => Some((crc_out.written, crc_out.crc())),
                    Err(e) => {
                        if cancel_requested() {
                            return Err(e);
                        }
                        println!("skipping damaged entry {}: {e}", entry.name);
                        None
                    }
                }
            };
            let Some((len, crc)) = copied else {
                skipped += 1;
                continue;
            };
            if len != entry.size {
                println!(
                    "skipping incomplete entry {}: {len} of {} bytes",
                    entry.name, entry.size
                );
                skipped += 1;
                continue;
            }
            if let Some(want) = entry.crc {
                if crc != want {
                    println!("skipping CRC-damaged entry {}", entry.name);
                    skipped += 1;
                    continue;
                }
            }
            let mut out_name = entry.name.clone();
            if !used_names.insert(out_name.clone()) {
                let (stem, ext) = match entry.name.rsplit_once('.') {
                    Some((a, b)) => (a.to_string(), format!(".{b}")),
                    None => (entry.name.clone(), String::new()),
                };
                let mut n = 1;
                loop {
                    out_name = format!("{stem} ({n}){ext}");
                    if used_names.insert(out_name.clone()) {
                        break;
                    }
                    n += 1;
                }
                println!("warning: duplicate entry {} recovered as {out_name}", entry.name);
            }
            zip.start_file(&out_name, options).map_err(io::Error::other)?;
            spool.seek(SeekFrom::Start(0))?;
            copy_cancel(&mut Read::by_ref(&mut spool).take(len), &mut zip)?;
            println!("recovered {} ({len} bytes)", entry.name);
            recovered += 1;
        }
        Ok(())
    })();
    let _ = fs::remove_file(&spool_path);
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp_out);
        return Err(e);
    }
    zip.finish().map_err(io::Error::other)?;
    if recovered == 0 {
        let _ = fs::remove_file(&tmp_out);
        return Err(bad("no entries could be recovered"));
    }
    fs::rename(&tmp_out, out_path)?;
    println!(
        "repaired {} -> {} ({recovered} recovered, {skipped} skipped)",
        path.display(),
        out_path.display()
    );
    if skipped > 0 {
        return Err(bad(&format!(
            "repair incomplete: {skipped} damaged entr{} skipped",
            if skipped == 1 { "y" } else { "ies" }
        )));
    }
    Ok(())
}

pub fn repair(path: &Path, out: Option<&Path>) -> io::Result<()> {
    // Fully streamed: no whole-archive load, no size cap beyond the
    // sanity checks in the footer parsers.
    let file_len = fs::metadata(path)?.len();
    // Sign-after-protect stacking: strip the signature trailer so the
    // recovery record underneath is reachable.
    let effective_len = sign_orig_len_at(path, file_len).unwrap_or(file_len);
    let out_path: PathBuf = match out {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = path.file_stem().unwrap_or_default().to_string_lossy();
            path.with_file_name(format!("{stem}-repaired.zip"))
        }
    };
    // Native RAR5 recovery record first: exact reconstruction of
    // the protected bytes beats salvaging entries into a ZIP.
    if matches!(detect(path), Ok(Format::Rar)) {
        let rar_out: PathBuf = match out {
            Some(p) => p.to_path_buf(),
            None => {
                let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                path.with_file_name(format!("{stem}-repaired.rar"))
            }
        };
        if rar5_service::has_native_rr(path) {
            check_create_target(&rar_out)?;
        }
        match rar5_service::repair_rr(path, &rar_out) {
            Ok(Some(outcome)) => {
                if outcome.unverified_ranges > 0 {
                    eprintln!(
                        "warning: {} recovery-record range(s) did not survive, so those sectors could not be verified",
                        outcome.unverified_ranges
                    );
                }
                if outcome.repaired_ranges == 0 {
                    println!(
                        "recovery record: all verified sectors intact, wrote clean copy {} -> {}",
                        path.display(),
                        rar_out.display()
                    );
                } else {
                    println!(
                        "repaired {} -> {} ({} damaged sector(s) in {} range(s) rebuilt from the {}% native recovery record)",
                        path.display(),
                        rar_out.display(),
                        outcome.damaged_sectors,
                        outcome.repaired_ranges,
                        outcome.percent
                    );
                }
                return Ok(());
            }
            Ok(None) => {}
            Err(e) => {
                println!("native recovery record cannot repair this archive ({e}); falling back to salvage");
            }
        }
    }
    // Parity recovery first: exact reconstruction beats header scanning.
    if recovery_info_at(path, effective_len).is_some() {
        check_create_target(&out_path)?;
        if let Some((tmp, bad_blocks)) =
            recovery_reconstruct_stream(path, effective_len, &out_path)?
        {
            if let Err(e) = fs::rename(&tmp, &out_path) {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
            if bad_blocks == 0 {
                println!("recovery record: all blocks intact, wrote clean copy {} -> {}",
                    path.display(), out_path.display());
            } else {
                println!("repaired {} -> {} ({bad_blocks} corrupted block(s) rebuilt from parity)",
                    path.display(), out_path.display());
            }
            return Ok(());
        }
        println!("recovery record present but damage exceeds parity; falling back to header scan");
    }
    // Non-ZIP archives have no local headers to scan: salvage the
    // entries that still decode (RAR/7z/TAR repair).
    if !matches!(detect(path), Ok(Format::Zip)) {
        return repair_salvage(path, &out_path);
    }
    // No usable parity: scan local headers, ignoring any recovery trailer
    // so parity bytes are never mistaken for entry data.
    let limit = match recovery_info_at(path, effective_len) {
        Some(info) => info.orig_len,
        None => effective_len,
    };
    check_create_target(&out_path)?;
    // Write to a unique temp file: garbage input must not leave an
    // empty zip, and a planted symlink is never followed.
    let (tmp_out, tmp_file) = sibling_temp_file(&out_path)?;
    let mut zip = zip::ZipWriter::new(tmp_file);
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
    // Entry contents are spooled to a reusable temp file (streamed,
    // CRC'd on the way) so a broken entry never half-writes into the
    // output zip and huge entries never sit in RAM.
    let (spool_path, spool_file) = sibling_temp_file(&out_path)?;
    drop(spool_file);
    // sibling_temp_file is write-only; the spool needs read+write.
    let mut spool = OpenOptions::new().read(true).write(true).open(&spool_path)?;
    let scan_result = (|| -> io::Result<()> {
    let mut src = File::open(path)?;
    let mut pos = 0u64;
    while pos + 30 <= limit {
        check_cancel()?;
        // scan for local file header signature
        let Some(hdr) = find_signature(&mut src, pos, limit, b"PK\x03\x04")? else { break };
        if hdr + 30 > limit { break; }
        let mut head = [0u8; 30];
        read_exact_at(&mut src, hdr, &mut head)?;
        let flags = u16le(&head, 6);
        let method = u16le(&head, 8);
        let crc = u32le(&head, 14);
        let mut comp_size = u32le(&head, 18) as u64;
        let mut uncomp_size = u32le(&head, 22) as u64;
        let name_len = u16le(&head, 26) as usize;
        let extra_len = u16le(&head, 28) as usize;
        let name_start = hdr + 30;
        let data_start = name_start + (name_len + extra_len) as u64;
        if data_start > limit { break; }
        let mut name_extra = vec![0u8; name_len + extra_len];
        read_exact_at(&mut src, name_start, &mut name_extra)?;
        let name = decode_zip_name(&name_extra[..name_len], flags & 0x800 != 0);
        // ZIP64 extra field
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF {
            let extra = &name_extra[name_len..];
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
        // Decode the entry into the spool file, streaming. Content is
        // Some((len, crc)) on success; consumed = compressed bytes.
        spool.set_len(0)?;
        spool.seek(SeekFrom::Start(0))?;
        let avail = limit - data_start;
        let (content, consumed): (Option<(u64, u32)>, u64) = if flags & 0x01 != 0 || method == 99 {
            println!("skipping encrypted entry {name}");
            (None, if sizes_known { comp_size } else { 0 })
        } else if name.ends_with('/') {
            (Some((0, 0)), comp_size)
        } else {
            // Each arm streams decoder -> CRC spool; errors skip entry.
            let decode = |src: &mut File,
                          spool: &mut File|
             -> io::Result<(Option<(u64, u32)>, u64)> {
                let mut crc_out = CrcWriter::new(&mut *spool);
                let r: io::Result<u64> = match method {
                    0 => {
                        let n = if sizes_known {
                            comp_size.min(avail)
                        } else {
                            // stored with descriptor: data runs to
                            // descriptor/next header
                            let dd = find_signature(src, data_start, limit, b"PK\x07\x08")?;
                            let nh = find_signature(src, data_start, limit, b"PK\x03\x04")?;
                            [dd, nh]
                                .into_iter()
                                .flatten()
                                .min()
                                .map(|p| p - data_start)
                                .unwrap_or(avail)
                        };
                        src.seek(SeekFrom::Start(data_start))?;
                        copy_cancel(&mut Read::by_ref(src).take(n), &mut crc_out)?;
                        return Ok((Some((crc_out.written, crc_out.crc())), n));
                    }
                    8 if sizes_known => {
                        let n = comp_size.min(avail);
                        src.seek(SeekFrom::Start(data_start))?;
                        let mut d = flate2::read::DeflateDecoder::new(
                            Read::by_ref(src).take(n),
                        );
                        match copy_cancel(&mut d, &mut crc_out) {
                            Ok(_) => return Ok((Some((crc_out.written, crc_out.crc())), n)),
                            Err(e) => Err(e),
                        }
                    }
                    8 => {
                        src.seek(SeekFrom::Start(data_start))?;
                        let mut d = flate2::read::DeflateDecoder::new(
                            Read::by_ref(src).take(avail),
                        );
                        match copy_cancel(&mut d, &mut crc_out) {
                            Ok(_) => {
                                let used = d.total_in();
                                return Ok((Some((crc_out.written, crc_out.crc())), used));
                            }
                            Err(e) => {
                                println!("skipping {name}: {e}");
                                return Ok((None, 0));
                            }
                        }
                    }
                    9 | 12 | 14 | 93 | 95 if sizes_known => {
                        let n = comp_size.min(avail);
                        src.seek(SeekFrom::Start(data_start))?;
                        let limited = Read::by_ref(src).take(n);
                        let r = match method {
                            9 => copy_cancel(
                                &mut legacy::Deflate64Decoder::new(limited),
                                &mut crc_out,
                            ),
                            12 => copy_cancel(
                                &mut bzip2::read::BzDecoder::new(limited),
                                &mut crc_out,
                            ),
                            93 => match zstd::Decoder::new(limited) {
                                Ok(mut d) => copy_cancel(&mut d, &mut crc_out),
                                Err(e) => Err(e),
                            },
                            95 => copy_cancel(
                                &mut xz2::read::XzDecoder::new_multi_decoder(limited),
                                &mut crc_out,
                            ),
                            _ => Err(bad("lzma zip entries not supported in repair")),
                        };
                        match r {
                            Ok(_) => return Ok((Some((crc_out.written, crc_out.crc())), n)),
                            Err(e) => Err(e),
                        }
                    }
                    _ => {
                        println!("skipping {name}: unsupported method {method}");
                        return Ok((None, if sizes_known { comp_size } else { 0 }));
                    }
                };
                match r {
                    Ok(_) => unreachable!(),
                    Err(e) => {
                        if cancel_requested() {
                            return Err(e);
                        }
                        println!("skipping {name}: {e}");
                        Ok((None, comp_size.min(avail)))
                    }
                }
            };
            decode(&mut src, &mut spool)?
        };
        match content {
            Some((content_len, content_crc)) => {
                if crc != 0 && content_crc != crc {
                    println!("warning: CRC mismatch for {name}, recovered anyway");
                    incomplete += 1;
                }
                if sizes_known && uncomp_size > 0 && content_len < uncomp_size {
                    println!("warning: {name} incomplete: {content_len} of {uncomp_size} bytes");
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
                    spool.seek(SeekFrom::Start(0))?;
                    copy_cancel(&mut Read::by_ref(&mut spool).take(content_len), &mut zip)?;
                }
                println!("recovered {name} ({content_len} bytes)");
                recovered += 1;
            }
            None => skipped += 1,
        }
        // advance past data (+ optional data descriptor)
        let mut next = data_start.saturating_add(consumed).min(limit);
        if has_descriptor && next + 4 <= limit {
            let mut sig = [0u8; 4];
            read_exact_at(&mut src, next, &mut sig)?;
            if &sig == b"PK\x07\x08" { next = (next + 16).min(limit); }
            // else descriptor without signature: scan finds next header
        }
        pos = if next > hdr { next } else { hdr + 4 };
    }
    Ok(())
    })();
    let _ = fs::remove_file(&spool_path);
    if let Err(e) = scan_result {
        let _ = fs::remove_file(&tmp_out);
        return Err(e);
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
    if incomplete > 0 || skipped > 0 {
        return Err(bad(&format!(
            "repair incomplete: {incomplete} damaged/truncated, {skipped} skipped entr{}",
            if incomplete + skipped == 1 { "y" } else { "ies" }
        )));
    }
    Ok(())
}

pub fn convert(input: &Path, output: &Path) -> io::Result<()> {
    let output_abs = if output.is_absolute() {
        output.to_path_buf()
    } else {
        env::current_dir()?.join(output)
    };
    let input_abs = if input.is_absolute() {
        input.to_path_buf()
    } else {
        env::current_dir()?.join(input)
    };
    // In-place convert (input == output) is allowed: extraction
    // completes into a temp dir before the output is recreated,
    // so the source is never clobbered mid-read.
    let same_file = input_abs == output_abs
        || (input.exists()
            && output.exists()
            && fs::canonicalize(input).ok() == fs::canonicalize(output).ok()
            && fs::canonicalize(input).is_ok());
    if !same_file && fs::symlink_metadata(&output_abs).is_ok() && !force() {
        return Err(bad(&format!(
            "{} already exists (use -y to overwrite)",
            output_abs.display()
        )));
    }
    if let Some(parent) = output_abs.parent() { fs::create_dir_all(parent)?; }
    let tmp = unique_temp_dir("rustrar-convert")?;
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
    let tmp = unique_temp_dir("rustrar-scan")?;
    let result = (|| -> io::Result<()> {
        extract(path, tmp.clone(), true)?;
        let mut files: Vec<PathBuf> = Vec::new();
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
            for e in fs::read_dir(dir)? {
                let e = e?;
                let ft = e.file_type()?;
                if ft.is_symlink() {
                    // Never scan through a planted/extracted symlink.
                    eprintln!("warning: scan skips symlink {}", e.path().display());
                } else if ft.is_dir() {
                    walk(&e.path(), out)?;
                } else if ft.is_file() {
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
        if argv_template.first().is_some_and(|a| a.contains("%f")) {
            return Err(bad(
                "scan_cmd must not use %f as the program name (that would execute archived files); put the scanner first, e.g. clamscan %f",
            ));
        }
        files.sort();
        files.dedup();
        let mut failed = 0usize;
        for file in &files {
            let mut argv: Vec<String> = argv_template.iter()
                .map(|a| a.replace("%f", &file.to_string_lossy()))
                .collect();
            if !cmd_template.contains("%f") {
                argv.push(file.to_string_lossy().into_owned());
            }
            println!("scan: {}", argv.join(" "));
            let status = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .env_remove("RUSTAR_PASSWORD")
                .status();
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
    // Parse the EOCD directly: works for duplicate/legacy entries
    // and SFX payloads where the zip crate index may diverge.
    match parse_zip_eocd(path) {
        Some(eocd) => String::from_utf8_lossy(&eocd.comment)
            .lines()
            .any(|l| l.trim() == LOCK_MARKER),
        None => false,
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
    rewrite_zip_manual(path, |_| ZipKeep::Keep, Some(text.as_bytes()), &[])?;
    Ok(())
}

pub fn comment(path: &Path, text: Option<&str>) -> io::Result<()> {
    match text {
        None if env::var("RUSTAR_C_OFF").is_ok_and(|v| v == "1") => Ok(()),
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



enum ZipKeep {
    Keep,
    Rename(String),
    Drop,
}

/// Copy one local record verbatim (optionally renamed), returning the
/// patched central-directory record. Preserves duplicates, legacy
/// name bytes, encryption, method and metadata exactly.
fn copy_zip_local_record(
    src: &mut File,
    payload_offset: u64,
    rec: &ZipCdRecord,
    new_name: Option<&str>,
    out: &mut impl Write,
    new_local_off: u64,
) -> io::Result<Vec<u8>> {
    src.seek(SeekFrom::Start(payload_offset + rec.local_off))?;
    let mut hdr = [0u8; 30];
    src.read_exact(&mut hdr)
        .map_err(|_| bad("corrupt ZIP local header (truncated)"))?;
    if &hdr[..4] != b"PK\x03\x04" {
        return Err(bad("corrupt ZIP local header"));
    }
    let name_len = u16le(&hdr, 26) as usize;
    let extra_len = u16le(&hdr, 28) as usize;
    let mut name_extra = vec![0u8; name_len + extra_len];
    src.read_exact(&mut name_extra)?;
    let extra = &name_extra[name_len..];
    if let Some(new_name) = new_name {
        let flags = u16le(&hdr, 6) | 0x0800;
        hdr[6..8].copy_from_slice(&flags.to_le_bytes());
        hdr[26..28].copy_from_slice(&(new_name.len() as u16).to_le_bytes());
        out.write_all(&hdr)?;
        out.write_all(new_name.as_bytes())?;
        out.write_all(extra)?;
    } else {
        out.write_all(&hdr)?;
        out.write_all(&name_extra)?;
    }
    copy_cancel(&mut src.take(rec.comp), out)?;
    // Data descriptor, when present, is copied verbatim. Its length is
    // determined by matching the CD crc/sizes (32- or 64-bit form).
    if rec.flags & 0x08 != 0 {
        let pos = src.stream_position()?;
        let mut peek = [0u8; 24];
        let got = src.read(&mut peek)?;
        let peek = &peek[..got];
        let matches32 = |b: &[u8]| {
            b.len() >= 12
                && u32le(b, 0) == rec.crc
                && u32le(b, 4) as u64 == rec.comp
                && u32le(b, 8) as u64 == rec.uncomp
        };
        let matches64 = |b: &[u8]| {
            b.len() >= 20
                && u32le(b, 0) == rec.crc
                && u64::from_le_bytes(b[4..12].try_into().unwrap()) == rec.comp
                && u64::from_le_bytes(b[12..20].try_into().unwrap()) == rec.uncomp
        };
        let desc_len = if peek.starts_with(b"PK\x07\x08") {
            if matches64(&peek[4..]) {
                24
            } else if matches32(&peek[4..]) {
                16
            } else {
                16
            }
        } else if matches64(peek) {
            20
        } else if matches32(peek) {
            12
        } else {
            0
        };
        if desc_len > 0 {
            out.write_all(&peek[..desc_len.min(peek.len())])?;
        }
        src.seek(SeekFrom::Start(pos))?;
    }
    // Patch the CD record: name (when renamed) and local offset.
    let mut cd = rec.raw_cd.clone();
    if let Some(new_name) = new_name {
        let old_name_len = u16le(&cd, 28) as usize;
        let flags = u16le(&cd, 8) | 0x0800;
        cd[8..10].copy_from_slice(&flags.to_le_bytes());
        cd[28..30].copy_from_slice(&(new_name.len() as u16).to_le_bytes());
        let tail = cd[46 + old_name_len..].to_vec();
        cd.truncate(46);
        cd.extend_from_slice(new_name.as_bytes());
        cd.extend_from_slice(&tail);
    }
    let cd_local = u32le(&cd, 42);
    if cd_local == 0xFFFF_FFFF {
        // Patch the ZIP64 extra local-offset field in place.
        let name_len = u16le(&cd, 28) as usize;
        let extra_len = u16le(&cd, 30) as usize;
        let extra_start = 46 + name_len;
        let mut e = extra_start;
        let mut patched = false;
        while e + 4 <= extra_start + extra_len {
            let tag = u16le(&cd, e);
            let sz = u16le(&cd, e + 2) as usize;
            if tag == 0x0001 {
                let mut q = e + 4;
                if u32le(&cd, 24) == 0xFFFF_FFFF {
                    q += 8;
                }
                if u32le(&cd, 20) == 0xFFFF_FFFF {
                    q += 8;
                }
                if q + 8 <= e + 4 + sz {
                    cd[q..q + 8].copy_from_slice(&new_local_off.to_le_bytes());
                    patched = true;
                }
            }
            e += 4 + sz;
        }
        if !patched {
            return Err(bad("corrupt ZIP64 extra field (local offset)"));
        }
    } else if new_local_off > 0xFFFF_FFFE {
        return Err(bad("archive too large to rewrite without ZIP64 conversion"));
    } else {
        cd[42..46].copy_from_slice(&(new_local_off as u32).to_le_bytes());
    }
    Ok(cd)
}

fn write_zip_eocd(
    out: &mut impl Write,
    total: u64,
    cd_off: u64,
    cd_size: u64,
    comment: &[u8],
) -> io::Result<()> {
    let zip64 = total >= 0xFFFF || cd_off >= 0xFFFF_FFFF || cd_size >= 0xFFFF_FFFF;
    if zip64 {
        let rec_off = cd_off + cd_size;
        let mut rec = Vec::with_capacity(56);
        rec.extend_from_slice(b"PK\x06\x06");
        rec.extend_from_slice(&44u64.to_le_bytes());
        rec.extend_from_slice(&45u16.to_le_bytes());
        rec.extend_from_slice(&45u16.to_le_bytes());
        rec.extend_from_slice(&0u32.to_le_bytes());
        rec.extend_from_slice(&0u32.to_le_bytes());
        rec.extend_from_slice(&total.to_le_bytes());
        rec.extend_from_slice(&total.to_le_bytes());
        rec.extend_from_slice(&cd_size.to_le_bytes());
        rec.extend_from_slice(&cd_off.to_le_bytes());
        out.write_all(&rec)?;
        let mut loc = Vec::with_capacity(20);
        loc.extend_from_slice(b"PK\x06\x07");
        loc.extend_from_slice(&0u32.to_le_bytes());
        loc.extend_from_slice(&rec_off.to_le_bytes());
        loc.extend_from_slice(&1u32.to_le_bytes());
        out.write_all(&loc)?;
    }
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(b"PK\x05\x06");
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&(total.min(0xFFFF) as u16).to_le_bytes());
    eocd.extend_from_slice(&(total.min(0xFFFF) as u16).to_le_bytes());
    eocd.extend_from_slice(&(cd_size.min(0xFFFF_FFFF) as u32).to_le_bytes());
    eocd.extend_from_slice(&(cd_off.min(0xFFFF_FFFF) as u32).to_le_bytes());
    eocd.extend_from_slice(&(comment.len().min(0xFFFF) as u16).to_le_bytes());
    out.write_all(&eocd)?;
    out.write_all(&comment[..comment.len().min(0xFFFF)])?;
    Ok(())
}

/// Manual ZIP rewrite: copy kept local records verbatim, optionally
/// append new entries (store/deflate, no password), write a fresh CD.
/// Returns (copied, changed).
fn rewrite_zip_manual(
    path: &Path,
    mut decide: impl FnMut(&ZipCdRecord) -> ZipKeep,
    comment_override: Option<&[u8]>,
    append: &[&CollectEntry],
) -> io::Result<(usize, usize)> {
    if detect(path)? != Format::Zip {
        return Err(bad("only ZIP archives can be modified in place"));
    }
    if is_volume_set(path) {
        return Err(bad("cannot modify a volume set in place; reassemble it first"));
    }
    ensure_unlocked(path)?;
    warn_trailer_strip(path);
    let eocd = parse_zip_eocd(path).ok_or_else(|| bad("corrupt ZIP (no end of central directory)"))?;
    let records = zip_cd_records(path)?;
    let comment: Vec<u8> = comment_override.map(|c| c.to_vec()).unwrap_or(eocd.comment.clone());
    let (tmp, tmp_file) = sibling_temp_file(path)?;
    let mut copied = 0usize;
    let mut changed = 0usize;
    let result = (|| -> io::Result<()> {
        let mut out = io::BufWriter::new(tmp_file);
        let mut src = File::open(path)?;
        let mut offset: u64 = 0;
        let mut cds: Vec<Vec<u8>> = Vec::new();
        for rec in &records {
            match decide(rec) {
                ZipKeep::Drop => changed += 1,
                ZipKeep::Keep => {
                    let mut counting = CountingWriter { inner: &mut out, written: 0 };
                    let cd = copy_zip_local_record(
                        &mut src,
                        eocd.offset,
                        rec,
                        None,
                        &mut counting,
                        offset,
                    )?;
                    offset += counting.written;
                    cds.push(cd);
                    copied += 1;
                }
                ZipKeep::Rename(new_name) => {
                    let mut counting = CountingWriter { inner: &mut out, written: 0 };
                    let cd = copy_zip_local_record(
                        &mut src,
                        eocd.offset,
                        rec,
                        Some(&new_name),
                        &mut counting,
                        offset,
                    )?;
                    offset += counting.written;
                    cds.push(cd);
                    copied += 1;
                    changed += 1;
                }
            }
        }
        for entry in append {
            let cd = append_zip_entry(&mut out, entry, offset)?;
            offset += cd.1;
            cds.push(cd.0);
            copied += 1;
        }
        let cd_off = offset;
        let mut cd_size: u64 = 0;
        for cd in &cds {
            out.write_all(cd)?;
            cd_size += cd.len() as u64;
        }
        write_zip_eocd(&mut out, cds.len() as u64, cd_off, cd_size, &comment)?;
        out.flush()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path)?;
    Ok((copied, changed))
}

struct CountingWriter<W: Write> {
    inner: W,
    written: u64,
}
impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Append one new entry at `offset`; returns (CD record, bytes
/// written). Store/deflate/LZMA (method 14), optionally WinZip
/// AES-256 (method 99) when a password is set, so update/freshen
/// with --method=lzma2 and/or -p stays on the manual rewrite path
/// that preserves duplicates and legacy names.
fn append_zip_entry(
    out: &mut impl Write,
    entry: &CollectEntry,
    offset: u64,
) -> io::Result<(Vec<u8>, u64)> {
    // -ms types are stored even under an LZMA update.
    let ms_store = !entry.is_dir && store_type_matches(&entry.name);
    let lzma = method().as_deref() == Some("lzma2") && !ms_store;
    let store = ms_store
        || (!lzma && (compression_level() == 0 || method().as_deref() == Some("store")));
    let pw = password();
    let encrypted = pw.is_some() && !entry.is_dir;
    let (dos_time, dos_date) = entry_dos_time(entry);
    let name = if entry.is_dir {
        format!("{}/", entry.name.trim_end_matches('/'))
    } else {
        entry.name.clone()
    };
    if name.len() > 0xFFFF {
        return Err(bad("entry name too long for ZIP (over 65535 bytes)"));
    }
    // Compress to a temp file first so sizes/CRC precede the header.
    // For LZMA the temp holds the .lzma-alone stream; the ZIP form
    // is a 9-byte prefix plus the raw stream after its 13-byte head.
    let (crc, uncomp, comp, method_id, tmp_path, prefix) = if entry.is_dir {
        (0u32, 0u64, 0u64, 0u16, None, Vec::new())
    } else {
        let (tmp, tmp_file) = unique_temp_file("rustrar-append", ".bin")?;
        let result = (|| -> io::Result<(u32, u64, u64, Vec<u8>)> {
            let mut counting = CountingWriter { inner: tmp_file, written: 0 };
            let mut crc_reader = CrcReader {
                inner: entry_source(entry)?,
                table: crc32_table(),
                crc: 0xFFFF_FFFF,
                read: 0,
            };
            let mut prefix = Vec::new();
            if lzma {
                let level = compression_level().clamp(0, 9) as u32;
                let options = xz2::stream::LzmaOptions::new_preset(level)
                    .map_err(io::Error::other)?;
                let stream = xz2::stream::Stream::new_lzma_encoder(&options)
                    .map_err(io::Error::other)?;
                let mut encoder = xz2::bufread::XzEncoder::new_stream(
                    io::BufReader::new(&mut crc_reader),
                    stream,
                );
                copy_cancel(&mut encoder, &mut counting)?;
                drop(encoder);
                counting.flush()?;
                if counting.written < 13 {
                    return Err(bad("LZMA encoder produced no stream"));
                }
                let mut head = [0u8; 5];
                File::open(&tmp)?.read_exact(&mut head)?;
                prefix.extend_from_slice(&[9, 4, 5, 0]);
                prefix.extend_from_slice(&head);
                // ZIP comp size = prefix + raw stream (alone - 13).
                let comp = counting.written - 4;
                return Ok((crc_reader.crc ^ 0xFFFF_FFFF, crc_reader.read, comp, prefix));
            } else if store {
                copy_cancel(&mut crc_reader, &mut counting)?;
            } else {
                let mut enc = flate2::write::DeflateEncoder::new(
                    &mut counting,
                    flate2::Compression::new(compression_level().clamp(1, 9) as u32),
                );
                copy_cancel(&mut crc_reader, &mut enc)?;
                enc.finish().map_err(io::Error::other)?;
            }
            counting.flush()?;
            Ok((
                crc_reader.crc ^ 0xFFFF_FFFF,
                crc_reader.read,
                counting.written,
                prefix,
            ))
        })();
        match result {
            Ok((crc, uncomp, comp, prefix)) => (
                crc,
                uncomp,
                comp,
                if lzma { 14 } else if store { 0 } else { 8 },
                Some(tmp),
                prefix,
            ),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        }
    };
    let stored_comp = if encrypted { comp + 28 } else { comp };
    let stored_method = if encrypted { 99 } else { method_id };
    let flags: u16 = if encrypted { 0x0801 } else { 0x0800 };
    let stored_crc = if encrypted { 0 } else { crc };
    let zip64 = uncomp >= 0xFFFF_FFFF || stored_comp >= 0xFFFF_FFFF || offset >= 0xFFFF_FFFF;
    let version: u16 = if lzma {
        63
    } else if zip64 {
        45
    } else if encrypted {
        51
    } else if store {
        10
    } else {
        20
    };
    let aes_extra = |extra: &mut Vec<u8>| {
        if encrypted {
            extra.extend_from_slice(&0x9901u16.to_le_bytes());
            extra.extend_from_slice(&7u16.to_le_bytes());
            extra.extend_from_slice(&2u16.to_le_bytes()); // AE-2
            extra.extend_from_slice(b"AE");
            extra.push(3); // AES-256
            extra.extend_from_slice(&method_id.to_le_bytes());
        }
    };
    // Local ZIP64 extra carries both sizes when either is sentinel.
    let mut local_extra: Vec<u8> = Vec::new();
    if uncomp >= 0xFFFF_FFFF || stored_comp >= 0xFFFF_FFFF {
        local_extra.extend_from_slice(&0x0001u16.to_le_bytes());
        local_extra.extend_from_slice(&16u16.to_le_bytes());
        local_extra.extend_from_slice(&uncomp.to_le_bytes());
        local_extra.extend_from_slice(&stored_comp.to_le_bytes());
    }
    aes_extra(&mut local_extra);
    local_extra.extend_from_slice(&zip_ts_extra_field(entry));
        local_extra.extend_from_slice(&zip_owner_extra_field(entry));
    // CD ZIP64 extra: one value per sentinel field, spec order.
    let mut cd_extra: Vec<u8> = Vec::new();
    let mut cd_vals: Vec<u8> = Vec::new();
    if uncomp >= 0xFFFF_FFFF {
        cd_vals.extend_from_slice(&uncomp.to_le_bytes());
    }
    if stored_comp >= 0xFFFF_FFFF {
        cd_vals.extend_from_slice(&stored_comp.to_le_bytes());
    }
    if offset >= 0xFFFF_FFFF {
        cd_vals.extend_from_slice(&offset.to_le_bytes());
    }
    if !cd_vals.is_empty() {
        cd_extra.extend_from_slice(&0x0001u16.to_le_bytes());
        cd_extra.extend_from_slice(&(cd_vals.len() as u16).to_le_bytes());
        cd_extra.extend_from_slice(&cd_vals);
    }
    aes_extra(&mut cd_extra);
    cd_extra.extend_from_slice(&zip_ts_extra_field(entry));
        cd_extra.extend_from_slice(&zip_owner_extra_field(entry));
    let clamp32 = |v: u64| v.min(0xFFFF_FFFF) as u32;
    let mut written: u64 = 0;
    let mut hdr = Vec::with_capacity(30);
    hdr.extend_from_slice(b"PK\x03\x04");
    hdr.extend_from_slice(&version.to_le_bytes());
    hdr.extend_from_slice(&flags.to_le_bytes());
    hdr.extend_from_slice(&stored_method.to_le_bytes());
    hdr.extend_from_slice(&dos_time.to_le_bytes());
    hdr.extend_from_slice(&dos_date.to_le_bytes());
    hdr.extend_from_slice(&stored_crc.to_le_bytes());
    hdr.extend_from_slice(&clamp32(stored_comp).to_le_bytes());
    hdr.extend_from_slice(&clamp32(uncomp).to_le_bytes());
    hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
    hdr.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
    out.write_all(&hdr)?;
    out.write_all(name.as_bytes())?;
    out.write_all(&local_extra)?;
    written += 30 + name.len() as u64 + local_extra.len() as u64;
    if let Some(tmp) = &tmp_path {
        let mut f = File::open(tmp)?;
        if lzma {
            f.seek(SeekFrom::Start(13))?;
        }
        if encrypted {
            write_winzip_aes256(out, pw.as_deref().unwrap(), &prefix, &mut f)?;
        } else {
            out.write_all(&prefix)?;
            copy_cancel(&mut f, out)?;
        }
        written += stored_comp;
        let _ = fs::remove_file(tmp);
    }
    // Central directory record.
    let ext_attrs: u32 = ((if entry.link_target.is_some() {
        0o120777
    } else {
        entry.mode & 0o7777
    }) << 16)
        | if entry.is_dir { 0x10 } else { 0 };
    let mut cd = Vec::with_capacity(46);
    cd.extend_from_slice(b"PK\x01\x02");
    cd.extend_from_slice(&((3u16 << 8) | version).to_le_bytes());
    cd.extend_from_slice(&version.to_le_bytes());
    cd.extend_from_slice(&flags.to_le_bytes());
    cd.extend_from_slice(&stored_method.to_le_bytes());
    cd.extend_from_slice(&dos_time.to_le_bytes());
    cd.extend_from_slice(&dos_date.to_le_bytes());
    cd.extend_from_slice(&stored_crc.to_le_bytes());
    cd.extend_from_slice(&clamp32(stored_comp).to_le_bytes());
    cd.extend_from_slice(&clamp32(uncomp).to_le_bytes());
    cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
    cd.extend_from_slice(&(cd_extra.len() as u16).to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes()); // comment
    cd.extend_from_slice(&0u16.to_le_bytes()); // disk
    cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    cd.extend_from_slice(&ext_attrs.to_le_bytes());
    cd.extend_from_slice(&clamp32(offset).to_le_bytes());
    cd.extend_from_slice(name.as_bytes());
    cd.extend_from_slice(&cd_extra);
    Ok((cd, written))
}

struct CrcReader<R: Read> {
    inner: R,
    table: [u32; 256],
    crc: u32,
    read: u64,
}
impl<R: Read> Read for CrcReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        for &b in &buf[..n] {
            self.crc = self.table[((self.crc ^ b as u32) & 0xFF) as usize] ^ (self.crc >> 8);
        }
        self.read += n as u64;
        Ok(n)
    }
}

/// Rewrite a RAR archive (rename/delete) by extract-repack,
/// preserving solid, encryption (password from the store,
/// header encryption when present) and volume splitting at
/// the first part's size. The original modifies RAR in place
/// including solid/encrypted/volume sets (interop mutate +
/// wild rename-collide); ZIP keeps its record-level rewrite.
fn rewrite_rar_entries(
    path: &Path,
    mut apply: impl FnMut(&Path, &[EntryInfo]) -> io::Result<usize>,
) -> io::Result<usize> {
    ensure_unlocked(path)?;
    let infos = list_entry_infos(path)?;
    let info = rar5_service::service_info(path);
    // An explicit -v size (u/f/a update of a set, or splitting a
    // single archive on update) wins over the old part size;
    // otherwise a volume set repacks at its first part's size.
    let requested_volume = if env::var("RUSTAR_VOLUME_ACTIVE").is_err() {
        volume_size()
    } else {
        None
    };
    let volume = is_volume_set(path) || info.volume || requested_volume.is_some();
    let solid = info.main_flags & 0x0004 != 0;
    let part_size = requested_volume
        .unwrap_or_else(|| fs::metadata(path).map(|m| m.len()).unwrap_or(0).max(10240));
    let staging = unique_temp_dir("rustrar-repack")?;
    let result = (|| -> io::Result<usize> {
        let prev_overwrite = env::var("RUSTAR_OVERWRITE").ok();
        env::set_var("RUSTAR_OVERWRITE", "overwrite");
        let extracted = extract(path, staging.clone(), true);
        match &prev_overwrite {
            Some(v) => env::set_var("RUSTAR_OVERWRITE", v),
            None => env::remove_var("RUSTAR_OVERWRITE"),
        }
        extracted?;
        let changed = apply(&staging, &infos)?;
        if changed == 0 {
            return Ok(0);
        }
        let mut inputs: Vec<String> = fs::read_dir(&staging)?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        inputs.sort();
        // Build beside staging under the set's base name so
        // volume parts come out with the right stem.
        let base_name = {
            let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
            match parse_volume_name(&name) {
                Some((_, _, _, _, base)) if volume && !base.is_empty() => {
                    if ends_with_ci(&base, ".rar") { base } else { format!("{base}.rar") }
                }
                _ => name,
            }
        };
        let build_dir = unique_temp_dir("rustrar-repack-out")?;
        let build_arc = build_dir.join(&base_name);
        let saved: Vec<(&str, Option<String>)> = [
            "RUSTAR_SOLID", "RUSTAR_VOLUME", "RUSTAR_VOLUME_LIST",
            "RUSTAR_HP", "RUSTAR_FORCE", "RUSTAR_CLI_ADD",
            "RUSTAR_UPDATE", "RUSTAR_FRESHEN", "RUSTAR_OVERWRITE", "RUSTAR_SFX",
            "RUSTAR_POST_ACTIVE", "RUSTAR_VN",
        ]
        .iter()
        .map(|k| (*k, env::var(k).ok()))
        .collect();
        env::set_var("RUSTAR_SOLID", if solid { "1" } else { "0" });
        if volume {
            env::set_var("RUSTAR_VOLUME", part_size.to_string());
        } else {
            env::remove_var("RUSTAR_VOLUME");
        }
        env::remove_var("RUSTAR_VOLUME_LIST");
        if info.header_encrypted {
            env::set_var("RUSTAR_HP", "1");
        } else {
            env::remove_var("RUSTAR_HP");
        }
        env::set_var("RUSTAR_FORCE", "1");
        env::set_var("RUSTAR_OVERWRITE", "overwrite");
        for k in ["RUSTAR_CLI_ADD", "RUSTAR_UPDATE", "RUSTAR_FRESHEN", "RUSTAR_SFX", "RUSTAR_POST_ACTIVE", "RUSTAR_VN"] {
            env::remove_var(k);
        }
        let prev_cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let _ = env::set_current_dir(&staging);
        let built = create_archive(&build_arc, &inputs);
        let _ = env::set_current_dir(&prev_cwd);
        for (k, v) in saved {
            match v {
                Some(v) => env::set_var(k, v),
                None => env::remove_var(k),
            }
        }
        if let Err(e) = built {
            let _ = fs::remove_dir_all(&build_dir);
            return Err(e);
        }
        // Replace the old set with the rebuilt one.
        let parent = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let parent = if parent.as_os_str().is_empty() { PathBuf::from(".") } else { parent };
        if volume {
            // Whole old set, every naming scheme and case, so a
            // smaller rebuilt set leaves no stale tail. The
            // plain base name goes too (old-naming part 1).
            for p in existing_volume_files(&parent.join(&base_name)) {
                let _ = fs::remove_file(p);
            }
            let _ = fs::remove_file(parent.join(&base_name));
            for e in fs::read_dir(&build_dir)?.flatten() {
                move_file(&e.path(), &parent.join(e.file_name()))?;
            }
        } else {
            let _ = fs::remove_file(path);
            move_file(&build_arc, path)?;
        }
        let _ = fs::remove_dir_all(&build_dir);
        Ok(changed)
    })();
    let _ = fs::remove_dir_all(&staging);
    result
}

/// Append/update entries in a solid/encrypted/volume RAR set
/// by extract-repack (interop mutate-solid-enc-vol): plain
/// in-place append cannot rewrite a solid chain or a volume
/// set, and `-y` must never recreate part1 alone.
fn append_rar_repack(archive: &Path, inputs: &[String]) -> io::Result<()> {
    append_rar_repack_gated(archive, inputs, None)
}

/// `gate`: Some(freshen_only) for `u`/`f` — skip entries that
/// are not newer (same size within mtime granularity counts as
/// unchanged); plain append passes None and always replaces.
fn append_rar_repack_gated(
    archive: &Path,
    inputs: &[String],
    gate: Option<bool>,
) -> io::Result<()> {
    let mut entries = collect_entries(archive, inputs)?;
    let mut stale: Vec<String> = Vec::new();
    if let Some(freshen_only) = gate {
        let existing = list_entry_infos(archive)?;
        let collected_names: HashSet<String> = entries
            .iter()
            .map(|e| e.name.trim_end_matches('/').to_string())
            .collect();
        // -as synchronize: entries absent from the input set
        // are stale and must drop even when nothing is newer.
        stale = if as_active() {
            existing
                .iter()
                .map(|e| e.name.trim_end_matches('/').to_string())
                .filter(|n| !collected_names.contains(n))
                .collect()
        } else {
            Vec::new()
        };
        entries.retain(|e| {
            if e.is_dir {
                return true;
            }
            match existing
                .iter()
                .find(|o| o.name.trim_end_matches('/') == e.name.trim_end_matches('/'))
            {
                None => !freshen_only,
                Some(old) => {
                    let size = fs::metadata(&e.disk).map(|m| m.len()).unwrap_or(0);
                    e.mtime > old.mtime + 2 || size != old.size
                }
            }
        });
        if entries.iter().all(|e| e.is_dir) {
            // An explicit -v is itself the requested change:
            // repack at the new volume size (fewer/larger or
            // more/smaller parts, stale tail removed) even
            // when every entry is up to date. Returning
            // "already up to date" here left the old 11-part
            // set in place and the smaller set never applied;
            // the byte-split ZIP path always resplits.
            if volume_size().is_some() || !stale.is_empty() {
                let removed = stale.len();
                rewrite_rar_entries(archive, |staging, _infos| {
                    for name in &stale {
                        let p = staging.join(name);
                        if p.is_dir() {
                            let _ = fs::remove_dir_all(&p);
                        } else {
                            let _ = fs::remove_file(&p);
                        }
                    }
                    Ok(removed.max(1))
                })?;
                println!("updated {}", archive.display());
                return Ok(());
            }
            println!("{} is already up to date", archive.display());
            return Ok(());
        }
    }
    let changed = rewrite_rar_entries(archive, |staging, _infos| {
        for name in &stale {
            let p = staging.join(name);
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
        let mut n = 0usize;
        for e in &entries {
            let dst = staging.join(e.name.trim_end_matches('/'));
            if e.is_dir {
                fs::create_dir_all(&dst)?;
            } else if e.link_target.is_none() {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&e.disk, &dst)?;
                n += 1;
            }
        }
        if n == 0 {
            return Err(bad("nothing to archive"));
        }
        Ok(n)
    })?;
    println!("added {changed} entries to {}", archive.display());
    Ok(())
}

/// `-u`/`-f` update of a byte-split volume set (ZIP/7z/TAR
/// `vol.zip.001`...), or of a plain archive being split by the
/// update (`u -v<size> vol.zip`): reassemble the contiguous
/// parts, run the gated update on the whole archive, apply
/// post switches (comment/RR) before splitting, then replace
/// the whole old set at the requested volume size (the first
/// part's size when no -v was given). Replacing the set whole
/// is what removes the stale tail when the update shrinks it;
/// refusing non-RAR sets here left `.zip.001`-`.011` stale
/// behind an rc7. The old set is touched only after the new
/// parts are fully built beside it in a temp dir.
fn update_split_volume_set(
    archive: &Path,
    inputs: &[String],
    freshen_only: bool,
) -> io::Result<()> {
    // The set may be named by its first part (vol.zip.001)
    // rather than its base (vol.zip).
    let name = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let base_name = match parse_volume_name(&name) {
        Some((_, _, _, _, base))
            if is_zip_name(&base) || ends_with_ci(&base, ".7z") || is_tar_name(&base) =>
        {
            base
        }
        _ => name.clone(),
    };
    let base = if base_name == name {
        archive.to_path_buf()
    } else {
        archive.with_file_name(&base_name)
    };
    let dir = base.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let dir = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir };
    if fs::symlink_metadata(&base).is_ok_and(|m| m.is_dir()) {
        return Err(bad(&format!("{} is a directory", base.display())));
    }
    let existing = existing_volume_files(&base);
    // First part in whatever split naming the set uses
    // (.001, .part001, .part1.zip); output is normalized to
    // .001 and the old naming is removed with the set.
    let first = existing.iter().find_map(|p| {
        let fname = p.file_name()?.to_string_lossy().into_owned();
        let (prefix, num, width, suffix, parsed_base) = parse_volume_name(&fname)?;
        (num == 1 && parsed_base.eq_ignore_ascii_case(&base_name))
            .then_some((p.clone(), prefix, width, suffix))
    });
    let sizes = {
        let requested = volume_sizes();
        if !requested.is_empty() {
            requested
        } else if let Some((first_path, _, _, _)) = &first {
            vec![fs::metadata(first_path).map(|m| m.len()).unwrap_or(0).max(1)]
        } else {
            return Err(bad(&format!("{} does not exist", base.display())));
        }
    };
    let tmp_dir = unique_temp_dir("rustrar-vol-update")?;
    let result = (|| -> io::Result<usize> {
        let tmp_arc = tmp_dir.join(&base_name);
        {
            let mut out = create_private_file(&tmp_arc)?;
            if let Some((_, prefix, width, suffix)) = &first {
                // Contiguous parts only: a gapped stale tail
                // beyond the real set is not reassembled (and
                // is removed below); a genuinely missing middle
                // part makes the gated update fail on the
                // truncated archive before anything is replaced.
                let mut part = 1u32;
                loop {
                    let p = dir.join(format!("{prefix}{part:0width$}{suffix}"));
                    if !p.is_file() {
                        break;
                    }
                    copy_cancel(&mut File::open(&p)?, &mut out)?;
                    part += 1;
                    if part > 10000 {
                        break;
                    }
                }
            } else if base.is_file() {
                copy_cancel(&mut File::open(&base)?, &mut out)?;
            } else if !existing.is_empty() {
                return Err(bad(&format!(
                    "missing first volume {} (only stale parts of {} remain)",
                    first_volume_path(&base).display(),
                    base.display()
                )));
            } else {
                return Err(bad(&format!("{} does not exist", base.display())));
            }
            out.flush()?;
        }
        // Gated update of the reassembled archive. Volume and
        // update env must not re-enter volume handling or force
        // a fresh recreate (-af) inside; freshen_only is the gate.
        let saved: Vec<(&str, Option<String>)> = [
            "RUSTAR_VOLUME", "RUSTAR_VOLUME_LIST", "RUSTAR_UPDATE",
            "RUSTAR_FRESHEN", "RUSTAR_CLI_ADD", "RUSTAR_FORCE_ADD",
            "RUSTAR_AF",
        ]
        .iter()
        .map(|k| (*k, env::var(k).ok()))
        .collect();
        for (k, _) in &saved {
            env::remove_var(k);
        }
        let updated = update_archive(&tmp_arc, inputs, freshen_only);
        for (k, v) in saved {
            match v {
                Some(v) => env::set_var(k, v),
                None => env::remove_var(k),
            }
        }
        updated?;
        // Comment/RR on the whole archive, before splitting;
        // the outer post_create skips them for a volume set.
        env::set_var("RUSTAR_VOLUME_TMP_POST", "1");
        let posted = post_create(&tmp_arc);
        env::remove_var("RUSTAR_VOLUME_TMP_POST");
        posted?;
        // Split into a temp parts dir first: a failure here
        // leaves the old set intact.
        let parts_dir = tmp_dir.join("parts");
        fs::create_dir(&parts_dir)?;
        let mut input = File::open(&tmp_arc)?;
        let total = input.metadata()?.len();
        if total == 0 {
            return Err(bad(&format!("{} is empty", base.display())));
        }
        let mut part = 1u32;
        let mut written = 0u64;
        let mut buf = vec![0u8; 1024 * 1024];
        while written < total {
            let size = volume_size_for(&sizes, part);
            let part_path = parts_dir.join(format!("{base_name}.{part:03}"));
            let mut out = create_new_file(&part_path)?;
            let mut remaining = size.min(total - written);
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let n = input.read(&mut buf[..want])?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                written += n as u64;
                remaining -= n as u64;
            }
            out.flush()?;
            part += 1;
        }
        drop(input);
        let count = part - 1;
        // Replace the whole old set (every naming, stale tail
        // included) plus any stale plain archive beside it.
        for p in &existing {
            let _ = fs::remove_file(p);
        }
        let _ = fs::remove_file(&base);
        for e in fs::read_dir(&parts_dir)?.flatten() {
            move_file(&e.path(), &dir.join(e.file_name()))?;
        }
        Ok(count as usize)
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    let count = result?;
    println!(
        "{} {} ({} volumes)",
        if freshen_only { "freshened" } else { "updated" },
        base.display(),
        count
    );
    Ok(())
}

pub fn delete_entries(path: &Path, names: &[String]) -> io::Result<()> {
    if let Ok(Format::Legacy(kind)) = detect(path) {
        return Err(bad(&format!("{} archives are unpack-only; entries cannot be deleted", kind.label())));
    }
    if matches!(detect(path), Ok(Format::Rar)) {
        let targets: Vec<String> = names
            .iter()
            .map(|n| normalize_entry_name(n).trim_end_matches('/').to_string())
            .collect();
        let removed = rewrite_rar_entries(path, |staging, infos| {
            let mut removed = 0usize;
            for t in &targets {
                let hit = infos.iter().any(|e| {
                    let n = e.name.trim_end_matches('/');
                    n == t || n.starts_with(&format!("{t}/"))
                });
                if hit {
                    let p = staging.join(t);
                    if p.is_dir() {
                        let _ = fs::remove_dir_all(&p);
                    } else {
                        let _ = fs::remove_file(&p);
                    }
                    removed += 1;
                }
            }
            if removed == 0 {
                return Err(bad(&format!("no matching entries in {}", path.display())));
            }
            Ok(removed)
        })?;
        println!("deleted {removed} entries from {}", path.display());
        return Ok(());
    }
    if is_volume_set(path) {
        return Err(bad("cannot modify a volume set in place; reassemble it first"));
    }
    let targets: Vec<String> = names.iter().map(|n| normalize_entry_name(n)).collect();
    let hit = |name: &str| {
        targets.iter().any(|t| {
            name == t
                || name == format!("{t}/")
                || (t.ends_with('/') && name.starts_with(t.as_str()))
                || name.starts_with(&format!("{t}/"))
        })
    };
    // Precheck: no match means no rewrite (trailers/duplicates intact).
    let records = zip_cd_records(path)?;
    if !records.iter().any(|r| hit(&r.name)) {
        return Err(bad(&format!("no matching entries in {}", path.display())));
    }
    let (copied, removed) = rewrite_zip_manual(
        path,
        |rec| if hit(&rec.name) { ZipKeep::Drop } else { ZipKeep::Keep },
        None,
        &[],
    )?;
    println!("deleted {removed} entries from {} ({copied} remain)", path.display());
    Ok(())
}

pub fn rename_entry(path: &Path, old: &str, new: &str) -> io::Result<()> {
    if let Ok(Format::Legacy(kind)) = detect(path) {
        return Err(bad(&format!("{} archives are unpack-only; entries cannot be renamed", kind.label())));
    }
    if is_volume_set(path) && !matches!(detect(path), Ok(Format::Rar)) {
        return Err(bad("cannot modify a volume set in place; reassemble it first"));
    }
    let old = normalize_entry_name(old).trim_end_matches('/').to_string();
    let new = normalize_entry_name(new).trim_end_matches('/').to_string();
    if old.is_empty() || new.is_empty() || old == new {
        return Err(bad("unsafe entry name"));
    }
    // Validate every component of the target with the
    // archive-internal check: any colon (ADS/drive, `a:b`
    // included) is rejected on every platform, as are
    // Windows-illegal characters, reserved device names, trailing
    // dot/space, traversal and empty/dot components. A plain Unix
    // `a\b` target stays legal there (literal backslash).
    for part in new.split('/') {
        check_component(part)
            .map_err(|_| bad(&format!("unsafe new entry name: {new}")))?;
    }
    if new.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
        return Err(bad(&format!("unsafe new entry name: {new}")));
    }
    safe_join(Path::new("."), &new)?;
    if new.starts_with(&format!("{old}/")) {
        return Err(bad("cannot rename an entry into its own subtree"));
    }
    let infos = list_entry_infos(path)?;
    let old_prefix = format!("{old}/");
    let new_prefix = format!("{new}/");
    let found = infos
        .iter()
        .any(|e| e.name.trim_end_matches('/') == old || e.name.starts_with(&old_prefix));
    if !found {
        // No rewrite on a missing entry.
        return Err(bad(&format!("entry {old} not found in {}", path.display())));
    }
    if matches!(detect(path), Ok(Format::Rar)) {
        // Rename onto an existing name replaces it, like the
        // original (interop rename-collide); repack preserves
        // solid/encryption/volumes.
        let (old_c, new_c) = (old.clone(), new.clone());
        rewrite_rar_entries(path, |staging, _infos| {
            let src = staging.join(&old_c);
            let dst = staging.join(&new_c);
            if !src.exists() && fs::symlink_metadata(&src).is_err() {
                return Err(bad(&format!("entry {old_c} not found")));
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            if dst.is_dir() {
                let _ = fs::remove_dir_all(&dst);
            } else {
                let _ = fs::remove_file(&dst);
            }
            fs::rename(&src, &dst)?;
            Ok(1)
        })?;
        println!("renamed {old} -> {new} in {}", path.display());
        return Ok(());
    }
    let is_dir_rename = infos.iter().any(|e| e.name.starts_with(&old_prefix));
    if infos.iter().any(|e| {
        (e.name.trim_end_matches('/') == new
            || (is_dir_rename && e.name.starts_with(&new_prefix)))
            && !e.name.starts_with(&old_prefix)
            && e.name.trim_end_matches('/') != old
    }) {
        return Err(bad(&format!("entry {new} already exists")));
    }
    let (_copied, changed) = rewrite_zip_manual(
        path,
        |rec| {
            let name = &rec.name;
            if name == &old {
                ZipKeep::Rename(new.clone())
            } else if name == &old_prefix {
                ZipKeep::Rename(new_prefix.clone())
            } else if name.starts_with(&old_prefix) {
                ZipKeep::Rename(format!("{new_prefix}{}", &name[old_prefix.len()..]))
            } else {
                ZipKeep::Keep
            }
        },
        None,
        &[],
    )?;
    if changed == 0 {
        return Err(bad(&format!("entry {old} not found in {}", path.display())));
    }
    println!("renamed {old} -> {new} in {}", path.display());
    Ok(())
}



fn disk_mtime_unix(path: &Path) -> i64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn system_time_unix(t: std::time::SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// (ctime, atime) of a disk path for -tsc/-tsa, unix seconds,
/// 0 when the platform/filesystem does not report them. Symlinks
/// report their own times, not the target's.
fn disk_ctime_atime(path: &Path, link: bool) -> (i64, i64) {
    let meta = if link {
        fs::symlink_metadata(path)
    } else {
        fs::metadata(path)
    };
    match meta {
        Ok(m) => (
            m.created().map(system_time_unix).unwrap_or(0),
            m.accessed().map(system_time_unix).unwrap_or(0),
        ),
        Err(_) => (0, 0),
    }
}

/// `u` update: add files that are new or newer than the archived copy.
/// `f` freshen: only replace entries already in the archive when newer.
pub fn update_zip(path: &Path, inputs: &[String], freshen_only: bool) -> io::Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    if !is_zip_name(&name) {
        return Err(bad("update/freshen currently supports ZIP archives"));
    }
    if is_volume_set(path) {
        return Err(bad("cannot update a volume set in place; reassemble it first"));
    }
    if !path.is_file() {
        if freshen_only {
            return Err(bad(&format!("{} does not exist", path.display())));
        }
        return create_archive(path, inputs);
    }
    ensure_unlocked(path)?;
    let entries = collect_entries(path, inputs)?;
    // Existing names/mtimes from the CD (legacy decoding, duplicates).
    let records = zip_cd_records(path)?;
    let mut existing: HashMap<String, (i64, u64)> = HashMap::new();
    for r in &records {
        let key = r.name.trim_end_matches('/').to_string();
        let slot = existing.entry(key).or_insert((r.mtime, r.uncomp));
        if r.mtime >= slot.0 {
            *slot = (r.mtime, r.uncomp);
        }
    }
    // Plain `a`/`m` (RUSTAR_FORCE_ADD) always replaces; `u`/`f` are
    // mtime-gated.
    let force_add = env::var("RUSTAR_FORCE_ADD").is_ok_and(|v| v == "1");
    let mut to_add: Vec<&CollectEntry> = Vec::new();
    for entry in &entries {
        match existing.get(entry.name.trim_end_matches('/')) {
            None => {
                if !freshen_only {
                    to_add.push(entry);
                }
            }
            Some(&(archived, archived_size)) => {
                // Size change at the same/older mtime is still
                // a change (smaller recreate): mtime-only gate
                // reported "already up to date" and kept the
                // old larger entry / stale volume tail.
                let size = fs::metadata(&entry.disk).map(|m| m.len()).unwrap_or(0);
                if force_add
                    || entry.is_dir
                    || entry.mtime > archived + 2
                    || size != archived_size
                {
                    to_add.push(entry);
                }
            }
        }
    }
    // -as: also drop existing entries not in the collected input
    // set, even when nothing needs adding.
    let collected_names: HashSet<String> = entries
        .iter()
        .map(|e| e.name.trim_end_matches('/').to_string())
        .collect();
    let stale: HashSet<String> = if as_active() {
        existing
            .keys()
            .filter(|k| !collected_names.contains(*k))
            .cloned()
            .collect()
    } else {
        HashSet::new()
    };
    if to_add.is_empty() && stale.is_empty() {
        println!("{} is already up to date", path.display());
        return Ok(());
    }
    let mut replace: HashSet<String> = to_add
        .iter()
        .map(|e| e.name.trim_end_matches('/').to_string())
        .collect();
    replace.extend(stale.iter().cloned());
    // -ver: replaced file entries are kept as name;1, name;2, ...
    // instead of dropped. Only file entries version (directories
    // have no previous content to keep). Duplicate copies of a
    // replaced name take consecutive version slots, and the existing
    // chain shifts past them; versions past the cap are dropped.
    let ver = ver_cap();
    let replaced_files: HashSet<String> = if ver.is_some() {
        to_add
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.name.trim_end_matches('/').to_string())
            .filter(|n| records.iter().any(|r| !r.is_dir && r.name.trim_end_matches('/') == n))
            .collect()
    } else {
        HashSet::new()
    };
    let mut dup_count: HashMap<String, u32> = HashMap::new();
    for r in &records {
        let key = r.name.trim_end_matches('/');
        if !r.is_dir && replaced_files.contains(key) {
            *dup_count.entry(key.to_string()).or_insert(0) += 1;
        }
    }
    // Manual append handles store/deflate/LZMA, with or without a
    // password (WinZip AES-256), preserving duplicates/legacy names.
    let manual_ok = matches!(
        method().as_deref(),
        None | Some("store") | Some("deflate") | Some("lzma2")
    );
    if ver.is_some() && !manual_ok {
        // The zip-crate rewrite cannot rename kept entries, so it
        // cannot rotate versions; refuse instead of dropping them.
        return Err(bad(
            "-ver with this method cannot rotate previous versions in a ZIP update; use store/deflate/lzma2 (password is fine)",
        ));
    }
    if manual_ok {
        let mut seen_replaced: HashMap<String, u32> = HashMap::new();
        let mut seen_versions: HashSet<String> = HashSet::new();
        rewrite_zip_manual(
            path,
            |rec| {
                let key = rec.name.trim_end_matches('/');
                if let Some(cap) = ver {
                    if !rec.is_dir && replaced_files.contains(key) {
                        let idx = {
                            let slot = seen_replaced.entry(key.to_string()).or_insert(0);
                            *slot += 1;
                            *slot
                        };
                        if cap.is_some_and(|n| idx > n) {
                            return ZipKeep::Drop;
                        }
                        return ZipKeep::Rename(version_name(key, idx));
                    }
                    if !rec.is_dir {
                        if let Some((base, k)) = parse_version_suffix(key) {
                            if replaced_files.contains(base) {
                                let shift = dup_count.get(base).copied().unwrap_or(1);
                                let new_k = k + shift;
                                if cap.is_some_and(|n| new_k > n)
                                    || !seen_versions.insert(version_name(base, new_k))
                                {
                                    return ZipKeep::Drop;
                                }
                                return ZipKeep::Rename(version_name(base, new_k));
                            }
                        }
                    }
                }
                if replace.contains(key) {
                    ZipKeep::Drop
                } else {
                    ZipKeep::Keep
                }
            },
            None,
            &to_add,
        )?;
    } else {
        // AES / other methods go through the zip crate, which cannot
        // represent duplicates or legacy names: refuse rather than
        // silently dropping/shifting entries.
        let mut seen_names: HashSet<String> = HashSet::new();
        let has_dup_or_legacy = records.iter().any(|r| {
            !seen_names.insert(r.name.clone()) || r.name_bytes != r.name.as_bytes()
        });
        if has_dup_or_legacy {
            return Err(bad(
                "cannot update this ZIP with a password/method change: it contains duplicate or legacy-encoded entries that would be lost",
            ));
        }
        warn_trailer_strip(path);
        let mut src = open_zip(path)?;
        let comment = src.comment().to_vec();
        let (tmp, tmp_file) = sibling_temp_file(path)?;
        let base_options = zip_base_options()?;
        let pw = password();
        let base_options = match pw.as_deref() {
            Some(pw) => base_options.with_aes_encryption(zip::AesMode::Aes256, pw),
            None => base_options,
        };
        let result = (|| -> io::Result<()> {
            let mut zip = zip::ZipWriter::new(tmp_file);
            for i in 0..src.len() {
                let ename = src.by_index_raw(i).map_err(io::Error::other)?.name().to_string();
                if replace.contains(ename.trim_end_matches('/')) {
                    continue;
                }
                let entry = zip_entry(&mut src, i)?;
                zip.raw_copy_file(entry).map_err(io::Error::other)?;
            }
            for entry in &to_add {
                let options = zip_entry_options(base_options.clone(), entry);
                if entry.is_dir {
                    let _ = zip.add_directory(&entry.name, options);
                } else {
                    zip.start_file(&entry.name, options).map_err(io::Error::other)?;
                    let mut f = entry_source(entry)?;
                    copy_cancel(&mut f, &mut zip)?;
                }
            }
            if !comment.is_empty() {
                zip.set_comment(String::from_utf8_lossy(&comment).into_owned());
            }
            zip.finish().map_err(io::Error::other)?;
            patch_zip_link_modes(&tmp, &to_add)?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        fs::rename(&tmp, path)?;
    }
    if !stale.is_empty() {
        println!("synchronized: removed {} stale entries from {}", stale.len(), path.display());
    }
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
    let stdout = io::stdout();
    let mut out = stdout.lock();
    copy_entry_to_writer(path, entry_name, &mut out)?;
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



/// HMAC over the first `len` bytes of a file, streamed.
fn hmac_sha256_file(key: &[u8; 32], path: &Path, len: u64) -> io::Result<[u8; 32]> {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    copy_file_prefix(path, len, &mut inner)?;
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    Ok(outer.finalize())
}

pub fn sign_archive(path: &Path) -> io::Result<()> {
    let pw = password().ok_or_else(|| bad("sign needs a password: -p<password>"))?;
    if detect(path)? != Format::Zip {
        return Err(bad("sign supports ZIP archives"));
    }
    ensure_unlocked(path)?;
    let file_len = fs::metadata(path)?.len();
    // Re-signing replaces only an outermost signature. A recovery
    // record stays and is covered by the signature, so protect+sign
    // stack in either order.
    let orig_len = sign_orig_len_at(path, file_len).unwrap_or(file_len);
    if orig_len < file_len {
        eprintln!("warning: existing signature replaced");
    }
    let mac = hmac_sha256_file(&derive_sign_key(&pw), path, orig_len)?;
    let (tmp, tmp_file) = sibling_temp_file(path)?;
    let result = (|| -> io::Result<()> {
        let mut out = io::BufWriter::new(tmp_file);
        copy_file_prefix(path, orig_len, &mut out)?;
        out.write_all(SIGN_MAGIC)?;
        out.write_all(&orig_len.to_le_bytes())?;
        out.write_all(&mac)?;
        out.flush()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path)?;
    println!(
        "signed {} (HMAC-SHA256 trailer, {} bytes total)",
        path.display(),
        orig_len + SIGN_FOOTER as u64
    );
    Ok(())
}

pub fn verify_archive(path: &Path) -> io::Result<()> {
    let pw = password().ok_or_else(|| bad("verify needs a password: -p<password>"))?;
    // Locate the signature in a possible trailer stack (either
    // order), reading only footers; HMAC itself is streamed.
    let file_len = fs::metadata(path)?.len();
    let mut len = file_len;
    let mut found: Option<(u64, [u8; 32])> = None;
    for _ in 0..4 {
        if len >= SIGN_FOOTER as u64 {
            let mut f = File::open(path)?;
            f.seek(SeekFrom::Start(len - SIGN_FOOTER as u64))?;
            let mut footer = vec![0u8; SIGN_FOOTER];
            f.read_exact(&mut footer)?;
            // Check the footer manually against the stack position.
            if &footer[..16] == SIGN_MAGIC {
                let orig = u64::from_le_bytes(footer[16..24].try_into().unwrap());
                if orig > 0 && orig + SIGN_FOOTER as u64 == len {
                    let mut mac = [0u8; 32];
                    mac.copy_from_slice(&footer[24..56]);
                    found = Some((orig, mac));
                    break;
                }
            }
        }
        // Strip one recovery trailer (only that layer) and look again.
        let Some(info) = recovery_info_at(path, len) else {
            break;
        };
        len = info.orig_len;
    }
    let (orig_len, expected) = found
        .ok_or_else(|| bad("no RustRAR signature trailer found (not signed, or truncated)"))?;
    let actual = hmac_sha256_file(&derive_sign_key(&pw), path, orig_len)?;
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

/// Stream the entry at position `index` (as reported by
/// EntryInfo.index from list_entry_infos) to `out`, for every format.
/// Duplicate names are independently addressable this way. Never
/// loads the entry into RAM; cancellation is polled between chunks.
/// Directory entries and out-of-range indices are errors.
pub fn copy_entry_by_index(
    path: &Path,
    index: usize,
    out: &mut dyn Write,
) -> io::Result<u64> {
    check_volume_path(path)?;
    if volume_parts(path).is_some() {
        return with_archive(path, |p| copy_entry_by_index(p, index, out));
    }
    check_cancel()?;
    match detect(path)? {
        Format::Zip => {
            let records = zip_cd_records(path)?;
            let rec = records
                .get(index)
                .ok_or_else(|| bad(&format!("entry index {index} out of range")))?;
            if rec.is_dir {
                return Err(bad(&format!("entry {} is a directory", rec.name)));
            }
            if rec.method == 99 {
                return copy_zip_raw_entry(path, rec, out);
            }
            if rec.flags & 0x01 != 0 {
                // ZipCrypto: go through the zip crate, picking the
                // same occurrence of this name as the CD record.
                let occurrence = records[..index]
                    .iter()
                    .filter(|r| r.name == rec.name)
                    .count();
                let mut z = open_zip(path)?;
                let mut seen = 0usize;
                for i in 0..z.len() {
                    let ename = z.by_index_raw(i).map_err(io::Error::other)?.name().to_string();
                    if ename == rec.name {
                        if seen == occurrence {
                            let mut e = zip_entry(&mut z, i)?;
                            return copy_cancel_limited(&mut e, out, rec.uncomp, &format!("corrupt ZIP entry {}", rec.name));
                        }
                        seen += 1;
                    }
                }
                return Err(bad("encrypted entry cannot be read (password required)"));
            }
            copy_zip_raw_entry(path, rec, out)
        }
        f if is_tar(f) => {
            // Hard-link entries store no data: resolve to the target
            // entry (chains included, bounded) and stream that.
            let mut want_index = Some(index);
            let mut want_name: Option<String> = None;
            for _ in 0..16 {
                let mut ar = tar::Archive::new(tar_reader(path, f)?);
                let mut resolved = false;
                for (i, e) in ar.entries()?.enumerate() {
                    let mut e = e?;
                    let name = decode_raw_name(&e.path_bytes());
                    let mine = want_index == Some(i)
                        || want_name.as_deref() == Some(name.trim_end_matches('/'));
                    if mine {
                        if e.header().entry_type().is_dir() {
                            return Err(bad("entry is a directory"));
                        }
                        if e.header().entry_type().is_hard_link() {
                            want_name = e
                                .link_name_bytes()
                                .map(|b| decode_raw_name(&b).trim_end_matches('/').to_string());
                            want_index = None;
                            resolved = true;
                            break;
                        }
                        return copy_cancel(&mut e, out);
                    }
                    check_cancel()?;
                }
                if !resolved {
                    break;
                }
            }
            Err(bad(&format!("entry index {index} out of range")))
        }
        Format::Rar => rar_copy_index_native(path, index, out),
        Format::Legacy(kind) => legacy::copy_entry(path, kind, index, out),
        Format::SevenZ => {
            validate_7z_header(path)?;
            let mut reader = sevenz_open(path)?;
            // for_each_entries does not iterate in archive().files
            // order (streamed entries come first), so resolve the
            // index to (name, occurrence) in listing order and pick
            // that occurrence during iteration. Duplicate-safe.
            let files = &reader.archive().files;
            let target = files
                .get(index)
                .ok_or_else(|| bad(&format!("entry index {index} out of range")))?;
            if target.is_directory() || is_sevenz_pad(target.name()) {
                return Err(bad(&format!(
                    "entry index {index} out of range or a directory"
                )));
            }
            let target_name = target.name().to_string();
            let occurrence = files[..index]
                .iter()
                .filter(|e| e.name() == target_name && !e.is_directory())
                .count();
            let mut seen = 0usize;
            let mut found: Option<u64> = None;
            let mut copy_err: Option<io::Error> = None;
            let result = reader.for_each_entries(|entry, r| {
                let mine = entry.name() == target_name
                    && !entry.is_directory()
                    && !is_sevenz_pad(entry.name())
                    && {
                        let hit = seen == occurrence;
                        seen += 1;
                        hit
                    };
                if mine {
                    match copy_cancel(r, &mut *out) {
                        Ok(n) => found = Some(n),
                        Err(e) => copy_err = Some(e),
                    }
                    Ok(false)
                } else {
                    copy_cancel(r, &mut io::sink())?;
                    Ok(true)
                }
            });
            if let Some(e) = copy_err {
                return Err(e);
            }
            result.map_err(io::Error::other)?;
            found.ok_or_else(|| {
                bad(&format!("entry index {index} out of range or a directory"))
            })
        }
        f => {
            // Single compressed stream: the one entry is index 0.
            if index != 0 {
                return Err(bad(&format!("entry index {index} out of range")));
            }
            let file = File::open(path)?;
            let mut reader: Box<dyn Read> = match f {
                Format::Gz => Box::new(flate2::read::MultiGzDecoder::new(file)),
                Format::Bz2 => Box::new(bzip2::read::MultiBzDecoder::new(file)),
                Format::Xz => Box::new(xz2::read::XzDecoder::new_multi_decoder(file)),
                Format::Zst => Box::new(zstd::Decoder::new(file)?),
                _ => return Err(bad("entry access supports zip, tar, rar and 7z archives")),
            };
            copy_cancel(&mut reader, out)
        }
    }
}

/// Stream one entry to `out`: exact name wins over suffix match,
/// first duplicate wins, legacy names match their decoded form.
/// Never loads the entry into RAM.
fn copy_entry_to_writer(
    path: &Path,
    entry_name: &str,
    out: &mut dyn Write,
) -> io::Result<u64> {
    let wanted = normalize_entry_name(entry_name);
    // Resolve exact-vs-suffix against the listing first, then stream
    // that exact occurrence by index (duplicate-safe).
    let infos = list_entry_infos(path)?;
    // `p` takes a mask, matched case-insensitively like the
    // original on Windows (interop wild-stdout-extract-rr:
    // exact-name lookup missed the entry entirely).
    let norm = |n: &str| normalize_entry_name(n).trim_end_matches('/').to_string();
    let chosen = infos
        .iter()
        .find(|e| !e.is_dir && norm(&e.name).eq_ignore_ascii_case(&wanted))
        .or_else(|| {
            infos.iter().find(|e| {
                !e.is_dir
                    && norm(&e.name)
                        .to_lowercase()
                        .ends_with(&format!("/{}", wanted.to_lowercase()))
            })
        })
        .or_else(|| {
            infos
                .iter()
                .find(|e| !e.is_dir && mask_matches(&wanted, &norm(&e.name), false))
        })
        .or_else(|| {
            infos.iter().find(|e| {
                !e.is_dir
                    && norm(&e.name)
                        .rsplit('/')
                        .next()
                        .is_some_and(|base| mask_matches(&wanted, base, false))
            })
        })
        .ok_or_else(|| {
            bad(&format!(
                "entry {wanted} not found (entries: {})",
                infos
                    .iter()
                    .take(20)
                    .map(|e| e.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
    copy_entry_by_index(path, chosen.index, out)
}

pub fn read_entry_bytes(path: &Path, entry_name: &str) -> io::Result<Vec<u8>> {
    // Cap in-memory reads; large entries must be extracted/streamed.
    let infos = list_entry_infos(path)?;
    let wanted = normalize_entry_name(entry_name);
    if let Some(info) = infos
        .iter()
        .find(|e| e.name == wanted && !e.is_dir)
        .or_else(|| infos.iter().find(|e| !e.is_dir && e.name.ends_with(&format!("/{wanted}"))))
    {
        if info.size > 256 * 1024 * 1024 {
            return Err(bad(&format!(
                "entry {} is too large to load into memory ({} bytes); extract it instead",
                info.name, info.size
            )));
        }
    }
    let mut bytes = Vec::new();
    {
        let mut lw = LimitWriter {
            inner: &mut bytes,
            limit: 256 * 1024 * 1024,
            written: 0,
            what: format!("entry {entry_name}"),
        };
        copy_entry_to_writer(path, entry_name, &mut lw)?;
    }
    Ok(bytes)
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
    cmd.env_remove("RUSTAR_PASSWORD");
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| bad(&format!("cannot open {}: {e}", path.display())))
}

pub fn view_entry(path: &Path, entry_name: &str, open: bool) -> io::Result<PathBuf> {
    let normalized = normalize_entry_name(entry_name);
    let base = normalized
        .rsplit('/')
        .next()
        .unwrap_or("entry")
        .to_string();
    check_component_extract(&base)?;
    if open {
        let ext = base.rsplit('.').next().unwrap_or("").to_lowercase();
        if ["exe", "bat", "cmd", "com", "scr", "msi", "ps1", "vbs", "js", "sh", "appimage"].contains(&ext.as_str()) {
            return Err(bad(&format!("refusing to auto-open executable entry {base}; extract it explicitly if you trust it")));
        }
    }
    let dir = unique_temp_dir("rustrar-view")?;
    let out = dir.join(&base);
    let mut f = create_new_file(&out)?;
    copy_entry_to_writer(path, entry_name, &mut f)?;
    drop(f);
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
    if mode == ListMode::Normal && !entry_selection_active() {
        return list(path);
    }
    // Filtered listing of a volume set: reassemble first so the
    // ZIP payload verification below sees a single file.
    if entry_selection_active() && volume_parts(path).is_some() {
        return with_archive(path, |p| list_mode(p, mode));
    }
    let (entries, corrupt_msg) = list_entry_infos_inner(path, false)?;
    let entries = filter_entries_by_selection(entries);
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
            if all && !env::var("RUSTAR_C_OFF").is_ok_and(|v| v == "1") {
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
                if let Some(digest) = &e.blake2 {
                    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                    println!("BLAKE2: {hex}");
                }
                println!();
            }
            println!("{shown} entries, {total} bytes unpacked");
        }
        ListMode::Normal => {
            // Only reached with selection switches active (the
            // unfiltered path is list()); same columns, filtered
            // rows, totals over what is shown.
            println!("{:>12} {:>12}  Name", "Size", "Packed");
            for e in &entries {
                println!(
                    "{:>12} {:>12}  {}{}",
                    e.size,
                    e.packed.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                    sanitize_display(e.name.trim_end_matches('/')),
                    if e.is_dir { "/" } else { "" }
                );
            }
            println!("{} files", files.len());
        }
    }
    if let Some(msg) = corrupt_msg {
        return Err(bad(&msg));
    }
    // Filtered normal listing keeps list()'s ZIP payload CRC
    // verification over the whole archive, excluded entries
    // included: filtering the display must not hide corruption.
    if mode == ListMode::Normal && matches!(detect(path)?, Format::Zip) {
        verify_zip_payloads(path, &zip_cd_records(path)?)?;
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
            if env::var("RUSTAR_LISTFILES").is_ok_and(|v| v == "0") {
                out.push(input.clone());
            } else if (input.contains('*') || input.contains('?')) && !Path::new(input).exists() {
                // Wildcard expansion (archive masks, *.* default).
                let (dir, pat) = match input.rsplit_once(['/', '\\']) {
                    Some((d, p)) => (if d.is_empty() { "." } else { d }, p),
                    None => (".", input.as_str()),
                };
                let mut matched: Vec<String> = Vec::new();
                if let Ok(rd) = fs::read_dir(dir) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if filter_matches(pat, &name) || pat == "*.*" {
                            matched.push(if dir == "." { name } else { format!("{dir}/{name}") });
                        }
                    }
                }
                matched.sort();
                if matched.is_empty() { out.push(input.clone()); } else { out.extend(matched); }
            } else if let Some(file) = input.strip_prefix('@').filter(|f| !f.is_empty()) {
                let raw = fs::read(file)
                    .map_err(|e| bad(&format!("cannot read list file @{file}: {e}")))?;
                if raw.len() > 16 * 1024 * 1024 {
                    return Err(bad(&format!("list file @{file} too large (>16 MiB)")));
                }
                // Decode under -scl charset (default: legacy name
                // decode instead of failing/lossy). Preserve
                // leading/trailing spaces in filenames: only CR is
                // stripped, one surrounding quote pair is removed,
                // ';' comments only at col 0.
                let text = decode_sc(&raw, 'L', &format!("list file @{file}"))?;
                let lines: Vec<String> = text
                    .split('\n')
                    .map(|l| l.strip_suffix('\r').unwrap_or(l))
                    .filter(|l| !l.is_empty() && !l.starts_with(';'))
                    .map(|l| {
                        if l.len() >= 2 && l.starts_with('"') && l.ends_with('"') {
                            l[1..l.len() - 1].to_string()
                        } else {
                            l.to_string()
                        }
                    })
                    .filter(|l| !l.is_empty())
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
    // Arm the -u/-f extraction gate for this command only;
    // internal extraction (repack, convert, SFX) never sees it.
    env::set_var("RUSTAR_EXTRACT_GATE", "1");
    let result = extract_cmd_inner(args, keep_paths);
    env::remove_var("RUSTAR_EXTRACT_GATE");
    result
}

fn extract_cmd_inner(args: &[String], keep_paths: bool) -> io::Result<()> {
    let archive = Path::new(req(args, 1)?);
    if let Ok(mdx) = env::var("RUSTAR_DICT_X") {
        let limit: u64 = mdx.parse().unwrap_or(0);
        if limit > 0 {
            // -mdx caps extraction dictionary memory; refuse archives
            // whose declared dictionary exceeds it (entry infos carry
            // packed sizes; dictionary check via env for decoders).
            env::set_var("RUSTAR_DICT_X_LIMIT", limit.to_string());
            if limit < 128 * 1024 {
                return Err(bad("-mdx extraction dictionary must be at least 128k"));
            }
        }
    }
    if env::var("RUSTAR_VD").is_ok_and(|v| v == "1") {
        // -vd handled in finish_extract via env (destination wipe
        // of matching files before extraction).
        env::set_var("RUSTAR_VD_ACTIVE", "1");
    }
    let rest = expand_listfiles(&args[2..])?;
    if env::var("RUSTAR_SO").is_ok_and(|v| v == "1") {
        // -so: every operand is an entry filter, never a destination;
        // file data goes to stdout with no messages mixed in.
        return extract_to_stdout(archive, &rest);
    }
    if let Ok(op) = env::var("RUSTAR_OP") {
        if !op.is_empty() {
            // -op<path>: the output directory comes from the switch,
            // so every operand is an entry filter, never a destination.
            let mut dest = PathBuf::from(op);
            if env::var("RUSTAR_AD").is_ok_and(|v| v == "1") {
                dest.push(archive_dest_name(archive));
            }
            return finish_extract(archive, dest, keep_paths, &rest);
        }
    }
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
    let dest_dir = if env::var("RUSTAR_AD").is_ok_and(|v| v == "1") {
        dest_dir.join(archive_dest_name(archive))
    } else {
        dest_dir
    };
    finish_extract(archive, dest_dir, keep_paths, &filters)
}

fn finish_extract(archive: &Path, dest: PathBuf, keep_paths: bool, filters: &[String]) -> io::Result<()> {
    #[cfg(not(windows))]
    if oc_active() {
        return Err(bad("-oc sets the NTFS Compressed attribute and is not available on this platform"));
    }
    #[cfg(not(windows))]
    if os_active() {
        return Err(bad("-os restores NTFS alternate data streams and is not available on this platform"));
    }
    #[cfg(not(unix))]
    if ow_active() {
        return Err(bad("-ow restores the Unix owner/group (uid/gid) and is not available on this platform"));
    }
    // -ow: stored owner/group per entry, applied after extraction
    // (like -oi modes). Entries without stored ids are left alone;
    // a chown failure (usually missing privilege) is reported.
    let ow_infos: Vec<(String, Option<u32>, Option<u32>)> = if ow_active() {
        list_entry_infos(archive)
            .map(|infos| {
                infos
                    .iter()
                    .filter(|e| e.uid.is_some() || e.gid.is_some())
                    .filter(|e| filters.is_empty() || filters.iter().any(|f| filter_matches(f, &e.name)))
                    .map(|e| (e.name.clone(), e.uid, e.gid))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let oi_infos: Vec<(String, u32)> = if ow_active() {
        list_entry_infos(archive).map(|infos| infos.iter().filter(|e| !e.is_dir && e.mode != 0).map(|e| (e.name.clone(), e.mode)).collect()).unwrap_or_default()
    } else { Vec::new() };
    let names: Vec<String> = if oc_active() {
        list_entry_infos(archive).map(|infos| infos.iter().filter(|e| !e.is_dir).map(|e| e.name.clone()).collect()).unwrap_or_default()
    } else { Vec::new() };
    extract_filtered(archive, dest.clone(), keep_paths, filters)?;
    #[cfg(unix)]
    for (name, mode) in &oi_infos {
        use std::os::unix::fs::PermissionsExt;
        let rel = if keep_paths { name.clone() } else { name.rsplit('/').next().unwrap_or(name).to_string() };
        let p = dest.join(rel);
        if p.is_file() {
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(mode & 0o7777));
        }
    }
    if oc_active() {
        for name in names {
            let rel = if keep_paths { name.clone() } else { name.rsplit('/').next().unwrap_or(&name).to_string() };
            let p = dest.join(rel);
            if p.is_file() { set_ntfs_compressed(&p); }
        }
    }
    let mut ow_failures: Vec<String> = Vec::new();
    for (name, uid, gid) in &ow_infos {
        let rel = if keep_paths {
            name.trim_end_matches('/').to_string()
        } else {
            name.trim_end_matches('/').rsplit('/').next().unwrap_or(name).to_string()
        };
        let p = dest.join(rel);
        if p.exists() {
            if let Err(e) = apply_owner(&p, *uid, *gid) {
                ow_failures.push(format!("{name}: {e}"));
            }
        }
    }
    if !ow_failures.is_empty() {
        return Err(bad(&format!(
            "-ow could not restore owner/group for {} entr{} ({}); files were extracted",
            ow_failures.len(),
            if ow_failures.len() == 1 { "y" } else { "ies" },
            ow_failures.join("; ")
        )));
    }
    Ok(())
}

/// -so: stream selected file entries to stdout in archive order
/// (duplicates included, by index). Directories carry no data and
/// are skipped; no match is an error, never empty success.
fn extract_to_stdout(path: &Path, filters: &[String]) -> io::Result<()> {
    let infos = list_entry_infos(path)?;
    let selected: Vec<&EntryInfo> = infos
        .iter()
        .filter(|e| {
            !e.is_dir
                && (filters.is_empty() || filters.iter().any(|f| filter_matches(f, &e.name)))
                && entry_selection_accepts(&e.name, e.is_dir, e.size, e.mtime)
        })
        .collect();
    if selected.is_empty() {
        return Err(bad(&format!(
            "no file entries match {}",
            if filters.is_empty() {
                "the selection switches".to_string()
            } else {
                filters.join(", ")
            }
        )));
    }
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for entry in selected {
        copy_entry_by_index(path, entry.index, &mut out)?;
    }
    out.flush()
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
    if filters.is_empty() && !entry_selection_active() {
        return extract(path, dest, keep_paths);
    }
    let infos = list_entry_infos(path)?;
    let selected: Vec<&EntryInfo> = infos
        .iter()
        .filter(|e| {
            (filters.is_empty() || filters.iter().any(|f| filter_matches(f, &e.name)))
                && entry_selection_accepts(&e.name, e.is_dir, e.size, e.mtime)
        })
        .collect();
    if selected.is_empty() {
        return Err(bad(&format!(
            "no entries match {}",
            if filters.is_empty() {
                "the selection switches".to_string()
            } else {
                filters.join(", ")
            }
        )));
    }
    fs::create_dir_all(&dest)
        .map_err(|e| bad(&format!("cannot create destination {}: {e}", dest.display())))?;
    let mut stats = Stats::default();
    let mut seen_targets: HashSet<u64> = HashSet::new();
    let mut deferred_hard_links: Vec<(String, String)> = Vec::new();
    for entry in selected {
        if entry.hard_link && ol_mode().as_deref() != Some("skip") {
            if let Some(link) = &entry.link_target {
                if !hard_link_source_ready(&dest, link, keep_paths) {
                    deferred_hard_links.push((entry.name.clone(), link.clone()));
                    continue;
                }
            }
        }
        let result = (|| -> io::Result<bool> {
            let target = target_for(&dest, &entry.name, keep_paths, entry.is_dir)?;
            if entry.is_dir {
                fs::create_dir_all(&target)?;
                return Ok(true);
            }
            if !claim_target(&mut seen_targets, &target, &entry.name) {
                return Ok(false);
            }
            if entry.hard_link {
                let link = entry.link_target.clone().unwrap_or_default();
                return finish_hard_link_extract(&dest, &target, &link, &entry.name, keep_paths);
            }
            if entry.mode & 0o170000 == 0o120000 {
                // Symlink entry: RAR extracts by default, other
                // formats need -ol; -ol- skips, -ola allows absolute.
                let default = matches!(detect(path)?, Format::Rar);
                if !extract_links_allowed(default) {
                    println!("skipping link {}", entry.name);
                    return Ok(false);
                }
                let link = match &entry.link_target {
                    Some(t) => t.clone(),
                    None => {
                        if entry.size > 64 * 1024 {
                            println!(
                                "skipping oversized symlink {} ({} bytes)",
                                entry.name, entry.size
                            );
                            return Ok(false);
                        }
                        let mut bytes = Vec::new();
                        {
                            let mut lw = LimitWriter { inner: &mut bytes, limit: 64 * 1024, written: 0, what: format!("symlink {}", entry.name) };
                            copy_entry_by_index(path, entry.index, &mut lw)?;
                        }
                        String::from_utf8_lossy(&bytes).into_owned()
                    }
                };
                return finish_link_extract(&dest, &target, &link, &entry.name);
            }
            let Some(target) = resolve_target_mtime(&target, Some(entry.mtime))? else {
                return Ok(false);
            };
            // Stream (never whole-entry RAM), create_new so a planted
            // symlink is not followed; re-check escape after parents.
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            // Second resolve only without the gate: gate-passed
            // older destination was already removed above, and
            // re-resolving would freshen-skip the now-missing
            // target and lose the file entirely.
            let target = if extract_gate().is_some() {
                target
            } else {
                let Some(target) = resolve_target(&target)? else {
                    return Ok(false);
                };
                target
            };
            match fs::symlink_metadata(&target) {
                Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
                    if !force() {
                        eprintln!("warning: skipping {} (exists)", target.display());
                        return Ok(false);
                    }
                    fs::remove_file(&target)?;
                }
                Ok(_) if !force() => {
                    eprintln!("warning: skipping {} (exists, use -o+ to overwrite)", target.display());
                    return Ok(false);
                }
                Ok(_) => {
                    fs::remove_file(&target)?;
                }
                Err(_) => {}
            }
            let mut out = create_new_file(&target)?;
            let copied = copy_entry_by_index(path, entry.index, &mut out);
            drop(out);
            if let Err(e) = copied {
                let _ = fs::remove_file(&target);
                return Err(e);
            }
            #[cfg(unix)]
            if entry.mode != 0 {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(
                    &target,
                    fs::Permissions::from_mode(entry.mode & 0o7777),
                );
            }
            apply_entry_times(&target, entry.mtime, entry.ctime, entry.atime);
            println!("{}", target.display());
            Ok(true)
        })();
        match result {
            Ok(true) => stats.ok += 1,
            Ok(false) => stats.skipped += 1,
            Err(e) => stats.fail(&entry.name, &e),
        }
    }
    retry_deferred_hard_links(&dest, keep_paths, deferred_hard_links, &mut seen_targets, &mut stats);
    stats.finish("extract")
}

/// m/mf: archive, then delete the sources — only after the archive was
/// created/updated successfully. mf stores files only and keeps folders.
/// Verify every collected file is in the archive (name + size, and
/// with check_mtime also not older than the source, so a freshen
/// skip of a newer same-size file never counts as archived).
/// Returns the first unarchived entry's disk path.
fn unarchived_entry(
    archive: &Path,
    collected: &[CollectEntry],
    check_mtime: bool,
) -> io::Result<Option<PathBuf>> {
    // Volumes: the set is listed via its first part.
    let list_path = if archive.is_file() {
        archive.to_path_buf()
    } else if rar_part_path(archive, 1).is_file() {
        rar_part_path(archive, 1)
    } else {
        PathBuf::from(format!("{}.001", archive.display()))
    };
    let infos = list_entry_infos(&list_path)?;
    for entry in collected.iter().filter(|e| !e.is_dir) {
        let archived = infos
            .iter()
            .find(|i| i.name.trim_end_matches('/') == entry.name.trim_end_matches('/'));
        let ok = match archived {
            Some(info) => {
                (entry.link_target.is_some()
                    || entry.hard_link.is_some()
                    || fs::metadata(&entry.disk).map(|m| m.len()).unwrap_or(u64::MAX)
                        == info.size)
                    && (!check_mtime || info.mtime + 2 >= entry.mtime)
            }
            None => false,
        };
        if !ok {
            return Ok(Some(entry.disk.clone()));
        }
    }
    Ok(None)
}

/// -dr/-dw: how archived sources are deleted. -dr sends them to
/// the Recycle Bin / Trash, -dw overwrites their data first.
/// Both imply deletion after archiving (like -df) and also modify
/// the m/mf move commands. None = plain delete (-df / m default).
fn delete_mode() -> Option<String> {
    env::var("RUSTAR_DELETE_MODE").ok().filter(|v| v == "recycle" || v == "wipe")
}

/// Percent-encode an absolute path for a freedesktop .trashinfo
/// Path= line (unreserved bytes and '/' stay literal).
#[cfg(unix)]
fn trash_path_encode(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut out = String::new();
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// -dr on Unix: freedesktop Trash ($XDG_DATA_HOME/Trash or
/// ~/.local/share/Trash) with files/ + info/*.trashinfo, unique
/// names on collision, copy fallback across filesystems. The
/// source is removed only after the trash copy is in place.
#[cfg(unix)]
pub(crate) fn recycle_file(path: &Path) -> io::Result<()> {
    let data_home = match env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => {
            let home = env::var_os("HOME").filter(|v| !v.is_empty()).ok_or_else(|| {
                bad("-dr: neither XDG_DATA_HOME nor HOME is set; cannot find the Trash")
            })?;
            PathBuf::from(home).join(".local/share")
        }
    };
    let files_dir = data_home.join("Trash/files");
    let info_dir = data_home.join("Trash/info");
    fs::create_dir_all(&files_dir)?;
    fs::create_dir_all(&info_dir)?;
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "file".to_string());
    let abs = canonical_or_abs(path);
    let (y, mo, d, h, mi, s) = civil_parts(now_unix());
    let info_text = format!(
        "[Trash Info]\nPath={}\nDeletionDate={y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}\n",
        trash_path_encode(&abs)
    );
    // Claim a unique name via create_new on the .trashinfo file.
    let mut name = base.clone();
    let mut n = 0u32;
    let info_path = loop {
        let candidate = info_dir.join(format!("{name}.trashinfo"));
        if !files_dir.join(&name).exists() && !files_dir.join(&name).is_symlink() {
            match OpenOptions::new().write(true).create_new(true).open(&candidate) {
                Ok(mut f) => {
                    f.write_all(info_text.as_bytes())?;
                    break candidate;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        n += 1;
        if n > 9999 {
            return Err(bad("-dr: too many same-named files already in the Trash"));
        }
        name = format!("{base}.{n}");
    };
    let dest = files_dir.join(&name);
    let moved = fs::rename(path, &dest).or_else(|_| {
        // Cross-filesystem: copy (following no links: a symlink is
        // recreated as a symlink), then remove the source.
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(path)?;
            std::os::unix::fs::symlink(&target, &dest)?;
        } else {
            fs::copy(path, &dest)?;
        }
        fs::remove_file(path)
    });
    if let Err(e) = moved {
        let _ = fs::remove_file(&dest);
        let _ = fs::remove_file(&info_path);
        return Err(e);
    }
    Ok(())
}

/// -dr on Windows: shell Recycle Bin via SHFileOperationW with
/// FOF_ALLOWUNDO. Declared directly to avoid depending on which
/// windows-crate features are enabled.
#[cfg(windows)]
pub(crate) fn recycle_file(path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)]
    struct ShFileOpStructW {
        hwnd: *mut core::ffi::c_void,
        w_func: u32,
        p_from: *const u16,
        p_to: *const u16,
        f_flags: u16,
        f_any_operations_aborted: i32,
        h_name_mappings: *mut core::ffi::c_void,
        lpsz_progress_title: *const u16,
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHFileOperationW(op: *mut ShFileOpStructW) -> i32;
    }
    const FO_DELETE: u32 = 0x0003;
    const FOF_SILENT: u16 = 0x0004;
    const FOF_NOCONFIRMATION: u16 = 0x0010;
    const FOF_ALLOWUNDO: u16 = 0x0040;
    const FOF_NOERRORUI: u16 = 0x0400;
    let abs = canonical_or_abs(path);
    // pFrom is a double-null-terminated list of paths.
    let mut from: Vec<u16> = abs.as_os_str().encode_wide().collect();
    from.push(0);
    from.push(0);
    let mut op = ShFileOpStructW {
        hwnd: std::ptr::null_mut(),
        w_func: FO_DELETE,
        p_from: from.as_ptr(),
        p_to: std::ptr::null(),
        f_flags: FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI,
        f_any_operations_aborted: 0,
        h_name_mappings: std::ptr::null_mut(),
        lpsz_progress_title: std::ptr::null(),
    };
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc != 0 || op.f_any_operations_aborted != 0 {
        return Err(bad(&format!(
            "-dr: Recycle Bin refused {} (shell error {rc})",
            path.display()
        )));
    }
    if path.exists() || path.is_symlink() {
        return Err(bad(&format!("-dr: {} is still present after recycling", path.display())));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn recycle_file(_path: &Path) -> io::Result<()> {
    Err(bad("-dr (Recycle Bin) is not supported on this platform; source kept"))
}

/// -dw: overwrite a regular file's data (zero, 0xFF, random
/// passes, each flushed to disk), truncate, then delete. A
/// symlink is unlinked only, never followed, so its target is
/// untouched. A multiply-hard-linked file is unlinked only with
/// a warning: wiping through one name would destroy the data
/// still reachable through the others. If overwriting fails the
/// file is kept (possibly partially wiped) and the error is
/// reported, never silently plain-deleted as if wiped.
fn wipe_file(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return fs::remove_file(path);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            eprintln!(
                "warning: {} has {} hard links; unlinking this name only, data kept via the others (-dw)",
                path.display(),
                meta.nlink()
            );
            return fs::remove_file(path);
        }
    }
    // A read-only file must become writable to be wiped.
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(perms.mode() | 0o200);
        }
        #[cfg(not(unix))]
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    let len = meta.len();
    let mut file = OpenOptions::new().write(true).open(path)?;
    let mut buf = vec![0u8; 64 * 1024];
    for pass in 0..3 {
        file.seek(SeekFrom::Start(0))?;
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(buf.len() as u64) as usize;
            match pass {
                0 => buf[..chunk].fill(0),
                1 => buf[..chunk].fill(0xFF),
                _ => getrandom::fill(&mut buf[..chunk]).map_err(io::Error::other)?,
            }
            file.write_all(&buf[..chunk])?;
            remaining -= chunk as u64;
        }
        file.sync_all()?;
    }
    file.set_len(0)?;
    file.sync_all()?;
    drop(file);
    fs::remove_file(path)
}

/// Delete collected sources (files, then now-empty folders deepest
/// first). Only called after verification; the archive itself is
/// never a collected entry and is guarded again here. -dr sends
/// files to the Recycle Bin/Trash, -dw wipes them first; folders
/// (empty by then) are removed plainly in every mode.
fn delete_collected_sources(archive: &Path, collected: &[CollectEntry]) -> usize {
    let archive_abs = canonical_or_abs(archive);
    let mode = delete_mode();
    let mut deleted = 0usize;
    for entry in collected.iter().filter(|e| !e.is_dir) {
        if canonical_or_abs(&entry.disk) == archive_abs {
            continue;
        }
        let result = match mode.as_deref() {
            Some("recycle") => recycle_file(&entry.disk),
            Some("wipe") => wipe_file(&entry.disk),
            _ => fs::remove_file(&entry.disk),
        };
        match result {
            Ok(()) => deleted += 1,
            Err(e) => eprintln!("warning: could not delete {}: {e}", entry.disk.display()),
        }
    }
    let mut dirs: Vec<&CollectEntry> = collected.iter().filter(|e| e.is_dir).collect();
    dirs.sort_by_key(|e| std::cmp::Reverse(e.disk.components().count()));
    for entry in dirs {
        if fs::remove_dir(&entry.disk).is_err() && entry.disk.is_dir() {
            eprintln!("warning: folder kept (not empty): {}", entry.disk.display());
        }
    }
    deleted
}

/// -df/-dr/-dw: run an archiving operation, then delete the
/// sources that verifiably landed in the archive (plainly, to the
/// Recycle Bin, or wiped). Without any of them, just run it.
/// Nothing is deleted if archiving or verification fails.
fn archive_maybe_delete(
    archive: &Path,
    inputs: &[String],
    op: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if !env::var("RUSTAR_DF").is_ok_and(|v| v == "1") && delete_mode().is_none() && !ac_active() {
        return op();
    }
    let collected = collect_entries(archive, inputs)?;
    op()?;
    if let Some(missing) = unarchived_entry(archive, &collected, true)? {
        return Err(bad(&format!(
            "{} was not archived into {}; source files kept",
            missing.display(),
            archive.display()
        )));
    }
    if ac_active() && delete_mode().is_none() && !env::var("RUSTAR_DF").is_ok_and(|v| v == "1") {
        for e in &collected {
            if !e.is_dir { clear_archive_bit(&e.disk); }
        }
        return Ok(());
    }
    let deleted = delete_collected_sources(archive, &collected);
    let how = match delete_mode().as_deref() {
        Some("recycle") => "-dr, to Recycle Bin",
        Some("wipe") => "-dw, wiped",
        _ => "-df",
    };
    println!("deleted {deleted} archived files ({how})");
    Ok(())
}

fn move_cmd(archive: &Path, inputs: &[String], mf: bool) -> io::Result<()> {
    let prev_files_only = env::var("RUSTAR_FILES_ONLY").ok();
    let prev_cli_add = env::var("RUSTAR_CLI_ADD").ok();
    let restore_env = |prev_files_only: &Option<String>, prev_cli_add: &Option<String>| {
        match prev_files_only {
            Some(v) => env::set_var("RUSTAR_FILES_ONLY", v),
            None => env::remove_var("RUSTAR_FILES_ONLY"),
        }
        match prev_cli_add {
            Some(v) => env::set_var("RUSTAR_CLI_ADD", v),
            None => env::remove_var("RUSTAR_CLI_ADD"),
        }
    };
    if mf {
        env::set_var("RUSTAR_FILES_ONLY", "1");
    }
    env::set_var("RUSTAR_CLI_ADD", "1");
    // Collect first (validates inputs, records exactly what will be
    // archived); nothing is deleted if creation fails.
    let collected = match collect_entries(archive, inputs) {
        Ok(c) => c,
        Err(e) => {
            restore_env(&prev_files_only, &prev_cli_add);
            return Err(e);
        }
    };
    let created = create_archive(archive, inputs);
    restore_env(&prev_files_only, &prev_cli_add);
    created?;
    // Verify every collected file is actually in the archive (name
    // and size) before deleting anything: an up-to-date skip or a
    // name collision must never delete an unarchived source.
    if let Some(missing) = unarchived_entry(archive, &collected, false)? {
        return Err(bad(&format!(
            "{} was not archived into {}; source files kept",
            missing.display(),
            archive.display()
        )));
    }
    let deleted = delete_collected_sources(archive, &collected);
    println!("moved {deleted} files to {}", archive.display());
    Ok(())
}

/// u/f dispatch with post switches (-z/-rr/-t/-sfx) honored once.
fn update_cmd(archive: &Path, inputs: &[String], freshen_only: bool) -> io::Result<()> {
    env::remove_var("RUSTAR_POST_DONE");
    validate_create_switches(archive)?;
    capture_preserve_service(archive);
    // -tk: keep the original archive time across the update.
    let tk_mtime = if env::var("RUSTAR_TK").is_ok_and(|v| v == "1") && archive.is_file() {
        Some(disk_mtime_unix(archive))
    } else {
        None
    };
    // Solid/encrypted/volume RAR update repacks like append
    // (interop mutate-solid-enc-vol: `u` on a volume set was
    // refused while `a`/`rn`/`d` on the same set worked). The
    // set may be named by its base (vol.rar, which does not
    // exist as a file) rather than its first part; resolve to
    // the first part so `u -v<size> vol.rar` updates the set
    // at the requested volume size instead of failing rc7.
    let set_path;
    let archive = if !archive.is_file()
        && native_rar_volumes(archive)
        && first_volume_path(archive).is_file()
    {
        set_path = first_volume_path(archive);
        &set_path
    } else if archive.is_file() {
        // Byte-split set named by its first part (vol.zip.001):
        // normalize to the base so post switches target the set,
        // not part 1. A lone first part holding the whole
        // archive is not is_volume_set (it parses complete), so
        // also normalize when no plain base archive exists
        // beside it; otherwise u/f on it fell through to the
        // in-place ZIP update and failed the name check rc7.
        let fname = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
        match parse_volume_name(&fname) {
            Some((_, num, _, _, base))
                if num == 1
                    && (is_zip_name(&base) || ends_with_ci(&base, ".7z") || is_tar_name(&base))
                    && (is_volume_set(archive) || !archive.with_file_name(&base).exists()) =>
            {
                set_path = archive.with_file_name(base);
                &set_path
            }
            _ => archive,
        }
    } else {
        archive
    };
    let updated = if archive.is_file()
        && matches!(detect(archive), Ok(Format::Rar))
        && (is_volume_set(archive)
            || volume_size().is_some()
            || rar5_service::service_info(archive).main_flags & 0x0004 != 0
            || password().is_some())
    {
        append_rar_repack_gated(archive, inputs, Some(freshen_only))
    } else if !native_rar_volumes(archive)
        && ((!archive.is_file() && first_volume_path(archive).is_file())
            || (archive.is_file() && volume_size().is_some()))
    {
        // Byte-split set named by its base (vol.zip, parts
        // .001... beside it), or a plain archive the update
        // splits with -v: gated update + resplit, stale tail
        // removed. This used to fall into update_archive and
        // fail rc7 ("cannot update a volume set in place" /
        // does-not-exist), leaving the old parts stale.
        update_split_volume_set(archive, inputs, freshen_only)
    } else {
        update_archive(archive, inputs, freshen_only)
    };
    restore_tsp_sources();
    updated?;
    if env::var("RUSTAR_POST_DONE").is_err() {
        post_create(archive)?;
    }
    if env::var("RUSTAR_TL").is_ok_and(|v| v == "1") && !env::var("RUSTAR_DA").is_ok_and(|v| v == "1") {
        if let Some(latest) = env_i64("RUSTAR_TL_MTIME") {
            if archive.exists() {
                set_mtime(archive, latest);
            }
        }
    }
    if let Some(mtime) = tk_mtime {
        if archive.exists() {
            set_mtime(archive, mtime);
        }
    }
    Ok(())
}

/// Add-dialog update modes for an existing archive, any creatable
/// format (RAR/ZIP/7z/TAR family): 1 = add and update (new or
/// newer), 2 = freshen existing only, 3 = synchronize contents
/// (update + delete entries not in the input set). Mode 0 (add and
/// replace) is a fresh create and stays with the caller. RAR
/// solid/encrypted/volume sets repack; ZIP rewrites in place;
/// 7z/TAR rebuild from surviving entries. Legacy unpack-only
/// formats are refused clearly.
pub fn add_update_archive(archive: &Path, inputs: &[String], mode: usize) -> io::Result<()> {
    if let Ok(Format::Legacy(kind)) = detect(archive) {
        return Err(bad(&format!(
            "{} archives are unpack-only and cannot be updated",
            kind.label()
        )));
    }
    let prev_as = env::var("RUSTAR_AS").ok();
    if mode == 3 {
        env::set_var("RUSTAR_AS", "1");
    }
    let result = update_cmd(archive, inputs, mode == 2);
    match prev_as {
        Some(v) => env::set_var("RUSTAR_AS", v),
        None => env::remove_var("RUSTAR_AS"),
    }
    result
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
    if is_volume_set(archive) {
        return Err(bad("cannot update a volume set in place; reassemble it first"));
    }
    // Explicit -af<format> names the product format: recreate it
    // fresh instead of updating the stale archive in place and
    // carrying its entries over (same rule as `a -afrar`).
    if env::var("RUSTAR_AF").is_ok_and(|v| !v.is_empty()) {
        let prev_update = env::var("RUSTAR_UPDATE").ok();
        let prev_freshen = env::var("RUSTAR_FRESHEN").ok();
        let prev_cli_add = env::var("RUSTAR_CLI_ADD").ok();
        env::remove_var("RUSTAR_UPDATE");
        env::remove_var("RUSTAR_FRESHEN");
        env::remove_var("RUSTAR_CLI_ADD");
        let r = create_archive_inner(archive, inputs);
        match prev_update {
            Some(v) => env::set_var("RUSTAR_UPDATE", v),
            None => env::remove_var("RUSTAR_UPDATE"),
        }
        match prev_freshen {
            Some(v) => env::set_var("RUSTAR_FRESHEN", v),
            None => env::remove_var("RUSTAR_FRESHEN"),
        }
        match prev_cli_add {
            Some(v) => env::set_var("RUSTAR_CLI_ADD", v),
            None => env::remove_var("RUSTAR_CLI_ADD"),
        }
        return r;
    }
    let name = archive.file_name().unwrap_or_default().to_string_lossy().into_owned();
    if oh_active() && !ends_with_ci(&name, ".rar") && !is_tar_name(&name) {
        return Err(bad(
            "-oh hard links are only supported for TAR and RAR archives (ZIP/7z have no hard-link entries)",
        ));
    }
    if en_active() && !ends_with_ci(&name, ".rar") {
        return Err(bad("-en (no end of archive block) is only supported for RAR archives"));
    }
    if en_active()
        && (env::var("RUSTAR_RR").is_ok_and(|v| v != "0") || comment_requested())
    {
        return Err(bad("-en cannot be combined with -rr or -z"));
    }
    // The existing archive's actual format wins over its name:
    // ZIP bytes in a .rar name update as ZIP and keep their stale
    // entries, never silently convert to RAR5 (or vice versa).
    let detected = detect(archive).ok();
    if detected == Some(Format::Zip) || (detected.is_none() && is_zip_name(&name)) {
        return update_zip(archive, inputs, freshen_only);
    }
    let is_rar = detected == Some(Format::Rar)
        || (detected.is_none() && ends_with_ci(&name, ".rar"));
    let is_7z = detected == Some(Format::SevenZ)
        || (detected.is_none() && ends_with_ci(&name, ".7z"));
    let is_tar_name = detected.is_some_and(is_tar)
        || (detected.is_none() && is_tar_name(&name));
    if !is_rar && !is_7z && !is_tar_name {
        return Err(bad("update/freshen supports ZIP, RAR, 7z and TAR archives"));
    }
    if is_rar && password().is_some() {
        return Err(bad("updating a RAR archive with a password would drop encryption; refused"));
    }
    let existing = list_entry_infos(archive)?;
    let collected = collect_entries(archive, inputs)?;
    // Plain `a`/`m` always replaces; `u`/`f` are mtime-gated.
    let force_add = env::var("RUSTAR_FORCE_ADD").is_ok_and(|v| v == "1");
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
                let size = fs::metadata(&entry.disk).map(|m| m.len()).unwrap_or(0);
                if force_add
                    || entry.is_dir
                    || entry.mtime > old.mtime + 2
                    || size != old.size
                {
                    incoming.push(entry);
                }
            }
        }
    }
    let incoming_names: HashSet<String> = incoming.iter().map(|e| e.name.trim_end_matches('/').to_string()).collect();
    // -as: surviving entries must also be in the collected input
    // set; stale entries are removed even if nothing is incoming.
    let collected_names: HashSet<String> = collected
        .iter()
        .map(|e| e.name.trim_end_matches('/').to_string())
        .collect();
    let stale_count = if as_active() {
        existing
            .iter()
            .filter(|e| !collected_names.contains(e.name.trim_end_matches('/')))
            .count()
    } else {
        0
    };
    if incoming.is_empty() && stale_count == 0 && !en_active() {
        println!("{} is already up to date", archive.display());
        return Ok(());
    }
    if stale_count > 0 {
        println!("synchronized: removed {stale_count} stale entries from {}", archive.display());
    }
    // First duplicate wins among surviving entries.
    // -ver: a replaced file entry survives renamed to name;1 (its
    // duplicates take consecutive slots), and the existing version
    // chain shifts past them; versions past the cap are dropped.
    // Each kept entry carries the name it gets in the rebuilt
    // archive, which differs from its current name only here.
    let ver = ver_cap();
    let replaced_files: HashSet<String> = if ver.is_some() {
        incoming
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.name.trim_end_matches('/').to_string())
            .filter(|n| {
                existing
                    .iter()
                    .any(|e| !e.is_dir && e.name.trim_end_matches('/') == n)
            })
            .collect()
    } else {
        HashSet::new()
    };
    let mut dup_count: HashMap<String, u32> = HashMap::new();
    for e in &existing {
        let key = e.name.trim_end_matches('/');
        if !e.is_dir && replaced_files.contains(key) {
            *dup_count.entry(key.to_string()).or_insert(0) += 1;
        }
    }
    let mut kept_seen: HashSet<String> = HashSet::new();
    let mut seen_replaced: HashMap<String, u32> = HashMap::new();
    let mut kept: Vec<(&EntryInfo, String)> = Vec::new();
    for e in &existing {
        let key = e.name.trim_end_matches('/');
        if as_active() && !collected_names.contains(key) {
            continue;
        }
        if let Some(cap) = ver {
            if !e.is_dir && replaced_files.contains(key) {
                let idx = {
                    let slot = seen_replaced.entry(key.to_string()).or_insert(0);
                    *slot += 1;
                    *slot
                };
                if cap.is_some_and(|n| idx > n) {
                    continue;
                }
                let new_name = version_name(key, idx);
                if kept_seen.insert(new_name.clone()) {
                    kept.push((e, new_name));
                }
                continue;
            }
            if !e.is_dir {
                if let Some((base, k)) = parse_version_suffix(key) {
                    if replaced_files.contains(base) {
                        let shift = dup_count.get(base).copied().unwrap_or(1);
                        let new_k = k + shift;
                        if cap.is_some_and(|n| new_k > n) {
                            continue;
                        }
                        let new_name = version_name(base, new_k);
                        if kept_seen.insert(new_name.clone()) {
                            kept.push((e, new_name));
                        }
                        continue;
                    }
                }
            }
        }
        if incoming_names.contains(key) {
            continue;
        }
        if kept_seen.insert(key.to_string()) {
            kept.push((e, e.name.clone()));
        }
    }
    // Stage surviving entries on disk (streamed), preserving
    // mode/mtime/link target, then rebuild beside the original.
    let tmp_dir = unique_temp_dir("rustrar-update")?;
    let result = (|| -> io::Result<usize> {
        let mut merged: Vec<CollectEntry> = Vec::new();
        for (i, (old, merged_name)) in kept.iter().enumerate() {
            let staged = tmp_dir.join(format!("entry-{i}"));
            if old.is_dir {
                fs::create_dir(&staged)?;
                merged.push(CollectEntry {
                    disk: staged,
                    name: merged_name.trim_end_matches('/').to_string(),
                    is_dir: true,
                    mode: if old.mode == 0 { 0o755 } else { old.mode },
                    mtime: old.mtime,
                    ctime: old.ctime,
                    atime: old.atime,
                    link_target: None,
                    uid: old.uid.unwrap_or(0),
                    gid: old.gid.unwrap_or(0),
                    hard_link: None,
                });
            } else if old.mode & 0o170000 == 0o120000 {
                // Symlink entry: header target (TAR/RAR5) or entry
                // content (ZIP/7z, older RAR).
                let target = match &old.link_target {
                    Some(t) => t.clone(),
                    None => {
                        let target_bytes = read_entry_bytes(archive, &old.name)?;
                        String::from_utf8_lossy(&target_bytes).into_owned()
                    }
                };
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &staged)?;
                #[cfg(not(unix))]
                {
                    let mut f = create_new_file(&staged)?;
                    f.write_all(target.as_bytes())?;
                }
                merged.push(CollectEntry {
                    disk: staged,
                    name: merged_name.clone(),
                    is_dir: false,
                    mode: old.mode,
                    mtime: old.mtime,
                    ctime: old.ctime,
                    atime: old.atime,
                    link_target: Some(target),
                    uid: old.uid.unwrap_or(0),
                    gid: old.gid.unwrap_or(0),
                    hard_link: None,
                });
            } else {
                let mut f = create_new_file(&staged)?;
                copy_entry_to_writer(archive, &old.name, &mut f)?;
                drop(f);
                merged.push(CollectEntry {
                    disk: staged,
                    name: merged_name.clone(),
                    is_dir: false,
                    mode: if old.mode == 0 { 0o644 } else { old.mode },
                    mtime: old.mtime,
                    ctime: old.ctime,
                    atime: old.atime,
                    link_target: None,
                    // Kept hard links stay links; the post-pass
                    // below drops the link if its target vanished.
                    uid: old.uid.unwrap_or(0),
                    gid: old.gid.unwrap_or(0),
                    hard_link: if old.hard_link && merged_name == &old.name { old.link_target.clone() } else { None },
                });
            }
        }
        let added = incoming.iter().filter(|e| !e.is_dir).count();
        for entry in &incoming {
            merged.push(CollectEntry {
                disk: entry.disk.clone(),
                name: entry.name.clone(),
                is_dir: entry.is_dir,
                mode: entry.mode,
                mtime: entry.mtime,
                ctime: entry.ctime,
                atime: entry.atime,
                link_target: entry.link_target.clone(),
                uid: entry.uid,
                gid: entry.gid,
                hard_link: entry.hard_link.clone(),
            });
        }
        // A hard link whose target is not in the rebuilt archive
        // (replaced/filtered away) is stored as a regular copy:
        // its staged/incoming disk file still holds the content.
        let merged_names: HashSet<String> = merged
            .iter()
            .map(|e| e.name.trim_end_matches('/').to_string())
            .collect();
        for entry in merged.iter_mut() {
            if let Some(target) = &entry.hard_link {
                if target.trim_end_matches('/') == entry.name.trim_end_matches('/')
                    || !merged_names.contains(target.trim_end_matches('/'))
                {
                    entry.hard_link = None;
                }
            }
        }
        let (tmp_archive, tmp_file) = sibling_temp_file(archive)?;
        drop(tmp_file);
        let built = if is_rar {
            create_rar5(&tmp_archive, &merged)
        } else if is_7z {
            create_7z(&tmp_archive, &merged)
        } else {
            // Keep the detected TAR compression variant even when
            // the archive name does not carry it.
            let tar_name = match detected {
                Some(Format::TarGz) => "archive.tar.gz",
                Some(Format::TarBz2) => "archive.tar.bz2",
                Some(Format::TarXz) => "archive.tar.xz",
                Some(Format::TarZst) => "archive.tar.zst",
                _ => name.as_str(),
            };
            create_tar(&tmp_archive, &merged, tar_name)
        };
        if let Err(e) = built {
            let _ = fs::remove_file(&tmp_archive);
            return Err(e);
        }
        replace_file(&tmp_archive, archive)?;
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


/// rr[N] command / protect: add a recovery record; rr0 removes it.
fn rr_cmd(path: &Path, percent: u32) -> io::Result<()> {
    if percent > 1000 {
        return Err(bad("rr percent must be 0-1000"));
    }
    if percent == 0 {
        ensure_unlocked(path)?;
        // Native RAR5 RR block first (quick-open is preserved and
        // regenerated so its offsets stay true).
        let service = rar5_service::service_info(path);
        let mut removed_native = false;
        if service.is_rar5 && service.rr_percent.is_some() {
            let file_len = fs::metadata(path)?.len();
            if sign_orig_len_at(path, file_len).is_some() {
                return Err(bad(
                    "archive carries a signature trailer; removing the recovery record would invalidate it (remove the signature first)",
                ));
            }
            rar5_service::rebuild(
                path,
                &rar5_service::ServicePlan {
                    qo: None,
                    rr: Some(None),
                    comment: None,
                    lock: None,
                },
            )?;
            removed_native = true;
        }
        let file_len = fs::metadata(path)?.len();
        // Remove only an outermost trailer recovery record. A
        // signature over a recovery record covers it, so removing
        // the record would silently invalidate/drop the
        // signature: refuse clearly.
        let Some(info) = recovery_info_at(path, file_len) else {
            if sign_orig_len_at(path, file_len)
                .is_some_and(|n| recovery_info_at(path, n).is_some())
            {
                return Err(bad(
                    "recovery record is under a signature trailer; re-sign after removing it is not possible without dropping the signature",
                ));
            }
            if removed_native {
                println!("recovery record removed from {}", path.display());
            } else {
                println!("{} has no recovery record", path.display());
            }
            return Ok(());
        };
        let bare = info.orig_len;
        // Removing the record: stream the prefix to a unique
        // sibling temp and rename (never write through a symlink).
        let (tmp, tmp_file) = sibling_temp_file(path)?;
        let result = (|| -> io::Result<()> {
            let mut out = io::BufWriter::new(tmp_file);
            copy_file_prefix(path, bare, &mut out)?;
            out.flush()
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        fs::rename(&tmp, path)?;
        println!("recovery record removed from {}", path.display());
        return Ok(());
    }
    protect(path, percent)
}

/// ch: change archive parameters. Switches may come before the archive
/// (parsed into env) or after it (parsed here): -rr[N], -qo[-], -k,
/// -z[file], -sfx. At least one change is required.
fn ch_cmd(args: &[String]) -> io::Result<()> {
    let archive = Path::new(req(args, 1)?);
    for a in &args[2..] {
        if let Some(pct) = a.strip_prefix("-rr") {
            env::set_var("RUSTAR_RR", rr_percent(pct)?.to_string());
        } else if a == "-qo" || a == "-qo+" || a == "-qo-" {
            env::set_var("RUSTAR_QO", if a.ends_with('-') { "0" } else { "1" });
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
            return Err(bad(&format!("unknown ch switch {a} (use -rr[N], -qo[-], -k, -z[file], -sfx)")));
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
    if let Ok(qo) = env::var("RUSTAR_QO") {
        if detect(archive)? != Format::Rar {
            return Err(bad("-qo quick-open information is only supported for RAR archives"));
        }
        ensure_unlocked(archive)?;
        rar5_service::rebuild(
            archive,
            &rar5_service::ServicePlan {
                qo: Some(qo == "1"),
                rr: None,
                comment: None,
                lock: None,
            },
        )?;
        println!(
            "quick-open information {} {}",
            if qo == "1" { "added to" } else { "removed from" },
            archive.display()
        );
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
        return Err(bad("ch needs a change: -rr[N] recovery record, -qo[-] quick-open, -k lock, -z[file] comment, or -sfx convert"));
    }
    Ok(())
}

/// cw: write the archive comment to a file (or stdout without a file).
fn cw_cmd(path: &Path, out: Option<&Path>) -> io::Result<()> {
    let text = get_comment(path)?
        .filter(|t| !t.is_empty())
        .ok_or_else(|| bad(&format!("{} has no archive comment", path.display())))?;
    // Encode before touching the output: a character the -scc
    // charset cannot represent fails without creating a file.
    let bytes = encode_sc(&format!("{text}\n"), 'C', false)?;
    match out {
        Some(out) => {
            if fs::symlink_metadata(out).is_ok() && !force() {
                return Err(bad(&format!("{} already exists (use -y to overwrite)", out.display())));
            }
            atomic_write(out, &bytes)?;
            println!("comment written to {}", out.display());
            Ok(())
        }
        None => {
            // Comment data, not a message: written raw even under
            // -idq/-inul, in the -scc charset when given.
            flush_stdout();
            io::stdout().write_all(&bytes)?;
            io::stdout().flush()?;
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
            let eocd = parse_zip_eocd(path)
                .ok_or_else(|| bad("not a readable ZIP archive"))?;
            let raw = decode_raw_name(&eocd.comment);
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

#[allow(dead_code)] // extra-area range kept for header parity
struct Rar5Header {
    start: usize,
    header_end: usize, // end of header, start of data area
    data_end: usize,
    htype: u64,
    name: Option<String>,
    extra: Option<(usize, usize)>, // extra-area byte range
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
#[allow(dead_code)] // in-memory twin of rar5_headers_file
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
        let mut extra_size = 0usize;
        if hflags & 0x0001 != 0 {
            match read_vint(data, &mut hp) {
                Some(v) => extra_size = v as usize,
                None => break,
            }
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
        let extra = if extra_size > 0 && header_end >= extra_size {
            Some((header_end - extra_size, header_end))
        } else {
            None
        };
        out.push(Rar5Header { start, header_end, data_end, htype, name, extra });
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

/// Map of RAR5 link entry name -> (target, is_hard_link), from
/// redirection extra records (type 5; redirection type 4 = hard
/// link, 1/2/3 = symlink/junction). Reads only headers, seeking
/// over data areas.
/// One merged header scan for redirection (type 5) and time
/// (type 3) extra records. Extract used to walk every header
/// twice (two seeks + allocation per header per scan); this is
/// one walk, reused header buffer, no re-seek for the header body.
fn rar5_scan_metadata(
    path: &Path,
) -> (
    HashMap<String, (String, bool)>,
    HashMap<String, (i64, i64, i64)>,
) {
    let mut links = HashMap::new();
    let mut times = HashMap::new();
    let Ok(mut f) = File::open(path) else {
        return (links, times);
    };
    // SFX prefix: the archive may start at an offset.
    let offset = rar_offset(path).unwrap_or(0);
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return (links, times);
    }
    let mut sig = [0u8; 8];
    if f.read_exact(&mut sig).is_err() || &sig != b"Rar!\x1a\x07\x01\x00" {
        return (links, times);
    }
    let mut header: Vec<u8> = Vec::new();
    let mut pos: u64 = offset + 8;
    loop {
        if f.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        // Header CRC (4) + size vint (<=10) + header (capped 1 MiB).
        let mut prefix = [0u8; 14];
        let Ok(n) = f.read(&mut prefix) else { break };
        if n < 5 {
            break;
        }
        let mut p = 4usize;
        let Some(hsize) = read_vint(&prefix[..n], &mut p) else { break };
        if hsize > 1024 * 1024 {
            break;
        }
        let header_start = pos + p as u64;
        header.clear();
        header.resize(hsize as usize, 0);
        // Prefix already holds the first n-p header bytes.
        let have = (n - p).min(header.len());
        header[..have].copy_from_slice(&prefix[p..p + have]);
        if f.seek(SeekFrom::Start(header_start + have as u64)).is_err()
            || f.read_exact(&mut header[have..]).is_err()
        {
            break;
        }
        let mut hp = 0usize;
        let (Some(htype), Some(hflags)) =
            (read_vint(&header, &mut hp), read_vint(&header, &mut hp))
        else {
            break;
        };
        let mut extra_size = 0usize;
        if hflags & 0x0001 != 0 {
            match read_vint(&header, &mut hp) {
                Some(v) => extra_size = v as usize,
                None => break,
            }
        }
        let mut data_size = 0u64;
        if hflags & 0x0002 != 0 {
            match read_vint(&header, &mut hp) {
                Some(v) => data_size = v,
                None => break,
            }
        }
        if htype == 2 && extra_size > 0 && extra_size <= header.len() {
            let extra = &header[header.len() - extra_size..];
            // Entry name.
            let name = (|| -> Option<String> {
                let mut fp = hp;
                let file_flags = read_vint(&header, &mut fp)?;
                read_vint(&header, &mut fp)?;
                read_vint(&header, &mut fp)?;
                if file_flags & 0x0002 != 0 {
                    fp += 4;
                }
                if file_flags & 0x0004 != 0 {
                    fp += 4;
                }
                read_vint(&header, &mut fp)?;
                read_vint(&header, &mut fp)?;
                let name_len = read_vint(&header, &mut fp)? as usize;
                let bytes = header.get(fp..fp + name_len)?;
                Some(normalize_entry_name(&decode_raw_name(bytes)))
            })();
            // Extra records: size vint, type vint, body.
            let mut ep = 0usize;
            while ep < extra.len() {
                let Some(rec_size) = read_vint(extra, &mut ep) else { break };
                let rec_start = ep;
                let rec_end = rec_start.saturating_add(rec_size as usize);
                if rec_end > extra.len() {
                    break;
                }
                let mut rp = rec_start;
                if let Some(rec_type) = read_vint(extra, &mut rp) {
                    if rec_type == 3 {
                        // Time record: flags, then m/c/a values.
                        let parsed = (|| -> Option<(i64, i64, i64)> {
                            let flags = read_vint(extra, &mut rp)?;
                            let count = (flags & 0x07).count_ones() as usize;
                            let unix = rec_end - rp == count * 4;
                            let mut take = |bit: u64| -> Option<i64> {
                                if flags & bit == 0 {
                                    return Some(0);
                                }
                                if unix {
                                    let b = extra.get(rp..rp + 4)?;
                                    rp += 4;
                                    Some(u32::from_le_bytes(b.try_into().unwrap()) as i64)
                                } else {
                                    let b = extra.get(rp..rp + 8)?;
                                    rp += 8;
                                    let raw = u64::from_le_bytes(b.try_into().unwrap());
                                    Some(((raw / 10_000_000).saturating_sub(11644473600)) as i64)
                                }
                            };
                            Some((take(0x01)?, take(0x02)?, take(0x04)?))
                        })();
                        if let (Some(name), Some(t)) = (&name, parsed) {
                            times.entry(name.clone()).or_insert(t);
                        }
                    } else if rec_type == 5 {
                        // Redirection: type, flags, name length, name.
                        let parsed = (|| -> Option<(String, bool)> {
                            let redir_type = read_vint(extra, &mut rp)?;
                            let _redir_flags = read_vint(extra, &mut rp)?;
                            let name_len = read_vint(extra, &mut rp)? as usize;
                            let bytes = extra.get(rp..rp + name_len)?;
                            Some((decode_raw_name(bytes), redir_type == 4))
                        })();
                        if let (Some(name), Some(target)) = (&name, parsed) {
                            links.entry(name.clone()).or_insert(target);
                        }
                    }
                }
                ep = rec_end;
            }
        }
        if htype == 5 || htype == 4 {
            break;
        }
        let next = header_start + hsize + data_size;
        if next <= pos {
            break;
        }
        pos = next;
    }
    (links, times)
}

fn rar5_link_targets(path: &Path) -> HashMap<String, (String, bool)> {
    rar5_scan_metadata(path).0
}

/// -tsc/-tsa: entry name -> (mtime, ctime, atime) from RAR5
/// extra-area time records (type 3), unix seconds, 0 = not stored.
/// The records are parsed directly, like the redirection
/// records above.
fn rar5_entry_times(path: &Path) -> HashMap<String, (i64, i64, i64)> {
    let mut out = HashMap::new();
    let Ok(mut f) = File::open(path) else { return out };
    let mut sig = [0u8; 8];
    if f.read_exact(&mut sig).is_err() || &sig != b"Rar!\x1a\x07\x01\x00" {
        return out;
    }
    let mut pos: u64 = 8;
    loop {
        if f.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        // Header CRC (4) + size vint (<=10) + header (capped 1 MiB).
        let mut prefix = [0u8; 14];
        let Ok(n) = f.read(&mut prefix) else { break };
        if n < 5 {
            break;
        }
        let mut p = 4usize;
        let Some(hsize) = read_vint(&prefix[..n], &mut p) else { break };
        if hsize > 1024 * 1024 {
            break;
        }
        let header_start = pos + p as u64;
        let mut header = vec![0u8; hsize as usize];
        if f.seek(SeekFrom::Start(header_start)).is_err()
            || f.read_exact(&mut header).is_err()
        {
            break;
        }
        let mut hp = 0usize;
        let (Some(htype), Some(hflags)) =
            (read_vint(&header, &mut hp), read_vint(&header, &mut hp))
        else {
            break;
        };
        let mut extra_size = 0usize;
        if hflags & 0x0001 != 0 {
            match read_vint(&header, &mut hp) {
                Some(v) => extra_size = v as usize,
                None => break,
            }
        }
        let mut data_size = 0u64;
        if hflags & 0x0002 != 0 {
            match read_vint(&header, &mut hp) {
                Some(v) => data_size = v,
                None => break,
            }
        }
        if htype == 2 && extra_size > 0 && extra_size <= header.len() {
            let extra = &header[header.len() - extra_size..];
            // Entry name.
            let name = (|| -> Option<String> {
                let mut fp = hp;
                let file_flags = read_vint(&header, &mut fp)?;
                read_vint(&header, &mut fp)?;
                read_vint(&header, &mut fp)?;
                if file_flags & 0x0002 != 0 {
                    fp += 4;
                }
                if file_flags & 0x0004 != 0 {
                    fp += 4;
                }
                read_vint(&header, &mut fp)?;
                read_vint(&header, &mut fp)?;
                let name_len = read_vint(&header, &mut fp)? as usize;
                let bytes = header.get(fp..fp + name_len)?;
                Some(normalize_entry_name(&decode_raw_name(bytes)))
            })();
            // Extra records: size vint, type vint, body.
            let mut ep = 0usize;
            while ep < extra.len() {
                let Some(rec_size) = read_vint(extra, &mut ep) else { break };
                let rec_start = ep;
                let rec_end = rec_start.saturating_add(rec_size as usize);
                if rec_end > extra.len() {
                    break;
                }
                let mut rp = rec_start;
                if let Some(rec_type) = read_vint(extra, &mut rp) {
                    if rec_type == 3 {
                        // Time record: flags (bit0 mtime, bit1 ctime,
                        // bit2 atime, bit3 Unix format), then one
                        // value per set bit in m/c/a order: u32 unix
                        // seconds, or u64 FILETIME without bit3.
                        let parsed = (|| -> Option<(i64, i64, i64)> {
                            let flags = read_vint(extra, &mut rp)?;
                            let count = (flags & 0x07).count_ones() as usize;
                            let unix = rec_end - rp == count * 4;
                            let mut take = |bit: u64| -> Option<i64> {
                                if flags & bit == 0 {
                                    return Some(0);
                                }
                                if unix {
                                    let b = extra.get(rp..rp + 4)?;
                                    rp += 4;
                                    Some(u32::from_le_bytes(b.try_into().unwrap()) as i64)
                                } else {
                                    let b = extra.get(rp..rp + 8)?;
                                    rp += 8;
                                    let raw = u64::from_le_bytes(b.try_into().unwrap());
                                    Some(((raw / 10_000_000).saturating_sub(11644473600)) as i64)
                                }
                            };
                            Some((take(0x01)?, take(0x02)?, take(0x04)?))
                        })();
                        if let (Some(name), Some(times)) = (&name, parsed) {
                            out.entry(name.clone()).or_insert(times);
                        }
                    }
                }
                ep = rec_end;
            }
        }
        if htype == 5 || htype == 4 {
            break;
        }
        let next = header_start + hsize + data_size;
        if next <= pos {
            break;
        }
        pos = next;
    }
    out
}

/// Walk RAR5 headers from disk, seeking over data areas (never
/// loads the whole archive).
fn rar5_headers_file(path: &Path) -> Vec<Rar5Header> {
    let mut out = Vec::new();
    let Ok(mut f) = File::open(path) else { return out };
    // SFX payloads start after the stub; header positions stay
    // absolute so comment rewrite preserves the stub prefix.
    let payload_off = rar_offset(path).unwrap_or(0);
    if f.seek(SeekFrom::Start(payload_off)).is_err() {
        return out;
    }
    let mut sig = [0u8; 8];
    if f.read_exact(&mut sig).is_err() || &sig != b"Rar!\x1a\x07\x01\x00" {
        return out;
    }
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut pos: u64 = payload_off + 8;
    loop {
        if f.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        let mut prefix = [0u8; 14];
        let Ok(n) = f.read(&mut prefix) else { break };
        if n < 5 {
            break;
        }
        let mut p = 4usize;
        let Some(hsize) = read_vint(&prefix[..n], &mut p) else { break };
        if hsize > 1024 * 1024 {
            break;
        }
        let header_start = pos + p as u64;
        let header_end = header_start + hsize;
        if header_end > file_len {
            break;
        }
        let mut header = vec![0u8; hsize as usize];
        if f.seek(SeekFrom::Start(header_start)).is_err()
            || f.read_exact(&mut header).is_err()
        {
            break;
        }
        let mut hp = 0usize;
        let (Some(htype), Some(hflags)) =
            (read_vint(&header, &mut hp), read_vint(&header, &mut hp))
        else {
            break;
        };
        let mut extra_size = 0usize;
        if hflags & 0x0001 != 0 {
            match read_vint(&header, &mut hp) {
                Some(v) => extra_size = v as usize,
                None => break,
            }
        }
        let mut data_size = 0u64;
        if hflags & 0x0002 != 0 {
            match read_vint(&header, &mut hp) {
                Some(v) => data_size = v,
                None => break,
            }
        }
        let data_end = header_end + data_size;
        if data_end > file_len {
            break;
        }
        let name = if htype == 2 || htype == 3 {
            (|| -> Option<String> {
                let mut fp = hp;
                let file_flags = read_vint(&header, &mut fp)?;
                read_vint(&header, &mut fp)?;
                read_vint(&header, &mut fp)?;
                if file_flags & 0x0002 != 0 {
                    fp += 4;
                }
                if file_flags & 0x0004 != 0 {
                    fp += 4;
                }
                read_vint(&header, &mut fp)?;
                read_vint(&header, &mut fp)?;
                let name_len = read_vint(&header, &mut fp)? as usize;
                let bytes = header.get(fp..fp + name_len)?;
                Some(decode_raw_name(bytes))
            })()
        } else {
            None
        };
        let extra = if extra_size > 0 && hsize as usize >= extra_size {
            Some((
                (header_end as usize) - extra_size,
                header_end as usize,
            ))
        } else {
            None
        };
        out.push(Rar5Header {
            start: pos as usize,
            header_end: header_end as usize,
            data_end: data_end as usize,
            htype,
            name,
            extra,
        });
        if htype == 5 || htype == 4 || data_end <= pos {
            break;
        }
        pos = data_end;
    }
    out
}

fn rar_get_comment(path: &Path) -> io::Result<Option<String>> {
    let mut sig = [0u8; 8];
    if File::open(path).and_then(|mut f| f.read_exact(&mut sig)).is_ok()
        && &sig[..7] == b"Rar!\x1a\x07\x00"
    {
        return Ok(None); // RAR4 comment blocks are not read here
    }
    // Decoder first: it decompresses a compressed CMT block
    // (ours and the original's) and decrypts an encrypted one.
    if let Some((false, offset, resolved)) = native_format(path) {
        if let Ok(mut archive) =
            rar5_decode::Archive::open_at_offset(&resolved, password(), offset)
        {
            loop {
                match archive.next_entry() {
                    Ok(Some(_)) => {
                        if archive.comment.is_some() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if let Some(text) = archive.comment.take() {
                return Ok(if text.is_empty() { None } else { Some(text) });
            }
        }
    }
    for h in rar5_headers_file(path) {
        if h.htype == 3 && h.name.as_deref() == Some("CMT") {
            let len = h.data_end - h.header_end;
            if len > 1024 * 1024 {
                return Err(bad("RAR comment too large (>1 MiB)"));
            }
            let mut f = File::open(path)?;
            f.seek(SeekFrom::Start(h.header_end as u64))?;
            let mut bytes = vec![0u8; len];
            f.read_exact(&mut bytes)?;
            let text = decode_raw_name(&bytes);
            return Ok(if text.is_empty() { None } else { Some(text) });
        }
    }
    Ok(None)
}

/// Insert/replace the CMT service header before the end header.
/// Any trailing recovery trailer after the end header is preserved.
fn rar_set_comment(path: &Path, text: &str) -> io::Result<()> {
    let mut sig = [0u8; 8];
    if File::open(path).and_then(|mut f| f.read_exact(&mut sig)).is_ok()
        && &sig[..7] == b"Rar!\x1a\x07\x00"
    {
        return Err(bad("setting a comment on RAR4 archives is not supported (RAR5 only)"));
    }
    // With quick-open / recovery blocks present, a plain CMT
    // splice would shift blocks and invalidate both; rebuild so
    // they are regenerated over the new bytes.
    let service = rar5_service::service_info(path);
    if service.is_rar5 && (service.qo_present || service.rr_percent.is_some()) {
        rar5_service::rebuild(
            path,
            &rar5_service::ServicePlan {
                qo: None,
                rr: None,
                comment: Some(if text.is_empty() {
                    None
                } else {
                    Some(text.to_string())
                }),
                lock: None,
            },
        )?;
        return Ok(());
    }
    let headers = rar5_headers_file(path);
    let Some(end) = headers.iter().find(|h| h.htype == 5) else {
        return Err(bad("not a complete RAR5 archive (missing end header)"));
    };
    let end_start = end.start as u64;
    let file_len = fs::metadata(path)?.len();
    // Streamed atomic rewrite, skipping any existing CMT block.
    let (tmp, tmp_file) = sibling_temp_file(path)?;
    let result = (|| -> io::Result<()> {
        let mut out = io::BufWriter::new(tmp_file);
        let mut src = File::open(path)?;
        let mut cursor: u64 = 0;
        let copy_range = |src: &mut File,
                              out: &mut io::BufWriter<File>,
                              from: u64,
                              to: u64|
         -> io::Result<()> {
            if to > from {
                src.seek(SeekFrom::Start(from))?;
                copy_cancel(&mut Read::by_ref(src).take(to - from), out)?;
            }
            Ok(())
        };
        for h in &headers {
            if h.htype == 3 && h.name.as_deref() == Some("CMT") {
                copy_range(&mut src, &mut out, cursor, h.start as u64)?;
                cursor = h.data_end as u64;
            }
        }
        copy_range(&mut src, &mut out, cursor, end_start)?;
        if !text.is_empty() {
            out.write_all(&rar5_service_header("CMT", text.as_bytes()))?;
        }
        copy_range(&mut src, &mut out, end_start, file_len)?;
        out.flush()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// RAR5 service block (type 3): header + data. CMT data is
/// compressed when that wins, like the original — a stored
/// 147 KiB comment was truncated by the original's listing
/// (interop wild-huge-comment-list-rr).
fn rar5_service_header(name: &str, data: &[u8]) -> Vec<u8> {
    let mut packed = Vec::new();
    let method = if data.len() > 1024
        && rar5_compress::compress_stream(&mut &data[..], &mut packed, 3, 128 * 1024)
            .is_ok()
        && packed.len() < data.len()
    {
        3
    } else {
        packed = data.to_vec();
        0
    };
    let mut body = Vec::new();
    write_vint(&mut body, 0x0004); // file flags: data CRC present
    write_vint(&mut body, data.len() as u64); // unpacked size
    write_vint(&mut body, 0); // attributes
    body.extend_from_slice(&crc32(data).to_le_bytes());
    write_vint(
        &mut body,
        rar5_compress::compression_info(method, 0, false),
    );
    write_vint(&mut body, 1); // host OS: Unix
    write_vint(&mut body, name.len() as u64);
    body.extend_from_slice(name.as_bytes());
    let mut out = rar5_block(3, 0x0002, None, Some(packed.len() as u64), &body);
    out.extend_from_slice(&packed);
    out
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
    // Read only the main-header prefix, never the whole archive.
    let Ok(mut f) = File::open(path) else { return false };
    let mut data = vec![0u8; 65536];
    let Ok(n) = f.read(&mut data) else { return false };
    data.truncate(n);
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
    // Read only the main-header prefix; the rest is streamed.
    let file_len = fs::metadata(path)?.len();
    let mut data = vec![0u8; 65536usize.min(file_len as usize)];
    File::open(path)?.read_exact(&mut data)?;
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
    // Toggling the main-header lock bit in place would change
    // bytes the recovery record protects; rebuild instead so
    // QO/RR are regenerated with the new flag.
    let service = rar5_service::service_info(path);
    if service.qo_present || service.rr_percent.is_some() {
        rar5_service::rebuild(
            path,
            &rar5_service::ServicePlan {
                qo: None,
                rr: None,
                comment: None,
                lock: Some(lock),
            },
        )?;
        println!("{} {}", if lock { "locked" } else { "unlocked" }, path.display());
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
    // Atomic streamed rewrite: patched prefix + untouched rest.
    let (tmp, tmp_file) = sibling_temp_file(path)?;
    let result = (|| -> io::Result<()> {
        let mut out = io::BufWriter::new(tmp_file);
        out.write_all(&data[..header_end])?;
        let mut src = File::open(path)?;
        src.seek(SeekFrom::Start(header_end as u64))?;
        copy_cancel(&mut src, &mut out)?;
        out.flush()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path)?;
    println!("{} {}", if lock { "locked" } else { "unlocked" }, path.display());
    Ok(())
}

/// s: convert a ZIP or RAR archive to SFX by prepending this
/// executable. The original archive is replaced by the .exe.
/// Script options land in the payload comment (ZIP comment or
/// RAR5 CMT header; a RAR4 payload converts without a script).
fn convert_to_sfx(archive: &Path) -> io::Result<PathBuf> {
    if volume_parts(archive).is_some() {
        return Err(bad("s conversion does not support volumes"));
    }
    let format = detect(archive)?;
    if !matches!(format, Format::Zip | Format::Rar) {
        return Err(bad("s conversion is only supported for ZIP and RAR archives (the built-in stub extracts a ZIP or RAR payload)"));
    }
    let offset = match format {
        Format::Zip => zip_offset(archive).ok_or_else(|| bad("not a readable ZIP archive"))?,
        _ => rar_offset(archive).ok_or_else(|| bad("not a readable RAR archive"))?,
    };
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
    let exe = env::current_exe()?;
    if fs::canonicalize(&out).ok().is_some()
        && fs::canonicalize(&out).ok() == fs::canonicalize(&exe).ok()
    {
        return Err(bad("refusing to overwrite the running executable"));
    }
    // Stub (and its icon replacement) first: if that fails, the
    // source archive's comment has not been touched yet.
    let (stub, stub_tmp) = sfx_stub_source()?;
    if let Err(e) = apply_sfx_options(archive) {
        if let Some(t) = &stub_tmp {
            let _ = fs::remove_file(t);
        }
        return Err(e);
    }
    let payload_len = match format {
        Format::Zip => effective_zip_len(archive, fs::metadata(archive)?.len()),
        _ => fs::metadata(archive)?.len(),
    };
    let (tmp, tmp_file) = sibling_temp_file(&out)?;
    let result = (|| -> io::Result<()> {
        let mut f = io::BufWriter::new(tmp_file);
        copy_cancel(&mut File::open(&stub)?, &mut f)?;
        copy_file_prefix(archive, payload_len, &mut f)?;
        f.flush()
    })();
    if let Some(t) = &stub_tmp {
        let _ = fs::remove_file(t);
    }
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }
    // Verify the SFX payload parses before deleting the source.
    if !verify_sfx_payload(&tmp, format) {
        let _ = fs::remove_file(&tmp);
        return Err(bad("SFX conversion failed verification; source kept"));
    }
    fs::rename(&tmp, &out)?;
    fs::remove_file(archive)?;
    println!("converted {} -> {}", archive.display(), out.display());
    Ok(out)
}

/// s-: remove the SFX stub, leaving the plain ZIP or RAR archive.
fn convert_from_sfx(path: &Path) -> io::Result<PathBuf> {
    let (offset, format) = match zip_offset(path).filter(|&o| o > 0) {
        Some(o) => (o, Format::Zip),
        None => match rar_offset(path).filter(|&o| o > 0) {
            Some(o) => (o, Format::Rar),
            None => {
                return Err(bad(&format!(
                    "{} is not an SFX archive (no appended ZIP or RAR payload)",
                    path.display()
                )))
            }
        },
    };
    let out = path.with_extension(match format {
        Format::Rar => "rar",
        _ => "zip",
    });
    if out == path {
        return Err(bad("SFX archive already has an archive name"));
    }
    if fs::symlink_metadata(&out).is_ok() && !force() {
        return Err(bad(&format!("{} already exists (use -y to overwrite)", out.display())));
    }
    let end = match format {
        Format::Zip => effective_zip_len(path, fs::metadata(path)?.len()),
        _ => fs::metadata(path)?.len(),
    };
    if offset >= end {
        return Err(bad("corrupt SFX payload"));
    }
    let (tmp, tmp_file) = sibling_temp_file(&out)?;
    let result = (|| -> io::Result<()> {
        let mut src = File::open(path)?;
        src.seek(SeekFrom::Start(offset))?;
        let mut writer = io::BufWriter::new(tmp_file);
        copy_cancel(&mut Read::by_ref(&mut src).take(end - offset), &mut writer)?;
        writer.flush()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let verified = match format {
        Format::Zip => zip_cd_records(&tmp).is_ok(),
        _ => rar_check_complete(&tmp).is_ok(),
    };
    if !verified {
        let _ = fs::remove_file(&tmp);
        return Err(bad("SFX extraction failed verification; source kept"));
    }
    fs::rename(&tmp, &out)?;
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
    // Streaming search writer: counts matches across chunk
    // boundaries, keeps only a bounded first matching line.
    struct SearchWriter {
        needle: Vec<u8>,
        case_sensitive: bool,
        tail: Vec<u8>,
        count: usize,
        line_buf: Vec<u8>,
        first_line: Option<String>,
    }
    impl SearchWriter {
        fn norm(&self, b: &[u8]) -> Vec<u8> {
            if self.case_sensitive {
                b.to_vec()
            } else {
                String::from_utf8_lossy(b).to_lowercase().into_bytes()
            }
        }
    }
    impl Write for SearchWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            // First matching line (bounded).
            if self.first_line.is_none() {
                for &byte in buf {
                    if byte == b'\n' {
                        let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                        let hay = if self.case_sensitive {
                            line.clone()
                        } else {
                            line.to_lowercase()
                        };
                        if hay.as_bytes().windows(self.needle.len()).any(|w| w == self.needle) {
                            self.first_line = Some(line.trim().chars().take(120).collect());
                            break;
                        }
                        self.line_buf.clear();
                    } else if self.line_buf.len() < 8192 {
                        self.line_buf.push(byte);
                    }
                }
            }
            let mut data = self.tail.clone();
            data.extend_from_slice(&self.norm(buf));
            if !self.needle.is_empty() && data.len() >= self.needle.len() {
                let mut i = 0usize;
                while i + self.needle.len() <= data.len() {
                    if &data[i..i + self.needle.len()] == self.needle.as_slice() {
                        self.count += 1;
                        i += self.needle.len();
                    } else {
                        i += 1;
                    }
                }
                let keep = (self.needle.len() - 1).min(data.len());
                self.tail = data[data.len() - keep..].to_vec();
            } else {
                self.tail = data;
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let needle_text = if case_sensitive { pattern.to_string() } else { pattern.to_lowercase() };
    let mut hits = 0usize;
    let mut seen_names: HashSet<String> = HashSet::new();
    for entry in infos.iter().filter(|e| !e.is_dir) {
        if !seen_names.insert(entry.name.clone()) {
            continue; // first duplicate wins, as in extraction
        }
        let mut searcher = SearchWriter {
            needle: needle_text.as_bytes().to_vec(),
            case_sensitive,
            tail: Vec::new(),
            count: 0,
            line_buf: Vec::new(),
            first_line: None,
        };
        if let Err(e) = copy_entry_to_writer(path, &entry.name, &mut searcher) {
            eprintln!("warning: cannot read {}: {e}", entry.name);
            continue;
        }
        if searcher.count > 0 {
            hits += 1;
            println!("{}: {} match(es)", sanitize_display(&entry.name), searcher.count);
            if let Some(line) = searcher.first_line {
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

// ---- RAR5 writer (clean-room, from the public format layout) ----
//
// Signature, main header, one file header per entry, end header.
// Names are UTF-8 with '/' separators. Each file header carries
// unpacked size, Unix attributes, mtime and data CRC32, plus an
// extra-area time record. File data is stored (method 0) or
// compressed with the rar5_compress encoder (methods 1-5); entries
// that do not shrink, and -ms store types, stay stored. No
// encryption: refused clearly by the caller, never faked.

/// RAR method from the compression level: -m0..-m5 arrive as levels
/// 0,1,3,5,7,9, mapping back to methods 0-5. A saved "store" method
/// forces method 0.
fn rar_method() -> u64 {
    if method().as_deref() == Some("store") {
        return 0;
    }
    match compression_level() {
        0 => 0,
        1 => 1,
        2 | 3 => 2,
        4 | 5 => 3,
        6 | 7 => 4,
        _ => 5,
    }
}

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
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(crc32_table);
    let mut crc = 0xFFFF_FFFFu32;
    let mut size = 0u64;
    let mut f = File::open(path)?;
    let mut buf = [0u8; 64 * 1024];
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

/// RAR5 encryption keys: PBKDF2-HMAC-SHA256, 2^kdf iterations for
/// AES key, +16 rounds hash key, +32 password check (folded).
/// Returns (AES key, hash key, password check). The hash key
/// tweaks stored checksums (encryption extra flag 0x0002) so a
/// plain-header encrypted archive does not leak content identity
/// through its CRC32/BLAKE2 values.
fn rar5_keys(password: &str, salt: &[u8; 16], kdf: u8) -> ([u8; 32], [u8; 32], [u8; 12]) {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let pw = password.as_bytes();
    let mut msg = salt.to_vec();
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = {
        let mut m = Hmac::<Sha256>::new_from_slice(pw).unwrap();
        m.update(&msg);
        m.finalize().into_bytes()
    };
    let mut t = u;
    let total = (1u32 << kdf) + 32;
    let mut key = [0u8; 32];
    let mut hash_key = [0u8; 32];
    for i in 2..=total {
        let mut m = Hmac::<Sha256>::new_from_slice(pw).unwrap();
        m.update(&u);
        u = m.finalize().into_bytes();
        for j in 0..32 {
            t[j] ^= u[j];
        }
        if i == (1u32 << kdf) {
            key.copy_from_slice(&t);
        }
        if i == (1u32 << kdf) + 16 {
            hash_key.copy_from_slice(&t);
        }
    }
    let mut check = [0u8; 12];
    for i in 0..8 {
        check[i] = t[i] ^ t[i + 8] ^ t[i + 16] ^ t[i + 24];
    }
    use sha2::Digest;
    let digest = Sha256::digest(&check[..8]);
    check[8..].copy_from_slice(&digest[..4]);
    (key, hash_key, check)
}

/// Password-dependent checksum tweak (encryption extra flag
/// 0x0002): stored CRC32 is the folded HMAC-SHA256 of the plain
/// CRC32 under the hash key; stored BLAKE2 is the HMAC of the
/// plain digest. Readers recompute and compare the same way.
fn tweak_crc32(hash_key: &[u8; 32], crc: u32) -> u32 {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut m = Hmac::<Sha256>::new_from_slice(hash_key).unwrap();
    m.update(&crc.to_le_bytes());
    let digest = m.finalize().into_bytes();
    let mut out = 0u32;
    for (i, b) in digest.iter().enumerate() {
        out ^= (*b as u32) << ((i & 3) * 8);
    }
    out
}

fn tweak_blake2(hash_key: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut m = Hmac::<Sha256>::new_from_slice(hash_key).unwrap();
    m.update(digest);
    m.finalize().into_bytes().into()
}

fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let cipher = aes::Aes256::new_from_slice(key).unwrap();
    let mut out = Vec::with_capacity(data.len().div_ceil(16) * 16);
    let mut prev = *iv;
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        let mut ga = aes::cipher::generic_array::GenericArray::clone_from_slice(&block);
        cipher.encrypt_block(&mut ga);
        prev.copy_from_slice(&ga);
        out.extend_from_slice(&ga);
    }
    if data.is_empty() {
        // Empty data still needs one padded block? No: packed size 0
        // stays 0 in RAR5 encrypted empty files.
    }
    out
}

/// Streaming AES-256-CBC encrypt for RAR5 file data: reads in
/// 64 KiB chunks and carries a partial block across reads, so an
/// encrypted entry (stored, compressed spool, or solid chain spool)
/// is never held whole in RAM. Byte-identical to
/// `aes256_cbc_encrypt` on the same input, including the zero
/// padding of a final partial block and no block at all for empty
/// input. Returns the plaintext byte count.
fn aes256_cbc_encrypt_stream<R: Read, W: Write>(
    key: &[u8; 32],
    iv: &[u8; 16],
    reader: &mut R,
    writer: &mut W,
) -> io::Result<u64> {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let cipher = aes::Aes256::new_from_slice(key).unwrap();
    let mut prev = *iv;
    let mut plain_total: u64 = 0;
    let mut carry = [0u8; 16];
    let mut carry_len = 0usize;
    let mut buf = [0u8; 64 * 1024];
    let mut out = Vec::with_capacity(64 * 1024 + 16);
    loop {
        check_cancel()?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        plain_total += n as u64;
        let mut data = &buf[..n];
        if carry_len > 0 {
            let take = (16 - carry_len).min(data.len());
            carry[carry_len..carry_len + take].copy_from_slice(&data[..take]);
            carry_len += take;
            data = &data[take..];
            if carry_len == 16 {
                encrypt_cbc_block(&cipher, &mut prev, &carry, &mut out);
                carry_len = 0;
            }
        }
        let full = data.len() / 16 * 16;
        for chunk in data[..full].chunks_exact(16) {
            encrypt_cbc_block(&cipher, &mut prev, chunk, &mut out);
        }
        let rest = &data[full..];
        if !rest.is_empty() {
            carry[..rest.len()].copy_from_slice(rest);
            carry_len = rest.len();
        }
        if !out.is_empty() {
            writer.write_all(&out)?;
            out.clear();
        }
    }
    if carry_len > 0 {
        let mut block = [0u8; 16];
        block[..carry_len].copy_from_slice(&carry[..carry_len]);
        encrypt_cbc_block(&cipher, &mut prev, &block, &mut out);
        writer.write_all(&out)?;
    }
    Ok(plain_total)
}

fn encrypt_cbc_block(
    cipher: &aes::Aes256,
    prev: &mut [u8; 16],
    chunk: &[u8],
    out: &mut Vec<u8>,
) {
    use aes::cipher::BlockEncrypt;
    debug_assert_eq!(chunk.len(), 16);
    let mut block = [0u8; 16];
    for i in 0..16 {
        block[i] = chunk[i] ^ prev[i];
    }
    let mut ga = aes::cipher::generic_array::GenericArray::clone_from_slice(&block);
    cipher.encrypt_block(&mut ga);
    prev.copy_from_slice(&ga);
    out.extend_from_slice(&ga);
}

#[derive(Clone)]
struct Rar5Crypto {
    key: [u8; 32],
    hash_key: [u8; 32],
    check: [u8; 12],
    salt: [u8; 16],
    headers: bool,
}

impl Rar5Crypto {
    fn clone_keys(&self) -> Rar5Crypto {
        self.clone()
    }
}

impl Rar5Crypto {
    fn write_header<W: Write>(&self, out: &mut W, block: &[u8]) -> io::Result<()> {
        if self.headers {
            let mut iv = [0u8; 16];
            getrandom::fill(&mut iv).map_err(io::Error::other)?;
            out.write_all(&iv)?;
            out.write_all(&aes256_cbc_encrypt(&self.key, &iv, block))
        } else {
            out.write_all(block)
        }
    }
    fn extra_record(&self, iv: &[u8; 16]) -> Vec<u8> {
        let mut record = Vec::new();
        write_vint(&mut record, 1); // encryption
        write_vint(&mut record, 0); // version AES-256
        // Password check present + checksums tweaked with the
        // hash key (see tweak_crc32/tweak_blake2).
        write_vint(&mut record, 1 | 2);
        record.push(15); // kdf count
        record.extend_from_slice(&self.salt);
        record.extend_from_slice(iv);
        record.extend_from_slice(&self.check);
        let mut extra = Vec::new();
        write_vint(&mut extra, record.len() as u64);
        extra.extend_from_slice(&record);
        extra
    }
}

fn create_rar5(archive: &Path, entries: &[CollectEntry]) -> io::Result<()> {
    if entries.is_empty() {
        return Err(bad("nothing to archive"));
    }
    // Solid (-s): compressed files share one dictionary chain.
    // Grouping mirrors the 7z writer: -s=e one chain per extension
    // (dirs first, files sorted by extension then name unless -ds),
    // -s=<N> a fresh chain every N files, otherwise one chain.
    // Stored entries (-ms, -m0, empty) break the chain: the decoder
    // resets its dictionary on a non-solid file, so the next
    // compressed file starts a new chain rather than referencing
    // data the decoder no longer holds.
    let solid_rar = solid();
    let solid_par = env::var("RUSTAR_SOLID_PAR").unwrap_or_default();
    let ext_of = |e: &CollectEntry| {
        e.name
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .and_then(|n| n.rsplit_once('.'))
            .map(|(_, x)| x.to_lowercase())
            .unwrap_or_default()
    };
    let mut ordered: Vec<&CollectEntry> = entries.iter().collect();
    if solid_rar && solid_par == "e" && !env::var("RUSTAR_DS").is_ok_and(|v| v == "1") {
        let (mut dirs, mut files): (Vec<_>, Vec<_>) =
            ordered.into_iter().partition(|e| e.is_dir);
        files.sort_by(|a, b| ext_of(a).cmp(&ext_of(b)).then_with(|| a.name.cmp(&b.name)));
        dirs.append(&mut files);
        ordered = dirs;
    }
    // Parallel pre-compression (non-solid): original thread pool
    // compresses files concurrently, writes in archive order.
    // Each worker CRCs + compresses to its own spool; the write
    // loop below consumes results by index.
    enum Spool {
        File(PathBuf, u64),
        Mem(Vec<u8>),
    }
    impl Spool {
        fn packed(&self) -> u64 {
            match self {
                Spool::File(_, n) => *n,
                Spool::Mem(v) => v.len() as u64,
            }
        }
        fn cleanup(&self) {
            if let Spool::File(p, _) = self {
                let _ = fs::remove_file(p);
            }
        }
    }
    struct PreEntry {
        crc: u32,
        size: u64,
        blake: Option<[u8; 32]>,
        spool: Option<Spool>,
    }
    let mut pre: Vec<Option<PreEntry>> = Vec::new();
    pre.resize_with(ordered.len(), || None);
    if !solid_rar && threads() > 1 && rar_method() > 0 {
        let jobs: Vec<usize> = ordered
            .iter()
            .enumerate()
            .filter(|(_, e)| !e.is_dir && e.link_target.is_none() && e.hard_link.is_none())
            .map(|(i, _)| i)
            .collect();
        let workers = threads().min((jobs.len() / 25).max(1));
        // Hoisted once: per-file env lookups and CRC table
        // rebuilds were pure overhead in every worker job.
        let method_v = rar_method();
        let (_, window_v) = rar5_compress::dictionary_code(dictionary_size());
        let blake_v = blake2_active();
        let table_v = crc32_table();
        let results: Vec<io::Result<Vec<(usize, PreEntry)>>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for w in 0..workers {
                let mine: Vec<usize> = jobs.iter().copied().filter(|i| i % workers == w).collect();
                let ordered_ref = &ordered;
                handles.push(scope.spawn(move || -> io::Result<Vec<(usize, PreEntry)>> {
                    let mut out = Vec::new();
                    let mut enc_state = rar5_compress::EncoderState::new();
                    for i in mine {
                        let entry = ordered_ref[i];
                        let name = normalize_entry_name(entry.name.trim_end_matches('/'));
                        let size = fs::metadata(&entry.disk).map(|m| m.len()).unwrap_or(0);
                        let (mut crc, blake) = if blake_v {
                            let mut source = open_source(&entry.disk)?;
                            let (digest, _) = rar5_service::blake2sp_reader(&mut source)?;
                            (0, Some(digest))
                        } else {
                            (0, None)
                        };
                        let mut spool = None;
                        if size > 0 && !store_type_matches(&name) {
                            // In-memory spool for small files: temp
                            // file create/copy/delete per tiny file
                            // dominated small-file archiving.
                            let mut mem: Vec<u8> = Vec::new();
                            let (spool_path, mut spool_out): (Option<PathBuf>, Box<dyn Write>) =
                                if size < 1024 * 1024 {
                                    (None, Box::new(&mut mem))
                                } else {
                                    let (p, f) = sibling_temp_file(archive)?;
                                    (Some(p), Box::new(io::BufWriter::new(f)))
                                };
                            let mut source = CrcReader {
                                inner: open_source(&entry.disk)?,
                                table: table_v,
                                crc: 0xFFFF_FFFF,
                                read: 0,
                            };
                            enc_state.reset();
                            let packed = rar5_compress::compress_stream_state(
                                &mut source,
                                &mut spool_out,
                                method_v,
                                window_v,
                                &mut enc_state,
                            )
                            .map(|v| {
                                crc = source.crc ^ 0xFFFF_FFFF;
                                v
                            })
                            .and_then(|(unpacked, packed)| {
                                spool_out.flush()?;
                                if unpacked != size {
                                    return Err(bad("file changed size while archiving"));
                                }
                                Ok(packed)
                            });
                            drop(spool_out);
                            match packed {
                                Ok(packed) if packed < size => {
                                    spool = Some(match spool_path {
                                        Some(p) => Spool::File(p, packed),
                                        None => Spool::Mem(mem),
                                    })
                                }
                                Ok(_) => {
                                    if let Some(p) = &spool_path {
                                        let _ = fs::remove_file(p);
                                    }
                                }
                                Err(e) => {
                                    if let Some(p) = &spool_path {
                                        let _ = fs::remove_file(p);
                                    }
                                    return Err(e);
                                }
                            }
                        }
                        if blake.is_none() && spool.is_none() && crc == 0 {
                            crc = crc32_file(&entry.disk)?.0;
                        }
                        out.push((i, PreEntry { crc, size, blake, spool }));
                    }
                    Ok(out)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(bad("compression worker panicked")))).collect()
        });
        for result in results {
            for (i, entry) in result? {
                pre[i] = Some(entry);
            }
        }
    }
    let (tmp, tmp_file) = sibling_temp_file(archive)?;
    let result = (|| -> io::Result<()> {
        let mut out = io::BufWriter::new(tmp_file);
        out.write_all(b"Rar!\x1a\x07\x01\x00")?;
        let crypto = match password() {
            Some(pw) => {
                let mut salt = [0u8; 16];
                getrandom::fill(&mut salt).map_err(io::Error::other)?;
                let (key, hash_key, check) = rar5_keys(&pw, &salt, 15);
                Some(Rar5Crypto { key, hash_key, check, salt, headers: header_encrypt() })
            }
            None => None,
        };
        if let Some(c) = &crypto {
            if c.headers {
                let mut body = Vec::new();
                write_vint(&mut body, 0);
                write_vint(&mut body, 1);
                body.push(15);
                body.extend_from_slice(&c.salt);
                body.extend_from_slice(&c.check);
                out.write_all(&rar5_block(4, 0, None, None, &body))?;
            }
        }
        let write_hdr = |out: &mut io::BufWriter<File>, block: &[u8]| -> io::Result<()> {
            match &crypto {
                Some(c) => c.write_header(out, block),
                None => out.write_all(block),
            }
        };
        // Main header: type 1, no extra/data area; archive flag
        // 0x0004 marks a solid archive.
        let mut main_body = Vec::new();
        write_vint(&mut main_body, if solid_rar { 0x0004 } else { 0 });
        write_hdr(&mut out, &rar5_block(1, 0, None, None, &main_body))?;
        let mut solid_state = rar5_compress::EncoderState::new();
        solid_state.solid_chain = true;
        let mut serial_state = rar5_compress::EncoderState::new();
        let mut chain_active = false;
        let mut chain_files = 0usize;
        let mut chain_ext: Option<String> = None;
        let ts = ts_config();
        let method_loop = rar_method();
        let window_loop = rar5_compress::dictionary_code(dictionary_size()).1;
        for (entry_index, entry) in ordered.iter().enumerate() {
            let entry = *entry;
            check_cancel()?;
            let name = normalize_entry_name(entry.name.trim_end_matches('/'));
            if name.is_empty() {
                continue;
            }
            let mtime = entry.mtime.max(0) as u32;
            // -ts: extra-area time record (type 3) in Unix format;
            // flags bit0 mtime, bit1 ctime, bit2 atime, bit3 Unix
            // time. Kinds not enabled are omitted entirely, and
            // -tsm- also drops the body mtime field below.
            let mut extra = Vec::new();
            let mut time_flags = 0x08u64;
            let mut time_values: Vec<u32> = Vec::new();
            // Extra time record only when -ts was specified: the
            // body mtime field already carries mtime, so emitting
            // the record by default duplicated it at ~8 bytes per
            // file (solid size gap root cause, 2026-12-27).
            if ts.specified && ts.m {
                time_flags |= 0x01;
                time_values.push(mtime);
            }
            if ts.specified && ts.c && entry.ctime > 0 {
                time_flags |= 0x02;
                time_values.push(entry.ctime.min(u32::MAX as i64) as u32);
            }
            if ts.specified && ts.a && entry.atime > 0 {
                time_flags |= 0x04;
                time_values.push(entry.atime.min(u32::MAX as i64) as u32);
            }
            if !time_values.is_empty() {
                let mut record = Vec::new();
                write_vint(&mut record, 3); // record type: time
                write_vint(&mut record, time_flags);
                for v in &time_values {
                    record.extend_from_slice(&v.to_le_bytes());
                }
                write_vint(&mut extra, record.len() as u64);
                extra.extend_from_slice(&record);
            }
            let redirection = entry
                .link_target
                .as_ref()
                .map(|t| (t, 1u64)) // Unix symlink
                .or_else(|| entry.hard_link.as_ref().map(|t| (t, 4u64))); // hard link
            if let Some((target, redir_type)) = redirection {
                let mut redir = Vec::new();
                write_vint(&mut redir, 5); // record type: redirection
                write_vint(&mut redir, redir_type);
                write_vint(&mut redir, 0); // flags
                write_vint(&mut redir, target.len() as u64);
                redir.extend_from_slice(target.as_bytes());
                write_vint(&mut extra, redir.len() as u64);
                extra.extend_from_slice(&redir);
            }

            if entry.link_target.is_some() || entry.hard_link.is_some() {
                let type_bits = if entry.link_target.is_some() { 0o120000 } else { 0o100000 };
                let mut body = Vec::new();
                write_vint(&mut body, if ts.m { 0x0002 } else { 0 });
                write_vint(&mut body, 0); // unpacked size
                write_vint(&mut body, (type_bits | (entry.mode & 0o7777)) as u64);
                if ts.m {
                    body.extend_from_slice(&mtime.to_le_bytes());
                }
                write_vint(&mut body, 0); // compression info: store
                write_vint(&mut body, 1); // host OS: Unix
                write_vint(&mut body, name.len() as u64);
                body.extend_from_slice(name.as_bytes());
                // Data-size field always present, even when zero:
                // libarchive rejects file blocks without it
                // ("no data found in file/service block").
                write_hdr(&mut out, &rar5_block(2, 0x0002 | if extra.is_empty() { 0 } else { 0x0001 }, Some(&extra), Some(0), &body))?;
            } else if entry.is_dir {
                let mut body = Vec::new();
                write_vint(&mut body, if ts.m { 0x0001 | 0x0002 } else { 0x0001 });
                write_vint(&mut body, 0); // unpacked size
                write_vint(&mut body, (0o040000 | (entry.mode & 0o7777)) as u64);
                if ts.m {
                    body.extend_from_slice(&mtime.to_le_bytes());
                }
                write_vint(&mut body, 0); // compression info: store
                write_vint(&mut body, 1); // host OS: Unix
                write_vint(&mut body, name.len() as u64);
                body.extend_from_slice(name.as_bytes());
                // Data-size field always present, even when zero:
                // libarchive rejects file blocks without it.
                write_hdr(&mut out, &rar5_block(2, 0x0002 | if extra.is_empty() { 0 } else { 0x0001 }, Some(&extra), Some(0), &body))?;
            } else {
                // -htb replaces the CRC32 field with a BLAKE2sp
                // hash extra record; either checksum is tweaked
                // with the hash key when the file is encrypted.
                let pre_entry = pre[entry_index].take();
                let had_pre = pre_entry.is_some();
                let (crc, size, blake) = match &pre_entry {
                    Some(p) => (p.crc, p.size, p.blake),
                    None if blake2_active() => {
                        let mut source = open_source(&entry.disk)?;
                        let (digest, size) = rar5_service::blake2sp_reader(&mut source)?;
                        (0, size, Some(digest))
                    }
                    None => {
                        let (crc, size) = crc32_file(&entry.disk)?;
                        (crc, size, None)
                    }
                };
                // Compress to a spool file first: the header needs the
                // packed size, and entries that do not shrink (or -ms
                // store types) fall back to stored data. In a solid
                // chain there is no store fallback mid-chain (a stored
                // file would reset the decoder dictionary); a stored
                // entry instead breaks the chain for the next file.
                let method = method_loop;
                let mut spool: Option<Spool> = pre_entry.and_then(|p| p.spool);
                let mut file_solid = false;
                if spool.is_none() && !had_pre && method > 0 && size > 0 && !store_type_matches(&name) {
                    if solid_rar && chain_active {
                        let boundary = (solid_par == "e"
                            && chain_ext.as_deref() != Some(ext_of(entry).as_str()))
                            || solid_par
                                .parse::<usize>()
                                .is_ok_and(|n| chain_files >= n.max(1));
                        if boundary {
                            solid_state.reset();
                            chain_active = false;
                            chain_files = 0;
                            chain_ext = None;
                        }
                    }
                    let chain_before = solid_rar && chain_active;
                    let mut mem: Vec<u8> = Vec::new();
                    let (spool_path, mut spool_out): (Option<PathBuf>, Box<dyn Write>) =
                        if size < 1024 * 1024 {
                            (None, Box::new(&mut mem))
                        } else {
                            let (p, f) = sibling_temp_file(archive)?;
                            (Some(p), Box::new(io::BufWriter::new(f)))
                        };
                    let mut source = open_source(&entry.disk)?;
                    let window = window_loop;
                    let compressed = if solid_rar {
                        rar5_compress::compress_stream_state(
                            &mut source,
                            &mut spool_out,
                            method,
                            window,
                            &mut solid_state,
                        )
                    } else {
                        serial_state.reset();
                        rar5_compress::compress_stream_state(
                            &mut source,
                            &mut spool_out,
                            method,
                            window,
                            &mut serial_state,
                        )
                    }
                    .and_then(|(unpacked, packed)| {
                        spool_out.flush()?;
                        if unpacked != size {
                            return Err(bad(&format!(
                                "{} changed size while archiving",
                                entry.disk.display()
                            )));
                        }
                        Ok(packed)
                    });
                    drop(spool_out);
                    match compressed {
                        Ok(packed) if packed < size || chain_before => {
                            spool = Some(match spool_path {
                                Some(p) => Spool::File(p, packed),
                                None => Spool::Mem(mem),
                            });
                            if solid_rar {
                                file_solid = chain_before;
                                chain_active = true;
                                chain_files += 1;
                                chain_ext = Some(ext_of(entry));
                            }
                        }
                        Ok(_) => {
                            if let Some(p) = &spool_path {
                                let _ = fs::remove_file(p);
                            }
                            if solid_rar {
                                // Stored: decoder dictionary resets, so
                                // encoder state must not carry over.
                                solid_state.reset();
                                chain_active = false;
                                chain_files = 0;
                                chain_ext = None;
                            }
                        }
                        Err(e) => {
                            if let Some(p) = &spool_path {
                                let _ = fs::remove_file(p);
                            }
                            return Err(e);
                        }
                    }
                } else if solid_rar {
                    solid_state.reset();
                    chain_active = false;
                    chain_files = 0;
                    chain_ext = None;
                }
                let file_iv = if crypto.is_some() {
                    let mut iv = [0u8; 16];
                    getrandom::fill(&mut iv).map_err(io::Error::other)?;
                    Some(iv)
                } else {
                    None
                };
                if let (Some(c), Some(iv)) = (&crypto, &file_iv) {
                    let mut with_enc = c.extra_record(iv);
                    with_enc.extend_from_slice(&extra);
                    extra = with_enc;
                }
                if let Some(digest) = &blake {
                    let stored = match &crypto {
                        Some(c) => tweak_blake2(&c.hash_key, digest),
                        None => *digest,
                    };
                    extra.extend_from_slice(&rar5_service::hash_extra_record(&stored));
                }
                let (comp_info, packed_size) = match &spool {
                    Some(s) => {
                        let (dict_code, _) =
                            rar5_compress::dictionary_code(dictionary_size());
                        (
                            rar5_compress::compression_info(method, dict_code, file_solid),
                            s.packed(),
                        )
                    }
                    None => (0, size),
                };
                let mut body = Vec::new();
                // CRC32 field present only in CRC mode; BLAKE2
                // mode carries the digest in the hash extra record.
                let crc_flag = if blake.is_some() { 0 } else { 0x0004 };
                write_vint(&mut body, if ts.m { 0x0002 | crc_flag } else { crc_flag });
                write_vint(&mut body, size);
                write_vint(&mut body, (0o100000 | (entry.mode & 0o7777)) as u64);
                if ts.m {
                    body.extend_from_slice(&mtime.to_le_bytes());
                }
                if blake.is_none() {
                    let stored_crc = match &crypto {
                        Some(c) => tweak_crc32(&c.hash_key, crc),
                        None => crc,
                    };
                    body.extend_from_slice(&stored_crc.to_le_bytes());
                }
                write_vint(&mut body, comp_info);
                write_vint(&mut body, 1); // host OS: Unix
                write_vint(&mut body, name.len() as u64);
                body.extend_from_slice(name.as_bytes());
                // Data-size field always present, even for empty
                // files: libarchive rejects file blocks without it.
                let hflags = (if extra.is_empty() { 0 } else { 0x0001 }) | 0x0002;
                let stored_size = if crypto.is_some() {
                    packed_size.div_ceil(16) * 16
                } else {
                    packed_size
                };
                write_hdr(&mut out, &rar5_block(2, hflags, Some(&extra), Some(stored_size), &body))?;
                if packed_size > 0 {
                    let copied = match &spool {
                        Some(Spool::Mem(v)) => {
                            if let (Some(c), Some(iv)) = (&crypto, &file_iv) {
                                aes256_cbc_encrypt_stream(&c.key, iv, &mut &v[..], &mut out)?
                            } else {
                                out.write_all(v)?;
                                v.len() as u64
                            }
                        }
                        _ => {
                            let data_path = match &spool {
                                Some(Spool::File(p, _)) => p.clone(),
                                _ => entry.disk.clone(),
                            };
                            let mut f = open_source(&data_path)?;
                            if let (Some(c), Some(iv)) = (&crypto, &file_iv) {
                                aes256_cbc_encrypt_stream(&c.key, iv, &mut f, &mut out)?
                            } else {
                                copy_cancel(&mut f, &mut out)?
                            }
                        }
                    };
                    if copied != packed_size {
                        if let Some(s) = &spool {
                            s.cleanup();
                        }
                        return Err(bad(&format!("{} changed size while archiving", entry.disk.display())));
                    }
                }
                if let Some(s) = &spool {
                    s.cleanup();
                }
            }
        }
        if !en_active() {
            // End header: type 5, end flags 0 (no more volumes).
            // -en omits it, as RustRAR does; readers stop at EOF.
            let mut end_body = Vec::new();
            write_vint(&mut end_body, 0);
            write_hdr(&mut out, &rar5_block(5, 0, None, None, &end_body))?;
        }
        out.flush()
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    replace_file(&tmp, archive)?;
    println!("created {} (RAR5, method -m{}{})", archive.display(), rar_method(), if solid_rar { ", solid" } else { "" });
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
    /// dst ^= coeff * src, byte-wise over a chunk.
    fn xor_into(&self, coeff: u8, dst: &mut [u8], src: &[u8]) {
        if coeff == 0 {
            return;
        }
        if coeff == 1 {
            for (d, s) in dst.iter_mut().zip(src) {
                *d ^= s;
            }
        } else {
            for (d, s) in dst.iter_mut().zip(src) {
                *d ^= self.mul(coeff, *s);
            }
        }
    }
}

/// Archive stem for .rev naming: vol.zip.001 / vol.part1.rar / data.zip
/// all map to stem "vol" / "data".
fn archive_stem(name: &str) -> String {
    let mut base = name.to_string();
    if let Some(idx) = ascii_ci_rfind(name, ".part") {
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
    for ext in [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".zip", ".rar", ".7z", ".tar", ".tgz", ".tbz2", ".txz", ".tzst", ".exe", ".jar", ".epub", ".docx", ".apk"] {
        if ends_with_ci(&base, ext) {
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
    /// Per-volume CRC32 (empty in .rev files written before volcrc):
    /// lets rc detect a same-size corrupted volume, not just a
    /// missing or truncated one, and rebuild it from parity.
    vol_crcs: Vec<u32>,
    padded: u64,
    /// Parity bytes live in this file at `parity_off`, length `padded`;
    /// they are streamed chunk-wise, never loaded whole.
    parity_path: PathBuf,
    parity_off: u64,
}

/// Parse a .rev file: header read chunk-wise (bounded), parity CRC
/// verified streaming. Sanity caps stay high; RAM is not the limit.
fn parse_rev_file(path: &Path) -> Option<RevInfo> {
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    // Header ends at the first blank line; cap it at 16 MiB (10000
    // volume names fit easily) so a forged file cannot balloon RAM.
    let mut header_bytes: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let split = loop {
        if let Some(p) = header_bytes.windows(2).position(|w| w == b"\n\n") {
            break p;
        }
        if header_bytes.len() > 16 * 1024 * 1024 {
            return None;
        }
        let n = file.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        header_bytes.extend_from_slice(&chunk[..n]);
    };
    let parity_off = split as u64 + 2;
    let header = std::str::from_utf8(&header_bytes[..split]).ok()?.to_string();
    let header = header.as_str();
    let mut lines = header.lines();
    if lines.next()? != "RUSTAR-REV1" {
        return None;
    }
    let (mut index, mut count, mut base, mut padded, mut crc) = (None, None, String::new(), None, None);
    let (mut names, mut sizes, mut vol_crcs) = (Vec::new(), Vec::new(), Vec::new());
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
        } else if let Some(v) = line.strip_prefix("volcrc=") {
            vol_crcs = v
                .split(',')
                .filter_map(|s| u32::from_str_radix(s, 16).ok())
                .collect();
        }
    }
    let (index, count, padded, crc) = (index?, count?, padded?, crc?);
    let _ = base;
    if names.is_empty()
        || names.len() != sizes.len()
        || file_len - parity_off != padded
        || count == 0
        || count > 100
        || index >= count
        || padded > 16 * 1024 * 1024 * 1024 * 1024
        || names.len() > 10000
    {
        return None;
    }
    // Parity CRC, streamed.
    {
        let mut crc_state = 0xFFFF_FFFFu32;
        let mut pos = parity_off;
        let mut buf = vec![0u8; 256 * 1024];
        while pos < file_len {
            if cancel_requested() {
                return None;
            }
            let want = ((file_len - pos).min(buf.len() as u64)) as usize;
            read_exact_at(&mut file, pos, &mut buf[..want]).ok()?;
            crc_state = crc32_update(crc_state, &buf[..want]);
            pos += want as u64;
        }
        if crc_state ^ 0xFFFF_FFFF != crc {
            return None;
        }
    }
    // Volume names must be single safe components: no traversal,
    // no separators, no reserved/ADS names, no duplicates.
    let mut seen: HashSet<String> = HashSet::new();
    for name in &names {
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\n')
            || name.contains('\r')
            || name == "."
            || name == ".."
            || check_component(name).is_err()
            || !seen.insert(name.to_lowercase())
        {
            return None;
        }
    }
    if sizes.iter().any(|&s| s > padded) {
        return None;
    }
    if !vol_crcs.is_empty() && vol_crcs.len() != names.len() {
        return None;
    }
    Some(RevInfo {
        index,
        names,
        sizes,
        vol_crcs,
        padded,
        parity_path: path.to_path_buf(),
        parity_off,
    })
}

/// Streaming CRC32 of a whole file (for .rev per-volume checks).
fn file_crc32(path: &Path) -> io::Result<u32> {
    let mut f = File::open(path)?;
    let mut state = 0xFFFF_FFFFu32;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        check_cancel()?;
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        state = crc32_update(state, &buf[..n]);
    }
    Ok(state ^ 0xFFFF_FFFF)
}

/// The volume set for rv: existing split parts, or the single archive.
/// RAR part sets (name.part1.rar, name.part2.rar, ...) are collected
/// here too: volume_parts() leaves them to the decoder, but parity needs
/// every part as a plain file.
fn volume_set_files(path: &Path) -> io::Result<Vec<PathBuf>> {
    if let Some((_base, parts)) = volume_parts(path) {
        return Ok(parts);
    }
    if !path.is_file() {
        return Err(bad(&format!("cannot open {}: no such file", path.display())));
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    if is_rar_volume_name(&name) {
        if let Some(idx) = ascii_ci_find(&name, ".part") {
            let stem = &name[..idx];
            let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let scan = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir.clone() };
            let mut numbered: Vec<(u32, PathBuf)> = Vec::new();
            if let Ok(rd) = fs::read_dir(&scan) {
                for e in rd.flatten() {
                    let fname = e.file_name().to_string_lossy().into_owned();
                    let lower = fname.to_lowercase();
                    let prefix = format!("{}.part", stem.to_lowercase());
                    if let Some(rest) = lower.strip_prefix(&prefix) {
                        if let Some(digits) = rest.strip_suffix(".rar") {
                            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                                if let Ok(n) = digits.parse::<u32>() {
                                    numbered.push((n, dir.join(&fname)));
                                }
                            }
                        }
                    }
                }
            }
            numbered.sort_by_key(|(n, _)| *n);
            // Contiguous from part 1, no gaps: parity over a gapped
            // set would silently protect the wrong bytes.
            if !numbered.is_empty()
                && numbered.iter().enumerate().all(|(i, (n, _))| *n == i as u32 + 1)
            {
                return Ok(numbered.into_iter().map(|(_, p)| p).collect());
            }
            return Err(bad(&format!(
                "RAR volume set for {} is incomplete or gapped; rv needs every part present",
                path.display()
            )));
        }
    }
    Ok(vec![path.to_path_buf()])
}

/// rv[N[%]] / -rv[N[%]]: resolve a count-or-percent spec against
/// the existing volume set, then create that many .rev files.
fn rv_cmd_spec(path: &Path, spec: &str) -> io::Result<()> {
    let volumes = volume_set_files(path)?.len();
    rv_cmd(path, rv_count(spec, volumes)?)
}

fn rv_cmd(path: &Path, count: u32) -> io::Result<()> {
    if count == 0 || count > 100 {
        return Err(bad("rv count must be 1-100, e.g. rv3"));
    }
    let volumes = volume_set_files(path)?;
    if volumes.len() > 10000 {
        return Err(bad("too many volumes for recovery volumes (>10000)"));
    }
    let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let stem = archive_stem(&path.file_name().unwrap_or_default().to_string_lossy());
    // Streamed chunk-wise; only sizes are held in RAM. Sanity cap is
    // generous (16 TiB per volume) since disk, not RAM, is the limit.
    let mut sizes: Vec<u64> = Vec::new();
    for v in &volumes {
        let len = fs::metadata(v)?.len();
        if len > 16 * 1024 * 1024 * 1024 * 1024 {
            return Err(bad("volume too large for recovery volumes (>16 TiB)"));
        }
        sizes.push(len);
    }
    let padded = sizes.iter().copied().max().unwrap_or(0);
    if padded == 0 {
        return Err(bad("cannot create recovery volumes for an empty archive"));
    }
    // RAR sets get RAR5-compatible .rev files (published format);
    // other formats keep RustRAR's own RUSTAR-REV1 below.
    if rev_rar5::is_rar_set(&volumes) {
        return rev_rar5::create(&dir, &stem, &volumes, &sizes, count);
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
    let sizes_str: Vec<String> = sizes.iter().map(|d| d.to_string()).collect();
    // Per-volume CRCs so rc can spot a same-size corrupted volume.
    let mut vol_crc_str: Vec<String> = Vec::new();
    for v in &volumes {
        vol_crc_str.push(format!("{:08x}", file_crc32(v)?));
    }
    // Parity is computed into a temp file first because the header
    // (written before the parity) carries the parity CRC.
    let anchor = rev_path(&dir, &stem, 0);
    let (parity_tmp_path, parity_tmp_file) = sibling_temp_file(&anchor)?;
    drop(parity_tmp_file);
    // sibling_temp_file is write-only; parity needs read+write.
    let mut parity_tmp = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&parity_tmp_path)?;
    let rv_result = (|| -> io::Result<()> {
        let mut vol_files: Vec<File> = volumes
            .iter()
            .map(File::open)
            .collect::<io::Result<Vec<_>>>()?;
        let mut chunk = vec![0u8; 256 * 1024];
        let mut parity_chunk = vec![0u8; 256 * 1024];
        for r in 0..count as usize {
            check_cancel()?;
            parity_tmp.set_len(0)?;
            parity_tmp.seek(SeekFrom::Start(0))?;
            let mut crc_state = 0xFFFF_FFFFu32;
            let mut offset = 0u64;
            while offset < padded {
                check_cancel()?;
                let want = ((padded - offset).min(chunk.len() as u64)) as usize;
                parity_chunk[..want].fill(0);
                for (j, vf) in vol_files.iter_mut().enumerate() {
                    if offset >= sizes[j] {
                        continue;
                    }
                    let n = ((sizes[j] - offset).min(want as u64)) as usize;
                    read_exact_at(vf, offset, &mut chunk[..n])?;
                    gf.xor_into(gf.coeff(r, j), &mut parity_chunk[..want], &chunk[..n]);
                }
                crc_state = crc32_update(crc_state, &parity_chunk[..want]);
                parity_tmp.write_all(&parity_chunk[..want])?;
                offset += want as u64;
            }
            parity_tmp.flush()?;
            let mut header = format!(
                "RUSTAR-REV1\nbase={}\nindex={r}\ncount={count}\npadded={padded}\nsizes={}\nvolcrc={}\ncrc={:08x}\n",
                names.first().cloned().unwrap_or_default(),
                sizes_str.join(","),
                vol_crc_str.join(","),
                crc_state ^ 0xFFFF_FFFF
            );
            for n in &names {
                header.push_str(&format!("name={n}\n"));
            }
            header.push('\n');
            let out = rev_path(&dir, &stem, r);
            let mut f = prepare_output_file(&out)?;
            f.write_all(header.as_bytes())?;
            parity_tmp.seek(SeekFrom::Start(0))?;
            copy_cancel(&mut Read::by_ref(&mut parity_tmp).take(padded), &mut f)?;
            f.flush()?;
            println!("created recovery volume {}", out.display());
        }
        Ok(())
    })();
    let _ = fs::remove_file(&parity_tmp_path);
    rv_result?;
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
    // RAR5-compatible .rev files first (stem.partN.rev).
    if let Some(result) = rev_rar5::try_rc(&dir, &stem) {
        return result;
    }
    // Collect .rev files for this stem.
    let mut revs: Vec<RevInfo> = Vec::new();
    for r in 0..100 {
        let p = rev_path(&dir, &stem, r);
        if p.is_file() {
            match parse_rev_file(&p) {
                Some(info) => revs.push(info),
                None => return Err(bad(&format!("{} is not a readable recovery volume (corrupt header or parity)", p.display()))),
            }
        } else if r > 0 && !revs.is_empty() {
            break;
        }
    }
    if revs.is_empty() {
        // No recovery volumes: a recovery record can repair
        // damaged blocks in place, but cannot rebuild a missing
        // volume. Native RAR5 RR first, then the trailer form.
        if path.is_file() && rar5_service::has_native_rr(path) {
            let (tmp, tmp_file) = sibling_temp_file(path)?;
            drop(tmp_file);
            let _ = fs::remove_file(&tmp);
            match rar5_service::repair_rr(path, &tmp) {
                Ok(Some(outcome)) => {
                    if let Err(e) = fs::rename(&tmp, path) {
                        let _ = fs::remove_file(&tmp);
                        return Err(e);
                    }
                    if outcome.repaired_ranges == 0 {
                        println!("{}: recovery record intact, no missing volumes", path.display());
                    } else {
                        println!(
                            "{}: rebuilt {} damaged sector(s) from the native recovery record",
                            path.display(),
                            outcome.damaged_sectors
                        );
                    }
                    return Ok(());
                }
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }
        if path.is_file() {
            let file_len = fs::metadata(path)?.len();
            let effective_len = sign_orig_len_at(path, file_len).unwrap_or(file_len);
            if recovery_info_at(path, effective_len).is_some() {
                return match recovery_reconstruct_stream(path, effective_len, path)? {
                    Some((tmp, bad_blocks)) => {
                        // Atomic in-place replace via sibling temp.
                        if let Err(e) = fs::rename(&tmp, path) {
                            let _ = fs::remove_file(&tmp);
                            return Err(e);
                        }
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
    let (names, sizes, padded, vol_crcs) = (
        first.names.clone(),
        first.sizes.clone(),
        first.padded,
        first.vol_crcs.clone(),
    );
    if revs.iter().any(|r| {
        r.names != names || r.sizes != sizes || r.padded != padded || r.vol_crcs != vol_crcs
    }) {
        return Err(bad("recovery volumes do not belong to the same volume set"));
    }
    // Present volumes are streamed chunk-wise; only paths are kept.
    // A volume with the wrong size, or a CRC mismatch when volcrc is
    // recorded, counts as damaged: it is excluded from the parity
    // math and rebuilt like a missing one.
    let mut present: Vec<Option<PathBuf>> = Vec::new();
    let mut missing: Vec<usize> = Vec::new();
    let mut damaged: Vec<usize> = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let p = dir.join(name);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(bad(&format!(
                    "volume {} is a symlink; refusing to follow it",
                    p.display()
                )));
            }
            Ok(m) if m.is_file() => {
                let bad_size = m.len() != sizes[i];
                let bad_crc = !bad_size
                    && vol_crcs.get(i).is_some_and(|&want| {
                        file_crc32(&p).map(|got| got != want).unwrap_or(true)
                    });
                if bad_size || bad_crc {
                    println!(
                        "volume {} is damaged ({}); rebuilding it from recovery volumes",
                        p.display(),
                        if bad_size {
                            format!("size {} != {}", m.len(), sizes[i])
                        } else {
                            "CRC mismatch".to_string()
                        }
                    );
                    present.push(None);
                    missing.push(i);
                    damaged.push(i);
                } else {
                    present.push(Some(p));
                }
            }
            Ok(_) => {
                return Err(bad(&format!("volume {} is not a regular file", p.display())));
            }
            Err(_) => {
                present.push(None);
                missing.push(i);
            }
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
    // Reconstruct chunk-wise: rhs_r = parity_r XOR sum over present
    // volumes coeff(r, j) * vol_j, then missing_k = sum_e inv[k][e] *
    // rhs_e. Outputs go to sibling temps first and are renamed into
    // place only when every missing volume is complete, so a cancel
    // or error never leaves a truncated volume behind.
    let mut present_files: Vec<Option<File>> = present
        .iter()
        .map(|p| p.as_ref().map(File::open).transpose())
        .collect::<io::Result<Vec<_>>>()?;
    let mut rev_files: Vec<File> = used
        .iter()
        .map(|rev| File::open(&rev.parity_path))
        .collect::<io::Result<Vec<_>>>()?;
    let mut out_temps: Vec<(PathBuf, File, PathBuf)> = Vec::new();
    for &vol_idx in &missing {
        let out = dir.join(&names[vol_idx]);
        let (tmp, f) = sibling_temp_file(&out)?;
        out_temps.push((tmp, f, out));
    }
    let rc_result = (|| -> io::Result<()> {
        let mut chunk = vec![0u8; 256 * 1024];
        let mut rhs: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; 256 * 1024]).collect();
        let mut rebuilt = vec![0u8; 256 * 1024];
        let mut offset = 0u64;
        while offset < padded {
            check_cancel()?;
            let want = ((padded - offset).min(chunk.len() as u64)) as usize;
            for e in 0..m {
                read_exact_at(
                    &mut rev_files[e],
                    used[e].parity_off + offset,
                    &mut rhs[e][..want],
                )?;
                for (j, pf) in present_files.iter_mut().enumerate() {
                    if let Some(pf) = pf {
                        if offset >= sizes[j] {
                            continue;
                        }
                        let n = ((sizes[j] - offset).min(want as u64)) as usize;
                        read_exact_at(pf, offset, &mut chunk[..n])?;
                        gf.xor_into(
                            gf.coeff(used[e].index, j),
                            &mut rhs[e][..want],
                            &chunk[..n],
                        );
                    }
                }
            }
            for (k, &vol_idx) in missing.iter().enumerate() {
                if offset >= sizes[vol_idx] {
                    continue;
                }
                let n = ((sizes[vol_idx] - offset).min(want as u64)) as usize;
                rebuilt[..n].fill(0);
                for e in 0..m {
                    gf.xor_into(inv[k][e], &mut rebuilt[..n], &rhs[e][..n]);
                }
                out_temps[k].1.write_all(&rebuilt[..n])?;
            }
            offset += want as u64;
        }
        for (_, f, _) in &mut out_temps {
            f.flush()?;
        }
        Ok(())
    })();
    if let Err(e) = rc_result {
        for (tmp, _, _) in &out_temps {
            let _ = fs::remove_file(tmp);
        }
        return Err(e);
    }
    for (k, (tmp, f, out)) in out_temps.into_iter().enumerate() {
        drop(f);
        let vol_idx = missing[k];
        if damaged.contains(&vol_idx) {
            // Rebuilt temp is complete; only now replace the damaged
            // volume (remove first: rename cannot replace on Windows).
            // A symlink swapped in meanwhile is still refused.
            match fs::symlink_metadata(&out) {
                Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
                    let _ = fs::remove_file(&tmp);
                    return Err(bad(&format!(
                        "{} changed during reconstruction; refusing to overwrite",
                        out.display()
                    )));
                }
                Ok(_) => fs::remove_file(&out)?,
                Err(_) => {}
            }
            fs::rename(&tmp, &out)?;
            println!("reconstructed damaged volume {}", out.display());
            continue;
        }
        // The target was missing; if something appeared meanwhile,
        // rename would replace it on Unix. Refuse instead.
        if fs::symlink_metadata(&out).is_ok() {
            let _ = fs::remove_file(&tmp);
            return Err(bad(&format!(
                "{} appeared during reconstruction; refusing to overwrite",
                out.display()
            )));
        }
        fs::rename(&tmp, &out)?;
        println!("reconstructed missing volume {}", out.display());
    }
    Ok(())
}

// ---- Find files (FINDFILES) + archive information (INFO) core ----
//
// Pure/streaming helpers behind the GUI dialogs, kept here so they
// are unit-testable without Windows. The dialog layouts themselves
// come from the original dialog templates; values
// shown there are read from the archive, never invented: a field
// the format does not store stays None and the GUI leaves it blank.

/// Streaming byte-pattern search across chunk boundaries.
/// Case-insensitive matching folds ASCII letters only (plus the
/// pattern itself is lowercased as text for string searches, so
/// non-ASCII text still matches its exact lowercase form).
#[derive(Clone, Debug)]
pub struct ByteSearch {
    patterns: Vec<Vec<u8>>,
    case_sensitive: bool,
    tail: Vec<u8>,
    found: bool,
}

impl ByteSearch {
    /// String search. With `all_tables` (FINDFILES "Use all
    /// tables") the UTF-16LE and UTF-16BE encodings are searched
    /// as well as UTF-8, so text stored in either encoding hits.
    pub fn new_string(text: &str, case_sensitive: bool, all_tables: bool) -> Self {
        let needle = if case_sensitive {
            text.to_string()
        } else {
            text.to_lowercase()
        };
        let mut patterns = vec![needle.as_bytes().to_vec()];
        if all_tables {
            let units: Vec<u16> = needle.encode_utf16().collect();
            patterns.push(units.iter().flat_map(|u| u.to_le_bytes()).collect());
            patterns.push(units.iter().flat_map(|u| u.to_be_bytes()).collect());
        }
        ByteSearch {
            patterns,
            case_sensitive,
            tail: Vec::new(),
            found: false,
        }
    }

    /// Raw byte search (FINDFILES "Hexadecimal search"). Hex bytes
    /// are exact; the Match case flag does not fold them.
    pub fn new_bytes(bytes: Vec<u8>) -> Self {
        ByteSearch {
            patterns: vec![bytes],
            case_sensitive: true,
            tail: Vec::new(),
            found: false,
        }
    }

    pub fn found(&self) -> bool {
        self.found
    }

    /// Feed one chunk; returns true once any pattern has matched.
    pub fn feed(&mut self, chunk: &[u8]) -> bool {
        if self.found {
            return true;
        }
        let mut data = std::mem::take(&mut self.tail);
        if self.case_sensitive {
            data.extend_from_slice(chunk);
        } else {
            data.extend(chunk.iter().map(|b| b.to_ascii_lowercase()));
        }
        for pat in &self.patterns {
            if !pat.is_empty()
                && data.len() >= pat.len()
                && data.windows(pat.len()).any(|w| w == pat.as_slice())
            {
                self.found = true;
                return true;
            }
        }
        let keep = self
            .patterns
            .iter()
            .map(|p| p.len().saturating_sub(1))
            .max()
            .unwrap_or(0)
            .min(data.len());
        self.tail = data[data.len() - keep..].to_vec();
        false
    }
}

/// Parse a hexadecimal search string: byte pairs, optionally
/// separated by spaces or commas ("4D 5A", "4d,5a", "4D5A").
pub fn parse_hex_search(text: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    if cleaned.is_empty() {
        return Err("Enter a hexadecimal string to find, e.g. 4D 5A.".to_string());
    }
    if cleaned.len() % 2 != 0 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "\"{text}\" is not a hexadecimal string (byte pairs like 4D 5A)."
        ));
    }
    let bytes = cleaned.as_bytes();
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in bytes.chunks(2) {
        let s = std::str::from_utf8(pair).unwrap_or("zz");
        out.push(u8::from_str_radix(s, 16).map_err(|_| {
            format!("\"{text}\" is not a hexadecimal string (byte pairs like 4D 5A).")
        })?);
    }
    Ok(out)
}

/// Wildcard DP shared by the find masks: `*`/`?` full match.
fn wildcard_dp(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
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

/// FINDFILES name mask: `;`-separated masks, empty mask matches
/// everything, a mask without wildcards is a substring match
/// (the pre-existing Find behavior), a wildcard mask must match
/// the whole name or its last path component.
pub fn mask_matches(mask: &str, name: &str, case_sensitive: bool) -> bool {
    let masks: Vec<&str> = mask
        .split(';')
        .map(|m| m.trim())
        .filter(|m| !m.is_empty())
        .collect();
    if masks.is_empty() {
        return true;
    }
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    masks.iter().any(|m| {
        let (pat, full, base) = if case_sensitive {
            (m.to_string(), name.to_string(), base.to_string())
        } else {
            (m.to_lowercase(), name.to_lowercase(), base.to_lowercase())
        };
        if pat.contains('*') || pat.contains('?') {
            wildcard_dp(&pat, &full) || wildcard_dp(&pat, &base)
        } else {
            full.contains(&pat)
        }
    })
}

/// Metadata for the INFO archive page. None = the format does not
/// store it (the GUI leaves that row blank rather than guessing).
#[derive(Clone, Debug, Default)]
pub struct ArchiveMeta {
    pub version_to_extract: Option<String>,
    pub original_os: Option<String>,
    pub sfx_size: u64,
    pub encryption: Option<bool>,
    pub dictionary_size: Option<u64>,
    pub recovery_percent: Option<u32>,
    pub locked: bool,
    pub has_comment: bool,
}

/// Offset of `magic` within the first `cap` bytes (SFX stub size
/// for formats whose payload is not located from the tail).
fn signature_offset(path: &Path, magic: &[u8], cap: u64) -> u64 {
    let Ok(mut f) = File::open(path) else {
        return 0;
    };
    let mut data = Vec::new();
    if std::io::Read::by_ref(&mut f).take(cap).read_to_end(&mut data).is_err() {
        return 0;
    }
    if data.len() < magic.len() {
        return 0;
    }
    data.windows(magic.len())
        .position(|w| w == magic)
        .map(|p| p as u64)
        .unwrap_or(0)
}

pub fn archive_meta(path: &Path) -> ArchiveMeta {
    let mut meta = ArchiveMeta {
        locked: zip_is_locked(path) || rar_is_locked(path),
        has_comment: matches!(get_comment(path), Ok(Some(_))),
        ..Default::default()
    };
    let file_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    // Recovery record may sit under a signature trailer.
    meta.recovery_percent = recovery_info_at(path, file_len)
        .or_else(|| {
            sign_orig_len_at(path, file_len)
                .and_then(|orig| recovery_info_at(path, orig))
        })
        .map(|i| i.percent);
    match detect(path) {
        Ok(Format::Zip) => {
            meta.sfx_size = zip_offset(path).unwrap_or(0);
            if let Ok(records) = zip_cd_records(path) {
                let mut version = 0u16;
                let mut encrypted = false;
                for r in &records {
                    if r.raw_cd.len() >= 8 {
                        // Version made by (host in high byte) at +4,
                        // version needed to extract at +6.
                        version = version
                            .max(u16::from_le_bytes([r.raw_cd[6], r.raw_cd[7]]));
                        if meta.original_os.is_none() {
                            meta.original_os = match r.raw_cd[5] {
                                0 => Some("MS-DOS".to_string()),
                                3 => Some("Unix".to_string()),
                                10 => Some("Windows NTFS".to_string()),
                                14 => Some("VFAT".to_string()),
                                19 => Some("OS X".to_string()),
                                _ => None,
                            };
                        }
                    }
                    encrypted |= r.flags & 1 != 0 || r.method == 99;
                }
                if version > 0 {
                    meta.version_to_extract =
                        Some(format!("{}.{}", version / 10, version % 10));
                }
                meta.encryption = Some(encrypted);
            }
        }
        Ok(Format::Rar) => {
            let mut head = [0u8; 8];
            if File::open(path)
                .and_then(|mut f| f.read_exact(&mut head))
                .is_ok()
                && head.starts_with(b"Rar!\x1a\x07\x01\x00")
            {
                meta.version_to_extract = Some("5.0".to_string());
            }
            meta.sfx_size = signature_offset(path, b"Rar!\x1a\x07", 64 * 1024 * 1024);
        }
        Ok(Format::SevenZ) => {
            let mut head = [0u8; 8];
            if File::open(path)
                .and_then(|mut f| f.read_exact(&mut head))
                .is_ok()
                && head.starts_with(b"7z\xbc\xaf\x27\x1c")
            {
                meta.version_to_extract = Some(format!("{}.{}", head[6], head[7]));
            }
            meta.sfx_size =
                signature_offset(path, b"7z\xbc\xaf\x27\x1c", 64 * 1024 * 1024);
        }
        _ => {}
    }
    meta
}

/// FINDDLG text search: byte range of the next match at or after
/// `from`, wrapping to the start once. Whole-word matches must be
/// bounded by non-alphanumeric/underscore characters.
pub fn find_in_text(
    haystack: &str,
    needle: &str,
    whole_word: bool,
    case_sensitive: bool,
    from: usize,
) -> Option<(usize, usize)> {
    if needle.is_empty() || haystack.is_empty() {
        return None;
    }
    let (hay, nee) = if case_sensitive {
        (haystack.to_string(), needle.to_string())
    } else {
        (haystack.to_lowercase(), needle.to_lowercase())
    };
    // Lowercasing can change byte lengths; only trust offsets when
    // it did not (true for ASCII and most scripts).
    if hay.len() != haystack.len() {
        return haystack.find(needle).map(|s| (s, s + needle.len()));
    }
    let word_char = |c: char| c.is_alphanumeric() || c == '_';
    let mut start = from.min(hay.len());
    loop {
        let found = hay[start..].find(&nee).map(|p| start + p);
        match found {
            Some(pos) => {
                let end = pos + nee.len();
                let before_ok = !whole_word
                    || hay[..pos]
                        .chars()
                        .next_back()
                        .map(|c| !word_char(c))
                        .unwrap_or(true);
                let after_ok = !whole_word
                    || hay[end..]
                        .chars()
                        .next()
                        .map(|c| !word_char(c))
                        .unwrap_or(true);
                if before_ok && after_ok {
                    return Some((pos, end));
                }
                start = pos + hay[pos..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                if start > hay.len() {
                    return None;
                }
            }
            None => {
                if from == 0 || start == 0 {
                    return None;
                }
                // Wrap once.
                return find_in_text(haystack, needle, whole_word, case_sensitive, 0)
                    .filter(|(pos, _)| *pos < from);
            }
        }
    }
}

/// FINDFILES parameters (dialog ids 101/108/109/110/111/106/107/
/// 102/103/104/105). `search` is None for a name-only search.
#[derive(Clone, Debug)]
pub struct FindParams {
    pub names: String,
    pub search: Option<ByteSearch>,
    pub match_case: bool,
    pub archive_types: String,
    pub subfolders: bool,
    pub in_files: bool,
    pub in_archives: bool,
    pub skip_encrypted: bool,
}

#[derive(Clone, Debug)]
pub struct FindHit {
    /// "path" for a plain file, "archive > entry" inside one.
    pub display: String,
    pub archive: Option<PathBuf>,
    pub entry_index: Option<usize>,
}

#[derive(Clone, Debug, Default)]
pub struct FindOutcome {
    pub hits: Vec<FindHit>,
    /// Files/archives/entries that could not be read.
    pub errors: usize,
    pub truncated: bool,
}

const FIND_HIT_CAP: usize = 10_000;

fn find_is_archive_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    [
        ".zip", ".jar", ".epub", ".docx", ".xlsx", ".pptx", ".apk", ".rar", ".7z",
        ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
        ".tar.zst", ".tzst", ".gz", ".bz2", ".xz", ".zst",
    ]
    .iter()
    .any(|ext| name.ends_with(ext))
}

fn find_plain_file(
    path: &Path,
    params: &FindParams,
    outcome: &mut FindOutcome,
) {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    if !mask_matches(&params.names, &name, params.match_case) {
        return;
    }
    let hit = match &params.search {
        None => true,
        Some(template) => {
            let mut search = template.clone();
            match File::open(path) {
                Ok(mut f) => {
                    let mut buf = [0u8; 64 * 1024];
                    let mut ok = true;
                    loop {
                        match f.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if search.feed(&buf[..n]) {
                                    break;
                                }
                            }
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if !ok {
                        outcome.errors += 1;
                        return;
                    }
                    search.found()
                }
                Err(_) => {
                    outcome.errors += 1;
                    return;
                }
            }
        }
    };
    if hit {
        if outcome.hits.len() >= FIND_HIT_CAP {
            outcome.truncated = true;
            return;
        }
        outcome.hits.push(FindHit {
            display: path.display().to_string(),
            archive: None,
            entry_index: None,
        });
    }
}

fn find_in_archive(
    path: &Path,
    params: &FindParams,
    cancel: &std::sync::atomic::AtomicBool,
    outcome: &mut FindOutcome,
) {
    let infos = match list_entry_infos(path) {
        Ok(infos) => infos,
        Err(_) => {
            if !params.skip_encrypted {
                outcome.errors += 1;
            }
            return;
        }
    };
    for entry in infos.iter().filter(|e| !e.is_dir) {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if !mask_matches(&params.names, &entry.name, params.match_case) {
            continue;
        }
        let hit = match &params.search {
            None => true,
            Some(template) => {
                // Stream the entry through the matcher; the sink
                // errors as soon as it matches so a huge entry is
                // not decoded to the end for a hit at its start.
                struct Sink<'a> {
                    search: &'a mut ByteSearch,
                }
                impl Write for Sink<'_> {
                    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                        if self.search.feed(buf) {
                            return Err(io::Error::other("found"));
                        }
                        Ok(buf.len())
                    }
                    fn flush(&mut self) -> io::Result<()> {
                        Ok(())
                    }
                }
                let mut search = template.clone();
                let result = copy_entry_by_index(
                    path,
                    entry.index,
                    &mut Sink {
                        search: &mut search,
                    },
                );
                if search.found() {
                    true
                } else if result.is_err() {
                    // Unreadable entry (encrypted without the right
                    // password, corrupt, ...): Skip encrypted
                    // swallows it, otherwise it is counted.
                    if !params.skip_encrypted {
                        outcome.errors += 1;
                    }
                    false
                } else {
                    false
                }
            }
        };
        if hit {
            if outcome.hits.len() >= FIND_HIT_CAP {
                outcome.truncated = true;
                return;
            }
            outcome.hits.push(FindHit {
                display: format!("{} > {}", path.display(), entry.name),
                archive: Some(path.to_path_buf()),
                entry_index: Some(entry.index),
            });
        }
    }
}

/// FINDFILES search. `area` is a folder (walked, honoring
/// subfolders/files/archives/archive-types) or a single file
/// (an archive searches its entries, anything else is searched
/// as a plain file). Results are capped; cancel is polled
/// between files and entries.
pub fn find_search(
    area: &Path,
    params: &FindParams,
    cancel: &std::sync::atomic::AtomicBool,
) -> FindOutcome {
    let mut outcome = FindOutcome::default();
    let cancelled = |c: &std::sync::atomic::AtomicBool| {
        c.load(std::sync::atomic::Ordering::SeqCst)
    };
    if area.is_file() {
        progress_file(&area.display().to_string());
        if params.in_archives && detect(area).is_ok() {
            find_in_archive(area, params, cancel, &mut outcome);
        } else if params.in_files {
            find_plain_file(area, params, &mut outcome);
        }
        return outcome;
    }
    if !area.is_dir() {
        outcome.errors += 1;
        return outcome;
    }
    let mut stack = vec![area.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if cancelled(cancel) || outcome.truncated {
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                outcome.errors += 1;
                continue;
            }
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        paths.sort();
        // Push subfolders reversed so the walk stays in sorted order.
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for path in paths {
            if cancelled(cancel) || outcome.truncated {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                if params.subfolders {
                    subdirs.push(path);
                }
                continue;
            }
            if !meta.is_file() {
                continue; // symlink/other: never followed
            }
            progress_file(&path.display().to_string());
            let archive_name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            if params.in_archives
                && find_is_archive_name(&path)
                && mask_matches(&params.archive_types, &archive_name, false)
            {
                find_in_archive(&path, params, cancel, &mut outcome);
            } else if params.in_files {
                find_plain_file(&path, params, &mut outcome);
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    // One sequential test: cancel flag, password store and env scrub
    // are process-global, so parallel tests would race each other.
    #[test]
    fn cancel_password_and_duplicate_index() {
        // Profile save switches: -m5 -s must capture level 9 +
        // solid, not file defaults (level 5 = -m3, solid=false).
        let mut ps = Settings::default();
        profile_save_switches(&mut ps, &["-m5".into(), "-s".into()]).unwrap();
        assert_eq!(ps.level, 9);
        assert!(ps.solid);
        assert!(profile_save_switches(&mut ps, &["-zz".into()]).is_err());
        // CLI gaps: exit codes, RAR units, idn, time selector.
        assert_eq!(exit_code_for(&bad("wrong password")), 11);
        assert_eq!(exit_code_for(&bad("unknown switch -zz")), 7);
        assert_eq!(exit_code_for(&bad("CRC failed")), 3);
        assert_eq!(exit_code_for(&bad("archive is locked")), 4);
        assert_eq!(exit_code_for(&bad("no matching files")), 10);
        assert_eq!(exit_code_for(&bad("cancelled")), 255);
        assert_eq!(parse_volume_size("100").unwrap(), 100_000);
        assert_eq!(parse_volume_size("1.5M").unwrap(), 1_500_000);
        assert_eq!(parse_volume_size("1m").unwrap(), 1048576);
        // Regression: overflow must error, never saturate
        // into one huge volume with rc0; sub-byte/exponent/inf
        // forms must not silently become no volumes either.
        assert!(parse_volume_size("999999999999999999999T").is_err());
        assert!(parse_volume_size("999999999999999999999").is_err());
        assert!(parse_volume_size("2t").is_err());
        assert!(parse_volume_size("1t").is_ok());
        assert!(parse_volume_size("1e999").is_err());
        assert!(parse_volume_size("inf").is_err());
        assert!(parse_volume_size("0.0001B").is_err());
        assert!(parse_volume_size("0").is_err());
        assert_eq!(parse_volume_size("0.5k").unwrap(), 512);
        // Per-volume sizes: first sizes first, last repeats.
        assert_eq!(volume_size_for(&[100, 200], 1), 100);
        assert_eq!(volume_size_for(&[100, 200], 2), 200);
        assert_eq!(volume_size_for(&[100, 200], 9), 200);
        // Lone part1 is a single-volume archive, not a set;
        // part2 beside it makes it one.
        let vdir = unique_temp_dir("rustrar-volset").unwrap();
        let part1 = vdir.join("one.part1.rar");
        fs::write(&part1, b"Rar!").unwrap();
        assert!(!is_volume_set(&part1));
        fs::write(vdir.join("one.part2.rar"), b"Rar!").unwrap();
        assert!(is_volume_set(&part1));
        let _ = fs::remove_dir_all(&vdir);
        // Header-encrypted RAR4: the completeness walk must
        // not read ciphertext headers as plain sizes
        // (interop rar4-henc phantom truncation).
        let hdir = unique_temp_dir("rustrar-henc").unwrap();
        let henc = hdir.join("henc.rar");
        let mut hbytes = b"Rar!\x1a\x07\x00".to_vec();
        hbytes.extend_from_slice(&[0, 0, 0x73, 0x80, 0x00, 13, 0]);
        hbytes.extend_from_slice(&[0u8; 6]);
        hbytes.extend_from_slice(&[0xa5u8; 64]);
        fs::write(&henc, &hbytes).unwrap();
        assert!(rar_check_complete(&henc).is_ok());
        let _ = fs::remove_dir_all(&hdir);
        assert_eq!(parse_dict_size("64").unwrap(), 64*1024*1024);
        assert!(parse_id_flags("n").is_ok());
        assert_eq!(split_time_selector("c20260101"), ("c", "20260101"));
        // Printed version always matches Cargo.toml (was hardcoded
        // 1.6.0 through 1.8.0).
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        // 7z split-volume names parse as a volume set.
        let (prefix, num, _w, suffix, base) = parse_volume_name("test.7z.001").unwrap();
        assert_eq!((prefix.as_str(), num, suffix.as_str(), base.as_str()), ("test.7z.", 1, "", "test.7z"));
        // Benchmark round-trips and reports a positive result.
        reset_cancel();
        let bench = run_benchmark(8 * 1024 * 1024).unwrap();
        assert!(bench.processed >= 8 * 1024 * 1024);
        assert!(bench.compressed < bench.processed);
        assert!(bench.kb_per_sec() > 0.0);
        assert_eq!(dictionary_size(), 32 * 1024 * 1024);
        // -ag format expansion (2026-12-23 01:07:05 UTC = 1797988025).
        assert_eq!(expand_ag_format("", 1797988025, 1), "20261223010705");
        assert_eq!(expand_ag_format("YYYY-MM-DD", 1797988025, 1), "2026-12-23");
        assert_eq!(expand_ag_format("DD-MMM-YY", 1797988025, 1), "23-Dec-26");
        assert_eq!(expand_ag_format("YYYY{year}-A", 1797988025, 1), "2026year-3");
        assert_eq!(expand_ag_format("YYYYMMDD-NN", 1797988025, 7), "20261223-07");
        assert_eq!(expand_name_mask_at("backup-%Y-%M-%D-%H%N", 1797988025), "backup-2026-12-23-0107");
        // Selection switches: date/period/size parsing + mask match.
        assert_eq!(parse_rar_date("20261223").unwrap(), 1797984000);
        assert_eq!(parse_rar_date("20261223010705").unwrap(), 1797988025);
        assert!(parse_rar_date("20260231").is_err());
        assert!(parse_rar_date("20261301").is_err());
        assert_eq!(parse_rar_period("10d").unwrap(), 864_000);
        assert_eq!(parse_rar_period("2h30m").unwrap(), 9_000);
        assert_eq!(parse_rar_period("1w").unwrap(), 604_800);
        assert_eq!(parse_rar_period("3").unwrap(), 259_200);
        assert!(parse_rar_period("10x").is_err());
        assert_eq!(parse_filter_size("0").unwrap(), 0);
        assert_eq!(parse_filter_size("10k").unwrap(), 10_240);
        assert!(selection_mask_matches("*.tmp", "درخت/فایل.tmp"));
        assert!(selection_mask_matches("*.tmp", "a.tmp"));
        assert!(!selection_mask_matches("*.tmp", "a.txt"));
        assert!(selection_mask_matches("زیرپوشه", "زیرپوشه/فایل.bin"));
        assert!(selection_mask_matches("سلام*", "درخت/سلام دنیا.txt"));
        // Extract-side selection predicate over entry metadata.
        env::set_var("RUSTAR_XCL", "*.tmp");
        env::set_var("RUSTAR_SM", "100");
        assert!(!entry_selection_accepts("درخت/فایل.tmp", false, 5000, 0));
        assert!(!entry_selection_accepts("درخت/سلام.txt", false, 50, 0));
        assert!(entry_selection_accepts("درخت/سلام.txt", false, 5000, 0));
        assert!(entry_selection_accepts("درخت/", true, 0, 0));
        // List-side filtering keeps folders (only -x drops them),
        // drops the .tmp and the too-small file.
        let listed = filter_entries_by_selection(vec![
            EntryInfo::basic("درخت/".into(), 0, true),
            EntryInfo::basic("درخت/سلام.txt".into(), 5000, false),
            EntryInfo::basic("درخت/فایل.tmp".into(), 5000, false),
            EntryInfo::basic("درخت/کوچک.txt".into(), 50, false),
        ]);
        let names: Vec<&str> = listed.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["درخت/", "درخت/سلام.txt"]);
        env::remove_var("RUSTAR_XCL");
        env::remove_var("RUSTAR_SM");
        // No switches: listing filter is a pass-through.
        assert_eq!(
            filter_entries_by_selection(vec![EntryInfo::basic("a.tmp".into(), 1, false)]).len(),
            1
        );
        // -ep2/-ep3 stored names and -ep3 restore targets.
        let full = full_path_name(Path::new("/tmp/سلام/فایل.txt"), 3);
        assert!(full.ends_with("tmp/سلام/فایل.txt"), "{full}");
        assert!(!full.starts_with('/'));
        let dest = Path::new("/dest");
        #[cfg(not(windows))]
        {
            assert_eq!(
                absolute_target(dest, "C_/tmp/سلام.txt").unwrap(),
                PathBuf::from("/tmp/سلام.txt")
            );
            assert_eq!(
                absolute_target(dest, "__server/share/a.txt").unwrap(),
                PathBuf::from("/server/share/a.txt")
            );
        }
        assert!(absolute_target(dest, "C_/../evil.txt").is_err());
        // -cl/-cu name case (Persian unchanged) and -ms store types.
        env::set_var("RUSTAR_CASE", "lower");
        assert_eq!(apply_name_case("درخت/SALAM.TXT".into()), "درخت/salam.txt");
        env::set_var("RUSTAR_CASE", "upper");
        assert_eq!(apply_name_case("درخت/salam.txt".into()), "درخت/SALAM.TXT");
        env::remove_var("RUSTAR_CASE");
        assert_eq!(apply_name_case("Salam.txt".into()), "Salam.txt");
        env::set_var("RUSTAR_MS", "*.jpg;png");
        assert!(store_type_matches("درخت/عکس.JPG"));
        assert!(store_type_matches("a/b.png"));
        assert!(!store_type_matches("a/b.txt"));
        env::remove_var("RUSTAR_MS");
        assert!(!store_type_matches("a/b.jpg"));
        // Message/priority/work switches: -id flags, -ri parsing,
        // -w work directory, quiet levels.
        assert!(parse_id_flags("q").is_ok());
        assert!(parse_id_flags("cdpq").is_ok());
        assert!(parse_id_flags("").is_err());
        assert!(parse_id_flags("x").is_err());
        assert_eq!(parse_priority("0").unwrap(), (0, 0));
        assert_eq!(parse_priority("15:100").unwrap(), (15, 100));
        assert!(parse_priority("16").is_err());
        assert!(parse_priority("1:1001").is_err());
        assert!(parse_priority("x").is_err());
        assert_eq!(quiet_level(), 0);
        env::set_var("RUSTAR_QUIET", "1");
        assert_eq!(quiet_level(), 1);
        env::set_var("RUSTAR_INUL", "1");
        assert_eq!(quiet_level(), 2);
        env::remove_var("RUSTAR_QUIET");
        env::remove_var("RUSTAR_INUL");
        env::set_var("RUSTAR_WORKDIR", "/tmp/کار-پوشه");
        assert_eq!(work_dir(), PathBuf::from("/tmp/کار-پوشه"));
        env::remove_var("RUSTAR_WORKDIR");
        // -si name validation: default, Persian, no paths/illegal.
        assert_eq!(validate_si_name("").unwrap(), "stdin");
        assert_eq!(validate_si_name("سلام.txt").unwrap(), "سلام.txt");
        assert!(validate_si_name("a/b.txt").is_err());
        assert!(validate_si_name("a:b.txt").is_err());
        assert!(validate_si_name("CON").is_err());
        // -cfg- makes load_settings ignore the config file.
        env::set_var("RUSTAR_CFG_OFF", "1");
        assert_eq!(load_settings().level, Settings::default().level);
        env::remove_var("RUSTAR_CFG_OFF");
        // Cooperative cancel: copy_cancel aborts, reset restores.
        reset_cancel();
        assert!(!cancel_requested());
        assert!(check_cancel().is_ok());
        request_cancel();
        assert!(cancel_requested());
        assert!(check_cancel().is_err());
        let mut sink = Vec::new();
        assert!(copy_cancel(&mut &b"hello"[..], &mut sink).is_err());
        reset_cancel();
        let mut sink = Vec::new();
        assert_eq!(copy_cancel(&mut &b"hello"[..], &mut sink).unwrap(), 5);
        assert_eq!(sink, b"hello");

        // Password store wins; env input is scrubbed into the store.
        set_password(None);
        env::remove_var("RUSTAR_PASSWORD");
        assert_eq!(password(), None);
        env::set_var("RUSTAR_PASSWORD", "from-env");
        scrub_env_password();
        assert!(env::var("RUSTAR_PASSWORD").is_err(), "env must be scrubbed");
        assert_eq!(password().as_deref(), Some("from-env"));
        set_password(Some("from-store".to_string()));
        assert_eq!(password().as_deref(), Some("from-store"));
        set_password(None);
        assert_eq!(password(), None);

        // 7z -hp pad names round-trip the recognizer; real names don't.
        assert!(is_sevenz_pad(&sevenz_pad_name(3, "123-456-7")));
        assert!(!is_sevenz_pad("hello.txt"));
        assert!(!is_sevenz_pad(".rustrar-hp-pad-0003-short"));

        // Duplicate entries are independently addressable by index.
        let dir = unique_temp_dir("rustrar-test-dup").unwrap();
        let archive = dir.join("dup.zip");
        {
            // Hand-written stored entries: the zip crate writer
            // refuses duplicate names, real-world archives have them.
            let mut f = File::create(&archive).unwrap();
            let mut cd: Vec<u8> = Vec::new();
            let mut offset = 0u32;
            for body in [&b"first"[..], &b"second-duplicate"[..]] {
                let name = b"same.txt";
                let crc = crc32(body);
                let mut local = Vec::new();
                local.extend_from_slice(b"PK\x03\x04");
                local.extend_from_slice(&20u16.to_le_bytes());
                local.extend_from_slice(&0x0800u16.to_le_bytes());
                local.extend_from_slice(&0u16.to_le_bytes()); // stored
                local.extend_from_slice(&0u16.to_le_bytes());
                local.extend_from_slice(&0x21u16.to_le_bytes());
                local.extend_from_slice(&crc.to_le_bytes());
                local.extend_from_slice(&(body.len() as u32).to_le_bytes());
                local.extend_from_slice(&(body.len() as u32).to_le_bytes());
                local.extend_from_slice(&(name.len() as u16).to_le_bytes());
                local.extend_from_slice(&0u16.to_le_bytes());
                local.extend_from_slice(name);
                local.extend_from_slice(body);
                f.write_all(&local).unwrap();
                cd.extend_from_slice(b"PK\x01\x02");
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&0x0800u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0x21u16.to_le_bytes());
                cd.extend_from_slice(&crc.to_le_bytes());
                cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
                cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
                cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
                cd.extend_from_slice(&[0u8; 8]);
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&offset.to_le_bytes());
                cd.extend_from_slice(name);
                offset += local.len() as u32;
            }
            f.write_all(&cd).unwrap();
            let mut eocd = Vec::new();
            eocd.extend_from_slice(b"PK\x05\x06");
            eocd.extend_from_slice(&[0u8; 4]);
            eocd.extend_from_slice(&2u16.to_le_bytes());
            eocd.extend_from_slice(&2u16.to_le_bytes());
            eocd.extend_from_slice(&(cd.len() as u32).to_le_bytes());
            eocd.extend_from_slice(&offset.to_le_bytes());
            eocd.extend_from_slice(&0u16.to_le_bytes());
            f.write_all(&eocd).unwrap();
        }
        let infos = list_entry_infos(&archive).unwrap();
        assert_eq!(infos.len(), 2);
        assert_eq!(infos[0].index, 0);
        assert_eq!(infos[1].index, 1);
        let mut out = Vec::new();
        copy_entry_by_index(&archive, infos[1].index, &mut out).unwrap();
        assert_eq!(out, b"second-duplicate");
        let mut out = Vec::new();
        copy_entry_by_index(&archive, infos[0].index, &mut out).unwrap();
        assert_eq!(out, b"first");
        assert!(copy_entry_by_index(&archive, 99, &mut Vec::new()).is_err());
        // GUI verified listing: clean archive passes, payload-corrupt
        // copy still lists metadata but fails verified listing.
        assert_eq!(list_entry_infos_verified(&archive).unwrap().len(), 2);
        let corrupt = dir.join("corrupt.zip");
        let mut bytes = std::fs::read(&archive).unwrap();
        let pos = bytes.windows(5).position(|w| w == b"first").unwrap();
        bytes[pos] ^= 0xFF;
        std::fs::write(&corrupt, &bytes).unwrap();
        assert!(list_entry_infos(&corrupt).is_ok());
        assert!(list_entry_infos_verified(&corrupt).is_err());

        // Same for tar, 7z and rar duplicates.
        let tar_path = dir.join("dup.tar");
        {
            let mut builder = tar::Builder::new(File::create(&tar_path).unwrap());
            for body in [&b"first"[..], &b"second-duplicate"[..]] {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                builder.append_data(&mut header, "same.txt", body).unwrap();
            }
            builder.finish().unwrap();
        }
        let infos = list_entry_infos(&tar_path).unwrap();
        let mut out = Vec::new();
        copy_entry_by_index(&tar_path, infos[1].index, &mut out).unwrap();
        assert_eq!(out, b"second-duplicate");

        let sevenz_path = dir.join("dup.7z");
        {
            let mut writer =
                sevenz_rust::SevenZWriter::create(&sevenz_path).unwrap();
            for body in [&b"first"[..], &b"second-duplicate"[..]] {
                let mut e = sevenz_rust::SevenZArchiveEntry::new();
                e.name = "same.txt".to_string();
                e.has_stream = true;
                writer.push_archive_entry(e, Some(body)).unwrap();
            }
            writer.finish().unwrap();
        }
        let infos = list_entry_infos(&sevenz_path).unwrap();
        assert_eq!(infos.len(), 2);
        let mut out = Vec::new();
        copy_entry_by_index(&sevenz_path, infos[1].index, &mut out).unwrap();
        assert_eq!(out, b"second-duplicate");

        // 7z semantics: trailing data is a warning only; header
        // CRC damage returns entries but lenient listing reports
        // Header corrupt (rc13), never rc0; packed CRC damage
        // fails strict listing, lenient returns entries plus
        // corruption.
        let clean7z = fs::read(&sevenz_path).unwrap();
        let trailing7z = dir.join("trailing.7z");
        let mut bytes = clean7z.clone();
        bytes.extend_from_slice(b"GARBAGE");
        fs::write(&trailing7z, &bytes).unwrap();
        assert_eq!(list_entry_infos(&trailing7z).unwrap().len(), 2);
        assert!(check_7z_header(&trailing7z).map(|c| !c.corrupt).unwrap_or(false));

        let packed7z = dir.join("packed-flip.7z");
        let mut bytes = clean7z.clone();
        bytes[40] ^= 0xff;
        fs::write(&packed7z, &bytes).unwrap();
        assert!(list_entry_infos(&packed7z).is_err());
        let (infos, corrupt) = list_entry_infos_inner(&packed7z, false).unwrap();
        assert_eq!(infos.len(), 2);
        assert!(corrupt.is_none());

        let header7z = dir.join("header-flip.7z");
        let mut bytes = clean7z;
        let last = bytes.len() - 5;
        bytes[last] ^= 0xff;
        fs::write(&header7z, &bytes).unwrap();
        // Pre-merge split: strict listing fails Header corrupt
        // rc13, lenient listing returns entries plus corruption,
        // test/extract gate only warns and proceeds.
        let err = list_entry_infos(&header7z).unwrap_err();
        assert!(err.to_string().contains("Header corrupt"));
        assert_eq!(exit_code_for(&err), 13);
        let (infos, corrupt) = list_entry_infos_inner(&header7z, false).unwrap();
        assert_eq!(infos.len(), 2);
        assert!(corrupt.is_none());
        validate_7z_header(&header7z).unwrap();
        // GUI/API entry recovery still lists the entries, CLI
        // info reports Header corrupt rc13.
        assert_eq!(list_entries(&header7z).unwrap().len(), 2);
        let err = info(&header7z).unwrap_err();
        assert!(err.to_string().contains("Header corrupt"));
        assert_eq!(exit_code_for(&err), 13);
        // Flipped signature byte in a .7z name: Header corrupt rc13.
        let sig7z = dir.join("sig-flip.7z");
        let mut bytes = fs::read(&sevenz_path).unwrap();
        bytes[3] ^= 0xff;
        fs::write(&sig7z, &bytes).unwrap();
        let err = detect(&sig7z).unwrap_err();
        assert!(err.to_string().contains("Header corrupt"));
        assert_eq!(exit_code_for(&err), 13);

        let rar_path = dir.join("dup.rar");
        let f1 = dir.join("one.bin");
        let f2 = dir.join("two.bin");
        fs::write(&f1, b"first").unwrap();
        fs::write(&f2, b"second-duplicate").unwrap();
        let mk = |disk: PathBuf| CollectEntry {
            disk,
            name: "same.txt".to_string(),
            is_dir: false,
            mode: 0o644,
            mtime: 0,
            ctime: 0,
            atime: 0,
            link_target: None,
            uid: 0,
            gid: 0,
            hard_link: None,
        };
        create_rar5(&rar_path, &[mk(f1.clone()), mk(f2)]).unwrap();
        let infos = list_entry_infos(&rar_path).unwrap();
        assert_eq!(infos.len(), 2);
        let mut out = Vec::new();
        copy_entry_by_index(&rar_path, infos[1].index, &mut out).unwrap();
        assert_eq!(out, b"second-duplicate");

        // -en: no end block, still lists/tests clean at EOF boundary,
        // and is exactly the end-block size smaller.
        env::set_var("RUSTAR_EN", "1");
        let en_path = dir.join("en.rar");
        create_rar5(&en_path, &[mk(f1.clone())]).unwrap();
        env::remove_var("RUSTAR_EN");
        assert!(rar_check_complete(&en_path).is_ok());
        assert_eq!(list_entry_infos(&en_path).unwrap().len(), 1);
        let plain_path = dir.join("plain.rar");
        create_rar5(&plain_path, &[mk(f1)]).unwrap();
        assert!(fs::metadata(&en_path).unwrap().len() < fs::metadata(&plain_path).unwrap().len());

        // Single-stream format: index 0 is the one entry.
        let gz_path = dir.join("one.txt.gz");
        {
            let mut enc = flate2::write::GzEncoder::new(
                File::create(&gz_path).unwrap(),
                flate2::Compression::default(),
            );
            enc.write_all(b"streamed").unwrap();
            enc.finish().unwrap();
        }
        let infos = list_entry_infos(&gz_path).unwrap();
        assert_eq!(infos[0].index, 0);
        let mut out = Vec::new();
        copy_entry_by_index(&gz_path, 0, &mut out).unwrap();
        assert_eq!(out, b"streamed");

        // Env alone never supplies a password after scrub removal:
        // password() reads only the in-memory store.
        set_password(None);
        env::set_var("RUSTAR_PASSWORD", "env-only");
        assert_eq!(password(), None);
        env::remove_var("RUSTAR_PASSWORD");

        // Temp staging is owner-only (plaintext/decrypted contents).
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let (tmp, f) = unique_temp_file("rustrar-test-priv", ".bin").unwrap();
            drop(f);
            assert_eq!(fs::metadata(&tmp).unwrap().mode() & 0o777, 0o600);
            let _ = fs::remove_file(&tmp);
            assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        }

        // ZIP LZMA + WinZip AES-256 round-trip, Persian name/content.
        let persian = dir.join("سلام دنیا.txt");
        fs::write(&persian, "سلام دنیا\n".repeat(500)).unwrap();
        let aes_path = dir.join("aes-lzma.zip");
        set_password(Some("secretpw".to_string()));
        create_zip_lzma(
            &aes_path,
            &[CollectEntry {
                disk: persian.clone(),
                name: "سلام دنیا.txt".to_string(),
                is_dir: false,
                mode: 0o644,
                mtime: 0,
                ctime: 0,
                atime: 0,
                link_target: None,
                uid: 0,
                gid: 0,
                hard_link: None,
            }],
        )
        .unwrap();
        let records = zip_cd_records(&aes_path).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].method, 99);
        let mut out = Vec::new();
        copy_zip_raw_entry(&aes_path, &records[0], &mut out).unwrap();
        assert_eq!(out, "سلام دنیا\n".repeat(500).into_bytes());
        set_password(Some("wrong".to_string()));
        assert!(copy_zip_raw_entry(&aes_path, &records[0], Vec::new()).is_err());
        set_password(None);
        assert!(copy_zip_raw_entry(&aes_path, &records[0], Vec::new()).is_err());

        // ZIP64 EOCD for entry counts at/over the 65535 sentinel.
        let many: Vec<CollectEntry> = (0..65536)
            .map(|i| CollectEntry {
                disk: dir.clone(),
                name: format!("d{i}"),
                is_dir: true,
                mode: 0o755,
                mtime: 0,
                ctime: 0,
                atime: 0,
                link_target: None,
                uid: 0,
                gid: 0,
                hard_link: None,
            })
            .collect();
        let z64_path = dir.join("many.zip");
        create_zip_lzma(&z64_path, &many).unwrap();
        let eocd = parse_zip_eocd(&z64_path).unwrap();
        assert_eq!(eocd.total, Some(65536));
        assert_eq!(zip_cd_records(&z64_path).unwrap().len(), 65536);
        // Exactly 65535 (the sentinel itself) through the normal
        // create path: every entry must survive the round-trip.
        let exact_path = dir.join("exact65535.zip");
        create_zip_entries(&exact_path, &many[..65535]).unwrap();
        assert_eq!(zip_cd_records(&exact_path).unwrap().len(), 65535);

        // Colon/ADS names are refused at create and extract on
        // every platform (pre-merge rule).
        let ok_file = dir.join("ok.txt");
        fs::write(&ok_file, b"ok").unwrap();
        // `a` over ZIP bytes in a .rar name creates RAR5 fresh:
        // stale ZIP entries are not carried into the product.
        let stale_rar = dir.join("stale.rar");
        create_zip_entries(
            &stale_rar,
            &[CollectEntry {
                disk: ok_file.clone(),
                name: "stale.txt".into(),
                is_dir: false,
                mode: 0o644,
                mtime: 0,
                ctime: 0,
                atime: 0,
                link_target: None,
                uid: 0,
                gid: 0,
                hard_link: None,
            }],
        )
        .unwrap();
        assert_eq!(detect(&stale_rar).unwrap(), Format::Zip);
        env::set_var("RUSTAR_CLI_ADD", "1");
        let created = create_archive_inner(
            &stale_rar,
            &[ok_file.to_string_lossy().into_owned()],
        );
        env::remove_var("RUSTAR_CLI_ADD");
        created.unwrap();
        assert_eq!(detect(&stale_rar).unwrap(), Format::Rar);
        let names: Vec<String> = list_entry_infos(&stale_rar)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["ok.txt".to_string()]);
        // Same for a stale garbage / empty placeholder in a .rar
        // name: `a` creates RAR5 fresh instead of failing to
        // update a non-archive.
        for (file, junk) in [("garbage.rar", &b"stale junk"[..]), ("empty.rar", &b""[..])] {
            let stale = dir.join(file);
            fs::write(&stale, junk).unwrap();
            env::set_var("RUSTAR_CLI_ADD", "1");
            let created = create_archive_inner(
                &stale,
                &[ok_file.to_string_lossy().into_owned()],
            );
            env::remove_var("RUSTAR_CLI_ADD");
            created.unwrap();
            assert_eq!(detect(&stale).unwrap(), Format::Rar);
            let names: Vec<String> = list_entry_infos(&stale)
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
            assert_eq!(names, vec!["ok.txt".to_string()]);
        }
        // Explicit -afrar on `a` recreates RAR5 fresh even when
        // the stale archive already is RAR: stale entries are not
        // kept by an in-place update.
        {
            let stale = dir.join("stale-af.rar");
            let stale_file = dir.join("stale-only.txt");
            fs::write(&stale_file, b"stale").unwrap();
            create_archive_inner(
                &stale,
                &[stale_file.to_string_lossy().into_owned()],
            )
            .unwrap();
            assert_eq!(detect(&stale).unwrap(), Format::Rar);
            env::set_var("RUSTAR_CLI_ADD", "1");
            env::set_var("RUSTAR_AF", "rar");
            let created = create_archive_inner(
                &stale,
                &[ok_file.to_string_lossy().into_owned()],
            );
            env::remove_var("RUSTAR_AF");
            env::remove_var("RUSTAR_CLI_ADD");
            created.unwrap();
            let names: Vec<String> = list_entry_infos(&stale)
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
            assert_eq!(names, vec!["ok.txt".to_string()]);
        }
        // Direct create (no `a`/`u`) over a stale same-format RAR
        // also builds fresh: stale entries never reach the product.
        {
            let stale = dir.join("stale-direct.rar");
            let stale_file = dir.join("stale-direct.txt");
            fs::write(&stale_file, b"stale").unwrap();
            create_archive_inner(
                &stale,
                &[stale_file.to_string_lossy().into_owned()],
            )
            .unwrap();
            create_archive_inner(
                &stale,
                &[ok_file.to_string_lossy().into_owned()],
            )
            .unwrap();
            let names: Vec<String> = list_entry_infos(&stale)
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
            assert_eq!(names, vec!["ok.txt".to_string()]);
        }
        // Create onto a symlink: refused without --force (victim
        // intact, link intact), and with --force only the link is
        // replaced by a fresh archive (victim still intact).
        #[cfg(unix)]
        {
            let victim = dir.join("victim.bin");
            fs::write(&victim, b"victim-bytes").unwrap();
            let link = dir.join("link.rar");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            env::set_var("RUSTAR_CLI_ADD", "1");
            let refused = create_archive_inner(
                &link,
                &[ok_file.to_string_lossy().into_owned()],
            );
            env::remove_var("RUSTAR_CLI_ADD");
            assert!(refused.is_err());
            assert!(link.is_symlink());
            assert_eq!(fs::read(&victim).unwrap(), b"victim-bytes");
            env::set_var("RUSTAR_CLI_ADD", "1");
            env::set_var("RUSTAR_FORCE", "1");
            let created = create_archive_inner(
                &link,
                &[ok_file.to_string_lossy().into_owned()],
            );
            env::remove_var("RUSTAR_FORCE");
            env::remove_var("RUSTAR_CLI_ADD");
            created.unwrap();
            assert!(!link.is_symlink());
            assert_eq!(detect(&link).unwrap(), Format::Rar);
            assert_eq!(fs::read(&victim).unwrap(), b"victim-bytes");
        }
        #[cfg(unix)]
        {
            let colon = dir.join("a:b.txt");
            fs::write(&colon, b"colon").unwrap();
            let collected = collect_entries(
                &dir.join("c.zip"),
                &[
                    colon.to_string_lossy().into_owned(),
                    ok_file.to_string_lossy().into_owned(),
                ],
            )
            .unwrap();
            // Pre-merge ADS rule: colon names are warned+skipped
            // at create, never archived into an entry extraction
            // would refuse.
            assert_eq!(collected.len(), 1);
            assert_eq!(collected[0].name, "ok.txt");
        }
        // Crafted ADS/drive/absolute entries never extract; any
        // colon is refused on every platform, `good` beside it
        // still extracts. Backslash splits the other way:
        // literal on Unix (`a\b` as one file, never `a/b`),
        // separator on Windows.
        let dest = Path::new("/tmp/rustrar-ads-dest");
        assert!(safe_join(dest, "good").is_ok());
        assert!(safe_join(dest, "a:b").is_err());
        assert!(safe_join(dest, "a:b.txt").is_err());
        assert!(safe_join(dest, "notes:2026.txt").is_err());
        assert!(safe_join(dest, "file.txt:stream").is_err());
        assert!(safe_join(dest, "a:b:c").is_err());
        assert!(safe_join(dest, "file:$DATA").is_err());
        assert!(safe_join(dest, "C:\\win\\evil").is_err());
        assert!(safe_join(dest, "C:/win/evil").is_err());
        assert!(safe_join(dest, "/abs").is_err());
        assert!(safe_join(dest, "\\abs").is_err());
        assert!(safe_join(dest, "..\\evil").is_err());
        #[cfg(not(windows))]
        {
            assert_eq!(safe_join(dest, "a\\b").unwrap(), dest.join("a\\b"));
        }
        #[cfg(windows)]
        {
            assert_eq!(
                safe_join(dest, "dir\\file.txt").unwrap(),
                dest.join("dir").join("file.txt")
            );
        }
        // Renaming an entry to a colon name is rejected outright
        // (never rc0), on every platform.
        let rn_zip = dir.join("rename-colon.zip");
        create_zip_entries(
            &rn_zip,
            &[CollectEntry {
                disk: ok_file.clone(),
                name: "ok.txt".into(),
                is_dir: false,
                mode: 0o644,
                mtime: 0,
                ctime: 0,
                atime: 0,
                link_target: None,
                uid: 0,
                gid: 0,
                hard_link: None,
            }],
        )
        .unwrap();
        assert!(rename_entry(&rn_zip, "ok.txt", "a:b").is_err());
        assert!(rename_entry(&rn_zip, "ok.txt", "file.txt:stream").is_err());
        let names: Vec<String> = list_entry_infos(&rn_zip)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, vec!["ok.txt".to_string()]);
        assert_eq!(sanitize_display("a\u{202e}b\u{1b}c"), "a?b?c");
        assert_eq!(sanitize_display("x\u{2028}y\u{ffff}z"), "x?y?z");

        // Update/freshen with --method=lzma2 (and password) appends
        // method 14 / AES-99 entries via the manual rewrite.
        let upd = dir.join("upd.zip");
        let fa = dir.join("سلام.txt");
        fs::write(&fa, "سلام دنیا".repeat(200)).unwrap();
        create_zip_entries(
            &upd,
            &[CollectEntry {
                disk: ok_file.clone(),
                name: "ok.txt".into(),
                is_dir: false,
                mode: 0o644,
                mtime: 1_700_000_000,
                ctime: 0,
                atime: 0,
                link_target: None,
                uid: 0,
                gid: 0,
                hard_link: None,
            }],
        )
        .unwrap();
        env::set_var("RUSTAR_METHOD", "lzma2");
        env::set_var("RUSTAR_FORCE_ADD", "1");
        update_zip(&upd, &[fa.to_string_lossy().into_owned()], false).unwrap();
        let records = zip_cd_records(&upd).unwrap();
        let rec = records.iter().find(|r| r.name == "سلام.txt").unwrap();
        assert_eq!(rec.method, 14);
        let mut out = Vec::new();
        copy_zip_raw_entry(&upd, rec, &mut out).unwrap();
        assert_eq!(out, "سلام دنیا".repeat(200).into_bytes());
        set_password(Some("pw123".to_string()));
        update_zip(&upd, &[fa.to_string_lossy().into_owned()], false).unwrap();
        let records = zip_cd_records(&upd).unwrap();
        let rec = records.iter().find(|r| r.name == "سلام.txt").unwrap();
        assert_eq!(rec.method, 99);
        let mut out = Vec::new();
        copy_zip_raw_entry(&upd, rec, &mut out).unwrap();
        assert_eq!(out, "سلام دنیا".repeat(200).into_bytes());
        set_password(None);
        env::remove_var("RUSTAR_METHOD");
        env::remove_var("RUSTAR_FORCE_ADD");

        // Corrupt archives must not list rc0: flipped data byte and
        // flipped central-directory flag byte both fail.
        let mut bytes = fs::read(&archive).unwrap();
        bytes[38] ^= 0xFF; // first stored entry's data
        let flip_path = dir.join("flip.zip");
        fs::write(&flip_path, &bytes).unwrap();
        assert!(list(&flip_path).is_err());
        let mut bytes = fs::read(&archive).unwrap();
        let cd = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        bytes[cd + 9] ^= 0xFF; // central flags high byte
        fs::write(&flip_path, &bytes).unwrap();
        assert!(zip_cd_records(&flip_path).is_err());

        // -ol link-target safety: relative inside targets only,
        // unless -ola explicitly allows absolute/escaping ones.
        assert!(link_target_safe("سلام.txt"));
        assert!(link_target_safe("زیرپوشه/فایل.bin"));
        assert!(!link_target_safe("/etc/passwd"));
        assert!(!link_target_safe("../outside"));
        assert!(!link_target_safe("a/../../outside"));
        assert!(!link_target_safe("C:\\Windows"));
        assert!(!link_target_safe(""));
        env::remove_var("RUSTAR_OL");
        assert!(!link_target_allowed("/etc/passwd"));
        assert!(extract_links_allowed(true));
        assert!(!extract_links_allowed(false));
        env::set_var("RUSTAR_OL", "abs");
        assert!(link_target_allowed("/etc/passwd"));
        env::set_var("RUSTAR_OL", "skip");
        assert!(!extract_links_allowed(true));

        // -ol collect: ZIP preserves the symlink as a link entry;
        // -ol- skips it instead of following it.
        #[cfg(unix)]
        {
            let real = dir.join("واقعی.txt");
            fs::write(&real, "داده").unwrap();
            let link = dir.join("پیوند.txt");
            std::os::unix::fs::symlink("واقعی.txt", &link).unwrap();
            env::set_var("RUSTAR_OL", "link");
            let collected = collect_entries(
                &dir.join("links.zip"),
                &[link.to_string_lossy().into_owned()],
            )
            .unwrap();
            assert_eq!(collected.len(), 1);
            assert_eq!(collected[0].link_target.as_deref(), Some("واقعی.txt"));
            assert_eq!(collected[0].mode, 0o120777);
            env::set_var("RUSTAR_OL", "skip");
            assert!(collect_entries(
                &dir.join("links.zip"),
                &[link.to_string_lossy().into_owned()],
            )
            .is_err());
        }
        env::remove_var("RUSTAR_OL");

        // -oh collect: second path to one inode becomes a hard-link
        // entry naming the first; without -oh both store as files.
        #[cfg(unix)]
        {
            let first = dir.join("اصل.txt");
            fs::write(&first, "داده مشترک").unwrap();
            let second = dir.join("پیوند سخت.txt");
            fs::hard_link(&first, &second).unwrap();
            let inputs = vec![
                first.to_string_lossy().into_owned(),
                second.to_string_lossy().into_owned(),
            ];
            let collected = collect_entries(&dir.join("h.tar"), &inputs).unwrap();
            assert!(collected.iter().all(|e| e.hard_link.is_none()));
            env::set_var("RUSTAR_OH", "1");
            let collected = collect_entries(&dir.join("h.tar"), &inputs).unwrap();
            assert_eq!(collected[0].hard_link, None);
            assert_eq!(collected[1].hard_link.as_deref(), Some("اصل.txt"));
            env::remove_var("RUSTAR_OH");
        }
        // -ad destination naming.
        assert_eq!(archive_dest_name(Path::new("backup.tar.gz")), "backup");
        assert_eq!(archive_dest_name(Path::new("پشتیبان.rar")), "پشتیبان");
        assert_eq!(archive_dest_name(Path::new("vol.part1.rar")), "vol");
        assert_eq!(archive_dest_name(Path::new("data.zip.001")), "data.zip");
        assert_eq!(archive_dest_name(Path::new("archive")), "archive");
        assert_eq!(add_format_index("TAR.ZST"), 7);
        assert_eq!(add_format_index("7z"), 2);
        assert_eq!(add_format_index(""), 0);
        assert_eq!(add_format_index_for_name("a.tar.gz"), Some(4));
        assert_eq!(add_format_index_for_name("a.TAR"), Some(3));
        assert_eq!(with_add_format_extension("a.tar.gz", 0), "a.rar");
        assert_eq!(with_add_format_extension("a.rar", 7), "a.tar.zst");
        assert_eq!(with_add_format_extension("a", 2), "a.7z");

        // -ver version suffixes and disk rotation (Persian names).
        assert_eq!(parse_version_suffix("سلام.txt;1"), Some(("سلام.txt", 1)));
        assert_eq!(parse_version_suffix("a;b;12"), Some(("a;b", 12)));
        assert_eq!(parse_version_suffix("سلام.txt;0"), None);
        assert_eq!(parse_version_suffix("سلام.txt;x"), None);
        assert_eq!(parse_version_suffix("سلام.txt"), None);
        assert_eq!(parse_version_suffix(";1"), None);

        // -ts switch parsing: defaults, add/remove kinds, -tsp.
        let mut ts = TsConfig::default();
        assert!(ts.m && !ts.c && !ts.a && !ts.specified);
        apply_ts_switch(&mut ts, "a").unwrap();
        assert!(ts.m && ts.a && !ts.c);
        apply_ts_switch(&mut ts, "m-").unwrap();
        assert!(!ts.m && ts.a);
        apply_ts_switch(&mut ts, "").unwrap();
        assert!(ts.m && ts.c && ts.a);
        apply_ts_switch(&mut ts, "-").unwrap();
        assert!(!ts.m && !ts.c && !ts.a);
        apply_ts_switch(&mut ts, "cap").unwrap();
        assert!(ts.c && ts.a && ts.preserve_atime && !ts.m);
        apply_ts_switch(&mut ts, "p-").unwrap();
        assert!(!ts.preserve_atime);
        apply_ts_switch(&mut ts, "m1").unwrap();
        assert!(ts.m);
        assert!(apply_ts_switch(&mut ts, "x").is_err());
        assert!(apply_ts_switch(&mut ts, "m2").is_err());
        // ZIP 0x5455 extra round-trip (m/a/c flag order).
        let mut body = vec![0x07u8];
        for v in [111u32, 222, 333] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(parse_zip_ts_extra(&body), (Some(111), Some(222), Some(333)));
        assert_eq!(parse_zip_ts_extra(&[0x02]), (None, None, None));
        assert_eq!(parse_zip_ts_extra(&[]), (None, None, None));
        let vfile = dir.join("نسخه.txt");
        fs::write(&vfile, "v3").unwrap();
        fs::write(dir.join("نسخه.txt;1"), "v2").unwrap();
        fs::write(dir.join("نسخه.txt;2"), "v1").unwrap();
        rotate_disk_versions(&vfile, Some(2)).unwrap();
        assert!(!vfile.exists());
        assert_eq!(fs::read_to_string(dir.join("نسخه.txt;1")).unwrap(), "v3");
        assert_eq!(fs::read_to_string(dir.join("نسخه.txt;2")).unwrap(), "v2");
        assert!(!dir.join("نسخه.txt;3").exists(), "cap drops oldest");
        // Unlimited keeps the whole chain.
        fs::write(&vfile, "v4").unwrap();
        rotate_disk_versions(&vfile, None).unwrap();
        assert_eq!(fs::read_to_string(dir.join("نسخه.txt;1")).unwrap(), "v4");
        assert_eq!(fs::read_to_string(dir.join("نسخه.txt;2")).unwrap(), "v3");
        assert_eq!(fs::read_to_string(dir.join("نسخه.txt;3")).unwrap(), "v2");
        // -dr/-dw delete modes: wipe removes the file, a symlink is
        // unlinked without touching its target, recycle lands in
        // the freedesktop Trash with a .trashinfo (Unix).
        assert_eq!(delete_mode(), None);
        env::set_var("RUSTAR_DELETE_MODE", "wipe");
        assert_eq!(delete_mode().as_deref(), Some("wipe"));
        env::set_var("RUSTAR_DELETE_MODE", "bogus");
        assert_eq!(delete_mode(), None);
        env::remove_var("RUSTAR_DELETE_MODE");
        let wfile = dir.join("پاک.txt");
        fs::write(&wfile, vec![b'x'; 100_000]).unwrap();
        wipe_file(&wfile).unwrap();
        assert!(!wfile.exists());
        #[cfg(unix)]
        {
            let target = dir.join("هدف-پاک.txt");
            fs::write(&target, "keep me").unwrap();
            let link = dir.join("پیوند-پاک.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            wipe_file(&link).unwrap();
            assert!(!link.is_symlink());
            assert_eq!(fs::read_to_string(&target).unwrap(), "keep me");
            // Multiply-hard-linked: unlink only, data survives.
            let hard = dir.join("سخت-پاک.txt");
            fs::hard_link(&target, &hard).unwrap();
            wipe_file(&hard).unwrap();
            assert!(!hard.exists());
            assert_eq!(fs::read_to_string(&target).unwrap(), "keep me");
            assert_eq!(
                trash_path_encode(Path::new("/tmp/سلام دنیا.txt")),
                "/tmp/%D8%B3%D9%84%D8%A7%D9%85%20%D8%AF%D9%86%DB%8C%D8%A7.txt"
            );
            let xdg = dir.join("xdg");
            env::set_var("XDG_DATA_HOME", &xdg);
            let rfile = dir.join("بازیافت.txt");
            fs::write(&rfile, "recycle me").unwrap();
            recycle_file(&rfile).unwrap();
            assert!(!rfile.exists());
            assert_eq!(
                fs::read_to_string(xdg.join("Trash/files/بازیافت.txt")).unwrap(),
                "recycle me"
            );
            let info = fs::read_to_string(xdg.join("Trash/info/بازیافت.txt.trashinfo")).unwrap();
            assert!(info.starts_with("[Trash Info]\nPath=/"), "{info}");
            assert!(info.contains("DeletionDate="), "{info}");
            // Same name again: unique .1 slot, first copy untouched.
            fs::write(&rfile, "second").unwrap();
            recycle_file(&rfile).unwrap();
            assert_eq!(
                fs::read_to_string(xdg.join("Trash/files/بازیافت.txt.1")).unwrap(),
                "second"
            );
            assert_eq!(
                fs::read_to_string(xdg.join("Trash/files/بازیافت.txt")).unwrap(),
                "recycle me"
            );
            env::remove_var("XDG_DATA_HOME");
        }
        // -sc charset switches: parse, UTF-16/UTF-8/CP1256 round-trips.
        assert!(apply_sc_switch("").is_err());
        assert!(apply_sc_switch("x").is_err());
        assert!(apply_sc_switch("o").is_err(), "OEM refused");
        assert!(apply_sc_switch("ur").is_err(), "redirected refused");
        assert!(apply_sc_switch("ux").is_err());
        apply_sc_switch("ul").unwrap();
        assert_eq!(sc_charset('L'), Some('U'));
        assert_eq!(sc_charset('C'), None);
        apply_sc_switch("a").unwrap();
        assert_eq!(sc_charset('L'), Some('A'), "no objects = all, last wins");
        assert_eq!(sc_charset('C'), Some('A'));
        assert_eq!(sc_charset('G'), Some('A'));
        // CP1256 Persian round-trip under -sca (Arabic-yeh spelling
        // is byte-exact; Persian yeh best-fits to 0xED like Windows).
        let fa = "سلام دنيا café";
        let bytes = encode_sc(fa, 'C', false).unwrap();
        assert_eq!(decode_sc(&bytes, 'C', "t").unwrap(), fa);
        assert_eq!(encode_sc("ی", 'C', false).unwrap(), vec![0xed]);
        assert_eq!(decode_sc(&[0xed], 'C', "t").unwrap(), "ي");
        assert!(encode_sc("emoji 😀", 'C', false).is_err(), "unmappable is loud");
        assert_eq!(encode_sc("emoji 😀", 'C', true).unwrap().last(), Some(&b'?'));
        // UTF-16: LE BOM, BE BOM, no BOM (LE assumed), odd = error.
        apply_sc_switch("uc").unwrap();
        let u16le = encode_sc(fa, 'C', false).unwrap();
        assert_eq!(&u16le[..2], &[0xff, 0xfe]);
        assert_eq!(decode_sc(&u16le, 'C', "t").unwrap(), fa);
        let mut u16be = vec![0xfe, 0xff];
        for u in fa.encode_utf16() {
            u16be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(decode_sc(&u16be, 'C', "t").unwrap(), fa);
        assert_eq!(decode_sc(&u16le[2..], 'C', "t").unwrap(), fa);
        assert!(decode_sc(&[0x41], 'C', "t").is_err(), "odd UTF-16");
        assert!(decode_sc(&[0x00, 0xd8], 'C', "t").is_err(), "lone surrogate");
        // UTF-8 strict under -scf; BOM stripped.
        apply_sc_switch("fc").unwrap();
        assert_eq!(decode_sc(b"\xef\xbb\xbfhi", 'C', "t").unwrap(), "hi");
        assert!(decode_sc(&[0xff, 0xfe, 0x41], 'C', "t").is_err());
        for k in ["RUSTAR_SC_G", "RUSTAR_SC_L", "RUSTAR_SC_C"] {
            env::remove_var(k);
        }
        // -os/-ow/SFX options: script + owner extra + stream names.
        let sfx_opts = SfxOptions {
            title: Some("سلام Setup".into()),
            text: Some("line1\nline2".into()),
            path: Some("out dir".into()),
            setup: Some("app.exe /quiet".into()),
            silent: true,
            overwrite: Some("skip".into()),
            ..Default::default()
        };
        let script = sfx_opts.script_lines().join("\n");
        assert_eq!(SfxOptions::parse(&script), sfx_opts);
        assert_eq!(parse_zip_owner_extra(&[1, 4, 0xe8, 0x03, 0, 0, 4, 0xd0, 0x07, 0, 0]), (Some(1000), Some(2000)));
        assert_eq!(stream_entry_parts("dir/file.txt:meta"), Some(("file.txt", "meta")));
        assert_eq!(stream_entry_parts("C:file"), None);
        assert_eq!(stream_entry_parts("file:"), None);
        assert_eq!(stream_entry_parts("a:b:c"), None);
        // -ow round-trip: ZIP 0x7875 + TAR uid/gid carry the owner,
        // Persian name included; extraction restores (self-chown).
        #[cfg(unix)]
        {
            let ow_file = dir.join("مالک.txt");
            fs::write(&ow_file, "owner\n").unwrap();
            let (my_uid, my_gid) = disk_owner(&ow_file);
            env::set_var("RUSTAR_OW", "1");
            let ow_zip = dir.join("ow.zip");
            create_archive(&ow_zip, &[ow_file.to_string_lossy().into_owned()]).unwrap();
            let infos = list_entry_infos(&ow_zip).unwrap();
            assert_eq!((infos[0].uid, infos[0].gid), (Some(my_uid), Some(my_gid)));
            let ow_tar = dir.join("ow.tar");
            create_archive(&ow_tar, &[ow_file.to_string_lossy().into_owned()]).unwrap();
            let infos = list_entry_infos(&ow_tar).unwrap();
            assert_eq!((infos[0].uid, infos[0].gid), (Some(my_uid), Some(my_gid)));
            let ow_out = dir.join("ow-out");
            finish_extract(&ow_zip, ow_out.clone(), true, &[]).unwrap();
            assert!(ow_out.join("مالک.txt").is_file());
            env::remove_var("RUSTAR_OW");
            // -os refuses loudly off Windows.
            #[cfg(not(windows))]
            {
                env::set_var("RUSTAR_OS", "1");
                assert!(create_archive(&dir.join("os.zip"), &[ow_file.to_string_lossy().into_owned()]).is_err());
                env::remove_var("RUSTAR_OS");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn rr_rv_spec_parsing() {
        // -rr percent: bare default, 0 removes, cap is 1000.
        assert_eq!(rr_percent("").unwrap(), 5);
        assert_eq!(rr_percent("0").unwrap(), 0);
        assert_eq!(rr_percent("50").unwrap(), 50);
        assert_eq!(rr_percent("100").unwrap(), 100);
        assert_eq!(rr_percent("1000").unwrap(), 1000);
        assert!(rr_percent("1001").is_err());
        assert!(rr_percent("x").is_err());
        // -rv count form.
        assert_eq!(rv_count("", 4).unwrap(), 1);
        assert_eq!(rv_count("3", 4).unwrap(), 3);
        assert!(rv_count("0", 4).is_err());
        assert!(rv_count("101", 4).is_err());
        // -rv percent form: percent of the volume set, rounded up.
        assert_eq!(rv_count("50%", 4).unwrap(), 2);
        assert_eq!(rv_count("50%", 3).unwrap(), 2);
        assert_eq!(rv_count("1%", 3).unwrap(), 1);
        assert_eq!(rv_count("100%", 3).unwrap(), 3);
        assert_eq!(rv_count("200%", 3).unwrap(), 6);
        assert!(rv_count("0%", 3).is_err());
        assert!(rv_count("1001%", 3).is_err());
        assert!(rv_count("500%", 100).is_err()); // 500 > 100 cap
        assert!(rv_count("%", 3).is_err());
        assert!(rv_count("x", 3).is_err());
    }

    #[test]
    fn rar5_blake_qo_rr_end_to_end() {
        // -htb + -qo + -rr10 on create: BLAKE2sp hash extra (no
        // CRC field), native QO + RR service blocks, listing from
        // quick-open, the native decoder verifies the hash on test/extract,
        // corruption fails test and native RR repair restores it.
        let dir = unique_temp_dir("rustrar-blake-qo-rr-test").unwrap();
        let payload: Vec<u8> = (0..80_000u32).map(|i| ((i * 17 + i / 11) % 253) as u8).collect();
        let src = dir.join("payload.bin");
        fs::write(&src, &payload).unwrap();
        let archive = dir.join("a.rar");
        env::set_var("RUSTAR_HT", "b");
        env::set_var("RUSTAR_QO", "1");
        env::set_var("RUSTAR_RR", "10");
        env::set_var("RUSTAR_LEVEL", "0");
        let created = create_archive(&archive, &[src.to_string_lossy().into_owned()]);
        env::remove_var("RUSTAR_HT");
        env::remove_var("RUSTAR_QO");
        env::remove_var("RUSTAR_RR");
        env::remove_var("RUSTAR_LEVEL");
        created.unwrap();
        let info = rar5_service::service_info(&archive);
        assert!(info.qo_present, "{info:?}");
        assert_eq!(info.rr_percent, Some(10));
        assert_eq!(info.blake_entries, 1);
        let entries = list_entry_infos(&archive).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].blake2, Some(rar5_service::blake2sp(&payload)));
        assert_eq!(entries[0].crc, None);
        test(&archive).unwrap();
        let out = dir.join("out");
        extract(&archive, out.clone(), true).unwrap();
        assert_eq!(fs::read(out.join("payload.bin")).unwrap(), payload);
        // Corrupt stored data: BLAKE2 check must fail test, then
        // native RR repair rebuilds the exact original bytes.
        let intact = fs::read(&archive).unwrap();
        let mut damaged = intact.clone();
        let start = damaged.len() / 3;
        for b in &mut damaged[start..start + 1500] {
            *b ^= 0xff;
        }
        fs::write(&archive, &damaged).unwrap();
        assert!(test(&archive).is_err(), "BLAKE2 mismatch must fail test");
        let fixed = dir.join("fixed.rar");
        repair(&archive, Some(&fixed)).unwrap();
        assert_eq!(fs::read(&fixed).unwrap(), intact);
        test(&fixed).unwrap();
        // rr0 removes the native block; ch -qo- removes quick-open.
        fs::write(&archive, &intact).unwrap();
        rr_cmd(&archive, 0).unwrap();
        let info = rar5_service::service_info(&archive);
        assert_eq!(info.rr_percent, None);
        assert!(info.qo_present);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zip64_bomb_actual_bytes_capped() {
        // Declared-small/actual-huge stream: cap stops at limit.
        let mut out: Vec<u8> = Vec::new();
        let mut src = io::Cursor::new(vec![0u8; 1_000_000]);
        let err = copy_cancel_limited(&mut src, &mut out, 10, "entry bomb.bin").unwrap_err();
        assert!(err.to_string().contains("exceeds declared/quota limit"), "{err}");
        assert_eq!(out.len(), 10);
        // Exact limit passes.
        let mut out: Vec<u8> = Vec::new();
        let mut src = io::Cursor::new(vec![7u8; 10]);
        assert_eq!(copy_cancel_limited(&mut src, &mut out, 10, "entry ok").unwrap(), 10);
        // LimitWriter caps in-memory reads the same way.
        let mut bytes: Vec<u8> = Vec::new();
        {
            let mut lw = LimitWriter { inner: &mut bytes, limit: 4, written: 0, what: "entry x".into() };
            assert!(lw.write_all(&[0u8; 100]).is_err());
        }
        assert_eq!(bytes.len(), 4);
    }

    #[test]
    fn zip_deflate64_method9_extracts() {
        // Hand-built ZIP with a method-9 (Deflate64) entry:
        // fixed block "abc" + match(len 300 via code 285,
        // dist 3) = "abc" x 101.
        let payload: [u8; 8] = [75, 76, 74, 30, 77, 9, 64, 0];
        let expected: Vec<u8> = b"abc".iter().copied().cycle().take(303).collect();
        let name = b"deflate64.txt";
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&45u16.to_le_bytes()); // version needed
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&9u16.to_le_bytes()); // method 9
        zip.extend_from_slice(&0u16.to_le_bytes()); // time
        zip.extend_from_slice(&0x21u16.to_le_bytes()); // date
        zip.extend_from_slice(&crc32(&expected).to_le_bytes());
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(expected.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
        zip.extend_from_slice(name);
        zip.extend_from_slice(&payload);
        let cd_start = zip.len() as u32;
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&45u16.to_le_bytes()); // version made by
        zip.extend_from_slice(&45u16.to_le_bytes()); // version needed
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&9u16.to_le_bytes()); // method 9
        zip.extend_from_slice(&0u16.to_le_bytes()); // time
        zip.extend_from_slice(&0x21u16.to_le_bytes()); // date
        zip.extend_from_slice(&crc32(&expected).to_le_bytes());
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(expected.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&[0u8; 12]); // extra/comment/disk/attrs
        zip.extend_from_slice(&0u32.to_le_bytes()); // local offset
        zip.extend_from_slice(name);
        let cd_size = zip.len() as u32 - cd_start;
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 4]); // disk numbers
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_start.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
        let dir = unique_temp_dir("rustrar-deflate64-test").unwrap();
        let path = dir.join("method9.zip");
        fs::write(&path, &zip).unwrap();
        let mut out = Vec::new();
        copy_entry_by_index(&path, 0, &mut out).unwrap();
        assert_eq!(out, expected);
        // Payload verification (list path) accepts method 9 too.
        assert_eq!(list_entry_infos_verified(&path).unwrap().len(), 1);
    }

    #[test]
    fn resolve_first_volume_redirects_later_part() {
        let dir = unique_temp_dir("rustrar-first-vol-test").unwrap();
        fs::write(dir.join("set.part1.exe"), b"x").unwrap();
        fs::write(dir.join("set.part2.rar"), b"x").unwrap();
        assert_eq!(
            resolve_first_volume(&dir.join("set.part2.rar")),
            dir.join("set.part1.exe")
        );
        assert_eq!(
            resolve_first_volume(&dir.join("set.part1.exe")),
            dir.join("set.part1.exe")
        );
        // No first volume beside it: keep the opened path so
        // the decoder error names the missing first part.
        assert_eq!(
            resolve_first_volume(&dir.join("gone.part3.rar")),
            dir.join("gone.part3.rar")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clear_encryption_tweak_only_clears_bit() {
        // Encryption record: type 1, version 0, flags 3, then
        // kdf/salt/iv/check bytes; plus a second record kept.
        let mut record = Vec::new();
        write_vint(&mut record, 1);
        write_vint(&mut record, 0);
        write_vint(&mut record, 3);
        record.extend_from_slice(&[15u8; 45]);
        let mut extra = Vec::new();
        write_vint(&mut extra, record.len() as u64);
        extra.extend_from_slice(&record);
        let cleared = clear_encryption_tweak(&extra);
        let mut p = 0usize;
        let size = read_vint(&cleared, &mut p).unwrap() as usize;
        assert_eq!(p + size, cleared.len());
        assert_eq!(read_vint(&cleared, &mut p), Some(1));
        assert_eq!(read_vint(&cleared, &mut p), Some(0));
        assert_eq!(read_vint(&cleared, &mut p), Some(1));
    }

    #[test]
    fn native_rar_volumes_split_headers() {
        // Synthetic solid RAR5: one stored 1000-byte file whose
        // data must split across native volumes.
        let dir = unique_temp_dir("rustrar-native-vol-test").unwrap();
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 37 % 251) as u8).collect();
        let mut archive_bytes = Vec::new();
        archive_bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut main_body = Vec::new();
        write_vint(&mut main_body, 0x0004); // solid
        archive_bytes.extend_from_slice(&rar5_block(1, 0, None, None, &main_body));
        let name = "سلام.bin";
        let mut body = Vec::new();
        write_vint(&mut body, 0x0002 | 0x0004); // mtime + CRC present
        write_vint(&mut body, data.len() as u64);
        write_vint(&mut body, 0o100644);
        body.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        body.extend_from_slice(&crc32(&data).to_le_bytes());
        write_vint(&mut body, 0); // store
        write_vint(&mut body, 1); // Unix
        write_vint(&mut body, name.len() as u64);
        body.extend_from_slice(name.as_bytes());
        archive_bytes.extend_from_slice(&rar5_block(
            2,
            0x0002,
            None,
            Some(data.len() as u64),
            &body,
        ));
        archive_bytes.extend_from_slice(&data);
        archive_bytes.extend_from_slice(&rar_end_volume_header(false));
        let tmp = dir.join("built.rar");
        fs::write(&tmp, &archive_bytes).unwrap();
        let target = dir.join("vol.rar");
        // Too-small volume size refuses before writing anything.
        assert!(check_native_rar_volume_size(&tmp, 64).is_err());
        let count = write_native_rar_volumes(&tmp, &target, &[300]).unwrap();
        assert!(count >= 4, "expected several volumes, got {count}");
        let mut joined = Vec::new();
        for part in 1..=count {
            let path = rar_part_path(&target, part);
            let bytes = fs::read(&path).unwrap();
            assert!(bytes.len() <= 300, "part {part} over size limit");
            assert_eq!(&bytes[..8], b"Rar!\x1a\x07\x01\x00");
            // End header: more-volumes flag on all but the last.
            let end = rar_end_volume_header(part < count);
            assert_eq!(&bytes[bytes.len() - end.len()..], end.as_slice());
            let (main_flags, blocks) = parse_rar5_blocks(&path).unwrap();
            // Volume + solid flags; volume-number flag after part 1.
            assert_eq!(main_flags & 0x0001, 0x0001, "part {part} volume flag");
            assert_eq!(main_flags & 0x0004, 0x0004, "part {part} solid flag");
            assert_eq!(main_flags & 0x0002 != 0, part > 1, "part {part} number flag");
            assert_eq!(blocks.len(), 1, "part {part} one file portion");
            let block = &blocks[0];
            assert_eq!(block.hflags & 0x0008 != 0, part > 1, "part {part} continued-from");
            assert_eq!(
                block.hflags & 0x0010 != 0,
                part < count,
                "part {part} continues-in-next"
            );
            let portion = &bytes[block.data_off as usize
                ..(block.data_off + block.data_size) as usize];
            // CRC field: packed-portion CRC except on the last
            // part, which keeps the unpacked-data CRC.
            let mut p = 0usize;
            let file_flags = read_vint(&block.body, &mut p).unwrap();
            read_vint(&block.body, &mut p).unwrap();
            read_vint(&block.body, &mut p).unwrap();
            if file_flags & 0x0002 != 0 {
                p += 4;
            }
            let stored_crc =
                u32::from_le_bytes(block.body[p..p + 4].try_into().unwrap());
            if part < count {
                assert_eq!(stored_crc, crc32(portion), "part {part} packed CRC");
            } else {
                assert_eq!(stored_crc, crc32(&data), "last part unpacked CRC");
            }
            joined.extend_from_slice(portion);
        }
        assert_eq!(joined, data, "portions reassemble the packed data");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aes_cbc_stream_matches_oneshot() {
        // Tiny reads (3 bytes) force the partial-block carry on
        // every boundary; sizes straddle block and chunk edges.
        struct Tiny<'a> {
            data: &'a [u8],
        }
        impl Read for Tiny<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.data.len().min(buf.len()).min(3);
                buf[..n].copy_from_slice(&self.data[..n]);
                self.data = &self.data[n..];
                Ok(n)
            }
        }
        let key = [7u8; 32];
        let iv = [9u8; 16];
        for size in [0usize, 1, 15, 16, 17, 31, 32, 33, 65_535, 65_536, 65_537, 200_003] {
            let data: Vec<u8> = (0..size).map(|i| (i * 31 + 7) as u8).collect();
            // The cancel flag is process-global and the sequential
            // test toggles it; retry through that brief window.
            let (mut out, mut n) = (Vec::new(), 0u64);
            for _ in 0..100 {
                out.clear();
                match aes256_cbc_encrypt_stream(
                    &key,
                    &iv,
                    &mut Tiny { data: &data },
                    &mut out,
                ) {
                    Ok(v) => {
                        n = v;
                        break;
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                }
            }
            assert_eq!(n, size as u64, "size {size}");
            assert_eq!(out, aes256_cbc_encrypt(&key, &iv, &data), "size {size}");
        }
    }

    #[test]
    fn sfx_script_roundtrip_and_classic_forms() {
        let opts = SfxOptions {
            title: Some("My App".into()),
            text: Some("line one\nline two".into()),
            license_title: Some("EULA".into()),
            license: Some("Be nice.\nSecond line.".into()),
            path: Some("%temp%\\myapp".into()),
            setup: Some("setup.exe /quiet".into()),
            silent: false,
            overwrite: Some("overwrite".into()),
            temp_mode: true,
            temp_question: Some("Install My App?".into()),
            temp_title: Some("My App setup".into()),
            shortcuts: vec![
                SfxShortcut {
                    dest_type: 'D',
                    src: "app.exe".into(),
                    dest_folder: "My App".into(),
                    description: "The app, best one".into(),
                    name: "My App".into(),
                    icon: "app.ico".into(),
                },
                SfxShortcut {
                    dest_type: 'P',
                    src: "docs/readme.txt".into(),
                    dest_folder: String::new(),
                    description: String::new(),
                    name: String::new(),
                    icon: String::new(),
                },
            ],
            icon: Some("app.ico".into()),
        };
        let script = opts.script_lines().join("\n");
        assert_eq!(SfxOptions::parse(&script), opts);
        // Classic forms from other tools: brace Text, numeric
        // Overwrite, bare TempMode, Silent=2.
        let classic = SfxOptions::parse(
            "Title=T\nText={hello\nworld}\nOverwrite=2\nSilent=2\nTempMode\n\
             Shortcut=D, app.exe, My App, \"My App, executable\", \"My App\"\n",
        );
        assert_eq!(classic.text.as_deref(), Some("hello\nworld"));
        assert_eq!(classic.overwrite.as_deref(), Some("skip"));
        assert!(classic.silent && classic.temp_mode);
        assert_eq!(classic.shortcuts.len(), 1);
        assert_eq!(classic.shortcuts[0].description, "My App, executable");
        // Stripping a script keeps unrelated comment text.
        let kept = strip_sfx_script(&format!("keep me\n{script}\nand me"));
        assert_eq!(kept, ["keep me".to_string(), "and me".to_string()]);
        assert_eq!(expand_sfx_vars("%RUSTAR_NOPE_X%/a"), "%RUSTAR_NOPE_X%/a");
    }

    #[test]
    fn progress_percent_real() {
        assert_eq!(progress_percent(0, 0), 0);
        assert_eq!(progress_percent(50, 200), 25);
        assert_eq!(progress_percent(300, 200), 100);
        progress_begin(200, "Extracting");
        progress_file("a.txt");
        progress_add(50);
        let p = progress_snapshot();
        assert_eq!((p.done, p.total, p.current.as_str()), (50, 200, "a.txt"));
        progress_add(999);
        assert_eq!(progress_snapshot().done, 200);
    }

    #[test]
    fn find_and_info_core() {
        // Hex parsing: spaced, comma, contiguous; rejects junk.
        assert_eq!(parse_hex_search("4D 5A").unwrap(), [0x4D, 0x5A]);
        assert_eq!(parse_hex_search("4d,5a").unwrap(), [0x4D, 0x5A]);
        assert_eq!(parse_hex_search("00ff").unwrap(), [0x00, 0xFF]);
        assert!(parse_hex_search("").is_err());
        assert!(parse_hex_search("4D5").is_err());
        assert!(parse_hex_search("zz").is_err());
        // Streaming matcher across chunk boundaries + case folding.
        let mut s = ByteSearch::new_string("Hello", false, false);
        assert!(!s.feed(b"say HE"));
        assert!(s.feed(b"LLO there"));
        let mut s = ByteSearch::new_string("Hello", true, false);
        assert!(!s.feed(b"say hello"));
        assert!(s.feed(b" Hello"));
        // Use all tables also finds UTF-16LE/BE.
        let mut s = ByteSearch::new_string("Hi", false, true);
        assert!(s.feed(&[b'x', b'H', 0, b'i', 0]));
        let mut s = ByteSearch::new_string("Hi", false, true);
        assert!(s.feed(&[0, b'H', 0, b'i']));
        let mut s = ByteSearch::new_bytes(vec![0x4D, 0x5A]);
        assert!(!s.feed(&[0x00, 0x4D]));
        assert!(s.feed(&[0x5A, 0x90]));
        // Name masks: substring, wildcard+basename, case, ';' list.
        assert!(mask_matches("", "a/b.txt", false));
        assert!(mask_matches("b.tx", "a/b.txt", false));
        assert!(mask_matches("*.txt", "a/b.txt", false));
        assert!(mask_matches("b*.txt", "a/b.txt", false));
        assert!(!mask_matches("*.TXT", "a/b.txt", true));
        assert!(mask_matches("*.TXT", "a/b.txt", false));
        assert!(mask_matches("*.md;*.txt", "a/b.txt", false));
        assert!(!mask_matches("*.md", "a/b.txt", false));
        // Disk + archive search in a temp tree.
        let dir = env::temp_dir().join(format!(
            "rustrar-find-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a.txt"), "needle in a").unwrap();
        fs::write(dir.join("b.log"), "nothing").unwrap();
        fs::write(dir.join("sub/c.txt"), "NEEDLE in c").unwrap();
        // A zip with one matching entry, built with the zip crate.
        let zip_path = dir.join("pack.zip");
        {
            let file = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("inner/d.txt", opts).unwrap();
            zw.write_all(b"a needle inside").unwrap();
            zw.start_file("inner/e.bin", opts).unwrap();
            zw.write_all(&[0x4D, 0x5A, 0x90, 0x00]).unwrap();
            zw.finish().unwrap();
        }
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let params = |search: Option<ByteSearch>| FindParams {
            names: "*.txt".to_string(),
            search,
            match_case: false,
            archive_types: String::new(),
            subfolders: true,
            in_files: true,
            in_archives: true,
            skip_encrypted: false,
        };
        let out = find_search(
            &dir,
            &params(Some(ByteSearch::new_string("needle", false, false))),
            &cancel,
        );
        let displays: Vec<&str> =
            out.hits.iter().map(|h| h.display.as_str()).collect();
        assert_eq!(out.hits.len(), 3, "{displays:?}");
        assert!(displays.iter().any(|d| d.ends_with("a.txt")));
        assert!(displays.iter().any(|d| d.ends_with("sub/c.txt")
            || d.ends_with("sub\\c.txt")));
        assert!(displays.iter().any(|d| d.contains("pack.zip > inner/d.txt")));
        // No subfolders: c.txt drops out.
        let mut p = params(Some(ByteSearch::new_string("needle", false, false)));
        p.subfolders = false;
        assert_eq!(find_search(&dir, &p, &cancel).hits.len(), 2);
        // Archive-types mask excludes the zip.
        let mut p = params(Some(ByteSearch::new_string("needle", false, false)));
        p.archive_types = "*.rar".to_string();
        assert_eq!(find_search(&dir, &p, &cancel).hits.len(), 2);
        // Hex search inside the archive only (area = the zip file).
        let mut p = params(Some(ByteSearch::new_bytes(vec![0x4D, 0x5A])));
        p.names = String::new();
        let out = find_search(&zip_path, &p, &cancel);
        assert_eq!(out.hits.len(), 1);
        assert_eq!(out.hits[0].entry_index, Some(1));
        // Name-only search in the archive.
        let out = find_search(&zip_path, &params(None), &cancel);
        assert_eq!(out.hits.len(), 1);
        // Archive metadata from the zip central directory.
        let meta = archive_meta(&zip_path);
        assert!(meta.version_to_extract.is_some(), "{meta:?}");
        assert_eq!(meta.encryption, Some(false));
        assert_eq!(meta.sfx_size, 0);
        assert!(!meta.locked && !meta.has_comment);
        assert!(meta.recovery_percent.is_none());
        let _ = fs::remove_dir_all(&dir);
        // FINDDLG text search: case, whole word, wrap.
        assert_eq!(find_in_text("a Cat cat", "cat", false, false, 0), Some((2, 5)));
        assert_eq!(find_in_text("a Cat cat", "cat", false, true, 0), Some((6, 9)));
        assert_eq!(
            find_in_text("concatenate cat", "cat", true, false, 0),
            Some((12, 15))
        );
        assert_eq!(find_in_text("cat cat", "cat", true, false, 4), Some((4, 7)));
        assert_eq!(find_in_text("cat cat", "cat", true, false, 7), Some((0, 3)));
        assert_eq!(find_in_text("dog", "cat", false, false, 0), None);
        assert_eq!(find_in_text("dog", "", false, false, 0), None);
    }

    #[test]
    fn add_dialog_unit_size_editable() {
        // Dictionary/split editable combos: typed custom sizes.
        assert_eq!(parse_unit_size("", "MB").unwrap(), None);
        assert_eq!(parse_unit_size("1536", "KB").unwrap(), Some(1536 * 1024));
        assert_eq!(parse_unit_size("32", "MB").unwrap(), Some(32 << 20));
        assert_eq!(parse_unit_size("1.5", "GB").unwrap(), Some(3 << 29));
        assert!(parse_unit_size("0", "MB").is_err());
        assert!(parse_unit_size("-4", "MB").is_err());
        assert!(parse_unit_size("abc", "MB").is_err());
        assert!(parse_unit_size("4", "TB").is_err());
    }

    #[test]
    fn add_dialog_additional_switches() {
        let pairs = parse_additional_switches("-m5 -x*.tmp -x*.log -os -dr -ep1 -md32m").unwrap();
        let get = |k: &str| pairs.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        assert_eq!(get("RUSTAR_LEVEL"), Some("9"));
        assert_eq!(get("RUSTAR_XCL"), Some("*.tmp\n*.log"));
        assert_eq!(get("RUSTAR_OS"), Some("1"));
        assert_eq!(get("RUSTAR_DELETE_MODE"), Some("recycle"));
        assert_eq!(get("RUSTAR_EP"), Some("2"));
        assert_eq!(get("RUSTAR_DICTIONARY"), Some("33554432"));
        // Normal is the original default level (-m3 -> 5).
        let pairs = parse_additional_switches("-m3").unwrap();
        assert_eq!(pairs[0].1, "5");
        assert!(parse_additional_switches("-bogus").is_err());
        assert!(parse_additional_switches("-m9").is_err());
        assert!(parse_additional_switches("").unwrap().is_empty());
    }

    #[test]
    fn add_dialog_separate_archive_name() {
        let dir = Path::new("/tmp/out");
        assert_eq!(
            separate_archive_name(Path::new("/a/file.txt"), dir, false, "rar"),
            dir.join("file.rar")
        );
        assert_eq!(
            separate_archive_name(Path::new("/a/file.txt"), dir, true, "rar"),
            dir.join("file.txt.rar")
        );
        assert_eq!(
            separate_archive_name(Path::new("/a/folder"), dir, false, "zip"),
            dir.join("folder.zip")
        );
    }
    #[test]
    fn native_parallel_workers_caps() {
        // -mt honored, capped by jobs and dictionary memory.
        assert_eq!(native_parallel_workers(4, 200, 32 * 1024 * 1024), 4);
        assert_eq!(native_parallel_workers(64, 3, 32 * 1024 * 1024), 3);
        assert_eq!(native_parallel_workers(8, 200, 512 * 1024 * 1024), 2);
        assert_eq!(native_parallel_workers(8, 200, 4 * 1024 * 1024 * 1024), 1);
        assert_eq!(native_parallel_workers(8, 0, 32 * 1024 * 1024), 0);
        assert_eq!(native_parallel_workers(1, 200, 32 * 1024 * 1024), 1);
    }

    #[test]
    fn native_parallel_extract_non_solid() {
        // Hand-built non-solid RAR5 store archive: many files,
        // a nested path, and a duplicate name (last wins under
        // explicit overwrite). Extraction must produce the
        // sequential result byte-for-byte.
        reset_cancel();
        let dir = unique_temp_dir("rustrar-native-par-test").unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut main_body = Vec::new();
        write_vint(&mut main_body, 0); // not solid
        bytes.extend_from_slice(&rar5_block(1, 0, None, None, &main_body));
        let mut expected: Vec<(String, Vec<u8>)> = Vec::new();
        for i in 0..40u32 {
            let name = if i == 7 {
                "nested/deep/file7.txt".to_string()
            } else {
                format!("file{i}.txt")
            };
            let data: Vec<u8> = (0..5000u32)
                .map(|j| ((i * 131 + j * 7) % 251) as u8)
                .collect();
            expected.push((name.clone(), data.clone()));
            let mut body = Vec::new();
            write_vint(&mut body, 0x0004); // CRC present
            write_vint(&mut body, data.len() as u64);
            write_vint(&mut body, 0o100644);
            body.extend_from_slice(&crc32(&data).to_le_bytes());
            write_vint(&mut body, 0); // store, non-solid
            write_vint(&mut body, 1); // Unix
            write_vint(&mut body, name.len() as u64);
            body.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(&rar5_block(2, 0x0002, None, Some(data.len() as u64), &body));
            bytes.extend_from_slice(&data);
        }
        // Duplicate of file0 with different data: skipped.
        let dup = b"duplicate must not land".to_vec();
        let mut body = Vec::new();
        write_vint(&mut body, 0x0004);
        write_vint(&mut body, dup.len() as u64);
        write_vint(&mut body, 0o100644);
        body.extend_from_slice(&crc32(&dup).to_le_bytes());
        write_vint(&mut body, 0);
        write_vint(&mut body, 1);
        write_vint(&mut body, 9);
        body.extend_from_slice(b"file0.txt");
        bytes.extend_from_slice(&rar5_block(2, 0x0002, None, Some(dup.len() as u64), &body));
        bytes.extend_from_slice(&dup);
        bytes.extend_from_slice(&rar_end_volume_header(false));
        let archive = dir.join("par.rar");
        fs::write(&archive, &bytes).unwrap();
        let dest = dir.join("out");
        fs::create_dir_all(&dest).unwrap();
        // Existing target overwritten in overwrite mode.
        fs::write(dest.join("file1.txt"), b"old").unwrap();
        env::set_var("RUSTAR_THREADS", "4");
        env::set_var("RUSTAR_OVERWRITE", "overwrite");
        let mut stats = Stats::default();
        let mut dir_modes = Vec::new();
        let mut seen = HashSet::new();
        let result =
            rar_extract_native(&archive, &dest, true, &mut stats, &mut dir_modes, &mut seen);
        env::remove_var("RUSTAR_THREADS");
        env::remove_var("RUSTAR_OVERWRITE");
        result.unwrap();
        // Explicit overwrite: duplicate entries are last-wins
        // in archive order (original parity, rename-collide),
        // so the duplicate lands and nothing is skipped.
        assert_eq!(stats.ok, 41);
        assert_eq!(stats.skipped, 0);
        assert_eq!(stats.failed, 0);
        for (name, data) in &expected {
            if name == "file0.txt" {
                assert_eq!(fs::read(dest.join(name)).unwrap(), dup);
            } else {
                assert_eq!(&fs::read(dest.join(name)).unwrap(), data, "{name}");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_full_snapshot_roundtrip() {
        let dir = unique_temp_dir("rustrar-settings").unwrap();
        let path = dir.join("config.toml");
        let s = Settings {
            level: 9,
            solid: true,
            default_profile: "backup".into(),
            default_format: "7z".into(),
            dictionary: 64 * 1024 * 1024,
            threads: 4,
            update_mode: 3,
            ..Settings::default()
        };
        save_settings_to(&s, &path).unwrap();
        let back = load_settings_from(&path);
        assert_eq!(back.level, 9);
        assert!(back.solid);
        assert_eq!(back.default_profile, "backup");
        assert_eq!(back.default_format, "7z");
        assert_eq!(back.dictionary, 64 * 1024 * 1024);
        assert_eq!(back.threads, 4);
        assert_eq!(back.update_mode, 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_uue_dispatch_list_extract_test() {
        let dir = unique_temp_dir("rustrar-legacy").unwrap();
        let arc = dir.join("hello.uue");
        // uuencode of "hello legacy\n" (13 bytes -> 'M' length).
        fs::write(
            &arc,
            "begin 644 hello.txt\n-:&5L;&\\@;&5G86-Y\"@  \n \nend\n",
        )
        .unwrap();
        assert_eq!(detect(&arc).unwrap(), Format::Legacy(legacy::Kind::Uue));
        let infos = list_entry_infos(&arc).unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].name, "hello.txt");
        test(&arc).unwrap();
        let dest = dir.join("out");
        env::set_var("RUSTAR_OVERWRITE", "overwrite");
        let extracted = extract(&arc, dest.clone(), true);
        env::remove_var("RUSTAR_OVERWRITE");
        extracted.unwrap();
        assert_eq!(
            fs::read(dest.join("hello.txt")).unwrap(),
            b"hello legacy\n"
        );
        // Unpack-only: mutation refused clearly.
        assert!(delete_entries(&arc, &["hello.txt".into()]).is_err());
        assert!(add_update_archive(&arc, &[], 1).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_update_modes_all_formats() {
        let dir = unique_temp_dir("rustrar-updatemodes").unwrap();
        let a = dir.join("a.txt");
        let b = dir.join("b.txt");
        fs::write(&a, b"alpha").unwrap();
        fs::write(&b, b"beta").unwrap();
        for ext in ["zip", "7z", "tar", "tar.gz"] {
            let arc = dir.join(format!("arc.{ext}"));
            create_archive(&arc, &[a.to_string_lossy().into_owned()]).unwrap();
            // Update: adds b, keeps a.
            add_update_archive(&arc, &[b.to_string_lossy().into_owned()], 1).unwrap();
            let names: Vec<String> = list_entry_infos(&arc)
                .unwrap()
                .iter()
                .map(|e| e.name.clone())
                .collect();
            assert!(names.iter().any(|n| n.ends_with("a.txt")), "{ext}: {names:?}");
            assert!(names.iter().any(|n| n.ends_with("b.txt")), "{ext}: {names:?}");
            // Synchronize with only a: b is removed.
            add_update_archive(&arc, &[a.to_string_lossy().into_owned()], 3).unwrap();
            let names: Vec<String> = list_entry_infos(&arc)
                .unwrap()
                .iter()
                .map(|e| e.name.clone())
                .collect();
            assert!(names.iter().any(|n| n.ends_with("a.txt")), "{ext}: {names:?}");
            assert!(!names.iter().any(|n| n.ends_with("b.txt")), "{ext}: {names:?}");
            // Freshen with no newer input: no error, contents kept.
            add_update_archive(&arc, &[a.to_string_lossy().into_owned()], 2).unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_freshen_preserves_newer_dest() {
        // `x -f`: existing older destination is replaced, existing
        // newer destination is preserved, missing file is not
        // created. -f used to alias --force and overwrote both.
        let dir = unique_temp_dir("rustrar-extract-freshen").unwrap();
        let src = dir.join("src");
        fs::create_dir_all(&src).unwrap();
        let archive_time = 1_700_000_000i64;
        for name in ["newer.txt", "older.txt", "missing.txt"] {
            let p = src.join(name);
            fs::write(&p, b"archive copy").unwrap();
            apply_entry_times(&p, archive_time, 0, 0);
        }
        let arc = dir.join("arc.zip");
        create_archive(
            &arc,
            &[
                src.join("newer.txt").to_string_lossy().into_owned(),
                src.join("older.txt").to_string_lossy().into_owned(),
                src.join("missing.txt").to_string_lossy().into_owned(),
            ],
        )
        .unwrap();
        let dest = dir.join("out");
        fs::create_dir_all(&dest).unwrap();
        // Destination paths follow the archived entry names.
        let infos = list_entry_infos(&arc).unwrap();
        let entry_dir = infos
            .iter()
            .find(|e| e.name.ends_with("newer.txt"))
            .map(|e| {
                e.name
                    .rsplit_once('/')
                    .map(|(d, _)| d.to_string())
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        let out_src = if entry_dir.is_empty() {
            dest.clone()
        } else {
            dest.join(&entry_dir)
        };
        fs::create_dir_all(&out_src).unwrap();
        fs::write(out_src.join("newer.txt"), b"newer dest").unwrap();
        apply_entry_times(&out_src.join("newer.txt"), archive_time + 3600, 0, 0);
        fs::write(out_src.join("older.txt"), b"older dest").unwrap();
        apply_entry_times(&out_src.join("older.txt"), archive_time - 3600, 0, 0);
        env::set_var("RUSTAR_FRESHEN", "1");
        env::set_var("RUSTAR_EXTRACT_GATE", "1");
        env::set_var("RUSTAR_OVERWRITE", "overwrite");
        let extracted = extract(&arc, dest.clone(), true);
        env::remove_var("RUSTAR_FRESHEN");
        env::remove_var("RUSTAR_EXTRACT_GATE");
        env::remove_var("RUSTAR_OVERWRITE");
        extracted.unwrap();
        assert_eq!(fs::read(out_src.join("newer.txt")).unwrap(), b"newer dest");
        assert_eq!(fs::read(out_src.join("older.txt")).unwrap(), b"archive copy");
        assert!(!out_src.join("missing.txt").exists());
        // Update (-u) differs only in creating the missing file,
        // still preserving the newer destination.
        env::set_var("RUSTAR_UPDATE", "1");
        env::set_var("RUSTAR_EXTRACT_GATE", "1");
        env::set_var("RUSTAR_OVERWRITE", "overwrite");
        let extracted = extract(&arc, dest.clone(), true);
        env::remove_var("RUSTAR_UPDATE");
        env::remove_var("RUSTAR_EXTRACT_GATE");
        env::remove_var("RUSTAR_OVERWRITE");
        extracted.unwrap();
        assert_eq!(fs::read(out_src.join("newer.txt")).unwrap(), b"newer dest");
        assert_eq!(fs::read(out_src.join("missing.txt")).unwrap(), b"archive copy");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn volume_recreate_smaller_removes_stale_parts() {
        // Recreating an 11-part set smaller must not leave the
        // old tail (or another naming scheme's parts) stale,
        // and -u with -v updates the set at the new size
        // instead of refusing.
        let dir = unique_temp_dir("rustrar-vol-recreate").unwrap();
        let big = dir.join("big.bin");
        let data: Vec<u8> = (0..110_000u32).map(|i| (i * 37 % 251) as u8).collect();
        fs::write(&big, &data).unwrap();
        let small = dir.join("small.txt");
        fs::write(&small, b"small").unwrap();
        let arc = dir.join("vol.rar");
        let big_in = vec![big.to_string_lossy().into_owned()];
        let small_in = vec![small.to_string_lossy().into_owned()];
        env::set_var("RUSTAR_VOLUME", "10240");
        env::set_var("RUSTAR_LEVEL", "0");
        env::remove_var("RUSTAR_FORCE");
        env::remove_var("RUSTAR_UPDATE");
        env::remove_var("RUSTAR_FRESHEN");
        let created = create_archive(&arc, &big_in);
        let parts_before = existing_volume_files(&arc).len();
        // Recreate without force is refused, set intact.
        let refused = create_archive(&arc, &small_in);
        // Stale parts in other naming schemes.
        for stale in ["vol.r00", "vol.rev", "vol.rar.099", "vol.part99.rar"] {
            fs::write(dir.join(stale), b"stale").unwrap();
        }
        env::set_var("RUSTAR_FORCE", "1");
        let recreated = create_archive(&arc, &small_in);
        let parts_after = existing_volume_files(&arc);
        // -u -v: add big back, then repack at a larger volume
        // size with a newer small.txt; tail must vanish.
        env::remove_var("RUSTAR_FORCE");
        env::set_var("RUSTAR_UPDATE", "1");
        let updated = create_archive(&arc, &big_in);
        let parts_updated = existing_volume_files(&arc).len();
        fs::write(&small, b"small newer copy").unwrap();
        apply_entry_times(&small, 1_900_000_000, 0, 0);
        env::set_var("RUSTAR_VOLUME", "200000");
        let shrunk = create_archive(&arc, &small_in);
        let parts_shrunk = existing_volume_files(&arc).len();
        // ZIP byte-split set, same lifecycle: recreate smaller
        // and -u/-f update of the existing set used to fail rc7
        // ("only supported for RAR") leaving .zip.001-.011 and
        // a stale plain vol.zip behind.
        let zarc = dir.join("vol.zip");
        env::remove_var("RUSTAR_UPDATE");
        env::remove_var("RUSTAR_FORCE");
        env::set_var("RUSTAR_VOLUME", "10240");
        fs::write(&small, b"small").unwrap();
        let zcreated = create_archive(&zarc, &big_in);
        let zparts_before = existing_volume_files(&zarc).len();
        let zrefused = create_archive(&zarc, &small_in);
        fs::write(dir.join("vol.zip.099"), b"stale").unwrap();
        fs::write(&zarc, b"stale plain archive").unwrap();
        env::set_var("RUSTAR_FORCE", "1");
        let zrecreated = create_archive(&zarc, &small_in);
        let zparts_after = existing_volume_files(&zarc).len();
        let zplain_after_recreate = zarc.exists();
        env::remove_var("RUSTAR_FORCE");
        env::set_var("RUSTAR_UPDATE", "1");
        let zupdated = create_archive(&zarc, &big_in);
        let zparts_updated = existing_volume_files(&zarc).len();
        fs::write(&small, b"small newer copy v2").unwrap();
        apply_entry_times(&small, 1_900_000_000, 0, 0);
        env::set_var("RUSTAR_VOLUME", "200000");
        let zshrunk = create_archive(&zarc, &small_in);
        let zparts_shrunk = existing_volume_files(&zarc).len();
        // f command on the base name, then u command naming
        // the first part directly (no -v: first part's size).
        env::remove_var("RUSTAR_UPDATE");
        fs::write(&small, b"small newer copy v3").unwrap();
        apply_entry_times(&small, 1_900_000_100, 0, 0);
        let zfreshened = update_cmd(&zarc, &small_in, true);
        let zparts_freshened = existing_volume_files(&zarc).len();
        env::remove_var("RUSTAR_VOLUME");
        fs::write(&small, b"small newer copy v4").unwrap();
        apply_entry_times(&small, 1_900_000_200, 0, 0);
        let zupdated_first = update_cmd(&dir.join("vol.zip.001"), &small_in, false);
        let zparts_final = existing_volume_files(&zarc);
        let zplain_final = zarc.exists();
        env::remove_var("RUSTAR_VOLUME");
        env::remove_var("RUSTAR_LEVEL");
        env::remove_var("RUSTAR_UPDATE");
        env::remove_var("RUSTAR_FRESHEN");
        env::remove_var("RUSTAR_FORCE");
        created.unwrap();
        assert!(parts_before >= 10, "expected ~11 parts, got {parts_before}");
        assert!(refused.is_err(), "recreate without force must refuse");
        recreated.unwrap();
        assert_eq!(parts_after.len(), 1, "stale parts left: {parts_after:?}");
        updated.unwrap();
        assert!(parts_updated >= 10, "update -v parts {parts_updated}");
        shrunk.unwrap();
        assert_eq!(parts_shrunk, 1, "update shrink left stale tail");
        let infos = list_entry_infos(&dir.join("vol.part1.rar")).unwrap();
        assert!(infos.iter().any(|e| e.name.ends_with("big.bin")));
        assert!(infos.iter().any(|e| e.name.ends_with("small.txt")));
        zcreated.unwrap();
        assert!(zparts_before >= 10, "expected ~11 zip parts, got {zparts_before}");
        assert!(zrefused.is_err(), "zip recreate without force must refuse");
        zrecreated.unwrap();
        assert_eq!(zparts_after, 1, "stale zip parts left after recreate");
        assert!(!zplain_after_recreate, "stale plain vol.zip left beside parts");
        zupdated.unwrap();
        assert!(zparts_updated >= 10, "zip update -v parts {zparts_updated}");
        zshrunk.unwrap();
        assert_eq!(zparts_shrunk, 1, "zip update shrink left stale tail");
        zfreshened.unwrap();
        assert_eq!(zparts_freshened, 1, "zip freshen left stale tail");
        zupdated_first.unwrap();
        assert!(!zplain_final, "plain vol.zip reappeared beside parts");
        assert!(
            zparts_final.len() <= 2,
            "zip u on first part left stale parts: {zparts_final:?}"
        );
        let zinfos = list_entry_infos(&dir.join("vol.zip.001")).unwrap();
        assert!(zinfos.iter().any(|e| e.name.ends_with("big.bin")));
        assert!(zinfos.iter().any(|e| e.name.ends_with("small.txt")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn volume_update_uptodate_still_applies_smaller_set() {
        // Explicit -v with every entry up to date must still
        // repack at the new size, and a smaller file at the
        // same mtime is a change: both used to return rc0
        // "already up to date" leaving .001-.011 stale.
        let dir = unique_temp_dir("rustrar-vol-uptodate").unwrap();
        let big = dir.join("big.bin");
        let data: Vec<u8> = (0..110_000u32).map(|i| (i * 37 % 251) as u8).collect();
        fs::write(&big, &data).unwrap();
        apply_entry_times(&big, 1_700_000_000, 0, 0);
        let big_in = vec![big.to_string_lossy().into_owned()];
        env::set_var("RUSTAR_VOLUME", "10240");
        env::set_var("RUSTAR_LEVEL", "0");
        env::remove_var("RUSTAR_FORCE");
        env::remove_var("RUSTAR_UPDATE");
        env::remove_var("RUSTAR_FRESHEN");
        env::remove_var("RUSTAR_AS");
        let arc = dir.join("vol.rar");
        let created = create_archive(&arc, &big_in);
        let parts_before = existing_volume_files(&arc).len();
        // Unchanged input, larger volume size: 11 parts -> 1.
        env::set_var("RUSTAR_UPDATE", "1");
        env::set_var("RUSTAR_VOLUME", "200000");
        let shrunk = create_archive(&arc, &big_in);
        let parts_after = existing_volume_files(&arc).len();
        // ZIP set, then smaller big.bin at the same mtime.
        env::remove_var("RUSTAR_UPDATE");
        env::set_var("RUSTAR_VOLUME", "10240");
        let zarc = dir.join("vol.zip");
        let zcreated = create_archive(&zarc, &big_in);
        let zparts_before = existing_volume_files(&zarc).len();
        fs::write(&big, b"tiny").unwrap();
        apply_entry_times(&big, 1_700_000_000, 0, 0);
        env::set_var("RUSTAR_VOLUME", "200000");
        let zupdated = update_cmd(&zarc, &big_in, false);
        let zparts_after = existing_volume_files(&zarc).len();
        let zsize = list_entry_infos(&dir.join("vol.zip.001"))
            .ok()
            .and_then(|infos| {
                infos
                    .iter()
                    .find(|e| e.name.ends_with("big.bin"))
                    .map(|e| e.size)
            });
        env::remove_var("RUSTAR_VOLUME");
        env::remove_var("RUSTAR_LEVEL");
        env::remove_var("RUSTAR_UPDATE");
        env::remove_var("RUSTAR_FRESHEN");
        env::remove_var("RUSTAR_FORCE");
        created.unwrap();
        assert!(parts_before >= 10, "expected ~11 parts, got {parts_before}");
        shrunk.unwrap();
        assert_eq!(parts_after, 1, "uptodate -v update left stale RAR parts");
        zcreated.unwrap();
        assert!(zparts_before >= 10, "expected ~11 zip parts, got {zparts_before}");
        zupdated.unwrap();
        assert_eq!(zparts_after, 1, "smaller same-mtime zip left stale parts");
        assert_eq!(zsize, Some(4), "smaller zip entry not applied");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn volume_uptodate_resize_all_variants() {
        // Batch of the stale-tail class: every format and
        // entry point must apply an explicit -v resize (and a
        // smaller same-mtime entry) instead of rc0 up-to-date
        // leaving .001-.011 behind.
        let dir = unique_temp_dir("rustrar-vol-variants").unwrap();
        let big = dir.join("big.bin");
        // Incompressible: 7z ignores the store level env here
        // and a patterned file collapses to one part.
        let mut state = 0x9e3779b97f4a7c15u64;
        let data: Vec<u8> = (0..110_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect();
        let big_in = vec![big.to_string_lossy().into_owned()];
        env::set_var("RUSTAR_LEVEL", "0");
        env::remove_var("RUSTAR_FORCE");
        env::remove_var("RUSTAR_AS");
        // Byte-split formats via u command, unchanged input.
        for name in ["v.zip", "v.7z", "v.tar"] {
            fs::write(&big, &data).unwrap();
            apply_entry_times(&big, 1_700_000_000, 0, 0);
            let arc = dir.join(name);
            env::remove_var("RUSTAR_UPDATE");
            env::remove_var("RUSTAR_FRESHEN");
            env::set_var("RUSTAR_VOLUME", "10240");
            create_archive(&arc, &big_in).unwrap();
            assert!(existing_volume_files(&arc).len() >= 10, "{name} create parts");
            env::set_var("RUSTAR_VOLUME", "200000");
            update_cmd(&arc, &big_in, false).unwrap();
            assert_eq!(existing_volume_files(&arc).len(), 1, "{name} u resize stale");
            // Freshen entry point, grow back then shrink.
            env::set_var("RUSTAR_VOLUME", "10240");
            update_cmd(&arc, &big_in, true).unwrap();
            assert!(existing_volume_files(&arc).len() >= 10, "{name} f grow parts");
            env::set_var("RUSTAR_VOLUME", "200000");
            update_cmd(&arc, &big_in, true).unwrap();
            assert_eq!(existing_volume_files(&arc).len(), 1, "{name} f resize stale");
            // Smaller entry, same mtime, via a -u -v create path.
            env::set_var("RUSTAR_VOLUME", "10240");
            env::set_var("RUSTAR_UPDATE", "1");
            create_archive(&arc, &big_in).unwrap();
            assert!(existing_volume_files(&arc).len() >= 10, "{name} a-u grow parts");
            fs::write(&big, b"tiny").unwrap();
            apply_entry_times(&big, 1_700_000_000, 0, 0);
            env::set_var("RUSTAR_VOLUME", "200000");
            create_archive(&arc, &big_in).unwrap();
            assert_eq!(existing_volume_files(&arc).len(), 1, "{name} smaller stale");
            let first = existing_volume_files(&arc).remove(0);
            let infos = list_entry_infos(&first).unwrap();
            assert_eq!(
                infos.iter().find(|e| e.name.ends_with("big.bin")).map(|e| e.size),
                Some(4),
                "{name} smaller entry not applied"
            );
            env::remove_var("RUSTAR_UPDATE");
            for p in existing_volume_files(&arc) {
                let _ = fs::remove_file(p);
            }
            let _ = fs::remove_file(&arc);
        }
        // RAR freshen + smaller same-mtime.
        fs::write(&big, &data).unwrap();
        apply_entry_times(&big, 1_700_000_000, 0, 0);
        let arc = dir.join("v.rar");
        env::set_var("RUSTAR_VOLUME", "10240");
        create_archive(&arc, &big_in).unwrap();
        assert!(existing_volume_files(&arc).len() >= 10, "rar create parts");
        env::set_var("RUSTAR_VOLUME", "200000");
        update_cmd(&arc, &big_in, true).unwrap();
        assert_eq!(existing_volume_files(&arc).len(), 1, "rar f resize stale");
        env::set_var("RUSTAR_VOLUME", "10240");
        update_cmd(&arc, &big_in, false).unwrap();
        assert!(existing_volume_files(&arc).len() >= 10, "rar u grow parts");
        fs::write(&big, b"tiny").unwrap();
        apply_entry_times(&big, 1_700_000_000, 0, 0);
        env::set_var("RUSTAR_VOLUME", "200000");
        update_cmd(&arc, &big_in, false).unwrap();
        assert_eq!(existing_volume_files(&arc).len(), 1, "rar smaller stale");
        // Plain archive split by u -v, unchanged input.
        fs::write(&big, &data).unwrap();
        apply_entry_times(&big, 1_700_000_000, 0, 0);
        let parc = dir.join("plain.zip");
        env::remove_var("RUSTAR_VOLUME");
        create_archive(&parc, &big_in).unwrap();
        env::set_var("RUSTAR_VOLUME", "10240");
        update_cmd(&parc, &big_in, false).unwrap();
        assert!(existing_volume_files(&parc).len() >= 10, "plain split parts");
        assert!(!parc.exists(), "plain archive left beside parts");
        env::remove_var("RUSTAR_VOLUME");
        env::remove_var("RUSTAR_LEVEL");
        env::remove_var("RUSTAR_UPDATE");
        env::remove_var("RUSTAR_FRESHEN");
        env::remove_var("RUSTAR_FORCE");
        let _ = fs::remove_dir_all(&dir);
    }
}
