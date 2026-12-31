//! Small self-extracting stub for ZIP payloads.
//!
//! The full RustRAR executable is several megabytes; prepending
//! it to every SFX archive makes small payloads mostly stub.
//! This dedicated stub extracts a stored/deflate ZIP payload
//! appended to itself and honors the SFX script in the ZIP
//! comment (Title, Text, License, Path, Setup, Silent,
//! Overwrite, TempMode). Anything it cannot honor exactly —
//! RAR payloads, encrypted entries, other compression methods,
//! shortcuts, non-UTF-8 names — is created with the full
//! executable as stub instead; the choice is made by the
//! creator, never guessed here. If this stub ever meets a
//! payload outside its scope it fails with a clear message
//! rather than extracting wrong bytes.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

#[derive(Default)]
struct Script {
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
}

fn parse_script(comment: &str) -> Script {
    let mut s = Script::default();
    // Brace blocks (Text={...}, License=title{...}) may span
    // lines; flatten them first, keeping inner line breaks.
    let mut lines: Vec<String> = Vec::new();
    let mut pending: Option<String> = None;
    for line in comment.lines() {
        match &mut pending {
            Some(buf) => {
                if let Some(end) = line.find('}') {
                    buf.push_str(&line[..end]);
                    lines.push(std::mem::take(buf));
                    pending = None;
                } else {
                    buf.push_str(line);
                    buf.push('\n');
                }
            }
            None => {
                // Only Text={...} and License=title{...} are
                // brace blocks. A brace in any other value
                // (a Setup command, a title) is plain text and
                // must not swallow the following script lines.
                let key = line
                    .split_once('=')
                    .map(|(k, _)| k.trim().to_ascii_lowercase());
                let value = line.split_once('=').map(|(_, v)| v.trim_start());
                let brace_block = match (key.as_deref(), value) {
                    (Some("text"), Some(v)) => v.starts_with('{'),
                    (Some("license"), Some(v)) => v.contains('{'),
                    _ => false,
                };
                if brace_block {
                    if let Some(open) = line.find("={") {
                        let (head, rest) = line.split_at(open + 2);
                        if let Some(end) = rest.find('}') {
                            lines.push(format!("{head}{}", &rest[..end]));
                        } else {
                            pending = Some(format!("{head}{rest}\n"));
                        }
                    } else if let Some(eq) = line.find('=') {
                        let value = &line[eq + 1..];
                        if let Some(open) = value.find('{') {
                            if !value[open..].contains('}') {
                                pending = Some(format!("{line}\n"));
                                continue;
                            }
                        }
                        lines.push(line.to_string());
                    } else {
                        lines.push(line.to_string());
                    }
                } else {
                    lines.push(line.to_string());
                }
            }
        }
    }
    if let Some(buf) = pending {
        lines.push(buf);
    }
    for line in &lines {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let (key, value) = (&line[..eq], line[eq + 1..].trim());
        let unescape = |v: &str| {
            v.trim()
                .strip_prefix('{')
                .unwrap_or(v.trim())
                .strip_suffix('}')
                .unwrap_or(v.trim().strip_prefix('{').unwrap_or(v.trim()))
                .replace("\\n", "\n")
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "title" => s.title = Some(unescape(value)),
            "text" => s.text = Some(unescape(value)),
            "license" => {
                if let Some(open) = value.find('{') {
                    let title = value[..open].trim();
                    if !title.is_empty() {
                        s.license_title = Some(title.to_string());
                    }
                    s.license = Some(
                        value[open + 1..].trim_end_matches('}').to_string(),
                    );
                } else {
                    s.license = Some(unescape(value));
                }
            }
            "path" => s.path = Some(value.to_string()),
            "setup" => s.setup = Some(value.to_string()),
            "silent" => s.silent = value != "0",
            "overwrite" => {
                s.overwrite = Some(match value {
                    "0" => "ask".into(),
                    "1" => "overwrite".into(),
                    "2" => "skip".into(),
                    other => other.to_ascii_lowercase(),
                })
            }
            "tempmode" => {
                s.temp_mode = true;
                if let Some((q, t)) = value.split_once(',') {
                    if !q.trim().is_empty() {
                        s.temp_question = Some(q.trim().to_string());
                    }
                    if !t.trim().is_empty() {
                        s.temp_title = Some(t.trim().to_string());
                    }
                } else if !value.is_empty() {
                    s.temp_question = Some(value.to_string());
                }
            }
            _ => {}
        }
    }
    s
}

fn expand_vars(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match env::var(name).or_else(|_| env::var(name.to_ascii_uppercase())) {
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

struct Entry {
    name: String,
    method: u16,
    flags: u16,
    crc: u32,
    comp: u64,
    uncomp: u64,
    local_off: u64,
    mode: u32,
}

fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Locate the appended ZIP: scan the tail for the End Of Central
/// Directory record; the stub length is whatever precedes the
/// payload. Returns (entries, comment, payload offset).
fn read_payload(exe: &Path) -> io::Result<(Vec<Entry>, String, u64)> {
    let mut f = File::open(exe)?;
    let len = f.metadata()?.len();
    let tail_len = len.min(65_557 + 22);
    f.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail)?;
    let mut eocd = None;
    for i in (0..tail.len().saturating_sub(21)).rev() {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16le(&tail, i + 20) as usize;
            if i + 22 + comment_len == tail.len() {
                eocd = Some(i);
                break;
            }
        }
    }
    let i = eocd.ok_or_else(|| bad("no ZIP payload found in this file"))?;
    let total = u16le(&tail, i + 10) as usize;
    let cd_size = u32le(&tail, i + 12) as u64;
    let cd_off = u32le(&tail, i + 16) as u64;
    if total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
        // The creator never chooses this stub for ZIP64-sized
        // payloads; refuse clearly instead of misreading.
        return Err(bad(
            "ZIP64 SFX payload needs the full RustRAR to extract",
        ));
    }
    let comment = String::from_utf8_lossy(&tail[i + 22..]).into_owned();
    let eocd_pos = len - tail_len + i as u64;
    if cd_size > eocd_pos {
        return Err(bad("corrupt ZIP payload (central directory)"));
    }
    let shift = (eocd_pos - cd_size).saturating_sub(cd_off);
    f.seek(SeekFrom::Start(cd_off + shift))?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd)?;
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 46 <= cd.len() && entries.len() < total.max(1) {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let flags = u16le(&cd, pos + 8);
        let method = u16le(&cd, pos + 10);
        let crc = u32le(&cd, pos + 16);
        let mut comp = u32le(&cd, pos + 20) as u64;
        let mut uncomp = u32le(&cd, pos + 24) as u64;
        let name_len = u16le(&cd, pos + 28) as usize;
        let extra_len = u16le(&cd, pos + 30) as usize;
        let entry_comment_len = u16le(&cd, pos + 32) as usize;
        let mode = u32le(&cd, pos + 38) >> 16;
        let mut local_off = u32le(&cd, pos + 42) as u64;
        let name_start = pos + 46;
        let extra_start = name_start + name_len;
        let end = extra_start + extra_len + entry_comment_len;
        if end > cd.len() {
            return Err(bad("corrupt ZIP payload (truncated entry)"));
        }
        // ZIP64 extra field carries the real values for any
        // 0xFFFFFFFF field, in uncomp/comp/offset order.
        let extra = &cd[extra_start..extra_start + extra_len];
        let mut ep = 0usize;
        while ep + 4 <= extra.len() {
            let tag = u16le(extra, ep);
            let size = u16le(extra, ep + 2) as usize;
            let body = &extra[ep + 4..(ep + 4 + size).min(extra.len())];
            if tag == 0x0001 {
                let mut bp = 0usize;
                let take = |bp: &mut usize| -> u64 {
                    if *bp + 8 <= body.len() {
                        let v = u64::from_le_bytes(
                            body[*bp..*bp + 8].try_into().unwrap(),
                        );
                        *bp += 8;
                        v
                    } else {
                        0
                    }
                };
                if uncomp == 0xFFFF_FFFF {
                    uncomp = take(&mut bp);
                }
                if comp == 0xFFFF_FFFF {
                    comp = take(&mut bp);
                }
                if local_off == 0xFFFF_FFFF {
                    local_off = take(&mut bp);
                }
            }
            ep += 4 + size;
        }
        entries.push(Entry {
            name: String::from_utf8_lossy(&cd[name_start..name_start + name_len])
                .replace('\\', "/"),
            method,
            flags,
            crc,
            comp,
            uncomp,
            local_off,
            mode,
        });
        pos = end;
    }
    if entries.is_empty() && total > 0 {
        return Err(bad("corrupt ZIP payload (no entries read)"));
    }
    Ok((entries, comment, shift))
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

struct Crc32(u32);
impl Crc32 {
    fn new() -> Self {
        Crc32(0xFFFF_FFFF)
    }
    fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        self.0 = crc;
    }
    fn finish(&self) -> u32 {
        self.0 ^ 0xFFFF_FFFF
    }
}

fn safe_join(dest: &Path, name: &str) -> Option<PathBuf> {
    let mut out = dest.to_path_buf();
    for part in Path::new(name).components() {
        match part {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

fn extract(
    exe: &Path,
    entries: &[Entry],
    shift: u64,
    dest: &Path,
    overwrite: bool,
) -> io::Result<usize> {
    let mut skipped = 0usize;
    let mut f = File::open(exe)?;
    for entry in entries {
        if entry.flags & 1 != 0 {
            return Err(bad(
                "encrypted SFX payload needs the full RustRAR to extract",
            ));
        }
        if entry.mode & 0o170000 == 0o120000 {
            return Err(bad(
                "SFX payload with links needs the full RustRAR to extract",
            ));
        }
        let Some(target) = safe_join(dest, &entry.name) else {
            return Err(bad(&format!("unsafe path in payload: {}", entry.name)));
        };
        if entry.name.ends_with('/') {
            fs::create_dir_all(&target)?;
            continue;
        }
        if target.exists() && !overwrite {
            skipped += 1;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        // Local header: fixed 30 bytes + name + extra.
        f.seek(SeekFrom::Start(entry.local_off + shift))?;
        let mut head = [0u8; 30];
        f.read_exact(&mut head)?;
        if &head[0..4] != b"PK\x03\x04" {
            return Err(bad("corrupt ZIP payload (local header)"));
        }
        let skip = u16le(&head, 26) as u64 + u16le(&head, 28) as u64;
        f.seek(SeekFrom::Current(skip as i64))?;
        let mut packed = (&mut f).take(entry.comp);
        let mut out = io::BufWriter::new(File::create(&target)?);
        let mut crc = Crc32::new();
        let mut written = 0u64;
        let mut buf = [0u8; 65_536];
        let mut copy = |reader: &mut dyn Read,
                        crc: &mut Crc32,
                        written: &mut u64|
         -> io::Result<()> {
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                crc.update(&buf[..n]);
                out.write_all(&buf[..n])?;
                *written += n as u64;
            }
            Ok(())
        };
        match entry.method {
            0 => copy(&mut packed, &mut crc, &mut written)?,
            8 => {
                let mut decoder = flate2::read::DeflateDecoder::new(&mut packed);
                copy(&mut decoder, &mut crc, &mut written)?;
            }
            other => {
                return Err(bad(&format!(
                    "SFX payload method {other} needs the full RustRAR to extract"
                )))
            }
        }
        out.flush()?;
        if written != entry.uncomp || crc.finish() != entry.crc {
            return Err(bad(&format!("CRC error in {}", entry.name)));
        }
    }
    Ok(skipped)
}

fn temp_dir() -> io::Result<PathBuf> {
    let base = env::temp_dir();
    for n in 0..1000 {
        let dir = base.join(format!("rustrar-sfx-{}-{n}", std::process::id()));
        if fs::create_dir(&dir).is_ok() {
            return Ok(dir);
        }
    }
    Err(bad("cannot create a temporary folder for SFX TempMode"))
}

#[cfg(windows)]
mod win {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut std::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            kind: u32,
        ) -> i32;
        fn SendMessageW(
            hwnd: *mut std::ffi::c_void,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize;
    }

    /// BFFM_INITIALIZED: preselect the scripted/default folder
    /// (lparam points at its wide path) so the picker opens
    /// where extraction would have gone anyway.
    extern "system" fn browse_callback(
        hwnd: *mut std::ffi::c_void,
        msg: u32,
        _lparam: isize,
        data: isize,
    ) -> i32 {
        if msg == 1 && data != 0 {
            // BFFM_SETSELECTIONW
            unsafe { SendMessageW(hwnd, 0x0467, 1, data) };
        }
        0
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHBrowseForFolderW(info: *mut BrowseInfo) -> *mut std::ffi::c_void;
        fn SHGetPathFromIDListW(
            pidl: *const std::ffi::c_void,
            path: *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(p: *mut std::ffi::c_void);
    }

    #[repr(C)]
    struct BrowseInfo {
        owner: *mut std::ffi::c_void,
        root: *mut std::ffi::c_void,
        display_name: *mut u16,
        title: *const u16,
        flags: u32,
        callback: Option<extern "system" fn(*mut std::ffi::c_void, u32, isize, isize) -> i32>,
        lparam: isize,
        image: i32,
    }

    fn wide(s: &str) -> Vec<u16> {
        OsString::from(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// OK/Cancel prompt; true on OK.
    pub fn confirm(title: &str, text: &str) -> bool {
        let (t, c) = (wide(text), wide(title));
        // MB_OKCANCEL | MB_ICONINFORMATION
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                t.as_ptr(),
                c.as_ptr(),
                0x0000_0001 | 0x0000_0040,
            ) == 1
        }
    }

    pub fn error(title: &str, text: &str) {
        let (t, c) = (wide(text), wide(title));
        // MB_OK | MB_ICONERROR
        unsafe {
            MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), 0x10);
        }
    }

    pub fn info(title: &str, text: &str) {
        let (t, c) = (wide(text), wide(title));
        // MB_OK | MB_ICONINFORMATION
        unsafe {
            MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), 0x40);
        }
    }

    /// Folder picker starting at `initial`; None on cancel.
    pub fn pick_folder(title: &str, initial: &std::path::Path) -> Option<PathBuf> {
        let title_w = wide(title);
        let initial_w = wide(&initial.to_string_lossy());
        let mut display = [0u16; 260];
        let mut info = BrowseInfo {
            owner: std::ptr::null_mut(),
            root: std::ptr::null_mut(),
            display_name: display.as_mut_ptr(),
            title: title_w.as_ptr(),
            // BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE
            flags: 0x0001 | 0x0040,
            callback: Some(browse_callback),
            lparam: initial_w.as_ptr() as isize,
            image: 0,
        };
        unsafe {
            let pidl = SHBrowseForFolderW(&mut info);
            if pidl.is_null() {
                return None;
            }
            let mut buf = [0u16; 32_768];
            let ok = SHGetPathFromIDListW(pidl, buf.as_mut_ptr());
            CoTaskMemFree(pidl);
            if ok == 0 {
                return None;
            }
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(PathBuf::from(OsString::from_wide(&buf[..len])))
        }
    }
}

fn confirm(title: &str, text: &str) -> bool {
    #[cfg(windows)]
    {
        win::confirm(title, text)
    }
    #[cfg(not(windows))]
    {
        println!("{title}\n{text}");
        print!("Continue? [y/N] ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        io::stdin().read_line(&mut line).is_ok()
            && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    }
}

fn run() -> io::Result<()> {
    let exe = env::current_exe()?;
    let (entries, comment, shift) = read_payload(&exe)?;
    let script = parse_script(&comment);
    let title = script
        .title
        .clone()
        .unwrap_or_else(|| "RustRAR SFX".to_string());
    let default_dest = match &script.path {
        Some(p) => {
            let p = PathBuf::from(expand_vars(p));
            if p.is_absolute() {
                p
            } else {
                env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(p)
            }
        }
        None => env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    let dest = if script.silent {
        if script.temp_mode {
            temp_dir()?
        } else {
            default_dest
        }
    } else {
        if let Some(license) = &script.license {
            let license_title = script
                .license_title
                .clone()
                .unwrap_or_else(|| "License".to_string());
            if !confirm(
                &license_title,
                &format!("{license}\n\nAccept the license and continue?"),
            ) {
                return Err(bad("cancelled"));
            }
        }
        if script.temp_mode {
            let question = script
                .temp_question
                .clone()
                .unwrap_or_else(|| {
                    "Extract to a temporary folder and run setup?".to_string()
                });
            let temp_title = script.temp_title.clone().unwrap_or_else(|| title.clone());
            let mut text = question;
            if let Some(t) = &script.text {
                text = format!("{t}\n\n{text}");
            }
            if !confirm(&temp_title, &text) {
                return Err(bad("cancelled"));
            }
            temp_dir()?
        } else {
            #[cfg(windows)]
            {
                let mut prompt = format!(
                    "Choose the destination folder.\nDefault: {}",
                    default_dest.display()
                );
                if let Some(t) = &script.text {
                    prompt = format!("{t}\n\n{prompt}");
                }
                match win::pick_folder(
                    &format!("{title} - {prompt}"),
                    &default_dest,
                ) {
                    Some(d) => d,
                    None => return Err(bad("cancelled")),
                }
            }
            #[cfg(not(windows))]
            {
                if let Some(t) = &script.text {
                    println!("{t}");
                }
                default_dest
            }
        }
    };
    fs::create_dir_all(&dest)?;
    let overwrite = script.overwrite.as_deref() == Some("overwrite");
    let result = (|| -> io::Result<()> {
        let skipped = extract(&exe, &entries, shift, &dest, overwrite)?;
        if skipped > 0 && !script.silent {
            let msg = format!(
                "{skipped} existing file(s) were kept (overwrite mode is not \"overwrite\")."
            );
            #[cfg(windows)]
            win::info(&title, &msg);
            #[cfg(not(windows))]
            eprintln!("{msg}");
        }
        if let Some(setup) = &script.setup {
            let setup = expand_vars(setup);
            let mut parts = setup.split_whitespace();
            let program = parts.next().unwrap_or_default();
            if program.is_empty() {
                return Err(bad("SFX Setup command is empty"));
            }
            let in_dest = dest.join(program);
            let program_path = if in_dest.is_file() {
                in_dest
            } else {
                PathBuf::from(program)
            };
            let status = std::process::Command::new(&program_path)
                .args(parts)
                .current_dir(&dest)
                .status()
                .map_err(|e| bad(&format!("SFX Setup {setup}: {e}")))?;
            if !status.success() {
                return Err(bad(&format!(
                    "SFX Setup {setup} exited with {status}"
                )));
            }
        }
        Ok(())
    })();
    if script.temp_mode {
        let _ = fs::remove_dir_all(&dest);
    }
    result
}

fn main() {
    if let Err(e) = run() {
        #[cfg(windows)]
        win::error("RustRAR SFX", &e.to_string());
        #[cfg(not(windows))]
        eprintln!("SFX error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_forms_parse() {
        let s = parse_script(
            ";RustRAR SFX script\nTitle=My App\nText=line one\\nline two\n\
             License=EULA{Be nice.\nSecond line.}\nPath=%temp%\\myapp\n\
             Setup=setup.exe /quiet\nOverwrite=1\nTempMode=Install?,Setup\n",
        );
        assert_eq!(s.title.as_deref(), Some("My App"));
        assert_eq!(s.text.as_deref(), Some("line one\nline two"));
        assert_eq!(s.license_title.as_deref(), Some("EULA"));
        assert_eq!(s.license.as_deref(), Some("Be nice.\nSecond line."));
        assert_eq!(s.overwrite.as_deref(), Some("overwrite"));
        assert!(s.temp_mode);
        assert_eq!(s.temp_question.as_deref(), Some("Install?"));
        let s = parse_script("Text={braced\nblock}\nSilent=1\n");
        assert_eq!(s.text.as_deref(), Some("braced\nblock"));
        assert!(s.silent);
        // Braces outside Text/License are plain values and
        // never swallow the commands after them.
        let s = parse_script(
            "Title={App\nSetup=run {now\nSilent=1\nPath=C:\\app\n",
        );
        assert_eq!(s.title.as_deref(), Some("App"));
        assert_eq!(s.setup.as_deref(), Some("run {now"));
        assert!(s.silent);
        assert_eq!(s.path.as_deref(), Some("C:\\app"));
        let s = parse_script("Text=plain {text\nSetup=setup.exe\n");
        assert_eq!(s.text.as_deref(), Some("plain {text"));
        assert_eq!(s.setup.as_deref(), Some("setup.exe"));
    }

    #[test]
    fn crc32_known_value() {
        let mut crc = Crc32::new();
        crc.update(b"123456789");
        assert_eq!(crc.finish(), 0xCBF4_3926);
    }

    #[test]
    fn safe_join_rejects_escape() {
        let dest = Path::new("/tmp/out");
        assert_eq!(
            safe_join(dest, "a/b.txt"),
            Some(PathBuf::from("/tmp/out/a/b.txt"))
        );
        assert_eq!(safe_join(dest, "../evil"), None);
        assert_eq!(safe_join(dest, "/etc/passwd"), None);
    }
}
