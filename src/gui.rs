// WinRAR 7.30 UI port. Every visual element comes from the original
// binary's resources (assets/, see UI-PARITY.md): MAIN_MENU captions/order,
// PNG toolbar artwork (resource ids 1001-1195), dialog templates
// GETARC/GETEXTRPATH/CONFIG*/ABOUTRARDLG/FINDDLG, string-table captions
// (columns 120-132, toolbar 180-199, status 280-288). Only logic is Rust.
use eframe::egui;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

/// Original toolbar PNGs, 48x36 set (resource ids x003), extracted from
/// WinRAR.exe. Mapping verified visually against the artwork:
/// 100 Add, 101 Benchmark, 102 Comment, 103 Convert, 104 Delete, 105 Exit,
/// 106 Extract, 107 Extract To, 108 Find, 109 Info, 110 Lock, 111 Print,
/// 112 Protect, 113 Repair, 114 View, 115 SFX, 116 Test, 117 Help,
/// 118 VirusScan, 119 Wizard.
fn toolbar_png(id: u32) -> &'static [u8] {
    match id {
        100 => include_bytes!("../assets/PNG_1003_1033.png"),
        101 => include_bytes!("../assets/PNG_1013_1033.png"),
        102 => include_bytes!("../assets/PNG_1023_1033.png"),
        103 => include_bytes!("../assets/PNG_1033_1033.png"),
        104 => include_bytes!("../assets/PNG_1043_1033.png"),
        105 => include_bytes!("../assets/PNG_1053_1033.png"),
        106 => include_bytes!("../assets/PNG_1063_1033.png"),
        107 => include_bytes!("../assets/PNG_1073_1033.png"),
        108 => include_bytes!("../assets/PNG_1083_1033.png"),
        109 => include_bytes!("../assets/PNG_1093_1033.png"),
        110 => include_bytes!("../assets/PNG_1103_1033.png"),
        111 => include_bytes!("../assets/PNG_1113_1033.png"),
        112 => include_bytes!("../assets/PNG_1123_1033.png"),
        113 => include_bytes!("../assets/PNG_1133_1033.png"),
        114 => include_bytes!("../assets/PNG_1143_1033.png"),
        115 => include_bytes!("../assets/PNG_1153_1033.png"),
        116 => include_bytes!("../assets/PNG_1163_1033.png"),
        117 => include_bytes!("../assets/PNG_1173_1033.png"),
        118 => include_bytes!("../assets/PNG_1183_1033.png"),
        _ => include_bytes!("../assets/PNG_1193_1033.png"),
    }
}
/// About banner (PNG 101, 256x64) and app icon (PNG 112, 130x130).
const ABOUT_BANNER: &[u8] = include_bytes!("../assets/PNG_101_1033.png");
const APP_ICON_PNG: &[u8] = include_bytes!("../assets/PNG_112_1033.png");

fn decode_png(bytes: &[u8]) -> Option<egui::ColorImage> {
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    Some(egui::ColorImage::from_rgba_unmultiplied(
        [w as usize, h as usize],
        img.as_raw(),
    ))
}

use crate::EntryInfo;

const CHROME: egui::Color32 = egui::Color32::from_rgb(0xF0, 0xF0, 0xF0);
const CHROME_LINE: egui::Color32 = egui::Color32::from_rgb(0xD4, 0xD4, 0xD4);
// Win32 ListView/toolbar colors (WinRAR light theme on Windows 10/11):
// chrome #F0F0F0, selection #CCE8FF, hot item #E5F3FF, header #FFFFFF/#F5F6F7.
const SELECT_BG: egui::Color32 = egui::Color32::from_rgb(0xCC, 0xE8, 0xFF);
const HOVER_BG: egui::Color32 = egui::Color32::from_rgb(0xE5, 0xF3, 0xFF);
const ROW_ALT: egui::Color32 = egui::Color32::WHITE;
const TEXT: egui::Color32 = egui::Color32::BLACK;
const TEXT_DIM: egui::Color32 = egui::Color32::from_rgb(0x33, 0x33, 0x33);

pub struct App {
    archive: Option<PathBuf>,
    entries: Vec<EntryInfo>,
    status: String,
    password: String,
    level: i64,
    method: String,
    solid: bool,
    overwrite_mode: String,
    scan_cmd: String,
    current_dir: String,
    search: String,
    selected: HashSet<String>,
    profile: String,
    profile_name: String,
    show_settings: bool,
    show_about: bool,
    show_find: bool,
    wizard: bool,
    wizard_step: usize,
    wizard_files: Vec<PathBuf>,
    wizard_out: String,
    wizard_estimate: String,
    address: String,
    sort_by_size: bool,
    title_set: String,
    textures: HashMap<u32, egui::TextureHandle>,
    settings_tab: usize,
    show_add: bool,
    add_files_pending: Vec<PathBuf>,
    add_name: String,
    add_format_zip: bool,
    add_delete_after: bool,
    add_sfx: bool,
    add_recovery: bool,
    add_test_after: bool,
    add_lock: bool,
    show_extract: bool,
    extract_dest: String,
    extract_update_mode: usize,
    extract_keep_broken: bool,
    job: Option<Job>,
    settings_dirty_since: Option<std::time::Instant>,
    wizard_confirm_overwrite: bool,
    add_confirm_overwrite: bool,
}

/// A running background operation. The slot is held until the worker
/// actually finishes: "Cancel" only marks the result for discarding, it
/// never detaches the worker and lets a second operation race it on the
/// same archive / process environment.
struct Job {
    label: String,
    rx: std::sync::mpsc::Receiver<Result<JobOutcome, String>>,
    started: std::time::Instant,
    cancel_requested: bool,
}

enum JobOutcome {
    Status(String),
    /// Archive created: open it.
    Open(PathBuf, String),
    /// Archive mutated in place: reload it.
    Refresh(PathBuf, String),
}

/// Process-global env vars the crate operations read. Every operation
/// runs under this lock with an explicit snapshot applied, and the
/// previous values are restored afterwards, so a password / FORCE flag
/// set for one operation can never leak into the next one, and editing
/// settings in the UI while a worker runs cannot change the env under it.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

type EnvSnapshot = Vec<(&'static str, Option<String>)>;

fn with_env<T>(snapshot: &EnvSnapshot, work: impl FnOnce() -> T) -> T {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved: Vec<(&str, Option<std::ffi::OsString>)> = snapshot
        .iter()
        .map(|(k, _)| (*k, std::env::var_os(k)))
        .collect();
    for (k, v) in snapshot {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
    for (k, v) in saved {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    match result {
        Ok(v) => v,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Inputs for the crate API are `String`s; a path that is not valid
/// UTF-8 (unpaired surrogates on Windows) must be refused loudly
/// instead of lossily rewritten to a different file.
fn inputs_to_strings(files: &[PathBuf]) -> Result<Vec<String>, String> {
    files
        .iter()
        .map(|f| {
            f.to_str()
                .map(|s| s.to_string())
                .ok_or_else(|| format!("path is not valid UTF-8: {}", f.display()))
        })
        .collect()
}

/// True when `path` is `ancestor` or inside it (lexically, after making
/// both absolute). Used so delete-after-archiving can never delete the
/// archive it just created, directly or via a parent folder input.
/// Safe destination for one entry: rejects `..`, drive/ADS colons,
/// reserved device names, and components Windows would silently
/// normalize (trailing dots/spaces turn ".. " into "..").
fn safe_extract_target(dest: &PathBuf, entry_name: &str) -> Option<PathBuf> {
    let mut out = dest.clone();
    let mut pushed = false;
    for part in entry_name.replace('\\', "/").split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        let trimmed = part.trim_end_matches(['.', ' ']);
        if trimmed != part || part == ".." || part.contains(':') {
            return None;
        }
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem[3..].chars().all(|c| c.is_ascii_digit()))
        {
            return None;
        }
        if part.chars().any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*') || (c as u32) < 0x20) {
            return None;
        }
        out.push(part);
        pushed = true;
    }
    if pushed {
        Some(out)
    } else {
        None
    }
}

fn is_reparse_point(path: &PathBuf) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return true;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                // FILE_ATTRIBUTE_REPARSE_POINT covers junctions too.
                if md.file_attributes() & 0x400 != 0 {
                    return true;
                }
            }
            false
        }
        Err(_) => false,
    }
}
fn same_file(a: &PathBuf, b: &PathBuf) -> bool {
    fn norm(p: &PathBuf) -> PathBuf {
        if let Ok(c) = std::fs::canonicalize(p) {
            return c;
        }
        let abs = if p.is_absolute() {
            p.clone()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(p)
        };
        let mut out = PathBuf::new();
        for c in abs.components() {
            match c {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other => out.push(other.as_os_str()),
            }
        }
        out
    }
    let (a, b) = (norm(a), norm(b));
    a == b
        || (cfg!(windows)
            && a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase())
}

/// Extract only `names` from `archive` into `dest`, never writing
/// through a symlink/junction ancestor or final component.
fn extract_selected(
    archive: &PathBuf,
    dest: &PathBuf,
    names: &[String],
) -> Result<usize, String> {
    std::fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    let dest_canon = std::fs::canonicalize(dest).map_err(|e| e.to_string())?;
    let mut done = 0usize;
    for name in names {
        let target = safe_extract_target(dest, name)
            .ok_or_else(|| format!("{name}: unsafe path"))?;
        if let Some(parent) = target.parent() {
            // Refuse pre-existing symlink/junction ancestors.
            let mut cur = dest.clone();
            if let Ok(rel) = parent.strip_prefix(dest) {
                for comp in rel.components() {
                    cur.push(comp.as_os_str());
                    if is_reparse_point(&cur) {
                        return Err(format!("{name}: destination is a link"));
                    }
                }
            }
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            // Re-check after creation (junction ancestors included).
            let mut cur = dest.clone();
            if let Ok(rel) = parent.strip_prefix(dest) {
                for comp in rel.components() {
                    cur.push(comp.as_os_str());
                    if is_reparse_point(&cur) {
                        return Err(format!("{name}: destination is a link"));
                    }
                }
            }
            let parent_canon =
                std::fs::canonicalize(parent).map_err(|e| e.to_string())?;
            if !parent_canon.starts_with(&dest_canon) {
                return Err(format!("{name}: escapes destination"));
            }
        }
        if is_reparse_point(&target) {
            return Err(format!("{name}: destination is a link"));
        }
        let bytes = crate::read_entry_bytes(archive, name).map_err(|e| e.to_string())?;
        std::fs::write(&target, &bytes).map_err(|e| e.to_string())?;
        done += 1;
    }
    Ok(done)
}

fn path_is_within(path: &PathBuf, ancestor: &PathBuf) -> bool {
    fn absolutize(p: &PathBuf) -> PathBuf {
        let abs = if p.is_absolute() {
            p.clone()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(p)
        };
        let mut out = PathBuf::new();
        for c in abs.components() {
            match c {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other => out.push(other.as_os_str()),
            }
        }
        out
    }
    absolutize(path).starts_with(absolutize(ancestor))
}

impl Default for App {
    fn default() -> Self {
        let settings = crate::load_settings();
        // No env vars are set here: each operation applies an explicit
        // snapshot (see env_snapshot) and restores the previous values.
        Self {
            archive: None,
            entries: Vec::new(),
            status: "Ready".into(),
            // Inherited env password is shown (masked) in the field,
            // never applied silently behind an empty field.
            password: std::env::var("RUSTAR_PASSWORD").unwrap_or_default(),
            level: settings.level,
            method: settings.method.clone(),
            solid: settings.solid,
            overwrite_mode: settings.overwrite_mode.clone(),
            scan_cmd: settings.scan_cmd.clone(),
            current_dir: String::new(),
            search: String::new(),
            selected: HashSet::new(),
            profile: String::new(),
            profile_name: String::new(),
            show_settings: false,
            show_about: false,
            show_find: false,
            wizard: false,
            wizard_step: 0,
            wizard_files: Vec::new(),
            wizard_out: "archive.zip".into(),
            wizard_estimate: String::new(),
            address: String::new(),
            sort_by_size: false,
            title_set: String::new(),
            textures: HashMap::new(),
            settings_tab: 0,
            show_add: false,
            add_files_pending: Vec::new(),
            add_name: "archive.zip".into(),
            add_format_zip: true,
            add_delete_after: false,
            add_sfx: false,
            add_recovery: false,
            add_test_after: false,
            add_lock: false,
            show_extract: false,
            extract_dest: String::new(),
            extract_update_mode: 0,
            extract_keep_broken: false,
            job: None,
            settings_dirty_since: None,
            wizard_confirm_overwrite: false,
            add_confirm_overwrite: false,
        }
    }
}

impl App {
    pub fn with_archive(path: PathBuf) -> Self {
        let mut app = Self::default();
        app.open(path);
        app
    }

    fn save_settings(&mut self) {
        // Debounced: mark dirty, flushed from update() after 800 ms
        // (previously every password keystroke wrote the config file).
        self.settings_dirty_since = Some(std::time::Instant::now());
    }
    fn flush_settings(&mut self) {
        if self.settings_dirty_since.is_none() { return; }
        self.settings_dirty_since = None;
        let _ = crate::save_settings(&crate::Settings {
            level: self.level,
            overwrite: self.overwrite_mode == "overwrite",
            has_password: !self.password.is_empty(),
            scan_cmd: self.scan_cmd.clone(),
            method: self.method.clone(),
            solid: self.solid,
            overwrite_mode: self.overwrite_mode.clone(),
        });
    }

    /// Env snapshot for one operation, taken from the current UI state.
    /// `extra` entries win over the defaults (e.g. RUSTAR_FORCE for an
    /// overwrite the user already confirmed).
    fn env_snapshot(&self, extra: &[(&'static str, Option<String>)]) -> EnvSnapshot {
        let mut snap: EnvSnapshot = vec![
            ("RUSTAR_LEVEL", Some(self.level.to_string())),
            (
                "RUSTAR_METHOD",
                Some(if self.method.is_empty() {
                    "default".into()
                } else {
                    self.method.clone()
                }),
            ),
            (
                "RUSTAR_SOLID",
                Some(if self.solid { "1".into() } else { "0".into() }),
            ),
            ("RUSTAR_OVERWRITE", Some(self.overwrite_mode.clone())),
            (
                "RUSTAR_PASSWORD",
                if self.password.is_empty() {
                    None
                } else {
                    Some(self.password.clone())
                },
            ),
            ("RUSTAR_FORCE", None),
            ("RUSTAR_SFX", None),
            ("RUSTAR_KB", None),
        ];
        for (k, v) in extra {
            if let Some(slot) = snap.iter_mut().find(|(key, _)| key == k) {
                slot.1 = v.clone();
            } else {
                snap.push((k, v.clone()));
            }
        }
        snap
    }

    fn busy(&mut self) -> bool {
        if self.job.is_some() {
            self.status = "Another operation is running; wait for it to finish".into();
            true
        } else {
            false
        }
    }

    /// Returns false (and drops nothing silently: the caller keeps its
    /// dialog/state) when another operation is already running.
    fn spawn_job(
        &mut self,
        label: &str,
        snapshot: EnvSnapshot,
        work: impl FnOnce() -> Result<JobOutcome, String> + Send + 'static,
    ) -> bool {
        if self.job.is_some() {
            self.status = "Another operation is running; wait for it to finish".into();
            return false;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("rustrar-job".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    with_env(&snapshot, work)
                }))
                .unwrap_or_else(|_| Err("operation panicked".to_string()));
                let _ = tx.send(result);
            });
        match spawned {
            Ok(_) => {
                self.job = Some(Job {
                    label: label.to_string(),
                    rx,
                    started: std::time::Instant::now(),
                    cancel_requested: false,
                });
                self.status = format!("{label}...");
                true
            }
            Err(e) => {
                self.status = format!("Cannot start operation: {e}");
                false
            }
        }
    }
    fn poll_job(&mut self, ctx: &egui::Context) {
        let done = match &self.job {
            Some(job) => match job.rx.try_recv() {
                Ok(r) => Some((r, job.cancel_requested)),
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(120));
                    None
                }
                Err(_) => Some((Err("operation thread died".into()), job.cancel_requested)),
            },
            None => None,
        };
        if let Some((result, cancelled)) = done {
            self.job = None;
            if cancelled {
                // The worker ran to completion (crate operations have no
                // cooperative cancel); only its result is discarded. No
                // second operation was allowed to race it meanwhile.
                self.status =
                    "Cancelled: operation finished in the background, result discarded".into();
            } else {
                match result {
                    Ok(JobOutcome::Open(path, msg)) => {
                        self.status = msg;
                        self.open(path);
                    }
                    Ok(JobOutcome::Refresh(path, msg)) => {
                        self.status = msg;
                        if self.archive.as_ref() == Some(&path) {
                            self.open(path);
                        }
                    }
                    Ok(JobOutcome::Status(msg)) => self.status = msg,
                    Err(e) => self.status = e,
                }
            }
        }
        if let Some(t) = self.settings_dirty_since {
            if t.elapsed() > std::time::Duration::from_millis(800) {
                self.flush_settings();
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(200));
            }
        }
    }

    fn open(&mut self, path: PathBuf) {
        match crate::list_entry_infos(&path) {
            Ok(entries) => {
                self.status = format!("{} entries", entries.len());
                self.entries = entries;
                self.address = path.display().to_string();
                self.archive = Some(path);
                self.current_dir.clear();
                self.search.clear();
                self.selected.clear();
            }
            Err(e) => {
                // Never leave the previous archive loaded on failure:
                // Extract/Test would silently act on the old archive.
                self.archive = None;
                self.entries.clear();
                self.selected.clear();
                self.current_dir.clear();
                self.status = format!("Cannot open {}: {e}", path.display());
            }
        }
    }

    fn close_archive(&mut self) {
        if self.busy() {
            return;
        }
        self.archive = None;
        self.entries.clear();
        self.selected.clear();
        self.current_dir.clear();
        self.search.clear();
        self.address.clear();
        self.status = "Ready".into();
    }

    fn open_wizard(&mut self) {
        if self.busy() {
            return;
        }
        // Fresh wizard every time: no sticky files, output name,
        // estimate, or overwrite confirmation from a cancelled run.
        self.wizard = true;
        self.wizard_step = 0;
        self.wizard_files.clear();
        self.wizard_out = "archive.zip".into();
        self.wizard_estimate.clear();
        self.wizard_confirm_overwrite = false;
    }

    fn open_dialog(&mut self) {
        if self.busy() {
            return;
        }
        if let Some(p) = rfd::FileDialog::new()
            .add_filter("Archives", &["zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst"])
            .pick_file()
        {
            self.open(p);
        }
    }

    /// Entries matching the current selection (a selected folder means
    /// everything under it, with a real path-boundary check so folder
    /// "a" never matches "abc/..."). Duplicate names collapse to one.
    fn selected_entry_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for e in &self.entries {
            if e.is_dir || names.contains(&e.name) {
                continue;
            }
            let hit = self.selected.iter().any(|sel| {
                if sel.ends_with('/') {
                    e.name.starts_with(sel.as_str())
                } else if self
                    .entries
                    .iter()
                    .any(|x| x.is_dir && x.name.trim_end_matches('/') == sel)
                {
                    e.name.starts_with(&format!("{sel}/"))
                } else {
                    &e.name == sel
                }
            });
            if hit {
                names.push(e.name.clone());
            }
        }
        names
    }

    fn extract_here(&mut self) {
        self.extract_selected_here(false);
    }
    /// Context-menu "Extract here": selected entries only. The toolbar /
    /// menu path extracts the whole archive.
    fn extract_selected_here(&mut self, selected_only: bool) {
        if let Some(p) = self.archive.clone() {
            let dest = p
                .parent()
                .map(|d| d.to_path_buf())
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or_else(|| PathBuf::from("."));
            self.spawn_extract(p, dest, selected_only, false);
        }
    }
    fn spawn_extract(
        &mut self,
        p: PathBuf,
        dest: PathBuf,
        selected_only: bool,
        keep_broken: bool,
    ) -> bool {
        let names = if selected_only {
            self.selected_entry_names()
        } else {
            Vec::new()
        };
        if selected_only && names.is_empty() {
            self.status = "Select entries to extract".into();
            return false;
        }
        let snapshot = self.env_snapshot(&[(
            "RUSTAR_KB",
            if keep_broken { Some("1".into()) } else { None },
        )]);
        self.spawn_job("Extracting", snapshot, move || {
            if selected_only {
                extract_selected(&p, &dest, &names)
                    .map(|n| JobOutcome::Status(format!("Extracted {n} selected files")))
                    .map_err(|e| format!("Extract failed: {e}"))
            } else {
                crate::extract(&p, dest, true)
                    .map(|()| JobOutcome::Status("Extracted".into()))
                    .map_err(|e| format!("Extract failed: {e}"))
            }
        })
    }

    fn extract_to(&mut self) {
        self.extract_selected_to(false);
    }
    fn extract_selected_to(&mut self, selected_only: bool) {
        if self.busy() {
            return;
        }
        if let (Some(p), Some(dest)) =
            (self.archive.clone(), rfd::FileDialog::new().pick_folder())
        {
            self.spawn_extract(p, dest, selected_only, false);
        }
    }

    fn test_archive(&mut self) {
        if let Some(p) = self.archive.clone() {
            let snapshot = self.env_snapshot(&[]);
            self.spawn_job("Testing", snapshot, move || {
                crate::test(&p)
                    .map(|()| JobOutcome::Status("Archive OK".into()))
                    .map_err(|e| format!("Test failed: {e}"))
            });
        }
    }

    fn view_selected(&mut self) {
        let Some(p) = self.archive.clone() else { return };
        let Some(name) = self
            .selected
            .iter()
            .find(|n| !n.ends_with('/'))
            .cloned()
            .or_else(|| self.selected_entry_names().into_iter().next())
        else {
            self.status = "Select a file to view".into();
            return;
        };
        let snapshot = self.env_snapshot(&[]);
        self.spawn_job("Viewing", snapshot, move || {
            crate::view_entry(&p, &name, true)
                .map(|out| JobOutcome::Status(format!("Opened {}", out.display())))
                .map_err(|e| format!("View failed: {e}"))
        });
    }

    fn delete_selected(&mut self) {
        let Some(p) = self.archive.clone() else { return };
        if self.selected.is_empty() {
            self.status = "Select entries to delete".into();
            return;
        }
        let mut names: Vec<String> = self.selected.iter().cloned().collect();
        names.sort();
        names.dedup();
        let snapshot = self.env_snapshot(&[]);
        self.spawn_job("Deleting", snapshot, move || {
            crate::delete_entries(&p, &names)
                .map(|()| {
                    JobOutcome::Refresh(
                        p.clone(),
                        format!("Deleted {} entries", names.len()),
                    )
                })
                .map_err(|e| format!("Delete failed: {e}"))
        });
    }

    fn add_files(&mut self) {
        if let Some(files) = rfd::FileDialog::new().pick_files() {
            // GETARC dialog: "Archive name and parameters"
            self.add_files_pending = files;
            if let Some(first) = self.add_files_pending.first() {
                let stem = first.file_stem().unwrap_or_default().to_string_lossy();
                self.add_name = format!("{stem}.zip");
            }
            self.show_add = true;
        }
    }

    fn open_extract_dialog(&mut self) {
        // GETEXTRPATH dialog: "Extraction path and options"
        if let Some(p) = &self.archive {
            let parent = p.parent().map(|d| d.to_path_buf()).unwrap_or_default();
            let stem = p.file_stem().unwrap_or_default().to_string_lossy();
            self.extract_dest = parent.join(stem.as_ref()).display().to_string();
        }
        self.show_extract = true;
    }

    fn show_info(&mut self) {
        if let Some(p) = self.archive.clone() {
            let total: u64 = self.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
            let file_size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            self.status = format!(
                "{}: {} files, {} unpacked, {} on disk",
                p.display(),
                self.entries.iter().filter(|e| !e.is_dir).count(),
                human_size(total),
                human_size(file_size)
            );
        }
    }

    fn repair_dialog(&mut self) {
        if self.busy() {
            return;
        }
        if let Some(p) = rfd::FileDialog::new().add_filter("ZIP", &["zip"]).pick_file() {
            if let Some(out) = rfd::FileDialog::new().add_filter("ZIP", &["zip"]).save_file() {
                if same_file(&out, &p) {
                    self.status = "Repair destination is the archive itself".into();
                    return;
                }
                // Save dialog already confirmed any overwrite.
                let snapshot = self.env_snapshot(&[("RUSTAR_FORCE", Some("1".into()))]);
                self.spawn_job("Repairing", snapshot, move || {
                    crate::repair(&p, Some(&out))
                        .map(|()| {
                            JobOutcome::Status(format!("Repaired to {}", out.display()))
                        })
                        .map_err(|e| format!("Repair failed: {e}"))
                });
            }
        }
    }

    fn convert_dialog(&mut self) {
        if self.busy() {
            return;
        }
        let src = self.archive.clone().or_else(|| {
            rfd::FileDialog::new()
                .add_filter("Archives", &["zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst"])
                .pick_file()
        });
        if let Some(p) = src {
            if let Some(out) = rfd::FileDialog::new()
                .add_filter("Archive", &["zip", "7z", "tar", "gz", "zst"])
                .save_file()
            {
                if same_file(&out, &p) {
                    self.status = "Converted archive would overwrite the source".into();
                    return;
                }
                let snapshot = self.env_snapshot(&[("RUSTAR_FORCE", Some("1".into()))]);
                self.spawn_job("Converting", snapshot, move || {
                    crate::convert(&p, &out)
                        .map(|()| {
                            JobOutcome::Status(format!("Converted to {}", out.display()))
                        })
                        .map_err(|e| format!("Convert failed: {e}"))
                });
            }
        }
    }

    fn scan(&mut self) {
        if let Some(p) = self.archive.clone() {
            let snapshot = self.env_snapshot(&[]);
            self.spawn_job("Scanning", snapshot, move || {
                crate::scan_archive(&p)
                    .map(|()| JobOutcome::Status("Scan clean".into()))
                    .map_err(|e| format!("Scan: {e}"))
            });
        }
    }

    fn apply_profile(&mut self, name: &str) {
        if self.busy() {
            return;
        }
        // profile_use also sets env vars in the crate; run it under the
        // env lock and restore, since operations use explicit snapshots.
        let result = with_env(&EnvSnapshot::new(), || crate::profile_use(name));
        match result {
            Ok(s) => {
                self.level = s.level;
                self.method = s.method.clone();
                self.solid = s.solid;
                self.overwrite_mode = s.overwrite_mode.clone();
                self.scan_cmd = s.scan_cmd.clone();
                self.profile = name.to_string();
                self.status = format!("Profile {name:?} active");
            }
            Err(e) => self.status = format!("Profile failed: {e}"),
        }
    }

    fn estimate_text(&self, files: &[PathBuf]) -> String {
        let inputs = match inputs_to_strings(files) {
            Ok(v) => v,
            Err(e) => return format!("estimate failed: {e}"),
        };
        let snapshot = self.env_snapshot(&[]);
        match with_env(&snapshot, || crate::estimate_size(&inputs)) {
            Ok(est) => format!(
                "{} files, {} raw, estimated ZIP {}",
                est.files,
                human_size(est.raw),
                human_size(est.estimated)
            ),
            Err(e) => format!("estimate failed: {e}"),
        }
    }

    fn create_from(&mut self, files: Vec<PathBuf>) {
        if files.is_empty() || self.busy() {
            return;
        }
        if let Some(out) = rfd::FileDialog::new()
            .add_filter("Archive", &["zip", "7z", "tar", "gz", "zst"])
            .save_file()
        {
            let inputs = match inputs_to_strings(&files) {
                Ok(v) => v,
                Err(e) => {
                    self.status = e;
                    return;
                }
            };
            // Save dialog already confirmed any overwrite.
            let snapshot = self.env_snapshot(&[("RUSTAR_FORCE", Some("1".into()))]);
            self.spawn_job("Creating archive", snapshot, move || {
                crate::create_archive(&out, &inputs)
                    .map(|()| {
                        JobOutcome::Open(
                            out.clone(),
                            format!("Created {}", out.display()),
                        )
                    })
                    .map_err(|e| format!("Create failed: {e}"))
            });
        }
    }

    fn visible_rows(&self) -> Vec<EntryInfo> {
        if !self.search.is_empty() {
            let needle = self.search.to_lowercase();
            let mut rows: Vec<EntryInfo> = self
                .entries
                .iter()
                .filter(|e| e.name.to_lowercase().contains(&needle))
                .cloned()
                .collect();
            // Collapse exact duplicates: selection is name-based.
            let mut seen: HashSet<(String, bool)> = HashSet::new();
            rows.retain(|r| seen.insert((r.name.clone(), r.is_dir)));
            rows.sort_by(|a, b| {
                b.is_dir.cmp(&a.is_dir)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            return rows;
        }
        // One pass folder totals (was O(n^2) rescanning per folder).
        let mut folder_totals: HashMap<String, (u64, u64, bool)> = HashMap::new();
        for x in &self.entries {
            if x.is_dir { continue; }
            if let Some(rest) = x.name.strip_prefix(self.current_dir.as_str()) {
                if let Some((dir, _)) = rest.split_once('/') {
                    let full = format!("{}{dir}/", self.current_dir);
                    let e = folder_totals.entry(full).or_insert((0, 0, false));
                    e.0 += x.size;
                    if let Some(pk) = x.packed { e.1 += pk; e.2 = true; }
                }
            }
        }
        let mut rows: Vec<EntryInfo> = Vec::new();
        let mut seen_dirs: HashSet<String> = HashSet::new();
        for e in &self.entries {
            let name = e.name.trim_end_matches('/');
            let Some(rest) = name.strip_prefix(self.current_dir.as_str()) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            match rest.split_once('/') {
                Some((dir, _)) => {
                    let full = format!("{}{dir}/", self.current_dir);
                    if seen_dirs.insert(full.clone()) {
                        let (size, packed, any_packed) = folder_totals.get(&full).copied().unwrap_or((0, 0, false));
                        let mut row = EntryInfo::basic(full, size, true);
                        if any_packed {
                            row.packed = Some(packed);
                        }
                        rows.push(row);
                    }
                }
                None => rows.push(e.clone()),
            }
        }
        // Collapse exact duplicates (incl. explicit dir vs synthesized).
        let mut seen: HashSet<(String, bool)> = HashSet::new();
        rows.retain(|r| seen.insert((r.name.clone(), r.is_dir)));
        if self.sort_by_size {
            rows.sort_by(|a, b| {
                b.is_dir.cmp(&a.is_dir).then_with(|| b.size.cmp(&a.size))
            });
        } else {
            rows.sort_by(|a, b| {
                b.is_dir.cmp(&a.is_dir)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
        }
        rows
    }

    fn selected_totals(&self) -> (usize, u64) {
        // Dedupe by entry: selecting a folder AND a file inside it
        // must not double-count the file.
        let mut counted: HashSet<&str> = HashSet::new();
        let mut total = 0u64;
        for e in &self.entries {
            if e.is_dir { continue; }
            let hit = self.selected.iter().any(|name| {
                if name.ends_with('/') {
                    e.name.starts_with(name.as_str())
                } else if self
                    .entries
                    .iter()
                    .any(|x| x.is_dir && x.name.trim_end_matches('/') == name)
                {
                    // Folder selected without trailing slash: require a
                    // path boundary so "a" does not match "abc/...".
                    e.name.starts_with(&format!("{name}/"))
                } else {
                    &e.name == name
                }
            });
            if hit && counted.insert(e.name.as_str()) {
                total += e.size;
            }
        }
        (counted.len(), total)
    }

    fn go_up(&mut self) {
        let trimmed = self.current_dir.trim_end_matches('/');
        self.current_dir = match trimmed.rfind('/') {
            Some(i) => trimmed[..=i].to_string(),
            None => String::new(),
        };
        self.selected.clear();
    }
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn type_of(row: &EntryInfo) -> String {
    if row.is_dir {
        return "File folder".into();
    }
    let name = row.name.trim_end_matches('/');
    match name.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() && ext.len() <= 10 => {
            format!("{} File", ext.to_uppercase())
        }
        _ => "File".into(),
    }
}

// ---- drawn vector icons (egui painter, no emoji / unicode symbols) ----

#[derive(Clone, Copy, PartialEq)]
enum Icon {
    Add,
    Extract,
    Test,
    View,
    Delete,
    Find,
    Wizard,
    Info,
    Folder,
    File,
    Archive,
    Up,
}

fn draw_box(p: &egui::Painter, r: egui::Rect, fill: egui::Color32, line: egui::Color32) {
    // archive box: body + lid band + clasp, like a compressed archive crate
    let body = egui::Rect::from_min_max(
        egui::pos2(r.min.x + 2.0, r.min.y + r.height() * 0.30),
        egui::pos2(r.max.x - 2.0, r.max.y - 1.0),
    );
    p.rect_filled(body, 1.0, fill);
    p.rect_stroke(body, 1.0, egui::Stroke::new(1.2, line));
    let lid = egui::Rect::from_min_max(
        egui::pos2(r.min.x, r.min.y + r.height() * 0.14),
        egui::pos2(r.max.x, r.min.y + r.height() * 0.34),
    );
    p.rect_filled(lid, 1.0, fill);
    p.rect_stroke(lid, 1.0, egui::Stroke::new(1.2, line));
    let clasp = egui::Rect::from_center_size(
        egui::pos2(r.center().x, r.min.y + r.height() * 0.40),
        egui::vec2(r.width() * 0.22, r.height() * 0.16),
    );
    p.rect_filled(clasp, 0.5, line);
}

fn draw_icon(p: &egui::Painter, icon: Icon, r: egui::Rect, enabled: bool) {
    let a = if enabled { 255 } else { 110 };
    let gold = egui::Color32::from_rgba_unmultiplied(0xE8, 0xB0, 0x4B, a);
    let gold_line = egui::Color32::from_rgba_unmultiplied(0x9A, 0x72, 0x1E, a);
    let blue = egui::Color32::from_rgba_unmultiplied(0x2E, 0x7C, 0xD6, a);
    let green = egui::Color32::from_rgba_unmultiplied(0x3D, 0xA3, 0x4C, a);
    let red = egui::Color32::from_rgba_unmultiplied(0xC8, 0x39, 0x2B, a);
    let gray = egui::Color32::from_rgba_unmultiplied(0x55, 0x55, 0x55, a);
    let white = egui::Color32::from_rgba_unmultiplied(0xFF, 0xFF, 0xFF, a);
    let c = r.center();
    match icon {
        Icon::Add => {
            draw_box(p, r.shrink(2.0), gold, gold_line);
            let s = egui::Stroke::new(2.6, green);
            let q = egui::pos2(r.max.x - 5.0, r.max.y - 5.0);
            p.line_segment([egui::pos2(q.x - 4.0, q.y), egui::pos2(q.x + 4.0, q.y)], s);
            p.line_segment([egui::pos2(q.x, q.y - 4.0), egui::pos2(q.x, q.y + 4.0)], s);
        }
        Icon::Extract => {
            draw_box(p, r.shrink(2.0), gold, gold_line);
            // arrow coming out of the box, pointing down-right
            let s = egui::Stroke::new(2.4, blue);
            let tip = egui::pos2(r.max.x - 3.0, r.max.y - 3.0);
            p.line_segment([egui::pos2(c.x, c.y), tip], s);
            p.line_segment([tip, egui::pos2(tip.x - 6.0, tip.y)], s);
            p.line_segment([tip, egui::pos2(tip.x, tip.y - 6.0)], s);
        }
        Icon::Test => {
            draw_box(p, r.shrink(3.0), gold, gold_line);
            let s = egui::Stroke::new(2.6, green);
            p.line_segment(
                [egui::pos2(c.x - 6.0, c.y + 3.0), egui::pos2(c.x - 1.5, c.y + 7.0)],
                s,
            );
            p.line_segment(
                [egui::pos2(c.x - 1.5, c.y + 7.0), egui::pos2(c.x + 7.0, c.y - 4.0)],
                s,
            );
        }
        Icon::View => {
            // document with folded corner + eye dot
            let doc = egui::Rect::from_min_max(
                egui::pos2(r.min.x + 5.0, r.min.y + 2.0),
                egui::pos2(r.max.x - 5.0, r.max.y - 2.0),
            );
            p.rect_filled(doc, 1.0, white);
            p.rect_stroke(doc, 1.0, egui::Stroke::new(1.2, gray));
            p.line_segment(
                [
                    egui::pos2(doc.max.x - 6.0, doc.min.y),
                    egui::pos2(doc.max.x, doc.min.y + 6.0),
                ],
                egui::Stroke::new(1.2, gray),
            );
            for i in 0..3 {
                let y = doc.min.y + 10.0 + i as f32 * 4.5;
                p.line_segment(
                    [egui::pos2(doc.min.x + 3.0, y), egui::pos2(doc.max.x - 3.0, y)],
                    egui::Stroke::new(1.4, blue),
                );
            }
        }
        Icon::Delete => {
            // trash can
            let s = egui::Stroke::new(1.6, gray);
            let body = egui::Rect::from_min_max(
                egui::pos2(r.min.x + 6.0, r.min.y + 8.0),
                egui::pos2(r.max.x - 6.0, r.max.y - 2.0),
            );
            p.rect_stroke(body, 1.0, s);
            p.line_segment(
                [egui::pos2(r.min.x + 4.0, r.min.y + 8.0), egui::pos2(r.max.x - 4.0, r.min.y + 8.0)],
                egui::Stroke::new(2.0, gray),
            );
            p.line_segment(
                [egui::pos2(c.x - 3.0, r.min.y + 8.0), egui::pos2(c.x - 3.0, r.min.y + 4.0)],
                s,
            );
            p.line_segment(
                [egui::pos2(c.x + 3.0, r.min.y + 8.0), egui::pos2(c.x + 3.0, r.min.y + 4.0)],
                s,
            );
            let xs = egui::Stroke::new(2.2, red);
            p.line_segment([egui::pos2(c.x - 3.5, c.y + 1.0), egui::pos2(c.x + 3.5, c.y + 8.0)], xs);
            p.line_segment([egui::pos2(c.x + 3.5, c.y + 1.0), egui::pos2(c.x - 3.5, c.y + 8.0)], xs);
        }
        Icon::Find => {
            let center = egui::pos2(c.x - 2.5, c.y - 2.5);
            p.circle_stroke(center, 7.5, egui::Stroke::new(2.4, blue));
            p.line_segment(
                [egui::pos2(c.x + 2.5, c.y + 2.5), egui::pos2(r.max.x - 3.0, r.max.y - 3.0)],
                egui::Stroke::new(3.0, gray),
            );
        }
        Icon::Wizard => {
            // wand with star sparkles
            p.line_segment(
                [egui::pos2(r.min.x + 4.0, r.max.y - 4.0), egui::pos2(c.x + 2.0, c.y - 2.0)],
                egui::Stroke::new(2.6, egui::Color32::from_rgba_unmultiplied(0x6B, 0x4A, 0x2A, a)),
            );
            let star = egui::pos2(r.max.x - 7.0, r.min.y + 7.0);
            let s = egui::Stroke::new(2.0, gold_line);
            p.line_segment([egui::pos2(star.x - 5.0, star.y), egui::pos2(star.x + 5.0, star.y)], s);
            p.line_segment([egui::pos2(star.x, star.y - 5.0), egui::pos2(star.x, star.y + 5.0)], s);
            p.line_segment(
                [egui::pos2(star.x - 3.5, star.y - 3.5), egui::pos2(star.x + 3.5, star.y + 3.5)],
                s,
            );
            p.line_segment(
                [egui::pos2(star.x + 3.5, star.y - 3.5), egui::pos2(star.x - 3.5, star.y + 3.5)],
                s,
            );
            p.circle_filled(egui::pos2(r.min.x + 7.0, r.min.y + 6.0), 1.8, blue);
            p.circle_filled(egui::pos2(r.max.x - 4.0, c.y + 4.0), 1.8, green);
        }
        Icon::Info => {
            p.circle_filled(c, 10.0, blue);
            p.circle_filled(egui::pos2(c.x, c.y - 5.0), 1.9, white);
            p.line_segment(
                [egui::pos2(c.x, c.y - 1.0), egui::pos2(c.x, c.y + 6.0)],
                egui::Stroke::new(3.0, white),
            );
        }
        Icon::Folder => {
            let tab = egui::Rect::from_min_max(
                egui::pos2(r.min.x + 1.0, r.min.y + 3.0),
                egui::pos2(r.min.x + r.width() * 0.45, r.min.y + 7.0),
            );
            p.rect_filled(tab, 1.0, gold);
            let body = egui::Rect::from_min_max(
                egui::pos2(r.min.x + 1.0, r.min.y + 6.0),
                egui::pos2(r.max.x - 1.0, r.max.y - 2.0),
            );
            p.rect_filled(body, 1.5, egui::Color32::from_rgba_unmultiplied(0xF7, 0xC8, 0x5C, a));
            p.rect_stroke(body, 1.5, egui::Stroke::new(1.0, gold_line));
        }
        Icon::Archive => {
            draw_box(p, r.shrink(1.0), gold, gold_line);
        }
        Icon::File => {
            let doc = egui::Rect::from_min_max(
                egui::pos2(r.min.x + 3.0, r.min.y + 1.0),
                egui::pos2(r.max.x - 3.0, r.max.y - 1.0),
            );
            p.rect_filled(doc, 1.0, white);
            p.rect_stroke(doc, 1.0, egui::Stroke::new(1.0, gray));
            p.line_segment(
                [
                    egui::pos2(doc.max.x - 4.0, doc.min.y),
                    egui::pos2(doc.max.x, doc.min.y + 4.0),
                ],
                egui::Stroke::new(1.0, gray),
            );
        }
        Icon::Up => {
            // folder with up arrow
            draw_icon(p, Icon::Folder, r, enabled);
            let s = egui::Stroke::new(2.0, green);
            let tip = egui::pos2(c.x, r.min.y + 2.0);
            p.line_segment([egui::pos2(c.x, r.max.y - 4.0), tip], s);
            p.line_segment([tip, egui::pos2(tip.x - 4.0, tip.y + 4.0)], s);
            p.line_segment([tip, egui::pos2(tip.x + 4.0, tip.y + 4.0)], s);
        }
    }
}

impl App {
    fn texture(&mut self, ctx: &egui::Context, id: u32) -> Option<egui::TextureHandle> {
        if let Some(t) = self.textures.get(&id) {
            return Some(t.clone());
        }
        let bytes: &[u8] = match id {
            1 => ABOUT_BANNER,
            2 => APP_ICON_PNG,
            _ => toolbar_png(id),
        };
        let img = decode_png(bytes)?;
        let t = ctx.load_texture(format!("winrar-png-{id}"), img, egui::TextureOptions::LINEAR);
        self.textures.insert(id, t.clone());
        Some(t)
    }
}

/// WinRAR toolbar button: original 48x36 PNG artwork, label under it
/// (string table 180-199), tooltip from strings 140-161, hot highlight
/// #E5F3FF with #99D1FF border, disabled artwork grayed via tint.
fn toolbar_button(
    ui: &mut egui::Ui,
    tex: Option<egui::TextureHandle>,
    label: &str,
    enabled: bool,
    hover: &str,
) -> bool {
    let size = egui::vec2(64.0, 58.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    let painter = ui.painter();
    if enabled && resp.hovered() {
        painter.rect_filled(rect, 0.0, HOVER_BG);
        painter.rect_stroke(rect, 0.0, egui::Stroke::new(1.0, egui::Color32::from_rgb(0x99, 0xD1, 0xFF)));
    }
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(rect.center().x, rect.min.y + 20.0),
        egui::vec2(48.0, 36.0),
    );
    if let Some(t) = tex {
        let tint = if enabled {
            egui::Color32::WHITE
        } else {
            egui::Color32::from_rgba_unmultiplied(0xC8, 0xC8, 0xC8, 0x90)
        };
        painter.image(
            t.id(),
            icon_rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            tint,
        );
    }
    let color = if enabled { TEXT } else { egui::Color32::from_rgb(0x6D, 0x6D, 0x6D) };
    painter.text(
        egui::pos2(rect.center().x, rect.max.y - 8.0),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(12.0),
        color,
    );
    let resp = resp.on_hover_text(hover);
    enabled && resp.clicked()
}

fn apply_light_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = CHROME;
    visuals.window_fill = CHROME;
    visuals.extreme_bg_color = egui::Color32::WHITE;
    visuals.faint_bg_color = ROW_ALT;
    visuals.override_text_color = Some(TEXT);
    visuals.selection.bg_fill = SELECT_BG;
    visuals.selection.stroke = egui::Stroke::new(1.0, egui::Color32::WHITE);
    visuals.widgets.noninteractive.bg_fill = CHROME;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, CHROME_LINE);
    visuals.widgets.inactive.bg_fill = egui::Color32::WHITE;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, CHROME_LINE);
    visuals.widgets.hovered.bg_fill = HOVER_BG;
    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(0xCC, 0xE4, 0xF7);
    visuals.window_stroke = egui::Stroke::new(1.0, CHROME_LINE);
    visuals.window_rounding = egui::Rounding::ZERO;
    visuals.menu_rounding = egui::Rounding::ZERO;
    ctx.set_visuals(visuals);
    let mut style = (*ctx.style()).clone();
    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::new(12.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::new(12.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        egui::FontId::new(12.0, egui::FontFamily::Proportional),
    );
    style.spacing.item_spacing = egui::vec2(4.0, 3.0);
    style.spacing.button_padding = egui::vec2(8.0, 3.0);
    ctx.set_style(style);
}

impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Quitting inside the 800 ms debounce window must not lose the
        // last settings change.
        self.flush_settings();
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        apply_light_theme(ctx);
        self.poll_job(ctx);

        // window title like WinRAR: "<archive> - RustRAR"
        let title = match &self.archive {
            Some(p) => format!(
                "{} - WinRAR",
                p.file_name().unwrap_or_default().to_string_lossy()
            ),
            None => "WinRAR".to_string(),
        };
        if title != self.title_set {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.title_set = title;
        }

        let (ctrl_o, ctrl_e, ctrl_a) = ctx.input(|i| {
            (
                i.modifiers.command && i.key_pressed(egui::Key::O),
                i.modifiers.command && i.key_pressed(egui::Key::E),
                i.modifiers.command && i.key_pressed(egui::Key::A),
            )
        });
        if ctrl_o {
            self.open_dialog();
        }
        if ctrl_e {
            self.extract_here();
        }
        if ctrl_a {
            for row in self.visible_rows() {
                self.selected.insert(row.name);
            }
        }

        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect()
        });
        if !dropped.is_empty() && !self.busy() {
            let is_archive =
                dropped.len() == 1 && crate::list_entry_infos(&dropped[0]).is_ok();
            if is_archive {
                self.open(dropped[0].clone());
            } else {
                self.create_from(dropped);
            }
        }
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let has_archive = self.archive.is_some();
        let has_selection = !self.selected.is_empty();

        // ---------- menu bar: MAIN_MENU resource, exact captions/order ----------
        egui::TopBottomPanel::top("menubar")
            .frame(egui::Frame::none().fill(CHROME).inner_margin(egui::Margin::symmetric(2.0, 1.0)))
            .show(ctx, |ui| {
                egui::menu::bar(ui, |ui| {
                    ui.menu_button("File", |ui| {
                        if ui.button("Open archive\tCtrl+O").clicked() { ui.close_menu(); self.open_dialog(); }
                        if ui.add_enabled(has_archive, egui::Button::new("Save archive copy as...")).clicked() {
                            ui.close_menu();
                            if let (Some(p), Some(out)) = (self.archive.clone(), rfd::FileDialog::new().save_file()) {
                                if same_file(&out, &p) {
                                    self.status = "Copy destination is the archive itself".into();
                                } else {
                                    let snapshot = self.env_snapshot(&[]);
                                    self.spawn_job("Saving copy", snapshot, move || {
                                        std::fs::copy(&p, &out)
                                            .map(|_| JobOutcome::Status(format!("Saved {}", out.display())))
                                            .map_err(|e| format!("Save failed: {e}"))
                                    });
                                }
                            }
                        }
                        ui.menu_button("Change drive\tCtrl+D", |ui| { ui.label("(drive list)"); });
                        if ui.button("Set default password\tCtrl+P").clicked() { ui.close_menu(); self.show_settings = true; }
                        ui.separator();
                        if ui.add_enabled(has_selection, egui::Button::new("Copy files to clipboard\tCtrl+C")).clicked() { ui.close_menu(); self.status = "Copy files to clipboard".into(); }
                        if ui.button("Paste files from clipboard\tCtrl+V").clicked() { ui.close_menu(); self.status = "Paste files from clipboard".into(); }
                        if ui.add_enabled(has_selection, egui::Button::new("Copy full names to clipboard")).clicked() {
                            ui.close_menu();
                            let names: Vec<String> = self.selected.iter().cloned().collect();
                            ctx.copy_text(names.join("\n"));
                        }
                        ui.separator();
                        if ui.button("Select all\tCtrl+A").clicked() {
                            ui.close_menu();
                            for row in self.visible_rows() { self.selected.insert(row.name); }
                        }
                        if ui.button("Select group\tNumpad +").clicked() { ui.close_menu(); self.show_find = true; }
                        if ui.button("Deselect group\tNumpad -").clicked() { ui.close_menu(); self.selected.clear(); }
                        if ui.button("Invert selection\tNumpad *").clicked() {
                            ui.close_menu();
                            let rows = self.visible_rows();
                            let old = std::mem::take(&mut self.selected);
                            for row in rows { if !old.contains(&row.name) { self.selected.insert(row.name); } }
                        }
                        ui.separator();
                        if ui.button("Exit").clicked() { ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
                    });
                    ui.menu_button("Commands", |ui| {
                        if ui.button("Add files to archive\tAlt+A").clicked() { ui.close_menu(); self.add_files(); }
                        if ui.add_enabled(has_archive, egui::Button::new("Extract to a specified folder\tAlt+E")).clicked() { ui.close_menu(); self.open_extract_dialog(); }
                        if ui.add_enabled(has_archive, egui::Button::new("Test archived files\tAlt+T")).clicked() { ui.close_menu(); self.test_archive(); }
                        ui.separator();
                        if ui.add_enabled(has_selection, egui::Button::new("View file\tAlt+V")).clicked() { ui.close_menu(); self.view_selected(); }
                        if ui.add_enabled(has_selection, egui::Button::new("Delete files\tDel")).clicked() { ui.close_menu(); self.delete_selected(); }
                        if ui.add_enabled(has_selection, egui::Button::new("Rename file\tF2")).clicked() { ui.close_menu(); self.status = "Rename file".into(); }
                        if ui.add_enabled(has_selection, egui::Button::new("Print file\tCtrl+I")).clicked() { ui.close_menu(); self.status = "Print file".into(); }
                        ui.separator();
                        if ui.add_enabled(has_archive, egui::Button::new("Extract without confirmation\tAlt+W")).clicked() { ui.close_menu(); self.extract_here(); }
                        if ui.add_enabled(has_archive, egui::Button::new("Add archive comment\tAlt+M")).clicked() { ui.close_menu(); self.status = "Add archive comment".into(); }
                        if ui.add_enabled(has_archive, egui::Button::new("Protect archive from damage\tAlt+P")).clicked() {
                            ui.close_menu();
                            if let Some(p) = self.archive.clone() {
                                let snapshot = self.env_snapshot(&[]);
                                self.spawn_job("Protecting", snapshot, move || {
                                    crate::protect(&p, 5)
                                        .map(|()| JobOutcome::Refresh(p.clone(), "Recovery record added".into()))
                                        .map_err(|e| format!("Protect failed: {e}"))
                                });
                            }
                        }
                        if ui.add_enabled(has_archive, egui::Button::new("Lock archive\tAlt+L")).clicked() {
                            ui.close_menu();
                            if let Some(p) = self.archive.clone() {
                                let snapshot = self.env_snapshot(&[]);
                                self.spawn_job("Locking", snapshot, move || {
                                    crate::lock_archive(&p, true)
                                        .map(|()| JobOutcome::Refresh(p.clone(), "Archive locked".into()))
                                        .map_err(|e| format!("Lock failed: {e}"))
                                });
                            }
                        }
                    });
                    ui.menu_button("Tools", |ui| {
                        if ui.button("Wizard").clicked() { ui.close_menu(); self.open_wizard(); }
                        ui.separator();
                        if ui.add_enabled(has_archive, egui::Button::new("Scan archive for viruses\tAlt+D")).clicked() { ui.close_menu(); self.scan(); }
                        if ui.button("Convert archives\tAlt+Q").clicked() { ui.close_menu(); self.convert_dialog(); }
                        if ui.button("Repair archive\tAlt+R").clicked() { ui.close_menu(); self.repair_dialog(); }
                        if ui.add_enabled(has_archive, egui::Button::new("Convert archive to SFX\tAlt+X")).clicked() {
                            ui.close_menu();
                            if let Some(p) = self.archive.clone() {
                                self.status = format!("Convert archive to SFX: {}", p.display());
                            }
                        }
                        ui.separator();
                        if ui.button("Find files\tF3").clicked() { ui.close_menu(); self.show_find = true; }
                        if ui.add_enabled(has_archive, egui::Button::new("Show information\tAlt+I")).clicked() { ui.close_menu(); self.show_info(); }
                        if ui.add_enabled(has_archive, egui::Button::new("Generate report\tAlt+G")).clicked() { ui.close_menu(); self.show_info(); }
                        if ui.button("Benchmark\tAlt+B").clicked() { ui.close_menu(); self.status = "Benchmark: use CLI command b".into(); }
                    });
                    ui.menu_button("Favorites", |ui| {
                        if ui.add_enabled(has_archive, egui::Button::new("Add to favorites...\tCtrl+F")).clicked() { ui.close_menu(); self.status = "Add to favorites".into(); }
                        if ui.button("Organize favorites...").clicked() { ui.close_menu(); self.status = "Organize favorites".into(); }
                    });
                    ui.menu_button("Options", |ui| {
                        if ui.button("Settings...\tCtrl+S").clicked() { ui.close_menu(); self.show_settings = true; }
                        ui.menu_button("Import and export", |ui| {
                            if ui.button("Import settings from file").clicked() { ui.close_menu(); self.status = "Import settings from file".into(); }
                            if ui.button("Export settings to file").clicked() { ui.close_menu(); self.status = "Export settings to file".into(); }
                            ui.separator();
                            if ui.button("Create WinRAR.ini file").clicked() { ui.close_menu(); self.status = "Create WinRAR.ini file".into(); }
                        });
                        if ui.button("Clear history...").clicked() { ui.close_menu(); self.status = "Clear history".into(); }
                        ui.separator();
                        ui.menu_button("File list", |ui| {
                            if ui.button("Flat folders view\tCtrl+H").clicked() { ui.close_menu(); self.search = String::new(); self.current_dir.clear(); }
                            ui.separator();
                            if ui.button("List view").clicked() { ui.close_menu(); }
                            if ui.button("Details").clicked() { ui.close_menu(); }
                        });
                        ui.menu_button("Folder tree", |ui| {
                            if ui.button("Show disk folders\tCtrl+T").clicked() { ui.close_menu(); }
                            if ui.button("Show archive folders\tCtrl+T").clicked() { ui.close_menu(); }
                        });
                        ui.menu_button("Themes", |ui| {
                            if ui.button("Organize themes...").clicked() { ui.close_menu(); }
                            if ui.button("Get more themes...").clicked() { ui.close_menu(); }
                            ui.separator();
                            if ui.button("Default theme").clicked() { ui.close_menu(); }
                        });
                        ui.menu_button("Name encoding\tCtrl+E", |ui| { ui.label("Autodetect"); });
                        ui.separator();
                        if ui.button("View log...\tCtrl+L").clicked() { ui.close_menu(); self.status = "View log".into(); }
                        if ui.button("Clear log").clicked() { ui.close_menu(); self.status = "Ready".into(); }
                    });
                    ui.menu_button("Help", |ui| {
                        if ui.button("Help topics").clicked() { ui.close_menu(); self.status = "Help topics".into(); }
                        ui.separator();
                        if ui.button("WinRAR home page").clicked() { ui.close_menu(); self.status = "WinRAR home page".into(); }
                        ui.separator();
                        if ui.button("About WinRAR...").clicked() { ui.close_menu(); self.show_about = true; }
                    });
                });
            });

        // ---------- toolbar: original PNG artwork, WinRAR default buttons ----------
        let tex_add = self.texture(ctx, 100);
        let tex_extract = self.texture(ctx, 107);
        let tex_test = self.texture(ctx, 116);
        let tex_view = self.texture(ctx, 114);
        let tex_delete = self.texture(ctx, 104);
        let tex_find = self.texture(ctx, 108);
        let tex_wizard = self.texture(ctx, 119);
        let tex_info = self.texture(ctx, 109);
        egui::TopBottomPanel::top("toolbar")
            .frame(egui::Frame::none().fill(CHROME).inner_margin(egui::Margin::symmetric(2.0, 2.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    if toolbar_button(ui, tex_add, "Add", true, "Add files to archive") { self.add_files(); }
                    if toolbar_button(ui, tex_extract, "Extract To", has_archive, "Extract files") { self.open_extract_dialog(); }
                    if toolbar_button(ui, tex_test, "Test", has_archive, "Test archived files") { self.test_archive(); }
                    if toolbar_button(ui, tex_view, "View", has_selection, "View file") { self.view_selected(); }
                    if toolbar_button(ui, tex_delete, "Delete", has_selection, "Delete files") { self.delete_selected(); }
                    if toolbar_button(ui, tex_find, "Find", has_archive, "Find files and archives") { self.show_find = true; }
                    if toolbar_button(ui, tex_wizard, "Wizard", true, "Wizard interface for novice users") { self.open_wizard(); }
                    if toolbar_button(ui, tex_info, "Info", has_archive, "Show information") { self.show_info(); }
                });
            });

        // ---------- address bar ----------
        egui::TopBottomPanel::top("addressbar")
            .frame(egui::Frame::none().fill(CHROME).inner_margin(egui::Margin::symmetric(6.0, 4.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let up_enabled = !self.current_dir.is_empty();
                    let (rect, resp) =
                        ui.allocate_exact_size(egui::vec2(28.0, 24.0), egui::Sense::click());
                    if up_enabled && resp.hovered() {
                        ui.painter().rect_filled(rect, 3.0, HOVER_BG);
                    }
                    draw_icon(ui.painter(), Icon::Up, rect.shrink(3.0), up_enabled);
                    if up_enabled && resp.on_hover_text("Up one level").clicked() {
                        self.go_up();
                    }
                    let shown = match &self.archive {
                        Some(p) => {
                            if self.current_dir.is_empty() {
                                p.display().to_string()
                            } else {
                                format!("{}\\{}", p.display(), self.current_dir.trim_end_matches('/').replace('/', "\\"))
                            }
                        }
                        None => self.address.clone(),
                    };
                    let mut edit_text = shown;
                    let resp = ui.add_sized(
                        [ui.available_width(), 24.0],
                        egui::TextEdit::singleline(&mut edit_text)
                            .hint_text("Archive path"),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        let p = PathBuf::from(edit_text.trim());
                        if p.is_file() && !self.busy() {
                            self.open(p);
                        }
                    }
                });
            });

        // ---------- status bar ----------
        let rows = self.visible_rows();
        let (sel_count, sel_total) = self.selected_totals();
        egui::TopBottomPanel::bottom("statusbar")
            .frame(egui::Frame::none().fill(CHROME).inner_margin(egui::Margin::symmetric(8.0, 4.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    // String table 280-288: "Selected" / "%s bytes in %d files" / "Total"
                    if sel_count > 0 {
                        ui.label(format!(
                            "Selected: {} bytes in {} {}",
                            format_number(sel_total),
                            sel_count,
                            if sel_count == 1 { "file" } else { "files" }
                        ));
                    } else if self.archive.is_some() {
                        let total: u64 = self.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
                        let n = self.entries.iter().filter(|e| !e.is_dir).count();
                        ui.label(format!(
                            "Total: {} bytes in {} {}",
                            format_number(total),
                            n,
                            if n == 1 { "file" } else { "files" }
                        ));
                    } else {
                        ui.label(&self.status);
                    }
                    let job_info = self.job.as_ref().map(|j| {
                        (
                            j.label.clone(),
                            j.started.elapsed().as_secs_f32(),
                            j.cancel_requested,
                        )
                    });
                    if let Some((label, secs, cancelling)) = job_info {
                        ui.spinner();
                        ui.label(format!("{label} ({secs:.0}s)"));
                        // Honest cancel: crate operations cannot be
                        // interrupted mid-flight, so the job slot stays
                        // held (no concurrent operation can race it) and
                        // only the result is discarded on completion.
                        if ui
                            .add_enabled(!cancelling, egui::Button::new("Cancel"))
                            .clicked()
                        {
                            if let Some(job) = &mut self.job {
                                job.cancel_requested = true;
                            }
                            self.status =
                                "Cancelling: waiting for the operation to finish safely"
                                    .into();
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(p) = &self.archive {
                            let total: u64 =
                                self.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
                            let file_size =
                                std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                            ui.label(format!(
                                "{} / {}",
                                format_number(file_size),
                                format_number(total)
                            ));
                        } else {
                            ui.label("No archive open");
                        }
                    });
                });
            });

        // ---------- file list ----------
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(egui::Color32::WHITE))
            .show(ctx, |ui| {
                if hovering {
                    ui.colored_label(
                        SELECT_BG,
                        "Drop to open archive, or create a new one from these files",
                    );
                }
                let total_w = ui.available_width();
                let (w_size, w_packed, w_type, w_mod, w_crc) =
                    (92.0, 92.0, 110.0, 132.0, 84.0);
                let w_name = (total_w - w_size - w_packed - w_type - w_mod - w_crc - 12.0).max(160.0);

                // column header, WinRAR style
                let (hdr, _) =
                    ui.allocate_exact_size(egui::vec2(total_w, 22.0), egui::Sense::hover());
                ui.painter().rect_filled(hdr, 0.0, egui::Color32::from_rgb(0xF5, 0xF6, 0xF7));
                ui.painter().line_segment(
                    [egui::pos2(hdr.min.x, hdr.max.y), egui::pos2(hdr.max.x, hdr.max.y)],
                    egui::Stroke::new(1.0, CHROME_LINE),
                );
                let cols: [(&str, f32, bool); 6] = [
                    ("Name", w_name, false),
                    ("Size", w_size, true),
                    ("Packed", w_packed, true),
                    ("Type", w_type, false),
                    ("Modified", w_mod, false),
                    ("CRC32", w_crc, false),
                ];
                let mut x = hdr.min.x + 6.0;
                for (i, (label, w, right)) in cols.iter().enumerate() {
                    let cell = egui::Rect::from_min_size(egui::pos2(x, hdr.min.y), egui::vec2(*w, 22.0));
                    if i > 0 {
                        ui.painter().line_segment(
                            [egui::pos2(x - 3.0, hdr.min.y + 3.0), egui::pos2(x - 3.0, hdr.max.y - 3.0)],
                            egui::Stroke::new(1.0, CHROME_LINE),
                        );
                    }
                    let (pos, align) = if *right {
                        (egui::pos2(cell.max.x - 8.0, cell.center().y), egui::Align2::RIGHT_CENTER)
                    } else {
                        (egui::pos2(cell.min.x + 2.0, cell.center().y), egui::Align2::LEFT_CENTER)
                    };
                    ui.painter().text(
                        pos,
                        align,
                        label,
                        egui::FontId::proportional(12.0),
                        TEXT_DIM,
                    );
                    // click Name/Size header to sort
                    if i == 0 || i == 1 {
                        let resp = ui.interact(cell, ui.id().with(("hdr", i)), egui::Sense::click());
                        if resp.clicked() {
                            self.sort_by_size = i == 1;
                        }
                    }
                    x += w;
                }

                let mut navigate_to: Option<String> = None;
                if rows.is_empty() {
                    ui.add_space(24.0);
                    ui.vertical_centered(|ui| {
                        if self.archive.is_some() {
                            ui.label(
                                egui::RichText::new("No entries here").color(TEXT_DIM),
                            );
                        } else {
                            ui.label(
                                egui::RichText::new(
                                    "Open an archive, or drop files here to create one",
                                )
                                .color(TEXT_DIM),
                            );
                        }
                    });
                }
                // Virtualized: every row is reachable by scrolling, only
                // the visible slice is drawn (no 5000-row cap).
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show_rows(ui, 21.0, rows.len(), |ui, range| {
                    for idx in range {
                        let row = &rows[idx];
                        let display = if self.search.is_empty() {
                            row.name
                                .strip_prefix(self.current_dir.as_str())
                                .unwrap_or(&row.name)
                                .trim_end_matches('/')
                                .to_string()
                        } else {
                            row.name.trim_end_matches('/').to_string()
                        };
                        let is_selected = self.selected.contains(&row.name);
                        let (rect, resp) = ui.allocate_exact_size(
                            egui::vec2(total_w, 21.0),
                            egui::Sense::click(),
                        );
                        let painter = ui.painter();
                        if is_selected {
                            painter.rect_filled(rect, 0.0, SELECT_BG);
                        } else if idx % 2 == 1 {
                            painter.rect_filled(rect, 0.0, ROW_ALT);
                        } else if resp.hovered() {
                            painter.rect_filled(rect, 0.0, HOVER_BG);
                        }
                        let fg = TEXT;
let fg_dim = TEXT_DIM;
                        // icon + name
                        let icon_rect = egui::Rect::from_min_size(
                            egui::pos2(rect.min.x + 6.0, rect.min.y + 2.0),
                            egui::vec2(17.0, 17.0),
                        );
                        let icon = if row.is_dir {
                            Icon::Folder
                        } else if is_archive_name(&row.name) {
                            Icon::Archive
                        } else {
                            Icon::File
                        };
                        draw_icon(painter, icon, icon_rect, true);
                        let mut cx = rect.min.x + 6.0;
                        painter.text(
                            egui::pos2(cx + 22.0, rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            &display,
                            egui::FontId::proportional(12.0),
                            fg,
                        );
                        cx += w_name;
                        let cells: [(String, f32, bool); 5] = [
                            (if row.is_dir && row.size == 0 {
                                String::new()
                            } else {
                                format_number(row.size)
                            }, w_size, true),
                            (row.packed.map(format_number).unwrap_or_else(|| "-".into()), w_packed, true),
                            (type_of(row), w_type, false),
                            (if row.modified.is_empty() { "-".into() } else { row.modified.clone() }, w_mod, false),
                            (row.crc.map(|c| format!("{c:08X}")).unwrap_or_else(|| "-".into()), w_crc, false),
                        ];
                        for (text, w, right) in &cells {
                            let (pos, align) = if *right {
                                (egui::pos2(cx + w - 8.0, rect.center().y), egui::Align2::RIGHT_CENTER)
                            } else {
                                (egui::pos2(cx + 2.0, rect.center().y), egui::Align2::LEFT_CENTER)
                            };
                            painter.text(pos, align, text, egui::FontId::proportional(12.0), fg_dim);
                            cx += w;
                        }

                        if resp.clicked() {
                            let ctrl = ui.input(|i| i.modifiers.command);
                            if ctrl {
                                if !self.selected.remove(&row.name) {
                                    self.selected.insert(row.name.clone());
                                }
                            } else {
                                self.selected.clear();
                                self.selected.insert(row.name.clone());
                            }
                        }
                        if resp.double_clicked() {
                            if row.is_dir {
                                navigate_to =
                                    Some(format!("{}/", row.name.trim_end_matches('/')));
                            } else if let Some(p) = self.archive.clone() {
                                let name = row.name.clone();
                                let snapshot = self.env_snapshot(&[]);
                                self.spawn_job("Viewing", snapshot, move || {
                                    crate::view_entry(&p, &name, true)
                                        .map(|out| {
                                            JobOutcome::Status(format!(
                                                "Opened {}",
                                                out.display()
                                            ))
                                        })
                                        .map_err(|e| format!("View failed: {e}"))
                                });
                            }
                        }
                        resp.context_menu(|ui| {
                            if ui.button("Extract here").clicked() {
                                ui.close_menu();
                                // Context menu acts on the selection.
                                self.extract_selected_here(true);
                            }
                            if ui.button("Extract to folder...").clicked() {
                                ui.close_menu();
                                self.extract_selected_to(true);
                            }
                            if ui.button("View file").clicked() {
                                ui.close_menu();
                                self.view_selected();
                            }
                            if ui.button("Test archive").clicked() {
                                ui.close_menu();
                                self.test_archive();
                            }
                            ui.separator();
                            if ui.button("Delete files").clicked() {
                                ui.close_menu();
                                self.delete_selected();
                            }
                        });
                    }
                });
                if let Some(dir) = navigate_to {
                    self.current_dir = dir;
                    self.search.clear();
                    self.selected.clear();
                }
            });

        self.settings_window(ctx);
        self.find_window(ctx);
        self.about_window(ctx);
        self.wizard_window(ctx);
        self.add_window(ctx);
        self.extract_window(ctx);
    }
}

impl App {
    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        let mut open = true;
        egui::Window::new("Settings")
            .open(&mut open)
            .resizable(false)
            .default_width(620.0)
            .show(ctx, |ui| {
                // CONFIG* dialog tabs, template order
                ui.horizontal(|ui| {
                    for (i, tab) in ["General", "Compression", "Paths", "File list", "Viewer", "Integration", "Interface", "Security", "System"].iter().enumerate() {
                        if ui.selectable_label(self.settings_tab == i, *tab).clicked() {
                            self.settings_tab = i;
                        }
                    }
                });
                ui.separator();
                egui::Grid::new("settings_grid")
                    .num_columns(2)
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Password:");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut self.password)
                                    .password(true)
                                    .desired_width(220.0),
                            )
                            .changed()
                        {
                            self.save_settings();
                        }
                        ui.end_row();

                        ui.label("Compression level:");
                        ui.horizontal(|ui| {
                            let label = if self.level == 0 { "store" } else { "" };
                            if ui
                                .add(egui::Slider::new(&mut self.level, 0..=9).text(label))
                                .changed()
                            {
                                self.save_settings();
                            }
                        });
                        ui.end_row();

                        ui.label("Compression method:");
                        let method_label =
                            if self.method.is_empty() { "default" } else { self.method.as_str() };
                        egui::ComboBox::from_id_salt("method")
                            .selected_text(method_label)
                            .show_ui(ui, |ui| {
                                for m in ["", "store", "deflate", "bzip2", "xz", "zstd", "lzma2"] {
                                    let label = if m.is_empty() { "default" } else { m };
                                    if ui
                                        .selectable_value(&mut self.method, m.to_string(), label)
                                        .changed()
                                    {
                                        self.save_settings();
                                    }
                                }
                            });
                        ui.end_row();

                        ui.label("Solid archive (7z):");
                        if ui.checkbox(&mut self.solid, "").changed() {
                            self.save_settings();
                        }
                        ui.end_row();

                        ui.label("Existing files:");
                        egui::ComboBox::from_id_salt("overwrite_mode")
                            .selected_text(match self.overwrite_mode.as_str() {
                                "skip" => "Skip",
                                "rename" => "Auto-rename",
                                _ => "Overwrite",
                            })
                            .show_ui(ui, |ui| {
                                for (value, label) in [
                                    ("overwrite", "Overwrite"),
                                    ("skip", "Skip"),
                                    ("rename", "Auto-rename"),
                                ] {
                                    if ui
                                        .selectable_value(
                                            &mut self.overwrite_mode,
                                            value.to_string(),
                                            label,
                                        )
                                        .changed()
                                    {
                                        self.save_settings();
                                    }
                                }
                            });
                        ui.end_row();

                        ui.label("Virus scan command:");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut self.scan_cmd)
                                    .hint_text("scanner %f")
                                    .desired_width(220.0),
                            )
                            .changed()
                        {
                            self.save_settings();
                        }
                        ui.end_row();
                    });

                ui.separator();
                ui.label(egui::RichText::new("Profiles").strong());
                ui.horizontal(|ui| {
                    let profiles = crate::list_profiles();
                    let current = if self.profile.is_empty() {
                        "(none)".to_string()
                    } else {
                        self.profile.clone()
                    };
                    let mut chosen: Option<String> = None;
                    egui::ComboBox::from_id_salt("profile")
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            if profiles.is_empty() {
                                ui.label("No profiles saved");
                            }
                            for name in &profiles {
                                if ui.selectable_label(&self.profile == name, name).clicked() {
                                    chosen = Some(name.clone());
                                }
                            }
                        });
                    if let Some(name) = chosen {
                        self.apply_profile(&name);
                    }
                    if ui.button("Delete").clicked() && !self.profile.is_empty() {
                        let name = self.profile.clone();
                        self.status = match crate::profile_delete(&name) {
                            Ok(()) => {
                                self.profile.clear();
                                format!("Profile {name:?} deleted")
                            }
                            Err(e) => format!("Delete profile failed: {e}"),
                        };
                    }
                });
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.profile_name)
                            .hint_text("New profile name")
                            .desired_width(180.0),
                    );
                    if ui.button("Save profile").clicked() {
                        // profile_save reads the settings file: flush the
                        // debounce first or it saves stale settings.
                        self.save_settings();
                        self.flush_settings();
                        let name = self.profile_name.trim().to_string();
                        self.status = match crate::profile_save(&name) {
                            Ok(()) => {
                                self.profile = name.clone();
                                format!("Profile {name:?} saved")
                            }
                            Err(e) => format!("Save profile failed: {e}"),
                        };
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("OK").clicked() {
                        self.save_settings();
                        self.flush_settings();
                        self.show_settings = false;
                    }
                });
            });
        if !open {
            self.flush_settings();
            self.show_settings = false;
        }
    }

    fn find_window(&mut self, ctx: &egui::Context) {
        if !self.show_find {
            return;
        }
        let mut open = true;
        egui::Window::new("Find")
            .open(&mut open)
            .resizable(false)
            .default_width(360.0)
            .show(ctx, |ui| {
                ui.label("Find:");
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("filter entries")
                        .desired_width(320.0),
                );
                resp.request_focus();
                ui.horizontal(|ui| {
                    if ui.button("Find").clicked() {
                        self.show_find = false;
                    }
                    if ui.button("Clear").clicked() {
                        self.search.clear();
                    }
                    if ui.button("Close").clicked() {
                        self.show_find = false;
                    }
                });
                if !self.search.is_empty() {
                    ui.label(format!("{} match(es)", self.visible_rows().len()));
                }
            });
        if !open {
            self.show_find = false;
        }
    }

    fn about_window(&mut self, ctx: &egui::Context) {
        if !self.show_about {
            return;
        }
        let mut open = true;
        let banner = self.texture(ctx, 1);
        let icon = self.texture(ctx, 2);
        egui::Window::new("About WinRAR")
            .open(&mut open)
            .resizable(false)
            .default_width(560.0)
            .show(ctx, |ui| {
                if let Some(t) = banner {
                    ui.image(egui::load::SizedTexture::new(t.id(), egui::vec2(256.0, 64.0)));
                }
                ui.horizontal(|ui| {
                    if let Some(t) = icon {
                        ui.image(egui::load::SizedTexture::new(t.id(), egui::vec2(64.0, 64.0)));
                    }
                    ui.vertical(|ui| {
                        ui.label("WinRAR");
                        ui.label(format!("Version {}", crate::VERSION));
                        ui.label("Copyright \u{00a9} 1993-2026");
                        ui.label("Alexander Roshal");
                        ui.label("Published by win.rar GmbH");
                    });
                    ui.vertical(|ui| {
                        if ui.button("OK").clicked() {
                            self.show_about = false;
                        }
                        if ui.button("License").clicked() {
                            self.status = "License".into();
                        }
                        if ui.button("Acknowledgments").clicked() {
                            self.status = "Acknowledgments".into();
                        }
                        if ui.button("Home page").clicked() {
                            self.status = "WinRAR home page".into();
                        }
                    });
                });
            });
        if !open {
            self.show_about = false;
        }
    }


    /// GETARC dialog template (288x200 dialog units): "Archive name and
    /// parameters", General tab controls in template order/positions.
    fn add_window(&mut self, ctx: &egui::Context) {
        if !self.show_add {
            return;
        }
        let mut open = true;
        egui::Window::new("Archive name and parameters")
            .open(&mut open)
            .resizable(false)
            .default_width(560.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    for tab in ["General", "Advanced", "Options", "Files", "Backup", "Time", "Comment"] {
                        let _ = ui.selectable_label(tab == "General", tab);
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Archive name");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Browse...").clicked() {
                            if let Some(out) = rfd::FileDialog::new()
                                .add_filter("Archive", &["zip", "7z", "tar", "gz", "zst"])
                                .save_file()
                            {
                                self.add_name = out.display().to_string();
                            }
                        }
                    });
                });
                if ui
                    .add(egui::TextEdit::singleline(&mut self.add_name).desired_width(f32::INFINITY))
                    .changed()
                {
                    self.add_confirm_overwrite = false;
                }
                ui.add_space(4.0);
                if ui.button("Profiles...").clicked() {
                    self.show_settings = true;
                }
                ui.columns(2, |cols| {
                    cols[0].group(|ui| {
                        ui.label("Archive format");
                        ui.radio_value(&mut self.add_format_zip, false, "RAR");
                        ui.radio_value(&mut self.add_format_zip, true, "ZIP");
                    });
                    cols[0].label("Compression method");
                    egui::ComboBox::from_id_salt("add_method")
                        .selected_text(match self.level {
                            0 => "Store",
                            1 => "Fastest",
                            2 => "Fast",
                            3..=6 => "Normal",
                            7..=8 => "Good",
                            _ => "Best",
                        })
                        .show_ui(&mut cols[0], |ui| {
                            for (lvl, name) in [(0, "Store"), (1, "Fastest"), (2, "Fast"), (5, "Normal"), (7, "Good"), (9, "Best")] {
                                if ui.selectable_label(self.level == lvl, name).clicked() {
                                    self.level = lvl;
                                    self.save_settings();
                                }
                            }
                        });
                    cols[0].label("Dictionary size");
                    cols[0].label("32 MB");
                    cols[0].label("Split to volumes, size");
                    cols[0].label("(no splitting)");
                    cols[1].label("Update mode");
                    cols[1].label("Add and replace files");
                    cols[1].group(|ui| {
                        ui.label("Archiving options");
                        ui.checkbox(&mut self.add_delete_after, "Delete files after archiving");
                        ui.checkbox(&mut self.add_sfx, "Create SFX archive");
                        ui.checkbox(&mut self.solid, "Create solid archive");
                        ui.checkbox(&mut self.add_recovery, "Add recovery record");
                        ui.checkbox(&mut self.add_test_after, "Test archived files");
                        ui.checkbox(&mut self.add_lock, "Lock archive");
                    });
                    if cols[1].button("Set password...").clicked() {
                        self.show_settings = true;
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    // Effective output: format radio and SFX are honored,
                    // not silently ignored.
                    let mut out = PathBuf::from(self.add_name.trim());
                    if out.parent().map(|p| p.as_os_str().is_empty()).unwrap_or(true) {
                        if let Some(first) = self.add_files_pending.first() {
                            if let Some(parent) = first.parent() {
                                out = parent.join(&out);
                            }
                        }
                    }
                    if self.add_sfx {
                        out = out.with_extension("exe");
                    } else if self.add_format_zip {
                        if out.extension().map(|e| e != "zip").unwrap_or(true)
                            && !self.add_name.to_lowercase().ends_with(".7z")
                            && !self.add_name.to_lowercase().ends_with(".tar")
                        {
                            out = out.with_extension("zip");
                        }
                    } else if out.extension().map(|e| e != "rar").unwrap_or(true) {
                        out = out.with_extension("rar");
                    }
                    let out_exists = out.symlink_metadata().is_ok();
                    let ok_label = if out_exists && !self.add_confirm_overwrite {
                        "Overwrite existing archive?"
                    } else {
                        "OK"
                    };
                    if ui.button(ok_label).clicked() {
                        if out_exists && !self.add_confirm_overwrite {
                            self.add_confirm_overwrite = true;
                            self.status =
                                "Archive exists; click again to overwrite".into();
                        } else if self.add_files_pending.is_empty() {
                            self.status = "No files to add".into();
                        } else {
                            let files = self.add_files_pending.clone();
                            match inputs_to_strings(&files) {
                                Err(e) => self.status = e,
                                Ok(inputs) => {
                                    let (recovery, lock, test_after, delete_after) = (
                                        self.add_recovery,
                                        self.add_lock,
                                        self.add_test_after,
                                        self.add_delete_after,
                                    );
                                    let snapshot = self.env_snapshot(&[
                                        ("RUSTAR_FORCE", Some("1".into())),
                                        (
                                            "RUSTAR_SFX",
                                            if self.add_sfx {
                                                Some("1".into())
                                            } else {
                                                None
                                            },
                                        ),
                                    ]);
                                    let out_worker = out.clone();
                                    let spawned = self.spawn_job(
                                        "Creating archive",
                                        snapshot,
                                        move || {
                                            crate::create_archive(&out_worker, &inputs)
                                                .map_err(|e| {
                                                    format!("Create failed: {e}")
                                                })?;
                                            // Post-steps: failures are
                                            // reported and stop delete-after.
                                            if recovery {
                                                crate::protect(&out_worker, 5).map_err(
                                                    |e| {
                                                        format!(
                                                            "Recovery record failed: {e}"
                                                        )
                                                    },
                                                )?;
                                            }
                                            if test_after {
                                                crate::test(&out_worker).map_err(|e| {
                                                    format!("Test after archiving failed: {e}")
                                                })?;
                                            }
                                            if lock {
                                                crate::lock_archive(&out_worker, true)
                                                    .map_err(|e| {
                                                        format!("Lock failed: {e}")
                                                    })?;
                                            }
                                            let mut note = String::new();
                                            if delete_after {
                                                let mut failures: Vec<String> =
                                                    Vec::new();
                                                for f in &files {
                                                    // Never delete the
                                                    // archive just created,
                                                    // nor a folder input
                                                    // containing it.
                                                    if path_is_within(
                                                        &out_worker,
                                                        f,
                                                    ) {
                                                        continue;
                                                    }
                                                    let r = if f.is_dir()
                                                        && !is_reparse_point(f)
                                                    {
                                                        std::fs::remove_dir_all(f)
                                                    } else {
                                                        std::fs::remove_file(f)
                                                    };
                                                    if let Err(e) = r {
                                                        failures.push(format!(
                                                            "{}: {e}",
                                                            f.display()
                                                        ));
                                                    }
                                                }
                                                if !failures.is_empty() {
                                                    note = format!(
                                                        " (some files not deleted: {})",
                                                        failures.join(", ")
                                                    );
                                                }
                                            }
                                            Ok(JobOutcome::Open(
                                                out_worker.clone(),
                                                format!(
                                                    "Created {}{note}",
                                                    out_worker.display()
                                                ),
                                            ))
                                        },
                                    );
                                    if spawned {
                                        self.add_files_pending.clear();
                                        self.add_confirm_overwrite = false;
                                        self.show_add = false;
                                    }
                                }
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.add_confirm_overwrite = false;
                        self.show_add = false;
                    }
                    if ui.button("Help").clicked() {
                        self.status = "Help topics".into();
                    }
                });
            });
        if !open {
            self.show_add = false;
        }
    }

    /// GETEXTRPATH dialog template (340x230 dialog units):
    /// "Extraction path and options", General tab.
    fn extract_window(&mut self, ctx: &egui::Context) {
        if !self.show_extract {
            return;
        }
        let mut open = true;
        egui::Window::new("Extraction path and options")
            .open(&mut open)
            .resizable(false)
            .default_width(620.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    for tab in ["General", "Advanced", "Options"] {
                        let _ = ui.selectable_label(tab == "General", tab);
                    }
                });
                ui.separator();
                ui.label("Destination path (will be created if does not exist)");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.extract_dest)
                            .desired_width(430.0),
                    );
                    if ui.button("Display").clicked() {
                        if let Some(d) = rfd::FileDialog::new().pick_folder() {
                            self.extract_dest = d.display().to_string();
                        }
                    }
                    if ui.button("New folder").clicked() {
                        let d = PathBuf::from(self.extract_dest.trim());
                        let _ = std::fs::create_dir_all(&d);
                    }
                });
                ui.columns(2, |cols| {
                    cols[0].group(|ui| {
                        ui.label("Update mode");
                        ui.radio_value(&mut self.extract_update_mode, 0, "Extract and replace files");
                        // Update/freshen are not implemented by the crate
                        // extract path: show them disabled, never fake.
                        ui.add_enabled(false, egui::RadioButton::new(self.extract_update_mode == 1, "Extract and update files"));
                        ui.add_enabled(false, egui::RadioButton::new(self.extract_update_mode == 2, "Freshen existing files only"));
                    });
                    cols[0].group(|ui| {
                        ui.label("Overwrite mode");
                        for (v, label) in [
                            ("ask", "Ask before overwrite"),
                            ("overwrite", "Overwrite without prompt"),
                            ("skip", "Skip existing files"),
                            ("rename", "Rename automatically"),
                        ] {
                            if ui.radio(self.overwrite_mode == v, label).clicked() {
                                self.overwrite_mode = v.to_string();
                                self.save_settings();
                            }
                        }
                    });
                    cols[0].group(|ui| {
                        ui.label("Miscellaneous");
                        ui.checkbox(&mut self.extract_keep_broken, "Keep broken files");
                        let mut display_explorer = false;
                        ui.add_enabled(
                            false,
                            egui::Checkbox::new(&mut display_explorer, "Display files in Explorer"),
                        );
                    });
                    if cols[0].button("Save settings").clicked() {
                        self.save_settings();
                        self.flush_settings();
                    }
                    cols[1].group(|ui| {
                        ui.label("Destination folder");
                        ui.label(&self.extract_dest);
                    });
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("OK").clicked() {
                        if let Some(p) = self.archive.clone() {
                            let dest = PathBuf::from(self.extract_dest.trim());
                            if dest.as_os_str().is_empty() {
                                self.status = "Enter a destination path".into();
                            } else if self.spawn_extract(
                                p,
                                dest,
                                false,
                                self.extract_keep_broken,
                            ) {
                                self.show_extract = false;
                            }
                        } else {
                            self.show_extract = false;
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.show_extract = false;
                    }
                    if ui.button("Help").clicked() {
                        self.status = "Help topics".into();
                    }
                });
            });
        if !open {
            self.show_extract = false;
        }
    }

    fn wizard_window(&mut self, ctx: &egui::Context) {
        if !self.wizard {
            return;
        }
        let mut open = true;
        egui::Window::new("Wizard")
            .open(&mut open)
            .resizable(false)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Create archive - step {} of 3",
                        self.wizard_step + 1
                    ))
                    .strong(),
                );
                ui.separator();
                match self.wizard_step {
                    0 => {
                        ui.label("Choose the files to archive:");
                        if ui.button("Choose files...").clicked() {
                            if let Some(files) = rfd::FileDialog::new().pick_files() {
                                self.wizard_files = files;
                                self.wizard_estimate.clear();
                            }
                        }
                        for f in &self.wizard_files {
                            ui.label(f.display().to_string());
                        }
                        if self.wizard_files.is_empty() {
                            ui.label("No files chosen yet");
                        }
                    }
                    1 => {
                        ui.label("Archive options:");
                        ui.horizontal(|ui| {
                            ui.label("Compression level:");
                            let label = if self.level == 0 { "store" } else { "" };
                            if ui
                                .add(egui::Slider::new(&mut self.level, 0..=9).text(label))
                                .changed()
                            {
                                self.save_settings();
                                // Do not re-estimate synchronously on
                                // every slider tick; mark it stale and
                                // recompute once when leaving the step.
                                self.wizard_estimate =
                                    "Estimate updates on Next".into();
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Password (optional):");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.password)
                                        .password(true)
                                        .desired_width(180.0),
                                )
                                .changed()
                            {
                                self.save_settings();
                            }
                        });
                        if ui.checkbox(&mut self.solid, "Solid archive (7z)").changed() {
                            self.save_settings();
                        }
                        if self.wizard_estimate.is_empty() {
                            self.wizard_estimate =
                                self.estimate_text(&self.wizard_files.clone());
                        }
                        ui.label(&self.wizard_estimate);
                    }
                    _ => {
                        ui.label("Create the archive:");
                        ui.horizontal(|ui| {
                            ui.label("Archive name:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.wizard_out)
                                        .desired_width(260.0),
                                )
                                .changed()
                            {
                                // A confirmation for one path must never
                                // carry over to a different path.
                                self.wizard_confirm_overwrite = false;
                            }
                            if ui.button("Browse...").clicked() {
                                if let Some(out) = rfd::FileDialog::new()
                                    .add_filter("Archive", &["zip", "7z", "tar", "gz", "zst"])
                                    .save_file()
                                {
                                    self.wizard_out = out.display().to_string();
                                    self.wizard_confirm_overwrite = false;
                                }
                            }
                        });
                        ui.label(&self.wizard_estimate);
                        let out_exists = PathBuf::from(self.wizard_out.trim())
                            .symlink_metadata()
                            .is_ok();
                        let create_label = if out_exists && !self.wizard_confirm_overwrite {
                            "Overwrite existing archive?"
                        } else { "Create archive" };
                        if ui.button(create_label).clicked() {
                            if out_exists && !self.wizard_confirm_overwrite {
                                self.wizard_confirm_overwrite = true;
                                self.status = "Archive exists; click again to overwrite".into();
                            } else if self.wizard_out.trim().is_empty() {
                                self.status = "Enter an archive name".into();
                            } else {
                                match inputs_to_strings(&self.wizard_files.clone()) {
                                    Err(e) => self.status = e,
                                    Ok(inputs) => {
                                        let out =
                                            PathBuf::from(self.wizard_out.trim());
                                        let snapshot = self.env_snapshot(&[(
                                            "RUSTAR_FORCE",
                                            Some("1".into()),
                                        )]);
                                        // Only close the wizard when the
                                        // job actually started.
                                        if self.spawn_job(
                                            "Creating archive",
                                            snapshot,
                                            move || {
                                                crate::create_archive(&out, &inputs)
                                                    .map(|()| {
                                                        JobOutcome::Open(
                                                            out.clone(),
                                                            format!(
                                                                "Created {}",
                                                                out.display()
                                                            ),
                                                        )
                                                    })
                                                    .map_err(|e| {
                                                        format!("Create failed: {e}")
                                                    })
                                            },
                                        ) {
                                            self.wizard = false;
                                            self.wizard_confirm_overwrite = false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.wizard_step > 0, egui::Button::new("Back"))
                        .clicked()
                    {
                        self.wizard_step -= 1;
                    }
                    let can_next = self.wizard_step < 2
                        && (self.wizard_step > 0 || !self.wizard_files.is_empty());
                    if ui.add_enabled(can_next, egui::Button::new("Next")).clicked() {
                        if self.wizard_step == 1 {
                            self.wizard_estimate =
                                self.estimate_text(&self.wizard_files.clone());
                        }
                        self.wizard_step += 1;
                        if self.wizard_step == 1 {
                            self.wizard_estimate =
                                self.estimate_text(&self.wizard_files.clone());
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.wizard = false;
                        self.wizard_confirm_overwrite = false;
                    }
                });
            });
        if !open {
            self.wizard = false;
            self.wizard_confirm_overwrite = false;
        }
    }
}

fn is_archive_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    [".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".zst"]
        .iter()
        .any(|e| lower.ends_with(e))
}

/// WinRAR shows plain numbers with thousands separators in Size/Packed.
fn format_number(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn run(archive: Option<PathBuf>) -> std::io::Result<()> {
    // Original app icon (PNG 112) as window icon.
    let icon = image::load_from_memory(APP_ICON_PNG).ok().map(|img| {
        let rgba = img.to_rgba8();
        let (w, h) = rgba.dimensions();
        std::sync::Arc::new(egui::IconData { rgba: rgba.into_raw(), width: w, height: h })
    });
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([960.0, 640.0])
        .with_min_inner_size([720.0, 440.0])
        .with_title("WinRAR")
        .with_drag_and_drop(true);
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native(
        "WinRAR",
        options,
        Box::new(move |cc| {
            apply_light_theme(&cc.egui_ctx);
            Ok(Box::new(match archive {
                Some(p) => App::with_archive(p),
                None => App::default(),
            }))
        }),
    )
    .map_err(|e| std::io::Error::other(e.to_string()))
}
