// RustRAR egui shell: classic archive-manager layout (menu bar,
// toolbar, address bar, file list, status bar), RustRAR name and text
// throughout, artwork in assets/ (see UI-PARITY.md).
use eframe::egui;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The archive a rename dialog may act on: the one it was
/// opened from, only while that same archive version is
/// still the loaded one. A dialog left open across opening
/// another archive (or a reload of a changed file) names
/// an entry of the old version, and confirming it against
/// the new one would rename whatever entry shares the name
/// there.
fn rename_target_archive<'a>(
    dialog_archive: Option<&'a Path>,
    dialog_identity: Option<crate::ArchiveIdentity>,
    loaded_archive: Option<&Path>,
    loaded_identity: Option<crate::ArchiveIdentity>,
) -> Option<&'a Path> {
    let dialog_archive = dialog_archive?;
    if dialog_identity.is_none()
        || loaded_archive != Some(dialog_archive)
        || loaded_identity != dialog_identity
    {
        return None;
    }
    Some(dialog_archive)
}

/// Toolbar PNGs, 48x36 set (resource ids x003). Button ids:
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
    let mut img = image::load_from_memory(bytes).ok()?.to_rgba8();
    // Artwork transparent pixels carry black RGB; composite over the
    // soft white chrome so icons never render as black squares.
    for px in img.pixels_mut() {
        let a = px[3] as u32;
        for c in 0..3 {
            px[c] = ((px[c] as u32 * a + 255 * (255 - a)) / 255) as u8;
        }
        px[3] = 255;
    }
    let (w, h) = img.dimensions();
    let pixels: Vec<egui::Color32> = img
        .pixels()
        .map(|px| egui::Color32::from_rgb(px[0], px[1], px[2]))
        .collect();
    Some(egui::ColorImage {
        size: [w as usize, h as usize],
        pixels,
    })
}

/// Disabled artwork: grayscale faded toward white, transparent pixels
/// stay white. No grey rectangle, icon shape remains readable.
fn decode_png_disabled(bytes: &[u8]) -> Option<egui::ColorImage> {
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    let pixels: Vec<egui::Color32> = img
        .pixels()
        .map(|px| {
            let a = px[3] as u32;
            let gray = (px[0] as u32 * 299 + px[1] as u32 * 587 + px[2] as u32 * 114) / 1000;
            let faded = (gray * 45 + 255 * 55) / 100;
            let v = ((faded * a + 255 * (255 - a)) / 255) as u8;
            egui::Color32::from_rgb(v, v, v)
        })
        .collect();
    Some(egui::ColorImage {
        size: [w as usize, h as usize],
        pixels,
    })
}

use crate::EntryInfo;

const CHROME: egui::Color32 = egui::Color32::from_rgb(0xEC, 0xEC, 0xF0);
const CHROME_LINE: egui::Color32 = egui::Color32::from_rgb(0xE3, 0xE3, 0xE6);
// Soft light theme: near-white chrome,
// gentle selection/hover blues, no harsh grey or square corners.
const SELECT_BG: egui::Color32 = egui::Color32::from_rgb(0xD6, 0xE9, 0xFF);
const HOVER_BG: egui::Color32 = egui::Color32::from_rgb(0xEC, 0xF3, 0xFE);
const ROW_ALT: egui::Color32 = egui::Color32::WHITE;
const TEXT: egui::Color32 = egui::Color32::BLACK;
const TEXT_DIM: egui::Color32 = egui::Color32::from_rgb(0x33, 0x33, 0x33);
const DARK_CHROME: egui::Color32 = egui::Color32::from_rgb(0x2B, 0x2B, 0x2B);
const DARK_BG: egui::Color32 = egui::Color32::from_rgb(0x1E, 0x1E, 0x1E);
const DARK_LINE: egui::Color32 = egui::Color32::from_rgb(0x45, 0x45, 0x45);
const DARK_SELECT: egui::Color32 = egui::Color32::from_rgb(0x0E, 0x4D, 0x7A);
const DARK_HOVER: egui::Color32 = egui::Color32::from_rgb(0x33, 0x3A, 0x42);
const DARK_TEXT: egui::Color32 = egui::Color32::from_rgb(0xF0, 0xF0, 0xF0);
const DARK_TEXT_DIM: egui::Color32 = egui::Color32::from_rgb(0xC8, 0xC8, 0xC8);

/// Dictionary choices shared by Settings and the Add dialog. The core
/// does not read RUSTAR_DICTIONARY yet, so the GUI persists the choice,
/// exports it in the operation environment, and maps it to a level
/// preset (larger dictionary = slower, stronger compression).
const DICTIONARY_LABELS: [&str; 21] = [
    "64 KB", "128 KB", "256 KB", "512 KB", "1 MB", "2 MB", "4 MB", "8 MB",
    "16 MB", "32 MB", "64 MB", "128 MB", "256 MB", "512 MB", "1 GB",
    "2 GB", "4 GB", "8 GB", "16 GB", "32 GB", "64 GB",
];
const DICTIONARY_BYTES: [u64; 21] = [
    64 << 10, 128 << 10, 256 << 10, 512 << 10, 1 << 20, 2 << 20, 4 << 20,
    8 << 20, 16 << 20, 32 << 20, 64 << 20, 128 << 20, 256 << 20, 512 << 20,
    1 << 30, 2 << 30, 4 << 30, 8 << 30, 16 << 30, 32 << 30, 64 << 30,
];
fn dictionary_level(index: usize) -> i64 {
    match index {
        0..=1 => 1,
        2..=3 => 2,
        4..=6 => 5,
        7..=9 => 7,
        _ => 9,
    }
}

/// Selection identity: a real archive entry by its index (duplicates
/// stay independently selectable), or a synthesized folder row by its
/// path prefix (distinct from any explicit directory entry).
#[derive(Clone, PartialEq, Eq, Hash)]
enum RowKey {
    Entry(usize),
    Folder(String),
}
#[derive(Clone)]
struct Row {
    info: EntryInfo,
    synthetic: bool,
}
impl Row {
    fn key(&self) -> RowKey {
        if self.synthetic {
            RowKey::Folder(self.info.name.clone())
        } else {
            RowKey::Entry(self.info.index)
        }
    }
}

/// GUI-only settings live in a key=value file beside the core config,
/// mirroring the Win32 front end's win32-extra.txt.
fn extra_path() -> PathBuf {
    crate::config_path()
        .parent()
        .map(|p| p.join("gui-extra.txt"))
        .unwrap_or_else(|| PathBuf::from("gui-extra.txt"))
}
fn load_extra() -> HashMap<String, String> {
    let mut map = HashMap::new();
    // Legacy decode: one non-UTF-8 value must not drop
    // every saved setting to defaults.
    if let Some(raw) = crate::read_small_config(&extra_path()) {
        let text = crate::decode_config_text(&raw);
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(
                    k.trim().to_string(),
                    crate::batch2::line_value_decode(v),
                );
            }
        }
    }
    map
}
fn save_extra(map: &HashMap<String, String>) -> std::io::Result<()> {
    let path = extra_path();
    // Bound to the file present as the save began: a
    // swap during the save refuses instead of being
    // overwritten unseen.
    let expected = crate::expected_target_state(&path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut text = String::new();
    for k in keys {
        text.push_str(&format!(
            "{k}={}\n",
            crate::batch2::line_value_encode(&map[k])
        ));
    }
    if text.len() > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "settings text exceeds the size limit",
        ));
    }
    // Judged whole, as in the merge update: a held or
    // secret-shaped value never persists in plain form.
    if crate::config_text_carries_secret_or_held(&text) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the dialog settings carry a secret; remove it before saving them",
        ));
    }
    crate::atomic_write_expected(&path, text.as_bytes(), expected)
}
fn extra_set(pairs: &[(&str, &str)]) {
    let _ = extra_set_result(pairs);
}
fn extra_set_result(pairs: &[(&str, &str)]) -> std::io::Result<()> {
    // Merge over the current file with a change check,
    // so a concurrent dialog update is not clobbered by
    // a stale map.
    crate::update_kv_file(&extra_path(), pairs)
}
fn lines_path(name: &str) -> PathBuf {
    crate::config_path()
        .parent()
        .map(|p| p.join(name))
        .unwrap_or_else(|| PathBuf::from(name))
}
fn load_lines(name: &str) -> Vec<String> {
    crate::read_small_config(&lines_path(name))
        .map(|raw| {
            crate::decode_config_text(&raw)
                .lines()
                .map(crate::batch2::line_value_decode)
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}
fn save_lines(name: &str, lines: &[String]) -> std::io::Result<()> {
    let path = lines_path(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Atomic, like the extra file: a plain write follows
    // a planted symlink at the favorites/history path
    // and truncates whatever it points at.
    let text = lines
        .iter()
        .map(|l| crate::batch2::line_value_encode(l))
        .collect::<Vec<_>>()
        .join("\n");
    if text.len() > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "list text exceeds the size limit",
        ));
    }
    crate::atomic_write(&path, text.as_bytes())
}
fn log_line(text: &str) {
    if load_extra().get("write_log").map(|v| v.as_str()) == Some("0") {
        return;
    }
    let path = lines_path("rustrar.log");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{text}");
    }
}
/// Display-only name transcoding for the Name encoding menu. Entry
/// names arrive already decoded by the core (CP1256-first autodetect);
/// choosing CP1252/CP1256 re-maps the legacy high characters through
/// the other table so legacy names render as that encoding would.
/// The stored entry name used for operations is never changed.
fn transcode_display(name: &str, encoding: &str) -> String {
    // (cp1252 char, cp1256 char) pairs for bytes 0x80..=0xFF where the
    // two tables differ in a way that matters for display.
    const PAIRS: &[(char, char)] = &[
        ('\u{201a}', '\u{067e}'), ('\u{201e}', '\u{201a}'),
        ('\u{2026}', '\u{0679}'), ('\u{2020}', '\u{201e}'),
        ('\u{2021}', '\u{2026}'), ('\u{02c6}', '\u{2020}'),
        ('\u{2030}', '\u{2021}'), ('\u{0160}', '\u{067e}'),
        ('\u{2039}', '\u{0686}'), ('\u{0152}', '\u{0698}'),
        ('\u{017d}', '\u{0688}'), ('\u{2018}', '\u{06af}'),
        ('\u{2019}', '\u{200c}'), ('\u{201c}', '\u{200d}'),
        ('\u{201d}', '\u{06ba}'), ('\u{2022}', '\u{00a0}'),
        ('\u{2013}', '\u{060c}'), ('\u{2014}', '\u{00a2}'),
        ('\u{02dc}', '\u{00a3}'), ('\u{2122}', '\u{00a4}'),
        ('\u{0161}', '\u{00a5}'), ('\u{203a}', '\u{00a6}'),
        ('\u{0153}', '\u{00a7}'), ('\u{017e}', '\u{00a8}'),
        ('\u{0178}', '\u{00a9}'),
    ];
    match encoding {
        "cp1252" => name
            .chars()
            .map(|c| {
                PAIRS
                    .iter()
                    .find(|(_, fa)| *fa == c)
                    .map(|(west, _)| *west)
                    .unwrap_or(c)
            })
            .collect(),
        "cp1256" => name
            .chars()
            .map(|c| {
                PAIRS
                    .iter()
                    .find(|(west, _)| *west == c)
                    .map(|(_, fa)| *fa)
                    .unwrap_or(c)
            })
            .collect(),
        _ => name.to_string(),
    }
}

pub struct App {
    archive: Option<PathBuf>,
    /// Identity of the archive version `entries` came from.
    archive_identity: Option<crate::ArchiveIdentity>,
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
    selected: HashSet<RowKey>,
    profile: String,
    profile_name: String,
    show_settings: bool,
    show_about: bool,
    message: Option<(String, String)>,
    show_set_password: bool,
    set_password_confirm: String,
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
    add_format: usize,
    default_format: usize,
    add_update_mode: usize,
    add_delete_after: bool,
    add_sfx: bool,
    add_sfx_title: String,
    add_sfx_text: String,
    add_sfx_license_title: String,
    add_sfx_license: String,
    add_sfx_path: String,
    add_sfx_setup: String,
    add_sfx_silent: bool,
    add_sfx_overwrite: usize,
    add_sfx_tempmode: bool,
    add_sfx_temp_question: String,
    add_sfx_temp_title: String,
    add_sfx_shortcuts: String,
    add_sfx_icon: String,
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
    // Settings that used to be fake/disabled; all persisted in gui-extra.
    reuse_password: bool,
    dictionary: usize,
    estimate_first: bool,
    reuse_viewer: bool,
    cascaded_menus: bool,
    menu_icons: bool,
    dark_theme: bool,
    wipe_temp: bool,
    priority: usize,
    temp_folder: String,
    viewer_program: String,
    default_extract_folder: String,
    flat_view: bool,
    details_view: bool,
    tree_mode: usize,
    encoding: String,
    favorites: Vec<String>,
    recent: Vec<String>,
    browse_dir: Option<PathBuf>,
    view_temps: Vec<(PathBuf, Option<(u64, u64)>)>,
    last_view_file: Option<PathBuf>,
    password_bound: Option<PathBuf>,
    // Dialog/window state for menu actions.
    show_rename: bool,
    rename_old: String,
    rename_new: String,
    rename_extra: usize,
    rename_confirm_dup: bool,
    /// Archive and identity the rename dialog was opened
    /// from: the name it carries belongs to that version,
    /// so confirming after another archive opens (or the
    /// file changes under the dialog) must not rename an
    /// entry in a different archive.
    rename_archive: Option<PathBuf>,
    rename_identity: Option<crate::ArchiveIdentity>,
    pending_delete: Option<Vec<String>>,
    delete_extra: usize,
    /// Archive and identity the delete confirmation and
    /// comment dialog were opened from, bound like the
    /// rename dialog: confirming after the file changed
    /// must not delete entries from, or write a comment
    /// onto, a different version than the one shown.
    delete_archive: Option<PathBuf>,
    delete_identity: Option<crate::ArchiveIdentity>,
    show_comment: bool,
    comment_text: String,
    comment_archive: Option<PathBuf>,
    comment_identity: Option<crate::ArchiveIdentity>,
    info_window: Option<(String, String)>,
    show_favorites: bool,
    show_themes: bool,
    show_passwords: bool,
    vault_master: String,
    vault_master_confirm: String,
    vault_names: Vec<String>,
    vault_unlocked: bool,
    vault_new_name: String,
    vault_new_password: String,
    vault_new_master: String,
    vault_new_master_confirm: String,
    add_tab: usize,
    add_estimate: String,
    add_estimate_shown: bool,
    add_volume: String,
    add_encrypt_names: bool,
    add_blake2: bool,
    add_quick_open: bool,
    add_threads: String,
    /// 0 relative paths, 1 no paths, 3 full paths (-ep2).
    add_path_mode: u8,
    add_comment: String,
    add_name_mask: String,
    add_use_mask: bool,
    add_time_latest: bool,
    extract_display_explorer: bool,
    extract_confirm_overwrite: bool,
    extract_tab: usize,
    extract_selected_only: bool,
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
    /// Entry streamed to a view temp file: track (dir, file) so the
    /// temp can be wiped/removed later and reused by the viewer.
    View(PathBuf, PathBuf, String),
    /// Files extracted to a temp dir for clipboard copy.
    Clipboard(PathBuf, Vec<String>, String),
}

/// Process-global env vars the crate operations read. Every operation
/// runs under the shared environment lock (crate::env_lock, the same
/// lock launch-time scrubbing takes) with an explicit snapshot
/// applied, and the previous values are restored afterwards, so a
/// password / FORCE flag set for one operation can never leak into
/// the next one, and editing settings in the UI while a worker runs
/// cannot change the env under it.

type EnvSnapshot = Vec<(&'static str, Option<String>)>;

/// One operation's environment plus its password. The password goes
/// through the core in-memory store (crate::set_password), never the
/// process environment; the previous store value is restored after
/// the operation unless keep_password (reuse-password setting) is on.
#[derive(Default)]
struct OpEnv {
    vars: EnvSnapshot,
    /// Persisted settings projection for a normal operation;
    /// empty for a neutral operation, which clears the
    /// projection keys without reapplying them.
    settings: EnvSnapshot,
    password: Option<String>,
    keep_password: bool,
}

/// Environment for an operation that must not inherit the Add
/// dialog's compression choices: no variables are layered over
/// the cleared canonical set and the settings projection is
/// cleared without reapplying, exactly as in the other front
/// end. The password still travels, or an encrypted archive
/// could not be touched at all.
fn neutral_op_env(password: Option<String>, keep_password: bool) -> OpEnv {
    OpEnv {
        vars: Vec::new(),
        settings: Vec::new(),
        password,
        keep_password,
    }
}

/// The cleared operation set is defined once in the core
/// (crate::CANONICAL_OP_ENV, with the shared exclusions and
/// settings projection) and shared by both front ends.
use crate::{CANONICAL_OP_ENV, SETTINGS_ENV_PROJECTION};

fn with_env<T>(env: &OpEnv, work: impl FnOnce() -> T) -> T {
    let _guard = crate::env_lock();
    // Save the canonical set, the settings projection keys,
    // and anything the snapshot adds, so even a default OpEnv
    // (profile use) runs on cleared state and every prior
    // value is restored afterwards.
    let mut keys: Vec<&'static str> = CANONICAL_OP_ENV.to_vec();
    for (_, env_key) in SETTINGS_ENV_PROJECTION {
        if !keys.contains(env_key) {
            keys.push(env_key);
        }
    }
    for (k, _) in env.vars.iter().chain(env.settings.iter()) {
        if !keys.contains(k) {
            keys.push(k);
        }
    }
    for k in crate::CREDENTIAL_ENV_VARS {
        if !keys.contains(k) {
            keys.push(k);
        }
    }
    let saved: Vec<(&str, Option<std::ffi::OsString>)> =
        keys.iter().map(|k| (*k, std::env::var_os(k))).collect();
    for k in CANONICAL_OP_ENV {
        std::env::remove_var(k);
    }
    for (_, env_key) in SETTINGS_ENV_PROJECTION {
        std::env::remove_var(env_key);
    }
    // Persisted settings first, then the operation's own
    // values layer over them.
    for (k, v) in &env.settings {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    for (k, v) in &env.vars {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    // Credentials must not ride the environment (child
    // processes and /proc would expose them); scrub any
    // inherited values for the run. RARINISWITCHES stays:
    // it is configuration the operation itself reads for
    // its ini defaults, and child launches scrub it.
    for k in crate::CREDENTIAL_ENV_VARS {
        if *k != "RARINISWITCHES" {
            std::env::remove_var(k);
        }
    }
    // Value and provenance together: an empty or
    // different operation password must not erase the
    // environment mark of the password handed back.
    let (previous_password, previous_env_supplied) =
        crate::password_with_provenance();
    crate::set_password(env.password.clone());
    // The cached -ierr/-idq state follows the snapshot,
    // not the launch switches, and is restored after.
    let _message_control = crate::MessageControlGuard::from_env();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
    drop(_message_control);
    if !env.keep_password {
        crate::restore_password_with_provenance(
            previous_password,
            previous_env_supplied,
        );
    }
    for (k, v) in saved {
        // Credentials never go back into the environment,
        // even if inherited there: children must not inherit
        // them. RARINISWITCHES is configuration this process
        // still needs (an elevation relaunch captures it), so
        // it alone is restored; child launches scrub it.
        if k != "RARINISWITCHES" && crate::CREDENTIAL_ENV_VARS.contains(&k) {
            std::env::remove_var(k);
            continue;
        }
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
    // Backslash separates on Windows, is a literal filename
    // character on Unix. Colon is ADS/drive and is refused on
    // every platform (pre-merge rule; a crafted `a:b` entry is
    // indistinguishable from a local Unix colon file).
    let normalized = if cfg!(windows) {
        entry_name.replace('\\', "/")
    } else {
        entry_name.to_string()
    };
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        let trimmed = part.trim_end_matches(['.', ' ']);
        let ads_colon = part.contains(':');
        if trimmed != part
            || part == ".."
            || ads_colon
            || part.starts_with('\\')
            || part.contains("\\..\\")
        {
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
    // A hard-link alias is the same file under another
    // name, which path comparison cannot see.
    if let (Some(x), Some(y)) = (
        crate::stable_file_identity(a),
        crate::stable_file_identity(b),
    ) {
        if x == y {
            return true;
        }
    }
    let (a, b) = (norm(a), norm(b));
    a == b
        || (cfg!(windows)
            && a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase())
}

fn unique_suffix() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{n}-{:x}", std::process::id(), nanos)
}
fn unique_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let extra = load_extra();
    let base = extra
        .get("temp_folder")
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    // Create inside the canonical base and prove it is
    // still that folder afterwards, so a swapped base
    // cannot place staged plaintext elsewhere.
    let base = std::fs::canonicalize(&base).unwrap_or(base);
    let base_identity = crate::stable_file_identity(&base);
    for _ in 0..100 {
        let dir = base.join(format!("rustrar-{prefix}-{}", unique_suffix()));
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                if base_identity.is_some() && crate::stable_file_identity(&base) != base_identity {
                    let _ = std::fs::remove_dir(&dir);
                    return Err("the temp folder changed while creating a temporary folder".into());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("cannot create a unique temp folder".into())
}
fn unique_sibling_temp(target: &Path, tag: &str) -> PathBuf {
    let parent = target
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    parent.join(format!(".rustrar-{tag}-{}.tmp", unique_suffix()))
}
fn unique_sibling_named(target: &Path, tag: &str) -> PathBuf {
    let tmp = unique_sibling_temp(target, tag);
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive.zip".to_string());
    let parent = tmp
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let stem = tmp
        .file_stem()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".rustrar-tmp".to_string());
    parent.join(format!("{stem}-{file_name}"))
}
fn unique_target(target: &Path) -> PathBuf {
    if std::fs::symlink_metadata(target).is_err() {
        return target.to_path_buf();
    }
    let parent = target.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let stem = target.file_stem().unwrap_or_default().to_string_lossy();
    let ext = target
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    for n in 1..10000 {
        let candidate = parent.join(format!("{stem} ({n}){ext}"));
        if std::fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    target.to_path_buf()
}
/// Temp-tree removal lives in the core, shared by both
/// front ends: bounded, link-safe, and a file still open in
/// a viewer is marked for deletion instead of surviving as
/// plaintext after this process exits.
fn remove_temp_tree(dir: &Path, wipe: bool) {
    crate::remove_temp_tree(dir, wipe);
}
fn ensure_safe_parent(dest: &Path, target: &Path) -> Result<(), String> {
    let dest_canon = std::fs::canonicalize(dest).map_err(|e| e.to_string())?;
    let parent = target.parent().unwrap_or(dest);
    let rel = parent
        .strip_prefix(dest)
        .map_err(|_| "extraction target escapes destination".to_string())?;
    let mut cur = dest.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if is_reparse_point(&cur) {
                    return Err(format!("refusing to extract through link {}", cur.display()));
                }
                if !md.is_dir() {
                    return Err(format!("{} is not a folder", cur.display()));
                }
            }
            Err(_) => {
                std::fs::create_dir(&cur).map_err(|e| e.to_string())?;
                if is_reparse_point(&cur) {
                    return Err(format!("refusing to extract through link {}", cur.display()));
                }
            }
        }
    }
    let parent_canon = std::fs::canonicalize(parent).map_err(|e| e.to_string())?;
    if !parent_canon.starts_with(&dest_canon) {
        return Err("extraction target escapes destination".into());
    }
    Ok(())
}
/// Stream one entry by index to `target` via a sibling temp file and
/// rename: duplicates are independently extractable, the entry never
/// sits in RAM, and a failure/cancel never truncates an existing file.
/// With keep_broken, a partial stream is renamed into place instead.
fn stream_entry_to(
    archive: &Path,
    index: usize,
    dest: &Path,
    target: &Path,
    keep_broken: bool,
) -> Result<(), String> {
    ensure_safe_parent(dest, target)?;
    if let Ok(md) = std::fs::symlink_metadata(target) {
        if is_reparse_point(&target.to_path_buf()) {
            return Err(format!("refusing to write through link {}", target.display()));
        }
        if md.is_dir() {
            return Err(format!("{} is a folder", target.display()));
        }
    }
    let tmp = unique_sibling_temp(target, "extract");
    let result = (|| -> Result<(), String> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        let mut out = std::io::BufWriter::new(file);
        match crate::copy_entry_by_index(archive, index, &mut out) {
            Ok(_) => {}
            Err(e) => {
                let _ = out.flush();
                drop(out);
                if keep_broken && !crate::cancel_requested() {
                    if is_reparse_point(&target.to_path_buf()) {
                        let _ = std::fs::remove_file(&tmp);
                    } else {
                        let _ = std::fs::rename(&tmp, target);
                    }
                    return Err(format!("{e} (broken file kept)"));
                }
                let _ = std::fs::remove_file(&tmp);
                return Err(e.to_string());
            }
        }
        out.flush().map_err(|e| e.to_string())?;
        out.get_ref().sync_all().map_err(|e| e.to_string())?;
        drop(out);
        if is_reparse_point(&target.to_path_buf()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("refusing to write through link {}", target.display()));
        }
        std::fs::rename(&tmp, target).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
fn file_mtime_string(path: &Path) -> String {
    let secs = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    crate::fmt_unix_time(secs)
}

/// Extract the given entries (by index, duplicates included) into
/// `dest`, streaming each via sibling temp + rename, never writing
/// through a symlink/junction ancestor or final component.
fn extract_selected(
    archive: &PathBuf,
    dest: &PathBuf,
    entries: &[EntryInfo],
    update_mode: usize,
    overwrite: &str,
    keep_broken: bool,
) -> Result<usize, String> {
    std::fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    let mut done = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let mut written: HashSet<PathBuf> = HashSet::new();
    for entry in entries {
        if crate::cancel_requested() {
            return Err("Cancelled.".into());
        }
        let Some(mut target) = safe_extract_target(dest, &entry.name) else {
            errors.push(format!("{}: unsafe path", entry.name));
            continue;
        };
        let exists = std::fs::symlink_metadata(&target).is_ok();
        let just_written = written.contains(&target);
        if update_mode == 2 && !exists {
            continue; // freshen: only existing files
        }
        if update_mode != 0 && exists && !just_written {
            if is_reparse_point(&target) {
                errors.push(format!("{}: destination is a link", entry.name));
                continue;
            }
            let existing = file_mtime_string(&target);
            if !entry.modified.is_empty() && entry.modified <= existing {
                continue;
            }
        }
        if exists && (update_mode == 0 || just_written) {
            match overwrite {
                "skip" => continue,
                "rename" => target = unique_target(&target),
                _ => {}
            }
        }
        match stream_entry_to(archive, entry.index, dest, &target, keep_broken) {
            Ok(()) => {
                written.insert(target);
                done += 1;
            }
            Err(e) => errors.push(format!("{}: {e}", entry.name)),
        }
    }
    if errors.is_empty() {
        Ok(done)
    } else {
        Err(format!(
            "Extracted {done} files, {} error(s): {}",
            errors.len(),
            errors.join("; ")
        ))
    }
}

/// Stream one entry by index to a temp file for viewing/printing.
/// Returns (temp dir to track for cleanup, file path, and
/// the file identity the caller verifies before opening).
fn view_entry_by_index(
    archive: &Path,
    entry: &EntryInfo,
    reuse_file: Option<&Path>,
    reuse_dir_identity: Option<(u64, u64)>,
    open: bool,
) -> Result<(PathBuf, PathBuf, Option<(u64, u64)>), String> {
    let base = entry
        .name
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or("entry")
        .to_string();
    if safe_extract_target(&PathBuf::from("."), &base).is_none() {
        return Err(format!("unsafe entry name {base}"));
    }
    if open {
        let ext = base.rsplit('.').next().unwrap_or("").to_lowercase();
        if ["exe", "bat", "cmd", "com", "scr", "msi", "ps1", "vbs", "js", "sh", "appimage"]
            .contains(&ext.as_str())
        {
            return Err(format!(
                "refusing to auto-open executable entry {base}; extract it explicitly if you trust it"
            ));
        }
    }
    let (dir, out) = match reuse_file
        .and_then(|prev| crate::reuse_view_dir(prev, &base, reuse_dir_identity))
    {
        Some(dir) => {
            // Reuse viewer: same temp file path, replaced atomically,
            // so the already-open viewer reloads the new content.
            // A folder holding extra files refuses reuse.
            let out = dir.join(&base);
            (dir, out)
        }
        None => {
            let dir = unique_temp_dir("view")?;
            let out = dir.join(&base);
            (dir, out)
        }
    };
    stream_entry_to(archive, entry.index, &dir, &out, false)?;
    let identity = crate::stable_file_identity(&out);
    if open {
        if !crate::file_identity_matches(&out, identity) {
            return Err(format!(
                "the viewed file changed before it could be opened: {}",
                out.display()
            ));
        }
        crate::open_with_system(&out).map_err(|e| e.to_string())?;
    }
    Ok((dir, out, identity))
}

fn set_archive_mtime_latest(out: &Path, files: &[PathBuf]) -> Result<(), String> {
    let latest = files
        .iter()
        .filter_map(|f| std::fs::metadata(f).and_then(|m| m.modified()).ok())
        .max()
        .ok_or_else(|| "no input timestamps".to_string())?;
    let secs = latest
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    #[cfg(unix)]
    {
        #[repr(C)]
        struct Timespec {
            tv_sec: i64,
            tv_nsec: i64,
        }
        extern "C" {
            fn utimensat(
                dirfd: i32,
                path: *const std::ffi::c_char,
                times: *const Timespec,
                flags: i32,
            ) -> i32;
        }
        let c_path = std::ffi::CString::new(out.as_os_str().as_encoded_bytes())
            .map_err(|_| "bad archive path".to_string())?;
        let times = [
            Timespec { tv_sec: secs, tv_nsec: 0 },
            Timespec { tv_sec: secs, tv_nsec: 0 },
        ];
        let rc = unsafe { utimensat(-100, c_path.as_ptr(), times.as_ptr(), 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = secs;
        Err("setting archive time is not supported on this platform".into())
    }
}

/// Archive comment through the core, which dispatches on
/// the detected format and hides the ZIP lock marker. A raw
/// tail scan for an end record would forge a comment for
/// other formats from appended or inner ZIP data.
fn archive_comment_text(path: &Path) -> String {
    crate::get_comment(path)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Move a file, falling back to copy+remove across filesystems. The
/// source is removed only after the copy is complete.
fn move_file(src: &Path, dst: &Path) -> Result<(), String> {
    if std::fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    let tmp = unique_sibling_temp(dst, "move");
    let result = (|| -> Result<(), String> {
        let mut input = std::fs::File::open(src).map_err(|e| e.to_string())?;
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        std::io::copy(&mut input, &mut out).map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
        out.sync_all().map_err(|e| e.to_string())?;
        drop(out);
        std::fs::rename(&tmp, dst).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return result;
    }
    std::fs::remove_file(src).map_err(|e| e.to_string())
}
fn volume_part_files(dir: &Path, file_name: &str) -> Vec<PathBuf> {
    // All volume namings (byte-split .NNN, native .partN.rar,
    // old .rNN, recovery .rev): matching only .NNN made RAR
    // volume creation report "no parts" and left the previous
    // set's parts stale when recreating smaller.
    crate::existing_volume_files(&dir.join(file_name))
}
/// Create an archive without ever destroying an existing target (or
/// volume set) on failure/cancel: build in a sibling temp (volumes:
/// a sibling temp directory), then move into place with rollback.
/// A target inside an input folder is first moved aside outside the
/// input so it is neither included nor overwritten during the build;
/// the temp build file itself is excluded by the core as the archive.
fn create_archive_preserving(
    out: &Path,
    inputs: &[String],
    input_files: &[PathBuf],
    volume: bool,
) -> Result<(), String> {
    let parent = out
        .parent()
        .map(|p| p.to_path_buf())
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
    let file_name = out
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive.zip".to_string());
    if volume {
        let tmp_dir = parent.join(format!(".rustrar-vol-{}", unique_suffix()));
        std::fs::create_dir(&tmp_dir).map_err(|e| e.to_string())?;
        let build = tmp_dir.join(&file_name);
        let result = crate::create_archive(&build, inputs).map_err(|e| e.to_string());
        let result = result.and_then(|()| {
            if crate::cancel_requested() {
                return Err("Cancelled.".to_string());
            }
            let new_parts = volume_part_files(&tmp_dir, &file_name);
            if new_parts.is_empty() {
                return Err("volume creation produced no parts".into());
            }
            // Back up the existing target + old volume set, move the
            // new parts in, roll back on any failure.
            let backup_dir = parent.join(format!(".rustrar-backup-{}", unique_suffix()));
            std::fs::create_dir(&backup_dir).map_err(|e| e.to_string())?;
            let mut backed_up: Vec<(PathBuf, PathBuf)> = Vec::new();
            let mut old_files = volume_part_files(&parent, &file_name);
            if std::fs::symlink_metadata(out).is_ok() {
                old_files.push(out.to_path_buf());
            }
            let mut move_result: Result<(), String> = Ok(());
            for old in &old_files {
                let name = old.file_name().unwrap_or_default().to_os_string();
                let dst = backup_dir.join(&name);
                match move_file(old, &dst) {
                    Ok(()) => backed_up.push((dst, old.clone())),
                    Err(e) => {
                        move_result = Err(e);
                        break;
                    }
                }
            }
            let mut placed: Vec<PathBuf> = Vec::new();
            if move_result.is_ok() {
                for part in &new_parts {
                    if crate::cancel_requested() {
                        move_result = Err("Cancelled.".into());
                        break;
                    }
                    let name = part.file_name().unwrap_or_default().to_os_string();
                    let dst = parent.join(&name);
                    match move_file(part, &dst) {
                        Ok(()) => placed.push(dst),
                        Err(e) => {
                            move_result = Err(e);
                            break;
                        }
                    }
                }
            }
            if let Err(e) = move_result {
                for p in &placed {
                    let _ = std::fs::remove_file(p);
                }
                for (src, dst) in &backed_up {
                    let _ = move_file(src, dst);
                }
                remove_temp_tree(&backup_dir, false);
                return Err(e);
            }
            remove_temp_tree(&backup_dir, false);
            Ok(())
        });
        remove_temp_tree(&tmp_dir, false);
        return result;
    }
    let target_in_input = input_files.iter().any(|input| {
        input.is_dir() && path_is_within(&out.to_path_buf(), input)
    });
    let mut backup: Option<(PathBuf, PathBuf)> = None;
    if target_in_input && std::fs::symlink_metadata(out).is_ok() {
        let backup_dir = unique_temp_dir("target-backup")?;
        let backup_file = backup_dir.join(&file_name);
        move_file(out, &backup_file)?;
        backup = Some((backup_dir, backup_file));
    }
    let build_target = unique_sibling_named(out, "create");
    let result = crate::create_archive(&build_target, inputs)
        .map_err(|e| e.to_string())
        .and_then(|()| {
            if crate::cancel_requested() {
                let _ = std::fs::remove_file(&build_target);
                // SFX builds leave a .zip payload sibling on cancel.
                let _ = std::fs::remove_file(build_target.with_extension("zip"));
                return Err("Cancelled.".to_string());
            }
            move_file(&build_target, out)
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&build_target);
        let _ = std::fs::remove_file(build_target.with_extension("zip"));
        if let Some((backup_dir, backup_file)) = &backup {
            if std::fs::symlink_metadata(out).is_err() {
                let _ = move_file(backup_file, out);
            }
            remove_temp_tree(backup_dir, false);
        }
    } else if let Some((backup_dir, _)) = &backup {
        remove_temp_tree(backup_dir, false);
    }
    result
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
        // Default profile seeds the session (full snapshot).
        let default_profile = crate::load_settings().default_profile;
        if !default_profile.is_empty() {
            let _ = crate::profile_apply(&default_profile, true);
        }
        let settings = crate::load_settings();
        let extra = load_extra();
        let get = |k: &str| extra.get(k).cloned().unwrap_or_default();
        let flag = |k: &str| get(k) == "1";
        // No env vars are set here: each operation applies an explicit
        // snapshot (see env_snapshot) and restores the previous values.
        Self {
            archive: None,
            archive_identity: None,
            entries: Vec::new(),
            status: "Ready".into(),
            // Inherited password (scrubbed from the environment into
            // the core store at startup) is shown masked in the field,
            // never applied silently behind an empty field.
            password: crate::password().unwrap_or_default(),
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
            message: None,
            show_set_password: false,
            set_password_confirm: String::new(),
            show_find: false,
            wizard: false,
            wizard_step: 0,
            wizard_files: Vec::new(),
            wizard_out: format!(
                "archive.{}",
                crate::ADD_FORMATS[crate::add_format_index(&get("default_format"))].1
            ),
            wizard_estimate: String::new(),
            address: String::new(),
            sort_by_size: false,
            title_set: String::new(),
            textures: HashMap::new(),
            settings_tab: 0,
            show_add: false,
            add_files_pending: Vec::new(),
            add_name: format!(
                "archive.{}",
                crate::ADD_FORMATS[crate::add_format_index(&get("default_format"))].1
            ),
            add_format: crate::add_format_index(&get("default_format")),
            default_format: crate::add_format_index(&get("default_format")),
            add_update_mode: settings.update_mode.min(3),
            add_delete_after: false,
            add_sfx: false,
            add_sfx_title: String::new(),
            add_sfx_text: String::new(),
            add_sfx_license_title: String::new(),
            add_sfx_license: String::new(),
            add_sfx_path: String::new(),
            add_sfx_setup: String::new(),
            add_sfx_silent: false,
            add_sfx_overwrite: 0,
            add_sfx_tempmode: false,
            add_sfx_temp_question: String::new(),
            add_sfx_temp_title: String::new(),
            add_sfx_shortcuts: String::new(),
            add_sfx_icon: String::new(),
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
            reuse_password: flag("reuse_password"),
            dictionary: get("dictionary").parse().unwrap_or(9usize).min(20),
            estimate_first: flag("estimate_first"),
            reuse_viewer: flag("reuse_viewer"),
            cascaded_menus: get("cascaded_menus") != "0",
            menu_icons: get("menu_icons") != "0",
            dark_theme: get("theme") == "dark",
            wipe_temp: flag("wipe_temp"),
            priority: get("priority").parse().unwrap_or(1usize).min(2),
            temp_folder: get("temp_folder"),
            viewer_program: get("viewer_program"),
            default_extract_folder: get("default_extract_folder"),
            flat_view: flag("flat_view"),
            details_view: get("details_view") != "0",
            tree_mode: get("tree_mode").parse().unwrap_or(0usize).min(2),
            encoding: {
                let e = get("name_encoding");
                if e.is_empty() { "autodetect".into() } else { e }
            },
            favorites: load_lines("favorites.txt"),
            recent: load_lines("recent.txt"),
            browse_dir: None,
            view_temps: Vec::new(),
            last_view_file: None,
            password_bound: None,
            show_rename: false,
            rename_old: String::new(),
            rename_new: String::new(),
            rename_extra: 0,
            rename_confirm_dup: false,
            rename_archive: None,
            rename_identity: None,
            pending_delete: None,
            delete_extra: 0,
            delete_archive: None,
            delete_identity: None,
            show_comment: false,
            comment_text: String::new(),
            comment_archive: None,
            comment_identity: None,
            info_window: None,
            show_favorites: false,
            show_themes: false,
            show_passwords: false,
            vault_master: String::new(),
            vault_master_confirm: String::new(),
            vault_names: Vec::new(),
            vault_unlocked: false,
            vault_new_name: String::new(),
            vault_new_password: String::new(),
            vault_new_master: String::new(),
            vault_new_master_confirm: String::new(),
            add_tab: 0,
            add_estimate: String::new(),
            add_estimate_shown: false,
            add_volume: String::new(),
            add_encrypt_names: flag("encrypt_names"),
            add_blake2: get("checksum") == "BLAKE2",
            add_quick_open: flag("quick_open"),
            add_threads: get("threads"),
            add_path_mode: get("path_mode").parse().unwrap_or(0),
            add_comment: String::new(),
            add_name_mask: {
                let m = get("name_mask");
                if m.is_empty() { "backup-%Y-%M-%D".into() } else { m }
            },
            add_use_mask: flag("name_by_mask"),
            add_time_latest: false,
            extract_display_explorer: flag("display_explorer"),
            extract_confirm_overwrite: false,
            extract_tab: 0,
            extract_selected_only: false,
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
        // Defer while an operation runs: the core re-reads the
        // settings file for some defaults mid-operation, so a
        // settings edit must not land under a running worker.
        // The dirty mark stays; update() retries after the job.
        if self.job.is_some() { return; }
        self.settings_dirty_since = None;
        let _ = crate::save_settings(&self.current_settings());
        let flag = |b: bool| if b { "1" } else { "0" };
        let extra_result = extra_set_result(&[
            (
                "default_format",
                crate::ADD_FORMATS[self.default_format.min(7)].2,
            ),
            ("reuse_password", flag(self.reuse_password)),
            ("dictionary", &self.dictionary.to_string()),
            (
                "dictionary_bytes",
                &DICTIONARY_BYTES[self.dictionary.min(20)].to_string(),
            ),
            ("estimate_first", flag(self.estimate_first)),
            ("reuse_viewer", flag(self.reuse_viewer)),
            ("cascaded_menus", flag(self.cascaded_menus)),
            ("menu_icons", flag(self.menu_icons)),
            ("theme", if self.dark_theme { "dark" } else { "default" }),
            ("wipe_temp", flag(self.wipe_temp)),
            ("priority", &self.priority.to_string()),
            ("temp_folder", self.temp_folder.trim()),
            ("viewer_program", self.viewer_program.trim()),
            (
                "default_extract_folder",
                self.default_extract_folder.trim(),
            ),
            ("flat_view", flag(self.flat_view)),
            ("details_view", flag(self.details_view)),
            ("tree_mode", &self.tree_mode.to_string()),
            ("name_encoding", &self.encoding),
            ("encrypt_names", flag(self.add_encrypt_names)),
            ("checksum", if self.add_blake2 { "BLAKE2" } else { "CRC32" }),
            ("quick_open", flag(self.add_quick_open)),
            ("threads", self.add_threads.trim()),
            ("path_mode", &self.add_path_mode.to_string()),
            ("name_mask", &self.add_name_mask),
            ("name_by_mask", flag(self.add_use_mask)),
            ("display_explorer", flag(self.extract_display_explorer)),
        ]);
        if let Err(e) = extra_result {
            self.status = format!("Settings not saved: {e}");
        }
    }
    fn apply_priority(&mut self) {
        // Low / Normal / High via setpriority on Unix. Raising
        // priority usually needs privileges; report honestly.
        #[cfg(unix)]
        {
            extern "C" {
                fn setpriority(which: i32, who: u32, prio: i32) -> i32;
            }
            let nice = [10, 0, -5][self.priority.min(2)];
            let rc = unsafe { setpriority(0, 0, nice) };
            if rc != 0 && self.priority == 2 {
                self.status =
                    "High priority needs elevated privileges; keeping current priority".into();
            }
        }
    }
    fn cleanup_view_temps(&mut self) {
        for ( dir, identity) in self.view_temps.drain(..) {
            crate::remove_temp_tree_id(&dir, identity, self.wipe_temp);
        }
        self.last_view_file = None;
    }

    /// Env snapshot for one operation, taken from the current UI state.
    /// `extra` entries win over the defaults (e.g. RUSTAR_FORCE for an
    /// overwrite the user already confirmed).
    fn env_snapshot(&self, extra: &[(&'static str, Option<String>)]) -> OpEnv {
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
                "RUSTAR_DICTIONARY",
                Some(DICTIONARY_BYTES[self.dictionary.min(20)].to_string()),
            ),
            ("RUSTAR_NAME_ENCODING", Some(self.encoding.clone())),
            ("RUSTAR_FORCE", None),
            ("RUSTAR_SFX", None),
            ("RUSTAR_KB", None),
            ("RUSTAR_HP", None),
            ("RUSTAR_VOLUME", None),
            ("RUSTAR_THREADS", None),
            ("RUSTAR_EP", None),
            ("RUSTAR_AG", None),
            ("RUSTAR_RECURSE", None),
            ("RUSTAR_WILDCARD_INPUTS", None),
            ("RUSTAR_XCL", None),
            ("RUSTAR_INCL", None),
            ("RUSTAR_SL", None),
            ("RUSTAR_SM", None),
            ("RUSTAR_TA", None),
            ("RUSTAR_TB", None),
            ("RUSTAR_AP", None),
            ("RUSTAR_ED", None),
            ("RUSTAR_TL", None),
            ("RUSTAR_DF", None),
            ("RUSTAR_CASE", None),
            ("RUSTAR_TK", None),
            ("RUSTAR_MS", None),
            ("RUSTAR_CFG_OFF", None),
            ("RUSTAR_QUIET", None),
            ("RUSTAR_INUL", None),
            ("RUSTAR_IDC", None),
            ("RUSTAR_ILOG", None),
            ("RUSTAR_WORKDIR", None),
            ("RUSTAR_RI", None),
            ("RUSTAR_RI_SLEEP", None),
            ("RUSTAR_SI", None),
            ("RUSTAR_SO", None),
            ("RUSTAR_C_OFF", None),
            ("RUSTAR_OL", None),
            ("RUSTAR_OP", None),
            ("RUSTAR_OH", None),
            ("RUSTAR_AD", None),
            ("RUSTAR_AS", None),
            ("RUSTAR_AI", None),
            ("RUSTAR_DS", None),
            ("RUSTAR_VER", None),
            ("RUSTAR_TS", None),
            ("RUSTAR_DELETE_MODE", None),
            ("RUSTAR_SC_G", None),
            ("RUSTAR_SC_L", None),
            ("RUSTAR_SC_C", None),
            ("RUSTAR_EN", None),
            ("RUSTAR_RV", None),
            ("RUSTAR_RR", None),
            ("RUSTAR_HT", None),
            ("RUSTAR_QO", None),
            ("RUSTAR_SOLID_PAR", None),
            ("RUSTAR_VP", None),
            ("RUSTAR_VN", None),
            ("RUSTAR_ISND", None),
            ("RUSTAR_AC", None),
            ("RUSTAR_AO", None),
            ("RUSTAR_DH", None),
            ("RUSTAR_OC", None),
            ("RUSTAR_IEML", None),
            ("RUSTAR_OI", None),
            ("RUSTAR_OS", None),
            ("RUSTAR_OW", None),
            ("RUSTAR_SFX_TITLE", None),
            ("RUSTAR_SFX_TEXT", None),
            ("RUSTAR_SFX_PATH", None),
            ("RUSTAR_SFX_SETUP", None),
            ("RUSTAR_SFX_SILENT", None),
            ("RUSTAR_SFX_OVERWRITE", None),
            ("RUSTAR_SFX_LICENSE", None),
            ("RUSTAR_SFX_LICENSE_TITLE", None),
            ("RUSTAR_SFX_SHORTCUTS", None),
            ("RUSTAR_SFX_ICON", None),
            ("RUSTAR_SFX_TEMPMODE", None),
            ("RUSTAR_SFX_TEMP_QUESTION", None),
            ("RUSTAR_SFX_TEMP_TITLE", None),
            ("RUSTAR_SFX_FORMAT", None),
            ("RUSTAR_SFX_CLEAR", None),
            ("RUSTAR_AF", None),
            // Post-create steps are driven by the dialog, never by
            // a leaked session value (which would double-apply).
            ("RUSTAR_COMMENT_TEXT", None),
            ("RUSTAR_COMMENT_FILE", None),
            ("RUSTAR_COMMENT_STDIN", None),
            ("RUSTAR_COMMENT_BYTES_FILE", None),
            ("RUSTAR_LOCK", None),
            ("RUSTAR_TEST_AFTER", None),
            ("RUSTAR_UPDATE", None),
            ("RUSTAR_FRESHEN", None),
            ("RUSTAR_EXTRACT_GATE", None),
            // Every other operation variable the core reads:
            // a leaked session value must never resurrect into
            // a GUI operation (fake recovery/quick-open state,
            // stale limits, carried ini switches, and so on).
            ("RUSTAR_AG_BEFORE", None),
            ("RUSTAR_AM", None),
            ("RUSTAR_CLI_ADD", None),
            ("RUSTAR_CP", None),
            ("RUSTAR_DA", None),
            ("RUSTAR_DICT", None),
            ("RUSTAR_DICT_X", None),
            ("RUSTAR_DICT_X_LIMIT", None),
            ("RUSTAR_EATTR", None),
            ("RUSTAR_FILES_ONLY", None),
            ("RUSTAR_FORCE_ADD", None),
            ("RUSTAR_FRESHEN_ADD", None),
            ("RUSTAR_HENC_ENCRYPT_AFTER_POST", None),
            ("RUSTAR_HENC_PLAIN_TMP", None),
            ("RUSTAR_IADM", None),
            ("RUSTAR_IDN", None),
            ("RUSTAR_IERR_STDERR", None),
            ("RUSTAR_IICON", None),
            ("RUSTAR_IIMG", None),
            ("RUSTAR_IOFF", None),
            ("RUSTAR_IVER", None),
            ("RUSTAR_LIM", None),
            ("RUSTAR_LIM_DEADLINE", None),
            ("RUSTAR_LIM_DISK", None),
            ("RUSTAR_LIM_MEM", None),
            ("RUSTAR_LISTFILES", None),
            ("RUSTAR_LOG", None),
            ("RUSTAR_MA", None),
            ("RUSTAR_MAX_DICT_EXTRACT_GB", None),
            ("RUSTAR_MAX_TOTAL_BYTES", None),
            ("RUSTAR_MC", None),
            ("RUSTAR_ME", None),
            ("RUSTAR_MES", None),
            ("RUSTAR_MLP", None),
            ("RUSTAR_MOTW_MODE", None),
            ("RUSTAR_MOTW_TYPES", None),
            ("RUSTAR_MOTW_ZONE_ONLY", None),
            ("RUSTAR_NOPE_X", None),
            ("RUSTAR_OI_MIN", None),
            ("RUSTAR_OI_MODE", None),
            ("RUSTAR_OM", None),
            ("RUSTAR_ONI", None),
            ("RUSTAR_OPEN", None),
            ("RUSTAR_POST_ACTIVE", None),
            ("RUSTAR_POST_DONE", None),
            ("RUSTAR_PRESERVE_QO", None),
            ("RUSTAR_PRESERVE_RR", None),
            ("RUSTAR_PROHIBITED_ENABLED", None),
            ("RUSTAR_PROHIBITED_TYPES", None),
            ("RUSTAR_SFX_ADMIN", None),
            ("RUSTAR_SFX_MODULE", None),
            ("RUSTAR_SV", None),
            ("RUSTAR_TIME_SEL", None),
            ("RUSTAR_TK_DATE", None),
            ("RUSTAR_TL_MTIME", None),
            ("RUSTAR_VD", None),
            ("RUSTAR_VD_ACTIVE", None),
            ("RUSTAR_VOLUME_ACTIVE", None),
            ("RUSTAR_VOLUME_AUTO", None),
            ("RUSTAR_VOLUME_LIST", None),
            ("RUSTAR_VOLUME_TMP_POST", None),
            ("RUSTAR_EP4", None),
            ("RUSTAR_LARGE_MEMORY_PAGES", None),
            ("RUSTAR_RAR_FILTERS", None),
        ];
        for (k, v) in extra {
            if let Some(slot) = snap.iter_mut().find(|(key, _)| key == k) {
                slot.1 = v.clone();
            } else {
                snap.push((k, v.clone()));
            }
        }
        // The explicit None entries above duplicate the
        // canonical cleared set; keeping them would override
        // the settings projection layered underneath. Only
        // values and caller-named extras travel as vars.
        snap.retain(|(k, v)| {
            v.is_some() || extra.iter().any(|(extra_key, _)| extra_key == k)
        });
        // Persisted settings projection, from the shared core
        // table, as in the other front end.
        let extra_map = load_extra();
        let settings: EnvSnapshot = SETTINGS_ENV_PROJECTION
            .iter()
            .map(|(key, env_key)| (*env_key, extra_map.get(*key).cloned()))
            .collect();
        OpEnv {
            vars: snap,
            settings,
            password: if self.password.is_empty() {
                None
            } else {
                Some(self.password.clone())
            },
            keep_password: self.reuse_password && !self.password.is_empty(),
        }
    }

    /// Snapshot without the Add dialog's compression choices,
    /// for operations that repack an existing archive (rename):
    /// injecting the current level/method/dictionary/encoding
    /// would silently recompress it.
    fn neutral_snapshot(&self) -> OpEnv {
        neutral_op_env(
            if self.password.is_empty() {
                None
            } else {
                Some(self.password.clone())
            },
            self.reuse_password && !self.password.is_empty(),
        )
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
        snapshot: OpEnv,
        work: impl FnOnce() -> Result<JobOutcome, String> + Send + 'static,
    ) -> bool {
        if self.job.is_some() {
            self.status = "Another operation is running; wait for it to finish".into();
            return false;
        }
        // Fresh operation: clear any stale cancel request before the
        // worker starts; the Cancel button sets it mid-flight and the
        // core copy loops poll it between chunks.
        crate::reset_cancel();
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("rustrar-job".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // One job is one operation for the
                    // aggregate derivation budget. The guard
                    // lives on this worker thread so the
                    // thread-scoped 7z budget resets here.
                    let _kdf_operation =
                        crate::KdfOperationGuard::begin();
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
            crate::reset_cancel();
            if cancelled {
                // The worker was asked to stop mid-flight via
                // crate::request_cancel(); its result is discarded and
                // no second operation raced it meanwhile.
                self.status = "Cancelled".into();
                log_line("Cancelled");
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
                    Ok(JobOutcome::View(dir, file, msg)) => {
                        if !self.view_temps.iter().any(|(d, _)| d ==&dir) {
                            let identity = crate::stable_file_identity(&dir);
                            self.view_temps.push((dir, identity));
                        }
                        self.last_view_file = Some(file);
                        log_line(&msg);
                        self.status = msg;
                    }
                    Ok(JobOutcome::Clipboard(dir, paths, msg)) => {
                        ctx.copy_text(paths.join("\n"));
                        let identity = crate::stable_file_identity(&dir);
                        self.view_temps.push((dir, identity));
                        log_line(&msg);
                        self.status = msg;
                    }
                    Ok(JobOutcome::Status(msg)) => {
                        log_line(&msg);
                        self.message = Some(("RustRAR".into(), msg.clone()));
                        self.status = msg;
                    }
                    Err(e) => {
                        log_line(&e);
                        self.message = Some(("RustRAR".into(), e.clone()));
                        self.status = e;
                    }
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
        // Reuse-password off: a password bound to a different archive
        // is dropped before listing this one; an unbound password
        // (typed before opening) binds to the first archive opened.
        if !self.reuse_password {
            if let Some(bound) = &self.password_bound {
                if bound != &path {
                    crate::wipe_string(&mut self.password);
                    self.password_bound = None;
                }
            }
        }
        if self.archive.as_ref() != Some(&path) {
            self.cleanup_view_temps();
        }
        let snapshot = self.env_snapshot(&[]);
        let listed = with_env(&snapshot, || crate::list_entry_infos_snapshot(&path));
        match listed {
            Ok((entries, identity)) => {
                if self.archive.as_ref() != Some(&path)
                    || self.archive_identity != Some(identity)
                {
                    self.clear_archive_dialogs();
                }
                self.status = format!("{} entries", entries.len());
                self.entries = entries;
                self.archive_identity = Some(identity);
                self.address = path.display().to_string();
                if !self.password.is_empty() && self.password_bound.is_none() {
                    self.password_bound = Some(path.clone());
                }
                let key = path.display().to_string();
                self.recent.retain(|r| r != &key);
                self.recent.insert(0, key);
                self.recent.truncate(12);
                let _ = save_lines("recent.txt", &self.recent);
                log_line(&format!("Opened {}", path.display()));
                self.archive = Some(path);
                self.current_dir.clear();
                self.search.clear();
                self.selected.clear();
            }
            Err(e) => {
                // Never leave the previous archive loaded on failure:
                // Extract/Test would silently act on the old archive.
                self.clear_archive_dialogs();
                self.archive = None;
                self.archive_identity = None;
                self.entries.clear();
                self.selected.clear();
                self.current_dir.clear();
                self.status = format!("Cannot open {}: {e}", path.display());
            }
        }
    }

    #[allow(dead_code)] // wired via menu in win32; egui keeps parity
    fn close_archive(&mut self) {
        if self.busy() {
            return;
        }
        self.cleanup_view_temps();
        if !self.reuse_password {
            crate::wipe_string(&mut self.password);
            self.password_bound = None;
            crate::set_password(None);
        }
        self.clear_archive_dialogs();
        self.archive = None;
        self.archive_identity = None;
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
        self.wizard_out = format!(
            "archive.{}",
            crate::ADD_FORMATS[self.default_format.min(7)].1
        );
        self.wizard_estimate.clear();
        self.wizard_confirm_overwrite = false;
    }

    fn open_dialog(&mut self) {
        if self.busy() {
            return;
        }
        let mut dialog = rfd::FileDialog::new().add_filter(
            "Archives",
            &[
                "zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst", "cab", "arj", "lzh", "lha",
                "lz", "uue", "uu", "z", "iso", "udf",
            ],
        );
        if let Some(dir) = &self.browse_dir {
            dialog = dialog.set_directory(dir);
        }
        if let Some(p) = dialog.pick_file() {
            self.open(p);
        }
    }

    /// Entries matching the current selection (a selected folder means
    /// everything under it, with a real path-boundary check so folder
    /// "a" never matches "abc/..."). Duplicate names collapse to one.
    /// Entry indices the selection expands to: a file row is exactly
    /// its index (duplicates independent); a folder row (synthesized
    /// or explicit) is every file under its prefix, each duplicate
    /// counted separately.
    fn selected_entry_indices(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = Vec::new();
        let mut seen: HashSet<usize> = HashSet::new();
        for key in &self.selected {
            match key {
                RowKey::Entry(index) => {
                    if let Some(e) = self.entries.iter().find(|e| e.index == *index) {
                        if e.is_dir {
                            let prefix = format!("{}/", e.name.trim_end_matches('/'));
                            for x in &self.entries {
                                if !x.is_dir
                                    && x.name.starts_with(&prefix)
                                    && seen.insert(x.index)
                                {
                                    indices.push(x.index);
                                }
                            }
                        } else if seen.insert(e.index) {
                            indices.push(e.index);
                        }
                    }
                }
                RowKey::Folder(prefix) => {
                    for x in &self.entries {
                        if !x.is_dir && x.name.starts_with(prefix.as_str()) && seen.insert(x.index)
                        {
                            indices.push(x.index);
                        }
                    }
                }
            }
        }
        indices.sort_unstable();
        indices
    }
    fn selected_entries(&self) -> Vec<EntryInfo> {
        let indices: HashSet<usize> = self.selected_entry_indices().into_iter().collect();
        self.entries
            .iter()
            .filter(|e| indices.contains(&e.index))
            .cloned()
            .collect()
    }
    /// Names behind the selected rows (for copy-names and the
    /// name-based core delete/rename, which need a duplicate guard).
    fn selected_row_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for key in &self.selected {
            let name = match key {
                RowKey::Entry(index) => self
                    .entries
                    .iter()
                    .find(|e| e.index == *index)
                    .map(|e| e.name.clone()),
                RowKey::Folder(prefix) => Some(prefix.clone()),
            };
            if let Some(name) = name {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        names.sort();
        names
    }
    /// How many entries a name-based operation on `names` would affect
    /// beyond the selected indices (unselected duplicates/subtree).
    fn name_op_extra(&self, names: &[String]) -> usize {
        let intended: HashSet<usize> = {
            let mut set: HashSet<usize> =
                self.selected_entry_indices().into_iter().collect();
            // Directory entries under a selected folder are intended.
            for key in &self.selected {
                let prefix = match key {
                    RowKey::Folder(p) => Some(p.clone()),
                    RowKey::Entry(i) => self
                        .entries
                        .iter()
                        .find(|e| e.index == *i && e.is_dir)
                        .map(|e| format!("{}/", e.name.trim_end_matches('/'))),
                };
                if let Some(prefix) = prefix {
                    for e in &self.entries {
                        if e.name.starts_with(&prefix) {
                            set.insert(e.index);
                        }
                    }
                }
                if let RowKey::Entry(i) = key {
                    set.insert(*i);
                }
            }
            set
        };
        self.entries
            .iter()
            .filter(|e| {
                names.iter().any(|t| {
                    let t = t.trim_end_matches('/');
                    e.name.trim_end_matches('/') == t
                        || e.name.starts_with(&format!("{t}/"))
                }) && !intended.contains(&e.index)
            })
            .count()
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
        self.spawn_extract_opts(p, dest, selected_only, keep_broken, 0, false)
    }
    fn spawn_extract_opts(
        &mut self,
        p: PathBuf,
        dest: PathBuf,
        selected_only: bool,
        keep_broken: bool,
        update_mode: usize,
        display_explorer: bool,
    ) -> bool {
        let entries = if selected_only {
            self.selected_entries()
        } else {
            Vec::new()
        };
        if selected_only && entries.is_empty() {
            self.status = "Select entries to extract".into();
            return false;
        }
        let overwrite = self.overwrite_mode.clone();
        let snapshot = self.env_snapshot(&[(
            "RUSTAR_KB",
            if keep_broken { Some("1".into()) } else { None },
        )]);
        self.spawn_job("Extracting", snapshot, move || {
            let result = if selected_only || update_mode != 0 || keep_broken {
                let all: Vec<EntryInfo> = if selected_only {
                    entries
                } else {
                    crate::list_entry_infos(&p)
                        .map_err(|e| format!("Extract failed: {e}"))?
                        .into_iter()
                        .filter(|e| !e.is_dir)
                        .collect()
                };
                extract_selected(&p, &dest, &all, update_mode, &overwrite, keep_broken)
                    .map(|n| format!("Extracted {n} files to {}", dest.display()))
                    .map_err(|e| format!("Extract failed: {e}"))
            } else {
                crate::extract(&p, dest.clone(), true)
                    .map(|()| format!("Extracted to {}", dest.display()))
                    .map_err(|e| format!("Extract failed: {e}"))
            };
            match result {
                Ok(msg) => {
                    if display_explorer {
                        let _ = crate::open_with_system(&dest);
                    }
                    Ok(JobOutcome::Status(msg))
                }
                Err(e) => Err(e),
            }
        })
    }

    #[allow(dead_code)]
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

    fn first_selected_file(&self) -> Option<EntryInfo> {
        self.selected_entries().into_iter().next()
    }
    fn view_entry(&mut self, entry: EntryInfo, open: bool, print: bool) {
        let Some(p) = self.archive.clone() else { return };
        let reuse = if self.reuse_viewer {
            self.last_view_file.clone()
        } else {
            None
        };
        // Reuse only the tracked folder this process
        // created for the previous view, proven by
        // identity at reuse time.
        let reuse_dir_identity = reuse.as_deref().and_then(|prev| {
            let parent = prev.parent()?;
            self.view_temps
                .iter()
                .find(|(dir, _)| dir == parent)
                .and_then(|(_, identity)| *identity)
        });
        let viewer = self.viewer_program.clone();
        let snapshot = self.env_snapshot(&[]);
        self.spawn_job(if print { "Printing" } else { "Viewing" }, snapshot, move || {
            let (dir, out, identity) = view_entry_by_index(
                &p,
                &entry,
                reuse.as_deref(),
                reuse_dir_identity,
                false,
            )
                .map_err(|e| format!("View failed: {e}"))?;
            if (print || open) && !crate::file_identity_matches(&out, identity) {
                return Err(format!(
                    "View failed: the viewed file changed before it could be opened: {}",
                    out.display()
                ));
            }
            if print {
                // Real print via lpr, waited on. No opener fallback:
                // opening a viewer is not printing, and claiming
                // "Printed" for it would be fake success.
                let mut print_cmd = std::process::Command::new("lpr");
                let status = crate::scrub_external_env(&mut print_cmd)
                    .arg(&out)
                    .status()
                    .map_err(|e| {
                        format!("Print failed: cannot run lpr ({e}); install a print spooler or use View and print from there")
                    })?;
                if !status.success() {
                    return Err(format!("Print failed: lpr exited with {status}"));
                }
                Ok(JobOutcome::View(
                    dir,
                    out.clone(),
                    format!("Printed {}", entry.name),
                ))
            } else if open && !viewer.trim().is_empty() {
                let mut viewer_cmd =
                    std::process::Command::new(viewer.trim());
                crate::scrub_external_env(&mut viewer_cmd)
                    .arg(&out)
                    .spawn()
                    .map_err(|e| format!("Cannot start viewer program: {e}"))?;
                Ok(JobOutcome::View(
                    dir,
                    out.clone(),
                    format!("Opened {}", out.display()),
                ))
            } else if open {
                crate::open_with_system(&out).map_err(|e| format!("View failed: {e}"))?;
                Ok(JobOutcome::View(
                    dir,
                    out.clone(),
                    format!("Opened {}", out.display()),
                ))
            } else {
                Ok(JobOutcome::View(
                    dir,
                    out.clone(),
                    format!("Extracted {}", out.display()),
                ))
            }
        });
    }
    fn view_selected(&mut self) {
        let Some(entry) = self.first_selected_file() else {
            self.status = "Select a file to view".into();
            return;
        };
        self.view_entry(entry, true, false);
    }
    fn print_selected(&mut self) {
        let Some(entry) = self.first_selected_file() else {
            self.status = "Select a file to print".into();
            return;
        };
        self.view_entry(entry, false, true);
    }

    fn delete_selected(&mut self) {
        if self.archive.is_none() {
            return;
        }
        if self.selected.is_empty() {
            self.status = "Select entries to delete".into();
            return;
        }
        let names = self.selected_row_names();
        // Core delete is name-based: unselected duplicates with the
        // same name would be deleted too. Confirm honestly first.
        let extra = self.name_op_extra(&names);
        if extra > 0 {
            self.delete_extra = extra;
            self.delete_archive = self.archive.clone();
            self.delete_identity = self.archive_identity;
            self.pending_delete = Some(names);
            return;
        }
        self.spawn_delete(names);
    }
    fn spawn_delete(&mut self, names: Vec<String>) {
        // A confirmed delete acts on the version the
        // confirmation showed; an immediate delete acts on
        // the loaded version. Either way the worker
        // revalidates before deleting by name.
        // Take the binding either way: a refused confirm
        // must not leave it to bind a later delete.
        let bound_archive = self.delete_archive.take();
        let bound_identity = self.delete_identity.take();
        let (target, identity) = match &bound_archive {
            Some(_) => (bound_archive.as_deref(), bound_identity),
            None => (self.archive.as_deref(), self.archive_identity),
        };
        let Some(p) = self.dialog_target(target, identity) else {
            self.status = "The archive changed since the delete dialog opened; reopen it and delete again".into();
            return;
        };
        let snapshot = self.env_snapshot(&[]);
        self.spawn_job("Deleting", snapshot, move || {
            if crate::archive_identity(&p).ok() != identity {
                return Err(
                    "Delete failed: the archive changed since it was opened; reopen it and delete again"
                        .to_string(),
                );
            }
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
    /// Drop dialog state that names entries of the archive
    /// being left, so a later confirm cannot act on the
    /// archive that replaced it.
    fn clear_archive_dialogs(&mut self) {
        self.show_rename = false;
        self.rename_archive = None;
        self.rename_identity = None;
        self.pending_delete = None;
        self.delete_archive = None;
        self.delete_identity = None;
        self.show_comment = false;
        self.comment_archive = None;
        self.comment_identity = None;
    }
    /// The archive a dialog confirm may act on: only the
    /// one the dialog was opened from, still loaded and
    /// still the same file version.
    fn dialog_target(
        &self,
        dialog_archive: Option<&Path>,
        dialog_identity: Option<crate::ArchiveIdentity>,
    ) -> Option<PathBuf> {
        rename_target_archive(
            dialog_archive,
            dialog_identity,
            self.archive.as_deref(),
            self.archive_identity,
        )
        .map(Path::to_path_buf)
        .filter(|path| {
            crate::archive_identity(path).ok() == dialog_identity
        })
    }
    fn rename_selected(&mut self) {
        // One row only: renaming the first of several
        // selected rows by sorted order would silently
        // leave the rest the user selected untouched.
        if self.selected.len() != 1 {
            self.status = "Select one entry to rename".into();
            return;
        }
        let Some(row_name) = self.selected_row_names().into_iter().next() else {
            self.status = "Select an entry to rename".into();
            return;
        };
        self.rename_old = row_name.trim_end_matches('/').to_string();
        self.rename_new = self.rename_old.clone();
        self.rename_extra = self.name_op_extra(&[row_name]);
        self.rename_confirm_dup = false;
        self.rename_archive = self.archive.clone();
        self.rename_identity = self.archive_identity;
        self.show_rename = true;
    }
    /// The archive a rename confirm may act on: only the
    /// one the dialog was opened from, still loaded and
    /// still the same file version.
    fn rename_target(&self) -> Option<PathBuf> {
        self.dialog_target(
            self.rename_archive.as_deref(),
            self.rename_identity,
        )
    }
    fn comment_selected(&mut self) {
        let Some(p) = self.archive.clone() else { return };
        self.comment_text = archive_comment_text(&p);
        self.comment_archive = Some(p);
        self.comment_identity = self.archive_identity;
        self.show_comment = true;
    }
    fn copy_files_clipboard(&mut self) {
        let Some(p) = self.archive.clone() else { return };
        let entries = self.selected_entries();
        if entries.is_empty() {
            self.status = "Select entries to copy".into();
            return;
        }
        // Extract the selection (by index, duplicates get unique
        // names) to a temp folder on the worker and put the file
        // paths on the clipboard; the temp is tracked for cleanup.
        let wipe = self.wipe_temp;
        let snapshot = self.env_snapshot(&[]);
        self.spawn_job("Copying files", snapshot, move || {
            let dir = unique_temp_dir("clip")
                .map_err(|e| format!("Cannot create temp folder: {e}"))?;
            let mut paths: Vec<String> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            for entry in &entries {
                if crate::cancel_requested() {
                    remove_temp_tree(&dir, wipe);
                    return Err("Cancelled.".into());
                }
                let Some(mut target) = safe_extract_target(&dir, &entry.name) else {
                    errors.push(format!("{}: unsafe path", entry.name));
                    continue;
                };
                if std::fs::symlink_metadata(&target).is_ok() {
                    target = unique_target(&target);
                }
                match stream_entry_to(&p, entry.index, &dir, &target, false) {
                    Ok(()) => paths.push(target.display().to_string()),
                    Err(e) => errors.push(format!("{}: {e}", entry.name)),
                }
            }
            if paths.is_empty() {
                remove_temp_tree(&dir, wipe);
                return Err(format!("Nothing copied: {}", errors.join("; ")));
            }
            let msg = if errors.is_empty() {
                format!("Copied {} files to clipboard", paths.len())
            } else {
                format!(
                    "Copied {} files; errors: {}",
                    paths.len(),
                    errors.join("; ")
                )
            };
            Ok(JobOutcome::Clipboard(dir, paths, msg))
        });
    }
    fn paste_files(&mut self) {
        // Read the clipboard through the platform tool when present.
        let text = ["wl-paste", "xclip", "xsel", "pbpaste"]
            .iter()
            .find_map(|tool| {
                let mut cmd = std::process::Command::new(tool);
                match *tool {
                    "xclip" => {
                        cmd.args(["-selection", "clipboard", "-o"]);
                    }
                    "xsel" => {
                        cmd.args(["--clipboard", "--output"]);
                    }
                    _ => {}
                }
                crate::scrub_external_env(&mut cmd)
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            });
        let Some(text) = text else {
            self.status =
                "Cannot read clipboard (install wl-paste/xclip/xsel, or use Add)".into();
            return;
        };
        let files: Vec<PathBuf> = text
            .lines()
            .map(|l| l.trim().trim_matches('"'))
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let l = l.strip_prefix("file://").unwrap_or(l);
                PathBuf::from(l)
            })
            .filter(|p| p.exists())
            .collect();
        if files.is_empty() {
            self.status = "Clipboard does not contain existing files".into();
            return;
        }
        self.add_files_pending = files;
        self.reset_add_options();
        if let Some(first) = self.add_files_pending.first() {
            let stem = first.file_stem().unwrap_or_default().to_string_lossy();
            self.add_name = format!(
                "{stem}.{}",
                crate::ADD_FORMATS[self.add_format.min(7)].1
            );
        }
        self.show_add = true;
    }

    fn reset_add_options(&mut self) {
        // Per-archive options reset every Add open; only saved
        // profiles/defaults persist, password never carries over.
        self.add_format = self.default_format;
        self.add_delete_after = false;
        self.add_sfx = false;
        self.add_recovery = false;
        self.add_lock = false;
        self.add_test_after = false;
        self.add_encrypt_names = false;
        self.add_volume.clear();
        self.add_threads.clear();
        self.add_comment.clear();
        self.password.clear();
        self.set_password_confirm.clear();
        self.add_tab = 0;
        self.add_estimate_shown = false;
        self.add_estimate.clear();
        self.add_confirm_overwrite = false;
    }

    fn add_files(&mut self) {
        let mut dialog = rfd::FileDialog::new();
        if let Some(dir) = &self.browse_dir {
            dialog = dialog.set_directory(dir);
        }
        if let Some(files) = dialog.pick_files() {
            // GETARC dialog: "Archive name and parameters"
            self.add_files_pending = files;
            self.reset_add_options();
            if let Some(first) = self.add_files_pending.first() {
                let stem = first.file_stem().unwrap_or_default().to_string_lossy();
                self.add_name = format!(
                    "{stem}.{}",
                    crate::ADD_FORMATS[self.add_format.min(7)].1
                );
            }
            self.show_add = true;
        }
    }

    fn open_extract_dialog(&mut self) {
        // GETEXTRPATH dialog: "Extraction path and options"
        if !self.default_extract_folder.trim().is_empty() {
            self.extract_dest = self.default_extract_folder.trim().to_string();
        } else if let Some(p) = &self.archive {
            let parent = p.parent().map(|d| d.to_path_buf()).unwrap_or_default();
            let stem = p.file_stem().unwrap_or_default().to_string_lossy();
            self.extract_dest = parent.join(stem.as_ref()).display().to_string();
        }
        self.extract_confirm_overwrite = false;
        self.show_extract = true;
    }

    fn show_info(&mut self) {
        // Cached entries plus a fresh file size would mix two
        // versions of the archive while a worker rewrites it.
        if self.job.is_some() {
            self.status =
                "An operation is running; wait for it to finish before showing archive information."
                    .into();
            return;
        }
        if let Some(p) = self.archive.clone() {
            // Cached entries pair only with the archive version
            // they were listed from.
            if crate::archive_identity(&p).ok() != self.archive_identity {
                self.status =
                    "The archive changed since it was opened; reopen it before showing archive information."
                        .into();
                return;
            }
            let total: u64 = self.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
            let file_size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            let text = format!(
                "Archive: {}\nFiles: {}\nUnpacked size: {}\nArchive size: {}",
                p.display(),
                self.entries.iter().filter(|e| !e.is_dir).count(),
                human_size(total),
                human_size(file_size)
            );
            self.status = text.replace('\n', "  ");
            self.message = Some(("Archive information".into(), text));
        }
    }

    fn set_theme(&mut self, dark: bool) {
        self.dark_theme = dark;
        self.save_settings();
        self.flush_settings();
        self.status = if dark {
            "Dark theme applied".into()
        } else {
            "Default theme applied".into()
        };
    }
    fn set_encoding(&mut self, encoding: &str) {
        self.encoding = encoding.to_string();
        self.save_settings();
        self.flush_settings();
        self.status = format!("Name encoding: {encoding}");
    }
    fn add_favorite(&mut self) {
        let Some(p) = &self.archive else { return };
        let key = p.display().to_string();
        if !self.favorites.contains(&key) {
            self.favorites.push(key.clone());
            let _ = save_lines("favorites.txt", &self.favorites);
        }
        self.status = format!("Added to favorites: {key}");
    }
    fn generate_report(&mut self) {
        let Some(p) = self.archive.clone() else { return };
        if crate::archive_identity(&p).ok() != self.archive_identity {
            self.status =
                "The archive changed since it was opened; reopen it before generating a report."
                    .into();
            return;
        }
        let Some(out) = rfd::FileDialog::new()
            .add_filter("Text", &["txt"])
            .set_file_name("report.txt")
            .save_file()
        else {
            return;
        };
        let mut text = format!(
            "RustRAR report\nArchive: {}\nEntries: {}\n\nIndex\tName\tSize\tPacked\tModified\tCRC\n",
            p.display(),
            self.entries.len()
        );
        for e in &self.entries {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                e.index,
                e.name,
                e.size,
                e.packed.map(|v| v.to_string()).unwrap_or_default(),
                e.modified,
                e.crc.map(|v| format!("{v:08X}")).unwrap_or_default()
            ));
        }
        match std::fs::write(&out, text) {
            Ok(()) => self.status = format!("Report written to {}", out.display()),
            Err(e) => self.status = format!("Cannot write report: {e}"),
        }
    }
    fn benchmark(&mut self) {
        let snapshot = self.env_snapshot(&[]);
        self.spawn_job("Benchmarking", snapshot, move || {
            let r = crate::run_benchmark(128 * 1024 * 1024)
                .map_err(|e| format!("Benchmark failed: {e}"))?;
            Ok(JobOutcome::Status(format!(
                "Benchmark: {} processed, {} packed in {:.2}s (Result: {:.0} KB/s, {} threads)",
                human_size(r.processed),
                human_size(r.compressed),
                r.secs,
                r.kb_per_sec(),
                r.threads
            )))
        });
    }
    /// True when the request was acted on (relaunched, or
    /// declined at the consent prompt); false when it was
    /// refused here, so a caller showing an error keeps
    /// showing it instead of clearing it for a relaunch
    /// that never happened.
    fn request_admin_access(&mut self) -> bool {
        if crate::is_elevated() {
            self.status = "Already running with administrator rights".into();
            return false;
        }
        // Never relaunch out from under a running operation:
        // exiting would kill its worker mid-write.
        if self.busy() {
            self.status =
                "Another operation is running; wait for it to finish before requesting administrative access."
                    .into();
            return false;
        }
        let args: Vec<String> = self
            .archive
            .as_ref()
            .map(|p| vec![p.to_string_lossy().into_owned()])
            .unwrap_or_default();
        match crate::relaunch_elevated(&args, false) {
            Ok(_) => {
                // Decrypted view temps belong to this copy;
                // remove them before exiting instead of
                // leaving plaintext behind. Cleanup only
                // runs after the elevated copy started, so
                // a declined prompt keeps the viewer files.
                self.cleanup_view_temps();
                std::process::exit(0);
            }
            Err(e) if crate::elevation_was_declined(&e) => true,
            Err(e) => {
                self.status = e.to_string();
                false
            }
        }
    }
    fn convert_to_sfx(&mut self) {
        if self.busy() {
            return;
        }
        let Some(p) = self.archive.clone() else { return };
        if crate::archive_identity(&p).ok() != self.archive_identity {
            self.status =
                "The archive changed since it was opened; reopen it before converting to SFX."
                    .into();
            return;
        }
        let src_identity = self.archive_identity;
        let Some(out) = rfd::FileDialog::new()
            .add_filter("Executable", &["exe"])
            .set_file_name("archive.exe")
            .save_file()
        else {
            return;
        };
        if same_file(&out, &p) {
            self.status = "SFX destination is the archive itself".into();
            return;
        }
        if crate::archive_identity(&p).ok() != src_identity {
            self.status =
                "The archive changed while the SFX dialog was open; reopen it and convert again."
                    .into();
            return;
        }
        let out_identity = crate::archive_identity(&out).ok();
        let out_exists = std::fs::symlink_metadata(&out).is_ok();
        let mut snapshot = self.neutral_snapshot();
        snapshot.vars.push(("RUSTAR_FORCE", Some("1".into())));
        self.spawn_job("Converting to SFX", snapshot, move || {
            // ZIP/RAR payloads convert as-is (existing SFX script
            // preserved); anything else is converted to ZIP first.
            // The shared conversion verifies the payload parses
            // before the result is renamed into place, and works
            // on a copy so the open archive is never modified.
            let payload_dir =
                unique_temp_dir("sfx").map_err(|e| format!("SFX failed: {e}"))?;
            let result = (|| -> Result<(), String> {
                if crate::archive_identity(&p).ok() != src_identity
                    || std::fs::symlink_metadata(&out).is_ok() != out_exists
                    || crate::archive_identity(&out).ok() != out_identity
                {
                    return Err(
                        "SFX failed: the archive or destination changed before conversion started"
                            .into(),
                    );
                }
                let format = crate::detect(&p)
                    .map_err(|e| format!("SFX failed: {e}"))?;
                let payload = match format {
                    crate::Format::Zip | crate::Format::Rar => {
                        let ext = if matches!(format, crate::Format::Rar) {
                            "rar"
                        } else {
                            "zip"
                        };
                        let payload = payload_dir.join(format!("payload.{ext}"));
                        let mut src = std::fs::File::open(&p)
                            .map_err(|e| format!("SFX failed: {e}"))?;
                        let mut dst = std::fs::File::create_new(&payload)
                            .map_err(|e| format!("SFX failed: {e}"))?;
                        crate::copy_cancel(&mut src, &mut dst)
                            .map_err(|e| format!("SFX failed: {e}"))?;
                        payload
                    }
                    _ => {
                        let zip = payload_dir.join("payload.zip");
                        crate::convert(&p, &zip)
                            .map_err(|e| format!("SFX failed: {e}"))?;
                        zip
                    }
                };
                if crate::archive_identity(&p).ok() != src_identity {
                    return Err(
                        "SFX failed: the archive changed during conversion".into(),
                    );
                }
                if crate::cancel_requested() {
                    return Err("Cancelled.".into());
                }
                let exe_tmp = crate::convert_to_sfx(&payload)
                    .map_err(|e| format!("SFX failed: {e}"))?;
                if crate::cancel_requested() {
                    let _ = std::fs::remove_file(&exe_tmp);
                    return Err("Cancelled.".into());
                }
                if std::fs::symlink_metadata(&out).is_ok() != out_exists
                    || crate::archive_identity(&out).ok() != out_identity
                {
                    let _ = std::fs::remove_file(&exe_tmp);
                    return Err(
                        "SFX failed: the destination changed during conversion"
                            .into(),
                    );
                }
                crate::rename_preserving_mode(&exe_tmp, &out)
                    .map_err(|e| format!("SFX failed: {e}"))
            })();
            remove_temp_tree(&payload_dir, false);
            result.map(|()| JobOutcome::Status(format!("Created SFX {}", out.display())))
        });
    }
    fn import_settings(&mut self) {
        let Some(path) = rfd::FileDialog::new().pick_file() else {
            return;
        };
        if !path.is_file() {
            self.status = format!("Cannot import settings: {} is not a file", path.display());
            return;
        }
        // A full bundle also carries [extra] and
        // [favorites]; applying only the core values would
        // silently drop them on import. The file is
        // legacy-decoded like the core settings, so a
        // non-UTF-8 value cannot drop the bundle half, and
        // a malformed bundle refuses whole instead of
        // importing partially over the current settings.
        // One bounded read is the whole import: core and
        // bundle parse from the same bytes.
        let (settings, bundle) = match crate::read_settings_import(&path) {
            Ok(import) => import,
            Err(e) => {
                self.status = format!("Cannot import settings: {e}");
                return;
            }
        };
        if let Err(e) = crate::persist_imported_settings(&settings) {
            self.status = format!("Cannot import settings: {e}");
            return;
        }
        self.level = settings.level;
        self.method = settings.method.clone();
        self.solid = settings.solid;
        self.overwrite_mode = settings.overwrite_mode.clone();
        self.scan_cmd = settings.scan_cmd.clone();
        self.default_format = crate::add_format_index(&settings.default_format);
        self.add_format = self.default_format;
        self.add_update_mode = settings.update_mode.min(3);
        if settings.dictionary > 0 {
            if let Some(index) = DICTIONARY_BYTES
                .iter()
                .position(|&bytes| bytes == settings.dictionary)
            {
                self.dictionary = index;
            }
        }
        // A bundle half that fails to save is a partial
        // import and says so: the core settings are already
        // applied, so claiming full success would hide the
        // stale extra/favorites still on disk. UI fields
        // only move after their save succeeds.
        let mut failure: Option<String> = None;
        if let Some(bundle) = bundle {
            // An empty section clears; an absent one leaves
            // the current values alone.
            let extra_map: Option<HashMap<String, String>> =
                bundle.get("extra").map(|extra| {
                    crate::batch2::bundle_extra(extra).into_iter().collect()
                });
            let mut extra_saved = false;
            if let Some(map) = &extra_map {
                match save_extra(map) {
                    Ok(()) => extra_saved = true,
                    Err(e) => failure = Some(e.to_string()),
                }
            }
            if extra_saved {
                let map = extra_map.as_ref().unwrap();
                // Reload the fields flush_settings writes
                // from the imported extra, or the next flush
                // overwrites the import with stale UI state.
                let get = |k: &str| map.get(k).cloned().unwrap_or_default();
                let flag = |k: &str| get(k) == "1";
                self.reuse_password = flag("reuse_password");
                if let Ok(index) = get("dictionary").parse::<usize>() {
                    self.dictionary = index.min(20);
                }
                self.estimate_first = flag("estimate_first");
                self.reuse_viewer = flag("reuse_viewer");
                self.cascaded_menus = get("cascaded_menus") != "0";
                self.menu_icons = get("menu_icons") != "0";
                self.dark_theme = get("theme") == "dark";
                self.wipe_temp = flag("wipe_temp");
                self.priority = get("priority").parse().unwrap_or(1usize).min(2);
                self.temp_folder = get("temp_folder");
                self.viewer_program = get("viewer_program");
                self.default_extract_folder = get("default_extract_folder");
                self.flat_view = flag("flat_view");
                self.details_view = get("details_view") != "0";
                self.tree_mode = get("tree_mode").parse().unwrap_or(0usize).min(2);
                let encoding = get("name_encoding");
                self.encoding = if encoding.is_empty() {
                    "autodetect".into()
                } else {
                    encoding
                };
                self.add_encrypt_names = flag("encrypt_names");
                self.add_blake2 = get("checksum") == "BLAKE2";
                self.add_quick_open = flag("quick_open");
                self.add_threads = get("threads");
                self.add_path_mode = get("path_mode").parse().unwrap_or(0);
                let mask = get("name_mask");
                self.add_name_mask = if mask.is_empty() {
                    "backup-%Y-%M-%D".into()
                } else {
                    mask
                };
                self.add_use_mask = flag("name_by_mask");
                self.extract_display_explorer = flag("display_explorer");
            }
            if failure.is_none() {
                if let Some(favs) = bundle.get("favorites") {
                    let lines = crate::batch2::bundle_favorites(favs);
                    match save_lines("favorites.txt", &lines) {
                        Ok(()) => self.favorites = lines,
                        Err(e) => failure = Some(e.to_string()),
                    }
                }
            }
        }
        self.settings_dirty_since = None;
        self.status = match failure {
            Some(e) => format!(
                "Core settings imported, bundle failed: {e}"
            ),
            None => format!("Settings imported from {}", path.display()),
        };
    }
    fn export_settings(&mut self) {
        self.save_settings();
        self.flush_settings();
        let Some(out) = rfd::FileDialog::new()
            .set_file_name("rustrar-settings.txt")
            .save_file()
        else {
            return;
        };
        // Full bundle, like the Win32 front end: core plus
        // [extra] and [favorites], written atomically, so
        // an export/import round-trip loses nothing.
        let mut sections = std::collections::BTreeMap::new();
        sections.insert(
            "extra".to_string(),
            load_extra().into_iter().collect(),
        );
        sections.insert(
            "favorites".to_string(),
            self.favorites
                .iter()
                .enumerate()
                .map(|(i, f)| (format!("fav{i}"), f.clone()))
                .collect(),
        );
        match crate::save_settings_bundle_to(&self.current_settings(), &out, &sections) {
            Ok(()) => self.status = format!("Settings exported to {}", out.display()),
            Err(e) => self.status = format!("Cannot export settings: {e}"),
        }
    }
    fn current_settings(&self) -> crate::Settings {
        let stored = crate::load_settings();
        crate::Settings {
            level: self.level,
            overwrite: self.overwrite_mode == "overwrite",
            method: self.method.clone(),
            solid: self.solid,
            overwrite_mode: self.overwrite_mode.clone(),
            scan_cmd: self.scan_cmd.clone(),
            has_password: !self.password.is_empty(),
            default_profile: stored.default_profile,
            default_format: crate::ADD_FORMATS[self.default_format.min(7)].2.to_string(),
            dictionary: DICTIONARY_BYTES[self.dictionary.min(20)],
            threads: stored.threads,
            update_mode: self.add_update_mode.min(3),
        }
    }
    fn create_ini(&mut self) {
        self.save_settings();
        self.flush_settings();
        let Some(out) = rfd::FileDialog::new()
            .set_file_name("RustRAR.ini")
            .save_file()
        else {
            return;
        };
        let text = format!(
            "[RustRAR]\nLevel={}\nMethod={}\nSolid={}\nOverwriteMode={}\nDictionary={}\nDictionaryBytes={}\nTheme={}\nEncoding={}\nReusePassword={}\nEstimateFirst={}\nReuseViewer={}\nCascadedMenus={}\nMenuIcons={}\nWipeTemp={}\nPriority={}\n",
            self.level,
            crate::ini_settings_value(&self.method),
            self.solid as u8,
            crate::ini_settings_value(&self.overwrite_mode),
            self.dictionary,
            DICTIONARY_BYTES[self.dictionary.min(DICTIONARY_BYTES.len() - 1)],
            if self.dark_theme { "dark" } else { "default" },
            crate::ini_settings_value(&self.encoding),
            self.reuse_password as u8,
            self.estimate_first as u8,
            self.reuse_viewer as u8,
            self.cascaded_menus as u8,
            self.menu_icons as u8,
            self.wipe_temp as u8,
            self.priority
        );
        if crate::config_text_carries_secret_or_held(&text) {
            self.status = "Cannot create RustRAR.ini: the settings carry a secret".into();
            return;
        }
        // The chosen target gets the same live-file and
        // alias-spelling refusal as a bundle export: an
        // ini written over a live settings file, or under
        // a spelling Windows resolves onto one, corrupts
        // the file the next load reads.
        match crate::check_ini_export_target(&out)
            .and_then(|()| crate::atomic_write(&out, text.as_bytes()))
        {
            Ok(()) => self.status = format!("Created {}", out.display()),
            Err(e) => self.status = format!("Cannot create RustRAR.ini: {e}"),
        }
    }
    fn view_log(&mut self) {
        let path = crate::config_path()
            .parent()
            .map(|d| d.join("rustrar.log"))
            .unwrap_or_else(|| PathBuf::from("rustrar.log"));
        let text = match crate::read_small_config(&path) {
            Some(raw) => crate::decode_config_text(&raw),
            None if path.exists() => {
                "(log is too large to display)".to_string()
            }
            None => "(log is empty)".to_string(),
        };
        self.info_window = Some(("Log".into(), text));
    }
    fn clear_log(&mut self) {
        let path = crate::config_path()
            .parent()
            .map(|d| d.join("rustrar.log"))
            .unwrap_or_else(|| PathBuf::from("rustrar.log"));
        match crate::atomic_write(&path, b"") {
            Ok(()) => self.status = "Log cleared".into(),
            Err(e) => self.status = format!("Cannot clear log: {e}"),
        }
    }
    fn show_text_window(&mut self, title: &str, text: &str) {
        self.info_window = Some((title.into(), text.into()));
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
        // The dialog converts the archive version that is
        // open, not whatever later replaces it at the same
        // path: a changed archive must be reopened first,
        // as with archive information and reports.
        let opened = self.archive.clone();
        if let Some(p) = &opened {
            if crate::archive_identity(p).ok() != self.archive_identity {
                self.status =
                    "The archive changed since it was opened; reopen it before converting."
                        .into();
                return;
            }
        }
        let src = opened.or_else(|| {
            rfd::FileDialog::new()
                .add_filter(
                    "Archives",
                    &[
                        "zip", "7z", "rar", "tar", "tgz", "tbz2", "tbz", "txz", "tzst",
                        "gz", "bz2", "xz", "zst", "cab", "arj", "lzh", "lha", "lz",
                        "uue", "uu", "z", "iso", "img", "udf", "exe",
                    ],
                )
                .pick_file()
        });
        if let Some(p) = src {
            let src_identity = crate::archive_identity(&p).ok();
            if let Some(out) = rfd::FileDialog::new()
                .add_filter(
                    "Archive",
                    &["rar", "zip", "7z", "tar", "tgz", "tbz2", "txz", "tzst"],
                )
                .save_file()
            {
                if same_file(&out, &p) {
                    self.status = "Converted archive would overwrite the source".into();
                    return;
                }
                if crate::archive_identity(&p).ok() != src_identity {
                    self.status =
                        "The archive changed while the convert dialog was open; reopen it and convert again."
                            .into();
                    return;
                }
                let out_identity = crate::archive_identity(&out).ok();
                let out_exists = std::fs::symlink_metadata(&out).is_ok();
                // Neutral snapshot: the Add dialog's level,
                // method, solid, dictionary, encoding, and
                // overwrite choices describe a different
                // operation and must not bind this one. The
                // password travels, and the save dialog
                // already confirmed any overwrite.
                let mut snapshot = self.neutral_snapshot();
                snapshot
                    .vars
                    .push(("RUSTAR_FORCE", Some("1".into())));
                self.spawn_job("Converting", snapshot, move || {
                    if crate::archive_identity(&p).ok() != src_identity
                        || std::fs::symlink_metadata(&out).is_ok() != out_exists
                        || crate::archive_identity(&out).ok() != out_identity
                    {
                        return Err(
                            "Convert failed: the archive or destination changed before conversion started"
                                .into(),
                        );
                    }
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
            if crate::archive_identity(&p).ok() != self.archive_identity {
                self.status =
                    "The archive changed since it was opened; reopen it before scanning."
                        .into();
                return;
            }
            let snapshot = self.neutral_snapshot();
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
        let result = with_env(&OpEnv::default(), || crate::profile_use(name));
        match result {
            Ok(s) => {
                self.level = s.level;
                self.method = s.method.clone();
                self.solid = s.solid;
                self.overwrite_mode = s.overwrite_mode.clone();
                self.scan_cmd = s.scan_cmd.clone();
                self.add_update_mode = s.update_mode.min(3);
                if !s.default_format.is_empty() {
                    self.default_format = crate::add_format_index(&s.default_format);
                    self.add_format = self.default_format;
                }
                if s.dictionary > 0 {
                    if let Some(i) = DICTIONARY_BYTES.iter().position(|b| *b >= s.dictionary) {
                        self.dictionary = i;
                    }
                }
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
            if self.estimate_first {
                self.status = format!("Estimate: {}", self.estimate_text(&files));
            }
            // Save dialog already confirmed any overwrite; build via
            // sibling temp + rename so cancel preserves the target.
            let snapshot = self.env_snapshot(&[("RUSTAR_FORCE", Some("1".into()))]);
            self.spawn_job("Creating archive", snapshot, move || {
                create_archive_preserving(&out, &inputs, &files, false)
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

    fn visible_rows(&self) -> Vec<Row> {
        // Duplicate entries stay as separate rows, selectable by
        // entry index; synthesized folders get a distinct identity.
        if !self.search.is_empty() {
            let needle = self.search.to_lowercase();
            let mut rows: Vec<Row> = self
                .entries
                .iter()
                .filter(|e| e.name.to_lowercase().contains(&needle))
                .map(|e| Row { info: e.clone(), synthetic: false })
                .collect();
            rows.sort_by(|a, b| {
                b.info.is_dir.cmp(&a.info.is_dir)
                    .then_with(|| a.info.name.to_lowercase().cmp(&b.info.name.to_lowercase()))
                    .then_with(|| a.info.index.cmp(&b.info.index))
            });
            return rows;
        }
        if self.flat_view {
            let mut rows: Vec<Row> = self
                .entries
                .iter()
                .map(|e| Row { info: e.clone(), synthetic: false })
                .collect();
            rows.sort_by(|a, b| {
                b.info.is_dir.cmp(&a.info.is_dir)
                    .then_with(|| a.info.name.to_lowercase().cmp(&b.info.name.to_lowercase()))
                    .then_with(|| a.info.index.cmp(&b.info.index))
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
        let mut rows: Vec<Row> = Vec::new();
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
                        let mut info = EntryInfo::basic(full, size, true);
                        if any_packed {
                            info.packed = Some(packed);
                        }
                        rows.push(Row { info, synthetic: true });
                    }
                }
                // Explicit entries (including explicit directory
                // entries and every duplicate) are their own rows.
                None => rows.push(Row { info: e.clone(), synthetic: false }),
            }
        }
        if self.sort_by_size {
            rows.sort_by(|a, b| {
                b.info.is_dir.cmp(&a.info.is_dir)
                    .then_with(|| b.info.size.cmp(&a.info.size))
                    .then_with(|| a.info.index.cmp(&b.info.index))
            });
        } else {
            rows.sort_by(|a, b| {
                b.info.is_dir.cmp(&a.info.is_dir)
                    .then_with(|| a.info.name.to_lowercase().cmp(&b.info.name.to_lowercase()))
                    .then_with(|| a.synthetic.cmp(&b.synthetic))
                    .then_with(|| a.info.index.cmp(&b.info.index))
            });
        }
        rows
    }

    fn selected_totals(&self) -> (usize, u64) {
        // Count distinct entry indices: selecting a folder AND a file
        // inside it must not double-count, but duplicate entries each
        // count when both are selected.
        let indices: HashSet<usize> = self.selected_entry_indices().into_iter().collect();
        let total: u64 = self
            .entries
            .iter()
            .filter(|e| indices.contains(&e.index))
            .map(|e| e.size)
            .sum();
        (indices.len(), total)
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
#[allow(dead_code)] // full icon set; toolbar uses PNG artwork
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
    p.rect_stroke(body, 1.0, egui::Stroke::new(1.2_f32, line));
    let lid = egui::Rect::from_min_max(
        egui::pos2(r.min.x, r.min.y + r.height() * 0.14),
        egui::pos2(r.max.x, r.min.y + r.height() * 0.34),
    );
    p.rect_filled(lid, 1.0, fill);
    p.rect_stroke(lid, 1.0, egui::Stroke::new(1.2_f32, line));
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
            let s = egui::Stroke::new(2.6_f32, green);
            let q = egui::pos2(r.max.x - 5.0, r.max.y - 5.0);
            p.line_segment([egui::pos2(q.x - 4.0, q.y), egui::pos2(q.x + 4.0, q.y)], s);
            p.line_segment([egui::pos2(q.x, q.y - 4.0), egui::pos2(q.x, q.y + 4.0)], s);
        }
        Icon::Extract => {
            draw_box(p, r.shrink(2.0), gold, gold_line);
            // arrow coming out of the box, pointing down-right
            let s = egui::Stroke::new(2.4_f32, blue);
            let tip = egui::pos2(r.max.x - 3.0, r.max.y - 3.0);
            p.line_segment([egui::pos2(c.x, c.y), tip], s);
            p.line_segment([tip, egui::pos2(tip.x - 6.0, tip.y)], s);
            p.line_segment([tip, egui::pos2(tip.x, tip.y - 6.0)], s);
        }
        Icon::Test => {
            draw_box(p, r.shrink(3.0), gold, gold_line);
            let s = egui::Stroke::new(2.6_f32, green);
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
            p.rect_stroke(doc, 1.0, egui::Stroke::new(1.2_f32, gray));
            p.line_segment(
                [
                    egui::pos2(doc.max.x - 6.0, doc.min.y),
                    egui::pos2(doc.max.x, doc.min.y + 6.0),
                ],
                egui::Stroke::new(1.2_f32, gray),
            );
            for i in 0..3 {
                let y = doc.min.y + 10.0 + i as f32 * 4.5;
                p.line_segment(
                    [egui::pos2(doc.min.x + 3.0, y), egui::pos2(doc.max.x - 3.0, y)],
                    egui::Stroke::new(1.4_f32, blue),
                );
            }
        }
        Icon::Delete => {
            // trash can
            let s = egui::Stroke::new(1.6_f32, gray);
            let body = egui::Rect::from_min_max(
                egui::pos2(r.min.x + 6.0, r.min.y + 8.0),
                egui::pos2(r.max.x - 6.0, r.max.y - 2.0),
            );
            p.rect_stroke(body, 1.0, s);
            p.line_segment(
                [egui::pos2(r.min.x + 4.0, r.min.y + 8.0), egui::pos2(r.max.x - 4.0, r.min.y + 8.0)],
                egui::Stroke::new(2.0_f32, gray),
            );
            p.line_segment(
                [egui::pos2(c.x - 3.0, r.min.y + 8.0), egui::pos2(c.x - 3.0, r.min.y + 4.0)],
                s,
            );
            p.line_segment(
                [egui::pos2(c.x + 3.0, r.min.y + 8.0), egui::pos2(c.x + 3.0, r.min.y + 4.0)],
                s,
            );
            let xs = egui::Stroke::new(2.2_f32, red);
            p.line_segment([egui::pos2(c.x - 3.5, c.y + 1.0), egui::pos2(c.x + 3.5, c.y + 8.0)], xs);
            p.line_segment([egui::pos2(c.x + 3.5, c.y + 1.0), egui::pos2(c.x - 3.5, c.y + 8.0)], xs);
        }
        Icon::Find => {
            let center = egui::pos2(c.x - 2.5, c.y - 2.5);
            p.circle_stroke(center, 7.5, egui::Stroke::new(2.4_f32, blue));
            p.line_segment(
                [egui::pos2(c.x + 2.5, c.y + 2.5), egui::pos2(r.max.x - 3.0, r.max.y - 3.0)],
                egui::Stroke::new(3.0_f32, gray),
            );
        }
        Icon::Wizard => {
            // wand with star sparkles
            p.line_segment(
                [egui::pos2(r.min.x + 4.0, r.max.y - 4.0), egui::pos2(c.x + 2.0, c.y - 2.0)],
                egui::Stroke::new(2.6_f32, egui::Color32::from_rgba_unmultiplied(0x6B, 0x4A, 0x2A, a)),
            );
            let star = egui::pos2(r.max.x - 7.0, r.min.y + 7.0);
            let s = egui::Stroke::new(2.0_f32, gold_line);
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
                egui::Stroke::new(3.0_f32, white),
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
            p.rect_stroke(body, 1.5, egui::Stroke::new(1.0_f32, gold_line));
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
            p.rect_stroke(doc, 1.0, egui::Stroke::new(1.0_f32, gray));
            p.line_segment(
                [
                    egui::pos2(doc.max.x - 4.0, doc.min.y),
                    egui::pos2(doc.max.x, doc.min.y + 4.0),
                ],
                egui::Stroke::new(1.0_f32, gray),
            );
        }
        Icon::Up => {
            // folder with up arrow
            draw_icon(p, Icon::Folder, r, enabled);
            let s = egui::Stroke::new(2.0_f32, green);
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
        let t = ctx.load_texture(format!("rustrar-png-{id}"), img, egui::TextureOptions::LINEAR);
        self.textures.insert(id, t.clone());
        Some(t)
    }

    fn texture_disabled(&mut self, ctx: &egui::Context, id: u32) -> Option<egui::TextureHandle> {
        let key = id + 10000;
        if let Some(t) = self.textures.get(&key) {
            return Some(t.clone());
        }
        let img = decode_png_disabled(toolbar_png(id))?;
        let t = ctx.load_texture(
            format!("rustrar-png-disabled-{id}"),
            img,
            egui::TextureOptions::LINEAR,
        );
        self.textures.insert(key, t.clone());
        Some(t)
    }
}

/// RustRAR toolbar button: own 48x36 PNG artwork, label under it,
/// tooltip, hot highlight
/// #E5F3FF with #99D1FF border, disabled artwork grayed via tint.
fn menu_item(ui: &mut egui::Ui, icons: bool, icon: Icon, label: &str) -> bool {
    if !icons {
        return ui.button(label).clicked();
    }
    let mut clicked = false;
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
        draw_icon(ui.painter(), icon, rect, true);
        clicked = ui.button(label).clicked();
    });
    clicked
}

fn toolbar_button(
    ui: &mut egui::Ui,
    tex: (Option<egui::TextureHandle>, Option<egui::TextureHandle>),
    label: &str,
    enabled: bool,
    hover: &str,
) -> bool {
    let size = egui::vec2(78.0, 70.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    let painter = ui.painter();
    // Soft Mac-like tile: white rounded card, gentle hover wash.
    let tile = egui::Rect::from_min_max(
        egui::pos2(rect.min.x + 5.0, rect.min.y + 3.0),
        egui::pos2(rect.max.x - 5.0, rect.min.y + 50.0),
    );
    let dark = ui.visuals().dark_mode;
    let tile_fill = if enabled && resp.hovered() {
        if dark { DARK_HOVER } else { HOVER_BG }
    } else if dark {
        DARK_BG
    } else {
        egui::Color32::WHITE
    };
    painter.rect_filled(tile, 12.0, tile_fill);
    painter.rect_stroke(
        tile,
        12.0,
        egui::Stroke::new(1.0_f32, if dark { DARK_LINE } else { CHROME_LINE }),
    );
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(rect.center().x, rect.min.y + 27.0),
        egui::vec2(46.0, 35.0),
    );
    let tex = if enabled { tex.0 } else { tex.1.or(tex.0) };
    if let Some(t) = tex {
        painter.image(
            t.id(),
            icon_rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            egui::Color32::WHITE,
        );
    }
    let color = if enabled {
        if dark { DARK_TEXT } else { TEXT }
    } else if dark {
        egui::Color32::from_rgb(0x9A, 0x9A, 0x9A)
    } else {
        egui::Color32::from_rgb(0x6D, 0x6D, 0x6D)
    };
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

fn apply_theme(ctx: &egui::Context, dark: bool) {
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    let chrome = if dark { DARK_CHROME } else { CHROME };
    let line = if dark { DARK_LINE } else { CHROME_LINE };
    visuals.panel_fill = chrome;
    visuals.window_fill = chrome;
    visuals.extreme_bg_color = if dark { DARK_BG } else { egui::Color32::WHITE };
    visuals.faint_bg_color = if dark { DARK_BG } else { ROW_ALT };
    visuals.override_text_color = Some(if dark { DARK_TEXT } else { TEXT });
    visuals.selection.bg_fill = if dark { DARK_SELECT } else { SELECT_BG };
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, egui::Color32::WHITE);
    visuals.widgets.noninteractive.bg_fill = chrome;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, line);
    visuals.widgets.inactive.bg_fill = if dark { DARK_BG } else { egui::Color32::WHITE };
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, line);
    visuals.widgets.hovered.bg_fill = if dark { DARK_HOVER } else { HOVER_BG };
    visuals.widgets.active.bg_fill = if dark {
        DARK_SELECT
    } else {
        egui::Color32::from_rgb(0xCC, 0xE4, 0xF7)
    };
    visuals.window_stroke = egui::Stroke::new(1.0_f32, line);
    visuals.window_rounding = egui::Rounding::same(10.0);
    visuals.menu_rounding = egui::Rounding::same(8.0);
    visuals.widgets.noninteractive.rounding = egui::Rounding::same(6.0);
    visuals.widgets.inactive.rounding = egui::Rounding::same(6.0);
    visuals.widgets.hovered.rounding = egui::Rounding::same(6.0);
    visuals.widgets.active.rounding = egui::Rounding::same(6.0);
    visuals.widgets.open.rounding = egui::Rounding::same(6.0);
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
        self.cleanup_view_temps();
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        apply_theme(ctx, self.dark_theme);
        self.poll_job(ctx);
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            // Esc dismisses topmost popup dialog.
            if self.show_set_password {
                self.show_set_password = false;
            } else if self.message.is_some() {
                self.message = None;
            } else if self.show_add {
                self.show_add = false;
            } else if self.show_extract {
                self.show_extract = false;
            } else if self.show_settings {
                self.show_settings = false;
            } else if self.show_find {
                self.show_find = false;
            } else if self.show_about {
                self.show_about = false;
            } else if self.wizard {
                self.wizard = false;
            } else if self.show_passwords {
                self.show_passwords = false;
            }
        }

        // window title like RustRAR: "<archive> - RustRAR"
        let title = match &self.archive {
            Some(p) => format!(
                "{} - RustRAR",
                p.file_name().unwrap_or_default().to_string_lossy()
            ),
            None => "RustRAR".to_string(),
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
                self.selected.insert(row.key());
            }
        }

        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect()
        });
        if !dropped.is_empty() && !self.busy() {
            // Probe under the cleared operation env, like every
            // other core call: leaked filter/limit switches must
            // not decide whether a dropped file is an archive.
            let snapshot = self.env_snapshot(&[]);
            // The probe is its own operation for the
            // derivation budget, like the open it may lead
            // to: a dropped flood archive must not derive
            // outside any operation total.
            let is_archive = dropped.len() == 1
                && with_env(&snapshot, || {
                    let _kdf_operation =
                        crate::KdfOperationGuard::begin();
                    crate::list_entry_infos(&dropped[0])
                })
                .is_ok();
            if is_archive {
                self.open(dropped[0].clone());
            } else {
                self.create_from(dropped);
            }
        }
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let chrome = if self.dark_theme { DARK_CHROME } else { CHROME };
        let has_archive = self.archive.is_some();
        let has_selection = !self.selected.is_empty();

        // ---------- menu bar: MAIN_MENU resource, exact captions/order ----------
        egui::TopBottomPanel::top("menubar")
            .frame(egui::Frame::none().fill(chrome).inner_margin(egui::Margin::symmetric(2.0, 1.0)))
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
                        ui.menu_button("Change drive\tCtrl+D", |ui| {
                            let mut places: Vec<PathBuf> = vec![PathBuf::from("/")];
                            if let Some(home) = std::env::var_os("HOME") {
                                places.push(PathBuf::from(home));
                            }
                            if let Ok(cwd) = std::env::current_dir() {
                                places.push(cwd);
                            }
                            if let Some(dir) = self.browse_dir.clone() {
                                places.push(dir);
                            }
                            places.sort();
                            places.dedup();
                            for place in places {
                                if ui.button(place.display().to_string()).clicked() {
                                    ui.close_menu();
                                    self.address = place.display().to_string();
                                    self.browse_dir = Some(place);
                                }
                            }
                            ui.separator();
                            if ui.button("Browse...").clicked() {
                                ui.close_menu();
                                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                    self.address = dir.display().to_string();
                                    self.browse_dir = Some(dir);
                                }
                            }
                        });
                        ui.menu_button("Recent archives", |ui| {
                            if self.recent.is_empty() {
                                ui.label("(no recent archives)");
                            }
                            for path in self.recent.clone() {
                                if ui.button(&path).clicked() {
                                    ui.close_menu();
                                    self.open(PathBuf::from(path));
                                }
                            }
                        });
                        if ui.button("Set default password\tCtrl+P").clicked() { ui.close_menu(); self.show_set_password = true; }
                        ui.separator();
                        if ui.add_enabled(has_selection, egui::Button::new("Copy files to clipboard\tCtrl+C")).clicked() { ui.close_menu(); self.copy_files_clipboard(); }
                        if ui.button("Paste files from clipboard\tCtrl+V").clicked() { ui.close_menu(); self.paste_files(); }
                        if ui.add_enabled(has_selection, egui::Button::new("Copy full names to clipboard")).clicked() {
                            ui.close_menu();
                            let names = self.selected_row_names();
                            ctx.copy_text(names.join("\n"));
                            self.status = format!("Copied {} names", names.len());
                        }
                        ui.separator();
                        if ui.button("Select all\tCtrl+A").clicked() {
                            ui.close_menu();
                            for row in self.visible_rows() { self.selected.insert(row.key()); }
                        }
                        if ui.button("Select group\tNumpad +").clicked() { ui.close_menu(); self.show_find = true; }
                        if ui.button("Deselect group\tNumpad -").clicked() { ui.close_menu(); self.selected.clear(); }
                        if ui.button("Invert selection\tNumpad *").clicked() {
                            ui.close_menu();
                            let rows = self.visible_rows();
                            let old = std::mem::take(&mut self.selected);
                            for row in rows { let key = row.key(); if !old.contains(&key) { self.selected.insert(key); } }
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
                        if ui.add_enabled(has_selection, egui::Button::new("Rename file\tF2")).clicked() { ui.close_menu(); self.rename_selected(); }
                        if ui.add_enabled(has_selection, egui::Button::new("Print file\tCtrl+I")).clicked() { ui.close_menu(); self.print_selected(); }
                        ui.separator();
                        if ui.add_enabled(has_archive, egui::Button::new("Extract without confirmation\tAlt+W")).clicked() { ui.close_menu(); self.extract_here(); }
                        if ui.add_enabled(has_archive, egui::Button::new("Add archive comment\tAlt+M")).clicked() { ui.close_menu(); self.comment_selected(); }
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
                            self.convert_to_sfx();
                        }
                        ui.separator();
                        if ui.button("Find files\tF3").clicked() { ui.close_menu(); self.show_find = true; }
                        if ui.add_enabled(has_archive, egui::Button::new("Show information\tAlt+I")).clicked() { ui.close_menu(); self.show_info(); }
                        if ui.add_enabled(has_archive, egui::Button::new("Generate report\tAlt+G")).clicked() { ui.close_menu(); self.generate_report(); }
                        if ui.button("Benchmark\tAlt+B").clicked() { ui.close_menu(); self.benchmark(); }
                        ui.separator();
                        if ui.button("Profiles...").clicked() { ui.close_menu(); self.show_settings = true; }
                        ui.separator();
                        if ui.add_enabled(!crate::is_elevated(), egui::Button::new("Request administrative access")).clicked() { ui.close_menu(); self.request_admin_access(); }
                    });
                    ui.menu_button("Favorites", |ui| {
                        if ui.add_enabled(has_archive, egui::Button::new("Add to favorites...\tCtrl+F")).clicked() { ui.close_menu(); self.add_favorite(); }
                        if ui.button("Organize favorites...").clicked() { ui.close_menu(); self.show_favorites = true; }
                        if !self.favorites.is_empty() {
                            ui.separator();
                            for path in self.favorites.clone() {
                                if ui.button(&path).clicked() {
                                    ui.close_menu();
                                    self.open(PathBuf::from(path));
                                }
                            }
                        }
                    });
                    ui.menu_button("Options", |ui| {
                        if ui.button("Settings...\tCtrl+S").clicked() { ui.close_menu(); self.show_settings = true; }
                        if ui.button("Password manager...").clicked() { ui.close_menu(); self.show_passwords = true; }
                        ui.menu_button("Import and export", |ui| {
                            if ui.button("Import settings from file").clicked() { ui.close_menu(); self.import_settings(); }
                            if ui.button("Export settings to file").clicked() { ui.close_menu(); self.export_settings(); }
                            ui.separator();
                            if ui.button("Create RustRAR.ini file").clicked() { ui.close_menu(); self.create_ini(); }
                        });
                        if ui.button("Clear history...").clicked() {
                            ui.close_menu();
                            self.recent.clear();
                            let _ = save_lines("recent.txt", &self.recent);
                            self.status = "History cleared".into();
                        }
                        ui.separator();
                        ui.menu_button("File list", |ui| {
                            if ui.selectable_label(self.flat_view, "Flat folders view\tCtrl+H").clicked() {
                                ui.close_menu();
                                self.flat_view = !self.flat_view;
                                self.search.clear();
                                self.current_dir.clear();
                                self.selected.clear();
                                self.save_settings();
                                self.flush_settings();
                            }
                            ui.separator();
                            if ui.selectable_label(!self.details_view, "List view").clicked() {
                                ui.close_menu();
                                self.details_view = false;
                                self.save_settings();
                                self.flush_settings();
                            }
                            if ui.selectable_label(self.details_view, "Details").clicked() {
                                ui.close_menu();
                                self.details_view = true;
                                self.save_settings();
                                self.flush_settings();
                            }
                        });
                        ui.menu_button("Folder tree", |ui| {
                            if ui.selectable_label(self.tree_mode == 0, "Hide folder tree").clicked() {
                                ui.close_menu();
                                self.tree_mode = 0;
                                self.save_settings();
                                self.flush_settings();
                            }
                            if ui.selectable_label(self.tree_mode == 1, "Show disk folders\tCtrl+T").clicked() {
                                ui.close_menu();
                                self.tree_mode = 1;
                                self.save_settings();
                                self.flush_settings();
                            }
                            if ui.selectable_label(self.tree_mode == 2, "Show archive folders\tCtrl+T").clicked() {
                                ui.close_menu();
                                self.tree_mode = 2;
                                self.save_settings();
                                self.flush_settings();
                            }
                        });
                        ui.menu_button("Themes", |ui| {
                            if ui.button("Organize themes...").clicked() { ui.close_menu(); self.show_themes = true; }
                            ui.separator();
                            if ui.selectable_label(!self.dark_theme, "Default theme").clicked() { ui.close_menu(); self.set_theme(false); }
                            if ui.selectable_label(self.dark_theme, "Dark theme").clicked() { ui.close_menu(); self.set_theme(true); }
                        });
                        ui.menu_button("Name encoding\tCtrl+E", |ui| {
                            for (value, label) in [
                                ("autodetect", "Autodetect"),
                                ("utf-8", "UTF-8"),
                                ("cp1252", "Windows-1252"),
                                ("cp1256", "Windows-1256"),
                            ] {
                                if ui.selectable_label(self.encoding == value, label).clicked() {
                                    ui.close_menu();
                                    self.set_encoding(value);
                                }
                            }
                        });
                        ui.separator();
                        if ui.button("View log...\tCtrl+L").clicked() { ui.close_menu(); self.view_log(); }
                        if ui.button("Clear log").clicked() { ui.close_menu(); self.clear_log(); }
                    });
                    ui.menu_button("Help", |ui| {
                        if ui.button("Help topics").clicked() {
                            ui.close_menu();
                            self.show_text_window(
                                "Help topics",
                                "Open an archive with File > Open archive, or drop it on the window.\n\nAdd creates a new archive from files. Extract To writes selected entries (or the whole archive) to a folder; duplicate entries are separate rows and extract by entry index.\n\nTest verifies the archive. View opens the selected file from a temp copy. Delete and Rename act by name in the core, so the app warns when unselected duplicates would also be affected.\n\nSettings cover password reuse, dictionary size, estimate-first, viewer reuse, theme, temp wiping, and process priority.",
                            );
                        }
                        ui.separator();
                        if ui.button("RustRAR home page").clicked() {
                            ui.close_menu();
                            match crate::open_with_system(Path::new("https://github.com/IntellsGamer/RustRAR")) {
                                Ok(()) => self.status = "Opened RustRAR home page".into(),
                                Err(e) => self.status = format!("Cannot open home page: {e}"),
                            }
                        }
                        ui.separator();
                        if ui.button("About RustRAR...").clicked() { ui.close_menu(); self.show_about = true; }
                    });
                });
            });

        // ---------- toolbar: original PNG artwork, default buttons ----------
        let tex_add = (self.texture(ctx, 100), self.texture_disabled(ctx, 100));
        let tex_extract = (self.texture(ctx, 107), self.texture_disabled(ctx, 107));
        let tex_test = (self.texture(ctx, 116), self.texture_disabled(ctx, 116));
        let tex_view = (self.texture(ctx, 114), self.texture_disabled(ctx, 114));
        let tex_delete = (self.texture(ctx, 104), self.texture_disabled(ctx, 104));
        let tex_find = (self.texture(ctx, 108), self.texture_disabled(ctx, 108));
        let tex_wizard = (self.texture(ctx, 119), self.texture_disabled(ctx, 119));
        let tex_info = (self.texture(ctx, 109), self.texture_disabled(ctx, 109));
        egui::TopBottomPanel::top("toolbar")
            .frame(egui::Frame::none().fill(chrome).inner_margin(egui::Margin::symmetric(2.0, 2.0)))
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
            .frame(egui::Frame::none().fill(chrome).inner_margin(egui::Margin::symmetric(6.0, 4.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let up_enabled = !self.current_dir.is_empty();
                    let (rect, resp) =
                        ui.allocate_exact_size(egui::vec2(28.0, 24.0), egui::Sense::click());
                    if up_enabled && resp.hovered() {
                        ui.painter().rect_filled(
                            rect,
                            3.0,
                            if self.dark_theme { DARK_HOVER } else { HOVER_BG },
                        );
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
            .frame(egui::Frame::none().fill(chrome).inner_margin(egui::Margin::symmetric(8.0, 4.0)))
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
                        // Status text can carry an error
                        // naming an entry or path that embeds
                        // a credential; mask at render so
                        // every assignment path is covered.
                        ui.label(crate::mask_secret_text(&self.status));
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
                        if ui
                            .add_enabled(!cancelling, egui::Button::new("Cancel"))
                            .clicked()
                        {
                            if let Some(job) = &mut self.job {
                                job.cancel_requested = true;
                            }
                            // Mid-flight cancel: core copy loops poll
                            // this between chunks and abort.
                            crate::request_cancel();
                            self.status = "Cancelling...".into();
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

        // ---------- folder tree ----------
        if self.tree_mode != 0 {
            egui::SidePanel::left("folder_tree")
                .resizable(true)
                .default_width(180.0)
                .frame(egui::Frame::none().fill(chrome).inner_margin(egui::Margin::symmetric(6.0, 6.0)))
                .show(ctx, |ui| {
                    if self.tree_mode == 1 {
                        ui.label(egui::RichText::new("Disk folders").strong());
                        let mut places: Vec<PathBuf> = vec![PathBuf::from("/")];
                        if let Some(home) = std::env::var_os("HOME") {
                            places.push(PathBuf::from(home));
                        }
                        if let Ok(cwd) = std::env::current_dir() {
                            places.push(cwd);
                        }
                        if let Some(dir) = self.browse_dir.clone() {
                            places.push(dir);
                        }
                        places.sort();
                        places.dedup();
                        for place in places {
                            let selected = self.browse_dir.as_ref() == Some(&place);
                            if ui
                                .selectable_label(selected, place.display().to_string())
                                .clicked()
                            {
                                self.address = place.display().to_string();
                                self.browse_dir = Some(place);
                            }
                        }
                    } else {
                        ui.label(egui::RichText::new("Archive folders").strong());
                        let mut folders: Vec<String> = vec![String::new()];
                        for e in &self.entries {
                            let mut rest = e.name.as_str();
                            let mut prefix = String::new();
                            while let Some((dir, tail)) = rest.split_once('/') {
                                if !tail.is_empty() || e.is_dir {
                                    prefix.push_str(dir);
                                    prefix.push('/');
                                    if !folders.contains(&prefix) {
                                        folders.push(prefix.clone());
                                    }
                                }
                                rest = tail;
                            }
                        }
                        folders.sort();
                        for folder in folders {
                            let label = if folder.is_empty() {
                                "(root)".to_string()
                            } else {
                                folder.clone()
                            };
                            if ui
                                .selectable_label(self.current_dir == folder, label)
                                .clicked()
                            {
                                self.current_dir = folder;
                                self.search.clear();
                                self.selected.clear();
                            }
                        }
                    }
                });
        }

        // ---------- file list ----------
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(if self.dark_theme {
                DARK_BG
            } else {
                egui::Color32::WHITE
            }))
            .show(ctx, |ui| {
                if hovering {
                    ui.colored_label(
                        if self.dark_theme {
                            egui::Color32::from_rgb(0xA8, 0xC7, 0xFA)
                        } else {
                            egui::Color32::from_rgb(0x0B, 0x57, 0xD0)
                        },
                        "Drop to open archive, or create a new one from these files",
                    );
                }
                let total_w = ui.available_width();
                let (w_size, w_packed, w_type, w_mod, w_crc) = if self.details_view {
                    (92.0, 92.0, 110.0, 132.0, 84.0)
                } else {
                    (92.0, 0.0, 0.0, 0.0, 0.0)
                };
                let w_name = (total_w - w_size - w_packed - w_type - w_mod - w_crc - 12.0).max(160.0);

                // column header, RustRAR style
                let (hdr, _) =
                    ui.allocate_exact_size(egui::vec2(total_w, 22.0), egui::Sense::hover());
                ui.painter().rect_filled(
                    hdr,
                    0.0,
                    if self.dark_theme {
                        DARK_CHROME
                    } else {
                        egui::Color32::from_rgb(0xF5, 0xF6, 0xF7)
                    },
                );
                ui.painter().line_segment(
                    [egui::pos2(hdr.min.x, hdr.max.y), egui::pos2(hdr.max.x, hdr.max.y)],
                    egui::Stroke::new(1.0_f32,
                        if self.dark_theme { DARK_LINE } else { CHROME_LINE },
                    ),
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
                    if *w <= 0.0 {
                        continue;
                    }
                    let cell = egui::Rect::from_min_size(egui::pos2(x, hdr.min.y), egui::vec2(*w, 22.0));
                    if i > 0 {
                        ui.painter().line_segment(
                            [egui::pos2(x - 3.0, hdr.min.y + 3.0), egui::pos2(x - 3.0, hdr.max.y - 3.0)],
                            egui::Stroke::new(1.0_f32,
                                if self.dark_theme { DARK_LINE } else { CHROME_LINE },
                            ),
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
                        if self.dark_theme { DARK_TEXT_DIM } else { TEXT_DIM },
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
                        let dim = if self.dark_theme { DARK_TEXT_DIM } else { TEXT_DIM };
                        if self.archive.is_some() {
                            ui.label(egui::RichText::new("No entries here").color(dim));
                        } else {
                            ui.label(
                                egui::RichText::new(
                                    "Open an archive, or drop files here to create one",
                                )
                                .color(dim),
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
                        let info = &row.info;
                        let raw_display = if self.search.is_empty() && !self.flat_view {
                            info.name
                                .strip_prefix(self.current_dir.as_str())
                                .unwrap_or(&info.name)
                                .trim_end_matches('/')
                                .to_string()
                        } else {
                            info.name.trim_end_matches('/').to_string()
                        };
                        let display = transcode_display(&raw_display, &self.encoding);
                        let is_selected = self.selected.contains(&row.key());
                        let (rect, resp) = ui.allocate_exact_size(
                            egui::vec2(total_w, 21.0),
                            egui::Sense::click(),
                        );
                        let painter = ui.painter();
                        if is_selected {
                            painter.rect_filled(
                                rect,
                                0.0,
                                if self.dark_theme { DARK_SELECT } else { SELECT_BG },
                            );
                        } else if resp.hovered() {
                            painter.rect_filled(
                                rect,
                                0.0,
                                if self.dark_theme { DARK_HOVER } else { HOVER_BG },
                            );
                        } else if idx % 2 == 1 {
                            painter.rect_filled(
                                rect,
                                0.0,
                                if self.dark_theme { DARK_BG } else { ROW_ALT },
                            );
                        }
                        let fg = if self.dark_theme { DARK_TEXT } else { TEXT };
                        let fg_dim = if self.dark_theme {
                            DARK_TEXT_DIM
                        } else {
                            TEXT_DIM
                        };
                        // icon + name
                        let icon_rect = egui::Rect::from_min_size(
                            egui::pos2(rect.min.x + 6.0, rect.min.y + 2.0),
                            egui::vec2(17.0, 17.0),
                        );
                        let icon = if info.is_dir {
                            Icon::Folder
                        } else if is_archive_name(&info.name) {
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
                            (if info.is_dir && info.size == 0 {
                                String::new()
                            } else {
                                format_number(info.size)
                            }, w_size, true),
                            (info.packed.map(format_number).unwrap_or_else(|| "-".into()), w_packed, true),
                            (type_of(info), w_type, false),
                            (if info.modified.is_empty() { "-".into() } else { info.modified.clone() }, w_mod, false),
                            (info.crc.map(|c| format!("{c:08X}")).unwrap_or_else(|| "-".into()), w_crc, false),
                        ];
                        for (text, w, right) in &cells {
                            if *w <= 0.0 {
                                continue;
                            }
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
                            let key = row.key();
                            if ctrl {
                                if !self.selected.remove(&key) {
                                    self.selected.insert(key);
                                }
                            } else {
                                self.selected.clear();
                                self.selected.insert(key);
                            }
                        }
                        if resp.double_clicked() {
                            if info.is_dir {
                                navigate_to =
                                    Some(format!("{}/", info.name.trim_end_matches('/')));
                            } else {
                                let entry = info.clone();
                                self.view_entry(entry, true, false);
                            }
                        }
                        resp.context_menu(|ui| {
                            let icons = self.menu_icons;
                            if self.cascaded_menus {
                                ui.menu_button("Extract", |ui| {
                                    if menu_item(ui, icons, Icon::Extract, "Extract here") {
                                        ui.close_menu();
                                        self.extract_selected_here(true);
                                    }
                                    if menu_item(ui, icons, Icon::Extract, "Extract to folder...") {
                                        ui.close_menu();
                                        self.extract_selected_to(true);
                                    }
                                });
                            } else {
                                if menu_item(ui, icons, Icon::Extract, "Extract here") {
                                    ui.close_menu();
                                    self.extract_selected_here(true);
                                }
                                if menu_item(ui, icons, Icon::Extract, "Extract to folder...") {
                                    ui.close_menu();
                                    self.extract_selected_to(true);
                                }
                            }
                            if menu_item(ui, icons, Icon::View, "View file") {
                                ui.close_menu();
                                self.view_selected();
                            }
                            if menu_item(ui, icons, Icon::Test, "Test archive") {
                                ui.close_menu();
                                self.test_archive();
                            }
                            ui.separator();
                            if menu_item(ui, icons, Icon::Delete, "Delete files") {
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
        self.message_window(ctx);
        self.set_password_window(ctx);
        self.wizard_window(ctx);
        self.add_window(ctx);
        self.extract_window(ctx);
        self.rename_window(ctx);
        self.delete_confirm_window(ctx);
        self.comment_window(ctx);
        self.info_window(ctx);
        self.favorites_window(ctx);
        self.themes_window(ctx);
        self.passwords_window(ctx);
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
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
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
                if self.settings_tab == 0 {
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

                        ui.label("Default archive format:");
                        egui::ComboBox::from_id_salt("default_format")
                            .selected_text(crate::ADD_FORMATS[self.default_format.min(7)].0)
                            .show_ui(ui, |ui| {
                                for (i, (label, _, _)) in crate::ADD_FORMATS.iter().enumerate() {
                                    if ui
                                        .selectable_value(&mut self.default_format, i, *label)
                                        .changed()
                                    {
                                        self.save_settings();
                                    }
                                }
                            });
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

                }
                // Tab pages replace each other, never append below.
                match self.settings_tab {
                    0 => {
                        if ui
                            .checkbox(&mut self.reuse_password, "Reuse password for all archives")
                            .changed()
                        {
                            self.save_settings();
                        }
                        if ui
                            .checkbox(&mut self.estimate_first, "Estimate size before creating")
                            .changed()
                        {
                            self.save_settings();
                        }
                    }
                    1 => {
                        ui.horizontal(|ui| {
                            ui.label("Dictionary size:");
                            let before = self.dictionary;
                            egui::ComboBox::from_id_salt("dictionary")
                                .selected_text(
                                    DICTIONARY_LABELS
                                        [self.dictionary.min(DICTIONARY_LABELS.len() - 1)],
                                )
                                .show_ui(ui, |ui| {
                                    for (i, label) in DICTIONARY_LABELS.iter().enumerate() {
                                        ui.selectable_value(&mut self.dictionary, i, *label);
                                    }
                                });
                            if self.dictionary != before {
                                // Core ignores RUSTAR_DICTIONARY for
                                // now: persist/export it and apply
                                // the matching level preset.
                                self.level = dictionary_level(self.dictionary);
                                self.save_settings();
                            }
                        });
                        if ui
                            .checkbox(&mut self.estimate_first, "Estimate size before creating")
                            .changed()
                        {
                            self.save_settings();
                        }
                    }
                    2 => {
                        ui.horizontal(|ui| {
                            ui.label("Temp folder:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.temp_folder)
                                        .desired_width(300.0),
                                )
                                .changed()
                            {
                                self.save_settings();
                            }
                            if ui.button("Browse...").clicked() {
                                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                    self.temp_folder = dir.display().to_string();
                                    self.save_settings();
                                }
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Default extract folder:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(
                                        &mut self.default_extract_folder,
                                    )
                                    .desired_width(300.0),
                                )
                                .changed()
                            {
                                self.save_settings();
                            }
                            if ui.button("Browse...").clicked() {
                                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                    self.default_extract_folder =
                                        dir.display().to_string();
                                    self.save_settings();
                                }
                            }
                        });
                    }
                    3 => {
                        if ui.checkbox(&mut self.flat_view, "Flat folders view").changed() {
                            self.current_dir.clear();
                            self.selected.clear();
                            self.save_settings();
                        }
                        if ui.checkbox(&mut self.details_view, "Details view").changed() {
                            self.save_settings();
                        }
                        ui.horizontal(|ui| {
                            ui.label("Folder tree:");
                            for (value, label) in
                                [(0usize, "Hidden"), (1, "Disk folders"), (2, "Archive folders")]
                            {
                                if ui
                                    .selectable_value(&mut self.tree_mode, value, label)
                                    .changed()
                                {
                                    self.save_settings();
                                }
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Name encoding:");
                            for (value, label) in [
                                ("autodetect", "Autodetect"),
                                ("utf-8", "UTF-8"),
                                ("cp1252", "Windows-1252"),
                                ("cp1256", "Windows-1256"),
                            ] {
                                if ui
                                    .selectable_label(self.encoding == value, label)
                                    .clicked()
                                {
                                    self.set_encoding(value);
                                }
                            }
                        });
                    }
                    4 => {
                        if ui
                            .checkbox(&mut self.reuse_viewer, "Reuse viewer window")
                            .changed()
                        {
                            self.save_settings();
                        }
                        ui.horizontal(|ui| {
                            ui.label("Viewer program:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.viewer_program)
                                        .hint_text("(system default)")
                                        .desired_width(300.0),
                                )
                                .changed()
                            {
                                self.save_settings();
                            }
                            if ui.button("Browse...").clicked() {
                                if let Some(file) = rfd::FileDialog::new().pick_file() {
                                    self.viewer_program = file.display().to_string();
                                    self.save_settings();
                                }
                            }
                        });
                    }
                    5 => {
                        if ui
                            .checkbox(&mut self.cascaded_menus, "Cascaded context menus")
                            .changed()
                        {
                            self.save_settings();
                        }
                        if ui
                            .checkbox(&mut self.menu_icons, "Context menu icons")
                            .changed()
                        {
                            self.save_settings();
                        }
                        if ui.button("Organize favorites...").clicked() {
                            self.show_favorites = true;
                        }
                    }
                    6 => {
                        ui.horizontal(|ui| {
                            ui.label("Theme:");
                            if ui.selectable_label(!self.dark_theme, "Default").clicked() {
                                self.set_theme(false);
                            }
                            if ui.selectable_label(self.dark_theme, "Dark").clicked() {
                                self.set_theme(true);
                            }
                        });
                        if ui
                            .checkbox(&mut self.menu_icons, "Context menu icons")
                            .changed()
                        {
                            self.save_settings();
                        }
                        if ui
                            .checkbox(&mut self.cascaded_menus, "Cascaded context menus")
                            .changed()
                        {
                            self.save_settings();
                        }
                    }
                    7 => {
                        if ui
                            .checkbox(
                                &mut self.wipe_temp,
                                "Wipe temp files before deleting",
                            )
                            .changed()
                        {
                            self.save_settings();
                        }
                        if ui
                            .checkbox(&mut self.reuse_password, "Reuse password for all archives")
                            .changed()
                        {
                            self.save_settings();
                        }
                    }
                    _ => {
                        ui.horizontal(|ui| {
                            ui.label("Priority:");
                            let before = self.priority;
                            egui::ComboBox::from_id_salt("priority")
                                .selected_text(match self.priority {
                                    0 => "Low",
                                    2 => "High",
                                    _ => "Normal",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut self.priority, 0usize, "Low");
                                    ui.selectable_value(&mut self.priority, 1usize, "Normal");
                                    ui.selectable_value(&mut self.priority, 2usize, "High");
                                });
                            if self.priority != before {
                                self.save_settings();
                                self.flush_settings();
                                self.apply_priority();
                            }
                        });
                        ui.horizontal(|ui| {
                            if ui.button("Clear history").clicked() {
                                self.recent.clear();
                                let _ = save_lines("recent.txt", &self.recent);
                                self.status = "History cleared".into();
                            }
                            if ui.button("View log").clicked() {
                                self.view_log();
                            }
                            if ui.button("Clear log").clicked() {
                                self.clear_log();
                            }
                        });
                    }
                }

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
                        let name =
                        self.profile_name.trim().to_string();
                        // Judge the fields the flush would
                        // persist before flushing: a secret
                        // must not reach the settings files
                        // on the way to a refused profile.
                        let secret_field = [
                            &name,
                            & self.scan_cmd,
                            &self.viewer_program,
                            &self.temp_folder,
                            &self.method,
                            &self.overwrite_mode,
                            &self.encoding,
                            &self.default_extract_folder,
                            &self.add_threads,
                            &self.add_name_mask,
                        ]
                        .iter().any(|value| {
                            crate::value_carries_secret_or_held(value)
                        });
                        if secret_field {
                            self.status = "Save profile failed: the settings carry a secret; remove it before saving a profile".into();
                        } else {
                        // profile_save reads the settings file: flush the
                        // debounce first or it saves stale settings.
                        self.save_settings();
                        self.flush_settings();
                        self.status = match crate::profile_save(&name) {
                            Ok(()) => {
                                self.profile = name.clone();
                                format!("Profile {name:?} saved")
                            }
                            Err(e) => format!("Save profile failed: {e}"),
                        };
                    }
                    }
                    if ui.button("Rename").clicked() && !self.profile.is_empty() {
                        let old = self.profile.clone();
                        let new_name = self.profile_name.trim().to_string();
                        self.status = match crate::profile_rename(&old, &new_name) {
                            Ok(()) => {
                                self.profile = new_name.clone();
                                format!("Profile {old:?} renamed to {new_name:?}")
                            }
                            Err(e) => format!("Rename profile failed: {e}"),
                        };
                    }
                    if ui.button("Set default").clicked() && !self.profile.is_empty() {
                        let name = self.profile.clone();
                        self.status = match crate::profile_set_default(&name) {
                            Ok(()) => format!("{name:?} is the default profile"),
                            Err(e) => format!("Set default failed: {e}"),
                        };
                    }
                    if ui.button("Up").clicked() && !self.profile.is_empty() {
                        let _ = crate::profile_move(&self.profile.clone(), -1);
                    }
                    if ui.button("Down").clicked() && !self.profile.is_empty() {
                        let _ = crate::profile_move(&self.profile.clone(), 1);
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
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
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

    fn rename_window(&mut self, ctx: &egui::Context) {
        if !self.show_rename {
            return;
        }
        let mut open = true;
        egui::Window::new("Rename file")
            .open(&mut open)
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
            .default_width(420.0)
            .show(ctx, |ui| {
                ui.label(format!("Old name: {}", self.rename_old));
                ui.horizontal(|ui| {
                    ui.label("New name:");
                    ui.text_edit_singleline(&mut self.rename_new);
                });
                if self.rename_extra > 0 {
                    ui.label(format!(
                        "Warning: rename acts by name and will also rename {} unselected duplicate/subtree entries.",
                        self.rename_extra
                    ));
                    ui.checkbox(
                        &mut self.rename_confirm_dup,
                        "Rename duplicates too",
                    );
                }
                ui.horizontal(|ui| {
                    let ready = !self.rename_new.trim().is_empty()
                        && self.rename_new.trim() != self.rename_old
                        && (self.rename_extra == 0 || self.rename_confirm_dup);
                    if ui.add_enabled(ready, egui::Button::new("OK")).clicked() {
                        if let Some(p) = self.rename_target() {
                            let old = self.rename_old.clone();
                            let new = self.rename_new.trim().to_string();
                            let snapshot = self.neutral_snapshot();
                            self.spawn_job("Renaming", snapshot, move || {
                                crate::rename_entry(&p, &old, &new)
                                    .map(|()| {
                                        JobOutcome::Refresh(
                                            p.clone(),
                                            format!("Renamed {old} to {new}"),
                                        )
                                    })
                                    .map_err(|e| format!("Rename failed: {e}"))
                            });
                        } else {
                            self.status = "The archive changed since the rename dialog opened; reopen it and rename again".into();
                        }
                        self.show_rename = false;
                        self.rename_archive = None;
                        self.rename_identity = None;
                    }
                    if ui.button("Cancel").clicked() {
                        self.show_rename = false;
                    }
                });
            });
        if !open {
            self.show_rename = false;
        }
    }
    fn delete_confirm_window(&mut self, ctx: &egui::Context) {
        let Some(names) = self.pending_delete.clone() else {
            return;
        };
        let mut open = true;
        egui::Window::new("Delete files")
            .open(&mut open)
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.label(format!(
                    "Delete acts by name: {} unselected duplicate/subtree entries with the same name will also be deleted.",
                    self.delete_extra
                ));
                for name in &names {
                    ui.label(name);
                }
                ui.horizontal(|ui| {
                    if ui.button("Delete all matching").clicked() {
                        self.pending_delete = None;
                        self.spawn_delete(names);
                    }
                    if ui.button("Cancel").clicked() {
                        self.pending_delete = None;
                        self.delete_archive = None;
                        self.delete_identity = None;
                    }
                });
            });
        if !open {
            self.pending_delete = None;
            self.delete_archive = None;
            self.delete_identity = None;
        }
    }
    fn comment_window(&mut self, ctx: &egui::Context) {
        if !self.show_comment {
            return;
        }
        let mut open = true;
        egui::Window::new("Archive comment")
            .open(&mut open)
            .resizable(true)
            .default_width(480.0)
            .show(ctx, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.comment_text)
                        .desired_width(460.0)
                        .desired_rows(8),
                );
                ui.horizontal(|ui| {
                    if ui.button("OK").clicked() {
                        if let Some(p) = self.dialog_target(
                            self.comment_archive.as_deref(),
                            self.comment_identity,
                        ) {
                            let text = self.comment_text.clone();
                            let identity = self.comment_identity;
                            let snapshot = self.env_snapshot(&[]);
                            self.spawn_job("Saving comment", snapshot, move || {
                                if crate::archive_identity(&p).ok()
                                    != identity
                                {
                                    return Err(
                                        "Comment failed: the archive changed since the comment dialog opened; reopen it and save again"
                                            .to_string(),
                                    );
                                }
                                crate::comment(&p, Some(&text))
                                    .map(|()| {
                                        JobOutcome::Refresh(
                                            p.clone(),
                                            "Comment saved".into(),
                                        )
                                    })
                                    .map_err(|e| format!("Comment failed: {e}"))
                            });
                        } else {
                            self.status = "The archive changed since the comment dialog opened; reopen it and save again".into();
                        }
                        self.show_comment = false;
                        self.comment_archive = None;
                        self.comment_identity = None;
                    }
                    if ui.button("Cancel").clicked() {
                        self.show_comment = false;
                        self.comment_archive = None;
                        self.comment_identity = None;
                    }
                });
            });
        if !open {
            self.show_comment = false;
            self.comment_archive = None;
            self.comment_identity = None;
        }
    }
    fn info_window(&mut self, ctx: &egui::Context) {
        let Some((title, text)) = self.info_window.clone() else {
            return;
        };
        let mut open = true;
        egui::Window::new(title)
            .open(&mut open)
            .resizable(true)
            .default_width(560.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(420.0)
                    .show(ui, |ui| {
                        ui.label(&text);
                    });
                if ui.button("OK").clicked() {
                    self.info_window = None;
                }
            });
        if !open {
            self.info_window = None;
        }
    }
    fn favorites_window(&mut self, ctx: &egui::Context) {
        if !self.show_favorites {
            return;
        }
        let mut open = true;
        egui::Window::new("Organize favorites")
            .open(&mut open)
            .resizable(true)
            .default_width(520.0)
            .show(ctx, |ui| {
                if self.favorites.is_empty() {
                    ui.label("No favorites yet. Use Favorites > Add to favorites.");
                }
                let mut remove: Option<usize> = None;
                let mut open_path: Option<PathBuf> = None;
                for (i, path) in self.favorites.clone().iter().enumerate() {
                    ui.horizontal(|ui| {
                        if ui.button("Open").clicked() {
                            open_path = Some(PathBuf::from(path));
                        }
                        ui.label(path);
                        if ui.button("Remove").clicked() {
                            remove = Some(i);
                        }
                    });
                }
                if let Some(i) = remove {
                    self.favorites.remove(i);
                    let _ = save_lines("favorites.txt", &self.favorites);
                }
                if let Some(path) = open_path {
                    self.show_favorites = false;
                    self.open(path);
                }
                if ui.button("Close").clicked() {
                    self.show_favorites = false;
                }
            });
        if !open {
            self.show_favorites = false;
        }
    }
    fn themes_window(&mut self, ctx: &egui::Context) {
        if !self.show_themes {
            return;
        }
        let mut open = true;
        egui::Window::new("Organize themes")
            .open(&mut open)
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
            .default_width(360.0)
            .show(ctx, |ui| {
                if ui
                    .selectable_label(!self.dark_theme, "Default theme")
                    .clicked()
                {
                    self.set_theme(false);
                }
                if ui.selectable_label(self.dark_theme, "Dark theme").clicked() {
                    self.set_theme(true);
                }
                ui.label("Built-in themes only; there is no theme download page.");
                if ui.button("Close").clicked() {
                    self.show_themes = false;
                }
            });
        if !open {
            self.show_themes = false;
        }
    }
    fn passwords_window(&mut self, ctx: &egui::Context) {
        if !self.show_passwords {
            return;
        }
        let mut open = true;
        egui::Window::new("Password manager")
            .open(&mut open)
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
            .default_width(420.0)
            .show(ctx, |ui| {
                if !crate::vault_exists() && !self.vault_unlocked {
                    ui.label("No vault yet. Enter a master password, confirm it, and add your first saved password to create it.");
                }
                ui.horizontal(|ui| {
                    ui.label("Master password:");
                    ui.add(egui::TextEdit::singleline(&mut self.vault_master).password(true));
                    if ui.button("Unlock").clicked() {
                        match crate::vault_list(&self.vault_master) {
                            Ok(names) => {
                                self.vault_names = names;
                                self.vault_unlocked = true;
                                self.status = "Password vault unlocked".into();
                            }
                            Err(e) => {
                                self.vault_unlocked = false;
                                self.vault_names.clear();
                                self.status = format!("{e}");
                            }
                        }
                    }
                    if self.vault_unlocked && ui.button("Lock").clicked() {
                        self.vault_unlocked = false;
                        self.vault_names.clear();
                        self.vault_master.clear();
                        self.vault_master_confirm.clear();
                        self.vault_new_master.clear();
                        self.vault_new_master_confirm.clear();
                    }
                });
                if !crate::vault_exists() && !self.vault_unlocked {
                    ui.horizontal(|ui| {
                        ui.label("Confirm master:");
                        ui.add(egui::TextEdit::singleline(&mut self.vault_master_confirm).password(true));
                    });
                }
                if self.vault_unlocked {
                    ui.separator();
                    if self.vault_names.is_empty() {
                        ui.label("No saved passwords yet.");
                    }
                    let mut use_name: Option<String> = None;
                    let mut delete_name: Option<String> = None;
                    for name in self.vault_names.clone() {
                        ui.horizontal(|ui| {
                            if ui.button("Use").clicked() {
                                use_name = Some(name.clone());
                            }
                            ui.label(&name);
                            if ui.button("Delete").clicked() {
                                delete_name = Some(name.clone());
                            }
                        });
                    }
                    if let Some(name) = use_name {
                        match crate::vault_get(&self.vault_master, &name) {
                            Ok(pw) => {
                                self.password = pw;
                                self.status = format!("Saved password {name:?} set for this archive");
                            }
                            Err(e) => self.status = format!("{e}"),
                        }
                    }
                    if let Some(name) = delete_name {
                        match crate::vault_delete(&self.vault_master, &name) {
                            Ok(()) => {
                                self.vault_names.retain(|n| n != &name);
                                self.status = format!("Deleted saved password {name:?}");
                            }
                            Err(e) => self.status = format!("{e}"),
                        }
                    }
                }
                ui.separator();
                ui.label("Add / replace saved password:");
                ui.horizontal(|ui| {
                    ui.label("Name:");
                    ui.text_edit_singleline(&mut self.vault_new_name);
                });
                ui.horizontal(|ui| {
                    ui.label("Password:");
                    ui.add(egui::TextEdit::singleline(&mut self.vault_new_password).password(true));
                });
                if ui.button("Save password").clicked() {
                    // Creating the vault sets its master: a
                    // typo would lock the vault it just
                    // created, so creation needs the
                    // confirmation to match. The locked add
                    // re-judges creation, so a vault deleted
                    // since this check cannot be recreated
                    // unconfirmed.
                    let creation_confirmed = !self.vault_master.is_empty()
                        && self.vault_master == self.vault_master_confirm;
                    if !crate::vault_exists() && !creation_confirmed {
                        self.status =
                            "Master passwords do not match; vault not created".into();
                    } else {
                        match crate::vault_add_confirmed(
                            &self.vault_master,
                            self.vault_new_name.trim(),
                            &self.vault_new_password,
                            creation_confirmed,
                        ) {
                        Ok(replaced) => {
                            self.vault_unlocked = true;
                            self.vault_names =
                                crate::vault_list(&self.vault_master).unwrap_or_default();
                            self.vault_new_password.clear();
                            self.vault_master_confirm.clear();
                            self.status = if replaced {
                                "Replaced the saved password in the vault".into()
                            } else {
                                "Saved password stored in vault".into()
                            };
                        }
                            Err(e) => self.status = format!("{e}"),
                        }
                    }
                }
                if self.vault_unlocked {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("New master:");
                        ui.add(egui::TextEdit::singleline(&mut self.vault_new_master).password(true));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Confirm new:");
                        ui.add(egui::TextEdit::singleline(&mut self.vault_new_master_confirm).password(true));
                        if ui.button("Change master").clicked() {
                            if self.vault_new_master.is_empty()
                                || self.vault_new_master
                                    != self.vault_new_master_confirm
                            {
                                self.status = "New master passwords do not match; master password not changed".into();
                            } else {
                                match crate::vault_change_master(
                                    &self.vault_master,
                                    &self.vault_new_master,
                                ) {
                                    Ok(()) => {
                                        self.vault_master = std::mem::take(&mut self.vault_new_master);
                                        self.vault_new_master_confirm.clear();
                                        self.status = "Master password changed".into();
                                    }
                                    Err(e) => self.status = format!("{e}"),
                                }
                            }
                        }
                    });
                }
                if ui.button("Close").clicked() {
                    self.show_passwords = false;
                }
            });
        if !open {
            self.show_passwords = false;
        }
    }
    fn set_password_window(&mut self, ctx: &egui::Context) {
        if !self.show_set_password {
            return;
        }
        let mut open = true;
        egui::Window::new("Set password")
            .open(&mut open)
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
            .default_width(360.0)
            .show(ctx, |ui| {
                ui.label("Password:");
                ui.add(egui::TextEdit::singleline(&mut self.password).password(true).desired_width(300.0));
                ui.label("Re-enter password:");
                ui.add(egui::TextEdit::singleline(&mut self.set_password_confirm).password(true).desired_width(300.0));
                ui.checkbox(&mut self.add_encrypt_names, "Encrypt file names");
                ui.horizontal(|ui| {
                    if ui.button("OK").clicked() {
                        if self.password != self.set_password_confirm {
                            self.message = Some(("Set password".into(), "Passwords do not match".into()));
                        } else {
                            self.save_settings();
                            self.show_set_password = false;
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.show_set_password = false;
                    }
                });
            });
        if !open {
            self.show_set_password = false;
        }
    }
    fn message_window(&mut self, ctx: &egui::Context) {
        let Some((title, text)) = self.message.clone() else { return };
        let mut open = true;
        egui::Window::new(title)
            .open(&mut open)
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
            .default_width(420.0)
            .show(ctx, |ui| {
                ui.label(&text);
                ui.horizontal(|ui| {
                    if ui.button("OK").clicked() {
                        self.message = None;
                    }
                    // A denied destination offers the elevated
                    // restart here, matching the native front
                    // end; declining the consent prompt is quiet.
                    if crate::gui_should_offer_elevation(&text)
                        && ui.button("Restart as administrator").clicked()
                        && self.request_admin_access()
                    {
                        self.message = None;
                    }
                });
            });
        if !open {
            self.message = None;
        }
    }
    fn about_window(&mut self, ctx: &egui::Context) {
        if !self.show_about {
            return;
        }
        let mut open = true;
        let banner = self.texture(ctx, 1);
        let icon = self.texture(ctx, 2);
        egui::Window::new("About RustRAR")
            .open(&mut open)
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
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
                        ui.label("RustRAR");
                        ui.label(format!("Version {}", crate::VERSION));
                        ui.label("Copyright \u{00a9} 2026 RustRAR contributors");
                        ui.label("Free and open source (MIT)");
                    });
                    ui.vertical(|ui| {
                        if ui.button("OK").clicked() {
                            self.show_about = false;
                        }
                        if ui.button("License").clicked() {
                            self.show_text_window(
                                "License",
                                "RustRAR is a clean-room archive tool. Use it under the license terms supplied with your copy; no warranty is provided.",
                            );
                        }
                        if ui.button("Acknowledgments").clicked() {
                            self.show_text_window(
                                "Acknowledgments",
                                "Thanks to the Rust, egui/eframe, zip, sevenz-rust, tar, flate2, bzip2, xz2, and zstd projects whose libraries power this build.",
                            );
                        }
                        if ui.button("Home page").clicked() {
                            match crate::open_with_system(Path::new("https://github.com/IntellsGamer/RustRAR")) {
                                Ok(()) => self.status = "Opened RustRAR home page".into(),
                                Err(e) => self.status = format!("Cannot open home page: {e}"),
                            }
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
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
            .default_width(560.0)
            .show(ctx, |ui| {
              egui::ScrollArea::vertical()
                .max_height(820.0)
                .show(ui, |ui| {
                ui.horizontal(|ui| {
                    for (i, tab) in ["General", "Advanced", "Options", "Files", "Backup", "Time", "Comment"].iter().enumerate() {
                        if ui.selectable_label(self.add_tab == i, *tab).clicked() {
                            self.add_tab = i;
                        }
                    }
                });
                ui.separator();
                if self.add_tab == 0 {
                ui.horizontal(|ui| {
                    ui.label("Archive name");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Browse...").clicked() {
                            if let Some(out) = rfd::FileDialog::new()
                                .add_filter("Archive", &["rar", "zip", "7z", "tar", "gz", "bz2", "xz", "zst"])
                                .save_file()
                            {
                                self.add_name = out.display().to_string();
                                if let Some(f) =
                                    crate::add_format_index_for_name(&self.add_name)
                                {
                                    self.add_format = f;
                                }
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
                    let mut format_changed = false;
                    cols[0].group(|ui| {
                        ui.label("Archive format");
                        ui.horizontal(|ui| {
                            format_changed |= ui.radio_value(&mut self.add_format, 0, "RAR").changed();
                            format_changed |= ui.radio_value(&mut self.add_format, 1, "ZIP").changed();
                        });
                        ui.horizontal(|ui| {
                            format_changed |= ui.radio_value(&mut self.add_format, 2, "7z").changed();
                            // TAR radio keeps the chosen subtype.
                            let tar = self.add_format >= 3;
                            if ui.radio(tar, "TAR").clicked() && !tar {
                                self.add_format = 3;
                                format_changed = true;
                            }
                        });
                        ui.add_enabled_ui(self.add_format >= 3, |ui| {
                            let mut subtype = self.add_format.saturating_sub(3).min(4);
                            egui::ComboBox::from_id_salt("add_tar_type")
                                .selected_text(crate::ADD_FORMATS[3 + subtype].1)
                                .show_ui(ui, |ui| {
                                    for (i, label) in
                                        ["tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst"]
                                            .iter()
                                            .enumerate()
                                    {
                                        if ui
                                            .selectable_value(&mut subtype, i, *label)
                                            .changed()
                                        {
                                            self.add_format = 3 + subtype;
                                            format_changed = true;
                                        }
                                    }
                                });
                        });
                    });
                    if format_changed {
                        self.add_name = crate::with_add_format_extension(
                            self.add_name.trim(),
                            self.add_format,
                        );
                        // Uncheck options the format cannot honor.
                        if self.add_format != 0 && self.add_format != 1 {
                            self.add_sfx = false;
                            self.add_recovery = false;
                            self.add_lock = false;
                        }
                        if self.add_format != 0 && self.add_format != 2 {
                            self.solid = false;
                        }
                        self.default_format = self.add_format;
                        self.save_settings();
                    }
                    cols[0].label("Compression method");
                    cols[0].add_enabled_ui(self.add_format != 3, |ui| {
                    egui::ComboBox::from_id_salt("add_method")
                        .selected_text(match self.level {
                            0 => "Store",
                            1 => "Fastest",
                            2 => "Fast",
                            3..=6 => "Normal",
                            7..=8 => "Good",
                            _ => "Best",
                        })
                        .show_ui(ui, |ui| {
                            for (lvl, name) in [(0, "Store"), (1, "Fastest"), (3, "Fast"), (5, "Normal"), (7, "Good"), (9, "Best")] {
                                if ui.selectable_label(self.level == lvl, name).clicked() {
                                    self.level = lvl;
                                    self.save_settings();
                                }
                            }
                        });
                    });
                    cols[0].label("Dictionary size");
                    let before_dict = self.dictionary;
                    cols[0].add_enabled_ui(
                        self.add_format == 0 || self.add_format == 2,
                        |ui| {
                            egui::ComboBox::from_id_salt("add_dictionary")
                                .selected_text(
                                    DICTIONARY_LABELS
                                        [self.dictionary.min(DICTIONARY_LABELS.len() - 1)],
                                )
                                .show_ui(ui, |ui| {
                                    for (i, label) in DICTIONARY_LABELS.iter().enumerate() {
                                        ui.selectable_value(&mut self.dictionary, i, *label);
                                    }
                                });
                        },
                    );
                    if self.dictionary != before_dict {
                        self.level = dictionary_level(self.dictionary);
                        self.add_estimate_shown = false;
                        self.save_settings();
                    }
                    cols[0].label("Split to volumes, size");
                    if cols[0]
                        .add(
                            egui::TextEdit::singleline(&mut self.add_volume)
                                .hint_text("(no splitting) e.g. 10M")
                                .desired_width(160.0),
                        )
                        .changed()
                    {
                        self.add_estimate_shown = false;
                    }
                    cols[1].label("Update mode");
                    egui::ComboBox::from_id_salt("add_update_mode")
                        .selected_text(
                            [
                                "Add and replace files",
                                "Add and update files",
                                "Freshen existing files only",
                                "Synchronize archive contents",
                            ][self.add_update_mode.min(3)],
                        )
                        .show_ui(&mut cols[1], |ui| {
                            for (i, label) in [
                                "Add and replace files",
                                "Add and update files",
                                "Freshen existing files only",
                                "Synchronize archive contents",
                            ]
                            .iter()
                            .enumerate()
                            {
                                if ui
                                    .selectable_value(&mut self.add_update_mode, i, *label)
                                    .changed()
                                {
                                    self.save_settings();
                                }
                            }
                        });
                    cols[1].group(|ui| {
                        ui.label("Archiving options");
                        ui.checkbox(&mut self.add_delete_after, "Delete files after archiving");
                        ui.add_enabled_ui(self.add_format == 0 || self.add_format == 1, |ui| {
                            ui.checkbox(&mut self.add_sfx, "Create SFX archive");
                        });
                        ui.add_enabled_ui(self.add_format == 0 || self.add_format == 2, |ui| {
                            ui.checkbox(&mut self.solid, "Create solid archive");
                        });
                        ui.add_enabled_ui(self.add_format == 0 || self.add_format == 1, |ui| {
                            ui.checkbox(&mut self.add_recovery, "Add recovery record");
                        });
                        ui.checkbox(&mut self.add_test_after, "Test archived files");
                        ui.add_enabled_ui(self.add_format == 0 || self.add_format == 1, |ui| {
                            ui.checkbox(&mut self.add_lock, "Lock archive");
                        });
                    });
                    if cols[1]
                        .add_enabled(self.add_format < 3, egui::Button::new("Set password..."))
                        .clicked()
                    {
                        self.show_set_password = true;
                    }
                });
                }
                // Tab-specific controls replace General, never append.
                match self.add_tab {
                    1 => {
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.label("Threads:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.add_threads)
                                        .hint_text("(auto)")
                                        .desired_width(80.0),
                                )
                                .changed()
                            {
                                self.save_settings();
                            }
                            if ui
                                .checkbox(&mut self.add_encrypt_names, "Encrypt file names")
                                .changed()
                            {
                                self.save_settings();
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("Checksum:");
                            if ui
                                .radio_value(&mut self.add_blake2, false, "CRC32")
                                .changed()
                            {
                                self.save_settings();
                            }
                            if ui
                                .radio_value(&mut self.add_blake2, true, "BLAKE2")
                                .changed()
                            {
                                self.save_settings();
                            }
                            if ui
                                .checkbox(&mut self.add_quick_open, "Add quick open information")
                                .changed()
                            {
                                self.save_settings();
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label("File paths:");
                            if ui
                                .radio_value(&mut self.add_path_mode, 0, "Store relative paths")
                                .changed()
                            {
                                self.save_settings();
                            }
                            if ui
                                .radio_value(&mut self.add_path_mode, 1, "Do not store paths")
                                .changed()
                            {
                                self.save_settings();
                            }
                            if ui
                                .radio_value(&mut self.add_path_mode, 3, "Store full paths")
                                .changed()
                            {
                                self.save_settings();
                            }
                        });
                        ui.label("Dictionary size and volume size are on the General tab.");
                    }
                    2 => {
                        ui.separator();
                        ui.checkbox(&mut self.add_delete_after, "Delete files after archiving");
                        ui.checkbox(&mut self.add_sfx, "Create SFX archive");
                        if self.add_sfx {
                            ui.label("SFX payload format follows the archive format (ZIP/RAR).");
                            ui.horizontal(|ui| {
                                ui.label("SFX title:");
                                ui.add(egui::TextEdit::singleline(&mut self.add_sfx_title).desired_width(220.0));
                            });
                            ui.horizontal(|ui| {
                                ui.label("SFX text:");
                                ui.add(egui::TextEdit::multiline(&mut self.add_sfx_text).desired_width(220.0).desired_rows(2));
                            });
                            ui.horizontal(|ui| {
                                ui.label("SFX license title:");
                                ui.add(egui::TextEdit::singleline(&mut self.add_sfx_license_title).desired_width(220.0));
                            });
                            ui.horizontal(|ui| {
                                ui.label("SFX license:");
                                ui.add(egui::TextEdit::multiline(&mut self.add_sfx_license).desired_width(220.0).desired_rows(3));
                            });
                            ui.horizontal(|ui| {
                                ui.label("SFX extract path:");
                                ui.add(egui::TextEdit::singleline(&mut self.add_sfx_path).hint_text("(current folder)").desired_width(220.0));
                            });
                            ui.horizontal(|ui| {
                                ui.label("SFX run after:");
                                ui.add(egui::TextEdit::singleline(&mut self.add_sfx_setup).hint_text("e.g. setup.exe").desired_width(220.0));
                            });
                            ui.horizontal(|ui| {
                                ui.label("SFX overwrite:");
                                egui::ComboBox::from_id_salt("sfx-overwrite")
                                    .selected_text(["Ask", "Overwrite", "Skip"][self.add_sfx_overwrite.min(2)])
                                    .show_ui(ui, |ui| {
                                        for (i, name) in ["Ask", "Overwrite", "Skip"].iter().enumerate() {
                                            ui.selectable_value(&mut self.add_sfx_overwrite, i, *name);
                                        }
                                    });
                            });
                            ui.checkbox(&mut self.add_sfx_silent, "SFX silent mode");
                            ui.checkbox(&mut self.add_sfx_tempmode, "SFX TempMode (extract to temp, run setup, delete)");
                            if self.add_sfx_tempmode {
                                ui.horizontal(|ui| {
                                    ui.label("TempMode question:");
                                    ui.add(egui::TextEdit::singleline(&mut self.add_sfx_temp_question).desired_width(220.0));
                                });
                                ui.horizontal(|ui| {
                                    ui.label("TempMode title:");
                                    ui.add(egui::TextEdit::singleline(&mut self.add_sfx_temp_title).desired_width(220.0));
                                });
                            }
                            ui.horizontal(|ui| {
                                ui.label("SFX shortcuts:");
                                ui.add(egui::TextEdit::multiline(&mut self.add_sfx_shortcuts).hint_text("D,app.exe,My App,Description,My App").desired_width(220.0).desired_rows(2));
                            });
                            ui.label("One shortcut per line: D|P|T|S,src[,folder,description,name,icon]");
                            ui.horizontal(|ui| {
                                ui.label("SFX icon (.ico):");
                                ui.add(egui::TextEdit::singleline(&mut self.add_sfx_icon).desired_width(220.0));
                                if ui.button("Browse...").clicked() {
                                    if let Some(p) = rfd::FileDialog::new().add_filter("Icon", &["ico"]).pick_file() {
                                        self.add_sfx_icon = p.to_string_lossy().into_owned();
                                    }
                                }
                            });
                        }
                        ui.checkbox(&mut self.solid, "Create solid archive");
                        ui.checkbox(&mut self.add_recovery, "Add recovery record");
                        ui.checkbox(&mut self.add_test_after, "Test archived files");
                        ui.checkbox(&mut self.add_lock, "Lock archive");
                    }
                    3 => {
                        ui.separator();
                        ui.label(format!("{} file(s) to add", self.add_files_pending.len()));
                        let mut remove: Option<usize> = None;
                        for (i, file) in self.add_files_pending.clone().iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(file.display().to_string());
                                if ui.button("Remove").clicked() {
                                    remove = Some(i);
                                }
                            });
                        }
                        if let Some(i) = remove {
                            self.add_files_pending.remove(i);
                            self.add_estimate_shown = false;
                        }
                        ui.horizontal(|ui| {
                            if ui.button("Add files...").clicked() {
                                if let Some(files) = rfd::FileDialog::new().pick_files() {
                                    self.add_files_pending.extend(files);
                                    self.add_estimate_shown = false;
                                }
                            }
                            if ui.button("Add folder...").clicked() {
                                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                    self.add_files_pending.push(dir);
                                    self.add_estimate_shown = false;
                                }
                            }
                            if ui.button("Remove all").clicked() {
                                self.add_files_pending.clear();
                                self.add_estimate_shown = false;
                            }
                        });
                    }
                    4 => {
                        ui.separator();
                        if ui
                            .checkbox(&mut self.add_use_mask, "Generate archive name by mask")
                            .changed()
                        {
                            self.save_settings();
                        }
                        ui.horizontal(|ui| {
                            ui.label("Name mask:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut self.add_name_mask)
                                        .desired_width(240.0),
                                )
                                .changed()
                            {
                                self.save_settings();
                            }
                        });
                        ui.label("Mask tokens: %Y year, %M month, %D day, %H hour, %N minute, %S second");
                    }
                    5 => {
                        ui.separator();
                        ui.checkbox(
                            &mut self.add_time_latest,
                            "Set archive time to latest input file",
                        );
                    }
                    6 => {
                        ui.separator();
                        ui.label("Archive comment:");
                        ui.add_enabled(
                            self.add_format == 0 || self.add_format == 1,
                            egui::TextEdit::multiline(&mut self.add_comment)
                                .desired_width(520.0)
                                .desired_rows(4),
                        );
                    }
                    _ => {}
                }
                if !self.add_estimate.is_empty() {
                    ui.label(format!("Estimate: {}", self.add_estimate));
                }
                ui.separator();
                ui.horizontal(|ui| {
                    // Effective output: format radio and SFX are honored,
                    // not silently ignored.
                    let mut out = if self.add_use_mask {
                        let stem = crate::expand_name_mask(self.add_name_mask.trim());
                        let ext = crate::ADD_FORMATS[self.add_format.min(7)].1;
                        PathBuf::from(format!("{stem}.{ext}"))
                    } else {
                        PathBuf::from(crate::with_add_format_extension(
                            self.add_name.trim(),
                            self.add_format,
                        ))
                    };
                    if out.parent().map(|p| p.as_os_str().is_empty()).unwrap_or(true) {
                        if let Some(first) = self.add_files_pending.first() {
                            if let Some(parent) = first.parent() {
                                out = parent.join(&out);
                            }
                        }
                    }
                    if self.add_sfx {
                        out = out.with_extension("exe");
                    }
                    let volume = !self.add_volume.trim().is_empty();
                    let out_exists = out.symlink_metadata().is_ok()
                        || (volume
                            && out
                                .parent()
                                .map(|d| {
                                    volume_part_files(
                                        d,
                                        &out.file_name()
                                            .unwrap_or_default()
                                            .to_string_lossy(),
                                    )
                                })
                                .map(|v| !v.is_empty())
                                .unwrap_or(false));
                    let update_existing =
                        out_exists && !self.add_sfx && self.add_update_mode != 0;
                    let ok_label = if out_exists && !update_existing && !self.add_confirm_overwrite {
                        "Overwrite existing archive?"
                    } else if self.estimate_first && !self.add_estimate_shown {
                        "Estimate, then create"
                    } else {
                        "OK"
                    };
                    if ui.button(ok_label).clicked() {
                        if out_exists && !update_existing && !self.add_confirm_overwrite {
                            self.add_confirm_overwrite = true;
                            self.status =
                                "Archive exists; click again to overwrite".into();
                        } else if self.add_files_pending.is_empty() {
                            self.status = "No files to add".into();
                        } else if self.estimate_first && !self.add_estimate_shown {
                            // Estimate-first: show the estimate and
                            // require a second click to create.
                            self.add_estimate =
                                self.estimate_text(&self.add_files_pending.clone());
                            self.add_estimate_shown = true;
                            self.status =
                                format!("Estimate: {} - click OK to create", self.add_estimate);
                        } else if self.add_sfx && volume {
                            self.status =
                                "SFX archives cannot be split to volumes".into();
                        } else if self.add_sfx
                            && self
                                .add_sfx_shortcuts
                                .lines()
                                .filter(|l| !l.trim().is_empty())
                                .any(|l| crate::parse_sfx_shortcut(l.trim()).is_none())
                        {
                            self.status =
                                "Bad SFX shortcut (want D|P|T|S,src[,folder,description,name,icon])"
                                    .into();
                        } else if self.add_sfx
                            && !self.add_sfx_icon.trim().is_empty()
                            && !Path::new(self.add_sfx_icon.trim()).is_file()
                        {
                            self.status = "SFX icon file not found".into();
                        } else if self.add_sfx
                            && !self.add_sfx_license_title.trim().is_empty()
                            && self.add_sfx_license.trim().is_empty()
                        {
                            self.status =
                                "SFX license title needs license text".into();
                        } else if volume
                            && self.add_format != 0
                            && (self.add_recovery
                                || self.add_lock
                                || self.add_quick_open
                                || !self.add_comment.trim().is_empty())
                        {
                            self.status =
                                "Recovery record, lock, quick open, and comment combine with volumes only for RAR"
                                    .into();
                        } else if volume && crate::parse_size(self.add_volume.trim()).is_err() {
                            self.status =
                                "Bad volume size (use bytes or b/k/m/g/t suffix)".into();
                        } else if self.add_format >= 3 && !self.password.is_empty() {
                            self.status =
                                "TAR formats cannot be encrypted; clear the password or choose RAR, ZIP or 7z"
                                    .into();
                        } else if self.add_format != 0
                            && self.add_format != 1
                            && !self.add_comment.trim().is_empty()
                        {
                            self.status =
                                "Archive comment is only supported for RAR and ZIP".into();
                        } else if self.add_encrypt_names
                            && self.add_format != 0
                            && self.add_format != 2
                        {
                            self.status =
                                "Encrypt file names is only supported for RAR and 7z".into();
                        } else if self.add_encrypt_names && self.password.is_empty() {
                            self.status =
                                "Encrypt file names needs a password (Set password)".into();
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
                                    let sfx = self.add_sfx;
                                    let sfx_opt = |on: bool, v: &str| -> Option<String> {
                                        if on && !v.trim().is_empty() {
                                            Some(v.trim().to_string())
                                        } else {
                                            None
                                        }
                                    };
                                    let comment = self.add_comment.clone();
                                    let time_latest = self.add_time_latest;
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
                                        ("RUSTAR_SFX_TITLE", sfx_opt(sfx, &self.add_sfx_title)),
                                        ("RUSTAR_SFX_TEXT", sfx_opt(sfx, &self.add_sfx_text)),
                                        (
                                            "RUSTAR_SFX_LICENSE_TITLE",
                                            sfx_opt(sfx, &self.add_sfx_license_title),
                                        ),
                                        ("RUSTAR_SFX_LICENSE", sfx_opt(sfx, &self.add_sfx_license)),
                                        ("RUSTAR_SFX_PATH", sfx_opt(sfx, &self.add_sfx_path)),
                                        ("RUSTAR_SFX_SETUP", sfx_opt(sfx, &self.add_sfx_setup)),
                                        (
                                            "RUSTAR_SFX_SILENT",
                                            if sfx && self.add_sfx_silent {
                                                Some("1".into())
                                            } else {
                                                None
                                            },
                                        ),
                                        (
                                            "RUSTAR_SFX_OVERWRITE",
                                            if sfx && self.add_sfx_overwrite > 0 {
                                                Some(
                                                    ["ask", "overwrite", "skip"]
                                                        [self.add_sfx_overwrite.min(2)]
                                                        .into(),
                                                )
                                            } else {
                                                None
                                            },
                                        ),
                                        (
                                            "RUSTAR_SFX_TEMPMODE",
                                            if sfx && self.add_sfx_tempmode {
                                                Some("1".into())
                                            } else {
                                                None
                                            },
                                        ),
                                        (
                                            "RUSTAR_SFX_TEMP_QUESTION",
                                            sfx_opt(
                                                sfx && self.add_sfx_tempmode,
                                                &self.add_sfx_temp_question,
                                            ),
                                        ),
                                        (
                                            "RUSTAR_SFX_TEMP_TITLE",
                                            sfx_opt(
                                                sfx && self.add_sfx_tempmode,
                                                &self.add_sfx_temp_title,
                                            ),
                                        ),
                                        (
                                            "RUSTAR_SFX_SHORTCUTS",
                                            sfx_opt(sfx, &self.add_sfx_shortcuts),
                                        ),
                                        ("RUSTAR_SFX_ICON", sfx_opt(sfx, &self.add_sfx_icon)),
                                        (
                                            "RUSTAR_SFX_FORMAT",
                                            if sfx {
                                                Some(
                                                    if self.add_format == 1 {
                                                        "zip"
                                                    } else {
                                                        "rar"
                                                    }
                                                    .into(),
                                                )
                                            } else {
                                                None
                                            },
                                        ),
                                        // SFX post-steps run inside
                                        // create_archive on the payload
                                        // (comment merges with the
                                        // script, lock/protect/test
                                        // before conversion); applying
                                        // them to the finished .exe
                                        // would clobber the script.
                                        (
                                            "RUSTAR_COMMENT_TEXT",
                                            if sfx && !comment.trim().is_empty() {
                                                Some(comment.clone())
                                            } else {
                                                None
                                            },
                                        ),
                                        ("RUSTAR_COMMENT_BYTES_FILE", None),
                                        (
                                            "RUSTAR_RR",
                                            if sfx && recovery {
                                                Some("5".into())
                                            } else {
                                                None
                                            },
                                        ),
                                        (
                                            "RUSTAR_LOCK",
                                            if sfx && lock {
                                                Some("1".into())
                                            } else {
                                                None
                                            },
                                        ),
                                        (
                                            "RUSTAR_TEST_AFTER",
                                            if sfx && test_after {
                                                Some("1".into())
                                            } else {
                                                None
                                            },
                                        ),
                                        (
                                            "RUSTAR_VOLUME",
                                            // The core reads a byte
                                            // count; the dialog text
                                            // may carry a suffix
                                            // (10M), which must be
                                            // converted, not passed
                                            // through to be dropped.
                                            if volume {
                                                crate::parse_size(self.add_volume.trim())
                                                    .ok()
                                                    .map(|n| n.to_string())
                                            } else {
                                                None
                                            },
                                        ),
                                        (
                                            // The snapshot states
                                            // the checkbox both
                                            // ways, so no ambient
                                            // value can decide
                                            // whether names are
                                            // encrypted.
                                            "RUSTAR_HP",
                                            Some(
                                                if self.add_encrypt_names {
                                                    "1"
                                                } else {
                                                    "0"
                                                }
                                                .into(),
                                            ),
                                        ),
                                        (
                                            "RUSTAR_HT",
                                            if self.add_blake2 {
                                                Some("b".into())
                                            } else {
                                                Some("c".into())
                                            },
                                        ),
                                        (
                                            "RUSTAR_QO",
                                            if self.add_quick_open {
                                                Some("1".into())
                                            } else {
                                                None
                                            },
                                        ),
                                        (
                                            "RUSTAR_THREADS",
                                            if self.add_threads.trim().is_empty() {
                                                None
                                            } else {
                                                Some(self.add_threads.trim().to_string())
                                            },
                                        ),
                                        (
                                            "RUSTAR_EP",
                                            Some(self.add_path_mode.to_string()),
                                        ),
                                    ]);
                                    self.save_settings();
                                    self.flush_settings();
                                    let out_worker = out.clone();
                                    let update_mode = self.add_update_mode;
                                    let spawned = self.spawn_job(
                                        "Creating archive",
                                        snapshot,
                                        move || {
                                            if update_existing {
                                                crate::add_update_archive(
                                                    &out_worker,
                                                    &inputs,
                                                    update_mode,
                                                )
                                                .map_err(|e| {
                                                    format!("Update failed: {e}")
                                                })?;
                                            } else {
                                                create_archive_preserving(
                                                    &out_worker,
                                                    &inputs,
                                                    &files,
                                                    volume,
                                                )
                                                .map_err(|e| {
                                                    format!("Create failed: {e}")
                                                })?;
                                            }
                                            if !sfx && !comment.trim().is_empty() {
                                                crate::comment(&out_worker, Some(&comment))
                                                    .map_err(|e| {
                                                        format!("Comment failed: {e}")
                                                    })?;
                                            }
                                            if time_latest {
                                                set_archive_mtime_latest(
                                                    &out_worker,
                                                    &files,
                                                )
                                                .map_err(|e| {
                                                    format!(
                                                        "Set archive time failed: {e}"
                                                    )
                                                })?;
                                            }
                                            // Post-steps: failures are
                                            // reported and stop delete-after.
                                            if !sfx && recovery {
                                                crate::protect(&out_worker, 5).map_err(
                                                    |e| {
                                                        format!(
                                                            "Recovery record failed: {e}"
                                                        )
                                                    },
                                                )?;
                                            }
                                            if !sfx && test_after {
                                                crate::test(&out_worker).map_err(|e| {
                                                    format!("Test after archiving failed: {e}")
                                                })?;
                                            }
                                            if !sfx && lock {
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
                        self.show_text_window(
                            "Archive name and parameters help",
                            "General sets name, format, method, dictionary size, and split volume size. Advanced sets threads and encrypted names. Files lists inputs. Backup can generate the name by mask. Time can stamp the archive with the latest input time. Comment is stored in the archive.",
                        );
                    }
                });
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
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
            .default_width(620.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    for (i, tab) in ["General", "Advanced", "Options"].iter().enumerate() {
                        if ui.selectable_label(self.extract_tab == i, *tab).clicked() {
                            self.extract_tab = i;
                        }
                    }
                });
                ui.separator();
                if self.extract_tab == 0 {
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
                        ui.radio_value(&mut self.extract_update_mode, 1, "Extract and update files");
                        ui.radio_value(&mut self.extract_update_mode, 2, "Freshen existing files only");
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
                        if ui
                            .checkbox(
                                &mut self.extract_display_explorer,
                                "Display files in Explorer",
                            )
                            .changed()
                        {
                            self.save_settings();
                        }
                        ui.checkbox(
                            &mut self.extract_selected_only,
                            "Extract selected files only",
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
                }
                if self.extract_tab == 1 {
                    ui.horizontal(|ui| {
                        ui.label("Default extract folder:");
                        if ui
                            .add(
                                egui::TextEdit::singleline(
                                    &mut self.default_extract_folder,
                                )
                                .desired_width(320.0),
                            )
                            .changed()
                        {
                            self.save_settings();
                        }
                        if ui.button("Use as destination").clicked() {
                            self.extract_dest = self.default_extract_folder.clone();
                        }
                    });
                } else if self.extract_tab == 2 {
                    if ui
                        .checkbox(&mut self.wipe_temp, "Wipe temp files before deleting")
                        .changed()
                    {
                        self.save_settings();
                    }
                    if ui
                        .checkbox(&mut self.reuse_viewer, "Reuse viewer window")
                        .changed()
                    {
                        self.save_settings();
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    let ok_label = if self.extract_confirm_overwrite {
                        "Overwrite existing files?"
                    } else {
                        "OK"
                    };
                    if ui.button(ok_label).clicked() {
                        if let Some(p) = self.archive.clone() {
                            let dest = PathBuf::from(self.extract_dest.trim());
                            if dest.as_os_str().is_empty() {
                                self.status = "Enter a destination path".into();
                            } else if self.overwrite_mode == "ask"
                                && !self.extract_confirm_overwrite
                                && self.entries.iter().any(|e| {
                                    !e.is_dir
                                        && safe_extract_target(&dest, &e.name)
                                            .map(|t| t.symlink_metadata().is_ok())
                                            .unwrap_or(false)
                                })
                            {
                                self.extract_confirm_overwrite = true;
                                self.status =
                                    "Some files exist; click again to overwrite".into();
                            } else if self.spawn_extract_opts(
                                p,
                                dest,
                                self.extract_selected_only
                                    || !self.selected.is_empty(),
                                self.extract_keep_broken,
                                self.extract_update_mode,
                                self.extract_display_explorer,
                            ) {
                                self.extract_confirm_overwrite = false;
                                self.show_extract = false;
                            }
                        } else {
                            self.show_extract = false;
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.extract_confirm_overwrite = false;
                        self.show_extract = false;
                    }
                    if ui.button("Help").clicked() {
                        self.show_text_window(
                            "Extraction help",
                            "Choose a destination folder. Update mode extracts only newer files; Freshen only updates files that already exist. Overwrite mode controls existing files; Ask requires a second confirmation click.",
                        );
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
            .resizable(true)
            .min_width(420.0)
            .max_width(1100.0)
            .min_height(220.0)
            .max_height(900.0)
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
                                        let files = self.wizard_files.clone();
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
                                                create_archive_preserving(
                                                    &out, &inputs, &files, false,
                                                )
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

/// RustRAR shows plain numbers with thousands separators in Size/Packed.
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

/// Whether a failed Glow start may fall back at all, and
/// whether the software-rendering relaunch is the next
/// step. A session that already started (the app was
/// created) and then errored is not a renderer failure:
/// falling back would resurrect a window the user may
/// have just closed. The relaunch runs once (its marker
/// is set in the child) and only when software rendering
/// was not already in force, since relaunching into the
/// same configuration can only fail the same way.
fn render_fallback(
    started: bool,
    mesa_marker_present: bool,
    already_software: bool,
) -> (bool, bool) {
    let fallback = !started;
    (fallback, fallback && !mesa_marker_present && !already_software)
}

pub fn run(archive: Option<PathBuf>) -> std::io::Result<()> {
    // Native OpenGL (glow) preferred. Mesa software OpenGL
    // only when native OpenGL fails to start (remote
    // desktops, old VMs, missing GPU drivers), by
    // relaunching this same executable with the software
    // rasterizer forced; wgpu is the last fallback. This
    // front end is the non-Windows one, so there are no
    // Mesa DLLs to stage: the system Mesa reads the
    // environment below.
    let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    match run_with(eframe::Renderer::Glow, archive.clone(), &started) {
        Ok(()) => Ok(()),
        Err(e) => {
            let (fallback, relaunch) = render_fallback(
                started.load(std::sync::atomic::Ordering::SeqCst),
                std::env::var_os("RUSTRAR_MESA").is_some(),
                std::env::var("LIBGL_ALWAYS_SOFTWARE").is_ok_and(|v| {
                    matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                }),
            );
            if !fallback {
                return Err(e);
            }
            if relaunch {
                if let Some(result) = relaunch_with_mesa(&archive) {
                    return result;
                }
            }
            eprintln!("rustrar: OpenGL failed ({e}), trying wgpu");
            run_with(eframe::Renderer::Wgpu, archive, &started)
        }
    }
}

/// Relaunch this same executable with Mesa's software
/// rasterizer forced, so a broken or absent GPU driver
/// does not decide whether the window opens. Running the
/// same path keeps portable-mode config resolution and
/// every other exe-relative lookup identical to this
/// copy. The child carries the marker, so its own
/// failure falls through to wgpu instead of relaunching
/// again. This process waits for the child, exactly as
/// it would have waited for its own window: a spawn that
/// succeeded is not a window that opened, and reporting
/// success for a child that died at startup would lose
/// both the error and the fallback. None means the child
/// could not be spawned at all, so the caller falls
/// through to wgpu here.
fn relaunch_with_mesa(
    archive: &Option<PathBuf>,
) -> Option<std::io::Result<()>> {
    let Ok(exe) = std::env::current_exe() else { return None };
    let mut cmd = std::process::Command::new(&exe);
    // A fresh GUI copy: no credentials, and none of the
    // launching process's operation choices or role guards
    // (background/elevated-retry) leak into it. Config and
    // vault locations stay, so it opens the same settings.
    crate::scrub_credential_env(&mut cmd);
    crate::scrub_operation_env(&mut cmd);
    // An innocuous alias variable carrying the master
    // password goes too: the fresh copy holds no
    // credential store to judge it against later.
    crate::scrub_ambient_secret_env(&mut cmd, false);
    cmd.env("RUSTRAR_MESA", "1")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .env("GALLIUM_DRIVER", "llvmpipe");
    if let Some(a) = archive {
        cmd.arg(a);
    }
    let mut child = cmd.spawn().ok()?;
    Some(match child.wait() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(std::io::Error::other(format!(
            "software-rendering copy exited with {status}"
        ))),
        Err(e) => Err(e),
    })
}

fn run_with(
    renderer: eframe::Renderer,
    archive: Option<PathBuf>,
    started: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<()> {
    // RustRAR logo as window icon.
    let icon = image::load_from_memory(APP_ICON_PNG).ok().map(|img| {
        let rgba = img.to_rgba8();
        let (w, h) = rgba.dimensions();
        std::sync::Arc::new(egui::IconData { rgba: rgba.into_raw(), width: w, height: h })
    });
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([960.0, 640.0])
        .with_min_inner_size([720.0, 440.0])
        .with_title("RustRAR")
        .with_drag_and_drop(true);
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        renderer,
        ..Default::default()
    };
    let started = started.clone();
    eframe::run_native(
        "RustRAR",
        options,
        Box::new(move |cc| {
            // The app is being created: from here an error
            // is a session error, not a renderer start
            // failure, and must not fall back.
            started.store(true, std::sync::atomic::Ordering::SeqCst);
            // Segoe UI from Windows itself when present, softer than
            // egui's bundled font.
            if let Ok(font) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
                let mut fonts = egui::FontDefinitions::default();
                fonts.font_data.insert(
                    "segoe".to_owned(),
                    egui::FontData::from_owned(font).into(),
                );
                fonts
                    .families
                    .entry(egui::FontFamily::Proportional)
                    .or_default()
                    .insert(0, "segoe".to_owned());
                cc.egui_ctx.set_fonts(fonts);
            }
            let mut app = match archive {
                Some(p) => App::with_archive(p),
                None => App::default(),
            };
            apply_theme(&cc.egui_ctx, app.dark_theme);
            app.apply_priority();
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| std::io::Error::other(e.to_string()))
}

#[cfg(test)]
mod decode_tests {
    #[test]
    fn render_fallback_only_before_start_and_relaunch_once() {
        // Glow never started: fall back, relaunching into
        // software rendering first.
        assert_eq!(super::render_fallback(false, false, false), (true, true));
        // The relaunched copy (marker set) or a copy
        // already on software rendering goes to wgpu.
        assert_eq!(super::render_fallback(false, true, false), (true, false));
        assert_eq!(super::render_fallback(false, false, true), (true, false));
        // A session that started and then errored is not
        // a renderer failure: no fallback resurrects it.
        assert_eq!(super::render_fallback(true, false, false), (false, false));
    }

    #[test]
    fn neutral_op_env_injects_no_compression_choices() {
        let env = super::neutral_op_env(Some("secret".into()), true);
        assert!(env.vars.is_empty());
        assert_eq!(env.password.as_deref(), Some("secret"));
        assert!(env.keep_password);
    }

    #[test]
    fn rename_dialog_stays_bound_to_its_archive() {
        use std::path::Path;
        let identity = crate::ArchiveIdentity {
            stable: Some((1, 2)),
            size: 100,
            modified: Some((3, 4)),
            changed: Some((5, 6)),
            digest: Some([7; 32]),
        };
        let changed = crate::ArchiveIdentity {
            size: 101,
            ..identity
        };
        let dialog = Path::new("/tmp/first.zip");
        // Same archive, same version: the confirm acts.
        assert_eq!(
            super::rename_target_archive(
                Some(dialog),
                Some(identity),
                Some(dialog),
                Some(identity)
            ),
            Some(dialog)
        );
        // Another archive loaded, the same path reloaded
        // after a change, or no archive at all: the
        // dialog's entry name belongs to the old version
        // and the confirm must not act.
        for (loaded, loaded_identity) in [
            (Some(Path::new("/tmp/second.zip")), Some(identity)),
            (Some(dialog), Some(changed)),
            (Some(dialog), None),
            (None, None),
        ] {
            assert_eq!(
                super::rename_target_archive(
                    Some(dialog),
                    Some(identity),
                    loaded,
                    loaded_identity
                ),
                None
            );
        }
        assert_eq!(
            super::rename_target_archive(None, None, Some(dialog), Some(identity)),
            None
        );
    }

    #[test]
    fn toolbar_corner_is_soft_white() {
        let img = super::decode_png(super::toolbar_png(100)).unwrap();
        assert_eq!(img.pixels[0], super::egui::Color32::WHITE);
    }
}
