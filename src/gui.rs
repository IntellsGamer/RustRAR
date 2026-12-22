// RustRAR GUI, layout modeled on WinRAR 7.x main window:
// menu bar (File/Commands/Tools/Options/Help), icon toolbar with labels,
// address bar, file list (Name/Size/Packed/Type/Modified/CRC32), status bar.
// Classic light theme: white list, light gray chrome, blue selection.
// All settings live in the Options dialog, not on the main window.
use eframe::egui;
use std::collections::HashSet;
use std::path::PathBuf;

use crate::EntryInfo;

const CHROME: egui::Color32 = egui::Color32::from_rgb(0xF0, 0xF0, 0xF0);
const CHROME_LINE: egui::Color32 = egui::Color32::from_rgb(0xD4, 0xD4, 0xD4);
const SELECT_BG: egui::Color32 = egui::Color32::from_rgb(0x00, 0x78, 0xD7);
const HOVER_BG: egui::Color32 = egui::Color32::from_rgb(0xE5, 0xF1, 0xFB);
const ROW_ALT: egui::Color32 = egui::Color32::from_rgb(0xF7, 0xF9, 0xFC);
const TEXT: egui::Color32 = egui::Color32::from_rgb(0x1A, 0x1A, 0x1A);
const TEXT_DIM: egui::Color32 = egui::Color32::from_rgb(0x5A, 0x5A, 0x5A);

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
}

impl Default for App {
    fn default() -> Self {
        let settings = crate::load_settings();
        std::env::set_var("RUSTAR_LEVEL", settings.level.to_string());
        std::env::set_var("RUSTAR_METHOD", &settings.method);
        std::env::set_var("RUSTAR_SOLID", if settings.solid { "1" } else { "0" });
        std::env::set_var("RUSTAR_OVERWRITE", &settings.overwrite_mode);
        Self {
            archive: None,
            entries: Vec::new(),
            status: "Ready".into(),
            password: String::new(),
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
        }
    }
}

impl App {
    pub fn with_archive(path: PathBuf) -> Self {
        let mut app = Self::default();
        app.open(path);
        app
    }

    fn save_settings(&self) {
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
            Err(e) => self.status = format!("Cannot open {}: {e}", path.display()),
        }
    }

    fn close_archive(&mut self) {
        self.archive = None;
        self.entries.clear();
        self.selected.clear();
        self.current_dir.clear();
        self.search.clear();
        self.address.clear();
        self.status = "Ready".into();
    }

    fn open_dialog(&mut self) {
        if let Some(p) = rfd::FileDialog::new()
            .add_filter("Archives", &["zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst"])
            .pick_file()
        {
            self.open(p);
        }
    }

    fn extract_here(&mut self) {
        if let Some(p) = self.archive.clone() {
            let dest = p.parent().map(|d| d.to_path_buf()).unwrap_or_default();
            self.status = match crate::extract(&p, dest, true) {
                Ok(()) => "Extracted".into(),
                Err(e) => format!("Extract failed: {e}"),
            };
        }
    }

    fn extract_to(&mut self) {
        if let (Some(p), Some(dest)) =
            (self.archive.clone(), rfd::FileDialog::new().pick_folder())
        {
            self.status = match crate::extract(&p, dest, true) {
                Ok(()) => "Extracted".into(),
                Err(e) => format!("Extract failed: {e}"),
            };
        }
    }

    fn test_archive(&mut self) {
        if let Some(p) = self.archive.clone() {
            self.status = match crate::test(&p) {
                Ok(()) => "Archive OK".into(),
                Err(e) => format!("Test failed: {e}"),
            };
        }
    }

    fn view_selected(&mut self) {
        let Some(p) = self.archive.clone() else { return };
        let Some(name) = self.selected.iter().find(|n| !n.ends_with('/')).cloned() else {
            self.status = "Select a file to view".into();
            return;
        };
        self.status = match crate::view_entry(&p, &name, true) {
            Ok(out) => format!("Opened {}", out.display()),
            Err(e) => format!("View failed: {e}"),
        };
    }

    fn delete_selected(&mut self) {
        let Some(p) = self.archive.clone() else { return };
        if self.selected.is_empty() {
            self.status = "Select entries to delete".into();
            return;
        }
        let names: Vec<String> = self.selected.iter().cloned().collect();
        match crate::delete_entries(&p, &names) {
            Ok(()) => {
                self.status = format!("Deleted {} entries", names.len());
                self.open(p);
            }
            Err(e) => self.status = format!("Delete failed: {e}"),
        }
    }

    fn add_files(&mut self) {
        if let Some(files) = rfd::FileDialog::new().pick_files() {
            self.create_from(files);
        }
    }

    fn repair_dialog(&mut self) {
        if let Some(p) = rfd::FileDialog::new().add_filter("ZIP", &["zip"]).pick_file() {
            if let Some(out) = rfd::FileDialog::new().add_filter("ZIP", &["zip"]).save_file() {
                std::env::set_var("RUSTAR_FORCE", "1");
                self.status = match crate::repair(&p, Some(&out)) {
                    Ok(()) => format!("Repaired to {}", out.display()),
                    Err(e) => format!("Repair failed: {e}"),
                };
            }
        }
    }

    fn convert_dialog(&mut self) {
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
                self.status = match crate::convert(&p, &out) {
                    Ok(()) => format!("Converted to {}", out.display()),
                    Err(e) => format!("Convert failed: {e}"),
                };
            }
        }
    }

    fn scan(&mut self) {
        if let Some(p) = self.archive.clone() {
            self.status = match crate::scan_archive(&p) {
                Ok(()) => "Scan clean".into(),
                Err(e) => format!("Scan: {e}"),
            };
        }
    }

    fn apply_profile(&mut self, name: &str) {
        match crate::profile_use(name) {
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
        let inputs: Vec<String> =
            files.iter().map(|f| f.to_string_lossy().into_owned()).collect();
        match crate::estimate_size(&inputs) {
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
        if files.is_empty() {
            return;
        }
        self.status = self.estimate_text(&files);
        if let Some(out) = rfd::FileDialog::new()
            .add_filter("Archive", &["zip", "7z", "tar", "gz", "zst"])
            .save_file()
        {
            let inputs: Vec<String> =
                files.iter().map(|f| f.to_string_lossy().into_owned()).collect();
            std::env::set_var("RUSTAR_FORCE", "1");
            self.status = match crate::create_archive(&out, &inputs) {
                Ok(()) => format!("Created {}", out.display()),
                Err(e) => format!("Create failed: {e}"),
            };
            if self.status.starts_with("Created") {
                self.open(out);
            }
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
            rows.sort_by(|a, b| {
                b.is_dir.cmp(&a.is_dir)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            return rows;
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
                        let mut size = 0u64;
                        let mut packed = 0u64;
                        let mut any_packed = false;
                        for x in &self.entries {
                            if !x.is_dir && x.name.starts_with(&full) {
                                size += x.size;
                                if let Some(pk) = x.packed {
                                    packed += pk;
                                    any_packed = true;
                                }
                            }
                        }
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
        let mut count = 0;
        let mut total = 0u64;
        for name in &self.selected {
            if name.ends_with('/') {
                for e in &self.entries {
                    if !e.is_dir && e.name.starts_with(name.as_str()) {
                        count += 1;
                        total += e.size;
                    }
                }
            } else if let Some(e) = self.entries.iter().find(|e| &e.name == name) {
                count += 1;
                total += e.size;
            }
        }
        (count, total)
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

/// WinRAR toolbar button: big icon, label under it, hover highlight.
fn toolbar_button(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    enabled: bool,
    hover: &str,
) -> bool {
    let size = egui::vec2(62.0, 54.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    let painter = ui.painter();
    if enabled && resp.hovered() {
        painter.rect_filled(rect, 3.0, HOVER_BG);
        painter.rect_stroke(rect, 3.0, egui::Stroke::new(1.0, egui::Color32::from_rgb(0x99, 0xC9, 0xEF)));
    }
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(rect.center().x, rect.min.y + 19.0),
        egui::vec2(30.0, 30.0),
    );
    draw_icon(painter, icon, icon_rect, enabled);
    let color = if enabled { TEXT } else { egui::Color32::from_rgb(0xA0, 0xA0, 0xA0) };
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
    visuals.window_rounding = egui::Rounding::same(4.0);
    visuals.menu_rounding = egui::Rounding::same(4.0);
    ctx.set_visuals(visuals);
    let mut style = (*ctx.style()).clone();
    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::new(13.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::new(13.0, egui::FontFamily::Proportional),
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
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        apply_light_theme(ctx);

        // window title like WinRAR: "<archive> - RustRAR"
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
                self.selected.insert(row.name);
            }
        }

        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect()
        });
        if !dropped.is_empty() {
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

        // ---------- menu bar ----------
        egui::TopBottomPanel::top("menubar")
            .frame(egui::Frame::none().fill(CHROME).inner_margin(egui::Margin::symmetric(4.0, 2.0)))
            .show(ctx, |ui| {
                egui::menu::bar(ui, |ui| {
                    ui.menu_button("File", |ui| {
                        if ui.button("Open archive\tCtrl+O").clicked() {
                            ui.close_menu();
                            self.open_dialog();
                        }
                        if ui.button("Close archive").clicked() {
                            ui.close_menu();
                            self.close_archive();
                        }
                        ui.separator();
                        if ui.button("Exit").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                    ui.menu_button("Commands", |ui| {
                        if ui.button("Add files to archive").clicked() {
                            ui.close_menu();
                            self.add_files();
                        }
                        if ui.add_enabled(has_archive, egui::Button::new("Extract here\tCtrl+E")).clicked() {
                            ui.close_menu();
                            self.extract_here();
                        }
                        if ui.add_enabled(has_archive, egui::Button::new("Extract to folder...")).clicked() {
                            ui.close_menu();
                            self.extract_to();
                        }
                        if ui.add_enabled(has_archive, egui::Button::new("Test archived files")).clicked() {
                            ui.close_menu();
                            self.test_archive();
                        }
                        if ui.add_enabled(has_selection, egui::Button::new("View file")).clicked() {
                            ui.close_menu();
                            self.view_selected();
                        }
                        if ui.add_enabled(has_selection, egui::Button::new("Delete files")).clicked() {
                            ui.close_menu();
                            self.delete_selected();
                        }
                        ui.separator();
                        if ui.button("Find files...").clicked() {
                            ui.close_menu();
                            self.show_find = true;
                        }
                        if ui.button("Repair archive...").clicked() {
                            ui.close_menu();
                            self.repair_dialog();
                        }
                        if ui.button("Convert archives...").clicked() {
                            ui.close_menu();
                            self.convert_dialog();
                        }
                        if ui.add_enabled(has_archive, egui::Button::new("Scan archive for viruses")).clicked() {
                            ui.close_menu();
                            self.scan();
                        }
                    });
                    ui.menu_button("Tools", |ui| {
                        if ui.button("Wizard").clicked() {
                            ui.close_menu();
                            self.wizard = true;
                            self.wizard_step = 0;
                        }
                        if ui.add_enabled(has_archive, egui::Button::new("Show information")).clicked() {
                            ui.close_menu();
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
                        if ui.button("Benchmark").clicked() {
                            ui.close_menu();
                            self.status = "Benchmark: use CLI command bench".into();
                        }
                    });
                    ui.menu_button("Options", |ui| {
                        if ui.button("Settings...").clicked() {
                            ui.close_menu();
                            self.show_settings = true;
                        }
                        if ui.button("Password...").clicked() {
                            ui.close_menu();
                            self.show_settings = true;
                        }
                        ui.separator();
                        let profiles = crate::list_profiles();
                        ui.menu_button("Profiles", |ui| {
                            if profiles.is_empty() {
                                ui.label("No profiles saved");
                            }
                            let mut chosen = None;
                            for name in &profiles {
                                if ui.selectable_label(&self.profile == name, name).clicked() {
                                    chosen = Some(name.clone());
                                }
                            }
                            if let Some(name) = chosen {
                                ui.close_menu();
                                self.apply_profile(&name);
                            }
                        });
                    });
                    ui.menu_button("Help", |ui| {
                        if ui.button("Help topics").clicked() {
                            ui.close_menu();
                            self.status =
                                "Drag files in, or use Add. Double-click a folder to enter it, a file to view it.".into();
                        }
                        if ui.button("About RustRAR").clicked() {
                            ui.close_menu();
                            self.show_about = true;
                        }
                    });
                });
            });

        // ---------- icon toolbar ----------
        egui::TopBottomPanel::top("toolbar")
            .frame(egui::Frame::none().fill(CHROME).inner_margin(egui::Margin::symmetric(6.0, 3.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if toolbar_button(ui, Icon::Add, "Add", true, "Add files to archive") {
                        self.add_files();
                    }
                    if toolbar_button(ui, Icon::Extract, "Extract To", has_archive, "Extract to folder") {
                        self.extract_to();
                    }
                    if toolbar_button(ui, Icon::Test, "Test", has_archive, "Test archived files") {
                        self.test_archive();
                    }
                    if toolbar_button(ui, Icon::View, "View", has_selection, "View selected file") {
                        self.view_selected();
                    }
                    if toolbar_button(ui, Icon::Delete, "Delete", has_selection, "Delete selected files") {
                        self.delete_selected();
                    }
                    if toolbar_button(ui, Icon::Find, "Find", has_archive, "Find files in archive") {
                        self.show_find = true;
                    }
                    if toolbar_button(ui, Icon::Wizard, "Wizard", true, "Create archive wizard") {
                        self.wizard = true;
                        self.wizard_step = 0;
                    }
                    if toolbar_button(ui, Icon::Info, "Info", has_archive, "Show archive information") {
                        if let Some(p) = self.archive.clone() {
                            let total: u64 = self.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
                            self.status = format!(
                                "{}: {} files, {} unpacked",
                                p.display(),
                                self.entries.iter().filter(|e| !e.is_dir).count(),
                                human_size(total)
                            );
                        }
                    }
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
                        if p.is_file() {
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
                    if sel_count > 0 {
                        ui.label(format!(
                            "{sel_count} file(s) selected, {}",
                            human_size(sel_total)
                        ));
                    } else {
                        ui.label(&self.status);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(p) = &self.archive {
                            let total: u64 =
                                self.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
                            let file_size =
                                std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                            ui.label(format!(
                                "Total {} file(s), {} / {}",
                                self.entries.iter().filter(|e| !e.is_dir).count(),
                                human_size(file_size),
                                human_size(total)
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
                        egui::FontId::proportional(12.5),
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
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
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
                    for (idx, row) in rows.iter().enumerate() {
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
                        let fg = if is_selected { egui::Color32::WHITE } else { TEXT };
                        let fg_dim = if is_selected {
                            egui::Color32::from_rgb(0xE0, 0xEE, 0xFA)
                        } else {
                            TEXT_DIM
                        };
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
                            egui::FontId::proportional(13.0),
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
                            painter.text(pos, align, text, egui::FontId::proportional(12.5), fg_dim);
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
                                self.status = match crate::view_entry(&p, &row.name, true) {
                                    Ok(out) => format!("Opened {}", out.display()),
                                    Err(e) => format!("View failed: {e}"),
                                };
                            }
                        }
                        resp.context_menu(|ui| {
                            if ui.button("Extract here").clicked() {
                                ui.close_menu();
                                self.extract_here();
                            }
                            if ui.button("Extract to folder...").clicked() {
                                ui.close_menu();
                                self.extract_to();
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
            .default_width(420.0)
            .show(ctx, |ui| {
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
                            std::env::set_var("RUSTAR_PASSWORD", &self.password);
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
                                std::env::set_var("RUSTAR_LEVEL", self.level.to_string());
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
                                        std::env::set_var("RUSTAR_METHOD", &self.method);
                                        self.save_settings();
                                    }
                                }
                            });
                        ui.end_row();

                        ui.label("Solid archive (7z):");
                        if ui.checkbox(&mut self.solid, "").changed() {
                            std::env::set_var(
                                "RUSTAR_SOLID",
                                if self.solid { "1" } else { "0" },
                            );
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
                                        std::env::set_var(
                                            "RUSTAR_OVERWRITE",
                                            &self.overwrite_mode,
                                        );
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
                        self.save_settings();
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
                        self.show_settings = false;
                    }
                });
            });
        if !open {
            self.show_settings = false;
        }
    }

    fn find_window(&mut self, ctx: &egui::Context) {
        if !self.show_find {
            return;
        }
        let mut open = true;
        egui::Window::new("Find files")
            .open(&mut open)
            .resizable(false)
            .default_width(360.0)
            .show(ctx, |ui| {
                ui.label("File name to find:");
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
        egui::Window::new("About RustRAR")
            .open(&mut open)
            .resizable(false)
            .default_width(340.0)
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(56.0, 56.0), egui::Sense::hover());
                    draw_icon(ui.painter(), Icon::Archive, rect, true);
                    ui.heading("RustRAR");
                    ui.label(format!("Version {}", crate::VERSION));
                    ui.label("Archive manager.");
                    ui.label("ZIP, 7z, RAR, TAR and single-stream formats.");
                    ui.add_space(6.0);
                    if ui.button("OK").clicked() {
                        self.show_about = false;
                    }
                });
            });
        if !open {
            self.show_about = false;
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
                                std::env::set_var("RUSTAR_LEVEL", self.level.to_string());
                                self.save_settings();
                                self.wizard_estimate =
                                    self.estimate_text(&self.wizard_files.clone());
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
                                std::env::set_var("RUSTAR_PASSWORD", &self.password);
                            }
                        });
                        if ui.checkbox(&mut self.solid, "Solid archive (7z)").changed() {
                            std::env::set_var(
                                "RUSTAR_SOLID",
                                if self.solid { "1" } else { "0" },
                            );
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
                            ui.add(
                                egui::TextEdit::singleline(&mut self.wizard_out)
                                    .desired_width(260.0),
                            );
                            if ui.button("Browse...").clicked() {
                                if let Some(out) = rfd::FileDialog::new()
                                    .add_filter("Archive", &["zip", "7z", "tar", "gz", "zst"])
                                    .save_file()
                                {
                                    self.wizard_out = out.display().to_string();
                                }
                            }
                        });
                        ui.label(&self.wizard_estimate);
                        if ui.button("Create archive").clicked() {
                            let inputs: Vec<String> = self
                                .wizard_files
                                .iter()
                                .map(|f| f.to_string_lossy().into_owned())
                                .collect();
                            let out = PathBuf::from(self.wizard_out.trim());
                            std::env::set_var("RUSTAR_FORCE", "1");
                            self.status = match crate::create_archive(&out, &inputs) {
                                Ok(()) => format!("Created {}", out.display()),
                                Err(e) => format!("Create failed: {e}"),
                            };
                            if self.status.starts_with("Created") {
                                self.wizard = false;
                                self.open(out);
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
                        self.wizard_step += 1;
                        if self.wizard_step == 1 {
                            self.wizard_estimate =
                                self.estimate_text(&self.wizard_files.clone());
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.wizard = false;
                    }
                });
            });
        if !open {
            self.wizard = false;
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
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([720.0, 440.0])
            .with_title("RustRAR")
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        "RustRAR",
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
