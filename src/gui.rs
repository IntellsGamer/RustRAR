use eframe::egui;
use std::collections::HashSet;
use std::path::PathBuf;

use crate::EntryInfo;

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
    /// Folder currently shown inside the archive, "" = root, else "a/b/".
    current_dir: String,
    search: String,
    selected: HashSet<String>,
    profile: String,
    profile_name: String,
    wizard: bool,
    wizard_step: usize,
    wizard_files: Vec<PathBuf>,
    wizard_out: String,
    wizard_estimate: String,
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
            status: "Open an archive, or drop files here".into(),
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
            wizard: false,
            wizard_step: 0,
            wizard_files: Vec::new(),
            wizard_out: "archive.zip".into(),
            wizard_estimate: String::new(),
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
                self.status = format!("{} - {} entries", path.display(), entries.len());
                self.entries = entries;
                self.archive = Some(path);
                self.current_dir.clear();
                self.search.clear();
                self.selected.clear();
            }
            Err(e) => self.status = format!("Cannot open {}: {e}", path.display()),
        }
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
        // Show the size estimate before creating.
        self.status = self.estimate_text(&files);
        if let Some(out) = rfd::FileDialog::new()
            .add_filter("Archive", &["zip", "7z", "tar", "gz", "zst"])
            .save_file()
        {
            let inputs: Vec<String> =
                files.iter().map(|f| f.to_string_lossy().into_owned()).collect();
            // save dialog already confirmed overwrite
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

    /// Rows visible in the current folder (or search results across the
    /// whole archive). Directories are synthesized from entry paths so
    /// archives without explicit dir entries still navigate.
    fn visible_rows(&self) -> Vec<EntryInfo> {
        if !self.search.is_empty() {
            let needle = self.search.to_lowercase();
            return self
                .entries
                .iter()
                .filter(|e| e.name.to_lowercase().contains(&needle))
                .cloned()
                .collect();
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
                        // size = total of everything under this folder
                        let size = self
                            .entries
                            .iter()
                            .filter(|x| !x.is_dir && x.name.starts_with(&full))
                            .map(|x| x.size)
                            .sum();
                        rows.push(EntryInfo { name: full, size, is_dir: true });
                    }
                }
                None => rows.push(EntryInfo {
                    name: e.name.clone(),
                    size: e.size,
                    is_dir: e.is_dir,
                }),
            }
        }
        rows.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        rows
    }

    fn selected_totals(&self) -> (usize, u64) {
        let mut count = 0;
        let mut total = 0u64;
        for name in &self.selected {
            if name.ends_with('/') {
                // folder selection counts everything under it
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

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // keyboard shortcuts
        let (ctrl_o, ctrl_e) = ctx.input(|i| {
            (
                i.modifiers.command && i.key_pressed(egui::Key::O),
                i.modifiers.command && i.key_pressed(egui::Key::E),
            )
        });
        if ctrl_o {
            self.open_dialog();
        }
        if ctrl_e {
            self.extract_here();
        }

        // drag and drop: one archive opens, anything else creates
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            let is_archive = dropped.len() == 1
                && crate::list_entry_infos(&dropped[0]).is_ok();
            if is_archive {
                self.open(dropped[0].clone());
            } else {
                self.create_from(dropped);
            }
        }
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());

        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Password:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.password)
                            .password(true)
                            .desired_width(140.0),
                    )
                    .changed()
                {
                    std::env::set_var("RUSTAR_PASSWORD", &self.password);
                    self.save_settings();
                }
                if ui.button("Open archive").on_hover_text("Ctrl+O").clicked() {
                    self.open_dialog();
                }
                if ui.button("Extract here").on_hover_text("Ctrl+E").clicked() {
                    self.extract_here();
                }
                if ui.button("Extract to folder...").clicked() {
                    if let (Some(p), Some(dest)) =
                        (self.archive.clone(), rfd::FileDialog::new().pick_folder())
                    {
                        self.status = match crate::extract(&p, dest, true) {
                            Ok(()) => "Extracted".into(),
                            Err(e) => format!("Extract failed: {e}"),
                        };
                    }
                }
                if ui.button("Test").clicked() {
                    if let Some(p) = self.archive.clone() {
                        self.status = match crate::test(&p) {
                            Ok(()) => "Archive OK".into(),
                            Err(e) => format!("Test failed: {e}"),
                        };
                    }
                }
                if ui.button("Scan").on_hover_text("Run configured scan_cmd on extracted files").clicked() {
                    if let Some(p) = self.archive.clone() {
                        self.status = match crate::scan_archive(&p) {
                            Ok(()) => "Scan clean".into(),
                            Err(e) => format!("Scan: {e}"),
                        };
                    }
                }
                if ui.button("Create archive...").clicked() {
                    if let Some(files) = rfd::FileDialog::new().pick_files() {
                        self.create_from(files);
                    }
                }
                if ui.button("Repair...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().add_filter("ZIP", &["zip"]).pick_file()
                    {
                        if let Some(out) =
                            rfd::FileDialog::new().add_filter("ZIP", &["zip"]).save_file()
                        {
                            std::env::set_var("RUSTAR_FORCE", "1");
                            self.status = match crate::repair(&p, Some(&out)) {
                                Ok(()) => format!("Repaired to {}", out.display()),
                                Err(e) => format!("Repair failed: {e}"),
                            };
                        }
                    }
                }
                if ui.button("Convert...").clicked() {
                    if let Some(p) = self.archive.clone().or_else(|| {
                        rfd::FileDialog::new()
                            .add_filter(
                                "Archives",
                                &["zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst"],
                            )
                            .pick_file()
                    }) {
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
            });
            ui.horizontal(|ui| {
                ui.label("Profile:");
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
                            ui.label("no profiles saved");
                        }
                        for name in &profiles {
                            if ui
                                .selectable_label(&self.profile == name, name)
                                .clicked()
                            {
                                chosen = Some(name.clone());
                            }
                        }
                    });
                if let Some(name) = chosen {
                    self.apply_profile(&name);
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.profile_name)
                        .hint_text("new profile name")
                        .desired_width(140.0),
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
                if ui.button("Delete profile").clicked() && !self.profile.is_empty() {
                    let name = self.profile.clone();
                    self.status = match crate::profile_delete(&name) {
                        Ok(()) => {
                            self.profile.clear();
                            format!("Profile {name:?} deleted")
                        }
                        Err(e) => format!("Delete profile failed: {e}"),
                    };
                }
                ui.separator();
                if ui
                    .selectable_label(self.wizard, "Wizard")
                    .on_hover_text("3-step create wizard")
                    .clicked()
                {
                    self.wizard = !self.wizard;
                    self.wizard_step = 0;
                }
            });
            ui.horizontal(|ui| {
                ui.label("Compression level:");
                let level_label = if self.level == 0 { "store" } else { "" };
                if ui
                    .add(egui::Slider::new(&mut self.level, 0..=9).text(level_label))
                    .changed()
                {
                    std::env::set_var("RUSTAR_LEVEL", self.level.to_string());
                    self.save_settings();
                }
                ui.label("Method:");
                let method_label = if self.method.is_empty() { "default" } else { self.method.as_str() };
                egui::ComboBox::from_id_salt("method")
                    .selected_text(method_label)
                    .show_ui(ui, |ui| {
                        for m in ["", "store", "deflate", "bzip2", "xz", "zstd", "lzma2"] {
                            let label = if m.is_empty() { "default" } else { m };
                            if ui.selectable_value(&mut self.method, m.to_string(), label).changed() {
                                std::env::set_var("RUSTAR_METHOD", &self.method);
                                self.save_settings();
                            }
                        }
                    });
                if ui.checkbox(&mut self.solid, "Solid (7z)").changed() {
                    std::env::set_var("RUSTAR_SOLID", if self.solid { "1" } else { "0" });
                    self.save_settings();
                }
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
                                .selectable_value(&mut self.overwrite_mode, value.to_string(), label)
                                .changed()
                            {
                                std::env::set_var("RUSTAR_OVERWRITE", &self.overwrite_mode);
                                self.save_settings();
                            }
                        }
                    });
                ui.separator();
                ui.label("Search:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("filter entries")
                        .desired_width(180.0),
                );
                if !self.search.is_empty() && ui.button("Clear").clicked() {
                    self.search.clear();
                }
            });
            // breadcrumb + up
            ui.horizontal(|ui| {
                let up_enabled = !self.current_dir.is_empty();
                if ui.add_enabled(up_enabled, egui::Button::new("Up")).clicked() {
                    let trimmed = self.current_dir.trim_end_matches('/');
                    self.current_dir = match trimmed.rfind('/') {
                        Some(i) => trimmed[..=i].to_string(),
                        None => String::new(),
                    };
                }
                if ui.selectable_label(self.current_dir.is_empty(), "/").clicked() {
                    self.current_dir.clear();
                }
                let parts: Vec<String> = self
                    .current_dir
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
                let mut acc = String::new();
                for part in &parts {
                    acc.push_str(part);
                    acc.push('/');
                    let target = acc.clone();
                    ui.label(">");
                    if ui
                        .selectable_label(self.current_dir == target, part)
                        .clicked()
                    {
                        self.current_dir = target;
                    }
                }
                if !self.search.is_empty() {
                    ui.label(format!("(searching whole archive for {:?})", self.search));
                }
            });
        });

        let rows = self.visible_rows();
        let (sel_count, sel_total) = self.selected_totals();
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(&self.status);
                ui.separator();
                ui.label(format!("{} shown", rows.len()));
                if sel_count > 0 {
                    ui.separator();
                    ui.label(format!(
                        "{sel_count} selected, {}",
                        human_size(sel_total)
                    ));
                }
            });
        });

        if self.wizard {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading(format!(
                    "Create archive wizard - step {} of 3",
                    self.wizard_step + 1
                ));
                ui.separator();
                match self.wizard_step {
                    0 => {
                        ui.label("Step 1: choose the files to archive");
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
                        ui.label("Step 2: options");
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
                        if ui.checkbox(&mut self.solid, "Solid (7z)").changed() {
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
                        ui.label("Step 3: create");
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
                    if ui.button("Cancel wizard").clicked() {
                        self.wizard = false;
                    }
                });
            });
            return;
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            if hovering {
                ui.colored_label(
                    egui::Color32::from_rgb(80, 160, 255),
                    "Drop to open archive, or create a new one from these files",
                );
            }
            // column header
            ui.horizontal(|ui| {
                ui.add_sized([520.0, 18.0], egui::Label::new(egui::RichText::new("Name").strong()));
                ui.add_sized([110.0, 18.0], egui::Label::new(egui::RichText::new("Size").strong()));
                ui.label(egui::RichText::new("Type").strong());
            });
            ui.separator();
            let mut navigate_to: Option<String> = None;
            egui::ScrollArea::vertical().show(ui, |ui| {
                for row in &rows {
                    let display = if self.search.is_empty() {
                        row.name
                            .strip_prefix(self.current_dir.as_str())
                            .unwrap_or(&row.name)
                            .to_string()
                    } else {
                        row.name.clone()
                    };
                    let is_selected = self.selected.contains(&row.name);
                    ui.horizontal(|ui| {
                        let label = if row.is_dir {
                            format!("[{}]", display.trim_end_matches('/'))
                        } else {
                            display.clone()
                        };
                        let resp = ui.add_sized(
                            [520.0, 18.0],
                            egui::SelectableLabel::new(is_selected, label),
                        );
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
                                navigate_to = Some(
                                    format!("{}/", row.name.trim_end_matches('/')),
                                );
                            } else if let Some(p) = self.archive.clone() {
                                // Double-click a file: extract to temp and open.
                                self.status = match crate::view_entry(&p, &row.name, true) {
                                    Ok(out) => format!("Opened {}", out.display()),
                                    Err(e) => format!("View failed: {e}"),
                                };
                            }
                        }
                        ui.add_sized(
                            [110.0, 18.0],
                            egui::Label::new(human_size(row.size)),
                        );
                        ui.label(if row.is_dir { "Folder" } else { "File" });
                    });
                }
                if rows.is_empty() && self.archive.is_some() {
                    ui.label("No entries here");
                }
            });
            if let Some(dir) = navigate_to {
                self.current_dir = dir;
                self.search.clear();
                self.selected.clear();
            }
        });
    }
}

pub fn run(archive: Option<PathBuf>) -> std::io::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 600.0])
            .with_title("RustRAR")
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        "RustRAR",
        options,
        Box::new(move |_cc| {
            Ok(Box::new(match archive {
                Some(p) => App::with_archive(p),
                None => App::default(),
            }))
        }),
    )
    .map_err(|e| std::io::Error::other(e.to_string()))
}
