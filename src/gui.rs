use eframe::egui;
use std::path::PathBuf;

pub struct App {
    archive: Option<PathBuf>,
    entries: Vec<String>,
    status: String,
    password: String,
    level: i64,
    overwrite: bool,
}

impl Default for App {
    fn default() -> Self {
        Self { archive: None, entries: Vec::new(), status: "Open an archive to begin".into(), password: String::new(), level: 9, overwrite: true }
    }
}

impl App {
    pub fn with_archive(path: PathBuf) -> Self {
        let mut app = Self::default();
        app.open(path);
        app
    }
    fn open(&mut self, path: PathBuf) {
        match crate::list_entries(&path) {
            Ok(entries) => {
                self.status = format!("{} - {} entries", path.display(), entries.len());
                self.entries = entries;
                self.archive = Some(path);
            }
            Err(e) => self.status = format!("Cannot open {}: {e}", path.display()),
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Password:");
                if ui.add(egui::TextEdit::singleline(&mut self.password).password(true).desired_width(140.0)).changed() {
                    std::env::set_var("RUSTAR_PASSWORD", &self.password);
                }
                if ui.button("Open archive").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Archives", &["zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst"])
                        .pick_file()
                    {
                        self.open(p);
                    }
                }
                if ui.button("Extract here").clicked() {
                    if let Some(p) = self.archive.clone() {
                        let dest = p.parent().map(|d| d.to_path_buf()).unwrap_or_default();
                        self.status = match crate::extract(&p, dest, true) {
                            Ok(()) => "Extracted".into(),
                            Err(e) => format!("Extract failed: {e}"),
                        };
                    }
                }
                if ui.button("Extract to folder...").clicked() {
                    if let (Some(p), Some(dest)) = (self.archive.clone(), rfd::FileDialog::new().pick_folder()) {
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
                if ui.button("Create archive...").clicked() {
                    if let Some(files) = rfd::FileDialog::new().pick_files() {
                        if let Some(out) = rfd::FileDialog::new().add_filter("Archive", &["zip", "7z", "tar", "gz", "zst"]).save_file() {
                            let inputs: Vec<String> =
                                files.iter().map(|f| f.to_string_lossy().into_owned()).collect();
                            // save dialog already confirmed overwrite
                            std::env::set_var("RUSTAR_FORCE", "1");
                            self.status = match crate::create_archive(&out, &inputs) {
                                Ok(()) => format!("Created {}", out.display()),
                                Err(e) => format!("Create failed: {e}"),
                            };
                        }
                    }
                }
                if ui.button("Repair...").clicked() {
                    if let Some(p) = rfd::FileDialog::new().add_filter("ZIP", &["zip"]).pick_file() {
                        if let Some(out) = rfd::FileDialog::new().add_filter("ZIP", &["zip"]).save_file() {
                            std::env::set_var("RUSTAR_FORCE", "1"); self.status = match crate::repair(&p, Some(&out)) {
                                Ok(()) => format!("Repaired to {}", out.display()),
                                Err(e) => format!("Repair failed: {e}"),
                            };
                        }
                    }
                }
                if ui.button("Convert...").clicked() {
                    if let Some(p) = self.archive.clone().or_else(|| {
                        rfd::FileDialog::new()
                            .add_filter("Archives", &["zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst"])
                            .pick_file()
                    }) {
                        if let Some(out) = rfd::FileDialog::new().add_filter("Archive", &["zip", "7z", "tar", "gz", "zst"]).save_file() {
                            self.status = match crate::convert(&p, &out) {
                                Ok(()) => format!("Converted to {}", out.display()),
                                Err(e) => format!("Convert failed: {e}"),
                            };
                        }
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("Compression level:");
                let level_label = if self.level == 0 { "store" } else { "" };
                if ui.add(egui::Slider::new(&mut self.level, 0..=9).text(level_label)).changed() {
                    std::env::set_var("RUSTAR_LEVEL", self.level.to_string());
                }
                ui.checkbox(&mut self.overwrite, "Overwrite existing files");
            });
        });
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.label(&self.status);
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for e in &self.entries {
                    ui.monospace(e);
                }
            });
        });
    }
}

pub fn run(archive: Option<PathBuf>) -> std::io::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 600.0])
            .with_title("RustRAR"),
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
