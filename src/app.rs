//! egui front end: one window, three steps, live progress.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{
    self, Align, Color32, FontData, FontDefinitions, FontFamily, FontId, Layout, RichText,
    Rounding, Stroke, TextStyle,
};
use ilk::core::{self, BookFormat, BookInfo};
use ilk::credentials::{self, Credentials};

const BG: Color32 = Color32::from_rgb(0x11, 0x13, 0x18);
const CARD: Color32 = Color32::from_rgb(0x1a, 0x1d, 0x25);
const INPUT: Color32 = Color32::from_rgb(0x23, 0x27, 0x32);
const STROKE: Color32 = Color32::from_rgb(0x2e, 0x33, 0x41);
const TEXT: Color32 = Color32::from_rgb(0xe8, 0xea, 0xf2);
const MUTED: Color32 = Color32::from_rgb(0x8b, 0x91, 0xa5);
const ACCENT: Color32 = Color32::from_rgb(0x6d, 0x8c, 0xff);
const OK: Color32 = Color32::from_rgb(0x4a, 0xde, 0x80);
const ERR: Color32 = Color32::from_rgb(0xf8, 0x71, 0x71);
const WARN: Color32 = Color32::from_rgb(0xf5, 0xc2, 0x4c);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Success,
    Error,
}

impl LogLevel {
    fn color(self) -> Color32 {
        match self {
            LogLevel::Info => TEXT,
            LogLevel::Success => OK,
            LogLevel::Error => ERR,
        }
    }
}

struct LogLine {
    level: LogLevel,
    text: String,
}

enum Msg {
    Log(LogLevel, String),
    Titles {
        generation: u64,
        id: String,
        title: Option<String>,
    },
    Progress {
        done: usize,
        total: usize,
        label: String,
    },
    Finished {
        ok: usize,
        failed: usize,
        cancelled: bool,
    },
}

struct BookRow {
    info: BookInfo,
    selected: bool,
    title: Option<String>,
    size: u64,
}

pub struct App {
    device_id: String,
    user_idx: String,
    output_dir: String,
    library: Option<PathBuf>,
    books: Vec<BookRow>,
    log: Vec<LogLine>,
    status: String,
    running: bool,
    progress: (usize, usize),
    current: String,
    auto_detected: bool,
    scan_error: Option<String>,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    generation: u64,
    cancel: Arc<AtomicBool>,
    peek_cancel: Arc<AtomicBool>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx);

        let (tx, rx) = channel();
        let detected = credentials::load();
        let auto_detected = detected.is_complete();

        let mut app = App {
            device_id: detected.device_id.unwrap_or_default(),
            user_idx: detected.user_idx.unwrap_or_default(),
            output_dir: default_output_dir(),
            library: None,
            books: Vec::new(),
            log: Vec::new(),
            status: "Ready".to_string(),
            running: false,
            progress: (0, 0),
            current: String::new(),
            auto_detected,
            scan_error: None,
            tx,
            rx,
            generation: 0,
            cancel: Arc::new(AtomicBool::new(false)),
            peek_cancel: Arc::new(AtomicBool::new(false)),
        };

        if auto_detected {
            app.log(
                LogLevel::Success,
                "Found your library credentials automatically.",
            );
        } else {
            app.log(
                LogLevel::Info,
                "Open the desktop app once, then press “Auto-detect” — or paste your device ID and user index.",
            );
        }
        if !app.user_idx.is_empty() {
            app.scan_library(&cc.egui_ctx);
        }
        app
    }

    fn log(&mut self, level: LogLevel, text: impl Into<String>) {
        self.log.push(LogLine {
            level,
            text: text.into(),
        });
        if self.log.len() > 2000 {
            self.log.drain(..500);
        }
    }

    /// Re-read the Sentry scope file and fill the fields.
    fn auto_detect(&mut self, ctx: &egui::Context) {
        let found: Credentials = credentials::load();
        let mut changed = false;
        if let Some(device_id) = found.device_id {
            self.device_id = device_id;
            changed = true;
        }
        if let Some(user_idx) = found.user_idx {
            self.user_idx = user_idx;
            changed = true;
        }
        if changed {
            self.auto_detected = true;
            self.log(LogLevel::Success, "Credentials updated from the app.");
            self.remember_credentials();
            self.scan_library(ctx);
        } else {
            self.log(
                LogLevel::Error,
                "Could not read your credentials. Download a book in the desktop app once (that refreshes its logs) — or paste the device ID below.",
            );
        }
    }

    /// Store what we know so the next launch survives log rotation.
    fn remember_credentials(&self) {
        credentials::remember(&Credentials {
            device_id: Some(self.device_id.trim().to_string()).filter(|value| !value.is_empty()),
            user_idx: Some(self.user_idx.trim().to_string()).filter(|value| !value.is_empty()),
        });
    }

    fn scan_library(&mut self, ctx: &egui::Context) {
        self.peek_cancel.store(true, Ordering::Relaxed);
        self.books.clear();
        self.library = None;
        self.scan_error = None;

        let user_idx = self.user_idx.trim().to_string();
        if user_idx.is_empty() {
            self.scan_error = Some("Enter the user index from the desktop app first.".into());
            return;
        }

        let library = match core::library_path(&user_idx) {
            Ok(path) => path,
            Err(err) => {
                self.scan_error = Some(err.to_string());
                return;
            }
        };

        match core::discover_books(&library) {
            Ok(books) => {
                self.library = Some(library.clone());
                self.books = books
                    .into_iter()
                    .map(|info| BookRow {
                        size: info.book_size(),
                        title: None,
                        selected: true,
                        info,
                    })
                    .collect();
                let epub = self
                    .books
                    .iter()
                    .filter(|b| b.info.format == BookFormat::Epub)
                    .count();
                let comics = self
                    .books
                    .iter()
                    .filter(|b| b.info.format == BookFormat::Comic)
                    .count();
                self.log(
                    LogLevel::Success,
                    format!(
                        "Found {} book(s) — {} EPUB, {} PDF, {} comic(s).",
                        self.books.len(),
                        epub,
                        self.books.len() - epub - comics,
                        comics
                    ),
                );
                self.status = format!("{} book(s) ready", self.books.len());
                self.spawn_title_peek(ctx);
            }
            Err(err) => {
                self.scan_error = Some(err.to_string());
                self.status = "Library not found".to_string();
                self.log(LogLevel::Error, err.to_string());
            }
        }
    }

    /// Decrypt only far enough to read each title, so the list is readable.
    fn spawn_title_peek(&mut self, ctx: &egui::Context) {
        if core::verify_credentials(&self.device_id, &self.user_idx).is_err()
            || self.books.is_empty()
        {
            return;
        }
        self.generation += 1;
        let generation = self.generation;
        let books: Vec<BookInfo> = self.books.iter().map(|row| row.info.clone()).collect();
        let device_id = self.device_id.clone();
        let tx = self.tx.clone();
        let cancel = Arc::clone(&self.peek_cancel);
        cancel.store(false, Ordering::Relaxed);
        let ctx = ctx.clone();

        std::thread::spawn(move || {
            for book in books {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let title = core::decrypt_key(&book, &device_id)
                    .and_then(|key| core::decrypt_book(&book, &key))
                    .ok()
                    .and_then(|contents| core::extract_title(book.format, &contents))
                    .filter(|title| !core::is_junk_title(title));
                let _ = tx.send(Msg::Titles {
                    generation,
                    id: book.id.clone(),
                    title,
                });
                ctx.request_repaint();
            }
        });
    }

    fn start_decryption(&mut self, ctx: &egui::Context) {
        let selected: Vec<BookInfo> = self
            .books
            .iter()
            .filter(|row| row.selected)
            .map(|row| row.info.clone())
            .collect();

        if selected.is_empty() {
            self.log(LogLevel::Error, "Nothing selected.");
            return;
        }
        if let Err(err) = core::verify_user_idx(&self.user_idx) {
            self.log(LogLevel::Error, err.to_string());
            self.status = "Check your user index".to_string();
            return;
        }
        if !self.device_id.is_empty() {
            if let Err(err) = core::verify_credentials(&self.device_id, &self.user_idx) {
                self.log(LogLevel::Error, err.to_string());
                self.status = "Check your credentials".to_string();
                return;
            }
        }
        self.remember_credentials();

        let out_dir = PathBuf::from(self.output_dir.trim());
        if out_dir.as_os_str().is_empty() {
            self.log(LogLevel::Error, "Choose an output folder.");
            return;
        }
        if let Err(err) = std::fs::create_dir_all(&out_dir) {
            self.log(
                LogLevel::Error,
                format!("Cannot create {}: {err}", out_dir.display()),
            );
            return;
        }

        self.peek_cancel.store(true, Ordering::Relaxed);
        self.running = true;
        self.progress = (0, selected.len());
        self.current.clear();
        self.status = format!("Decrypting {} book(s)…", selected.len());
        self.log(
            LogLevel::Info,
            format!(
                "Decrypting {} book(s) into {}",
                selected.len(),
                out_dir.display()
            ),
        );

        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&self.cancel);
        let device_id = self.device_id.clone();
        let tx = self.tx.clone();
        let ctx = ctx.clone();

        std::thread::spawn(move || {
            let total = selected.len();
            let mut ok = 0usize;
            let mut failed = 0usize;
            let mut cancelled = false;

            for (index, book) in selected.iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    cancelled = true;
                    break;
                }
                let _ = tx.send(Msg::Progress {
                    done: index,
                    total,
                    label: book.id.clone(),
                });
                ctx.request_repaint();

                match core::decrypt_to(book, &device_id, &out_dir) {
                    Ok(path) => {
                        ok += 1;
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("output");
                        let _ = tx.send(Msg::Log(LogLevel::Success, format!("✔ {name}")));
                    }
                    Err(err) => {
                        failed += 1;
                        let _ =
                            tx.send(Msg::Log(LogLevel::Error, format!("✘ {} — {err}", book.id)));
                    }
                }
                ctx.request_repaint();
            }

            let _ = tx.send(Msg::Progress {
                done: total,
                total,
                label: String::new(),
            });
            let _ = tx.send(Msg::Finished {
                ok,
                failed,
                cancelled,
            });
            ctx.request_repaint();
        });
    }

    fn drain_messages(&mut self, ctx: &egui::Context) {
        while let Ok(message) = self.rx.try_recv() {
            match message {
                Msg::Log(level, text) => self.log(level, text),
                Msg::Titles {
                    generation,
                    id,
                    title,
                } => {
                    if generation == self.generation {
                        if let Some(row) = self.books.iter_mut().find(|row| row.info.id == id) {
                            row.title = title;
                        }
                    }
                }
                Msg::Progress { done, total, label } => {
                    self.progress = (done, total);
                    if !label.is_empty() {
                        self.current = label;
                    }
                }
                Msg::Finished {
                    ok,
                    failed,
                    cancelled,
                } => {
                    self.running = false;
                    self.current.clear();
                    self.status = if cancelled {
                        format!("Stopped — {ok} done, {failed} failed")
                    } else if failed > 0 {
                        format!("Finished — {ok} done, {failed} failed")
                    } else {
                        format!("Finished — {ok} book(s) decrypted")
                    };
                    self.log(
                        if failed > 0 {
                            LogLevel::Error
                        } else {
                            LogLevel::Success
                        },
                        self.status.clone(),
                    );
                }
            }
        }

        if self.running {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("읽").size(24.0).strong().color(TEXT));
                ui.label(
                    RichText::new("Turn the books you own into DRM-free EPUB / PDF / comics")
                        .size(12.5)
                        .color(MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .size(11.5)
                        .color(MUTED),
                );
            });
        });
    }

    fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
        egui::Frame::none()
            .fill(CARD)
            .rounding(Rounding::same(12.0))
            .stroke(Stroke::new(1.0_f32, STROKE))
            .inner_margin(16.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                add(ui)
            })
            .inner
    }

    fn section_title(ui: &mut egui::Ui, step: &str, title: &str, hint: &str) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(step)
                    .size(11.0)
                    .strong()
                    .color(ACCENT)
                    .background_color(Color32::from_rgb(0x25, 0x2c, 0x44)),
            );
            ui.label(RichText::new(title).size(15.0).strong().color(TEXT));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(hint).size(11.5).color(MUTED));
            });
        });
    }

    fn credentials_card(&mut self, ui: &mut egui::Ui) {
        Self::card(ui, |ui| {
            Self::section_title(
                ui,
                " 1 ",
                "Credentials",
                "auto-detected from the desktop app",
            );
            ui.add_space(8.0);
            egui::Grid::new("credentials")
                .num_columns(2)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Device ID").color(MUTED));
                    ui.vertical(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.device_id)
                                .desired_width(f32::INFINITY)
                                .hint_text("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"),
                        );
                        let count = self.device_id.chars().count();
                        let (colour, note) = match count {
                            n if n == core::DEVICE_ID_LEN => (OK, "complete"),
                            0 => (MUTED, "required"),
                            _ => (WARN, "expected 36 characters"),
                        };
                        ui.label(
                            RichText::new(format!("{count}/36 · {note}"))
                                .size(11.0)
                                .color(colour),
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("User index").color(MUTED));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.user_idx)
                            .desired_width(f32::INFINITY)
                            .hint_text("e.g. 1234567"),
                    );
                    ui.end_row();
                });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let detect = ui.add(
                    egui::Button::new(RichText::new("Auto-detect").color(TEXT))
                        .fill(INPUT)
                        .rounding(Rounding::same(8.0)),
                );
                if detect.clicked() {
                    self.auto_detect(ui.ctx());
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("Reload library").color(TEXT))
                            .fill(INPUT)
                            .rounding(Rounding::same(8.0)),
                    )
                    .clicked()
                {
                    self.scan_library(ui.ctx());
                }
                if self.auto_detected {
                    ui.label(RichText::new("● auto-detected").size(11.5).color(OK));
                }
            });

            if let Some(library) = &self.library {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Library: {}", library.display()))
                        .size(11.0)
                        .color(MUTED),
                );
            }
            if let Some(error) = &self.scan_error {
                ui.add_space(4.0);
                ui.label(RichText::new(error).size(11.5).color(ERR));
            }
        });
    }

    fn library_card(&mut self, ui: &mut egui::Ui) {
        let total = self.books.len();
        let selected = self.books.iter().filter(|row| row.selected).count();
        let hint = if total == 0 {
            "nothing scanned yet".to_string()
        } else {
            format!("{selected} of {total} selected")
        };

        Self::card(ui, |ui| {
            Self::section_title(ui, " 2 ", "Library", &hint);
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new("Select all").size(12.0).color(TEXT))
                            .fill(INPUT)
                            .rounding(Rounding::same(8.0)),
                    )
                    .clicked()
                {
                    for row in &mut self.books {
                        row.selected = true;
                    }
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("Select none").size(12.0).color(TEXT))
                            .fill(INPUT)
                            .rounding(Rounding::same(8.0)),
                    )
                    .clicked()
                {
                    for row in &mut self.books {
                        row.selected = false;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let bytes: u64 = self.books.iter().map(|row| row.size).sum();
                    ui.label(
                        RichText::new(format!("{} on disk", human_size(bytes)))
                            .size(11.5)
                            .color(MUTED),
                    );
                });
            });

            ui.add_space(6.0);
            egui::Frame::none()
                .fill(BG)
                .rounding(Rounding::same(8.0))
                .inner_margin(6.0)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(112.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if self.books.is_empty() {
                                ui.label(
                                    RichText::new("No books found yet.").italics().color(MUTED),
                                );
                            }
                            for row in &mut self.books {
                                ui.horizontal(|ui| {
                                    ui.checkbox(&mut row.selected, "");
                                    let label =
                                        row.title.clone().unwrap_or_else(|| row.info.id.clone());
                                    ui.label(RichText::new(label).color(TEXT).size(13.0));
                                    let badge = row.info.format.label();
                                    let badge_colour = match row.info.format {
                                        BookFormat::Epub => Color32::from_rgb(0x7c, 0xc8, 0xff),
                                        BookFormat::Pdf => Color32::from_rgb(0xff, 0xa8, 0x7c),
                                        BookFormat::Comic => Color32::from_rgb(0x4a, 0xde, 0x80),
                                    };
                                    ui.label(RichText::new(badge).size(10.5).color(badge_colour));
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(
                                            RichText::new(human_size(row.size))
                                                .size(11.0)
                                                .color(MUTED),
                                        );
                                    });
                                });
                            }
                        });
                });
        });
    }

    fn action_card(&mut self, ui: &mut egui::Ui) {
        Self::card(ui, |ui| {
            Self::section_title(ui, " 3 ", "Output", "");
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                // Reserve room for both buttons so the path field cannot push
                // them off the card edge.
                let reserved = 196.0;
                let field_width = (ui.available_width() - reserved).max(140.0);
                ui.add_sized(
                    [field_width, 24.0],
                    egui::TextEdit::singleline(&mut self.output_dir)
                        .hint_text("Choose where the EPUB/PDF files should go"),
                );
                if ui
                    .add(
                        egui::Button::new(RichText::new("Browse…").color(TEXT))
                            .fill(INPUT)
                            .rounding(Rounding::same(8.0)),
                    )
                    .clicked()
                {
                    let start = PathBuf::from(self.output_dir.trim());
                    let mut dialog = rfd::FileDialog::new();
                    if start.is_dir() {
                        dialog = dialog.set_directory(&start);
                    }
                    if let Some(picked) = dialog.pick_folder() {
                        self.output_dir = picked.display().to_string();
                    }
                }
                if ui
                    .add(
                        egui::Button::new(RichText::new("Open").color(TEXT))
                            .fill(INPUT)
                            .rounding(Rounding::same(8.0)),
                    )
                    .clicked()
                {
                    let path = self.output_dir.trim();
                    if Path::new(path).is_dir() {
                        let _ = std::process::Command::new("explorer").arg(path).spawn();
                    } else {
                        self.log(LogLevel::Error, "That output folder does not exist yet.");
                    }
                }
            });

            ui.add_space(12.0);
            let selected = self.books.iter().filter(|row| row.selected).count();
            ui.horizontal(|ui| {
                let decrypt_label = if selected == 0 {
                    "Decrypt books".to_string()
                } else {
                    format!("Decrypt {selected} book(s)")
                };
                let enabled = !self.running && selected > 0;
                let button = egui::Button::new(
                    RichText::new(decrypt_label)
                        .size(14.0)
                        .strong()
                        .color(if enabled { Color32::WHITE } else { MUTED }),
                )
                .fill(if enabled { ACCENT } else { INPUT })
                .rounding(Rounding::same(9.0))
                .min_size(egui::vec2(190.0, 36.0));

                if ui.add_enabled(enabled, button).clicked() {
                    self.start_decryption(ui.ctx());
                }

                let stop = egui::Button::new(RichText::new("Stop").color(TEXT))
                    .fill(INPUT)
                    .rounding(Rounding::same(9.0))
                    .min_size(egui::vec2(80.0, 36.0));
                if ui.add_enabled(self.running, stop).clicked() {
                    self.cancel.store(true, Ordering::Relaxed);
                    self.status = "Stopping…".to_string();
                    self.log(LogLevel::Info, "Stop requested.");
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(&self.status).size(12.5).color(MUTED));
                });
            });

            ui.add_space(8.0);
            let (done, total) = self.progress;
            let fraction = if total == 0 {
                0.0
            } else {
                done as f32 / total as f32
            };
            let text = if self.running && !self.current.is_empty() {
                format!("{done}/{total} · {}", self.current)
            } else {
                format!("{done}/{total}")
            };
            ui.add(
                egui::ProgressBar::new(fraction)
                    .text(RichText::new(text).size(11.5))
                    .fill(ACCENT)
                    .rounding(Rounding::same(6.0)),
            );
        });
    }

    fn log_card(&mut self, ui: &mut egui::Ui) {
        let available = ui.available_height();
        Self::card(ui, |ui| {
            // Fill the panel: header row + text area takes the rest.
            ui.set_min_height((available - 34.0).max(80.0));
            ui.horizontal(|ui| {
                ui.label(RichText::new("Activity").size(13.0).strong().color(TEXT));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Clear").size(11.5).color(TEXT))
                                .fill(INPUT)
                                .rounding(Rounding::same(7.0)),
                        )
                        .clicked()
                    {
                        self.log.clear();
                    }
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Copy").size(11.5).color(TEXT))
                                .fill(INPUT)
                                .rounding(Rounding::same(7.0)),
                        )
                        .clicked()
                    {
                        let text = self
                            .log
                            .iter()
                            .map(|line| line.text.as_str())
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.ctx().copy_text(text);
                    }
                });
            });
            ui.add_space(6.0);
            egui::Frame::none()
                .fill(BG)
                .rounding(Rounding::same(8.0))
                .inner_margin(8.0)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &self.log {
                                ui.label(
                                    RichText::new(&line.text)
                                        .monospace()
                                        .size(11.5)
                                        .color(line.level.color()),
                                );
                            }
                        });
                });
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_messages(ctx);

        egui::TopBottomPanel::top("header_panel")
            .frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin {
                left: 20.0,
                right: 20.0,
                top: 14.0,
                bottom: 2.0,
            }))
            .show(ctx, |ui| self.header(ui));

        // Activity is pinned to the bottom so it never scrolls out of view.
        egui::TopBottomPanel::bottom("activity_panel")
            .resizable(true)
            .default_height(200.0)
            .height_range(egui::Rangef::new(140.0, 460.0))
            .frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin {
                left: 20.0,
                right: 20.0,
                top: 6.0,
                bottom: 14.0,
            }))
            .show(ctx, |ui| self.log_card(ui));

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin {
                left: 20.0,
                right: 20.0,
                top: 8.0,
                bottom: 6.0,
            }))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .show(ui, |ui| {
                        self.credentials_card(ui);
                        ui.add_space(12.0);
                        self.library_card(ui);
                        ui.add_space(12.0);
                        self.action_card(ui);
                    });
            });
    }
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn default_output_dir() -> String {
    let home = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\"));
    home.join("Documents").join("읽").display().to_string()
}

/// Malgun Gothic keeps Korean titles readable; egui's default font has no CJK.
fn install_fonts(ctx: &egui::Context) {
    let candidates = [
        "C:\\Windows\\Fonts\\malgun.ttf",
        "C:\\Windows\\Fonts\\malgunsl.ttf",
        "C:\\Windows\\Fonts\\segoeui.ttf",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = FontDefinitions::default();
            fonts
                .font_data
                .insert("system-ui".to_owned(), FontData::from_owned(bytes));
            for family in [FontFamily::Proportional, FontFamily::Monospace] {
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .push("system-ui".to_owned());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
}

fn apply_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();

    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(22.0, FontFamily::Proportional),
        ),
        (TextStyle::Body, FontId::new(13.5, FontFamily::Proportional)),
        (
            TextStyle::Button,
            FontId::new(13.5, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(11.0, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(11.5, FontFamily::Monospace),
        ),
    ]
    .into();

    style.spacing.item_spacing = egui::vec2(8.0, 7.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = CARD;
    visuals.extreme_bg_color = INPUT;
    visuals.faint_bg_color = Color32::from_rgb(0x20, 0x24, 0x2e);
    visuals.override_text_color = Some(TEXT);
    visuals.selection.bg_fill = Color32::from_rgb(0x35, 0x4a, 0x9a);
    visuals.selection.stroke = Stroke::new(1.0_f32, TEXT);
    visuals.window_rounding = Rounding::same(12.0);

    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, STROKE);
    visuals.widgets.inactive.bg_fill = INPUT;
    visuals.widgets.inactive.weak_bg_fill = INPUT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, STROKE);
    visuals.widgets.inactive.rounding = Rounding::same(8.0);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x2c, 0x32, 0x40);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x2c, 0x32, 0x40);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.hovered.rounding = Rounding::same(8.0);
    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.weak_bg_fill = ACCENT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.active.rounding = Rounding::same(8.0);
    visuals.widgets.open.bg_fill = INPUT;
    visuals.widgets.open.rounding = Rounding::same(8.0);

    style.visuals = visuals;
    ctx.set_style(style);
}

/// Window icon drawn in code: accent tile with a white book spine.
pub fn app_icon() -> egui::IconData {
    let size = 64u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let radius = 14.0f32;

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let dx = (fx - radius).max(0.0).max(fx - (size as f32 - radius));
            let dy = (fy - radius).max(0.0).max(fy - (size as f32 - radius));
            let inside = (dx * dx + dy * dy).sqrt() <= radius;
            let index = ((y * size + x) * 4) as usize;
            if !inside {
                continue;
            }
            // Vertical gradient between accent and a deeper blue.
            let t = fy / size as f32;
            let r = (0x4b as f32 * (1.0 - t) + 0x3a as f32 * t) as u8;
            let g = (0x6b as f32 * (1.0 - t) + 0x50 as f32 * t) as u8;
            let b = (0xff as f32 * (1.0 - t) + 0xba as f32 * t) as u8;
            let mut colour = [r, g, b, 255u8];

            // Book: two white pages with a spine gap.
            let in_book = (14..50).contains(&x) && (16..48).contains(&y);
            if in_book {
                let spine = (31..33).contains(&x);
                colour = if spine {
                    [r / 2, g / 2, b / 2, 255]
                } else {
                    [245, 247, 252, 255]
                };
                // Ruled lines on the pages.
                if !spine && y % 7 == 0 && ((18..29).contains(&x) || (35..46).contains(&x)) {
                    colour = [200, 206, 220, 255];
                }
            }

            rgba[index..index + 4].copy_from_slice(&colour);
        }
    }

    egui::IconData {
        rgba,
        width: size,
        height: size,
    }
}
