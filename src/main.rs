//! 읽 (ilk) — Windows GUI entry point.
//!
//! Release builds use the Windows subsystem so no console window flashes up;
//! `cargo run` (debug) keeps the console for panics.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 920.0])
            .with_min_inner_size([880.0, 700.0])
            .with_title("읽")
            .with_icon(std::sync::Arc::new(app::app_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "읽",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
