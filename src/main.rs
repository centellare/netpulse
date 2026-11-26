#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod etw;
mod icmp;
mod ip_info;
mod monitor;
mod types;
mod win_net;

use std::sync::Arc;

use app::NetPulseApp;
use eframe::egui;

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("NetPulse — Network Monitor")
        .with_inner_size([1120.0, 720.0])
        .with_min_inner_size([380.0, 210.0]);

    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "NetPulse",
        options,
        Box::new(|cc| Ok(Box::new(NetPulseApp::new(cc)))),
    )
}
