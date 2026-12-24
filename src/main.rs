// Do not open a console window next to the app.
#![windows_subsystem = "windows"]

use eframe::egui;
use harscope::ui::App;

fn main() -> eframe::Result {
    let file = std::env::args_os().nth(1).map(Into::into);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("HarScope")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([700.0, 400.0]),
        ..Default::default()
    };
    eframe::run_native(
        "HarScope",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc, file)))),
    )
}
