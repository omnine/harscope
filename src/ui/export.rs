//! The dialog that saves a sanitized copy.
use super::Opened;
use crate::core::redact::{Summary, sanitized_har};
use eframe::egui;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};

#[derive(Clone, Copy, PartialEq, Default)]
enum Which {
    #[default]
    Listed,
    Selected,
}

type Prepared = (Vec<u8>, Summary);

#[derive(Default)]
pub struct Export {
    which: Which,
    drop_bodies: bool,
    working: Option<Receiver<Prepared>>,
    pub(super) prepared: Option<Prepared>,
    error: String,
}

pub enum Outcome {
    Open,
    Cancelled,
    Saved(PathBuf),
}

impl Export {
    pub fn show(&mut self, ctx: &egui::Context, o: &Opened) -> Outcome {
        if self.prepared.is_none() && self.working.is_none() {
            self.prepare(ctx, o);
        }
        if let Some(done) = self.working.as_ref().and_then(|r| r.try_recv().ok()) {
            self.prepared = Some(done);
            self.working = None;
        }
        let mut outcome = Outcome::Open;
        let modal = egui::Modal::new(egui::Id::unique("export")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.heading("Export sanitized HAR");
            let before = (self.which, self.drop_bodies);
            let listed = format!("All {} listed sessions", o.visible.len());
            ui.radio_value(&mut self.which, Which::Listed, listed);
            ui.add_enabled_ui(!o.selected.is_empty(), |ui| {
                let selected = format!("The {} selected sessions", o.selected.len());
                ui.radio_value(&mut self.which, Which::Selected, selected);
            });
            ui.checkbox(&mut self.drop_bodies, "Leave out all request and response bodies");
            if before != (self.which, self.drop_bodies) {
                self.prepared = None;
                self.working = None;
            }
            ui.separator();
            match &self.prepared {
                Some((bytes, found)) => {
                    egui::Grid::new("redacted").show(ui, |ui| {
                        for (name, count) in [
                            ("Cookies redacted", found.cookies),
                            ("Headers redacted", found.headers),
                            ("Fields and parameters redacted", found.fields),
                            ("Tokens found by pattern", found.tokens),
                            ("Bodies removed", found.bodies),
                        ] {
                            ui.label(name);
                            ui.strong(count.to_string());
                            ui.end_row();
                        }
                        ui.label("File size");
                        ui.label(crate::core::stats::format_bytes(bytes.len() as u64));
                        ui.end_row();
                    });
                }
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Looking for secrets…");
                    });
                }
            }
            ui.add_space(6.0);
            ui.colored_label(
                ui.visuals().warn_fg_color,
                "This is best effort. Secrets with unusual names, and any in pictures or other binary data, can remain. Check the file before you share it.",
            );
            if !self.error.is_empty() {
                ui.colored_label(ui.visuals().error_fg_color, &self.error);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let ready = self.prepared.is_some();
                if ui.add_enabled(ready, egui::Button::new("Save as…")).clicked()
                    && let Some(path) = self.save(&o.path)
                {
                    outcome = Outcome::Saved(path);
                }
                if ui.button("Cancel").clicked() {
                    outcome = Outcome::Cancelled;
                }
            });
        });
        if modal.should_close() && matches!(outcome, Outcome::Open) {
            return Outcome::Cancelled;
        }
        outcome
    }

    fn prepare(&mut self, ctx: &egui::Context, o: &Opened) {
        let mut sessions = match self.which {
            Which::Listed => o.visible.clone(),
            Which::Selected => o.selected.iter().copied().collect(),
        };
        // Keep the order of the file, however the list is sorted.
        sessions.sort_unstable();
        let (sender, receiver) = channel();
        self.working = Some(receiver);
        let (capture, drop_bodies, ctx) = (Arc::clone(&o.capture), self.drop_bodies, ctx.clone());
        std::thread::spawn(move || {
            // The receiver is gone when the options changed meanwhile.
            let _ = sender.send(sanitized_har(&capture, &sessions, drop_bodies));
            ctx.request_repaint();
        });
    }

    fn save(&mut self, original: &Path) -> Option<PathBuf> {
        let name = original.file_stem().unwrap_or_default().to_string_lossy();
        let path = rfd::FileDialog::new()
            .add_filter("HAR captures", &["har"])
            .set_file_name(format!("{name}.sanitized.har"))
            .save_file()?;
        let (bytes, _) = self.prepared.as_ref()?;
        match write_copy(original, &path, bytes) {
            Ok(()) => Some(path),
            Err(why) => {
                self.error = why;
                None
            }
        }
    }
}

/// Writes an export, but never over the capture it was made from.
pub fn write_copy(original: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    let same = match (original.canonicalize(), target.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same {
        return Err(
            "This is the original capture, which is never changed. Choose another name.".to_owned(),
        );
    }
    std::fs::write(target, bytes).map_err(|e| format!("The file could not be saved: {e}"))
}
