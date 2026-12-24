//! Shows long text without laying out all of it.
use crate::core::body::display_lines;
use eframe::egui::{self, Label, RichText, ScrollArea, TextStyle};
use std::ops::Range;

pub struct TextPane {
    text: String,
    lines: Vec<Range<usize>>,
}

impl TextPane {
    pub fn new(text: String) -> Self {
        let lines = display_lines(&text);
        Self { text, lines }
    }

    pub fn show(&self, ui: &mut egui::Ui, id: &str) {
        if self.text.is_empty() {
            ui.weak("Empty");
            return;
        }
        if ui.small_button("Copy all").clicked() {
            ui.ctx().copy_text(self.text.clone());
        }
        rows(ui, id, self.lines.len(), |row| {
            self.text[self.lines[row].clone()].to_owned()
        });
    }
}

/// A scrolling list of monospace lines, made only when they are in view.
pub fn rows(ui: &mut egui::Ui, id: &str, count: usize, line: impl Fn(usize) -> String) {
    let height = ui.text_style_height(&TextStyle::Monospace);
    ScrollArea::both()
        .id_salt(id)
        .auto_shrink(false)
        .show_rows(ui, height, count, |ui, range| {
            for row in range {
                ui.add(Label::new(RichText::new(line(row)).monospace()).extend());
            }
        });
}
