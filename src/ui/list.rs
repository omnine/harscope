//! The session list.
use super::{Action, Opened, copy_menu, session_color};
use crate::core::capture::Session;
use eframe::egui::{self, Label, RichText, Sense};
use egui_extras::{Column as Size, TableBuilder};
use std::cmp::Ordering;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Column {
    Number,
    Result,
    Method,
    Protocol,
    Host,
    Url,
    Body,
    Time,
    Type,
}

impl Column {
    const ALL: [(Column, &'static str, f32); 9] = [
        (Column::Number, "#", 36.0),
        (Column::Result, "Result", 48.0),
        (Column::Method, "Method", 52.0),
        (Column::Protocol, "Protocol", 56.0),
        (Column::Host, "Host", 115.0),
        (Column::Url, "URL", 150.0),
        (Column::Body, "Body", 55.0),
        (Column::Time, "Time (ms)", 64.0),
        (Column::Type, "Content-Type", 140.0),
    ];

    pub fn compare(self, a: &Session, b: &Session) -> Ordering {
        match self {
            Column::Number => a.number.cmp(&b.number),
            Column::Result => a.status.cmp(&b.status),
            Column::Method => a.method.cmp(&b.method),
            Column::Protocol => protocol(a).cmp(&protocol(b)),
            Column::Host => a.host.cmp(&b.host),
            Column::Url => a.path.cmp(&b.path),
            Column::Body => a.size.cmp(&b.size),
            Column::Time => a.duration.total_cmp(&b.duration),
            Column::Type => a.mime.cmp(&b.mime),
        }
    }

    fn text(self, s: &Session) -> String {
        match self {
            Column::Number => s.number.to_string(),
            Column::Result if s.status == 0 => "-".to_owned(),
            Column::Result => s.status.to_string(),
            Column::Method => s.method.clone(),
            Column::Protocol => protocol(s),
            Column::Host => s.host.clone(),
            // Laying out a very long address for every frame is slow.
            Column::Url => s.path.chars().take(300).collect(),
            Column::Body => s.size.to_string(),
            Column::Time => format!("{:.0}", s.duration),
            Column::Type => s.mime.clone(),
        }
    }

    fn is_number(self) -> bool {
        matches!(self, Column::Body | Column::Time)
    }
}

fn protocol(s: &Session) -> String {
    s.scheme.to_uppercase()
}

/// Drawn as a shape, because the bundled font has no arrows.
fn sort_arrow(ui: &mut egui::Ui, ascending: bool) {
    let (area, _) = ui.allocate_exact_size(egui::vec2(8.0, 6.0), Sense::hover());
    let points = if ascending {
        vec![area.left_bottom(), area.center_top(), area.right_bottom()]
    } else {
        vec![area.left_top(), area.right_top(), area.center_bottom()]
    };
    let color = ui.visuals().text_color();
    ui.painter().add(egui::Shape::convex_polygon(
        points,
        color,
        egui::Stroke::NONE,
    ));
}

pub fn show(
    ui: &mut egui::Ui,
    o: &Opened,
    sort: (Column, bool),
    reveal: bool,
    actions: &mut Vec<Action>,
) {
    let dark = ui.visuals().dark_mode;
    let mark = if dark {
        egui::Color32::from_rgb(95, 80, 0)
    } else {
        egui::Color32::from_rgb(255, 240, 130)
    };
    egui::ScrollArea::horizontal().show(ui, |ui| {
        let mut table = TableBuilder::new(ui)
            .id_salt("session list")
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .auto_shrink(false)
            .animate_scrolling(false);
        for (_, _, width) in Column::ALL {
            table = table.column(Size::initial(width).at_least(25.0).clip(true));
        }
        if reveal && let Some(row) = o.visible.iter().position(|i| Some(*i) == o.current) {
            table = table.scroll_to_row(row, None);
        }
        table
            .header(20.0, |mut header| {
                for (column, title, _) in Column::ALL {
                    let (_, response) = header.col(|ui| {
                        let text = RichText::new(title).strong();
                        ui.horizontal(|ui| {
                            ui.add(Label::new(text).selectable(false));
                            if sort.0 == column {
                                sort_arrow(ui, sort.1);
                            }
                        });
                    });
                    if response.clicked() {
                        actions.push(Action::SortBy(column));
                    }
                }
            })
            .body(|body| {
                body.rows(18.0, o.visible.len(), |mut row| {
                    let index = o.visible[row.index()];
                    let s = &o.sessions()[index];
                    let selected = o.selected.contains(&index);
                    let found = o.found.contains(&index);
                    row.set_selected(selected);
                    for (column, _, _) in Column::ALL {
                        row.col(|ui| {
                            if found && !selected {
                                let area = ui.max_rect().expand2(ui.spacing().item_spacing);
                                ui.painter().rect_filled(area, 0.0, mark);
                            }
                            let mut text = RichText::new(column.text(s));
                            if !selected {
                                text = text.color(session_color(s, dark));
                            }
                            if s.is_error() {
                                text = text.strong();
                            }
                            let label = Label::new(text).selectable(false).truncate();
                            if column.is_number() {
                                let right = egui::Layout::right_to_left(egui::Align::Center);
                                ui.with_layout(right, |ui| ui.add(label));
                            } else {
                                ui.add(label);
                            }
                        });
                    }
                    let response = row.response();
                    if response.clicked() {
                        let modifiers = response.ctx.input(|i| i.modifiers);
                        actions.push(Action::Click(index, modifiers));
                    }
                    // A right click acts on the selection, as in Explorer.
                    if response.secondary_clicked() && !selected {
                        actions.push(Action::Click(index, egui::Modifiers::NONE));
                    }
                    response.context_menu(|ui| {
                        actions.extend(copy_menu(ui, true));
                        ui.separator();
                        if ui.button("Remove from list").clicked() {
                            actions.push(Action::RemoveSelected);
                        }
                    });
                });
            });
    });
}
