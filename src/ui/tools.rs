//! The Statistics, Filters and Timeline tabs.
use super::{Opened, session_color};
use crate::core::capture::{Kind, PHASES, Session};
use crate::core::filter::{Filter, Scope, TextQuery};
use crate::core::stats::{Stats, format_bytes, format_ms};
use eframe::egui::{self, Align2, Color32, FontId, Rect, ScrollArea, Sense, pos2, vec2};
use std::collections::BTreeSet;

/// One per entry of [`PHASES`].
pub const PHASE_COLORS: [Color32; 7] = [
    Color32::from_rgb(160, 160, 160),
    Color32::from_rgb(0, 150, 136),
    Color32::from_rgb(230, 126, 34),
    Color32::from_rgb(155, 89, 182),
    Color32::from_rgb(41, 98, 200),
    Color32::from_rgb(76, 175, 80),
    Color32::from_rgb(66, 165, 245),
];

pub fn statistics(ui: &mut egui::Ui, o: &Opened) {
    let (scope, what) = o.scope();
    // Cheap: a few additions for each session.
    let stats = Stats::of(scope.iter().map(|i| &o.sessions()[*i]));
    ScrollArea::vertical()
        .id_salt("statistics")
        .auto_shrink(false)
        .show(ui, |ui| {
            ui.weak(format!(
                "For the {} {what} sessions. Select two or more to narrow it down.",
                stats.count
            ));
            ui.add_space(6.0);
            egui::Grid::new("totals").num_columns(2).show(ui, |ui| {
                let mut line = |name: &str, value: String| {
                    ui.label(name);
                    ui.strong(value);
                    ui.end_row();
                };
                line("Sessions", stats.count.to_string());
                line("Failed (no response, 4xx, 5xx)", stats.errors.to_string());
                line("Response bodies", format_bytes(stats.bytes));
                line("First start to last finish", format_ms(stats.elapsed));
                line("Sum of durations", format_ms(stats.total_duration));
            });
            section(ui, "Time per phase, summed", |ui| {
                for (name, ms) in PHASES.iter().zip(stats.phases) {
                    ui.label(*name);
                    ui.label(format_ms(ms));
                    ui.end_row();
                }
            });
            section(ui, "Results", |ui| {
                for (status, count) in &stats.by_status {
                    ui.label(if *status == 0 {
                        "No response".to_owned()
                    } else {
                        status.to_string()
                    });
                    ui.label(count.to_string());
                    ui.end_row();
                }
            });
            for (title, groups) in [("Kinds", &stats.by_kind), ("Hosts", &stats.by_host)] {
                section(ui, title, |ui| {
                    for (name, count, bytes) in groups {
                        ui.label(name);
                        ui.label(count.to_string());
                        ui.label(format_bytes(*bytes));
                        ui.end_row();
                    }
                });
            }
        });
}

fn section(ui: &mut egui::Ui, title: &str, rows: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(8.0);
    ui.strong(title);
    egui::Grid::new(title).striped(true).show(ui, rows);
}

/// Where and how to search. Returns whether something changed.
pub fn query_options(ui: &mut egui::Ui, id: &str, query: &mut TextQuery) -> bool {
    let before = query.clone();
    let label = ui.label("in");
    egui::ComboBox::from_id_salt(id)
        .selected_text(query.scope.label())
        .show_ui(ui, |ui| {
            for scope in Scope::ALL {
                ui.selectable_value(&mut query.scope, scope, scope.label());
            }
        })
        .response
        .labelled_by(label.id);
    ui.checkbox(&mut query.regex, "Regex");
    ui.checkbox(&mut query.match_case, "Match case");
    *query != before
}

/// Returns whether the filter changed.
pub fn filters(ui: &mut egui::Ui, filter: &mut Filter, error: &str, sessions: &[Session]) -> bool {
    let before = filter.clone();
    ScrollArea::vertical()
        .id_salt("filters")
        .auto_shrink(false)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.weak("Sessions that do not match are hidden from the list.");
                if ui
                    .add_enabled(filter.is_active(), egui::Button::new("Reset"))
                    .clicked()
                {
                    *filter = Filter::default();
                }
            });
            if !error.is_empty() {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            ui.add_space(6.0);
            ui.strong("Text");
            ui.horizontal_wrapped(|ui| {
                let text = ui.label("Contains");
                ui.add(egui::TextEdit::singleline(&mut filter.query.text).desired_width(220.0))
                    .labelled_by(text.id);
                query_options(ui, "filter scope", &mut filter.query);
            });
            ui.add_space(6.0);
            ui.strong("Host");
            ui.horizontal(|ui| {
                let host = ui.label("Host contains");
                ui.text_edit_singleline(&mut filter.host)
                    .labelled_by(host.id);
            });
            ui.add_space(6.0);
            ui.strong("Method");
            let methods: BTreeSet<&str> = sessions.iter().map(|s| s.method.as_str()).collect();
            ui.horizontal_wrapped(|ui| {
                for method in methods {
                    let mut on = filter.methods.contains(method);
                    if ui.checkbox(&mut on, method).changed() {
                        if on {
                            filter.methods.insert(method.to_owned());
                        } else {
                            filter.methods.remove(method);
                        }
                    }
                }
            });
            ui.add_space(6.0);
            ui.strong("Result");
            ui.horizontal_wrapped(|ui| {
                let classes = [
                    (0, "No response"),
                    (1, "1xx"),
                    (2, "2xx"),
                    (3, "3xx"),
                    (4, "4xx"),
                    (5, "5xx"),
                ];
                for (class, label) in classes {
                    let mut on = filter.status_classes.contains(&class);
                    if ui.checkbox(&mut on, label).changed() {
                        if on {
                            filter.status_classes.insert(class);
                        } else {
                            filter.status_classes.remove(&class);
                        }
                    }
                }
            });
            ui.add_space(6.0);
            ui.strong("Kind");
            ui.horizontal_wrapped(|ui| {
                for kind in Kind::ALL {
                    let mut on = filter.kinds.contains(&kind);
                    if ui.checkbox(&mut on, kind.label()).changed() {
                        filter.kinds.retain(|k| *k != kind);
                        if on {
                            filter.kinds.push(kind);
                        }
                    }
                }
            });
            ui.add_space(6.0);
            ui.strong("Limits");
            egui::Grid::new("limits")
                .min_col_width(90.0)
                .show(ui, |ui| {
                    for (title, min, max) in [
                        (
                            "Duration (ms)",
                            &mut filter.min_duration,
                            &mut filter.max_duration,
                        ),
                        (
                            "Body size, such as 5k",
                            &mut filter.min_size,
                            &mut filter.max_size,
                        ),
                    ] {
                        ui.label(title);
                        ui.add_sized(
                            [90.0, 20.0],
                            egui::TextEdit::singleline(min).hint_text("at least"),
                        );
                        ui.add_sized(
                            [90.0, 20.0],
                            egui::TextEdit::singleline(max).hint_text("at most"),
                        );
                        ui.end_row();
                    }
                });
        });
    *filter != before
}

/// Draws a bar for each session. Returns the one that was clicked.
pub fn timeline(ui: &mut egui::Ui, o: &Opened) -> Option<usize> {
    const LABEL: f32 = 180.0;
    let (mut scope, what) = o.scope();
    let sessions = o.sessions();
    let total = scope.len();
    scope.retain(|i| sessions[*i].started.is_some());
    let start_of = |i: usize| sessions[i].started.unwrap_or_default();
    scope.sort_by(|a, b| start_of(*a).total_cmp(&start_of(*b)));

    ui.weak(format!(
        "{} {what} sessions by start time. Select two or more to zoom in on them.",
        scope.len()
    ));
    if scope.len() < total {
        ui.weak(format!(
            "{} without a start time are left out.",
            total - scope.len()
        ));
    }
    let first = start_of(*scope.first()?);
    let last = scope
        .iter()
        .map(|i| start_of(*i) + sessions[*i].duration)
        .fold(first, f64::max);
    let span = (last - first).max(1.0);

    ui.horizontal_wrapped(|ui| {
        for (name, color) in PHASES.iter().zip(PHASE_COLORS) {
            let (dot, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
            ui.painter().rect_filled(dot, 2.0, color);
            ui.label(*name);
        }
    });

    let line = ui.visuals().widgets.noninteractive.bg_stroke;
    let weak = ui.visuals().weak_text_color();
    let bar_width = ui.spacing().scroll.bar_width + 14.0;
    let (axis, _) = ui.allocate_exact_size(vec2(ui.available_width(), 16.0), Sense::hover());
    let chart = |row: Rect| {
        let right = (axis.right() - bar_width).max(axis.left() + LABEL + 10.0);
        Rect::from_min_max(
            pos2(axis.left() + LABEL, row.top()),
            pos2(right, row.bottom()),
        )
    };
    let step = tick(span);
    let ticks: Vec<f64> = (0..)
        .map(|n| n as f64 * step)
        .take_while(|t| *t <= span)
        .collect();
    let x = |area: Rect, ms: f64| area.left() + area.width() * (ms / span) as f32;
    for t in &ticks {
        let at = pos2(x(chart(axis), *t), axis.center().y);
        ui.painter().text(
            at,
            Align2::LEFT_CENTER,
            format_ms(*t),
            FontId::proportional(10.0),
            weak,
        );
    }

    let mut clicked = None;
    let dark = ui.visuals().dark_mode;
    ui.spacing_mut().item_spacing.y = 0.0;
    ScrollArea::vertical()
        .id_salt("timeline")
        .auto_shrink(false)
        .show_rows(ui, 18.0, scope.len(), |ui, rows| {
            for index in &scope[rows] {
                let s = &sessions[*index];
                let (row, response) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 18.0), Sense::click());
                let painter = ui.painter_at(row);
                if o.current == Some(*index) {
                    painter.rect_filled(
                        row,
                        0.0,
                        ui.visuals().selection.bg_fill.gamma_multiply(0.5),
                    );
                } else if response.hovered() {
                    painter.rect_filled(row, 0.0, ui.visuals().widgets.hovered.weak_bg_fill);
                }
                let area = chart(row);
                for t in &ticks {
                    painter.vline(x(area, *t), row.y_range(), line);
                }
                let label =
                    Rect::from_min_max(row.min, pos2(row.left() + LABEL - 6.0, row.bottom()));
                let name: String = format!("{} {}{}", s.number, s.host, s.path)
                    .chars()
                    .take(80)
                    .collect();
                let color = session_color(s, dark);
                ui.painter_at(label).text(
                    label.left_center(),
                    Align2::LEFT_CENTER,
                    name,
                    FontId::proportional(11.0),
                    color,
                );

                let bar = |from: f64, to: f64, color| {
                    let left = x(area, from);
                    let right = x(area, to).max(left + 1.0);
                    let rect = Rect::from_min_max(
                        pos2(left, row.top() + 4.0),
                        pos2(right, row.bottom() - 4.0),
                    );
                    painter.rect_filled(rect, 0.0, color);
                };
                let mut at = start_of(*index) - first;
                bar(at, at + s.duration, PHASE_COLORS[0].gamma_multiply(0.5));
                for (ms, color) in s.phases.iter().zip(PHASE_COLORS) {
                    if *ms > 0.0 {
                        bar(at, at + ms, color);
                        at += ms;
                    }
                }
                if response.clicked() {
                    clicked = Some(*index);
                }
                response.on_hover_ui_at_pointer(|ui| {
                    ui.label(s.url.chars().take(200).collect::<String>());
                    ui.label(format!(
                        "Starts at {}, takes {}",
                        format_ms(start_of(*index) - first),
                        format_ms(s.duration)
                    ));
                    for (name, ms) in PHASES.iter().zip(s.phases).filter(|(_, ms)| *ms > 0.0) {
                        ui.label(format!("{name}: {}", format_ms(ms)));
                    }
                });
            }
        });
    clicked
}

/// A round distance that gives about five marks.
fn tick(span: f64) -> f64 {
    let rough = span / 5.0;
    let power = 10f64.powf(rough.log10().floor());
    [1.0, 2.0, 5.0, 10.0]
        .into_iter()
        .map(|n| n * power)
        .find(|t| *t >= rough)
        .unwrap_or(rough)
}
