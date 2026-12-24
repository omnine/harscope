//! The request above, the response below.
use super::text_pane::{TextPane, rows};
use crate::core::body::{self, Body};
use crate::core::capture::{PHASES, Session, pairs};
use crate::core::stats::{format_bytes, format_ms};
use eframe::egui::{self, RichText, ScrollArea};

#[derive(Clone, Copy, PartialEq, Debug)]
enum View {
    Headers,
    Query,
    Cookies,
    Text,
    Json,
    Hex,
    Image,
    Timing,
    Raw,
}

const REQUEST: [View; 7] = [
    View::Headers,
    View::Query,
    View::Cookies,
    View::Text,
    View::Json,
    View::Hex,
    View::Raw,
];
const RESPONSE: [View; 8] = [
    View::Headers,
    View::Cookies,
    View::Text,
    View::Json,
    View::Image,
    View::Hex,
    View::Timing,
    View::Raw,
];

/// One half of the inspector. Views are made when first opened.
struct Side {
    id: &'static str,
    view: View,
    body: Body,
    text: Option<TextPane>,
    json: Option<Option<TextPane>>,
    raw: Option<TextPane>,
    image: Option<Result<egui::TextureHandle, String>>,
}

impl Side {
    fn new(id: &'static str) -> Self {
        Self {
            id,
            view: View::Headers,
            body: Body::default(),
            text: None,
            json: None,
            raw: None,
            image: None,
        }
    }

    fn load(&mut self, body: Body) {
        *self = Self {
            view: self.view,
            body,
            ..Self::new(self.id)
        };
    }
}

pub struct Inspector {
    shown: Option<usize>,
    request: Side,
    response: Side,
}

impl Default for Inspector {
    fn default() -> Self {
        Self {
            shown: None,
            request: Side::new("request"),
            response: Side::new("response"),
        }
    }
}

impl Inspector {
    pub fn show(&mut self, ui: &mut egui::Ui, index: usize, s: &Session) {
        if self.shown != Some(index) {
            self.shown = Some(index);
            self.request.load(body::request_body(&s.entry));
            self.response.load(body::response_body(&s.entry));
        }
        let height = ui.available_height();
        egui::Panel::top("request side")
            .resizable(true)
            .default_size(height * 0.4)
            .size_range(80.0..=(height - 80.0).max(80.0))
            .show(ui, |ui| {
                tabs(ui, "Request", &REQUEST, &mut self.request.view);
                self.request.show(ui, s, true);
                ui.take_available_space();
            });
        egui::CentralPanel::default().show(ui, |ui| {
            tabs(ui, "Response", &RESPONSE, &mut self.response.view);
            if s.status == 0 {
                let error = if s.error.is_empty() {
                    "No response was recorded"
                } else {
                    &s.error
                };
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            self.response.show(ui, s, false);
        });
    }
}

fn tabs(ui: &mut egui::Ui, title: &str, views: &[View], current: &mut View) {
    ui.horizontal_wrapped(|ui| {
        ui.strong(title);
        for view in views {
            let label = if *view == View::Json {
                "JSON".to_owned()
            } else {
                format!("{view:?}")
            };
            ui.selectable_value(current, *view, label);
        }
    });
    ui.separator();
}

impl Side {
    fn show(&mut self, ui: &mut egui::Ui, s: &Session, is_request: bool) {
        let message = if is_request {
            &s.entry["request"]
        } else {
            &s.entry["response"]
        };
        match self.view {
            View::Headers => {
                let first = if is_request {
                    request_line(s)
                } else {
                    status_line(s)
                };
                scroll(ui, self.id, |ui| {
                    ui.monospace(first);
                    ui.add_space(4.0);
                    fields(ui, &pairs(&message["headers"]));
                });
            }
            View::Query => scroll(ui, self.id, |ui| {
                ui.strong("Query string");
                fields(ui, &s.query());
                let mime = self.body.mime.to_ascii_lowercase();
                let params = pairs(&message["postData"]["params"]);
                let form = if !params.is_empty() || !mime.contains("urlencoded") {
                    Vec::new()
                } else {
                    body::parse_form(&String::from_utf8_lossy(&self.body.bytes))
                };
                let form: Vec<_> = form.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                if !params.is_empty() || !form.is_empty() {
                    ui.add_space(6.0);
                    ui.strong("Form");
                    fields(ui, if params.is_empty() { &form } else { &params });
                }
            }),
            View::Cookies => scroll(ui, self.id, |ui| {
                let cookies = pairs(&message["cookies"]);
                if !cookies.is_empty() {
                    fields(ui, &cookies);
                    return;
                }
                // Not every tool fills in the list of cookies.
                let name = if is_request { "cookie" } else { "set-cookie" };
                let split = if is_request { ';' } else { '\n' };
                let headers = pairs(&message["headers"]);
                let cookies: Vec<_> = headers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    .flat_map(|(_, value)| value.split(split))
                    .filter_map(|cookie| cookie.trim().split_once('='))
                    .collect();
                fields(ui, &cookies);
            }),
            View::Text => match (&self.text, self.body.as_text()) {
                (Some(pane), _) => pane.show(ui, self.id),
                (None, Some(text)) => self.text = Some(pane_now(ui, self.id, text.into_owned())),
                (None, None) => {
                    ui.weak("This body is binary. See Hex.");
                }
            },
            View::Json => {
                let json = self
                    .json
                    .get_or_insert_with(|| self.body.pretty_json().map(TextPane::new));
                match json {
                    Some(pane) => pane.show(ui, self.id),
                    None => {
                        ui.weak("This body is not valid JSON.");
                    }
                }
            }
            View::Hex => {
                ui.weak(format_bytes(self.body.bytes.len() as u64));
                rows(ui, self.id, self.body.hex_rows(), |row| {
                    self.body.hex_row(row)
                });
            }
            View::Image => self.show_image(ui),
            View::Timing => scroll(ui, self.id, |ui| timing(ui, s)),
            View::Raw => {
                let raw = self.raw.get_or_insert_with(|| {
                    let first = if is_request {
                        request_line(s)
                    } else {
                        status_line(s)
                    };
                    let mut text = format!("{first}\n");
                    for (name, value) in pairs(&message["headers"]) {
                        text.push_str(&format!("{name}: {value}\n"));
                    }
                    text.push('\n');
                    match self.body.as_text() {
                        Some(body) => text.push_str(&body),
                        None => text.push_str(&format!(
                            "[{} of binary data]",
                            format_bytes(self.body.bytes.len() as u64)
                        )),
                    }
                    TextPane::new(text)
                });
                raw.show(ui, self.id);
            }
        }
    }

    fn show_image(&mut self, ui: &mut egui::Ui) {
        if !self.body.is_image() {
            ui.weak("This body is not a picture that can be shown.");
            return;
        }
        let image = self.image.get_or_insert_with(|| {
            let limit = ui.ctx().input(|i| i.max_texture_side) as u32;
            let mut picture =
                image::load_from_memory(&self.body.bytes).map_err(|e| e.to_string())?;
            if picture.width() > limit || picture.height() > limit {
                picture = picture.thumbnail(limit, limit);
            }
            let picture = picture.to_rgba8();
            let size = [picture.width() as usize, picture.height() as usize];
            let pixels = egui::ColorImage::from_rgba_unmultiplied(size, picture.as_raw());
            Ok(ui
                .ctx()
                .load_texture("response image", pixels, Default::default()))
        });
        match image {
            Ok(texture) => {
                let size = texture.resolution_vec2();
                ui.weak(format!(
                    "{} × {}, {}",
                    size.x,
                    size.y,
                    format_bytes(self.body.bytes.len() as u64)
                ));
                ScrollArea::both()
                    .id_salt("image")
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        let picture = egui::Image::new(&*texture).max_size(size);
                        ui.add(picture.shrink_to_fit());
                    });
            }
            Err(why) => {
                ui.weak(format!("This picture is damaged: {why}"));
            }
        }
    }
}

fn pane_now(ui: &mut egui::Ui, id: &str, text: String) -> TextPane {
    let pane = TextPane::new(text);
    pane.show(ui, id);
    pane
}

fn scroll(ui: &mut egui::Ui, id: &str, content: impl FnOnce(&mut egui::Ui)) {
    ScrollArea::vertical()
        .id_salt((id, "fields"))
        .auto_shrink(false)
        .show(ui, content);
}

fn request_line(s: &Session) -> String {
    let version = s.entry["request"]["httpVersion"]
        .as_str()
        .unwrap_or_default();
    format!("{} {} {version}", s.method, s.url)
}

fn status_line(s: &Session) -> String {
    if s.status == 0 {
        return String::new();
    }
    format!("{} {} {}", s.protocol, s.status, s.status_text)
}

fn fields(ui: &mut egui::Ui, list: &[(&str, &str)]) {
    if list.is_empty() {
        ui.weak("None");
    }
    for (name, value) in list {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("{name}:")).strong());
            ui.label(
                RichText::new(*value)
                    .monospace()
                    .color(ui.visuals().strong_text_color()),
            );
        });
    }
}

fn timing(ui: &mut egui::Ui, s: &Session) {
    ui.label(format!(
        "Started: {}",
        s.entry["startedDateTime"].as_str().unwrap_or("unknown")
    ));
    ui.label(format!("Duration: {}", format_ms(s.duration)));
    if let Some(address) = s.entry["serverIPAddress"]
        .as_str()
        .filter(|a| !a.is_empty())
    {
        ui.label(format!("Server: {address}"));
    }
    ui.add_space(6.0);
    let total: f64 = s.phases.iter().sum::<f64>().max(0.001);
    let mut done = 0.0;
    egui::Grid::new("phases").num_columns(3).show(ui, |ui| {
        for ((name, ms), color) in PHASES.iter().zip(s.phases).zip(super::tools::PHASE_COLORS) {
            ui.label(*name);
            ui.label(format_ms(ms));
            let size = egui::vec2(ui.available_width().max(100.0), 12.0);
            let (area, _) = ui.allocate_exact_size(size, egui::Sense::hover());
            let left = area.left() + area.width() * (done / total) as f32;
            let width = (area.width() * (ms / total) as f32).max(if ms > 0.0 { 1.0 } else { 0.0 });
            let bar =
                egui::Rect::from_min_size(egui::pos2(left, area.top()), egui::vec2(width, 12.0));
            ui.painter().rect_filled(bar, 0.0, color);
            done += ms;
            ui.end_row();
        }
    });
}
