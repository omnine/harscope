//! The window: session list on the left, tabs on the right, QuickExec below.
mod export;
mod inspector;
mod list;
mod text_pane;
mod tools;

use crate::core::capture::{Capture, Session};
use crate::core::command::{Command, HELP};
use crate::core::curl::{self, Shell};
use crate::core::filter::{Filter, TextQuery};
use crate::core::redact;
use eframe::egui::{self, Color32, Key, KeyboardShortcut, Modifiers, RichText};
use list::Column;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};

const MAX_RECENT: usize = 10;
/// Wait this long after the last change before filtering again, in seconds.
const FILTER_DELAY: f64 = 0.2;

/// All that is kept on disk, besides the window layout. Never capture contents.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct Settings {
    recent: Vec<PathBuf>,
    theme: egui::ThemePreference,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tab {
    Statistics,
    Inspectors,
    Filters,
    Timeline,
}

/// An opened capture and what the user did with it.
struct Opened {
    path: PathBuf,
    capture: Arc<Capture>,
    removed: Vec<bool>,
    undo: Vec<Vec<usize>>,
    /// Sessions in the list, in display order.
    visible: Vec<usize>,
    selected: BTreeSet<usize>,
    /// The session shown in the inspectors.
    current: Option<usize>,
    /// Where a Shift selection starts.
    anchor: Option<usize>,
    found: BTreeSet<usize>,
}

impl Opened {
    fn new(path: PathBuf, capture: Capture) -> Self {
        let count = capture.sessions.len();
        Self {
            path,
            capture: Arc::new(capture),
            removed: vec![false; count],
            undo: Vec::new(),
            visible: (0..count).collect(),
            selected: BTreeSet::new(),
            current: None,
            anchor: None,
            found: BTreeSet::new(),
        }
    }

    fn sessions(&self) -> &[Session] {
        &self.capture.sessions
    }

    /// The selected sessions, or all in the list when fewer than two are selected.
    fn scope(&self) -> (Vec<usize>, &'static str) {
        if self.selected.len() > 1 {
            let picked = |i: &&usize| self.selected.contains(i);
            (
                self.visible.iter().filter(picked).copied().collect(),
                "selected",
            )
        } else {
            (self.visible.clone(), "listed")
        }
    }

    fn select_only(&mut self, index: usize) {
        self.selected = BTreeSet::from([index]);
        self.current = Some(index);
        self.anchor = Some(index);
    }

    /// Selects everything between the anchor and `index` as listed.
    fn select_to(&mut self, index: usize) {
        let row = |i| self.visible.iter().position(|v| *v == i);
        let to = row(index);
        let from = self.anchor.and_then(row).or(to);
        if let (Some(from), Some(to)) = (from, to) {
            self.selected = self.visible[from.min(to)..=from.max(to)]
                .iter()
                .copied()
                .collect();
            self.current = Some(index);
            self.anchor.get_or_insert(index);
        }
    }

    fn toggle(&mut self, index: usize) {
        if !self.selected.remove(&index) {
            self.selected.insert(index);
        }
        self.current = Some(index);
        self.anchor = Some(index);
    }
}

#[derive(Default)]
struct Find {
    open: bool,
    query: TextQuery,
    error: String,
}

/// What a widget asks the app to do, once drawing is done.
enum Action {
    Click(usize, Modifiers),
    SortBy(Column),
    RemoveSelected,
    CopyUrls,
    CopyCurl { shell: Shell, sanitized: bool },
}

type Loaded = (PathBuf, Result<Capture, String>);

pub struct App {
    settings: Settings,
    opened: Option<Opened>,
    loading: Option<(PathBuf, Receiver<Loaded>)>,
    tab: Tab,
    sort: (Column, bool),
    filter: Filter,
    filter_error: String,
    /// The last filter that could be applied. Used while the current one is invalid.
    valid_filter: Filter,
    /// When to apply the changed filter.
    filter_due: Option<f64>,
    find: Find,
    command: String,
    message: String,
    error: Option<String>,
    show_warnings: bool,
    show_about: bool,
    /// Bring the current session into view in the next frame.
    reveal: bool,
    inspector: inspector::Inspector,
    export: Option<export::Export>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, file: Option<PathBuf>) -> Self {
        let settings: Settings = cc
            .storage
            .and_then(|storage| eframe::get_value(storage, "settings"))
            .unwrap_or_default();
        cc.egui_ctx.set_theme(settings.theme);
        cc.egui_ctx.all_styles_mut(|style| {
            style.spacing.item_spacing = egui::vec2(6.0, 3.0);
            style.spacing.button_padding = egui::vec2(6.0, 2.0);
        });
        let mut app = Self {
            settings,
            opened: None,
            loading: None,
            tab: Tab::Inspectors,
            sort: (Column::Number, true),
            filter: Filter::default(),
            filter_error: String::new(),
            valid_filter: Filter::default(),
            filter_due: None,
            find: Find::default(),
            command: String::new(),
            message: String::new(),
            error: None,
            show_warnings: false,
            show_about: false,
            reveal: false,
            inspector: Default::default(),
            export: None,
        };
        if let Some(file) = file {
            app.open(file, &cc.egui_ctx);
        }
        app
    }

    pub fn open(&mut self, path: PathBuf, ctx: &egui::Context) {
        // An absolute path still works in the recent list after a restart.
        let path = std::path::absolute(&path).unwrap_or(path);
        let (sender, receiver) = channel();
        self.loading = Some((path.clone(), receiver));
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = std::fs::read(&path)
                .map_err(|e| format!("The file could not be read: {e}"))
                .and_then(|bytes| Capture::parse(&bytes));
            // The receiver is gone when another file was opened meanwhile.
            let _ = sender.send((path, result));
            ctx.request_repaint();
        });
    }

    fn finish_loading(&mut self) {
        let Some((path, receiver)) = &self.loading else {
            return;
        };
        let (path, result) = match receiver.try_recv() {
            Ok(loaded) => loaded,
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(_) => (
                path.clone(),
                Err("Reading the file failed unexpectedly.".to_owned()),
            ),
        };
        self.loading = None;
        match result {
            Ok(capture) => {
                self.close();
                self.settings.recent.retain(|p| *p != path);
                self.settings.recent.insert(0, path.clone());
                self.settings.recent.truncate(MAX_RECENT);
                self.show_warnings = !capture.warnings.is_empty();
                self.opened = Some(Opened::new(path, capture));
                self.refresh();
            }
            Err(why) => self.error = Some(format!("{}\n\n{why}", path.display())),
        }
    }

    fn close(&mut self) {
        // Freeing a large capture takes a moment.
        let old = self.opened.take();
        std::thread::spawn(move || drop(old));
        self.inspector = Default::default();
        self.export = None;
        self.filter = Filter::default();
        self.filter_error.clear();
        self.valid_filter = Filter::default();
        self.filter_due = None;
        self.find = Find::default();
        self.message.clear();
        self.show_warnings = false;
    }

    /// Works out which sessions are listed, and in which order.
    fn refresh(&mut self) {
        self.filter_due = None;
        let Some(o) = &mut self.opened else { return };
        let sessions = &o.capture.sessions;
        let mut visible = match self.filter.apply(sessions) {
            Ok(visible) => {
                self.filter_error.clear();
                self.valid_filter = self.filter.clone();
                visible
            }
            // Removing and sorting must still work.
            Err(why) => {
                self.filter_error = why;
                self.valid_filter.apply(sessions).unwrap_or_default()
            }
        };
        visible.retain(|i| !o.removed[*i]);
        let (column, ascending) = self.sort;
        visible.sort_by(|a, b| {
            let order = column.compare(&sessions[*a], &sessions[*b]);
            if ascending { order } else { order.reverse() }
        });
        let listed: BTreeSet<usize> = visible.iter().copied().collect();
        o.selected.retain(|i| listed.contains(i));
        o.current = o.current.filter(|i| listed.contains(i));
        o.anchor = o.anchor.filter(|i| listed.contains(i));
        o.visible = visible;
    }

    fn apply(&mut self, action: Action, ctx: &egui::Context) {
        let Some(o) = &mut self.opened else { return };
        match action {
            Action::Click(index, modifiers) => {
                if modifiers.shift {
                    o.select_to(index);
                } else if modifiers.command {
                    o.toggle(index);
                } else {
                    o.select_only(index);
                }
            }
            Action::SortBy(column) => {
                self.sort = (column, self.sort.0 != column || !self.sort.1);
                self.refresh();
            }
            Action::RemoveSelected => {
                let removed: Vec<usize> = o.selected.iter().copied().collect();
                if removed.is_empty() {
                    return;
                }
                // Continue with the session after the removed ones.
                let row = o
                    .visible
                    .iter()
                    .rposition(|i| o.selected.contains(i))
                    .unwrap_or(0);
                let mut rest = o.visible[row..].iter().chain(o.visible[..row].iter().rev());
                let next = rest.find(|i| !o.selected.contains(i)).copied();
                for i in &removed {
                    o.removed[*i] = true;
                }
                self.message =
                    format!("Removed {} from the list. Ctrl+Z undoes it.", removed.len());
                o.undo.push(removed);
                o.selected.clear();
                if let Some(next) = next {
                    o.select_only(next);
                }
                self.refresh();
            }
            Action::CopyUrls => {
                let (sessions, picked) = (o.sessions(), &o.selected);
                let urls: Vec<&str> = picked.iter().map(|i| sessions[*i].url.as_str()).collect();
                ctx.copy_text(urls.join("\n"));
                self.message = format!("Copied {} URL(s)", urls.len());
            }
            Action::CopyCurl { shell, sanitized } => {
                let mut notes = BTreeSet::new();
                let commands: Vec<String> = o
                    .selected
                    .iter()
                    .map(|i| {
                        let entry = &o.capture.sessions[*i].entry;
                        let curl = if sanitized {
                            let mut entry = entry.clone();
                            redact::redact_entry(&mut entry, false, &mut Default::default());
                            curl::command(&entry, shell)
                        } else {
                            curl::command(entry, shell)
                        };
                        notes.extend(curl.notes);
                        curl.text
                    })
                    .collect();
                ctx.copy_text(commands.join("\n"));
                let count = commands.len();
                self.message = if sanitized {
                    format!("Copied {count} sanitized cURL command(s)")
                } else {
                    format!("Copied {count} cURL command(s), secrets included")
                };
                for note in notes {
                    self.message.push_str(". ");
                    self.message.push_str(note);
                }
            }
        }
    }

    fn undo(&mut self) {
        if let Some(o) = &mut self.opened
            && let Some(restored) = o.undo.pop()
        {
            for i in &restored {
                o.removed[*i] = false;
            }
            self.message = format!("Restored {}", restored.len());
            self.refresh();
        }
    }

    fn run_command(&mut self) {
        match Command::parse(&self.command) {
            Ok(Command::Close) => {
                self.close();
                self.command.clear();
            }
            Ok(Command::Select(rule)) => {
                let Some(o) = &mut self.opened else { return };
                let sessions = &o.capture.sessions;
                let matching = |i: &&usize| rule.matches(&sessions[**i]);
                let hits: Vec<usize> = o.visible.iter().filter(matching).copied().collect();
                if let Some(first) = hits.first() {
                    o.select_only(*first);
                    self.reveal = true;
                }
                self.message = format!("Selected {}", hits.len());
                o.selected = hits.into_iter().collect();
            }
            Err(why) => self.message = why,
        }
    }

    fn run_find(&mut self) {
        let Some(o) = &mut self.opened else { return };
        o.found.clear();
        self.find.error.clear();
        match self.find.query.compile() {
            Ok(Some(matcher)) => {
                let sessions = &o.capture.sessions;
                let hit = |i: &usize| !o.removed[*i] && matcher.matches(&sessions[*i]);
                o.found = (0..sessions.len()).filter(hit).collect();
                let listed = o.visible.iter().filter(|i| o.found.contains(i)).count();
                self.message = match o.found.len() - listed {
                    0 => format!("Found {listed}"),
                    hidden => format!("Found {listed}, and {hidden} hidden by the filters"),
                };
                self.step_find(true);
            }
            Ok(None) => {}
            Err(why) => self.find.error = why,
        }
    }

    /// Goes to the next or previous session that was found.
    fn step_find(&mut self, forward: bool) {
        let Some(o) = &mut self.opened else { return };
        let count = o.visible.len();
        let current = o
            .current
            .and_then(|c| o.visible.iter().position(|i| *i == c));
        let next = (1..=count)
            .map(|step| match (current, forward) {
                (Some(row), true) => (row + step) % count,
                (Some(row), false) => (row + count - step) % count,
                (None, true) => step - 1,
                (None, false) => count - step,
            })
            .map(|row| o.visible[row])
            .find(|i| o.found.contains(i));
        if let Some(next) = next {
            o.select_only(next);
            self.reveal = true;
        }
    }

    fn move_selection(&mut self, extend: bool, to: impl Fn(usize, usize) -> usize) {
        let Some(o) = &mut self.opened else { return };
        let Some(last) = o.visible.len().checked_sub(1) else {
            return;
        };
        let row = o
            .current
            .and_then(|c| o.visible.iter().position(|i| *i == c));
        let target = o.visible[row.map_or(0, |row| to(row, last).min(last))];
        if extend {
            o.select_to(target);
        } else {
            o.select_only(target);
        }
        self.reveal = true;
    }

    fn pick_file(&mut self, ctx: &egui::Context) {
        let dialog = rfd::FileDialog::new()
            .add_filter("HAR captures", &["har", "json"])
            .add_filter("All files", &["*"]);
        if let Some(path) = dialog.pick_file() {
            self.open(path, ctx);
        }
    }

    fn handle_keys(&mut self, ctx: &egui::Context) {
        let pressed = |modifiers, key| {
            ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(modifiers, key)))
        };
        if pressed(Modifiers::COMMAND, Key::O) {
            self.pick_file(ctx);
        }
        if pressed(Modifiers::COMMAND, Key::F) && self.opened.is_some() {
            self.find.open = true;
            ctx.memory_mut(|m| m.request_focus(egui::Id::unique("find text")));
        }
        if pressed(Modifiers::ALT, Key::Q) {
            ctx.memory_mut(|m| m.request_focus(egui::Id::unique("quick exec")));
        }
        if pressed(Modifiers::SHIFT, Key::F3) {
            self.step_find(false);
        }
        if pressed(Modifiers::NONE, Key::F3) {
            self.step_find(true);
        }
        let busy = self.error.is_some() || self.export.is_some() || self.show_about;
        if ctx.egui_wants_keyboard_input() || busy {
            return;
        }
        if pressed(Modifiers::NONE, Key::Delete) {
            self.apply(Action::RemoveSelected, ctx);
        }
        if pressed(Modifiers::COMMAND, Key::Z) {
            self.undo();
        }
        if pressed(Modifiers::COMMAND, Key::A)
            && let Some(o) = &mut self.opened
        {
            o.selected = o.visible.iter().copied().collect();
        }
        if pressed(Modifiers::NONE, Key::Escape) {
            self.close_find();
        }
        for (modifiers, extend) in [(Modifiers::SHIFT, true), (Modifiers::NONE, false)] {
            if pressed(modifiers, Key::ArrowDown) {
                self.move_selection(extend, |row, _| row + 1);
            }
            if pressed(modifiers, Key::ArrowUp) {
                self.move_selection(extend, |row, _| row.saturating_sub(1));
            }
            if pressed(modifiers, Key::PageDown) {
                self.move_selection(extend, |row, _| row + 20);
            }
            if pressed(modifiers, Key::PageUp) {
                self.move_selection(extend, |row, _| row.saturating_sub(20));
            }
            if pressed(modifiers, Key::Home) {
                self.move_selection(extend, |_, _| 0);
            }
            if pressed(modifiers, Key::End) {
                self.move_selection(extend, |_, last| last);
            }
        }
    }

    fn close_find(&mut self) {
        self.find.open = false;
        if let Some(o) = &mut self.opened {
            o.found.clear();
        }
    }

    fn menu(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let has_capture = self.opened.is_some();
        let has_selection = self.opened.as_ref().is_some_and(|o| !o.selected.is_empty());
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if item(ui, true, "Open…", "Ctrl+O") {
                    self.pick_file(&ctx);
                }
                ui.menu_button("Open recent", |ui| {
                    let mut chosen = None;
                    for path in &self.settings.recent {
                        if ui.button(path.display().to_string()).clicked() {
                            chosen = Some(path.clone());
                        }
                    }
                    if self.settings.recent.is_empty() {
                        ui.weak("Nothing yet");
                    } else {
                        ui.separator();
                        if ui.button("Clear recent files").clicked() {
                            self.settings.recent.clear();
                        }
                    }
                    if let Some(path) = chosen {
                        self.open(path, &ctx);
                    }
                });
                if item(ui, has_capture, "Close capture", "") {
                    self.close();
                }
                ui.separator();
                if item(ui, has_capture, "Export sanitized HAR…", "") {
                    self.export = Some(Default::default());
                }
                ui.separator();
                if item(ui, true, "Exit", "") {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
            ui.menu_button("Edit", |ui| {
                if let Some(action) = copy_menu(ui, has_selection) {
                    self.apply(action, &ctx);
                }
                ui.separator();
                if item(ui, has_selection, "Remove from list", "Del") {
                    self.apply(Action::RemoveSelected, &ctx);
                }
                let can_undo = self.opened.as_ref().is_some_and(|o| !o.undo.is_empty());
                if item(ui, can_undo, "Undo remove", "Ctrl+Z") {
                    self.undo();
                }
                ui.separator();
                if item(ui, has_capture, "Find sessions…", "Ctrl+F") {
                    self.find.open = true;
                    ctx.memory_mut(|m| m.request_focus(egui::Id::unique("find text")));
                }
            });
            ui.menu_button("View", |ui| {
                let theme = &mut self.settings.theme;
                for (label, value) in [
                    ("System theme", egui::ThemePreference::System),
                    ("Light theme", egui::ThemePreference::Light),
                    ("Dark theme", egui::ThemePreference::Dark),
                ] {
                    if ui.radio_value(theme, value, label).clicked() {
                        ctx.set_theme(value);
                    }
                }
            });
            ui.menu_button("Help", |ui| {
                if item(ui, true, "About HarScope", "") {
                    self.show_about = true;
                }
            });
        });
    }

    fn about(&mut self, ctx: &egui::Context) {
        if !self.show_about {
            return;
        }
        let modal = egui::Modal::new(egui::Id::unique("about")).show(ctx, |ui| {
            ui.set_width(340.0);
            ui.heading("HarScope");
            ui.label(concat!("Version ", env!("CARGO_PKG_VERSION")));
            ui.add_space(6.0);
            ui.label("An offline viewer for HAR captures. Nothing you open leaves this computer.");
            ui.add_space(6.0);
            ui.hyperlink(env!("CARGO_PKG_REPOSITORY"))
                .on_hover_text("Opens in your browser");
            ui.label("MIT License, © 2026 Mingfa Ma");
            ui.add_space(6.0);
            ui.button("OK").clicked()
        });
        if modal.inner || modal.should_close() {
            self.show_about = false;
        }
    }

    fn find_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let label = ui.label("Find");
            let box_ = egui::TextEdit::singleline(&mut self.find.query.text)
                .id(egui::Id::unique("find text"))
                .desired_width(200.0);
            let edit = ui.add(box_).labelled_by(label.id);
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let options = tools::query_options(ui, "find scope", &mut self.find.query);
            if enter || options || ui.button("Find all").clicked() {
                self.run_find();
            }
            let found = self.opened.as_ref().is_some_and(|o| !o.found.is_empty());
            if ui
                .add_enabled(found, egui::Button::new("Previous"))
                .clicked()
            {
                self.step_find(false);
            }
            if ui.add_enabled(found, egui::Button::new("Next")).clicked() {
                self.step_find(true);
            }
            if ui.button("Close").clicked() {
                self.close_find();
            }
            if !self.find.error.is_empty() {
                ui.colored_label(ui.visuals().error_fg_color, &self.find.error);
            }
        });
    }

    fn bottom_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let box_ = egui::TextEdit::singleline(&mut self.command)
                .id(egui::Id::unique("quick exec"))
                .font(egui::TextStyle::Monospace)
                .hint_text("QuickExec (Alt+Q): ?text =404 >5k @host")
                .desired_width(320.0);
            let edit = ui.add(box_).on_hover_text(HELP);
            if edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                self.run_command();
            }
            if let Some((path, _)) = &self.loading {
                ui.spinner();
                ui.label(format!("Opening {}", file_name(path)));
            }
            if let Some(o) = &self.opened {
                let total = o.removed.iter().filter(|r| !**r).count();
                ui.label(format!(
                    "{} of {total} sessions, {} selected",
                    o.visible.len(),
                    o.selected.len()
                ));
                if self.filter.is_active() {
                    ui.colored_label(ui.visuals().warn_fg_color, "Filtered");
                }
                let warnings = o.capture.warnings.len();
                if warnings > 0 && ui.button(format!("{warnings} warning(s)")).clicked() {
                    self.show_warnings = true;
                }
                ui.separator();
                ui.label(file_name(&o.path))
                    .on_hover_text(o.path.display().to_string());
            }
            if !self.message.is_empty() {
                ui.separator();
                ui.label(&self.message);
            }
        });
    }

    fn right_side(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            for tab in [
                Tab::Statistics,
                Tab::Inspectors,
                Tab::Filters,
                Tab::Timeline,
            ] {
                let mut label = RichText::new(format!("{tab:?}"));
                if tab == Tab::Filters && self.filter.is_active() {
                    label = label.color(ui.visuals().warn_fg_color);
                }
                ui.selectable_value(&mut self.tab, tab, label);
            }
        });
        ui.separator();
        let Some(o) = &self.opened else {
            ui.weak("Open a capture to see its details here.");
            return;
        };
        match self.tab {
            Tab::Statistics => tools::statistics(ui, o),
            Tab::Inspectors => match o.current {
                Some(index) => self.inspector.show(ui, index, &o.capture.sessions[index]),
                None => {
                    ui.weak("Select a session in the list to inspect it.");
                }
            },
            Tab::Filters => {
                if tools::filters(ui, &mut self.filter, &self.filter_error, o.sessions()) {
                    self.filter_due = Some(ui.input(|i| i.time) + FILTER_DELAY);
                }
            }
            Tab::Timeline => {
                if let Some(index) = tools::timeline(ui, o) {
                    self.reveal = true;
                    let ctx = ui.ctx().clone();
                    self.apply(Action::Click(index, Modifiers::NONE), &ctx);
                }
            }
        }
    }

    fn left_side(&mut self, ui: &mut egui::Ui) {
        if self.opened.is_none() {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("Drop a .har file here, or press Ctrl+O\n\nNothing you open leaves this computer.")
                        .size(16.0),
                );
            });
            return;
        }
        if self.find.open {
            self.find_bar(ui);
            ui.separator();
        }
        let reveal = std::mem::take(&mut self.reveal);
        let mut actions = Vec::new();
        if let Some(o) = &self.opened {
            list::show(ui, o, self.sort, reveal, &mut actions);
        }
        let ctx = ui.ctx().clone();
        for action in actions {
            self.apply(action, &ctx);
        }
    }

    fn windows(&mut self, ctx: &egui::Context) {
        if let Some(error) = &self.error {
            let modal = egui::Modal::new(egui::Id::unique("error")).show(ctx, |ui| {
                ui.set_max_width(480.0);
                ui.heading("The capture could not be opened");
                ui.label(error);
                ui.button("OK").clicked()
            });
            if modal.inner || modal.should_close() {
                self.error = None;
            }
        }
        if let Some(o) = &self.opened {
            egui::Window::new("Problems in this capture")
                .open(&mut self.show_warnings)
                .default_width(480.0)
                .default_pos(ctx.content_rect().center() - egui::vec2(240.0, 100.0))
                .show(ctx, |ui| {
                    let warnings = &o.capture.warnings;
                    ui.label("Everything that could be read was loaded.");
                    egui::ScrollArea::vertical().max_height(300.0).show_rows(
                        ui,
                        ui.text_style_height(&egui::TextStyle::Body),
                        warnings.len(),
                        |ui, rows| {
                            for warning in &warnings[rows] {
                                ui.label(warning);
                            }
                        },
                    );
                });
            if let Some(export) = &mut self.export {
                match export.show(ctx, o) {
                    export::Outcome::Open => {}
                    export::Outcome::Cancelled => self.export = None,
                    export::Outcome::Saved(path) => {
                        self.message = format!("Saved {}", path.display());
                        self.export = None;
                    }
                }
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.finish_loading();
        let dropped = ctx.input(|i| {
            i.raw
                .dropped_files
                .first()
                .map(|file| file.path().to_owned())
        });
        if let Some(path) = dropped {
            self.open(path, &ctx);
        }
        self.handle_keys(&ctx);
        if let Some(due) = self.filter_due {
            let wait = due - ctx.input(|i| i.time);
            if wait <= 0.0 {
                self.refresh();
            } else {
                ctx.request_repaint_after_secs(wait as f32);
            }
        }

        egui::Panel::top("menu").show(ui, |ui| self.menu(ui));
        egui::Panel::bottom("quick exec bar").show(ui, |ui| self.bottom_bar(ui));
        let width = ui.available_width();
        egui::Panel::left("sessions")
            .resizable(true)
            .default_size(width * 0.55)
            .size_range(250.0..=(width - 250.0).max(250.0))
            .show(ui, |ui| self.left_side(ui));
        egui::CentralPanel::default().show(ui, |ui| self.right_side(ui));
        self.windows(&ctx);
        self.about(&ctx);
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, "settings", &self.settings);
    }
}

fn item(ui: &mut egui::Ui, enabled: bool, label: &str, shortcut: &str) -> bool {
    let mut button = egui::Button::new(label);
    if !shortcut.is_empty() {
        button = button.shortcut_text(shortcut);
    }
    ui.add_enabled(enabled, button).clicked()
}

fn copy_menu(ui: &mut egui::Ui, enabled: bool) -> Option<Action> {
    let mut action = None;
    if item(ui, enabled, "Copy URL", "") {
        action = Some(Action::CopyUrls);
    }
    for (label, shell, sanitized) in [
        ("Copy as cURL (bash)", Shell::Bash, false),
        ("Copy as cURL (cmd)", Shell::Cmd, false),
        ("Copy as cURL (bash, sanitized)", Shell::Bash, true),
        ("Copy as cURL (cmd, sanitized)", Shell::Cmd, true),
    ] {
        if item(ui, enabled, label, "") {
            action = Some(Action::CopyCurl { shell, sanitized });
        }
    }
    action
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

/// Text colors in the style of Fiddler, readable in both themes.
fn session_color(s: &Session, dark: bool) -> Color32 {
    use crate::core::capture::Kind;
    let (light, on_dark) = match (s.status, s.kind) {
        (0 | 400.., _) => ((200, 0, 0), (255, 110, 110)),
        (300..400, _) => ((120, 120, 120), (150, 150, 150)),
        (_, Kind::Document) => ((0, 0, 200), (120, 165, 255)),
        (_, Kind::Script) => ((0, 110, 0), (110, 205, 110)),
        (_, Kind::Style) => ((130, 0, 130), (215, 135, 225)),
        (_, Kind::Image) => ((105, 105, 105), (165, 165, 165)),
        _ => ((20, 20, 20), (225, 225, 225)),
    };
    let (r, g, b) = if dark { on_dark } else { light };
    Color32::from_rgb(r, g, b)
}

#[cfg(test)]
mod tests;
