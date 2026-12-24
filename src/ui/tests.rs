use super::*;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use serde_json::json;

fn sample() -> Capture {
    let entry = |n: usize, method: &str, url: &str, status: u16, mime: &str, text: &str| {
        json!({
            "startedDateTime": format!("2026-01-05T10:00:00.{:03}Z", n * 120),
            "time": 80 + n * 40,
            "request": {"method": method, "url": url, "httpVersion": "HTTP/2",
                "headers": [{"name": "Accept", "value": "*/*"}, {"name": "Cookie", "value": "sid=HUNTER2"}],
                "cookies": [{"name": "sid", "value": "HUNTER2"}], "queryString": []},
            "response": {"status": status, "statusText": "", "httpVersion": "HTTP/2",
                "headers": [{"name": "Content-Type", "value": mime}],
                "content": {"size": text.len(), "mimeType": mime, "text": text}},
            "timings": {"blocked": 5, "dns": 10, "connect": 30, "ssl": 15, "send": 1,
                "wait": 20 + n * 30, "receive": 14 + n * 10}
        })
    };
    let har = json!({"log": {"entries": [
        entry(0, "GET", "https://shop.test/", 200, "text/html", "<h1>Shop</h1>"),
        entry(1, "GET", "https://cdn.shop.test/app.js", 200, "text/javascript", "let a = 1;"),
        entry(2, "GET", "https://cdn.shop.test/site.css", 200, "text/css", "h1 { color: red }"),
        entry(3, "POST", "https://api.shop.test/login?from=home", 500, "application/json", "{\"error\":\"database is down\"}"),
        entry(4, "GET", "https://cdn.shop.test/logo.png", 304, "image/png", ""),
        "broken"
    ]}});
    Capture::parse(har.to_string().as_bytes()).unwrap()
}

fn harness() -> Harness<'static, App> {
    let mut harness = Harness::builder()
        .with_size([1280.0, 800.0])
        .build_eframe(|cc| {
            let mut app = App::new(cc, None);
            app.opened = Some(Opened::new(PathBuf::from("C:/captures/shop.har"), sample()));
            app
        });
    harness.run();
    harness
}

fn listed(h: &Harness<App>) -> Vec<usize> {
    h.state().opened.as_ref().unwrap().visible.clone()
}

fn selected(h: &Harness<App>) -> Vec<usize> {
    h.state()
        .opened
        .as_ref()
        .unwrap()
        .selected
        .iter()
        .copied()
        .collect()
}

/// Set HARSCOPE_SHOTS to a folder to look at the result.
fn shot(h: &mut Harness<App>, name: &str) {
    if let Some(folder) = std::env::var_os("HARSCOPE_SHOTS") {
        let image = h.render().expect("rendering needs a graphics adapter");
        image
            .save(Path::new(&folder).join(format!("{name}.png")))
            .unwrap();
    }
}

#[test]
fn selects_with_mouse_and_keyboard() {
    let mut h = harness();
    h.get_by_label("/app.js").click();
    h.run();
    assert_eq!(selected(&h), [1]);
    h.key_press(Key::ArrowDown);
    h.run();
    assert_eq!(selected(&h), [2]);
    h.key_press_modifiers(Modifiers::SHIFT, Key::End);
    h.run();
    assert_eq!(selected(&h), [2, 3, 4]);
    h.get_by_label("/app.js")
        .click_modifiers(Modifiers::COMMAND);
    h.run();
    assert_eq!(selected(&h), [1, 2, 3, 4]);
}

#[test]
fn removes_and_restores() {
    let mut h = harness();
    h.get_by_label("/app.js").click();
    h.run();
    h.key_press(Key::Delete);
    h.run();
    assert_eq!(listed(&h), [0, 2, 3, 4]);
    // The next session is selected.
    assert_eq!(selected(&h), [2]);
    h.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    h.run();
    assert_eq!(listed(&h), [0, 1, 2, 3, 4]);
}

#[test]
fn sorts_by_a_column_both_ways() {
    let mut h = harness();
    let ctx = h.ctx.clone();
    h.state_mut().apply(Action::SortBy(Column::Result), &ctx);
    assert_eq!(listed(&h), [0, 1, 2, 4, 3]);
    h.state_mut().apply(Action::SortBy(Column::Result), &ctx);
    assert_eq!(listed(&h)[0], 3);
    h.get_by_label("Host").click();
    h.run();
    assert_eq!(listed(&h)[0], 3);
}

#[test]
fn quick_exec_selects() {
    let mut h = harness();
    h.key_press_modifiers(Modifiers::ALT, Key::Q);
    h.run();
    let box_ = h.get_by(|n| n.is_focused());
    box_.type_text("@cdn");
    h.run();
    h.key_press(Key::Enter);
    h.run();
    assert_eq!(selected(&h), [1, 2, 4]);
    h.state_mut().command = "cls".into();
    h.state_mut().run_command();
    assert!(h.state().opened.is_none());
    h.run();
}

#[test]
fn find_marks_but_does_not_hide() {
    let mut h = harness();
    h.state_mut().find.open = true;
    h.state_mut().find.query = TextQuery {
        text: "cdn".into(),
        ..Default::default()
    };
    h.state_mut().run_find();
    h.run();
    assert_eq!(listed(&h).len(), 5);
    assert_eq!(selected(&h), [1]);
    h.key_press(Key::F3);
    h.run();
    h.key_press(Key::F3);
    h.run();
    assert_eq!(selected(&h), [4]);
    h.key_press(Key::F3);
    h.run();
    assert_eq!(selected(&h), [1]);
    shot(&mut h, "find");
}

#[test]
fn filter_hides_and_an_invalid_one_keeps_the_list() {
    let mut h = harness();
    h.state_mut().filter.host = "cdn".into();
    h.state_mut().refresh();
    assert_eq!(listed(&h), [1, 2, 4]);
    h.state_mut().filter.min_size = "big".into();
    h.state_mut().refresh();
    assert_eq!(listed(&h), [1, 2, 4]);
    assert!(!h.state().filter_error.is_empty());
}

#[test]
fn copies_curl_with_and_without_secrets() {
    let mut h = harness();
    let ctx = h.ctx.clone();
    h.state_mut().opened.as_mut().unwrap().select_only(3);
    for sanitized in [false, true] {
        h.state_mut().apply(
            Action::CopyCurl {
                shell: Shell::Bash,
                sanitized,
            },
            &ctx,
        );
        h.step();
        let copied = h
            .output()
            .platform_output
            .commands
            .iter()
            .find_map(|c| match c {
                egui::OutputCommand::CopyText(text) => Some(text.clone()),
                _ => None,
            });
        let copied = copied.expect("something was copied");
        assert!(copied.starts_with("curl 'https://api.shop.test/login?from=home'"));
        assert_eq!(copied.contains("HUNTER2"), !sanitized);
    }
}

#[test]
fn every_tab_draws() {
    let mut h = harness();
    h.state_mut().opened.as_mut().unwrap().select_only(3);
    for tab in [
        Tab::Statistics,
        Tab::Inspectors,
        Tab::Filters,
        Tab::Timeline,
    ] {
        h.state_mut().tab = tab;
        h.run();
        shot(&mut h, &format!("{tab:?}").to_lowercase());
    }
    h.state_mut().tab = Tab::Inspectors;
    h.run();
    for name in [
        "Query", "Timing", "Cookies", "Text", "JSON", "Hex", "Raw", "Image",
    ] {
        let tabs: Vec<_> = h.get_all_by_label(name).collect();
        tabs.iter().for_each(|tab| tab.click());
        drop(tabs);
        h.run();
    }
    h.get_all_by_label("JSON").last().unwrap().click();
    h.run();
    assert!(h.query_by_label_contains("database is down").is_some());
}

#[test]
fn an_empty_window_and_both_themes_draw() {
    let mut h = harness();
    h.ctx.set_theme(egui::Theme::Light);
    h.state_mut().opened.as_mut().unwrap().select_only(1);
    h.run();
    shot(&mut h, "light");
    h.ctx.set_theme(egui::Theme::Dark);
    h.state_mut().show_warnings = true;
    h.run();
    shot(&mut h, "dark");
    h.state_mut().close();
    h.run();
    shot(&mut h, "empty");
}

#[test]
fn export_never_overwrites_the_original() {
    let folder = std::env::temp_dir().join(format!("harscope-test-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let original = folder.join("a.har");
    std::fs::write(&original, "original").unwrap();
    let detour = folder.join(".").join("a.har");
    assert!(export::write_copy(&original, &detour, b"new").is_err());
    assert_eq!(std::fs::read_to_string(&original).unwrap(), "original");
    let copy = folder.join("b.har");
    assert!(export::write_copy(&original, &copy, b"new").is_ok());
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), "new");
    std::fs::remove_file(original).unwrap();
    std::fs::remove_file(copy).unwrap();
    std::fs::remove_dir(folder).unwrap();
}

#[test]
fn a_file_that_cannot_be_opened_keeps_the_current_capture() {
    let mut h = harness();
    let ctx = h.ctx.clone();
    h.state_mut()
        .open(PathBuf::from("does-not-exist.har"), &ctx);
    for _ in 0..200 {
        h.step();
        if h.state().error.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(h.state().error.is_some());
    assert_eq!(listed(&h).len(), 5);
    assert!(h.state().settings.recent.is_empty());
}

#[test]
fn the_export_dialog_reports_what_it_redacted() {
    let mut h = harness();
    h.state_mut().export = Some(Default::default());
    for _ in 0..200 {
        h.step();
        if h.query_by_label("Cookies redacted").is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    h.run();
    // One in the header and one in the list of cookies, for each of 5 sessions.
    let export = h.state().export.as_ref().unwrap();
    assert_eq!(export.prepared.as_ref().unwrap().1.cookies, 10);
    shot(&mut h, "export");
    h.get_by_label("Cancel").click();
    h.run();
    assert!(h.state().export.is_none());
}

#[test]
fn removed_sessions_leave_the_list_while_the_filter_is_invalid() {
    let mut h = harness();
    let ctx = h.ctx.clone();
    h.state_mut().filter.host = "cdn".into();
    h.state_mut().refresh();
    h.state_mut().filter.query = TextQuery {
        text: "(".into(),
        regex: true,
        ..Default::default()
    };
    h.state_mut().refresh();
    h.state_mut().opened.as_mut().unwrap().select_only(1);
    h.state_mut().apply(Action::RemoveSelected, &ctx);
    assert_eq!(listed(&h), [2, 4]);
    assert!(!h.state().filter_error.is_empty());
    h.state_mut().undo();
    assert_eq!(listed(&h), [1, 2, 4]);
}

#[test]
fn about_shows_the_version() {
    let mut h = harness();
    h.get_by_label("Help").click();
    h.run();
    h.get_by_label("About HarScope").click();
    h.run();
    let version = format!("Version {}", env!("CARGO_PKG_VERSION"));
    assert!(h.query_by_label(&version).is_some());
    shot(&mut h, "about");
    h.key_press(Key::Escape);
    h.run();
    assert!(h.query_by_label(&version).is_none());
}
