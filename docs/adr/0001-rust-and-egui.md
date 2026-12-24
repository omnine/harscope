# Rust with egui for the desktop UI

HarScope is a native desktop app whose layout and workflow follow Fiddler Classic. We build it in Rust with egui because it gives a single portable executable, permissive licensing, and direct control over dense tables and custom-drawn timelines.

## Considered Options

- **C++ with Qt Widgets**: closest to native Windows controls, but adds LGPL/commercial licensing obligations and heavier deployment.
- **Tauri**: popular, but the UI would be a web page rather than a native GUI.

## Consequences

Controls do not look exactly like native Windows controls.
