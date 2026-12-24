# HarScope

[![CI](https://github.com/omnine/harscope/actions/workflows/ci.yml/badge.svg)](https://github.com/omnine/harscope/actions/workflows/ci.yml) [Download the latest release](https://github.com/omnine/harscope/releases/latest)

A fast desktop viewer for HAR captures, with the layout and workflow of Fiddler Classic. Written in Rust with [egui](https://github.com/emilk/egui).

**Nothing you open leaves your computer.** HarScope makes no network connections ([why](docs/adr/0002-no-network-connections.md)), never changes the file you opened, and saves only its window layout, theme and the paths of recent files.

## Features

- **Session list**: colored by type and result, sortable, multi-select. `Delete` removes sessions from the list only, and `Ctrl+Z` brings them back.
- **Inspectors**: the request above, the response below, as headers, query and form, cookies, text, JSON, hex, picture, timing or raw.
- **Find** (`Ctrl+F`, `F3`) marks matching sessions. **Filters** hide the others. Both search URLs, headers and bodies, including base64 bodies.
- **Timeline** and **Statistics** for the listed or selected sessions.
- **QuickExec** (`Alt+Q`), see below.
- **Copy as cURL** for bash and the Windows command prompt, as captured or sanitized.
- **Export sanitized HAR** with cookies, credentials and tokens redacted.

Files with damaged entries still open. HarScope lists what it had to skip.

### QuickExec

| Command | Selects sessions |
| --- | --- |
| `?text` | whose URL contains the text |
| `=404`, `=POST` | with this status or method |
| `>40000`, `<5k` | with a larger or smaller response body |
| `@host` | whose host contains the text |
| `cls` | (closes the capture) |

### Sanitizing is best effort

HarScope recognizes secrets by where they are (cookies, `Authorization`), what they are called (`password`, `access_token`) and what they look like (JWTs). It can miss secrets with unusual names and does not look inside pictures or other binary data. Check a file before you share it.

"Copy as cURL (cmd)" is meant for pasting into a command prompt, not for batch files.

## Build

Needs [Rust](https://rustup.rs) and, on Windows, the Visual Studio C++ build tools.

```
cargo test
cargo build --release
```

The result is a single portable file, `target/release/harscope.exe`. Only Windows is tested so far.

`cargo run --release --example measure -- capture.har` times loading, searching and sanitizing.

## Release

1. Raise `version` in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and commit both.
2. Push a tag with the same version: `git tag v0.2.0 && git push origin v0.2.0`.
3. GitHub Actions tests and builds it, and prepares a draft release. Check the draft on GitHub, then publish it.

## Credits

The feature set is inspired by Fiddler Classic and [0xpanadol/har-viewer](https://github.com/0xpanadol/har-viewer). HarScope shares no code with either and is not affiliated with them.
