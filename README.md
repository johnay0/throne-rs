# throne-rs

A rewrite of [Throne](https://github.com/throneproj/Throne)'s app in Rust, with an [egui](https://github.com/emilk/egui) UI.
Throne's Go core (`ThroneCore`, which runs sing-box and xray) is kept as a sidecar and used unchanged.

**Status: 0.1 scaffold.** Not a replacement for Throne yet. The goal is that **throne-rs 1.0.0 has the same
feature set as Throne 1.4.5**. [docs/PARITY.md](docs/PARITY.md) tracks every feature, and
[docs/ROADMAP.md](docs/ROADMAP.md) lists the milestones and how parity is proven.

## What works today

- Talks to an unmodified Throne 1.4.5 `ThroneCore` over its native IPC: the app is the server, peer-PID checked;
  custom framing; all 40 RPCs typed; declared proto2 defaults always sent, as Throne's C++ client does.
- Opens and writes Throne's `config/throne.db` (same schema and migrations for groups, profiles, settings).
- Imports socks, http(s), ss, trojan, vless, vmess and hysteria2 links and base64/plain subscription bodies
  into the same `outbound_json` Throne stores.
- Generates a sing-box config for one profile behind a mixed inbound (default `127.0.0.1:2080`).
- Main window: groups, profiles table, import box, start/stop, core logs.

Verified end to end on Linux: link → config → real ThroneCore → sing-box → upstream proxy, with traffic from
curl through the mixed inbound (`Throne --smoke LINK`).

## Layout

| Crate | Role | Ports from Throne |
|---|---|---|
| `throne-proto` | Types generated from `proto/libcore.proto` (verbatim copy of `core/gen/libcore.proto`) | — |
| `throne-ipc` | Listener, frame codec, multiplexed client, core spawner | `src/api/RPC.cpp`, `src/engine/supervisor`, `src/sys/Process.cpp` |
| `throne-model` | Profile/group model, share-link and subscription import | `src/configs/outbounds`, `src/configs/common`, `src/configs/sub` |
| `throne-db` | SQLite persistence, schema-compatible | `src/database` |
| `throne-config` | sing-box config generation | `src/configs/generate*.cpp` |
| `throne-app` | The `Throne` binary: egui UI and controller | `src/ui`, `src/engine` |

Engine crates never depend on the UI toolkit, matching Throne's own engine/UI boundary, so headless mode and the
remote API can reuse them later.

## Build

Requirements: Rust 1.90+, `protoc`. On Linux also `pkg-config`, `libfontconfig1-dev`, `libxkbcommon-dev`,
and at runtime `libxkbcommon-x11-0`.

```sh
cargo build --release
cargo test
```

The binary is `target/release/Throne`. Release builds of ThroneCore only accept a parent executable named
`Throne` (`Throne.exe` on Windows) **in the same directory**, so put both in one folder:

```sh
cp target/release/Throne /path/to/throne/       # next to ThroneCore from a Throne 1.4.5 release
/path/to/throne/Throne                          # data goes to /path/to/throne/config, as in Throne
```

Release archives and packages with Throne 1.4.5's layout: `packaging/build-linux.sh` and
[docs/RELEASING.md](docs/RELEASING.md).

Flags: `--data-dir DIR` (or `THRONE_DATA_DIR`), `--core PATH`, `--debug`, `--smoke LINK`, `--version`.

## License

GPL-3.0-or-later, same as Throne.
