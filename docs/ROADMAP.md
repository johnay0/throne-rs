# Roadmap to 1.0.0

Target: **throne-rs 1.0.0 = Throne 1.4.5**, proven by the checks in [PARITY.md](PARITY.md#how-parity-is-proven).
Versions before that are `0.x` and say what they cover, so nobody mistakes a partial port for a replacement.

Size reference (Throne 1.4.5): ~160k lines of C++/Qt to port (UI 44k, config generation 27k, engine 15k,
database 8k, sys 6k, API 5k, other 14k, headers/forms 43k). The Go core (~25k lines) is reused unchanged.

## Principles

- **Data compatibility first.** Every milestone keeps reading and writing Throne 1.4.5's `throne.db`.
- **Differential tests over hand-written expectations.** Build Throne 1.4.5 once in CI, run it with
  `-dump-configs` on a corpus, and diff throne-rs's output against it. Port a module, turn its diff green.
- **No silent gaps.** Anything not ported fails loudly ("not supported by throne-rs yet"), never half-works.
- **Engine/UI split, as in Throne.** Engine crates never depend on the UI toolkit (egui since 2026-11-30, Slint before); headless mode and the API reuse them.

## Milestones

| Version | Scope | Exit criteria |
|---|---|---|
| **0.1** scaffold *(this commit)* | Workspace; core IPC (all 40 RPCs typed); DB core tables; 7 link types; minimal sing-box config; main window; `--smoke` | Unit and fake-core tests green; a real 1.4.5 ThroneCore starts and stops a profile |
| **0.2** engine foundations | ✅ Differential harness (`throne-parity`, official 1.4.5 release as reference, CI ratchet); full supervisor (restart/backoff/GaveUp, stderr tail, panic report); full settings schema (222 keys, scopes, effects, legacy keys); all DB tables, markers, snapshots, stats DB; data-dir rules; single instance + data-dir lock; logging | 1.4.5 DB corpus round-trips with zero diffs |
| **0.3** import | ✅ Import harness (headless 1.4.5 + thronectl) and the document/line model; ✅ link import for socks, http, ss, trojan, vless, vmess, hysteria v1/v2, tuic, anytls, shadowtls, ssh, WireGuard; ✅ sing-box JSON import (12 types incl. WireGuard endpoints); ✅ Clash YAML import (11 types, merge keys); ✅ xrayvless from links, Clash and Xray JSON, and Xray JSON documents as custom Xray outbounds/full configs; ✅ subscription download and group refresh (metadata, HWID, reconcile, filters, kept sorts); ✅ group display order (sort methods, descending, pins, custom arrangement, re-sorts after refreshes, imports, tests and saves; the security sort ⬜); ✅ share-link export for every ported type; ✅ OpenVPN `.ovpn`, OpenConnect and AnyConnect XML files; next — all 25 bean types: JSON, link import/export, Clash; full subscription parser; group updater (headers, reconcile, filters); 🟡 import diagnostics (issue lists and the grouped report for every type: socks, http, shadowsocks, trojan, vmess, vless, anytls, tuic, shadowtls, Hysteria, WireGuard, SSH, Naive, Mieru, Snell, MASQUE, TrustTunnel, the DNS tunnels, OpenVPN, OpenConnect, Xray VLESS and custom profiles, from every document kind, Clash `ParseFromClash` reports included; next — translations) | Link/subscription corpus matches 1.4.5 output |
| **0.4** config generation | ✅ Base config (all settings-driven sections, Tun, routing-profile selection and DNS); ✅ routing rules and their DNS/Tun/rule-set effects; ✅ chains and front/landing proxies; ✅ test configs; ✅ typed Build() for 12 sing-box types with every global preset; ✅ WireGuard/AmneziaWG endpoints and the WARP exit; ✅ Xray hops and the sing-box ↔ Xray bridges; ✅ auto-selector pools, tiers and chains around a selector; ✅ DNS tunnels (dnstt, masterdns) and their resolvers; ✅ OpenVPN/OpenConnect endpoints with tunnel DNS and the advertised-routes gate, and as routing-profile endpoints; ✅ resolver IP lists (DNSTT, MasterDNS, XDNS) and XDNS resolver lines; ✅ rule-sets given as .srs URLs; ✅ OTP-bound VPN profiles; ✅ extra core and direct profiles, raw JSON routes, ECH DNS, scan and hop-probe test configs; next: macOS Tun | `-dump-configs` corpus diff is empty |
| **0.5** runtime | ✅ Core supervisor and start/stop lifecycle; system proxy; Tun (Linux setuid grant); auto selector; VPN sign-in + OTP; latency, exit IP/country, speed, service and chain hop-by-hop tests; traffic stats (`throne_stats.db`, rollups, maintenance); connections; WARP finder and scanner; rule tester; assets; dashboard; requests routed through the running profile; kill switch (Linux tested live); next — Windows elevation | Manual runtime script passes on Linux, Windows, macOS |
| **0.6** UI I | ✅ Main window in the 1.4.5 layout (toolbar menus, group tabs, profile table with service icons and column visibility, Tun/System Proxy switches, Logs, Connections, Traffic Graph, Runtime Stats, status labels with LAN address and exit location), Linux tray, group dialogs, chain editor with Select mode, data view, command palette; next — table multi-select/drag-and-drop/header menus, Windows/macOS tray, per-type profile editors | UI checklist sections 1–3 |
| **0.7** UI II | ✅ Settings dialogs (Basic with Appearance, Routing, Tun, Presets, Integration with hotkeys/shortcuts/Throne API/Core APIs), OTP manager, Traffic Statistics with its chart, Auto Selector Stats, IP lists, WARP finder, JSON editor, QR share/scan, backup and WebDAV; ✅ schema-aware JSON editor and Custom Inbound; next — the visual rule editor | UI checklist complete |
| **0.8** integration | ✅ Throne API server (wire protocol v1, verified with the released thronectl) and headless mode (`--headless`, the `THRONE_API_*` overlay, the instance socket with `--health`/`--print-connection`, data-dir resolution, sd_notify), single instance with URL hand-over, global hotkeys, updater, autorun; next — `--check` preflight, Windows service manager, ThroneForAndroid interop | thronectl and Android app pass against throne-rs |
| **0.9** release candidate | ✅ Themes and fonts; release workflow (zips, deb, rpm, installer, systemd units), AUR/Homebrew/Docker files; translations deferred past 1.0.0; next — migration testing from 1.4.5 installs, Windows/macOS runtime checks | Every PARITY.md row ✅ |
| **1.0.0** | Same feature set as Throne 1.4.5 | RC soak with no parity bugs open |

## Hard parts, called out early

1. **Config generation** is dense and has no golden tests in Throne; the differential harness is the
   first thing to build in 0.2 so 0.3/0.4 have a target.
2. **Slint gaps**: tray popups, native menus, a data-heavy table with filtering header and pinning, the
   traffic chart. Prototype each in 0.2 so a blocker shows up before 0.6, not during it.
3. **Elevation** differs per OS and the Windows path (task-scheduler stub that hands over its pipe and job
   object) is intricate; it reuses the Go core's `--attach` flow unchanged.
4. **Throne API crypto** (custom handshake + ChaCha20-Poly1305) must interoperate with existing clients;
   test against thronectl from the start of 0.8.
5. **Translations**: deferred past 1.0.0, zh_CN and ru_RU as well as Persian (fa_IR, RTL). The UI keeps its
   texts marked (`i18n::tr`), so 1.4.5's `.ts` catalogs can be converted later.
