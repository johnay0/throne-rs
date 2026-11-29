# Parity with Throne 1.4.5

throne-rs 1.0.0 ships when every row below is ✅. "Throne" means the C++/Qt app at tag `1.4.5`
(<https://github.com/throneproj/Throne/tree/1.4.5>). Paths in the *Source* column are in that repo.

Legend: ✅ done · 🟡 partial · ⬜ not started · ➖ kept as is (Go core, not rewritten)

## How parity is proven

"Same as 1.4.5" is checked, not eyeballed:

1. **Same data.** throne-rs opens a `throne.db` written by Throne 1.4.5 and writes one Throne can open.
   A corpus of real-world databases (anonymised) is round-tripped in CI.
2. **Same config.** For every profile/route/settings combination in the corpus, throne-rs generates the
   same sing-box and xray JSON as `Throne -dump-configs` (compared as JSON values, not text).
3. **Same import.** A link/subscription corpus (one file per scheme and format) imports to the same
   `outbound_json` as Throne's `ParseFromLink`/`SubscriptionParser`, including diagnostics (`warned` and the grouped
   `issues` of the import report).
4. **Same wire.** The core IPC and the Throne API are byte-compatible: the unmodified 1.4.5 `ThroneCore`,
   `thronectl` and ThroneForAndroid work against throne-rs.
5. **Same UI surface.** Every window, menu action and setting listed in §5 exists and behaves the same,
   checked by a manual test script per release plus screenshot tests.

Status of the proofs: **2 (same config), 3 (same import and share-link export, for share-link lists, sing-box JSON, Xray JSON, Clash YAML and subscription refreshes) and the Throne API's answers (`throne-parity api`: identical response bodies to the same requests) are automated** by `throne-parity` against the official 1.4.5
release in CI, with ratchet baselines ([parity/README.md](../parity/README.md)). 1, 4 and 5 are not yet.

## 1. Core IPC and process (`src/api/RPC.cpp`, `src/engine/supervisor`, `src/sys/Process.cpp`)

| Item | Source | Status |
|---|---|---|
| ThroneCore itself (sing-box, xray, probes, scans, guard) | `core/` | ➖ |
| Listen on `throneIPC-<uuid>` (Unix socket / named pipe), user-only access | `CoreSupervisor::listen` | ✅ |
| Frame codec `[id][len][method][len][proto]` / `[id][status][len][data]` | `core/internal/rpc/dispatch.go` | ✅ |
| Multiplexed client, 30 s timeout, all 40 RPC methods typed | `include/api/RPC.h` | ✅ |
| Declared `[default]` fields always on the wire (simple-protobuf behaviour the core depends on) | `3rdparty/simple-protobuf` | ✅ |
| Peer-PID check of the connecting core | `CoreSupervisor::verifyCorePid` | ✅ (Unix), 🟡 (Windows: written, untested) |
| Spawn env: `THRONE_CORE_SOCKET`, `GOTRACEBACK`, `XRAY_LOCATION_ASSET`, `THRONE_CORE_DEBUG`, `THRONE_GUARD` | `src/sys/Process.cpp` | ✅ |
| Spawn env: `THRONE_ELEVATION_TASK` (Windows grant) | `src/sys/windows/CoreElevation.cpp` | ⬜ |
| Process group isolation, kill on exit | `src/sys/Process.cpp` | ✅ |
| Binary named `Throne` beside `ThroneCore` (release parent check) | `core/internal/parentcheck` | ✅ |
| Supervisor states, restart with backoff, GaveUp, connect timeout, resume of the running profile, "exits too frequently" | `CoreSupervisor.cpp` | ✅ (`throne-engine`; kill-switch identity and Windows elevation not yet) |
| stderr tail, panic (exit 2) report, `IsPrivileged` probe after connect | `CoreSupervisor.cpp` | ✅ (fatal-line cause as `lastCoreError`) |
| Guard process `--guard` (kill switch) handshake | `src/sys/KillSwitch.cpp` | ⬜ |

## 2. Persistence (`src/database`, `include/database`)

| Item | Source | Status |
|---|---|---|
| Open with Throne's pragmas (FK, WAL, synchronous, busy timeout) | `include/database/Database.h` | ✅ |
| `entity_ids`, `settings`, `groups`, `groups_order`, `profiles` DDL + ALTER migrations | `*Repo.cpp` | ✅ |
| Default group on first run | `src/global/Configs.cpp` | ✅ |
| Profiles: add/save/delete, order via `profiles_json` | `ProfilesRepo.cpp` | ✅ |
| Profiles: `latency_at`, `endpoint_json`, `service_checks` read/write | `ProfilesRepo.cpp` | 🟡 `endpoint_json` ✅ (`throne_model::endpoint::EndpointSource`, groups' `endpoint_json` too, kept by clones); the others ⬜ |
| Groups: all columns (sub options/metadata, pinned, custom order, sort, columns) | `GroupsRepo.cpp` | 🟡 (id/name/url/archive/order, route and front/landing ids, pins, custom order, the kept sort with `sort_descending`, `test_sort_by`, `traffic_sort_by`, `type_sort_by`; column widths/visibility ⬜) |
| Group display order (`throne_model::group_order`, `throne_db` order calls): pins first, the kept sort or the custom arrangement; `SetSort`, `Resort`, `Reposition` (the insertion fast path and its full-sort fallback), the import-order baseline, `RestoreOriginalOrder`, pin/unpin, `MoveProfile`, `NormalizePins` and the load-time repair (duplicates, stray pins) written back; sort keys for Type (`DisplayType`), Address, Name, test results (latency with 1.4.5's sentinels, download/upload speed, exit IP as UTF-16 text), Traffic (total/down/up), descending, missing rows last; ById and unknown methods as 1.4.5 reads them | `Group.cpp`, `GroupsRepo.cpp`, `GroupSort.h` | ✅ (proven by `throne-parity sub` `sort-*` and `throne-parity api` `order-*`; sorting by security (Type column with `show_config_security` and `type_sort_by` security) by `EffectiveSecurity`'s level, then transport+label (`throne_model::security`, proven by `throne-parity api` `order-security*` and `throne-parity sub` `sort-security`); Remove insecure and the Type column with `show_config_security` use `EffectiveSecurity`; the Address sort uses `DisplayEffectiveAddress`, endpoint sources included, as the API's `address` does, proven by `throne-parity api` `endpoint-sources`) |
| Re-sorts where 1.4.5 runs them: after a subscription refresh, an import into a sorted group, a latency/exit-IP/speed test run (and traffic after a speed test), auto-selector health results, traffic saves, and a profile config save (`PUT /v1/profiles/{id}/config`) | `GroupUpdater.cpp`, `TestRunner.cpp`, `TrafficLooper.cpp`, `AutoSelectorMonitor.cpp`, `ProfileService.cpp` | ✅ (synchronously, where 1.4.5 queues them on a worker thread) |
| `sub_country_verdicts` | `GroupsRepo.cpp` | ⬜ |
| `route_profiles`, `route_rules` DDL + ALTER migrations; default "Default" profile on first run | `RoutesRepo.cpp`, `Configs::initDB` | ✅ |
| Routing profile rows (name, default outbound, raw, endpoints and their opened-up inner hops, custom DNS) | `RoutesRepo.cpp` | ✅ |
| Route rules: load and save every column (`ruleFromRow` order, NULL as empty, endpoint rules never disabled) | `RoutesRepo.cpp`, `RouteRule.cpp` | ✅ |
| `otp_profiles` | `OtpProfilesRepo.cpp` | ⬜ (OTP-bound VPN builds stay a gap: they need these codes and the live VPN sign-in poller) |
| `markers` + data migrations | `DatabaseManager::applyMigrations` | ✅ (Tun IPv6 private ranges, 5 MB speed-test URL, the default IP lists and their seed migrations, the retired scan kinds and retired WARP scans) |
| `ip_lists`, `ip_list_entries` DDL + migrations, the four default lists seeded once (WARP WireGuard/MASQUE, Iran and Russia resolvers, the 1.4.5 seeds in `crates/throne-db/data`) with the MASQUE-range and 2026-11 seed migrations, leftover generations purged, lists read for resolver sources (best first for scan results, hidden snapshots, 65536 cap), every repository call (add, headers with counts, entries best first, best entry, upsert, remove, replace, clear, detach, delete, orphans, order, copy as user list, `DefaultIpLists::Ensure`) | `IpListsRepo.cpp`, `DefaultIpLists.cpp`, `Configs::initDB` | ✅ (one transaction per write where 1.4.5 writes 20000-row chunks under per-list claims) |
| `ip_scans` DDL, CRUD, progress/status writes, order, `NormalizeInterrupted` (called by the scan manager at startup, since throne-rs opens the database per worker), `EnsureScanResultList`, `ReplacePending` | `IpScansRepo.cpp`, `ScanWorker.cpp` | ✅ |
| `throne_stats.db` (minute/hour traffic per config and app) | `TrafficStatsRepo.cpp` | ⬜ |
| Settings schema: ~222 keys with scope, effects, ranges, legacy key migration | `SettingsSchema.cpp`, `SettingsRepo.cpp` | 🟡 (the ~65 keys config generation reads, with 1.4.5's text encoding, renamed keys and legacy rows) |
| Snapshot/backup, corrupt-file quarantine, deferred maintenance | `Database.cpp` | ⬜ |
| Data dir: portable `<app>/config`, `-appdata`, unwritable fallback, headless chain | `src/engine/app/Bootstrap.cpp` | 🟡 (portable, `--data-dir`, `THRONE_DATA_DIR`) |

## 3. Profiles, links and subscriptions (`src/configs/outbounds`, `src/configs/common`, `src/configs/sub`)

Each type needs: JSON load/save, share-link import **and export**, Clash import, editor, build.

| Type | Link import | sing-box JSON import | Link export | Clash | Build | Editor |
|---|---|---|---|---|---|---|
| socks (`socks5://`, `socks4://`, `socks4a://`, `socks://`) | ✅ | ✅ | ✅ | ✅ | ✅ | ⬜ |
| http/https | ✅ | ✅ | ✅ | ✅ | ✅ | ⬜ |
| shadowsocks (SIP002, legacy, plugins, UoT) | ✅ | ✅ | ✅ | ✅ | ✅ | ⬜ |
| trojan | ✅ | ✅ | ✅ | ✅ | ✅ | ⬜ |
| vmess (v2rayN JSON) | ✅ | ✅ | ✅ | ✅ | ✅ | ⬜ |
| vless (sing-box; sing-box flavour; Xray-flavoured profiles are xrayvless) | ✅ | ✅ | ✅ | ✅ | ✅ | ⬜ |
| xrayvless (raw, xhttp, ws, httpupgrade, grpc, kcp/XDNS, xdrive; REALITY, Vision, VLESS encryption, mux) | ✅ (and Xray JSON) | — | ✅ (XDRIVE: `throne://add/` JSON link) | ✅ | ✅ | ⬜ |
| hysteria / hysteria2 (+ realm) | 🟡 (v1 and v2 without gecko) | 🟡 (v1, v2 without realm or gecko) | ✅ | 🟡 (v1, v2 without gecko) | ✅ | ⬜ |
| tuic, anytls, shadowtls | ✅ | ✅ | ✅ | ✅ (tuic, anytls) | ✅ | ⬜ |
| naive (`naive+https://`, `naive+quic://`) | ✅ | ✅ | ✅ | — | ✅ | ⬜ |
| snell (v4, v6) | ✅ | ✅ | ✅ | ✅ | ✅ | ⬜ |
| mieru (simple `mieru://`/`mierus://` links) | ✅ | ✅ | ✅ | — | ✅ | ⬜ |
| trusttunnel (`tt://` links and TLV deep links) | ✅ | ✅ | ✅ | — | ✅ | ⬜ |
| wireguard / AmneziaWG (+ `.conf`) | ✅ (links and `.conf` files) | ✅ | ✅ | ✅ (incl. GFW-knocker noise) | ✅ (endpoint) | ⬜ |
| masque (endpoint; also the WARP exit over MASQUE) | — | ✅ | — | ✅ | ✅ | ⬜ |
| tailscale (editor-only in 1.4.5; endpoint, Tailscale DNS) | — | — | ✅ | — | ✅ | ⬜ |
| openvpn (`.ovpn`), openconnect (command lines, option files, AnyConnect XML) | ✅ (files; 1.4.5 has no share link) | — (1.4.5 refuses both sing-box types) | — | — | ✅ (endpoints, also as routing-profile endpoints; tunnel DNS and the advertised-routes gate; OTP-bound profiles ⬜ (gap: the OTP database, codes for test boxes and the live sign-in poller that answers `query_credentials`), sign-in challenges are runtime) | ⬜ |
| ssh | ✅ | 🟡 (typed host keys) | ✅ | 🟡 (typed host keys) | ✅ | ⬜ |
| dnstt (`dnst://` readable and JSON forms, VayDNS knobs, SSH keys as PEM, SlipNet `slipnet://` v16+), masterdns (`dnst://`, yptun `v1?`, WhiteDNS/Hidden-Node profiles, lucx-ui TOML) | ✅ | ✅ | ✅ | — | ✅ | ⬜ |
| custom (raw sing-box outbound or full config; Xray outbound or full config) | — | 🟡 (single outbound → custom; Xray outbounds and full configs → custom Xray) | — | — | ✅ (run and test configs) | ⬜ |
| chain | — | — | — | — | ✅ | ⬜ |
| direct, extracore | — | — | — | — | ⬜ | ⬜ |
| autoselector (settings, normalization, pool/history, normalized export in the API) | — | — | — | — | ✅ | ⬜ |

| Common block | Source | Status |
|---|---|---|
| TLS link params: security, sni/peer, insecure, alpn, fp (uTLS), Reality pbk/sid | `TLS.cpp` | ✅ |
| TLS build: versions, ciphers, curves, certs/pins (PEM lines), client certs, ECH, fragment (built-in and dialer-level custom), record fragment, spoof with the global preset, tricks, uTLS default fingerprint and `unsafe`, Reality (forced random uTLS, short-ID check), `skip_cert` | `TLS.cpp`, `Outbound.cpp` | ✅ |
| TLS link params beyond the common ones (versions, suites, curves, certificates, pins, fragment, spoof, tricks, ECH) | `TLS.cpp` | 🟡 (for tuic, anytls, shadowtls, hysteria) |
| Transports: ws (+early data), grpc, http/h2, httpupgrade, quic, raw http header | `transport.cpp` | ✅ |
| Transport build: headers, WebSocket Host, `?ed=` paths, http host lists, per-type key filtering, `websocket` alias, uTLS dropped on QUIC | `transport.cpp` | ✅ |
| Multiplex (tri-state with the global preset, custom settings, brutal), dial fields, QUIC fields with the HTTP/2 & QUIC preset | `common/*.cpp` | ✅ |
| DnsTunnel, ResolverSource (dnst:// codec, resolver lines, ranges, URL resolvers with the uTLS preset, build) | `common/*.cpp` | ✅ (resolver IP lists and the xdns flavor included) |
| xray stream settings: link, Xray JSON and Clash parse (case-folded keys, sing-box-fork spellings, Python-repr `extra`, download legs, finalmask upgrades, legacy mKCP masks), export, `Validate`, `StripForeignState`, build (download-leg binding, dialerProxy, system CA, XDNS resolver lines and lists replacing the xdns masks' resolvers); xray mux tri-state with the preset | `xrayStreamSetting.cpp`, `xrayMultiplex.cpp` | ✅ |
| Parse diagnostics (errors/warnings per field, translated) | `ParseDiagnostics.cpp`, `ImportReport.cpp`, per-type `Validate` | 🟡 (`Validation::Issue` lists, the `ParseDiag` scope and the grouped import report, compared by `throne-parity import`/`api`, for socks, http, shadowsocks, trojan, vmess, vless, anytls, tuic, shadowtls, chains, Hysteria v1/v2 (gecko included), WireGuard/AmneziaWG (links, `.conf` files, JSON), SSH, Naive, Mieru, Snell (Validate sees the other version's options before `ExportToJson` drops them), MASQUE, TrustTunnel, dnstt/VayDNS/SlipNet, MasterDNS, OpenVPN and OpenConnect (importer notes, `StripForeignState`, `Validate`), Xray VLESS (link and Xray JSON parse reports, the stream's `Validate` with its TLS/REALITY warnings, cipher suites, ECH, finalmask/xdns, mKCP, XDRIVE and XHTTP checks, download-leg and xdns issue paths, key-log strips, the unmodelled-key notes and the fallback to a custom Xray outbound) and custom profiles (`Custom::Validate`, `StripForeignState` of sing-box outbounds — Tor, OpenConnect and Tailscale launchers — sing-box full configs and Xray outbounds and full configs; `Validation::JsonObject`'s Qt JSON error texts) and Clash YAML (each type's `ParseFromClash` reports, the `load_opt` notes for whole numbers and switches of the wrong type, and fkYAML's `type_error` texts for entries it cannot read), from links, sing-box JSON, Xray JSON, Clash YAML and VPN files; Tailscale and auto selector profiles through the API (`ParseFromLink`/`ParseFromJson` reports, `Validate` with `Validation::Url` and `Validation::Regex`, `Normalize`). No profile type is reported as `diagnostics_unported` any more; Hysteria2 realm outbounds are not imported at all; translations ⬜) |
| Subscription: `ParseDocument` decoding (base64, wrapped base64, base64 per line), line items, comments, unknown-scheme refusals, case-sensitive schemes | `SubscriptionParser.cpp`, `SubscriptionScan.hpp` | ✅ |
| Import sanitizers and validation: values sing-box refuses dropped on import (durations, TLS versions/suites/curves/fingerprints, mux protocol, flows, packet encodings, …); server, port, required keys, UUIDs, Shadowsocks methods and 2022 keys, WireGuard keys/addresses refuse | `ParseFromJson`, per-type `Validate` | 🟡 (ported types) |
| `profiles.type` as the registry id (`hysteria` for both versions), bean type kept apart | `ProfilesRepo.cpp` | ✅ |
| Subscription: sing-box JSON (full configs with endpoints, outbound arrays, single outbound as custom; infra types skipped) | `SubscriptionParser.cpp` | ✅ |
| Subscription: Clash/mihomo YAML (proxies list, YAML merge keys, infra types skipped, unreadable entries refused with fkYAML's texts, conversion notes, VLESS on Xray as xrayvless with mihomo download settings) | `SubscriptionParser.cpp`, `clash.cpp` | ✅ |
| Subscription: WireGuard/AmneziaWG `.conf` files (naming from `# Name` or the comment above `[Peer]`) | `SubscriptionParser.cpp`, `wireguard.cpp` | ✅ |
| Subscription: Xray JSON (single outbounds, outbound lists, full configs, config arrays; VLESS typed or kept verbatim as a custom Xray outbound, the others custom; custom Xray strip and checks) | `SubscriptionParser.cpp`, `custom.cpp` | ✅ |
| Subscription: OpenVPN `.ovpn` files, OpenConnect command lines and option files, AnyConnect / Cisco Secure Client XML profiles (a profile per host, IPsec hosts skipped, DTDs refused) | `SubscriptionParser.cpp`, `vpnFileImport.cpp` | ✅ |
| Subscription: SIP008, `json://`, `throne://`, `vpn://`, `happ://` | `SubscriptionParser.cpp`, `clash.cpp` | ⬜ |
| Subscription download: User-Agent (global and per group), HWID headers with device details and overrides, TLS/HTTP version, insecure TLS, redirects, size limit, proxy through the running profile | `GroupUpdater.cpp`, `HTTPRequestHelper.cpp`, `DeviceDetailsHelper.cpp` | ✅ (proxying needs the runtime, 0.5) |
| Subscription metadata: Subscription-UserInfo, update interval, title, web page, support, announce (headers, `base64:` values, `#key: value` body lines, base64 bodies) | `GroupUpdater.cpp`, `Group.cpp` | ✅ |
| Subscription refresh: reconcile keeping ids (content, identity, name), auto selectors kept in place, empty and web-page responses leave the group, `sub_clear`, keep working, name/type filters, duplicates, country rules on known countries | `GroupUpdater.cpp`, `SubscriptionReconcile.cpp`, `SubscriptionFilter.cpp` | ✅ |
| Subscription refresh: kept sorts re-applied (and the arrivals placed) | `GroupUpdater.cpp` | ✅ |
| Subscription refresh: post-update URL test (remove unavailable, sort by latency), remove insecure/invalid, exit-country IP test, imported routing profiles, chains losing deleted hops, auto-update schedule, import report and diff popup | `GroupUpdater.cpp`, `RouteUpdater.cpp` | ⬜ (reported, never silent; remove insecure ✅ by `EffectiveSecurity().isInsecure()`, proven by `throne-parity sub` `remove-insecure`) |
| Remote routing profiles | `RouteUpdater.cpp` | ⬜ |

## 4. Config generation (`src/configs/generate*.cpp`)

✅ rows here are proven equal to 1.4.5 by `throne-parity` (full, Tun, route and test dumps, 36 fixtures) and the
full config was started on a real 1.4.5 ThroneCore with traffic and DNS through it.

| Item | Status |
|---|---|
| Section order and tags of `BuildSingBoxConfig` (log, NTP, certificate, inbounds, endpoints, outbounds, DNS, route, experimental, services) | ✅ |
| Inbounds: mixed (auth, disable, random port masked in dumps), dns-in (LAN, port), custom inbounds | ✅ |
| Tun inbound: address/IPv6, MTU, strict route, auto_redirect, private-range bypass (addresses or inline rule-set), `::1` exclusion, kill switch | ✅ (Linux, Windows); ⬜ macOS (system-DNS inbound, subnet subtraction) |
| L3 bridge outbound, final rule and rule twins | ✅ |
| DNS: address parsing incl. dhcp and legacy fallback, multi-server races, final direct/remote, IPv6 guards, predefined answers, hosts, FakeIP, underlying/local resolver, cache/expire/reverse/timeout/optimistic, DNS object, UDP/QUIC remote DNS as DoH when the proxy path uses Xray | ✅ |
| DNS: DNS tunnel domains (dnstt, masterdns hops and rule targets) to dns-direct | ✅ |
| DNS: VPN endpoint DNS (`dns-vpn-<tag>` servers for the head hop and the profile behind the WARP exit, strict tunnel DNS taking dns-remote's queries) | ✅ |
| DNS: ECH resolvers, Tailscale, extra core | ⬜ |
| NTP, certificate store, Clash API, cache file, api service with dashboard and secret | ✅ |
| Route: sniff/resolve/hijack-dns/dns-in reject, adblock rule and rule-set with mirrors, final per default outbound (proxy/direct/block/warp-bypass), find_process, default resolver strategy, auto_detect_interface | ✅ |
| Routing profile selection (group route, global `current_route_id`, dangling ids) and per-profile DNS | ✅ |
| Routing rules → sing-box rules: every attribute and action, scopes and dependent keys, reject methods, simple rules, adblock placement, L3 twins | ✅ |
| Rules to other profiles (`route-N` outbounds, duplicates kept), missing-profile refusal | ✅ |
| Rule-sets: built-in names with the exact `srslist.h` 1.4.5 shipped (`crates/throne-config/data`), jsDelivr mirrors | ✅ |
| Rule-sets given as `.srs` URLs: remote entries with the URL as written, tags from the file name and Qt 6.12's seed-0 `qHash` (SipHash-1-2 / MurmurHash64A) of `QUrl::toEncoded` | ✅ (URLs Qt re-encodes, with percent escapes, user info, non-canonical IP hosts or other characters, are gaps) |
| Rule effects: DNS selectors (direct, proxy with a direct final DNS), Tun direct IPs and sets, private ranges a rule hijacks | ✅ |
| Routing-profile endpoints: OpenVPN/OpenConnect tunnels (or chains ending in one, inner VPN hops opened up) under `aux-N`, endpoint rules where the user put them and a gate for the rest, tunnel DNS in rule order, 1.4.5's refusals (not a VPN, Xray or full-config hops, shared with the started profile or a rule target, listed twice, missing) | ✅ |
| Raw JSON routes | ⬜ (reported as gaps) |
| Chain profiles (exit first, `config-N` hops, detours), group front/landing proxies around profiles and chains, SOCKS4 hops' direct resolver, 1.4.5's hop refusals and deleted-hop messages | ✅ |
| Chains and group proxies behind routing rules (`route-N` numbering across multi-hop targets) | ✅ |
| Endpoints (WireGuard) as profiles, chain hops (the hop before resolves directly), group proxies and rule targets | ✅ |
| OpenVPN/OpenConnect endpoints: the gate when the final outbound carries only advertised routes (resolve, `preferred_by`, reject) | ✅ |
| WARP exit in WireGuard and AmneziaWG modes (identity from settings, `warp-bypass` rules and default, refusal when not generated) | ✅ |
| Endpoint sources (`generateEndpointApply`): a group's fixed address or IP list, a profile's own choice, every profile a run or test build reads cloned once with the original domain kept as SNI/Host (sing-box TLS and transports, Xray streams, OpenConnect, Hysteria hops and Mieru ports dropped with a list port, OpenVPN's first remote, WireGuard's peer), types without a single server built as they are, a missing, empty or hidden list logged once per build (`%1 dials its own address: %2`), traffic credited to the live profile | ✅ (`throne-parity run` `endpoint-sources`) |
| WARP exit over MASQUE, extra-core hops | ⬜ (reported as gaps) |
| Xray hops (`BuildXray`): sing-box ↔ Xray socks bridges both ways (ports, credentials, `bridge-` inbounds and rules), up to two core switches per chain, `dialerProxy` links, routing-rule targets and group proxies on Xray, WARP in front, custom Xray outbounds, custom Xray full configs (Throne's bridge inbound, listener rules routed through it, generated hops merged in, tag and selector clashes, chain and routing refusals), `xray_use_system_ca`, `xray_mux_default_on`, the Xray domain strategy, the core's Xray config | ✅ |
| Extra core | ⬜ (reported as gaps) |
| Auto-selector pools and tiers (`AutoSelectorPlan`: tracked groups in display order, eligibility, name/country filters, per-group core switches, persisted pool, fresh-result ranking, latency cap, priority tiers capped per tier, build limit), the `auto-selector` group (`pool-<n>` member chains in their own groups' proxies, warm entries, pin, balance, passive, tiers), chains around a selector (shared `upstream-0`, exit hops, Xray upstreams), the WARP exit in front, Xray members and Xray full-config members as their own instances, Xray lazy start | ✅ (members the core's config check would refuse are not dropped before a start: 1.4.5 asks the running core per member, throne-rs drops only those whose build refuses) |
| Test configs: batch box with `proxy-<n>-<hop>` chains, group proxies, test DNS policy (direct only, as if Tun), skip/fail numbering, `outbound_tags`/`tag_profiles`, Xray hops behind `bridge-<port>` bridges, custom Xray full configs as their own instances | ✅ |
| Test configs: scan clones, chain hop-by-hop probes, custom full configs, VPN endpoint tags | ⬜ |
| Per-type `Build()` rules: vless/vmess `packet_encoding` (default xudp), vmess `security` auto dropped, socks `version` 4/4a only and `uot` → `udp_over_tcp` | ✅ |
| `-dump-configs OUT -appdata DIR` offline dump, same layout, masking and route-dump profile choice as 1.4.5 | ✅ |
| api service secret minted per data dir | ✅ |

## 5. Runtime features (`src/engine`, `src/sys`, `src/stats`, `src/scanner`)

All ⬜ unless noted: start coordinator (✅ start/stop/switch, resume after a core crash), system proxy (✅ Win/Linux GNOME+KDE/macOS, applied while a profile runs; restore at boot and the reset-on-disable restart not yet),
Tun mode (✅ engine switch and restart, refused without core privileges; untested live), privilege flows (✅ Linux pkexec setuid, macOS setuid through Terminal; Windows task-scheduler elevation not yet),
kill switch, ✅ traffic looper (rates, per-profile totals, `throne_stats.db` minute/hour buckets, rollup and retention), tests (✅ latency, exit IP/country, speed, service checks with the daily definitions refresh; ⬜ chain hop-by-hop, testing the running connection),
✅ connections list/close, ✅ auto selector (ranking sweep before a start with the early start and the rebuild after the full ranking, build records and history, the core monitor with exhausted-pool rebuilds and kept measurements, pools pruned after subscription refreshes; ✅ the Auto Selector Stats dialog (members by rank, problems filter, use this profile, back to automatic, check all now); the status-bar summary ⬜), OpenVPN/OpenConnect sign-in
challenges + OTP auto-answer, WARP register/toggle, 🟡 scanner engine (`throne_model::scanner`, throne-app `scanner`, not wired to the GUI or API yet: IP list parsing and formatting, URL lists with auto-update, saved DNS resolver scans with resume, rescan and stop-after, the WARP endpoint finder with port discovery, AmneziaWG junk and HTTP/2 fallback, the data view's scanner panel feed; the WARP base check skips the core's CheckConfig; `ApplyWarpEndpoint` switches an endpoint source that would replace the address to Own), rule tester,
resolve domains (✅ window), diagnostics capture, rule-set/geo asset updates (✅ rule-sets from the window), dashboard install (✅ seeding `dashboard/` and `sb-dashboard/throne.html`, Open web dashboard with the download and `InstallDashboard`; the download does not go through the mixed inbound as 1.4.5's may), the core runs in the config directory as 1.4.5's does, ✅ autorun (Linux autostart entry as 1.4.5; macOS login item through System Events; Windows logon task through schtasks.exe with 1.4.5's task XML, untested live, without the task repairs), URL scheme
and file associations, global hotkeys, ✅ single instance with URL hand-over and the data-dir lock (`config/.lock` with 1.4.5's owner record and locking, the `throne-<md5>` local socket, a `throne://` link and files on the command line handed to the running window, restarts waiting for their parent; 1.4.5's headless HELLO socket ⬜), ✅ updater (Check for updates against throne-rs's releases with 1.4.5's version rules, notes and dialog; the zip downloaded into `config/`, installed by throne-rs's own `tools/updater` for portable installs; Windows' elevated update helper ⬜),
✅ backup/restore (`.thrbackup`, both ways with 1.4.5; OpenVPN and OpenConnect archives checked as 1.4.5 checks them; restoring custom or Xray VLESS profiles through the API ⬜), WebDAV backup, headless mode (`--headless`, systemd/SCM, sd_notify,
preflight; ✅ `--headless`, resume and `--no-resume`, restart modes and SIGHUP), Throne API server (✅ wire protocol and keys; ✅ status, groups, profiles (listed as displayed: a group's pins, then its sort or arrangement, only the listed members, rows with a broken bean included; `ids` alone in the order asked), connection (`select: lowest_latency` included), modes, routes list/activate, routing-profile schema, read, create, update and delete, tests (latency, exit IP, speed, services) with cancel (a group selection in display order), results, import, groups add/update/delete, profiles delete, profile config read (with `editable`/`reason`) and editing (`PUT /v1/profiles/{id}/config` for every type 1.4.5 edits there, Xray VLESS, custom, Tailscale and auto selector profiles included, links and outbounds), settings get/put, logs, events, live and traffic stats, connections list/close, backups and restores (`.thrbackup` read and written by both 1.4.5 and throne-rs), WARP status/switch/register (registration untested live), rule-set and geo asset updates, restart, shutdown, proven response-for-response by `throne-parity api`).

## 6. UI (`src/ui`, `include/ui`)

| Surface | Status |
|---|---|
| Main window: 1.4.5 layout, group tabs, profiles table, start/stop, Tun/System Proxy switches, logs with search, status labels, import from input/file/clipboard, remember last proxy | 🟡 The data view beside the switches (`DataViewHtmlGenerator`: the most urgent panel in two lines, links, tool tip): URL/exit IP/service test progress and speed test readings with Stop (Stop testing), the pending restart (reasons accumulate) with Restart/Ignore, the auto selector summary; its download, VPN endpoint and scanner panels are built but nothing feeds them yet |
| Profiles table: columns, visibility, reorder, sort, filter, pinning, custom order, multi-select | 🟡 The Address column shows `DisplayEffectiveAddress` (the host an endpoint source makes a profile dial); Filter (Type, Address with port=N and port=min:max, matching the effective host too, Name; the test-results term ⬜); sorting by header click (kept by the group, same column flips), Pin to top / Unpin, Restore original order, selection follows its row; drag-and-drop order, header key menus, column visibility/reorder and multi-select ⬜ |
| Subscription info card, connections pane, runtime stats, traffic graph, command palette | 🟡 Subscription info card (quota bar, expiry with the 3-day warning, auto-update interval and its source, announcement marker kept in `sub_announce_seen` as 1.4.5 keeps it, Portal/Support links, details dialog; plain glyphs instead of 1.4.5's painted icons); Command palette (Ctrl+K and Tools › Search Settings: the toolbar menus' and Profile menu's commands read from the window's menus, every settings field by dialog › tab › section, 1.4.5's matching, scoring, `>`/`@` scopes and headings; unported commands listed greyed with the reason; a setting opens its dialog at its tab without focusing the field); Connections tab; Traffic Graph (proxy/direct ↓↑ each second on 1.4.5's rate axis, legend, 1/2/5/10 min range saved as traffic_graph_seconds; hiding lines, smoothing, crosshair and other outbounds ⬜); Runtime Stats (Throne and core CPU/RAM, running config, connections, rates, databases, uptime, next updates; the exit-IP probe, ping, services and sparklines ⬜); info card, palette ⬜ |
| Menus: Program, Profile, Groups, context menu, hidden menu | 🟡 (1.4.5's menus and action names; Routing menu with Edit, Exit through, Block ads (restarting the running profile as `applyPendingRestart` does) and the routing profiles to choose; Route lookup, Update rule-sets and Download routing profile say not ported) |
| Tray icon states and popup (profiles, routing, OTP) | 🟡 Linux (StatusNotifierItem): 1.4.5's menu, icon states, tooltip, profile and routing pickers, click to show/hide, close hides to the tray; CI drives it through `tools/sni-probe` (`parity/tray-test.sh`). OTP codes say not ported; no tray on Windows/macOS yet |
| Automatic subscription updates (`PeriodicRunner`, `ResolveAutoUpdate`: global interval, group interval, server interval, failed attempts wait an interval) in the window and headless | ✅ |
| OTP: entries (`otp_profiles`), TOTP/HOTP codes (SHA1/256/512), otpauth://, otpauth-migration://, JSON export, bare secrets; OTP manager (codes with time left, add/edit with 1.4.5's checks, import from the clipboard, export to JSON, delete) and the tray's OTP codes | 🟡 QR import/export and reordering ⬜ |
| Profile editor + 31 per-type editors + xray/xhttp/kcp/xdrive/singbox sub-editors + JSON editor with schema | 🟡 Edit (menu or double click) opens 1.4.5's per-type form for socks, http, shadowsocks, trojan, vmess, vless, anytls, shadowtls, tuic, hysteria (v1/v2), wireguard (Amnezia options), naive, ssh, snell, mieru, trusttunnel, masque, dnstt and masterdns (`profile_form`: 1.4.5's labels, items, tips and show/enable rules; Network, Security, Multiplex and its custom fields, transport, TLS, TLS camouflage and the Advanced dial/TLS/QUIC fields inline; `Validate`'s issues under the row they concern; only changed rows are written, and saving goes through `ApplyConfig`'s checks), with Edit JSON; the other types open as their link or outbound JSON with the same checks; the pending restart when the running profile or a hop of it changes; Advanced's Server Address box (inherit, own address, IP list, with its hint) as an "Advanced: Server Address" section, and the effective address shown disabled in place of Address (Port hidden when the list brings one) with 1.4.5's tooltip as the row's tip. Not in the forms: the Hysteria2 realm, the chain hop list, the OpenVPN/OpenConnect editors, Generate UUID / WARP / file chooser / QUIC signature buttons, resolver IP list picking, settings-dependent defaults (global uTLS fingerprint, custom multiplex preset); the schema-aware JSON editor ⬜ |
| Group editor, advanced (filters, HWID, UA, interval), manage groups | 🟡 Edit Group dialog (type, URL with 1.4.5's validation, front/landing proxy, routing profile, auto clear unavailable, skip update, subscription routing, copy links) and the pending-restart banner; Manage Groups (rows with type, size, URL, last update and quota; update, edit, remove, new, update all; times shown as UTC, not Qt's locale format); Remove asks with 1.4.5's hop-reference warning and deletes clear other groups' front/landing proxies (also through the API and subscription updates), logging each; Advanced Group Settings (request identity with the Keep default (…) items, HWID fields, name/type/country filters with their checks and hint, update interval and server interval, after-update clean-ups; the Server Address box: the profiles' own addresses, a fixed address with `groupEndpointHost`'s check, an IP list with a gone one kept as "Missing list" and the hint, saved with the group and restarting a running member that inherits it; the regex error's character offset ⬜) |
| Settings: Basic (10 tabs), Routing (route editor, DNS, Exit), Tun, Presets, Integration, OTP manager | 🟡 Integration Settings: Throne API (served from the window too, restarted when its settings change; key made on enable; allow list, LAN management) and Core APIs (Clash and sing-box ports and secrets with 1.4.5's keep-as-stored rules and port-clash checks); window shortcuts ✅ (1.4.5's defaults and the `shortcuts` setting's per-action keys; key presses untested here), the shortcut editor and global hotkeys ⬜. Routing Settings: Routing (domain strategies, routing-profile auto update, rule-set mirror) and DNS (servers with 1.4.5's DNS-address checks, resolver, DNS routing, hosts, FakeIP, Advanced DNS) tabs; Routing Profiles list (Routing menu: use, new, edit as JSON through RouteService's checks, delete with the last-profile refusal); the visual rule editor, clone/import/export/update, DNS object and predefined answers ⬜; Exit tab (exit through the selected profile or WARP, WARP mode, endpoints and interface addresses with 1.4.5's checks and prefixes; Generate WARP config, Advanced keys and AmneziaWG packets ⬜). Preset Settings (sing-box and Xray multiplex, TLS fragment with its size warning, TLS tricks, uTLS, TLS spoof, HTTP/2 and QUIC parameters, 1.4.5's checks; mux fields stay visible where 1.4.5 hides them). Tun Settings (MTU with the IPv6 warning, switches, addresses, private-range bypass list; Restart core ⬜). Basic Settings: General, Connection, Testing, Subscriptions, Core, Logs and Security with 1.4.5's stored keys, defaults, validation texts and port-clash checks; settings throne-rs stores but does not act on say so; restart banner for profile-affecting keys. Backup (Settings menu: create with the remembered parts, restore with the parts the file holds, then restart; a path field instead of a file chooser; WebDAV ⬜). Appearance (themes, fonts), custom inbound, service-check list, geo download buttons and the other dialogs ⬜ |
| Rule tester, traffic statistics, auto-selector, endpoint details, IP lists, scan instance, WARP finder | 🟡 Find WARP endpoint (Profile menu, for one WARP profile: the scanner's finder with its status, seconds-of-budget progress, junk/HTTP-2 notices and hits, Stop/Search again, Use endpoint applying it with `ApplyWarpEndpoint` and clearing the test results; the endpoint-override notice; not run live against Cloudflare here); the data view's scanner panel follows running scans; Route Lookup (Routing menu: process, domain, IP, port, network and sniffed protocol with 1.4.5's checks; the running config through `TestRoute`, or, with nothing running, the config the chosen routing profile would start with, built from the selected, remembered or first buildable profile; the outcome, summary, skipped endpoint rules and every matched step with 1.4.5's rule origins (`routeRuleOrigins`, tracked by the config build) and outbound names; the process picker ⬜); Traffic Statistics (period, by profile with group, by app, largest first; its chart ⬜); Auto Selector Stats (Tools menu while a selector runs: members by rank with state, latency, checks, connects, last success and notes, the problems filter, use this profile / back to automatic / check all now); IP Lists (Routing Profiles' "Manage IP lists", and Manage in Find resolvers: every visible list with its count, URL source, auto-update interval, last update and last error, owning scan; Refresh now / Edit or View / Delete on the hovered or selected row with 1.4.5's refusals and confirmation; drag to reorder; New, Import from text (clipboard), file(s), URL or the default lists, Duplicate, Export; file paths are typed, there is no file picker; the Ctrl+V shortcut and tooltips ⬜), Edit IP List (name, Manual/URL source, auto update every N minutes with its checks, Fetch now on a thread, the live summary, unreadable-entries question, the 50000-entry read-only preview, a scan's list read-only with its "Managed by" note), the updater's auto-update check every minute; Find resolvers (`DialogScanInstance`, from the Profile menu for a DNS tunnel profile and the DNSTT/MasterDNS forms' "Find resolvers" row: base IP list, stop after, concurrency with their checks, saved on Start/OK with the "Close without saving?" question; results sortable (ascending, descending, list order) with Ctrl/Shift multi-select, Use as resolvers (sets the profile's resolver IP list; refused while its form is open), Save as IP list, Copy, Export, Remove selected; progress, status, last three log lines, Start with "Scan from the beginning"/"Rescan current results", the start-over and targets-changed questions, Pause/Resume; one scan window at a time; not run against real resolvers here); the rest ⬜ |
| About, update dialog, VPN sign-in dialog, QR share and QR screen scan | 🟡 QR screen scan (Scan QR code: the window steps aside 2.5 s, X11 screens through the root window, Wayland through the desktop portal, macOS `screencapture`, Windows PowerShell; codes decoded with rqrr and imported) and QR codes in imported image files; update dialog (Check for updates); QR share (qrcodegen, medium ECC, 2-module margin as 1.4.5; deep-link switch) and Copy deep link; About shows the version; QR screen scan, updater and VPN sign-in ⬜ |
| Themes (system, dark, flat gray, macOS-like), fonts, emoji flags on Windows | 🟡 Appearance tab with 1.4.5's theme list (this platform's Qt styles, QDarkStyle, FlatGray, LightBlue, SoftPink, BlackSoft) stored as 1.4.5 stores it; Slint fixes the palette's colours, so a theme sets its light or dark scheme and tints the window (1.4.5 recolours every widget); Font and Font Size (points, 0 for the default) applied to the window; the log font ⬜ |
| Translations: zh_CN, ru_RU | — deferred, not required for 1.0.0 (the Language setting is stored; every text shows in English) |
| Persian (fa_IR, RTL) translation | — deferred, not required for 1.0.0 |

## 7. Platforms and packaging

| Item | Status |
|---|---|
| Linux x86_64 build + run | ✅ (needs `libxkbcommon-x11` at runtime) |
| Windows, macOS builds | ⬜ (CI compiles; not run) |
| Packages: deb, rpm, AUR, Homebrew, Windows installer, portable zips, docker, systemd units | 🟡 `.github/workflows/release.yml` builds 1.4.5's zips, deb, rpm, universal installer and systemd units with its names and layouts (`docs/RELEASING.md` lists the differences); `-system-qt` and Windows 7 builds dropped; AUR, Homebrew, docker ⬜ |
