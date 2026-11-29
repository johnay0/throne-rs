# Parity harness

Proves "throne-rs = Throne 1.4.5" for generated configs by diffing both implementations' offline dumps.

```sh
cargo build --workspace
target/debug/throne-parity run --reference /path/to/Throne-1.4.5/Throne --candidate target/debug/Throne
```

The reference is the **official** `Throne-1.4.5-linux-amd64.zip` release (sha256 pinned in CI), not a local
build. For each `fixtures/*.json` the tool builds two identical data dirs, runs
`Throne -dump-configs OUT -appdata DIR` on each side, and classifies every file:

| Outcome | Meaning |
|---|---|
| match | same document (key order ignored) |
| both error | both refuse to build; counts as a match |
| gap | throne-rs reports "not ported yet" |
| mismatch | both built, differently; the report lists JSON paths |
| candidate / reference error | only one side refused |
| missing | the reference lists something the candidate does not |

`target/parity/report.md` has the details. 1.4.5 masks a test box's `bridge-<port>` inbound tag but not the
route rule naming it, so the harness masks that rule's random port on both sides too. `baseline.json` is a ratchet: every listed item must keep matching,
or the run fails. When a change makes more items match, lock them in with `--update-baseline` and commit the file.

## Fixtures

A fixture describes a data dir: settings, groups and profiles given as stored `outbound_json`, so config
parity is measured apart from link-import parity. See `tools/throne-parity/src/fixture.rs` for the format.
Add a fixture for every feature you port, before porting it.

## Environment dependence

Some 1.4.5 output depends on the host: the reference manifest records `systemd_resolved`, which changes the DNS
setup on Linux. CI runs on Ubuntu 24.04 runners (systemd-resolved is the resolver there); local runs should
match that or expect DNS differences.

## Rule-set list

Throne compiles `srslist.h` (rule-set name → URL) into the binary, downloaded unpinned from
throneproj/routeprofiles at build time, so today's file is not what 1.4.5 shipped (`geosite-transtelecom`
moved since). `extract_srslist.py` reads the exact list out of the non-PIE 1.4.5 Linux binary; its output is
vendored as `crates/throne-config/data/srslist-1.4.5.tsv` (2325 entries).

```sh
python3 -I parity/extract_srslist.py Throne-1.4.5/Throne > crates/throne-config/data/srslist-1.4.5.tsv
```

## Import parity

`throne-parity import` imports every file of `import/` twice: with headless Throne 1.4.5
(`Throne --headless`, then `thronectl --json import FILE`) and with `Throne --import FILE`. It compares
the import reports (imported/failed/group) and every stored profile row (`type`, `name`, `gid`,
`outbound_json`), paired by name in order, the diagnostics (`warned` and the grouped `issues`; a gap where
throne-rs lists the profile types as `diagnostics_unported`), and each profile's share link: 1.4.5's from `GET /v1/profiles/{id}/config`, throne-rs's from `Throne --export-links`. Entries throne-rs cannot import yet are listed by it as
`unported` and count as gaps. `import-baseline.json` is its ratchet.

```sh
target/debug/throne-parity import --reference /path/to/Throne-1.4.5-dir --candidate target/debug/Throne
```

The reference directory is the unzipped release (it needs both `Throne` and `thronectl`).

## Subscription parity

`throne-parity sub` runs every scenario of `sub/` against a scripted HTTP server that both apps download
from: headless 1.4.5 through `thronectl sub add/update` (restarted between steps, so settings and the
group's `sub_options_json` can be written into its database while it is stopped) and throne-rs through
`Throne --sub-add/--sub-update`. After every step it compares the request each app sent (User-Agent and
`x-*` headers), the update result, the group row (metadata, options, member order, pins) and every profile
row, ids included. A scenario's `"sql"` runs once the group exists and a step's `"sql"` before that step's refresh
(`{gid}` is the group's id), for state a refresh keeps, such as test results, traffic, pins and the kept sort. The group row includes
its country verdicts (`sub_country_verdicts`). With `"routes": true`
it also compares the routing profiles, their rules and the groups' routing after every step (a subscription's own routing
profile, from the `routing` header or a link in the body). A refresh throne-rs refuses with `NOT_PORTED` counts as a gap. `sub-baseline.json` is
its ratchet.

```sh
target/debug/throne-parity sub --reference /path/to/Throne-1.4.5-dir --candidate target/debug/Throne
```

## API parity

`throne-parity api` sends the same Throne API requests, through the released `thronectl call`, to headless
1.4.5 and headless throne-rs, each on a fresh data dir, and compares every response body (`api/*.json`,
format in `tools/throne-parity/src/api.rs`; `api-baseline.json` is its ratchet). A scenario can also seed
both databases with `"sql"` before the start (state the API cannot create, such as an OpenVPN profile or a
remote routing profile), compare the stored routing profiles, rules and group routing row for row with
`"db": true` (a `remote_last_update` of the last day reads `<recent>`), serve files to both apps from a local HTTP server
with `"serve": {"/path": body}` (`{serve}` in `"sql"` and in a body is its URL, for remote routing profiles and subscriptions; it
also tunnels HTTP `CONNECT` to 127.0.0.1 and refuses any other host, so a `{serve}` profile passes a latency test to a served
path while an exit-IP lookup through it reaches nothing; `"serve_delay_ms"` holds its answers back so such a latency is never 0), compare every group's display order (members, pins, arrangement, kept sort) with `"db_order": true`, and dump and compare every config both apps would then build with `"dump": true`. A `["SLEEP", MS]` call waits, for re-sorts 1.4.5 queues on a worker thread. A 501 `not_ported` answer is a gap, and so is an
import answer that differs only where throne-rs names the profile types whose diagnostics it does not port
(`diagnostics_unported`, a throne-rs-only key the comparison drops).

```sh
target/debug/throne-parity api --reference /path/to/Throne-1.4.5-dir --candidate target/debug/Throne
```
