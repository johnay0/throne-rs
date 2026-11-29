# Releasing throne-rs

throne-rs 1.0.0 ships the same release artifacts as Throne 1.4.5: the same asset names, archive layouts, package
names, install paths, launcher and icons. ThroneCore and thronectl are not rewritten: they are built from 1.4.5's
own sources, pinned to 1.4.5. This page says how to cut a release, what each artifact contains, and where the
artifacts differ from 1.4.5's.

## Cutting a release

1. Set `version` under `[workspace.package]` in `Cargo.toml` (for example `1.0.0`), run `cargo build` so that
   `Cargo.lock` follows, and merge the change to `main`. Every asset name takes the version from here.
2. Tag that commit `v<version>` and push the tag:

   ```sh
   git tag -a v1.0.0 -m "throne-rs 1.0.0" && git push origin v1.0.0
   ```

   The **Release** workflow (`.github/workflows/release.yml`) fails at once if the tag is not `v` + the Cargo
   version. Otherwise it builds everything and uploads it to a **draft** release named `v1.0.0`.
3. Check the draft: it must hold the 13 assets listed below (the workflow refuses to upload an incomplete set).
   Download a few and try them, then edit the notes and publish.

Without a tag, run the workflow by hand (Actions → Release → Run workflow). With **draft_release** ticked (the
default) it creates or updates the draft `v<version>` pointing at the commit it built; GitHub creates the tag when
the draft is published. With it unticked, the assets stay as run artifacts (`pkg-linux-amd64`, `pkg-linux-arm64`,
`pkg-windows`, `pkg-macos`).

A rerun replaces the assets of an existing draft (`gh release upload --clobber`). The workflow never touches a
release that has been published.

## What the workflow builds

| Job | Runner | Output |
|---|---|---|
| `core` (8 legs) | 1.4.5's: `ubuntu-22.04` for linux and windows, `macos-latest` for darwin and the legacy cores | ThroneCore from throneproj/Throne at 1.4.5, built by 1.4.5's own `script/build_go.sh` with its Go, protoc, protoc-gen-go and cronet-go pins; on Linux also thronectl from throneproj/Throne-api at 1.4.5's `THRONE_API_REF` |
| `app-linux` | `ubuntu-24.04` / `ubuntu-24.04-arm` in 1.4.5's `manylinux_2_28` image | `Throne` for amd64 and arm64, glibc 2.28 floor |
| `app` | `windows-latest`, `windows-11-arm`, `macos-latest` | `Throne.exe` for x64, arm64 and x86 (static CRT); `Throne` for macOS arm64 and x86_64 (deployment target 14.4) and x86_64 legacy (10.15) |
| `package-linux` | `ubuntu-24.04` / `ubuntu-24.04-arm` | zip, deb and rpm (`packaging/build-linux.sh`), the glibc 2.28 check, and a smoke test: Throne headless with the bundled ThroneCore, queried by the bundled thronectl |
| `package-windows` | `windows-latest` | the three zips and the universal installer (`packaging/build-windows.sh`, Inno Setup 6) |
| `package-macos` | `macos-latest` | the three `Throne.app` zips, ad-hoc signed (`packaging/build-macos.sh`) |
| `release` | `ubuntu-latest` | checks the asset list, then creates or updates the draft release |

Pins live in the workflow's `env`: `THRONE_REF` (throneproj/Throne `46e0691a`, tag 1.4.5), `THRONE_API_REF`,
`GO_VERSION`, `PROTOC_VERSION`, `CRONET_GO_REF`, and the manylinux image tag on the `app-linux` job. As in 1.4.5,
the legacy cores use MetaCubeX/go's rolling `build` release, which is not pinned. Rust is the current stable.

## Artifacts

| Asset (`Throne-<version>-…`) | Contents | Compared with 1.4.5 |
|---|---|---|
| `linux-amd64.zip`, `linux-arm64.zip` | `Throne/`: `Throne`, `ThroneCore`, `thronectl`, `Throne.png` | Same layout without Qt (`usr/lib`, `usr/plugins`) and without `updater` |
| `debian-amd64.deb`, `debian-arm64.deb` | Package `throne`: `/opt/Throne/` (the zip's files), `/usr/bin/thronectl` → `/opt/Throne/thronectl`, `throne.service` and `throne-web.service` in `/usr/lib/systemd/system` (shipped disabled), `/etc/throne/throne.env` and `/etc/throne/web.env` (conffiles), `/usr/share/applications/Throne.desktop` written by postinst and removed by postrm | Same paths, scripts and compression (xz). Dependencies, launcher command and `throne.service` differ (below) |
| `fedora-amd64.rpm`, `fedora-arm64.rpm` | Package `throne`: the same files, with `Throne.desktop` in the package | Same paths, scriptlets and compression (zstd -19). Dependencies, launcher command and `throne.service` differ (below) |
| `windows64.zip`, `windows-arm64.zip` | `Throne/`: `Throne.exe`, `ThroneCore.exe`, `libcronet.dll` | Same, without `updater.exe` |
| `windows32.zip` | `Throne/`: `Throne.exe` (x86), `ThroneCore.exe` (1.4.5's legacy 386 core) | Same files, without `updater.exe`; needs Windows 10 where 1.4.5's runs on Windows 7 |
| `windows-universal-installer.exe` | Inno Setup installer with the x64, arm64 and x86 payloads, picked by the machine's architecture | 1.4.5's script (same AppId, so it upgrades a 1.4.5 install in place) without the Windows 7/8 x64 payload; Setup needs Windows 10 |
| `macos-arm64.zip`, `macos-amd64.zip` | `Throne/Throne.app`: `Contents/MacOS/Throne` and `ThroneCore`, `Contents/Info.plist`, `Contents/Resources/Throne.icns`, ad-hoc signature | Same bundle without Qt frameworks and plugins |
| `macoslegacy-amd64.zip` | The same for macOS 10.15+, with 1.4.5's legacy darwin core | Same layout; not yet tried on a real 10.15 |
| `debian-*-system-qt.deb`, `fedora-*-system-qt.rpm` | — | **Not produced** (below) |
| `windowslegacy64.zip` | — | **Not produced** (below) |

`Throne` and `ThroneCore` always sit in the same directory: release cores accept only a parent named `Throne`
(`Throne.exe`) in their own directory. thronectl ships only in the Linux zips and packages, as in 1.4.5.

## Differences from 1.4.5, and why

**Not produced.**

- *`-system-qt` deb and rpm (4 assets).* These differ from the regular packages only in using the distribution's Qt
  instead of a bundled one. throne-rs uses Slint and bundles no toolkit libraries, so the regular packages already
  depend only on system libraries; a second variant would be identical.
- *`windowslegacy64.zip` (Windows 7/8, x64).* Rust's supported Windows targets need Windows 10. The Windows 7
  targets (`x86_64-win7-windows-msvc`) are tier 3: nightly only, with `-Z build-std`, and no guarantee that the
  dependencies work there. The universal installer loses its Windows 7/8 payload for the same reason.

**Produced, but different.**

- *No Qt.* The Linux zip has no `usr/lib` or `usr/plugins`, the `.app` has no `Frameworks` or `PlugIns`. `Throne`
  links only glibc and fontconfig; Slint and winit load the X11, Wayland, xkbcommon and EGL/GL libraries at run time.
- *No updater.* 1.4.5's zips carry `updater`/`updater.exe`, downloaded by `build_go.sh` from throneproj/updater's
  latest release (unpinned). throne-rs has no updater yet (docs/PARITY.md), so the workflow deletes it. Ship a
  pinned updater once the update flow is ported.
- *`windows32.zip` and the installer's x86 payload need Windows 10* (Rust's `i686-pc-windows-msvc`), where 1.4.5's
  run on Windows 7. The core inside is still 1.4.5's legacy 386 core.
- *Linux package dependencies.* 1.4.5's Depends/Requires list the bundled Qt's system libraries. throne-rs's list
  libfontconfig, freetype, xkbcommon(-x11), libX11, libX11-xcb, libXcursor, libXi, libXrender, libxcb, Wayland
  client and EGL, libEGL/libGL, ca-certificates and desktop-file-utils; the glibc floor is computed from the
  binaries as 1.4.5 does. The description says "Cross-platform GUI proxy configuration manager (backend:
  sing-box)" instead of "Qt based …", and the maintainer is throne-rs (override with `THRONE_MAINTAINER`).
- *Package versions.* A Cargo pre-release such as `1.0.0-rc.1` becomes `1.0.0~rc.1` inside the deb and rpm, so
  that it sorts before `1.0.0`; 1.4.5 used the tag as is. File names keep the Cargo version.
- *Launcher command.* `Throne.desktop` keeps 1.4.5's name, path, icon (`/opt/Throne/Throne.png`) and categories, but
  runs `Throne --data-dir $HOME/.config/Throne` instead of `Throne -appdata`: throne-rs's `-appdata` takes a
  directory, while 1.4.5's bare `-appdata` meant Qt's AppConfigLocation (`~/.config/Throne`, the same directory).
  The `$` signs are escaped as the desktop entry spec asks (`desktop-file-validate` rejects 1.4.5's line), and the
  deb's postinst writes them literally (1.4.5's wrote root's `PATH` into the file at install time). Revert to
  1.4.5's command once throne-rs accepts a bare `-appdata`.
- *`throne.service`* is `Type=exec` without `NotifyAccess=` and `WatchdogSec=`, because throne-rs headless does not
  send sd_notify `READY=1`/`WATCHDOG=1` yet; 1.4.5's `Type=notify` unit would be killed after `TimeoutStartSec`.
  `throne-web.service` and both env files are 1.4.5's. Of the variables in `throne.env`, throne-rs reads only
  `THRONE_RESUME` and `THRONE_RESTART_MODE` so far; the API listener defaults to `127.0.0.1:9095` as in 1.4.5.
- *Windows build.* The static CRT keeps `Throne.exe` free of the Visual C++ redistributable, as 1.4.5's is.
- *macOS `Info.plist`* has 1.4.5's keys (bundle id `moe.Throne.macosx`, `throne://` URL scheme, document types) with
  the real version (1.4.5's says `0.1`) and `LSMinimumSystemVersion` 14.4 (10.15 for the legacy zip). Signed ad hoc
  and not notarized, as 1.4.5.

**App gaps the packaging cannot hide** (the fixes belong in the app crates):

- `Throne -appdata` without a directory fails (see the launcher above).
- No sd_notify in headless mode (see `throne.service`).
- `Throne.exe` is a console-subsystem program without an icon or version resource: it opens a console window, and
  Explorer shows a generic icon. 1.4.5's is a GUI program with `res/Throne.ico`.
- On macOS the data directory defaults to `<exe dir>/config`, which is inside `Throne.app`; 1.4.5's macOS build
  uses `~/Library/Preferences/Throne`. Writing into the bundle breaks its signature and fails for users who cannot
  write to `/Applications`.
- The installer's uninstall step runs `Throne.exe --elevated-helper uninstall`, which throne-rs does not know yet;
  Inno Setup ignores its exit code, and the step starts working once the flag is ported.

**Not covered here** (release channels and CI jobs of 1.4.5, not release assets): the AUR package, the Homebrew
cask, the ghcr.io Docker image, the package repositories, the Android AAR, the debug-symbols artifact, and 1.4.5's
package smoke tests across distribution containers and its end-to-end jobs.

## Building and checking locally

`packaging/build-linux.sh` assembles the Linux layout from any build of the app and any directory that holds
ThroneCore and thronectl (a CI `core-linux-amd64` artifact, or an extracted 1.4.5 Linux release):

```sh
cargo build --release
packaging/build-linux.sh --throne target/release/Throne --core-dir /path/to/Throne-1.4.5/Throne \
  --packages zip,deb,rpm --glibc-max 2.28        # deb needs dpkg-deb, rpm needs rpmbuild
# a debug build works too: --throne target/debug/Throne --strip
```

It writes `dist/linux-<arch>/` and `dist/Throne-<version>-{linux,debian,fedora}-<arch>.*`, checks that every binary
is for the requested architecture, prints each binary's glibc floor, and with `--glibc-max` fails above it. To try
the result:

```sh
mkdir /tmp/t && cd /tmp/t && unzip ~/throne-rs/dist/Throne-*-linux-amd64.zip
Throne/Throne --version
Throne/Throne --headless --no-resume --api-listen 127.0.0.1:19095 --data-dir /tmp/t/data &
Throne/thronectl --addr 127.0.0.1:19095 --key-file /tmp/t/data/config/api.key status
Throne/thronectl --addr 127.0.0.1:19095 --key-file /tmp/t/data/config/api.key shutdown --yes
dpkg-deb -I ~/throne-rs/dist/Throne-*-debian-amd64.deb && dpkg-deb -c ~/throne-rs/dist/Throne-*-debian-amd64.deb
```

`packaging/build-windows.sh` and `packaging/build-macos.sh` do the same for Windows (zips anywhere, the installer
where Inno Setup is installed) and macOS (signing needs macOS; `--no-sign` elsewhere). Each script's `--help` lists
its options.
