#!/bin/bash
# Builds Throne-<version>-debian-<arch>.deb from an assembled linux-<arch> directory, the way Throne 1.4.5's
# script/pack_debian.sh does: package "throne", files in /opt/Throne, /usr/bin/thronectl, the systemd units and their
# env files (shipped disabled), and the launcher written by postinst. See docs/RELEASING.md for the differences.
#
# usage: pack_deb.sh <version> <amd64|arm64> <linux-arch dir> <out dir>
set -euo pipefail
umask 022

VERSION="${1:?usage: pack_deb.sh <version> <arch> <dir> <out dir>}"
ARCH="${2:?}"
SRC_DIR="$(cd "${3:?}" && pwd)"
OUT_DIR="$(mkdir -p "${4:?}" && cd "$4" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
MAINTAINER="${THRONE_MAINTAINER:-throne-rs <https://github.com/johnay0/throne-rs/issues>}"
DESCRIPTION="Cross-platform GUI proxy configuration manager (backend: sing-box)"

# Cargo's pre-release separator '-' is dpkg's revision separator, which would sort 1.0.0-rc.1 after 1.0.0; '~' sorts
# before the release.
DEB_VERSION="${VERSION//-/\~}"

for bin in Throne ThroneCore thronectl; do
    [ -x "$SRC_DIR/$bin" ] || { echo "$SRC_DIR has no $bin" >&2; exit 1; }
done

# Throne links only glibc; winit and glutin dlopen the X11, Wayland, xkbcommon and EGL/GL libraries below, and
# fontconfig brings the system fonts the UI loads.
# ca-certificates: ThroneCore and subscription downloads use the system roots.
DEPENDS="desktop-file-utils, libfontconfig1, libfreetype6, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxrender1, libxcb1, libwayland-client0, libwayland-egl1, libegl1, libgl1, ca-certificates"

# No dpkg-shlibdeps here, so the glibc floor comes from the highest GLIBC_ symbol version any packed ELF file needs.
GLIBC_NEED=$( (find "$SRC_DIR" -type f -exec readelf -V -W {} + 2>/dev/null || true) \
    | { grep -o 'GLIBC_[0-9][0-9.]*' || true; } | sed 's/^GLIBC_//' | sort -Vu | tail -n1)
if [ -n "$GLIBC_NEED" ]; then
    DEPENDS="libc6 (>= $GLIBC_NEED), $DEPENDS"
fi

PKG=$(mktemp -d)
trap 'rm -rf "$PKG"' EXIT
chmod 0755 "$PKG"

mkdir -p "$PKG/DEBIAN" "$PKG/opt" "$PKG/usr/bin" "$PKG/usr/lib/systemd/system" "$PKG/etc/throne"
cp -r "$SRC_DIR" "$PKG/opt/Throne"
chmod -R u+rwX,go+rX,go-w "$PKG/opt/Throne"
ln -s /opt/Throne/thronectl "$PKG/usr/bin/thronectl"

# headless service and web UI: shipped disabled, never enabled or started by the package
install -m 0644 "$HERE/throne.service" "$PKG/usr/lib/systemd/system/throne.service"
install -m 0644 "$HERE/throne-web.service" "$PKG/usr/lib/systemd/system/throne-web.service"
install -m 0644 "$HERE/throne.env" "$PKG/etc/throne/throne.env"
install -m 0644 "$HERE/throne-web.env" "$PKG/etc/throne/web.env"
printf '%s\n' /etc/throne/throne.env /etc/throne/web.env >"$PKG/DEBIAN/conffiles"

INSTALLED_KB=$(du -sk --exclude=DEBIAN "$PKG" | cut -f1)
cat >"$PKG/DEBIAN/control" <<EOF
Package: throne
Version: $DEB_VERSION
Architecture: $ARCH
Maintainer: $MAINTAINER
Installed-Size: $INSTALLED_KB
Depends: $DEPENDS
Homepage: https://github.com/johnay0/throne-rs
Description: $DESCRIPTION
EOF

# Maintainer scripts never fail the transaction, and touch systemd only when it is running (not in a chroot or
# container). The launcher is 1.4.5's, except that throne-rs needs an explicit data dir where 1.4.5 took a bare
# -appdata (Qt's AppConfigLocation, ~/.config/Throne); the quoted heredoc keeps $PATH and $HOME for the session.
cat >"$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
mkdir -p /usr/share/applications
cat >/usr/share/applications/Throne.desktop <<'END'
[Desktop Entry]
Name=Throne
Comment=Cross-platform GUI proxy configuration manager (backend: sing-box)
Exec=sh -c "PATH=/opt/Throne:\\$PATH /opt/Throne/Throne -appdata"
Icon=/opt/Throne/Throne.png
Terminal=false
Type=Application
Categories=Network;Application;
END

update-desktop-database >/dev/null 2>&1 || true

# $2 is the previously configured version: set on upgrade, empty on a fresh install.
if [ "$1" = configure ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [ -n "$2" ]; then
        systemctl try-restart throne.service throne-web.service >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF

# An upgrade keeps the services running on the old files until postinst restarts them.
cat >"$PKG/DEBIAN/prerm" <<'EOF'
#!/bin/sh
if [ "$1" = remove ]; then
    if [ -d /run/systemd/system ]; then
        systemctl stop throne-web.service throne.service >/dev/null 2>&1 || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --no-reload disable throne-web.service >/dev/null 2>&1 || true
        systemctl --no-reload disable throne.service >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF

cat >"$PKG/DEBIAN/postrm" <<'EOF'
#!/bin/sh
# postinst writes the launcher outside the package's file list, so it goes with the package.
if [ "$1" = remove ] || [ "$1" = purge ]; then
    rm -f /usr/share/applications/Throne.desktop
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database >/dev/null 2>&1 || true
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF

chmod 0755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/prerm" "$PKG/DEBIAN/postrm"

# xz, not Ubuntu's zstd default: dpkg before Debian 12 (Debian 10/11, Raspberry Pi OS bullseye) cannot unpack zstd.
dpkg-deb -Zxz --root-owner-group --build "$PKG" "$OUT_DIR/Throne-$VERSION-debian-$ARCH.deb"
