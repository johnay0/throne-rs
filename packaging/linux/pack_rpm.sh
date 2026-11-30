#!/bin/bash
# Builds Throne-<version>-fedora-<arch>.rpm from an assembled linux-<arch> directory, the way Throne 1.4.5's
# script/pack_rpm.sh does: package "throne", files in /opt/Throne, /usr/bin/thronectl, Throne.desktop, the systemd
# units and their env files (shipped disabled). See docs/RELEASING.md for the differences.
#
# usage: pack_rpm.sh <version> <amd64|arm64> <linux-arch dir> <out dir>
set -euo pipefail
umask 022

VERSION="${1:?usage: pack_rpm.sh <version> <arch> <dir> <out dir>}"
ARCH="${2:?}"
SRC_DIR="$(cd "${3:?}" && pwd)"
OUT_DIR="$(mkdir -p "${4:?}" && cd "$4" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
SUMMARY="Cross-platform GUI proxy configuration manager (backend: sing-box)"

# RPM's Version field rejects '-'; '~' sorts a Cargo pre-release (1.0.0-rc.1) before its release, as in rpm >= 4.10.
RPM_VERSION="${VERSION//-/\~}"
RPM_ARCH=$([[ "$ARCH" == "amd64" ]] && echo "x86_64" || echo "aarch64")

for bin in Throne ThroneCore thronectl; do
    [ -x "$SRC_DIR/$bin" ] || { echo "$SRC_DIR has no $bin" >&2; exit 1; }
done

# Fedora/RHEL name first, then openSUSE. Throne links only glibc; winit and glutin dlopen the rest. fontconfig brings the system fonts the UI loads.
DEPENDS=$(cat <<'EOF'
Requires: (fontconfig or libfontconfig1)
Requires: (freetype or libfreetype6)
Requires: (libxkbcommon or libxkbcommon0)
Requires: (libxkbcommon-x11 or libxkbcommon-x11-0)
Requires: (libX11 or libX11-6)
Requires: (libX11-xcb or libX11-xcb1)
Requires: (libXcursor or libXcursor1)
Requires: (libXi or libXi6)
Requires: (libXrender or libXrender1)
Requires: (libxcb or libxcb1)
Requires: (libwayland-client or libwayland-client0)
Requires: (libwayland-egl or libwayland-egl1)
Requires: (libglvnd-egl or libEGL1)
Requires: (libglvnd-glx or libGL1)
Requires: ca-certificates
EOF
)

# AutoReqProv is off, so the glibc floor comes from the highest GLIBC_ symbol version any packed ELF file needs.
GLIBC_NEED=$( (find "$SRC_DIR" -type f -exec readelf -V -W {} + 2>/dev/null || true) \
    | { grep -o 'GLIBC_[0-9][0-9.]*' || true; } | sed 's/^GLIBC_//' | sort -Vu | tail -n1)
if [ -n "$GLIBC_NEED" ]; then
    DEPENDS="Requires: glibc >= $GLIBC_NEED
$DEPENDS"
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS}

# 1.4.5's launcher, except that throne-rs needs an explicit data dir where 1.4.5 took a bare -appdata (Qt's
# AppConfigLocation, ~/.config/Throne).
cat >"$WORK/Throne.desktop" <<'EOF'
[Desktop Entry]
Name=Throne
Comment=Cross-platform GUI proxy configuration manager (backend: sing-box)
Exec=sh -c "PATH=/opt/Throne:\\$PATH /opt/Throne/Throne -appdata"
Icon=/opt/Throne/Throne.png
Terminal=false
Type=Application
Categories=Network;Application;
EOF

# Scriptlets: POSIX sh, never fail the transaction, never enable or start throne.service or throne-web.service, and
# touch systemd only when it is running (not in a chroot or container).
cat >"$WORK/Throne.spec" <<EOF
Name: throne
Version: ${RPM_VERSION}
Release: 1
Summary: ${SUMMARY}
License: GPL-3.0-or-later
URL: https://github.com/johnay0/throne-rs
# deps are declared by hand: AutoReqProv cannot be trusted across arches
AutoReqProv: no
%define debug_package %{nil}
%define __os_install_post %{nil}
${DEPENDS}
Requires(post): desktop-file-utils
Requires(postun): desktop-file-utils

%description
${SUMMARY}. throne-rs, a Rust rewrite of Throne.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}/opt/Throne
cp -a ${SRC_DIR}/. %{buildroot}/opt/Throne/
chmod -R u+rwX,go+rX,go-w %{buildroot}/opt/Throne
mkdir -p %{buildroot}/usr/share/applications
cp ${WORK}/Throne.desktop %{buildroot}/usr/share/applications/Throne.desktop
mkdir -p %{buildroot}/usr/bin
ln -s /opt/Throne/thronectl %{buildroot}/usr/bin/thronectl
mkdir -p %{buildroot}/usr/lib/systemd/system %{buildroot}/etc/throne
install -m 0644 ${HERE}/throne.service %{buildroot}/usr/lib/systemd/system/throne.service
install -m 0644 ${HERE}/throne-web.service %{buildroot}/usr/lib/systemd/system/throne-web.service
install -m 0644 ${HERE}/throne.env %{buildroot}/etc/throne/throne.env
install -m 0644 ${HERE}/throne-web.env %{buildroot}/etc/throne/web.env

%files
/opt/Throne
/usr/bin/thronectl
/usr/share/applications/Throne.desktop
/usr/lib/systemd/system/throne.service
/usr/lib/systemd/system/throne-web.service
%dir /etc/throne
%config(noreplace) /etc/throne/throne.env
%config(noreplace) /etc/throne/web.env

%post
update-desktop-database >/dev/null 2>&1 || :
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ "\$1" -gt 1 ]; then
        systemctl try-restart throne.service throne-web.service >/dev/null 2>&1 || :
    fi
fi

%preun
if [ "\$1" -eq 0 ]; then
    if [ -d /run/systemd/system ]; then
        systemctl stop throne-web.service throne.service >/dev/null 2>&1 || :
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --no-reload disable throne-web.service >/dev/null 2>&1 || :
        systemctl --no-reload disable throne.service >/dev/null 2>&1 || :
    fi
fi

%postun
update-desktop-database >/dev/null 2>&1 || :
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi
EOF

# zstd -19, which RHEL 8's rpm reads too; T0 lets rpm use one worker per core.
rpmbuild -bb \
    --define "_topdir $WORK" \
    --define "_binary_payload w19T0.zstdio" \
    --target "$RPM_ARCH" \
    "$WORK/Throne.spec"

mv "$WORK/RPMS/$RPM_ARCH/throne-${RPM_VERSION}-1.${RPM_ARCH}.rpm" "$OUT_DIR/Throne-$VERSION-fedora-$ARCH.rpm"
