#!/bin/bash
# Assembles the Linux release layout of Throne 1.4.5 for throne-rs and packs it:
#
#   <out>/linux-<arch>/                     Throne, ThroneCore, thronectl, Throne.png (side by side: release cores only
#                                           accept a parent named Throne in their own directory)
#   <out>/Throne-<version>-linux-<arch>.zip  the same files under Throne/
#   <out>/Throne-<version>-debian-<arch>.deb (with --packages ...,deb; needs dpkg-deb)
#   <out>/Throne-<version>-fedora-<arch>.rpm (with --packages ...,rpm; needs rpmbuild)
#
# usage: packaging/build-linux.sh [options]
#   --throne PATH      the Throne binary (default: target/release/Throne)
#   --core-dir DIR     directory holding ThroneCore, and thronectl unless --thronectl is given
#   --core PATH        ThroneCore (overrides --core-dir)
#   --thronectl PATH   thronectl (overrides --core-dir)
#   --arch ARCH        amd64 or arm64 (default: this machine's)
#   --version VER      default: [workspace.package] version in Cargo.toml
#   --out DIR          default: dist
#   --packages LIST    comma-separated: zip, deb, rpm (default: zip)
#   --strip            strip the copied Throne binary (for a debug or unstripped build)
#   --glibc-max VER    fail if any packed ELF file needs a GLIBC_ symbol version newer than VER
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
THRONE="$ROOT/target/release/Throne"
CORE_DIR=""
CORE=""
THRONECTL=""
ARCH=""
VERSION=""
OUT="$ROOT/dist"
PACKAGES="zip"
STRIP=false
GLIBC_MAX=""

die() { echo "build-linux.sh: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
    --throne) THRONE="${2:?}"; shift 2 ;;
    --core-dir) CORE_DIR="${2:?}"; shift 2 ;;
    --core) CORE="${2:?}"; shift 2 ;;
    --thronectl) THRONECTL="${2:?}"; shift 2 ;;
    --arch) ARCH="${2:?}"; shift 2 ;;
    --version) VERSION="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    --packages) PACKAGES="${2:?}"; shift 2 ;;
    --strip) STRIP=true; shift ;;
    --glibc-max) GLIBC_MAX="${2:?}"; shift 2 ;;
    -h | --help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
    esac
done

if [ -z "$ARCH" ]; then
    case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64 | arm64) ARCH=arm64 ;;
    *) die "cannot map $(uname -m) to amd64/arm64; pass --arch" ;;
    esac
fi
case "$ARCH" in
amd64) MACHINE="Advanced Micro Devices X86-64" ;;
arm64) MACHINE="AArch64" ;;
*) die "--arch must be amd64 or arm64" ;;
esac
[ -n "$VERSION" ] || VERSION="$("$ROOT/packaging/version.sh")"
[ -n "$CORE" ] || CORE="${CORE_DIR:?pass --core-dir or --core}/ThroneCore"
[ -n "$THRONECTL" ] || THRONECTL="${CORE_DIR:?pass --core-dir or --thronectl}/thronectl"
for f in "$THRONE" "$CORE" "$THRONECTL"; do
    [ -f "$f" ] || die "$f does not exist"
done

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
STAGE="$OUT/linux-$ARCH"
rm -rf "$STAGE"
mkdir -p "$STAGE"

install -m 0755 "$THRONE" "$STAGE/Throne"
install -m 0755 "$CORE" "$STAGE/ThroneCore"
install -m 0755 "$THRONECTL" "$STAGE/thronectl"
install -m 0644 "$ROOT/crates/throne-app/icons/Throne.png" "$STAGE/Throne.png"
# The updater built beside Throne (tools/updater), as 1.4.5's zips carry theirs.
if [ -f "$(dirname "$THRONE")/updater" ]; then install -m 0755 "$(dirname "$THRONE")/updater" "$STAGE/updater"; fi
if $STRIP; then
    "${STRIP_TOOL:-strip}" --strip-unneeded "$STAGE/Throne"
fi

# Every binary must be for the requested architecture: a mixed-up artifact would otherwise ship silently.
for bin in Throne ThroneCore thronectl; do
    machine=$(readelf -h "$STAGE/$bin" | sed -n 's/^ *Machine: *//p')
    [ "$machine" = "$MACHINE" ] || die "$bin is for '$machine', not $ARCH"
done

# glibc floor of everything shipped, as 1.4.5's "Checking glibc and libstdc++ symbol versions" step does.
printf '%-12s %s\n' file GLIBC
rc=0
for bin in Throne ThroneCore thronectl; do
    need=$({ readelf -V -W "$STAGE/$bin" | grep -o 'GLIBC_[0-9][0-9.]*' || true; } | sed 's/^GLIBC_//' | sort -Vu | tail -n1)
    printf '%-12s %s\n' "$bin" "${need:--}"
    if [ -n "$GLIBC_MAX" ] && [ -n "$need" ] && [ "$(printf '%s\n' "$need" "$GLIBC_MAX" | sort -V | tail -n1)" != "$GLIBC_MAX" ]; then
        echo "::error::$bin needs GLIBC_$need, newer than the GLIBC_$GLIBC_MAX limit" >&2
        rc=1
    fi
done
[ $rc = 0 ] || exit 1

IFS=, read -r -a kinds <<<"$PACKAGES"
for kind in "${kinds[@]}"; do
    case "$kind" in
    zip)
        rm -f "$OUT/Throne-$VERSION-linux-$ARCH.zip"
        "${PYTHON:-python3}" "$ROOT/packaging/zipdir.py" "$STAGE" Throne "$OUT/Throne-$VERSION-linux-$ARCH.zip"
        ;;
    deb) bash "$ROOT/packaging/linux/pack_deb.sh" "$VERSION" "$ARCH" "$STAGE" "$OUT" ;;
    rpm) bash "$ROOT/packaging/linux/pack_rpm.sh" "$VERSION" "$ARCH" "$STAGE" "$OUT" ;;
    *) die "unknown package kind $kind" ;;
    esac
done

ls -l "$OUT"/Throne-"$VERSION"-*"$ARCH"* 2>/dev/null || true
