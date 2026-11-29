#!/bin/bash
# Assembles Throne 1.4.5's Windows release layout for throne-rs (runs in Git Bash on a Windows runner, or anywhere
# for the zips alone):
#
#   build-windows.sh --arch amd64|arm64|386 --throne Throne.exe --core-dir DIR [--version V] [--out DIR]
#       <out>/windows-<arch>/   Throne.exe, ThroneCore.exe and the core's DLLs (libcronet.dll), side by side
#       <out>/Throne-<version>-windows64.zip | windows-arm64.zip | windows32.zip   the same files under Throne/
#
#   build-windows.sh --installer [--version V] [--out DIR]
#       <out>/Throne-<version>-windows-universal-installer.exe from <out>/windows-{amd64,arm64,386} (Inno Setup 6)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH=""
THRONE=""
CORE_DIR=""
VERSION=""
OUT="$ROOT/dist"
INSTALLER=false

die() { echo "build-windows.sh: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
    --arch) ARCH="${2:?}"; shift 2 ;;
    --throne) THRONE="${2:?}"; shift 2 ;;
    --core-dir) CORE_DIR="${2:?}"; shift 2 ;;
    --version) VERSION="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    --installer) INSTALLER=true; shift ;;
    -h | --help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
    esac
done
[ -n "$VERSION" ] || VERSION="$("$ROOT/packaging/version.sh")"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

winpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

if $INSTALLER; then
    for arch in amd64 arm64 386; do
        [ -f "$OUT/windows-$arch/Throne.exe" ] || die "$OUT/windows-$arch/Throne.exe is missing; build that zip first"
    done
    iscc="${ISCC:-$(command -v iscc.exe || command -v ISCC.exe || echo '/c/Program Files (x86)/Inno Setup 6/ISCC.exe')}"
    [ -x "$iscc" ] || die "Inno Setup 6 (ISCC.exe) not found; set ISCC"
    # VersionInfoVersion takes four numbers: 1.2.3-rc.1 gives 1.2.3.0.
    IFS=. read -r major minor patch _ <<<"${VERSION%%-*}"
    # ISCC is a native Windows program: stop MSYS from rewriting its /-switches as paths.
    MSYS_NO_PATHCONV=1 "$iscc" /Q \
        "/DAppVersion=$VERSION" \
        "/DAppVersionMajor=${major:-0}" \
        "/DAppVersionMinor=${minor:-0}" \
        "/DAppVersionPatch=${patch:-0}" \
        "/DAppVersionBuild=0" \
        "/DDeployDir=$(winpath "$OUT")" \
        "/DIconFile=$(winpath "$ROOT/packaging/icons/Throne.ico")" \
        "/O$(winpath "$OUT")" \
        "/FThrone-$VERSION-windows-universal-installer" \
        "$(winpath "$ROOT/packaging/windows/installer.iss")"
    ls -l "$OUT/Throne-$VERSION-windows-universal-installer.exe"
    exit 0
fi

case "$ARCH" in
amd64) ZIP=windows64 MACHINE=8664 ;;
arm64) ZIP=windows-arm64 MACHINE=aa64 ;;
386) ZIP=windows32 MACHINE=014c ;;
*) die "--arch must be amd64, arm64 or 386" ;;
esac
[ -f "${THRONE:?pass --throne}" ] || die "$THRONE does not exist"
[ -f "${CORE_DIR:?pass --core-dir}/ThroneCore.exe" ] || die "$CORE_DIR has no ThroneCore.exe"

STAGE="$OUT/windows-$ARCH"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp "$THRONE" "$STAGE/Throne.exe"
# The updater built beside Throne.exe (tools/updater), as 1.4.5's zips carry theirs.
if [ -f "$(dirname "$THRONE")/updater.exe" ]; then cp "$(dirname "$THRONE")/updater.exe" "$STAGE/updater.exe"; fi
cp "$CORE_DIR/ThroneCore.exe" "$STAGE/"
# libcronet.dll for the naive outbound (not in the legacy 386 core). 1.4.5's updater.exe is left out: throne-rs has
# no updater (docs/RELEASING.md).
find "$CORE_DIR" -maxdepth 1 -iname '*.dll' -exec cp {} "$STAGE/" \;

# PE machine field: a mixed-up artifact would otherwise ship silently.
pe_machine() {
    "${PYTHON:-python3}" -c 'import struct,sys
d=open(sys.argv[1],"rb").read(4096); o=struct.unpack_from("<I",d,0x3c)[0]
print("%04x" % struct.unpack_from("<H",d,o+4)[0])' "$1"
}
for f in "$STAGE"/*.exe "$STAGE"/*.dll; do
    [ -e "$f" ] || continue
    m=$(pe_machine "$f")
    [ "$m" = "$MACHINE" ] || die "$(basename "$f") has PE machine $m, not $MACHINE ($ARCH)"
done

rm -f "$OUT/Throne-$VERSION-$ZIP.zip"
"${PYTHON:-python3}" "$ROOT/packaging/zipdir.py" "$STAGE" Throne "$OUT/Throne-$VERSION-$ZIP.zip"
ls -l "$OUT/Throne-$VERSION-$ZIP.zip"
