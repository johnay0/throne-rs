#!/bin/bash
# Assembles Throne 1.4.5's macOS release layout for throne-rs: Throne.app with Throne and ThroneCore side by side in
# Contents/MacOS (release cores only accept a parent named Throne in their own directory), 1.4.5's Info.plist keys and
# icon, an ad-hoc signature, zipped under Throne/.
#
# usage: build-macos.sh --name macos-arm64|macos-amd64|macoslegacy-amd64 --throne PATH --core-dir DIR
#                       [--min-macos 14.4] [--version V] [--out DIR] [--no-sign]
#   <out>/<name>/Throne.app
#   <out>/Throne-<version>-<name>.zip
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME=""
THRONE=""
CORE_DIR=""
MIN_MACOS="14.4"
VERSION=""
OUT="$ROOT/dist"
SIGN=true

die() { echo "build-macos.sh: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
    --name) NAME="${2:?}"; shift 2 ;;
    --throne) THRONE="${2:?}"; shift 2 ;;
    --core-dir) CORE_DIR="${2:?}"; shift 2 ;;
    --min-macos) MIN_MACOS="${2:?}"; shift 2 ;;
    --version) VERSION="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    --no-sign) SIGN=false; shift ;;
    -h | --help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
    esac
done
case "$NAME" in
macos-arm64) ARCH=arm64 ;;
macos-amd64 | macoslegacy-amd64) ARCH=x86_64 ;;
*) die "--name must be macos-arm64, macos-amd64 or macoslegacy-amd64" ;;
esac
[ -n "$VERSION" ] || VERSION="$("$ROOT/packaging/version.sh")"
[ -f "${THRONE:?pass --throne}" ] || die "$THRONE does not exist"
[ -f "${CORE_DIR:?pass --core-dir}/ThroneCore" ] || die "$CORE_DIR has no ThroneCore"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

STAGE="$OUT/$NAME"
APP="$STAGE/Throne.app"
rm -rf "$STAGE"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
install -m 0755 "$THRONE" "$APP/Contents/MacOS/Throne"
install -m 0755 "$CORE_DIR/ThroneCore" "$APP/Contents/MacOS/ThroneCore"
install -m 0644 "$ROOT/packaging/icons/Throne.icns" "$APP/Contents/Resources/Throne.icns"
# CFBundleVersion and CFBundleShortVersionString take numbers only: 1.0.0-rc.1 gives 1.0.0.
sed -e "s/@VERSION@/${VERSION%%-*}/g" -e "s/@MIN_MACOS@/$MIN_MACOS/g" "$ROOT/packaging/macos/Info.plist.in" \
    >"$APP/Contents/Info.plist"

if command -v lipo >/dev/null; then
    for bin in Throne ThroneCore; do
        archs=$(lipo -archs "$APP/Contents/MacOS/$bin")
        [ "$archs" = "$ARCH" ] || die "$bin is for '$archs', not $ARCH"
    done
fi
if command -v plutil >/dev/null; then
    plutil -lint "$APP/Contents/Info.plist"
fi

# Last: rewriting any file after this invalidates the signature. Ad hoc, as 1.4.5 ships.
if $SIGN; then
    command -v codesign >/dev/null || die "codesign not found (pass --no-sign off macOS)"
    codesign --force --deep --sign - "$APP"
    codesign --verify --deep --strict "$APP"
fi

rm -f "$OUT/Throne-$VERSION-$NAME.zip"
"${PYTHON:-python3}" "$ROOT/packaging/zipdir.py" "$STAGE" Throne "$OUT/Throne-$VERSION-$NAME.zip"
ls -l "$OUT/Throne-$VERSION-$NAME.zip"
