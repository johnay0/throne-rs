#!/usr/bin/env python3
"""Writes crates/throne-app/translations/<lang>/LC_MESSAGES/throne-app.po: each @tr("...") string of the .slint
files (and the strings listed in rust_strings.txt) with its translation from Throne 1.4.5's Qt Linguist files.

usage: gen.py THRONE_REPO   (a clone of throneproj/Throne; its 1.4.5 tag is read with git show)"""
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

LANGS = ["zh_CN", "ru_RU"]
ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "crates/throne-app/ui"
OUT = ROOT / "crates/throne-app/translations"
TR = re.compile(r'@tr\("((?:[^"\\]|\\.)*)"')


def msgids():
    ids = []
    for f in sorted(UI.glob("*.slint")):
        for m in TR.finditer(f.read_text()):
            s = m.group(1).encode().decode("unicode_escape").encode("latin-1").decode("utf-8")
            if s not in ids:
                ids.append(s)
    # Texts the Rust side shows (settings labels, the tray, messages) go through i18n::tr at run time; every
    # literal of these files is a candidate, and only those 1.4.5 translated end up in the catalog.
    for f in ["controller.rs", "settings_dialog.rs", "tray.rs", "data_view.rs", "profile_form.rs", "route_lookup.rs", "palette.rs", "scanner_gui/mod.rs", "scanner_gui/ip_lists.rs", "scanner_gui/scan_instance.rs", "scanner_gui/texts.rs"]:
        src = (ROOT / "crates/throne-app/src" / f).read_text()
        for m in re.finditer(r'(?<![A-Za-z0-9_])"((?:[^"\\]|\\.)*)"', src):
            s = m.group(1).replace('\\"', '"').replace("\\n", "\n")
            if re.search(r"[A-Za-z]{2}", s) and s not in ids:
                ids.append(s)
    extra = Path(__file__).with_name("rust_strings.txt")
    if extra.exists():
        for line in extra.read_text().splitlines():
            if line and not line.startswith("#") and line not in ids:
                ids.append(line)
    return ids


def catalog(repo, lang):
    text = subprocess.run(["git", "-C", repo, "show", f"1.4.5:res/translations/{lang}.ts"],
                          check=True, capture_output=True).stdout
    table = {}
    for msg in ET.fromstring(text).iter("message"):
        src = msg.findtext("source") or ""
        tr = msg.find("translation")
        if tr is None or tr.get("type") in ("unfinished", "obsolete", "vanished"):
            continue
        value = "".join(tr.itertext()) if tr.find("numerusform") is None else (tr.findtext("numerusform") or "")
        if not value:
            continue
        table.setdefault(src, value)
        # Qt accelerators: "&File" is "File" here.
        table.setdefault(src.replace("&", ""), value.replace("&", ""))
    return table


def po_escape(s):
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def main():
    repo = sys.argv[1]
    ids = msgids()
    for lang in LANGS:
        table = catalog(repo, lang)
        found = 0
        lines = ['msgid ""', 'msgstr ""', '"Content-Type: text/plain; charset=UTF-8\\n"', f'"Language: {lang}\\n"', ""]
        for i in ids:
            t = table.get(i)
            if t is None:
                continue
            found += 1
            lines += [f'msgid "{po_escape(i)}"', f'msgstr "{po_escape(t)}"', ""]
        path = OUT / lang / "LC_MESSAGES" / "throne-app.po"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines))
        print(f"{lang}: {found} of {len(ids)} strings translated -> {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
