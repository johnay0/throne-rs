#!/usr/bin/env python3
"""Zip a directory under a fixed root name, the way Throne 1.4.5's release zips are laid out (`Throne/...`).

usage: zipdir.py SRC_DIR ROOT_NAME OUT.zip

Unix modes are kept (executables stay executable after `unzip`), symlinks are stored as symlinks, entries are
sorted, and the deflate level is zip's default (6). Works with any Python 3.7+, so the same code runs on the Linux,
Windows and macOS runners.
"""

import os
import stat
import sys
import time
import zipfile


def add(zf: zipfile.ZipFile, path: str, arcname: str) -> None:
    st = os.lstat(path)
    date = time.localtime(max(st.st_mtime, 315532800))[:6]  # zip cannot store dates before 1980
    if stat.S_ISLNK(st.st_mode):
        info = zipfile.ZipInfo(arcname, date)
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, os.readlink(path))
    elif stat.S_ISDIR(st.st_mode):
        info = zipfile.ZipInfo(arcname + "/", date)
        info.create_system = 3
        info.external_attr = ((stat.S_IFDIR | 0o755) << 16) | 0x10
        zf.writestr(info, b"")
    else:
        info = zipfile.ZipInfo(arcname, date)
        info.create_system = 3
        mode = stat.S_IMODE(st.st_mode)
        if os.name == "nt":
            # No exec bits on Windows; mark .exe/.dll and extensionless files executable for unzip on Unix.
            mode = 0o755 if arcname.lower().endswith((".exe", ".dll")) else 0o644
        info.external_attr = (stat.S_IFREG | mode) << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(path, "rb") as f:
            zf.writestr(info, f.read(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    src, root, out = sys.argv[1:]
    if not os.path.isdir(src):
        print(f"zipdir.py: {src} is not a directory", file=sys.stderr)
        return 1
    tmp = out + ".part"
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
        add(zf, src, root)
        for dirpath, dirnames, filenames in os.walk(src):
            dirnames.sort()
            rel = os.path.relpath(dirpath, src)
            base = root if rel == "." else root + "/" + rel.replace(os.sep, "/")
            # os.walk does not descend into symlinked dirs; store those as links.
            for name in list(dirnames):
                full = os.path.join(dirpath, name)
                add(zf, full, base + "/" + name)
                if os.path.islink(full):
                    dirnames.remove(name)
            for name in sorted(filenames):
                add(zf, os.path.join(dirpath, name), base + "/" + name)
    os.replace(tmp, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
