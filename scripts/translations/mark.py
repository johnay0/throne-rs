#!/usr/bin/env python3
"""Wraps the user-visible string literals of the .slint files in @tr(...): the values of text:, title:,
placeholder-text: and the string items of model: [...] lists. Action names and other strings stay as they are.
Idempotent: literals already inside @tr( are left alone."""
import re
import sys
from pathlib import Path

PROP = re.compile(r'^(\s*(?:text|title|placeholder-text|label)\s*:\s*)(.*?)(;\s*(?://.*)?)$')
INLINE = re.compile(r'((?:text|title|placeholder-text)\s*:\s*)([^;,{}]*?)([;,])')
LIT = re.compile(r'(?<!@tr\()"((?:[^"\\]|\\.)*)"')
MODEL = re.compile(r'(model\s*:\s*\[)([^\]]*)(\])')


def wrap(expr: str) -> str:
    def one(m):
        s = m.group(1)
        # Empty strings, lone symbols and format pieces need no translation.
        if not re.search(r'[A-Za-z]{2}', s):
            return m.group(0)
        return f'@tr("{s}")'
    return LIT.sub(one, expr)


def mark(text: str) -> str:
    out = []
    for line in text.split('\n'):
        # A marked line is left alone: between two marked literals the quotes would pair up the wrong way.
        if '@tr(' in line:
            out.append(line)
            continue
        line = MODEL.sub(lambda m: m.group(1) + wrap(m.group(2)) + m.group(3), line)
        m = PROP.match(line)
        if m and 'root.action(' not in m.group(2):
            line = m.group(1) + wrap(m.group(2)) + m.group(3)
        else:
            # Inline elements such as `MenuItem { title: "Start"; activated => { root.action("menu_start"); } }`.
            line = INLINE.sub(lambda m: m.group(1) + wrap(m.group(2)) + m.group(3), line)
        out.append(line)
    return '\n'.join(out)


if __name__ == '__main__':
    for path in sys.argv[1:]:
        p = Path(path)
        old = p.read_text()
        new = mark(old)
        if new != old:
            p.write_text(new)
            print(f'marked {p}')
