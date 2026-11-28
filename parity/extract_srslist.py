# Reads the constexpr ruleSetList (std::array<pair<string_view,string_view>>) out of a non-PIE Throne binary.
import struct, sys
data = open(sys.argv[1], 'rb').read()
assert data[:4] == b'\x7fELF' and data[4] == 2
e_shoff, = struct.unpack_from('<Q', data, 0x28)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 0x3A)
secs = []
for i in range(e_shnum):
    name, typ, flags, addr, off, size = struct.unpack_from('<IIQQQQ', data, e_shoff + i * e_shentsize)
    secs.append((name, typ, flags, addr, off, size))
shstr = secs[e_shstrndx]
def sname(n): return data[shstr[4] + n: data.index(b'\0', shstr[4] + n)].decode()
def v2o(va):
    for n, t, f, a, o, s in secs:
        if a and a <= va < a + s and t != 8: return o + va - a
    return None
first = b'geoip-ad'
targets = []
pos = data.find(first + b'\0')
while pos != -1:
    for n, t, f, a, o, s in secs:
        if a and o <= pos < o + s: targets.append(a + pos - o)
    pos = data.find(first + b'\0', pos + 1)
found = None
for va in targets:
    pat = struct.pack('<QQ', len(first), va)
    p = data.find(pat)
    if p != -1: found = p; break
assert found is not None, 'array not found'
entries, p = [], found
while True:
    klen, kptr, vlen, vptr = struct.unpack_from('<QQQQ', data, p)
    ko, vo = v2o(kptr), v2o(vptr)
    if ko is None or vo is None or not (0 < klen < 200 and 0 < vlen < 400): break
    k, v = data[ko:ko + klen].decode(), data[vo:vo + vlen].decode()
    if not k.startswith('geo'): break
    entries.append((k, v)); p += 32
print(len(entries), file=sys.stderr)
for k, v in entries: print(f'{k}\t{v}')
