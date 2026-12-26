"""python tools/le/test_watcom_sym.py: a made-up debug section, read back."""
import struct

from watcom_sym import CODE, DATA, symbols

name = lambda s: bytes([len(s)]) + s.encode()


def section(major=3, cut=0):
    mods = b"".join(struct.pack("<H", 0) + bytes(18) + name(m) for m in ("a.c", "b.c"))
    kind = (lambda k: bytes([k])) if major == 3 else (lambda k: b"")
    syms = (struct.pack("<IHH", 0x10, 1, 0) + kind(CODE) + name("main_")
            + struct.pack("<IHH", 0x20, 2, 1) + kind(DATA) + name("_x"))
    syms = syms[:len(syms) - cut]
    head = struct.pack("<4IH", 18, 18 + len(mods), 18 + len(mods) + len(syms), 18 + len(mods) + len(syms), 0)
    lang, seg = b"C\0", struct.pack("<2H", 1, 2)
    body = lang + seg + head + mods + syms
    return b"MZ program" + body + struct.pack("<H4BHHI", 0x8386, major, 0, 1, 0, len(lang), len(seg), len(body) + 14)


assert symbols(section()) == [(1, 0x10, "a.c", CODE, "main_"), (2, 0x20, "b.c", DATA, "_x")]
assert [s.kind for s in symbols(section(2))] == [0, 0]
assert symbols(b"MZ" + bytes(100)) == [] and symbols(b"") == []
try:
    symbols(section(cut=1))
except ValueError:
    pass
else:
    raise AssertionError("a cut table must not read")
print("watcom_sym: ok")
