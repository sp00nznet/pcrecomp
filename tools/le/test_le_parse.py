"""le_parse on a hand-built LE: objects placed, fixups applied, PE wrap readable.

The image is the smallest thing that exercises the format's two traps: the
page map's 24-bit big-endian page number, and fixups stored per page with a
page-relative source. One code object with a function and a two-entry jump
table (fixups 4 bytes apart, so they seed functions), and one data object
with a pointer to the function.

Run: py -3 tools/le/test_le_parse.py
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from le_parse import (  # noqa: E402
    LEError, LEImage, code_pointers, relocated_callbacks, relocated_immediates,
    relocated_stores, to_pe, watcom_destructors,
)

PAGE = 0x1000


def build():
    # Object 1 (code, linked at 0x10000): ret at +0, ret at +0x10, then a
    # table at +0x20 holding obj1+0 and obj1+0x10. Object 2 (data, linked at
    # 0x20000): a pointer to obj1+0x10.
    code = bytearray(PAGE)
    code[0] = code[0x10] = 0xC3
    data = bytearray(PAGE)
    hdr, objtab = 0x40, 0xC4
    pagemap = objtab + 2 * 24
    fixpage = pagemap + 2 * 4
    fixrec = fixpage + 3 * 4

    def rec(src_off, obj, off):     # 32-bit offset, internal, 8-bit object, 16-bit offset
        return struct.pack("<BBhBH", 0x07, 0x00, src_off, obj, off)
    page1 = rec(0x20, 1, 0) + rec(0x24, 1, 0x10)
    page2 = rec(0x00, 1, 0x10)
    loader_end = fixrec + len(page1) + len(page2)
    data_pages = (hdr + loader_end + 0x1FF) & ~0x1FF

    le = bytearray(loader_end)
    le[0:2] = b"LE"
    u32 = lambda o, v: struct.pack_into("<I", le, o, v)
    u32(0x14, 2)                              # pages
    u32(0x18, 1); u32(0x1C, 0)                # eip = obj1:0
    u32(0x20, 2); u32(0x24, 0x100)            # esp = obj2:0x100
    u32(0x28, PAGE); u32(0x2C, PAGE)          # page size, last page size
    u32(0x40, objtab); u32(0x44, 2)
    u32(0x48, pagemap)
    u32(0x68, fixpage); u32(0x6C, fixrec)
    u32(0x80, data_pages)
    struct.pack_into("<6I", le, objtab, PAGE, 0x10000, 0x2005, 1, 1, 0)
    struct.pack_into("<6I", le, objtab + 24, PAGE, 0x20000, 0x2003, 2, 1, 0)
    le[pagemap:pagemap + 8] = bytes([0, 0, 1, 0, 0, 0, 2, 0])   # big-endian page numbers
    struct.pack_into("<3I", le, fixpage, 0, len(page1), len(page1) + len(page2))
    le[fixrec:fixrec + len(page1) + len(page2)] = page1 + page2

    mz = bytearray(hdr)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, hdr)
    out = mz + le
    out += b"\0" * (data_pages - len(out))
    return bytes(out + code + data)


def main():
    le = LEImage(build())
    bad = 0

    def check(what, ok):
        nonlocal bad
        if not ok:
            print("FAIL", what)
            bad += 1

    # A partial MZ page followed by two BW modules. Ignore decoy signatures.
    loader = b"MZ" + struct.pack("<HH", 80, 1) + bytes(74)
    bw = b"BW" + struct.pack("<HH", 8, 1) + b"MZLE" + bytes(510)
    nested = LEImage.from_dos4g(loader + bw * 2 + build())
    check("bound DOS/4G image", nested.build(0x400000) == le.build(0x400000))
    for invalid in (loader + b"BW", loader + b"BW" + bytes(4), loader + bw[:-1]):
        try:
            LEImage.from_dos4g(invalid)
        except LEError:
            continue
        check("reject bad BW module", False)

    img, lo, objs, relocs = le.build(0x400000)
    r32 = lambda va: struct.unpack_from("<I", img, va - lo)[0]
    check("objects moved to the base", objs[0]["addr"] == 0x400000 and objs[1]["addr"] == 0x410000)
    check("entry follows the move", le.entry(objs) == 0x400000)
    check("table fixups applied", r32(0x400020) == 0x400000 and r32(0x400024) == 0x400010)
    check("data fixup applied", r32(0x410000) == 0x400010)
    check("code bytes kept", img[0] == 0xC3 and img[0x10] == 0xC3)
    check("table entries seed functions", code_pointers(objs, relocs, img, lo) == [0x400000, 0x400010])

    stores = bytes.fromhex("c7 00 10004000 c7 84 88 00004100 20004000 b8 30004000")
    sites = [{"at": lo + i, "target": struct.unpack_from("<I", stores, i)[0], "type": 7}
             for i in (2, 9, 13, 18)]
    check("relocated stores ignore displacement and register immediate",
          list(relocated_stores(stores, lo, sites, lo, lo + len(stores))) ==
          [(lo + 2, 0x400010), (lo + 13, 0x400020)])
    check("store outside interval", not list(relocated_stores(stores, lo, sites, lo + 1, lo + 16)))

    code = bytes.fromhex("68 10004000 b8 20004000 bf 30004000 a1 40004000 68 50004000")
    sites = [{"at": lo + i, "target": struct.unpack_from("<I", code, i)[0], "type": 7}
             for i in (1, 6, 11, 16, 21)]
    sites[-1]["type"] = 8  # Relative, even though the preceding byte matches.
    check("push and register immediates only",
          list(relocated_immediates(code, lo, sites, lo, lo + len(code))) ==
          [(lo + 1, 0x400010), (lo + 6, 0x400020), (lo + 11, 0x400030)])
    check("opcode and operand inside interval",
          list(relocated_immediates(code, lo, sites, lo + 1, lo + 14)) == [(lo + 6, 0x400020)])
    check("immediate at interval end",
          list(relocated_immediates(code, lo, sites, lo + 10, lo + 15)) == [(lo + 11, 0x400030)])
    try:
        list(relocated_immediates(code, lo, sites, lo, lo + len(code) + 1))
    except ValueError:
        pass
    else:
        check("reject invalid immediate interval", False)

    # Immediate arguments, a stored callback, an out-of-code target and
    # a vtable address. Only the vtable slot has its own OFF32 fixup.
    calls = bytes.fromhex("68 1f004000 b8 18004000 c7 01 1e004000 68 20004000")
    calls += bytes(3) + struct.pack("<I", lo + 30) + bytes(4)
    fixups = [{"at": lo + i, "target": struct.unpack_from("<I", calls, i)[0], "type": 7}
              for i in (1, 6, 12, 17, 24)]
    check("callback arguments and stores exclude slots and data",
          relocated_callbacks(calls, lo, iter(fixups), lo, lo + 32) == [lo + 30, lo + 31])
    check("callback source starts at instruction",
          relocated_callbacks(calls, lo, fixups, lo + 1, lo + 32) == [lo + 30])

    # One entry in the first list, two in the second, same tag. The
    # last pair ends exactly at the code boundary. Repeat a callback.
    end = lo + 36
    records = bytearray(struct.pack("<10I", 0, 3, lo, end, 3, lo + 1, end, lo, end + 1, 0))
    pairs = [{"at": lo + i, "target": struct.unpack_from("<I", records, i)[0], "type": 7}
             for i in (8, 12, 20, 24, 28, 32)]
    lists = [(lo + 4, 1), (lo + 16, 2)]
    check("Watcom tag and lengths are independent",
          watcom_destructors(records, lo, pairs, end, lists) == [lo, lo + 1])
    for label, image, sites, tables in (
            ("missing object fixup", records, pairs[:-1], lists),
            ("relative callback", records, [dict(pairs[0], type=8)] + pairs[1:], lists),
            ("bad tag", bytes(40), pairs, lists),
            ("truncated list", records, pairs, [(lo + 16, 3)]),
            ("negative offset", records, pairs, [(lo - 4, 1)]),
            ("empty list", records, pairs, [(lo + 4, 0)])):
        try:
            watcom_destructors(image, lo, sites, end, tables)
        except ValueError:
            continue
        check("reject " + label, False)
    for i, value in ((8, end), (12, lo), (12, lo + len(records))):
        copy = records[:]
        struct.pack_into("<I", copy, i, value)
        sites = [dict(r, target=value) if r["at"] == lo + i else r for r in pairs]
        try:
            watcom_destructors(copy, lo, sites, end, lists)
        except ValueError:
            continue
        check("reject out-of-range destructor pair", False)

    pe = to_pe(img, lo, objs, relocs, le.entry(objs))
    e = struct.unpack_from("<I", pe, 0x3C)[0]
    base, = struct.unpack_from("<I", pe, e + 0x18 + 28)
    ep, = struct.unpack_from("<I", pe, e + 0x18 + 16)
    check("PE signature", pe[e:e + 4] == b"PE\0\0")
    check("PE entry point", base + ep == 0x400000)

    linked, *_ = le.build(None)
    check("default keeps the linker's bases", struct.unpack_from("<I", linked, 0x20)[0] == 0x10000)

    print("%s: %d failed" % ("FAIL" if bad else "ok", bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
