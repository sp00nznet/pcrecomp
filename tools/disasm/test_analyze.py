#!/usr/bin/env python3
"""Input validation tests for the 16-bit DOS MZ analyzer.

Run: python3 tools/disasm/test_analyze.py
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import Analyzer, link_overlay_stubs, load_com, load_mz, mz_far_pointers  # noqa: E402
from analyze import load_mz_overlays, relocated_far_immediates, relocated_far_tables  # noqa: E402
from analyze import link_mz_overlays, load_dos, place_mz_overlays  # noqa: E402
from analyze import mz_pushed_far_pointers  # noqa: E402
from analyze import relocated_far_calls, relocated_far_pointers  # noqa: E402


def mz_image(*, signature=b'MZ', pages=1, last_page=64, header_paras=2,
             size=64):
    data = bytearray(size)
    if size >= 2:
        data[:2] = signature
    if size >= 10:
        struct.pack_into('<HHH', data, 2, last_page, pages, 0)
        struct.pack_into('<H', data, 8, header_paras)
    return bytes(data)


def rejects(data, message):
    try:
        Analyzer(data)
    except ValueError as exc:
        assert message in str(exc), (message, str(exc))
    else:
        raise AssertionError(f'expected ValueError containing {message!r}')


def test_load_com():
    code = b'\xCD\x20'
    assert load_com(code, 0x123) == (bytes(256) + code, 0x123, 0xFFFE, 0x123, 0x100)
    assert len(load_com(bytes(0xFF00), 1)[0]) == 0x10000
    for size in (0, 0xFF01):
        try:
            load_com(bytes(size), 1)
        except ValueError as exc:
            assert 'COM' in str(exc)
        else:
            raise AssertionError(size)


def test_load_dos():
    assert load_dos(b'MZ', 1, com=True, entry=(1, 256)) == (bytes(256) + b'MZ', 1, 0xfffe)
    assert load_dos(mz_image(), 2, entry=(2, 0)) == (bytes(32), 2, 0)
    for entry in [(1, 0), (2, 1)]:
        try:
            load_dos(mz_image(), 2, entry=entry)
        except ValueError as exc:
            assert 'got 0002:0000' in str(exc)
        else:
            raise AssertionError(entry)


def test_far_pointers():
    # An independent segment at zero, then two pointers straddling a
    # paragraph boundary. Table order differs from image order.
    exe = bytearray(mz_image(last_page=80, header_paras=3, size=80) + b'overlay')
    struct.pack_into('<H', exe, 6, 3)
    struct.pack_into('<H', exe, 24, 28)
    struct.pack_into('<6H', exe, 28, 0, 0, 4, 1, 0, 1)
    struct.pack_into('<4H', exe, 48 + 14, 7, 1, 9, 0xFFFF)
    image = load_mz(exe, 0x100)[0]
    assert list(Analyzer(exe).relocation_sites()) == [0, 20, 16]
    assert list(mz_far_pointers(exe, image, 0, 22)) == [(0xFF, 9), (0x101, 7)]
    assert list(mz_far_pointers(exe, image, 14, 18)) == [(0x101, 7)]
    assert not list(mz_far_pointers(exe, image, 15, 21))
    for data, start, end in [(image, -1, 22), (image, 14, 33), (image[1:], 14, 18)]:
        try:
            list(mz_far_pointers(exe, data, start, end))
        except ValueError as exc:
            assert 'range' in str(exc)
        else:
            raise AssertionError((start, end))


def test_unpacked_relocations():
    # Relocations from an unpacker, with no MZ header. The last CALL lacks
    # a relocation and the JMP shares the CALL's pointer format.
    image = bytes.fromhex('9a 3412 7856 ea bc9a f0de 9a 0100 0200')
    sites = [8, 0, 3]
    target = (0x5678, 0x1234)
    assert list(relocated_far_pointers(image, iter(sites), 0, len(image))) == [
        (6, (0xDEF0, 0x9ABC)), (1, target)]
    assert list(relocated_far_calls(image, sites, 0, len(image))) == [(0, target)]
    assert list(relocated_far_calls(image, sites, 0, 5)) == [(0, target)]
    assert not list(relocated_far_calls(image, sites, 1, 5))  # opcode outside
    assert not list(relocated_far_calls(image, sites, 0, 4))  # split segment
    assert not list(relocated_far_calls(bytes.fromhex('0100 0200 9a'), [2], 0, 5))
    for bad in (-1, len(image) - 1):
        try:
            list(relocated_far_pointers(image, [bad], 0, len(image)))
        except ValueError as exc:
            assert 'outside image' in str(exc)
        else:
            raise AssertionError(bad)


def test_far_tables():
    # Unsorted and duplicate sites, overlapping pairs and a gap between runs.
    image = bytes.fromhex('01 1000 1100 2000 2200 3000 3300 00000000 4000 4400')
    sites = (19, 7, 11, 3, 7)
    table = [(1, ((0x11, 0x10), (0x22, 0x20), (0x33, 0x30)))]
    assert list(relocated_far_tables(image, iter(sites), 0, 21, min_count=2)) == table
    assert list(relocated_far_tables(image, sites, 1, 13, min_count=3)) == table
    assert not list(relocated_far_tables(image, sites, 2, 13, min_count=3))
    assert not list(relocated_far_tables(image, sites, 1, 12, min_count=3))
    try:
        list(relocated_far_tables(image, sites, 0, 21, min_count=0))
    except ValueError as exc:
        assert 'positive' in str(exc)
    else:
        raise AssertionError('invalid run length')


def test_far_immediates():
    image = bytes.fromhex('b9 3412 ba 7856 b8 0200 ba 0300 bb 0100 ba 0200')
    assert list(relocated_far_immediates(image, [4, 10, 16], cx_dx=True)) == [
        (4, 'cx_dx', (0x5678, 0x1234)), (10, 'ax_dx', (3, 2))]
    for raw, at, form in [
        ('68 7856 68 3412', 1, 'push'),
        ('b8 3412 ba 7856', 4, 'ax_dx'),
        ('c7 46 fe 3412 c7 46 00 7856', 8, 'store'),
        ('26 c7 47 02 3412 26 c7 47 04 7856', 10, 'store'),
    ]:
        image = bytes.fromhex(raw)
        assert list(relocated_far_immediates(image, [at])) == [(at, form, (0x5678, 0x1234))]
        assert not list(relocated_far_immediates(image, [0]))
    for raw, at in [
        ('68 7856 68 34', 1),                         # missing offset byte
        ('b9 3412 ba 7856', 4),                      # CX instead of AX
        ('c7 46 08 3412 c7 47 0a 7856', 8),          # different bases
        ('c7 46 08 3412 c7 46 0c 7856', 8),          # nonadjacent words
        ('c7 46 7e 3412 c7 46 80 7856', 8),          # signed disp8 wrap
        ('2e c7 44 08 3412 26 c7 44 0a 7856', 10),   # different segments
        ('c7 44 08 3412 26 c7 44 0a 7856', 9),      # missing prefix
        ('26 c7 44 08 3412 c7 44 0a 7856', 9),      # only first store prefixed
    ]:
        assert not list(relocated_far_immediates(bytes.fromhex(raw), [at])), raw


def test_pushed_far_pointers():
    # Relocate the pushed segment and the far callee. A matching sequence
    # without a relocated argument is not evidence of a pointer.
    exe = bytearray(mz_image(last_page=96, header_paras=3, size=96))
    struct.pack_into('<H', exe, 6, 4)
    struct.pack_into('<H', exe, 24, 28)
    struct.pack_into('<8H', exe, 28, 0, 0, 3, 0, 11, 0, 14, 2)
    exe[50:61] = bytes.fromhex('68 0200 68 3412 9a 7856 0100')
    exe[61:72] = bytes.fromhex('68 0201 68 3412 9a 7856 0101')
    image = load_mz(exe, 0x100)[0]
    targets = {(0x101, 0x5678)}
    assert list(mz_pushed_far_pointers(exe, image, targets)) == [(0x102, 0x1234)]
    assert not list(mz_pushed_far_pointers(exe, image, [(0x100, 0x5678)]))
    assert not list(mz_pushed_far_pointers(exe, image.replace(b'\x9a', b'\xea'), targets))
    try:
        list(mz_pushed_far_pointers(exe, image[:-1], targets))
    except ValueError as exc:
        assert 'image size' in str(exc)
    else:
        raise AssertionError('truncated image')


def test_load_mz():
    data = bytearray(mz_image() + b'overlay')
    struct.pack_into('<H', data, 6, 1)
    struct.pack_into('<6H', data, 14, 2, 0x1234, 0, 7, 1, 28)
    struct.pack_into('<HH', data, 28, 14, 1)
    struct.pack_into('<H', data, 62, 0xFFF0)
    original = bytes(data)
    assert load_mz(data, 0x20) == (bytes(30) + b'\x10\0', 0x22, 0x1234, 0x21, 7)
    assert data == original
    assert load_mz(mz_image(last_page=512, size=512), 0)[0] == bytes(480)
    for pos, value, error in [(24, 26, 'table'), (24, 29, 'table'), (28, 15, 'outside image')]:
        bad = bytearray(data)
        struct.pack_into('<H', bad, pos, value)
        try:
            load_mz(bad, 0x20)
        except ValueError as exc:
            assert error in str(exc), exc
        else:
            raise AssertionError(error)


def test_mz_overlays():
    resident = mz_image().ljust(512, b'\0')
    assert not list(load_mz_overlays(resident, 0))
    # Skip an MZ signature inside the first overlay's payload. The last
    # overlay has no page padding and has its own relocation table.
    first = bytearray(mz_image(pages=2, last_page=0, size=1024))
    first[512:576] = mz_image()
    last = bytearray(mz_image())
    struct.pack_into('<H', last, 6, 1)
    struct.pack_into('<4H', last, 24, 28, 2, 14, 1)
    struct.pack_into('<H', last, 62, 0xFFF0)
    exe = resident + first + last
    assert list(load_mz_overlays(exe, 0x20)) == [
        (bytes(first[32:]), ()), (bytes(30) + b'\x10\0', (30,))]
    for bad in (exe[:-1], resident + b'MZ', resident + mz_image(pages=0),
                resident + mz_image(signature=b'NE')):
        try:
            list(load_mz_overlays(bad, 0))
        except ValueError as exc:
            assert 'MZ' in str(exc)
        else:
            raise AssertionError('malformed overlay')


def test_overlay_origin():
    # Absolute relocation site in a shared overlay window. The stored
    # segment still takes the resident relocation factor.
    part = bytearray(mz_image())
    struct.pack_into('<H', part, 6, 1)
    struct.pack_into('<4H', part, 24, 28, 1, 14, 0x51)
    struct.pack_into('<H', part, 62, 0xfff0)
    raw = mz_image().ljust(512, bytes(1)) + part
    image = bytes(30) + bytes((0x10, 0))
    assert list(load_mz_overlays(raw, 0x20, origin_seg=0x50)) == [(image, (30,))]
    body, segments = place_mz_overlays(raw, 0x20, b'abc', 0x90, origin_seg=0x50)
    assert body == b'abc'.ljust(0x700, bytes(1)) + image
    assert segments == [(0x90, 32)]
    for origin in (-1, 0x10000):
        try:
            list(load_mz_overlays(raw, 0x20, origin_seg=origin))
        except ValueError as exc:
            assert 'relocation origin' in str(exc)
        else:
            raise AssertionError('invalid origin accepted')
    for origin in (0, 0x4f, 0x52):
        try:
            list(load_mz_overlays(raw, 0x20, origin_seg=origin))
        except ValueError as exc:
            assert 'outside image' in str(exc)
        else:
            raise AssertionError('out-of-bounds relocation accepted')


def test_link_overlay_stubs():
    # Two entries share a table index. The intervening one wraps its IP.
    image = (b'\x90\xcd\x3f\x01\0\x34\x12\xcd\x3f\0\0\xff\xff'
             b'\xcd\x3f\x01\0\x08\0' + struct.pack('<4H', 2, 0x40, 7, 3))

    def resolve(data, start=1, count=3, bias=19, number=23):
        return list(link_overlay_stubs(data, start, count, bias_table=bias,
                                       number_table=number))

    assert resolve(image) == [(1, 3, 0x1274), (7, 7, 1), (13, 3, 0x48)]
    assert resolve(image, count=0) == []
    for args in ((image, -1), (image, 0), (image, 1, -1), (image[:18],),
                 (image[:-1],), (image, 1, 1, -1), (image, 1, 1, 24)):
        try:
            resolve(*args)
        except ValueError:
            pass
        else:
            raise AssertionError('malformed LINK overlay stubs')


def test_link_mz_overlays():
    resident = bytearray(32)
    resident[17:23] = bytes.fromhex('cd3f 0000 0100')
    struct.pack_into('<HH', resident, 0, 2, 2)
    first = mz_image(last_page=33, size=33) + bytes(479)
    exe = mz_image().ljust(512, b'\0') + first + mz_image()
    parts = []

    def link(seg=0x30):
        return link_mz_overlays(exe, 0x20, resident, seg, 17, 1, bias_table=0,
                                number_table=2, on_overlay=lambda p, s: parts.append((p, s)))

    body, roots = link()
    assert parts == [(bytes(1), ()), (bytes(32), ())]
    assert roots == [(0x21, 1)]
    assert body[17:22] == bytes.fromhex('ea 0300 3100')
    assert resident[17:19] == b'\xcd\x3f'
    for seg, number, bias in [(0x21, 2, 2), (0xffff, 2, 2), (0x30, 0, 2),
                              (0x30, 3, 2), (0x30, 1, 0), (0x30, 2, 31)]:
        struct.pack_into('<HH', resident, 0, bias, number)
        try:
            link(seg)
        except ValueError as exc:
            assert 'LINK overlay' in str(exc)
        else:
            raise AssertionError((seg, number, bias))


def test_numbered_link_overlays():
    # File order 300, 2. Two references to the same header are valid.
    resident = bytearray(48)
    struct.pack_into('<4H', resident, 0, 0, 1, 2, 300)
    resident[16:34] = bytes.fromhex('cd3f 0000 0300 cd3f 0100 0400 cd3f 0000 0100')

    def link(first=300, second=2):
        exe = bytearray(mz_image().ljust(512, b'\0') * 2 + mz_image())
        struct.pack_into('<H', exe, 512 + 26, first)
        struct.pack_into('<H', exe, 1024 + 26, second)
        return link_mz_overlays(exe, 0x20, resident, 0x30, 16, 3, bias_table=0,
                                number_table=4, header_numbers=True)

    body, roots = link()
    assert roots == [(0x21, 0), (0x21, 6), (0x21, 12)]
    assert body[16:21] == bytes.fromhex('ea 0300 3200')
    assert body[22:27] == bytes.fromhex('ea 0500 3000')
    assert body[28:33] == bytes.fromhex('ea 0100 3200')
    assert body[:8] == resident[:8] and resident[16:18] == b'\xcd\x3f'
    for numbers, reason in [((300, 0), 'invalid'), ((300, 300), 'duplicate'),
                            ((300, 3), 'invalid')]:
        try:
            link(*numbers)
        except ValueError as exc:
            assert reason in str(exc), (numbers, exc)
        else:
            raise AssertionError(numbers)


def main():
    test_load_com()
    test_load_dos()
    test_link_mz_overlays()
    test_numbered_link_overlays()
    test_far_pointers()
    test_unpacked_relocations()
    test_far_tables()
    test_far_immediates()
    test_pushed_far_pointers()
    test_load_mz()
    test_mz_overlays()
    test_overlay_origin()
    test_link_overlay_stubs()
    # A 32-byte DOS header and 32-byte load module, matching the MZ size rules.
    analyzer = Analyzer(mz_image())
    assert analyzer.hdr_size == 32
    assert analyzer.img_size == 64
    full_page = Analyzer(mz_image(last_page=0, size=512))
    assert full_page.img_size == 512

    rejects(b'MZ', 'truncated MZ header')
    rejects(mz_image(signature=b'NE'), 'not an MZ executable')
    rejects(mz_image(pages=0), 'page count is zero')
    rejects(mz_image(last_page=513), 'exceeds 512')
    rejects(mz_image(header_paras=1), 'under 2 paragraphs')
    rejects(mz_image(pages=1, last_page=16, header_paras=2),
            'header extends past image')
    rejects(mz_image(size=48), 'declared image exceeds file size')

    print('analyze: ok (COM, MZ headers and overlays, relocation and far pointers)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
