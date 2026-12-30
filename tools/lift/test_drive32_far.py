"""drive32 must dispatch both arms of a branch beyond the extent limit.

Run with python tools/lift/test_drive32_far.py. No retail image needed.
"""
import gc
import json
import struct
import tempfile
from pathlib import Path

from drive32 import EXTENT_REACH, lift_image


def image(path):
    """A PE32 with one code section. Only the jump stubs are catalogued."""
    size = 2 * EXTENT_REACH + 0x1000
    buf = bytearray(0x200 + size)
    buf[:2] = b'MZ'
    struct.pack_into('<I', buf, 0x3c, 0x80)
    struct.pack_into('<4sHHIIIHH', buf, 0x80, b'PE\0\0', 0x14c, 1, 0, 0, 0, 224, 0x102)
    struct.pack_into('<H', buf, 0x98, 0x10b)
    struct.pack_into('<6I', buf, 0x98 + 16, 0x1000, 0x1000, 0, 0x400000, 0x1000, 0x200)
    struct.pack_into('<II', buf, 0x98 + 56, size + 0x1000, 0x200)
    struct.pack_into('<8sIIII12xI', buf, 0x98 + 224,
                     b'.text', size, 0x1000, size, 0x200, 0x60000020)
    # jmp exactly to the cap, then a conditional branch beyond the next cap.
    struct.pack_into('<Bi', buf, 0x200, 0xe9, EXTENT_REACH - 5)
    struct.pack_into('<BBiB', buf, 0x200 + EXTENT_REACH, 0x0f, 0x84, EXTENT_REACH + 16 - 6, 0xc3)
    buf[0x200 + 2 * EXTENT_REACH + 16] = 0xc3
    # Two more stubs land just inside their window. One falls through
    # at the cap. The other hits the cap midway through the next mov.
    for pos, left in ((0x40, 0), (0x80, 2)):
        stub = 0x200 + pos
        dst = stub + EXTENT_REACH - left
        struct.pack_into('<Bi', buf, stub, 0xe9, dst - 1 - (stub + 5))
        struct.pack_into('<BBIB', buf, dst - 1, 0x90, 0xb8, 7, 0xc3)
    path.write_bytes(buf)


with tempfile.TemporaryDirectory() as tmp:
    img, cat, out = (Path(tmp) / f for f in ('stub.exe', 'functions.json', 'gen'))
    image(img)
    start = 0x401000
    roots = [start, start + 0x40, start + 0x80]
    cat.write_text(json.dumps({'functions': [{'address': a} for a in roots]}))
    stats, entries = lift_image(str(img), str(cat), str(out))
    gc.collect()  # Release pefile mappings before removing the directory on Windows.
    assert not stats['errors'] and not stats['unimplemented'], stats
    cap = start + EXTENT_REACH
    assert entries == roots + [cap, cap + 0x40, cap + 0x7e, cap + EXTENT_REACH + 16], entries
    assert stats['added'] == 4 and not stats['no_terminator'], stats
print('ok')
