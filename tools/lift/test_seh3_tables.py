"""SEH3 tables can touch, and the compiler can schedule a load before linking FS.

Run with python tools/lift/test_seh3_tables.py. No PE image needed.
"""
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'disasm'))
import disasm32  # noqa: E402
from eh32 import frame  # noqa: E402

md = Cs(CS_ARCH_X86, CS_MODE_32)
mem = bytearray(0x4000)


def read(va, size):
    return bytes(mem[va:va + size])


def install(va, table, load):
    # mov eax,fs:[0]; push ebp; mov ebp,esp; push -1; push table;
    # push handler; push eax; [load an argument]; mov fs:[0],esp
    code = (bytes.fromhex('64a100000000558bec6aff68') + struct.pack('<I', table)
            + bytes.fromhex('680018000050' + load + '64892500000000'))
    mem[va:va + len(code)] = code
    return list(md.disasm(code, va))


first = install(0x1000, 0x3000, '8b5518')   # mov edx,[ebp+0x18]
second = install(0x1100, 0x3024, '')
# Two top-level blocks in one table are legal. Only a separate table
# reference distinguishes the last, adjacent top-level block.
for i, (outer, flt, handler) in enumerate([(-1, 0, 0x1400), (0, 0x1410, 0x1420),
                                          (-1, 0x1430, 0x1440), (-1, 0x1510, 0x1520)]):
    struct.pack_into('<iII', mem, 0x3000 + i * 12, outer, flt, handler)
    if flt:
        mem[handler:handler + 3] = bytes.fromhex('8b65e8')   # mov esp,[ebp-0x18]

# Trailing data shaped like another level, but outside the image.
struct.pack_into('<iII', mem, 0x3030, 0, 0x80000000, 0x4147ffff)
resume = set()
entries = disasm32.seh_entries(read, 0x1000, 0x2000, resume)
assert entries == {0x1400, 0x1410, 0x1430, 0x1510}, entries
assert resume == {0x1420, 0x1440, 0x1520}, resume
early = set()
tables = disasm32.seh_tables(read(0x1000, 0x1000), 0x1000, early)
assert early == {0x1000, 0x1100}, early
assert tables == {0x3000, 0x3024}, tables
assert frame(md, read, first, tables=tables) == ({0x1420, 0x1440}, 4)
assert frame(md, read, second, tables=tables) == ({0x1520}, 4)
for load in ('8b6518', '8b6d18', '83ec08'):  # clobber esp, ebp or allocate stack
    assert frame(md, read, install(0x1200, 0x3000, load), tables=tables) is None
# Padding and a vtable after a table are not a nested level: both methods
# stay out of the resume points, which the data scan never makes functions.
struct.pack_into('<iII', mem, 0x3030, 0, 0x1600, 0x1610)
mem[0x1610:0x1614] = bytes.fromhex('565768c3')     # push esi; push edi; ...
resume = set()
entries = disasm32.seh_entries(read, 0x1000, 0x2000, resume)
assert 0x1600 not in entries and 0x1610 not in resume, (entries, resume)
assert frame(md, read, second, tables=tables) == ({0x1520}, 4)
print('ok')
