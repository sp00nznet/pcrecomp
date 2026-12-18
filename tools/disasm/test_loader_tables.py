#!/usr/bin/env python3
"""disasm32's data scan skips the PE's own tables (#286).

An import lookup entry and a resource data entry hold RVAs, which read as VAs
land in a big image's code range. loader_tables lists those tables, and
find_data_code_pointers no longer reads a pointer out of them; relocated_values
is what the scan keeps where the image has relocations.

Run: python3 tools/disasm/test_loader_tables.py
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from disasm32 import Disassembler  # noqa: E402


class Sec:
    def __init__(self, name, va, raw_off, raw_size, is_code):
        self.name, self.virtual_address = name, va
        self.raw_offset, self.raw_size = raw_off, raw_size
        self.virtual_size, self.is_code = raw_size, is_code


BASE = 0x400000
pe = bytearray(0x800)
struct.pack_into('<I', pe, 0x3C, 0x40)
pe[0x40:0x44] = b'PE\0\0'
opt = 0x40 + 24
pe[opt:opt + 2] = b'\x0b\x01'
struct.pack_into('<I', pe, opt + 92, 16)
struct.pack_into('<II', pe, opt + 96 + 8 * 1, 0x2000, 40)       # imports
struct.pack_into('<II', pe, opt + 96 + 8 * 2, 0x2100, 0x40)     # resources
# .text at RVA 0x1000 (file 0x200), .rdata at RVA 0x2000 (file 0x400)
rd = 0x400
struct.pack_into('<5I', pe, rd, 0x2028, 0, 0, 0x2050, 0x2030)   # one descriptor
struct.pack_into('<I', pe, rd + 0x28, 0x2040)                   # ILT: Foo
struct.pack_into('<I', pe, rd + 0x30, 0x2040)                   # IAT: Foo
pe[rd + 0x40:rd + 0x46] = b'\0\0Foo\0'
pe[rd + 0x50:rd + 0x56] = b'x.dll\0'
struct.pack_into('<I', pe, rd + 0x110, 0x1010)                  # a resource's OffsetToData
struct.pack_into('<I', pe, rd + 0x200, BASE + 0x1000)           # a real pointer, outside them
struct.pack_into('<I', pe, rd + 0x204, BASE + 0x1008)           # a float's bytes that read as one
struct.pack_into('<II', pe, opt + 96 + 8 * 5, 0x2300, 12)       # relocations: one block
struct.pack_into('<IIHH', pe, rd + 0x300, 0x2000, 12, 0x3200, 0)  # HIGHLOW at 0x2200, then padding

d = Disassembler(bytes(pe), BASE, [Sec('.text', 0x1000, 0x200, 0x200, True),
                                   Sec('.rdata', 0x2000, 0x400, 0x400, False)])
t = d.loader_tables()


def skipped(va):
    return any(lo <= va < hi for lo, hi in t)


for va, what in ((0x402000, 'the descriptor'), (0x402028, 'the lookup table'), (0x402030, 'the address table'),
                 (0x402042, 'the hint/name'), (0x402050, 'the DLL name'), (0x402110, 'a resource entry')):
    assert skipped(va), what
assert not skipped(0x402200), 'data past the tables is scanned'
assert d.relocated_values() == {BASE + 0x1000}, 'only the relocated dword is a pointer'
# No PE header (demo()'s fake images): nothing skipped, nothing raised.
assert Disassembler(b'\0' * 0x400, BASE, []).loader_tables() == []
print('test_loader_tables: ok')
