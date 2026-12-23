#!/usr/bin/env python3
"""disasm32's decode cache changes no catalog, and is off unless asked for.

A body entered at its start and in its middle, a call, a loop, a memory
operand and a window that ends inside an instruction: the same instructions,
with the cache and without.

Run: python3 tools/disasm/test_decode_cache.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from disasm32 import Disassembler  # noqa: E402


class Sec:
    def __init__(self, name, va, raw_off, raw_size, is_code):
        self.name, self.virtual_address = name, va
        self.raw_offset, self.raw_size = raw_off, raw_size
        self.virtual_size, self.is_code = raw_size, is_code


BASE = 0x400000
code = bytes.fromhex('558bec' '8b4508' '8b0c8500104000' 'e80e000000' '4875fd' '8d440810' '5dc3').ljust(0x20, b'\xcc') \
    + bytes.fromhex('b801000000' 'c3')
pe = bytearray(0x400)
pe[0x200:0x200 + len(code)] = code


def make(cache):
    d = Disassembler(bytes(pe), BASE, [Sec('.text', 0x1000, 0x200, 0x200, True)])
    if cache:
        d.enable_decode_cache()
    return d


def ops(insn):
    return [(o.type, o.imm if o.type == 2 else None,
             (o.mem.base, o.mem.index, o.mem.scale, o.mem.disp) if o.type == 3 else None) for o in insn.operands]


def walk(d, va, n):
    return [(i.address, i.size, i.mnemonic, i.op_str, bytes(i.bytes), ops(i)) for i in d.disassemble_at(va, n)]


plain, cached = make(False), make(True)
assert plain._decoded is None, 'off unless asked for'
for va, n in ((0x401000, 0x40), (0x401003, 0x40), (0x401000, 0x40), (0x401000, 5), (0x401006, 3), (0x401020, 0x10)):
    a, b = walk(plain, va, n), walk(cached, va, n)
    assert a == b, (hex(va), n, a, b)
assert walk(cached, 0x401000, 0x40), 'something was decoded'


def catalog(d):
    found = d.find_functions(0x401000, 0x401200, {}, seeds={0x401000, 0x401003}, release_operands=True)
    return repr(sorted(found.items()) if isinstance(found, dict) else found)


assert catalog(make(False)) == catalog(make(True))
print('test_decode_cache: ok')
