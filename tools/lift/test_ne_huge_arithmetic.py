"""NE huge-pointer arithmetic on a non-additive OFFSET16 import chain.

Run with python tools/lift/test_ne_huge_arithmetic.py.
"""

import unittest
from unittest.mock import patch

import ne_lift
from ne_lift import Decoder, NEHeader, NELifter, Segment, win16
from ne_parse import Relocation


def lift(code, at=2, *, module='KERNEL', ordinal=114, additive=False):
    raw = bytes.fromhex(code)
    fix = Relocation(5, 5 if additive else 1, at, module_idx=1,
                     ordinal=ordinal, additive=additive)
    seg = Segment(1, 0, len(raw), 0, len(raw), raw, [fix])
    ne = NEHeader(segments=[seg], module_names=[module])
    ne_lift.apply_huge_fixups(ne)
    lf = NELifter(ne, seg)
    lf.output, lf.indent, lf.labels_emitted = [], 1, set()
    decoder = Decoder(seg.data)
    while decoder.pos < len(raw):
        lf.lift_instruction(decoder.decode_one(), 0)
    return '\n'.join(lf.output), seg.data


class Arithmetic(unittest.TestCase):
    def test_chain_including_terminator(self):
        # add cx, link ; sub ax, link ; and bx, end
        raw = '81 C1 05 00 2D 09 00 81 E3 FF FF'
        for step in [1, 8]:
            with self.subTest(step=step), patch.object(win16, 'SELECTOR_STEP', step):
                out, data = lift(raw)
                self.assertIn('flags_add16(cpu, cpu->cx, 0x%X)' % step, out)
                self.assertIn('flags_sub16(cpu, cpu->ax, 0x%X)' % step, out)
                self.assertIn('cpu->bx & 0x%X;' % step, out)
                self.assertEqual(data, bytes.fromhex(raw))

    def test_shift(self):
        with patch.object(win16, 'SELECTOR_STEP', 8):
            out, _ = lift('05 FF FF', 1, ordinal=113)
            self.assertIn('flags_add16(cpu, cpu->ax, 0x3)', out)

    def test_addend_once(self):
        with patch.object(win16, 'SELECTOR_STEP', 1):
            out, _ = lift('05 07 00', 1, additive=True)
            self.assertIn('flags_add16(cpu, cpu->ax, 0x8)', out)

    def test_distinct_operand_and_imports(self):
        # add word [disp16], 7 with a fixup only on the displacement
        out, _ = lift('81 06 FF FF 07 00')
        self.assertIn(', 0x7)', out)
        for other in [dict(module='USER'), dict(ordinal=116)]:
            out, _ = lift('81 C1 FF FF', **other)
            self.assertIn('flags_add16(cpu, cpu->cx, 0xFFFF)', out)


if __name__ == '__main__':
    unittest.main()
