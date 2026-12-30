"""NE selector comparisons in Win16 code. Run with python tools/lift/test_ne_cmp.py."""
import unittest

from ne_lift import Decoder, NELifter
from ne_parse import NEHeader, Relocation, Segment


def lift(data, *fixups):
    # Start away from file offset zero. Relocation chain links are segment-relative.
    seg = Segment(3, 0x200, len(data), 0, len(data), data, list(fixups))
    lifter = NELifter(NEHeader(segments=[seg]), seg)
    decoder = Decoder(data, base_offset=seg.file_offset)
    while decoder.pos < len(data):
        lifter.lift_instruction(decoder.decode_one(), seg.file_offset)
    return [s.split('/*')[0].strip() for s in lifter.output]


class SelectorCmp(unittest.TestCase):
    def test_link_and_terminator(self):
        # cmp dx, SEG_3 / cmp ax, SEG_3. The first immediate points to the second.
        lines = lift(bytes.fromhex('81 fa 05 00 3d ff ff'), Relocation(2, 0, 2, target_seg=3))
        self.assertEqual(lines, ['flags_cmp16(cpu, cpu->dx, SEG_3);',
                                 'flags_cmp16(cpu, cpu->ax, SEG_3);'])

    def test_constant(self):
        self.assertEqual(lift(bytes.fromhex('3d ff ff')), ['flags_cmp16(cpu, cpu->ax, 0xFFFF);'])

    def test_memory_displacement(self):
        # cmp word [1234h], 7. The displacement is the only fixup.
        lines = lift(bytes.fromhex('81 3e ff ff 07 00'), Relocation(5, 0, 2, target_seg=3, target_off=0x1234))
        self.assertEqual(lines, ['flags_cmp16(cpu, mem_read16(cpu, cpu->ds, 0x1234), 0x7);'])

    def test_address_and_immediate(self):
        lines = lift(bytes.fromhex('81 3e ff ff ff ff'),
                     Relocation(5, 0, 2, target_seg=3, target_off=0x1234),
                     Relocation(2, 0, 4, target_seg=3))
        self.assertEqual(lines, ['flags_cmp16(cpu, mem_read16(cpu, cpu->ds, 0x1234), SEG_3);'])


if __name__ == '__main__':
    unittest.main()
