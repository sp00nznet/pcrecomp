"""Synthetic 16-bit near calls with a byte-indexed table in DGROUP."""
import struct
import unittest

import ne_codemap
from ne_parse import NEHeader, Relocation, Segment


def sample():
    # cmp bx,8 / jae done / push bp / mov [40h],sp / call [bx+80h] / pop bp / done: ret.
    code = bytes.fromhex('83fb08 730a 55 89264000 ff978000 5d c3'
                         '87f7 40 c3 87f7 48 c3 87f7 41 c3')
    # Normal and reversed operands share tails. The fifth word is unrelated.
    data = bytes(128) + struct.pack('<5H', 18, 22, 16, 20, 26)
    return NEHeader(cs=1, ip=0, auto_data_seg=2, segments=[
        Segment(1, 1, len(code), 0, len(code), code),
        Segment(2, 2, len(data), 1, len(data), data)])


class NearTable(unittest.TestCase):
    def test_promotes_shared_tails_without_walking_any_new_bytes(self):
        for base in (0, 15):
            with self.subTest(base=base):
                ne = sample().renumber(base)
                # A selector fixup immediately before the table ends at its start.
                ne.seg(base + 2).relocations = [Relocation(2, 1, 126, additive=True)]
                result = ne_codemap.build(ne)['1']
                ne.auto_data_seg = 0
                plain = ne_codemap.build(ne)['1']
                self.assertEqual(result['heads'], plain['heads'])
                self.assertEqual(result['code_ranges'], plain['code_ranges'])
                self.assertEqual(set(result['functions']) - set(plain['functions']), {18, 22})
                self.assertNotIn(26, result['functions'])

    def test_requires_the_whole_bounded_call_pattern(self):
        for pos, value in ((2, 7), (2, 0xfe), (3, 0x72), (4, 2), (5, 0x43),
                           (7, 0x1e), (11, 0x9f), (12, 0xff)):
            with self.subTest(pos=pos, value=value):
                ne = sample()
                code = ne.seg(1).data
                ne.seg(1).data = code[:pos] + bytes([value]) + code[pos+1:]
                self.assertFalse({18, 22}.intersection(ne_codemap.build(ne)['1']['functions']))

    def test_rejects_the_whole_table_if_one_word_is_uncertain(self):
        for bad in ('partial', 'middle', 'fixup', 'overlap', 'last', 'address', 'absent', 'code'):
            with self.subTest(bad=bad):
                ne = sample()
                data = ne.seg(2)
                if bad == 'partial':
                    data.data = data.data[:135]
                elif bad == 'middle':
                    data.data = data.data[:134] + struct.pack('<H', 17)
                elif bad == 'fixup':
                    data.relocations = [Relocation(5, 1, 130, additive=True)]
                elif bad == 'overlap':
                    data.relocations = [Relocation(3, 1, 126, additive=True)]
                elif bad == 'last':
                    data.data = data.data[:136]
                    data.relocations = [Relocation(0, 1, 135, additive=True)]
                elif bad == 'address':
                    ne.seg(1).relocations = [Relocation(5, 1, 12, additive=True)]
                elif bad == 'absent':
                    ne.auto_data_seg = 3
                else:
                    ne.auto_data_seg = 1
                self.assertFalse({18, 22}.intersection(ne_codemap.build(ne)['1']['functions']))


if __name__ == '__main__':
    unittest.main()
