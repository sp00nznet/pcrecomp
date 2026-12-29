"""An NE near CALL and RET must agree on the number of bytes saved for IP.

Run with python tools/lift/test_ne_call_width.py. No game data needed.
"""

import unittest
from unittest.mock import patch

import ne_lift
from ne_lift import Decoder, NEHeader, NELifter, Segment


def emit(code, use32, identity=False):
    """Decode an actual instruction, including the defaults of its segment."""
    raw = bytes.fromhex(code)
    seg = Segment(1, 0, len(raw), 0x2000 if use32 else 0, len(raw), raw)
    ins = Decoder(raw, use32=seg.use32).decode_one()
    with patch.object(ne_lift, '_IDENTITY', identity):
        lift = NELifter(NEHeader(segments=[seg]), seg)
        lift.output, lift.indent, lift.labels_emitted = [], 1, set()
        lift.lift_instruction(ins, 0)
        return '\n'.join(lift.output)


class NearCallTests(unittest.TestCase):
    def check_pair(self, use32, override, width):
        prefix = '66 ' if override else ''
        rel = '01 00 00 00' if width == 4 else '01 00'
        for identity in (False, True):
            with self.subTest(use32=use32, override=override, identity=identity):
                call = emit(prefix + 'E8 ' + rel, use32, identity)
                self.assertIn('push%d(cpu,' % (8 * width), call)
                for ret, args in [('C3', 0), ('C2 06 00', 6)]:
                    out = emit(prefix + ret, use32, identity)
                    self.assertRegex(out, r'cpu->sp \+= (?:0x)?%X;' % (width + args))
                    self.assertEqual('cpu->ret_ip =' in out, identity)

    def test_use32(self):
        self.check_pair(True, False, 4)

    def test_use16(self):
        self.check_pair(False, False, 2)

    def test_overrides(self):
        self.check_pair(True, True, 2)
        self.check_pair(False, True, 4)

    def test_call_next(self):
        for use32, word, width in [(False, '00 00', 16), (True, '00 00 00 00', 32)]:
            out = emit('E8 ' + word, use32)
            self.assertIn('push%d(cpu,' % width, out)
            self.assertNotIn('seg001_', out)


if __name__ == '__main__':
    unittest.main()
