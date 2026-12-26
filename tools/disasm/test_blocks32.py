"""Run with python tools/disasm/test_blocks32.py. All images are synthetic."""

import unittest

from blocks32 import audit_switch_tables, discover, interrupt_stubs, watcom_frames, watcom_stack_checks


def decode(code, *offsets):
    data = bytes.fromhex(code)
    return discover(data, 0x1000, 0x1000 + len(data), {0x1000, *(0x1000 + o for o in offsets)})


class Discovery(unittest.TestCase):
    def test_isolated_loop_tails(self):
        # The first jump skips two complete back edges to the second NOP.
        code = bytes.fromhex("90 90 eb 07 eb fb e9 f6 ff ff ff c3")
        end = 0x1000 + len(code)
        self.assertEqual(list(discover(code, 0x1000, end, [0x1000])), [0x1000, 0x100b])
        blocks = discover(code, 0x1000, end, [0x1000], loop_tails_until=end)
        self.assertEqual(list(blocks), [0x1000, 0x1001, 0x1004, 0x1006, 0x100b])
        for a in (0x1004, 0x1006):
            self.assertEqual(blocks[a][0].get_branch_target(), 0x1001)
        # No partial matches, truncated jumps, forward edges or jumps into operands.
        for gap in ("eb fc cc", "eb fc e9", "eb 00", "eb fd", "eb fe"):
            data = bytes.fromhex(gap)
            code = bytes([0xeb, len(data)]) + data + b"\xc3"
            end = 0x1000 + len(code)
            blocks = discover(code, 0x1000, end, [0x1000], loop_tails_until=end)
            self.assertEqual(list(blocks), [0x1000, end - 1])
        with self.assertRaisesRegex(ValueError, "loop tail range"):
            discover(code, 0x1000, end, [0x1000], loop_tails_until=end + 1)

    def test_watcom_frames(self):
        frame = bytes.fromhex("55 89 e5 81 ec 00 01 00 00")
        data = b"\x51\x56" + frame + b"\x50" + frame + frame
        self.assertEqual(list(watcom_frames(data, 0x1000, 0x1000 + len(data))),
                         [0x1000, 0x1015])
        self.assertEqual(list(watcom_frames(data, 0x1000, 0x101d)), [0x1000])
        with self.assertRaises(ValueError):
            list(watcom_frames(data, 0x1000, 0x1020))

    def test_watcom_stack_checks(self):
        data = bytes.fromhex("68 0a 00 00 00 e8 0a 00 00 00 68 10 00 00 00 e8 ec ff ff ff")
        scan = lambda end, addr: list(watcom_stack_checks(data, 0x1000, end, addr))
        self.assertEqual(scan(0x1014, 0x1014), [0x1000])
        self.assertEqual(scan(0x1014, 0x1000), [0x100a])
        self.assertEqual(scan(0x1013, 0x1000), [])
        with self.assertRaises(ValueError):
            scan(0x1015, 0x1000)

    def test_switch_table_audit(self):
        def audit(gap, **options):
            data = b"\xc3" + bytes.fromhex(gap) + b"\x90\xc3"
            end = 0x1000 + len(data)
            blocks = discover(data, 0x1000, end, (0x1000, end - 2))
            audit_switch_tables(data, 0x1000, end - 1, blocks, **options)

        audit("8d4000 00100000 0c100000")
        audit("8d4000 00100000")
        audit("0000")
        for pad in ("", "90", "8bc0", "8d4000", "00", "0000", "000000"):
            audit(pad + " 00100000", unaligned=True)
        with self.assertRaisesRegex(ValueError, "alignment"):
            audit("90 00100000")
        with self.assertRaisesRegex(ValueError, "alignment"):
            audit("cc 00100000", unaligned=True)
        with self.assertRaisesRegex(ValueError, "Missing switch target .*00001002"):
            audit("90 01100000", unaligned=True)
        with self.assertRaisesRegex(ValueError, "Unclassified"):
            audit("8bc0", unaligned=True)
        audit("fe", skip={0x1001})
        audit("123456 00100000", table_starts={0x1001: 0x1004})
        with self.assertRaisesRegex(ValueError, "alignment"):
            audit("123456 00100000")
        with self.assertRaisesRegex(ValueError, "Missing switch target .*00001004"):
            audit("8d4000 01100000")
        for gap in ("8d4000", "8d4000 001000"):
            with self.assertRaisesRegex(ValueError, "Unclassified"):
                audit(gap)
        with self.assertRaisesRegex(ValueError, "Unclassified"):
            audit("123456 00100000", table_starts={0x1001: 0x1000})
        with self.assertRaisesRegex(ValueError, "Invalid audit range"):
            audit_switch_tables(bytes(4), 0x1000, 0x1005, {})

    def test_zero_aligned_switch_tables(self):
        def audit(padding, table):
            code = b"\x90" * (3 - len(padding)) + b"\xc3"
            data = code + padding + table
            end = 0x1000 + len(data)
            blocks = discover(data, 0x1000, end, (0x1000,))
            audit_switch_tables(data, 0x1000, end, blocks)

        target = (0x1000).to_bytes(4, "little")
        for length in (1, 2, 3):
            audit(bytes(length), target * 2)
        with self.assertRaisesRegex(ValueError, "alignment"):
            audit(b"\0\x90", target)
        with self.assertRaisesRegex(ValueError, "Unclassified"):
            audit(bytes(2), target[:-1])
        with self.assertRaisesRegex(ValueError, "Missing switch target"):
            audit(bytes(3), target + (0x1001).to_bytes(4, "little"))

    def test_interrupt_stubs(self):
        for stride in (3, 4):
            code = b"".join(bytes([0xcd, n, 0xc3, 0x90][:stride]) for n in range(256))
            self.assertEqual(interrupt_stubs(code, 0x1000, 0x1000, stride)[-1],
                             0x1000 + 255 * stride)
            padded = code.replace(b"\xcd\x03\xc3", b"\xcc\x90\xc3")
            self.assertEqual(len(interrupt_stubs(padded, 0x1000, 0x1000, stride)), 256)
            with self.assertRaises(ValueError):
                interrupt_stubs(code.replace(b"\xcd\x04", b"\xcc\x90"), 0x1000, 0x1000, stride)
            with self.assertRaises(ValueError):
                interrupt_stubs(code[:-2], 0x1000, 0x1000, stride)

    def test_split_backedge(self):
        blocks = decode("90 90 75 fd c3")
        self.assertEqual(list(blocks), [0x1000, 0x1001, 0x1004])
        self.assertEqual(list(map(len, blocks.values())), [1, 2, 1])

    def test_overlapping_test_and_mov(self):
        # 66 A9 B0 01 tests AX. B0 01 is an alternate entry, MOV AL,1.
        blocks = decode("66 a9 b0 01 90 c3", 2)
        self.assertEqual(list(blocks), [0x1000, 0x1002, 0x1004])
        self.assertEqual([b[0].mnemonic for b in blocks.values()], ["test", "mov", "nop"])

    def test_call_target_and_return_address(self):
        self.assertEqual(list(decode("e8 01 00 00 00 c3 c3")), [0x1000, 0x1005, 0x1006])
        self.assertEqual(list(decode("ff 20")), [0x1000])

    def test_call_over_inline_data(self):
        data = bytes.fromhex("e8 02 00 00 00 0f 0b 5f c3")
        blocks = discover(data, 0x1000, 0x1009, [0x1000], noreturn_calls={0x1000})
        self.assertEqual(list(blocks), [0x1000, 0x1007])

    def test_checked_call_sites(self):
        data = bytes.fromhex("e8 01 00 00 00 c3 c3")
        # An explicit root after a non-returning call is still reachable.
        blocks = discover(data, 0x1000, 0x1007, [0x1000, 0x1005], noreturn_calls={0x1000})
        self.assertEqual(list(blocks), [0x1000, 0x1005, 0x1006])
        with self.assertRaisesRegex(ValueError, "00001001"):
            discover(data, 0x1000, 0x1007, [0x1000], noreturn_calls={0x1001})

    def test_range_and_decode_errors(self):
        for code in ("eb 01", "90 0f", "90", "ea 00 10 00 00 08 00"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                decode(code)


if __name__ == "__main__":
    unittest.main()
