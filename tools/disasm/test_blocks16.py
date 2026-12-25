"""Run with python tools/disasm/test_blocks16.py. All images are synthetic."""

import unittest

from blocks16 import ax_switch_count, bx_switch_targets, discover, near_table, near_tables
from blocks16 import quickbasic_calls, switch_targets, writable_interrupt
from blocks16 import bx_switch_hook, discover_parts, stack_interrupt, writable_far, writable_rel16
from decode16 import Decoder


class Blocks(unittest.TestCase):
    def decode(self, hex_bytes, roots=(0,), **kwargs):
        return discover('test', 0x100, bytes.fromhex(hex_bytes),
                        [(0x100, ip) for ip in roots], **kwargs)

    def test_quickbasic_calls(self):
        # The runtime uses the caller's CS for both case targets. The
        # default resumes at 000A, where an ordinary call can return.
        data = bytes(16) + bytes.fromhex(
            '9a 0000 0201 02 0f00 1200 9a 0100 0201 c3 cb cb cb')
        calls = [(16, (0x102, 0)), (26, (0x102, 1))]
        roots, stop = quickbasic_calls(data, 0x100, [0x101, 0x100], calls,
                                      on_goto=[(0x102, 0)])
        self.assertEqual(roots, {(0x101, 18), (0x101, 10), (0x101, 15), (0x102, 0), (0x102, 1)})
        self.assertEqual(stop, {(0x101, 0)})
        code, heads = discover('test', 0x100, data, roots | stop, noreturn_calls=stop)
        self.assertNotIn((0x101, 5), code)
        self.assertEqual(heads, roots | stop)

    def test_quickbasic_exit(self):
        data = bytes.fromhex('9a 0000 0001')
        target = (0x100, 0)
        self.assertEqual(quickbasic_calls(data, 0x100, [0x100], [(0, target)],
                                          exits=[target]), ({target}, {target}))

    def test_quickbasic_bounds(self):
        target = (0x100, 0)
        call = bytes.fromhex('9a 0000 0001')
        for data, at in ((call, 0), (call + b'\x02\x00\x00', 0),
                         (call + b'\x01\x00\x00', 0),  # missing default
                         (bytes(10) + call + b'\x01' + bytes(8), 10),
                         (bytes(14) + call, 14), (bytes(10), 0), (call, -1)):
            with self.assertRaises(ValueError):
                quickbasic_calls(data, 0x100, [0x100, 0x101], [(at, target)],
                                 on_goto=[target])
        with self.assertRaisesRegex(ValueError, 'truncated ON GOTO'):
            quickbasic_calls(bytes(65530) + call + bytes(8), 0x100, [0x100],
                             [(65530, target)], on_goto=[target])

    def test_noreturn_interrupt(self):
        # Both paths join before INT, one through MOV AL. No byte follows it.
        code, heads = self.decode('74 02 b0 01 cd 80', noreturn_ints={0x80})
        self.assertEqual(code[0x100, 4].mnemonic, 'int')
        self.assertNotIn((0x100, 6), heads)
        # The next byte remains reachable from an unrelated jump.
        _, heads = self.decode('74 02 cd 80 c3', noreturn_ints={0x80})
        self.assertIn((0x100, 4), heads)
        _, heads = self.decode('cd 80 c3', noreturn_ints={0x81})
        self.assertIn((0x100, 2), heads)

    def test_writable_rel16(self):
        def replace(cs, inst):
            if inst.mnemonic in ('jmp', 'call'):
                writable_rel16(inst)

        def indirect(cs, inst, add):
            add(cs, 4)

        # Ignore an invalid static target but keep the return continuation.
        _, heads = self.decode('e8 ff 7f c3 cb', replace=replace, indirect=indirect)
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 3, 4)})
        # Do not infer a register thunk from the stale displacement.
        _, heads = self.decode('bb ff 7f e8 01 00 c3 ff d3 c3', replace=replace,
                               register_thunks=True)
        self.assertEqual(heads, {(0x100, 0), (0x100, 6)})
        for raw in ('eb 00', 'ff d3', '9a 00 00 00 00'):
            with self.assertRaisesRegex(ValueError, 'rel16'):
                self.decode(raw, replace=replace)

    def test_targets(self):
        # Call a second segment, then jump back into the first block.
        code, heads = self.decode('90 90 9a 0000 0101 75 f8 c3' + ' 00' * 6 + ' cb')
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 1, 7, 9)} | {(0x101, 0)})
        self.assertEqual(code[0x101, 0].offset, 0x1010)
        self.assertEqual(code[0x101, 0].address, 0)

    def test_register_thunks(self):
        # Both callers pass a callback in BX. The initial call is also
        # a root so that discovery can reach it before the MOV.
        raw = 'bb 0400 9a 0100 0101 bb 0500 9a 0100 0101 c3 ff d3 cb c3 c3'
        _, heads = self.decode(raw, roots=(0, 3), register_thunks=True)
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 3, 8, 16)} |
                         {(0x101, ip) for ip in (1, 3, 4, 5)})
        _, heads = self.decode(raw)
        self.assertNotIn((0x101, 4), heads)
        _, heads = self.decode('b9 0a00 e8 0100 c3 ff d1 c3 c3', register_thunks=True)
        self.assertIn((0x100, 10), heads)

    def test_register_thunk_guards(self):
        for load, thunk in [('b8 0a00', 'ff d1 c3'), ('b9 0a00', 'ff d1 cb'),
                            ('bc 0a00', 'ff d4 c3'), ('b9 0b00 90', 'ff d1 c3'),
                            ('8b 0e 0b00', 'ff d1 c3')]:
            _, heads = self.decode(load + ' e8 0100 c3 ' + thunk, register_thunks=True)
            self.assertEqual(len(heads), 4)
        with self.assertRaisesRegex(ValueError, 'out-of-image'):
            self.decode('b8 ffff e8 0100 c3 ff d0 c3', register_thunks=True)

    def test_independent_parts(self):
        image = bytes.fromhex('90 cb')
        parts = [(0x100, image, [(0x100, 0)]),
                 (0x7100, image, [(0x7100, 1)]),
                 (0x7100, b'\xc3', [(0x7100, 0)])]
        code, heads = discover_parts('test', parts)
        self.assertEqual(heads, {(0x100, 0), (0x7100, 0), (0x7100, 1)})
        self.assertEqual(set(code), heads | {(0x100, 1)})
        self.assertEqual(code[0x7100, 1].offset, 0x71001)
        self.assertEqual(code[0x7100, 0].mnemonic, 'ret')
        parts.append((0x100, b'\x00\xc3', [(0x100, 1)]))
        with self.assertRaisesRegex(ValueError, 'duplicate instruction at 0100:0001'):
            discover_parts('test', parts)

    def test_part_bounds_and_options(self):
        # Each call would fall through past the end of its own region.
        parts = [(cs, bytes.fromhex('ff d0'), [(cs, 0)]) for cs in (0x100, 0x101)]
        with self.assertRaisesRegex(ValueError, 'out-of-image target 0100:0002'):
            discover_parts('test', parts)
        calls = ((cs, 0) for cs in (0x100, 0x101))
        code, heads = discover_parts('test', parts, noreturn_calls=calls)
        self.assertEqual(set(code), heads)
        self.assertEqual(heads, {(0x100, 0), (0x101, 0)})

    def test_table(self):
        data = bytes.fromhex('0100 ff 0300')
        self.assertEqual(list(near_table(data, 2, 0, 2, 3)), [(2, 1), (2, 3)])
        with self.assertRaises(ValueError):
            list(near_table(data, 2, 0, 3))

    def test_segmented_tables(self):
        # Two code segments share a table segment. One callback sits alone.
        data = bytes.fromhex('0300 0400 90 c3 c3') + bytes(9) + bytes.fromhex('cb')
        data += bytes(15) + bytes.fromhex('ff 0500 ffff 0600 0000')
        tables = [(0x100, 0x102, 1, 2, 4), (0x101, 0x102, 7)]
        roots = list(near_tables(data, 0x100, tables))
        self.assertEqual(roots, [(0x100, 5), (0x100, 6), (0x101, 0)])
        code, heads = discover('test', 0x100, data, roots)
        self.assertEqual(set(code), set(roots))
        self.assertEqual(heads, set(roots))
        self.assertEqual(list(near_tables(data, 0x100, [(0x100, 0x100, 0, 2)])),
                         [(0x100, 3), (0x100, 4)])

    def test_segmented_table_bounds(self):
        data = bytes(0x10020)
        for table in [(0x100, 0xff, 0), (0xff, 0x100, 0), (0x100, 0x100, -1),
                      (0x100, 0x100, 0xffff), (0x100, 0x100, 0xfffc, 2, 3),
                      (0x100, 0x1101, 15)]:
            with self.subTest(table=table), self.assertRaises(ValueError):
                list(near_tables(data, 0x100, [table]))
        self.assertEqual(list(near_tables(data, 0x100, [(0x100, 0x100, 0xfffe)])),
                         [(0x100, 0)])

    def test_switch_from_indirect_hook(self):
        # The table is relative to CS, one paragraph into the image.
        # JA skips the inline table, and entries 0 and 1 return separately.
        data = bytes(16) + bytes.fromhex('3d 0100 77 0c d1e0 93 2effa7 0d00 1200 1300 c3 c3 c3')

        def indirect(cs, inst, add):
            count = ax_switch_count(data, 0x100, inst)
            self.assertEqual(count, 2)
            for target in bx_switch_targets(data, 0x100, cs, inst, default_count=8):
                add(*target)

        code, heads = discover('test', 0x100, data, [(0x101, 0)], indirect=indirect)
        self.assertEqual(heads, {(0x101, ip) for ip in (0, 5, 17, 18, 19)})
        self.assertNotIn((0x101, 13), code)
        hook = bx_switch_hook('test', 0x100, data)
        self.assertEqual(discover('test', 0x100, data, [(0x101, 0)], indirect=hook)[1], heads)

    def test_strict_switch_hook(self):
        data = bytes(16) + bytes.fromhex('0200 c3 2effa7 0000')

        def walk(raw, **kwargs):
            hook = bx_switch_hook('test', 0x100, raw, **kwargs)
            return discover('test', 0x100, raw, [(0x101, 3)], indirect=hook)[1]

        def count(cs, delta):
            return 1 if (cs, delta) == (0x101, 3) else None

        self.assertEqual(walk(data, unguarded=count), {(0x101, 2), (0x101, 3)})
        with self.assertRaisesRegex(ValueError, 'test: unknown switch at 0101:0003'):
            walk(data)
        for tail in ('ffa7 0000', '2eff97 0000 c3'):
            self.assertNotIn((0x101, 2), walk(data[:19] + bytes.fromhex(tail), unguarded=count))
        with self.assertRaisesRegex(ValueError, 'unknown switch'):
            walk(data[:19] + bytes.fromhex('2effa0 0000'), unguarded=count)

    def test_unguarded_switch(self):
        data = bytes.fromhex('2effa7 0500 0900 0900 c3')
        inst = Decoder(data, base_offset=0x1000).decode_one()
        self.assertEqual(bx_switch_targets(data, 0x100, 0x100, inst), ())
        targets = bx_switch_targets(data, 0x100, 0x100, inst, default_count=2)
        self.assertEqual(targets, ((0x100, 9), (0x100, 9)))
        with self.assertRaisesRegex(ValueError, 'outside image'):
            bx_switch_targets(data, 0x100, 0x100, inst, default_count=3)
        for raw in ('ffa7 0500', '2effa0 0500', '2eff97 0500', '662effa7 0500'):
            other = Decoder(bytes.fromhex(raw), base_offset=0x1000).decode_one()
            self.assertEqual(bx_switch_targets(data, 0x100, 0x100, other, default_count=2), ())
        data = bytes.fromhex('2effa7 feff') + bytes(65536)
        inst = Decoder(data, base_offset=0x1000).decode_one()
        with self.assertRaisesRegex(ValueError, 'outside image'):
            bx_switch_targets(data, 0x100, 0x100, inst, default_count=2)

    def test_sparse_bx_switch(self):
        def targets(prefix, jump='2eff67 04', *, start=0, table='1100 2200'):
            code = bytes.fromhex(prefix)
            body = (code + bytes.fromhex(jump)).ljust(32) + bytes.fromhex('0100 0300 ' + table)
            image = bytes(16) + body
            decoder = Decoder(body[start:], base_offset=0x1010 + start)
            decoder.pos = len(code) - start
            return switch_targets(image, 0x100, 0x101, decoder.decode_one())

        scan = 'b90200 bb2000 2e8b07 3b46fc 7407 83c302 e2f3 eb04'
        expected = ((0x101, 17), (0x101, 34))
        self.assertEqual(targets(scan), expected)
        self.assertEqual(targets(scan.replace('7407', '7408').replace('eb04', 'e90400')), expected)
        self.assertEqual(targets(scan, start=1), ())
        for jump in ('2eff67 06', 'ff67 04', '2eff57 04', '2eff60 04'):
            self.assertEqual(targets(scan, jump), ())
        for old, bad in (('7407', '7408'), ('83c302', '83c301'), ('e2f3', 'e2f4'),
                         ('eb04', 'eb03'), ('eb04', 'eb0b'), ('eb04', 'ebff')):
            self.assertEqual(targets(scan.replace(old, bad)), (), bad)
        with self.assertRaisesRegex(ValueError, 'outside image'):
            targets(scan, table='1100')
        with self.assertRaisesRegex(ValueError, 'outside image'):
            targets(scan.replace('bb2000', 'bbfaff'), table='0000' * 32768)

    def test_ds_switch(self):
        def targets(prefix, jump='ff65 02', ds=0x102):
            code = bytes.fromhex(prefix)
            image = (code + bytes.fromhex(jump)).ljust(32) + bytes.fromhex('0100 0300 1100 2200')
            decoder = Decoder(image, base_offset=0x1000)
            decoder.pos = len(code)
            return switch_targets(image, 0x100, 0x100, decoder.decode_one(), ds=ds)

        expected = ((0x100, 17), (0x100, 34))
        scan = 'bf0000 b90200 1e07fc f2af 7503'
        self.assertEqual(targets(scan), expected)
        self.assertEqual(targets(scan.replace('7503', '7403 e90300')), expected)
        self.assertEqual(targets(scan, ds=None), ())
        self.assertEqual(targets(scan, 'ff65 04'), ())
        self.assertEqual(targets(scan.replace('fc', 'fd')), ())
        self.assertEqual(targets(scan.replace('7503', '7502')), ())
        self.assertEqual(targets(scan.replace('0200', '0000'), 'ff65 fe'), ())
        self.assertEqual(targets('83fb01 7706 d1e3', 'ffa7 0400'), expected)
        self.assertEqual(targets('83fb01 7706 d1e3', 'ffa7 0400', ds=None), ())
        self.assertEqual(targets('83fb01 7706 d1e3', '26ffa7 0400'), ())
        with self.assertRaisesRegex(ValueError, 'outside image'):
            targets(scan.replace('bf0000', 'bf0200'))

    def test_bx_guard(self):
        def targets(guard, *, table=0x20, start=0):
            prefix = bytes.fromhex(guard)
            raw = prefix + bytes.fromhex('2effa7') + table.to_bytes(2, 'little')
            data = raw.ljust(32, b'\x90') + bytes.fromhex('1200 1300')
            decoder = Decoder(data[start:], base_offset=0x1000 + start)
            decoder.pos = len(prefix) - start
            return bx_switch_targets(data, 0x100, 0x100, decoder.decode_one())

        both = ((0x100, 18), (0x100, 19))
        for guard in ('83fb01 7707 d1e3', '83fb01 7603 e90700 d1e3',
                      '83fb01 7606 909090 eb08 90 d1e3'):
            self.assertEqual(targets(guard), both)
        for double in ('03db', '01db'):
            self.assertEqual(targets('83fb01 7707 ' + double), both)
            self.assertEqual(targets('83fb01 7603 e90700 ' + double), both)
            self.assertEqual(targets('83fb01 7706 ' + double), ())
            self.assertEqual(targets('83fbff 7707 ' + double), ())
        self.assertEqual(targets('909090 83fb01 7603 e9f5ff 03db'), both)
        self.assertEqual(targets('909090 83fb01 7603 e9f8ff 03db'), ())
        self.assertEqual(targets('909090 83fb01 7603 e9f4ff 03db'), ())
        # A backward JA may reach earlier code, but not an earlier table.
        self.assertEqual(targets('90909090 83fb01 77f7 d1e3'), both)
        self.assertEqual(targets('12001300 83fb01 77f7 01db', table=0), ())
        for other in ('03d8', '03c3', '01da', '03d2', '02db', '13db'):
            self.assertEqual(targets('83fb01 7707 ' + other), (), other)
        self.assertEqual(targets('83fb00 7707 d1e3'), both[:1])
        self.assertEqual(targets('83fb01 7707 d1e3', start=1), ())
        for guard in ('83fbff 7707 d1e3', '83fb80 7707 d1e3', '83f801 7707 d1e3',
                      '83fb01 7706 d1e3', '83fb01 771b d1e3', '83fb01 7707 d1e0',
                      '83fb01 7602 e90700 d1e3', '83fb01 7603 e90600 d1e3',
                      '83fb01 7606 909090 eb07 90 d1e3'):
            self.assertEqual(targets(guard), (), guard)
        with self.assertRaisesRegex(ValueError, 'outside image'):
            targets('83fb02 7707 d1e3')
        with self.assertRaisesRegex(ValueError, 'outside image'):
            targets('83fb01 7707 d1e3', table=0xfffe)

    def test_bx_word_limit_and_mask(self):
        def targets(prefix, size, *, start=0):
            code = bytes.fromhex(prefix)
            raw = code + bytes.fromhex('2effa7 2000')
            data = raw.ljust(32, b'\x90') + b'\x10\x00' * size
            decoder = Decoder(data[start:], base_offset=0x1000 + start)
            decoder.pos = len(code) - start
            return bx_switch_targets(data, 0x100, 0x100, decoder.decode_one())

        # A count above 256 exercises both bytes of CMP BX,imm16.
        guard = '81fb 0001 7603 e90700 d1e3'
        self.assertEqual(targets(guard, 257), ((0x100, 16),) * 257)
        self.assertEqual(targets(guard, 257, start=1), ())
        self.assertEqual(targets('81fb 0100 7606 909090 eb08 90 d1e3', 2), ((0x100, 16),) * 2)
        self.assertEqual(targets('83e3 03 d1e3', 4), ((0x100, 16),) * 4)
        self.assertEqual(targets('83e3 03 d1e3', 4, start=1), ())
        self.assertEqual(targets('83e3 03 03db', 4), ((0x100, 16),) * 4)
        self.assertEqual(targets('83e3 05 03db', 4), ())
        self.assertEqual(targets('81fb 0100 7707 01db', 2), ((0x100, 16),) * 2)
        for bad in ('83e3 05 d1e3', '83e3 ff d1e3', '83e0 03 d1e3',
                    '81fb 0080 7707 d1e3', '81fb 0100 7706 d1e3'):
            self.assertEqual(targets(bad, 4), (), bad)
        with self.assertRaisesRegex(ValueError, 'outside image'):
            targets(guard, 256)
        with self.assertRaisesRegex(ValueError, 'outside image'):
            targets('83e3 03 d1e3', 3)

    def test_switch_guard(self):
        def count(guard, jump='2effa7 0002', start=0, scale='d1e0'):
            data = bytes.fromhex(guard + ' ' + scale + ' 93 ' + jump)
            decoder = Decoder(data[start:], base_offset=0x1000 + start)
            decoder.pos = len(bytes.fromhex(guard)) + 3 - start
            return ax_switch_count(data, 0x100, decoder.decode_one())

        self.assertEqual(count('3d 0a01 76 03 e9 0004'), 267)
        self.assertEqual(count('83f8 07 76 03 e9 2000', scale='03c0'), 8)
        self.assertEqual(count('83f8 00 77 20'), 1)
        # 386 JA rel16 over the scale, exchange, jump and inline table.
        self.assertEqual(count('3d 2200 0f87 8400', scale='03c0'), 35)
        self.assertEqual(count('8bc7 3d 0500 0f87 a700', scale='03c7'), 6)
        self.assertEqual(count('83f8 01 0f87 0c00', '2effa7 0f00'), 2)
        self.assertIsNone(count('83f8 01 0f87 0800', '2effa7 0f00'))  # inside table
        self.assertIsNone(count('83f8 01 0f87 0700'))  # inside indexed jump
        self.assertIsNone(count('83f8 01 0f86 8400'))  # JBE
        self.assertIsNone(count('8bc7 3d 0500 0f87 a700', scale='03c6'))
        self.assertIsNone(count('8bc7 3d 0500 0f87 a700', start=2, scale='03c7'))
        self.assertEqual(count('83f8 7f 77 20'), 128)
        self.assertIsNone(count('83f8 80 77 20'))  # sign-extends to 0xff80
        self.assertIsNone(count('83f8 ff 77 20'))
        self.assertIsNone(count('83fb 07 77 20'))  # CMP BX
        self.assertIsNone(count('83f8 07 77 07'))  # default inside JMP
        self.assertIsNone(count('83f8 07 77 20', start=1))
        for add in ('03c0', '01c0'):
            self.assertEqual(count('3d 0900 77 20', scale=add), 10)
        self.assertEqual(count('8bc2 3d 0600 76 03 e9 2000', scale='03c2'), 7)
        for reg in ('c1', 'c3', 'c5', 'c6', 'c7'):
            self.assertEqual(count('8b' + reg + ' 83f8 05 77 20', scale='03' + reg), 6)
            self.assertIsNone(count('8bc2 83f8 05 77 20', scale='03' + reg))
        self.assertIsNone(count('8bc4 83f8 05 77 20', scale='03c4'))
        self.assertIsNone(count('8bc2 48 3d 0600 77 20', scale='03c2'))
        self.assertIsNone(count('8bc2 3d 0600 77 20', start=2, scale='03c2'))
        self.assertIsNone(count('3d 0600 77 07', scale='03c0'))
        self.assertIsNone(count('3d 0100 76 02 e9 0004'))
        self.assertIsNone(count('3d 0100 77 00'))
        self.assertIsNone(count('3d 0100 76 03 e9 0300'))
        self.assertIsNone(count('3d 0100 77 20', 'ffa7 0002'))  # DS
        self.assertIsNone(count('3d 0100 77 20', '2effa0 0002'))  # BX+SI
        self.assertIsNone(count('3d 0100 77 20', '2eff97 0002'))  # CALL
        self.assertIsNone(count('90 ' * 13 + '3d 0100 77 20', start=16))
        with self.assertRaisesRegex(ValueError, 'wraps'):
            count('3d 0100 77 20', '2effa7 feff')

    def test_shifted_switch(self):
        # TEST rejects misaligned inputs. SHR leaves an even byte offset
        # for three word entries. Both guards branch past the inline table.
        guard = 'a8 07 75 15 b1 02 d3e8 3d 0400 77 0c 93'
        jump = '2effa7 1300'
        data = bytes(16) + bytes.fromhex(guard + jump + ' 1a00 1b00 1c00 c3 c3 c3 c3')

        def indirect(cs, inst, add):
            count = ax_switch_count(data, 0x100, inst)
            self.assertEqual(count, 3)
            for target in near_table(data, cs, 16 + inst.op1.disp, count):
                add(*target)

        code, heads = discover('test', 0x100, data, [(0x101, 0)], indirect=indirect)
        self.assertEqual(heads, {(0x101, ip) for ip in (0, 4, 13, 25, 26, 27, 28)})
        self.assertNotIn((0x101, 19), code)

        def count(prefix, start=0, target=jump):
            image = bytes.fromhex(prefix + target)
            decoder = Decoder(image[start:], base_offset=0x1000 + start)
            decoder.pos = len(bytes.fromhex(prefix)) - start
            return ax_switch_count(image, 0x100, decoder.decode_one())

        self.assertEqual(count('a8 ff 75 15 b1 07 d3e8 3d 0400 77 0c 93'), 3)
        self.assertIsNone(count(guard, start=4))  # TEST crosses the segment start
        self.assertIsNone(count(guard.replace('07', '03')))  # odd offsets still possible
        self.assertIsNone(count(guard.replace('02', '08')))  # AL cannot guard bit 8
        self.assertIsNone(count(guard.replace('0400', '0500')))
        self.assertIsNone(count(guard.replace('75 15', '74 15')))
        self.assertIsNone(count(guard.replace('75 15', '75 14')))
        # Both guards agree but point inside the table or behind the jump.
        self.assertIsNone(count(guard.replace('75 15', '75 13').replace('77 0c', '77 0a')))
        self.assertIsNone(count(guard.replace('75 15', '75 85').replace('77 0c', '77 7c')))
        self.assertIsNone(count(guard.replace('75 15', '75 0c').replace('77 0c', '77 03')))
        self.assertIsNone(count('3d 0400 77 0c 93'))  # no proof of alignment
        # AX can also be a byte offset without a shift. The jump starts
        # at 000e and the table ends at 0019, the common default.
        even = '90 90 90 90 a8 01 75 11 3d 0400 77 0c 93'
        self.assertEqual(count(even), 3)
        self.assertEqual(count(even, start=4, target='2effa7 0f00'), 3)
        self.assertIsNone(count(even.replace('a8 01', 'a8 02')))
        self.assertIsNone(count(even.replace('75 11', '75 10')))
        self.assertIsNone(count(even.replace('0400', '0500')))
        self.assertIsNone(count(even, start=5))
        self.assertIsNone(count(even, target='2effa7 1400'))
        with self.assertRaisesRegex(ValueError, 'wraps'):
            count(guard, target='2effa7 fcff')

    def test_noreturn_targets(self):
        # Near and far calls to the same procedure both precede inline data.
        image = 'e8 0700 90 9a 0a00 0001 90 cb'
        stop = {(0x100, 10)}
        code, heads = self.decode(image, roots=(0, 4), noreturn_targets=stop)
        self.assertEqual(set(code), heads)
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 4, 10)})
        # A different branch can still reach a suppressed continuation.
        _, heads = self.decode(image, roots=(0, 3), noreturn_targets=stop)
        self.assertIn((0x100, 3), heads)
        self.assertNotIn((0x100, 9), heads)
        _, heads = self.decode(image, noreturn_targets={(0x101, 10)})
        self.assertIn((0x100, 9), heads)

    def test_noreturn_targets_in_parts(self):
        image = bytes.fromhex('e8 0100 90 c3')
        parts = [(cs, image, [(cs, 0)]) for cs in (0x100, 0x200)]
        targets = ((cs, 4) for cs, _, _ in parts)
        code, _ = discover_parts('test', parts, noreturn_targets=targets)
        self.assertEqual(set(code), {(cs, ip) for cs in (0x100, 0x200) for ip in (0, 4)})

    def test_writable_call_keeps_continuation(self):
        def replace(cs, inst):
            if inst.address == 0:
                writable_far(inst)

        _, heads = self.decode('9a 0000 0001 c3', replace=replace,
                               noreturn_targets={(0x100, 0)})
        self.assertIn((0x100, 5), heads)

    def test_writable_interrupt(self):
        def replace(cs, inst):
            if inst.mnemonic == 'int':
                writable_interrupt(inst)

        # Neither a DOS exit nor a user-supplied exit vector is fixed here.
        code, heads = self.decode('b4 4c cd 21 2e cd 80 c3', replace=replace,
                                  noreturn_ints={0x80})
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 4, 7)})
        for ip, slot in ((2, 3), (4, 6)):
            op = code[0x100, ip].op1
            self.assertEqual((op.seg, op.disp, op.size), ('cs', slot, 1))
        for invalid in ('cc', 'b0 cd', '90'):
            with self.assertRaisesRegex(ValueError, 'expected INT imm8'):
                self.decode(invalid, replace=lambda cs, i: writable_interrupt(i))

    def test_noreturn_calls(self):
        # Keep the callee, omit only the fallthrough, even for indirect calls.
        sites = {(0x100, 0)}
        code, heads = self.decode('e8 0100 90 c3', noreturn_calls=sites)
        self.assertEqual(heads, {(0x100, 0), (0x100, 4)})
        self.assertNotIn((0x100, 3), code)
        _, heads = self.decode('ff d0', noreturn_calls=sites)
        self.assertEqual(heads, sites)
        # A separate path can still branch to the instruction after the call.
        _, heads = self.decode('ff d0 c3 eb fd', roots=(0, 3), noreturn_calls=sites)
        self.assertIn((0x100, 2), heads)

    def test_indirect_and_replacement(self):
        def indirect(cs, inst, add):
            self.assertEqual(inst.mnemonic, 'call')
            add(cs, 5)

        def replace(cs, inst):
            if inst.address == 2:
                return 2, 'custom'

        code, heads = self.decode('ff d0 90 ff c3 cf', indirect=indirect, replace=replace)
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 2, 4, 5)})
        self.assertEqual(code[0x100, 2].body, 'custom')
        self.assertNotIn((0x100, 3), code)

    def test_emu87_scope(self):
        # Interleave ordinary and emulator decoders, including a nested
        # discovery from the replacement hook. CD 37 07 embeds a ModR/M.
        raw = bytes.fromhex('cd 37 07 c3')
        ordinary = Decoder(raw)
        emulator = Decoder(raw, emu87_ints=True)
        self.assertEqual(ordinary.decode_one().length, 2)
        self.assertEqual(emulator.decode_one().length, 3)

        def replace(cs, inst):
            if inst.emu87_int:
                plain, heads = self.decode('cd 37 07 c3')
                self.assertIn((cs, 2), heads)
                self.assertEqual(plain[cs, 2].mnemonic, 'pop')

        code, heads = self.decode('cd 37 07 c3', emu87_ints=True, replace=replace)
        self.assertEqual(heads, {(0x100, 0), (0x100, 3)})
        self.assertNotIn((0x100, 2), code)
        for raw in ('cd', 'cd 34', 'cd 3c', 'cd 3c d9 86 00'):
            with self.assertRaisesRegex(ValueError, 'cannot decode'):
                self.decode(raw, emu87_ints=True)

    def test_int(self):
        for end in ('cd20', 'b8 074c cd21', 'b4 4c cd21', 'b4 31 cd21', 'b8 0731 cd21'):
            self.decode(end)
        for image, roots, resume in [('b8 4c4c cd10 c3', (0,), 5),
                                     ('b8 4c4c cd21 c3', (0, 3), 5),
                                     ('b4 31 cd21 c3', (0, 2), 4),
                                     ('b4 09 cd21 c3', (0,), 4)]:
            _, heads = self.decode(image, roots)
            self.assertIn((0x100, resume), heads)

    def test_exit_code_after_function(self):
        # AL can come from an immediate or register. Inline data is not code.
        for prefix in ('b4 4c b0 02', 'b8 0031 8a c3'):
            code, _ = self.decode(prefix + ' cd21 b8')
            self.assertEqual(len(code), 3)
        # Entering on MOV AL or INT 21h can bypass the AH load. Discover
        # the alternate entry via a later branch, after decoding the exit.
        for branch in ('eb f9', 'eb fb'):
            _, heads = self.decode('74 07 b4 4c b0 02 cd21 c3 ' + branch)
            self.assertIn((0x100, 8), heads)
        for prefix in ('b4 4c b4 09', 'b4 4c 30 e4', 'b4 4c 8b c3', 'b4 09 b0 4c'):
            _, heads = self.decode(prefix + ' cd21 c3')
            self.assertIn((0x100, 6), heads)

    def test_writable_far(self):
        targets = []

        def indirect(cs, inst, add):
            targets.append((inst.mnemonic, inst.op1.seg, inst.op1.disp))
            add(cs, 12)

        def replace(cs, inst):
            if inst.address in (0, 5):
                writable_far(inst)

        code, heads = self.decode('9a 0000 0000 2e ea 0000 0000 90 cb',
                                  indirect=indirect, replace=replace)
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 5, 12)})
        self.assertEqual(targets, [('call far', 'cs', 1), ('jmp far', 'cs', 7)])
        self.assertEqual(code[0x100, 5].length, 6)
        for invalid in ('e9 0000', 'ff 1e 0001', '66 9a 00000000 0000'):
            with self.assertRaisesRegex(ValueError, 'expected direct'):
                self.decode(invalid, replace=lambda cs, i: writable_far(i))

    def test_stack_interrupt(self):
        # A BP displacement equal to a DOS exit vector is still a memory read.
        for disp in (0x20, 0x21):
            def replace(cs, inst):
                if inst.address == 2:
                    stack_interrupt(inst, disp)

            code, heads = self.decode('b4 4c ff 5e fc c3', replace=replace)
            self.assertEqual(code[0x100, 2].mnemonic, 'int')
            self.assertIn((0x100, 5), heads)
        for invalid in ('ff 56 fc', 'ff 1e 0001', '3e ff 5e fc', '66 ff 5e fc'):
            with self.assertRaisesRegex(ValueError, 'expected far call'):
                self.decode(invalid, replace=lambda cs, i: stack_interrupt(i, 6))

    def test_bounds(self):
        with self.assertRaisesRegex(ValueError, 'test.*0100:0001'):
            self.decode('90 b8')
        with self.assertRaisesRegex(ValueError, 'test.*0100:ffff'):
            self.decode('eb fd')
        with self.assertRaisesRegex(ValueError, 'invalid patch'):
            self.decode('90', replace=lambda cs, inst: (2, ''))


if __name__ == '__main__':
    unittest.main()
