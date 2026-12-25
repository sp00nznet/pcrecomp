"""Run with python tools/lift/test_step16.py. All images are synthetic."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'disasm'))

from blocks16 import bx_switch_targets, discover, discover_parts, stack_interrupt, writable_disp16, writable_far, writable_rel16
from blocks16 import writable_interrupt
from step16 import host_far_call, lift_blocks, msem87_probe, opcode_patch, opcode_variants
from step16 import pushf386, staged_emu87, static_bx_jump


def lift(hex_bytes, **kwargs):
    code, heads = discover('test', 0x100, bytes.fromhex(hex_bytes), [(0x100, 0)], **kwargs)
    return {(cs, ip): body for cs, ip, body in lift_blocks(code, heads, interrupt='trap')}


class Step(unittest.TestCase):
    def test_calls(self):
        blocks = lift('e8 0100 c3 9a 0000 0101 cb' + ' 00' * 6 + ' ca 0400')
        self.assertEqual(blocks[0x100, 0], 'cpu->ip=4;push16(cpu,3);')
        self.assertIn('push16(cpu,cpu->cs);push16(cpu,9);cpu->cs=257;', blocks[0x100, 4])
        self.assertEqual(blocks[0x101, 0], 'cpu->ip=pop16(cpu);cpu->cs=pop16(cpu);cpu->sp+=4;')
        body = lift('ff 1e 0001 c3')[0x100, 0]
        self.assertLess(body.index('mem_read32'), body.index('push16'))
        self.assertIn('cpu->cs=target>>16;', body)

    def test_writable_near_transfers(self):
        def replace(cs, inst):
            if inst.address == 0:
                writable_rel16(inst)

        self.assertEqual(lift('2e e8 ff ff c3', replace=replace)[0x100, 0],
                         'cpu->ip=(uint16_t)(4+mem_read16(cpu,cpu->cs,2));push16(cpu,4);')
        self.assertEqual(lift('e9 00 00', replace=replace)[0x100, 0],
                         'cpu->ip=(uint16_t)(3+mem_read16(cpu,cpu->cs,1));')

    def test_static_bx_jump(self):
        raw = '2effa7 0500 0c00 0b00 0c00 c3 cb'

        def indirect(cs, inst, add):
            targets = bx_switch_targets(bytes.fromhex(raw), 0x100, cs, inst, default_count=3)
            for target in targets:
                add(*target)
            static_bx_jump(inst, targets, invalid='bad_index')

        blocks = lift(raw, indirect=indirect)
        self.assertEqual(set(blocks), {(0x100, 0), (0x100, 11), (0x100, 12)})
        self.assertEqual(blocks[0x100, 0], 'static const uint16_t table[]={12,11,12}; '
                         'if(cpu->bx>=6) bad_index(cpu); cpu->ip=table[cpu->bx/2];')
        for jump, targets in [('2effa7 0500', []), ('2effa7 0500', [(0x101, 0)]),
                              ('2effa7 ffff', [(0x100, 1)]), ('ffe3', [(0x100, 1)])]:
            with self.assertRaises(ValueError):
                lift(jump, indirect=lambda cs, inst, add: static_bx_jump(
                    inst, targets, invalid='bad_index'))

    def test_host_far_call(self):
        def replace(cs, inst):
            if inst.address == 1:
                return host_far_call(inst, 'service')

        # DS absolute, SS stack slot and a CS override have different lengths.
        for call, resume in [('ff 1e 3412', 5), ('ff 5e f8', 4), ('2e ff 1e 3412', 6)]:
            blocks = lift('90 ' + call + ' c3', replace=replace)
            self.assertEqual(set(blocks), {(0x100, 0), (0x100, resume)})
            body = blocks[0x100, 0]
            self.assertTrue(body.endswith(f'cpu->ip={resume}; service(cpu);'), body)
            self.assertNotIn('push16', body)
        for invalid in ('ff 16 3412', '9a 0000 0100', 'ff 2e 3412', '66 ff 1e 3412', '90'):
            with self.assertRaisesRegex(ValueError, 'indirect 16:16 call at 0001'):
                lift('90 ' + invalid + ' c3', replace=replace)

    def test_host_far_call_wrap(self):
        data = b'\xc3' + bytes(0xfffb) + bytes.fromhex('ff 1e 1200')

        def replace(cs, inst):
            if inst.address == 0xfffc:
                return host_far_call(inst, 'service')

        code, heads = discover('test', 0x100, data, [(0x100, 0xfffc)], replace=replace)
        self.assertEqual(heads, {(0x100, 0xfffc), (0x100, 0)})
        self.assertEqual(code[0x100, 0xfffc].body, 'cpu->ip=0; service(cpu);')

    def test_split_block_and_counter(self):
        blocks = lift('90 90 67 e2 fc c3')
        self.assertTrue(blocks[0x100, 0].endswith('cpu->ip=1;'))
        self.assertIn('(--cpu->ecx)?1:5;', blocks[0x100, 1])
        self.assertIn('if (zf(cpu)) break;', lift('f2 ae c3')[0x100, 0])
        self.assertNotIn('while', lift('f3 c3')[0x100, 0])

    def test_writable_far(self):
        blocks = lift('9a 0000 0000 2e ea 0000 0000', replace=lambda cs, i: writable_far(i))
        call, jump = blocks[0x100, 0], blocks[0x100, 5]
        self.assertLess(call.index('mem_read32(cpu,cpu->cs,0x1)'), call.index('push16'))
        self.assertIn('push16(cpu,cpu->cs);push16(cpu,5);cpu->cs=target>>16;', call)
        self.assertIn('mem_read32(cpu,cpu->cs,0x7)', jump)
        self.assertIn('cpu->ip=(uint16_t)target;cpu->cs=target>>16;', jump)
        self.assertNotIn('push16', jump)

    def test_writable_disp16(self):
        def replace(cs, inst):
            if inst.address == 1:
                writable_disp16(inst)

        body = lift('90 ff06 0000 c3', replace=replace)[0x100, 0]
        slot = 'mem_read16(cpu, cpu->cs, 0x3)'
        self.assertIn(f'mem_read16(cpu, cpu->ds, {slot})', body)
        self.assertIn(f'mem_write16(cpu, cpu->ds, {slot}', body)
        self.assertIn('cf(cpu)', body)
        call = lift('90 2eff16 3412 c3', replace=replace)[0x100, 0]
        self.assertEqual(call.splitlines()[-1], 'cpu->ip=mem_read16(cpu, cpu->cs, '
                                                'mem_read16(cpu, cpu->cs, 0x4));push16(cpu,6);')
        body = lift('90 26a1 3412 c3', replace=replace)[0x100, 0]
        self.assertIn('mem_read16(cpu, cpu->es, mem_read16(cpu, cpu->cs, 0x3))', body)
        self.assertNotIn('cpu->cs', lift('90 ff06 0000 c3')[0x100, 0])
        for ins in ('ff87 0000', '67 a1 34120000', 'c706 0000 0000'):
            with self.assertRaisesRegex(ValueError, 'disp16'):
                lift('90 ' + ins + ' c3', replace=replace)

    def test_opcode_variants(self):
        def replace(cs, inst):
            if inst.address == 1:
                return opcode_variants(1, [b'\x90\x90', b'\xfe\xc2', b'\xfe\xca'],
                                       invalid='unknown')

        blocks = lift('90 9090 c3', replace=replace)
        self.assertEqual(set(blocks), {(0x100, 0), (0x100, 3)})
        body = blocks[0x100, 0]
        self.assertIn('switch (mem_read16(cpu, cpu->cs, 0x1))', body)
        self.assertIn('case 0x9090:', body)
        self.assertIn('flags_add8(cpu, cpu->dl, 1)', body)
        self.assertIn('flags_sub8(cpu, cpu->dl, 1)', body)
        self.assertIn('cpu->ip=1; unknown(cpu);', body)
        self.assertEqual(body.count('cpu->ip=3;'), 3)
        size, body = opcode_variants(0xffff, [b'\x40', b'\x48'], invalid='unknown')
        self.assertEqual(size, 1)
        self.assertIn('mem_read8', body)
        self.assertIn('cpu->ip=0;', body)
        _, div = opcode_variants(0x123, [b'\xf6\xf3'], invalid='unknown')
        self.assertIn('cpu->ip = 0x0123;', div)
        with self.assertRaisesRegex(ValueError, 'outside'):
            opcode_variants(0xffff, [b'\x90\x90'], invalid='unknown')
        for choices in ([], [b''], [b'\x90', b'\x90\x90'], [b'\x90\xc3'],
                        [b'\xcd\x21'], [b'\x75\xfe'], [b'\x66'], [b'\x90' * 5]):
            with self.assertRaises(ValueError):
                opcode_variants(0, choices, invalid='unknown')

    def test_opcode_patch_targets(self):
        def replace(cs, inst):
            if inst.address == 1:
                return opcode_patch(inst, (b'\x74\x01', b'\xeb\xfd', b'\x90\x90'),
                                    invalid='unknown', short_branches=True)

        # Enter at IP 1. The alternate JMP goes back to IP 0, the original
        # JE reaches IP 4 and the NOPs fall through to IP 3.
        data = bytes.fromhex('c3 7401 c3 c3')
        _, heads = discover('test', 0x100, data, [(0x100, 1)], replace=replace)
        self.assertEqual(heads, {(0x100, ip) for ip in (0, 1, 3, 4)})
        with self.assertRaisesRegex(ValueError, 'original opcode at 0001'):
            lift('90 75 01 c3 c3', replace=replace)
        with self.assertRaisesRegex(ValueError, 'out-of-image'):
            lift('90 74 01 c3', replace=replace)

    def test_short_branch_variants(self):
        _, body = opcode_variants(0xfffe, [bytes.fromhex(s) for s in
                                         ('7405', 'ebfc', '9090')],
                                  invalid='unknown', short_branches=True)
        self.assertIn('cpu->ip=(cc_e(cpu))?5:0;', body)
        self.assertIn('cpu->ip=65532;', body)
        self.assertIn('cpu->ip=0;', body)
        for raw in ('ebff', '75ff', '90eb00', 'e2fe'):
            with self.assertRaises(ValueError):
                opcode_variants(10, [bytes.fromhex(raw)], invalid='unknown',
                                short_branches=True)

    def test_wide_opcode_variants(self):
        def replace(cs, inst):
            if inst.address == 1:
                return opcode_variants(1, [inst.raw, b'\x26\x88\x27', b'\x3e\x88\x07'],
                                       invalid='unknown')

        blocks = lift('90 26 88 07 c3', replace=replace)
        self.assertEqual(set(blocks), {(0x100, 0), (0x100, 4)})
        body = blocks[0x100, 0]
        self.assertIn('mem_read16(cpu, cpu->cs, 0x1)', body)
        self.assertIn('mem_read8(cpu, cpu->cs, 0x3)', body)
        self.assertNotIn('mem_read32', body)
        for value, seg, reg in [('78826', 'es', 'al'), ('278826', 'es', 'ah'),
                                ('7883E', 'ds', 'al')]:
            case = body.split(f'case 0x{value}:')[1].split('break;')[0]
            self.assertIn(f'mem_write8(cpu, cpu->{seg}, cpu->bx, (uint8_t)(cpu->{reg}))', case)
            self.assertIn('cpu->ip=4;', case)
        self.assertIn('default: cpu->ip=1; unknown(cpu);', body)
        size, body = opcode_variants(0xfffc, [b'\x90\x90\x90\x90'], invalid='unknown')
        self.assertEqual(size, 4)
        self.assertIn('mem_read32(cpu, cpu->cs, 0xFFFC)', body)
        self.assertIn('cpu->ip=0;', body)
        size, body = opcode_variants(0xfffd, [b'\x90\xf6\xf3'], invalid='unknown')
        self.assertEqual(size, 3)
        self.assertIn('mem_read8(cpu, cpu->cs, 0xFFFF)', body)
        self.assertIn('cpu->ip = 0xFFFE;', body)
        for ip, raw in [(0xfffe, '26 88 07'), (0, '26 88 47'), (0, '90 eb 00')]:
            with self.assertRaises(ValueError):
                opcode_variants(ip, [bytes.fromhex(raw)], invalid='unknown')

    def test_stack_interrupt(self):
        for offset, expr in [(-12, 'cpu->bp - 0xC'), (6, 'cpu->bp + 0x6')]:
            def replace(cs, inst):
                if inst.address == 0:
                    stack_interrupt(inst, offset)

            body = lift('ff 5e fc c3', replace=replace)[0x100, 0]
            self.assertEqual(body, f'cpu->ip=3; trap(cpu,mem_read8(cpu, cpu->ss, (uint16_t)({expr})));')

    def test_emu87_interrupts(self):
        for vector in range(0x34, 0x3C):
            blocks = lift(f'cd {vector:02x} 86 3412 c3', emu87_ints=True)
            self.assertEqual(set(blocks), {(0x100, 0), (0x100, 5)})
            self.assertEqual(blocks[0x100, 0], f'cpu->ip=2; trap(cpu,{vector});')
        # A prefix before CD counts towards the saved IP. The encoded
        # segment override after CD 3C belongs to the emulator instead.
        blocks = lift('2e cd 3c d9 46 fc cd 3e f2 90 cd 3d c3', emu87_ints=True)
        self.assertEqual(set(blocks), {(0x100, 0), (0x100, 6), (0x100, 10)})
        self.assertEqual(blocks[0x100, 0], 'cpu->ip=3; trap(cpu,60);')
        self.assertEqual(blocks[0x100, 6], 'cpu->ip=8; trap(cpu,62);')
        self.assertIn('/* wait */', blocks[0x100, 10])
        self.assertNotIn('trap', blocks[0x100, 10])
        self.assertIn('trap(cpu,61)', lift('cd 3d c3')[0x100, 0])

    def test_msem87_probe(self):
        wait = '51 b9 0700 e2fe 59 '
        raw = ('dbe3 ' + wait + '31c0 a3 3412 d93e 3412 ' + wait +
               '8126 3412 ff0f 813e 3412 7f03 7503 909090 7402 33c0 c3')

        def probe(text):
            image = bytes(16) + bytes.fromhex('90 ' + text)

            def replace(cs, inst):
                if inst.address == 1:
                    return msem87_probe(image, 0x100, inst)

            code, heads = discover('test', 0x100, image, [(0x101, 0)], replace=replace)
            return {ip: body for _, ip, body in lift_blocks(code, heads, interrupt='trap')}

        blocks = probe(raw)
        self.assertEqual(set(blocks), {0, 45})
        self.assertEqual(blocks[0].count('push16(cpu,cpu->cx);cpu->cx=pop16(cpu);'), 2)
        self.assertIn('cpu->ax=0;mem_write16(cpu,cpu->ds,4660,0);', blocks[0])
        self.assertTrue(blocks[0].endswith('flags_cmp16(cpu,0,895);cpu->ip=45;'))
        for old, new in [('d93e 3412', 'd93e 3413'), ('7f03', '0000'), ('7503', '75ff'),
                         ('7402', '7502'), ('e2fe', 'e2fd'), ('dbe3', '9090'), ('33c0', '9090')]:
            with self.assertRaisesRegex(ValueError, 'MSEM87'):
                probe(raw.replace(old, new))

    def test_staged_emu87(self):
        def replace(cs, inst):
            if inst.emu87_operand_ip is not None:
                return staged_emu87(inst, 0x1234, 8, interrupt='trap')

        # Include the prefix when locating the operand, and resume after it.
        blocks = lift('2e cd 3c d9 46 fc cd 3e f2 90 c3', emu87_ints=True, replace=replace)
        self.assertEqual(set(blocks), {(0x100, 0), (0x100, 6), (0x100, 10)})
        self.assertEqual(blocks[0x100, 0], 'push16(cpu,cpu->cs);push16(cpu,6);'
                         'mem_write8(cpu,0x1234,2,46);mem_write8(cpu,0x1234,3,205);'
                         'mem_write8(cpu,0x1234,4,60);mem_write8(cpu,0x1234,5,217);'
                         'mem_write8(cpu,0x1234,6,70);mem_write8(cpu,0x1234,7,252);'
                         'cpu->cs=0x1234;cpu->ip=5;trap(cpu,60);')
        self.assertTrue(blocks[0x100, 6].endswith('cpu->cs=0x1234;cpu->ip=6;trap(cpu,62);'))
        data = b'\xc3' + bytes(0xfffc) + bytes.fromhex('cd 34 c0')
        code, heads = discover('test', 0x100, data, [(0x100, 0xfffd)], emu87_ints=True,
                               replace=replace)
        self.assertIn('push16(cpu,0);', code[0x100, 0xfffd].body)
        self.assertIn((0x100, 0), heads)
        for raw, seg, ip in [('cd 3d', 1, 8), ('cd 34 c0', 1, 2), ('cd 34 c0', -1, 8)]:
            with self.assertRaisesRegex(ValueError, '8087'):
                lift(raw, emu87_ints=True, replace=lambda cs, inst: staged_emu87(
                    inst, seg, ip, interrupt='trap'))

    def test_writable_interrupt(self):
        def replace(cs, inst):
            if inst.address == 1:
                writable_interrupt(inst)

        blocks = lift('90 2e cd 20 c3', replace=replace)
        self.assertIn('cpu->ip=4; trap(cpu,mem_read8(cpu, cpu->cs, 0x3));', blocks[0x100, 0])
        self.assertIn((0x100, 4), blocks)

    def test_pushf386(self):
        def replace(cs, inst):
            if inst.address == 1:
                return pushf386(inst)

        blocks = lift('9d 9c 59 c3', replace=replace)
        self.assertIn('push16(cpu,cpu_flags16(cpu)&0x7fd7);cpu->ip=2;', blocks[0x100, 0])
        self.assertIn((0x100, 2), blocks)
        for invalid in ('90 66 9c c3', '90 9d c3'):
            with self.assertRaisesRegex(ValueError, 'expected 16-bit PUSHF'):
                lift(invalid, replace=replace)

    def test_flags_images(self):
        body = lift('9c 66 9c c3')[0x100, 0]
        self.assertIn('push16(cpu, (uint16_t)(cpu->flags | 0x0002));', body)
        self.assertIn('push32(cpu, (uint16_t)(cpu->flags | 0x0002));', body)

    def test_interrupt(self):
        blocks = lift('cd 10 cf')
        self.assertEqual(blocks[0x100, 0], 'cpu->ip=2; trap(cpu,16);')
        self.assertTrue(blocks[0x100, 2].endswith('cpu->flags=pop16(cpu);'))

    def test_far_load_alias(self):
        # Read the entire pointer before replacing either part of the address.
        body = lift('36 c4 3d c3')[0x100, 0]
        self.assertIn('mem_read32(cpu, cpu->ss, cpu->di)', body)
        self.assertLess(body.index('mem_read32'), body.index('cpu->di ='))
        self.assertLess(body.index('mem_read32'), body.index('cpu->es ='))
        self.assertIn('mem_read32_32(cpu, cpu->ds, ADDR32(cpu->esi))',
                      lift('67 c5 36 c3')[0x100, 0])

    def test_independent_writes(self):
        # The CS store in one image must not turn the second image's
        # sign-extended immediate into a self-modified operand.
        parts = [(0x100, bytes.fromhex('2e a2 0a00 b8 0000 33 c0 b9 0000 c3'), [(0x100, 0)]),
                 (0x100, bytes(8) + bytes.fromhex('83 c0 7f c3'), [(0x100, 8)])]
        for order in (parts, parts[::-1]):
            code, heads = discover_parts('test', order)
            bodies = {ip: body for _, ip, body in lift_blocks(code, heads, interrupt='trap')}
            self.assertIn('mem_read16(cpu, cpu->cs, 0xA)', bodies[0])
            self.assertNotIn('mem_read', bodies[8])
            self.assertIn('0x7F', bodies[8])

    def test_writes(self):
        # A byte store to the high half changes the whole immediate.
        body = lift('2e a2 0600 b9 0000 c3')[0x100, 0]
        self.assertIn('mem_read16(cpu, cpu->cs, 0x5)', body)
        self.assertNotIn('mem_read16', lift('a2 0500 b9 0000 c3')[0x100, 0])
        with self.assertRaisesRegex(ValueError, '0100:0004.*sign-extended'):
            lift('2e a2 0600 83 c0 00 c3')

    def test_errors_and_hooks(self):
        with self.assertRaisesRegex(ValueError, '0100:0000'):
            lift('66 c3')
        blocks = lift('90 c3', replace=lambda cs, i: (1, 'cpu->ip=1;') if not i.address else None)
        self.assertEqual(blocks[0x100, 0], 'cpu->ip=1;')


if __name__ == '__main__':
    unittest.main()
