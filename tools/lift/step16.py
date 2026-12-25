"""Lift blocks16 output to C bodies for a CS:IP dispatcher (recomp16/cpu.h).

Unlike Lifter.lift_function, calls push guest return addresses and yield to
the dispatcher. The caller owns dispatch, interrupt handling and image layout.
"""
# Copyright (c) 2026 DOS Ports contributors. MIT license, see LICENSE.

import re

from blocks16 import RETURNS, TRANSFERS, LOOPS, conditional, is_bx_jump
from decode16 import Decoder, OpType
import lift16


_STRINGS = {op + size for op in ('movs', 'stos', 'lods', 'ins', 'outs', 'scas', 'cmps')
            for size in 'bwd'}


def _writes(code):
    """Linear addresses written by direct CS stores, per independent image."""
    sites = {}
    for (cs, _), inst in code.items():
        op = inst.op1
        if (inst.mnemonic == 'mov' and op.type in (OpType.MEM, OpType.MOFFS)
                and op.seg == 'cs' and not op.base and not op.index):
            at = cs * 16 + (op.disp & 0xFFFF)
            sites.setdefault(inst.image_part, set()).update(range(at, at + op.size))
    return sites


def _transfer(m, op, nxt):
    far = op.type == OpType.FAR or m.endswith('far')
    line = ''
    if op.type == OpType.FAR:
        target, seg = op.disp, op.far_seg
    elif op.type == OpType.REL16 and op.disp_ip is not None:
        target = f'(uint16_t)({nxt}+mem_read16(cpu,cpu->cs,{op.disp_ip}))'
    elif op.type in (OpType.REL8, OpType.REL16):
        target = op.disp
    elif far:
        if op.type != OpType.MEM:
            raise ValueError('far transfer requires a memory pointer')
        s, off = lift16._mem_addr(op)
        # Both halves of the pointer must be fetched before a far call
        # pushes anything, even if the pointer aliases the stack.
        read = lift16._acc('mem_read32', off)
        line = f'uint32_t target={read}(cpu,{s},{off});'
        target, seg = '(uint16_t)target', 'target>>16'
    else:
        target = lift16._read(op)
    line += f'cpu->ip={target};'
    if m.startswith('call'):
        if far:
            line += 'push16(cpu,cpu->cs);'
        line += f'push16(cpu,{nxt});'
    if far:
        line += f'cpu->cs={seg};'
    return line


def _exit(inst, nxt, interrupt):
    """C for a block terminator, or None for an ordinary instruction."""
    m, op = inst.mnemonic, inst.op1
    if m == 'patch':
        return inst.body
    if inst.emu87_operand_ip is not None:
        # The guest handler advances the stacked IP past the inline operands.
        return f'cpu->ip={inst.emu87_operand_ip}; {interrupt}(cpu,{inst.emu87_int});'
    if inst.op32 and (m in RETURNS + TRANSFERS or conditional(m)):
        raise ValueError('unsupported 32-bit control transfer')
    if m in RETURNS:
        line = 'cpu->ip=pop16(cpu);'
        if m != 'ret':
            line += 'cpu->cs=pop16(cpu);'
        if m == 'iret':
            line += 'cpu->flags=pop16(cpu);'
        if op:
            line += f'cpu->sp+={op.disp};'
        return line
    if m == 'int':
        vector = op.disp if op.type == OpType.IMM8 else lift16._read(op)
        return f'cpu->ip={nxt}; {interrupt}(cpu,{vector});'
    if m in TRANSFERS:
        return _transfer(m, op, nxt)
    if conditional(m):
        if m in LOOPS:
            cx = 'cpu->ecx' if inst.addr32 else 'cpu->cx'
            cond = {'loop': f'--{cx}', 'loopz': f'--{cx} && zf(cpu)',
                    'loopnz': f'--{cx} && !zf(cpu)', 'jcxz': f'!{cx}'}[m]
        else:
            cond = f'cc_{m[1:]}(cpu)'
        return f'cpu->ip=({cond})?{op.disp}:{nxt};'


def _ordinary(lift, inst):
    lift.output = []
    lift.lift_instruction(inst, 0)
    body = '\n'.join(lift.output)
    if not body or any(tag in body for tag in ('UNHANDLED', '???', 'TODO', '/* FPU:')):
        raise ValueError(f'cannot lift {inst}')
    m = inst.mnemonic
    if inst.prefix and m in _STRINGS:
        stop = ''
        if m.startswith(('scas', 'cmps')):
            stop = 'if (zf(cpu)) break;' if inst.prefix == 'repnz' else 'if (!zf(cpu)) break;'
        cx = 'cpu->ecx' if inst.addr32 else 'cpu->cx'
        body = f'while({cx}){{--{cx};\n' + body + '\n' + stop + '}'
    return body


def static_bx_jump(inst, targets, *, invalid):
    """Inline an immutable CS:[BX+disp] table in an indirect hook.

    Enqueue the same targets with add(). BX must be an even byte offset
    and invalid(CPU *) must terminate dispatch on an out-of-range index.
    """
    targets = tuple(targets)
    if not is_bx_jump(inst) or not targets:
        raise ValueError('expected a CS:[BX+disp] jump with targets')
    if any(cs * 16 + inst.address != inst.offset or not 0 <= ip <= 0xFFFF
           for cs, ip in targets):
        raise ValueError('invalid near jump target')
    if (inst.op1.disp & 0xFFFF) + 2 * len(targets) > 0x10000:
        raise ValueError('jump table wraps around code segment')
    values = ','.join(str(ip) for _, ip in targets)
    inst.mnemonic = 'patch'
    inst.body = (f'static const uint16_t table[]={{{values}}}; '
                 f'if(cpu->bx>={2 * len(targets)}) {invalid}(cpu); cpu->ip=table[cpu->bx/2];')


def msem87_probe(data, base, inst):
    """Fold a known MSEM87 control-word probe on a machine without an x87.

    FNINIT and FNSTCW have no effect. The caller selects the probe entry
    and guarantees ordinary scratch memory disjoint from the stack.
    Resume after the failed JNE / JE pair, before the fallback XOR.
    """
    at = inst.offset - base * 16
    wait = rb'\x51\xb9..\xe2\xfe\x59'  # PUSH CX / MOV CX,n / LOOP $ / POP CX
    probe = (rb'\xdb\xe3' + wait + rb'(?:\x33\xc0|\x31\xc0)\xa3(?P<slot>..)'
             rb'\xd9\x3e(?P=slot)' + wait + rb'\x81\x26(?P=slot)..'
             rb'\x81\x3e(?P=slot)(?P<expected>..)\x75(?P<skip>.)')
    window = data[at:at + min(0x100, 0x10000 - inst.address)]
    match = re.match(probe, window, re.DOTALL)
    if at < 0 or inst.raw != b'\xdb\xe3' or not match:
        raise ValueError(f'expected MSEM87 probe at {inst.address:04x}')
    slot = int.from_bytes(match['slot'], 'little')
    expected = int.from_bytes(match['expected'], 'little')
    skip = match['skip'][0]
    length = match.end() + skip + 2
    if (not expected or skip > 0x7f or window[length - 2:length] != b'\x74\x02' or
            window[length:length + 2] not in (b'\x33\xc0', b'\x31\xc0')):
        raise ValueError(f'unsupported MSEM87 branch at {inst.address:04x}')
    # Both delay loops leave a copy of CX below SP. Preserve the stores
    # and the flags of the CMP that bypassed the hardware-only test.
    delay = 'push16(cpu,cpu->cx);cpu->cx=pop16(cpu);'
    resume = (inst.address + length) & 0xffff
    return length, (f'{delay}cpu->ax=0;mem_write16(cpu,cpu->ds,{slot},0);'
                    f'{delay}flags_cmp16(cpu,0,{expected});cpu->ip={resume};')


def staged_emu87(inst, seg, ret_ip, *, interrupt):
    """Replace an 8087 emulator INT whose inline operands are outside guest RAM.

    Reserve writable scratch space immediately before a compiled RETF at
    seg:ret_ip. The handler advances the saved IP to that RETF, which
    returns to the instruction after the original operands.
    """
    if inst.emu87_operand_ip is None:
        raise ValueError('expected an 8087 interrupt with inline operands')
    start = ret_ip - inst.length
    if not 0 <= seg <= 0xFFFF or not 0 <= start < ret_ip <= 0xFFFF:
        raise ValueError('invalid 8087 scratch space')
    operand = start + ((inst.emu87_operand_ip - inst.address) & 0xFFFF)
    resume = (inst.address + inst.length) & 0xFFFF
    writes = ''.join(f'mem_write8(cpu,{seg:#x},{start + i},{b});'
                     for i, b in enumerate(inst.raw))
    return inst.length, (f'push16(cpu,cpu->cs);push16(cpu,{resume});{writes}'
                         f'cpu->cs={seg:#x};cpu->ip={operand};{interrupt}(cpu,{inst.emu87_int});')


def pushf386(inst):
    """Use 386 reserved FLAGS bits at a verified 16-bit PUSHF probe."""
    if inst.mnemonic != 'pushf' or inst.op32:
        raise ValueError(f'expected 16-bit PUSHF at {inst.address:04x}')
    resume = (inst.address + inst.length) & 0xffff
    # cpu_flags16 supplies the fixed bit 1. Bits 3, 5 and 15 read as zero.
    return inst.length, f'push16(cpu,cpu_flags16(cpu)&0x7fd7);cpu->ip={resume};'


def host_far_call(inst, handler):
    """Replace an indirect 16:16 CALL with a synchronous handler(CPU *).

    The caller identifies the service at a known call site. Model the
    completed far call and return without touching the guest stack.
    """
    if inst.mnemonic != 'call far' or inst.op32 or inst.op1.type != OpType.MEM:
        raise ValueError(f'expected indirect 16:16 call at {inst.address:04x}')
    resume = (inst.address + inst.length) & 0xFFFF
    return inst.length, f'cpu->ip={resume}; {handler}(cpu);'


def opcode_variants(ip, encodings, *, invalid, short_branches=False):
    """Return a discover replacement for a mutable one- to four-byte code slot.

    Decode every allowed byte sequence now. At runtime select the lifted
    straight-line code by reading the slot in CS. The host supplies invalid(CPU *)
    for unexpected bytes. Only the slot start may be a branch target.
    With short_branches, also accept a single short JMP or Jcc in a
    two-byte slot. The caller supplies the taken targets to discover.
    """
    width, body, _ = _variants(ip, encodings, invalid, short_branches)
    return width, body


def opcode_patch(inst, encodings, *, invalid, short_branches=False):
    """Replace a mutable instruction and discover all of its short branches.

    The first encoding must match the entire original instruction. For a
    slot spanning multiple original instructions use opcode_variants.
    """
    encodings = tuple(encodings)
    if not encodings or inst.raw != encodings[0]:
        raise ValueError(f'unexpected original opcode at {inst.address:04x}')
    return _variants(inst.address, encodings, invalid, short_branches)


def _variants(ip, encodings, invalid, short_branches):
    targets = []
    choices = tuple(dict.fromkeys(bytes(raw) for raw in encodings))
    if not choices or not 1 <= len(choices[0]) <= 4:
        raise ValueError('expected one to four bytes per opcode variant')
    width = len(choices[0])
    if not 0 <= ip <= 0x10000 - width:
        raise ValueError('opcode slot outside code segment')
    if width == 3:
        # Include prefixes in the dispatch key without reading past the slot.
        key = (f'mem_read16(cpu, cpu->cs, 0x{ip:X}) | '
               f'((uint32_t)mem_read8(cpu, cpu->cs, 0x{ip + 2:X}) << 16)')
    else:
        key = f'mem_read{width * 8}(cpu, cpu->cs, 0x{ip:X})'
    lines = [f'switch ({key}) {{']
    lift = lift16.Lifter()
    for raw in choices:
        if len(raw) != width:
            raise ValueError('opcode variants must have the same length')
        decoder = Decoder(raw)
        lines.append(f'case 0x{int.from_bytes(raw, "little"):X}: {{')
        if short_branches and width == 2 and (raw[0] == 0xeb or 0x70 <= raw[0] <= 0x7f):
            inst = decoder.decode_one()
            # The decoder sees the slot at offset zero. Rebase the signed
            # relative destination to the guest IP, including wraparound.
            inst.op1.disp = (ip + inst.op1.disp) & 0xffff
            if inst.op1.disp == ip + 1:
                raise ValueError('short branch enters opcode slot interior')
            targets.append(inst.op1.disp)
            lines.append(_exit(inst, (ip + width) & 0xffff, None))
            lines.append('break; }')
            continue
        while decoder.pos < width:
            inst = decoder.decode_one()
            if (not inst or inst.mnemonic in ('db', '?', 'hlt', 'int', 'into') or
                    inst.mnemonic in RETURNS + TRANSFERS or conditional(inst.mnemonic)):
                raise ValueError(f'expected straight-line code at {ip:04x}: {raw.hex()}')
            inst.address += ip  # DIV faults report the actual guest IP.
            lines.append(_ordinary(lift, inst))
        lines.append(f'cpu->ip={(ip + width) & 0xFFFF}; break; }}')
    lines.append(f'default: cpu->ip={ip}; {invalid}(cpu); }}')
    return width, '\n'.join(lines), tuple(targets)


def lift_blocks(code, heads, *, interrupt):
    """Yield (cs, ip, C statements) in address order. Scope each body separately.

    interrupt names a C handler taking (CPU *, vector). Replacement bodies
    must set the next CS:IP. Like lift_function, this rewrites operands in
    place for self-modifying code. Only direct CS stores are inferred.
    """
    writes = _writes(code)
    lift = lift16.Lifter()
    for cs, start in sorted(heads):
        lines = []
        ip = start
        while True:
            inst = code[cs, ip]
            nxt = (ip + inst.length) & 0xFFFF
            try:
                end = _exit(inst, nxt, interrupt)
                if end is not None:
                    lines.append(end)
                    break
                sites = writes.get(inst.image_part)
                if sites:
                    lift16.patch_immediates(inst, sites, cs * 16)
                lines.append(_ordinary(lift, inst))
            except ValueError as exc:
                raise ValueError(f'{cs:04x}:{ip:04x}: {exc}') from exc
            ip = nxt
            if (cs, ip) in heads:
                lines.append(f'cpu->ip={ip};')
                break
        yield cs, start, '\n'.join(lines)
