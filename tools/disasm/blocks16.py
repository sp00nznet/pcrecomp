"""Discover real-mode basic blocks in a relocated image, without assuming
function boundaries, prologues, or a particular overlay manager.

Addresses are (CS, IP) pairs. Keep aliases distinct for near branches.
Instruction.offset is the linear guest address, Instruction.address the IP.
"""
# Copyright (c) 2026 DOS Ports contributors. MIT license, see LICENSE.

import re
import struct
from bisect import bisect_right

from decode16 import Decoder, Operand, OpType


RETURNS = ('ret', 'retf', 'iret')
TRANSFERS = ('call', 'call far', 'jmp', 'jmp far')
LOOPS = ('loop', 'loopz', 'loopnz', 'jcxz')


def conditional(m):
    return m in LOOPS or (m.startswith('j') and m not in TRANSFERS)


def near_table(data, cs, offset, count=1, stride=2):
    """Read count near pointers at an image-relative byte offset, as CS:IP roots."""
    if offset < 0 or count < 0 or stride < 2:
        raise ValueError('invalid near pointer table')
    if count and offset + (count - 1) * stride + 2 > len(data):
        raise ValueError(f'near pointer table outside image at {offset:#x}')
    for n in range(count):
        ip, = struct.unpack_from('<H', data, offset + n * stride)
        yield cs, ip


def near_tables(data, base, tables):
    """Yield CS:IP roots from near pointers in one or more loaded segments.

    Each record is (target_cs, table_seg, offset[, count[, stride]]).
    The last two fields default to one pointer and a two-byte stride.
    Keep each table within its 64 KiB segment, even in a larger image.
    """
    image = memoryview(data)
    for cs, seg, offset, *layout in tables:
        if not (0 <= base <= seg <= 0xFFFF and base <= cs <= 0xFFFF):
            raise ValueError('invalid near pointer segment')
        start = (seg - base) * 16
        yield from near_table(image[start:start + 0x10000], cs, offset, *layout)


def quickbasic_calls(data, base, segments, calls, *, on_goto=(), exits=()):
    """Collect roots and non-fallthrough call sites in QuickBASIC modules.

    Pass loaded BASIC module segments, analyze.relocated_far_calls records
    from their code, and verified runtime CS:IP targets. ON ... GOTO reads
    a count byte and that many near offsets at the far return address.
    The runtime resumes at a case or just past the offsets.
    """
    segments = sorted(segments)
    if not segments or not 0 <= base <= segments[0] <= segments[-1] <= 0xffff:
        raise ValueError('invalid QuickBASIC segments')
    starts = [(cs - base) * 16 for cs in segments]
    tables, exits = set(on_goto), set(exits)
    roots, stop = set(), set()
    for at, target in calls:
        roots.add(target)
        if target not in tables and target not in exits:
            continue
        module = bisect_right(starts, at) - 1
        if module < 0 or at + 5 > len(data) or data[at] != 0x9a:
            raise ValueError(f'invalid QuickBASIC far call at {at:#x}')
        cs, start = segments[module], starts[module]
        limit = min(start + 0x10000, len(data))
        if module + 1 < len(starts):
            limit = min(limit, starts[module + 1])
        ip = at - start
        if at + 5 > limit:
            raise ValueError(f'far call crosses module at {cs:04x}:{ip:04x}')
        stop.add((cs, ip))
        if target in tables:
            if at + 5 >= limit or at + 6 + 2 * data[at + 5] >= limit:
                raise ValueError(f'truncated ON GOTO at {cs:04x}:{ip:04x}')
            count = data[at + 5]
            roots.update(near_table(data, cs, at + 6, count))
            roots.add((cs, ip + 6 + 2 * count))
    return roots, stop


def _aligned_ax_count(window, inst):
    # TEST AL,mask / JNZ default / [MOV CL,n / SHR AX,CL] / CMP AX,max
    # JA default / XCHG AX,BX. AX is a byte offset at the comparison.
    match = re.search(rb'\xa8(.)\x75(.)(?:\xb1([\x01-\x07])\xd3\xe8)?\x3d(..)\x77(.)\x93\Z',
                      window, re.DOTALL)
    if not match:
        return None
    mask, reject, shift, maximum, above = (
        int.from_bytes(x, 'little') for x in match.groups(b'\0'))
    # Reject the low n+1 bits so every accepted offset is word-aligned.
    if mask != (2 << shift) - 1 or maximum & 1:
        return None
    # Both short branches must reach the same default beyond the jump.
    if match.end(2) + reject != match.end(5) + above or reject > 0x7f or above < 1 + inst.length:
        return None
    default = (inst.address - 1 + above) & 0xFFFF
    table = inst.op1.disp & 0xFFFF
    if table <= default < table + maximum + 2:
        return None
    return maximum // 2 + 1


def is_bx_jump(inst):
    """Whether this is a 16-bit JMP word CS:[BX+disp]."""
    op = inst.op1
    return (inst.mnemonic == 'jmp' and not inst.op32 and not inst.addr32 and
            op.type == OpType.MEM and op.seg == 'cs' and op.base == 'bx' and not op.index)


def ax_switch_count(data, base, inst):
    """Infer the size of a guarded JMP word CS:[BX+disp] table, or None.

    For use in an indirect hook on known compiler output. The guard compares
    AX to the inclusive maximum and branches to the default with a short
    or near JA, or a short JBE over a near JMP. Double AX with SHL or ADD
    before XCHG AX,BX, or guard even byte offsets with TEST and optional SHR.
    Do not look behind the start of CS.
    """
    if not is_bx_jump(inst):
        return None
    at = inst.offset - base * 16
    window = data[at - min(inst.address, 14):at]
    # CMP AX,imm8 sign-extends its operand. Negative immediates would
    # require more than a full segment of word entries for unsigned JA.
    guard = re.search(rb'(?:\x3d(..)|\x83\xf8([\x00-\x7f]))(?:\x77(.)|(?:\x0f\x87|\x76\x03\xe9)(..))'
                      rb'(\xd1\xe0|\x03[\xc0-\xc3\xc5-\xc7]|\x01\xc0)\x93\Z',
                      window, re.DOTALL)
    if guard:
        word, byte, short, near, scale = guard.groups()
        # ADD AX,r doubles AX when the guard immediately follows MOV AX,r.
        if (scale[0] == 3 and scale[1] != 0xc0 and
                not window[:guard.start()].endswith(bytes((0x8b, scale[1])))):
            return None
        # The default branch must bypass the scale, XCHG and the indexed jump.
        skip = int.from_bytes(short or near, 'little', signed=True)
        if 0 <= skip < 3 + inst.length:
            return None
        count = int.from_bytes(word or byte, 'little') + 1
        default = (inst.address - 3 + skip) & 0xffff
        table = inst.op1.disp & 0xffff
        if table == inst.address + inst.length and table <= default < table + 2 * count:
            return None
    else:
        count = _aligned_ax_count(window, inst)
        if count is None:
            return None
    if (inst.op1.disp & 0xFFFF) + count * 2 > 0x10000:
        raise ValueError('AX switch table wraps around code segment')
    return count


def _direct_bx_count(data, base, inst, *, same_segment=True):
    """Recognize bounded word indices doubled before a BX jump."""
    at = inst.offset - base * 16
    window = data[at - min(inst.address, 14):at]
    # Borland also emits ADD BX,BX. Both direction encodings double
    # the same index as SHL BX,1. Keep the bound and default checks.
    scale = rb'(?:\xd1\xe3|[\x01\x03]\xdb)\Z'
    # AND BX,2**n-1 selects a dense table. A mask with holes would turn
    # unrelated words between the selected entries into code roots.
    mask = re.search(rb'\x83\xe3([\x00-\x7f])' + scale, window)
    if mask:
        maximum = mask[1][0]
        return maximum + 1 if (maximum & (maximum + 1)) == 0 else None
    # JA default, or JBE over a near jump or a NOP-padded short jump.
    # Negative sign-extended bounds cannot index a segment of word entries.
    guard = re.search(rb'(?:\x83\xfb([\x00-\x7f])|\x81\xfb(.[\x00-\x7f]))'
                      rb'(?:\x77(.)|\x76\x03\xe9(..)|\x76\x06\x90{3}\xeb(.)\x90)'
                      + scale, window, re.DOTALL)
    if not guard:
        return None
    byte, word, short, near, padded = guard.groups()
    count = int.from_bytes(byte or word, 'little') + 1
    # The padded branch is relative to its trailing NOP, before doubling BX.
    skip = int.from_bytes(short or near or padded, 'little', signed=True)
    default = inst.address - (3 if padded else 2) + skip
    table = inst.op1.disp & 0xffff
    # The default can also be an earlier case. A backward destination
    # must precede the entire guard.
    guard_start = inst.address - len(guard[0])
    if not (0 <= default < guard_start or inst.address + inst.length <= default < 0x10000):
        return None
    if same_segment and table <= default < table + 2 * count:
        return None
    return count


def bx_switch_targets(data, base, cs, inst, *, default_count=None):
    """Read a CS:[BX+disp] jump table in index order for an indirect hook.

    Supply default_count only for known unguarded tables. Other indirect
    transfers and unknown guards without a default yield no targets.
    """
    if not is_bx_jump(inst):
        return ()
    count = ax_switch_count(data, base, inst) or _direct_bx_count(data, base, inst) or default_count
    if count is None:
        return ()
    table = (cs, cs, inst.op1.disp & 0xFFFF, count)
    return tuple(near_tables(data, base, [table]))


def switch_targets(data, base, cs, inst, *, ds=None, default_count=None):
    """Read near switch targets, including parallel key and IP arrays.

    Supply a known DS segment for DS-relative tables and default_count
    only for unguarded CS tables as in bx_switch_targets. A sparse scan leaves
    BX or DI pointing into the keys, not at a zero-based index suitable
    for static_bx_jump. Use these targets for discovery only.
    """
    op = inst.op1
    if (inst.mnemonic != 'jmp' or inst.op32 or inst.addr32 or
            op.type != OpType.MEM or op.index):
        return ()
    at = inst.offset - base * 16
    window = data[at - min(inst.address, 22):at]
    if is_bx_jump(inst):
        # Borland: MOV CX,n / MOV BX,keys / compare CS:[BX] with a local.
        # JE reaches the indexed jump. LOOP returns to the load after BX += 2.
        scan = re.search(rb'\xb9(..)\xbb(..)\x2e\x8b\x07\x3b\x46.'
                         rb'\x74([\x07\x08])\x83\xc3\x02\xe2\xf3(?:\xeb(.)|\xe9(..))\Z',
                         window, re.DOTALL)
        if not scan:
            return bx_switch_targets(data, base, cs, inst, default_count=default_count)
        size, keys, found, short, near = scan.groups()
        if found[0] != (7 if short else 8):
            return ()
        seg, advance = cs, 0
    elif ds is not None and op.seg == 'ds':
        if op.base == 'bx':
            count = _direct_bx_count(data, base, inst, same_segment=ds == cs)
            if count is None:
                return ()
            return tuple(near_tables(data, base, [(cs, ds, op.disp & 0xffff, count)]))
        if op.base != 'di':
            return ()
        # MOV DI,keys / MOV CX,n / PUSH DS / POP ES / CLD / REPNE SCASW.
        # DI has already advanced past the matching word.
        scan = re.search(rb'\xbf(..)\xb9(..)\x1e\x07\xfc\xf2\xaf'
                         rb'(?:\x75(.)|\x74\x03\xe9(..))\Z', window, re.DOTALL)
        if not scan:
            return ()
        keys, size, short, near = scan.groups()
        seg, advance = ds, 2
    else:
        return ()
    count = int.from_bytes(size, 'little')
    start = int.from_bytes(keys, 'little')
    if not count or advance + op.disp != 2 * count:
        return ()
    default = inst.address + int.from_bytes(short or near, 'little', signed=True)
    if not (0 <= default < inst.address - len(scan[0]) or
            inst.address + inst.length <= default < 0x10000):
        return ()
    if seg == cs and start <= default < start + 4 * count:
        return ()
    return tuple(near_tables(data, base, [(cs, seg, start + 2 * count, count)]))


def bx_switch_hook(module, base, data, *, unguarded=None):
    """Build a strict indirect hook for near JMPs through CS.

    For known unguarded tables, unguarded(cs, delta) supplies a count or
    None. delta is the signed distance from the table start to the JMP,
    in bytes within CS. Ignore calls and jumps through other segments.
    """
    def indirect(cs, inst, add):
        if inst.mnemonic != 'jmp' or inst.op1.seg != 'cs':
            return
        delta = inst.address - (inst.op1.disp & 0xffff)
        count = unguarded(cs, delta) if unguarded else None
        targets = switch_targets(data, base, cs, inst, default_count=count)
        if not targets:
            raise ValueError(f'{module}: unknown switch at {cs:04x}:{inst.address:04x}')
        for target in targets:
            add(*target)

    return indirect


def writable_disp16(inst):
    """Mark a direct memory operand whose trailing disp16 is written at runtime."""
    ops = [op for op in (inst.op1, inst.op2, inst.op3) if op is not None]
    mem = [op for op in ops if op.type in (OpType.MEM, OpType.MOFFS)]
    if (inst.addr32 or len(mem) != 1 or mem[0].base or mem[0].index or
            any(op.type in (OpType.IMM8, OpType.IMM16, OpType.IMM32) for op in ops) or
            inst.length < 3 or int.from_bytes(inst.raw[-2:], 'little') != mem[0].disp):
        raise ValueError(f'expected trailing absolute disp16 at {inst.address:04x}')
    mem[0].disp_ip = inst.address + inst.length - 2


def writable_rel16(inst):
    """Mark a near CALL/JMP whose final rel16 is patched at runtime.

    Supply possible destinations as roots or through the indirect hook.
    The on-disk placeholder need not point into the image.
    """
    if (inst.mnemonic not in ('call', 'jmp') or inst.op32 or
            inst.op1.type != OpType.REL16):
        raise ValueError(f'expected direct rel16 transfer at {inst.address:04x}')
    inst.op1.disp_ip = (inst.address + inst.length - 2) & 0xffff


def writable_far(inst):
    """In a replace hook, read a patched 16:16 CALL/JMP target from CS at runtime."""
    if (inst.mnemonic not in ('call', 'jmp') or inst.op32 or
            inst.op1.type != OpType.FAR):
        raise ValueError(f'expected direct 16:16 transfer at {inst.address:04x}')
    # The pointer occupies the last four bytes, including on prefixed transfers.
    inst.mnemonic += ' far'
    inst.op1 = Operand(type=OpType.MEM, seg='cs', disp=inst.address + inst.length - 4,
                       size=4)


def writable_interrupt(inst):
    """Read the vector of a self-modifying INT imm8 from the instruction in CS."""
    if (inst.mnemonic != 'int' or inst.op1.type != OpType.IMM8 or
            inst.length < 2 or inst.raw[-2] != 0xcd):
        raise ValueError(f'expected INT imm8 at {inst.address:04x}')
    slot = (inst.address + inst.length - 1) & 0xffff
    inst.op1 = Operand(type=OpType.MEM, seg='cs', disp=slot, size=1)


def stack_interrupt(inst, vector_offset):
    """In a replace hook, fold a far call to an INT stub with vector at SS:[BP+offset]."""
    op = inst.op1
    if (inst.mnemonic != 'call far' or inst.op32 or op.type != OpType.MEM or
            op.seg != 'ss' or op.base != 'bp' or op.index):
        raise ValueError(f'expected far call through SS:[BP+disp] at {inst.address:04x}')
    inst.mnemonic = 'int'
    inst.op1 = Operand(type=OpType.MEM, seg='ss', base='bp', disp=vector_offset, size=1)


def _mov_al(inst):
    return (inst is not None and inst.mnemonic == 'mov' and
            inst.op1.type == OpType.REG8 and inst.op1.reg == 0)


def _thunk_callback(data, base, cs, load, call, add):
    """Follow MOV r16,imm16 / CALL to a CALL r16 / RET[F] thunk."""
    # The call itself changes SP, so it cannot carry a constant callback.
    if (not load or load.mnemonic != 'mov' or load.op1.type != OpType.REG16 or
            load.op1.reg == 4 or load.op2.type != OpType.IMM16 or
            call.mnemonic != 'call' or call.op32):
        return
    op = call.op1
    if op.type not in (OpType.FAR, OpType.REL16) or op.disp_ip is not None:
        return
    far = op.type == OpType.FAR
    seg = op.far_seg if far else cs
    at = (seg - base) * 16 + op.disp
    # A near callback runs in the thunk's segment, even for a far caller.
    stub = bytes((0xff, 0xd0 + load.op1.reg, 0xcb if far else 0xc3))
    if seg >= base and op.disp <= 0xfffd and data[at:at + 3] == stub:
        add(seg, load.op2.disp)


def _interrupt_exits(vector, previous, before, noreturn_ints):
    if vector.type != OpType.IMM8:
        return False
    if vector.disp == 0x20 or vector.disp in noreturn_ints:
        return True
    # Setting the return code in AL preserves the function number in AH.
    if _mov_al(previous):
        previous = before
    if vector.disp != 0x21 or previous is None or previous.mnemonic != 'mov':
        return False
    dst, src = previous.op1, previous.op2
    # Terminate and stay resident (31h) or return to the parent (4Ch).
    if dst.type == OpType.REG8 and dst.reg == 4:  # AH
        return src.type == OpType.IMM8 and src.disp in (0x31, 0x4C)
    return (dst.type == OpType.REG16 and dst.reg == 0 and  # AX
            src.type == OpType.IMM16 and src.disp >> 8 in (0x31, 0x4C))


def discover_parts(module, parts, *, noreturn_calls=(), noreturn_targets=(), noreturn_ints=(),
                   **options):
    """Discover independent (base, data, heads) regions for one dispatcher.

    A program can copy code to a distant segment or load routines from
    separate files at different IPs within one segment. Follow edges only
    within each image. Require unique instruction addresses across images,
    since one CS:IP cannot select between two versions of the code.
    """
    noreturn_calls = frozenset(noreturn_calls)
    noreturn_targets = frozenset(noreturn_targets)
    noreturn_ints = frozenset(noreturn_ints)
    code, heads = {}, set()
    for part, (base, data, roots) in enumerate(parts):
        extra, entries = discover(module, base, data, roots, noreturn_calls=noreturn_calls,
                                  noreturn_targets=noreturn_targets, noreturn_ints=noreturn_ints,
                                  **options)
        overlap = code.keys() & extra.keys()
        if overlap:
            cs, ip = min(overlap)
            raise ValueError(f'{module}: duplicate instruction at {cs:04x}:{ip:04x}')
        # A CS store may hit data in this image and an immediate in a
        # different image loaded later at the same address.
        if part:
            for inst in extra.values():
                inst.image_part = part
        code.update(extra)
        heads.update(entries)
    return code, heads


def discover(module, base, data, heads, *, indirect=None, replace=None, noreturn_calls=(),
             noreturn_targets=(), noreturn_ints=(), emu87_ints=None, register_thunks=False):
    """Return (instructions by CS:IP, block heads) for a DOS load image.

    module labels diagnostics. base is the segment at data[0]. Supply roots
    for handlers and address-taken code. indirect(cs, inst, add) can enqueue
    computed targets with add(cs, ip). replace(cs, inst) may return a pair
    (byte length, body) for a custom terminator that resumes after the span.
    A third item can supply additional target IPs in the same segment.
    It can also rewrite inst in place with writable_far, writable_rel16 or stack_interrupt
    and return None for normal discovery and lifting.
    noreturn_calls contains (CS, IP) call sites with no return edge. Keep
    the call itself and allow other paths to reach its following bytes.
    noreturn_targets contains (CS, IP) entries that never return to any
    direct caller. Indirect and writable transfers still require call sites.
    noreturn_ints contains immediate interrupt vectors whose handlers never
    resume at the following instruction. Preserve the INT for lifting.
    Set emu87_ints=True for a linked 8087 emulator. Its handler reads the
    inline operands at the saved IP and returns past them. INT 3Dh is WAIT.
    Enable register_thunks for immutable CALL r16 / RET[F] thunks whose
    callers supply a near callback with an immediately preceding MOV.
    """
    heads = set(heads)
    noreturn_calls = frozenset(noreturn_calls)
    noreturn_targets = frozenset(noreturn_targets)
    noreturn_ints = frozenset(noreturn_ints)
    pending = list(heads)
    decoders = {}
    code = {}

    def add(cs, ip):
        if (cs, ip) not in heads:
            heads.add((cs, ip))
            pending.append((cs, ip))

    while pending:
        cs, ip = pending.pop()
        start = (cs - base) * 16
        if not (base <= cs <= 0xFFFF and 0 <= ip <= 0xFFFF and start + ip < len(data)):
            raise ValueError(f'{module}: out-of-image target {cs:04x}:{ip:04x}')
        if cs not in decoders:
            decoders[cs] = Decoder(data[start:start + 65536], base_offset=cs * 16,
                                   emu87_ints=emu87_ints)
        decoder = decoders[cs]
        before = previous = None
        while True:
            if (cs, ip) in code:
                # A second path can enter either MOV AL or INT with a different AH.
                inst = code[cs, ip]
                if register_thunks:
                    # A different path may have decoded the CALL first.
                    _thunk_callback(data, base, cs, previous, inst, add)
                if _mov_al(inst):
                    before, previous = previous, inst
                    ip = (ip + inst.length) & 0xFFFF
                    inst = code.get((cs, ip))
                if (inst and inst.mnemonic == 'int' and
                        not _interrupt_exits(inst.op1, previous, before, noreturn_ints)):
                    add(cs, (ip + inst.length) & 0xFFFF)
                break
            decoder.pos = ip
            inst = decoder.decode_one()
            if not inst or inst.mnemonic in ('db', '?'):
                raise ValueError(f'{module}: cannot decode {cs:04x}:{ip:04x}')
            code[cs, ip] = inst
            patch = replace(cs, inst) if replace else None
            if patch is not None:
                if len(patch) == 3:
                    length, inst.body, targets = patch
                    for target in targets:
                        add(cs, target)
                else:
                    length, inst.body = patch
                if length <= 0 or ip + length > len(decoder.data):
                    raise ValueError(f'{module}: invalid patch at {cs:04x}:{ip:04x}')
                inst.length = length
                inst.mnemonic = 'patch'
                add(cs, (ip + length) & 0xFFFF)
                break
            m, op = inst.mnemonic, inst.op1
            nxt = (ip + inst.length) & 0xFFFF
            if m in RETURNS:
                break
            if m in TRANSFERS:
                if register_thunks:
                    _thunk_callback(data, base, cs, previous, inst, add)
                target = None
                if op.type == OpType.FAR:
                    target = (op.far_seg, op.disp)
                elif op.type in (OpType.REL8, OpType.REL16) and op.disp_ip is None:
                    target = (cs, op.disp)
                if target is not None:
                    add(*target)
                elif indirect:
                    indirect(cs, inst, add)
                if (m.startswith('call') and (cs, ip) not in noreturn_calls
                        and target not in noreturn_targets):
                    add(cs, nxt)
                break
            if conditional(m):
                add(cs, op.disp)
                add(cs, nxt)
                break
            if inst.emu87_operand_ip is not None:
                add(cs, nxt)
                break
            if m == 'int':
                if not _interrupt_exits(op, previous, before, noreturn_ints):
                    add(cs, nxt)
                break
            before, previous, ip = previous, inst, nxt
    return code, heads
