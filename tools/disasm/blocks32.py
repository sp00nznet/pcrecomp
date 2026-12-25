"""Basic-block discovery for a relocated flat x86 image.

An indirect call, jump or computed return needs its possible destinations in
roots. The image owner knows its callbacks, interrupt stubs and switch tables.
A call ends a block. Its continuation is a block unless the site is marked
as non-returning.
"""

import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

if __package__:
    from .disasm32 import Instruction, decode
else:
    from disasm32 import Instruction, decode


def watcom_frames(image, base, end):
    """Yield candidate Watcom procedure starts in [base, end).

    Include saved registers before PUSH EBP / MOV EBP,ESP / SUB ESP,imm32.
    Do not match a suffix of a different register save sequence. Restrict
    this heuristic to known unoptimized code, not arbitrary data or libraries.
    """
    if not base <= end <= base + len(image):
        raise ValueError("Invalid frame search range")
    frames = re.compile(rb"(?<![\x50-\x57])[\x51-\x53\x56\x57]*\x55\x89\xe5\x81\xec.{4}", re.DOTALL)
    for match in frames.finditer(image, 0, end - base):
        yield base + match.start()


def watcom_stack_checks(image, base, end, checker):
    """Yield PUSH imm32 / CALL rel32 prologues targeting a known stack checker.

    Some Watcom builds omit the frame pointer and pass the frame size to
    __CHK. Only scan the caller's code range. The helper can be outside it.
    """
    if not base <= end <= base + len(image):
        raise ValueError("Invalid stack check search range")
    # Look ahead so an accidental pattern in an operand cannot hide an entry.
    pattern = re.compile(rb"(?=\x68....\xe8)", re.DOTALL)
    for match in pattern.finditer(image, 0, end - base):
        pos = match.start()
        if pos + 10 <= end - base:
            disp, = struct.unpack_from("<i", image, pos + 6)
            if (base + pos + 10 + disp) & 0xffffffff == checker:
                yield base + pos


def audit_switch_tables(image, base, end, blocks, *, skip=(), table_starts=None, unaligned=False):
    """Require gaps in [base, end) to be zero fill or inline switch tables.

    Accept zero fill or Watcom NOPs before a dword-aligned table. With
    unaligned=True, derive the padding from the gap length instead. This
    accommodates code sections linked at arbitrary offsets. For a table
    with a known prefix, map the gap address to its first pointer in
    table_starts. Use skip for known non-table gap addresses. All addresses
    are linear, and every pointer must name a discovered block.
    """
    if not base <= end <= base + len(image):
        raise ValueError("Invalid audit range")
    covered = bytearray(end - base)
    for address, block in blocks.items():
        start = max(base, address)
        stop = min(end, block[-1].end_address)
        if start < stop:
            covered[start - base:stop - base] = b"\1" * (stop - start)
    table_starts = table_starts or {}
    for gap in re.finditer(b"\0+", covered):
        lo, hi = gap.span()
        address = base + lo
        if address in skip or not any(image[lo:hi]):
            continue
        if address in table_starts:
            table = table_starts[address] - base
        else:
            # A vector ending at hi leaves at most three padding bytes at lo.
            table = lo + (hi - lo) % 4 if unaligned else ((address + 3) & ~3) - base
            padding = image[lo:table]
            if any(padding) and padding not in (b"\x90", b"\x8b\xc0", b"\x8d\x40\0"):
                raise ValueError(f"Unexpected table alignment at {address:08x}")
        if not lo <= table < hi or (hi - table) % 4:
            raise ValueError(f"Unclassified gap at {address:08x}")
        for pos in range(table, hi, 4):
            target, = struct.unpack_from("<I", image, pos)
            if target not in blocks:
                raise ValueError(f"Missing switch target {target:08x} at {base + pos:08x}")


def interrupt_stubs(image, base, start, stride=3):
    """Validate and return the 256 INT n / RET entries of an int386 table."""
    if stride < 3 or start < base:
        raise ValueError("Invalid interrupt table")
    entries = range(start, start + 256 * stride, stride)
    for n, pc in enumerate(entries):
        off = pc - base
        stub = image[off:off + 3]
        if n == 3 and stub == b"\xcc\x90\xc3":  # INT3 / NOP / RET
            continue
        if stub != bytes((0xCD, n, 0xC3)):
            raise ValueError(f"Invalid INT {n:02x} stub at {pc:08x}")
    return entries


def _loop_tails(md, code, base, limit, seen):
    """Recognize gaps containing only jumps back to known instructions."""
    covered = bytearray(limit - base)
    for i in seen.values():
        if i.address < limit:
            start, stop = i.address - base, min(i.end_address, limit) - base
            covered[start:stop] = bytes([1]) * (stop - start)
    after_jump = {i.end_address for i in seen.values() if i.is_uncond_jump}
    for gap in re.finditer(rb"\x00+", covered):
        lo, hi = gap.span()
        if base + lo not in after_jump or base + hi not in seen:
            continue
        pending = []
        for j in decode(md, code[lo:hi], base + lo):
            if j.bytes[0] not in (0xEB, 0xE9) or j.mnemonic != "jmp":
                break
            i = Instruction(j.address, j.size, j.mnemonic, j.op_str, bytes(j.bytes), j.operands)
            target = i.get_branch_target()
            if target not in seen or target >= base + lo:
                break
            pending.append(i)
        else:
            if pending and pending[-1].end_address == base + hi:
                yield from pending


def discover(image, base, end, roots, *, noreturn_calls=(), loop_tails_until=None):
    """Return {linear address: instructions} over [base, end), in address order.

    For verified call sites in noreturn_calls, follow the callee only. This
    includes CALLs that pass the address of inline data via the stack.
    For compiler output with isolated loop tails, set loop_tails_until to
    the exclusive end of a verified code region starting at base.
    """
    if not base < end <= base + len(image):
        raise ValueError("Invalid code range")
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    code = memoryview(image)[: end - base]
    noreturn_calls = set(noreturn_calls)
    starts = set(roots)
    todo = sorted(starts, reverse=True)
    seen = {}
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        if not base <= pc < end:
            raise ValueError(f"Target outside code at {pc:08x}")
        for j in decode(md, code[pc - base :], pc):
            if j.address in seen:
                starts.add(j.address)  # overlapping paths rejoin here
                break
            mnemonic = j.mnemonic
            # Capstone may print the DOS DS override as CET NOTRACK.
            # Keep the operand's segment and treat the transfer as a branch.
            if mnemonic in ("repz ret", "repe ret", "rep ret") or mnemonic.startswith(("bnd ", "notrack ")):
                mnemonic = mnemonic.split()[-1]
            i = Instruction(j.address, j.size, mnemonic, j.op_str, bytes(j.bytes), j.operands)
            if i.mnemonic in ("lcall", "ljmp", "iret", "iretw"):
                raise ValueError(f"Non-flat transfer at {i}")
            seen[i.address] = i
            pc = i.end_address
            if i.is_jump or i.is_call:
                target = i.get_branch_target()
                if target is not None and target not in starts:
                    starts.add(target)
                    todo.append(target)
                if i.is_call and i.address in noreturn_calls:
                    noreturn_calls.remove(i.address)
                    break
                if not i.is_uncond_jump:
                    starts.add(pc)
            if i.is_ret or i.is_uncond_jump or i.mnemonic == "iretd":
                break
        else:
            raise ValueError(f"Decode failed at {pc:08x}")

    if noreturn_calls:
        raise ValueError(f"Expected a reachable non-returning call at {min(noreturn_calls):08x}")

    if loop_tails_until is not None:
        if not base < loop_tails_until <= end:
            raise ValueError("Invalid loop tail range")
        for i in _loop_tails(md, code, base, loop_tails_until, seen):
            seen[i.address] = i
            starts.update((i.address, i.get_branch_target()))

    # Split after the complete walk. Backward edges can add leaders inside
    # already decoded runs. Follow instruction lengths even for overlapping
    # encodings such as a MOV hidden in a TEST immediate.
    blocks = {}
    for pc in sorted(starts):
        block = blocks[pc] = []
        while True:
            i = seen[pc]
            block.append(i)
            pc = i.end_address
            if i.is_terminator or i.is_call or i.mnemonic == "iretd" or pc in starts:
                break
    return blocks
