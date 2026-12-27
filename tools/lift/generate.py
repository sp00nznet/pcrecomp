"""
Fast code generation using linear sweep disassembly.

Instead of recursive descent per function (slow), this uses a single linear
sweep through the entire code section and splits by known function boundaries.
"""

import sys
import os
import re
import struct
import time
import json

# The lifter and the PE reader are siblings under tools/, not a package. This
# file used to import them as `tools.pe_analyze` / `tools.lifter`, which have
# never been the paths -- so it did not import at all, and every project forked
# it instead of using it.
_TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Compared normalised: a driver that already put tools/pe on the path as
# `G:/x/pcrecomp/tools\pe` or `..\pcrecomp\tools\pe` would otherwise get a
# second copy at the front, ahead of its own tools/, and pe/rebase.py shadowed
# the project's tools/rebase.py (Kiss and Shogo: `cannot import name 'MODULES'`).
_have = {os.path.normcase(os.path.abspath(p)) for p in sys.path}
for _d in ('pe', 'lift', 'disasm'):
    _p = os.path.join(_TOOLS, _d)
    if os.path.normcase(_p) not in _have:
        sys.path.insert(0, _p)

import lift32
from pe_analyze import analyze_pe, build_iat_map
from lift32 import Lifter
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_CS
from disasm32 import decode


COND_JUMPS = {
    'je', 'jne', 'jz', 'jnz', 'ja', 'jae', 'jb', 'jbe',
    'jg', 'jge', 'jl', 'jle', 'js', 'jns', 'jo', 'jno',
    'jp', 'jnp', 'jcxz', 'jecxz',
    # loop branches too. Without these its target was no block leader, the
    # lifted `goto` found no label, and the fallback tail-jumped to an address
    # nothing lifted: Theme Park's sprite blitter (hand-written, a `loop` per
    # run) skipped its inner loops and drew off the end of the screen.
    'loop', 'loope', 'loopne',
}


class LinearInstruction:
    """Lightweight instruction wrapper matching the Lifter's expected interface."""
    __slots__ = ['address', 'size', 'mnemonic', 'op_str', 'bytes', 'operands',
                 'is_call', 'is_ret', 'is_cond_jump', 'is_uncond_jump', 'is_jump',
                 'disp_offset', 'disp_size', 'imm_offset', 'imm_size']

    def __init__(self, insn):
        self.address = insn.address
        self.size = insn.size
        self.mnemonic = insn.mnemonic
        self.op_str = insn.op_str
        self.bytes = bytes(insn.bytes)
        self.operands = list(insn.operands) if insn.operands else []
        # where each operand's bytes sit (lift32's patch sites inside an instruction)
        self.disp_offset = getattr(insn, 'disp_offset', 0)
        self.disp_size = getattr(insn, 'disp_size', 0)
        self.imm_offset = getattr(insn, 'imm_offset', 0)
        self.imm_size = getattr(insn, 'imm_size', 0)
        self.is_call = insn.mnemonic == 'call'
        self.is_ret = insn.mnemonic.split()[-1] in ('ret', 'retn', 'retf')   # and `repz ret`
        self.is_cond_jump = insn.mnemonic in COND_JUMPS
        self.is_uncond_jump = insn.mnemonic == 'jmp'
        self.is_jump = self.is_cond_jump or self.is_uncond_jump

    @property
    def end_address(self):
        return self.address + self.size

    def get_branch_target(self):
        from capstone.x86 import X86_OP_IMM
        if self.operands:
            op = self.operands[0]
            if op.type == X86_OP_IMM:
                return op.imm & 0xFFFFFFFF
        return None

    def __repr__(self):
        return f"0x{self.address:08X}: {self.mnemonic} {self.op_str}"


def find_entries(code_data, code_start, code_end):
    """Find function entry points via call target + prologue scanning."""
    call_targets = set()
    for i in range(len(code_data) - 5):
        if code_data[i] == 0xE8:
            rel = struct.unpack_from('<i', code_data, i + 1)[0]
            target = (code_start + i + 5 + rel) & 0xFFFFFFFF
            if code_start <= target < code_end:
                call_targets.add(target)

    prologues = set()
    for i in range(len(code_data) - 3):
        if code_data[i:i+3] == b'\x55\x8B\xEC':
            prologues.add(code_start + i)
        # sub esp, imm8 after padding
        if i > 0 and code_data[i-1] in (0xCC, 0x90, 0xC3):
            if code_data[i] == 0x83 and code_data[i+1] == 0xEC:
                prologues.add(code_start + i)

    return sorted(call_targets | prologues)


MAX_RESUMES = 64        # see the resume note in linear_disassemble_function


def linear_disassemble_function(md, code_data, code_start, func_start, func_end,
                                reached=None):
    """
    Disassemble a function using linear sweep between known boundaries.
    Returns list of LinearInstruction and set of basic block leaders.

    With `reached` (the instruction set true_extent walked), decode exactly
    those instructions: a pass stops at the first address outside the set and
    the next resumes at the lowest reached address not yet decoded. A jump
    table sitting between a switch and its arms is then never decoded as
    code, where a plain sweep turns its bytes into `pushal` and loses the arms.
    """
    offset = func_start - code_start
    size = func_end - func_start
    if offset < 0 or offset + size > len(code_data):
        return [], set()

    raw = code_data[offset:offset + size]
    instructions = []
    leaders = {func_start}  # First instruction is always a leader
    seen = set()            # addresses already decoded, so a resume cannot loop
    pc = func_start
    resumes = 0

    while pc is not None:
        over = None        # target of the last uncond jmp decoded in this pass
        hit_pad = False
        for insn in decode(md, raw[pc - func_start:], pc):
            li = LinearInstruction(insn)
            if li.address in seen:
                break           # walked into a block already decoded
            if reached is not None and li.address not in reached:
                break           # past what the walk reached: data, or another body
            seen.add(li.address)
            instructions.append(li)

            if li.is_cond_jump:
                target = li.get_branch_target()
                if target and func_start <= target < func_end:
                    leaders.add(target)
                leaders.add(li.end_address)  # fallthrough
            elif li.is_uncond_jump:
                target = li.get_branch_target()
                if target and func_start <= target < func_end:
                    leaders.add(target)
                    over = target
                # Next instruction (if any) is a new leader
                leaders.add(li.end_address)

            # int3 is inter-function padding -- but MSVC also emits it INSIDE a
            # function, as the unreachable fallthrough of __assume(0) and of a
            # range-checked switch:
            #
            #     0077C86F  jbe  0x77c872
            #     0077C871  int3
            #     0077C872  <the rest of the function>
            #
            # Breaking at the first one truncated the body there. The extent
            # walk had the right answer and 0x0077C872 was already a known
            # leader, but the instructions were gone, so generate.py had a
            # label it could not place, emitted a tail transfer instead, and
            # RECOMP_ITAIL could not resolve a VA that was never lifted -- the
            # transfer silently did nothing and the function fell through to
            # its caller. In Force Commander that handed a null `this` to the
            # DX7 pixel-pipe manager, several calls away, with one
            # "ITAIL: unresolved VA" line as the only evidence.
            #
            # So an int3 ends the SWEEP when the instruction after it is not a
            # leader -- nothing steps over it -- and the loop below then
            # resumes at the next leader that has not been decoded yet.
            if li.mnemonic == 'int3' and li.end_address not in leaders:
                hit_pad = True
                break

        # Resume where the jump that stepped over the gap was going.
        #
        # sub_0066E150 ends a block with `jmp 0x66e27d`, and what MSVC put in
        # between is not padding -- it is one int3 followed by
        # `mov eax, 0x66e277 / ret`, the EH state thunk for the try region.
        # Stopping at the int3 dropped four leaders and every one came out as a
        # RECOMP_ITAIL to a VA nobody lifted; the transfer silently did nothing
        # and the function fell through to its caller.
        #
        # The bound is the whole difficulty, and three looser rules were
        # measured and thrown away before this one:
        #
        #   - continuing the linear sweep past the int3 decoded data as
        #     instructions for the whole extent: one 400-function chunk came
        #     out at 104 MB;
        #   - resuming at the next undecoded leader looked tight, since leaders
        #     come from decoded branches, but in the region of overlapping
        #     entries around 0x005A5840 the leaders are themselves derived from
        #     garbage and a chunk passed 60 MB still growing;
        #   - resuming only across a run of 0xCC/0x90 does not fix the case it
        #     was written for, because the gap is a code thunk.
        #
        # So resume at the target of the unconditional jump this pass last
        # took, and only if that target has not been decoded. That is exactly
        # "something stepped over this gap, and here is where it went", it needs
        # no judgement about the extent, and it cannot invent a destination.
        #
        # ponytail: MAX_RESUMES caps the rest. Two gaps is the most any real
        # body has shown; the symptom of needing more is a returning
        # "ITAIL: unresolved VA".
        pc = None
        if reached is not None:
            rest = [a for a in reached if a not in seen and func_start <= a < func_end]
            pc = min(rest) if rest else None
        elif hit_pad and over is not None and over not in seen                 and resumes < MAX_RESUMES:
            pc = over
            resumes += 1

    # The emitter walks the list in order and places a label per leader, so the
    # blocks have to come back sorted even though they were decoded out of
    # order.
    instructions.sort(key=lambda i: i.address)

    return instructions, leaders


# The x87 condition-code helper the lifter emits for fcom-family compares.
FPU_CMP = {'EQ': '==', 'NE': '!=', 'B': '<', 'BE': '<=', 'A': '>', 'AE': '>=',
           'L': '<', 'LE': '<=', 'G': '>', 'GE': '>='}


def push_return_label(insn, nxt, leaders, body=()):
    """The label of a `push label; jmp func` pair, or None.

    Only when `func` is outside this body. A jump to the body's own code is a
    jump, and the push is an argument: Yuri's Revenge's control subclass
    procedure (0x00617250) pushes its own address and jumps to its shared
    epilogue, which calls CallWindowProcA with it. Read as a call, the
    epilogue ran as a separate function, came back, and the C restarted the
    procedure from its entry with the stack scrambled.
    """
    if (nxt is not None and insn.mnemonic == 'push' and nxt.mnemonic == 'jmp'
            and nxt.get_branch_target() is not None and nxt.get_branch_target() not in body):
        t = insn.get_branch_target()      # the push's immediate
        if t is not None and t in leaders:
            return t
    return None


# Flags are machine state: a `jmp` from one lifted body into another (an
# optimiser's shared tail, Windows 2000 ntdll's LdrpSnapThunk jumping to
# `sbb ecx, ecx; sbb ecx, -1` inside LdrpNameToOrdinal's body) carries them,
# and RECOMP_CALL / RECOMP_ITAIL store them on the way out. A body whose entry
# reads a flag before anything sets one reloads them; with fresh locals that
# sbb read CF 0, every export lookup's hint check failed, and the guest's own
# loader could not find MSVCRT!longjmp.
_FLAG_READ = ('adc', 'sbb', 'rcl', 'rcr', 'pushfd', 'pushf', 'lahf', 'cmc', 'into', 'loope', 'loopne')
_FLAG_WRITE = ('cmp', 'test', 'add', 'sub', 'and', 'or', 'xor', 'neg', 'clc', 'stc', 'sahf', 'popfd', 'popf',
               'bt', 'bts', 'btr', 'btc', 'cmpxchg', 'xadd', 'imul', 'mul', 'scasb', 'scasd', 'cmpsb', 'cmpsd')


def entry_reads_flags(instructions):
    for ins in instructions[:32]:
        m = ins.mnemonic
        if m in _FLAG_READ or m.startswith(('set', 'cmov')) or (m.startswith('j') and m not in ('jmp', 'jecxz', 'jcxz')):
            return True
        if m in _FLAG_WRITE or m.startswith(('call', 'ret', 'jmp')):
            return False
    return False


# ---- LIFT32_ABI: the callee-saved register plan (after XRC's x_abi_plan) ----
# RECOMP_CALL reloads all eight registers from the globals after the callee
# returns. Compiled code keeps ebx esi edi ebp for its caller, and where that
# is proven the caller keeps its own locals for them instead (RECOMP_CALL_K):
# four loads fewer a call, and the C compiler knows their values across it.
#
# LIFT32_ABI=<file>: every body lift_function_linear sees is scanned and the
# scans are written to <file> at exit; when <file> already exists (a previous
# run of the same lift), its plan is used. So: lift twice. A body keeps r when,
# on every path from its entry, r is pushed before it is written and popped
# back at most once (a must-analysis over its own CFG), and every direct
# callee and tail target keeps r too: a greatest fixpoint, as XRC's (which
# also lets a push around the call excuse its callee; not here, since an
# argument push looks the same). Indirect calls and jumps are trusted, as there.
# A target nothing scanned keeps nothing. RECOMP_ABI_CHECK checks every claim
# at run time (native32 recomp_abi_violation).
_ABI_PATH = os.environ.get('LIFT32_ABI')
_ABI_REGS = {'ebx': 1, 'esi': 2, 'edi': 4, 'ebp': 8}
_ABI_REC = {}            # this run: va -> [own, [callee, ...], [tail, ...], hash]
_ABI_KEEP = {}           # the plan: va -> mask
_ABI_HASH = {}
_ABI_STALE = []


def _abi_fixpoint(rec):
    keep = {va: r[0] for va, r in rec.items()}
    changed = True
    while changed:
        changed = False
        for va, (own, calls, tails, _h) in rec.items():
            k = keep[va]
            for c in calls:
                k &= keep.get(c, 0)
            for t in tails:
                k &= keep.get(t, 0)
            if k != keep[va]:
                keep[va], changed = k, True
    return keep


if _ABI_PATH and os.path.exists(_ABI_PATH):
    _rec = {int(k): v for k, v in json.load(open(_ABI_PATH)).items()}
    _ABI_KEEP = {va: k for va, k in _abi_fixpoint(_rec).items() if k}
    _ABI_HASH = {va: r[3] for va, r in _rec.items()}
    del _rec


def _abi_write():
    json.dump({str(k): v for k, v in _ABI_REC.items()}, open(_ABI_PATH, 'w'))
    print('[*] LIFT32_ABI: %d bodies scanned, %d keep a callee-saved register (plan %s)'
          % (len(_ABI_REC), sum(1 for m in _abi_fixpoint(_ABI_REC).values() if m), _ABI_PATH))
    if _ABI_STALE:
        print('[!] LIFT32_ABI: %d bodies changed since the plan was made (first 0x%08X): lift again'
              % (len(_ABI_STALE), _ABI_STALE[0]))


if _ABI_PATH:
    import atexit
    atexit.register(_abi_write)


def _abi_writes(insn):
    """The callee-saved registers an instruction writes (bits as _ABI_REGS)."""
    m = insn.mnemonic.split()[-1]
    w = 0
    for op in insn.operands:
        if op.type == 1 and op.access & 2:          # X86_OP_REG, CS_AC_WRITE
            w |= _ABI_REGS.get(lift32.reg_name(op.reg), 0)
    if m[:4] in ('movs', 'stos', 'lods', 'scas', 'cmps') or m[:3] in ('ins', 'out'):
        w |= 6
    if m == 'cpuid':
        w |= 1
    if m == 'enter':
        w |= 8
    return w


def abi_scan(instructions, va, leaders=()):
    """[own, calls, tails, hash] for one body: see LIFT32_ABI."""
    import hashlib
    idx = {i.address: k for k, i in enumerate(instructions)}
    local = [idx[a] for a in set(leaders) | {t for i in instructions if i.is_jump
                                              for t in [i.get_branch_target()] if t is not None} if a in idx]
    calls, tails, own = [], set(), 0xF
    state = {}                      # k -> registers pushed (and not yet popped) on every path to it
    work = [(idx[va], 0)] if va in idx else []
    while work:
        k, p = work.pop()
        if k in state:
            if state[k] & p == state[k]:
                continue
            p &= state[k]
        state[k] = p
        i = instructions[k]
        m = i.mnemonic.split()[-1]
        r = _ABI_REGS.get(i.op_str.strip())
        if m == 'push' and r:
            p |= r
        elif m == 'pushal' or m == 'pushad':
            p |= 0xF
        elif m == 'pop' and r:
            own &= ~(r & ~p)
            p &= ~r
        elif m in ('popal', 'popad'):
            own &= p
            p = 0
        elif m == 'leave':
            own &= ~(8 & ~p)
            p &= ~8
        elif (m == 'mov' and i.op_str.split(', ')[:1] * 2 == i.op_str.split(', ')) or (
                m == 'lea' and i.op_str == '%s, [%s]' % ((i.op_str.split(',')[0],) * 2)):
            pass                                    # mov edi, edi / lea esi, [esi]: no-ops
        else:
            own &= ~(_abi_writes(i) & ~p)
        succ = []
        tgt = i.get_branch_target() if (i.is_jump or i.is_call) else None
        if i.is_ret or m in ('int3', 'hlt', 'ud2'):
            pass
        elif i.is_call:
            if tgt is not None:
                calls.append(tgt)
            succ.append(i.end_address)
        elif i.is_uncond_jump:
            if tgt is None and i.operands and i.operands[0].type == X86_OP_MEM and \
                    i.operands[0].mem.base == 0 and i.operands[0].mem.index == 0:
                tails.add(0)                        # jmp [import]: an import thunk keeps nothing
            elif tgt is None:                       # (w2k calc's jmp [_EH_prolog] set ebp)
                succ += [instructions[j].address for j in local]   # a switch: trusted, as XRC
            else:
                succ.append(tgt)
        else:
            if i.is_cond_jump and tgt is not None:
                succ.append(tgt)
            succ.append(i.end_address)
        for a in succ:
            if a in idx:
                work.append((idx[a], p))
            else:
                tails.add(a)                        # leaves the body: a tail call
    h = hashlib.md5(b''.join(i.address.to_bytes(4, 'little') + i.bytes for i in instructions)).hexdigest()[:12]
    return [own, sorted(set(calls)), sorted(tails), h]


def lift_function_linear(lifter, name, instructions, leaders, func_start,
                         indirect_targets=None, eh_resume=None, alias_entries=None,
                         eh_off=None):
    """Lift a linearly-disassembled function to C code.

    The preamble comes from `lift32.FUNCTION_LOCALS`, not from a list written
    out here. That list used to be hand-copied into every project driver, and
    every copy went stale the moment the lifter started using a new local --
    which is why lift32 declares the contract and this asks for it.

    Two of the declarations this function used to emit were not merely stale,
    they were wrong, and both failed quietly:

      * `double _st[8]` / `int _fp_top` / `uint16_t _fpu_cw`. recomp_types.h
        defines `_st` as `g_st`, so those lines expanded to locals *named*
        g_st/g_fp_top/g_fpu_cw that shadowed the globals. The x87 stack is
        shared across calls -- MSVC returns a float in st0 -- so a private copy
        per function silently drops every floating-point return value.
      * `uint32_t ebp = 0`. An optimising compiler splits one function's blocks
        across the image and jumps between them, and each block addresses the
        same frame through ebp. Lifted as separate bodies, a private ebp starts
        each at 0 and the first `[ebp-0x20]` reads 0xFFFFFFE0.

    `eh_resume`: where this function continues after one of its own catch
    blocks (eh32.resume_points). Those become labels in the local dispatch and
    the body gets a landing pad (RECOMP_EH_ENTER) that the runtime longjmps to
    on a caught guest throw (runtime/native32/eh32.c). With `eh_off` (the
    second half of eh32.frame()) the pad is an MSVC exception frame's,
    RECOMP_EH_FRAME: the runtime also takes a guest handler's indirect call
    or jump to one of these addresses back into it (an __except block, a
    catch's continuation reached by the guest's own frame handler). 'funclet'
    is a catch block with a `try` inside: it runs on its function's ebp.

    `alias_entries`: addresses inside this body that are also entries (catalog
    aliases). Each gets a label and a case in the local dispatch, and the
    prologue jumps there when g_alias_entry names it; `alias_stub` writes the
    entry function that sets it. Lifting each alias as its own body instead
    copies the rest of this one: on Rise of Legends that was 75% of the C.
    """
    va = func_start & 0xFFFFFFFF
    lines = [f'void {name}(void) {{']
    for decl in lift32.FUNCTION_LOCALS:
        lines.append(f'    {decl}')
    lines.append('    RECOMP_REGS_LOCALS')   # empty unless RECOMP_LOCAL_REGS
    lines.append(f'    RECOMP_ENTER(0x{va:08X}u);')
    if entry_reads_flags(instructions):
        lines.append('    RECOMP_FLAGS_IN();   /* the entry reads flags its caller or jumper set */')
    eh = sorted(a for a in (eh_resume or ()) if a in {i.address for i in instructions})
    if eh and eh_off is not None:
        lines.append('    static const uint32_t _eh_at[] = { %s, 0 };'
                     % ', '.join('0x%08Xu' % a for a in eh))
        lines.append('    RECOMP_EH_FRAME(%s, _eh_at);'
                     % ('g_esp - g_ebp' if eh_off == 'funclet' else eh_off if isinstance(eh_off, str) else '%du' % eh_off))
    elif eh:
        lines.append('    RECOMP_EH_ENTER();')
    if eh:
        leaders = set(leaders) | set(eh)
    aliases = sorted(a for a in (alias_entries or ()) if a in {i.address for i in instructions})
    if aliases:
        lines.append('    if (g_alias_entry) { RECOMP_FLAGS_IN(); _itail_tgt = g_alias_entry; g_alias_entry = 0; goto _ljump; }')
        leaders = set(leaders) | set(aliases)
    lines.append('')

    lifter._flag_state = None
    lifter._seg_fn = (lifter.seg_function(instructions)   # LIFT32_W9X: reloads ds/es
                      or (lifter.dos and lifter.ds_function(instructions)))   # DOS: loads ds
    # LIFT32_W9X: every function addresses its stack through ss's base, not
    # only those that load ss: kernel32's 16->32 dispatcher (0xBFF71903) runs
    # its first pushes on the 16-bit caller's stack and loads ss in a block
    # catalogued as another function. ponytail: one add per stack access;
    # SS_BASE is 0 on a flat stack.
    lifter._ss_fn = lift32.W9X
    lifter._addr_regs = lifter.addr_regs(instructions)

    # An indirect jump inside a function (a switch/jump table) can compute a
    # target that lands on ANY instruction in it, so when one is present every
    # instruction needs a label for the local dispatch below to reach.
    #
    # indirect_targets: the caller KNOWS every local target of this body's
    # indirect jumps (jump-table arms, entry-vector labels -- all already in
    # `leaders`). Then only real leaders get labels and the switch lists just
    # those targets. Labelling every instruction makes each one a join point,
    # and the optimiser can keep nothing in registers across any of them:
    # Gunman's span drawer ran slower as one body than as seven tail calls
    # until this. None = unknown targets, label everything, as before.
    has_indirect = any(i.is_uncond_jump and i.get_branch_target() is None
                       for i in instructions)
    label_all = has_indirect and indirect_targets is None

    # A body can hold code BELOW its entry: a branch back to a block the
    # compiler (or an assembly programmer) put before the label. The C runs in
    # address order, so enter at the entry.
    if instructions and instructions[0].address != va:
        lines.append(f'    goto L_{va:08X};')
        leaders = set(leaders) | {va}

    # A branch target is a join point: the lifter's static flag state describes
    # the textually preceding instruction, not the flags a jump arrives with.
    # Carried across the label, `cmp ebx,0x102; jae L` reached L's `jbe` as the
    # TEST_Z of an unrelated `and` just above it (Nocturne's window procedure
    # never saw a WM_CHAR). Forget it there; the jcc reads _flag_k at runtime.
    targets = {t for i in instructions if i.is_jump
               for t in [i.get_branch_target()] if t is not None} | set(eh) | set(aliases)

    # A gap inside the body: instruction k can fall through, but the next one
    # emitted is not at its end, because the extent walk stopped there (a
    # catalog entry right after a `call` reads as a noreturn call) or a later
    # pass resumed below it. The C would run straight on into the next emitted
    # block. Yuri's Revenge's init lost an inline strcat and the rest of a loop
    # that way: `call sprintf` at 0x0052C438, a false entry at 0x0052C43D, and
    # the C went on at 0x0052C4C0 with an empty CD search path. So fall
    # through the way the CPU does: to a label if the address is in this body,
    # else as a tail call to it.
    addrs = {i.address for i in instructions}
    gaps = {}
    for k in range(len(instructions) - 1):
        cur, nxt_i = instructions[k], instructions[k + 1]
        if (nxt_i.address != cur.end_address and not cur.is_ret and not cur.is_uncond_jump
                and cur.mnemonic not in ('int3', 'hlt')):
            gaps[k] = cur.end_address
    leaders = set(leaders) | {a for a in gaps.values() if a in addrs}
    # A gap's landing is a join point too: the textually preceding instruction is not the one
    # the goto comes from. Win98 shell32 0x7FCB4EB4 `cmp eax,0x32` jumped past an overlapping
    # decode (`clc; xor dh,...` at 4EB5) to the `je` at 4EB7, which then tested TEST_Z of that
    # xor's static state: a .lnk file's pidl was classed "Directory".
    targets |= {a for a in gaps.values() if a in addrs}
    body_addrs = addrs

    if _ABI_PATH and not lift32.W9X:
        scan = _ABI_REC[va] = abi_scan(instructions, va, leaders)
        if va in _ABI_HASH and _ABI_HASH[va] != scan[3]:
            _ABI_STALE.append(va)
        lifter.abi_keep = _ABI_KEEP

    # LIFT32_W9X: `push L; ...; ret` with L in this body is a jump to L, not a
    # return (Windows 98 kernel32 runs an inline finally that way: 0xBFF850F4
    # pushes 0xBFF85117 and the block ends in a bare `ret`). A lifted `ret`
    # returns from the C function, so it left the frame on the stack and the
    # service thread's APC loop overflowed its stack. Each such L gets a label,
    # and every bare `ret` here first checks the stack top against them.
    push_ret, push_ret_far = set(), set()
    if lift32.W9X:
        for k, i in enumerate(instructions):
            nxt_i = instructions[k + 1] if k + 1 < len(instructions) else None
            if i.mnemonic == 'push' and not (nxt_i is not None and nxt_i.mnemonic == 'jmp'):
                t = i.get_branch_target()
                if t is not None and t in addrs and t != i.end_address:
                    push_ret.add(t)
                elif t is not None and lifter.lifted is not None and t in lifter.lifted and t > va:
                    push_ret_far.add(t)   # the catalog made the continuation its own entry
    leaders = set(leaders) | push_ret
    targets |= push_ret

    lifter._branch_targets = targets | leaders
    lifter._body_addrs = addrs
    skip = False
    for k, insn in enumerate(instructions):
        if label_all or insn.address in leaders:
            lines.append(f'L_{insn.address:08X}:')
            if label_all or insn.address in targets:
                lifter._flag_state = None
        if skip:
            skip = False
            continue
        # `push label; jmp func` is a call that returns to `label` (Quake's
        # R_GenerateSpans reaches TrailingEdge this way). A lifted callee
        # returns to its C caller whatever address was pushed, so lifting the
        # jmp as a tail call ended the span loop at the first trailing edge.
        nxt = instructions[k + 1] if k + 1 < len(instructions) else None
        ret = push_return_label(insn, nxt, leaders, body_addrs)
        if ret is not None:
            tgt = nxt.get_branch_target()
            call = (f'RECOMP_CALL(sub_{tgt:08X});' if lifter.lifted is None or tgt in lifter.lifted
                    else f'RECOMP_ICALL(0x{tgt:08X}u);')
            lines.append(f"    {call} RECOMP_FLAGS_IN(); goto L_{ret:08X}; /* 0x{insn.address:08X}: push 0x{ret:08X}; jmp 0x{tgt:08X} */")
            skip = True
            continue
        # A branch back to an earlier instruction of this body is a loop:
        # give other guest threads a turn now and then (RECOMP_BACKEDGE).
        tgt = insn.get_branch_target() if insn.is_jump else None
        if tgt is not None and tgt <= insn.address and tgt in addrs:
            lines.append('    RECOMP_BACKEDGE();')
        if (push_ret or push_ret_far) and insn.mnemonic in ('ret', 'retn') and not insn.op_str:
            for t in sorted(push_ret):
                lines.append(f'    if (MEM32(esp) == 0x{t:08X}u) {{ esp += 4; goto L_{t:08X}; }} /* push 0x{t:08X}; ret */')
            for t in sorted(push_ret_far):
                lines.append(f'    if (MEM32(esp) == 0x{t:08X}u) {{ esp += 4; RECOMP_FLAGS_OUT(); RECOMP_ITAIL(0x{t:08X}u); return; }} /* push 0x{t:08X}; ret */')
        for line in lifter.lift_instruction(insn):
            if lifter._ss_fn:   # pushes and pops through ss's base (recomp_types.h PUSH32_SS)
                line = (line.replace('PUSH32(esp,', 'PUSH32_SS(esp,').replace('PUSH16(esp,', 'PUSH16_SS(esp,')
                        .replace('POP32(esp,', 'POP32_SS(esp,').replace('POP32_VAL(esp)', 'POP32_SS_VAL(esp)')
                        .replace('POP16_VAL(esp)', 'POP16_SS_VAL(esp)')
                        .replace('RECOMP_CALL(', 'RECOMP_CALL_SS(').replace('RECOMP_ICALL(', 'RECOMP_ICALL_SS('))
            lines.append(f'    {line}')
        if k in gaps:
            t = gaps[k]
            lines.append(f'    goto L_{t:08X}; /* falls through past a gap */' if t in addrs else
                         f'    RECOMP_ITAIL(0x{t:08X}u); return; /* falls through past a gap */')

    # A body that runs off its end falls through into whatever the catalog
    # starts there -- typically an epilogue MSVC shares between two paths and
    # the disassembler catalogued as its own entry. A bare `return` skips it:
    # Gunman's vgui.dll small-block heap lost `pop edi/esi/ebx` that way and
    # came back with ebx = 0. So fall through the way the CPU does, as a tail
    # call to the next address.
    if instructions and not (instructions[-1].is_ret or
                             instructions[-1].is_uncond_jump or
                             instructions[-1].mnemonic in ('int3', 'hlt')):
        nxt = instructions[-1].end_address
        lines.append(f'    RECOMP_ITAIL(0x{nxt:08X}u); return; /* falls through */')
    elif instructions and not instructions[-1].is_ret:
        lines.append('    return; /* end of function */')

    # Intra-function indirect jumps lift to RECOMP_ITAIL(expr), but the global
    # dispatch table only knows function *entries* -- it cannot resolve a label
    # inside this body, so every switch statement would break. Route indirect
    # tails through a local label dispatch first and fall back to the global one
    # for genuine cross-function tail calls.
    body = '\n'.join(lines)
    defined = sorted(set(re.findall(r'(?m)^\s*(L_[0-9A-Fa-f]{8})\s*:', body)))
    indirect = [i for i, l in enumerate(lines)
                if 'RECOMP_ITAIL(' in l and 'RECOMP_ITAIL(0x' not in l]
    if (indirect or eh or aliases) and defined:
        for i in indirect:
            m = re.search(r'RECOMP_ITAIL\((.+?)\);\s*return;', lines[i])
            if m:
                lines[i] = ('    { _itail_tgt = (uint32_t)(%s); goto _ljump; }'
                            % m.group(1))
        lines.append('  _ljump:')
        lines.append('    switch (_itail_tgt) {')
        cases = ([] if not indirect else defined if indirect_targets is None else
                 [lbl for lbl in defined if int(lbl[2:], 16) in indirect_targets])
        cases = sorted(set(cases) | {f'L_{a:08X}' for a in eh} | {f'L_{a:08X}' for a in aliases})
        for lbl in cases:
            lines.append(f'      case 0x{int(lbl[2:], 16):08X}u: goto {lbl};')
        lines.append('      default: RECOMP_ITAIL(_itail_tgt); return;')
        lines.append('    }')

    # A `goto L_x` whose label is outside this body (the disassembly split a
    # function the compiler did not) has to become a real tail call.
    refed = set(re.findall(r'goto\s+(L_[0-9A-Fa-f]{8})', '\n'.join(lines)))
    for lbl in sorted(refed - set(defined)):
        lines.append(f'    {lbl}: RECOMP_ITAIL(0x{int(lbl[2:], 16):08X}u); return;')

    # With RECOMP_LOCAL_REGS every exit writes the registers back (the macro
    # is empty otherwise), including a body that runs off its closing brace.
    leave = 'RECOMP_EH_LEAVE(); ' if eh else ''
    lines.append(f'    {leave}RECOMP_REGS_OUT();')
    lines.append('}')
    out = re.sub(r'\breturn;', '{ %sRECOMP_REGS_OUT(); return; }' % leave, '\n'.join(lines))
    # x87 slots through _ST(i)/_STI(i) (recomp_types.h): the ring's st(i),
    # or under RECOMP_X87_LOCAL a local while the function pushed it
    out = re.sub(r'(?<![\w])_st\[(\d+)\]', r'_ST(\1)', out)
    out = re.sub(r'(?<![\w])g_st_i64\[(\d+)\]', r'_STI(\1)', out)
    return re.sub(r'CMP_(\w+)\(_fpu_cmp\)',
                  lambda m: f'((_fpu_cmp) {FPU_CMP.get(m.group(1), "==")} 0)', out)


def alias_stub(name, va, parent):
    """The entry function for an alias whose code lifts inside `parent`
    (lift_function_linear's alias_entries): enter the parent at `va`. The
    alias was reached by a call or a dispatch like any entry, so this is a
    plain C call, and the parent's `ret` on that path is the alias's own."""
    return 'void %s(void) { g_alias_entry = 0x%08Xu; %s(); }\n' % (name, va & 0xFFFFFFFF, parent)


def write_chunk(output_dir, file_idx, funcs):
    """Write function code to a source file."""
    filename = f'recomp_{file_idx:04d}.c'
    filepath = os.path.join(output_dir, filename)
    with open(filepath, 'w') as f:
        f.write('/* Auto-generated by XWA recompiler - DO NOT EDIT */\n')
        f.write(f'/* File {file_idx}: {len(funcs)} functions */\n\n')
        f.write('#define RECOMP_GENERATED_CODE\n')
        f.write('#include "recomp_types.h"\n')
        f.write('#include "recomp_funcs.h"\n')
        f.write('#include <math.h>\n')
        f.write('#include <string.h>\n\n')
        for code, addr, name in funcs:
            f.write(code)
            f.write('\n\n')


EXTENT_REACH = 0x40000      # cap on how far one function's body may reach
BACK_REACH = 0x100          # ...and how far below its entry a chunk may sit


def _jump_table(ins, code, code_start, lo, hi, limit=1024, read=None):
    """Arms of `jmp dword ptr [reg*4 + table]`, read while they land in [lo, hi).

    read(va, n), when given, reads a table outside `code`: CodeWarrior keeps
    its switch tables in .data, and an unread table left the arms out of the
    body, each lifted as an entry of its own that jumped back in through the
    dispatcher -- one host stack frame per character its strtoul scanned,
    until the stack ran out (Tribes 2, 0x006D0EF0)."""
    if not ins.operands or ins.operands[0].type != X86_OP_MEM:
        return []
    mem = ins.operands[0].mem
    # or a byte-offset index into a cs: table (user32 0xBFF55BDA: `jmp cs:[edx + table]`)
    cs_bytes = mem.segment == X86_REG_CS and mem.base and not mem.index
    if not cs_bytes and (mem.base or not mem.index or mem.scale != 4):
        return []
    disp = mem.disp & 0xFFFFFFFF
    if read is not None and not 0 <= disp - code_start < len(code):
        buf = read(disp - 64, 64 + 4 * limit) or b''
        return _jump_table(ins, buf, disp - 64, lo, hi, limit) if len(buf) > 64 else []
    # A table's first entries can be unused: CRT memmove indexes one with
    # `edi & 3` on a path where that is never 0, and its slot 0 overlaps the
    # bytes of the jmp before it. Stopping at the first bad entry lost every
    # arm. So skip up to three leading bad entries; after the first good one,
    # a bad entry ends the table.
    base = (mem.disp & 0xFFFFFFFF) - code_start
    arms, at, k = [], base, 0
    while 0 <= at <= len(code) - 4 and len(arms) < limit:
        t = int.from_bytes(code[at:at + 4], 'little')
        if lo <= t < hi:
            arms.append(t)
        elif arms or k >= 3:
            break
        at += 4
        k += 1
    # ...and the index can be negative. CRT memcpy's backward copy does
    # `jmp [ecx*4 + 0xacdf88]` with ecx from -3 to 0, so its arms sit below the
    # displacement; reading only upward lost them (ITAIL 0x00ACDFAC). Take the
    # contiguous run of valid entries below it too.
    #
    # An entry never points into its own table, which is data. MSVC 2 puts
    # the table straight after `jmp [reg*4 + table]`, so the dword below the
    # table is that jmp's displacement: the table's own address, always in
    # range. Taken as an arm, the table's bytes were walked as code, their
    # garbage decode ran into the first real instruction after the table from
    # the middle, and the body lifted both streams interleaved: a call
    # returned into the middle of its own bytes (Hover!, 0x004164A0). A second
    # jmp through the same table reads the same dword (CRT memcpy's backward
    # copy: Hover! 0x00440489, SimCity 2000 0x0048ECB1), so the test is where
    # the entry points, not which jmp is reading.
    #
    # How far down: a signed char index reaches -128. Borland's hand-written
    # preprocessor lexer does `movsx eax, byte [class + c]; jg ...; jmp cs:[eax*4
    # + table]` with 35 arms below the base; a 64-byte cap kept 16 of them and
    # the rest ran as unresolved ITAILs forever (BCC 5.5 bcc32, 0x0048E222).
    table_end = at + code_start          # where the upward scan stopped
    at = base - 4
    while at >= 0 and base - at <= 128 * 4:
        t = int.from_bytes(code[at:at + 4], 'little')
        if not lo <= t < hi or at + code_start <= t < table_end:
            break
        arms.append(t)
        at -= 4
    return arms


def _computed_jump(recent, lo, hi):
    """Targets of `and r, M; ...; neg r; add r, imm; jmp r`: imm - 0 .. imm - M.

    AMD's MMX memcpy (memcpy_amd, inlined as appMemcpy into every Unreal
    Engine 2 module) copies the odd tail with a run of one-byte movsb/movsd
    and enters the run part-way by computing the address: `and ecx, 7`, `neg
    ecx`, `add ecx, <end of run>`, `jmp ecx`. Nothing branches to the run, so
    the walk never reached it and every tail copy was an unresolved ITAIL
    (Unreal Tournament 2004's Core.dll, 0x101011CE). The targets are exact:
    one byte per step, from the end of the run back M bytes. `recent` is the
    instructions before the jmp and the jmp, oldest first."""
    if len(recent) < 4:
        return []
    jmp, add, neg = recent[-1], recent[-2], recent[-3]
    if not (jmp.operands and jmp.operands[0].type == X86_OP_REG and add.mnemonic == 'add'
            and neg.mnemonic == 'neg' and len(add.operands) == 2
            and add.operands[0].type == X86_OP_REG and add.operands[1].type == X86_OP_IMM
            and add.operands[0].reg == jmp.operands[0].reg and neg.operands
            and neg.operands[0].type == X86_OP_REG and neg.operands[0].reg == jmp.operands[0].reg):
        return []
    reg, end = jmp.operands[0].reg, add.operands[1].imm & 0xFFFFFFFF
    for ins in reversed(recent[:-3]):
        if (ins.mnemonic == 'and' and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG
                and ins.operands[0].reg == reg and ins.operands[1].type == X86_OP_IMM):
            m = ins.operands[1].imm & 0xFFFFFFFF
            if m < 64 and lo <= end - m and end < hi:
                return [end - k for k in range(m + 1)]
            return []
    return []


def true_extent(md, code, code_start, start, hard_end, entries, reached=None, behind=None,
                called=None, seeds=(), far=None, read=None):
    """Exact end of the body at `start`: the highest address reached by
    fallthrough and direct branches. Returns (end, clean).

    A catalog gives an entry and a reachability bound, and neither is an
    extent. Clamping to the next entry cuts functions in half at false starts;
    trusting a reachability `end` decodes unrelated code as one body. Walking
    the branches settles it (forcecommander, where both were tried and broke).

    * A `jmp` to another entry in `entries` is a tail call and ends the path.
      `entries` must hold only real starts, not alias entries: an ordinary
      jump to an alias would stop the walk early (forcecommander 0x00554A00).
    * Fallthrough into another entry ends the path only after a `call`: that
      is the one way real code falls into the next function (a call to a
      noreturn function with nothing after it). After any other instruction
      the "entry" is a false start inside this body, and stopping there cut
      CRT parse_cmdline at 0x00AE7147 into an infinite `dec eax; jmp` loop
      (The Movies).
    * `hard_end` is a reach cap (EXTENT_REACH), never the catalog's clamped
      end. MSVC calls a function's own __finally block with a `call` into the
      middle of its body; the block is then an entry, and the parent's exit
      path jumps past it. Bounded by the clamp, CRT calloc lost its epilogue
      to an unresolved ITAIL (The Movies, 0x00AD578C).

    * `jmp [reg*4 + table]` (an MSVC switch) is followed through the table:
      each dword is an arm while it lands inside [start, hard_end). Without
      this every arm past the table was outside the body and CRT memcpy's
      tail copies became unresolved ITAILs (The Movies, 0x00ACDE33).

    * A computed `jmp reg` into a run of one-byte copies (`and r, M; neg r;
      add r, imm; jmp r`: memcpy_amd) takes imm - 0 .. imm - M as roots
      (_computed_jump).

    `clean` is False when no path reached ret, int3, a tail call or another
    entry: a health metric for the catalog, not an error.

    Pass a set as `reached` to get every instruction address the walk
    decoded; linear_disassemble_function takes it to lift exactly those, so a
    jump table's bytes are never decoded as instructions.

    Pass a set as `behind` to collect direct branch targets below `start` that
    are not entries: the evidence find_splits() uses.

    Pass a set as `called` to collect the targets of direct calls in the body:
    a lift driver needs every one of them dispatchable, catalogued or not.

    Pass a set as `far` to collect direct branch targets at or beyond
    `hard_end` and fallthroughs cut by that cap. The lifter makes them
    tail dispatches, so a driver has to make them dispatchable.
    CA-Visual Objects' class-init stubs end
    `je <shared failure tail>` megabytes away, in the middle of another body
    (Retail Plus Lite: `je 0x0077A9FB` from 0x004723C8).

    `seeds`: more addresses in this body that nothing in it branches to. An
    __except block is one: only _except_handler3 reaches it, through the
    scope table, and it must be in the body for the landing pad to reach it
    (eh32.frame). One can lie below `start`: a catch block's `try` continues
    above the block's own entry in MSVC 2022's layout.
    """
    view = memoryview(code)
    seen = reached if reached is not None else set()
    low = max(code_start, start - BACK_REACH)
    work, top, clean = [start] + [s for s in seeds if low <= s < hard_end], start, False
    deferred = set()        # branches to entries: tail calls, unless inside our span
    while True:
        while work:
            va = work.pop()
            if va in seen or not (low <= va < hard_end):
                continue
            after_call = False
            recent = []
            for ins in decode(md, view[va - code_start:hard_end - code_start], va):
                recent = recent[-5:] + [ins]
                if ins.address in seen:
                    break
                if after_call and ins.address in entries:
                    clean = True        # a noreturn call fell into the next function
                    break
                after_call = ins.mnemonic == 'call'
                seen.add(ins.address)
                top = max(top, ins.address + ins.size)
                m = ins.mnemonic
                if m.split()[-1] in ('ret', 'retn'):   # `repz ret` ends a body too
                    m = m.split()[-1]
                t = None
                if ins.operands and ins.operands[0].type == X86_OP_IMM:
                    t = ins.operands[0].imm & 0xFFFFFFFF
                if m in ('ret', 'retn', 'retf', 'iret', 'int3', 'hlt'):
                    clean = True
                    break
                branch = m == 'jmp' or m in COND_JUMPS or m.startswith('loop')
                if called is not None and m == 'call' and t is not None:
                    called.add(t)
                if (behind is not None and branch and t is not None and t < start
                        and t not in entries):
                    behind.add(t)
                if (far is not None and branch and t is not None and t >= hard_end
                        and t not in entries):
                    far.add(t)
                if branch and t is not None and start < t < hard_end:
                    (deferred.add if t in entries else work.append)(t)
                # Hand-written CRT routines (strchr, strlen) put a shared exit
                # just BELOW their entry, after int3 padding, and jump back to
                # it. Padding before the target says it is not the middle of
                # the function before this one (that would be a split).
                elif (branch and t is not None and low <= t < start and t not in entries
                        and code[t - code_start - 1] == 0xCC):
                    work.append(t)
                if m == 'jmp':
                    if t is None:
                        arms = (_jump_table(ins, code, code_start, start, hard_end, read=read)
                                or _computed_jump(recent, start, hard_end))
                        work.extend(a for a in arms if a not in entries)
                        deferred.update(a for a in arms if a in entries)
                        clean = clean or not arms   # an indirect tail call ends the body
                    elif not (low <= t < hard_end) or t in entries:
                        clean = True
                    break
            else:
                # A branch can land just short of the cap. When the run
                # reaches it, the emitted fallthrough also needs a dispatch
                # entry. Restart at the next whole instruction, even if
                # the cap falls partway through it.
                if far is not None and hard_end < code_start + len(view):
                    nxt = recent[-1].address + recent[-1].size if recent else va
                    if 0 <= hard_end - nxt < 15:
                        offset = nxt - code_start
                        if next(md.disasm(view[offset:offset + 15], nxt, 1), None):
                            if nxt not in entries:
                                far.add(nxt)
                            clean = True
        # A jump to an "entry" inside the span this body already covers is not
        # a tail call: the entry is a false start in our own code. CRT _stat
        # jumps to its own cleanup at a catalogued 0x00AD3D45; treated as a
        # tail call, the cleanup ran twice and FindClose freed a handle twice.
        inside = [t for t in deferred if t < top and t not in seen]
        if not inside:
            break
        deferred.difference_update(inside)
        work.extend(inside)
    return top, clean


def find_splits(md, code, code_start, code_end, entries):
    """Entries that are really the middle of the entry before them.

    A catalog splits a function when it takes a loop head or a jump target for
    a start. Two things then break: the parent's walk stops when it falls
    through into the false entry, and the false entry's own backward jumps
    land in its parent, where there is no label, so they become unresolved
    ITAILs (The Movies: 2,080 of them in one region).

    The code says which entries these are. A real function does not branch
    backward into the body of the function before it; a split does. So an
    entry E is a split when a walk from E branches to an address that is not
    an entry, lies below E, and lies at or above the entry before E. Treat the
    result like alias entries: remove them from the set true_extent's
    `entries` gets, and keep them dispatchable.
    """
    ordered = sorted(e for e in entries if code_start <= e < code_end)
    # Splits come in chains: Rise of Legends has 0x0063005F, 0x0063006D and
    # 0x00630073 inside one loop at 0x0062FE40, each after a call. Each walk
    # stops at the next false entry, so only 0x00630073 sees the back edge
    # (to 0x00630060), and that lies below the entry just before it. Missed,
    # the loop ran as nested calls and overflowed the host stack. So also
    # count a back edge into code an earlier entry's own walk reaches.
    # ponytail: looks back CHAIN entries; a longer chain stays unsplit.
    CHAIN = 8
    reach_of = {}

    def reaches(p, t):
        if p not in reach_of:
            r = set()
            true_extent(md, code, code_start, p, min(p + EXTENT_REACH, code_end), entries, reached=r)
            reach_of[p] = r
        return t in reach_of[p]

    splits = set()
    for i, e in enumerate(ordered):
        if i == 0:
            continue
        back = set()
        true_extent(md, code, code_start, e, min(e + EXTENT_REACH, code_end), entries,
                    behind=back)
        # A branch out of the code section (kernel32 2000 has them, into data
        # the walk decoded) is no back edge of this one.
        back = {t for t in back if code_start < t < e and code[t - code_start - 1] != 0xCC}
        if any(ordered[i - 1] <= t for t in back) or any(
                reaches(p, t) for t in back for p in ordered[max(0, i - CHAIN):i] if p <= t):
            splits.add(e)
    return splits


def closure(functions, roots, limit):
    """Breadth-first call-graph closure from `roots`, at most `limit` entries.

    `functions` maps address -> catalog entry with a `calls_to` list (disasm32's
    output). Breadth-first because the first N functions reached from the
    entry point are the startup path, which is what a first run needs; lift
    that, stub the rest to report themselves, and grow by measurement.
    """
    from collections import deque
    seen, order, q = set(), [], deque(r for r in roots if r in functions)
    seen.update(q)
    while q and len(order) < limit:
        a = q.popleft()
        order.append(a)
        for t in functions[a].get('calls_to', ()):
            if t in functions and t not in seen:
                seen.add(t)
                q.append(t)
    return order


def _selftest():
    """Lift a hand-assembled function and check the emitted C.

    This file spent its whole life unimportable -- `from tools.pe_analyze import
    ...` was never a valid path -- so every project forked it instead. A test
    that merely imports it would already have caught that, which is most of why
    this exists.
    """
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    # A loop's target is a block leader, so its goto has a label to land on.
    #   0x1000: inc eax / 0x1001: loop 0x1000 / 0x1003: ret
    code = bytes([0x40, 0xE2, 0xFD, 0xC3])
    _, lead = linear_disassemble_function(md, code, 0x1000, 0x1000, 0x1004)
    assert 0x1000 in lead and 0x1003 in lead, lead

    #   push ebp / mov ebp,esp / mov eax,[ebp+8] / jmp eax   (indirect tail)
    code = bytes([0x55, 0x8B, 0xEC, 0x8B, 0x45, 0x08, 0xFF, 0xE0])
    base = 0x00401000
    insns, leaders = linear_disassemble_function(
        md, code, base, base, base + len(code))
    assert insns, 'nothing disassembled'
    assert any(i.is_uncond_jump and i.get_branch_target() is None for i in insns),         'the indirect jmp was not recognised'

    out = lift_function_linear(Lifter(iat_map={}), 'sub_00401000',
                              insns, leaders, base)

    # The preamble is the contract lift32 publishes, and nothing more.
    for decl in lift32.FUNCTION_LOCALS:
        assert decl in out, 'missing declared local: %s' % decl

    # The two declarations that used to be emitted here and were wrong. Both
    # expand through recomp_types.h macros, so a local of the same name shadows
    # the global and the breakage is silent.
    for bad in ('double _st[8]', 'int _fp_top = 0', 'uint16_t _fpu_cw',
                'uint32_t ebp = 0'):
        assert bad not in out, 'emitted a shadowing declaration: %s' % bad

    assert 'RECOMP_ENTER(0x00401000u);' in out, out

    # An indirect jump must route through the local label dispatch, so a switch
    # arm inside this same function is reachable; the global dispatch table only
    # knows function entries and would fail to resolve it.
    assert '_ljump:' in out and 'switch (_itail_tgt)' in out, out
    assert 'default: RECOMP_ITAIL(_itail_tgt);' in out, out
    # ...and with an indirect jump present, every instruction gets a label.
    labels = re.findall(r'(?m)^\s*(L_[0-9A-Fa-f]{8})\s*:', out)
    assert len(labels) >= len(insns) - 1, (len(labels), len(insns))

    # memcpy_amd's tail: a computed jmp into a run of one-byte movsb. The run
    # is reached only through `add ecx, <end of run>; jmp ecx`.
    #   0x1000: and ecx,3 / neg ecx / add ecx,0x1010 / jmp ecx /
    #   0x100D: movsb*3 / 0x1010: ret
    amd = bytes([0x83, 0xE1, 0x03, 0xF7, 0xD9, 0x81, 0xC1, 0x10, 0x10, 0x00, 0x00,
                 0xFF, 0xE1, 0xA4, 0xA4, 0xA4, 0xC3])
    seen = set()
    true_extent(md, amd, 0x1000, 0x1000, 0x1000 + len(amd), set(), reached=seen)
    assert {0x100D, 0x100E, 0x100F, 0x1010} <= seen, sorted(seen)

    # int3 is padding BETWEEN functions and unreachable filler INSIDE one.
    #   cmp ebx,0x6c / jbe +1 / int3 / xor eax,eax / ret
    # MSVC emits exactly this for __assume(0), and breaking at the int3 dropped
    # everything a jcc jumped over -- silently, because the target was still a
    # known leader, so the body kept a label it could not place and turned it
    # into a tail transfer to a VA nobody lifted.
    over = bytes([0x83, 0xFB, 0x6C,        # cmp ebx, 0x6c
                  0x76, 0x01,              # jbe +1  (over the int3)
                  0xCC,                    # int3
                  0x33, 0xC0, 0xC3])       # xor eax,eax / ret
    i3, l3 = linear_disassemble_function(md, over, base, base, base + len(over))
    assert i3[-1].mnemonic == 'ret', [i.mnemonic for i in i3]
    assert base + 6 in l3, 'the jumped-over continuation is not a leader'
    out3 = lift_function_linear(Lifter(iat_map={}), 'sub_00401000', i3, l3, base)
    assert 'RECOMP_ITAIL' not in out3, 'the continuation became a tail transfer'

    # A body cut before a shared epilogue must fall INTO it, not return past
    # it: push ebx / xor ebx,ebx -- and the pop/ret belongs to the next entry.
    fall = bytes([0x53, 0x33, 0xDB])
    i4, l4 = linear_disassemble_function(md, fall, base, base, base + len(fall))
    out4 = lift_function_linear(Lifter(iat_map={}), 'sub_00401000', i4, l4, base)
    assert 'RECOMP_ITAIL(0x00401003u); { RECOMP_REGS_OUT(); return; } /* falls through */' in out4, out4

    # ...and so must a gap in the MIDDLE of a body. The walk reached the call
    # and the ret but not the nop between (the shape of a false catalog entry
    # right after a call); the call must not run on into the ret.
    #   1000 call 1006 / 1005 nop / 1006 ret
    mid = bytes([0xE8, 0x01, 0x00, 0x00, 0x00, 0x90, 0xC3])
    i5, l5 = linear_disassemble_function(md, mid, base, base, base + len(mid),
                                         reached={base, base + 6})
    assert [i.address - base for i in i5] == [0, 6], [hex(i.address) for i in i5]
    out5 = lift_function_linear(Lifter(iat_map={}), 'sub_00401000', i5, l5, base)
    assert 'RECOMP_ITAIL(0x00401005u); { RECOMP_REGS_OUT(); return; } /* falls through past a gap */' in out5, out5

    # A backward branch is a loop: it gets a RECOMP_BACKEDGE before it, so a
    # spin-wait cannot keep other guest threads off the machine forever.
    #   1000 mov eax,[0x2000] / 1005 test eax,eax / 1007 je 1000 / 1009 ret
    spin = bytes([0xA1, 0x00, 0x20, 0x00, 0x00, 0x85, 0xC0, 0x74, 0xF7, 0xC3])
    i6, l6 = linear_disassemble_function(md, spin, base, base, base + len(spin))
    out6 = lift_function_linear(Lifter(iat_map={}), 'sub_00401000', i6, l6, base)
    assert out6.count('RECOMP_BACKEDGE();') == 1, out6
    assert out6.index('RECOMP_BACKEDGE();') < out6.index('0x00401007'), out6
    assert 'RECOMP_BACKEDGE' not in out3, 'a forward branch is not a loop'

    # `push label; jmp X` is a call returning to `label` only when X is not
    # this body's own code. Here X (0x1009) is the body's epilogue and the
    # push is an argument for it: a plain push and a goto, no call.
    #   1000 push 0x1000 / 1005 jmp 1009 / 1007 nop / 1008 nop / 1009 ret 4
    own = bytes([0x68, 0x00, 0x10, 0x40, 0x00, 0xEB, 0x02, 0x90, 0x90, 0xC2, 0x04, 0x00])
    i7, l7 = linear_disassemble_function(md, own, base, base, base + len(own),
                                         reached={base, base + 5, base + 9})
    out7 = lift_function_linear(Lifter(iat_map={}), 'sub_00401000', i7, l7, base)
    assert 'RECOMP_CALL' not in out7 and 'goto L_00401009;' in out7, out7

    # ...and trailing int3 padding still ends the body: the first one is
    # emitted (it lifts to a trap, which is correct for unreachable filler) and
    # the sweep stops rather than decoding the rest of the padding run.
    pad = bytes([0x33, 0xC0, 0xC3, 0xCC, 0xCC, 0xCC])
    i4, _ = linear_disassemble_function(md, pad, base, base, base + len(pad))
    assert [i.mnemonic for i in i4] == ['xor', 'ret', 'int3'],         [i.mnemonic for i in i4]

    # ...and a jmp OVER a padding run must not end the body either. MSVC left
    # thirteen int3 between a `jmp` and its target in sub_0066E150, and
    # stopping at the first one dropped four leaders, each of which came out as
    # a RECOMP_ITAIL to a VA nobody lifted.
    #   xor eax,eax / jmp +2 / int3 / int3 / ret
    gap = bytes([0x33, 0xC0,               # xor eax, eax
                 0xEB, 0x02,               # jmp +2  (over both int3)
                 0xCC, 0xCC,               # padding
                 0xC3])                    # ret
    i5, l5 = linear_disassemble_function(md, gap, base, base, base + len(gap))
    assert [i.mnemonic for i in i5] == ['xor', 'jmp', 'int3', 'ret'],         [i.mnemonic for i in i5]
    assert base + 6 in l5, 'the jump target past the padding is not a leader'
    out5 = lift_function_linear(Lifter(iat_map={}), 'sub_00401000', i5, l5, base)
    assert 'RECOMP_ITAIL' not in out5, 'the block past the padding was dropped'
    # ...and the int3 before the gap must not fall through into it.
    assert 'int3 breakpoint */ { RECOMP_REGS_OUT(); return; }' in out5, out5

    # A straight-line function needs no dispatch machinery at all.
    ret = bytes([0x33, 0xC0, 0xC3])            # xor eax,eax / ret
    i2, l2 = linear_disassemble_function(md, ret, base, base, base + len(ret))
    out2 = lift_function_linear(Lifter(iat_map={}), 'sub_00401000', i2, l2, base)
    assert '_ljump' not in out2 and 'switch (_itail_tgt)' not in out2, out2

    # MSVC's float comparison, which is the shape that matters: the branch is
    # taken on `ah`, not on the compare, so `fnstsw` has to produce a real
    # status word. Emitted as a comment it left `ah` stale and every float
    # comparison in the binary branched on whatever was in it.
    #
    #   fld dword [ebp+8] / fcomp dword [ebp+0xc] / fnstsw ax / test ah,0x41 / ret
    fcmp = bytes([0xD9, 0x45, 0x08,
                  0xD8, 0x5D, 0x0C,
                  0xDF, 0xE0,
                  0xF6, 0xC4, 0x41,
                  0xC3])
    i3, l3 = linear_disassemble_function(md, fcmp, base, base, base + len(fcmp))
    out3 = lift_function_linear(Lifter(iat_map={}), 'sub_00401000', i3, l3, base)
    assert '_fpu_cmp' in out3, out3
    assert 'fnstsw - FPU status to ax' not in out3, 'fnstsw is still a comment'
    assert '0x4000u' in out3 and '0x0100u' in out3, out3
    assert 'eax = (eax & 0xFFFF0000u)' in out3, out3

    # true_extent: the calloc shape. A calls its own __finally block B, jumps
    # over it, and its exit path (jne) lands on an epilogue past B. The catalog
    # has B as an entry; the extent must still reach the epilogue, and stop at
    # C, which A never reaches. C ends in a (noreturn) call that falls into D,
    # and must stop there.
    #   1000 test eax,eax / 1002 jne 100c / 1004 call 100b / 1009 jmp 100c
    #   100b B: ret / 100c xor eax,eax / 100e ret / 100f C: call 1000 / 1014 D: ret
    code = bytes([0x85, 0xC0, 0x75, 0x08, 0xE8, 0x02, 0x00, 0x00, 0x00, 0xEB, 0x01,
                  0xC3, 0x31, 0xC0, 0xC3, 0xE8, 0xEC, 0xFF, 0xFF, 0xFF, 0xC3])
    ents = {0x1000, 0x100B, 0x100F, 0x1014}
    assert true_extent(md, code, 0x1000, 0x1000, 0x1015, ents) == (0x100F, True)
    assert true_extent(md, code, 0x1000, 0x100F, 0x1015, ents) == (0x1014, True)
    # ...and the old bound (the catalog clamp at B) is exactly what lost it.
    assert true_extent(md, code, 0x1000, 0x1000, 0x100B, ents)[0] == 0x100B
    # Falling into an "entry" after anything but a call means the entry is a
    # false start inside this body (CRT parse_cmdline): keep going.
    assert true_extent(md, bytes([0x90, 0x90, 0xC3]), 0x1000, 0x1000, 0x1003,
                       {0x1000, 0x1001}) == (0x1003, True)

    # A switch: jmp [eax*4 + 0x1008], a pad byte, the table (arms 0x1010,
    # 0x1012), then the arms. The walk must reach both arms, and the sweep
    # given the walk's set must decode the arms and not the table bytes.
    #   1000 jmp [eax*4+1008] / 1007 int3 / 1008 dd 1010, 1012 / 1010 xor / 1012 ret
    code = bytes([0xFF, 0x24, 0x85, 0x08, 0x10, 0x00, 0x00, 0xCC,
                  0x10, 0x10, 0x00, 0x00, 0x12, 0x10, 0x00, 0x00,
                  0x31, 0xC0, 0xC3])
    got = set()
    assert true_extent(md, code, 0x1000, 0x1000, 0x1013, {0x1000}, reached=got) == (0x1013, True)
    assert got == {0x1000, 0x1010, 0x1012}, sorted(map(hex, got))
    insns, _ = linear_disassemble_function(md, code, 0x1000, 0x1000, 0x1013, reached=got)
    assert [i.address for i in insns] == [0x1000, 0x1010, 0x1012], [hex(i.address) for i in insns]

    # A table indexed by a negative signed char, 20 arms deep below its base
    # (Borland's lexer, BCC 5.5): all 20 must be found, not the first 16.
    #   1000 dd 1058..106B (20 arms) / 1050 jmp [eax*4+104C] / 1057 nop...
    code = (b''.join((0x1058 + i).to_bytes(4, 'little') for i in range(20))
            + bytes([0xFF, 0x24, 0x85, 0x4C, 0x10, 0x00, 0x00]) + bytes([0x90]) * 0x20)
    jmp = next(md.disasm(code[0x50:0x57], 0x1050))
    assert sorted(_jump_table(jmp, code, 0x1000, 0x1050, 0x1077)) == [0x1058 + i for i in range(20)]

    # A biased table: slot 0 is never used and holds garbage (memmove).
    #   1000 jmp [eax*4+1007] / 1007 dd garbage, 1010 / 1010 ret
    code = bytes([0xFF, 0x24, 0x85, 0x07, 0x10, 0x00, 0x00, 0xEF, 0xBE, 0xAD, 0xDE,
                  0x10, 0x10, 0x00, 0x00, 0x90, 0xC3])
    got = set()
    true_extent(md, code, 0x1000, 0x1000, 0x1011, {0x1000}, reached=got)
    assert 0x1010 in got, sorted(map(hex, got))

    # The strchr shape: the found-exit sits BELOW the entry, after int3 padding.
    #   1000 cc / 1001 X: dec eax / 1002 ret / 1003 E: test eax,eax / 1005 je 1001 / 1007 ret
    code = bytes([0xCC, 0x48, 0xC3, 0x85, 0xC0, 0x74, 0xFA, 0xC3])
    got = set()
    assert true_extent(md, code, 0x1000, 0x1003, 0x1008, {0x1003}, reached=got) == (0x1008, True)
    assert {0x1001, 0x1002} <= got, sorted(map(hex, got))
    assert find_splits(md, code, 0x1000, 0x1008, {0x1000, 0x1003}) == set()
    insns, leaders = linear_disassemble_function(md, code, 0x1000, min(got), 0x1008, reached=got)
    assert [i.address for i in insns] == [0x1001, 0x1002, 0x1003, 0x1005, 0x1007]

    # A negative index: the arms sit below the displacement (memcpy's backward
    # copy). 1000 jmp [ecx*4+100b] / 1007 dd 100f / 100b dd garbage / 100f ret
    code = bytes([0xFF, 0x24, 0x8D, 0x0B, 0x10, 0x00, 0x00, 0x0F, 0x10, 0x00, 0x00,
                  0xEF, 0xBE, 0xAD, 0xDE, 0xC3])
    got = set()
    true_extent(md, code, 0x1000, 0x1000, 0x1010, {0x1000}, reached=got)
    assert 0x100F in got, sorted(map(hex, got))

    # MSVC 2's inline table: straight after the jmp, so the dword below it
    # is the jmp's own displacement (the table address) and must not be read
    # as a negative-index arm. 1000 jmp [eax*4+1007] / 1007 dd 100b / 100b ret
    code = bytes([0xFF, 0x24, 0x85, 0x07, 0x10, 0x00, 0x00, 0x0B, 0x10, 0x00, 0x00, 0xC3])
    got = set()
    true_extent(md, code, 0x1000, 0x1000, 0x100C, {0x1000}, reached=got)
    assert got == {0x1000, 0x100B}, sorted(map(hex, got))
    # ...and a second jmp through the same table, further down, reads the
    # same dword: it must not take it either (CRT memcpy's backward copy).
    #   ... / 100c jmp [eax*4+1007] / 1013 ret
    code = code + bytes([0xFF, 0x24, 0x85, 0x07, 0x10, 0x00, 0x00, 0xC3])
    second = next(md.disasm(code[0xC:0x13], 0x100C))
    assert _jump_table(second, code, 0x1000, 0x1000, 0x1014) == [0x100B]

    # A table outside the code section (CodeWarrior's .data) is read through
    # read(va, n): jmp [eax*4 + 0x5000], table {1003, 1007}.
    far = next(md.disasm(bytes([0xFF, 0x24, 0x85, 0x00, 0x50, 0x00, 0x00]), 0x1000))
    data = {0x5000 + i: b for i, b in enumerate(bytes.fromhex('03100000071000000000ffff'))}
    rd = lambda va, n: bytes(data.get(va + i, 0) for i in range(n))  # noqa: E731
    assert _jump_table(far, code, 0x1000, 0x1000, 0x1014, read=rd) == [0x1003, 0x1007]
    assert _jump_table(far, code, 0x1000, 0x1000, 0x1014) == []

    # The _stat shape: a jump to a catalogued "entry" that lies inside this
    # body's own span is internal, not a tail call.
    #   1000 je 1006 / 1002 xor eax,eax / 1004 jmp 1009 / 1006 E: inc eax
    #   1007 jmp 1009 / 1009 ret
    code = bytes([0x74, 0x04, 0x31, 0xC0, 0xEB, 0x03, 0x40, 0xEB, 0x00, 0xC3])
    got = set()
    assert true_extent(md, code, 0x1000, 0x1000, 0x100A, {0x1000, 0x1006},
                       reached=got) == (0x100A, True)
    assert 0x1006 in got and 0x1007 in got, sorted(map(hex, got))

    # A split: the catalog took 0x1003, the middle of a loop, for an entry.
    #   1000 xor eax,eax / 1002 inc eax / 1003 cmp eax,5 / 1006 jb 1002 / 1008 ret
    code = bytes([0x31, 0xC0, 0x40, 0x83, 0xF8, 0x05, 0x72, 0xFA, 0xC3])
    ents = {0x1000, 0x1003}
    assert true_extent(md, code, 0x1000, 0x1000, 0x1009, ents) == (0x1009, True)  # walks through it
    assert find_splits(md, code, 0x1000, 0x1009, ents) == {0x1003}
    assert true_extent(md, code, 0x1000, 0x1000, 0x1009, ents - {0x1003}) == (0x1009, True)
    # ...and a real neighbour is not a split: C above only falls into D.
    code = bytes([0x90, 0x90, 0xC3, 0x40, 0xC3])     # 1000 nop,nop,ret / 1003 D: inc, ret
    assert find_splits(md, code, 0x1000, 0x1005, {0x1000, 0x1003}) == set()

    fns = {1: {'calls_to': [2, 3]}, 2: {'calls_to': [4]}, 3: {}, 4: {'calls_to': [1]}}
    assert closure(fns, [1], 10) == [1, 2, 3, 4]
    assert closure(fns, [1], 2) == [1, 2]

    print('generate.py self-test OK')


def main():
    if '--selftest' in sys.argv:
        _selftest()
        return
    exe_path = sys.argv[1] if len(sys.argv) > 1 else 'config/xwingalliance_decrypted.exe'
    output_dir = sys.argv[2] if len(sys.argv) > 2 else 'src/game/recomp/gen'
    split_size = int(sys.argv[3]) if len(sys.argv) > 3 else 500

    os.makedirs(output_dir, exist_ok=True)

    print(f'[*] Loading PE: {exe_path}', flush=True)
    info = analyze_pe(exe_path)
    iat_map = build_iat_map(info)

    with open(exe_path, 'rb') as f:
        pe_data = f.read()

    code_start = info.code_start
    code_end = info.code_end

    # Read code section
    text_sect = [s for s in info.sections if s.name == '.text'][0]
    offset = text_sect.raw_offset
    size = min(text_sect.virtual_size, text_sect.raw_size)
    code_data = pe_data[offset:offset + size]
    print(f'[*] Code: 0x{code_start:08X}-0x{code_end:08X} ({len(code_data):,} bytes)', flush=True)

    # Phase 1: Find entries
    print('[*] Phase 1: Finding function entries...', flush=True)
    entries = find_entries(code_data, code_start, code_end)
    print(f'[*] Found {len(entries)} function entries', flush=True)

    # Phase 2: Disassemble + lift
    print('[*] Phase 2: Disassembling and lifting...', flush=True)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    lifter = Lifter(iat_map=iat_map)

    all_entries = []
    func_stats = []
    error_count = 0
    file_idx = 0
    chunk_funcs = []
    start = time.time()

    for idx, addr in enumerate(entries):
        # Function end = next entry or code end (cap at 64KB)
        if idx + 1 < len(entries):
            func_end = min(entries[idx + 1], addr + 65536)
        else:
            func_end = min(code_end, addr + 65536)

        if func_end - addr < 2:
            continue

        name = f'sub_{addr:08X}'

        try:
            instructions, leaders = linear_disassemble_function(
                md, code_data, code_start, addr, func_end)

            if not instructions:
                continue

            # Trim: stop at first int3, and skip garbage after ret
            # unless a label follows (which indicates a reachable block)
            trimmed = []
            seen_ret = False
            for insn in instructions:
                if insn.mnemonic == 'int3':
                    break
                # After a ret, only continue if this address is a jump target
                if seen_ret:
                    if insn.address not in leaders:
                        continue  # skip garbage between ret and next label
                    seen_ret = False  # found a label, resume
                trimmed.append(insn)
                if insn.is_ret:
                    seen_ret = True
            if not trimmed:
                continue

            code = lift_function_linear(lifter, name, trimmed, leaders, addr)
            chunk_funcs.append((code, addr, name))
            all_entries.append((addr, name))

            func_stats.append({
                'address': f'0x{addr:08X}',
                'address_int': addr,
                'name': name,
                'num_instructions': len(trimmed),
            })

        except Exception as e:
            stub = f'/* ERROR: {name} at 0x{addr:08X}: {e} */\nvoid {name}(void) {{ /* error */ }}\n'
            chunk_funcs.append((stub, addr, name))
            all_entries.append((addr, name))
            error_count += 1

        # Write chunk
        if len(chunk_funcs) >= split_size:
            write_chunk(output_dir, file_idx, chunk_funcs)
            elapsed = time.time() - start
            rate = len(all_entries) / elapsed if elapsed > 0 else 0
            print(f'[*] {len(all_entries)}/{len(entries)} functions '
                  f'({file_idx + 1} files, {rate:.0f}/s, {error_count} err)', flush=True)
            file_idx += 1
            chunk_funcs = []

    # Write remaining
    if chunk_funcs:
        write_chunk(output_dir, file_idx, chunk_funcs)
        file_idx += 1

    # Phase 3: Header + dispatch
    print('[*] Phase 3: Generating header and dispatch table...', flush=True)

    header_path = os.path.join(output_dir, 'recomp_funcs.h')
    with open(header_path, 'w') as f:
        f.write('#pragma once\n#include <stdint.h>\n\n')
        f.write(f'/* {len(all_entries)} recompiled functions */\n\n')
        for addr, name in all_entries:
            f.write(f'void {name}(void);  /* 0x{addr:08X} */\n')

    dispatch_path = os.path.join(output_dir, 'recomp_dispatch.c')
    with open(dispatch_path, 'w') as f:
        f.write('#include "recomp_types.h"\n')
        f.write('#include "recomp_funcs.h"\n\n')
        f.write('const recomp_dispatch_entry_t recomp_dispatch_table[] = {\n')
        for addr, name in sorted(all_entries, key=lambda x: x[0]):
            f.write(f'    {{ 0x{addr:08X}u, {name} }},\n')
        f.write('};\n\n')
        f.write(f'const uint32_t recomp_dispatch_count = {len(all_entries)};\n')

    # Export function list
    with open('config/functions.json', 'w') as f:
        json.dump(func_stats, f, indent=2)

    elapsed = time.time() - start
    total_lines = 0
    total_bytes = 0
    for fn in os.listdir(output_dir):
        fp = os.path.join(output_dir, fn)
        if os.path.isfile(fp):
            total_bytes += os.path.getsize(fp)
            with open(fp, 'r') as f:
                total_lines += sum(1 for _ in f)

    print(f'\n[*] === COMPLETE ===', flush=True)
    print(f'[*] {len(all_entries)} functions recompiled', flush=True)
    print(f'[*] {file_idx} source files + header + dispatch', flush=True)
    print(f'[*] {error_count} errors', flush=True)
    print(f'[*] {total_lines:,} total lines of C', flush=True)
    print(f'[*] {total_bytes / 1048576:.1f} MB of generated code', flush=True)
    print(f'[*] Time: {elapsed:.1f}s', flush=True)


if __name__ == '__main__':
    main()
