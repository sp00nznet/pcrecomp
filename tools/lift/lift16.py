"""
lift.py - 16-bit x86 to C Code Lifter

Translates decoded x86-16 instructions into C code that operates on
the CPU state struct. Each original function becomes a C function
taking a CPU* parameter.

Generated code style:
    void res_001234(CPU *cpu) {
        push16(cpu, cpu->bp);           // push bp
        cpu->bp = cpu->sp;              // mov bp, sp
        cpu->sp -= 0x10;               // sub sp, 0x10
        ...
    }

Part of the Civ Recomp project (sp00nznet/civ)
"""

from decode16 import (Decoder, Instruction, OpType, Operand,
                      REG8_NAMES, REG16_NAMES, REG32_NAMES, SREG_NAMES)

# Name of the host routine a DIV/IDIV by zero calls. On real hardware this is
# INT 0; a lifted program cannot raise that, and killing the process on the
# first one is the wrong trade -- a lifter that mis-sized one operand produces
# a stream of them, and the first few are the diagnosis.
#
# This used to be the literal `catz_div0` at all six emission sites, so every
# project after Catz inherited that project's prefix and had to alias it. Set
# it before lifting if your runtime names the routine something else:
#
#     import lift16
#     lift16.DIV0_FN = 'mygame_div0'
#
# Projects carrying the old name only need `#define catz_div0 recomp_div0`.
DIV0_FN = 'recomp_div0'

# On a 286 and later a divide fault returns to the divide itself, and a game's
# INT 0 handler may count on it: Red Baron's halves the dividend and lets the
# divide run again until the quotient fits. Set this to a function name to get
# that: `int NAME(CPU *cpu)` is called instead of DIV0_FN, with cpu->cs:ip at
# the divide, runs the handler, and returns nonzero to run the divide again
# with the registers and memory as the handler left them. None: as before.
DIV0_RETRY_FN = None


def _reg8(op: Operand) -> str:
    """Generate C expression for 8-bit register access."""
    return f'cpu->{REG8_NAMES[op.reg]}'

def _reg16(op: Operand) -> str:
    """Generate C expression for 16-bit register access."""
    return f'cpu->{REG16_NAMES[op.reg]}'

def _reg32(op: Operand) -> str:
    """Generate C expression for 32-bit register access."""
    return f'cpu->{REG32_NAMES[op.reg]}'

def _sreg(op: Operand) -> str:
    """Generate C expression for segment register access. CS is constant per
    function (the code segment) and cpu->cs is not maintained across the C-call
    dispatch, so reads of CS (push cs, mov r,cs, cs: far pointers) must use the
    segment constant — otherwise cs:-relative data pointers carry a stale seg."""
    if SREG_NAMES[op.reg] == 'cs':
        return _cseg()
    return f'cpu->{SREG_NAMES[op.reg]}'

# addr32 string ops lifted with 32-bit esi/edi: mnemonic -> (kind, width)
_A32_STR = {f'{k}{c}': (k, w) for k in ('movs', 'stos', 'lods', 'scas', 'cmps') for c, w in (('b', 8), ('w', 16), ('d', 32))}
_A32_ACC = {8: 'cpu->al', 16: 'cpu->ax', 32: 'cpu->eax'}

def _wsz(op: Operand) -> str:
    """Operand width suffix for flag/temp helpers: '8' | '16' | '32'."""
    if op is None:
        return '16'
    if op.type == OpType.REG8 or op.size == 1:
        return '8'
    if op.type == OpType.REG32 or op.size == 4:
        return '32'
    return '16'

# The code segment of the function currently being lifted. CS-relative memory
# operands (jump/switch tables, embedded read-only data) must read from THIS
# fixed segment, not the runtime cpu->cs — the lifter does not track cpu->cs
# across calls, so it goes stale and reads the wrong segment's data.
_CODE_SEG = None

def _mem_addr(op: Operand) -> tuple:
    """Generate (seg_expr, off_expr) for memory operand."""
    if op.seg == 'cs' and _CODE_SEG is not None:
        seg = f'SEG_{_CODE_SEG}'        # this function's code segment (constant)
    elif op.seg:
        seg = f'cpu->{op.seg}'
    else:
        seg = 'cpu->ds'

    if op.disp_ip is not None:
        return seg, f'mem_read16(cpu, {_cseg()}, 0x{op.disp_ip:X})'

    parts = []
    if op.base:
        parts.append(f'cpu->{op.base}')
    if op.index:
        scale = getattr(op, 'scale', 1)
        parts.append(f'cpu->{op.index}' + (f' * {scale}' if scale > 1 else ''))

    # A 32-bit base or index (`es:[edi]`, an operand-size 386 routine in a
    # 16-bit program) addresses past 64 KB of a selector whose limit allows it:
    # Win16 games blit whole WinG surfaces that way, KRNL386 walks its arenas
    # as `[eax+8]`. The sum and the displacement are then 32-bit, not wrapped
    # to 16. ADDR32(...) marks the offset for _read/_write, which use the
    # 32-bit-offset accessors; anywhere else it is just the value.
    a32 = any(r and str(r).startswith('e') for r in (op.base, op.index))
    # a 67h [disp32] / moffs32 past 64K (GDI's `mov ebx, ds:[10060h]` into
    # its Local32 header) is a 32-bit offset too
    a32 = a32 or (not parts and op.disp > 0xFFFF)
    mask, cast, u = (0xFFFFFFFF, 'uint32_t', 'u') if a32 else (0xFFFF, 'uint16_t', '')
    if op.disp:
        if op.disp < 0:
            disp_str = f'- 0x{(-op.disp) & mask:X}{u}'
        else:
            disp_str = f'+ 0x{op.disp & mask:X}{u}'
        if parts:
            off = f'({cast})({" + ".join(parts)} {disp_str})'
        else:
            off = f'0x{op.disp & mask:X}{u}'
    elif parts:
        if len(parts) == 1:
            off = parts[0]
        else:
            off = f'({cast})({" + ".join(parts)})'
    else:
        off = '0'

    if a32:
        off = f'ADDR32({off})'
    return seg, off


def _acc(fn: str, off: str) -> str:
    """mem_read8 -> mem_read8_32 when the offset is 32-bit (ADDR32)."""
    return fn + '_32' if off.startswith('ADDR32(') else fn

def _cseg() -> str:
    """This function's code segment as a C expression (constant when known).
    Near indirect call/jmp targets live in CS, which is constant per function;
    cpu->cs is not maintained across far calls, so prefer the constant."""
    return f'SEG_{_CODE_SEG}' if _CODE_SEG is not None else 'cpu->cs'

def _read(op: Operand) -> str:
    """Generate C expression to read an operand value."""
    if op.type == OpType.REG8:
        return _reg8(op)
    elif op.type == OpType.REG16:
        return _reg16(op)
    elif op.type == OpType.REG32:
        return _reg32(op)
    elif op.type == OpType.SREG:
        return _sreg(op)
    elif op.type == OpType.IMM32:
        return f'0x{op.disp & 0xFFFFFFFF:X}u'
    elif op.type in (OpType.IMM8, OpType.IMM16):
        return f'0x{op.disp & 0xFFFF:X}'
    elif op.type == OpType.MEM or op.type == OpType.MOFFS:
        seg, off = _mem_addr(op)
        if op.size == 1:
            return f'{_acc("mem_read8", off)}(cpu, {seg}, {off})'
        elif op.size == 4:
            return f'{_acc("mem_read32", off)}(cpu, {seg}, {off})'
        else:
            return f'{_acc("mem_read16", off)}(cpu, {seg}, {off})'
    return '/* ??? */'

def _write(op: Operand, val: str) -> str:
    """Generate C statement to write a value to an operand."""
    if op.type == OpType.REG8:
        return f'{_reg8(op)} = (uint8_t)({val});'
    elif op.type == OpType.REG16:
        return f'{_reg16(op)} = (uint16_t)({val});'
    elif op.type == OpType.REG32:
        return f'{_reg32(op)} = (uint32_t)({val});'
    elif op.type == OpType.SREG:
        # Reads of CS use the per-function segment constant, but a WRITE to a
        # segment register must hit the live register. (SEG_xxxx is a #define and
        # cannot be assigned.) `mov cs,*` is rare/odd but must at least compile.
        dst = f'cpu->{SREG_NAMES[op.reg]}'
        return f'{dst} = (uint16_t)({val});'
    elif op.type == OpType.MEM or op.type == OpType.MOFFS:
        seg, off = _mem_addr(op)
        if op.size == 1:
            return f'{_acc("mem_write8", off)}(cpu, {seg}, {off}, (uint8_t)({val}));'
        elif op.size == 4:
            return f'{_acc("mem_write32", off)}(cpu, {seg}, {off}, (uint32_t)({val}));'
        else:
            return f'{_acc("mem_write16", off)}(cpu, {seg}, {off}, (uint16_t)({val}));'
    return f'/* write ??? = {val} */;'

def _label(addr: int, prefix: str = '') -> str:
    """Generate a label name for an address."""
    if prefix:
        return f'L_{prefix}_{addr:06X}'
    return f'L_{addr:06X}'


def patch_immediates(inst, smc, segment_base):
    """Rewrite immediates in place using write sites in inst.offset coordinates."""
    # Self-modified immediates. Hand-written inner loops patch constants
    # into their own instructions before running them -- the JAM wall
    # scaler stores its per-column step into an `add edx, imm32` with
    # `mov cs:[imm], edx` -- so a constant lifted as a C literal is the
    # placeholder the programmer typed (often 12345678h), not the value.
    # `smc_imm` holds the linear addresses something writes to; an
    # immediate overlapping one is read from guest memory instead. The
    # immediate is always an instruction's trailing bytes.
    for op in (inst.op1, inst.op2, inst.op3):
        if op is None or op.type not in (OpType.IMM8, OpType.IMM16, OpType.IMM32):
            continue
        n = {OpType.IMM8: 1, OpType.IMM16: 2, OpType.IMM32: 4}[op.type]
        opc = inst.raw.lstrip(bytes([0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF2, 0xF3]))[:1]
        sext = opc in (b'\x83', b'\x6b', b'\x6a')    # imm8, widened by the CPU
        if sext:
            n = 1
        at = inst.offset + inst.length - n
        if not any(a in smc for a in range(at, at + n)):
            continue
        if sext:
            raise ValueError(f'self-modified sign-extended imm8 at {inst.offset:X}')
        op.type, op.seg, op.base, op.index = OpType.MEM, 'cs', '', ''
        op.disp, op.size = (at - segment_base) & 0xFFFF, n


class Lifter:
    """Lifts x86-16 instructions to C code."""

    def __init__(self, overlay_bases=None, hdr_size=0x200, known_funcs=None,
                 reloc_words=None, load_seg=0, computed_ret=False):
        self.output = []
        self.indent = 1
        self.labels_needed = set()
        self.func_calls = set()     # Near call targets in this function
        self.ovl_calls = set()      # Overlay call targets
        self.func_name = ''         # Current function name (for label uniqueness)
        self.valid_addrs = set()    # Valid instruction addresses in current function
        # Map overlay number -> code_offset (absolute file offset of overlay code start)
        self.overlay_bases = overlay_bases or {}
        # MZ header size (for computing far call file offsets)
        self.hdr_size = hdr_size
        # Set of known function file offsets (for resolving far calls)
        self.known_funcs = known_funcs or set()
        # File offsets of MZ-relocated 16-bit words. An immediate sitting at one
        # of these is a segment value the DOS loader would fix up by adding the
        # load segment, so the lift bakes (value + load_seg) into the C instead.
        # Without it the C start-up's `mov ax, DGROUP` loads the *link-time*
        # segment and every global access lands 0x1100 bytes short of the data.
        # Empty by default: a project that lifts per-segment (NE) has the
        # relocations applied already and must leave this alone.
        self.reloc_words = reloc_words or set()
        self.load_seg = load_seg
        # INT numbers lowered to int_handler() (through the vector table)
        # instead of the direct dos_int21/bios_int10/bios_int16/mouse_int33
        self.vectored_ints = set()
        # A near `ret` whose popped IP is not the 0xFFFF call sentinel is a
        # computed jump (`push continuation; ...; ret`), dispatched in this
        # function's code segment instead of returning to the C caller.
        # Opt-in: output unchanged when off.
        self.computed_ret = computed_ret

    def _emit(self, code: str, comment: str = ''):
        """Emit a line of C code with optional comment."""
        pad = '    ' * self.indent
        if comment:
            # Align comments
            line = f'{pad}{code}'
            if len(line) < 44:
                line += ' ' * (44 - len(line))
            line += f' /* {comment} */'
        else:
            line = f'{pad}{code}'
        self.output.append(line)

    def _emit_label(self, addr: int):
        """Emit a label if it's referenced (idempotent within a function)."""
        if addr in self.labels_needed and addr not in self.labels_emitted:
            self.labels_emitted.add(addr)
            self.output.append(f'{_label(addr, self.func_name)}:;')

    def _tail_jump(self, abs_t: int) -> str:
        """C statement for a jump that leaves the current function: tail-call the
        target function (if known) or dispatch by address, then return."""
        if abs_t in self.known_funcs:
            fn = self.known_funcs[abs_t]
            self.func_calls.add(fn)
            return f'{fn}(cpu); return;'
        # No 16-bit mask on the paragraph: below 1 MB (every real-mode image) it
        # changes nothing, and an NE module past 1 MB (Oddballz's 1.4 MB WAD)
        # needs the high bits so ne_lift can turn the pair back into a segment
        # offset -- masked, it came out as `0x-E8121` and did not compile.
        return (f'recomp_dispatch(cpu, 0x{abs_t >> 4:X}, '
                f'0x{abs_t & 0xF:X}); return;')

    def _tick_back_edge(self, inst, target):
        """A backward branch is a loop iteration, and a loop is the only place a
        real machine would have taken an interrupt. A guest that busy-waits on a
        counter its own timer ISR increments -- `cmp word [tick], ax / jb` --
        never leaves its C function, so without a poll here nothing else in the
        program ever runs again. Costs one decrement per iteration, and nothing
        at all unless the project builds with the interrupt hook."""
        if target <= inst.address:
            self._emit('RECOMP_TICK(cpu);')

    def _smc_short_jmp(self, inst):
        """Instruction starts a `jmp short` can reach when the program patches
        its displacement (the byte after EB is in `smc_imm`), else None.
        Unrolled blitters patch it with the width of the next span, so the
        jump lands part-way into the run: a DOS game's sprite drawer stores
        a byte from a per-width table into `cs:` before each row."""
        smc = getattr(self, 'smc_imm', None)
        op1 = inst.op1
        if not (smc and _CODE_SEG is not None and inst.mnemonic == 'jmp' and op1
                and op1.type == OpType.REL8 and inst.raw[:1] == b'\xEB'
                and inst.offset + 1 in smc):
            return None
        nxt = inst.address + inst.length
        return sorted(a for a in self.valid_addrs if -128 <= a - nxt <= 127)

    def lift_instruction(self, inst: Instruction, func_start: int):
        """Lift a single instruction to C code."""
        m = inst.mnemonic
        op1 = inst.op1
        op2 = inst.op2
        op3 = inst.op3

        # 67h makes loop/loopz/loopnz/jcxz count in ECX (the MASI mixer's
        # inner loops do: `67 E2 xx`).
        _cx = 'cpu->ecx' if getattr(inst, 'addr32', False) else 'cpu->cx'

        # Relocation fixup: if this instruction's trailing 16-bit word was an MZ
        # relocation target, its immediate operand is a segment value. Rebase it
        # by the load segment, exactly as the DOS loader would.
        if self.reloc_words and inst.length >= 2 and                 (inst.offset + inst.length - 2) in self.reloc_words:
            for op in (op1, op2, op3):
                if op and op.type == OpType.IMM16:
                    op.disp = (op.disp + self.load_seg) & 0xFFFF

        smc = getattr(self, 'smc_imm', None)
        if smc and _CODE_SEG is not None:
            patch_immediates(inst, smc, int(_CODE_SEG, 16) * 16)

        # The source operand of a string instruction is DS:SI *by default* and
        # takes a segment override like any other memory reference; the ES:DI
        # destination cannot be overridden. Ignoring the prefix turns `es lodsb`
        # into a read from the data segment -- DinoPark's text-mode read strips
        # carriage returns with exactly that instruction, so every buffered read
        # through a text stream came back holding the first bytes of DGROUP
        # instead of the file.
        _ssg = 'cpu->ds'
        if inst.seg_override:
            _ssg = (f'SEG_{_CODE_SEG}' if inst.seg_override == 'cs' and _CODE_SEG
                    else f'cpu->{inst.seg_override}')

        # Emit label if this address is a jump target
        self._emit_label(inst.address)

        # Format original instruction as comment
        raw_hex = ' '.join(f'{b:02X}' for b in inst.raw[:6])
        orig = repr(inst)

        # 67h on a string op makes it walk ESI/EDI and count ECX, which the
        # forms below do not model. Say so rather than lift its 16-bit twin.
        # movs/stos/lods are modelled: esi/edi step through the _32 accessors.
        if getattr(inst, 'addr32', False) and m in _A32_STR:
            k, w = _A32_STR[m]
            n = w // 8
            step = f'(df(cpu) ? -{n} : {n})'
            src = f'mem_read{w}_32(cpu, {_ssg}, cpu->esi)'
            body = {'movs': f'mem_write{w}_32(cpu, cpu->es, cpu->edi, {src}); cpu->esi += {step}; cpu->edi += {step};',
                    'stos': f'mem_write{w}_32(cpu, cpu->es, cpu->edi, ({_A32_ACC[w]})); cpu->edi += {step};',
                    'lods': f'{_A32_ACC[w]} = {src}; cpu->esi += {step};',
                    'scas': f'flags_cmp{w}(cpu, {_A32_ACC[w]}, mem_read{w}_32(cpu, cpu->es, cpu->edi)); cpu->edi += {step};',
                    'cmps': f'flags_cmp{w}(cpu, {src}, mem_read{w}_32(cpu, cpu->es, cpu->edi)); '
                            f'cpu->esi += {step}; cpu->edi += {step};'}[k]
            self._emit(body, orig)
            return
        if getattr(inst, 'addr32', False) and (
                m[:4] in ('outs', 'insb', 'insw', 'insd') or m == 'xlat'):   # not movsx: m[:4] == 'movs'
            self._emit(f'/* UNHANDLED: addr32 {m} */', orig)
            return

        # ─── Data movement ───

        if m == 'mov':
            self._emit(_write(op1, _read(op2)), orig)

        elif m == 'xchg':
            self._emit(f'{{ uint{_wsz(op1)}_t _t = {_read(op1)}; '
                       f'{_write(op1, _read(op2))} '
                       f'{_write(op2, "_t")} }}', orig)

        elif m == 'lea':
            # LEA computes effective address without memory access. With 67h
            # into a 32-bit register it is plain 32-bit arithmetic
            # (`lea eax, [ebx+ebx*2]`), not an offset: no 16-bit wrap.
            if getattr(inst, 'addr32', False) and op1.type == OpType.REG32:
                terms = [f'cpu->{op2.base}'] if op2.base else []
                if op2.index:
                    terms.append(f'cpu->{op2.index} * {op2.scale}')
                terms.append(f'0x{op2.disp & 0xFFFFFFFF:X}u')
                self._emit(_write(op1, f'(uint32_t)({" + ".join(terms)})'), orig)
            else:
                _, off = _mem_addr(op2)
                self._emit(_write(op1, off), orig)

        elif m in ('lds', 'les', 'lss', 'lfs', 'lgs'):
            # Load far pointer: reg = [mem], SREG = [mem+2]. The destination
            # register is often also part of the address (e.g. `les di,[di]` for
            # linked-list walks), so both words must be read into temps using the
            # ORIGINAL address before either register is written. lss/lfs/lgs are
            # the 386 forms loading SS/FS/GS — e.g. the Jet stack-switch thunk's
            # `lss sp, ss:[2]` that restores the caller's stack after the call.
            sreg = {'lds': 'cpu->ds', 'les': 'cpu->es', 'lss': 'cpu->ss',
                    'lfs': 'cpu->fs', 'lgs': 'cpu->gs'}[m]
            seg, off = _mem_addr(op2)
            if _wsz(op1) == '32':   # o32: m16:32, a dword offset then the selector at +4
                self._emit(f'{{ uint32_t _o = mem_read32(cpu, {seg}, {off}); '
                           f'uint16_t _s = mem_read16(cpu, {seg}, (uint16_t)({off} + 4)); '
                           f'{_reg32(op1)} = _o; {sreg} = _s; }}', orig)
                return
            # m16:16 is one contiguous operand even at offset FFFEh.
            read = _acc('mem_read32', off)
            self._emit(f'{{ uint32_t _p = {read}(cpu, {seg}, {off}); '
                       f'{_reg16(op1)} = (uint16_t)_p; {sreg} = _p >> 16; }}', orig)

        elif m == 'cbw':
            self._emit('cpu->ax = (uint16_t)(int16_t)(int8_t)cpu->al;', orig)

        elif m == 'cwd':
            self._emit('cpu->dx = (cpu->ax & 0x8000) ? 0xFFFF : 0x0000;', orig)

        elif m == 'cwde':   # sign-extend AX -> EAX
            self._emit('cpu->eax = (uint32_t)(int32_t)(int16_t)cpu->ax;', orig)

        elif m == 'cdq':    # sign-extend EAX -> EDX:EAX
            self._emit('cpu->edx = (cpu->eax & 0x80000000u) ? 0xFFFFFFFFu : 0;', orig)

        # ─── Stack ───

        elif m == 'push':
            if _wsz(op1) == '32':
                self._emit(f'push32(cpu, {_read(op1)});', orig)
            else:
                self._emit(f'push16(cpu, {_read(op1)});', orig)

        elif m == 'pop':
            if _wsz(op1) == '32':
                self._emit(_write(op1, 'pop32(cpu)'), orig)
            else:
                self._emit(_write(op1, 'pop16(cpu)'), orig)

        elif m == 'pushf':
            # bit 1 of FLAGS is reserved and always reads 1; the helpers never set it. Spelled out:
            # runtime/win16/cpu.h, which ne_lift.py's output uses, has no cpu_flags16
            self._emit('push16(cpu, (uint16_t)(cpu->flags | 0x0002));', orig)

        elif m == 'popf':
            self._emit('cpu->flags = pop16(cpu);', orig)

        elif m == 'pushfd':
            self._emit('push32(cpu, (uint16_t)(cpu->flags | 0x0002));', orig)

        elif m == 'popfd':
            self._emit('cpu->flags = (uint16_t)pop32(cpu);', orig)

        elif m == 'pushad':
            self._emit('{ uint16_t _sp = cpu->sp; '
                       'push32(cpu, cpu->eax); push32(cpu, cpu->ecx); '
                       'push32(cpu, cpu->edx); push32(cpu, cpu->ebx); '
                       'push32(cpu, _sp); push32(cpu, cpu->ebp); '
                       'push32(cpu, cpu->esi); push32(cpu, cpu->edi); }', orig)

        elif m == 'popad':
            self._emit('cpu->edi = pop32(cpu); cpu->esi = pop32(cpu); '
                       'cpu->ebp = pop32(cpu); (void)pop32(cpu); /* skip ESP */ '
                       'cpu->ebx = pop32(cpu); cpu->edx = pop32(cpu); '
                       'cpu->ecx = pop32(cpu); cpu->eax = pop32(cpu);', orig)

        elif m == 'pusha':
            self._emit('{ uint16_t _sp = cpu->sp; '
                       'push16(cpu, cpu->ax); push16(cpu, cpu->cx); '
                       'push16(cpu, cpu->dx); push16(cpu, cpu->bx); '
                       'push16(cpu, _sp); push16(cpu, cpu->bp); '
                       'push16(cpu, cpu->si); push16(cpu, cpu->di); }', orig)

        elif m == 'popa':
            self._emit('cpu->di = pop16(cpu); cpu->si = pop16(cpu); '
                       'cpu->bp = pop16(cpu); (void)pop16(cpu); /* skip SP */ '
                       'cpu->bx = pop16(cpu); cpu->dx = pop16(cpu); '
                       'cpu->cx = pop16(cpu); cpu->ax = pop16(cpu);', orig)

        # ─── Arithmetic ───

        elif m == 'add':
            sz = _wsz(op1)
            self._emit(_write(op1,
                f'flags_add{sz}(cpu, {_read(op1)}, {_read(op2)})'), orig)

        # The carry is a third input, not something that can be folded into the
        # source: `flags_add16(a, b + cf)` with b = 0FFFFh and CF set adds zero
        # and reports no carry out, so the high word of a long addition came
        # out wrong whenever the low word was all ones.
        elif m == 'adc':
            self._emit(_write(op1,
                f'flags_adc(cpu, {_read(op1)}, {_read(op2)}, {_wsz(op1)})'), orig)

        elif m == 'sub':
            sz = _wsz(op1)
            self._emit(_write(op1,
                f'flags_sub{sz}(cpu, {_read(op1)}, {_read(op2)})'), orig)

        elif m == 'sbb':
            self._emit(_write(op1,
                f'flags_sbb(cpu, {_read(op1)}, {_read(op2)}, {_wsz(op1)})'), orig)

        elif m == 'cmp':
            sz = _wsz(op1)
            self._emit(f'flags_cmp{sz}(cpu, {_read(op1)}, {_read(op2)});', orig)

        elif m == 'inc':
            sz = _wsz(op1)
            self._emit(f'{{ int _cf = cf(cpu); '
                       f'{_write(op1, f"flags_add{sz}(cpu, {_read(op1)}, 1)")} '
                       f'if (_cf) cpu->flags |= FLAG_CF; '
                       f'else cpu->flags &= ~FLAG_CF; }}', orig)

        elif m == 'dec':
            sz = _wsz(op1)
            self._emit(f'{{ int _cf = cf(cpu); '
                       f'{_write(op1, f"flags_sub{sz}(cpu, {_read(op1)}, 1)")} '
                       f'if (_cf) cpu->flags |= FLAG_CF; '
                       f'else cpu->flags &= ~FLAG_CF; }}', orig)

        elif m == 'neg':
            sz = _wsz(op1)
            self._emit(_write(op1, f'flags_sub{sz}(cpu, 0, {_read(op1)})'), orig)

        elif m == 'mul':
            if _wsz(op1) == '32':
                self._emit(f'{{ uint64_t _r = (uint64_t)cpu->eax * '
                           f'(uint32_t){_read(op1)}; '
                           f'cpu->eax = (uint32_t)_r; cpu->edx = (uint32_t)(_r >> 32); '
                           f'cpu->flags = (cpu->flags & ~(FLAG_CF|FLAG_OF)) | '
                           f'(cpu->edx ? FLAG_CF|FLAG_OF : 0); }}', orig)
            elif op1.size == 1 or op1.type == OpType.REG8:
                self._emit(f'{{ uint16_t _r = (uint16_t)cpu->al * {_read(op1)}; '
                           f'cpu->ax = _r; '
                           f'cpu->flags = (cpu->flags & ~(FLAG_CF|FLAG_OF)) | '
                           f'(_r > 0xFF ? FLAG_CF|FLAG_OF : 0); }}', orig)
            else:
                self._emit(f'{{ uint32_t _r = (uint32_t)cpu->ax * {_read(op1)}; '
                           f'cpu->ax = (uint16_t)_r; cpu->dx = (uint16_t)(_r >> 16); '
                           f'cpu->flags = (cpu->flags & ~(FLAG_CF|FLAG_OF)) | '
                           f'(cpu->dx ? FLAG_CF|FLAG_OF : 0); }}', orig)

        elif m == 'imul' and op2 is not None:
            # Two-operand imul: op1 = op1 * op2 (truncated, signed); CF/OF on
            # overflow. The 0x69/0x6B forms carry a third operand -- the real
            # source -- in op3, and there the destination is write-only.
            src = op3 if op3 is not None else op1
            sz = _wsz(op1)
            st = {'8': 'int8_t', '16': 'int16_t', '32': 'int32_t'}[sz]
            self._emit(f'{{ long long _r = (long long)({st})({_read(src)}) * '
                       f'({st})({_read(op2)}); '
                       f'{_write(op1, f"(uint{sz}_t)_r")} '
                       f'cpu->flags = (cpu->flags & ~(FLAG_CF|FLAG_OF)) | '
                       f'((_r != ({st})_r) ? (FLAG_CF|FLAG_OF) : 0); }}', orig)

        elif m == 'imul':
            if _wsz(op1) == '32':
                # EDX:EAX = EAX * src. Without this the 0x66-prefixed form fell
                # through to the 16-bit case, which reads AX and writes DX:AX --
                # silently wrong by a factor of 2^16 on every 32-bit multiply.
                self._emit(f'{{ long long _r = (long long)(int32_t)cpu->eax * '
                           f'(int32_t){_read(op1)}; '
                           f'cpu->eax = (uint32_t)(uint64_t)_r; '
                           f'cpu->edx = (uint32_t)((uint64_t)_r >> 32); '
                           f'cpu->flags = (cpu->flags & ~(FLAG_CF|FLAG_OF)) | '
                           f'((_r != (int32_t)_r) ? FLAG_CF|FLAG_OF : 0); }}', orig)
            elif op1.size == 1 or op1.type == OpType.REG8:
                self._emit(f'{{ int16_t _r = (int16_t)(int8_t)cpu->al * '
                           f'(int8_t){_read(op1)}; '
                           f'cpu->ax = (uint16_t)_r; '
                           f'cpu->flags = (cpu->flags & ~(FLAG_CF|FLAG_OF)) | '
                           f'((uint16_t)_r != (uint16_t)(int16_t)(int8_t)_r ? '
                           f'FLAG_CF|FLAG_OF : 0); }}', orig)
            else:
                self._emit(f'{{ int32_t _r = (int32_t)(int16_t)cpu->ax * '
                           f'(int16_t){_read(op1)}; '
                           f'cpu->ax = (uint16_t)_r; '
                           f'cpu->dx = (uint16_t)((uint32_t)_r >> 16); '
                           f'cpu->flags = (cpu->flags & ~(FLAG_CF|FLAG_OF)) | '
                           f'((uint32_t)_r != (uint32_t)(int32_t)(int16_t)_r ? '
                           f'FLAG_CF|FLAG_OF : 0); }}', orig)

        elif m in ('div', 'idiv'):
            # A divide faults (INT 0) on a zero divisor AND when the quotient
            # does not fit the destination -- a game that installs its own INT
            # 0 handler counts on both: Microsoft Space Simulator's saturates
            # the quotient and skips the instruction. Before the call to
            # DIV0_FN, cpu->cs:ip is set to the faulting instruction, so a
            # runtime can give the handler the frame the CPU would have.
            # (In C an overflowing quotient is truncated or, for INT64_MIN/-1,
            # kills the host process.)
            ip = inst.address & 0xFFFF
            fault = f'{{ cpu->cs = {_cseg()}; cpu->ip = 0x{ip:04X}; {DIV0_FN}("{m}{_wsz(op1) if op1.size != 1 and op1.type != OpType.REG8 else "8"}"); }}'
            if DIV0_RETRY_FN:
                fault = f'{{ cpu->cs = {_cseg()}; cpu->ip = 0x{ip:04X}; if ({DIV0_RETRY_FN}(cpu)) continue; }}'
            begin, end = ('for (;;) {', ' break; }') if DIV0_RETRY_FN else ('{', ' }')
            if m == 'div' and _wsz(op1) == '32':
                self._emit(f'{begin} uint64_t _n = ((uint64_t)cpu->edx << 32) | cpu->eax; '
                           f'uint32_t _d = (uint32_t){_read(op1)}; '
                           f'if (_d && _n / _d <= 0xFFFFFFFFull) {{ cpu->eax = (uint32_t)(_n / _d); '
                           f'cpu->edx = (uint32_t)(_n % _d); }} else {fault}{end}', orig)
            elif m == 'div' and (op1.size == 1 or op1.type == OpType.REG8):
                self._emit(f'{begin} uint16_t _n = cpu->ax; uint8_t _d = {_read(op1)}; '
                           f'if (_d && _n / _d <= 0xFF) {{ cpu->al = (uint8_t)(_n / _d); '
                           f'cpu->ah = (uint8_t)(_n % _d); }} else {fault}{end}', orig)
            elif m == 'div':
                self._emit(f'{begin} uint32_t _n = ((uint32_t)cpu->dx << 16) | cpu->ax; '
                           f'uint16_t _d = {_read(op1)}; '
                           f'if (_d && _n / _d <= 0xFFFFu) {{ cpu->ax = (uint16_t)(_n / _d); '
                           f'cpu->dx = (uint16_t)(_n % _d); }} else {fault}{end}', orig)
            elif _wsz(op1) == '32':
                # `cdq; idiv dword` is the standard 32-bit scale-then-divide.
                # The 16-bit fallback built the dividend from DX:AX and truncated
                # the divisor to int16, so a divisor of 0x10000 became 0 and the
                # host took a #DE the guest would never have raised.
                self._emit(f'{begin} long long _n = (long long)(((uint64_t)cpu->edx << 32) '
                           f'| cpu->eax); int32_t _d = (int32_t){_read(op1)}; '
                           f'long long _q = (_d && !(_d == -1 && _n == (-0x7FFFFFFFFFFFFFFFLL - 1))) ? _n / _d : 0; '
                           f'if (_d && _q == (long long)(int32_t)_q && !(_d == -1 && _n == (-0x7FFFFFFFFFFFFFFFLL - 1))) '
                           f'{{ cpu->eax = (uint32_t)(int32_t)_q; '
                           f'cpu->edx = (uint32_t)(int32_t)(_n % _d); }} else {fault}{end}', orig)
            elif op1.size == 1 or op1.type == OpType.REG8:
                self._emit(f'{begin} int16_t _n = (int16_t)cpu->ax; '
                           f'int8_t _d = (int8_t){_read(op1)}; int _q = _d ? (int)_n / _d : 0; '
                           f'if (_d && _q >= -128 && _q <= 127) {{ cpu->al = (uint8_t)(int8_t)_q; '
                           f'cpu->ah = (uint8_t)(int8_t)((int)_n % _d); }} else {fault}{end}', orig)
            else:
                self._emit(f'{begin} int32_t _n = (int32_t)(((uint32_t)cpu->dx << 16) '
                           f'| cpu->ax); int16_t _d = (int16_t){_read(op1)}; '
                           f'long long _q = _d ? (long long)_n / _d : 0; '
                           f'if (_d && _q >= -32768 && _q <= 32767) {{ cpu->ax = (uint16_t)(int16_t)_q; '
                           f'cpu->dx = (uint16_t)(int16_t)((long long)_n % _d); }} else {fault}{end}', orig)

        # ─── Logic ───

        elif m == 'and':
            val = f'{_read(op1)} & {_read(op2)}'
            sz = _wsz(op1)
            self._emit(f'{{ uint{sz}_t _r = {val}; '
                       f'flags_logic{sz}(cpu, _r); '
                       f'{_write(op1, "_r")} }}', orig)

        elif m == 'or':
            val = f'{_read(op1)} | {_read(op2)}'
            sz = _wsz(op1)
            self._emit(f'{{ uint{sz}_t _r = {val}; '
                       f'flags_logic{sz}(cpu, _r); '
                       f'{_write(op1, "_r")} }}', orig)

        elif m == 'xor':
            val = f'{_read(op1)} ^ {_read(op2)}'
            sz = _wsz(op1)
            self._emit(f'{{ uint{sz}_t _r = {val}; '
                       f'flags_logic{sz}(cpu, _r); '
                       f'{_write(op1, "_r")} }}', orig)

        elif m == 'test':
            val = f'{_read(op1)} & {_read(op2)}'
            sz = _wsz(op1)
            self._emit(f'flags_logic{sz}(cpu, {val});', orig)

        elif m == 'not':
            self._emit(_write(op1, f'~{_read(op1)}'), orig)

        # ─── Shifts ───

        elif m in ('shl', 'sal'):
            r = _read(op1)
            cnt = _read(op2)
            sz = _wsz(op1)
            bits = int(sz)
            # A zero count leaves every flag alone -- the old form computed
            # `_v >> (bits - 0)` and called flags_shift anyway, so `shl r, cl`
            # with cl=0 clobbered CF/SF/ZF/PF. Counts >= width also ran off the
            # end of the shift. OF was never set at all (flags_shift only does
            # SZP), which left a stale bit from whatever ran before.
            self._emit(f'{{ uint{sz}_t _v = {r}; uint8_t _c = ({cnt}) & 0x1F; '
                       f'if (_c) {{ uint{sz}_t _r = (_c >= {bits}) ? 0 '
                       f': (uint{sz}_t)(_v << _c); '
                       f'int _cf = (_c <= {bits}) ? ((_v >> ({bits} - _c)) & 1) : 0; '
                       f'cpu->flags = (cpu->flags & ~(FLAG_CF | FLAG_OF)) '
                       f'| (_cf ? FLAG_CF : 0) '
                       f'| ((((_r >> ({bits} - 1)) & 1) ^ _cf) ? FLAG_OF : 0); '
                       f'flags_shift{sz}(cpu, _r); '
                       f'{_write(op1, "_r")} }} }}', orig)

        elif m == 'shr':
            r = _read(op1)
            cnt = _read(op2)
            sz = _wsz(op1)
            # `_c - 1` on a uint8_t zero is 255, so a zero count shifted by
            # 255 (undefined) and clobbered flags that must stay untouched.
            # SHR's OF is the top bit of the ORIGINAL operand.
            bits = int(sz)
            self._emit(f'{{ uint{sz}_t _v = {r}; uint8_t _c = ({cnt}) & 0x1F; '
                       f'if (_c) {{ uint{sz}_t _r = (_c >= {bits}) ? 0 '
                       f': (uint{sz}_t)(_v >> _c); '
                       f'int _cf = (_c <= {bits}) ? ((_v >> (_c - 1)) & 1) : 0; '
                       f'cpu->flags = (cpu->flags & ~(FLAG_CF | FLAG_OF)) '
                       f'| (_cf ? FLAG_CF : 0) '
                       f'| (((_v >> ({bits} - 1)) & 1) ? FLAG_OF : 0); '
                       f'flags_shift{sz}(cpu, _r); '
                       f'{_write(op1, "_r")} }} }}', orig)

        elif m == 'sar':
            r = _read(op1)
            cnt = _read(op2)
            sz = _wsz(op1)
            stype = {'8': 'int8_t', '16': 'int16_t', '32': 'int32_t'}[sz]
            # Same zero-count and 255-shift problems as SHR. A count at or
            # past the width saturates to an all-sign result rather than
            # shifting off the end. SAR always clears OF.
            bits = int(sz)
            self._emit(f'{{ {stype} _v = ({stype}){r}; uint8_t _c = ({cnt}) & 0x1F; '
                       f'if (_c) {{ uint8_t _s = (_c >= {bits}) ? {bits - 1} : _c; '
                       f'{stype} _r = _v >> _s; '
                       f'int _cf = (_c >= {bits}) ? (_v < 0) : ((_v >> (_s - 1)) & 1); '
                       f'cpu->flags = (cpu->flags & ~(FLAG_CF | FLAG_OF)) '
                       f'| (_cf ? FLAG_CF : 0); '
                       f'flags_shift{sz}(cpu, (uint{sz}_t)_r); '
                       f'{_write(op1, f"(uint{sz}_t)_r")} }} }}', orig)

        elif m in ('rol', 'ror', 'rcl', 'rcr'):
            r = _read(op1)
            cnt = _read(op2)
            w = int(_wsz(op1))
            ut = f'uint{w}_t'
            if m in ('rol', 'ror'):
                # Plain rotate; CF = bit rotated out (lsb for rol, msb for ror).
                if m == 'rol':
                    rot = f'(_c ? ({ut})((_v << _c) | (_v >> ({w} - _c))) : _v)'
                    cfbit = '(_r & 1)'
                    ofbit = f'(((_r >> ({w} - 1)) ^ _r) & 1)'
                else:
                    rot = f'(_c ? ({ut})((_v >> _c) | (_v << ({w} - _c))) : _v)'
                    cfbit = f'((_r >> ({w} - 1)) & 1)'
                    ofbit = f'(((_r >> ({w} - 1)) ^ (_r >> ({w} - 2))) & 1)'
                self._emit(
                    f'{{ {ut} _v = ({ut}){r}; uint8_t _n = ({cnt}) & 0x1F; '
                    f'if (_n) {{ uint8_t _c = _n % {w}; {ut} _r = {rot}; '
                    f'cpu->flags = (cpu->flags & ~(FLAG_CF | FLAG_OF)) | ({cfbit} ? FLAG_CF : 0) '
                    f'| ({ofbit} ? FLAG_OF : 0); '
                    f'{_write(op1, "_r")} }} }}', orig)
            else:
                # Rotate through carry; modulus is width+1 (the CF bit). The
                # operand and CF together are w+1 bits -- 33 for a dword, so
                # the working value is 64-bit: in a uint32_t the carry bit
                # fell off the top and `rcr eax, 1` came out as garbage.
                m1 = w + 1
                full = (1 << m1) - 1
                cbit = 1 << w
                rotexpr = (f'((_val << _c) | (_val >> ({m1} - _c)))' if m == 'rcl'
                           else f'((_val >> _c) | (_val << ({m1} - _c)))')
                # OF: rcl = msb ^ cf(new); rcr = msb ^ msb-1 of the result
                ofbit = (f'(((_r >> ({w} - 1)) ^ (_r >> {w})) & 1)' if m == 'rcl'
                         else f'(((_r >> ({w} - 1)) ^ (_r >> ({w} - 2))) & 1)')
                self._emit(
                    f'{{ {ut} _v = ({ut}){r}; uint8_t _n = ({cnt}) & 0x1F; '
                    f'if (_n) {{ uint8_t _c = _n % {m1}; '
                    f'uint64_t _val = (uint64_t)_v | (cf(cpu) ? 0x{cbit:X}ull : 0ull); '
                    f'uint64_t _r = ({rotexpr}) & 0x{full:X}ull; '
                    f'cpu->flags = (cpu->flags & ~(FLAG_CF | FLAG_OF)) | (((_r >> {w}) & 1) ? FLAG_CF : 0) '
                    f'| ({ofbit} ? FLAG_OF : 0); '
                    f'{_write(op1, f"({ut})_r")} }} }}', orig)

        # ─── Control flow ───

        elif m == 'jmp':
            reach = self._smc_short_jmp(inst)
            if reach is not None:
                # The target is read from memory at run time. Every
                # instruction start in a short jump's reach is a case (the
                # first pass made each a label); any other target leaves
                # through the dispatcher, which reports it if it is unlifted.
                seg16 = int(_CODE_SEG, 16) * 16
                nxt = inst.address + inst.length
                self._emit('{ uint16_t _t = (uint16_t)(0x%04X + (int8_t)mem_read8(cpu, %s, 0x%04X));'
                           % ((func_start + nxt - seg16) & 0xFFFF, _cseg(),
                              (inst.offset + 1 - seg16) & 0xFFFF), orig)
                self._emit('  switch (_t) {')
                for _rel in reach:
                    tick = 'RECOMP_TICK(cpu); ' if _rel <= inst.address else ''
                    self._emit('    case 0x%04X: %sgoto %s;'
                               % ((func_start + _rel - seg16) & 0xFFFF, tick,
                                  _label(_rel, self.func_name)))
                self._emit('    default: recomp_dispatch(cpu, ' + _cseg() + ', _t); return;')
                self._emit('  } }')
            elif op1 and op1.type in (OpType.REL8, OpType.REL16):
                target = op1.disp
                if target in self.valid_addrs:
                    self.labels_needed.add(target)
                    self._tick_back_edge(inst, target)
                    self._emit(f'goto {_label(target, self.func_name)};', orig)
                else:
                    # Tail jump to another function (or shared continuation).
                    abs_t = func_start + target
                    self._emit(f'{self._tail_jump(abs_t)} /* tail-jmp 0x{abs_t:06X} */', orig)
            elif op1 and op1.type == OpType.FAR:
                # Direct far jmp seg:off (EA) — a tail jump. Resolve to the known
                # function at that linear address, else dispatch by address.
                abs_t = op1.far_seg * 16 + op1.disp
                if abs_t in self.known_funcs:
                    fn = self.known_funcs[abs_t]; self.func_calls.add(fn)
                    self._emit(f'{fn}(cpu); return; /* far-jmp {op1.far_seg:04X}:{op1.disp:04X} */', orig)
                else:
                    self._emit(f'recomp_dispatch(cpu, 0x{op1.far_seg:X}, 0x{op1.disp:X}); return; '
                               f'/* far-jmp {op1.far_seg:04X}:{op1.disp:04X} */', orig)
            elif op1 and op1.type == OpType.MEM:
                if getattr(self, 'dispatch', False):
                    seg, off = _mem_addr(op1)
                    if op1.size == 4:
                        self._emit(f'{{ uint16_t _o={off}; uint16_t _s={seg}; '
                                   f'recomp_dispatch(cpu, mem_read16(cpu,_s,(uint16_t)(_o+2)), '
                                   f'mem_read16(cpu,_s,_o)); return; }}', orig)
                    else:
                        arms = getattr(self, 'jump_tables', {}).get(inst.address)
                        if arms:
                            seg16 = int(_CODE_SEG, 16) * 16 if _CODE_SEG else 0
                            self._emit('{ uint16_t _t = ' + _read(op1) + ';', orig)
                            self._emit('  switch (_t) {')
                            for _t in dict.fromkeys(arms):
                                _rel = _t - func_start
                                if _rel in self.valid_addrs:
                                    self._emit('    case 0x%04X: goto %s;'
                                               % (_t - seg16, _label(_rel, self.func_name)))
                            self._emit('    default: recomp_dispatch(cpu, '
                                       + _cseg() + ', _t); return;')
                            self._emit('  } }')
                        else:
                            self._emit(f'recomp_dispatch(cpu, {_cseg()}, {_read(op1)}); return;', orig)
                else:
                    self._emit(f'/* indirect jmp via {_read(op1)} - needs dispatch */', orig)
            else:
                arms = getattr(self, 'jump_tables', {}).get(inst.address)
                if getattr(self, 'dispatch', False) and op1 and op1.type == OpType.REG16 and arms:
                    # `mov bx, [bx+table] / jmp bx`: the project found the
                    # table, so the arms inside this function are gotos.
                    seg16 = int(_CODE_SEG, 16) * 16 if _CODE_SEG else 0
                    self._emit('{ uint16_t _t = ' + _read(op1) + ';', orig)
                    self._emit('  switch (_t) {')
                    for _t in dict.fromkeys(arms):
                        _rel = _t - func_start
                        if _rel in self.valid_addrs:
                            self._emit('    case 0x%04X: goto %s;'
                                       % (_t - seg16, _label(_rel, self.func_name)))
                    self._emit('    default: recomp_dispatch(cpu, ' + _cseg() + ', _t); return;')
                    self._emit('  } }')
                elif getattr(self, 'dispatch', False) and op1 and op1.type == OpType.REG16:
                    self._emit(f'recomp_dispatch(cpu, {_cseg()}, {_read(op1)}); return;', orig)
                else:
                    self._emit(f'/* jmp {repr(op1)} */', orig)

        elif m in ('jo','jno','jb','jae','je','jne','jbe','ja',
                    'js','jns','jp','jnp','jl','jge','jle','jg'):
            CC_MAP = {
                'jo': 'cc_o', 'jno': 'cc_no', 'jb': 'cc_b', 'jae': 'cc_ae',
                'je': 'cc_e', 'jne': 'cc_ne', 'jbe': 'cc_be', 'ja': 'cc_a',
                'js': 'cc_s', 'jns': 'cc_ns', 'jp': 'cc_p', 'jnp': 'cc_np',
                'jl': 'cc_l', 'jge': 'cc_ge', 'jle': 'cc_le', 'jg': 'cc_g',
            }
            target = op1.disp
            cond = f'{CC_MAP[m]}(cpu)'
            # A self-modified condition: the code rewrites this branch's
            # opcode (Wolf3D-family raycasters flip jge/jle per view quadrant
            # with `mov byte cs:[x], 7Dh`), so decode the condition at run time
            # from the byte actually in memory. Only the opcode changes; the
            # target stays put.
            smc = getattr(self, 'smc_imm', None)
            opc_at = inst.offset + (1 if inst.raw[:1] == bytes([0x0F]) else 0)
            if smc and _CODE_SEG is not None and opc_at in smc:
                ip = (opc_at - int(_CODE_SEG, 16) * 16) & 0xFFFF
                cond = f'cc_dyn(cpu, mem_read8(cpu, {_cseg()}, 0x{ip:04X}))'
            if target in self.valid_addrs:
                self.labels_needed.add(target)
                self._tick_back_edge(inst, target)
                self._emit(f'if ({cond}) goto {_label(target, self.func_name)};', orig)
            else:
                # Conditional tail jump to another function.
                abs_t = func_start + target
                self._emit(f'if ({cond}) {{ {self._tail_jump(abs_t)} }} '
                           f'/* tail-jcc 0x{abs_t:06X} */', orig)

        elif m == 'loop':
            target = op1.disp
            if target in self.valid_addrs:
                self.labels_needed.add(target)
                self._tick_back_edge(inst, target)
                self._emit(f'{_cx}--; if ({_cx} != 0) goto {_label(target, self.func_name)};', orig)
            else:
                abs_t = func_start + target; tail = self._tail_jump(abs_t)
                self._emit(f'{_cx}--; if ({_cx} != 0) {{ {tail} }} /* loop tail 0x{abs_t:06X} */', orig)

        elif m == 'loopz':
            target = op1.disp
            if target in self.valid_addrs:
                self.labels_needed.add(target)
                self._tick_back_edge(inst, target)
                self._emit(f'{_cx}--; if ({_cx} != 0 && zf(cpu)) '
                           f'goto {_label(target, self.func_name)};', orig)
            else:
                abs_t = func_start + target; tail = self._tail_jump(abs_t)
                self._emit(f'{_cx}--; if ({_cx} != 0 && zf(cpu)) {{ {tail} }} /* loopz tail 0x{abs_t:06X} */', orig)

        elif m == 'loopnz':
            target = op1.disp
            if target in self.valid_addrs:
                self.labels_needed.add(target)
                self._tick_back_edge(inst, target)
                self._emit(f'{_cx}--; if ({_cx} != 0 && !zf(cpu)) '
                           f'goto {_label(target, self.func_name)};', orig)
            else:
                abs_t = func_start + target; tail = self._tail_jump(abs_t)
                self._emit(f'{_cx}--; if ({_cx} != 0 && !zf(cpu)) {{ {tail} }} /* loopnz tail 0x{abs_t:06X} */', orig)

        elif m == 'jcxz':
            target = op1.disp
            if target in self.valid_addrs:
                self.labels_needed.add(target)
                self._tick_back_edge(inst, target)
                self._emit(f'if ({_cx} == 0) goto {_label(target, self.func_name)};', orig)
            else:
                abs_t = func_start + target; tail = self._tail_jump(abs_t)
                self._emit(f'if ({_cx} == 0) {{ {tail} }} /* jcxz tail 0x{abs_t:06X} */', orig)

        elif m == 'call':
            if op1 and op1.type == OpType.REL16:
                target = func_start + op1.disp
                # A near branch wraps inside its own 64K segment: the hardware
                # computes (IP + rel) & 0xFFFF. Lifting slices of a flat image
                # we work in file offsets instead, so a call backwards past the
                # segment base comes out NEGATIVE -- and every one of those was
                # becoming a do-nothing stub. Wrapping it recovers the real
                # target, which is 64K further up.
                if target < 0 and (target + 0x10000) in self.known_funcs:
                    target += 0x10000
                # Look up known function name at this address
                if target in self.known_funcs:
                    func_name = self.known_funcs[target]
                else:
                    # A project lifting slices of a flat image (func_start is a
                    # file offset, not a segment base) can produce a NEGATIVE
                    # target here -- a mis-decoded back-edge in data reaching
                    # below the start of the image. `res_{target:06X}` then
                    # emits `res_-009CF`, which is not a C identifier and breaks
                    # the whole translation unit rather than just that call.
                    func_name = (f'res_{target:06X}' if target >= 0
                                 else f'resn_{-target:06X}')
                self.func_calls.add(func_name)
                # Simulate NEAR CALL: push 2-byte return IP on CPU stack
                self._emit(f'push16(cpu, 0xFFFF);', f'near call return addr')
                self._emit(f'{func_name}(cpu);', orig)
            elif op1 and op1.type == OpType.FAR:
                # Resolve far call segment:offset to a known function.
                # CIV.EXE has NO MZ relocations - the MSC overlay manager
                # patches segment values at runtime. The linker-assigned
                # segments need a correction to map to file offsets:
                #   file_off = seg*16 + off - 0x14  (most segments)
                #   file_off = seg*16 + off - 0x1A  (segment 0x205A)
                # We try both corrected and uncorrected formulas.
                func_name = None
                seg = op1.far_seg
                off = op1.disp
                # A project whose known_funcs are keyed so that a far seg:off
                # maps straight onto far_base + seg*16 + off -- an image-offset
                # lift of a relocated MZ -- says so, and gets an exact lookup.
                far_base = getattr(self, 'far_base', None)
                if far_base is not None:
                    t = far_base + seg * 16 + off
                    if t in self.known_funcs:
                        func_name = self.known_funcs[t]
                else:
                    # Try corrected formula (seg-specific adjustment)
                    corr = 0x1A if seg == 0x205A else 0x14
                    far_file_off = seg * 16 + off - corr
                    if far_file_off in self.known_funcs:
                        func_name = self.known_funcs[far_file_off]
                    else:
                        # Try original formula (hdr_size + seg*16 + off)
                        far_file_off2 = self.hdr_size + seg * 16 + off
                        if far_file_off2 in self.known_funcs:
                            func_name = self.known_funcs[far_file_off2]
                if not func_name:
                    func_name = f'far_{seg:04X}_{off:04X}'
                self.func_calls.add(func_name)
                # Simulate FAR CALL: push 4-byte return CS:IP on CPU stack. The
                # CS is this function's constant: cpu->cs still holds whatever
                # segment the last callee ran in, and QB's string returns read
                # the pushed CS back and retf to it.
                if (far_base is not None and far_base + seg * 16 + off
                        in getattr(self, 'inline_table_calls', ())):
                    # A runtime helper that reads data placed right after the
                    # call (QB's ON..GOTO: a count byte and a word table) and
                    # leaves by jumping, never back here. It needs the real
                    # return IP to find the table, and nothing after the call
                    # is code: the targets are function starts of their own.
                    ip = (inst.offset + len(inst.raw) - int(_CODE_SEG, 16) * 16) & 0xFFFF
                    self._emit(f'push16(cpu, {_cseg()}); push16(cpu, 0x{ip:04X});',
                               'far call, real return addr (inline table follows)')
                    # ON..GOSUB: the label's RETURN comes back to the code
                    # after the table, which the project names per call site.
                    # ponytail: an out-of-range index jumps to that code
                    # itself (no RETURN), which would then run twice here;
                    # tell the two apart at run time if a game relies on it.
                    after = getattr(self, 'inline_table_after', {}).get(inst.offset)
                    if after is not None and after in self.known_funcs:
                        self._emit(f'{func_name}(cpu); {self.known_funcs[after]}(cpu); return;', orig)
                    else:
                        self._emit(f'{func_name}(cpu); return;', orig)
                    return
                self._emit(f'push16(cpu, {_cseg()}); push16(cpu, 0xFFFF);', f'far call return addr')
                self._emit(f'{func_name}(cpu);', orig)
            else:
                if getattr(self, 'dispatch', False) and op1:
                    if op1.type == OpType.MEM and op1.size == 4:
                        seg, off = _mem_addr(op1)
                        self._emit(f'{{ uint16_t _o={off}; uint16_t _s={seg}; '
                                   f'push16(cpu,{_cseg()}); push16(cpu,0xFFFF); '
                                   f'dispatch_far(cpu, mem_read16(cpu,_s,(uint16_t)(_o+2)), '
                                   f'mem_read16(cpu,_s,_o)); }}', orig)
                    else:  # near indirect (word mem or register)
                        # dispatch_near/_far clean up the return frame the call site
                        # pushed when the target turns out to be unknown;
                        # recomp_dispatch does not, and the caller then reads
                        # its own locals off a stack that is 2 or 4 bytes out.
                        self._emit(f'push16(cpu,0xFFFF); dispatch_near(cpu, {_cseg()}, {_read(op1)});', orig)
                else:
                    self._emit(f'/* indirect call {repr(op1)} - needs dispatch */', orig)

        elif m == 'call far':
            # FF /3: indirect far call through a memory dword (seg:off). Read the
            # far pointer and dispatch. (Direct far calls decode as 'call'/FAR.)
            if getattr(self, 'dispatch', False) and op1 and op1.type == OpType.MEM:
                seg, off = _mem_addr(op1)
                self._emit(f'{{ uint16_t _o={off}; uint16_t _s={seg}; '
                           f'push16(cpu,{_cseg()}); push16(cpu,0xFFFF); '
                           f'dispatch_far(cpu, mem_read16(cpu,_s,(uint16_t)(_o+2)), '
                           f'mem_read16(cpu,_s,_o)); }}', orig)
            elif getattr(self, 'dispatch', False) and op1 and op1.type == OpType.FAR:
                self._emit(f'push16(cpu,{_cseg()}); push16(cpu,0xFFFF); '
                           f'dispatch_far(cpu, 0x{op1.far_seg:X}, 0x{op1.disp:X});', orig)
            else:
                self._emit(f'/* UNHANDLED: {orig} */', orig)

        elif m == 'jmp far':
            # FF /5: indirect far jmp through memory; EA: direct far jmp seg:off.
            if getattr(self, 'dispatch', False) and op1 and op1.type == OpType.MEM:
                seg, off = _mem_addr(op1)
                self._emit(f'{{ uint16_t _o={off}; uint16_t _s={seg}; '
                           f'recomp_dispatch(cpu, mem_read16(cpu,_s,(uint16_t)(_o+2)), '
                           f'mem_read16(cpu,_s,_o)); return; }}', orig)
            elif getattr(self, 'dispatch', False) and op1 and op1.type == OpType.FAR:
                self._emit(f'recomp_dispatch(cpu, 0x{op1.far_seg:X}, 0x{op1.disp:X}); return;', orig)
            else:
                self._emit(f'/* UNHANDLED: {orig} */', orig)

        elif m == 'ret':
            # Simulate NEAR RET: pop 2-byte return IP + optional extra bytes.
            # With computed_ret, a popped IP other than the lifted call's
            # sentinel (0xFFFF, or the 0 some hand-written call sites push) is
            # a computed jump within this code segment: `push continuation;
            # ...; ret` hands control to the pushed offset. The stack is
            # adjusted exactly as a real RET would leave it before dispatch.
            if self.computed_ret:
                extra = op1.disp if op1 else 0
                pop_extra = f' cpu->sp += 0x{extra:X};' if extra else ''
                self._emit(f'{{ uint16_t _rt = pop16(cpu);{pop_extra} '
                           f'if (_rt != 0xFFFF && _rt != 0) {{ recomp_dispatch(cpu, {_cseg()}, _rt); return; }} '
                           f'return; }}', orig)
            elif op1:
                total = op1.disp + 2
                self._emit(f'cpu->sp += 0x{total:X}; return;', orig)
            else:
                self._emit('cpu->sp += 2; return;', orig)

        elif m == 'retf':
            # Simulate FAR RETF: pop 4-byte return CS:IP + optional extra bytes.
            # With dispatch on, follow it as a computed jump when the popped
            # CS:IP resolves to a known function (retf-as-trampoline); a normal
            # far return resolves to nothing and just returns to the C caller.
            if getattr(self, 'dispatch', False):
                extra = f' cpu->sp += 0x{op1.disp:X};' if op1 else ''
                # A lifted call site pushes a sentinel return offset, so a
                # popped IP equal to it is an ordinary return to the C caller --
                # not a trampoline. Dispatching it anyway logs a miss for every
                # far return in the program and buries the real ones.
                #
                # Two sentinels, not one. This lifter pushes 0xFFFF; a project
                # whose hand-written call sites predate that pushed 0, and civ
                # has 193 of them. Accepting only 0xFFFF turns every one of
                # those returns into a dispatch to cs:0000 -- which hangs, and
                # does so a long way from the cause. Nothing genuine returns to
                # offset 0: a return address points *after* a call.
                self._emit(f'{{ uint16_t _ip=pop16(cpu); uint16_t _cs=pop16(cpu);{extra} '
                           f'if (_ip != 0xFFFF && _ip != 0) recomp_dispatch(cpu,_cs,_ip); return; }}', orig)
            elif op1:
                total = op1.disp + 4
                self._emit(f'cpu->sp += 0x{total:X}; return;', orig)
            else:
                self._emit('cpu->sp += 4; return;', orig)

        elif m == 'int':
            int_num = op1.disp
            if int_num == 0x3F and inst.overlay_num >= 0:
                # Overlay call - resolved to direct function call (far call semantics)
                # Compute absolute file offset from overlay base + relative offset
                ovl_num = inst.overlay_num
                ovl_off = inst.overlay_off
                if ovl_num in self.overlay_bases:
                    abs_addr = self.overlay_bases[ovl_num] + ovl_off
                    func_name = f'ovl{ovl_num:02d}_{abs_addr:06X}'
                else:
                    func_name = f'ovl{ovl_num:02d}_{ovl_off:04X}'
                self.ovl_calls.add(func_name)
                # Simulate FAR CALL for overlay dispatch
                self._emit(f'push16(cpu, {_cseg()}); push16(cpu, 0xFFFF);',
                           f'overlay far call return addr')
                self._emit(f'{func_name}(cpu);',
                           f'INT 3Fh -> OVL {ovl_num:02X}:{ovl_off:04X}')
            elif int_num in self.vectored_ints:
                # A program that hooks this vector (its own INT 9 keyboard
                # buffer behind INT 16h) must reach its handler: go through
                # the IVT, which the runtime points at its built-in BIOS
                # until the program changes it.
                self._emit(f'int_handler(cpu, 0x{int_num:02X});', orig)
            elif int_num == 0x21:
                self._emit(f'dos_int21(cpu);', orig)
            elif int_num == 0x10:
                self._emit(f'bios_int10(cpu);', orig)
            elif int_num == 0x16:
                self._emit(f'bios_int16(cpu);', orig)
            elif int_num == 0x33:
                self._emit(f'mouse_int33(cpu);', orig)
            else:
                self._emit(f'int_handler(cpu, 0x{int_num:02X});', orig)

        # ─── String ops ───

        elif m == 'movsb':
            self._emit(f'mem_write8(cpu, cpu->es, cpu->di, '
                       f'mem_read8(cpu, {_ssg}, cpu->si)); '
                       f'cpu->si += df(cpu) ? -1 : 1; '
                       f'cpu->di += df(cpu) ? -1 : 1;', orig)

        elif m == 'movsw':
            self._emit(f'mem_write16(cpu, cpu->es, cpu->di, '
                       f'mem_read16(cpu, {_ssg}, cpu->si)); '
                       f'cpu->si += df(cpu) ? -2 : 2; '
                       f'cpu->di += df(cpu) ? -2 : 2;', orig)

        # Port string ops. OUTS reads DS:SI and writes port DX; INS the reverse
        # through ES:DI. `mov dx,3C9h; rep outsb` is how a 256-colour palette
        # gets uploaded, so dropping these loses the whole palette.
        elif m == 'outsb':
            self._emit(f'port_out8(cpu, cpu->dx, mem_read8(cpu, {_ssg}, cpu->si)); '
                       f'cpu->si += df(cpu) ? -1 : 1;', orig)

        elif m == 'outsw':
            self._emit(f'port_out16(cpu, cpu->dx, mem_read16(cpu, {_ssg}, cpu->si)); '
                       f'cpu->si += df(cpu) ? -2 : 2;', orig)

        elif m == 'insb':
            self._emit('mem_write8(cpu, cpu->es, cpu->di, port_in8(cpu, cpu->dx)); '
                       'cpu->di += df(cpu) ? -1 : 1;', orig)

        elif m == 'insw':
            self._emit('mem_write16(cpu, cpu->es, cpu->di, port_in16(cpu, cpu->dx)); '
                       'cpu->di += df(cpu) ? -2 : 2;', orig)

        elif m == 'stosb':
            self._emit(f'mem_write8(cpu, cpu->es, cpu->di, cpu->al); '
                       f'cpu->di += df(cpu) ? -1 : 1;', orig)

        elif m == 'stosw':
            self._emit(f'mem_write16(cpu, cpu->es, cpu->di, cpu->ax); '
                       f'cpu->di += df(cpu) ? -2 : 2;', orig)

        elif m == 'lodsb':
            self._emit(f'cpu->al = mem_read8(cpu, {_ssg}, cpu->si); '
                       f'cpu->si += df(cpu) ? -1 : 1;', orig)

        elif m == 'lodsw':
            self._emit(f'cpu->ax = mem_read16(cpu, {_ssg}, cpu->si); '
                       f'cpu->si += df(cpu) ? -2 : 2;', orig)

        elif m == 'scasb':
            self._emit(f'flags_cmp8(cpu, cpu->al, mem_read8(cpu, cpu->es, cpu->di)); '
                       f'cpu->di += df(cpu) ? -1 : 1;', orig)

        elif m == 'scasw':
            self._emit(f'flags_cmp16(cpu, cpu->ax, mem_read16(cpu, cpu->es, cpu->di)); '
                       f'cpu->di += df(cpu) ? -2 : 2;', orig)

        elif m == 'cmpsb':
            self._emit(f'flags_cmp8(cpu, mem_read8(cpu, {_ssg}, cpu->si), '
                       f'mem_read8(cpu, cpu->es, cpu->di)); '
                       f'cpu->si += df(cpu) ? -1 : 1; '
                       f'cpu->di += df(cpu) ? -1 : 1;', orig)

        elif m == 'cmpsw':
            self._emit(f'flags_cmp16(cpu, mem_read16(cpu, {_ssg}, cpu->si), '
                       f'mem_read16(cpu, cpu->es, cpu->di)); '
                       f'cpu->si += df(cpu) ? -2 : 2; '
                       f'cpu->di += df(cpu) ? -2 : 2;', orig)

        # ─── 32-bit string ops (0x66 prefix) ───

        elif m == 'movsd':
            self._emit(f'mem_write32(cpu, cpu->es, cpu->di, '
                       f'mem_read32(cpu, {_ssg}, cpu->si)); '
                       f'cpu->si += df(cpu) ? -4 : 4; cpu->di += df(cpu) ? -4 : 4;', orig)
        elif m == 'stosd':
            self._emit(f'mem_write32(cpu, cpu->es, cpu->di, cpu->eax); '
                       f'cpu->di += df(cpu) ? -4 : 4;', orig)
        elif m == 'lodsd':
            self._emit(f'cpu->eax = mem_read32(cpu, cpu->ds, cpu->si); '
                       f'cpu->si += df(cpu) ? -4 : 4;', orig)
        elif m == 'scasd':
            self._emit(f'flags_cmp32(cpu, cpu->eax, mem_read32(cpu, cpu->es, cpu->di)); '
                       f'cpu->di += df(cpu) ? -4 : 4;', orig)
        elif m == 'cmpsd':
            self._emit(f'flags_cmp32(cpu, mem_read32(cpu, cpu->ds, cpu->si), '
                       f'mem_read32(cpu, cpu->es, cpu->di)); '
                       f'cpu->si += df(cpu) ? -4 : 4; cpu->di += df(cpu) ? -4 : 4;', orig)

        # ─── 386 two-byte ops ───

        elif m == 'movzx':
            self._emit(_write(op1, _read(op2)), orig)   # _write zero-extends to dest width

        elif m == 'movsx':
            sbits = 8 if op2.size == 1 else 16
            self._emit(_write(op1, f'(int{int(_wsz(op1))}_t)(int{sbits}_t)({_read(op2)})'), orig)

        elif m.startswith('set'):                       # SETcc r/m8
            cc = 'cc_' + m[3:]
            self._emit(_write(op1, f'({cc}(cpu) ? 1 : 0)'), orig)

        elif m in ('bsf', 'bsr'):
            # Index of the lowest (bsf) or highest (bsr) set bit. A zero source
            # sets ZF and leaves the destination alone -- what every 386 and
            # later does, though Intel calls it undefined; the code that uses
            # it (normalising a fixed-point value) tests ZF first. The other
            # flags are undefined and are left as they were.
            w = int(_wsz(op1))
            scan = (f'for (_i = {w - 1}; !((_s >> _i) & 1); _i--);' if m == 'bsr'
                    else 'for (_i = 0; !((_s >> _i) & 1); _i++);')
            self._emit(f'{{ uint{w}_t _s = (uint{w}_t)({_read(op2)}); int _i; '
                       f'if (!_s) cpu->flags |= FLAG_ZF; '
                       f'else {{ cpu->flags &= ~FLAG_ZF; {scan} {_write(op1, "_i")} }} }}', orig)
        elif m in ('bt', 'bts', 'btr', 'btc') and op1.type in (OpType.MEM, OpType.MOFFS) \
                and op2.type in (OpType.REG16, OpType.REG32):
            # A register bit offset into memory addresses a bit STRING: the
            # offset is signed and not reduced modulo the operand width, so
            # `bt word [x], ax` with ax = 37 tests bit 5 of the word at x+4.
            # (Immediate offsets are reduced; they take the branch below.)
            # Microsoft Space Simulator keeps its key-down map this way.
            w = int(_wsz(op1))
            seg, off = _mem_addr(op1)
            sh = 4 if w == 16 else 5
            # a 32-bit address (GDI's `btr word ds:[edi], dx`) stays 32-bit
            a32 = off.startswith('ADDR32(')
            _at, _sf = ('uint32_t', '_32') if a32 else ('uint16_t', '')
            setexpr = {'bt': None,
                       'bts': f'_v | ((uint{w}_t)1 << _b)',
                       'btr': f'_v & ~((uint{w}_t)1 << _b)',
                       'btc': f'_v ^ ((uint{w}_t)1 << _b)'}[m]
            body = (f'{{ int{w}_t _i = (int{w}_t){_read(op2)}; '
                    f'{_at} _a = ({_at})(({off}) + (_i >> {sh}) * {w // 8}); '
                    f'uint8_t _b = (uint8_t)(_i & {w - 1}); '
                    f'uint{w}_t _v = mem_read{w}{_sf}(cpu, {seg}, _a); '
                    f'cpu->flags = (cpu->flags & ~FLAG_CF) | (((_v >> _b) & 1) ? FLAG_CF : 0); ')
            if setexpr:
                body += f'mem_write{w}{_sf}(cpu, {seg}, _a, (uint{w}_t)({setexpr})); '
            self._emit(body + '}', orig)

        elif m in ('bt', 'bts', 'btr', 'btc'):
            w = _wsz(op1)
            val = _read(op1)
            bitcnt = _read(op2)
            setexpr = {'bt': None,
                       'bts': f'_v | ((uint{w}_t)1 << _b)',
                       'btr': f'_v & ~((uint{w}_t)1 << _b)',
                       'btc': f'_v ^ ((uint{w}_t)1 << _b)'}[m]
            body = (f'{{ uint{w}_t _v = {val}; uint8_t _b = ({bitcnt}) & {int(w)-1}; '
                    f'cpu->flags = (cpu->flags & ~FLAG_CF) | (((_v >> _b) & 1) ? FLAG_CF : 0); ')
            if setexpr:
                body += f'{_write(op1, setexpr)} '
            body += '}'
            self._emit(body, orig)

        elif m in ('verr', 'verw'):                     # ZF = the selector is usable
            self._emit(f'{{ uint32_t _ar; if (cpu_lar(cpu, (uint16_t)({_read(op1)}), &_ar)) '
                       f'cpu->flags |= FLAG_ZF; else cpu->flags &= ~FLAG_ZF; }}', orig)

        elif m in ('lar', 'lsl'):                       # load access rights / segment limit
            helper = 'cpu_lar' if m == 'lar' else 'cpu_lsl'
            body = (f'{{ uint32_t _ar; if ({helper}(cpu, (uint16_t)({_read(op2)}), &_ar)) '
                    f'{{ {_write(op1, "_ar")} cpu->flags |= FLAG_ZF; }} '
                    f'else cpu->flags &= ~FLAG_ZF; }}')
            self._emit(body, orig)

        elif m in ('shld', 'shrd'):
            # Double-precision shift: shift op1 by count, feeding bits from op2.
            # Count is masked to 5 bits; only the defined range [1, width-1] is
            # emitted (Borland never generates the undefined count>=width form).
            w = int(_wsz(op1))
            dst, src, cnt = _read(op1), _read(op2), (_read(op3) if op3 else '1')
            if m == 'shld':
                res = f'(uint{w}_t)(((uint{w}_t)(_d << _c)) | (uint{w}_t)(_s >> ({w} - _c)))'
                cf  = f'((_d >> ({w} - _c)) & 1)'
            else:  # shrd
                res = f'(uint{w}_t)((_d >> _c) | (uint{w}_t)(_s << ({w} - _c)))'
                cf  = f'((_d >> (_c - 1)) & 1)'
            body = (f'{{ uint{w}_t _d = {dst}, _s = {src}; uint8_t _c = ({cnt}) & 0x1F; '
                    f'if (_c && _c < {w}) {{ uint{w}_t _r = {res}; '
                    f'cpu->flags = (cpu->flags & ~FLAG_CF) | (({cf}) ? FLAG_CF : 0); '
                    f'flags_shift{w}(cpu, _r); {_write(op1, "_r")} }} }}')
            self._emit(body, orig)

        # ─── Flags ───

        elif m == 'clc': self._emit('cpu->flags &= ~FLAG_CF;', orig)
        elif m == 'stc': self._emit('cpu->flags |= FLAG_CF;', orig)
        elif m == 'cmc': self._emit('cpu->flags ^= FLAG_CF;', orig)
        elif m == 'cld': self._emit('cpu->flags &= ~FLAG_DF;', orig)
        elif m == 'std': self._emit('cpu->flags |= FLAG_DF;', orig)
        elif m == 'cli': self._emit('cpu->flags &= ~FLAG_IF;', orig)
        elif m == 'sti': self._emit('cpu->flags |= FLAG_IF;', orig)

        elif m == 'sahf':
            self._emit('cpu->flags = (cpu->flags & 0xFF00) | cpu->ah;', orig)
        elif m == 'lahf':
            # SF:ZF:0:AF:0:PF:1:CF -- QB's video setup saves flags with lahf and
            # later uses AH as data, so a missing bit 1 turns 0x46 into 0x44
            self._emit('cpu->ah = (uint8_t)((cpu->flags & 0xD5) | 0x02);', orig)

        # ─── Misc ───

        elif m == 'nop':
            self._emit('/* nop */', orig)

        elif m == 'xlat':
            # honour a segment override: QB keeps its GET/PUT action table in
            # its code segment (`cs: xlat`), and reading it from DS turned
            # XOR (18h) into 3Fh -- rotate-by-7 -- so every sprite came out
            # scrambled
            ov = inst.seg_override
            seg = _cseg() if ov == 'cs' else (f'cpu->{ov}' if ov else 'cpu->ds')
            self._emit(f'cpu->al = mem_read8(cpu, {seg}, '
                       '(uint16_t)(cpu->bx + cpu->al));', orig)

        elif m == 'hlt':
            self._emit('cpu->halted = 1; return;', orig)

        elif m == 'iret':
            if getattr(self, 'iret_frame', False):
                # Pop the whole frame. `pushf; push cs; call <iret>` is how real
                # code restores flags and returns in one go (QB's PIT reprogram
                # does it); a bare return leaves those 6 bytes on the stack.
                # Opt-in: a runtime that calls an ISR directly must push a
                # FLAGS/CS/IP frame first, like the CPU does.
                # ret_ip: the offset it pops (a ret-jump's caller waits for it)
                self._emit('cpu->ret_ip = pop16(cpu); cpu->sp += 2; cpu->flags = pop16(cpu); return;', orig)
            else:
                self._emit('/* iret - return from interrupt */', orig)
                self._emit('return;')

        elif m == 'enter':
            size_val = op1.disp
            if getattr(inst, 'op32', False):   # o32: ebp; the frame pointer still from sp (a 16-bit stack)
                self._emit(f'push32(cpu, cpu->ebp); cpu->bp = cpu->sp; cpu->sp -= 0x{size_val:X};', orig)
            else:
                self._emit(f'push16(cpu, cpu->bp); cpu->bp = cpu->sp; '
                           f'cpu->sp -= 0x{size_val:X};', orig)

        elif m == 'leave':
            self._emit('cpu->sp = cpu->bp; cpu->ebp = pop32(cpu);' if getattr(inst, 'op32', False)
                       else 'cpu->sp = cpu->bp; cpu->bp = pop16(cpu);', orig)

        elif m == 'in':
            if op2 and op2.type == OpType.IMM8:
                port_expr = f'0x{op2.disp & 0xFF:02X}'
            else:
                port_expr = _read(op2) if op2 else 'cpu->dx'
            # `in ax, dx` reads port and port+1, not port twice truncated.
            w16 = op1 is not None and op1.type == OpType.REG16
            fn = 'port_in16' if w16 else 'port_in8'
            self._emit(_write(op1, f'{fn}(cpu, {port_expr})'), orig)

        elif m == 'out':
            if op1 and op1.type == OpType.IMM8:
                port_expr = f'0x{op1.disp & 0xFF:02X}'
            else:
                port_expr = _read(op1) if op1 else 'cpu->dx'
            val_expr = _read(op2) if op2 else 'cpu->al'
            # A word OUT writes AL to the port and AH to port+1. Lowering it to
            # port_out8 drops AH, which silently breaks every VGA index/data
            # pair written the usual way -- `mov ax,(val<<8)|idx; out dx,ax`
            # sets the index and loses the value.
            w16 = op2 is not None and op2.type == OpType.REG16
            fn = 'port_out16' if w16 else 'port_out8'
            self._emit(f'{fn}(cpu, {port_expr}, {val_expr});', orig)

        elif m == 'emu3e':
            # sin/tan/atan of ST(0) by function byte; the runtime owns the table
            self._emit(f'x87_emu3e(cpu, 0x{op1.disp:02X});', orig)

        elif m == 'wait' and not (getattr(inst, 'emu87_int', 0)
                                 and getattr(self, 'x87_emu_dispatch', False)):
            self._emit('/* wait */', orig)

        elif getattr(inst, 'emu87_int', 0) and getattr(self, 'x87_emu_dispatch', False):
            # Run it the way an 8087-less PC does: INT n into the program's own
            # emulator, with a real return IP (just past `CD nn`) so the handler
            # can read the operand bytes that follow. Mixing a native x87 with
            # the emulator is not an option: QB's runtime also calls into the
            # emulator directly, and the two would keep separate stacks.
            ip = (inst.offset + 2 - int(_CODE_SEG, 16) * 16) & 0xFFFF
            self._emit(f'x87_emu_int(cpu, 0x{inst.emu87_int:02X}, {_cseg()}, 0x{ip:04X});', orig)

        elif m.startswith('esc_') and getattr(self, 'x87', False) and inst.fpu:
            self._emit(self._lift_x87(inst), orig)

        elif m.startswith('esc_'):
            self._emit(f'/* FPU: {orig} */', orig)

        elif m == 'db':
            self._emit(f'/* data byte: 0x{op1.disp:02X} */', orig)

        # Packed/unpacked BCD. A C compiler never emits these, but MSC's and
        # Borland's integer-to-decimal routines are hand-written assembly and
        # AAM is how they split a byte into digits. Stubbed out this does not
        # crash -- the game prints the wrong numbers.
        elif m in ('daa', 'das', 'aaa', 'aas'):
            self._emit(f'bcd_{m}(cpu);', orig)

        elif m in ('aam', 'aad'):
            # The divisor is an operand: `aam 16` splits a byte into hex
            # nibbles, which is how assembly prints in bases other than ten.
            base = (op1.disp & 0xFF) if op1 is not None else 10
            self._emit(f'bcd_{m}(cpu, {base});', orig)

        else:
            self._emit(f'/* UNHANDLED: {orig} */', orig)

    # x87, from the ESC opcode and modrm (inst.fpu; the 8087 emulator INTs
    # arrive here already normalised by decode16.EMU87_INTS). Opt-in through
    # `lifter.x87`: the runtime has to provide the x87_* helpers (cpu.h).
    # Decoded by opcode and reg field rather than by mnemonic, because the
    # reversed fsub/fsubr and fdiv/fdivr register forms are exactly where
    # disassemblers disagree with each other.
    _X87_MEM_ARITH = {0xD8: 4, 0xDC: 8, 0xDA: -4, 0xDE: -2}
    _X87_MEM = {   # (opcode, reg) -> (action, kind)
        (0xD9, 0): ('ld', 4), (0xD9, 2): ('st', 4), (0xD9, 3): ('stp', 4),
        (0xDD, 0): ('ld', 8), (0xDD, 2): ('st', 8), (0xDD, 3): ('stp', 8),
        (0xDB, 5): ('ld', 10), (0xDB, 7): ('stp', 10),
        (0xDB, 0): ('ld', -4), (0xDB, 2): ('st', -4), (0xDB, 3): ('stp', -4),
        (0xDF, 0): ('ld', -2), (0xDF, 2): ('st', -2), (0xDF, 3): ('stp', -2),
        (0xDF, 5): ('ld', -8), (0xDF, 7): ('stp', -8),
        (0xD9, 5): ('ldcw', 0), (0xD9, 7): ('stcw', 0), (0xDD, 7): ('stsw', 0),
    }
    _X87_CONST = {0: '1.0', 1: '3.321928094887362', 2: '1.4426950408889634',
                  3: '3.141592653589793', 4: '0.3010299956639812',
                  5: '0.6931471805599453', 6: '0.0'}

    def _lift_x87(self, inst):
        b = inst.fpu
        esc, modrm = b[0], b[1]
        mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
        if mod != 3:
            seg, off = _mem_addr(inst.op1)
            at = f'cpu, {seg}, {off}'
            if esc in self._X87_MEM_ARITH:
                v = f'x87_rd({at}, {self._X87_MEM_ARITH[esc]})'
                if reg in (2, 3):
                    return f'x87_cmp(X87_ST(0), {v});' + (' x87_pop();' if reg == 3 else '')
                return f'x87_arith({reg}, &X87_ST(0), {v});'
            act, kind = self._X87_MEM.get((esc, reg), (None, 0))
            if act == 'ld':
                return f'x87_push(x87_rd({at}, {kind}));'
            if act in ('st', 'stp'):
                return f'x87_wr({at}, {kind}, X87_ST(0));' + (' x87_pop();' if act == 'stp' else '')
            if act == 'ldcw':
                return f'g_x87.cw = mem_read16({at});'
            if act == 'stcw':
                return f'mem_write16({at}, g_x87.cw);'
            if act == 'stsw':
                return f'mem_write16({at}, x87_sw());'
            return f'x87_unhandled("{b.hex()}");'
        i = rm
        if esc == 0xD8:
            if reg in (2, 3):
                return f'x87_cmp(X87_ST(0), X87_ST({i}));' + (' x87_pop();' if reg == 3 else '')
            return f'x87_arith({reg}, &X87_ST(0), X87_ST({i}));'
        if esc in (0xDC, 0xDE):
            if esc == 0xDE and modrm == 0xD9:
                return 'x87_cmp(X87_ST(0), X87_ST(1)); x87_pop(); x87_pop();'   # fcompp
            if reg in (2, 3):
                return f'x87_cmp(X87_ST(0), X87_ST({i}));' + (' x87_pop();' if reg == 3 else '')
            op = {0: 0, 1: 1, 4: 5, 5: 4, 6: 7, 7: 6}[reg]   # dst is ST(i): sub/subr swap
            return (f'x87_arith({op}, &X87_ST({i}), X87_ST(0));'
                    + (' x87_pop();' if esc == 0xDE else ''))
        if esc == 0xD9:
            if reg == 0:
                return f'{{ double _v = X87_ST({i}); x87_push(_v); }}'
            if reg == 1:
                return f'{{ double _v = X87_ST(0); X87_ST(0) = X87_ST({i}); X87_ST({i}) = _v; }}'
            if modrm == 0xD0:
                return '/* fnop */'
            if modrm == 0xE0:
                return 'X87_ST(0) = -X87_ST(0);'
            if modrm == 0xE1:
                return 'X87_ST(0) = fabs(X87_ST(0));'
            if modrm == 0xE4:
                return 'x87_cmp(X87_ST(0), 0.0);'
            if reg == 5 and i in self._X87_CONST:
                return f'x87_push({self._X87_CONST[i]});'
            if modrm == 0xFA:
                return 'X87_ST(0) = sqrt(X87_ST(0));'
            if modrm == 0xFC:
                return 'X87_ST(0) = nearbyint(X87_ST(0));'
            if modrm == 0xFD:
                return 'X87_ST(0) = ldexp(X87_ST(0), (int)trunc(X87_ST(1)));'
            if modrm == 0xF8:
                return 'X87_ST(0) = fmod(X87_ST(0), X87_ST(1));'
            if modrm == 0xF3:
                return 'X87_ST(1) = atan2(X87_ST(1), X87_ST(0)); x87_pop();'
            if modrm == 0xF2:
                return 'X87_ST(0) = tan(X87_ST(0)); x87_push(1.0);'
            # 387 trig. Borland's math library tests for a 387 and takes
            # these instead of the fptan series when one is there.
            if modrm == 0xFE:
                return 'X87_ST(0) = sin(X87_ST(0));'
            if modrm == 0xFF:
                return 'X87_ST(0) = cos(X87_ST(0));'
            if modrm == 0xFB:
                return '{ double _v = X87_ST(0); X87_ST(0) = sin(_v); x87_push(cos(_v)); }'
            if modrm == 0xF1:
                return 'X87_ST(1) = X87_ST(1) * log2(X87_ST(0)); x87_pop();'
            if modrm == 0xF0:
                return 'X87_ST(0) = exp2(X87_ST(0)) - 1.0;'
            if modrm == 0xF6:
                return 'g_x87.top = (g_x87.top - 1) & 7;'
            if modrm == 0xF7:
                return 'g_x87.top = (g_x87.top + 1) & 7;'
        if esc == 0xDB and modrm in (0xE0, 0xE1, 0xE4):
            return '/* feni/fdisi/fsetpm */'
        if esc == 0xDB and modrm == 0xE2:
            return 'g_x87.sw &= 0x7F00;'                         # fnclex
        if esc == 0xDB and modrm == 0xE3:
            return 'g_x87.top = 0; g_x87.sw = 0; g_x87.cw = 0x037F;'   # fninit
        if esc == 0xDD and reg == 0:
            return '/* ffree */'
        if esc == 0xDD and reg in (2, 3):
            return f'X87_ST({i}) = X87_ST(0);' + (' x87_pop();' if reg == 3 else '')
        if esc == 0xDF and modrm == 0xE0:
            return 'cpu->ax = x87_sw();'                          # fnstsw ax
        return f'x87_unhandled("{b.hex()}");'

    def _lift_push_call(self, inst, func_start, label, push_at, extra):
        """`jmp X` that a `push label` before it turns into a call.

        Assembly that calls a near routine in another segment cannot use a
        near call, so it builds the frame by hand: `push cs / push label /
        push 0 / jmp far seg:routine`. The routine's near `ret` pops the 0 and
        lands on seg:0000, which holds a lone `retf`, and that pops label:cs.
        (Microsoft Space Simulator's three code segments each start with one.)
        Without the 0 it is a plain far call to a routine ending in retf; with
        a near jmp and no `push cs`, a near call.

        The callee returns to C. Whatever of the hand-built frame it left on
        the stack (the label and CS, when its ret stopped at the trampoline)
        is what the trampoline's retf would have popped, so pop that, then
        continue at the label.

        The jump can also be a `retf` with the target pushed last: `push cs /
        push label / push 0 / push seg / push off / retf`, for a target only
        known at run time. The retf pops the target, so the call dispatches to
        it, and `extra` counts only the pushes between the label and the
        target's two words."""
        op1 = inst.op1
        if inst.mnemonic == 'retf' and op1 is None:
            self._emit(f'{{ uint16_t _o = pop16(cpu); uint16_t _s = pop16(cpu); '
                       f'uint16_t _fr = (uint16_t)(cpu->sp + {extra}); recomp_dispatch(cpu, _s, _o);',
                       f'retf (a call to the pushed target; returns to 0x{label:04X})')
            self._emit('  if (cpu->sp == _fr) cpu->sp += 4; }', 'the trampoline retf')
            if label in self.valid_addrs:
                self._emit(f'goto {_label(label, self.func_name)};')
            else:
                self._emit(self._tail_jump(func_start + label))
            return
        frame = 2 if inst.mnemonic == 'jmp' and op1.type in (OpType.REL8, OpType.REL16) else 4
        if op1.type == OpType.FAR:
            far_base = getattr(self, 'far_base', None) or 0
            t = far_base + op1.far_seg * 16 + op1.disp
            call = (f'{self.known_funcs[t]}(cpu);' if t in self.known_funcs else
                    f'recomp_dispatch(cpu, 0x{op1.far_seg:X}, 0x{op1.disp:X});')
        elif op1.type in (OpType.REL8, OpType.REL16):
            t = func_start + (op1.disp & 0xFFFF)
            call = (f'{self.known_funcs[t]}(cpu);' if t in self.known_funcs else
                    f'recomp_dispatch(cpu, 0x{(t >> 4) & 0xFFFF:X}, 0x{t & 0xF:X});')
        else:
            self._emit(f'/* UNHANDLED: push-call through {op1!r} */', repr(inst))
            return
        if call.endswith('(cpu);'):
            self.func_calls.add(call[:-6])
        # Where the frame's top is, counted back from here: every push between
        # the label's and the jmp is an argument the callee pops.
        self._emit(f'{{ uint16_t _fr = (uint16_t)(cpu->sp + {extra}); {call}',
                   f'{inst!r} (call; returns to 0x{label:04X})')
        self._emit(f'  if (cpu->sp == _fr) cpu->sp += {frame}; }}', 'the trampoline retf')
        if label in self.valid_addrs:
            self._emit(f'goto {_label(label, self.func_name)};')
        else:
            self._emit(self._tail_jump(func_start + label))

    def lift_function(self, name: str, instructions: list, func_start: int,
                      is_far: bool = False, entry_addr=None) -> str:
        """Lift an entire function to C code.

        entry_addr (buffer-relative) lets the lifted code be entered partway in.
        Use it when a function's loop has a back-edge to code *before* its call
        entry (a secondary/shared entry point): decode the range from the
        back-edge target so the edge becomes an in-function goto, and a `goto`
        at the top jumps straight to the real entry for normal callers."""
        self.output = []
        self.labels_needed = set()
        self.labels_emitted = set()
        self.func_calls = set()
        self.ovl_calls = set()
        self.func_name = name
        self.indent = 1

        # Build set of valid instruction addresses for this function
        self.valid_addrs = set(inst.address for inst in instructions)

        # Switch arms are leaders in THIS function. C has no computed goto, so
        # an indirect jmp becomes a branch on the target address: goto for
        # anything inside this function, dispatch only for the rest. Lifting an
        # arm as its own function instead returns from the enclosing one with
        # its epilogue unrun -- and for a switch inside a loop it is worse,
        # turning the loop into mutual recursion.
        for _a, _arms in getattr(self, 'jump_tables', {}).items():
            for _t in _arms:
                _rel = _t - func_start
                if _rel in self.valid_addrs:
                    self.labels_needed.add(_rel)

        # First pass: collect jump targets for labels (only within function)
        for inst in instructions:
            m = inst.mnemonic
            if m in ('jmp', 'jo','jno','jb','jae','je','jne','jbe','ja',
                     'js','jns','jp','jnp','jl','jge','jle','jg',
                     'loop', 'loopz', 'loopnz', 'jcxz'):
                if inst.op1 and inst.op1.type in (OpType.REL8, OpType.REL16):
                    target = inst.op1.disp
                    if target in self.valid_addrs:
                        self.labels_needed.add(target)
                self.labels_needed.update(self._smc_short_jmp(inst) or ())

        # A call made by hand: `push cs / push label / [push args] / jmp X`,
        # or `push label / jmp X` for a near one. The driver names each such
        # jmp in `push_calls` ({jmp address: (label, address of the push of the
        # label, bytes pushed after it)});
        # the label is where the callee's return lands, so it is a leader here.
        push_calls = getattr(self, 'push_calls', {})
        push_rets = {p for _l, p, _n in push_calls.values()}
        for _l, _p, _n in push_calls.values():
            if _l in self.valid_addrs:
                self.labels_needed.add(_l)

        want_entry_goto = entry_addr is not None and entry_addr in self.valid_addrs             and instructions and entry_addr != instructions[0].address
        if want_entry_goto:
            self.labels_needed.add(entry_addr)

        # Second pass: generate C code
        self.output.append(f'void {name}(CPU *cpu)')
        self.output.append('{')
        # Which lifted functions ran, in order, for when the process dies
        # somewhere in 600 generated functions with no usable host backtrace.
        # A no-op macro unless the project builds with RECOMP_TRACE.
        self.output.append(f'    RECOMP_ENTER("{name}");')
        if want_entry_goto:
            self.output.append(f'    goto {_label(entry_addr, name)}; '
                               f'/* secondary entry @ +0x{entry_addr:X} */')

        for inst in instructions:
            # F2 (repnz) on movs/stos/ins/outs repeats exactly like F3: the
            # CPU ignores ZF for them (MSC 5.1's strcpy is `repnz movsw`).
            if inst.prefix == 'repnz' and inst.mnemonic in ('movsb','movsw','movsd','stosb','stosw','stosd','outsb','outsw','insb','insw'):
                inst.prefix = 'rep'
            if inst.prefix == 'rep' and inst.mnemonic in ('movsb','movsw','movsd','stosb','stosw','stosd','outsb','outsw','insb','insw'):
                self._emit_label(inst.address)
                _rc = 'cpu->ecx' if getattr(inst, 'addr32', False) else 'cpu->cx'   # 67h: rep counts ecx
                self._emit(f'while ({_rc} != 0) {{ {_rc}--;', f'rep {inst.mnemonic}')
                self.indent += 1
                # Emit the string op body (set address to -1 to avoid duplicate label)
                stripped = Instruction()
                stripped.__dict__.update(inst.__dict__)
                stripped.prefix = ''
                stripped.address = -1
                self.lift_instruction(stripped, func_start)
                self.indent -= 1
                self._emit('}')
            elif inst.prefix == 'rep' and inst.mnemonic in ('scasb','scasw','scasd','cmpsb','cmpsw','cmpsd'):
                self._emit_label(inst.address)
                _rc = 'cpu->ecx' if getattr(inst, 'addr32', False) else 'cpu->cx'   # 67h: counts ecx
                self._emit(f'while ({_rc} != 0) {{ {_rc}--;', f'repz {inst.mnemonic}')
                self.indent += 1
                stripped = Instruction()
                stripped.__dict__.update(inst.__dict__)
                stripped.prefix = ''
                stripped.address = -1
                self.lift_instruction(stripped, func_start)
                self._emit('if (!zf(cpu)) break;')
                self.indent -= 1
                self._emit('}')
            elif inst.prefix == 'repnz' and inst.mnemonic in ('scasb','scasw','scasd','cmpsb','cmpsw','cmpsd'):
                self._emit_label(inst.address)
                _rc = 'cpu->ecx' if getattr(inst, 'addr32', False) else 'cpu->cx'   # 67h: counts ecx
                self._emit(f'while ({_rc} != 0) {{ {_rc}--;', f'repnz {inst.mnemonic}')
                self.indent += 1
                stripped = Instruction()
                stripped.__dict__.update(inst.__dict__)
                stripped.prefix = ''
                stripped.address = -1
                self.lift_instruction(stripped, func_start)
                self._emit('if (zf(cpu)) break;')
                self.indent -= 1
                self._emit('}')
            elif inst.address in push_rets:
                # The label goes on the stack as the call's return address. Push
                # the sentinel instead, as a lifted call does: the C call below
                # is what returns here, and a real IP would make the callee's
                # retf dispatch to it from inside the callee.
                self._emit_label(inst.address)
                self._emit('push16(cpu, 0xFFFF);', f'{inst.mnemonic} {inst.op1!r} (return label, as a sentinel)')
            elif inst.address in push_calls:
                self._emit_label(inst.address)
                self._lift_push_call(inst, func_start, *push_calls[inst.address])
            else:
                self.lift_instruction(inst, func_start)

        # Fallthrough: if the last instruction doesn't end control flow, the CPU
        # would continue into the following function. Emit an explicit tail-call
        # so we don't silently `return` and skip that code -- the QB runtime has
        # many routines that share a common tail by falling through.
        TERMINATORS = {'ret', 'retf', 'iret', 'jmp', 'jmp far', 'hlt'}
        if instructions and instructions[-1].mnemonic not in TERMINATORS:
            last = instructions[-1]
            abs_t = func_start + last.address + last.length
            self._emit(f'{self._tail_jump(abs_t)}', f'fallthrough 0x{abs_t:06X}')

        self.output.append('}')

        if getattr(self, 'unwind_sp', False):
            self._add_unwind_checks()
        return '\n'.join(self.output)

    _CALL_RE = None

    def _add_unwind_checks(self):
        """Return as soon as a callee has unwound the guest stack past us.

        Assembly that bails out of deep nesting does it by resetting SP:
        save it on the way in (`mov [saved], sp`), and from anywhere below
        `mov sp, [saved] / ret`. On the CPU that one ret leaves every frame
        in between. Lifted, each guest frame is a C frame, and the ret only
        leaves the innermost one; the rest carry on with a stack that no
        longer holds what they pushed. (Microsoft Space Simulator's SMDL
        model interpreter aborts this way, and without this it reports
        "Bad SMDL Opcode" and jumps to garbage.)

        So each function notes SP at entry -- pointing at its own return
        address -- and after every call checks it: if SP is now above that,
        on the same stack, its frame is gone and it returns too. Calls that
        balance the stack never trip it; only an unwind does. Opt-in
        (Lifter.unwind_sp): one compare per call site."""
        import re
        if Lifter._CALL_RE is None:
            Lifter._CALL_RE = re.compile(
                r'\b(fn_[0-9A-Fa-f]+|res_[0-9A-Fa-f]+|resn_[0-9A-Fa-f]+|far_[0-9A-Fa-f_]+'
                r'|ovl[0-9A-Fa-f_]+|dispatch_near|dispatch_far)\(cpu')
        out = []
        for line in self.output:
            out.append(line)
            if line.startswith('    RECOMP_ENTER('):
                out.append('    uint16_t _sp0 = cpu->sp, _ss0 = cpu->ss;')
                continue
            code = line.split('/*')[0]
            if (Lifter._CALL_RE.search(code) and 'return;' not in code
                    and not code.lstrip().startswith('void ')):
                pad = line[:len(line) - len(line.lstrip())]
                out.append(f'{pad}if (cpu->ss == _ss0 && (int16_t)(cpu->sp - _sp0) > 0) return; '
                           f'/* a callee unwound past this frame */')
        self.output = out
