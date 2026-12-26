"""One flat DOS32 block per dispatch, with real guest return addresses.

Use with blocks32.discover and recomp_types.h. The enclosing C function returns
uint32_t and supplies a uint32_t next, the usual flag and register bindings
(shared across steps), and dos32.h. CS and SS must stay flat. IRQs and far
callbacks return to their host through a flat frame.
"""

if __package__:
    from .lift32 import Lifter, _is_far_indirect
else:
    from lift32 import Lifter, _is_far_indirect


class Step32(Lifter):
    def __init__(self, *, idtr=None, flat_far=False, vga_byte=None):
        super().__init__(dos=True, precise_carry=True, precise_sbb=True)
        # Optional flat guest (base, limit). Never query the host descriptor table.
        self.idtr = idtr
        self.flat_far = flat_far
        self.vga_byte = vga_byte
        self._byte_site = None
        # A selector loaded by another block may still be in effect.
        self._seg_fn = True

    def _fpu_env(self, *, load):
        if load:
            return super()._fpu_env(load=True)
        # Flat block comparisons include every byte written by FSAVE and
        # FSTENV. Match the DOS reference's zeroed reserved words and tags.
        return (f"MEM32(_e) = _fpu_cw; MEM32(_e + 4) = {self._fpu_status()}; "
                "memset((void*)ADDR(_e + 8), 0, 20); _fpu_cw |= 0x3F;")

    def _fmt_mem_read(self, mem, size):
        if size == 1 and self._byte_site is not None and self.vga_byte(self._byte_site, mem):
            return f"recomp_vga_read8({self._fmt_mem_addr(mem)})"
        return super()._fmt_mem_read(mem, size)

    def _fmt_mem_write(self, mem, size, value):
        if size == 1 and self._byte_site is not None and self.vga_byte(self._byte_site, mem):
            return f"recomp_vga_write8({self._fmt_mem_addr(mem)}, {value})"
        return super()._fmt_mem_write(mem, size, value)

    def condition(self, i):
        m = i.mnemonic
        if m == "jecxz":
            return "!ecx"
        if m == "jcxz":
            return "!LO16(ecx)"
        if m.startswith("loop"):
            dec = "(SET_LO16(ecx, LO16(ecx) - 1), LO16(ecx))" if 0x67 in i.bytes[:-2] else "--ecx"
            if m == "loop":
                return dec
            cc = "je" if m in ("loope", "loopz") else "jne"
            return f"{dec} && ({self._make_condition(cc)})"
        cond = self._make_condition(m)
        if "unknown condition" in cond or "no flag state" in cond:
            raise ValueError(f"Unsupported condition at {i}")
        return cond

    def lift(self, block):
        """Yield statements executing a block and returning the next EIP."""
        if not block:
            raise ValueError("Empty block")
        self._flag_state = None
        self._prev_bytes = b""
        for i in block:
            m = i.mnemonic
            # Only ordinary moves have a single explicit memory access.
            self._byte_site = i if self.vga_byte and m in ("mov", "movsx", "movzx") else None
            if i.is_ret or m == "iretd":
                if 0x66 in i.bytes[: len(i.bytes) - (3 if i.operands else 1)]:
                    raise ValueError(f"Non-flat return at {i}")
                size = {"ret": 4, "retn": 4, "retf": 8, "iretd": 12}[m]
                if i.operands:
                    size += i.operands[0].imm
                if m == "iretd":
                    yield "_flag_a = MEM32(esp + 8); _flag_b = 0; _flag_k = FK_EFLAGS;"
                    yield "_cf = _flag_a & 1; _df = (_flag_a & 1024) ? -1 : 1;"
                    yield "recomp_set_if(_flag_a & 512);"
                yield f"next = MEM32(esp); esp += {size}; return next;"
            elif i.is_call or i.is_uncond_jump:
                if self.flat_far and _is_far_indirect(i) and 0x66 not in i.bytes[:i.bytes.index(0xff)]:
                    # Like RETF, this assumes a flat code selector. Read the
                    # offset before pushing either word of the return frame.
                    yield f"next = MEM32({self._fmt_mem_addr(i.operands[0].mem)});"
                    if i.is_call:
                        yield "PUSH32(esp, _seg_cs);"
                        yield f"PUSH32(esp, {i.end_address:#x}u);"
                    yield "return next;"
                    continue
                if _is_far_indirect(i) or i.operands[0].size != 4:
                    raise ValueError(f"Non-flat transfer at {i}")
                # Evaluate CALL [esp+disp] before changing the stack.
                yield f"next = {self._fmt_read(i.operands[0])};"
                if i.is_call:
                    yield f"PUSH32(esp, {i.end_address:#x}u);"
                yield "return next;"
            elif i.is_cond_jump:
                yield (
                    f"return ({self.condition(i)}) ? {i.get_branch_target():#x}u"
                    f" : {i.end_address:#x}u;"
                )
            elif m == "int3":
                yield "RECOMP_FLAGS_OUT(); RECOMP_REGS_OUT(); recomp_int(3);"
                yield "RECOMP_REGS_IN(); RECOMP_FLAGS_IN();"
                self._flag_state = None
            elif m in ("aam", "aad"):
                radix = i.bytes[-1]
                if m == "aam" and not radix:
                    raise ValueError(f"AAM divide by zero at {i}")
                yield "{ uint32_t _al = LO8(eax);"
                if m == "aam":
                    yield f"  SET_LO16(eax, ((_al / {radix}u) << 8) | (_al % {radix}u));"
                else:
                    yield f"  SET_LO16(eax, (uint8_t)(_al + HI8(eax) * {radix}u));"
                yield "  _flag_a = _flag_b = (uint32_t)LO8(eax) << 24;"
                yield "  _flag_k = FK_NARROW(FK_TEST, 24); _cf = 0; }"
                self._flag_state = None
            elif m == "smsw":
                # Same protected-mode machine status word as MOV from CR0.
                yield self._fmt_write(i.operands[0], "0x11u") + ";"
            elif m == "mov" and i.op_str.split(", ")[-1] in ("cr0", "cr2", "cr3"):
                # Flat protected mode, no paging or pending page fault.
                value = "0x11u" if i.op_str.endswith("cr0") else "0u"
                yield self._fmt_write(i.operands[0], value) + ";"
            elif m == "mov" and i.op_str.startswith("cr3, "):
                # Reloading CR3 flushes the TLB. Flat memory has no TLB.
                yield "(void)0;"
            elif m == "fdisi8087_nop":
                yield "(void)0;"
            elif m in ("fnstenv", "fldenv", "fnsave", "frstor"):
                if 0x66 in i.bytes[:i.bytes.index(0xd9 if m.endswith("env") else 0xdd)]:
                    raise ValueError(f"16-bit FPU environment at {i}")
                if m.endswith("env"):
                    yield from self.lift_instruction(i)
                    continue
                yield f"{{ uint32_t _e = {self._fmt_mem_addr(i.operands[0].mem)};"
                yield self._fpu_env(load=m == "frstor")
                if m == "frstor":
                    yield "for (int _n = 0; _n < 8; ++_n) {"
                    yield "    _st[_n] = fp_ld80((uint8_t*)ADDR(_e + 28 + 10 * _n));"
                    yield "    g_st_i64[_n] = 0; }"
                else:
                    yield "for (int _n = 0; _n < 8; ++_n)"
                    yield "    fp_st80((uint8_t*)ADDR(_e + 28 + 10 * _n), _st[_n]);"
                    yield "_fpu_cw = 0x37f; _fp_top = 0; _fpu_cmp = 1;"
                yield "}"
            elif m == "sidt" and self.idtr is not None:
                base, limit = self.idtr
                addr = self._fmt_mem_addr(i.operands[0].mem)
                yield f"{{ uint32_t _addr = {addr};"
                yield f"  MEM16(_addr) = {limit:#x}u; MEM32(_addr + 2) = {base:#x}u; }}"
            elif m in ("verr", "lsl"):
                sel = self._fmt_read(i.operands[-1])
                yield "{ uint32_t _limit;"
                yield f"  int _ok = dos32_selector_limit((uint16_t)({sel}), &_limit);"
                if m == "lsl":
                    yield f"  if (_ok) {self._fmt_write(i.operands[0], '_limit')};"
                yield "  _flag_a = (recomp_eflags(_flag_k, _flag_a, _flag_b, _cf, _df) & ~64u) | (_ok ? 64u : 0);"
                yield "  _flag_b = 0; _flag_k = FK_EFLAGS; }"
                self._flag_state = None
            else:
                for line in self.lift_instruction(i):
                    if "UNIMPLEMENTED" in line or "unknown condition" in line:
                        raise ValueError(f"{i}: {line}")
                    yield line
        if not (i.is_terminator or i.is_call or m == "iretd"):
            yield f"return {i.end_address:#x}u;"
