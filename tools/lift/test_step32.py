"""Run with python tools/lift/test_step32.py. No game image required."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "disasm"))

from blocks32 import discover
from step32 import Step32


def decode(code, *offsets):
    data = bytes.fromhex(code)
    return discover(data, 0x1000, 0x1000 + len(data), {0x1000, *(0x1000 + o for o in offsets)})


def emit(code):
    return " ".join(Step32().lift(decode(code)[0x1000]))


class Step(unittest.TestCase):
    def test_split_backedge(self):
        self.assertIn("return 0x1001u;", emit("90 90 75 fd c3"))

    def test_call_over_inline_data(self):
        data = bytes.fromhex("e8 02 00 00 00 0f 0b 5f c3")
        blocks = discover(data, 0x1000, 0x1009, [0x1000], noreturn_calls={0x1000})
        self.assertIn("PUSH32(esp, 0x1005u);", list(Step32().lift(blocks[0x1000])))

    def test_vga_byte_sites(self):
        code = "8a 03 88 07 0f b6 03 66 89 07 8a 03 c3"
        block = decode(code)[0x1000]
        step = Step32(vga_byte=lambda i, mem: i.address < 0x1007 and mem.base)
        out = " ".join(step.lift(block))
        self.assertEqual(out.count("recomp_vga_read8("), 2)
        self.assertEqual(out.count("recomp_vga_write8("), 1)
        self.assertIn("MEM16(", out)
        self.assertIn("MEM8(", out)
        self.assertNotIn("recomp_vga_", emit(code))

    def test_rotate_full_width_carry(self):
        # ROL AH,8 and ROR AX,16 feed a subsequent RCL, even for a
        # complete turn. RCL/RCR include CF as an extra bit.
        for code in ("c0 c4 08", "66 c1 c8 10"):
            result = emit(code + " d1 d6 c3").split("/*")[0]
            self.assertIn("& 31)", result)
            self.assertNotIn("%", result)
            self.assertIn("_cf = _rb", result)
        self.assertIn("% 9u", emit("c0 d4 09 c3"))
        self.assertIn("% 17u", emit("66 c1 d8 11 c3"))

    def test_fprem_status(self):
        for code in ("d9 f8", "d9 f5"):
            result = emit(code + " df e0 c3")
            self.assertIn("remquo", result)
            self.assertIn("(_q & 4) << 6", result)
            self.assertIn("(_q & 2) << 13", result)
            self.assertIn("(_q & 1) << 9", result)
            self.assertEqual("--_q" in result, code == "d9 f8")

    def test_aam(self):
        self.assertIn("((_al / 10u) << 8) | (_al % 10u)", emit("d4 0a c3"))
        self.assertIn("FK_NARROW(FK_TEST, 24)", emit("d4 08 c3"))
        with self.assertRaises(ValueError):
            emit("d4 00 c3")

    def test_aad(self):
        for radix in (0, 10, 255):
            result = emit(f"d5 {radix:02x} c3")
            self.assertIn(f"SET_LO16(eax, (uint8_t)(_al + HI8(eax) * {radix}u))", result)
            self.assertIn("FK_NARROW(FK_TEST, 24)", result)

    def test_fpu_environment(self):
        self.assertIn("0u - (uint32_t)_fp_top", emit("d9 ee de d9 df e0 c3"))
        self.assertIn("0u - (uint32_t)_fp_top", emit("dd 38 c3"))
        for code in ("d9 30 c3", "dd 30 c3"):
            self.assertIn("_fpu_cw |= 0x3F", emit(code))
            self.assertIn("0u - (uint32_t)_fp_top", emit(code))
            self.assertIn("MEM32(_e) = _fpu_cw;", emit(code))
            self.assertIn("memset((void*)ADDR(_e + 8), 0, 20)", emit(code))
        for code in ("d9 20 c3", "dd 20 c3"):
            self.assertIn("_fp_top = -(int)", emit(code))
        self.assertIn("fp_st80", emit("dd 30 c3"))
        self.assertIn("fp_ld80", emit("dd 20 c3"))
        with self.assertRaises(ValueError):
            emit("66 d9 30 c3")

    def test_narrow_shift_parity(self):
        for code in ("d0 e0 c3", "66 d1 e0 c3"):
            self.assertIn("recomp_parity8((uint8_t)", emit(code))

    def test_flat_control_registers(self):
        self.assertIn("eax = 0x11u", emit("0f 01 e0 c3"))
        self.assertIn("MEM16(DS_BASE + (eax)) = (uint16_t)(0x11u)", emit("0f 01 20 c3"))
        self.assertIn("eax = 0x11u", emit("0f 20 c0 c3"))
        self.assertIn("eax = 0u", emit("0f 20 d0 c3"))
        self.assertNotIn("unknown reg", emit("0f 20 d8 0f 22 d8 c3"))

    def test_ds_override_on_indirect_transfer(self):
        self.assertIn("next = MEM32(DS_BASE + (ebp + 0x76))", emit("3e ff 65 76"))
        self.assertEqual(list(decode("3e ff 10 c3")), [0x1000, 0x1003])

    def test_flat_far_transfer(self):
        call = decode("ff 1c 24 c3")[0x1000]
        with self.assertRaises(ValueError):
            list(Step32().lift(call))
        step = Step32(flat_far=True)
        self.assertEqual(" ".join(step.lift(call)),
                         "next = MEM32(esp); PUSH32(esp, _seg_cs); PUSH32(esp, 0x1003u); return next;")
        jump = decode("ff 28")[0x1000]
        self.assertEqual(" ".join(step.lift(jump)), "next = MEM32(DS_BASE + (eax)); return next;")

    def test_guest_idtr(self):
        block = decode("0f 01 0c 24 c3")[0x1000]
        with self.assertRaises(ValueError):
            list(Step32().lift(block))
        body = " ".join(Step32(idtr=(0x12345678, 0x7ff)).lift(block))
        self.assertIn("_addr = esp;", body)
        self.assertIn("MEM16(_addr) = 0x7ffu; MEM32(_addr + 2) = 0x12345678u;", body)

    def test_indirect_call_uses_old_esp(self):
        self.assertEqual(
            emit("ff 14 24 c3"), "next = MEM32(esp); PUSH32(esp, 0x1003u); return next;"
        )

    def test_branch_uses_saved_flags(self):
        self.assertIn("CC_E", emit("74 fe c3"))
        self.assertIn("--ecx", emit("e2 fe c3"))
        self.assertIn("SET_LO16(ecx", emit("67 e2 fd c3"))

    def test_interrupt_and_frame(self):
        self.assertIn("recomp_int(0x21)", emit("cd 21 c3"))
        self.assertIn("recomp_set_if", emit("cf"))
        self.assertIn("esp += 12", emit("cf"))
        self.assertIn("esp += 10", emit("ca 02 00"))
        with self.assertRaises(ValueError):
            emit("66 c3")
        self.assertIn("esp += 4", emit("f3 c3"))
        self.assertIn("esp += 106", emit("c2 66 00"))
        with self.assertRaises(ValueError):
            emit("f3 66 c3")

    def test_selector_instructions(self):
        self.assertIn("if (_ok) eax = _limit", emit("0f 03 c1 c3"))
        self.assertIn("dos32_selector_limit", emit("0f 00 e0 c3"))

    def test_string_comparison_flags(self):
        for code, shift in (("a6", 24), ("f3 a6", 24), ("66 f2 af", 16)):
            body = emit(code + " c3")
            self.assertIn(f"_flag_a = _a << {shift}", body)
            self.assertIn(f"FK_NARROW(FK_CMP, {shift})", body)
            self.assertIn("CMP_B(_a, _b)", body)
        self.assertIn("if (ecx)", emit("f3 a6 c3"))
        self.assertIn("_flag_k = FK_CMP;", emit("f2 af c3"))

    def test_signed_multiply_overflow(self):
        for code, width in (("6b c0 ff", 32), ("66 0f af c1", 16)):
            body = emit(code + " c3")
            self.assertIn(f"(int64_t)(int{width}_t)", body)
            self.assertIn(f"_cf = _product != (int{width}_t)_product", body)
            self.assertIn("_cf ? 0x801u", body)


if __name__ == "__main__":
    unittest.main()
