"""Function-mode coverage with a synthetic PE image. Run with Python like difftest.py."""
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.lift import difftest
from tools.lift.generate import alias_stub, lift_function_linear, linear_disassemble_function
from tools.lift.lift32 import Lifter

BASE = 0x00400000
# The alias skips mov edx, unwinds a slot and returns to a mapped scratch
# address. Starting at the owner or assuming the usual caller both disagree.
SHARED = 'ba34120000 c744240400010010 58 c20800'


def lift(va, code, **kwargs):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    data = bytes.fromhex(code)
    ins, leaders = linear_disassemble_function(md, data, va, va, va + len(data))
    return lift_function_linear(Lifter(precise_carry=True), 'sub_%08X' % va,
                                ins, leaders, va, **kwargs) + '\n'


class FunctionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pe = self.root / 'fixture.exe'
        # A header-only mapping for pe_image. Never run the PE.
        image = bytearray(0x2000)
        struct.pack_into('<I', image, 0x3c, 0x80)
        struct.pack_into('<I', image, 0x98 + 28, BASE)
        struct.pack_into('<II', image, 0x98 + 56, len(image), len(image))
        entries = [(0x1000, SHARED), (0x1100, '85c9 7402 8b01 c3'), (0x1200, '8b01 c3')]
        for offset, code in entries:
            raw = bytes.fromhex(code)
            image[offset:offset + len(raw)] = raw
        self.pe.write_bytes(image)
        # Put the stub in a different chunk, before the shared body.
        (self.root / 'recomp_a.c').write_text(
            alias_stub('sub_00401005', 0x401005, 'sub_00401000') +
            alias_stub('sub_00401305', 0x401305, 'sub_00401300'))
        self.owner = self.root / 'recomp_b.c'
        self.owner.write_text(lift(0x401000, SHARED, alias_entries=[0x401005],
                                   eh_resume=[0x401005], eh_off=4))
        (self.root / 'recomp_c.c').write_text(''.join(lift(BASE + o, c) for o, c in entries[1:]))

    def check_run(self, status, *args):
        cmd = [sys.executable, str(Path(__file__).with_name('difftest.py')),
               '--pe', str(self.pe), '--gen', str(self.root), '--cases', '2', '--seed', '7']
        p = subprocess.run(cmd + list(args), capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, status, p.stdout + p.stderr)
        return p.stdout

    def test_alias_runs_at_secondary_entry(self):
        out = self.check_run(0, '401005')
        self.assertRegex(out, r'ok\s+sub_00401005\s+2/2 cases match')

    def save_old(self):
        old = self.root / 'old'
        old.mkdir()
        for f in self.root.glob('recomp_*.c'):
            (old / f.name).write_bytes(f.read_bytes())
        return old

    def test_changed_owner_also_tests_alias(self):
        old = self.save_old()
        # Change pop eax to pop ecx in the lift alone, after the secondary entry.
        self.owner.write_text(lift(0x401000, SHARED.replace('58', '59'), alias_entries=[0x401005],
                                   eh_resume=[0x401005], eh_off=4))
        out = self.check_run(1, '--old', str(old), '--changed')
        self.assertRegex(out, r'ok\s+sub_00401000 old 2/2')
        self.assertRegex(out, r'ok\s+sub_00401005 old 2/2')
        self.assertIn('DIFF sub_00401005 new 0/2', out)

    def test_changed_loses_owner(self):
        old = self.save_old()
        self.owner.unlink()
        out = self.check_run(1, '--strict', '--old', str(old), '--changed')
        self.assertIn('UNSUPPORTED sub_00401005 new', out)

    def test_missing_new_entry_fails_on_its_own(self):
        for flags, status in (([], 0), (['--strict'], 1)):
            self.assertIn('MISS sub_00401400', self.check_run(status, *flags, '401400'))

    def test_strict_checks_only_new_coverage(self):
        old = self.save_old()
        (old / self.owner.name).unlink()
        out = self.check_run(0, '--strict', '--old', str(old), '401005')
        self.assertIn('UNSUPPORTED sub_00401005 old', out)
        self.assertRegex(out, r'ok\s+sub_00401005 new 2/2')

    def test_ambiguous_cleanup_does_not_guess_a_return_address(self):
        self.owner.write_text(lift(0x401000, 'ba34120000 85c9 7403 c20400 c20800',
                                   alias_entries=[0x401005]))
        out = self.check_run(1, '--strict', '401005')
        self.assertIn('UNSUPPORTED sub_00401005', out)

    def test_unexpected_lifted_skip_is_a_difference(self):
        self.assertTrue(difftest.fn_diff({'stop': 'skip'}, {'stop': difftest.FN_RET}))

    def test_missing_and_unsupported_do_not_disappear(self):
        (self.root / 'recomp_empty.c').write_text('void sub_00401500(void) {\n}\n')
        out = self.check_run(1, '--strict', '401400', '401305', '401500', '401005')
        self.assertIn('UNSUPPORTED sub_00401500', out)
        self.assertIn('MISS sub_00401400', out)
        self.assertIn('UNSUPPORTED sub_00401305', out)
        self.assertIn('sub_00401005', out)

    def test_faults_do_not_count_as_matches(self):
        # First two inputs have ecx=0 and ecx=1. Only the first skips the load.
        for flags, status in (([], 0), (['--strict'], 1)):
            out = self.check_run(status, *flags, '401100')
            self.assertRegex(out, r'PART\s+sub_00401100\s+1/2 cases match.*0 differ, 1 skipped')

    def test_nothing_compared_is_not_a_pass(self):
        for flags, status in (([], 0), (['--strict'], 1)):
            out = self.check_run(status, *flags, '401200')
            self.assertRegex(out, r'SKIP\s+sub_00401200\s+0/2 cases match.*2 skipped')
            self.assertNotRegex(out, r'ok\s+sub_00401200')


if __name__ == '__main__':
    unittest.main()
