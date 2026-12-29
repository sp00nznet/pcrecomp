"""Exercise Win16 imported far pointers using only synthetic segments.

Run with python tools/ne/test_data_imports.py. On Windows, set RECOMP_CC
to the path of clang.exe if it is not on PATH.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import gen_image
import gen_win16_stubs as gen
from ne_parse import NEHeader, Segment, Relocation


def imported(offset, name='GetVersion', module=1, **kwargs):
    return Relocation(3, 2, offset, module_idx=module, name=name, **kwargs)


def modules():
    dll = NEHeader(filename='lib.dll', segments=[Segment(1, 0, 0, 0, 32)])
    data = bytearray(b'\xff' * 48)
    struct.pack_into('<H', data, 4, 12)  # two slots for the same API
    records = [imported(4), imported(16, module=2), imported(20, additive=True),
               imported(24, 'UnknownAPI'), imported(28, '__AHINCR'),
               Relocation(5, 2, 32, module_idx=1, name='GetVersion'),
               Relocation(3, 1, 36, module_idx=1, ordinal=3),
               imported(46)]  # no room for a complete 16:16 pointer
    exe = NEHeader(filename='app.exe', module_names=['KERNEL', 'LIB'], segments=[
        Segment(1, 0, 4, 0, 4, b'\xff\xff\0\0', [imported(0)]),
        Segment(2, 0, 48, 1, 48, bytes(data), records)])
    return [dll, exe]


class DataImports(unittest.TestCase):
    def test_only_external_procedures_in_data(self):
        nes = modules()
        have = {'KERNEL_GETVERSION', 'LIB_GETVERSION', 'KERNEL___AHINCR'}
        with patch.object(gen.win16, '_loaded_map', {'KERNEL': {3: 'GetVersion'}}):
            slots = gen.data_imports(nes, {'LIB'}, have)
        self.assertEqual(slots, {'KERNEL_GETVERSION': [(3, 4), (3, 12), (3, 36)]})
        self.assertEqual(nes[1].segments[1].index, 2)

    def test_shared_pointer_and_optional_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            api, stubs = root / 'runtime_api.h', root / 'stubs.c'
            (root / 'shim.c').write_text('void KERNEL_GETVERSION(CPU *c) {}\n')
            for enabled in (False, True):
                dll, exe = modules()
                exe.segments[1].relocations = [imported(4)]
                args = ['gen_win16_stubs.py', 'lib.dll', 'app.exe',
                        '--api', str(api), '--stubs', str(stubs)]
                if enabled:
                    args.append('--bind-data-imports')
                with patch.object(sys, 'argv', args), patch.object(gen, 'parse_ne', side_effect=[dll, exe]):
                    self.assertEqual(gen.main(), 0)
                self.assertEqual('RECOMP_NE_DATA_IMPORTS' in api.read_text(), enabled)
                body = stubs.read_text()
                if enabled:
                    self.assertEqual(body.count('KERNEL_GETVERSION(cpu);'), 1)
                    self.assertEqual(body.count('mem_write32(cpu, 3,'), 2)
                else:
                    self.assertNotIn('recomp_bind_ne_imports', body)


    @unittest.skipUnless(sys.platform == 'win32', 'Win16 host requires Windows')
    def test_indirect_call(self):
        host = Path(__file__).resolve().parents[2] / 'runtime' / 'win16' / 'host'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dll, exe = modules()
            exe.cs, exe.ss, exe.sp, exe.auto_data_seg = 1, 2, 0xfffe, 2
            exe.segments[1].relocations = [imported(4)]
            args = ['gen_win16_stubs.py', 'lib.dll', 'app.exe', '--bind-data-imports',
                    '--shims', str(host), '--api', str(root / 'runtime_api.h'),
                    '--stubs', str(root / 'stubs.c')]
            with patch.object(sys, 'argv', args), patch.object(gen, 'parse_ne', side_effect=[dll, exe]):
                self.assertEqual(gen.main(), 0)
            gen_image.write(gen_image.renumber_all([dll, exe]),
                            root / 'mem_image.bin', root / 'mem_layout.h')
            (root / 'segments.h').write_text('#include "runtime_api.h"\n')
            (root / 'entry.c').write_text(r'''
#include "runtime_api.h"
#include "recomp_game.h"
const RecompGame recomp_game = { .title = "Win16 import pointer" };
int recomp_dispatch_lookup(CPU *c, uint16_t seg, uint16_t off) {
    uint32_t fp = mem_read32(c, 3, 4);
    if (!(fp >> 16) || fp != mem_read32(c, 3, 12)) return 0;
    for (int pos = 4; pos <= 12; pos += 8) {
        uint16_t sp = c->sp;
        fp = mem_read32(c, 3, pos);
        c->ax = c->dx = 0;
        push32(c, 0x20003);
        dispatch_far(c, fp >> 16, (uint16_t)fp);
        if (c->sp != sp || c->ax != 0x0a03 || c->dx != 5) return 0;
    }
    puts("indirect version call passed");
    return 1;
}
''')
            subprocess.run([os.environ.get('RECOMP_CC', 'clang'), '-fuse-ld=lld', '-std=gnu11',
                            '-D_CRT_SECURE_NO_WARNINGS', '-DRECOMP_DATA_DIR="game"',
                            '-I', host.parent, '-I', host, '-I', root, 'entry.c', 'stubs.c',
                            *sorted(host.glob('*.c')), '-o', 'slots.exe', '-luser32',
                            '-lgdi32', '-lwinmm', '-lshell32', '-lcomdlg32', '-lcomctl32',
                            '-lmsimg32'], cwd=root, check=True, timeout=60)
            run = subprocess.run([root / 'slots.exe'], cwd=root, timeout=10,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.assertEqual(run.returncode, 0, run.stdout)
            self.assertIn('indirect version call passed', run.stdout)


if __name__ == '__main__':
    unittest.main()
