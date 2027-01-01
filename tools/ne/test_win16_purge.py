"""Check Win16 import stubs without a game, SDK, or installed ordinal map."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import gen_win16_stubs as gen
from ne_parse import NEHeader, Relocation, Segment


# Argument bytes only. The generated stub accounts for the far return separately.
CASES = {
    'GDI': {'CreateRectRgnIndirect': 4, 'EndDoc': 2, 'EndPage': 2,
            'GetViewportOrg': 2, 'LPtoDP': 8, 'SetAbortProc': 6,
            'SetWindowExt': 6, 'StartDoc': 6, 'StartPage': 2},
    'KERNEL': {'IsBadWritePtr': 6},
    'MMSYSTEM': {'mciGetErrorString': 10, 'mmioClose': 4, 'mmioDescend': 12,
                 'mmioOpen': 12, 'mmioRead': 10},
    'USER': {'CreateDialogIndirect': 12, 'GetCursor': 0, 'GetDialogBaseUnits': 0,
             'GetMessageTime': 0, 'SetRectEmpty': 4},
}


class Win16Purge(unittest.TestCase):
    def test_generated_stubs(self):
        names = [*CASES, 'WIN87EM']
        relocs = []
        for index, calls in enumerate(CASES.values(), 1):
            for api in calls:
                relocs.append(Relocation(3, 2, 4 * len(relocs), module_idx=index, name=api))
        relocs.append(Relocation(3, 1, 4 * len(relocs), module_idx=len(names), ordinal=1))
        size = 4 * len(relocs)
        ne = NEHeader(module_names=names, segments=[Segment(1, 0, size, 0, size, relocations=relocs)])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            header, stubs = root / 'runtime_api.h', root / 'stubs.c'
            (root / 'host.c').write_text('void WIN87EM___FPMATH(CPU *cpu) {}\n')
            args = ['gen_win16_stubs.py', 'test.exe', '--api', str(header), '--stubs', str(stubs)]
            with patch.object(sys, 'argv', args), patch.object(gen, 'parse_ne', return_value=ne), \
                    patch.object(gen.win16, '_loaded_map', {'WIN87EM': {1: '_fpMath'}}):
                self.assertEqual(gen.main(), 0)
            body = stubs.read_text()
            for mod, calls in CASES.items():
                for api, purge in calls.items():
                    self.assertIn(f'unimpl(cpu, "{mod}.{api}", {purge});', body)
            self.assertIn('void WIN87EM___FPMATH(CPU *cpu);', header.read_text())
            self.assertNotIn('WIN87EM', body)

    def test_alias_is_specific_to_mapped_win87em_ordinal_one(self):
        imports = {'WIN87EM': {1: '_FPMATH', 2: '_fpMath'}, 'OTHER': {1: '_fpMath'}}
        with patch.object(gen.win16, '_loaded_map', imports):
            resolve = gen.win16.get_import
            hook = resolve('win87em', 1)
            self.assertEqual(hook.api, '__fpmath')  # WIN87EM.LIB import name
            self.assertEqual(hook.name, 'WIN87EM___FPMATH')
            self.assertEqual(gen.win16.get_purge(hook.module, hook.api), 0)
            self.assertEqual(resolve('WIN87EM', 2).name, 'WIN87EM__FPMATH')
            self.assertEqual(resolve('OTHER', 1).name, 'OTHER__FPMATH')
            # A by-name relocation stores a name-table offset in the ordinal field.
            self.assertEqual(resolve('WIN87EM', 1, '_fpMath').name, 'WIN87EM__FPMATH')
            imports['WIN87EM'][1] = 'OtherExport'
            self.assertEqual(resolve('WIN87EM', 1).api, 'OtherExport')
        self.assertIsNone(gen.win16.get_purge('USER', 'mmioRead'))
        self.assertIsNone(gen.win16.get_purge('WIN87EM', '_fpMath'))


if __name__ == '__main__':
    unittest.main()
