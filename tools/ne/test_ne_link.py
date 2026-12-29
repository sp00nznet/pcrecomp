"""Named NE fixups between linked modules. Run with python tools/ne/test_ne_link.py."""
import unittest
from types import SimpleNamespace

import ne_link
from ne_parse import EntryPoint, NEHeader, Relocation, Segment


class NamedImports(unittest.TestCase):
    def setUp(self):
        # Two ordinals and an alias. The name table offset of the second
        # export happens to equal the first export's ordinal.
        self.lib = NEHeader(resident_names=[('LIB', 0), ('Wrong', 5)],
                            nonresident_names=[('?Right@@YGXXZ', 9), ('Alias', 9)],
                            segments=[Segment(1, 0, 40, 0, 40)],
                            entries=[EntryPoint(5, 1, 8, 3), EntryPoint(9, 1, 32, 3)])
        self.ref = Relocation(3, 2, 1, module_idx=1, ordinal=5, name='?Right@@YGXXZ')
        seg = Segment(1, 0, 5, 0, 5, b'\x9a\xff\xff\0\0', [self.ref])
        self.host = NEHeader(resident_names=[('MAIN', 0)], module_names=['lib', 'USER'],
                             segments=[seg])
        self.modules = ne_link.gen_image.renumber_all([self.lib, self.host])

    def test_far_call_uses_export_instead_of_name_offset(self):
        xmod = ne_link.link_exports(self.modules)
        lifter = ne_link.ne_lift.NELifter(self.host, self.host.segments[0])
        lifter.xmod = xmod
        call = SimpleNamespace(offset=0, length=5)
        self.assertEqual(lifter._resolve_far_call(call), 'seg001_0020')

    def test_alias_and_additive_flag(self):
        self.ref.name = 'Alias'
        self.ref.flags |= 4
        ne_link.link_exports(self.modules)
        self.assertEqual((self.ref.flags, self.ref.ordinal), (5, 9))

    def test_external_and_ordinal_imports_unchanged(self):
        self.ref.module_idx = 2
        ordinal = Relocation(3, 1, 1, module_idx=1, ordinal=5)
        self.host.segments[0].relocations.append(ordinal)
        ne_link.link_exports(self.modules)
        self.assertEqual((self.ref.flags, self.ref.ordinal, self.ref.name),
                         (2, 5, '?Right@@YGXXZ'))
        self.assertEqual((ordinal.flags, ordinal.ordinal), (1, 5))

    def test_unknown_name_does_not_fall_back_to_an_ordinal(self):
        self.ref.name = 'Missing'
        with self.assertRaisesRegex(ValueError, 'LIB.Missing'):
            ne_link.link_exports(self.modules)


if __name__ == '__main__':
    unittest.main()
