"""drive32: a CRT's setjmp/longjmp linked into the image."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from drive32 import crt_sjlj, mark_setjmps  # noqa: E402

SETJMP = bytes.fromhex('8b542404892a895a04897a0889720c8962108b0424894214c7422030324356')
LONGJMP = bytes.fromhex('8b5c24048b2b8b7318643b35000000007409')
code = b'\x90' * 16 + LONGJMP + b'\xcc' * 6 + SETJMP + b'\xc3'
assert crt_sjlj(code, 0x1000) == ({0x1000 + 40}, {0x1010}), crt_sjlj(code, 0x1000)

line = '    RECOMP_CALL(sub_00001028); /* 0x00002000: call 0x1028 */\n'
got = mark_setjmps(line + line.replace('1028', '3000'), {0x1028})
assert 'sub_00001028); MEM32(MEM32(esp) + 20) = 0x00002005u; /*' in got, got
assert got.count('+ 20') == 1, got
print('ok')
