"""lift.py GUEST.exe OUT -- lift the bench's own guest: its exports are its entries.
Writes OUT/recomp_0000.c, recomp_funcs.h, recomp_dispatch.c, guest_image.h."""
import os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'tools', 'lift'))
import generate as G

def main(exe, out):
    d = open(exe, 'rb').read()
    pe = struct.unpack_from('<I', d, 60)[0]
    nsec, opt = struct.unpack_from('<H', d, pe + 6)[0], struct.unpack_from('<H', d, pe + 20)[0]
    base = struct.unpack_from('<I', d, pe + 52)[0]
    size = struct.unpack_from('<I', d, pe + 80)[0]
    img = bytearray(size)
    text = None
    for i in range(nsec):
        s = pe + 24 + opt + 40 * i
        vs, va, rs, raw = struct.unpack_from('<IIII', d, s + 8)
        img[va:va + min(rs, vs)] = d[raw:raw + min(rs, vs)]
        if d[s:s + 5] == b'.text':
            text = (va, vs)
    e = struct.unpack_from('<I', d, pe + 24 + 96)[0]
    nn, fns, names, ords = struct.unpack_from('<IIII', img, e + 24)
    exp = {}
    for i in range(nn):
        p = struct.unpack_from('<I', img, names + 4 * i)[0]
        exp[img[p:img.index(0, p)].decode()] = struct.unpack_from('<I', img, fns + 4 * struct.unpack_from('<H', img, ords + 2 * i)[0])[0]
    os.makedirs(out, exist_ok=True)
    md = G.Cs(G.CS_ARCH_X86, G.CS_MODE_32); md.detail = True
    lifter = G.Lifter(precise_carry=True)
    code, cs = bytes(img[text[0]:text[0] + text[1]]), base + text[0]
    ents = sorted(set(exp.values()))
    funcs = []
    for k, rva in enumerate(ents):
        va, end = base + rva, base + (ents[k + 1] if k + 1 < len(ents) else text[0] + text[1])
        insns, leaders = G.linear_disassemble_function(md, code, cs, va, end)
        while insns and insns[-1].mnemonic in ('nop', 'int3'):
            insns.pop()
        funcs.append((G.lift_function_linear(lifter, 'sub_%08X' % va, insns, leaders, va), va, 'sub_%08X' % va))
    G.write_chunk(out, 0, funcs)
    with open(os.path.join(out, 'recomp_funcs.h'), 'w') as f:
        f.write('#pragma once\n' + ''.join('void %s(void);\n' % n for _, _, n in funcs))
    with open(os.path.join(out, 'recomp_dispatch.c'), 'w') as f:
        f.write('#include "recomp_types.h"\n#include "recomp_funcs.h"\nconst recomp_dispatch_entry_t recomp_dispatch_table[] = {\n'
                + ''.join('    { 0x%08Xu, %s },\n' % (va, n) for _, va, n in funcs) + '};\nconst uint32_t recomp_dispatch_count = %d;\n' % len(funcs))
    with open(os.path.join(out, 'guest_image.h'), 'w') as f:
        f.write('#define GUEST_BASE 0x%08Xu\n#define GUEST_SIZE 0x%Xu\n' % (base, size)
                + ''.join('#define VA_%s 0x%08Xu\n' % (n.lstrip('_'), base + r) for n, r in sorted(exp.items()))
                + 'static const unsigned char guest_image[] = {' + ','.join(str(b) for b in bytes(img).rstrip(b'\0')) + '};\n')
    text = open(os.path.join(out, 'recomp_0000.c')).read()
    bad = [l for l in text.split('\n') if 'TODO' in l or 'unhandled' in l.lower() or 'unknown condition' in l]
    print('%d functions, %d unlifted lines' % (len(funcs), len(bad)))
    return 1 if bad else 0

if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:3]))
