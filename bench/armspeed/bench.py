"""bench.py [--reps N] [--cc CC] GEN GEN_FLAGS -- build every variant, check it, time them interleaved.

GEN is lift.py's output, GEN_FLAGS a copy that tools/lift/flags_plan.py went
over. Prints, per kernel and variant, the median time and the spread (the
quartiles), and the median of each repetition's ratio to `base`."""
import argparse, os, random, statistics as st, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
RT = os.path.join(HERE, '..', '..', 'runtime', 'recomp32')
BEST = ('RECOMP_LOCAL_REGS RECOMP_MEM_BASE=0x100000000000ull RECOMP_RESOLVE_CACHE=16384 RECOMP_ICALL_SITE_CACHE '
        'RECOMP_NO_ICALL_TRACE RECOMP_X87_RING RECOMP_X87_LOCAL RECOMP_RETADDR=0u').split()
S, P = 'RECOMP_REG_STRUCT', 'RECOMP_PLAIN_MEMORY'
HID = 'RECOMP_HOSTDATA=__attribute__((visibility("hidden")))'
VARIANTS = {                      # defines, uses the flags-planned gen
    'stock': (None, 0),           # main with no options at all, for scale
    'base': ([], 0),              # main with its best options
    'base2': ([], 0),             # the same again: the noise floor
    'struct': ([S], 0),
    'plain': ([P], 0),
    'plain-nobar': ([P, 'RECOMP_LOOP_BARRIER()=((void)0)'], 0),   # not safe: what the barrier costs
    'flags': ([], 1),
    'hidden': ([HID], 0),
    'struct+plain': ([S, P], 0),
    'struct+plain-nobar': ([S, P, 'RECOMP_LOOP_BARRIER()=((void)0)'], 0),
    'struct+flags': ([S], 1),
    'all': ([S, P], 1),
    'all+hidden': ([S, P, HID], 1),
}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('gen'); ap.add_argument('gen_flags')
    ap.add_argument('--reps', type=int, default=25)
    ap.add_argument('--cc', default='clang')
    ap.add_argument('--opt', default='-O2')
    ap.add_argument('--only')
    a = ap.parse_args()
    out = tempfile.mkdtemp(prefix='armspeed-')
    names = [v for v in VARIANTS if not a.only or v in a.only.split(',')]
    print('cc: ' + subprocess.run([a.cc, '--version'], capture_output=True, text=True).stdout.split('\n')[0])
    fails = 0
    for v in names:
        defs, planned = VARIANTS[v]
        gen = a.gen_flags if planned else a.gen
        defs = ['RECOMP_RETADDR=0u'] if defs is None else BEST + defs
        flags = [a.opt, '-w', '-fno-strict-aliasing', '-fwrapv', '-I', RT, '-I', gen] + ['-D' + d for d in defs]
        objs = []
        for src, extra in ((os.path.join(gen, 'recomp_0000.c'), []), (os.path.join(gen, 'recomp_dispatch.c'), []),
                           (os.path.join(HERE, 'host.c'), []), (os.path.join(HERE, 'guest.c'), ['-O1']),
                           (os.path.join(HERE, 'guest_sse.c'), ['-O1'])):
            o = os.path.join(out, v + '-' + os.path.basename(src) + '.o')
            subprocess.run([a.cc] + flags + extra + ['-c', src, '-o', o], check=True)
            objs.append(o)
        subprocess.run([a.cc] + objs + ['-o', os.path.join(out, v), '-lm', '-lpthread'], check=True)
        size = len(open(objs[0], 'rb').read())
        r = subprocess.run([os.path.join(out, v), 'spin'], capture_output=True, text=True)
        want_ok = 'nobar' not in v
        ok = r.returncode == 0
        fails += want_ok and not ok
        print('%-13s object %7d bytes, spin test: %s%s' % (v, size, 'ok' if ok else r.stdout.strip().split('\n')[-1],
                                                           '' if want_ok else '  (nothing promises it: no barrier)'))
        sys.stdout.flush()
    times, res = {}, {}
    for rep in range(a.reps):
        order = names[:]
        random.Random(rep).shuffle(order)
        for v in order:
            r = subprocess.run([os.path.join(out, v)], capture_output=True, text=True)
            if r.returncode:
                print('FAIL', v, r.stderr); return 1
            for line in r.stdout.split('\n'):
                p = line.split()
                if len(p) == 3:
                    times.setdefault((p[0], v), []).append(int(p[1]) / 1e6)
                    res.setdefault(p[0], {}).setdefault(p[2], set()).add(v)
    for k, r in res.items():
        if len(r) != 1:
            fails += 1
            print('RESULTS DIFFER', k, r)
    print('\nresults: ' + ' '.join('%s=%s' % (k, '/'.join(r)) for k, r in res.items()))
    kernels = list(dict.fromkeys(k for k, _ in times))
    print('\nresults of every kernel equal in all variants: %s; %d repetitions, interleaved'
          % ('yes' if all(len(r) == 1 for r in res.values()) else 'NO', a.reps))
    print('\n| kernel | ' + ' | '.join(names) + ' |\n|---' * 1 + '|---' * len(names) + '|')
    q = lambda xs: st.quantiles(xs, n=4) if len(xs) > 1 else [xs[0]] * 3
    for k in kernels:
        cells = []
        for v in names:
            lo, _, hi = q(times[k, v])
            cells.append('%.1f (%.1f-%.1f)' % (st.median(times[k, v]), lo, hi))
        print('| %s, ms | ' % k + ' | '.join(cells) + ' |')
    print('\nspeed against base (1.10 = 10% faster), median of the paired ratios (quartiles)\n')
    print('| kernel | ' + ' | '.join(names) + ' |\n|---' + '|---' * len(names) + '|')
    geo = {v: 1.0 for v in names}
    for k in kernels:
        cells = []
        for v in names:
            rs = [b / t for b, t in zip(times[k, 'base'], times[k, v])]
            lo, _, hi = q(rs)
            m = st.median(rs)
            geo[v] *= m
            cells.append('%.2f (%.2f-%.2f)' % (m, lo, hi))
        print('| %s | ' % k + ' | '.join(cells) + ' |')
    print('| geometric mean | ' + ' | '.join('**%.2f**' % (geo[v] ** (1 / len(kernels))) for v in names) + ' |')
    return 1 if fails else 0

if __name__ == '__main__':
    sys.exit(main())
