"""
flags_plan.py -- drop the flag hand-overs nobody reads, over a whole gen.

    python tools/lift/flags_plan.py GEN_DIR [GEN_DIR ...] --pe IMAGE [--pe IMAGE ...]
    python tools/lift/flags_plan.py --selftest

A lifted function writes its lazy flags to the globals (RECOMP_FLAGS_OUT) at
every `ret`, for a caller that tests them, and before every call, for a callee
that does. Almost none do, and four stores each are real work. No function can
tell alone, so this is a pass over the generated C after the lift: give it all
of a program's gen directories (every lifted module) and every module's PE.
It rewrites the files in place, so run it on a fresh lift; a second run
changes nothing.

It is a liveness analysis over the C text itself, so it sees what the C reads
(the stale `_cf` of an imprecise adc too), not what the x86 would:

  in[f]   the flag variables f may read before writing them, or pass back
          unwritten to a caller that reads them
  ret[f]  the ones somebody may read after f returns

A `ret` in f loses its FLAGS_OUT when ret[f] is empty; a direct call to f
becomes RECOMP_CALL_F(f, k), without the hand-over, when in[f] is empty.
Indirect calls and jumps keep theirs, and are assumed to reach every function
whose address is taken: exported, or its VA found in a PE (any four bytes) or
as a constant in the C. What an indirect call's flags are read for counts for
all of those. That is strict, and one body is enough to spoil it for all: a
CRT float helper reached through a table, jump-table data decoded as code, an
exported function that ends in an indirect call. Red Alert 2 keeps half its
hand-overs that way, and has 8 functions (of 24,953) whose flags a direct
caller can read.

--trust-abi ASSUMES that no flags cross an indirect *call*, in either
direction, that none come back from the unknown target of a tail jump, and that
code outside the program reads none from an export. No compiler's calling
convention does any of that, but hand-written assembly can, and then a branch
goes the wrong way with no error. Nothing here can prove it for a program, so
check it by running one:

  1. build the rewritten gen with -DRECOMP_FLAGS_CHECK (recomp_types.h)
  2. play or test as much of the program as you can, and look for
     "FLAGS: dropped flags read in sub_XXXXXXXX" in its stderr
  3. for each one, lift afresh and name the function whose flags it wanted
     (the callee that sub calls just before, as a rule) with --keep

A clean run speaks only for the code that ran. The check sees the reads through
recomp_types.h's helpers (recomp_cond, recomp_eflags, recomp_carry) and the
plain reads of the carry, which this pass wraps in RECOMP_CF for it. A report
may also be a value nobody uses (a rotate saves all the flags). Direct
calls and jumps are followed as without the option, and so are flags that a
callee left and an unknown tail target may read (the CRT's float dispatch).

An exported function always writes its flags (without --trust-abi): its caller
may be code this pass never sees. So may the caller of any other function whose
address leaves the program (a native DLL's callback); if such a caller is
known to test flags after the call, name the function with --keep. Without
--pe every function counts as exported.
"""
import argparse
import glob
import os
import re
import struct
import sys

ALL = frozenset(('k', 'a', 'b', 'cf'))
NONE = frozenset()
VARS = {'_flag_k': 'k', '_flag_a': 'a', '_flag_b': 'b', '_cf': 'cf'}

_COMMENT = re.compile(r'/\*.*?\*/')
_FUNC = re.compile(r'^void (\w+)\(void\) \{')
_LABEL = re.compile(r'^(L_[0-9A-Fa-f]{8})\s*:(?!:)')
_GOTO = re.compile(r'\bgoto (\w+);')
_VAR = re.compile(r'\b(_flag_[kab]|_cf)\b')
_CALL = re.compile(r'\bRECOMP_CALL(_[KF]|_SS)?\((\w+)')
_DIRECT = re.compile(r'\bRECOMP_CALL(?:_K)?\((\w+)(?:, (\w+))?\)')       # k as lift32 writes it: 0x3u
_ICALL = re.compile(r'\bRECOMP_ICALL(?:_SS)?\((.*)')
_ITAIL = re.compile(r'\b(?:RECOMP_ITAIL|RECOMP_RET_JUMP)\((?:0x([0-9A-Fa-f]{8})u\))?')
_RET = re.compile(r'RECOMP_FLAGS_OUT\(\); (?=esp \+= \d+; (?:\{ [^{}]*)?return;)')
_ASSIGN = re.compile(r'^(_flag_[kab]|_cf) = (?!=)([^;]*)$')
_TARGET = re.compile(r'\b(_flag_[kab]|_cf) = (?!=)')
_ENTER = re.compile(r'\bRECOMP_ENTER\(0x([0-9A-Fa-f]{8})u\)')
# a plain read of the carry: not `, _cf`, an argument of a helper that checks it itself
_RAW_CF = re.compile(r'(?<!, )(?<!RECOMP_CF\()\b_cf\b(?! = )')
_CONST = re.compile(r'0x([0-9A-Fa-f]{5,8})u?\b')
_ALIAS = re.compile(r'^void (\w+)\(void\) \{ g_alias_entry = 0x([0-9A-Fa-f]{8})u; (\w+)\(\); \}')


class Node:
    __slots__ = ('kill', 'use', 'succ', 'call', 'icall', 'tail', 'ret', 'line', 'live')

    def __init__(self, line):
        self.kill = self.use = NONE
        self.succ = []
        self.call = self.tail = None       # callee's name; tail: its VA, or '?' for any
        self.icall = self.ret = False
        self.line = line
        self.live = NONE                   # before the node


_CTRL = re.compile(r'(?:if|else|case|default)\b')
_LOOP = re.compile(r'\b(?:for|while|do|switch)\b')
_SURE = re.compile(r'if \(0*[1-9]\d*u\) ?')          # a shift by a constant
_JUMP = re.compile(r'\b(?:goto|return)\b|\bRECOMP_(?:CALL|ICALL|ITAIL|RET_JUMP)')
_COND_CF = re.compile(r'(recomp_cond_cf\([^()]*, CC_(?:E|NE|S|NS|G|GE|L|LE|O|NO|P|NP)), _cf\)')
_IF_CF = re.compile(r'if (\(.*\)) _cf = ')


def reads(text):
    text = _COND_CF.sub(r'\1)', _TARGET.sub('', text))   # only the unsigned conditions look at _cf
    return frozenset(VARS[v] for v in _VAR.findall(text))


def effects(text, blocks):
    """(written for sure, read before that) by one line. `blocks` holds the open
    braces' "may not run" across lines; a write inside one of those, after an
    `if`, or on a line that can leave it early, is no kill."""
    kill, use = set(), set()
    if _LOOP.search(text):
        for c in re.findall(r'[{}]', text):
            if c == '{':
                blocks.append(True)
            elif blocks:
                blocks.pop()
        return NONE, reads(text)
    jumps, maybe = _JUMP.search(text), False
    for tok in re.split(r'([;{}])', text):
        if tok == '{':
            blocks.append(maybe)
            maybe = False
        elif tok == '}':
            if blocks:
                blocks.pop()
            maybe = False
        elif tok == ';':
            maybe = False
        else:
            st = _SURE.sub('', tok.strip())
            maybe = maybe or bool(_CTRL.match(st))
            a = _ASSIGN.match(st) if not (jumps or maybe or any(blocks)) else None
            use |= reads(a.group(2) if a else st) - kill
            if a:
                kill.add(VARS[a.group(1)])
    return frozenset(kill), frozenset(use)


def nodes_of(lines, first, last):
    """The body's lines (first..last-1) as nodes: what each reads and writes."""
    out, labels, blocks, prev_if = [], {}, [], None
    for n in range(first, last):
        text = _COMMENT.sub('', lines[n]).strip()
        m = _LABEL.match(text)
        if m:
            labels[m.group(1)] = len(out)
            prev_if = None
            text = text[m.end():].strip()
        node = Node(n)
        node.succ = [None]                 # None: the next line
        out.append(node)
        if not text or text.startswith(('#', '//')):
            continue
        if 'RECOMP_ENTER(' in text:
            node.kill = ALL
            continue
        if text.startswith('if (g_alias_entry)'):
            continue                       # the alias's own way in: in[] of its stub
        body = _RET.sub('', text)
        node.ret = body != text
        if 'RECOMP_FLAGS_OUT' in body or 'RECOMP_TRAP' in body:
            node.use = ALL                 # an interrupt, a trap, the macro in some other shape
        kill, use = effects(body, blocks)
        # `if (n) _cf = ...;` then `if (n) { ... _cf ... }`: the same n, so its own _cf
        if prev_if and body.startswith('if %s {' % prev_if):
            use -= {'cf'}
        m = _IF_CF.match(body)
        prev_if = m.group(1) if m else None
        node.kill, node.use = kill, node.use | use
        m = _CALL.search(body)
        if m:
            node.call = m.group(2)
        elif _ICALL.search(body):
            node.icall = True
        m = _ITAIL.search(body)
        if m:
            node.tail = m.group(1).upper() if m.group(1) else '?'
        node.succ = _GOTO.findall(body)
        if not re.match(r'(goto \w+;|return;|\{ [^{}]*return; \}|\{ _itail_tgt = .*goto _ljump; \}$)', body) \
                and not re.match(r'(esp \+= \d+; |RECOMP_ITAIL\([^;]*; )(return;|\{ [^{}]*return; \})', body):
            node.succ.append(None)         # falls through
        if text.startswith('_ljump:'):
            labels['_ljump'] = len(out) - 1
    for i, node in enumerate(out):
        s = []
        for t in node.succ:
            if t is None:
                if i + 1 < len(out):
                    s.append(i + 1)
            elif t in labels:
                s.append(labels[t])
            else:
                node.use = ALL             # a label this pass did not find
        node.succ = s
    return out, labels


class Fn:
    def __init__(self, name, va, nodes, labels):
        self.name, self.va, self.nodes, self.labels = name, va, nodes, labels
        self.preds = [[] for _ in nodes]
        for i, n in enumerate(nodes):
            for s in n.succ:
                self.preds[s].append(i)
        self.enter = next((i for i, n in enumerate(nodes) if n.kill == ALL), 0)


class Plan:
    def __init__(self):
        self.files, self.fns, self.alias, self.by_va = {}, {}, {}, {}
        self.consts = set()

    def read(self, path):
        with open(path, encoding='utf-8', errors='surrogateescape', newline='') as f:
            lines = f.read().split('\n')
        self.files[path] = lines
        i = 0
        while i < len(lines):
            a = _ALIAS.match(lines[i])
            m = _FUNC.match(lines[i])
            if a:
                self.alias[a.group(1)] = ('L_' + a.group(2).upper(), a.group(3))
                self.by_va[a.group(2).upper()] = a.group(1)
            elif m:
                end = i + 1
                while end < len(lines) and lines[end].rstrip('\r') != '}':
                    end += 1
                nodes, labels = nodes_of(lines, i + 1, end)
                va = None
                for l in lines[i + 1:end]:
                    e = _ENTER.search(l)
                    if e:
                        va = e.group(1).upper()
                        continue
                    if 'case 0x' in l or 'RECOMP_ITAIL(0x' in l:
                        continue
                    self.consts.update(int(c, 16) for c in _CONST.findall(_COMMENT.sub('', l)))
                f = Fn(m.group(1), va, nodes, labels)
                f.file = path
                self.fns[f.name] = f
                if va:
                    self.by_va[va] = f.name
                i = end
            i += 1

    def solve(self, taken, exported, trust=False):
        """own[], thru[] and ret[], to the least fixpoint: all three only grow.

        Inside a function a live variable is 'k'; 'k^' if it is live only
        because a `ret` is reached without a write (whether that matters is
        ret[]'s to say, for each caller apart from the others); 'k?' if only an
        unknown target of a tail jump reads it (with trust that counts for the
        flags a callee returned here, not for the caller's own).
        """
        names = list(self.fns) + list(self.alias)
        self.own = {n: NONE for n in names}     # read before any write
        self.thru = {n: NONE for n in names}    # may come back as they went in
        self.ret = {n: ALL if n in exported else NONE for n in names}
        any_own = any_ret = NONE
        marked = lambda vs, mark: frozenset(v + mark for v in vs)
        users = {}                              # who looks at f's own[] and thru[]
        indirect = set()
        for f in self.fns.values():
            for n in f.nodes:
                if n.call:
                    users.setdefault(n.call, set()).add(f.name)
                if n.tail in self.by_va:
                    users.setdefault(self.by_va[n.tail], set()).add(f.name)
                elif n.tail or n.icall:
                    indirect.add(f.name)
        for a, (_, parent) in self.alias.items():
            users.setdefault(parent, set()).add(a)
        work, queued = list(names), set(names)

        def push(n):
            if n in self.own and n not in queued:
                queued.add(n)
                work.append(n)

        def grow_ret(n, v):
            if n in self.ret and not v <= self.ret[n]:
                self.ret[n] |= v
                push(n)

        def grow_any_ret(v):
            nonlocal any_ret
            if not v <= any_ret:
                any_ret |= v
                for t in taken:
                    grow_ret(t, any_ret)

        def wanted(vs, name):
            """the plain variables somebody reads, of what is live in `name`"""
            return frozenset(v[0] if v[0] != 'c' else 'cf' for v in vs
                             if v[-1] != '^' or v[:-1] in self.ret[name])

        def before(name, n):
            """live before the transfer that node n makes, if any; else after it"""
            out = NONE
            for s in n.succ:
                out |= self.fns[name].nodes[s].live
            if n.ret:
                out |= marked(ALL, '^')
            if n.tail in self.by_va:
                t = self.by_va[n.tail]
                out |= self.own[t] | marked(self.thru[t], '^')
                grow_ret(t, self.ret[name])
            elif n.tail:
                out |= (marked(any_own, '?') if trust else any_own) | marked(ALL, '^')
                if not trust:
                    grow_any_ret(self.ret[name])
            if n.call and n.call not in self.own:
                return ALL                      # not lifted: the project's own
            if n.call:
                grow_ret(n.call, wanted(out, name))
                return self.own[n.call] | frozenset(v for v in out if v.rstrip('^?') in self.thru[n.call])
            if n.icall:
                if trust:
                    return out
                grow_any_ret(wanted(out, name))
                return out | any_own
            return out

        while work:
            name = work.pop()
            queued.discard(name)
            if name in self.alias:
                label, parent = self.alias[name]
                grow_ret(parent, self.ret[name])
                p = self.fns.get(parent)
                new = p.nodes[p.labels[label]].live if p and label in p.labels else ALL
            else:
                f = self.fns[name]
                nodes = f.nodes
                todo = list(range(len(nodes)))
                intodo = [True] * len(nodes)
                while todo:
                    i = todo.pop()
                    intodo[i] = False
                    n = nodes[i]
                    live = frozenset(v for v in before(name, n) if v.rstrip('^?') not in n.kill) | n.use | n.live
                    if live != n.live:
                        n.live = live
                        for p in f.preds[i]:
                            if not intodo[p]:
                                intodo[p] = True
                                todo.append(p)
                new = nodes[f.enter + 1].live if f.enter + 1 < len(nodes) else NONE
                for u in users.get(name, ()):
                    if u in self.alias:
                        push(u)                 # its label's liveness may have moved
            own = frozenset(v for v in new if v in ALL)
            thru = frozenset(v[:-1] for v in new if v[-1] == '^')
            if not (own <= self.own[name] and thru <= self.thru[name]):
                self.own[name] |= own
                self.thru[name] |= thru
                for u in users.get(name, ()):
                    push(u)
                if name in taken and not own <= any_own:
                    any_own |= own
                    for u in indirect:
                        push(u)
        self.any_in, self.any_ret = any_own, any_ret
        # what a caller has to hand f: its own reads, and what it hands on to its caller's
        self.inn = {n: self.own[n] | (self.thru[n] & self.ret[n]) for n in names}

    def rewrite(self):
        """Edit the lines: how many rets and calls lost their hand-over, of how many."""
        rets = calls = rets0 = calls0 = 0
        for f in self.fns.values():
            lines = self.files[f.file]
            for n in f.nodes:
                lines[n.line] = _RAW_CF.sub('RECOMP_CF(_cf)', lines[n.line])
                if n.ret:
                    rets0 += 1
                    if not self.ret[f.name]:
                        lines[n.line] = _RET.sub('RECOMP_FLAGS_DROP(); ', lines[n.line], count=1)
                        rets += 1
                if n.call:
                    calls0 += 1
                    if n.call in self.inn and not self.inn[n.call]:
                        new = _DIRECT.sub(lambda m: 'RECOMP_CALL_F(%s, %s)' % (m.group(1), m.group(2) or 0), lines[n.line], count=1)
                        calls += 'RECOMP_CALL_F(' in new
                        lines[n.line] = new
        return rets, rets0, calls, calls0

    def write(self):
        for path, lines in self.files.items():
            with open(path, 'w', encoding='utf-8', errors='surrogateescape', newline='') as f:
                f.write('\n'.join(lines))


def pe_taken(path, vas):
    """(VAs in vas that occur in the image, its exports): any four bytes count."""
    with open(path, 'rb') as f:
        d = f.read()
    pe = struct.unpack_from('<I', d, 0x3C)[0]
    nsec, opt = struct.unpack_from('<H', d, pe + 6)[0], struct.unpack_from('<H', d, pe + 20)[0]
    base, entry = struct.unpack_from('<I', d, pe + 24 + 28)[0], struct.unpack_from('<I', d, pe + 24 + 16)[0]
    found = set()
    for o in range(4):
        n = (len(d) - o) // 4
        found |= vas & set(struct.unpack_from('<%dI' % n, d, o))
    secs = [struct.unpack_from('<IIII', d, pe + 24 + opt + 40 * i + 8) for i in range(nsec)]

    def at(rva):
        for vsize, va, rsize, raw in secs:
            if va <= rva < va + max(vsize, rsize):
                return raw + rva - va
        return rva
    exports = {base + entry}
    erva = struct.unpack_from('<I', d, pe + 24 + 96)[0]
    if erva:
        e = at(erva)
        nf, fn = struct.unpack_from('<I', d, e + 20)[0], struct.unpack_from('<I', d, e + 28)[0]
        exports |= {base + r for r in struct.unpack_from('<%dI' % nf, d, at(fn)) if r}
    return found, exports


def run(gens, pes, keep=(), trust=False):
    plan = Plan()
    for g in gens:
        for path in sorted(glob.glob(os.path.join(g, '**', '*.c'), recursive=True)):
            plan.read(path)
    vas = {int(v, 16): n for v, n in plan.by_va.items()}
    if pes:
        taken, exported = plan.consts & set(vas), set(keep)
        for p in pes:
            t, e = pe_taken(p, set(vas))
            taken |= t
            exported |= e
        exported &= set(vas)
        taken |= exported
    else:
        taken = exported = set(vas)
    plan.solve({vas[v] for v in taken}, {vas[v] for v in (keep if trust else exported) if v in vas}, trust)
    return plan, len(taken), len(exported)


def selftest():
    import tempfile
    head = ('    int _fpu_cmp = 0;\n    uint32_t _cf = 0;\n    uint32_t _flag_k = FK_NONE;\n'
            '    uint32_t _flag_a = 0, _flag_b = 0;\n    RECOMP_REGS_LOCALS\n')
    ret = '    RECOMP_FLAGS_OUT(); esp += 4; { RECOMP_REGS_OUT(); return; } /* ret */\n    RECOMP_REGS_OUT();\n}\n'
    cmp_ = '    _flag_a = (uint32_t)(eax); _flag_b = (uint32_t)(1);\n    _cf = (uint32_t)CMP_B(_flag_a, _flag_b);\n    _flag_k = FK_CMP;\n'

    def fn(va, body):
        return 'void sub_%08X(void) {\n%s    RECOMP_ENTER(0x%08Xu);\nL_%08X:\n%s%s' % (va, head, va, va, body, ret)
    src = '\n'.join([
        fn(0x401000, cmp_),                                            # answers in flags: 401010 tests them
        fn(0x401010, '    RECOMP_CALL(sub_00401000); /* call */\n    RECOMP_FLAGS_IN();\n'
                     '    if (recomp_cond(_flag_k, _flag_a, _flag_b, CC_E)) goto L_00401018;\n'
                     '    RECOMP_CALL(sub_00401020); /* call */\n    RECOMP_FLAGS_IN();\nL_00401018:\n' + cmp_),
        fn(0x401020, cmp_),                                            # its flags die in 401010's cmp
        fn(0x401030, cmp_ + '    RECOMP_CALL_K(sub_00401040, 0x3u); /* call */\n    RECOMP_FLAGS_IN();\n' + cmp_),
        fn(0x401040, '    if (recomp_cond(_flag_k, _flag_a, _flag_b, CC_E)) goto L_00401044;\n    eax = 0;\nL_00401044:\n'),
        # a tail jump: 401060's flags are 401050's, which 401070 tests
        'void sub_00401050(void) {\n' + head + '    RECOMP_ENTER(0x00401050u);\n'
        '    RECOMP_ITAIL(0x00401060u); { RECOMP_REGS_OUT(); return; }\n    RECOMP_REGS_OUT();\n}\n',
        fn(0x401060, cmp_),
        fn(0x401070, '    RECOMP_CALL(sub_00401050);\n    RECOMP_FLAGS_IN();\n    eax = (_cf != 0);\n'),
        fn(0x401080, '    if (eax) _cf = 0;\n    eax = _cf;\n'),       # a write that may not happen kills nothing
        # shifts: _cf and the pack that reads it are under one condition
        fn(0x4010A0, '    if (((LO8(ecx)) & 31)) _cf = (eax >> 1) & 1u;\n'
                     '    if (((LO8(ecx)) & 31)) { _flag_a = recomp_flags_pack(eax, _cf, 0, 0); _flag_b = 0; _flag_k = FK_EFLAGS; }\n'
                     '    if (3u) { _flag_a = recomp_flags_pack(eax, 0, 0, 0); _flag_b = 0; _flag_k = FK_EFLAGS; }\n    eax = _flag_a;\n'),
        fn(0x4010B0, '    RECOMP_CALL(sub_004010A0);\n'),
        # inside a plain block a write is sure; after an `if` in it, not
        fn(0x4010C0, '    { uint32_t _a = 1; if (eax) { _flag_a = 0; }\n    _flag_b = _a; }\n    eax = _flag_a;\n'),
        fn(0x4010D0, '    RECOMP_CALL(sub_004010C0);\n'),
        # a function that touches no flags: one caller reads across it, the other's callee stays free
        fn(0x4010E0, '    eax = ecx;\n'),
        fn(0x4010F0, cmp_ + '    RECOMP_CALL(sub_004010E0);\n    if (CMP_EQ(_flag_a, _flag_b)) goto L_004010F0;\n'),
        fn(0x401100, '    RECOMP_CALL(sub_00401020);\n    RECOMP_CALL(sub_004010E0);\n' + cmp_),
        fn(0x401110, '    RECOMP_CALL_K(sub_00401000, 0x5u); /* call */\n    RECOMP_FLAGS_IN();\n' + cmp_),
        fn(0x401090, '    RECOMP_CALL(sub_00401080);\n    RECOMP_FLAGS_IN();\n    RECOMP_CALL(project_hook);\n'),
    ])
    d = tempfile.mkdtemp(prefix='flags-plan-')
    path = os.path.join(d, 'recomp_0000.c')
    try:
        for again in range(2):
            if not again:
                with open(path, 'w', newline='') as f:
                    f.write(src)
            plan = Plan()
            plan.read(path)
            plan.solve(set(), set())
            got = plan.rewrite()
            plan.write()
        with open(path, newline='') as f:
            text = f.read()
        body = lambda va: text[text.index('void sub_%08X' % va):].split('\n}\n')[0]
        out = lambda va: 'RECOMP_FLAGS_OUT(); esp' in body(va)
        assert out(0x401000) and out(0x401060) and out(0x401080), text
        assert not any(out(v) for v in (0x401010, 0x401020, 0x401030, 0x401040, 0x401070, 0x401090)), text
        assert 'RECOMP_CALL_F(sub_00401020, 0)' in text and 'RECOMP_CALL_F(sub_00401000, 0)' in text
        assert 'RECOMP_CALL_F(sub_00401000, 0x5u)' in text, 'the mask a call already had is kept'
        assert 'RECOMP_CALL_K(sub_00401040, 0x3u)' in text, '401040 reads flags on entry'
        assert 'RECOMP_CALL(sub_00401080)' in text and 'RECOMP_CALL(project_hook)' in text
        assert 'RECOMP_CALL_F(sub_004010A0, 0)' in text and 'RECOMP_CALL(sub_004010C0)' in text
        assert 'eax = (RECOMP_CF(_cf) != 0);' in body(0x401070) and 'uint32_t _cf = 0;' in body(0x401070), text
        assert 'recomp_flags_pack(eax, _cf, 0, 0)' in body(0x4010A0), text
        assert out(0x4010E0) and 'RECOMP_CALL(sub_004010E0)' in body(0x4010F0) and not out(0x401020), text
        # with nothing known about addresses, everything stays exported
        plan = run([d], [])[0]
        assert all(v == ALL for v in plan.ret.values())
    finally:
        os.remove(path)
        os.rmdir(d)
    print('flags_plan selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[1])
    ap.add_argument('gen', nargs='*')
    ap.add_argument('--pe', action='append', default=[], help='a lifted module (at the base it was lifted at)')
    ap.add_argument('--keep', action='append', default=[], type=lambda v: int(v, 16), help='a function (hex VA) that always writes its flags')
    ap.add_argument('--trust-abi', action='store_true',
                    help='ASSUME no flags cross an indirect call, come back from an unknown tail target, or reach code outside '
                         'the program. Unproven: hand-written assembly breaks it silently. Run the result once built with '
                         '-DRECOMP_FLAGS_CHECK, and --keep what it reports (see the top of this file)')
    ap.add_argument('-n', '--dry-run', action='store_true', help='report, write nothing')
    ap.add_argument('--selftest', action='store_true')
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.gen:
        ap.error('no gen directory')
    plan, taken, exported = run(a.gen, a.pe, a.keep, a.trust_abi)
    out = [n for n in plan.fns if plan.ret[n]]
    inn = [n for n in plan.inn if plan.inn[n]]
    rets, rets0, calls, calls0 = plan.rewrite()
    print('[*] %d functions, %d with their address taken, %d exported' % (len(plan.fns), taken, exported))
    print('[*] flags after an indirect call: %s; read by an address-taken function: %s'
          % (','.join(sorted(plan.any_ret)) or 'none', ','.join(sorted(plan.any_in)) or 'none'))
    print('[*] %d functions still return flags (%d of %d rets rewritten); %d read their caller\'s '
          '(%d of %d direct calls rewritten)' % (len(out), rets, rets0, len(inn), calls, calls0))
    if len(out) <= 60:
        print('    return: ' + ' '.join(sorted(out)))
    if not a.dry_run:
        plan.write()
        if a.trust_abi:
            print('[!] --trust-abi is an assumption about this program. Before you ship it, build with '
                  '-DRECOMP_FLAGS_CHECK, run it, and look for "FLAGS: dropped flags read" (see --help)')


if __name__ == '__main__':
    sys.exit(main())
