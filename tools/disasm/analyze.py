"""
analyze.py - Function Boundary Detection & Control Flow Analysis

Detects MSC 5.x function boundaries using prologue/epilogue patterns,
resolves INT 3Fh overlay calls, builds a function map with call graph,
and identifies key game subsystems.

Microsoft C 5.x function conventions:
  Prologue:  PUSH BP / MOV BP, SP [/ SUB SP, N]
  Epilogue:  MOV SP, BP / POP BP / RET or RETF
  Callee:    Near CALL (E8) for same-segment, FAR CALL (9A) for cross-segment
  Args:      Pushed right-to-left, caller cleans stack (cdecl)
  Overlay:   INT 3Fh <ovl_num:u8> <offset:u16>

Part of the Civ Recomp project (sp00nznet/civ)
"""

import struct
import sys
from dataclasses import dataclass, field
from typing import Optional
from decode16 import Decoder, Instruction, OpType


def load_com(data, load_seg):
    """Return (image, SS, SP, CS, IP) for a flat COM with a full 64 KiB segment.

    Reserve the first 256 bytes for the host to populate the PSP. As with
    load_mz, the image ends at the last loaded byte, before any free memory.
    """
    if not 0 < len(data) <= 0xFF00:
        raise ValueError('COM image must fit after the PSP in one segment')
    return bytes(0x100) + data, load_seg, 0xFFFE, load_seg, 0x100


def load_mz(data, load_seg):
    """Load the resident MZ image and return (bytes, SS, SP, CS, IP).

    Apply relocations once, before decoding. Do not also pass reloc_words
    to the lifter. Appended overlays stay in the original file.
    """
    mz = Analyzer(data)
    ss, sp, _, ip, cs = struct.unpack_from('<5H', data, 14)
    image = _relocate(mz, load_seg, mz.relocation_sites())
    return image, (ss + load_seg) & 0xFFFF, sp, (cs + load_seg) & 0xFFFF, ip


def load_dos(data, load_seg, *, entry, com=False):
    """Return (image, SS, SP) after checking the relocated (CS, IP).

    Select COM explicitly. An MZ header can also occur in a .COM file,
    and a flat image can start with the bytes 'MZ'.
    """
    image, ss, sp, cs, ip = (load_com if com else load_mz)(data, load_seg)
    if (cs, ip) != entry:
        raise ValueError(f'expected entry {entry[0]:04x}:{entry[1]:04x}, got {cs:04x}:{ip:04x}')
    return image, ss, sp


def _relocate(mz, load_seg, sites):
    image = bytearray(mz.data[mz.hdr_size:mz.img_size])
    if not image:
        raise ValueError('empty MZ load module')
    for at in sites:
        word, = struct.unpack_from('<H', image, at)
        struct.pack_into('<H', image, at, (word + load_seg) & 0xFFFF)
    return bytes(image)


def load_mz_overlays(data, load_seg, *, origin_seg=0):
    """Yield (relocated image, relocation sites) for page-aligned MZ overlays.

    Skip the resident module. Each following module starts at the next
    512-byte page, with no other trailers or gaps. Use the same relocation
    factor for each module and leave overlay placement to the caller.
    origin_seg is the link-time paragraph of the overlay window when
    relocation sites are relative to the entire program.
    """
    for _, part, sites in _mz_overlays(data, load_seg, origin_seg):
        yield part, sites


def _mz_overlays(data, load_seg, origin_seg):
    """Keep the MZ e_ovno word with its image for numbered LINK dispatch."""
    view = memoryview(data)
    at = (Analyzer(view).img_size + 511) & ~511
    while at < len(view):
        mz = Analyzer(view[at:])
        sites = tuple(mz.relocation_sites(origin_seg=origin_seg))
        yield mz.overlay_number, _relocate(mz, load_seg, sites), sites
        at += (mz.img_size + 511) & ~511


def link_overlay_stubs(image, start, count, *, bias_table, number_table):
    """Yield (stub offset, overlay number, IP) for six-byte LINK INT 3Fh stubs.

    All offsets are relative to the resident load image. The word after the
    interrupt indexes two word tables. The second word is an entry offset
    relative to the bias for that index. The caller assigns dispatch segments.
    """
    end = start + count * 6
    if not 0 <= start <= end <= len(image):
        raise ValueError('invalid LINK overlay stub range')
    for at in range(start, end, 6):
        if image[at:at + 2] != b'\xcd\x3f':
            raise ValueError(f'expected INT 3Fh at {at:#x}')
        index, off = struct.unpack_from('<HH', image, at + 2)
        if (min(bias_table, number_table) < 0 or
                max(bias_table, number_table) + 2 * index + 2 > len(image)):
            raise ValueError(f'LINK overlay index {index} outside image at {at:#x}')
        bias, = struct.unpack_from('<H', image, bias_table + 2 * index)
        number, = struct.unpack_from('<H', image, number_table + 2 * index)
        yield at, number, (off + bias) & 0xFFFF


def place_mz_overlays(raw, base, image, overlay_seg, *, origin_seg=0, on_overlay=None):
    """Return a separate analysis image and (segment, size) for each overlay.

    Keep the relocated resident image intact. Place page-aligned MZ parts
    on paragraph boundaries, independently of their link-time origin.
    Call on_overlay(part, sites) on each relocated part in file order.
    """
    body, segments = _place_mz_overlays(raw, base, image, overlay_seg, origin_seg, on_overlay)
    return body, [(seg, size) for _, seg, size in segments]


def _place_mz_overlays(raw, base, image, overlay_seg, origin_seg, on_overlay):
    offset = (overlay_seg - base) * 16
    if not 0 <= base <= overlay_seg <= 0xffff or offset < len(image):
        raise ValueError('invalid LINK overlay placement')
    body = bytearray(image)
    body.extend(bytes(offset - len(body)))
    segments = []
    for number, part, sites in _mz_overlays(raw, base, origin_seg):
        seg = base + len(body) // 16
        if seg > 0xffff:
            raise ValueError('LINK overlay segment overflow')
        if on_overlay is not None:
            on_overlay(part, sites)
        segments.append((number, seg, len(part)))
        body.extend(part)
        body.extend(bytes(-len(body) % 16))
    return body, segments


def link_mz_overlays(raw, base, image, overlay_seg, start, count, *,
                     bias_table, number_table, on_overlay=None, origin_seg=0, header_numbers=False):
    """Build a separate analysis image and stub roots for Microsoft LINK.

    Keep the relocated resident image intact. Place overlays consecutively
    from overlay_seg on paragraph boundaries, preserving their original
    relocation factor. Call on_overlay(part, sites) for each relocated part
    before replacing the INT 3Fh stubs with far jumps in the analysis copy.
    Stub CS is the paragraph containing the first stub. By default the
    overlay table uses one-based file order. Set header_numbers=True when
    the table refers to the actual MZ overlay numbers, which can have gaps.
    """
    body, parts = _place_mz_overlays(raw, base, image, overlay_seg, origin_seg, on_overlay)
    segments = {}
    for ordinal, (number, seg, size) in enumerate(parts, 1):
        key = number if header_numbers else ordinal
        if not key:
            raise ValueError('invalid LINK overlay number 0 in MZ header')
        if key in segments:
            raise ValueError(f'duplicate LINK overlay number {key}')
        segments[key] = seg, size
    roots = []
    stubs = link_overlay_stubs(image, start, count, bias_table=bias_table, number_table=number_table)
    for at, number, ip in stubs:
        if number not in segments:
            raise ValueError(f'invalid LINK overlay number {number} at {at:#x}')
        seg, size = segments[number]
        if ip >= size:
            raise ValueError(f'invalid LINK overlay target {number}:{ip:04x} at {at:#x}')
        struct.pack_into('<BHH', body, at, 0xea, ip, seg)
        roots.append((base + start // 16, at - (start & ~15)))
    return body, roots


def _checked_sites(image, sites):
    for at in sites:
        if not 0 <= at <= len(image) - 2:
            raise ValueError(f'relocation outside image at {at:#x}')
        yield at


def relocated_far_pointers(image, sites, start, end):
    """Yield (pointer offset, (CS, IP)) in relocation order within image[start:end].

    sites gives image-relative offsets of relocated segment words, including
    those recovered by an unpacker. Only read complete 16:16 pointers.
    """
    if not 0 <= start <= end <= len(image):
        raise ValueError('invalid far pointer range')
    for at in _checked_sites(image, sites):
        if start <= at - 2 and at + 2 <= end:
            off, seg = struct.unpack_from('<HH', image, at - 2)
            yield at - 2, (seg, off)


def relocated_far_tables(image, sites, start, end, *, min_count):
    """Yield (table offset, targets) for maximal runs of relocated 16:16 pointers."""
    if min_count < 1:
        raise ValueError('expected a positive minimum table length')
    pointers = dict(relocated_far_pointers(image, sites, start, end))
    for first in sorted(pointers):
        if first - 4 in pointers:
            continue
        targets = []
        at = first
        while at in pointers:
            targets.append(pointers[at])
            at += 4
        if len(targets) >= min_count:
            yield first, tuple(targets)


def relocated_far_immediates(image, sites, *, cx_dx=False):
    """Yield (relocation offset, form, (CS, IP)) for 16-bit pointer candidates.

    Match two PUSH immediates, MOV AX,off / MOV DX,seg, or adjacent MOV
    stores through the same disp8 addressing mode. The caller distinguishes
    callbacks from data pointers using the form and the program's layout.
    Set cx_dx for compilers that also pass offsets in CX before MOV DX,seg.
    """
    for at in _checked_sites(image, sites):
        seg, = struct.unpack_from('<H', image, at)
        if at >= 1 and at + 5 <= len(image) and image[at - 1] == image[at + 2] == 0x68:
            off, = struct.unpack_from('<H', image, at + 3)
            yield at, 'push', (seg, off)
        if at >= 4 and image[at - 1] == 0xBA:
            mov = image[at - 4]
            if mov == 0xB8 or (cx_dx and mov == 0xB9):
                off, = struct.unpack_from('<H', image, at - 3)
                yield at, 'ax_dx' if mov == 0xB8 else 'cx_dx', (seg, off)
        # C7 /0 [base+disp8],imm16. Both stores may carry a segment override.
        if at < 8 or image[at - 3] != 0xC7 or image[at - 2] & 0xF8 != 0x40:
            continue
        first = at - 8
        overrides = (0x26, 0x2E, 0x36, 0x3E)
        if image[first] == 0xC7:
            if first and image[first - 1] in overrides:
                continue
        else:
            if at < 10 or image[at - 10] != image[at - 4] or image[at - 4] not in overrides:
                continue
            first -= 1
        disp, off = struct.unpack_from('<bH', image, first + 2)
        high_disp, = struct.unpack_from('<b', image, at - 1)
        if image[first:first + 2] == image[at - 3:at - 1] and high_disp == disp + 2:
            yield at, 'store', (seg, off)


def relocated_far_calls(image, sites, start, end):
    """Yield (opcode offset, (CS, IP)) for 9A ptr16:16 in a known code region."""
    for ptr, target in relocated_far_pointers(image, sites, start, end):
        if ptr > start and image[ptr - 1] == 0x9A:
            yield ptr - 1, target


def mz_far_pointers(exe, image, start, end):
    """Yield (segment, offset) pairs wholly inside image[start:end].

    Use the original EXE for relocation sites and the loaded image for
    values. Callers select a known pointer region, since a relocated word
    alone does not distinguish code pointers from ordinary segment values.
    """
    mz = Analyzer(exe)
    if len(image) != mz.img_size - mz.hdr_size:
        raise ValueError('invalid MZ far pointer range or image size')
    for _, target in relocated_far_pointers(image, mz.relocation_sites(), start, end):
        yield target


def mz_pushed_far_pointers(exe, image, callees):
    """Find PUSH segment / PUSH offset / CALL FAR to known pointer consumers.

    Only the first PUSH must have a relocated operand. Match the complete
    loaded CS:IP of the callee, since unrelated calls also pass data pointers.
    """
    mz = Analyzer(exe)
    if len(image) != mz.img_size - mz.hdr_size:
        raise ValueError('invalid MZ image size')
    targets = frozenset(callees)
    for at, form, target in relocated_far_immediates(image, mz.relocation_sites()):
        if form != 'push' or at + 10 > len(image) or image[at + 5] != 0x9A:
            continue
        ip, cs = struct.unpack_from('<HH', image, at + 6)
        if (cs, ip) in targets:
            yield target


@dataclass
class Function:
    """A detected function in the binary."""
    name: str = ''
    start: int = 0        # Start offset (file-relative)
    end: int = 0          # End offset (exclusive)
    size: int = 0         # Byte count
    local_size: int = 0   # Local stack frame size
    is_far: bool = False  # Uses RETF (far return)
    is_overlay: bool = False
    overlay_num: int = 0  # Which overlay module (0 = resident)

    # Call information
    calls: list = field(default_factory=list)       # Direct call targets
    called_by: list = field(default_factory=list)    # Callers
    ovl_calls: list = field(default_factory=list)    # Overlay calls (ovl_num, offset)

    # Instruction count
    inst_count: int = 0

    # Identified purpose
    category: str = ''  # e.g., 'init', 'gfx', 'input', 'game', 'runtime'


@dataclass
class OverlayInfo:
    """Information about an overlay module."""
    index: int = 0         # 1-based overlay number
    file_offset: int = 0   # Start of overlay MZ header in file
    code_offset: int = 0   # Start of code (after overlay MZ header)
    code_size: int = 0     # Size of code section
    functions: list = field(default_factory=list)


class Analyzer:
    """Analyze CIV.EXE to detect functions and build call graph."""

    def __init__(self, data: bytes):
        # Parse the fixed DOS MZ header before using any of its fields. This
        # tool is also used on binaries recovered from archives, where a short
        # or unrelated file should be a readable input error rather than a
        # struct.error (or a misleading partial analysis).
        if len(data) < 0x1C:
            raise ValueError('truncated MZ header (need at least 28 bytes)')
        h = struct.unpack_from('<14H', data, 0)
        if h[0] != 0x5A4D:
            raise ValueError('not an MZ executable')

        last_page, pages, header_paras = h[1], h[2], h[4]
        if pages == 0:
            raise ValueError('invalid MZ image size (page count is zero)')
        if last_page > 512:     # 512 = a full last page; DOS loads it (bolo: BOLO3_unpacked.exe)
            raise ValueError('invalid MZ image size (last-page byte count exceeds 512)')
        if header_paras < 2:
            raise ValueError('invalid MZ header size (under 2 paragraphs, 32 bytes)')

        hdr_size = header_paras * 16
        img_size = (pages - 1) * 512 + last_page if last_page else pages * 512
        if hdr_size > img_size:
            raise ValueError('invalid MZ image size (header extends past image)')
        if img_size > len(data):
            raise ValueError('truncated MZ image (declared image exceeds file size)')

        self.data = data
        self.functions = []
        self.overlays = []
        self.call_graph = {}
        self.strings = {}

        self.overlay_number = h[13]
        self.hdr_size = hdr_size
        self.img_size = img_size

    def relocation_sites(self, *, origin_seg=0):
        """Yield image-relative segment-word offsets in MZ relocation order."""
        if not 0 <= origin_seg <= 0xffff:
            raise ValueError('invalid MZ relocation origin')
        count, = struct.unpack_from('<H', self.data, 6)
        table, = struct.unpack_from('<H', self.data, 24)
        end = table + count * 4
        if count and (table < 0x1C or end > self.hdr_size):
            raise ValueError('MZ relocation table outside header')
        for off, seg in struct.iter_unpack('<HH', self.data[table:end]):
            at = (seg - origin_seg) * 16 + off
            if not 0 <= at <= self.img_size - self.hdr_size - 2:
                raise ValueError(f'MZ relocation outside image at {seg:04X}:{off:04X}')
            yield at

    def find_overlays(self):
        """Locate all overlay modules in the file."""
        scan = (self.img_size + 0x1FF) & ~0x1FF
        index = 0

        while scan + 28 < len(self.data):
            if self.data[scan] == 0x4D and self.data[scan+1] == 0x5A:
                op = struct.unpack_from('<H', self.data, scan + 4)[0]
                olp = struct.unpack_from('<H', self.data, scan + 2)[0]
                ohp = struct.unpack_from('<H', self.data, scan + 8)[0]
                if 0 < op < 500 and 0 < ohp < 100:
                    index += 1
                    hdr_sz = ohp * 16
                    o_img = (op - 1) * 512 + olp if olp else op * 512
                    code_sz = o_img - hdr_sz
                    self.overlays.append(OverlayInfo(
                        index=index,
                        file_offset=scan,
                        code_offset=scan + hdr_sz,
                        code_size=code_sz,
                    ))
            scan += 0x200

    def _detect_functions_in_range(self, start, end, overlay_num=0):
        """Detect function boundaries in a code range using prologue patterns."""
        code = self.data[start:end]
        decoder = Decoder(code, base_offset=start)
        instructions = decoder.decode_all()

        functions = []
        current_func = None
        i = 0

        while i < len(instructions):
            inst = instructions[i]

            # MSC 5.x prologue: PUSH BP (55) / MOV BP, SP (8B EC or 89 E5)
            is_prologue = False
            if (inst.mnemonic == 'push' and inst.op1 and
                inst.op1.type == OpType.REG16 and inst.op1.reg == 5):  # BP
                # Check next instruction is MOV BP, SP
                if i + 1 < len(instructions):
                    next_inst = instructions[i + 1]
                    if (next_inst.mnemonic == 'mov' and
                        next_inst.op1 and next_inst.op1.type == OpType.REG16 and
                        next_inst.op1.reg == 5 and  # BP
                        next_inst.op2 and next_inst.op2.type == OpType.REG16 and
                        next_inst.op2.reg == 4):    # SP
                        is_prologue = True

            if is_prologue:
                # Close previous function
                if current_func:
                    current_func.end = inst.offset
                    current_func.size = current_func.end - current_func.start
                    functions.append(current_func)

                # Start new function
                current_func = Function()
                current_func.start = inst.offset
                current_func.overlay_num = overlay_num
                current_func.is_overlay = overlay_num > 0

                # Check for SUB SP, N (local frame allocation)
                if i + 2 < len(instructions):
                    sub_inst = instructions[i + 2]
                    if (sub_inst.mnemonic == 'sub' and
                        sub_inst.op1 and sub_inst.op1.type == OpType.REG16 and
                        sub_inst.op1.reg == 4 and  # SP
                        sub_inst.op2 and sub_inst.op2.type in (OpType.IMM8, OpType.IMM16)):
                        current_func.local_size = sub_inst.op2.disp

            # Track calls within current function
            if current_func:
                current_func.inst_count += 1

                if inst.mnemonic == 'call':
                    if inst.op1 and inst.op1.type == OpType.REL16:
                        # Near call - target is relative to code range
                        target = start + inst.op1.disp
                        current_func.calls.append(target)
                    elif inst.op1 and inst.op1.type == OpType.FAR:
                        current_func.calls.append(
                            (inst.op1.far_seg, inst.op1.disp))

                # Overlay calls
                if inst.mnemonic == 'int' and inst.overlay_num >= 0:
                    current_func.ovl_calls.append(
                        (inst.overlay_num, inst.overlay_off))

                # Detect far returns
                if inst.mnemonic in ('retf',):
                    current_func.is_far = True

            i += 1

        # Close last function
        if current_func:
            current_func.end = end
            current_func.size = current_func.end - current_func.start
            functions.append(current_func)

        return functions

    def detect_all_functions(self):
        """Detect functions in resident code and all overlays."""
        # Resident code
        print(f"Analyzing resident code (0x{self.hdr_size:X} - 0x{self.img_size:X})...")
        resident_funcs = self._detect_functions_in_range(
            self.hdr_size, self.img_size, overlay_num=0)

        for i, f in enumerate(resident_funcs):
            f.name = f'res_{f.start:06X}'
        self.functions.extend(resident_funcs)
        print(f"  Found {len(resident_funcs)} functions in resident code")

        # Overlay modules
        for ovl in self.overlays:
            ovl_funcs = self._detect_functions_in_range(
                ovl.code_offset, ovl.code_offset + ovl.code_size,
                overlay_num=ovl.index)

            for i, f in enumerate(ovl_funcs):
                f.name = f'ovl{ovl.index:02d}_{f.start:06X}'
            ovl.functions = ovl_funcs
            self.functions.extend(ovl_funcs)
            print(f"  Overlay {ovl.index:2d}: {len(ovl_funcs)} functions "
                  f"({ovl.code_size} bytes)")

        # Build call graph (map callee → list of callers)
        for func in self.functions:
            for target in func.calls:
                if isinstance(target, int):
                    # Find function containing target
                    for f2 in self.functions:
                        if f2.start <= target < f2.end:
                            if func.name not in f2.called_by:
                                f2.called_by.append(func.name)
                            break

    def extract_strings(self):
        """Extract strings from the data section."""
        # Data section is roughly between the last code and overlay area
        # Scan the entire resident image for strings
        current = b''
        str_start = 0

        for i in range(self.hdr_size, self.img_size):
            b = self.data[i]
            if 32 <= b < 127:
                if not current:
                    str_start = i
                current += bytes([b])
            else:
                if len(current) >= 4:
                    self.strings[str_start] = current.decode('ascii', errors='replace')
                current = b''

    def categorize_functions(self):
        """Attempt to categorize functions by the strings they reference."""
        # Build a map of which address ranges contain interesting strings
        categories = {
            'gfx': ['.pic', '.pal', 'graphic', 'sprite', 'icon', 'VGA', 'EGA'],
            'sound': ['.cvl', 'sound', 'AdLib', 'Blaster', 'Tandy'],
            'input': ['Mouse', 'Keyboard', 'mouse', 'keyboard'],
            'game': ['city', 'unit', 'build', 'combat', 'wonder', 'advance',
                     'Civilization', 'civilization', 'GAME OVER'],
            'map': ['Map', 'map', 'terrain', 'continent', 'ocean'],
            'diplo': ['king', 'President', 'Warlord', 'Emperor', 'treaty',
                      'peace', 'war'],
            'save': ['Save', 'Load', 'CIVIL0', 'civil0', 'fame'],
            'ui': ['menu', 'Menu', 'Status', 'screen', 'display'],
            'init': ['Start', 'New Game', 'logo', 'credits', 'intro'],
        }

        for func in self.functions:
            # Check strings in the function's address range
            for addr, string in self.strings.items():
                if func.start <= addr < func.end:
                    for cat, keywords in categories.items():
                        if any(kw in string for kw in keywords):
                            func.category = cat
                            break

    def print_report(self, verbose=False):
        """Print analysis report."""
        print()
        print("=" * 70)
        print("  Sid Meier's Civilization (1991) - Function Analysis")
        print("=" * 70)

        print(f"\n  Total functions detected:  {len(self.functions)}")
        print(f"  Resident functions:        {sum(1 for f in self.functions if not f.is_overlay)}")
        print(f"  Overlay functions:         {sum(1 for f in self.functions if f.is_overlay)}")
        print(f"  Total instructions:        {sum(f.inst_count for f in self.functions)}")
        print(f"  Strings extracted:         {len(self.strings)}")

        # Overlay summary
        print(f"\n  === Overlay Module Functions ===")
        for ovl in self.overlays:
            print(f"  OVL {ovl.index:2d}: {len(ovl.functions):3d} functions, "
                  f"{ovl.code_size:6d} bytes")

        # Category summary
        cats = {}
        for f in self.functions:
            cat = f.category or 'unknown'
            if cat not in cats:
                cats[cat] = 0
            cats[cat] += 1
        if cats:
            print(f"\n  === Function Categories ===")
            for cat, count in sorted(cats.items(), key=lambda x: -x[1]):
                print(f"    {cat:12s}: {count:4d} functions")

        # Largest functions
        by_size = sorted(self.functions, key=lambda f: -f.size)
        print(f"\n  === Largest Functions (top 20) ===")
        print(f"  {'Name':<22s} {'Start':>8s} {'Size':>8s} {'Insts':>6s} "
              f"{'Stack':>6s} {'Far':>4s} {'Cat':>8s}")
        print(f"  {'-'*22} {'-'*8} {'-'*8} {'-'*6} {'-'*6} {'-'*4} {'-'*8}")
        for f in by_size[:20]:
            print(f"  {f.name:<22s} {f.start:08X} {f.size:7d}B {f.inst_count:5d} "
                  f"{f.local_size:5d}B {'Y' if f.is_far else 'N':>4s} "
                  f"{f.category or '-':>8s}")

        # Most-called functions
        by_callers = sorted(self.functions, key=lambda f: -len(f.called_by))
        print(f"\n  === Most-Called Functions (top 20) ===")
        print(f"  {'Name':<22s} {'Callers':>8s} {'Size':>8s} {'Cat':>8s}")
        print(f"  {'-'*22} {'-'*8} {'-'*8} {'-'*8}")
        for f in by_callers[:20]:
            if not f.called_by:
                break
            print(f"  {f.name:<22s} {len(f.called_by):7d}  {f.size:7d}B "
                  f"{f.category or '-':>8s}")

        # Overlay call hotspots
        all_ovl_calls = []
        for f in self.functions:
            for oc in f.ovl_calls:
                all_ovl_calls.append((oc, f.name))
        if all_ovl_calls:
            print(f"\n  === Overlay Call Summary ===")
            print(f"  Total overlay call sites: {len(all_ovl_calls)}")
            # Count per overlay
            ovl_counts = {}
            for (onum, ooff), fname in all_ovl_calls:
                ovl_counts[onum] = ovl_counts.get(onum, 0) + 1
            for onum in sorted(ovl_counts.keys()):
                print(f"    OVL {onum:02X}: {ovl_counts[onum]:3d} calls")

        if verbose:
            print(f"\n  === All Functions ===")
            for f in sorted(self.functions, key=lambda f: f.start):
                ovl_tag = f' (OVL {f.overlay_num})' if f.is_overlay else ''
                print(f"  {f.name:<22s} {f.start:08X}-{f.end:08X} "
                      f"{f.size:6d}B {f.inst_count:5d} insts{ovl_tag}")

    def export_symbols(self, path):
        """Export function map to a TOML-like symbols file."""
        with open(path, 'w') as out:
            out.write("# Civilization function symbols\n")
            out.write("# Auto-generated by analyze.py\n\n")

            out.write("[resident]\n")
            for f in sorted(self.functions, key=lambda f: f.start):
                if not f.is_overlay:
                    out.write(f'{f.name} = {{ '
                              f'start = 0x{f.start:06X}, '
                              f'end = 0x{f.end:06X}, '
                              f'size = {f.size}, '
                              f'far = {"true" if f.is_far else "false"}'
                              f' }}\n')

            for ovl in self.overlays:
                out.write(f'\n[overlay_{ovl.index:02d}]\n')
                for f in sorted(ovl.functions, key=lambda f: f.start):
                    out.write(f'{f.name} = {{ '
                              f'start = 0x{f.start:06X}, '
                              f'end = 0x{f.end:06X}, '
                              f'size = {f.size}, '
                              f'far = {"true" if f.is_far else "false"}'
                              f' }}\n')


def main():
    if len(sys.argv) < 2:
        print("Usage: analyze.py <civ.exe> [-v] [-symbols <output.toml>]")
        print("\nDetects function boundaries and builds call graph.")
        sys.exit(1)

    with open(sys.argv[1], 'rb') as f:
        data = f.read()

    verbose = '-v' in sys.argv
    sym_path = None
    if '-symbols' in sys.argv:
        idx = sys.argv.index('-symbols')
        sym_path = sys.argv[idx + 1]

    try:
        analyzer = Analyzer(data)
    except ValueError as e:
        print(f'Error: {e}', file=sys.stderr)
        return 2
    analyzer.find_overlays()
    analyzer.detect_all_functions()
    analyzer.extract_strings()
    analyzer.categorize_functions()
    analyzer.print_report(verbose=verbose)

    if sym_path:
        analyzer.export_symbols(sym_path)
        print(f"\nSymbols exported to: {sym_path}")

    return 0


if __name__ == '__main__':
    sys.exit(main())
