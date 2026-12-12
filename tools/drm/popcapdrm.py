"""Take the game out of a PopCap DRM wrapper, statically: nothing is run.

PopCap's 2006-2008 games (Peggle, Peggle Extreme, Peggle Nights and their
siblings) ship as a small launcher, `DRMProtectRun2` by its PDB path, with the
real game appended to it. The launcher is the PE everyone sees: it checks the
licence (on the Steam builds through the old `Steam.dll` API), shows the
trial and purchase screens from `drm/`, and then runs the game, which talks
back to it through registered window messages (`PopCapDrm_IPC` and friends).

The game is not encrypted. The launcher's image ends, and an overlay starts
with the ASCII marker `!popcapdrmprotect!`. 0x1A2 bytes after the marker comes
the game's own PE32, complete, with its own Authenticode signature at the end.
The launcher's signature follows it. So the game is the bytes from that `MZ`
to the end of the inner image's last section or certificate, whichever is
later. Nothing is patched; the file is the one PopCap built.

    python tools/drm/popcapdrm.py Peggle.exe work/Peggle_game.exe
    python tools/drm/popcapdrm.py --selftest

The game still sends its messages to a launcher that is no longer there. What
it does without one is the game's business, not the file format's: a host that
runs it answers them, or not (see the title's notes).
"""
import argparse
import struct
import sys

MARKER = b'!popcapdrmprotect!'
INNER_OFFSET = 0x1A2          # from the marker to the inner MZ, in every wrapper seen
DIR_SECURITY = 4


class WrapError(Exception):
    pass


def pe_layout(data, at=0):
    """(end of the image's raw data, the certificate's (offset, size)) for a PE at `at`."""
    if data[at:at + 2] != b'MZ':
        raise WrapError('no MZ at 0x%X' % at)
    nt = at + struct.unpack_from('<I', data, at + 0x3C)[0]
    if data[nt:nt + 4] != b'PE\0\0':
        raise WrapError('no PE header at 0x%X' % nt)
    nsec, = struct.unpack_from('<H', data, nt + 6)
    optsize, = struct.unpack_from('<H', data, nt + 20)
    opt = nt + 24
    if struct.unpack_from('<H', data, opt)[0] != 0x10B:
        raise WrapError('not a PE32 image')
    ndirs, = struct.unpack_from('<I', data, opt + 92)
    cert = (0, 0)
    if ndirs > DIR_SECURITY:
        cert = struct.unpack_from('<II', data, opt + 96 + 8 * DIR_SECURITY)
    end = 0
    for i in range(nsec):
        s = opt + optsize + 40 * i
        raw_size, raw_ptr = struct.unpack_from('<II', data, s + 16)
        end = max(end, raw_ptr + raw_size)
    return end, cert


def unwrap(data):
    """The inner game's bytes, and a line saying where they came from."""
    outer_end, _ = pe_layout(data)
    k = data.find(MARKER, outer_end)
    if k < 0:
        raise WrapError('no %s marker after the image (ends at 0x%X): not a PopCap DRM wrapper'
                        % (MARKER.decode(), outer_end))
    at = k + INNER_OFFSET
    if data[k + len(MARKER):at].strip(b'\0'):
        raise WrapError('the bytes between the marker and the game are not zero: an unknown layout')
    inner_end, (cert_off, cert_size) = pe_layout(data, at)
    size = max(inner_end, cert_off + cert_size if cert_off else 0)   # the security dir holds a file offset
    if at + size > len(data):
        raise WrapError('the inner image runs past the end of the file (0x%X > 0x%X)'
                        % (at + size, len(data)))
    return data[at:at + size], 'game at 0x%X, 0x%X bytes%s' % (
        at, size, ', signed' if cert_off else '')


def selftest():
    def pe(sections, cert=None, pad=0x200):
        """A minimal PE32: headers, then `sections` raw blocks."""
        hdr = bytearray(pad)
        hdr[0:2] = b'MZ'
        struct.pack_into('<I', hdr, 0x3C, 0x80)
        hdr[0x80:0x84] = b'PE\0\0'
        struct.pack_into('<HH', hdr, 0x84, 0x14C, len(sections))
        struct.pack_into('<H', hdr, 0x94, 0xE0)
        opt = 0x98
        struct.pack_into('<H', hdr, opt, 0x10B)
        struct.pack_into('<I', hdr, opt + 92, 16)
        body, ptr = b'', pad
        for i, blob in enumerate(sections):
            struct.pack_into('<II', hdr, opt + 0xE0 + 40 * i + 16, len(blob), ptr)
            body += blob
            ptr += len(blob)
        if cert:
            struct.pack_into('<II', hdr, opt + 96 + 8 * DIR_SECURITY, ptr, len(cert))
            body += cert
        return bytes(hdr) + body

    inner = pe([b'\xCC' * 0x400, b'\x11' * 0x200], cert=b'SIG!' * 8)
    outer_img = pe([b'\x90' * 0x300])
    blob = outer_img + MARKER + bytes(INNER_OFFSET - len(MARKER)) + inner + b'OUTERSIG' * 4
    got, what = unwrap(blob)
    assert got == inner, what
    assert 'signed' in what
    # Unsigned inner: the sections' end.
    inner2 = pe([b'\xCC' * 0x400])
    got, _ = unwrap(outer_img + MARKER + bytes(INNER_OFFSET - len(MARKER)) + inner2 + b'tail')
    assert got == inner2
    for bad in (outer_img,                                                    # no overlay
                outer_img + MARKER + b'x' + bytes(INNER_OFFSET - len(MARKER) - 1) + inner,  # junk gap
                outer_img + MARKER + bytes(INNER_OFFSET - len(MARKER)) + inner[:0x300]):   # truncated
        try:
            unwrap(bad)
        except WrapError:
            continue
        raise AssertionError('accepted a bad wrapper')
    print('popcapdrm selftest: ok')
    return 0


def main():
    if '--selftest' in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('wrapped', help='the launcher as installed (Peggle.exe)')
    ap.add_argument('out', help='where to write the game')
    a = ap.parse_args()
    data = open(a.wrapped, 'rb').read()
    try:
        game, what = unwrap(data)
    except WrapError as e:
        sys.exit('%s: %s' % (a.wrapped, e))
    with open(a.out, 'wb') as f:
        f.write(game)
    print('%s: %s -> %s' % (a.wrapped, what, a.out))
    return 0


if __name__ == '__main__':
    sys.exit(main())
