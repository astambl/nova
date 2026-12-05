"""Model-agnostic parser for the Panasonic Lumix "UPD" firmware-update container.

This is a generalisation of the installer's GX80-specific parser (installer/gx80inst/rebuild.py:records): it keeps the
same, verified understanding of the container layout, but it does NOT assume the GX80 model code (MC262) or the GX80
content key, so it can inspect a DC-GX9 (GX7 Mark III) update file we have never decrypted before.

Everything here is format-level and needs no key:

    offset  size  field
    0x000   4     magic b"UPD\\0"
    0x004   4     header length  (== 512)
    0x008   4     format revision (== 512)
    0x00C   16    model code, NUL-padded ASCII (e.g. b"MC262" for GX80)
    0x01C   2     header version word (little-endian; e.g. 0x0120 for GX80 v1.2)
    0x03C   4     body length (== len(file) - 512)
    0x040   4     outer CRC32 of file[512:]
    0x200   12    inner vendor marker b"panasonic\\0\\0\\0"
    0x220   64    ECDSA P-256 signature (r||s, 32+32, little-endian)
    0x2A0   0x40  repeated copy of the 0x00..0x40 header
    0x2E8   4     component count  (0 < n <= 64)
    0x2EC   n*0x5C  directory; each record is 0x5C bytes:
                     +0x00  12s  component name (NUL-padded ASCII)
                     +0x0C   4   relative offset (file_offset = this + 512)
                     +0x10   4   size in bytes (multiple of 16)
                     +0x14   4   dest / load field
                     +0x18   4   flags: 3 = 5-round AES-128-CBC, 2 = stored plaintext
                     +0x1C  32   SHA-256 of the component PLAINTEXT  <-- the key-validation oracle
                     +0x3C  16   AES-CBC IV for this component
                     +0x4C  16   reserved

The signed extent (what the ECDSA signature at 0x220 covers) is file[0x2A0 : 0x2A0 + 0x4C + n*0x5C] -- the repeated
header plus the directory. See installer/project/gx80_sign.py:extent.

No camera I/O, no networking, standard library only.
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from typing import List

HEADER_LEN = 512
REC_SIZE = 0x5C
DIR_OFFSET = 0x2EC
COUNT_OFFSET = 0x2E8
MAX_COMPONENTS = 64

FLAG_AES5 = 3        # component body is 5-round AES-128-CBC ciphertext
FLAG_PLAIN = 2       # component body is stored plaintext

# Known per-model content keys (each model has its OWN key; these are documented, public research values).
# The GX9 key is deliberately absent: it must be recovered from the camera's RAM (see findkey / Step 1).
KNOWN_KEYS = {
    "MC262": "83fb5ef0c369cfa8961284c73fc82090",   # GX80 / GX85 / GX7MK2 (installer/gx80inst/rebuild.py:KEY)
    "MC471": "e30b70e1bdc61dacc7057545d85d0b1d",   # G9 (flwrgirl/lumix-g9-firmware, docs/format.md)
}


class UpdError(ValueError):
    """The file is not a UPD container we understand, or a structural invariant failed."""


@dataclass
class Component:
    index: int
    name: str
    file_offset: int
    size: int
    dest: int
    flags: int
    plaintext_sha256: str   # hex, from the directory record (+0x1C)
    iv: str                 # hex, 16 bytes, from the directory record (+0x3C)
    reserved: str           # hex, 16 bytes

    @property
    def encrypted(self) -> bool:
        return self.flags == FLAG_AES5

    def raw(self, data: bytes) -> bytes:
        return data[self.file_offset:self.file_offset + self.size]


@dataclass
class Upd:
    model: str
    header_version: int
    body_length: int
    outer_crc_ok: bool
    repeated_header_ok: bool
    vendor_marker_ok: bool
    signed_extent: slice
    components: List[Component] = field(default_factory=list)

    def component(self, name: str) -> Component:
        for c in self.components:
            if c.name == name:
                return c
        raise KeyError(name)

    def smallest_encrypted(self) -> Component:
        enc = [c for c in self.components if c.encrypted and c.size]
        if not enc:
            raise UpdError("no encrypted (flags==3) component in this file")
        return min(enc, key=lambda c: c.size)


def _ascii(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("ascii", "replace")


def parse(data: bytes, *, strict: bool = True) -> Upd:
    """Parse the UPD directory of `data`. With strict=True (default) every structural invariant must hold; with
    strict=False the CRC / repeated-header / vendor-marker checks are recorded as flags instead of raising, so a
    slightly unusual or damaged file can still be inspected."""
    if len(data) < 0x600:
        raise UpdError(f"file too small ({len(data)} bytes) to be a UPD container")
    if data[:4] != b"UPD\0":
        raise UpdError("missing UPD magic at offset 0 (not a Panasonic update container)")
    hlen, frev = struct.unpack_from("<II", data, 4)
    if (hlen, frev) != (HEADER_LEN, HEADER_LEN):
        raise UpdError(f"unexpected header length / format revision {(hlen, frev)} (expected (512, 512))")

    model = _ascii(data[0x0C:0x1C])
    header_version = struct.unpack_from("<H", data, 0x1C)[0]
    body_length = struct.unpack_from("<I", data, 0x3C)[0]

    body_len_ok = body_length == len(data) - HEADER_LEN
    outer_crc_ok = struct.unpack_from("<I", data, 0x40)[0] == (zlib.crc32(data[HEADER_LEN:]) & 0xFFFFFFFF)
    repeated_header_ok = data[:0x40] == data[0x2A0:0x2E0]
    vendor_marker_ok = data[0x200:0x20C] == b"panasonic\0\0\0"

    if strict:
        if not body_len_ok:
            raise UpdError(f"body length field {body_length} != file size - 512 ({len(data) - HEADER_LEN})")
        if not outer_crc_ok:
            raise UpdError("outer body CRC32 at 0x40 does not match")
        if not repeated_header_ok:
            raise UpdError("repeated header at 0x2A0 differs from the header at 0x00")
        if not vendor_marker_ok:
            raise UpdError("inner vendor marker 'panasonic' missing at 0x200")

    count = struct.unpack_from("<I", data, COUNT_OFFSET)[0]
    if not 0 < count <= MAX_COMPONENTS:
        raise UpdError(f"implausible component count {count}")
    if DIR_OFFSET + count * REC_SIZE > len(data):
        raise UpdError("directory runs past the end of the file")

    components: List[Component] = []
    for i in range(count):
        at = DIR_OFFSET + i * REC_SIZE
        name_b, relative, size, dest, flags, sha, iv, reserved = struct.unpack_from(
            "<12s4I32s16s16s", data, at)
        start = relative + HEADER_LEN
        if size % 16:
            raise UpdError(f"component {i} size {size} is not a multiple of 16")
        if start < DIR_OFFSET + count * REC_SIZE or start + size > len(data):
            raise UpdError(f"component {i} range {start:#x}+{size} is outside the file")
        components.append(Component(
            index=i, name=_ascii(name_b), file_offset=start, size=size, dest=dest, flags=flags,
            plaintext_sha256=sha.hex(), iv=iv.hex(), reserved=reserved.hex()))

    ordered = sorted((c for c in components if c.size), key=lambda c: c.file_offset)
    for a, b in zip(ordered, ordered[1:]):
        if a.file_offset + a.size > b.file_offset:
            raise UpdError(f"components {a.name!r} and {b.name!r} overlap")
    if len({c.name for c in components}) != count:
        raise UpdError("duplicate component names in the directory")

    signed_extent = slice(0x2A0, 0x2A0 + 0x4C + count * REC_SIZE)
    return Upd(model=model, header_version=header_version, body_length=body_length,
               outer_crc_ok=outer_crc_ok, repeated_header_ok=repeated_header_ok,
               vendor_marker_ok=vendor_marker_ok, signed_extent=signed_extent, components=components)
