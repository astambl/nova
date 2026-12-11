#!/usr/bin/env python3
"""gx9upd -- inspect, extract and key-validate a Panasonic Lumix UPD firmware file, for the GX9 (GX7 Mark III) port.

This is the "Step 0" tool of the GX9 port (see README.md). It understands the UPD container without any key, so you
can run `info` on Panasonic's official DC-GX9 firmware the moment you download it. Decrypting the encrypted
components needs that camera's content key, which is NOT public for the GX9 -- you recover it from the camera's RAM
(Step 1) and this tool's `findkey` command confirms a candidate is the real key by decrypting a component to the
plaintext SHA-256 the file itself lists.

Commands:
    info   FILE                         parse and report the container (no key needed)
    unpack FILE OUTDIR [--key HEX]       extract every component; with --key, decrypt flags==3 and verify SHA-256
    findkey FILE RAMDUMP [...]           scan a camera RAM dump for the content key (the Step-1 oracle)
    selftest                            build a synthetic UPD in memory and exercise parse / unpack / findkey

FILE may be the .bin or Panasonic's .zip that contains it. No camera I/O, no networking. Standard library only,
plus NOVA's own five-round AES codec (installer/gx80inst/aes5.py), located automatically within this repo.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import updfmt  # noqa: E402
from updfmt import Upd, UpdError  # noqa: E402


# --------------------------------------------------------------------------- the five-round AES codec (reused)

def _load_aes5():
    """Import NOVA's verified 5-round AES-128-CBC codec. Single source of truth: we never reimplement the cipher.

    Works two ways: inside the repo it finds installer/gx80inst/aes5.py; as a standalone bundle it uses an aes5.py
    copied next to this script. Either way the cipher code is NOVA's own, byte-for-byte."""
    # Plain import first: covers a zipapp bundle and an aes5.py sitting next to this script (the script's own
    # directory is on sys.path when run directly), without touching the filesystem ourselves.
    try:
        import aes5  # type: ignore
        return aes5
    except ImportError:
        pass
    here = Path(__file__).resolve()
    for base in here.parents:
        cand = base / "installer" / "gx80inst" / "aes5.py"
        if cand.is_file():
            sys.path.insert(0, str(cand.parent.parent))
            from gx80inst import aes5  # type: ignore
            return aes5
    raise SystemExit("error: could not find aes5.py next to this script or installer/gx80inst/aes5.py in the repo.")


aes5 = _load_aes5()


def decrypt_component(raw: bytes, iv_hex: str, key: bytes) -> bytes:
    return aes5.cbc(raw, key, bytes.fromhex(iv_hex), encrypt=False, rounds=5)


# --------------------------------------------------------------------------- input handling

def read_firmware(path: Path) -> bytes:
    """Return the UPD bytes from a .bin, or from the first UPD member of a .zip (Panasonic ships a .zip/.exe)."""
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as z:
            members = [n for n in z.namelist() if not n.endswith("/")]
            # Prefer a member that actually starts with the UPD magic.
            for n in members:
                with z.open(n) as f:
                    head = f.read(4)
                if head == b"UPD\0":
                    with z.open(n) as f:
                        return f.read()
            raise SystemExit(f"error: no UPD member found inside {path.name} (members: {', '.join(members) or 'none'})")
    return path.read_bytes()


# --------------------------------------------------------------------------- reporting

def _fmt_model(u: Upd) -> str:
    known = updfmt.KNOWN_KEYS.get(u.model)
    note = "  (key known)" if known else "  (key UNKNOWN -- recover from RAM, see findkey)"
    return f"{u.model!r}{note}"


def cmd_info(args) -> int:
    data = read_firmware(Path(args.file))
    u = updfmt.parse(data, strict=not args.lenient)
    print(f"file            : {args.file}  ({len(data):,} bytes)")
    print(f"model code      : {_fmt_model(u)}")
    print(f"header version  : 0x{u.header_version:04x}")
    print(f"body length     : {u.body_length:,}  (file - 512 = {len(data) - 512:,})")
    print(f"outer CRC32     : {'OK' if u.outer_crc_ok else 'MISMATCH'}")
    print(f"repeated header : {'OK' if u.repeated_header_ok else 'DIFFERS'}")
    print(f"vendor marker   : {'OK' if u.vendor_marker_ok else 'MISSING'}")
    print(f"signed extent   : 0x{u.signed_extent.start:x}..0x{u.signed_extent.stop:x} "
          f"({u.signed_extent.stop - u.signed_extent.start} bytes; ECDSA P-256 sig at 0x220)")
    print(f"components      : {len(u.components)}")
    print()
    print(f"  {'#':>2}  {'name':<12} {'offset':>10} {'size':>12}  flags            iv")
    for c in u.components:
        kind = {updfmt.FLAG_AES5: "3 aes5", updfmt.FLAG_PLAIN: "2 plain"}.get(c.flags, f"{c.flags} ???")
        print(f"  {c.index:>2}  {c.name:<12} {c.file_offset:>#10x} {c.size:>12,}  {kind:<8} "
              f"{c.iv if c.encrypted else '-'*8}")
    enc = [c for c in u.components if c.encrypted]
    print()
    print(f"  {len(enc)} encrypted component(s); smallest is "
          f"{u.smallest_encrypted().name!r} ({u.smallest_encrypted().size:,} bytes) -- use it with findkey.")
    if not updfmt.KNOWN_KEYS.get(u.model):
        print("  This model's content key is not public. Run `findkey` on a RAM dump to recover it (Step 1).")
    return 0


# --------------------------------------------------------------------------- unpack

def cmd_unpack(args) -> int:
    data = read_firmware(Path(args.file))
    u = updfmt.parse(data, strict=not args.lenient)
    key = None
    if args.key:
        key = bytes.fromhex(args.key.replace(" ", ""))
        if len(key) != 16:
            raise SystemExit("error: --key must be 32 hex chars (16 bytes)")
    elif not args.raw:
        key_hex = updfmt.KNOWN_KEYS.get(u.model)
        if key_hex:
            key = bytes.fromhex(key_hex)
            print(f"using the known content key for model {u.model}")

    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"model": u.model, "header_version": f"0x{u.header_version:04x}", "components": []}
    verified = 0
    for c in u.components:
        raw = c.raw(data)
        rec = {"name": c.name, "offset": c.file_offset, "size": c.size, "flags": c.flags,
               "plaintext_sha256": c.plaintext_sha256, "iv": c.iv if c.encrypted else None}
        if c.encrypted and key is not None:
            plain = decrypt_component(raw, c.iv, key)
            got = hashlib.sha256(plain).hexdigest()
            ok = got == c.plaintext_sha256
            rec["decrypted"] = True
            rec["sha256_ok"] = ok
            fn = out / f"{c.index:02d}_{c.name}.dec.bin"
            fn.write_bytes(plain)
            verified += int(ok)
            print(f"  {c.name:<12} decrypted -> {fn.name}  SHA-256 {'OK' if ok else 'MISMATCH (wrong key?)'}")
        else:
            rec["decrypted"] = False
            fn = out / f"{c.index:02d}_{c.name}{'.enc' if c.encrypted else ''}.bin"
            fn.write_bytes(raw)
            tag = "ciphertext" if c.encrypted else "plaintext"
            print(f"  {c.name:<12} stored {tag} -> {fn.name}")
        rec["file"] = fn.name
        manifest["components"].append(rec)

    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(f"\nwrote {len(u.components)} components + manifest.json to {out}/")
    if key is not None:
        enc_n = sum(1 for c in u.components if c.encrypted)
        if verified == enc_n:
            print(f"all {enc_n} encrypted components verified against their directory SHA-256 -- the key is correct.")
        else:
            print(f"WARNING: only {verified}/{enc_n} encrypted components matched their SHA-256; the key is wrong "
                  f"or the file is damaged.")
            return 2
    return 0


# --------------------------------------------------------------------------- findkey (the Step-1 oracle)

def _iter_candidates(dump: bytes, step: int, hint: int | None, window: int):
    """Yield (offset, 16-byte-candidate) over the dump. With a hint offset, scan only hint-window..hint+window."""
    n = len(dump)
    if hint is not None:
        lo = max(0, hint - window)
        hi = min(n - 16, hint + window)
    else:
        lo, hi = 0, n - 16
    off = lo
    while off <= hi:
        yield off, dump[off:off + 16]
        off += step


def cmd_findkey(args) -> int:
    """Scan a camera RAM dump for the 16-byte content key, validated by decrypting a chosen encrypted component to
    the plaintext SHA-256 the UPD directory lists. This is the proven bootstrap (flwrgirl/lumix-g9-firmware): a
    literal-key scan of the runtime image, accepted only after a known component decrypts to its expected hash."""
    data = read_firmware(Path(args.file))
    u = updfmt.parse(data, strict=not args.lenient)
    comp = u.component(args.component) if args.component else u.smallest_encrypted()
    if not comp.encrypted:
        raise SystemExit(f"error: component {comp.name!r} is not encrypted (flags={comp.flags})")
    target = comp.plaintext_sha256
    raw = comp.raw(data)
    iv = bytes.fromhex(comp.iv)

    dump = Path(args.ramdump).read_bytes()
    hint = int(args.hint, 0) if args.hint else None
    # A RAM-address hint (e.g. 0x84750284) is converted to a dump offset if --ram-base is given.
    if hint is not None and args.ram_base:
        hint -= int(args.ram_base, 0)
        if hint < 0:
            raise SystemExit("error: --hint is below --ram-base")

    print(f"validating against component {comp.name!r} ({comp.size:,} bytes), target SHA-256 {target}")
    where = (f"offsets {max(0, (hint or 0) - args.window):#x}..{(hint or 0) + args.window:#x} around the hint"
             if hint is not None else f"the whole {len(dump):,}-byte dump")
    print(f"scanning {where}, step {args.step} ...")

    tried = 0
    for off, cand in _iter_candidates(dump, args.step, hint, args.window):
        tried += 1
        try:
            plain = decrypt_component(raw, comp.iv, cand)
        except Exception:
            continue
        if hashlib.sha256(plain).hexdigest() == target:
            key_hex = cand.hex()
            print(f"\nKEY FOUND after {tried:,} candidates")
            print(f"  dump offset : {off:#x}")
            if args.ram_base:
                print(f"  RAM address : {off + int(args.ram_base, 0):#x}")
            print(f"  key (hex)   : {key_hex}")
            if args.out:
                Path(args.out).write_text(json.dumps({"model": u.model, "key_hex": key_hex,
                                                       "validated_component": comp.name}, indent=2))
                print(f"  written to  : {args.out}")
            print("\n  Add it to updfmt.KNOWN_KEYS and you can `unpack` the whole GX9 image offline.")
            return 0
    print(f"\nno key found ({tried:,} candidates tried). "
          f"{'Widen --window or drop the hint.' if hint is not None else 'Is this the right camera / dump?'}")
    return 1


# --------------------------------------------------------------------------- selftest

def _build_synthetic_upd(model: bytes, key: bytes) -> bytes:
    """Assemble a minimal but structurally valid UPD with one plaintext and one encrypted (5-round) component, so
    the parser, unpack and findkey can be exercised with no Panasonic data present."""
    import struct
    import zlib
    comp_plain = b"HELLO-PLAINTEXT!" * 4                      # 64 bytes, flags 2
    comp_clear = bytes(range(256)) * 6                        # 1536 bytes, flags 3 (will be encrypted)
    iv2 = b"\x00" * 16
    iv3 = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    comp_enc = aes5.cbc(comp_clear, key, iv3, encrypt=True, rounds=5)
    count = 2

    dir_bytes = bytearray()
    # Layout bodies right after the directory.
    body_start = updfmt.DIR_OFFSET + count * updfmt.REC_SIZE
    off2 = body_start
    off3 = off2 + len(comp_plain)

    def rec(name, rel, size, flags, plain_for_hash, iv):
        return struct.pack("<12s4I32s16s16s", name, rel, size, 0, flags,
                           hashlib.sha256(plain_for_hash).digest(), iv, b"\x00" * 16)

    dir_bytes += rec(b"PLAIN", off2 - updfmt.HEADER_LEN, len(comp_plain), updfmt.FLAG_PLAIN, comp_plain, b"\x00" * 16)
    dir_bytes += rec(b"ENC", off3 - updfmt.HEADER_LEN, len(comp_enc), updfmt.FLAG_AES5, comp_clear, iv3)

    total = off3 + len(comp_enc)
    data = bytearray(total)
    data[0:4] = b"UPD\0"
    struct.pack_into("<II", data, 4, 512, 512)
    data[0x0C:0x0C + len(model)] = model
    struct.pack_into("<H", data, 0x1C, 0x0150)
    data[0x200:0x20C] = b"panasonic\0\0\0"
    struct.pack_into("<I", data, COUNT := 0x2E8, count)
    data[updfmt.DIR_OFFSET:updfmt.DIR_OFFSET + len(dir_bytes)] = dir_bytes
    data[off2:off2 + len(comp_plain)] = comp_plain
    data[off3:off3 + len(comp_enc)] = comp_enc
    # body length, repeated header, outer CRC last
    struct.pack_into("<I", data, 0x3C, total - 512)
    data[0x2A0:0x2E0] = data[0x00:0x40]
    struct.pack_into("<I", data, 0x40, zlib.crc32(bytes(data[512:])) & 0xFFFFFFFF)
    # the repeated header copied the pre-CRC bytes; refresh its CRC word too so 0x00..0x40 == 0x2A0..0x2E0
    data[0x2A0:0x2E0] = data[0x00:0x40]
    return bytes(data)


def cmd_selftest(args) -> int:
    assert aes5.selftest(), "the bundled AES codec failed its own known-answer test"
    key = bytes.fromhex("350481b566d22d5b89dc46775e644622")   # the 5-round KAT key from aes5.selftest
    data = _build_synthetic_upd(b"MC999", key)

    u = updfmt.parse(data)
    assert u.model == "MC999", u.model
    assert u.outer_crc_ok and u.repeated_header_ok and u.vendor_marker_ok
    assert len(u.components) == 2
    enc = u.smallest_encrypted()
    assert enc.name == "ENC" and enc.encrypted
    print("parse            : OK (2 components, CRC/header/marker verified)")

    # decrypt with the right key -> SHA matches
    plain = decrypt_component(enc.raw(data), enc.iv, key)
    assert hashlib.sha256(plain).hexdigest() == enc.plaintext_sha256
    # wrong key -> SHA must NOT match
    bad = decrypt_component(enc.raw(data), enc.iv, b"\x11" * 16)
    assert hashlib.sha256(bad).hexdigest() != enc.plaintext_sha256
    print("decrypt + oracle : OK (right key verifies, wrong key is rejected)")

    # findkey: hide the key in a fake RAM dump and recover it
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        fw_path = Path(td) / "fw.bin"
        fw_path.write_bytes(data)
        dump = bytearray(os.urandom(4096))
        planted = 0x800
        dump[planted:planted + 16] = key
        dump_path = Path(td) / "ram.bin"
        dump_path.write_bytes(dump)
        rc = cmd_findkey(argparse.Namespace(
            file=str(fw_path), ramdump=str(dump_path), component=None,
            hint=None, ram_base=None, window=0, step=1, out=None, lenient=False))
        assert rc == 0, "findkey failed to recover the planted key"
    print("findkey          : OK (planted key recovered from a RAM dump)")
    print("\nALL SELF-TESTS PASSED")
    return 0


# --------------------------------------------------------------------------- argparse

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="gx9upd", description=__doc__.splitlines()[0])
    ap.add_argument("--lenient", action="store_true",
                    help="do not fail on CRC / repeated-header / marker mismatches (inspect a damaged file)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("info", help="parse and report the container (no key needed)")
    p.add_argument("file")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("unpack", help="extract components; with --key, decrypt and verify")
    p.add_argument("file")
    p.add_argument("outdir")
    p.add_argument("--key", help="16-byte content key as 32 hex chars (else the known key for the model, if any)")
    p.add_argument("--raw", action="store_true", help="never decrypt; store ciphertext as-is")
    p.set_defaults(func=cmd_unpack)

    p = sub.add_parser("findkey", help="recover the content key from a camera RAM dump (Step-1 oracle)")
    p.add_argument("file")
    p.add_argument("ramdump")
    p.add_argument("--component", help="component to validate against (default: the smallest encrypted one)")
    p.add_argument("--hint", help="dump offset (or RAM address with --ram-base) to search around, e.g. 0x8d0284")
    p.add_argument("--ram-base", help="RAM base address of the dump, so --hint can be a RAM address (e.g. 0x80000000)")
    p.add_argument("--window", type=lambda s: int(s, 0), default=0x2000,
                   help="bytes each side of --hint to scan (default 0x2000; accepts hex)")
    p.add_argument("--step", type=lambda s: int(s, 0), default=1,
                   help="candidate stride in bytes (default 1; accepts hex)")
    p.add_argument("--out", help="write the recovered key to this JSON file")
    p.set_defaults(func=cmd_findkey)

    p = sub.add_parser("selftest", help="exercise parse / unpack / findkey on a synthetic UPD (no Panasonic data)")
    p.set_defaults(func=cmd_selftest)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except (UpdError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
