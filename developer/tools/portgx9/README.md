# portgx9: NOVA on the Lumix DC-GX9 / GX7 Mark III — Step 0 (firmware unpacker)

> **Status: investigation, not a build.** This directory is the first step of porting NOVA from the GX80 (2016) to the
> **DC-GX9 / DC-GX7 Mark III** (2018, the same camera under two names). The GX9 is a *different* firmware from the
> GX80 — not a recompile — so every firmware address, hook and patch has to be rediscovered. Before any of that is
> worth doing, two gates must be cleared:
>
> 1. **Decrypt GX9 firmware.** Viable: the GX9 uses the same 5-round AES-128-CBC "UPD" scheme as the GX80 and G9, and
>    its content key is resident in RAM (not fused in silicon like the GH5), recoverable over the `04da:2370` service
>    USB protocol NOVA's installer already speaks. **This tool handles that half.**
> 2. **Run modified code on the GX9.** *Unproven on this camera generation.* No one has publicly shown a modified
>    firmware package accepted by a GX9/G9/G97/GH5. NOVA defeats the GX80's ECDSA check with a RAM-key-overwrite trick;
>    whether the equivalent (or the reported GX9 update-policy flag at RAM `0x83f1801a`, `0=signed / 1=bypass-ECDSA`)
>    works on the GX9 is **the make-or-break question, and it is still open.** Do not invest in feature porting until
>    Step 3 (below) proves the GX9 will run unsigned code.

## What this tool is

`gx9upd.py` inspects, extracts and **key-validates** a Panasonic Lumix UPD firmware file. It reuses NOVA's own
verified five-round AES codec (`installer/gx80inst/aes5.py`) and a model-agnostic port of the installer's UPD
directory parser (`updfmt.py`, generalised from `installer/gx80inst/rebuild.py:records`). It does **no camera I/O and
no networking**, and needs only the Python standard library.

The UPD directory — component names, sizes, flags, IVs **and the plaintext SHA-256 of every component** — is stored
in cleartext, so `info` works with **no key at all**. Decrypting a component needs the camera's content key, which is
**not public for the GX9**; you recover it from a RAM dump and `findkey` confirms it by decrypting a component to the
hash the file itself lists.

## Legal starting point

Download **Panasonic's own GX9 firmware** (free). Never use a pre-decrypted image someone redistributed — that is
Panasonic's copyrighted code. Latest is `GX9__V15.zip` (Ver 1.5) from Panasonic's DC-GX9 support/download page. Run
the `.exe`/unpack the `.zip` to get the `.bin` if needed; this tool also reads the `.zip` directly.

## Commands

```sh
# 1. Inspect the official file — no key needed. Reports model code, header version, CRC/signature layout,
#    and the component table (which are encrypted, their IVs and plaintext hashes).
python3 gx9upd.py info GX9__V15.zip

# 2. Extract every component. Encrypted ones stay as ciphertext until you have the key:
python3 gx9upd.py unpack GX9__V15.bin ./gx9_components            # ciphertext for encrypted parts
python3 gx9upd.py unpack GX9__V15.bin ./gx9_components --key <32hex>   # decrypt + verify each SHA-256

# 3. Recover the GX9 content key from a camera RAM dump (see "Step 1" below). The key is correct iff a known
#    component decrypts to the plaintext SHA-256 the directory lists — this is the whole validation.
python3 gx9upd.py findkey GX9__V15.bin ram.bin \
    --hint 0x84750284 --ram-base 0x80000000 --window 0x2000 --out gx9_key.json

# self-test (no Panasonic data required): builds a synthetic UPD and exercises parse / decrypt / findkey
python3 gx9upd.py selftest
```

## How the two steps fit together

**Step 0 (here, no camera):** run `info` on the official GX9 file. Confirm it is a UPD container, read the model code
(`MCxxxx`), and see which components are `flags==3` (5-round AES) vs `flags==2` (plaintext). Identify the smallest
encrypted component — `findkey` validates against it, so smaller = faster.

**Step 1 (needs a physical GX9, read-only, low risk):** put the camera in service mode (power on holding
**DISP + AF/AE LOCK**, SD inserted, mode dial on **P**), bind WinUSB (Zadig on Windows), and dump RAM over `04da:2370`
using NOVA's existing probe tools (`installer/project/gx80_usb_probe.py`, `gx80_ram_patch.py`). The reported GX9 key
location is image offset `0x8d0284` / RAM `0x84750284`, so a RAM dump around there, fed to `findkey --hint`, should
recover the key in seconds. These are pure RAM **reads** — reversible and safe. With the key, `unpack` the whole
image offline and you have the `decrypted_gx9/` workspace the rest of the port needs.

**Step 3 — the gate (do before any feature work):** investigate the `0x83f1801a` bypass-ECDSA flag and/or port
NOVA's RAM-key-overwrite trick, build a trivial signed/bypassed test package, and see whether the GX9 updater accepts
it. If it does not, the port stops here.

## Credits / sources for the GX9 facts

- UPD container layout, 5-round AES codec, ECDSA extent: NOVA's own `installer/` (this repo).
- 5-round AES-128-CBC confirmed + key-bootstrap-from-RAM method: `flwrgirl/lumix-g9-firmware` (DC-G9).
- `04da:2370` protocol, RAM opcodes, GX9 key/flag addresses: `HNGSeries/lumix-g97-reverse` (and the
  `flickering-star` GX9 notes it references).
- GH5 in-silicon-key contrast (why the GX9 is the tractable one): `Abiiscoding/gh5-firmware`.

These are community research projects, not official Panasonic material; every address must be re-confirmed on your own
camera before you rely on it.
