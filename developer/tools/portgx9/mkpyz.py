#!/usr/bin/env python3
"""Build a self-contained `gx9upd.pyz` zipapp: one file the user runs anywhere with Python 3, no repo needed.

    python3 mkpyz.py [out.pyz]      # default: ./gx9upd.pyz

It bundles gx9upd.py (as the entry point), updfmt.py and NOVA's own installer/gx80inst/aes5.py. Run it from this
directory. The result runs as:  py gx9upd.pyz info GX9__V15.zip
"""
import pathlib
import shutil
import sys
import tempfile
import zipapp

HERE = pathlib.Path(__file__).resolve().parent
AES5 = HERE.parent.parent.parent / "installer" / "gx80inst" / "aes5.py"


def main() -> int:
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "gx9upd.pyz"
    if not AES5.is_file():
        raise SystemExit(f"error: cannot find {AES5} (run from developer/tools/portgx9 inside the repo)")
    with tempfile.TemporaryDirectory() as td:
        app = pathlib.Path(td)
        shutil.copy(HERE / "gx9upd.py", app / "gx9upd.py")
        shutil.copy(HERE / "updfmt.py", app / "updfmt.py")
        shutil.copy(AES5, app / "aes5.py")
        (app / "__main__.py").write_text("import gx9upd, sys\nsys.exit(gx9upd.main())\n")
        zipapp.create_archive(app, out, interpreter="/usr/bin/env python3")
    print(f"built {out} ({out.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
