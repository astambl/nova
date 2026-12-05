"""Unit wrapper around gx9upd's self-test, so the GX9 Step-0 unpacker runs under the repo's normal test harness:

    cd developer/tools/portgx9 && python3 -m unittest

Needs no Panasonic firmware and no camera: it builds a synthetic UPD in memory and checks parse / decrypt / the
SHA-256 key-oracle / findkey end to end.
"""
import io
import unittest
from contextlib import redirect_stdout

import gx9upd
import updfmt


class TestGx9Upd(unittest.TestCase):
    def test_selftest_passes(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = gx9upd.cmd_selftest(object())
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("ALL SELF-TESTS PASSED", buf.getvalue())

    def test_aes_codec_known_answers(self):
        self.assertTrue(gx9upd.aes5.selftest())

    def test_parser_rejects_non_upd(self):
        with self.assertRaises(updfmt.UpdError):
            updfmt.parse(b"NOTUPD" + b"\0" * 0x1000)

    def test_known_keys_present_gx9_absent(self):
        # GX80 and G9 keys are documented; the GX9 key must stay unknown until recovered from a camera.
        self.assertIn("MC262", updfmt.KNOWN_KEYS)
        self.assertNotIn("MC999", updfmt.KNOWN_KEYS)


if __name__ == "__main__":
    unittest.main()
