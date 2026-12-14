"""Tests for how the numbered stand-ins are kept in memory (no terminal needed).

Run:  python3 -m unittest discover -s tests -v
"""
import os
import subprocess
import sys
import unittest

import fakes
from fakes import PASSWORD, AWS_KEY

ss = fakes.load_safeshell()


def engine(**kw):
    kw.setdefault("hostnames", [])
    kw.setdefault("usernames", [])
    return ss.Engine("standard", aliases=True, **kw)


class NumberTableHoldsNoValues(unittest.TestCase):
    def test_same_value_same_number_and_different_value_new_number(self):
        e = engine()
        a = e.redact_line(("password=%s\n" % PASSWORD).encode())
        b = e.redact_line(("again password=%s\n" % PASSWORD).encode())
        c = e.redact_line(b"password=SomethingElse99xyz\n")
        n1 = a.split(b"<")[1]
        self.assertIn(n1, b)
        self.assertNotIn(n1, c)

    def test_table_never_contains_the_real_value(self):
        e = engine()
        e.redact_line(("password=%s\n" % PASSWORD).encode())
        e.redact_line(("connect 192.168.7.41 and %s\n" % AWS_KEY).encode())
        blob = repr(e._amap).encode()
        for secret in (PASSWORD, AWS_KEY, "192.168.7.41"):
            self.assertNotIn(secret.encode(), blob)
        self.assertGreaterEqual(len(e._amap), 2)

    def test_keys_are_fixed_size_digests(self):
        e = engine()
        e.redact_line(b"host 10.1.2.3 and 10.1.2.4\n")
        for kind, digest in e._amap:
            self.assertEqual(len(digest), 16)

    def test_numbers_survive_a_settings_reload(self):
        e = engine()
        first = e.redact_line(("password=%s\n" % PASSWORD).encode())
        e2 = ss.build_engine(old=e)
        e2.aliases = True
        again = e2.redact_line(("password=%s\n" % PASSWORD).encode())
        self.assertEqual(first.split(b"=")[1], again.split(b"=")[1])
        self.assertEqual(e._akey, e2._akey)

    def test_each_session_has_its_own_key(self):
        self.assertNotEqual(engine()._akey, engine()._akey)


class ProcessIsHardened(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
    def test_not_dumpable_and_no_core(self):
        code = ("import sys, ctypes, resource\n"
                "sys.path.insert(0, %r)\n"
                "ss = __import__('fakes').load_safeshell()\n"
                "ss.harden_process()\n"
                "libc = ctypes.CDLL(None)\n"
                "print(libc.prctl(3, 0, 0, 0, 0), resource.getrlimit(resource.RLIMIT_CORE)[0])\n"
                % os.path.dirname(os.path.abspath(__file__)))
        out = subprocess.check_output([sys.executable, "-c", code], universal_newlines=True).split()
        self.assertEqual(out, ["0", "0"])


if __name__ == "__main__":
    unittest.main()
