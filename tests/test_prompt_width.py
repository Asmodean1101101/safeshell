"""The prompt of the protected shell must take the same columns on screen as the real one.
bash measures the real prompt; if we draw a different width, backspace and wrapped lines in
the input go wrong (text seems to be deleted). No terminal needed."""
import unittest

import fakes

ss = fakes.load_safeshell()


def shown_prompt(host):
    e = ss.Engine("standard", hostnames=[host], usernames=[])
    s = ss.Stream(e)
    raw = b"\x1b]7770;P\x07[ss:2] me@" + host.encode() + b":~/work$ \x1b]7770;E\x07"
    s.feed(b"\x1b]7770;P\x07")
    out = s.feed(raw[len(b"\x1b]7770;P\x07"):])
    return raw, out


class MainPromptKeepsItsWidth(unittest.TestCase):
    def check(self, host):
        raw, out = shown_prompt(host)
        plain = lambda b: ss.Engine._SPLIT_ANSI.sub(b"", b)
        self.assertNotIn(host.encode(), out)
        self.assertEqual(len(plain(out.replace(b"\x1b]7770;P\x07", b"").replace(b"\x1b]7770;E\x07", b""))),
                         len(b"[ss:2] me@" + host.encode() + b":~/work$ "))

    def test_short_hostname(self):
        self.check("vm")

    def test_long_hostname(self):
        self.check("production-db-server-01")

    def test_hostname_as_wide_as_the_stand_in(self):
        self.check("abcdef")


if __name__ == "__main__":
    unittest.main()
