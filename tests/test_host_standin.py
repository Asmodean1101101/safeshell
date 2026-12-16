"""v8.3.1: the hostname stand-in is the same everywhere, and as wide as the name it hides."""
import unittest
from unittest import mock

import fakes

ss = fakes.load_safeshell()

CASES = [("labbox", "<HOST>"), ("labbox7x", "<HOST>.."), ("workstation", "<HOSTNAME>."),
         ("quiet-otter-07", "<HOSTNAME>...."), ("production-db-server-01", "<HOSTNAME>.............")]


def eng(host, **kw):
    return ss.Engine("standard", hostnames=[host], usernames=[], **kw)


class HostStandIn(unittest.TestCase):
    def test_shape(self):
        for n, want in ((1, "*"), (2, "**"), (3, "<H>"), (4, "<HO>"), (5, "<HOS>"), (6, "<HOST>"),
                        (9, "<HOST>..."), (10, "<HOSTNAME>"), (13, "<HOSTNAME>...")):
            self.assertEqual(ss.Engine._host_standin("x" * n).decode(), want)

    def test_output(self):
        for host, want in CASES:
            out = eng(host).redact_line(b"welcome to " + host.encode() + b" today\n")
            self.assertEqual(out.decode(), "welcome to %s today\n" % want)

    def test_main_and_nested_prompt(self):
        for host, want in CASES:
            for fit in (False, True):
                out = eng(host).redact_prompt(b"root@" + host.encode() + b":~# ", fit=fit)
                self.assertEqual(out.decode(), "root@%s:~# " % want)

    def test_window_title(self):
        out = eng("quiet-otter-07").redact_prompt(b"\x1b]0;me@quiet-otter-07\x07$ ", fit=True)
        self.assertIn(b"me@<HOSTNAME>....\x07", out)

    def test_ports_are_still_hidden_after_the_dots(self):
        out = eng("quiet-otter-07", ports=True).redact_line(b"connecting to quiet-otter-07:8080\n")
        self.assertIn(b"<HOSTNAME>....:", out)
        self.assertNotIn(b"8080", out)

    def test_messages_when_a_random_host_session_ends(self):
        for now, random_name in (("workstation", "quiet-otter-07"), ("quiet-otter-07", "quiet-otter-07")):
            with mock.patch("os.close"), mock.patch("time.sleep"), \
                 mock.patch("os.path.exists", return_value=False), \
                 mock.patch("os.uname", return_value=("Linux", now, "", "", "")):
                msg = ss.stop_random_host(99, random_name)
            self.assertNotIn(now, msg)
            self.assertIn("<HOSTNAME>", msg)


if __name__ == "__main__":
    unittest.main()
