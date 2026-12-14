"""A shell inside the protected shell (su -, sudo -i, ssh ...) prints none of safeshell's markers.
Before 8.2.1 its prompt and your typing were glued into one line, rewritten with the colour and
cursor codes stripped, and the hostname stand-in changed the prompt's width: the root shell then
drew wrapped lines, history recall and backspace in the wrong place.

Run:  python3 -m unittest discover -s tests -v   (fake names and secrets only; throwaway HOME)
"""
import re
import unittest

import fakes
from test_terminal import Session, have

CSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
NESTED = ("env -i TERM=xterm HOME=/tmp PS1='\\[\\e[01;32m\\]root@labbox-77\\[\\e[0m\\]:~# ' "
          "/bin/bash --norc --noprofile -i\n")


def width(b):
    return len(CSI.sub(b"", b).decode("utf-8", "replace").replace("\r", ""))


class FitTests(unittest.TestCase):
    def engine(self, host):
        return fakes.load_safeshell().Engine("standard", hostnames=[host], usernames=[])

    def check(self, host):
        e = self.engine(host)
        raw = b"\x1b]0;root@%s: ~\x07\x1b[01;32mroot@%s\x1b[00m:~# " % (host.encode(), host.encode())
        out = e.redact_prompt(raw, fit=True)
        self.assertNotIn(host.encode(), out)
        self.assertEqual(width(out), width(raw), out)
        self.assertIn(b"\x1b[01;32m", out)                 # colours stay
        return out

    def test_long_name_says_hostname_and_is_padded(self):
        out = self.check("ubuntu-workstation-lenovo")
        self.assertIn(b"<HOSTNAME>", out)

    def test_medium_name_keeps_host_and_is_padded(self):
        out = self.check("labbox-77")
        self.assertIn(b"<HOST>", out)
        self.assertNotIn(b"<HOSTNAME>", out)

    def test_short_name_is_shortened(self):
        self.check("srv1")
        self.check("pi")

    def test_default_is_unchanged(self):
        e = self.engine("labbox")
        self.assertEqual(e.redact_prompt(b"root@labbox:~# "), b"root@<HOST>:~# ")


@unittest.skipUnless(have("/bin/bash"), "bash not installed")
class NestedShellTests(unittest.TestCase):
    def setUp(self):
        self.s = Session("/bin/bash", extra_env={"HOSTNAME": "labbox-77"})
        self.addCleanup(self.s.close)
        self.s.send(NESTED, 1.5)

    def test_nested_prompt_hides_the_host_and_keeps_its_width(self):
        raw = self.s.raw.split(b"--noprofile -i\r\n", 1)[1]      # after the command you typed (typing is shown as typed)
        self.assertNotIn(b"labbox-77", raw)
        want = width(b"root@labbox-77:~# ")
        last = CSI.sub(b"", raw).decode().replace("\r", "").split("\n")[-1]
        self.assertEqual(len(last), want, repr(last))
        self.assertIn(b"\x1b[01;32m", raw)                 # the prompt keeps its colours

    def test_typing_and_editing_pass_through_untouched(self):
        pos = self.s.mark()
        self.s.send("echo abc", 0.5)
        self.s.send("\x7f\x7fXY", 0.5)
        got = self.s.raw[pos:]
        self.assertIn(b"echo abc", got)
        self.assertNotIn(b"\x1b[2K", got)                  # no erase-and-redraw of the line
        self.assertTrue(got.endswith(b"\x08\x08\x1b[K" + b"XY") or b"XY" in got, got)
        self.s.send("\n", 0.6)
        self.assertIn("aXY", self.s.since(pos))

    def test_output_inside_the_nested_shell_is_still_filtered(self):
        out = self.s.output_of("echo password=Zq7mXr2vLk9 ok from 203.0.114.5")
        self.assertEqual(out.splitlines()[0], "password=<REDACTED> ok from <IP>")

    def test_wrapped_long_line_and_history_recall(self):
        long = "echo " + "word " * 30
        self.s.send(long + "\n", 1.0)
        pos = self.s.mark()
        self.s.send("\x1b[A", 0.6)                         # history up: readline redraws the wrapped line
        self.s.send("\x03", 0.5)
        got = self.s.raw[pos:]
        self.assertNotIn(b"\x1b[2K", got)
        self.assertNotIn(b"labbox-77", got)

    def test_leaving_the_nested_shell_brings_back_our_prompt(self):
        self.s.send("exit\n", 1.0)
        t = self.s.since(0)
        self.assertTrue(t.rstrip().endswith("#") or "[ss:" in t.split("exit")[-1], t[-200:])
        self.assertIn("[ss:2]", t.split("exit")[-1])
        out = self.s.output_of("echo password=Zq7mXr2vLk9 ok")
        self.assertEqual(out, "password=<REDACTED> ok")


@unittest.skipUnless(have("/bin/bash"), "bash not installed")
class PasswordThenShellTests(unittest.TestCase):
    def test_the_first_prompt_after_a_password_prompt_is_not_held_back(self):
        """su - asks "Password:", and the new shell's prompt must show at once, not wait for a key."""
        s = Session("/bin/bash", extra_env={"HOSTNAME": "labbox-77"})
        self.addCleanup(s.close)
        s.send("bash -c 'printf \"Password: \"; read -rs x; echo; PS1=\"root@labbox-77:~# \" exec bash --norc -i'\n", 1.0)
        pos = s.mark()
        s.send("hunter2\n", 1.5)                          # nothing else typed
        shown = s.since(pos)
        self.assertIn("root@<HOST>", shown)
        self.assertNotIn("labbox-77", shown)
        self.assertNotIn("hunter2", shown)


@unittest.skipUnless(have("/bin/bash"), "bash not installed")
class PromptEndingTests(unittest.TestCase):
    def test_codes_after_the_prompt_do_not_hide_it_from_us(self):
        """zsh prints ESC[?2004h (bracketed paste) AFTER the prompt text. The prompt must still be recognised."""
        s = Session("/bin/bash", extra_env={"HOSTNAME": "labbox-77"})
        self.addCleanup(s.close)
        s.send("env -i TERM=xterm HOME=/tmp PS1='root@labbox-77:~# \\[\\e[?2004h\\]' /bin/bash --norc --noprofile -i\n", 1.5)
        last = CSI.sub(b"", s.raw.split(b"--noprofile -i\r\n", 1)[1]).decode().replace("\r", "").split("\n")[-1]
        self.assertEqual(len(last), len("root@labbox-77:~# "), repr(last))      # same width: it went through the fitting path
        self.assertIn("<HOST>", last)


@unittest.skipUnless(have("/bin/bash"), "bash not installed")
class NeverHangTests(unittest.TestCase):
    def go(self, tail_cmd):
        s = Session("/bin/bash", extra_env={"HOSTNAME": "labbox-77"})
        self.addCleanup(s.close)
        s.send("bash -c 'printf \"Password: \"; read -rs x; echo; %s'\n" % tail_cmd, 1.0)
        pos = s.mark()
        s.send("hunter2\n", 1.5)
        return s.since(pos)

    def test_zsh_escape_equals_after_the_prompt(self):
        shown = self.go('PS1=\"root@labbox-77:~# \\[\\e[?1h\\e=\\]\" exec bash --norc -i')
        self.assertIn("root@<HOST>", shown)

    def test_a_prompt_we_do_not_recognise_still_shows_after_a_password(self):
        shown = self.go('printf \"what now? \"; sleep 20')
        self.assertIn("what now?", shown)



if __name__ == "__main__":
    unittest.main()
