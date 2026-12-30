"""A secret must be hidden WHOLE, also when part of it is an earlier secret, your hostname, your user name
or one of your own names (v8.3.2). Plus: unredact can ask its question at level 4, and the new secret shapes."""
import os
import pty
import random
import re
import select
import subprocess
import sys
import time
import unittest

from fakes import ALNUM, PROGRAM, load_safeshell

S = load_safeshell("safeshell_overlap")
NAMES = dict(hostnames=["labstation"], usernames=["marigold"], known=["acmeworks"])


def lines(level, *text):
    e = S.Engine(level=str(level), **NAMES)
    out = []
    for t in text:
        if e._dirty:
            e._rebuild()
        out.append(e.redact(t.encode()).decode())
    return out


class Overlap(unittest.TestCase):
    def test_a_password_that_starts_with_an_earlier_one(self):
        for lv in (1, 2, 3, 4):
            o = lines(lv, "DB_PASSWORD=orchard42", "DB_ROOT_PASSWORD=orchard42-Root!9x", "REDIS_PASSWORD=orchard42_redis")
            self.assertEqual(o, ["DB_PASSWORD=<REDACTED>", "DB_ROOT_PASSWORD=<REDACTED>", "REDIS_PASSWORD=<REDACTED>"], lv)

    def test_a_password_that_contains_a_name_we_hide(self):
        for lv in (1, 2, 3, 4):
            for name in ("labstation", "marigold", "acmeworks", "81.2.69.142", "a.b@corp.io"):
                for v in (name + "-Qx81zzPw", "Qx81zz-" + name, "Qx8" + name + "1zzP"):
                    self.assertEqual(lines(lv, "API_KEY=" + v), ["API_KEY=<REDACTED>"], (lv, v))

    def test_an_unlabelled_longer_form_hides_the_tail_too(self):
        o = lines(2, "DB_PASSWORD=orchard42", "echo orchard42-Root!9x done", "see /run/orchard42/file and k=orchard42&b=2")
        self.assertEqual(o[1], "echo <REDACTED> done")
        self.assertEqual(o[2], "see /run/<REDACTED>/file and k=<REDACTED>&b=2")

    def test_a_known_secret_alone_leaves_the_rest_of_the_line_readable(self):
        o = lines(1, "password=Zq7mXr2vLk9", "password=Zq7mXr2vLk9 ok from here", 'password="Zq7mXr2vLk9 battery staple"')
        self.assertEqual(o[1:], ["password=<REDACTED> ok from here", 'password="<REDACTED>"'])

    def test_names_alone_keep_their_own_stand_in(self):
        self.assertEqual(lines(3, "ssh marigold@labstation"), ["ssh <USER>@<HOST>"])

    def test_dots_in_prose_and_in_quoted_values(self):
        self.assertEqual(lines(1, "password is Zq7x.Backup99.Tail1."), ["password is <REDACTED>."])
        self.assertEqual(lines(1, "token='US59VeFVpO9Ps.UOjOX7zYr2'"), ["token='<REDACTED>'"])
        for code in ("token = config.api.token", "auth = self.session.auth", "key = Fernet.generate_key()"):
            self.assertEqual(lines(4, code), [code])

    def test_random_overlaps_leave_no_piece_behind(self):
        r = random.Random(20261230)
        forms = ["DB_PASSWORD=%s", "password: %s", '"client_secret": "%s",', "sshpass -p %s ssh h", "requirepass %s", "export API_KEY=%s"]
        for _ in range(400):
            prev, text = [], []
            for _ in range(4):
                p = r.choice(prev + ["labstation", "marigold", "acmeworks", "Summer2026"])
                s = r.choice(["", p + r.choice(["-", "_", "!", "."])]) + "".join(r.choice(ALNUM) for _ in range(9)) + "7"
                prev.append(s)
                text.append(r.choice(forms) % s)
            for s, t, o in zip(prev, text, lines(r.randint(1, 4), *text)):
                for i in range(len(s) - 5):
                    self.assertNotIn(s[i:i + 6], o, (t, o))


class Shapes(unittest.TestCase):
    HIDE = [
        ("requirepass Zx81kk22", "Zx81kk22"), ("recovery code: a1b2c-d3e4f", "a1b2c"), ("PIN: 482913", "482913"), ("ssn: 078-05-1120", "078-05"),
        ("seed phrase: abandon ability able about above absent absorb abstract absurd abuse access accident", "ability"),
        ("-".join(["cbdefghi"] * 8), "cbdefghi"), ("BitLocker 123456-234567-345678-456789-567890-678901-789012-890123", "234567"),
    ]
    KEEP = ["GPIO pin: 17", "pin: 12:30", "backup code: enabled", "recovery key: required", "2026-12-30 078-05 ok", "IT60 is not an account",
            "backup keys rotated", "DE89 3704 0044 0532 0130 01 wrong check digits"]

    def test_hidden_at_every_level(self):
        for lv in (1, 2, 3, 4):
            for text, secret in self.HIDE:
                self.assertNotIn(secret, lines(lv, text)[0], (lv, text))

    def test_iban_from_level_2(self):
        self.assertEqual(lines(2, "pay DE89370400440532013000 now", "pay DE89 3704 0044 0532 0130 00"), ["pay <IBAN> now", "pay <IBAN>"])

    def test_ordinary_text_is_left_alone(self):
        for lv in (1, 2, 3):
            for t in self.KEEP:
                self.assertEqual(lines(lv, t), [t], lv)


class UnredactLevel4(unittest.TestCase):
    def ask(self, answer):
        env = dict(os.environ, SAFESHELL_NONCE="n0nce", SAFESHELL_LEVEL_OVERRIDE="4")
        code = ("import importlib.machinery as m,importlib.util as u,sys;l=m.SourceFileLoader('s',%r);p=u.spec_from_loader('s',l);"
                "x=u.module_from_spec(p);l.exec_module(x);sys.exit(x.cmd_unredact([]))" % PROGRAM)
        pid, fd = pty.fork()
        if pid == 0:
            os.environ.update(env)
            p = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE)
            p.communicate(b"81.2.69.142\n")
            os._exit(p.returncode)
        out, sent, end = b"", False, time.time() + 15
        while time.time() < end:
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    d = os.read(fd, 4096)
                except OSError:
                    break
                if not d:
                    break
                out += d
            if b"[y/N]" in out and not sent:
                os.write(fd, answer + b"\n")
                sent = True
        os.waitpid(pid, 0)
        os.close(fd)
        return sent, re.sub(rb"\r", b"", out)

    def test_it_asks_and_yes_shows(self):
        sent, out = self.ask(b"y")
        self.assertTrue(sent, out)
        self.assertIn(b"81.2.69.142", out)

    def test_it_asks_and_no_does_not_show(self):
        sent, out = self.ask(b"n")
        self.assertTrue(sent, out)
        self.assertNotIn(b"81.2.69.142", out)


if __name__ == "__main__":
    unittest.main()
