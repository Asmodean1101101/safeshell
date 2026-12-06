"""Tests for the part that decides what to hide (no terminal needed).

Run:  python3 -m unittest discover -s tests -v
"""
import base64
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest

import fakes
from fakes import GITHUB, AWS_KEY, JWT, PASSWORD, TOKEN32

ss = fakes.load_safeshell()
B64_PW = base64.b64encode(PASSWORD.encode()).decode()
B64_CRED = base64.b64encode(("bob:" + PASSWORD).encode()).decode()


def engine(level, **kw):
    kw.setdefault("hostnames", [])
    kw.setdefault("usernames", [])
    return ss.Engine(level, **kw)


def red(e, text):
    """Redact text line by line, like the terminal does."""
    return b"".join(e.redact_line((ln + "\n").encode("utf-8")) for ln in text.split("\n")).decode("utf-8", "replace")


# (name, text, the part that must NOT appear in the output)
HIDE = [
    ("env label", "DB_PASSWORD=%s" % PASSWORD, PASSWORD),
    ("json", '{"password": "%s"}' % PASSWORD, PASSWORD),
    ("json compact nested", '{"db":{"pass":"%s","host":"x"}}' % PASSWORD, PASSWORD),
    ("yaml", "password: %s" % PASSWORD, PASSWORD),
    ("yaml list", "- password: %s" % PASSWORD, PASSWORD),
    ("spaced equals", "password = %s" % PASSWORD, PASSWORD),
    ("camelCase", "clientSecret=%s" % PASSWORD, PASSWORD),
    ("kebab", "client-secret: %s" % PASSWORD, PASSWORD),
    ("dotted", "spring.datasource.password=%s" % PASSWORD, PASSWORD),
    ("label with spaces", "API Key: %s" % TOKEN32, TOKEN32),
    ("mixed case", "PassWord=%s" % PASSWORD, PASSWORD),
    ("export then command", "export TOKEN=%s; echo ok" % TOKEN32, TOKEN32),
    ("url query", "GET /cb?code=1&access_token=%s&x=2" % TOKEN32, TOKEN32),
    ("url credentials", "git clone https://bob:%s@github.com/x/y" % PASSWORD, PASSWORD),
    ("db url", "psql 'postgresql://u:%s@h/db?sslmode=require'" % PASSWORD, PASSWORD),
    ("redis url, no user", "redis://:%s@h:6379/0" % PASSWORD, PASSWORD),
    ("mongodb srv", "mongodb+srv://u:%s@c.mongodb.net/x" % PASSWORD, PASSWORD),
    ("jdbc", "jdbc:mysql://h/db?user=a&password=%s&ssl=true" % PASSWORD, PASSWORD),
    ("bearer header", "Authorization: Bearer %s" % TOKEN32, TOKEN32),
    ("basic header", "Authorization: Basic %s" % B64_CRED, B64_CRED),
    ("cookie", "Cookie: session=%s; other=1" % TOKEN32, TOKEN32),
    ("x-api-key header", "curl -H 'X-Api-Key: %s' https://x" % TOKEN32, TOKEN32),
    ("curl -u", "curl -u bob:%s https://x" % PASSWORD, PASSWORD),
    ("mysql -p", "mysql -u root -p%s db" % PASSWORD, PASSWORD),
    ("sshpass", "sshpass -p %s ssh u@h" % PASSWORD, PASSWORD),
    ("--password=", "--password=%s" % PASSWORD, PASSWORD),
    ("gpg", "gpg --batch --passphrase %s -d f.gpg" % PASSWORD, PASSWORD),
    ("nmcli", "nmcli dev wifi connect X password %s" % PASSWORD, PASSWORD),
    ("docker -e", "docker run -e DB_PASSWORD=%s img" % PASSWORD, PASSWORD),
    ("k8s literal", "kubectl create secret generic x --from-literal=password=%s" % PASSWORD, PASSWORD),
    ("k8s base64 value", "  password: %s" % B64_PW, B64_PW),
    ("netrc", "default login a password %s" % PASSWORD, PASSWORD),
    ("terraform", '  access_key = "%s"' % TOKEN32, TOKEN32),
    ("wifi psk", 'psk="%s"' % PASSWORD, PASSWORD),
    ("totp seed", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=y", "JBSWY3DPEHPK3PXP"),
    ("python dict", "{'password': '%s', 'user': 'a'}" % PASSWORD, PASSWORD),
    ("escaped json", '{\\"password\\":\\"%s\\"}' % PASSWORD, PASSWORD),
    ("xml element", "<password>%s</password>" % PASSWORD, PASSWORD),
    ("github token", GITHUB, GITHUB),
    ("cloud key id", AWS_KEY, AWS_KEY),
    ("jwt", JWT, "eyJzdWIi"),
    ("prose password", "Your password is Zq7mXr2vLk9 ok", "Zq7mXr2vLk9"),
    ("prose api key", "the api key is %s" % TOKEN32, TOKEN32),
    ("colour codes inside", "token=\x1b[31m%s\x1b[0m" % TOKEN32, TOKEN32),
    ("fullwidth label", "ＰＡＳＳＷＯＲＤ=%s" % PASSWORD, PASSWORD),
    ("zero-width in label", "pass​word=%s" % PASSWORD, PASSWORD),
    ("tab separator", "password\t%s" % PASSWORD, PASSWORD),
    ("value on the next line", "Password:\n%s" % "Zq7mXr2vLk9Abc", "Zq7mXr2vLk9Abc"),
    ("carriage return", "password=%s\r" % PASSWORD, PASSWORD),
    ("invalid utf-8 near it", "password=ÿ%s" % PASSWORD, PASSWORD),
    ("ntfy topic", 'NTFY_TOPIC=myteam-alerts-7fk2q9x', "myteam-alerts-7fk2q9x"),
    ("quoted env in inspect output", '            "JWT_SECRET=%s",' % TOKEN32, TOKEN32),
    ("slack-style token", "xox" + "b-1234567890-abcdefghijkl", "abcdefghijkl"),
    ("base64 user:pass", "blob %s end" % B64_CRED, B64_CRED),
]

# unchanged at EVERY level
BENIGN_ALL = [
    "Version 10.0.19.1 installed", "libfoo 1.2.3.4-1", "test_login.py::test_ok pass: 12 failed: 0",
    "Key: value", "Primary key: id", "secret: true", "auth: none", "tokenizer: bert", "token: 5 of 10 parsed",
    "passwords: 3 changed", "Password policy: 8 chars", "Password: Authentication failed for user",
    "secret_name: db-credentials", "password_policy: strict", "pat: yes", "sid=12", "max_tokens: 4096",
    "Token count: 1532", "Authorization header missing", "Authorization: Basic",
    "id 4532015112830366 ordered", "opencv-python              5.0.0.93", "libqt5network5t64 1.2.3",
    "[kworker/0:0H-events_highpri]", "PATH=/usr/bin:/bin", "total 48", "drwxr-xr-x  5 root root 4096 Nov 28 10:20 .",
    "Screenshot_20261128_004925.png",
    "index 83db48f..bf2a3c1 100644", "Listening on 127.0.0.1:8080", "      - \"127.0.0.1:9271:9271\"   # API",
    "GIT_EDITOR=true", "self.name = x", "obj.run()", "Reading package lists... Done",
    "Setting up libssl3t64:amd64 (3.0.13-0ubuntu3.4) ...", "node v20.11.1, npm 10.2.4, python 3.12.3",
    "Total: 3 secrets found, 0 verified", "usage: ssh-keygen [-q] [-b bits] [-t dsa | ecdsa | ed25519 | rsa]",
    "keyboard layout: us", "Use the password manager to store keys", "The secret to good bread is patience",
    "WARNING: no password given", "sudo: 3 incorrect password attempts",
    "        ipv4_address: 10.77.3.2".replace("10.77.3.2", "127.0.0.1"),
]
# unchanged at levels 1-2 (levels 3-4 are allowed to hide a name or a domain in them)
BENIGN_LOW = [
    "Author: Jane Doe <jane at example>", "script.pl and notes.it", "bob went to the store",
    "Welcome to Ubuntu 24.04 LTS (GNU/Linux 6.8.0-45-generic x86_64)", "listening on ::1 port 631",
    "commit 1fa644d35db41d94e5efaf89fc43c5fa52f8b2b1",   # a harmless hash: shown below level 3
]


class HideTests(unittest.TestCase):
    def test_every_secret_shape_is_hidden_at_every_level(self):
        failures = []
        for lvl in ss.LEVELS:
            for name, text, leak in HIDE:
                out = red(engine(lvl), text)          # a fresh engine per case: detection, not memory
                if leak in out:
                    failures.append("%s / %s -> %s" % (lvl, name, out.strip()[:80]))
        self.assertEqual(failures, [], "secrets leaked:\n" + "\n".join(failures))

    def test_planted_in_ordinary_lines_changes_nothing_else(self):
        e0 = engine("standard")
        for context in ("Reading package lists... Done", "total 48", "node v20.11.1, npm 10.2.4"):
            for _name, text, leak in HIDE[:12]:
                e = engine("standard")
                before = red(e0, context)
                self.assertEqual(red(e, text + "\n" + context).split("\n")[-2], before.rstrip("\n"))


class BenignTests(unittest.TestCase):
    def test_ordinary_lines_are_left_alone_at_every_level(self):
        for lvl in ss.LEVELS:
            e = engine(lvl)
            for line in BENIGN_ALL:
                self.assertEqual(red(e, line), line + "\n", "level %s changed: %s" % (lvl, line))

    def test_ordinary_lines_at_low_levels(self):
        for lvl in ("secrets", "standard"):
            e = engine(lvl)
            for line in BENIGN_LOW:
                self.assertEqual(red(e, line), line + "\n", "level %s changed: %s" % (lvl, line))

    def test_loopback_and_ports_stay_visible(self):
        for lvl in ss.LEVELS:
            e = engine(lvl)
            for line in ("127.0.0.1:4455 UI  127.0.0.1:9271 API", "listening 127.0.0.1:8080", "bind ::1 port 8080"):
                self.assertEqual(red(e, line), line + "\n")

    def test_real_command_output_is_mostly_untouched(self):
        """Output of everyday commands on this machine: at most a few lines may change."""
        lines = []
        for cmd in (["df", "-h"], ["mount"], ["ls", "-la", "/etc"], ["ls", "-la", "/usr/bin"], ["uname", "-a"], ["dpkg", "-l"], ["pip", "list"]):
            try:
                out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20).stdout
            except (OSError, subprocess.SubprocessError):
                continue
            lines.extend(l for l in out.decode("utf-8", "replace").split("\n") if l.strip() and len(l) < 300)
        if len(lines) < 30:
            self.skipTest("not enough command output on this machine")
        e = engine("secrets")
        changed = [l for l in lines if red(e, l) != l + "\n"]
        self.assertLessEqual(len(changed), max(3, len(lines) // 50), changed[:5])


class LevelTests(unittest.TestCase):
    SAMPLES = [
        "from 203.0.114.77 mail bob@corp.test mac 08:00:27:4e:66:a1", "/home/demoperson/projects/x", "see https://build.acme-secret.net/x",
        "id 123e4567-e89b-12d3-a456-426614174000", "GET /search?q=my+private+topic HTTP/1.1", "DB_PASSWORD=%s" % PASSWORD,
        "host internal-db.corp.local port 5432", "connect 203.0.114.77:8443",
    ]

    def test_each_level_hides_at_least_what_the_one_below_hides(self):
        for line in self.SAMPLES:
            prev = 0
            for lvl in ss.LEVELS:
                out = red(engine(lvl, usernames=["demoperson"]), line)
                n = len(re.findall(r"<[A-Z_]+(?:-\d+)?>", out))
                self.assertGreaterEqual(n, prev, "level %s hides less than the level below on: %s" % (lvl, line))
                prev = n

    def test_what_each_level_adds(self):
        def hides(lvl, line, gone):
            return gone not in red(engine(lvl, usernames=["demoperson"]), line)
        self.assertFalse(hides("secrets", "from 203.0.114.77", "203.0.114.77"))
        self.assertTrue(hides("standard", "from 203.0.114.77", "203.0.114.77"))
        self.assertFalse(hides("standard", "/home/demoperson/x", "demoperson"))
        self.assertTrue(hides("private", "/home/demoperson/x", "demoperson"))
        self.assertTrue(hides("private", "GET /s?q=my+private+topic", "my+private+topic"))
        self.assertFalse(hides("private", "see https://build.acme-secret.net/x", "acme-secret"))
        self.assertTrue(hides("public", "see https://build.acme-secret.net/x", "acme-secret"))
        self.assertTrue(hides("public", "id 123e4567-e89b-12d3-a456-426614174000", "123e4567"))

    def test_old_names_still_work(self):
        self.assertEqual([ss.norm_level(x) for x in ("low", "MEDIUM", "high", "max", "protect", "3", "bogus")],
                         ["secrets", "standard", "private", "public", "public", "private", None])

    def test_idempotent(self):
        for lvl in ss.LEVELS:
            for _n, text, _l in HIDE:
                once = red(engine(lvl), text)
                twice = red(engine(lvl), once.rstrip("\n"))
                self.assertEqual(once, twice, "%s / %s" % (lvl, text[:40]))


class FeatureTests(unittest.TestCase):
    def test_numbered_stand_ins_are_stable(self):
        e = engine("standard", aliases=True)
        out = red(e, "a 203.0.114.1 b 203.0.114.2 c 203.0.114.1 d 08:00:27:4e:66:a1")
        self.assertIn("a <IP-1> b <IP-2> c <IP-1> d <MAC-1>", out)

    def test_kept_ranges_stay_visible(self):
        e = engine("standard", keep_ranges=["10.77.0.0/16", "10.88.4.0/24"])
        self.assertEqual(red(e, "gw 10.77.3.2 dns 10.88.4.1"), "gw 10.77.3.2 dns 10.88.4.1\n")
        self.assertIn("<IP>", red(e, "lan 192.168.1.20"))

    def test_generic_ranges_and_versions_are_not_addresses(self):
        e = engine("standard")
        for line in ("allow 10.0.0.0/8;", "no_proxy=169.254.0.0/16", "python 3.12.3.1 build"):
            self.assertEqual(red(e, line), line + "\n")

    def test_kernel_log_macs_are_hidden(self):
        out = red(engine("standard"), "IN=br-1 MAC=02:42:ac:1c:28:01:aa:bb:cc:dd:ee:ff:08:00 SRC=1.1.1.1")
        self.assertNotIn("aa:bb:cc", out)
        self.assertNotIn("02:42:ac", out)

    def test_learning_hides_a_caught_secret_everywhere_after(self):
        e = engine("secrets")
        red(e, "export DB_PASSWORD=Zq7mXr2vLk9Abc")
        for later in ("connecting with Zq7mXr2vLk9Abc now", "b64 " + base64.b64encode(b"Zq7mXr2vLk9Abc").decode()):
            self.assertNotIn("Zq7mXr2vLk9Abc", red(e, later))
        self.assertEqual(red(e, "a normal line"), "a normal line\n")

    def test_learning_does_not_poison_plain_words(self):
        e = engine("secrets")
        red(e, "password: password")
        red(e, "password=changeme")
        self.assertEqual(red(e, "password_policy: strict and a password field"), "password_policy: strict and a password field\n")

    def test_registered_secrets_in_every_form(self):
        e = engine("secrets", secrets=[b"registeredSECRETvalue1"])
        import urllib.parse
        for form in ("registeredSECRETvalue1", urllib.parse.quote("registeredSECRETvalue1"),
                     base64.b64encode(b"registeredSECRETvalue1").decode(), "x registeredSECRETvalue1 y"):
            self.assertNotIn("registeredSECRETvalue1", red(e, form))

    def test_known_names_any_spelling(self):
        e = engine("standard", known=[b"client-acme"])
        for form in ("client-acme", "ClientAcme", "client_acme", "CLIENT ACME", "client.acme"):
            self.assertNotIn("cme", red(e, "project " + form + " ready").replace("ready", ""), form)

    def test_level1_is_secrets_and_hostname_only_so_known_names_stay_visible(self):
        e = engine("secrets", known=[b"client-acme"], hostnames=["labbox"])
        self.assertEqual(red(e, "client-acme on labbox"), "client-acme on <HOST>\n")
        for lvl in ("standard", "private", "public"):
            self.assertIn("<KNOWN>", red(engine(lvl, known=[b"client-acme"]), "client-acme"), lvl)

    def test_password_hashes_hidden_at_every_level(self):
        hashes = ["$6$rounds=5000$saltsalt$" + "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghi",
                  "$2b$12$" + "abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
                  "$y$j9T$abcdefgh$ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq",
                  "$apr1$abcdefgh$ABCDEFGHIJKLMNOPQRSTUV",
                  "pbkdf2_sha256$600000$saltsalt$ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef=",
                  "{SSHA}ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef=="]
        for lvl in ss.LEVELS:
            e = engine(lvl)
            for h in hashes:
                out = red(e, "user:" + h + ":19000:0")
                self.assertIn("<REDACTED>", out, (lvl, h))
                self.assertNotIn("<HASH>", out, (lvl, h))
                self.assertNotIn(h[4:20], out, (lvl, h))

    def test_shell_dollar_variables_are_not_hashes(self):
        e = engine("secrets")
        line = 'echo $1$HOME_DIR and awk "{print $1$2}" and price $5$ each'
        self.assertEqual(red(e, line), line + "\n")

    def test_hostname_hidden_at_every_level_short_names_only_in_context(self):
        for lvl in ss.LEVELS:
            e = ss.Engine(lvl, hostnames=["labbox"], usernames=[])
            self.assertEqual(red(e, "welcome to labbox now"), "welcome to <HOST> now\n")
        e = ss.Engine("secrets", hostnames=["vm"], usernames=[])
        self.assertEqual(red(e, "vm is a word"), "vm is a word\n")
        self.assertEqual(red(e, "root@vm:~#"), "root@<HOST>:~#\n")

    def test_allow_patterns_quiet_the_random_string_detector_only(self):
        tok = "dGhpcy1pcy1ub3QtYS1zZWNyZXQtYnV0LWxvb2tz"
        loud = red(engine("standard"), "file " + tok)
        self.assertNotIn(tok, loud)
        e = engine("standard", allow=[re.compile(b"^" + re.escape(tok.encode()) + b"$")])
        self.assertIn(tok, red(e, "file " + tok))
        self.assertNotIn(PASSWORD, red(e, "password=%s %s" % (PASSWORD, tok)))

    def test_private_key_blocks_and_public_certificates(self):
        e = engine("secrets")
        key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\nAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\nafter"
        out = red(e, key)
        self.assertNotIn("b3BlbnNz", out)
        self.assertNotIn("AAAABG5v", out)
        self.assertTrue(out.rstrip("\n").endswith("after"))
        cert = "-----BEGIN CERTIFICATE-----\nMIIH0zCCBbugAwIBAgIIXsO3pkN/pOAwDQYJKoZIhvcNAQEFBQAwQjESMBAGA1UE\n-----END CERTIFICATE-----"
        self.assertEqual(red(engine("secrets"), cert), cert + "\n")

    def test_unredact_marker_needs_the_session_nonce(self):
        e = ss.Engine("standard", hostnames=[], usernames=[], nonce="abc123")
        mark = b"\x1eabc123\x1e"
        self.assertEqual(e.redact_line(mark + b"password=Zq7mXr2vLk9\n"), b"password=Zq7mXr2vLk9\n")
        self.assertIn(b"<REDACTED>", e.redact_line(b"\x1ewrong\x1epassword=Zq7mXr2vLk9\n"))

    def test_search_words_in_urls_hidden_from_level_3(self):
        line = 'GET /search?q=my+private+topic&format=json HTTP/1.1'
        self.assertIn("my+private+topic", red(engine("standard"), line))
        self.assertIn("q=<QUERY>&format=json", red(engine("private"), line))


class PortTests(unittest.TestCase):
    HIDDEN = [
        ("listen 5150;", "5150"), ("set $up api:9271;", "9271"), ("set $up queue:80;", ":80"),
        ('- "127.0.0.1:9271:9271"', "9271"), ("- 4172:4172", "4172"), ("docker run -p 8080:80 img", "8080"),
        ("LISTEN 0 4096 127.0.0.1:631 0.0.0.0:*", "631"), ("tcp 0 0 0.0.0.0:22 0.0.0.0:*", "0.0.0.0:22"),
        ("APP_PORT=9271", "9271"), ("port: 5432", "5432"), ("connect to port 22 on host", "port 22"),
        ("curl http://localhost:4455/api", "4455"), ("listen 127.0.0.1:5902;", "5902"),
        ("connect 203.0.114.5:8443", "8443"), ("psql postgresql://u@db:5432/x", "5432"),
    ]
    SAME = ["ts 10:30 and 12:30:45 meeting", "error:404 line:1500 pid:20311 Mon:10",
            "version 3.11.2 and 10.0.0.0/8", "ready in 53 ms", "total 4096 bytes", "id 5432"]

    def test_off_by_default_and_ports_stay_visible(self):
        e = engine("public")
        self.assertEqual(red(e, "listen 5150; api:9271"), "listen 5150; api:9271\n")

    def test_every_port_in_those_places_is_hidden(self):
        for lvl in ss.LEVELS:
            e = engine(lvl, ports=True)
            for text, gone in self.HIDDEN:
                out = red(e, text)
                self.assertNotIn(gone, out.replace("<PORT", ""), "%s / %s -> %s" % (lvl, text, out))
                self.assertIn("<PORT", out)

    def test_ordinary_numbers_are_left_alone(self):
        for lvl in ss.LEVELS:
            e = engine(lvl, ports=True)
            for text in self.SAME:
                self.assertEqual(red(e, text), text + "\n", "%s / %s" % (lvl, text))

    def test_numbered_when_stand_ins_are_on_and_same_port_same_number(self):
        e = engine("standard", ports=True, aliases=True)
        out = red(e, "listen 6143; set $up proxy:80;\nlisten 6288; set $up queue:80;")
        self.assertEqual(out, "listen <PORT-1>; set $up proxy:<PORT-2>;\nlisten <PORT-3>; set $up queue:<PORT-2>;\n")

    def test_idempotent(self):
        for lvl in ss.LEVELS:
            for text, _g in self.HIDDEN:
                once = red(engine(lvl, ports=True), text)
                self.assertEqual(once, red(engine(lvl, ports=True), once.rstrip("\n")), text)


class RobustnessTests(unittest.TestCase):
    BAD = [
        ("1MB of one letter", b"a" * 1000000), ("100k a= pairs", b"a=" * 50000), ("dots", b"." * 100000),
        ("a.a.a.a", b"a." * 50000 + b"!"), ("digits and dots", b"1." * 50000), ("colons", b"1:" * 50000),
        ("hex colons", b"ab:" * 40000), ("password labels", b"password=" * 20000), ("at signs", b"a@" * 50000),
        ("long email", b"a" * 60 + b"@" + b"b." * 50000), ("dashes", b"a-" * 50000), ("slashes", b"ab/" * 50000),
        ("angle brackets", b"<IP>:1 " * 20000), ("colour flood", b"\x1b[31m" * 50000 + b"x"),
        ("ipv6 junk", b"1:2:3:4:5:6:7:" * 10000), ("card digits", b"1 " * 50000), ("uuid-ish", b"abcdef01-" * 20000),
        ("xml tags", b"<a>b</a>" * 20000), ("equals quotes", b'"=\\"' * 30000),
    ]

    def test_no_input_freezes_the_filter(self):
        slow = []
        for name, data in self.BAD:
            for lvl in ss.LEVELS:
                e = engine(lvl, budget=5.0)
                t = time.time()
                e.redact_line(data + b"\n")
                dt = time.time() - t
                if dt > 3.0:
                    slow.append("%s at %s: %.1fs" % (name, lvl, dt))
        self.assertEqual(slow, [])

    def test_a_line_over_its_time_budget_is_withheld_not_shown(self):
        e = engine("standard", budget=0.00001)
        out = e.redact_line(b"x=" * 200000 + b"\n")
        self.assertEqual(out, ss.WITHHELD + b"\n")
        self.assertEqual(engine("standard").redact_line(b"ip 203.0.114.5\n"), b"ip <IP>\n")

    def test_invalid_utf8_does_not_crash(self):
        out = engine("standard").redact_line(b"password=\xff\xfeSecretVal12 \x80\x81\n")
        self.assertIn(b"<REDACTED>", out)

    def test_prompt_with_colours_and_window_title(self):
        e = ss.Engine("standard", hostnames=["labbox"], usernames=[])
        raw = b"\x1b]0;bob@labbox: ~\x07\x1b[32mbob@labbox\x1b[0m:~$ "
        out = e.redact_prompt(raw)
        self.assertNotIn(b"labbox", out)
        self.assertIn(b"\x1b[32m", out)


class SourceTests(unittest.TestCase):
    def test_python_3_6_syntax(self):
        import ast
        with open(fakes.PROGRAM) as f:
            src = f.read()
        try:
            ast.parse(src, feature_version=(3, 6))
        except TypeError:
            self.skipTest("this Python cannot check older syntax")

    def test_no_third_party_imports(self):
        import ast
        with open(fakes.PROGRAM) as f:
            tree = ast.parse(f.read())
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods.update(a.name.split(".")[0] for a in n.names)
            elif isinstance(n, ast.ImportFrom) and n.module:
                mods.add(n.module.split(".")[0])
        std = set(sys.stdlib_module_names) if hasattr(sys, "stdlib_module_names") else None
        if std is None:
            self.skipTest("needs Python 3.10+ to list the standard library")
        self.assertEqual(sorted(m for m in mods if m not in std), [])

    def test_selftest_command_passes(self):
        env = dict(os.environ, HOME=tempfile.mkdtemp())
        r = subprocess.run([sys.executable, fakes.PROGRAM, "--selftest"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(r.returncode, 0, r.stdout.decode())

    def test_history_scrubber_finds_secrets_not_ordinary_commands(self):
        hit = ss._history_hit
        self.assertTrue(hit(b"mysql -u root -pHunter22xyz db", False)[0])
        self.assertTrue(hit(("curl -u bob:%s https://x" % PASSWORD).encode(), False)[0])
        for ok in (b"git commit -m 'fix login'", b"ls -la /etc", b"cd ~/projects && make test", b"git checkout 1fa644d35db41d94e5efaf89fc43c5fa52f8b2b1"):
            self.assertFalse(hit(ok, False)[0], ok)


if __name__ == "__main__":
    unittest.main()
