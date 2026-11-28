"""Tests that run a real protected shell inside a pseudo-terminal.

Run:  python3 -m unittest discover -s tests -v
Only fake secrets are used, and every test gets its own throwaway HOME.
"""
import os
import pty
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import fakes

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")


class Session(object):
    """Starts `safeshell` in a pty and lets a test type into it and read what a person would see."""

    def __init__(self, shell, level="2", extra_env=None, prompt="[ss:"):
        self.home = tempfile.mkdtemp(prefix="sstest.")
        self.env = dict(os.environ, HOME=self.home, SHELL=shell, TERM="xterm", LANG="C.UTF-8")
        self.env.pop("ZDOTDIR", None)
        self.env.pop("PROMPT_COMMAND", None)
        self.env["PS1"] = "$ "
        self.env.update(extra_env or {})
        self.run_cli("--level", level)
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execvpe(sys.executable, [sys.executable, fakes.PROGRAM], self.env)
        self.raw = b""
        self.stamps = []
        self.status = None
        self.pump(2.0)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, fakes.PROGRAM] + list(args), env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def pump(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if not r:
                continue
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                return
            if not data:
                return
            self.raw += data
            self.stamps.append((time.time(), data))

    def send(self, text, wait=0.7):
        os.write(self.fd, text.encode())
        self.pump(wait)

    def mark(self):
        return len(self.raw)

    def since(self, pos):
        return ANSI.sub("", self.raw[pos:].decode("utf-8", "replace")).replace("\r", "")

    def text(self):
        return self.since(0)

    def close(self):
        try:
            os.write(self.fd, b"\x03exit\n")
        except OSError:
            pass
        self.pump(0.8)
        try:
            pid, st = os.waitpid(self.pid, os.WNOHANG)
            if pid == 0:
                os.kill(self.pid, 9)
                _, st = os.waitpid(self.pid, 0)
            self.status = os.WEXITSTATUS(st) if os.WIFEXITED(st) else -1
        except OSError:
            pass
        try:
            os.close(self.fd)
        except OSError:
            pass
        shutil.rmtree(self.home, ignore_errors=True)

    def output_of(self, command):
        """What the screen showed as the answer to one command (typed echo and prompt removed)."""
        pos = self.mark()
        self.send(command + "\n")
        lines = self.since(pos).split("\n")
        return "\n".join(l for l in lines[1:] if "[ss:" not in l).strip()


def have(shell):
    return os.path.exists(shell)


class BashTests(unittest.TestCase):
    SHELL = "/bin/bash"

    @classmethod
    def setUpClass(cls):
        if not have(cls.SHELL):
            raise unittest.SkipTest("%s not installed" % cls.SHELL)

    def setUp(self):
        self.s = Session(self.SHELL)
        self.addCleanup(self.s.close)

    def test_banner_prompt_and_markers(self):
        t = self.s.text()
        self.assertIn("safeshell %s" % fakes.load_safeshell().VERSION, t)
        self.assertIn("[ss:2]", t)
        self.assertNotIn("7770", self.s.raw.decode("utf-8", "replace"))

    def test_output_is_filtered(self):
        self.assertEqual(self.s.output_of("p=Zq7mXr; echo password=${p}2vLk9"), "password=<REDACTED>")
        self.assertEqual(self.s.output_of("echo from 203.0.114.5 mail bob@corp.test"), "from <IP> mail <EMAIL>")
        self.assertEqual(self.s.output_of("echo version 10.0.19.1 and pass: 12"), "version 10.0.19.1 and pass: 12")

    def test_hostname_hidden_in_prompt_and_output(self):
        host = socket.gethostname().split(".")[0]
        s = Session(self.SHELL, extra_env={"HOSTNAME": "labbox-77"})
        self.addCleanup(s.close)
        s.send("echo host=labbox-77\n")
        self.assertNotIn("labbox-77", s.text().replace("echo host=labbox-77", ""))
        del host

    def test_secret_command_and_learning_from_typing(self):
        self.s.send("secret MYTOK\n", 0.5)
        pos = self.s.mark()
        self.s.send("Hunter99topsecret\n")
        self.assertNotIn("Hunter99", self.s.since(pos))             # the value is never echoed
        self.assertEqual(self.s.output_of("echo got:$MYTOK"), "got:<REDACTED>")
        self.s.send("export DB_PASSWORD=Zq7mXr2vLk9Abc\n")
        self.assertEqual(self.s.output_of("echo $DB_PASSWORD"), "<REDACTED>")

    def test_unredact_shows_one_command_raw(self):
        self.assertEqual(self.s.output_of("echo 'secret=ABCdef12345xyz' | unredact"), "secret=ABCdef12345xyz")
        self.assertEqual(self.s.output_of("echo 'secret=ABCdef12345xyz'"), "secret=<REDACTED>")

    def test_output_streams_instead_of_arriving_at_the_end(self):
        pos, t0 = self.s.mark(), time.time()
        self.s.send("for w in alpha beta gamma delta; do printf '%s ' $w; sleep 0.4; done; echo done\n", 2.8)
        arrivals = [t for t, d in self.s.stamps if t > t0 and re.search(rb"alpha|beta|gamma|delta", d)]
        self.assertGreaterEqual(len(arrivals), 3, "words should show up as they are printed")
        self.assertIn("alpha beta gamma delta done", self.s.since(pos))

    def test_a_secret_arriving_in_pieces_is_still_hidden(self):
        pos = self.s.mark()
        self.s.send("printf 'password='; sleep 0.5; printf 'Zq7mXr2'; sleep 0.5; printf 'vLk9Abc\\n'\n", 2.5)
        self.assertNotIn("Zq7mXr2", self.s.since(pos).split("\n", 1)[1])

    def test_progress_bar_style_output_and_big_output(self):
        out = self.s.output_of("printf 'a 10%%\\ra 50%%\\ra 100%%\\n'")
        self.assertIn("100%", out)
        pos = self.s.mark()
        t = time.time()
        self.s.send("seq 1 20000 | tail -n 3\n", 3.0)
        self.assertIn("20000", self.s.since(pos))
        self.assertLess(time.time() - t, 8)

    def test_full_screen_programs_pass_through_and_filtering_comes_back(self):
        self.s.send("printf '\\033[?1049h SCREEN-TEXT \\033[?1049l'\n")
        self.assertIn("SCREEN-TEXT", self.s.text())               # known limit: not filtered (see SECURITY.md)
        self.assertEqual(self.s.output_of("echo ip 203.0.114.5"), "ip <IP>")

    def test_ctrl_c_and_exit_code(self):
        self.s.send("sleep 30\n", 0.4)
        self.s.send("\x03", 0.6)
        self.assertEqual(self.s.output_of("echo alive"), "alive")
        self.s.send("exit 3\n", 1.0)
        self.s.pump(0.5)
        _, st = os.waitpid(self.s.pid, 0)
        self.assertEqual(os.WEXITSTATUS(st), 3)
        self.s.pid = -1

    def test_nested_safeshell_is_refused(self):
        out = self.s.output_of("%s %s" % (sys.executable, fakes.PROGRAM))
        self.assertIn("already inside safeshell", out)

    def test_changing_the_level_applies_to_the_running_session(self):
        self.assertIn("build.acme-secret.net", self.s.output_of("echo see https://build.acme-secret.net/x"))
        self.s.run_cli("--level", "4")
        time.sleep(1.6)
        self.assertNotIn("acme-secret", self.s.output_of("echo see https://build.acme-secret.net/x"))

    def test_prompt_tag_and_names_follow_a_level_change(self):
        self.assertIn("[ss:2]", self.s.text())
        pos = self.s.mark()
        self.s.send("%s %s --level 4\n" % (sys.executable, fakes.PROGRAM), 1.2)          # typed inside, no waiting before the next prompt
        self.assertIn("[ss:4]", self.s.since(pos).split("--level 4", 1)[-1])
        pos = self.s.mark()
        self.s.send("\n")
        self.assertIn("[ss:4]", self.s.since(pos))
        self.assertNotIn("[ss:2]", self.s.since(pos))
        self.s.run_cli("--level", "1")
        time.sleep(1.6)
        pos = self.s.mark()
        self.s.send("\n")
        self.assertIn("[ss:1]", self.s.since(pos))

    def test_setup_run_inside_switches_the_running_session_at_once(self):
        self.s.send("%s %s --setup\n" % (sys.executable, fakes.PROGRAM), 1.0)
        for answer in ("3", "", "y", "y"):
            self.s.send(answer + "\n", 0.5)
        self.s.pump(1.0)
        pos = self.s.mark()
        self.s.send("\n")
        self.assertIn("[ss:3]", self.s.since(pos))
        self.assertEqual(self.s.output_of("echo a 203.0.114.5 b 203.0.114.6 c 203.0.114.5"), "a <IP-1> b <IP-2> c <IP-1>")
        self.assertEqual(self.s.output_of("echo 'listen 6143; api:9271'"), "listen <PORT-1>; api:<PORT-2>")

    def test_ports_command_applies_to_the_next_prompt(self):
        self.s.send("%s %s --ports on\n" % (sys.executable, fakes.PROGRAM), 1.0)
        self.assertEqual(self.s.output_of("echo 'curl http://localhost:4455/x'"), "curl http://localhost:<PORT>/x")
        self.s.send("%s %s --ports off\n" % (sys.executable, fakes.PROGRAM), 1.0)
        self.assertEqual(self.s.output_of("echo 'curl http://localhost:4455/x'"), "curl http://localhost:4455/x")

    def test_status_says_protected_inside_only(self):
        self.assertIn("protected now : yes", self.s.output_of("%s %s --status" % (sys.executable, fakes.PROGRAM)))
        self.assertIn("protected now : no", self.s.run_cli("--status").stdout.decode())


class ZshTests(BashTests):
    SHELL = "/usr/bin/zsh"

    def test_banner_prompt_and_markers(self):
        t = self.s.text()
        self.assertIn("[ss:2]", t)
        self.assertNotIn("7770", self.s.raw.decode("utf-8", "replace"))

    def test_progress_bar_style_output_and_big_output(self):
        pos = self.s.mark()
        self.s.send("seq 1 20000 | tail -n 3\n", 3.0)
        self.assertIn("20000", self.s.since(pos))


class DashTests(unittest.TestCase):
    """A shell without hooks: still filtered, with rougher prompt and typing."""

    def setUp(self):
        if not have("/bin/dash"):
            self.skipTest("dash not installed")
        self.s = Session("/bin/dash")
        self.addCleanup(self.s.close)

    def test_warns_and_still_filters(self):
        self.assertIn("not fully supported", self.s.text())
        pos = self.s.mark()
        self.s.send("p=Zq7mXr; echo password=${p}2vLk9\n")
        self.s.send("echo from 203.0.114.5\n")
        shown = self.s.since(pos)
        self.assertNotIn("Zq7mXr2vLk9", shown)
        self.assertNotIn("203.0.114.5", shown)
        self.assertIn("password=<REDACTED>", shown)

    def test_unredact_works_through_the_path_shim(self):
        self.s.send("echo 'secret=ABCdef12345xyz' | unredact\n")
        self.assertIn("secret=ABCdef12345xyz", self.s.text().split("unredact", 1)[-1])


if __name__ == "__main__":
    unittest.main()
