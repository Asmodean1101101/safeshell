"""The protected shell must not inherit Python's ignored SIGPIPE (`cmd | head` printed 'Broken pipe')."""
import os
import pty
import re
import select
import shutil
import sys
import tempfile
import time
import unittest

import fakes


def ignored_sigpipe(shell):
    home = tempfile.mkdtemp()
    env = dict(os.environ, HOME=home, XDG_CONFIG_HOME=home + "/.config", SHELL=shell, TERM="xterm")
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(sys.executable, [sys.executable, fakes.PROGRAM], env)
    buf = b""

    def rd(t):
        nonlocal buf
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try:
                    buf += os.read(fd, 65536)
                except OSError:
                    return
    rd(2.5)
    os.write(fd, b"echo MASK=$(grep SigIgn /proc/$$/status | cut -f2)=END\n")
    rd(1.5)
    os.write(fd, b"exit\n")
    rd(0.5)
    m = re.findall(rb"MASK=([0-9a-f]+)=END", buf)
    return bool(int(m[-1], 16) & (1 << 12)) if m else None


class SigpipeTests(unittest.TestCase):
    @unittest.skipUnless(os.path.exists("/proc/self/status"), "needs /proc")
    def test_bash_session_does_not_ignore_sigpipe(self):
        self.assertIs(ignored_sigpipe("/bin/bash"), False)

    @unittest.skipUnless(os.path.exists("/proc/self/status") and shutil.which("dash"), "needs /proc and dash")
    def test_dash_session_does_not_ignore_sigpipe(self):
        self.assertIs(ignored_sigpipe(shutil.which("dash")), False)


if __name__ == "__main__":
    unittest.main()
