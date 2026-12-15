"""Output must never vanish without a word (v8.2.5).

A person ran `sudo wipefs`, `sudo blkid -p` and `sudo cryptsetup luksFormat` inside safeshell and saw
nothing: no output, no placeholder, no notice. The cause that could be reproduced: a prompt-start marker with
no prompt-end marker made the stream treat everything after it as "the prompt" and throw it away.

These tests feed the filter the kinds of output those tools print (and break the markers on purpose), cut at
random places with random pauses, and check that every plain line still reaches the screen. A second group
runs a real protected shell in a pseudo-terminal with stand-ins for sudo, blkid, wipefs, parted, fdisk and
cryptsetup, typed in and pasted.

Run:  python3 -m unittest discover -s tests -v
Only fake data is used.
"""
import os
import random
import re
import stat
import tempfile
import time
import unittest

import fakes
import test_terminal as T

ss = fakes.load_safeshell("safeshell_swallow")
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")


def M(kind):
    return b"\x1b]7770;" + kind + b"\x07"


PROMPT = M(b"P") + b"[ss:2] \x1b[1;32mme@<HOST>\x1b[0m:\x1b[1;34m~\x1b[0m$ " + M(b"E")

CORPUS = [
    ["DEVICE OFFSET TYPE    UUID LABEL", "sdb    0x8001 iso9660      Kali Linux amd64 1", "sdb    0x1fe  dos"],
    ['/dev/sdb: BLOCK_SIZE="2048" LABEL="Kali Live" TYPE="iso9660" PTUUID="e98a3fcf" PTTYPE="dos"'],
    ["", "WARNING!", "========", "This will overwrite data on /dev/sdb4 irrevocably.", ""],
    ["Error: Invalid partition table - recursive partition on /dev/sdb."],
    ["Model: VendorCo ProductCode (scsi)", "Disk /dev/sdb: 31.5GB", "Partition Table: unknown", "Disk Flags:"],
    ["NAME SIZE FSTYPE LABEL MOUNTPOINTS", "sdb 29.3G iso9660 Kali Live", "`-sdb4 15.8G crypto_LUKS"],
    ["The device contains 'iso9660' signature and it may remain on the device."],
    ["Mounted /dev/dm-1 at /run/media/me/KaliBackup", "Unmounted /dev/dm-1.", "Locked /dev/sdb3."],
    ["total 0", "-rw-r--r--. 1 me me 0 Dec 15 06:55 test.txt"],
    ["WARNING!", "done", "OK"],
]
PROMPT_ENDS = [b"Are you sure? (Type 'yes' in capital letters): ", b"Command (m for help): ",
               b"Ignore/Cancel? ", b"Enter passphrase for /dev/sdb4: ", b""]


def make_stream(level="2"):
    home = tempfile.mkdtemp(prefix="swhome.")
    old = os.environ.get("HOME")
    os.environ["HOME"] = home
    try:
        return ss.Stream(ss.build_engine("N" * 16, level=level))
    finally:
        if old is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = old


def plain(b):
    return ANSI.sub(b"", b).decode("utf-8", "replace").replace("\r", "")


def run_stream(st, chunks, rng=None, pauses=False):
    shown, now = b"", time.time()
    for c in chunks:
        shown += st.feed(c)
        if pauses and rng and rng.random() < 0.3:
            now += rng.choice([0.05, 0.13, 0.6, 1.2])
            shown += st.maybe_flush(now)
    shown += st.maybe_flush(now + 2) + st.finish()
    return plain(shown)


class StreamLevel(unittest.TestCase):
    def test_prompt_start_without_end_does_not_swallow_output(self):
        """The reproduced bug: P, then output, with no E. Before 8.2.5 the output was thrown away."""
        st = make_stream()
        data = (PROMPT + b"sudo wipefs /dev/sdb\r\n" + M(b"C") + M(b"P")
                + b"DEVICE OFFSET TYPE UUID LABEL\r\nsdb 0x8001 iso9660 Kali\r\n" + PROMPT)
        text = run_stream(st, [data])
        self.assertIn("DEVICE OFFSET TYPE UUID LABEL", text)
        self.assertIn("sdb 0x8001 iso9660 Kali", text)

    def test_command_start_releases_text_held_as_a_prompt(self):
        st = make_stream()
        text = run_stream(st, [PROMPT, b"x\r\n", M(b"P"), b"Error: Invalid partition table\r\n", M(b"C"),
                               b"later\r\n", PROMPT])
        self.assertIn("Error: Invalid partition table", text)
        self.assertIn("later", text)

    def test_a_prompt_that_never_ends_is_shown_after_a_pause(self):
        st = make_stream()
        out = st.feed(M(b"P") + b"This will overwrite data on /dev/sdb3 irrevocably.\r\n")
        self.assertEqual(out, b"")                                  # held for a moment, as a prompt would be
        out = st.maybe_flush(time.time() + 1.2)
        self.assertIn("This will overwrite data on /dev/sdb3 irrevocably.", plain(out))

    def test_half_a_marker_is_not_held_forever(self):
        st = make_stream()
        st.feed(M(b"C"))
        out = st.feed(b"first line\r\nsecond \x1b]7770;")
        later = st.maybe_flush(time.time() + 1.0)
        self.assertIn("first line", plain(out + later))
        self.assertIn("second", plain(out + later))

    def test_half_a_marker_at_the_end_is_shown_when_the_shell_ends(self):
        st = make_stream()
        st.feed(M(b"C"))
        out = st.feed(b"abc\x1b]7770;") + st.finish()
        self.assertIn("abc", plain(out))

    def test_a_command_that_prints_but_shows_nothing_is_announced(self):
        """If some other bug ever makes output disappear, the screen must say so."""
        st = make_stream()
        st._lines = lambda b: b""                                   # simulate a filter that loses everything
        text = run_stream(st, [PROMPT, b"cmd\r\n", M(b"C"), b"hello there\r\nsecond\r\n", PROMPT])
        self.assertIn("safeshell: this command printed", text)

    def test_no_false_alarm_for_normal_commands(self):
        st = make_stream()
        text = run_stream(st, [PROMPT, b"true\r\n", M(b"C"), PROMPT,                        # no output at all
                               b"clear\r\n", M(b"C"), b"\x1b[H\x1b[2J", PROMPT,             # only control codes
                               b"echo hi\r\n", M(b"C"), b"hi\r\n", PROMPT,
                               b"pw\r\n", M(b"C"), b"p=Zq7mXr; echo password=Zq7mXr2vLk9\r\n"[:0]
                               + b"password=Zq7mXr2vLk9\r\n", PROMPT])
        self.assertNotIn("safeshell: this command printed", text)
        self.assertIn("password=<REDACTED>", text)                  # a hidden secret still counts as shown

    def test_hidden_secrets_stay_hidden(self):
        st = make_stream()
        text = run_stream(st, [PROMPT, b"x\r\n", M(b"C"), b"password=Zq7mXr2vLk9\r\n", M(b"P"), b"password=Zq7mXr2vLk9\r\n",
                               PROMPT])
        self.assertNotIn("Zq7mXr2vLk9", text)

    def _fuzz(self, mutate, trials=250):
        lost = []
        for seed in range(trials):
            rng = random.Random(seed)
            parts, expect = [PROMPT, b"sudo thing /dev/sdb\r\n", M(b"C")], []
            for _ in range(rng.randint(1, 3)):
                for ln in rng.choice(CORPUS):
                    parts.append(ln.encode() + b"\r\n")
                    if ln.strip():
                        expect.append(ln)
            tail = rng.choice(PROMPT_ENDS)
            if tail:
                parts.append(tail + b"\r\n")
                expect.append(tail.decode().rstrip())
            data = mutate(b"".join(parts) + b"\x1b]0;me@host:~\x07\x1b[?2004h" + PROMPT)
            chunks, i = [], 0
            while i < len(data):
                n = rng.choice([1, 2, 3, 5, 8, 13, 40, 200, 4096])
                chunks.append(data[i:i + n])
                i += n
            text = run_stream(make_stream(), chunks, rng, pauses=True)
            missing = [e for e in expect if e not in text]
            if missing:
                lost.append((seed, missing[:2]))
        self.assertEqual(lost, [])

    def test_fuzz_well_formed(self):
        self._fuzz(lambda d: d)

    def test_fuzz_missing_command_marker(self):
        self._fuzz(lambda d: d.replace(M(b"C"), b""))

    def test_fuzz_missing_prompt_end_marker(self):
        self._fuzz(lambda d: d.replace(M(b"E"), b"", 1))

    def test_fuzz_prompt_start_mid_command(self):
        self._fuzz(lambda d: d.replace(M(b"C"), M(b"C") + M(b"P"), 1))

    def test_fuzz_prompt_markers_missing(self):
        self._fuzz(lambda d: d.replace(M(b"P"), b"").replace(M(b"E"), b""))


FAKES = {
    "sudo": r"""#!/bin/bash
printf '[sudo] password for me: '; read -rs _p; echo
exec "$@"
""",
    "blkid": r"""#!/bin/bash
printf '/dev/sdb: BLOCK_SIZE="2048" LABEL="Kali Live" TYPE="iso9660" PTUUID="e98a3fcf" PTTYPE="dos" USAGE="filesystem"\n'
""",
    "wipefs": r"""#!/bin/bash
printf 'DEVICE OFFSET TYPE    UUID LABEL\nsdb    0x8001 iso9660      Kali Live\nsdb    0x1fe  dos\n'
""",
    "parted": r"""#!/bin/bash
trap 'echo' INT
echo "Error: Invalid partition table - recursive partition on $1." >&2
printf 'Ignore/Cancel? '
read -r a
echo
printf 'Model: VendorCo ProductCode (scsi)\nDisk %s: 31.5GB\nPartition Table: unknown\n' "$1"
""",
    "cryptsetup": r"""#!/bin/bash
printf '\nWARNING!\n========\nThis will overwrite data on %s irrevocably.\n\nAre you sure? (Type '"'"'yes'"'"' in capital letters): ' "$2"
read -r a
printf 'Enter passphrase for %s: ' "$2"; read -rs p1; echo
printf 'Verify passphrase: '; read -rs p2; echo
""",
    "fdisk": r"""#!/bin/bash
printf '\nWelcome to fdisk.\n\033[31mThe device contains an iso9660 signature and it may remain.\033[0m\n\n'
while true; do
  printf 'Command (m for help): '
  read -r c || exit 0
  case "$c" in
    p) printf 'Disk %s: 29.3 GiB\nDevice Boot Start End\n/dev/sdb1 * 64 11589479\n\n' "$1";;
    n) printf 'Partition type\n   p   primary (2 primary, 0 extended, 2 free)\nSelect (default p): '; read -r x; echo;;
    q) exit 0;;
    *) printf '%s: unknown command\n' "$c";;
  esac
done
""",
}


class RealTerminal(unittest.TestCase):
    """A real protected bash in a pseudo-terminal, with stand-ins for the disk tools."""

    @classmethod
    def setUpClass(cls):
        if not T.have("/bin/bash"):
            raise unittest.SkipTest("/bin/bash not installed")
        cls.bin = tempfile.mkdtemp(prefix="swbin.")
        for name, body in FAKES.items():
            path = os.path.join(cls.bin, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.bin, ignore_errors=True)

    def session(self, level="2", rc=None, extra=None):
        env = {"PATH": self.bin + os.pathsep + os.environ["PATH"]}
        if rc:
            home = tempfile.mkdtemp(prefix="swrc.")
            with open(os.path.join(home, ".bashrc"), "w") as f:
                f.write(rc)
            env["HOME"] = home
        env.update(extra or {})
        s = T.Session("/bin/bash", level=level, extra_env=env)
        self.addCleanup(s.close)
        return s

    def ask(self, s, command, typed=(), paste=False, wait=1.2):
        pos = s.mark()
        if paste:
            s.send("\x1b[200~" + command + "\x1b[201~", 0.3)
            s.send("\n", wait)
        else:
            s.send(command + "\n", wait)
        if "[sudo] password" in s.since(pos):
            s.send("pw\n", wait)
        for text in typed:
            s.send(text, 0.8)
        s.pump(0.6)
        return s.since(pos)

    def test_disk_tools_through_sudo_show_their_output(self):
        for level in ("1", "2", "3", "4"):
            s = self.session(level)
            out = self.ask(s, "sudo wipefs /dev/sdb")
            self.assertIn("DEVICE OFFSET TYPE", out, level)
            self.assertIn("iso9660", out, level)
            self.assertIn("dos", out, level)
            out = self.ask(s, "sudo blkid -p /dev/sdb")
            self.assertIn("TYPE=", out, level)
            self.assertIn("iso9660", out, level)

    def test_prompts_with_no_newline_are_shown(self):
        s = self.session()
        out = self.ask(s, "sudo cryptsetup luksFormat /dev/sdb4", typed=["YES\n", "hunter22\n", "hunter22\n"])
        for needle in ("WARNING!", "irrevocably", "Are you sure?", "Enter passphrase for /dev/sdb4:",
                       "Verify passphrase:"):
            self.assertIn(needle, out)
        self.assertNotIn("hunter22", out)                    # what you type at a password prompt never shows

    def test_error_line_before_a_prompt_is_shown(self):
        s = self.session()
        out = self.ask(s, "sudo parted /dev/sdb", typed=["\n"])
        self.assertIn("Error: Invalid partition table", out)
        self.assertIn("Ignore/Cancel?", out)
        self.assertIn("Partition Table: unknown", out)

    def test_interactive_fdisk_style_session(self):
        s = self.session()
        out = self.ask(s, "sudo fdisk /dev/sdb", typed=["p\n", "n\n", "\n", "q\n"])
        self.assertIn("The device contains an iso9660 signature", out)
        self.assertIn("Command (m for help):", out)
        self.assertIn("/dev/sdb1", out)
        self.assertIn("Partition type", out)

    def test_pasted_commands_show_output(self):
        s = self.session()
        out = self.ask(s, "sudo wipefs /dev/sdb", paste=True)
        self.assertIn("DEVICE OFFSET TYPE", out)

    def test_two_pasted_lines_show_both_outputs(self):
        s = self.session()
        out = self.ask(s, "blkid -p /dev/sdb\nwipefs /dev/sdb", paste=True, wait=2.0)
        self.assertIn("TYPE=", out)
        self.assertIn("DEVICE OFFSET TYPE", out)

    def test_title_setting_prompt_hooks_do_not_hide_output(self):
        rc = ("PS1='\\[\\e[1;32m\\]\\u@\\h\\[\\e[0m\\]:\\w\\$ '\n"
              "PROMPT_COMMAND='printf \"\\033]0;%s@%s\\007\" \"${USER}\" \"${HOSTNAME%%.*}\"'\n")
        s = self.session(rc=rc)
        for _ in range(3):
            out = self.ask(s, "sudo wipefs /dev/sdb", paste=True)
            self.assertIn("DEVICE OFFSET TYPE", out)

    def test_prompt_that_is_redrawn_while_a_command_runs(self):
        """A window resize while a command runs must not hide what the command prints next."""
        import fcntl
        import struct
        import termios
        s = self.session()
        pos = s.mark()
        s.send("sleep 1; echo after-the-resize\n", 0.4)
        fcntl.ioctl(s.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 90, 0, 0))
        s.pump(2.0)
        self.assertIn("after-the-resize", s.since(pos))

    def test_nothing_after_a_command_with_no_output_is_lost(self):
        s = self.session()
        self.ask(s, "true")
        out = self.ask(s, "echo still-here")
        self.assertIn("still-here", out)
        self.assertNotIn("safeshell: this command printed", out)

    def test_unredact_with_no_output_is_not_a_false_alarm(self):
        s = self.session()
        out = self.ask(s, "true | unredact")
        self.assertNotIn("safeshell: this command printed", out)

    def test_debug_trace_records_decisions_but_never_the_text(self):
        log = os.path.join(tempfile.mkdtemp(prefix="swlog."), "trace.log")
        s = self.session(extra={"SAFESHELL_DEBUG": log})
        self.ask(s, "echo needle-text-that-must-not-be-logged")
        self.assertTrue(os.path.exists(log))
        data = open(log).read()
        self.assertIn("marker-P", data)
        self.assertIn("marker-C", data)
        self.assertNotIn("needle-text", data)
        self.assertEqual(stat.S_IMODE(os.stat(log).st_mode), 0o600)


class FilterPipe(unittest.TestCase):
    def test_filter_piped_to_head_is_quiet(self):
        """`safeshell --filter | head -n 1` must not print a Python 'Broken pipe' message."""
        import subprocess
        here = os.path.dirname(os.path.abspath(__file__))
        exe = os.path.join(os.path.dirname(here), "bin", "safeshell")
        home = tempfile.mkdtemp(prefix="swpipe.")
        r = subprocess.run("seq 1 400000 | python3 -I %s --filter | head -n 1" % exe, shell=True,
                           capture_output=True, env=dict(os.environ, HOME=home), timeout=120)
        self.assertEqual(r.stdout.strip(), b"1")
        self.assertNotIn(b"BrokenPipe", r.stderr)


if __name__ == "__main__":
    unittest.main()
