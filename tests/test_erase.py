"""Tests for --historyerase: it must overwrite the old bytes in place, aim at what you pick, and leave the rest alone.

Run:  python3 -m unittest discover -s tests -v
"""
import contextlib
import errno
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import fakes

ss = fakes.load_safeshell()
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "safeshell")


def run(home, *args, histfile=None):
    env = dict(os.environ, HOME=home)
    env.pop("HISTFILE", None)
    env.pop("SAFESHELL_HISTFILE", None)
    if histfile:
        env["SAFESHELL_HISTFILE"] = histfile
    return subprocess.run([sys.executable, BIN, "--historyerase"] + list(args), env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.home = self.d.name
        self.hist = os.path.join(self.home, ".bash_history")

    def tearDown(self):
        self.d.cleanup()

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(text.encode())

    def read(self, path):
        with open(path, "rb") as f:
            return f.read().decode()


class ScrubPrimitive(Base):
    def test_overwrites_only_from_the_offset_twice_then_cuts(self):
        self.write(self.hist, "keep one\nkeep two\nSECRET=abc\nSECRET=def\n")
        size = os.path.getsize(self.hist)
        offset = len("keep one\nkeep two\n")
        writes, real = [], os.pwrite

        def spy(fd, data, pos):
            writes.append((pos, len(data), set(data) == {0}))
            return real(fd, data, pos)
        os.pwrite = spy
        try:
            ss._scrub_replace(self.hist, offset, size, b"")
        finally:
            os.pwrite = real
        self.assertEqual(len(writes), 2)                                    # random pass, then zero pass
        self.assertEqual([w[:2] for w in writes], [(offset, size - offset)] * 2)
        self.assertFalse(writes[0][2])                                      # first pass is not zeros
        self.assertTrue(writes[1][2])                                       # second pass is zeros
        self.assertEqual(self.read(self.hist), "keep one\nkeep two\n")      # the head is untouched

    def test_spans_overwrite_only_the_removed_bytes_and_keep_everything_else_even_if_interrupted(self):
        self.write(self.hist, "keep1\nSECRET\nkeep2\nkeep3\n")
        size = os.path.getsize(self.hist)
        spans = [(6, 13)]                                                   # the line "SECRET\n"
        real, seen = os.ftruncate, {}

        def stop(fd, n):                                                    # simulate dying after the scrub passes
            with open(self.hist, "rb") as f:
                seen["bytes"] = f.read()
            raise KeyboardInterrupt
        os.ftruncate = stop
        try:
            with self.assertRaises(KeyboardInterrupt):
                ss._scrub_replace(self.hist, 6, size, b"keep2\nkeep3\n", spans)
        finally:
            os.ftruncate = real
        b = seen["bytes"]
        self.assertNotIn(b"SECRET", b)
        self.assertEqual(b[:18], b"keep1\nkeep2\nkeep3\n")                    # every kept line is present, in order

    def test_refuses_when_the_file_changed(self):
        self.write(self.hist, "abc\n")
        with self.assertRaises(OSError) as cm:
            ss._scrub_replace(self.hist, 0, 999)
        self.assertEqual(cm.exception.errno, errno.EBUSY)
        self.assertEqual(self.read(self.hist), "abc\n")

    def test_refuses_a_symlink_and_a_directory(self):
        self.write(self.hist, "abc\n")
        link = os.path.join(self.home, "link")
        os.symlink(self.hist, link)
        with self.assertRaises(OSError):
            ss._scrub_replace(link, 0, 4)
        with self.assertRaises(OSError):
            ss._scrub_replace(self.home, 0, 0)

    def test_new_tail_is_written_back_and_old_bytes_are_gone_from_the_file(self):
        self.write(self.hist, "a\nSECRETSECRET\nb\n")
        size = os.path.getsize(self.hist)
        ss._scrub_replace(self.hist, 2, size, b"b\n")
        self.assertEqual(self.read(self.hist), "a\nb\n")
        with open(self.hist, "rb") as f:
            self.assertNotIn(b"SECRET", f.read())


class Targeting(Base):
    def test_last_n_lines(self):
        self.write(self.hist, "one\ntwo\nthree\nfour\n")
        r = run(self.home, "2", "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(self.hist), "one\ntwo\n")

    def test_last_n_takes_its_timestamp_line_with_it(self):
        self.write(self.hist, "#1700000001\none\n#1700000002\ntwo\n")
        r = run(self.home, "1", "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(self.hist), "#1700000001\none\n")

    def test_match_removes_only_lines_with_the_text_and_keeps_order(self):
        self.write(self.hist, "ls\nexport AWS_SECRET=x\ncd /tmp\nAWS_SECRET again\npwd\n")
        r = run(self.home, "--match", "AWS_SECRET", "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(self.hist), "ls\ncd /tmp\npwd\n")

    def test_the_overwritten_spans_are_exactly_the_removed_lines_with_their_newlines(self):
        text = "keep\nSECRET a\nSECRET b\nmid\nSECRET c\nend\n"
        self.write(self.hist, text)
        seen, real = {}, ss._scrub_replace

        def spy(path, offset, old_size, new_tail=b"", spans=None):
            seen["spans"] = spans
            return real(path, offset, old_size, new_tail, spans)
        ss._scrub_replace = spy
        try:
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
                ss._erase_some(self.hist, None, "SECRET", True)
        finally:
            ss._scrub_replace = real
        b = text.encode()
        self.assertEqual([b[lo:hi] for lo, hi in seen["spans"]], [b"SECRET a\nSECRET b\n", b"SECRET c\n"])
        self.assertEqual(self.read(self.hist), "keep\nmid\nend\n")

    def test_match_text_is_not_searched_in_timestamp_lines(self):
        self.write(self.hist, "#1700000001\nls\n#1700000002\npwd\n")
        r = run(self.home, "--match", "1700000001", "--yes")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.read(self.hist), "#1700000001\nls\n#1700000002\npwd\n")

    def test_match_with_nothing_found_changes_nothing(self):
        self.write(self.hist, "ls\npwd\n")
        r = run(self.home, "--match", "nope", "--yes")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.read(self.hist), "ls\npwd\n")

    def test_file_option_aims_at_another_file_and_leaves_bash_history_alone(self):
        other = os.path.join(self.home, ".python_history")
        self.write(self.hist, "ls\n")
        self.write(other, "import os\nsecret = 1\n")
        r = run(self.home, "1", "--file", other, "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(other), "import os\n")
        self.assertEqual(self.read(self.hist), "ls\n")

    def test_no_number_and_no_match_empties_only_the_one_file(self):
        other = os.path.join(self.home, ".python_history")
        self.write(self.hist, "ls\npwd\n")
        self.write(other, "x\n")
        r = run(self.home, "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(self.hist), "")
        self.assertEqual(self.read(other), "x\n")

    def test_number_and_match_together_are_refused(self):
        self.write(self.hist, "ls\n")
        self.assertEqual(run(self.home, "2", "--match", "x", "--yes").returncode, 2)
        self.assertEqual(self.read(self.hist), "ls\n")

    def test_an_option_must_not_swallow_the_next_option_as_its_value(self):
        self.write(self.hist, "ls\nexport A=1\n")
        for args in (["--match", "--yes"], ["--file", "--yes"], ["--yes", "--match"], ["--match", "--shredall"]):
            r = run(self.home, *args)
            self.assertEqual(r.returncode, 2, args)
        self.assertEqual(self.read(self.hist), "ls\nexport A=1\n")

    def test_without_a_terminal_and_without_yes_nothing_happens(self):
        self.write(self.hist, "ls\n")
        r = run(self.home, "1")
        self.assertEqual(r.returncode, 10)
        self.assertEqual(self.read(self.hist), "ls\n")

    def test_histfile_variable_is_honoured(self):
        alt = os.path.join(self.home, "alt_history")
        self.write(alt, "a\nb\n")
        self.assertEqual(run(self.home, "1", "--yes", histfile=alt).returncode, 0)
        self.assertEqual(self.read(alt), "a\n")


class ShredAll(Base):
    FILES = (".bash_history", ".python_history", ".node_repl_history", ".mysql_history", ".psql_history",
             ".sqlite_history", ".rediscli_history", ".lesshst", ".zsh_history", ".local/share/fish/fish_history")

    def test_every_history_file_is_emptied_and_other_files_survive(self):
        for f in self.FILES:
            self.write(os.path.join(self.home, f), "secret line in %s\n" % f)
        keep = os.path.join(self.home, ".bashrc")
        self.write(keep, "alias ll=ls\n")
        r = run(self.home, "--shredall", "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        for f in self.FILES:
            self.assertEqual(os.path.getsize(os.path.join(self.home, f)), 0, f)
        self.assertEqual(self.read(keep), "alias ll=ls\n")

    def test_old_all_option_is_refused_with_a_pointer(self):
        self.write(self.hist, "ls\n")
        r = run(self.home, "--all", "--yes")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--shredall", r.stderr)
        self.assertEqual(self.read(self.hist), "ls\n")

    def test_shredall_takes_no_aim(self):
        self.write(self.hist, "ls\n")
        for extra in (["3"], ["--match", "x"], ["--file", self.hist]):
            self.assertEqual(run(self.home, "--shredall", "--yes", *extra).returncode, 2)
        self.assertEqual(self.read(self.hist), "ls\n")

    def test_nothing_to_erase_is_not_an_error(self):
        self.assertEqual(run(self.home, "--shredall", "--yes").returncode, 0)

    def test_report_mentions_backups_and_the_passes(self):
        self.write(self.hist, "ls\n")
        r = run(self.home, "--shredall", "--yes")
        self.assertIn("random bytes, then zeros", r.stdout)
        self.assertIn("Backups and snapshots", r.stdout)


class DiskNotes(unittest.TestCase):
    def test_copy_on_write_filesystem_is_called_out(self):
        real = ss._fs_type
        ss._fs_type = lambda p: "btrfs"
        try:
            notes = ss._scrub_notes(["/x"])
        finally:
            ss._fs_type = real
        self.assertTrue(any("copy-on-write" in n for n in notes))

    def test_plain_ext4_gets_only_the_backup_note(self):
        real_fs, real_ssd = ss._fs_type, ss._is_ssd
        ss._fs_type, ss._is_ssd = (lambda p: "ext4"), (lambda p: False)
        try:
            notes = ss._scrub_notes(["/x"])
        finally:
            ss._fs_type, ss._is_ssd = real_fs, real_ssd
        self.assertEqual(len(notes), 1)
        self.assertIn("Backups", notes[0])


FISH = ("- cmd: ls\n  when: 1700000001\n- cmd: export TOKEN=abc123\n  when: 1700000002\n  paths:\n    - /home/u/.env\n"
        "- cmd: cd /tmp\n  when: 1700000003\n  paths:\n    - /tmp\n")
ZSH = (": 1700000001:0;ls\n: 1700000002:0;echo one \\\n  two \\\n  three TOKEN\n: 1700000003:0;pwd\n")


class MultiLineHistories(Base):
    def setUp(self):
        super().setUp()
        self.fish = os.path.join(self.home, ".local/share/fish/fish_history")
        self.zsh = os.path.join(self.home, ".zsh_history")

    def test_kinds_and_records(self):
        self.assertEqual(ss._hist_kind("/x/fish_history", [b"anything"]), "fish")
        self.assertEqual(ss._hist_kind("/x/h", [b"- cmd: ls", b"  when: 1"]), "fish")
        self.assertEqual(ss._hist_kind("/x/zsh_history", [b""]), "zsh")
        self.assertEqual(ss._hist_kind("/x/h", [b": 1700000000:0;ls"]), "zsh")
        self.assertEqual(ss._hist_kind("/x/.bash_history", [b"ls"]), "bash")
        self.assertEqual(ss._records(FISH.encode().split(b"\n"), "fish"), [[0, 1], [2, 3, 4, 5], [6, 7, 8, 9]])
        self.assertEqual(ss._records(ZSH.encode().split(b"\n"), "zsh"), [[0], [1, 2, 3], [4]])
        self.assertEqual(ss._records([b"#1700000001", b"ls", b"", b"#1700000002", b"", b"pwd"], "bash"), [[0, 1], [5]])
        self.assertEqual(ss._records([b"a\\\\", b"b"], "zsh"), [[0], [1]])                       # two backslashes do not continue

    def test_fish_last_entry_goes_whole(self):
        self.write(self.fish, FISH)
        self.assertEqual(run(self.home, "1", "--file", self.fish, "--yes").returncode, 0)
        self.assertEqual(self.read(self.fish), FISH.split("- cmd: cd /tmp")[0])

    def test_fish_match_removes_the_whole_entry_including_its_paths(self):
        self.write(self.fish, FISH)
        self.assertEqual(run(self.home, "--match", "TOKEN", "--file", self.fish, "--yes").returncode, 0)
        out = self.read(self.fish)
        self.assertNotIn("TOKEN", out)
        self.assertNotIn(".env", out)
        self.assertEqual(out, FISH.replace("- cmd: export TOKEN=abc123\n  when: 1700000002\n  paths:\n    - /home/u/.env\n", ""))

    def test_zsh_multiline_command_goes_whole(self):
        self.write(self.zsh, ZSH)
        self.assertEqual(run(self.home, "--match", "TOKEN", "--file", self.zsh, "--yes").returncode, 0)
        self.assertEqual(self.read(self.zsh), ": 1700000001:0;ls\n: 1700000003:0;pwd\n")

    def test_zsh_last_two_entries(self):
        self.write(self.zsh, ZSH)
        self.assertEqual(run(self.home, "2", "--file", self.zsh, "--yes").returncode, 0)
        self.assertEqual(self.read(self.zsh), ": 1700000001:0;ls\n")

    def test_preview_says_when_an_entry_has_more_lines(self):
        self.write(self.fish, FISH)
        r = run(self.home, "--match", "TOKEN", "--file", self.fish, "--yes")
        self.assertIn("more line(s)", r.stdout)


class DeleteOverwrites(Base):
    def test_delete_removes_secret_lines_and_overwrites_only_them(self):
        self.write(self.hist, "ls\nexport API_KEY=sk_live_abcdefghijklmnop1234\npwd\n")
        seen, real = {}, ss._scrub_replace

        def spy(path, offset, old_size, new_tail=b"", spans=None):
            seen["spans"] = spans
            return real(path, offset, old_size, new_tail, spans)
        ss._scrub_replace = spy
        env = dict(os.environ, HOME=self.home)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                old = os.environ.get("HOME")
                os.environ["HOME"] = self.home
                try:
                    with self.assertRaises(SystemExit) as cm:
                        ss.cmd_delete(["--yes", self.hist])
                finally:
                    os.environ["HOME"] = old
        finally:
            ss._scrub_replace = real
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(self.read(self.hist), "ls\npwd\n")
        self.assertEqual(len(seen["spans"]), 1)
        self.assertEqual(seen["spans"][0], (3, 3 + len("export API_KEY=sk_live_abcdefghijklmnop1234\n")))
        del env

    def test_delete_via_the_command_line(self):
        self.write(self.hist, "ls\nexport API_KEY=sk_live_abcdefghijklmnop1234\npwd\n")
        env = dict(os.environ, HOME=self.home)
        r = subprocess.run([sys.executable, BIN, "--delete", "--yes", self.hist], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(self.hist), "ls\npwd\n")
        self.assertIn("Overwrote and deleted 1 entry", r.stdout)
        self.assertFalse(os.path.exists(self.hist + ".safeshell.tmp"))

    def test_delete_removes_a_whole_fish_entry(self):
        fish = os.path.join(self.home, "fish_history")
        self.write(fish, "- cmd: ls\n  when: 1\n- cmd: export API_KEY=sk_live_abcdefghijklmnop1234\n  when: 2\n  paths:\n    - /x\n- cmd: pwd\n  when: 3\n")
        r = subprocess.run([sys.executable, BIN, "--delete", "--yes", fish], env=dict(os.environ, HOME=self.home), stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(fish), "- cmd: ls\n  when: 1\n- cmd: pwd\n  when: 3\n")

    def test_delete_dry_run_changes_nothing(self):
        text = "ls\nexport API_KEY=sk_live_abcdefghijklmnop1234\n"
        self.write(self.hist, text)
        r = subprocess.run([sys.executable, BIN, "--delete", "--dry-run", self.hist], env=dict(os.environ, HOME=self.home), stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.assertEqual(self.read(self.hist), text)
        self.assertEqual(r.returncode, 0)

    def test_delete_refuses_a_file_that_changed_size(self):
        self.write(self.hist, "abc\n")
        with self.assertRaises(OSError):
            ss._scrub_replace(self.hist, 0, 99)


class OpenShells(Base):
    def fakeproc(self, entries):
        root = os.path.join(self.home, "proc")
        for pid, comm, tty in entries:
            d = os.path.join(root, str(pid))
            os.makedirs(d)
            with open(os.path.join(d, "stat"), "w") as f:
                f.write("%d (%s) S 1 %d %d %d -1 0\n" % (pid, comm, pid, pid, tty))
        return root

    def test_lists_only_your_shells_that_have_a_terminal(self):
        root = self.fakeproc([(100, "bash", 34816), (101, "bash", 0), (102, "zsh", 34817), (103, "python3", 34818), (104, "(sd-pam)", 0)])
        self.assertEqual(ss._open_shells(root), [(100, "bash"), (102, "zsh")])

    def test_another_users_shell_is_not_listed(self):
        root = self.fakeproc([(300, "bash", 5)])
        self.assertEqual(ss._open_shells(root, os.getuid()), [(300, "bash")])
        self.assertEqual(ss._open_shells(root, os.getuid() + 1), [])      # the folder belongs to someone else

    def test_comm_with_spaces_and_parentheses_is_parsed(self):
        root = self.fakeproc([(200, "ba) S (sh", 5)])
        self.assertEqual(ss._open_shells(root), [])

    def test_unreadable_proc_gives_an_empty_list(self):
        self.assertEqual(ss._open_shells(os.path.join(self.home, "nope")), [])

    def test_message_names_the_shells(self):
        real = ss._open_shells
        ss._open_shells = lambda proc="/proc", uid=None: [(7, "bash"), (9, "zsh")]
        out = io.StringIO()
        try:
            ss._tell_open_shells(out.write)
        finally:
            ss._open_shells = real
        self.assertIn("2 of your shells", out.getvalue())
        self.assertIn("bash pid 7", out.getvalue())


class FstrimHint(unittest.TestCase):
    def notes(self, ssd, discard):
        f0, s0, m0, d0 = ss._fs_type, ss._is_ssd, ss._mount_of, ss._can_discard
        ss._fs_type, ss._is_ssd, ss._mount_of, ss._can_discard = (lambda p: "ext4"), (lambda p: ssd), (lambda p: ("/home", "ext4")), (lambda p: discard)
        try:
            return ss._scrub_notes(["/home/u/h"])
        finally:
            ss._fs_type, ss._is_ssd, ss._mount_of, ss._can_discard = f0, s0, m0, d0

    def test_ssd_that_accepts_discard_gets_the_trim_command_with_the_mount_point(self):
        self.assertTrue(any("sudo fstrim -v /home" in n for n in self.notes(True, True)))

    def test_ssd_that_refuses_discard_is_told_why_and_gets_no_fstrim_command(self):
        notes = self.notes(True, False)
        self.assertFalse(any("sudo fstrim" in n for n in notes))
        self.assertTrue(any("does not accept discard" in n for n in notes))

    def test_ssd_with_unknown_discard_support_gets_no_trim_advice(self):
        notes = self.notes(True, None)
        self.assertFalse(any("fstrim" in n for n in notes))

    def test_can_discard_reads_the_kernel_flag(self):
        real = ss.os.stat
        d = tempfile.mkdtemp()
        try:
            self.assertIn(ss._can_discard(d), (True, False, None))
            self.assertIsNone(ss._can_discard("/nonexistent/x"))
        finally:
            ss.os.stat = real
            shutil.rmtree(d, ignore_errors=True)

    def test_a_spinning_disk_gets_no_trim_hint(self):
        f0, s0 = ss._fs_type, ss._is_ssd
        ss._fs_type, ss._is_ssd = (lambda p: "ext4"), (lambda p: False)
        try:
            notes = ss._scrub_notes(["/home/u/h"])
        finally:
            ss._fs_type, ss._is_ssd = f0, s0
        self.assertFalse(any("fstrim" in n for n in notes))


if __name__ == "__main__":
    unittest.main()
