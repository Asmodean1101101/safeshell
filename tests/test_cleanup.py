"""Tests for removing temp folders left by earlier sessions (no terminal needed)."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

import fakes

ss = fakes.load_safeshell()


class RemoveStaleSessions(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        p = mock.patch.object(ss.tempfile, "gettempdir", lambda: self.root)
        p.start()
        self.addCleanup(p.stop)

    def make(self, name, *files):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.join(path, "bin"))
        for f in files:
            open(os.path.join(path, f), "w").close()
        return path

    def test_removes_a_leftover(self):
        path = self.make("safeshell.old", "bashrc")
        ss.remove_stale_sessions()
        self.assertFalse(os.path.exists(path))

    def test_shred_overwrites_files_and_does_not_follow_links(self):
        outside = os.path.join(self.root, "outside")
        with open(outside, "w") as f:
            f.write("keep me")
        path = self.make("safeshell.old", "bashrc")
        with open(os.path.join(path, "bashrc"), "w") as f:
            f.write("old contents")
        os.symlink(outside, os.path.join(path, "bin", "unredact"))
        seen = []
        with mock.patch.object(ss, "_scrub_replace", lambda p, *a: seen.append(os.path.basename(p))):
            ss.remove_stale_sessions()
        self.assertEqual(seen, ["bashrc"])
        with open(outside) as f:
            self.assertEqual(f.read(), "keep me")

    def test_keeps_a_session_that_is_still_open(self):
        path = self.make("safeshell.live", "bashrc")
        fd = ss._lock_dir(path)
        self.addCleanup(os.close, fd)
        ss.remove_stale_sessions()
        self.assertTrue(os.path.exists(path))

    def test_keeps_folders_that_are_not_ours(self):
        a = self.make("safeshell.notes", "mine.txt")
        b = self.make("other.old", "bashrc")
        ss.remove_stale_sessions()
        self.assertTrue(os.path.exists(a))
        self.assertTrue(os.path.exists(b))


if __name__ == "__main__":
    unittest.main()
