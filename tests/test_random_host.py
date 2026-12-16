"""--random-host (v8.3.0). Nothing here changes the real hostname or needs root."""
import os
import re
import tempfile
import unittest
from unittest import mock

import fakes

ss = fakes.load_safeshell()


class RandomHost(unittest.TestCase):
    def setUp(self):
        ss._seen_hosts.clear()
        self.addCleanup(ss._seen_hosts.clear)

    def test_names_are_valid_hostnames(self):
        for _ in range(500):
            self.assertRegex(ss.random_hostname(), r"\A[a-z]+-[a-z]+-[0-9]{2}\Z")

    def test_state_file_keeps_the_real_name_known(self):
        with tempfile.NamedTemporaryFile("w") as f:
            f.write("realbox-91\nquiet-otter-07\n")
            f.flush()
            with mock.patch.object(ss, "HOST_STATE", f.name):
                names = ss.system_hostnames()
        self.assertIn("realbox-91", names)
        self.assertIn("quiet-otter-07", names)

    def test_old_name_stays_hidden_after_a_rename(self):
        with mock.patch.object(ss, "system_hostnames", return_value=["realbox-91"]):
            old = ss.build_engine(level="standard")
        with mock.patch.object(ss, "system_hostnames", return_value=["quiet-otter-07"]):
            new = ss.build_engine(level="standard", old=old)
        for name in (b"realbox-91", b"quiet-otter-07"):
            self.assertNotIn(name, new.redact_line(b"welcome to " + name + b"\n"))

    def test_a_rename_triggers_a_rebuild(self):
        def stamp(name):
            with mock.patch("os.uname", return_value=("Linux", name, "", "", "")):
                return ss._settings_stamp()
        self.assertNotEqual(stamp("one"), stamp("two"))

    def test_no_sudo_no_session(self):
        with tempfile.TemporaryDirectory() as d, \
             mock.patch("os.geteuid", return_value=1000), \
             mock.patch("subprocess.run", return_value=mock.Mock(returncode=1, stdout=b"")):
            with self.assertRaisesRegex(RuntimeError, "sudo did not allow it"):
                ss.start_random_host(d)

    def test_helper_compiles(self):
        compile(ss.HOST_HELPER, "<helper>", "exec")


if __name__ == "__main__":
    unittest.main()
