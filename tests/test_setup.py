"""--setup must never change settings the person did not ask to change."""
import os
import subprocess
import sys
import tempfile
import unittest

import fakes


def run_setup(answers, pre):
    home = tempfile.mkdtemp()
    env = dict(os.environ, HOME=home, XDG_CONFIG_HOME=home + "/.config")
    env.pop("SAFESHELL_LEVEL_OVERRIDE", None)
    conf = home + "/.config/safeshell"
    os.makedirs(conf)
    for k, v in pre.items():
        with open(os.path.join(conf, k), "w") as f:
            f.write(v)
    r = subprocess.run([sys.executable, "-I", fakes.PROGRAM, "--setup"], input=answers, text=True,
                       capture_output=True, env=env, timeout=60)

    def read(n):
        p = os.path.join(conf, n)
        return open(p).read().strip() if os.path.exists(p) else None
    return r, read


PRE = {"posture": "private\n", "aliases": "on\n", "ports": "on\n"}


class SetupTests(unittest.TestCase):
    def test_enter_keeps_current_settings(self):
        r, read = run_setup("\n\n\n\n", PRE)
        self.assertEqual((read("posture"), read("aliases"), read("ports")), ("private", "on", "on"))

    def test_new_level_is_saved(self):
        r, read = run_setup("4\n\n\n\n", PRE)
        self.assertEqual(read("posture"), "public")

    def test_end_of_input_changes_nothing(self):
        r, read = run_setup("4\nacme\n", PRE)
        self.assertEqual(r.returncode, 1)
        self.assertEqual((read("posture"), read("known_values")), ("private", None))

    def test_override_variable_is_reported(self):
        env = dict(os.environ, HOME=tempfile.mkdtemp(), SAFESHELL_LEVEL_OVERRIDE="1")
        r = subprocess.run([sys.executable, "-I", fakes.PROGRAM, "--level", "3"], capture_output=True,
                           text=True, env=env, timeout=60)
        self.assertIn("SAFESHELL_LEVEL_OVERRIDE", r.stderr)


if __name__ == "__main__":
    unittest.main()
