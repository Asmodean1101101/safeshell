"""Tests for install.sh (and the one-file .txt installer when dist/ is built)."""
import glob
import os
import shutil
import subprocess
import tempfile
import unittest

import fakes

INSTALL = os.path.join(fakes.ROOT, "install.sh")
OLD = os.path.join(fakes.ROOT, "archive", "safeshell-v7.11.txt")
V7_BLOCK = "# >>> safeshell >>>\nsource /nonexistent/safeshell-old\n# <<< safeshell <<<\n"


def sh_run(shell, script, home, *args):
    env = dict(os.environ, HOME=home)
    return subprocess.run([shell, script] + list(args), env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, cwd=home, timeout=60)


class InstallTests(unittest.TestCase):
    SHELL = "sh"

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="ssinst.")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.bin = os.path.join(self.home, ".local", "bin")

    def test_install_twice_then_uninstall(self):
        for _ in range(2):
            r = sh_run(self.SHELL, INSTALL, self.home)
            self.assertEqual(r.returncode, 0, r.stdout.decode())
        prog = os.path.join(self.bin, "safeshell")
        self.assertTrue(os.access(prog, os.X_OK))
        self.assertTrue(os.path.islink(os.path.join(self.bin, "unredact")))
        v = subprocess.run([prog, "--version"], stdout=subprocess.PIPE, env=dict(os.environ, HOME=self.home))
        self.assertIn(b"8.2.1", v.stdout)
        self.assertEqual(oct(os.stat(os.path.join(self.home, ".config", "safeshell")).st_mode & 0o777), "0o700")
        r = sh_run(self.SHELL, INSTALL, self.home, "--uninstall")
        self.assertEqual(r.returncode, 0, r.stdout.decode())
        self.assertFalse(os.path.exists(prog))
        self.assertTrue(os.path.isdir(os.path.join(self.home, ".config", "safeshell")))   # settings are kept

    def test_dry_run_changes_nothing(self):
        r = sh_run(self.SHELL, INSTALL, self.home, "--dry-run")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(os.listdir(self.home), [])

    def test_bashrc_untouched_unless_old_block(self):
        rc = os.path.join(self.home, ".bashrc")
        with open(rc, "w") as f:
            f.write("alias ll='ls -l'\n")
        sh_run(self.SHELL, INSTALL, self.home)
        with open(rc) as f:
            self.assertEqual(f.read(), "alias ll='ls -l'\n")

    def test_old_v7_block_is_replaced_after_a_backup(self):
        rc = os.path.join(self.home, ".bashrc")
        with open(rc, "w") as f:
            f.write("alias ll='ls -l'\n" + V7_BLOCK)
        r = sh_run(self.SHELL, INSTALL, self.home)
        self.assertEqual(r.returncode, 0, r.stdout.decode())
        with open(rc) as f:
            text = f.read()
        self.assertIn("alias ll='ls -l'", text)
        self.assertNotIn("safeshell-old", text)
        self.assertTrue(glob.glob(rc + ".*"), "a dated backup should exist")
        again = sh_run(self.SHELL, INSTALL, self.home)
        with open(rc) as f:
            self.assertEqual(f.read(), text)         # second run changes nothing
        self.assertEqual(again.returncode, 0)

    def test_the_version_shown_is_the_version_installed(self):
        r = sh_run(self.SHELL, INSTALL, self.home)
        self.assertIn(b"Installing safeshell 8.2.1", r.stdout)
        r = sh_run(self.SHELL, INSTALL, self.home)
        self.assertIn(b"Installing safeshell 8.2.1", r.stdout)            # same version again: not "Upgrading"
        self.assertNotIn(b"8.1.2", r.stdout)
        self.assertNotIn(b"Upgrading", r.stdout)

    def test_upgrade_message_names_both_real_versions(self):
        sh_run(self.SHELL, INSTALL, self.home)
        prog = os.path.join(self.bin, "safeshell")
        with open(prog) as f:
            body = f.read()
        with open(prog, "w") as f:
            f.write(body.replace('VERSION = "8.2.1"', 'VERSION = "8.0.0"', 1))
        r = sh_run(self.SHELL, INSTALL, self.home)
        self.assertIn(b"Upgrading safeshell 8.0.0 -> 8.2.1", r.stdout)

    def test_our_own_path_block_is_not_replaced_or_backed_up_again(self):
        rc = os.path.join(self.home, ".bashrc")
        with open(rc, "w") as f:
            f.write(V7_BLOCK)
        r1 = sh_run(self.SHELL, INSTALL, self.home)
        self.assertIn(b"replaced the old v7 block", r1.stdout)
        backups = [x for x in os.listdir(self.home) if "safeshell-backup" in x]
        self.assertEqual(len(backups), 1)
        with open(rc) as f:
            after_first = f.read()
        r2 = sh_run(self.SHELL, INSTALL, self.home)
        self.assertNotIn(b"v7 block", r2.stdout)
        self.assertNotIn(b"backed up", r2.stdout)
        self.assertEqual([x for x in os.listdir(self.home) if "safeshell-backup" in x], backups)
        with open(rc) as f:
            self.assertEqual(f.read(), after_first)

    def test_dry_run_says_nothing_about_a_v7_block_when_only_our_block_is_there(self):
        sh_run(self.SHELL, INSTALL, self.home, "--add-path")
        rc = os.path.join(self.home, ".bashrc")
        with open(rc) as f:
            self.assertIn("# >>> safeshell >>>", f.read())
        r = sh_run(self.SHELL, INSTALL, self.home, "--dry-run")
        self.assertNotIn(b"v7 block", r.stdout)

    def test_keep_bashrc(self):
        rc = os.path.join(self.home, ".bashrc")
        with open(rc, "w") as f:
            f.write(V7_BLOCK)
        sh_run(self.SHELL, INSTALL, self.home, "--keep-bashrc")
        with open(rc) as f:
            self.assertEqual(f.read(), V7_BLOCK)

    def test_existing_settings_survive(self):
        cfg = os.path.join(self.home, ".config", "safeshell")
        os.makedirs(cfg)
        with open(os.path.join(cfg, "posture"), "w") as f:
            f.write("private\n")
        sh_run(self.SHELL, INSTALL, self.home)
        with open(os.path.join(cfg, "posture")) as f:
            self.assertEqual(f.read(), "private\n")

    def test_unknown_option_fails(self):
        self.assertEqual(sh_run(self.SHELL, INSTALL, self.home, "--bogus").returncode, 2)


class InstallDashTests(InstallTests):
    SHELL = "dash"

    @classmethod
    def setUpClass(cls):
        if not shutil.which("dash"):
            raise unittest.SkipTest("dash not installed")


class TxtInstallerTests(unittest.TestCase):
    def setUp(self):
        self.txt = glob.glob(os.path.join(fakes.ROOT, "dist", "safeshell-*.txt"))
        if not self.txt:
            self.skipTest("dist/ not built (python3 tools/build_txt.py)")
        self.home = tempfile.mkdtemp(prefix="ssinst.")
        self.addCleanup(shutil.rmtree, self.home, True)

    def test_txt_installs_with_sh_and_bash(self):
        for shell in ("sh", "bash", "dash"):
            if not shutil.which(shell):
                continue
            home = tempfile.mkdtemp(prefix="ssinst.")
            self.addCleanup(shutil.rmtree, home, True)
            r = sh_run(shell, self.txt[0], home)
            self.assertEqual(r.returncode, 0, "%s: %s" % (shell, r.stdout.decode()))
            self.assertTrue(os.access(os.path.join(home, ".local", "bin", "safeshell"), os.X_OK), shell)

    def test_a_damaged_txt_is_refused(self):
        bad = os.path.join(self.home, "bad.txt")
        with open(self.txt[0], "rb") as f:
            data = f.read()
        i = data.index(b"#!/usr/bin/env python3")
        with open(bad, "wb") as f:
            f.write(data[:i + 30] + b"#" + data[i + 31:])
        r = sh_run("sh", bad, self.home)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "safeshell")))


if __name__ == "__main__":
    unittest.main()
