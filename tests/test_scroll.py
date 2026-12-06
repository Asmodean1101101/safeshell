"""Tests for --scroll: it finds your terminal and tells you how to change its scrollback. It must change nothing."""
import contextlib
import io
import os
import subprocess
import sys
import unittest

import fakes

ss = fakes.load_safeshell()
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "safeshell")


def scroll(args, env=None, term=None):
    """Run cmd_scroll in-process; return (exit code, text, list of every command it ran)."""
    ran, real_run, real_det = [], ss._run, ss._detect_terminal
    ss._run = lambda cmd: (ran.append(list(cmd)), (127, ""))[1]
    if term:
        ss._detect_terminal = lambda: term
    out, code = io.StringIO(), None
    try:
        with contextlib.redirect_stdout(out):
            try:
                ss.cmd_scroll(args)
            except SystemExit as e:
                code = e.code
    finally:
        ss._run, ss._detect_terminal = real_run, real_det
    return code, out.getvalue(), ran


class Scroll(unittest.TestCase):
    TERMS = sorted(k for k in ss.NAMES if k not in ("unknown",))

    def test_every_known_terminal_gets_steps_with_the_number(self):
        for t in self.TERMS:
            code, text, _ = scroll(["12345"], term=t)
            self.assertEqual(code, 0, t)
            self.assertIn(ss.NAMES[t], text, t)
            self.assertIn("12345", text.replace("100000", "") if t == "alacritty" else text, t)

    def test_unknown_terminal_gets_the_generic_help(self):
        code, text, _ = scroll([], term="unknown")
        self.assertEqual(code, 0)
        self.assertIn("could not tell which terminal", text)

    def test_default_is_50000_and_the_text_says_how_to_pick_another(self):
        _, text, _ = scroll([], term="konsole")
        self.assertIn("50000", text)
        self.assertIn("safeshell --scroll N", text)

    def test_it_says_it_changes_nothing(self):
        _, text, _ = scroll([], term="konsole")
        self.assertIn("never changes your terminal's settings", text)

    def test_konsole_steps_name_the_menu_and_the_profile_file(self):
        _, text, _ = scroll(["20000"], term="konsole")
        self.assertIn("Edit Current Profile", text)
        self.assertIn("HistorySize=20000", text)

    def test_nothing_is_ever_set_and_no_escape_codes_are_written(self):
        for t in self.TERMS + ["unknown"]:
            _, text, ran = scroll(["30000"], term=t)
            self.assertNotIn("\x1b", text, t)                                   # no OSC / konsoleprofile commands
            for cmd in ran:
                self.assertFalse({"set", "set-option", "reset", "-s"} & set(cmd), (t, cmd))   # reads only

    def test_the_old_setting_functions_are_gone(self):
        for name in ("_scroll_gsettings", "_scroll_xfce", "_scroll_konsole"):
            self.assertFalse(hasattr(ss, name), name)

    def test_bad_numbers_are_refused(self):
        for bad in ("abc", "99", "1000001", "-5", "12.5"):
            code, _, ran = scroll([bad], term="konsole")
            self.assertIn("takes a number", str(code), bad)
            self.assertEqual(ran, [])
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
            ss.cmd_scroll(["1", "2"])
        self.assertEqual(cm.exception.code, 2)

    def test_current_limit_is_shown_when_it_can_be_read(self):
        real = ss._current_limit
        ss._current_limit = lambda term: "2000"
        try:
            _, text, _ = scroll([], term="gnome-terminal")
        finally:
            ss._current_limit = real
        self.assertIn("current limit: 2000 lines", text)

    def test_tmux_steps_and_current_limit_read(self):
        code, text, ran = scroll(["8000"], term="tmux")
        self.assertIn("tmux set-option -g history-limit 8000", text)
        self.assertIn("~/.tmux.conf", text)
        self.assertTrue(any(c[:2] == ["tmux", "show-options"] for c in ran))      # it only READS the limit

    def test_detection_by_environment_and_by_parent_program(self):
        keep = dict(os.environ)
        try:
            for k in ("TMUX", "STY", "SSH_CONNECTION", "SSH_TTY", "VTE_VERSION", "TERM_PROGRAM", "KONSOLE_VERSION", "KONSOLE_DBUS_SESSION",
                      "KITTY_WINDOW_ID", "GNOME_TERMINAL_SCREEN", "GNOME_TERMINAL_SERVICE", "ALACRITTY_SOCKET", "ALACRITTY_LOG",
                      "WEZTERM_EXECUTABLE", "WEZTERM_PANE", "WT_SESSION", "XTERM_VERSION"):
                os.environ.pop(k, None)
            os.environ["TERM"] = "xterm-256color"
            real = ss._ancestor_names
            ss._ancestor_names = lambda: ["bash", "konsole", "systemd"]
            self.assertEqual(ss._detect_terminal(), "konsole")
            ss._ancestor_names = lambda: ["bash"]
            os.environ["KITTY_WINDOW_ID"] = "1"
            self.assertEqual(ss._detect_terminal(), "kitty")
            os.environ.pop("KITTY_WINDOW_ID")
            os.environ["TMUX"] = "/tmp/x"
            self.assertEqual(ss._detect_terminal(), "tmux")
            os.environ.pop("TMUX")
            os.environ["SSH_TTY"] = "/dev/pts/1"
            self.assertEqual(ss._detect_terminal(), "ssh")
            os.environ.pop("SSH_TTY")
            self.assertEqual(ss._detect_terminal(), "unknown")
        finally:
            ss._ancestor_names = real
            os.environ.clear()
            os.environ.update(keep)

    def test_command_line_end_to_end(self):
        env = {k: v for k, v in os.environ.items() if k not in ("TMUX", "STY")}
        env["KONSOLE_VERSION"] = "230800"
        r = subprocess.run([sys.executable, BIN, "--scroll", "40000"], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("your terminal looks like", r.stdout)
        self.assertIn("40000", r.stdout)
        self.assertNotIn("\x1b", r.stdout)


if __name__ == "__main__":
    unittest.main()
