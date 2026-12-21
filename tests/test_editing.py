"""Line editing at a prompt must never wipe the prompt (v8.3.1).

A person pressed Ctrl+C on a program that kept printing from a background process, then tapped the up arrow.
The prompt row went blank and text seemed to be deleted. Cause: background output that ended in a newline moved
the filter from "typing" to "command output"; readline's history redraw (backspaces, erase codes) was then
treated as a half-printed line and "corrected" with erase-line, which clears the row the prompt is on.

These tests feed the filter that exact traffic. Only fake data is used.
"""
import unittest

import fakes
import test_swallow as W

ss = fakes.load_safeshell("safeshell_editing")
M, PROMPT = W.M, W.PROMPT
BS = b"\x08"


class EditingAtAPrompt(unittest.TestCase):
    def stream(self):
        s = W.make_stream()
        s.feed(PROMPT)
        return s

    def feed_all(self, s, *chunks):
        return b"".join(s.feed(c) for c in chunks) + s.finish()

    def test_history_redraw_after_background_output_is_not_erased(self):
        s = self.stream()
        out = self.feed_all(
            s,
            b"Parent received signal 2, shutting down the child process...\r\n\r\n",       # background job, ends in a newline
            BS * 19 + b"ping -c1 192.168.1.138",                                         # up arrow: recalled line
            BS * 22 + b"exit\x1b[K",                                                      # another recall, shorter
        )
        self.assertNotIn(ss.ERASE_LINE, out)
        self.assertIn(b"exit\x1b[K", out)

    def test_editing_bytes_reach_the_screen_in_order(self):
        s = self.stream()
        chunk = BS * 4 + b"hostname | unredact" + BS * 4 + b"ls\x1b[K"
        out = s.feed(b"bg line\r\n") + s.feed(chunk)
        self.assertTrue(out.endswith(chunk), out)

    def test_half_printed_background_line_is_kept_before_the_redraw(self):
        s = self.stream()
        out = self.feed_all(s, b"Done\r\nChild received signal 2, shutting down", BS * 5 + b"ls")
        self.assertIn(b"Child received signal 2, shutting down", out)
        self.assertLess(out.index(b"Child received"), out.index(b"ls"))

    def test_complete_lines_at_a_prompt_are_still_filtered(self):
        s = self.stream()
        # (the first line after a prompt is taken for what you typed and passes as it is; every later one is filtered)
        out = self.feed_all(s, b"first\r\n", b"job done on 192.168.1.138 ok\r\n")
        self.assertNotIn(b"192.168.1.138", out)

    def test_a_running_command_is_filtered_as_before(self):
        s = self.stream()
        s.feed(b"cmd\r\n" + M(b"C"))
        out = s.feed(b"host 192.168.1.138") + s.finish()
        self.assertNotIn(b"192.168.1.138", out)

    def test_a_secret_you_typed_is_hidden_from_the_very_next_line(self):
        s = self.stream()
        s.feed(b"export DB_PASSWORD=Zq7mXr2vLk9Abc\r\n\x1b[?2004l\r" + M(b"C"))
        s.feed(PROMPT)
        out = s.feed(b"echo $DB_PASSWORD\r\n\x1b[?2004l\r" + M(b"C") + b"Zq7mXr2vLk9Abc\r\n") + s.finish()
        self.assertNotIn(b"Zq7mXr2vLk9Abc", out)

    def test_editing_flag_follows_prompt_and_command(self):
        s = W.make_stream()
        self.assertFalse(s.editing)
        s.feed(PROMPT)
        self.assertTrue(s.editing)
        s.feed(M(b"C"))
        self.assertFalse(s.editing)


if __name__ == "__main__":
    unittest.main()
