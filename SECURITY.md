```text
================================================================================
  SAFESHELL - SECURITY NOTES
================================================================================

WHAT SAFESHELL IS FOR
---------------------

Safeshell hides text that LOOKS sensitive in what your terminal SHOWS, so you
can demo, stream or teach without leaking a password, token, address or name.
That is all. It is a display filter.

It is NOT a security boundary. It does not stop programs from reading your
files, it does not encrypt anything, and it is no protection from someone who
already has access to your machine. Do not rely on it to guard a secret.


WHAT IT PROTECTS, AND WHAT IT DOES NOT
--------------------------------------

  It helps with                       It does not help with
  ---------------------------------   ---------------------------------------
  A secret scrolling past on a        Anyone with a shell on the machine.
  screen share or recording.
  An address or name you forgot       Text typed or pasted by you (it shows
  was in the output.                  while you type it).
  A saved log you are about to        Programs that draw their own screen,
  share (--filter).                   like vim, htop or less.


KNOWN LIMITS
------------

  - Full-screen programs bypass the filter. Do not open a file with secrets in
    it in an editor while live. Use cat.
  - A secret split across lines, or paused for more than about a tenth of a
    second in the middle of a line, can show.
  - Look-alike letters from another alphabet (Cyrillic) in a label can fool the
    label check.
  - Random strings without a label are only caught when they are long enough: 32
    characters at level 1, 24 at level 2, 20 at level 3, 16 at level 4. Shorter
    ones show. With a label (password=...) length does not matter.
  - Higher levels also hide some harmless things: about 1 in 70 ordinary words
    at level 2, 1 in 40 at level 3, 1 in 25 at level 4 (package names and
    build ids mostly).
  - Ports are only hidden after a hidden address unless you turn on --ports. With
    it on, a port written some other way (`ssh -p 2222`) still shows.
  - A hostname of two or three letters is only hidden where it looks like a name
    (user@vm, vm:~$), not as a bare word.
  - A bare domain (allegro.pl) is not hidden at level 4 without http:// or www.
  - `password=changeme` is hidden on purpose.
  - fish and other shells: output is filtered, the prompt and typing are rougher.
  - A shell inside the shell (su -, sudo -i, ssh): its output is filtered, but what you type at its prompt shows as
    typed, and its prompt is recognised by its look (it ends in "# ", "$ ", "% " or "> "). A prompt that ends
    some other way is treated as ordinary output.
  - Memory: the number table behind --aliases holds keyed digests, and the process is not dumpable and writes
    no core file (Linux), so another process of your own user cannot read the filter's memory. Root still can,
    and the filter keeps recent secret values in plain text to find them again. The shell underneath is not
    protected. Typed commands reach the history file (see `safeshell --history off`).
  - A boot menu, an emergency shell (init=/bin/bash) and everything before you
    type `safeshell` are unprotected.
  - `docker compose config`, `docker inspect` and `.env` files are the usual
    leaks. Run `safeshell --preflight` on files first.


HOW IT STAYS SAFE WHEN SOMETHING GOES WRONG
-------------------------------------------

  - If one line takes too long to check, the whole line is replaced with
    "[safeshell: line withheld]". It never shows it unchecked.
  - `unredact` only works for commands you ran. It uses a one-time marker for
    each session, so text from a file cannot fake it. At level 4 it also asks
    you to confirm on the terminal.
  - Settings files with a typo are ignored; the current level is kept.


BEFORE EVERY DEMO
-----------------

    safeshell --selftest
    safeshell --preflight .env docker-compose.yml

Then run through it once, and read the output yourself.


REPORTING A PROBLEM
-------------------

Open an issue with the SHAPE of what leaked ("password= followed by 12 random
characters"), never the real value. If you would rather not say it in public,
use GitHub's private vulnerability reporting on the repository.
```
