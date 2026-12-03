```text
================================================================================
  SAFESHELL - GUIDE
================================================================================

The README is the short version. This is the longer one: what each level does,
where your settings live, notes for each Linux family, and a checklist for a
demo.


THE LEVELS, SIDE BY SIDE
------------------------

  What gets hidden                          1    2    3    4
  ---------------------------------------  ---  ---  ---  ---
  Passwords, keys, tokens, card numbers     x    x    x    x
  URL logins (user:password@host)           x    x    x    x
  Private keys                              x    x    x    x
  Your hostname                             x    x    x    x
  Emails, IP and MAC addresses, cloud ids        x    x    x
  Your username, home paths                           x    x
  Internal host names, search words in URLs           x    x
  Domains, remote ports, UUIDs                             x

Ports are a separate switch (`safeshell --ports on`). Off, a port is only hidden
right after a hidden address at level 4. On, every port in a listen line,
host:port, port mapping or port label is hidden at every level.

Left alone at every level: 127.0.0.1, localhost, ::1, dates, version numbers,
commit ids and file paths.

Old names still work: low = 1, medium = 2, high = 3, max (and protect) = 4.


YOUR SETTINGS
-------------

They live in ~/.config/safeshell (or $XDG_CONFIG_HOME/safeshell). The folder is
private to you. You can edit most of them with nano, and changes apply within
a second, even in a running safeshell.

  posture          The level. Use `safeshell --level` instead of editing.
  known_values     Your own names to hide, one per line. Any spelling matches.
  allow_patterns   Text that must NOT be hidden. One per line, * is a wildcard,
                   re: starts a regular expression.
  show_domains     Domains to leave visible at level 4.
  aliases          on or off: numbered stand-ins for every kind of hidden text (<IP-1>, <KEY-2>...); only your own hostname stays <HOST>.
  ports            on or off: hide every port in listen lines, host:port,
                   port mappings and port labels (--ports). Off by default.
  keep_ranges      Address ranges to leave visible (--keep).
  history          on or off: whether safeshell sessions keep history.


NOTES FOR EACH LINUX FAMILY
---------------------------

Safeshell needs Python 3.6 or newer, and bash 4.4 or newer (or zsh).

  Debian, Ubuntu, Mint    Everything is already there. This is where it was
                          tested.
  Fedora, RHEL, Rocky     Python 3 and bash are installed by default. Not run
                          by hand yet; the CI covers it.
  Arch, Artix, Manjaro    pacman -S python bash. Make sure ~/.local/bin is on
                          your PATH. Not run by hand yet; the CI covers it.
  openSUSE                zypper in python3 bash. Not run by hand yet.
  Alpine                  apk add python3 bash. Not run by hand yet.

Bash older than 4.4 still works, but the prompt marker is less exact. Other
shells (dash, ksh, fish) are filtered but not fully supported; `safeshell
--doctor` tells you what it found.


A CHECKLIST FOR DEMOS AND STREAMS
---------------------------------

  1. Run `safeshell --doctor` and `safeshell --selftest`.
  2. Run `safeshell --preflight` on every file you will cat or open.
  3. Pick a level. 3 or 4 for anything public.
  4. `safeshell --keep` your lab network if you want it visible, and turn on
     `safeshell --aliases on` so viewers can follow what talks to what.
     Not sure about showing ports? `safeshell --ports on` hides them all
     (numbered if stand-ins are on).
  5. Put secrets in with `secret NAME`. Never type or paste them.
  6. Avoid `docker compose config`, `docker inspect`, `env` and full-screen
     editors while live.
  7. A VPN address that changes by itself still points at your provider. Level 2
     and up hides it.
  8. Ports on 127.0.0.1 are usually fine to show. If you are not sure, turn on
     `--ports` or look first with `ss -tlnp`, off-stream.
  9. Know your panic button: `safeshell --panic`.
 10. Rehearse once with the recording on, then read what it captured.
```
