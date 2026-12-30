```text
================================================================================
  SAFESHELL - GUIDE
================================================================================

The README is the short version. This is the longer one: what each level does,
where your settings live, notes for each Linux family, a checklist for a demo,
and (from "FULL COMMAND REFERENCE" down) every command and topic that used to be
in the README.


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
                          by hand yet; CI is set up for it but has not run.
  Arch, Artix, Manjaro    pacman -S python bash. Make sure ~/.local/bin is on
                          your PATH. Not run by hand yet; CI is set up for
                          Arch but has not run.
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


FULL COMMAND REFERENCE
======================

COMMAND LIST
------------

  Start and stop
    safeshell                     Turn protection ON (opens a protected shell)
    exit                          Turn it OFF (type it inside safeshell)
    some_command | unredact       Show ONE command's output untouched
    secret NAME                   Type a secret with the screen echo off

  Settings
    safeshell --setup             Choose how careful, and which names to hide
    safeshell --status            Show your current settings
    safeshell --level [1-4|name]  Show or change the level
    safeshell --aliases [on|off]  Numbered stand-ins: <IP-1>, <KEY-2>, ...
    safeshell --ports [on|off]    Hide ports too: <PORT>, or <PORT-1> numbered
    safeshell --keep [RANGE]      Leave an address range visible
    safeshell --show-domain NAME  Leave one domain visible (level 4)

  Checks
    safeshell --doctor            Check your shell, distro and terminal
    safeshell --selftest          Run fake secrets through the filter
    safeshell --preflight [FILE]  Look at files BEFORE you show them
    safeshell --discover          List where secrets probably live (no values)

  History
    safeshell --history [on|off]  Turn history on or off in safeshell
    safeshell --delete            Find secret-looking lines in history, ask,
                                  then remove them (add --dry-run to just look)
    safeshell --historyerase [N]  Overwrite, then delete: your whole bash history,
                                  or only the last N lines (--match TEXT: lines with TEXT)
    safeshell --historyerase --shredall   Do it to every history file (bash, zsh, fish, python, ...)

  Terminal
    safeshell --scroll [N]        Find your terminal and show how to set its scrollback to N lines
    safeshell --panic             Clear the screen and scrollback right now

  Other
    safeshell --filter            Hide text from a file or a recording
    safeshell --init bash|zsh     Print helper functions for your startup file
    safeshell --help              Print this list in your terminal
    safeshell --version           Show the version

Details for each one are further down. Nothing here changes unless you run it.


GETTING STARTED
---------------

  1. Install it (see "INSTALLING" just below).
  2. Type:                        safeshell
     The first time, it asks four quick questions (see "HOW CAREFUL?").
  3. When you are done, type:     exit

Start safeshell BEFORE you stream or share, not after.


INSTALLING
----------

The easy way is the single file, safeshell-8.3.2.txt. It is this README and
the installer in one. Read it with `less`, install it with `sh`:

    less safeshell-8.3.2.txt
    sh safeshell-8.3.2.txt

Or, from a download of the whole repo:

    sh install.sh

It puts safeshell in ~/.local/bin and keeps any settings you already have. It
asks no questions. If your terminal says "command not found" afterwards,
~/.local/bin is not on your PATH. Run `sh install.sh --add-path`, then open a
new terminal. To look first without changing anything, add --dry-run.

To check your download, compare it with the SHA256SUMS file:

    sha256sum safeshell-8.3.2.txt


THE THREE COMMANDS YOU WILL USE
-------------------------------

    safeshell                  Turn protection ON (opens a protected shell).
    exit                       Turn it OFF (back to your normal terminal).
    some_command | unredact    Show ONE command's output untouched.

Only use unredact on commands you ran yourself. Text from a file or a web page
can fake the marker it relies on. At level 4 it also asks you to confirm.

Forgot a command? `safeshell --help` lists all of them.


BEFORE YOU GO LIVE
------------------

  [ ] The banner says "safeshell 8.3.2" and your prompt starts with [ss:2]
      (the number is your level).
  [ ] Your prompt shows user@<HOST>, not your real hostname.
  [ ] You ran `safeshell --preflight` on every file you plan to show.
  [ ] You will still read the output yourself.

If either of the first two is missing, you are NOT protected. Open a fresh
terminal from your desktop menu and try again (see "IF SOMETHING LOOKS WRONG").


HOW CAREFUL SHOULD IT BE?
-------------------------

The first time you run safeshell it asks how careful to be and remembers your
answer. Change it any time with `safeshell --setup` or `safeshell --level 3`,
and see it with `safeshell --status`. Your hostname is hidden at every level.
Each level hides everything the one below it hides, and a bit more.

  1  SECRETS   Passwords, password hashes (anything that can be cracked or
               replayed to log in), API keys, tokens, card numbers, private
               keys, and your hostname. Nothing else: your own names
               (known_values) and harmless hashes (commit ids, checksums,
               image digests) stay visible. This is the lenient level.
               For private notes or a teammate you trust.
  2  STANDARD  Secrets, plus your own names (known_values), IP addresses,
               MAC addresses, emails and cloud account ids. (the default)
               For screen shares, tickets and AI chats.
  3  PRIVATE   Standard, plus your username, home-folder names, internal host
               names (.local, .internal, .lan, .corp), the words you
               searched for in a URL (?q=...), and hashes that are probably
               harmless (git commit ids, checksums, image digests).
               For recordings and posts you will share.
  4  PUBLIC    Private, plus domain names, ports on remote hosts and UUIDs.
               localhost:3000, version numbers, file names and
               well-known sites stay readable, so it is still good for
               teaching. Your own safe domains go in
               ~/.config/safeshell/show_domains, one per line.
               For live streams and anything public.

The old names still work: low, medium, high, max (max used to be called
PROTECT YOUR ASS!!!).

You can change the level (or run --setup, --aliases, --ports) while safeshell
is running: type it inside the session. It applies by the very next prompt, and
the [ss:N] tag in your prompt follows it. Switching DOWN
shows more, so do it off-stream.

Level 3 and 4 hide a few harmless things too (a package name that looks like a
random string, for example). That is the price of catching more. If something
harmless keeps vanishing, see "YOUR OWN ALLOWED PATTERNS".


WHAT YOU WILL SEE
-----------------

Hidden text is swapped for a placeholder:

  <HOST>                  your hostname, with its domain and trailing digits
                          (labbox, labbox.local, labbox01). Never numbered.
  <KNOWN>                 your own names (level 2 and up; see "YOUR OWN NAMES")
  <USER>                  your username and home folder (level 3 and up)
  <EMAIL>                 email addresses (level 2 and up)
  <IP>  <IPV6>  <MAC>     network addresses (level 2 and up)
  <INTERNAL_HOST>         .local / .internal / .lan / .corp names (level 3 up)
  <QUERY>                 words you searched for in a URL (level 3 and up)
  <DOMAIN>  <UUID>        remote domains and ids (level 4 only)
  <PORT>                  ports after a hidden address (level 4), or every port
                          in the places ports live, if you turn ports on
                          (see "HIDING PORTS TOO")
  <REDACTED>              the value after a secret-looking label, such as
                          API_KEY=..., password=..., Authorization: ...
                          (the label stays, so output is still readable).
                          Also every password or login hash ($6$..., $2b$...,
                          yescrypt, htpasswd, LDAP, Windows LM:NT and NetNTLM,
                          Kerberos, MySQL, PostgreSQL, Cisco) at every level, and
                          every other hash too: a hash that is probably
                          harmless (commit id, checksum) only from level 3
  <KEY> <JWT> <SSH_KEY>   known key formats, login tokens, private keys
  <URL_CRED>  <CC>        user:password inside a URL, card numbers
  <IBAN>                  bank account numbers with valid check digits (level 2 up)
  <TOKEN>  <LONG_STRING_REDACTED>
                          random-looking strings it cannot name

With `safeshell --aliases on` EVERY kind of hidden thing is numbered, one counter
per kind, and the same hidden value always gets the same number:

  <IP-1> <IP-2> <MAC-1> <EMAIL-1> <DOMAIN-1> <PORT-1> <UUID-1> <USER-1>
  <KNOWN-1> <REDACTED-1> <KEY-1> <JWT-1> <CC-1> <URL_CRED-1> <SSH_KEY-1>
  <TOKEN-1> <LONG_STRING_REDACTED-1> <INTERNAL_HOST-1> <QUERY-1>

Viewers can follow "this talks to that", "the same password was used twice" or
"two different keys" without seeing any of them. A private key counts as one
value (every line of it shows the same number). Client-acme, ClientAcme and
client_acme are the same name, so they share a number. The only thing that is
never numbered is the hostname of the machine you are on: that stays <HOST>.
(Other machines' names, such as cloud hosts, are numbered <HOST-1>, <HOST-2>.)
The numbers restart for every safeshell session.

Left alone on purpose, so output stays useful: 127.0.0.1, localhost, ::1,
dates, times, version numbers (3.11.2), file paths and commit ids. A public
certificate (BEGIN CERTIFICATE) is not hidden either; a PRIVATE key is.

Hiding ports is its own switch. See "HIDING PORTS TOO" below.

Want your lab network to stay visible while everything else is hidden?

    safeshell --keep 10.77.0.0/16

`safeshell --keep` with no range lists them.


HIDING PORTS TOO
----------------

By default a port is only hidden when it comes right after an address that is
already hidden (level 4: 203.0.114.5:8443 becomes <IP>:<PORT>). A port on its
own, like "listen 5150;" or "api:9271", stays visible, because plain
localhost ports are usually fine to show.

If you would rather hide them all, turn ports on. The setup asks, or:

    safeshell --ports on
    safeshell --ports off

With ports on, EVERY port in these places is hidden, localhost ones too:

  - listen lines:                 listen 5150;   listen 127.0.0.1:5902;
  - host:port:                    api:9271   0.0.0.0:22   http://x:4455/
  - port mappings:                - "4172:4172"   docker run -p 8080:80
  - port labels:                  APP_PORT=9271   port: 5432   port 22

Turn on --aliases as well and the same port always gets the same number, so a
viewer can still follow which listener goes with which service:

    listen <PORT-1>;  set $up api:<PORT-2>;

Plain numbers are never hidden: times (10:30), line:42, versions and sizes stay
readable. Not covered: a port written some other way, such as `ssh -p 2222`.
Run `safeshell --preflight` on your config files to see what it would hide.


WHAT IT CANNOT CATCH
--------------------

Safeshell only watches what appears on screen. It does not see:

  - What you TYPE or PASTE. See "TYPING SECRETS SAFELY".
  - Your history file. See "YOUR HISTORY".
  - Files on disk. Hiding is display-only.
  - Full-screen programs (nano, vim, less, htop, tmux). They are passed
    through untouched. To look at a file that might hold secrets, use:
    cat file
  - A secret split across two lines, except in these common shapes, which are
    caught: "Password:" with the value on the next line, a YAML block (password: |
    or >), and "- name: DB_PASSWORD" followed by "value: ...". Also a secret that
    pauses for more than about a tenth of a second in the middle of a line.
  - A label written with look-alike letters from another alphabet (Cyrillic).
  - Images, PDFs and binary output.
  - Window titles, tmux status bars and desktop notifications.
  - Bare hashes with no label and no dump format (an MD5 or NTLM hash alone on
    a line looks the same as a commit or file checksum), and bare 32-character
    keys with no label (some Datadog keys).
  - A short password that looks like a word (hunter2). No filter can tell it
    from English.
  - A random string with NO label in front of it, when it is short. How often
    one is caught depends on the level (measured, 300 strings per box):
      length      level 1   level 2   level 3   level 4
      14          never     never     never     never
      16-18       never     never     never     9 in 10
      20-22       never     never     almost all  almost all
      24          never     almost all  almost all  almost all
      32 or more  almost all  almost all  almost all  almost all
    With a label (password=, API_KEY:, ...) length does not matter.
  - A hostname of two or three letters (vm, pi) in the middle of a line. It is
    hidden where it looks like a name (user@vm, vm:~$), not as a bare word,
    because it would also hide half of ordinary English.
  - A bare domain with no http:// or www in front (allegro.pl) at level 4.
  - Project, client or container names, unless you add them as your own names.
  - Anything before you type `safeshell`: the outer prompt, a boot menu, or an
    emergency shell (init=/bin/bash).

Also: `password=changeme` is hidden on purpose. Better safe than sorry.


YOUR OWN NAMES
--------------

Patterns cannot guess your project or client names, so you tell safeshell. The
setup questions ask once. To add more later:

    nano ~/.config/safeshell/known_values

One name per line; lines starting with # are ignored. Names are hidden at level 2
and up (level 1 hides secrets and your hostname only). A name is hidden in any
spelling: client-acme, ClientAcme and client_acme all match. New names apply
within a second, even in a running safeshell.

`git remote -v` and `docker ps` are the classic leaks, so add those project and
container names before you stream.


YOUR OWN ALLOWED PATTERNS
-------------------------

The other side of "YOUR OWN NAMES": text that must NOT be hidden. If something
harmless keeps being hidden as a random string, list it in:

    nano ~/.config/safeshell/allow_patterns

One entry per line (# starts a comment). Use * as a wildcard, or re: for a
regular expression:   /srv/media/*    backup-*    re:^build-[0-9]+$
New lines apply within a second. It only quiets the random-string detector:
labeled secrets (API_KEY=...), known key formats and the names in known_values
stay hidden. Avoid a bare * (it would switch the detector off).


TYPING SECRETS SAFELY
---------------------

Safeshell filters output, not what you type. If you paste a token into a
command, anyone watching sees it as you paste. Use the helper instead:

    secret GITHUB_TOKEN
    curl -H "Authorization: Bearer $GITHUB_TOKEN" ...

`secret` asks for the value with the screen hidden (like a sudo password), keeps
it for the rest of the session, and the value never reaches your history.

New in v8: if you do type `export API_KEY=abc123`, safeshell remembers the
value and hides it everywhere it shows up afterwards. The typing itself was
already on screen, though, so use `secret`.


BEFORE YOU SHOW A FILE   (--preflight, --discover)
--------------------------------------------------

The classic mistake is showing a file with a secret in it. Check first:

    safeshell --preflight .env docker-compose.yml

It prints which lines would be hidden, so you know before the audience does.
With no file names it looks for .env and compose files in the current folder.
Give it a folder and it also checks .conf, .ini and .cfg files in it.

    safeshell --discover

lists where secrets probably live on your machine: environment variables
that look secret, and risky files. It shows names and counts, never the values.

Commands that dump settings, like `docker compose config` and `docker
inspect`, are the usual leaks. Run them off-stream first.


YOUR HISTORY   (--history, --delete, --historyerase)
----------------------------------------------------

Your shell remembers every command you type in a plain-text history file. So
`export API_KEY=abc123` just sits there. Three tools help:

    safeshell --history [on|off]   Stop (or resume) remembering commands in
                                   safeshell sessions. It does not touch
                                   history you already saved.

    safeshell --delete             Scan your history for secret-looking lines,
                                   show them (hidden), ask, then delete them.
                                   Add --dry-run to look without deleting.

    safeshell --historyerase       Overwrite, then empty, your bash history (you
                                   type yes). Aim it instead:
                                     safeshell --historyerase 5          last 5 lines
                                     safeshell --historyerase --match TEXT   every line holding TEXT
                                     safeshell --historyerase --file F   another history file
    safeshell --historyerase --shredall
                                   Every history file at once: bash (or $HISTFILE),
                                   zsh, fish, python, node, mysql, psql, sqlite,
                                   redis and less. (Replaces --all.)

Good to know:

  - Deleting is permanent. No backup is made, because a backup would keep the
    secrets. Try --dry-run first.
  - --delete works by pattern. It can miss a short password and flag a harmless
    line, which is why it shows you the list first.
  - Other open terminals keep their own copy of history and can write deleted
    lines back when they close.
  - --historyerase overwrites the old bytes in place (random bytes, then zeros,
    each pushed to the disk) before it cuts the file, on one core, with no
    temp file. For N or --match only the bytes of the removed lines are
    overwritten; the lines you keep are moved up afterwards, so a kill half way
    cannot lose them. This is best effort:
    on copy-on-write filesystems (btrfs, ZFS) the old blocks cannot be
    reached, an SSD may keep remapped copies, and backups or snapshots taken
    earlier still hold the old text. safeshell tells you which of these
    applies. If a secret was in the history, rotate it.
  - --delete (the secret-pattern scan) overwrites the lines it removes in the
    same way.
  - fish and zsh entries that span several lines (fish "- cmd:" blocks, zsh
    commands continued with a backslash) are removed whole, never cut in half.
  - Your open shells hold history in memory and can write erased entries back
    when they close. After each erase safeshell lists the shells of yours that
    are open on a terminal, so you know where to run  history -c; history -r
  - On an SSD that accepts discard it prints the command (sudo fstrim -v
    <mount point>) that lets the drive clean freed cells sooner. An encrypted
    (LUKS) disk normally refuses discard; safeshell says so and does not suggest
    fstrim. It never runs sudo itself.
  - The best fix is not to type secrets at all. Use `secret`.


SCROLLBACK   (--scroll, --panic)
--------------------------------

How far back you can scroll is a setting of the terminal window, not the shell.

    safeshell --scroll          Find your terminal and show how to raise its scrollback
                                (the steps are for 50000 lines).
    safeshell --scroll 20000    The same, with the steps written for 20000 lines
                                (100 to 1000000).

It tells you which terminal it found, the current limit where it can be read, and
the exact menu path or setting for that terminal. It never changes a setting
itself: you make the change. Over SSH the setting lives on your own computer.
If it names the wrong terminal, run it again from a plain new window of the one
you mean.

If something slips through while you are live:

    safeshell --panic

It clears the screen and the scrollback right now.


HIDING A RECORDING OR A SAVED LOG   (--filter)
----------------------------------------------

    asciinema rec demo.cast
    safeshell --filter < demo.cast > demo-safe.cast

Reads text on stdin, writes it hidden on stdout. Add --level 4 to pick a level
for just this run. Read the result before you post it.


QUICK TEST
----------

Run `safeshell --selftest` for the built-in check. Or inside safeshell, run
these. You should see what is after the #:

    echo "$(hostname)"                  # <HOST>
    echo "203.0.114.5"                  # <IP>
    echo 'API_KEY=abc123xyz'            # API_KEY=<REDACTED>
    echo 127.0.0.1                      # unchanged
    printf 'API_KEY=abc123xyz'          # API_KEY=<REDACTED>
    echo hello | unredact               # hello (passed through)
    secret TEST_VALUE                   # asks with the screen hidden

More levels: at level 3, `echo /home/alice/x` shows /home/<USER>/x. At level 4,
`echo shop.mycompany.com:8443` shows <DOMAIN>:<PORT> while
`echo localhost:3000` stays readable. At level 1, IPs and emails stay visible:
that is the choice.


IF SOMETHING LOOKS WRONG
------------------------

Run `safeshell --doctor` first. It checks your shell, distro and terminal and
says what it found.

"already inside safeshell", but the prompt shows my real hostname
  That window inherited safeshell's settings without being protected (for
  example a terminal started from inside a protected session). Open a fresh
  terminal from your desktop menu and try again.

My prompt still shows the real hostname inside safeshell
  A prompt theme or PROMPT_COMMAND is changing the prompt after your startup
  file runs. Use the default prompt while streaming.

The screen looks wrong after su - / sudo -i / ssh (fixed in 8.2.1)
  Update to 8.2.1. Before it, the prompt of the inner shell was redrawn with a different width, so wrapped
  lines, Up-arrow and backspace landed in the wrong place. If it still looks wrong, type `reset` or press
  Ctrl-L, and tell us your terminal and the shell you switched to (safeshell --doctor).

My username still shows
  That is deliberate at levels 1 and 2. Choose level 3 or 4.

Something I want hidden keeps showing
  Add it to your own names (see "YOUR OWN NAMES").

Something harmless keeps getting hidden
  Add it to your allowed patterns (see "YOUR OWN ALLOWED PATTERNS").

A line says [safeshell: line withheld]
  That one line took too long to check, so safeshell hid all of it instead of
  guessing. This is a safety feature, not a crash.

--scroll picked the wrong terminal
  Run it from a plain new window of the terminal you mean.


UPDATING AND UNINSTALLING
-------------------------

To update, run the newest installer. Your settings are kept. If you have the
old v7 block in ~/.bashrc, the installer replaces it with a one-line PATH
entry and saves a dated backup of ~/.bashrc first. Then:

    exit          (only if you are inside safeshell now)
    safeshell

An open safeshell keeps running the old version until you exit it.

To uninstall:

    sh install.sh --uninstall

That removes the program but keeps your settings. To remove those as well:

    rm -rf ~/.config/safeshell


FOR TINKERERS
-------------

  - Known names and home paths are the most important layer. Patterns alone
    can never learn your hostname.
  - Run the tests with:  python3 -m unittest discover -s tests -v
  - Rebuild the single file with:  python3 tools/build_txt.py
  - Found a leak or a false hit? Open an issue and describe the SHAPE of the
    text. Never paste a real secret.
  - A human check is still required: run output through safeshell, then read it
    yourself like a reviewer. Safeshell plus you, not safeshell instead of you.

MIT license. See LICENSE.

WHAT CHANGED BETWEEN VERSIONS
-----------------------------

See CHANGELOG.md (newest first).
```
