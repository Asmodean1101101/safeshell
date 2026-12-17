```text
================================================================================
  SAFESHELL v8.3.1 - hides secrets in your terminal output
================================================================================

WHAT IT IS
----------
Safeshell wraps your terminal and hides sensitive-looking text in command OUTPUT
(passwords, API keys, IP addresses, your hostname) before it reaches the screen.
It is for the moments you share your screen, stream, teach, or paste output into
a chat, a ticket or an AI.

It is a seatbelt, not a security product. It WILL miss things, so read the
output before anyone else sees it. Made for me and friends. No warranty.

Needs Python 3.6+ and bash or zsh on Linux. No sudo needed to install or run
(only the optional --random-host asks for it).


INSTALL
-------
    sh install.sh                 puts safeshell in ~/.local/bin (asks nothing)

Or use the single file, which is this README and the installer in one:

    less safeshell-8.3.0.txt      read it
    sh safeshell-8.3.0.txt        install it

"command not found" afterwards? Run  sh install.sh --add-path  and open a new
terminal. Add --dry-run to look first. Check a download with SHA256SUMS.


USE
---
    safeshell                  turn protection ON (opens a protected shell)
    safeshell --random-host    same, with a random system hostname until you exit
    exit                       turn it OFF
    some_command | unredact    show ONE command's output untouched
    safeshell --setup          choose the level (1-4) and which names to hide
    safeshell --preflight FILE look at a file BEFORE you show it
    safeshell --scroll         find your terminal; how to raise its scrollback
    safeshell --help           every command

Start safeshell BEFORE you stream or share. You are protected when your prompt
starts with [ss:2] (the number is your level) and shows <HOST> (dots added to match the length), not your real
hostname.


CLEAN UP YOUR HISTORY
---------------------
    safeshell --delete                     find secret-looking lines and remove
    safeshell --historyerase 5             remove the last 5 history entries
    safeshell --historyerase --match TEXT  remove every entry containing TEXT
    safeshell --historyerase --shredall    empty EVERY history file (bash, zsh,
                                           fish, python, ...)

Removed text is overwritten (random bytes, then zeros) before it is deleted.
Best effort only: copy-on-write filesystems (btrfs, ZFS) and SSDs may keep old
bytes, earlier backups keep them too, and your open shells can write entries
back when they close. If a secret was in your history, rotate it.


WHAT IT CANNOT DO
-----------------
It hides what is printed. It does not hide screenshots, full-screen programs
(vim, less, htop), what you type or paste yourself, or anything a program does
with your files. It does not protect a machine someone else already controls.


MORE
----
    docs/GUIDE.md    levels side by side, settings, every command, hiding ports,
                     your own names and patterns, troubleshooting, uninstalling
    CHANGELOG.md     what changed in each version
    SECURITY.md      what it protects and what it does not

(The guide is in the repository download, not in the single .txt file.)

Run the tests:  python3 -m unittest discover -s tests -v
Found a leak or a false hit? Open an issue and describe the SHAPE of the text.
Never paste a real secret.

MIT license. See LICENSE.
```
