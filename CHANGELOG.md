```text
================================================================================
  SAFESHELL - CHANGELOG (the track record)
================================================================================

The numbers below were measured on one Ubuntu 24.04 machine (Python 3.11 to
3.13). Read "Not tested" at the end of the v8.0.0 entry.

Newest first. The v5 to v7.11 history is kept word for word at the bottom.

WHAT CHANGED IN v8.1.1
----------------------
  Memory
  - The table behind numbered stand-ins (<IP-1>, <KEY-2>...) no longer holds the real values. It keeps a
    keyed digest (BLAKE2b, 16 bytes, random key made fresh for each session) of each value, which is all
    it needs to give the same value the same number. The key lives only in memory and is carried across
    a settings reload so numbers stay stable.
  - The process now sets no core dump (limit 0) and "not dumpable" at start (Linux, best effort, never
    fatal). Another process of the same user can no longer read its memory through /proc/PID/mem,
    /proc/PID/environ, /proc/PID/maps or ptrace (gdb, gcore). Root can still read it.
  What this does and does not cover (read this)
  - The number table holds digests. The filter still holds real values: it keeps the last 300 secret
    values it learned and the values you registered (`secret NAME`, environment secrets) in plain text,
    because it must find them again inside later text. So a memory dump of the filter, by root, still shows
    real values. Hiding those too would mean a different way of matching repeats, and is not done.
  - Values also pass through memory briefly while a line is being filtered (not wiped afterwards).
  - The shell running underneath is a separate process and is NOT protected: a new program resets the
    "not dumpable" flag, so another process of the same user can read your shell's memory, as with any
    normal terminal. This is not new.
  - A short, guessable value (an IPv4 address) could be recovered from its digest by someone who also holds
    the key. Passwords and tokens cannot.
  - Typed commands go to the shell's history file as before (mode 0600). `safeshell --history off`,
    `--delete` and `--historyerase` are the tools for that.
  Attack test (a second program playing an unprivileged attacker; fake canary secrets; one Linux sandbox,
  numbering on, a real session in a pseudo-terminal; 8.0.2 and 8.1.1 side by side)
    Attacker                                              8.0.2                    8.1.1
    Another user reads the filter's memory                blocked                  blocked
    Same user reads /proc/PID/mem                         read it; found canaries  blocked
    Same user attaches with ptrace                        attached                 blocked
    Same user reads /proc/PID/environ and maps           readable                 blocked
    Core-dump limit on the running filter                 unlimited                0
    Root scans the filter (out of scope)                  canaries found           canaries found (learned list)
    Same user scans the shell underneath                  canaries found           canaries found (unchanged)
  Not shown by the test: the crash-and-core-file check was inconclusive (the old version wrote no core file
  in that sandbox either), so only the core limit of 0 and the unit test back that claim. Not tested on a
  desktop, on other distributions, with zsh, or under Yama ptrace_scope.
  Tests: 6 new (tests/test_memory.py). Full suite: 136 run, all pass, 1 skipped.

WHAT CHANGED IN v8.0.2
----------------------
  Policy
  - Level 1 is now exactly: secrets (passwords, password hashes, API keys, tokens, card numbers, private
    keys) plus the hostname of the machine you are on. Your own names (known_values) are hidden from
    level 2 up; at level 1 they stay visible. Level 2 and above behave as before.
  Numbering (--aliases, the setup question)
  - Numbered stand-ins now cover EVERY kind of hidden text, one counter per kind: <REDACTED-1>, <KEY-1>,
    <HASH-1>, <CC-1>, <URL_CRED-1>, <SSH_KEY-1>, <TOKEN-1>, <KNOWN-1>, <USER-1>, <EMAIL-1>, <IP-1>,
    <UUID-1>... The same value always gets the same number (case-sensitive for secrets, case-blind for
    names and addresses); one private key is one value; a secret and its base64 or URL-encoded form share
    a number. Only the hostname of the current machine stays a plain <HOST>. Other machines' names are
    <HOST-1>. Output you type no longer uses up numbers.
  Gaps closed
  1  Quoted passwords with spaces ('my pass word') are hidden whole; $VARIABLE references are left visible.
  2  Secrets on the lines after their label: YAML block scalars (password: | and >), k8s/compose/JSON
     "name: DB_PASSWORD" + "value: ...", and the inline {"name":...,"value":...} form.
  3  ~/.pgpass lines (host:port:db:user:password).
  4  Labels in other languages (Passwort, Kennwort, mot de passe, contraseña, senha, hasło...).
  5  Windows LM:NT pairs (pwdump/secretsdump) and NTLM/NT-hash labels. New: password hashes (sha512/256/
     md5-crypt, bcrypt, yescrypt, htpasswd, argon2, pbkdf2, phpass, LDAP) are hidden as <HASH> at every level.
  6  Card security codes (cvv, cvc) and card_number labels.
  7  A bare card number is hidden when it has the right length and Luhn check for a real card network
     (Visa, Mastercard, Amex, Discover, Diners, JCB, UnionPay), or sits in a JSON/line with card words.
     Numbers introduced by id, order, ref, serial, timestamp... stay visible.
  8  Notion, Linear, HubSpot, Sentry, PlanetScale, Postman, Databricks, Atlassian, Supabase, Mailchimp,
     Doppler, Pulumi, Terraform Cloud, New Relic, Replicate, Perplexity, xAI, Brevo, Airtable, Figma,
     Bitbucket, Dropbox, Grafana Cloud, Telegram and Azure SAS signatures.
  9  A private key block that is cut short (head, ^C, a file that only mentions BEGIN PRIVATE KEY) ends at
     the first line that is not key text, and every new prompt or command starts clean. Before, it hid up
     to 3000 following lines.
  10 Hostname sources: /proc/sys/kernel/hostname, $HOST, the hostnamectl pretty name (/etc/machine-info)
     and the other names this machine has in /etc/hosts.
  11 The hostname's domain is hidden with it (labbox.local, labbox.corp.example.com) but a file extension
     is kept (labbox.log).
  12 Trailing digits (labbox1, labbox01), except for common distro names (ubuntu, debian...) and versions
     (ubuntu22.04).
  Fewer false hits
  - "==" is a comparison, not a label (PyJWT==2.15.0 no longer becomes PyJWT=<REDACTED>); names after a slash
    are not labels (x86/PAT:); a maybe-secret label followed by code is left alone (key = Fernet.generate_key()).

WHAT CHANGED IN v8.0.1
----------------------
  - --setup: pressing Enter now keeps your current level, stand-ins and ports (it used to reset
    them to STANDARD / off). Ctrl-D or Ctrl-C cancels and changes nothing (it used to save defaults).
    Everything is saved at the end, so a half-finished setup can no longer leave a mixed state.
  - The protected shell no longer inherits Python's ignored SIGPIPE. Before, `cmd | head` made cmd print
    "write error: Broken pipe" (once per write, so hundreds of times in a loop) instead of ending quietly.
  - unredact asks for confirmation based on the level in force now, not the one the shell started with.
  - --level, --setup and --status warn when SAFESHELL_LEVEL_OVERRIDE is set, because it wins over the saved level.

WHAT CHANGED IN v8.0.0
----------------------

  New       Four cumulative levels with names: 1 secrets, 2 standard, 3 private, 4 public.
            low/medium/high/max/protect still work. The hostname is hidden at every level.
  New       Numbered stand-ins (--aliases): <IP-1>, <IP-2>, so a viewer can follow
            "this host talks to that host" without seeing either.
  New       --ports on|off (and a fourth setup question) hides every port in listen
            lines, host:port, port mappings, URLs and port labels, localhost ones
            too. Numbered (<PORT-1>) when stand-ins are on. Off by default.
  New       --keep RANGE leaves a range visible (10.77.0.0/16, 10.88.4.0/24).
  New       --preflight [PATH...] scans a .env or compose file and reports which lines would be hidden.
  New       --discover lists where secrets probably live (names and counts only).
  New       --filter, --init, --doctor, --panic, secret NAME, and `cmd | unredact`
            (one command shown raw; level 4 asks on /dev/tty first).
  New       The filter learns: a value caught once is hidden everywhere after it, in raw,
            URL-encoded and base64 form, including values typed in `export X=...`.
  New       One-file installer: dist/safeshell-8.0.0.txt is readme and installer in one
            (`less` it, `sh` it). install.sh does the same from a checkout.
  Changed   Rewritten around one rule engine (vendor key formats, URL credentials, labels,
            command-line flags, cards, identity, private, public, generic token detector).
  Changed   Output streams while it is produced (partial lines flush after about 0.12 s)
            instead of waiting for a newline.
  Changed   Per-line time budget: a line that takes too long is replaced by
            "[safeshell: line withheld]", never shown.
  Changed   The installer no longer puts the program in ~/.bashrc. Only a PATH line;
            an old v7 block is replaced after a dated backup.
  Changed   Config lives in ~/.config/safeshell (adds aliases and keep_ranges).
  Fixed     Leaks found by comparing against v7.11 on 42 fake secrets in unusual shapes:
            v7.11 at LOW leaked 15 of 42; v8 leaked 3 before its last patch and 0 after
            (XML elements, escaped JSON, redis://:pw@host).
  Fixed     Changing a setting inside a running session (--setup, --level, --aliases,
            --ports) now applies by the very next prompt, and the [ss:3] tag follows it.
            It used to lag a second and the tag stayed on the starting level.
            Found while using it on Artix.
  Fixed     False positives: at MEDIUM v7.11 changed 12 of 19 ordinary lines (versions,
            package names, "Key: value", commit ids); v8 changed 0 of 19.
  Tested    86 tests, all passing: engine (Python 3.11, 3.12, 3.13), real bash, zsh and
            dash sessions in a pseudo-terminal (including changing the level, --setup and
            --ports inside a running session), installer (sh and dash), selftest, a
            Python 3.6 syntax check, a ReDoS timing test, ordinary command output
            (df, mount, ls, dpkg, pip).
  Tested    Generic detector on random tokens: letters-and-digits tokens of 20 characters
            or fewer are found about 76-90% of the time; 32+ characters about 99%.
  Lesson    One Engine reused across test cases "learned" earlier secrets and hid
            leaks: a first run said 0 leaks of 94. Every case now gets a fresh Engine.
  Lesson    Learning the value of `password: password` poisoned later output. Only
            secret-looking, non-word values are learned.
  Note      Ordinary tokens hidden by level (package names, build ids): about 1.4% at 2,
            2.5% at 3, 3.9% at 4. That is the price of catching random strings.
  Note      Not hidden, by design or limit: full-screen programs (vim, htop, less), secrets
            split over lines or paused longer than ~120 ms, look-alike Cyrillic letters in
            labels, bare names like allegro.pl at level 4 without a scheme, typed text as
            you type it. See SECURITY.md.

  Not tested (said plainly):
            Fedora/RHEL, Arch/Artix, SUSE and Alpine runs exist only as CI configuration.
            The installer under busybox ash, ksh and posh was only syntax-checked (-n).
            Artix is used by hand by the author, but is not part of the CI.

----------------------------------------------------------------------
HISTORY (v7.11 and earlier, unchanged)
----------------------------------------------------------------------

WHAT CHANGED IN v7.11
---------------------

  New       The level and your name lists apply while safeshell is running. The
            filter checks posture, known_values, allow_patterns and
            show_domains four times a second and reloads when one changes. A
            half-written or invalid posture file is ignored (the current level is
            kept, never a fall back to MEDIUM).
  New       The prompt follows the level: a hook before each prompt reads the
            posture file, rebuilds the masked prompt (so HIGH hides <USER> in it)
            and prints "[safeshell] level now ...".
  Changed   `safeshell --setup` inside safeshell no longer says to restart.
            `safeshell --status` adds "running now" (the level in force).
  Changed   The prompt-masking code in the ~/.bashrc block is now a function.
  Note      Needs the installer re-run AND one restart of safeshell, since the
            running filter is the old version until then.
  Lesson    The level was read once at start, so a saved choice and the running
            level could differ with nothing on screen saying so.

WHAT CHANGED IN v7.10
---------------------

  New       Your own allowed patterns: ~/.config/safeshell/allow_patterns lists
            text that the random-string detector must leave alone. One entry per
            line: plain text with * as a wildcard, or re: and a regular
            expression. An entry is compared with the whole word around the
            suspicious text, so a path with dots in it still matches.
            It only quiets the random-string detector. Labeled secrets
            (API_KEY=...), known key formats and the names in known_values stay
            hidden even inside an allowed path.
  New       `safeshell --status` shows how many allowed patterns are loaded.
  Changed   The installer creates the file once from a template and never
            overwrites it. Before, the only fix for a false hit was editing
            ALLOW_PATTERNS inside the script, and every update overwrote that.
  Tested    Entries apply (plain, wildcard with dots, regex); a broken regex line
            is skipped without a crash; an empty or missing file changes
            nothing; the installer run twice keeps the list.
  Lesson    A fix that lives inside the script cannot survive an update. User
            settings belong in the settings folder.

WHAT CHANGED IN v7.9.3
----------------------

  Fixed     Paths were being hidden as random strings at EVERY level, including
            LOW. The detector judged a whole path as one string, and only paths
            starting with a few system folders were exempt. Relative paths, ~/
            paths and dated folders (odysseus-audit-20261125-221933/parts/38.txt)
            became <LONG_STRING_REDACTED>. A path is now judged one piece at a
            time between the slashes, so only a piece that really looks like a
            token or a hash is hidden. Words joined by - or _ (Game-Win64-
            Shipping) count as names. Disk serials under /dev stay readable.
  Fixed     A secret used as a folder name under a system folder
            (/tmp/<random>/config) was shown. v7.9.1 hid it; the v7.9.2 change
            that keeps long system paths readable introduced the leak. It is
            hidden again. Container and commit ids (plain
            hex) under system folders stay readable.
  Fixed     ~/.cache/<random>/db was skipped because the text before it was a
            dot. A path after a dot folder is now checked.
  Tested    Path cases and secret cases at all four levels, plus generated
            lines compared with v7.9.2: the new version hides random folder
            names the old one showed. The only newly visible items were random
            strings of letters only, which the old version also showed when
            they stood alone. Known gap: a random string of letters only (no
            digits), 24 or more characters long.
  Lesson    v7.9.2 fixed false hits on paths and, in doing so, opened a leak.
            A fix has to be tested against secrets as well as against the false
            hits it removes.

WHAT CHANGED IN v7.9.2
----------------------

  Fixed     Programs started inside safeshell no longer print "write error:
         Broken pipe" on `cmd | head` and similar (safeshell was passing on
         Python's ignored SIGPIPE). Long file paths under /home, /usr, /var,
         /etc, /opt, /tmp... are no longer hidden as random strings at LOW and
         MEDIUM.

WHAT CHANGED IN v7.9.1
----------------------

  Docs      README shortened: the long per-version sections were replaced by one
            line per version. The code is identical to v7.9 (the version string
            still says 7.9). Two uploaded copies of this edition are identical.
  Lesson    Six full "what changed" sections had grown the README to about 1,900
            lines. The detail now lives in this file.

WHAT CHANGED IN v7.9
--------------------

  Fixed     A terminal that merely INHERITED safeshell's environment (a new
            window, tmux or file manager started from inside a protected shell)
            said "already inside safeshell", refused to start it, and showed
            your real hostname in its prompt: unprotected, but looking
            protected. safeshell now remembers which terminal it created
            (SAFESHELL_TTY) and only counts that one as "inside". Other windows
            can start safeshell normally. Also: a shell started inside safeshell
            (typing bash) now gets the masked prompt too, and the prompt/history
            markers are no longer passed on to child programs. Re-run the
            installer, and start safeshell in a fresh window.

WHAT CHANGED IN v7.8
--------------------

  New       safeshell --historyerase N: erase only the last N lines of your bash
            history instead of all of it. Shows them with secrets hidden and
            asks y/N. Works with --yes. Needs the new ~/.bashrc block so the
            erase command itself is not counted and this terminal's memory is
            refreshed: re-run the installer. Without a number it works as before.

WHAT CHANGED IN v7.7
--------------------

  Fixed     Piping a safeshell command into something that stops reading early
            (safeshell --help | head -3) printed a Python error. It now stops
            quietly with exit code 1. A --delete that loses its output pipe
            stops before deleting anything.

WHAT CHANGED IN v7.6
--------------------

  New       safeshell --help (also -h and help): prints every command, grouped,
            with one-line descriptions. safeshell --version prints the version.
            Mistyped options now print one short line that points to --help
            instead of a long usage block. Nothing else changed.

WHAT CHANGED IN v7.5
--------------------

  Changed   safeshell --scroll now recognises far more terminals (it looks at the
            programs above your shell, not only environment variables) and
            changes the setting itself for GNOME Terminal, GNOME Console,
            Ptyxis, XFCE Terminal 1.1+, Konsole (current tab) and tmux. Other
            terminals, SSH sessions and the Linux console get exact steps.
            Nothing else changed.

WHAT CHANGED IN v7.4
--------------------

  New       safeshell --historyerase [--all] [--yes]: empty your whole bash
            history file (and with --all, the common python / node / mysql /
            psql / sqlite / redis / less history files). Asks you to type yes.
            Also clears the current terminal's in-memory history.
  Changed   The ~/.bashrc block has a new `safeshell` function that handles
            --historyerase as well as --delete. Re-run the installer.

WHAT CHANGED IN v7.3
--------------------

  New       safeshell --scroll [N]: detect your terminal and raise its
            scrollback to N lines (100 to 1000000). It changes GNOME Terminal
            and tmux itself, and prints exact steps for other terminals.
            No argument: show what it sees. Nothing else changed; the ~/.bashrc
            block is the same as v7.2.

WHAT CHANGED IN v7.2
--------------------

  New       safeshell --history: toggle bash history ON/OFF for safeshell
            sessions (on / off / status also work). Saved, shown in the
            banner and in --status. Applies at the next safeshell start.
  New       safeshell --delete: scan the history file for secret-looking lines,
            preview them redacted, ask, delete. --dry-run, --yes, --strict, and
            extra file names are supported. No backup is kept (it would keep
            the secrets).
  New       ~/.bashrc block: enforces history OFF inside safeshell, and adds a
            `safeshell` function so --delete also refreshes the history held
            in the current terminal's memory. Re-run the installer to get it.

WHAT CHANGED IN v7.1
--------------------

  New       First-run setup: two questions (how careful, which names to hide)
            with LOW / MEDIUM / HIGH / PROTECT YOUR ASS!!!
            postures. `safeshell --setup` redoes it,
            `safeshell --status` shows it.
  Changed   Home-folder names (/home/alice) are now shown at LOW and MEDIUM and
            hidden at HIGH, because they contain your username and the username
            is allowed to show below HIGH. v7 hid them always. Choose HIGH or
            higher to keep that behavior.
  New       Kubernetes pod names (kubernetes-dashboard-5c8b9d7f6-x2k9p) are no
            longer hidden as random strings, so Kubernetes lessons stay readable.
            Only names in Kubernetes' own format are allowed; a real random
            token almost never fits it. A pod name that has a password label
            on the same line (password=...) is still hidden by that rule.
  New       Your hostname is hidden at every level even if known_values is
            edited or emptied.
  New       The banner shows your posture and what is not covered.
  New       The installer warns if your login shell is not bash.
  Note      Setup runs the first time you START safeshell, not during the
            install: pasting the installer into a terminal would feed the
            rest of the paste into any question.

WHAT CHANGED IN v7
------------------

  Same three commands. Nothing new to learn; only how output is handled.

  Fixed     Output with NO trailing newline (printf 'API_KEY=...' with no \n, or a
            line that arrives in slow pieces) was shown raw after 50 ms. It is
            now held until the line completes (up to one second), or shown
            redacted. Prompts, your own typing, and full-screen programs are
            still shown instantly, so the shell feels the same.
  Fixed     Color and erase codes (grep --color, ls --color) could split a word
            like PASSWORD from its "=" so the value was not hidden. Lines are now
            checked with those codes removed. A line that needed nothing hidden
            keeps its colors; a line that did is shown without colors.
  Fixed     A lone carriage return (progress bars) now ends a line, so progress
            output still updates live.
  Fixed     A very long line of unbroken letters and digits (a one-line base64 blob,
            tens of thousands of characters) could make the terminal look frozen
            for seconds. One rule was slow on it; it is now fast.
  Docs      Four-part numbers (6.1.0.5) look like IPs and are hidden; README now
            says so. Older bash (before 5.1) may show a prompt about a second
            late; everything else is unchanged.

WHAT CHANGED IN v6
------------------

  Removed   safeoff / safeon / safestatus. The toggle was a file that stayed
            behind after you left safeshell, so the NEXT session could start
            with redaction silently off while the banner said ON. The
            interface is now just: safeshell, exit, | unredact.
  Fixed     Times such as 12:34:56 and MAC addresses were being turned into
            <IPV6>. Times are left alone; MAC addresses now show as <MAC>.
  Fixed     127.0.0.1 was turned into <IP>. It is now left alone.
  Fixed     /root was never redacted. It is now.
  Fixed     Words like "Author:", "passed:", "MANPATH=" and "DESKTOP_SESSION="
            were blanked. Labels now match whole words (API_KEY, db-password,
            SSH_AUTH_SOCK) instead of any text that contains "key" or "auth".
  Fixed     "Basic ..." in ordinary text was blanked. Only Authorization
            headers and "Bearer <token>" are treated as credentials now.
  Fixed     The installer no longer adds duplicate lines to ~/.bashrc when you
            run it twice. It owns one marked block and rewrites it.
  Fixed     Needed Python 3.9 or newer just to exit. Now works on older ones.
  Docs      README now matches what the installer actually does.

UPGRADING FROM v7.8 and older (v7.7 ... v6): run the v7.9 installer. Next time you start safeshell it
asks its two questions once. Your known_values are kept (a dated backup is made).

v5 (earliest edition in this record)
------------------------------------

  The README described five layers (known values, labeled secrets, known-prefix
  keys, random-looking strings, and the prompt) and a safeoff / safeon /
  safestatus toggle, which v6 removed. Its installer already ran in "slim mode"
  (hostname only), but the README still described auto-adding the username,
  LAN addresses, the folder name and container names. v6 fixed that mismatch
  ("README now matches what the installer actually does").

RECURRING THEMES (what the record shows)
----------------------------------------

  - Most fixes were false hits (harmless text hidden) or misses on odd input
    (no newline, colors, very long lines). Each time the rule was narrowed, the
    test list grew.
  - README and installer drifted apart more than once (v5, v7.9.1). Check them
    together before releasing.
  - Anything the user edits belongs in the settings folder, not in the script
    (known_values since v5; allow_patterns since v7.10).

STILL NOT COVERED (unchanged)
-----------------------------

  What you type or paste; files on disk; full-screen programs (nano, vim, less);
  a secret split across two lines or encoded; images and binary output; window
  titles; a short unlabeled password that looks like a word; a random string of
  letters only. You are still the last line of defense.
```
