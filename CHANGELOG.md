```text
================================================================================
  SAFESHELL - CHANGELOG (the track record)
================================================================================

The numbers below were measured on one Ubuntu 24.04 machine (Python 3.11 to
3.13). Read "Not tested" at the end of the v8.0.0 entry.

Newest first. The v5 to v7.11 history is kept word for word at the bottom.

WHAT CHANGED IN v8.3.2
----------------------
  Rev. 2026-12-30 - parts of some secrets were shown
  - Problem 1: if a new secret contained an earlier one, only the old part was hidden. After DB_PASSWORD=orchard42,
    the line DB_ROOT_PASSWORD=orchard42-Root!9x was shown as <REDACTED>-Root!9x. At every level.
  - Problem 2, same cause: a password that contained your hostname, user name or one of your own names was hidden
    only in part, the FIRST time it appeared: API_KEY=<HOST>-Qx81zz.
  - Cause: known values and names were replaced before the "what follows password=" rules ran. Those rules then saw a
    value starting with "<" and took it for an already hidden one.
  - Now labels, commands, key formats and URL logins are judged on the raw text first. A stand-in counts as "already
    hidden" only when nothing is glued to it. A known secret found at the start of a longer word hides the whole word.
  - Fixed: `password is a.b.c` stopped at the first dot, and token='abc12.def34' was taken for program code.
  - Fixed: `| unredact` at level 4 never worked. It could not open the terminal to ask, so it always answered "cannot
    ask for confirmation". It now asks, and shows the output only after y.
  - New shapes: recovery and backup codes, seed phrases, PINs, social security numbers and Redis passwords (with their label);
    disk recovery keys (systemd/LUKS, BitLocker, FileVault); bank account numbers (<IBAN>, level 2 and up).
  - Corrected: the guide said short random strings are caught "about 8 times in 10". That was only true at level 4.
    docs/GUIDE.md now has the measured table.
  - Tests: tests/test_overlap.py (12 tests; the leak and unredact ones fail on 8.3.1). A separate fuzz run of about 30,000
    overlapping secrets showed a piece of the secret about 5,000 times on 8.3.1 and never on 8.3.2. On 300,000 lines of ordinary
    text (man pages, sources, package lists, logs) no extra line is hidden.
  - Not tested: a real desktop terminal, --random-host in this round, other distros than Ubuntu 24.04.

WHAT CHANGED IN v8.3.1
----------------------
  Rev. 2026-12-21 - the prompt row went blank when you used the up arrow while a background program was printing
  - Problem: press Ctrl+C on a program that keeps printing from a background process (a sandbox shutting down, a
    VPN client), then tap the up arrow. The prompt row was wiped and the recalled command appeared on a blank line.
  - Cause (reproduced): output from the background process ended in a newline, which made safeshell treat
    what came next as command output. Your shell's own line editing (history recall, backspace, redraw) then
    looked like a half-printed line, and when safeshell revised that line it sent "erase the whole row", which also
    erased the prompt on it.
  - Now, between the prompt appearing and the next command starting, line editing goes straight to the screen as
    you type it, and no erase-line is sent for it. Complete lines of output are filtered exactly as before. The raw
    bytes sent to the terminal now match plain bash's, byte for byte, in the reproduction.
  - Not a safeshell fault, and unchanged: readline itself skips over the prompt with cursor-right codes when
    background text has moved the cursor, so the row can still look indented in plain bash too. No text is lost.
  - Known, unchanged: the FIRST line that arrives after a prompt is taken for what you typed and is shown as it is.
  - Also fixed: a secret you type (export TOKEN=...) is now hidden from the very next line of output. It used to
    take effect only after one more line had been processed, which another quirk happened to cover.
  - Tests: tests/test_editing.py (7 tests). Two fail on 8.3.0, and all pass now.
  - Not tested: zsh, other terminals than a pseudo-terminal emulator, the user's own firejail/VPN program.

WHAT CHANGED IN v8.3.0
----------------------
  Rev. 2026-12-16 - a random hostname for the length of a session
  - New: `safeshell --random-host` sets a random system hostname (like quiet-otter-07), opens the protected shell,
    and puts the old name back when the session ends. It asks for sudo once, at the start. A small root helper
    waits for safeshell to go away, so the name also comes back if the window is closed or safeshell is killed.
  - The change is transient: /etc/hostname and /etc/hosts are not touched, and a reboot restores the name.
    One --random-host session at a time. While it runs, the real name is kept in /run/safeshell-hostname.
  - Fixed: a hostname changed during a session was shown in the clear, because the name was read once at startup.
    safeshell now notices the rename, hides the new name, and keeps hiding the old one.
  - Tests: tests/test_random_host.py (6 tests, no root needed). Also run by hand with real sudo (with and without
    use_pty) in a private UTS namespace: exit, closed terminal, kill -9, Ctrl+C at the password, a second session.
  - Not tested: a real desktop, NetworkManager or systemd-hostnamed renaming underneath it, other distros.

WHAT CHANGED IN v8.2.5
----------------------
  Rev. 2026-12-15 - output could vanish with no message at all
  - Problem: while running disk tools (wipefs, blkid -p, parted, cryptsetup luksFormat) inside safeshell, a
    person saw the command they typed, then the next prompt, and nothing in between. No output, no stand-in,
    no notice. The commands had worked (the output was there if you ran them into a file).
  - Cause that was found and reproduced: if a "prompt starts" marker arrived without its matching "prompt
    ends" marker, safeshell treated everything after it as the prompt, and threw it away when the next
    prompt or command began. Why that happened on that laptop is not proven (it could not be reproduced with
    plain bash, Fedora-style prompts, bash-preexec, pasted lines or sudo in the test machine).
  - Fixed, three ways:
    1. Text held as "the prompt" is now shown (filtered like any output) when the command starts, when the
       next prompt starts, when the shell ends, or after 0.8 seconds of quiet. It is never dropped.
    2. Half of a marker that never finished is shown as ordinary text after 0.5 seconds, not held forever.
    3. Safety net: if a command printed visible text and none of it was shown, safeshell now says so:
       "[safeshell: this command printed N characters that were not shown. Nothing was lost on disk; run it
       again, or with | unredact.]". A command that printed nothing, or only control codes, says nothing.
  - New, off by default: SAFESHELL_DEBUG=/path/to/file writes one line per marker and decision (state and
    character counts, never the text itself; file mode 0600). To find a cause the next time it happens.
  - Also: `safeshell --filter | head` no longer prints a Python "Broken pipe" message.
  - Tests: tests/test_swallow.py (25 tests: broken markers cut at random places with random pauses, and a
    real shell in a pseudo-terminal with stand-ins for sudo, blkid, wipefs, parted, fdisk and cryptsetup).
    The stream-level ones fail on 8.2.4 and pass now. The whole suite (261 tests) passes.
  - Not tested: other operating systems, other shells than bash, or the user's own laptop.

WHAT CHANGED IN v8.2.4
----------------------
  Rev. 2026-12-14 - packaging and documentation fixes only. The program (bin/safeshell) is unchanged.
  - Both SHA256SUMS files now list only files that exist. The top one named a file that lives in dist/, and the
    dist/ one named a file that is not there. The dist/ file now lists only the single-file download.
  - bin/safeshell and install.sh are marked executable in the archive.
  - This changelog and docs/GUIDE.md now say what is true about CI: the configuration is included
    (.github/workflows/ci.yml) but it has not run yet, so no other system has been tested by it.

  A shell was left running when safeshell could not write its output
  - Problem: if the output of safeshell stopped being read (for example `safeshell | head -n 1`, or a broken
    connection), safeshell waited forever for the shell inside it, which stayed alive with its folder and
    anything you had typed.
  - Now, whenever safeshell leaves for any reason other than the shell ending by itself, it tells the shell to
    hang up, waits two seconds, and forces it to end. Then it shreds its temp folder.

WHAT CHANGED IN v8.2.3
----------------------
  Backspace seemed to delete text when a command line wrapped
  - Problem: when the prompt plus what you typed ran past the right edge of the window, backspace (and history
    recall) redrew the wrong rows and parts of the prompt and your input vanished from the screen.
  - Cause: bash measures its prompt with your real hostname, but safeshell shows <HOST>, which has a different
    width. Since v8.2.1 this was corrected for a shell inside the shell only, not for the main prompt.
  - Now the main prompt is also kept at the width of the real one (a short hostname shows as ** or <H>, a long one
    as <HOST> followed by dots).

WHAT CHANGED IN v8.2.2
----------------------
  - Closing the window now shreds the session's temp folder. Writing to the closed terminal used to fail and
    skip that step.
  - Starting safeshell shreds (overwrites, then deletes) temp folders left by earlier sessions. Folders of open sessions are locked and kept.
    A session still running the OLD program has no lock, so its folder is removed too.
  - Shell history is not touched by either change.

WHAT CHANGED IN v8.2.1
----------------------
  A shell inside the shell (su -, sudo -i, ssh, docker exec -it ...) no longer draws wrongly
  - Problem: after `su -` the root shell worked, but its screen showed odd errors: a long command wrapped in the
    wrong place, history recall (Up arrow) and backspace left stray characters, and a tab completion could repaint
    the line. Cause: the root shell does not print safeshell's markers, so its prompt and your typing were treated as
    ONE line of ordinary output. That line was cleaned and redrawn, which removed the cursor codes (ESC[K) the shell
    needs, and the hostname stand-in <HOST> made the prompt a different width from the one the root shell had
    measured, so its cursor maths ended up in the wrong column.
  - The prompt of such a shell is now found by its look (the line stops, quiet, after "# " "$ " "% " or "> ") and
    shown once, with the colours and window title kept and the hostname hidden. The stand-in is made EXACTLY as wide
    as the real name, in this inner prompt only (your main prompt and all output still say <HOST>): <HOSTNAME> followed by
    dots for a name of 10 or more characters (root@<HOSTNAME>.......:~#), <HOST> plus dots for 6 to 9, or a shorter
    <HO> / <H> / ** for a very short one (srv1, pi). The dots show the length of the real name.
  - What you type after that prompt, and every cursor or editing code the shell sends, now reaches the terminal as
    it arrives and unchanged. A redrawn prompt (tab completion, history recall, a window resize) is swapped for the
    same hidden twin. What you type is not hidden, as in the main shell; a secret you type is still learned and
    hidden when it is printed later.
  - Command output inside the nested shell is filtered line by line, as before.
  - The main shell's own prompt is unchanged (it is the hooked one; its hostname stand-in is still <HOST>).
  - A Password: line before the new shell (su -) no longer holds that shell's first prompt back until you press a key.
  - The prompt is found even when the shell prints codes after it (zsh prints ESC[?2004h there) and for prompts ending
    in a glyph such as the heavy right angle quote or lambda.
  - zsh prints ESC = and ESC > around its prompt; those no longer stop the prompt being recognised.
  - Safety net: a line held back after a Password: label that has been quiet for half a second is shown (fully
    filtered) instead of waiting for a keypress.
  - New tests/test_nested.py (12 tests: prompt width for long and short names, no erase-and-redraw while typing, wrapped
    lines and history recall, output still filtered, and the safeshell prompt coming back after `exit`).
  - Not tested: a real `su -` as an ordinary user with a password, ssh to another machine, tmux, and a terminal other
    than the pty used by the tests. Known limit: if a redrawn prompt is split across two reads, that redraw shows the
    real name once.

WHAT CHANGED IN v8.2.0
----------------------
  --historyerase now overwrites the old bytes, and can be aimed
  - Before, --historyerase truncated the file: the disk blocks that held the old text were freed but not
    overwritten. Now each erase first overwrites the bytes it removes, twice (random bytes, then zeros), and
    calls fsync after each pass, then cuts the file. One thread, one open file, no temp file.
  - It overwrites exactly the bytes of the removed lines, then moves the lines you keep up. If it is killed half way,
    the removed text is already destroyed and every kept line is still there (a partial move can leave a duplicate).
  - Aim it: N removes the last N lines; --match TEXT removes every line containing TEXT; --file F works on
    another history file. Only the removed lines are overwritten; the lines before them are never written. A HISTTIMEFORMAT stamp goes with its
    command. N and --match cannot be combined.
  - --all is replaced by --shredall (the old --all now stops with a message pointing at it). --shredall overwrites
    and empties every history file: bash (or $HISTFILE), python, node, mysql, psql, sqlite, redis, less, and now
    also ~/.zsh_history and fish_history.
  - A file that is not a plain file, is a symlink, or changed size while safeshell was working is refused with
    nothing written.
  - Honest limits are printed after each erase: copy-on-write filesystems (btrfs, ZFS, bcachefs, nilfs2) cannot
    be overwritten this way; an SSD may keep remapped copies; network and layered filesystems decide for
    themselves; backups and snapshots keep the old text.
  - --delete (the secret-pattern scan) now overwrites the lines it removes in the same way. Before, it wrote a
    new file and renamed it over the old one, which left the old blocks, secret and all, on the disk.
  - fish and zsh histories are handled by ENTRY: a fish "- cmd:" block with its when/paths lines, and a zsh command
    continued with a trailing backslash, are matched and removed whole in --historyerase N, --match and --delete.
    Before, only one line was cut, which would have corrupted the file.
  - After each erase safeshell lists your shells that are open on a terminal (they can write the erased entries back
    when they close) and, on an SSD that accepts discard, prints the fstrim command. A disk that refuses discard (an
    encrypted LUKS volume, normally) is told so instead, and gets no fstrim advice. It never runs sudo.
  - New tests/test_erase.py (45 tests; they only touch temporary folders). Not tested: a real btrfs or SSD, and a terminal prompt (the tests pass
    --yes or run without a terminal).

  safeshell --scroll only finds your terminal and tells you how
  - It used to change some terminals' settings itself (gsettings, xfconf, a Konsole escape code, tmux). It now never
    changes anything: it names your terminal, shows the current limit where it can be read, and prints the exact steps
    for that terminal (safeshell --scroll N writes them for N lines; default 50000). Konsole in particular was only
    changed for the current tab and could not be read back, which looked like it did not work.
  - tmux is covered by steps too: tmux set-option -g history-limit N and the line for ~/.tmux.conf.
  - New tests/test_scroll.py (12 tests), including a check that no command that sets anything is ever run.

WHAT CHANGED IN v8.1.3
----------------------
  Hashes are now part of the global <REDACTED> item
  - Password hashes (md5/sha256/sha512-crypt, bcrypt, yescrypt, htpasswd, argon2, pbkdf2, phpass, LDAP
    {SSHA}..., and Windows LM:NT pairs) used to come out as their own <HASH>. They now come out as <REDACTED>,
    the same stand-in used for passwords and other labelled secrets, at every level.
  - With --aliases on they are numbered in the same counter as every other <REDACTED>: the first hidden
    value is <REDACTED-1>, the next different one <REDACTED-2>, and the same hash again gets the same
    number back. There is no <HASH-1> any more.
  - Secret hashes are hidden at every level (as before). Hashes that are probably harmless (git commit
    ids, checksum listings, "sha256:..." image digests, container layer folders) used to stay visible at
    every level; they are now hidden from level 3 (private) up, and still shown at levels 1 and 2.
    Unlabelled hex that looks like a secret (levels 2 and up) is now <REDACTED> instead of <TOKEN> /
    <LONG_STRING_REDACTED>.
  - Variables whose name holds IMG or IMAGE (IMG_NGINX=<image id>, IMAGE_ID: <id>) are treated as holding
    a harmless hash, like commit ids: shown at levels 1 and 2, hidden from level 3. Before, a bare 64-digit
    id in such a variable was hidden at level 2 as if it were a secret. Image names and tags
    (IMG_NGINX=nginx:1.27-alpine) were never touched.
  - Checked against current security guidance (OWASP Password Storage Cheat Sheet: stolen hashes can be
    cracked offline; pass-the-hash write-ups from CrowdStrike, Netwrix and others: an NTLM hash works as a
    login without cracking; Docker's own docs and incident notices publish image digests openly, so
    digests and commit ids are identifiers, not credentials). Result: level 1 stays lenient. It hides
    only what can be cracked or replayed, and leaves harmless hashes to level 3.
  - New credential-hash formats hidden at EVERY level (before, level 1 let them through and level 2 only
    caught them by luck of the random-string check): NetNTLMv1/v2 captures, Kerberos roast hashes
    ($krb5tgs$, $krb5asrep$), MySQL (*40 hex), PostgreSQL md5 and SCRAM, cached domain logons ($DCC2$),
    Cisco type 7 (reversible), 8 and 9.
  - md5sum and sha256sum lines are treated as checksum listings (shown at levels 1 and 2).
  - Not changed: the older password-hash formats. Labelled hashes (ntlm=..., nt_hash=...) were
    already <REDACTED>. Random-looking strings are still <TOKEN> / <LONG_STRING_REDACTED>.
  Accuracy battery (about 40,000 generated lines, 4 levels, 5 seeds; secrets in 60+ formats against look-alike
  harmless lines)
  - Measured before the fixes: 98.7% to 100% on an easy set, 90% to 94% on a hard set. After: 99.8% to 100%
    on every set, every level, fresh seeds. Gaps it found and this version closes:
  - Hidden at every level, used to leak: PHP/WordPress define('DB_PASSWORD', '...'); sha1crypt ($sha1$...);
    Dockerfile "ENV REDIS_PASS value" / "ARG TOKEN value" (also inside a log prefix); the OAuth "?code=..."
    URL parameter; the sentence "password for root is: ...". "pass=gjNgiROTllm" (mixed case inside one word)
    is now hidden.
  - Level 2 and up: "account_id = 123456789012" and "AWS Account: ..." now hide the account id (before only
    arn:... did). npm/SRI "integrity sha512-..." strings were hidden in pieces; now whole, from level 3.
  - Hidden by mistake, now left alone: "password: ${VAR}", "TOKEN=$(cmd)" (references, like $VAR already was);
    "token_endpoint: https://..." (endpoint is a descriptor); long CamelCase class names made of short words;
    ghcr.io, gcr.io, quay.io, k8s.io, kubernetes.io, hashicorp.com at level 4; a plain UUID at levels 2 and 3
    (the README always said UUIDs are level 4; the random-string check was hiding them as
    <LONG_STRING_REDACTED> first).
  Tests
  - Three new tests hold each of the fixes above.
  - Existing hash tests now expect <REDACTED>; one new test checks that hashes and passwords share one
    counter (<REDACTED-1>, <REDACTED-2>, the repeat gets <REDACTED-1> again).

WHAT CHANGED IN v8.1.2
----------------------
  Fixes (level 4)
  - The server name in a URL with a login was left visible. `postgres://app:pw@db.acme.io:5432/app` came out
    as `postgres://<URL_CRED>@db.acme.io:5432/app`: the password was hidden but the name and port were not.
    Cause: the domain rule skips a name that has an "@" in front of it (so an email's domain is left to the
    email rule), and the "@" that ends a URL login looked the same. The rule now treats an "@" right after a
    hidden URL login (`<URL_CRED>@` or `<URL_CRED-1>@`) as the end of the login. Result at level 4:
    `postgres://<URL_CRED>@<DOMAIN>:<PORT>/app`. It applies to every scheme with a login (postgres, mysql,
    redis, amqp, https...). Levels 1 to 3 are unchanged (they never hid domains). Emails (bob@acme.io,
    deploy@git.acme.io), localhost, 127.0.0.1, example.com and your `--show-domain` names behave as before.
  - `safeshell --show-domain NAME` broke level 4: the saved names are read as bytes and were compared with
    text, which raised an error, so EVERY line containing a domain printed as [safeshell: line withheld]
    once any name was saved. It failed closed (nothing leaked), but the feature could not be used. Found while
    testing the fix above; present in 8.1.1 and earlier. The saved names are now converted to text first.
  Tests
  - Five new tests in tests/test_gaps.py (HostAfterUrlCredentials): hiding after a login, numbered
    stand-ins, levels 1 to 3 unchanged, emails and safe hosts unchanged, and a saved show-domain list.
  Not changed, and still true
  - A bracketed IPv6 server in a URL keeps its port at level 4 ([<IPV6>]:5432).
  - The other limits in SECURITY.md are unchanged.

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
            Fedora/RHEL, Arch/Artix, SUSE and Alpine: only a CI configuration exists
            (.github/workflows/ci.yml), and it has not run yet.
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
