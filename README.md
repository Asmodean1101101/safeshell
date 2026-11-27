# safeshell

A terminal wrapper that hides sensitive-looking text in command **output**
(passwords, API keys, IP addresses, your hostname) before it reaches the screen.
Made for screen shares, streams, teaching, and pasting output into chats,
tickets, or an AI.

> **It is a seatbelt, not a security product.** It catches the obvious stuff and
> it will miss things, so you are still the last line of defense: test it and read the
> output before anyone else sees it. Made for me and friends. No warranty.

**Needs:** bash on Linux and Python 3. zsh is not supported yet.

## Quick start

1. Open [`safeshell-v7.11.txt`](safeshell-v7.11.txt). The README is at the top and
   the installer is at the bottom.
2. **Read the installer before you paste it.** It installs two scripts in
   `~/.local/bin`, creates `~/.config/safeshell`, and adds one marked block to
   `~/.bashrc`. Uninstall steps are below.
3. Paste everything below the `INSTALLER` line into a terminal, then run:

```bash
source ~/.bashrc
safeshell
```

The first time, it asks two questions: how careful to be, and which names to hide.
Type `exit` to leave safeshell. Start it **before** you stream or share.

## How careful should it be?

| Level | Hides | For |
|---|---|---|
| LOW | Secrets only: passwords, keys, tokens, card numbers | Private notes, a teammate you trust |
| MEDIUM (default) | Low, plus IP/MAC addresses and emails | Screen shares, tickets, AI chats |
| HIGH | Medium, plus your username, home-folder names, internal host names | Recordings and posts you will share |
| PROTECT YOUR ASS!!! | High, plus domain names and ports on remote hosts | Live streams, anything public |

Your hostname is hidden at every level. Change the level any time with
`safeshell --setup`. In v7.11 it applies while safeshell is running.

## Commands

| Command | What it does |
|---|---|
| `safeshell` | Turn protection on (opens a protected shell) |
| `exit` | Turn it off |
| `some_command \| unredact` | Show one command's output untouched |
| `secret NAME` | Enter a secret with the screen echo off |
| `safeshell --setup` / `--status` | Choose settings / show them |
| `safeshell --history [on\|off]` | Turn bash history on or off in safeshell sessions |
| `safeshell --delete` | Find secret-looking lines in history and remove them (`--dry-run` to look) |
| `safeshell --historyerase [N]` | Erase all history, or only the last N lines |
| `safeshell --scroll [N]` | Raise terminal scrollback |
| `safeshell --help` / `--version` | List commands / show the version |

## What it cannot catch

It only watches what appears on screen. It does not see what you type or paste,
your history file (see `--delete`), files on disk, full-screen programs (vim,
nano, less), secrets split across lines or encoded, images, window titles, or a
short password that looks like a word. It also cannot hide the prompt of your
outer shell before you type `safeshell`. Full list in the README inside the txt.

## Updating and uninstalling

To update, download the newest file, run its installer, then restart safeshell
once so the new version runs:

```bash
source ~/.bashrc
exit        # only if you are inside safeshell now
safeshell
```

To uninstall:

```bash
rm ~/.local/bin/safeshell ~/.local/bin/unredact
rm -rf ~/.config/safeshell
```

Then delete the block in `~/.bashrc` from `# >>> safeshell >>>` to `# <<< safeshell <<<`.

## More

- Version history and lessons learned: [`safeshell-CHANGELOG.txt`](safeshell-CHANGELOG.txt)
- Latest release: see the Releases page

## About this project

Safeshell was written with Claude. I specified it, tested it, corrected it and
approved every version. Constructive feedback and bug reports are welcome.

## License

MIT. See [LICENSE](LICENSE).
