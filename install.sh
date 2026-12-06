#!/bin/sh
# safeshell installer (POSIX sh: dash, bash, ash, ksh, zsh in sh mode).
# Safe to run again. It changes only:
#   <prefix>/bin/safeshell      the program (one file)
#   <prefix>/bin/unredact       a link to it
#   ~/.config/safeshell/        created if missing; your existing settings are kept
#   ~/.bashrc                   ONLY if it holds the old v7 block: that block is replaced by a
#                               one-line PATH block, after a dated backup of ~/.bashrc
# It asks no questions (so it also works when piped: sh install.sh).
set -eu

PREFIX="${HOME}/.local"
KEEP_BASHRC=0
UNINSTALL=0
ADD_PATH=0
DRY=0

usage() {
  cat <<'USAGE'
usage: sh install.sh [options]
  --prefix DIR      install under DIR/bin (default: ~/.local)
  --keep-bashrc     do not touch ~/.bashrc, even if it has the old v7 block
  --add-path        add a PATH line for the install folder to ~/.bashrc if it is missing
  --uninstall       remove the program and link (your settings are kept)
  --dry-run         show what would happen, change nothing
  -h, --help        this text
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) [ $# -ge 2 ] || { echo "install: --prefix needs a folder" >&2; exit 2; }; PREFIX=$2; shift ;;
    --keep-bashrc) KEEP_BASHRC=1 ;;
    --add-path) ADD_PATH=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --dry-run) DRY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

BIN="$PREFIX/bin"
CONF="${XDG_CONFIG_HOME:-$HOME/.config}/safeshell"
RC="$HOME/.bashrc"
START='# >>> safeshell >>>'
END='# <<< safeshell <<<'

say() { printf '%s\n' "$*"; }
do_() { if [ "$DRY" = 1 ]; then say "  (dry run) $*"; else "$@"; fi; }

path_block() {
  shown=$BIN
  case "$BIN" in "$HOME"/*) shown="\$HOME${BIN#"$HOME"}" ;; esac
  printf '%s\n' "$START"
  printf '%s\n' '# (added by the safeshell installer; safe to delete if the folder is already on your PATH)'
  # shellcheck disable=SC2016
  printf 'case ":$PATH:" in *":%s:"*) ;; *) export PATH="%s:$PATH" ;; esac\n' "$shown" "$shown"
  printf '%s\n' "$END"
}

has_block() { [ -f "$RC" ] && grep -q "^$START\$" "$RC" 2>/dev/null; }

# The marked block is either the old v7 block (several lines of its own) or the one-line PATH block this installer
# writes. Only the old one is worth replacing: replacing our own block again would back up ~/.bashrc on every run.
has_old_block() {
  has_block && awk -v s="$START" -v e="$END" '
    $0 == s { inb = 1; next }
    $0 == e { inb = 0; next }
    inb && $0 !~ /^# \(added by the safeshell installer/ && $0 !~ /^case ":\$PATH:" in / { old = 1 }
    END { exit !old }' "$RC"
}

# Replace (or remove) the marked block in ~/.bashrc. $1 = replace | remove
edit_block() {
  tmp="$RC.safeshell.tmp.$$"
  blk="$RC.safeshell.blk.$$"
  path_block > "$blk"
  awk -v s="$START" -v e="$END" -v mode="$1" -v f="$blk" '
    $0 == s { if (mode == "replace") { while ((getline l < f) > 0) print l } skip = 1; next }
    $0 == e { skip = 0; next }
    !skip { print }' "$RC" > "$tmp"
  cat "$tmp" > "$RC"          # keeps the file's owner, mode and any symlink
  rm -f "$tmp" "$blk"
}

backup_rc() {
  stamp=$(date +%Y%m%d%H%M%S 2>/dev/null || echo now)
  bak="$RC.safeshell-backup-$stamp"
  cp -p "$RC" "$bak"
  say "  backed up ~/.bashrc to $bak"
}

# ---------------------------------------------------------------- uninstall
if [ "$UNINSTALL" = 1 ]; then
  say "Removing safeshell from $BIN ..."
  if [ -L "$BIN/unredact" ] || [ -f "$BIN/unredact" ]; then do_ rm -f "$BIN/unredact"; fi
  if [ -f "$BIN/safeshell" ]; then do_ rm -f "$BIN/safeshell"; fi
  if has_block && [ "$KEEP_BASHRC" = 0 ] && [ "$DRY" = 0 ]; then
    backup_rc
    edit_block remove
    say "  removed the safeshell block from ~/.bashrc"
  fi
  say "Done. Your settings and history choices in $CONF were kept; delete that folder to remove them too."
  exit 0
fi

# ------------------------------------------------------------------ install
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="${SAFESHELL_SRC:-}"
if [ -z "$SRC" ]; then
  if [ -f "$HERE/bin/safeshell" ]; then SRC="$HERE/bin/safeshell"
  elif [ -f "$HERE/safeshell" ]; then SRC="$HERE/safeshell"
  else echo "install: cannot find the safeshell program next to install.sh" >&2; exit 1; fi
fi

# the version being installed comes from the program itself, so it can never be out of date here
VERSION=$(sed -n 's/^VERSION = "\([0-9.]*\)".*/\1/p' "$SRC" | head -n 1)
[ -n "$VERSION" ] || VERSION="unknown"

PY=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' 2>/dev/null; then
    PY=$cand; break
  fi
done
if [ -z "$PY" ]; then
  echo "install: safeshell needs Python 3.6 or newer (python3). Install it with your package manager:" >&2
  echo "           Debian/Ubuntu: sudo apt install python3     Fedora/RHEL: sudo dnf install python3" >&2
  echo "           Arch/Artix:    sudo pacman -S python        openSUSE:    sudo zypper install python3" >&2
  echo "           Alpine:        sudo apk add python3" >&2
  exit 1
fi
"$PY" -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$SRC" 2>/dev/null || { echo "install: $SRC does not look like a valid safeshell program" >&2; exit 1; }

old=""
if [ -f "$BIN/safeshell" ]; then
  old=$(sed -n 's/^VERSION = "\([0-9.]*\)".*/\1/p' "$BIN/safeshell" | head -n 1)
fi
if [ -n "$old" ] && [ "$old" != "$VERSION" ]; then say "Upgrading safeshell $old -> $VERSION"; else say "Installing safeshell $VERSION"; fi

do_ mkdir -p "$BIN"
if [ "$DRY" = 0 ]; then
  cp "$SRC" "$BIN/safeshell.new.$$"
  chmod 755 "$BIN/safeshell.new.$$"
  mv -f "$BIN/safeshell.new.$$" "$BIN/safeshell"
  rm -f "$BIN/unredact"
  ln -s safeshell "$BIN/unredact"
else
  say "  (dry run) copy $SRC to $BIN/safeshell and link $BIN/unredact"
fi
say "  program: $BIN/safeshell (and a link: unredact)"

if [ "$DRY" = 0 ]; then
  mkdir -p "$CONF"
  chmod 700 "$CONF" 2>/dev/null || true
fi

# the old v7 block: replace it by a PATH-only block (v8 needs nothing in ~/.bashrc)
if has_old_block; then
  if [ "$KEEP_BASHRC" = 1 ]; then
    say "  ~/.bashrc still has the old v7 block (kept, as asked). It is not needed any more."
  elif [ "$DRY" = 1 ]; then
    say "  (dry run) would replace the old v7 block in ~/.bashrc with a one-line PATH block"
  else
    backup_rc
    edit_block replace
    say "  replaced the old v7 block in ~/.bashrc with a one-line PATH block (v8 needs nothing else there)"
  fi
elif has_block; then
  :                                   # our own PATH block from an earlier install: nothing to do
elif [ -f "$RC" ] && grep -q 'safeshell toggles (added by installer)' "$RC" 2>/dev/null; then
  say "  NOTE: ~/.bashrc has old v5 safeshell lines (safeoff/safeon/safestatus). Delete them by hand."
fi

on_path=0
case ":$PATH:" in *":$BIN:"*) on_path=1 ;; esac
if [ "$on_path" = 0 ] && [ "$ADD_PATH" = 1 ] && [ "$DRY" = 0 ] && ! has_block; then
  touch "$RC"
  { printf '\n'; path_block; } >> "$RC"
  say "  added a PATH line for $BIN to ~/.bashrc"
  on_path=2
fi

say ""
say "Done."
if [ "$on_path" = 0 ]; then
  say "NOTE: $BIN is not on your PATH yet. Add this line to your shell's startup file, then open a new terminal:"
  say "      export PATH=\"$BIN:\$PATH\""
  say "      (or run this installer again with --add-path to have it added to ~/.bashrc)"
fi
say "Next:"
say "  safeshell --doctor     check your shell and terminal"
say "  safeshell --setup      choose how careful it is and which names to hide"
say "  safeshell              turn protection on (type exit to leave)"
case "$(basename "${SHELL:-}")" in
  bash|zsh) : ;;
  *) say "Note: your login shell is '${SHELL:-unknown}'. bash and zsh are fully supported; others are limited." ;;
esac
