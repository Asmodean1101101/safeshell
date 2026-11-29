#!/usr/bin/env python3
"""Build dist/safeshell-<version>.txt: ONE file that is both the readme and the installer.

    less  safeshell-8.0.1.txt      read it
    sh    safeshell-8.0.1.txt      install it   (pasting the whole file into a terminal works too)

How it works: the file is valid POSIX sh. The readme sits inside `: <<'WORD' ... WORD`, which sh
ignores. After it come the program and install.sh as quoted here-documents (nothing in them is
expanded), a checksum check, and a call to install.sh. The installer part is wrapped in a function
that runs in a subshell, so pasting it into an interactive terminal can never close that terminal
or leave `set -e` switched on.

    python3 tools/build_txt.py [--check]      --check: fail if dist/ is not up to date
"""
import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), "rb") as f:
        return f.read().decode("utf-8")


def version():
    m = re.search(r'^VERSION = "([^"]+)"', read("bin/safeshell"), re.M)
    return m.group(1)


def word(prefix, body):
    """A here-document end word that cannot occur in the text."""
    n = 0
    while True:
        w = "%s_%s" % (prefix, hashlib.sha256(("%d" % n).encode() + body.encode()).hexdigest()[:10].upper())
        if w not in body:
            return w
        n += 1


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build():
    ver = version()
    readme = read("README.md").rstrip("\n")
    # README.md is wrapped in a ```text fence so GitHub shows it exactly as written; the .txt does not need it
    if readme.startswith("```text\n") and readme.endswith("\n```"):
        readme = readme[len("```text\n"):-len("\n```")]
    prog = read("bin/safeshell")
    inst = read("install.sh")
    for name, text in (("bin/safeshell", prog), ("install.sh", inst), ("README.md", readme)):
        if "\r" in text:
            sys.exit("build_txt: %s has carriage returns; use LF line endings" % name)
        if not text.endswith("\n") and name != "README.md":
            sys.exit("build_txt: %s must end with a newline" % name)
    w_readme = word("SAFESHELL_README_END", readme)
    w_prog = word("SAFESHELL_PROGRAM_END", prog)
    w_inst = word("SAFESHELL_INSTALLER_END", inst)
    bar = "=" * 80
    head = "\n".join([
        bar,
        "  SAFESHELL %s - hides sensitive-looking text in your terminal output" % ver,
        "  This ONE file is both the readme and the installer.",
        "",
        "    Read it:      less safeshell-%s.txt" % ver,
        "    Install it:   sh safeshell-%s.txt" % ver,
        "                  (pasting the whole file into a terminal works too)",
        "    Options:      sh safeshell-%s.txt --help   (e.g. --prefix DIR, --dry-run)" % ver,
        "",
        "  It installs one program into ~/.local/bin and changes nothing else, except that",
        "  an old v7 block in ~/.bashrc is replaced (after a backup). Nothing is sent anywhere.",
        "  The program is inside this file; its checksum is checked before anything is installed:",
        "    safeshell  sha256 %s" % sha(prog),
        "    install.sh sha256 %s" % sha(inst),
        bar,
        "",
    ])
    out = []
    out.append(": <<'%s'" % w_readme)
    out.append(head + readme)
    out.append(w_readme)
    out.append("")
    out.append("# ---- installer: everything above this line is the readme and is ignored when you run the file ----")
    out.append("safeshell_install() (")
    out.append("  set -eu")
    out.append("  SS_TMP=$(mktemp -d \"${TMPDIR:-/tmp}/safeshell-install.XXXXXX\")")
    out.append("  cleanup() { rm -f \"$SS_TMP/safeshell\" \"$SS_TMP/install.sh\"; rmdir \"$SS_TMP\" 2>/dev/null || true; }")
    out.append("  trap cleanup EXIT HUP INT TERM")
    out.append("  cat > \"$SS_TMP/safeshell\" <<'%s'" % w_prog)
    out.append(prog.rstrip("\n"))
    out.append(w_prog)
    out.append("  cat > \"$SS_TMP/install.sh\" <<'%s'" % w_inst)
    out.append(inst.rstrip("\n"))
    out.append(w_inst)
    out.append(r'''  sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
    elif command -v python3 >/dev/null 2>&1; then python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
    else echo "none"; fi
  }''')
    out.append("  want_prog=%s" % sha(prog))
    out.append("  want_inst=%s" % sha(inst))
    out.append('  got_prog=$(sha256_of "$SS_TMP/safeshell")')
    out.append('  got_inst=$(sha256_of "$SS_TMP/install.sh")')
    out.append('  if [ "$got_prog" = none ]; then echo "safeshell: no sha256 tool found, so the checksum was not checked." >&2')
    out.append('  elif [ "$got_prog" != "$want_prog" ] || [ "$got_inst" != "$want_inst" ]; then')
    out.append('    echo "safeshell: the checksum does not match. The file was damaged or changed. Nothing was installed." >&2; exit 1')
    out.append("  fi")
    out.append('  sh "$SS_TMP/install.sh" "$@"')
    out.append(")")
    out.append('safeshell_install "$@"')
    out.append("")
    return "\n".join(out), ver


def main():
    text, ver = build()
    path = os.path.join(ROOT, "dist", "safeshell-%s.txt" % ver)
    if "--check" in sys.argv:
        try:
            cur = open(path, encoding="utf-8").read()
        except OSError:
            sys.exit("dist/safeshell-%s.txt is missing: run python3 tools/build_txt.py" % ver)
        if cur != text:
            sys.exit("dist/safeshell-%s.txt is out of date: run python3 tools/build_txt.py" % ver)
        print("dist/safeshell-%s.txt is up to date" % ver)
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    sums = os.path.join(ROOT, "dist", "SHA256SUMS")
    with open(sums, "w") as f:
        f.write("%s  safeshell-%s.txt\n" % (hashlib.sha256(text.encode("utf-8")).hexdigest(), ver))
        f.write("%s  safeshell\n" % sha(read("bin/safeshell")))
    print("wrote %s (%d bytes)" % (os.path.relpath(path, ROOT), len(text.encode("utf-8"))))


if __name__ == "__main__":
    main()
