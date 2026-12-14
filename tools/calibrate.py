#!/usr/bin/env python3
"""Calibrate safeshell's generic "random-looking string" detector with data.

Two measurements, per level:
  detection  how often a *random* token of a given alphabet/length is hidden
  false hits how often an *ordinary* token (file names, package names, source
             identifiers...) found on THIS machine is hidden

Run it on each distro family, look at the false hits, and adjust GEN in
bin/safeshell. Nothing here touches the network or any real secret.

    python3 tools/calibrate.py [path/to/safeshell] [--samples N] [--show N]
"""
import importlib.machinery
import importlib.util
import os
import random
import string
import subprocess
import sys


def load(path):
    loader = importlib.machinery.SourceFileLoader("safeshell_mod", path)
    spec = importlib.util.spec_from_loader("safeshell_mod", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def run(cmd):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=60).stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def benign_text():
    """Ordinary output and names found on this machine."""
    chunks = []
    for root in ("/usr", "/etc", "/opt", "/var/lib", "/lib"):
        n = 0
        for dp, dn, fn in os.walk(root, onerror=lambda e: None):
            chunks.append(dp)
            chunks.extend(os.path.join(dp, f) for f in fn)
            n += len(fn)
            if n > 60000:
                break
    for cmd in (["dpkg", "-l"], ["rpm", "-qa"], ["pacman", "-Q"], ["apk", "info", "-v"], ["ip", "a"], ["ps", "aux"],
                ["mount"], ["df"], ["lsblk"], ["env"], ["pip", "list"], ["apt-cache", "pkgnames"]):
        chunks.append(run(cmd))
    # identifiers from the Python standard library
    libdir = os.path.dirname(os.__file__)
    n = 0
    for dp, dn, fn in os.walk(libdir):
        for f in fn:
            if f.endswith(".py"):
                try:
                    chunks.append(open(os.path.join(dp, f), errors="replace").read())
                except OSError:
                    pass
                n += 1
        if n > 400:
            break
    return "\n".join(chunks)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    here = os.path.dirname(os.path.abspath(__file__))
    path = args[0] if args else os.path.join(here, "..", "bin", "safeshell")
    samples = int(sys.argv[sys.argv.index("--samples") + 1]) if "--samples" in sys.argv else 400
    show = int(sys.argv[sys.argv.index("--show") + 1]) if "--show" in sys.argv else 12
    ss = load(path)
    R = random.Random(20261128)

    def rnd(alpha, n):
        return "".join(R.choice(alpha) for _ in range(n))

    alphas = [("hex", "0123456789abcdef"), ("lower+digit", string.ascii_lowercase + string.digits),
              ("alnum", string.ascii_letters + string.digits), ("base64", string.ascii_letters + string.digits + "+/"),
              ("urlsafe", string.ascii_letters + string.digits + "-_"), ("letters", string.ascii_letters)]
    lens = (16, 20, 24, 28, 32, 40, 64)

    print("collecting benign text ...", file=sys.stderr)
    text = benign_text().encode("utf-8", "replace")
    toks = []
    seen = set()
    for m in ss._TOKEN_RX.finditer(text):
        core = m.group(0).rstrip(b"=")
        if len(core) < 16 or core in seen or b"/" in core:
            continue
        if any(rx.search(core) for rx in ss._BUILTIN_SKIP):
            continue
        t = core.decode("ascii", "ignore")
        if ss._wordy(t):
            continue
        seen.add(core)
        toks.append(t)
    print("benign candidate tokens (>=16 chars, not obviously words): %d" % len(toks))

    for lvl in ss.LEVELS:
        e = ss.Engine(lvl, hostnames=[], usernames=[])
        print("\n=== level %-9s (hex>=%s mixed>=%d alpha>=%d  scores %.2f/%.2f) ===" % (
            lvl, e.gen["hex"], e.gen["mixed"], e.gen["alpha"], e.gen["mixed_score"], e.gen["alpha_score"]))
        print("random tokens hidden (%% of %d):" % samples)
        print("%-12s" % "alphabet" + "".join("%7d" % n for n in lens))
        for name, al in alphas:
            row = []
            for n in lens:
                hit = sum(e._piece_secret(rnd(al, n)) for _ in range(samples))
                row.append("%6.0f%%" % (100.0 * hit / samples))
            print("%-12s" % name + "".join(row))
        nonhex = [t for t in toks if ss._kind(t) != "hex"]
        fps = [t for t in nonhex if not (ss._packagey(t) or ss._alphabet_run(t)) and e._piece_secret(t)]
        print("benign non-hex tokens wrongly hidden: %d of %d (%.3f%%)" % (len(fps), len(nonhex), 100.0 * len(fps) / max(1, len(nonhex))))
        print("(hex strings are judged by context -- commit ids, checksum listings -- so they are not counted here)")
        for t in fps[:show]:
            print("     e.g.", t[:70])


if __name__ == "__main__":
    main()
