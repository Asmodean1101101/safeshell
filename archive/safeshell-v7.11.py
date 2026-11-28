#!/usr/bin/env python3
"""safeshell: run an interactive shell whose output is auto-redacted.
Type `exit` to leave. Pipe a command into `unredact` to see its raw output."""
import fcntl, os, pty, re, select, signal, sys, termios, time, tty

MARK = b"\x1eSAFESHELL-UNREDACT\x1e"  # longer marker: a stray \x1e in program output must not trigger passthrough
CONFIG = os.path.expanduser("~/.config/safeshell/known_values")

def load_known_values():
    vals = []
    try:
        with open(CONFIG, "rb") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith(b"#"):
                    vals.append(line)
    except FileNotFoundError:
        pass
    vals.sort(key=len, reverse=True)
    return vals

KNOWN = load_known_values()

# Order matters: more specific rules first so later rules don't eat their output.
# Layer 1 (known_values) runs first in redact_line(). Layers 2-4 below.
# Layer 5 (prompt) is in the ~/.bashrc block, not here.
import math as _math

def _entropy(s):
    if not s: return 0.0
    from collections import Counter
    c = Counter(s); n = len(s)
    return -sum((v/n)*_math.log2(v/n) for v in c.values())

# Allowlist for the entropy detector: things that LOOK token-ish but are normal
# output. Add yours here if a harmless value keeps getting redacted.
ALLOW_PATTERNS = [
    re.compile(rb"""\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"""),  # UUID
    re.compile(rb"""\b\d+\.\d+\.\d+(?:\.\d+)?\b"""),  # version 3.11.2 / 1.2.3
    re.compile(rb"""\b\d{4}-\d{2}-\d{2}\b"""),  # date
    re.compile(rb"""\b(?:localhost|127\.0\.0\.1|::1)\b"""),
    re.compile(rb"""\b(?:github\.com|gitlab\.com|google\.com|amazonaws\.com)\b"""),  # public domains, not creds
    # Kubernetes pod names: name-<hash>-<5 chars>. The hash and suffix use Kubernetes' own
    # alphabet (no vowels, no 0 1 3), all lowercase, so real random tokens rarely fit.
    re.compile(rb"""^(?:[a-z][a-z0-9]*-)+[bcdfghjklmnpqrstvwxz2456789]{8,10}-[bcdfghjklmnpqrstvwxz2456789]{5}$"""),
]

# Ordinary file paths under the standard system folders. These are not skipped whole any more:
# each piece between the slashes is checked on its own (a random folder name is still a token),
# except pieces that are plain hex (container and commit ids), which stay readable here.
ROOT_PATH_RE = re.compile(rb"""^/(?:home|usr|var|etc|opt|tmp|mnt|srv|root|proc|sys|dev|run|boot|lib|lib64|bin|sbin|media|snap|nix)/[A-Za-z0-9._\-/]*$""")

# Your own allowed patterns (add-on). One per line: plain text with * as a wildcard, or
# re:REGEX. A line is compared with the whole word around a suspicious string, so
# /srv/media/* or backup-*-nightly work as you would expect. It only calms the random-string
# detector: labeled secrets (API_KEY=...), known key formats and your own names are still hidden.
ALLOW_FILE = os.path.expanduser("~/.config/safeshell/allow_patterns")

def load_allow_patterns():
    pats = []
    try:
        with open(ALLOW_FILE, "rb") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith(b"#"):
                    continue
                try:
                    if line.startswith(b"re:"):
                        pats.append(re.compile(line[3:]))
                    else:
                        pats.append(re.compile(b"^" + re.escape(line).replace(rb"\*", b".*") + b"$"))
                except re.error:
                    continue
    except OSError:
        pass
    return pats

USER_ALLOW = load_allow_patterns()

_WORD_STOP = (b" ", b"\t", b'"', b"'", b",", b";", b")", b"(")

def _word_around(body, start, end):
    a, b = start, end
    while a > 0 and body[a-1:a] not in _WORD_STOP and body[a-1:a] != b"=":
        a -= 1
    while b < len(body) and body[b:b+1] not in _WORD_STOP:
        b += 1
    return body[a:b]

def _user_allowed(tok, word):
    return any(rx.search(tok) or rx.search(word) for rx in USER_ALLOW)

def _ip4(m):
    # Loopback / unspecified addresses carry no information: leave them alone.
    return m.group(0) if m.group(0) in (b"127.0.0.1", b"0.0.0.0") else b"<IP>"

def _ip6(m):
    return m.group(0) if m.group(0) in (b"::1", b"::") else b"<IPV6>"

_H = rb"[0-9a-fA-F]{1,4}"
# Real IPv6 only: eight groups, or a '::' form. Times like 12:34:56 do not match.
IPV6_RE = re.compile(
    rb"(?<![\w:.])(?:(?:" + _H + rb":){7}" + _H +
    rb"|(?:" + _H + rb":){1,7}:(?:" + _H + rb"(?::" + _H + rb"){0,6})?"
    rb"|::(?:" + _H + rb"(?::" + _H + rb"){0,6})?)(?![\w:])")

SECRET_PATTERNS = [
    # --- Layer 2: labeled secrets (any length) ---
    # A label is a name whose _ or - separated words include a secret word, e.g.
    # API_KEY, db-password, SSH_AUTH_SOCK, x-api-key. Words merely CONTAINING
    # "key" or "auth" (Author, monkey, keyboard) are not labels.
    (re.compile(rb"""(?<![A-Za-z0-9])((?:[A-Za-z0-9]+[_\-])*(?:API[_\-]?KEY|KEY|SECRET|TOKEN|PASS|PASSWD|PASSWORD|PASSPHRASE|PRIVATE|AUTH|CREDENTIALS?|CREDS?|DSN|DATABASE_URL)(?:[_\-][A-Za-z0-9]+)*["']?\s*[=:]\s*["']?).*""", re.I), rb"\1<REDACTED>"),
    # Upper-case names ending in _SK / _PAT (STRIPE_SK=, GH_PAT=)
    (re.compile(rb"""(?<![A-Za-z0-9])((?:[A-Z0-9]+_)*(?:SK|PAT)(?:_[A-Z0-9]+)*\s*[=:]\s*).*"""), rb"\1<REDACTED>"),
    # Authorization header: everything after the label (covers Basic / Bearer / raw)
    (re.compile(rb"""(?i)(Authorization\s*[:=]\s*).*"""), rb"\1<REDACTED>"),
    # Bare "Bearer <token>"
    (re.compile(rb"""(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]{8,}=*"""), rb"\1<REDACTED>"),
    # --- Layer 3: known-prefix keys (structured, low false-positive) ---
    (re.compile(rb"""\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"""), rb"<KEY>"),  # AWS access key
    (re.compile(rb"""\bgithub_pat_[A-Za-z0-9_]{20,}\b"""), rb"<KEY>"),
    (re.compile(rb"""\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"""), rb"<KEY>"),  # GitHub
    (re.compile(rb"""\bAIza[0-9A-Za-z\-_]{35}\b"""), rb"<KEY>"),  # Google API
    (re.compile(rb"""\bya29\.[A-Za-z0-9\-_]+"""), rb"<KEY>"),  # Google OAuth
    (re.compile(rb"""\bsk-proj-[A-Za-z0-9\-_]{20,}\b"""), rb"<KEY>"),  # OpenAI project
    (re.compile(rb"""\bsk-ant-[A-Za-z0-9\-_]{20,}\b"""), rb"<KEY>"),  # Anthropic
    (re.compile(rb"""\bsk-[A-Za-z0-9\-_]{20,}\b"""), rb"<KEY>"),  # OpenAI generic (after sk-proj/sk-ant)
    (re.compile(rb"""\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"""), rb"<KEY>"),  # Stripe
    (re.compile(rb"""\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"""), rb"<KEY>"),  # Slack
    (re.compile(rb"""\bSG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,}\b"""), rb"<KEY>"),  # SendGrid
    (re.compile(rb"""\bSK[0-9a-f]{32}\b"""), rb"<KEY>"),  # Twilio SID-ish
    (re.compile(rb"""\bnpm_[A-Za-z0-9]{20,}\b"""), rb"<KEY>"),  # npm
    (re.compile(rb"""\bpypi-[A-Za-z0-9\-_]{20,}\b"""), rb"<KEY>"),  # PyPI
    (re.compile(rb"""\bdop_v1_[0-9a-f]{32,}\b"""), rb"<KEY>"),  # DigitalOcean
    (re.compile(rb"""\b[0-9]{17,19}:[A-Za-z0-9\-_]{30,}\b"""), rb"<KEY>"),  # Telegram bot token
    (re.compile(rb"""\b[Mm][A-Za-z0-9\-_]{23}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27,}\b"""), rb"<KEY>"),  # Discord bot
    # JWT: eyJ + . + . - must run before generic base64
    (re.compile(rb"""\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b"""), rb"<JWT>"),
    # Connection strings / DSNs with creds
    (re.compile(rb"""(?i)((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|kafka)://)[^/\s:@]+:[^/\s@]+@"""), rb"\1<URL_CRED>@"),
    # URL-embedded credentials: scheme://user:tok@host
    (re.compile(rb"""(?i)(?<![a-z0-9+.\-])([a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@"""), rb"\1<URL_CRED>@"),
    # SSH / PGP private key blocks (line-level: header/footer + base64 body)
    (re.compile(rb"""-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*"""), rb"<SSH_KEY>"),
    (re.compile(rb"""-----END [A-Z0-9 ]*PRIVATE KEY-----.*"""), rb"<SSH_KEY>"),
    (re.compile(rb"""-----BEGIN PGP .*-----.*"""), rb"<SSH_KEY>"),
    (re.compile(rb"""-----END PGP .*-----.*"""), rb"<SSH_KEY>"),
] # end SECRET_PATTERNS

# Identity patterns: hidden at MEDIUM and HIGH, left alone at LOW.
IDENTITY_PATTERNS = [
    # --- Layer 1b: quiet leaks - emails, addresses, home paths ---
    (re.compile(rb"""\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"""), rb"<EMAIL>"),
    (re.compile(rb"""\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?:/\d{1,2})?\b"""), _ip4),
    (IPV6_RE, _ip6),
    (re.compile(rb"""(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b"""), rb"<MAC>"),
] # end IDENTITY_PATTERNS

# Home-folder patterns: HIGH only. A home path contains the username, and the
# username is allowed to show at LOW and MEDIUM.
HOME_PATTERNS = [
    # Home paths (preserve prefix) - /home, /Users, /var/home, Windows, /root
    (re.compile(rb"""(/home)/[^/\s]+"""), rb"\1/<USER>"),
    (re.compile(rb"""(/Users)/[^/\s]+"""), rb"\1/<USER>"),
    (re.compile(rb"""(/var/home)/[^/\s]+"""), rb"\1/<USER>"),
    (re.compile(rb"""(?i)([A-Za-z]:\\Users\\)[^\\\s]+"""), rb"\1<USER>"),
    (re.compile(rb"""(?<![\w.])/root\b"""), rb"/<USER>"),
]

# ---------- posture: chosen on first run, change with `safeshell --setup` ----------
#   Hostname is hidden at every level. Username shows at LOW and MEDIUM.
#   low     secrets only (passwords, keys, tokens, cards) + hostname + your names
#   medium  low + IP/MAC addresses and emails                         (default)
#   high    medium + username, home-folder names, internal host names, stricter
#           guessing at random-looking strings
#   max     high + domain names (except public and your own show_domains list) and
#           ports on remote hosts. Teaching-friendly: local ports, commit hashes
#           and normal output stay readable.                          ("PROTECT YOUR ASS!!!")
POSTURE_FILE = os.path.expanduser("~/.config/safeshell/posture")
POSTURES = ("low", "medium", "high", "max")
LABELS = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "max": "PROTECT YOUR ASS!!!"}
INTERNAL_HOST_RE = re.compile(rb"""(?i)\b[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.(?:local|internal|lan|corp|intranet|home\.arpa)\b""")
ENT = {"mid": 4.2, "short": 3.8, "long": 4.0}   # entropy cut-offs: 20-31 chars, 16-19 chars, 32+ chars

# Level 4 only: domain names and ports on remote hosts. Domains in PUBLIC_DOMAINS, and
# any you list in ~/.config/safeshell/show_domains (one per line), are left alone so
# package-manager, docs and git output stays readable for teaching.
SHOW_DOMAINS_FILE = os.path.expanduser("~/.config/safeshell/show_domains")
PUBLIC_DOMAINS = (b"github.com", b"gitlab.com", b"google.com", b"python.org", b"pypi.org",
                  b"pythonhosted.org", b"npmjs.com", b"npmjs.org", b"nodejs.org", b"ubuntu.com",
                  b"canonical.com", b"debian.org", b"kali.org", b"archlinux.org", b"fedoraproject.org",
                  b"redhat.com", b"docker.com", b"docker.io", b"microsoft.com", b"kernel.org",
                  b"mozilla.org", b"gnu.org", b"apache.org", b"wikipedia.org", b"stackoverflow.com",
                  b"readthedocs.io", b"rust-lang.org", b"crates.io", b"golang.org", b"go.dev",
                  b"w3.org", b"cloudflare.com", b"example.com", b"example.org", b"example.net")
def load_show_domains():
    out = []
    try:
        with open(SHOW_DOMAINS_FILE, "rb") as f:
            for line in f:
                line = line.strip().lower()
                if line and not line.startswith(b"#"):
                    out.append(line)
    except OSError:
        pass
    return tuple(out)
SHOW_DOMAINS = ()
DOMAIN_RE = re.compile(rb"""(?i)\b(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+(?:com|net|org|io|dev|app|co|ai|me|us|uk|de|fr|nl|eu|ca|au|jp|cn|ru|br|ch|se|es|info|biz|xyz|tech|online|site|cloud|edu|gov|mil|tv|gg|club|store|shop|blog|live)\b""")
def _domain(m):
    d = m.group(0).lower()
    return m.group(0) if any(d == p or d.endswith(b"." + p) for p in PUBLIC_DOMAINS + SHOW_DOMAINS) else b"<DOMAIN>"
# Only ports on a remote host (<IP>, <DOMAIN>, internal names, your hostname) are hidden.
# localhost, 127.0.0.1, 0.0.0.0, docker mappings and "port 3000" stay visible so you can teach.
PORT_PATTERNS = [
    (re.compile(rb"""(<IP>|<IPV6>|<DOMAIN>|<INTERNAL_HOST>|<KNOWN>):\d{2,5}\b"""), rb"\1:<PORT>"),
]
PATTERNS = []                      # the active list; built by configure()
USER_RX = None
HOST_RX = None
POSTURE = "medium"

def load_posture():
    try:
        with open(POSTURE_FILE) as f:
            p = f.readline().strip().lower()
        return p if p in POSTURES else None
    except OSError:
        return None

def _username():
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return os.environ.get("USER", "")

def _host_regex():
    # Whole-word match, so a short hostname (vm, pi) does not blank "vmlinuz".
    names = set()
    try:
        import socket
        full = socket.gethostname().strip()
        names |= {full, full.split(".")[0]}
    except OSError:
        pass
    names = sorted((n.encode() for n in names if len(n) >= 2 and n.lower() != "localhost"), key=len, reverse=True)
    if not names:
        return None
    return re.compile(rb"(?<![A-Za-z0-9])(?:" + b"|".join(re.escape(n) for n in names) + rb")(?![A-Za-z0-9])")

def configure(posture):
    global PATTERNS, USER_RX, POSTURE, HOST_RX, SHOW_DOMAINS
    POSTURE = posture
    PATTERNS = list(SECRET_PATTERNS)
    USER_RX = None
    ENT["mid"], ENT["short"], ENT["long"] = 4.2, 3.8, 4.0
    # Hostname is hidden at EVERY level, even if known_values was edited or deleted.
    HOST_RX = _host_regex()
    if posture != "low":
        PATTERNS += IDENTITY_PATTERNS
    if posture in ("high", "max"):
        PATTERNS += HOME_PATTERNS
        PATTERNS.append((INTERNAL_HOST_RE, rb"<INTERNAL_HOST>"))
        ENT["mid"], ENT["short"] = 3.9, 3.5
        if posture == "max":
            PATTERNS.append((DOMAIN_RE, _domain))
            PATTERNS += PORT_PATTERNS
            SHOW_DOMAINS = load_show_domains()
            ENT["mid"], ENT["short"] = 3.8, 3.4
        u = _username().encode()
        # Very short names (al, ed, bob) would blank ordinary words; skip them.
        if len(u) >= 4 and u != b"root":
            USER_RX = re.compile(rb"(?<![A-Za-z0-9])" + re.escape(u) + rb"(?![A-Za-z0-9])")

configure(load_posture() or "medium")

def _redact_card(m):
    # Luhn check: only redact 13-19 digit runs that pass Luhn
    s = re.sub(rb"\D", b"", m.group(0))
    if not (13 <= len(s) <= 19): return m.group(0)
    total = 0; alt = False
    for ch in reversed(s):
        d = ch - 48
        if alt:
            d *= 2
            if d > 9: d -= 9
        total += d; alt = not alt
    return b"<CC>" if total % 10 == 0 else m.group(0)

CARD_RE = re.compile(rb"""\b(?:\d[ -]?){13,19}\d\b""")

def _random_looking(txt):
    """True if ONE string looks like a random token (not English, not a version, not a date)."""
    L = len(txt)
    if L < 16: return False
    has_digit = any(c.isdigit() for c in txt); has_lower = any(c.islower() for c in txt)
    has_upper = any(c.isupper() for c in txt)
    ent = _entropy(txt)
    is_hex = bool(re.fullmatch(r"[0-9a-fA-F]+", txt))
    is_b64 = bool(re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", txt))
    if L >= 32 and ent >= ENT["long"] and (is_b64 or is_hex or (has_digit and (has_lower or has_upper))):
        return True
    if 20 <= L < 32 and ent >= ENT["mid"] and ((has_lower and has_upper and has_digit) or is_hex or (is_b64 and has_digit)):
        return True
    if 16 <= L < 20 and ent >= ENT["short"] and has_lower and has_upper and has_digit:
        return True
    return False

def _wordy(p):
    """Words joined by - or _ (Game-Win64-Shipping, Rev-2026-11-25-unified): ordinary names, not tokens.
    A random fragment like Xk9f or 8vLz3R is not a word, so it does not pass."""
    parts = [x for x in re.split(r"[-_.]", p) if x]
    return (len(parts) >= 2 and max(len(x) for x in parts) <= 12
            and all(re.fullmatch(r"[A-Za-z]+[0-9]{0,4}|[0-9]{1,8}", x) for x in parts))

def _mask(txt):
    return b"<TOKEN>" if len(txt) < 32 else b"<LONG_STRING_REDACTED>"

def _redact_entropy(body):
    # Layer 4: unlabeled high-entropy strings, 16+ chars.
    # Finds candidate tokens, skips allowlisted / path / URL-host / known,
    # redacts only if entropy + shape say "random, not English".
    # A path (a token with slashes) is judged one piece at a time: a long path is not one random
    # string, but a random piece inside it (a hash, a token) is still hidden.
    out = bytearray(); last = 0
    for m in re.finditer(rb"""[A-Za-z0-9_\-+/=]{16,}""", body):
        start, end = m.span(); tok = m.group(0)
        # Do not touch anything inside a path / URL / email (already handled)
        before = body[max(0, start-1):start]
        if before in (b"/", b"@", b".", b":", b"=") and not (before == b"." and b"/" in tok):
            continue                                   # (a path after a dot folder, ~/.cache/x/y, is still checked)
        txt = tok.decode("ascii", "ignore")
        if USER_ALLOW and _user_allowed(tok, _word_around(body, start, end)):
            continue                                   # you said this is fine (allow_patterns)
        sys_path = bool(ROOT_PATH_RE.search(tok))
        if sys_path and tok.startswith((b"/dev/", b"/proc/", b"/sys/")):
            continue                                   # device and kernel names (disk serials) are not secrets
        if not sys_path and any(rx.search(tok) for rx in ALLOW_PATTERNS): continue
        if b"/" in tok and b"+" not in tok and b"=" not in tok:
            # Base64 that happens to hold slashes has no - or _ and mixes letters and digits; hide it whole.
            if (len(txt) >= 32 and re.fullmatch(r"[A-Za-z0-9/]+", txt) and any(c.isdigit() for c in txt)
                    and any(c.islower() for c in txt) and any(c.isupper() for c in txt)
                    and _entropy(txt) >= max(ENT["long"], 4.3)):
                out += body[last:start]; out += _mask(txt); last = end
                continue
            pieces = tok.split(b"/"); res = []; hit = False
            for p in pieces:
                s = p.decode("ascii", "ignore")
                # A piece with upper case, lower case and digits and no separators is a token, even if short
                # (a short string cannot score high on entropy, so the entropy test alone misses it).
                mixed = (len(p) >= 16 and re.fullmatch(r"[A-Za-z0-9]+", s) and any(c.islower() for c in s)
                         and any(c.isupper() for c in s) and any(c.isdigit() for c in s))
                if (len(p) >= 16 and not _wordy(s) and not (sys_path and re.fullmatch(r"[0-9a-f]+", s))
                        and not any(rx.search(p) for rx in ALLOW_PATTERNS) and (mixed or _random_looking(s))):
                    res.append(_mask(p)); hit = True
                else:
                    res.append(p)
            if hit:
                out += body[last:start]; out += b"/".join(res); last = end
            continue
        if any(rx.search(tok) for rx in ALLOW_PATTERNS): continue
        if _random_looking(txt):
            out += body[last:start]; out += _mask(txt); last = end
    out += body[last:]
    return bytes(out)

def redact_known(body):
    for v in KNOWN:
        if v in body:
            body = body.replace(v, b"<KNOWN>")
    if HOST_RX is not None:
        body = HOST_RX.sub(b"<KNOWN>", body)
    if USER_RX is not None:
        body = USER_RX.sub(b"<USER>", body)
    return body

# Color and erase-to-end-of-line codes (what grep --color and ls add) can sit INSIDE
# a word and stop a label like PASSWORD= from matching. Match on a copy without them.
ANSI_NOISE = re.compile(rb"\x1b\[[0-9;:]*[mK]")

def _redact_text(body):
    body = redact_known(body)
    for rx, rep in PATTERNS:
        body = rx.sub(rep, body)
    body = CARD_RE.sub(_redact_card, body)
    return _redact_entropy(body)

def redact_line(line):
    m = re.match(rb"^(.*?)(\r?\n|\r)$", line, re.S)
    body, end = (m.group(1), m.group(2)) if m else (line, b"")
    if body.startswith(MARK):
        return body[len(MARK):] + end
    plain = ANSI_NOISE.sub(b"", body)
    cleaned = _redact_text(plain)
    # Nothing hidden: show the line with its colors. Something hidden: show the
    # cleaned line (colors are dropped on that line only).
    return (cleaned if cleaned != plain else body) + end

# A line ends at \n, \r\n, or a lone \r (progress bars). A trailing lone \r waits.
LINE_END = re.compile(rb"\r?\n|\r(?=[^\n])")
# Text that is clearly a prompt, not command output: ends in "$ ", "# ", "> ", ": " ...
PROMPT_RE = re.compile(rb"[$#>%:?.] $")
BP_ON = b"\x1b[?2004h"          # bash prints this just before it shows a prompt
ALT_ON = (b"\x1b[?1049h", b"\x1b[?1047h", b"\x1b[?47h")   # full-screen programs
ALT_OFF = (b"\x1b[?1049l", b"\x1b[?1047l", b"\x1b[?47l")
HOLD_MAX = 1.0   # seconds an unfinished line (no newline) is held before it is shown

def out(b):
    while b:
        n = os.write(1, b)
        b = b[n:]

NOT_COVERED = ("Not covered at any level: screenshots, full-screen programs (vim, nano, less),\n"
               "text you type or paste (use `secret NAME`), encoded secrets.\n"
               "Read the output yourself before you share it.\n")

def _ask(prompt, default=""):
    try:
        ans = input(prompt)
    except EOFError:
        return default
    return ans.strip() or default

def _save_private(path, data, mode="wb"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode) as f:
        f.write(data)
    os.chmod(path, 0o600)

def run_setup():
    global KNOWN
    w = sys.stdout.write
    w("\nsafeshell setup: 2 quick questions. Redo any time with: safeshell --setup\n\n")
    w("1) How careful should it be? (your hostname is hidden at every level)\n")
    w("   [1] LOW      Secrets only: passwords, keys, tokens, card numbers.\n")
    w("                For: private notes, a teammate you trust.\n")
    w("   [2] MEDIUM   Low + IP/MAC addresses and emails. Your username still shows.\n")
    w("                For: screen shares, tickets, AI chats. (recommended)\n")
    w("   [3] HIGH     Medium + username, home-folder names, internal host names.\n")
    w("                For: recordings and posts you will share.\n")
    w("   [4] PROTECT YOUR ASS!!!  High + domain names and ports on remote hosts.\n")
    w("                Teaching-friendly: local ports, commit hashes and normal\n")
    w("                output stay readable. For: live streams, anything public.\n")
    choice = {"1": "low", "l": "low", "low": "low", "2": "medium", "m": "medium",
              "medium": "medium", "3": "high", "h": "high", "high": "high",
              "4": "max", "p": "max", "protect": "max", "max": "max"}
    posture = None
    for _ in range(2):
        posture = choice.get(_ask("Choose 1, 2, 3 or 4 [2]: ", "2").lower())
        if posture:
            break
        w("   Please type 1, 2, 3 or 4.\n")
    if not posture:
        posture = "medium"
        w("   Using MEDIUM.\n")

    w("\n2) Any names that must never show on screen? Project, client, server,\n")
    w("   container or people names. Separate with commas, or press Enter to skip.\n")
    raw = _ask("Names: ", "")
    added, skipped = [], []
    for name in [n.strip().strip("'\"") for n in raw.split(",")]:
        if not name:
            continue
        if len(name) < 3:
            skipped.append(name); continue
        for variant in (name, name.lower(), name.upper()):
            if variant.encode() not in [a.encode() for a in added]:
                added.append(variant)
    if len(added) > 150:
        added = added[:150]
    if added:
        try:
            old = open(CONFIG, "rb").read()
        except FileNotFoundError:
            old = b""
        have = set(old.splitlines())
        fresh = [a for a in added if a.encode() not in have]
        if fresh:
            head = b"" if old.endswith(b"\n") or not old else b"\n"
            mark = b"" if b"# --- added by safeshell setup ---" in old else b"# --- added by safeshell setup ---\n"
            _save_private(CONFIG, old + head + mark + "".join(a + "\n" for a in fresh).encode(), "wb")
    KNOWN = load_known_values()

    try:
        _save_private(POSTURE_FILE, (posture + "\n").encode())
        saved = "Saved."
    except OSError:
        saved = "Could not save (using it for this session only)."
    w("\n%s Posture: %s.  Hiding: your hostname + %d name(s) you added.\n" %
      (saved, LABELS[posture], len(set(a.lower() for a in added))))
    if skipped:
        w("Skipped (under 3 characters, would blank normal words): %s\n" % ", ".join(skipped))
    if posture in ("high", "max") and (len(_username()) < 4 or _username() == "root"):
        w("Note: your username is too short or is root, so it is not auto-hidden. "
          "Add it to known_values if you want it hidden.\n")
    w(NOT_COVERED + "\n")
    return posture

# ---------- history: on/off setting and secret scrubber ----------
HISTORY_FILE = os.path.expanduser("~/.config/safeshell/history")   # "on" (default) or "off"

def load_history_setting():
    try:
        with open(HISTORY_FILE) as f:
            return "off" if f.readline().strip().lower() == "off" else "on"
    except OSError:
        return "on"

def cmd_history(args):
    cur = load_history_setting()
    arg = args[0].lower() if args else "toggle"
    if len(args) > 1 or arg not in ("toggle", "on", "off", "status"):
        sys.stderr.write(USAGE); sys.exit(2)
    new = cur if arg == "status" else ("on" if cur == "off" else "off") if arg == "toggle" else arg
    if new != cur:
        try:
            _save_private(HISTORY_FILE, (new + "\n").encode())
        except OSError:
            sys.exit("safeshell: could not save the history setting")
    w = sys.stdout.write
    if new == "off":
        w("safeshell history: OFF. Commands typed inside safeshell are not remembered or saved.\n")
        w("History already on disk is not removed: use `safeshell --delete` for that.\n")
    else:
        w("safeshell history: ON. Normal bash history; safeshell does not touch it.\n")
    if new != cur:
        if _inside():
            w("You are inside safeshell now: type `exit`, then `safeshell`, to apply it.\n")
        else:
            w("Applies the next time you start safeshell.\n")
    sys.exit(0)

# Typed secrets look different from printed ones, so a few extra command shapes.
HISTORY_EXTRA = [
    (re.compile(rb"""(?i)(?<![\w-])--(?:password|passwd|pass|token|secret|api-?key)[ ]+\S+"""), b"<REDACTED>"),
    (re.compile(rb"""\bsshpass\s+-p\s*\S+"""), b"<REDACTED>"),
    (re.compile(rb"""\bmysql(?:dump|admin)?\b[^|;&]*\s-p\S+"""), b"<REDACTED>"),      # -pSECRET (no space)
    (re.compile(rb"""\bcurl\b[^|;&]*\s(?:-u|--user)[ =]+[^\s:]+:\S+"""), b"<REDACTED>"),  # -u user:pass
]
TS_RE = re.compile(rb"^#\d{9,}\r?$")   # HISTTIMEFORMAT line that belongs to the command below it

def _history_hit(line, strict):
    plain = ANSI_NOISE.sub(b"", line)
    body = redact_known(plain) if strict else plain
    for rx, rep in PATTERNS:
        body = rx.sub(rep, body)
    for rx, rep in HISTORY_EXTRA:
        body = rx.sub(rep, body)
    body = CARD_RE.sub(_redact_card, body)
    body = _redact_entropy(body)
    return body != plain, body

def _preview(b, n=100):
    s = re.sub(rb"[\x00-\x08\x0b-\x1f\x7f]", b"?", b).decode("utf-8", "replace")
    return s if len(s) <= n else s[:n] + "..."

def cmd_delete(args):
    flags = [a for a in args if a.startswith("--")]
    files = [a for a in args if not a.startswith("--")]
    if any(f not in ("--yes", "--dry-run", "--strict") for f in flags):
        sys.stderr.write(USAGE); sys.exit(2)
    strict, yes, dry = "--strict" in flags, "--yes" in flags, "--dry-run" in flags
    # Default: secrets only (no hostname, IPs, emails), so ordinary history survives.
    configure((load_posture() or "medium") if strict else "low")
    if not files:
        files = [os.environ.get("SAFESHELL_HISTFILE") or os.environ.get("HISTFILE")
                 or os.path.expanduser("~/.bash_history")]
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    removed, failed = 0, False
    w = sys.stdout.write
    for given in files:
        path = os.path.realpath(os.path.expanduser(given))
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            sys.stderr.write("safeshell: cannot read %s: %s\n" % (given, e.strerror)); failed = True
            continue
        lines = data.split(b"\n")
        drop, hits = set(), []
        for i, ln in enumerate(lines):
            if TS_RE.match(ln):
                continue
            hit, red = _history_hit(ln, strict)
            if hit:
                drop.add(i)
                if i and TS_RE.match(lines[i - 1]):
                    drop.add(i - 1)
                hits.append((i + 1, red))
        if not hits:
            w("%s: no secret-looking lines found (%d lines checked).\n" % (given, len(lines)))
            continue
        w("%s: %d line(s) look like they contain secrets:\n" % (given, len(hits)))
        for n, red in hits[:40]:
            w("  line %d: %s\n" % (n, _preview(red)))
        if len(hits) > 40:
            w("  ... and %d more\n" % (len(hits) - 40))
        if dry:
            continue
        if not yes:
            if not interactive:
                sys.stderr.write("safeshell: not a terminal; add --yes to delete without asking.\n"); failed = True
                continue
            if _ask("Delete these %d line(s) from %s? [y/N]: " % (len(hits), given), "n").lower() not in ("y", "yes"):
                w("Left unchanged.\n"); continue
        kept = [l for i, l in enumerate(lines) if i not in drop]
        tmp = path + ".safeshell.tmp"
        try:
            mode = os.stat(path).st_mode & 0o777
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(b"\n".join(kept))
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        except OSError as e:
            sys.stderr.write("safeshell: could not rewrite %s: %s\n" % (given, e.strerror)); failed = True
            continue
        removed += len(hits)
        w("Deleted %d line(s) from %s.\n" % (len(hits), given))
    if removed:
        w("Other open terminals keep their own copy of history in memory and can write the old\n"
          "lines back when they close. In each one run:  history -c; history -r\n"
          "The scan is pattern-based: a short unlabeled password (hunter2) is not recognised.\n")
    sys.exit(1 if failed else 0)

# ---------- scrollback: set the terminal's limit, or print how ----------
def _run(cmd):
    import subprocess
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        return r.returncode, r.stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        return 127, ""

# Terminals are recognised by the name of a program above this shell (nearest first).
# Linux cuts process names to 15 characters, so these are prefixes.
PROC_NAMES = (
    ("gnome-terminal", "gnome-terminal"), ("ptyxis", "ptyxis"), ("kgx", "gnome-console"),
    ("gnome-console", "gnome-console"), ("konsole", "konsole"), ("yakuake", "konsole"),
    ("xfce4-terminal", "xfce4-terminal"), ("qterminal", "qterminal"), ("lxterminal", "lxterminal"),
    ("terminator", "terminator"), ("tilix", "tilix"), ("mate-terminal", "mate-terminal"),
    ("guake", "guake"), ("alacritty", "alacritty"), ("kitty", "kitty"), ("wezterm", "wezterm"),
    ("foot", "foot"), ("urxvt", "urxvt"), ("xterm", "xterm"), ("sshd", "ssh"),
)
NAMES = {"gnome-terminal": "GNOME Terminal", "ptyxis": "Ptyxis", "gnome-console": "GNOME Console",
         "konsole": "Konsole", "xfce4-terminal": "XFCE Terminal", "qterminal": "QTerminal",
         "lxterminal": "LXTerminal", "terminator": "Terminator", "tilix": "Tilix",
         "mate-terminal": "MATE Terminal", "guake": "Guake", "alacritty": "Alacritty",
         "kitty": "kitty", "wezterm": "WezTerm", "foot": "foot", "urxvt": "rxvt-unicode",
         "xterm": "xterm", "vscode": "VS Code", "windows-terminal": "Windows Terminal",
         "tmux": "tmux", "screen": "GNU screen", "ssh": "an SSH session",
         "linux-console": "the Linux text console", "vte": "a VTE-based terminal", "unknown": "unknown"}

def _ancestor_names():
    names, pid = [], os.getppid()
    for _ in range(15):
        if pid <= 1:
            break
        try:
            with open("/proc/%d/stat" % pid, "rb") as f:
                st = f.read().decode("utf-8", "replace")
            name = st[st.index("(") + 1:st.rindex(")")]
            ppid = int(st[st.rindex(")") + 2:].split()[1])
        except (OSError, ValueError, IndexError):
            break
        names.append(name.lower())
        pid = ppid
    return names

def _detect_terminal():
    e = os.environ
    if e.get("TMUX"): return "tmux"
    if e.get("STY"): return "screen"
    # The programs above this shell are the most reliable clue (environment variables get inherited).
    for a in _ancestor_names():
        for prefix, name in PROC_NAMES:
            if a.startswith(prefix):
                return name
    for var, name in (("GNOME_TERMINAL_SCREEN", "gnome-terminal"), ("GNOME_TERMINAL_SERVICE", "gnome-terminal"),
                      ("KONSOLE_VERSION", "konsole"), ("KONSOLE_DBUS_SESSION", "konsole"),
                      ("KITTY_WINDOW_ID", "kitty"), ("ALACRITTY_SOCKET", "alacritty"),
                      ("ALACRITTY_LOG", "alacritty"), ("WEZTERM_EXECUTABLE", "wezterm"),
                      ("WEZTERM_PANE", "wezterm"), ("WT_SESSION", "windows-terminal"),
                      ("XTERM_VERSION", "xterm")):
        if e.get(var): return name
    if e.get("TERM_PROGRAM") == "vscode": return "vscode"
    if e.get("TERM") == "alacritty": return "alacritty"
    if e.get("SSH_CONNECTION") or e.get("SSH_TTY"): return "ssh"
    if e.get("VTE_VERSION"): return "vte"
    if e.get("TERM") == "linux": return "linux-console"
    return "unknown"

# ---- terminals whose setting safeshell can change itself ----
def _gs_target(term):
    """(schema, lines_key, flag_key, flag_value_that_turns_the_limit_on) for gsettings terminals."""
    if term == "gnome-terminal":
        rc, u = _run(["gsettings", "get", "org.gnome.Terminal.ProfilesList", "default"])
        u = u.strip("'\" ")
        if rc == 0 and u:
            return ("org.gnome.Terminal.Legacy.Profile:/org/gnome/terminal/legacy/profiles:/:%s/" % u,
                    "scrollback-lines", "scrollback-unlimited", "false")
    elif term == "ptyxis":
        rc, u = _run(["gsettings", "get", "org.gnome.Ptyxis", "default-profile-uuid"])
        u = u.strip("'\" ")
        if rc == 0 and u:
            return ("org.gnome.Ptyxis.Profile:/org/gnome/Ptyxis/Profiles/%s/" % u,
                    "scrollback-lines", "limit-scrollback", "true")
    elif term == "gnome-console":
        return ("org.gnome.Console", "scrollback-lines", "ignore-scrollback-limit", "false")
    return None

def _gs_lines(t):
    rc, out = _run(["gsettings", "get", t[0], t[1]])
    return out.split()[-1] if rc == 0 and out else ""

def _scroll_gsettings(term, n):
    t = _gs_target(term)
    if not t:
        return False
    schema, key, flag, flagval = t
    rc, keys = _run(["gsettings", "list-keys", schema])
    if rc != 0 or key not in keys.split():      # unknown schema or key: do not guess
        return False
    if flag in keys.split():
        _run(["gsettings", "set", schema, flag, flagval])
    rc, _ = _run(["gsettings", "set", schema, key, str(n)])
    return rc == 0 and _gs_lines(t) == str(n)

def _xfce_new_enough():
    rc, out = _run(["xfce4-terminal", "--version"])
    m = re.search(r"(\d+)\.(\d+)", out) if rc == 0 else None
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= (1, 1)   # 1.1.0 moved settings to xfconf

def _scroll_xfce(n):
    if not _xfce_new_enough():
        return False
    ch = ["xfconf-query", "-c", "xfce4-terminal"]
    _run(ch + ["-p", "/scrolling-unlimited", "-n", "-t", "bool", "-s", "false"])
    rc, _ = _run(ch + ["-p", "/scrolling-lines", "-n", "-t", "uint", "-s", str(n)])
    _, now = _run(ch + ["-p", "/scrolling-lines"])
    return rc == 0 and now == str(n)

def _scroll_konsole(n):
    # What Konsole's own `konsoleprofile` command sends: it changes THIS tab's profile.
    if not sys.stdout.isatty():
        return False
    sys.stdout.write("\033]50;HistorySize=%d\a\033]50;HistoryMode=1\a" % n)
    sys.stdout.flush()
    return True

def _current_limit(term):
    if term == "tmux":
        rc, out = _run(["tmux", "show-options", "-gv", "history-limit"])
        return out if rc == 0 else ""
    t = _gs_target(term)
    if t:
        return _gs_lines(t)
    if term == "xfce4-terminal" and _xfce_new_enough():
        rc, out = _run(["xfconf-query", "-c", "xfce4-terminal", "-p", "/scrolling-lines"])
        return out if rc == 0 else ""
    return ""

AUTO = ("tmux", "gnome-terminal", "ptyxis", "gnome-console", "xfce4-terminal", "konsole")

STEPS = {
    "gnome-terminal": lambda n: ["GNOME Terminal: Preferences > your profile > Scrolling >",
                                 "tick 'Limit scrollback to' and set %d lines (or untick it for unlimited)." % n],
    "ptyxis": lambda n: ["Ptyxis: Preferences > Profiles > your profile, find the scrollback setting",
                         "(limit on, lines = %d)." % n],
    "gnome-console": lambda n: ["GNOME Console has no scrollback setting in its window.",
                                "From a terminal:  gsettings set org.gnome.Console scrollback-lines %d" % n],
    "xfce4-terminal": lambda n: ["XFCE Terminal: Edit > Preferences > Scrolling > Scrollback = %d lines (untick Unlimited)." % n,
                                 "Before version 1.1 it lived in ~/.config/xfce4/terminal/terminalrc as ScrollingLines=%d" % n,
                                 "(close all terminal windows before editing that file)."],
    "konsole": lambda n: ["Konsole: Settings > Edit Current Profile > Scrolling > Fixed size = %d lines." % n,
                          "Or in ~/.local/share/konsole/<your profile>.profile:",
                          "    [Scrolling]", "    HistoryMode=1", "    HistorySize=%d" % n],
    "qterminal": lambda n: ["QTerminal: open Preferences and look for the History / Scrollback limit;",
                            "set it to %d lines." % n],
    "lxterminal": lambda n: ["LXTerminal: Edit > Preferences, find the Scrollback field and set %d lines." % n],
    "terminator": lambda n: ["Terminator: Preferences > Profiles > Scrolling > Scrollback = %d lines." % n,
                             "In ~/.config/terminator/config the profile key is  scrollback_lines = %d" % n],
    "tilix": lambda n: ["Tilix: Preferences > Profiles > your profile, find the scrollback setting and use %d lines." % n],
    "mate-terminal": lambda n: ["MATE Terminal: Edit > Profile Preferences > Scrolling > Scrollback = %d lines." % n],
    "guake": lambda n: ["Guake: Preferences > Scrolling > History size = %d." % n],
    "vte": lambda n: ["This looks like a VTE terminal (Terminator, Tilix, MATE Terminal, Pantheon Terminal...).",
                      "Open its Preferences, find the Scrolling section (it may be under a profile),",
                      "and set 'Scrollback' to %d lines (or tick Unlimited)." % n],
    "kitty": lambda n: ["kitty: add this line to ~/.config/kitty/kitty.conf, then press Ctrl+Shift+F5 to reload:",
                        "    scrollback_lines %d" % n],
    "alacritty": lambda n: ["Alacritty: in ~/.config/alacritty/alacritty.toml (it reloads on save) set:",
                            "    [scrolling]", "    history = %d" % min(n, 100000),
                            "Alacritty's maximum is 100000."],
    "wezterm": lambda n: ["WezTerm: in ~/.config/wezterm/wezterm.lua, before `return config`, add:",
                          "    config.scrollback_lines = %d" % n],
    "foot": lambda n: ["foot: in ~/.config/foot/foot.ini add:", "    [scrollback]", "    lines=%d" % n],
    "xterm": lambda n: ["xterm: add this to ~/.Xresources, then run `xrdb -merge ~/.Xresources`:",
                        "    XTerm*saveLines: %d" % n,
                        "It applies to NEW xterm windows. One-off: start it with `xterm -sl %d`." % n],
    "urxvt": lambda n: ["rxvt-unicode: add this to ~/.Xresources, then run `xrdb -merge ~/.Xresources`:",
                        "    URxvt.saveLines: %d" % n],
    "vscode": lambda n: ["VS Code: Settings > search 'terminal.integrated.scrollback' and set it to %d." % n,
                         "Or in settings.json:  \"terminal.integrated.scrollback\": %d" % n],
    "windows-terminal": lambda n: ["Windows Terminal: Settings > Profiles > (your profile) > Advanced >",
                                   "History size = %d. (settings.json key: \"historySize\")." % n],
    "screen": lambda n: ["GNU screen: press Ctrl+a then : and type   scrollback %d" % n,
                         "To make it permanent add to ~/.screenrc:   defscrollback %d" % n],
    "ssh": lambda n: ["You are connected over SSH, so scrollback belongs to the terminal on YOUR computer,",
                      "not to this server. Change it in that terminal's settings (look for Scrolling > Scrollback).",
                      "To get scrollback that lives on the server, run `tmux`, then `safeshell --scroll %d` inside it." % n],
    "linux-console": lambda n: ["The Linux text console keeps only a small fixed scrollback (Shift+PageUp), set by the kernel.",
                                "For real scrollback run `tmux`, then `safeshell --scroll %d` inside it" % n,
                                "(Ctrl+b then [ scrolls back)."],
    "unknown": lambda n: ["I could not tell which terminal this is. Look for 'Scrollback' (or 'History')",
                          "in its Preferences or Profile settings and set it to %d lines." % n,
                          "Common names: GNOME Terminal, Konsole, XFCE Terminal, QTerminal, LXTerminal, Terminator."],
}

def cmd_scroll(args):
    if len(args) > 1:
        sys.stderr.write(USAGE); sys.exit(2)
    term = _detect_terminal()
    label = NAMES.get(term, term)
    w = sys.stdout.write
    if not args:
        w("safeshell scrollback: terminal looks like: %s\n" % label)
        cur = _current_limit(term)
        if cur:
            w("current limit: %s lines\n" % cur)
        w("Set it with:  safeshell --scroll 50000\n")
        sys.exit(0)
    if not args[0].isdigit() or not (100 <= int(args[0]) <= 1000000):
        sys.exit("safeshell: --scroll takes a number of lines from 100 to 1000000, e.g. safeshell --scroll 50000")
    n = int(args[0])
    if term == "tmux":
        rc, _ = _run(["tmux", "set-option", "-g", "history-limit", str(n)])
        if rc == 0:
            w("tmux history-limit set to %d lines.\n" % n)
            w("It applies to NEW panes and windows. To keep it after tmux restarts, add to ~/.tmux.conf:\n")
            w("    set -g history-limit %d\n" % n)
            sys.exit(0)
        w("Could not talk to tmux.\n")
        w("Add to ~/.tmux.conf:  set -g history-limit %d\n" % n)
        sys.exit(1)
    done = False
    if term in ("gnome-terminal", "ptyxis", "gnome-console"):
        done = _scroll_gsettings(term, n)
        if done:
            w("%s scrollback set to %d lines%s.\n" % (label, n, " (default profile)" if term != "gnome-console" else ""))
            w("It usually applies at once; if not, open a new tab or window.\n")
            if term != "gnome-console":
                w("If you use a different profile: Preferences > that profile > Scrolling.\n")
    elif term == "xfce4-terminal":
        done = _scroll_xfce(n)
        if done:
            w("XFCE Terminal scrollback set to %d lines.\n" % n)
            w("It usually applies at once; if not, open a new tab or window.\n")
    elif term == "konsole":
        done = _scroll_konsole(n)
        if done:
            w("Konsole: this tab now keeps %d lines (fixed size). I cannot read it back from here, so\n" % n)
            w("check Settings > Edit Current Profile > Scrolling. It lasts for THIS tab only; for new tabs:\n")
            for l in STEPS["konsole"](n):
                w("  " + l + "\n")
    if done:
        sys.exit(0)
    if term in AUTO:
        w("Detected: %s. I could not change it from here, so here is how:\n" % label)
    else:
        w("Detected: %s. safeshell cannot change this one itself, so here is how:\n" % label)
    for l in STEPS.get(term, STEPS["unknown"])(n):
        w("  " + l + "\n")
    sys.exit(1 if term in AUTO else 0)

# ---------- erase history completely ----------
OTHER_HISTORY = ("~/.python_history", "~/.node_repl_history", "~/.mysql_history", "~/.psql_history",
                 "~/.sqlite_history", "~/.rediscli_history", "~/.lesshst")

def _rewrite(path, kept):
    mode = os.stat(path).st_mode & 0o777
    tmp = path + ".safeshell.tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(b"\n".join(kept))
    os.chmod(tmp, mode)
    os.replace(tmp, path)

def _erase_last(n, yes):
    # Same exit codes as --historyerase: 0 done (or nothing to do), 10 you said no, 1 failed.
    given = (os.environ.get("SAFESHELL_HISTFILE") or os.environ.get("HISTFILE")
             or os.path.expanduser("~/.bash_history"))
    path = os.path.realpath(os.path.expanduser(given))
    w = sys.stdout.write
    try:
        with open(path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        w("No history file found, nothing to erase.\n"); sys.exit(0)
    except OSError as e:
        sys.stderr.write("safeshell: cannot read %s: %s\n" % (given, e.strerror)); sys.exit(1)
    lines = data.split(b"\n")
    entries = [i for i, ln in enumerate(lines) if ln.strip() and not TS_RE.match(ln)]
    if not entries:
        w("The history file is empty, nothing to erase.\n"); sys.exit(0)
    take = entries[-n:]
    drop = set()
    for i in take:
        drop.add(i)
        if i and TS_RE.match(lines[i - 1]):
            drop.add(i - 1)
    configure("low")            # preview: hide anything that looks like a secret
    w("This will delete the last %d line(s) of %s%s:\n" % (
        len(take), given, "" if n <= len(entries) else " (that is all %d it has)" % len(entries)))
    shown = take[-10:]
    if len(take) > len(shown):
        w("  ... %d earlier line(s) not shown\n" % (len(take) - len(shown)))
    for i in shown:
        w("  %s\n" % _preview(_history_hit(lines[i], False)[1]))
    if not yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            sys.stderr.write("safeshell: not a terminal; add --yes to erase without asking.\n"); sys.exit(10)
        if _ask("Delete these %d line(s)? [y/N]: " % len(take), "n").lower() not in ("y", "yes"):
            w("Left unchanged.\n"); sys.exit(10)
    try:
        _rewrite(path, [l for i, l in enumerate(lines) if i not in drop])
    except OSError as e:
        sys.stderr.write("safeshell: could not rewrite %s: %s\n" % (given, e.strerror)); sys.exit(1)
    w("Deleted the last %d line(s) of %s.\n" % (len(take), given))
    w("Other open terminals keep their own copy in memory: run `history -c` in each one.\n")
    sys.exit(0)

def cmd_historyerase(args):
    # Exit codes: 0 erased (or nothing to erase), 10 you said no, 1 a file could not be emptied.
    nums = [a for a in args if re.fullmatch(r"[0-9]+", a)]
    flags = [a for a in args if a not in nums]
    if any(a not in ("--yes", "--all") for a in flags) or len(nums) > 1:
        sys.stderr.write(USAGE); sys.exit(2)
    yes, every = "--yes" in flags, "--all" in flags
    if nums:
        if every:
            sys.exit("safeshell: a number works on your bash history only; drop --all, or drop the number to erase everything.")
        if int(nums[0]) < 1:
            sys.exit("safeshell: the number of lines must be 1 or more.")
        _erase_last(int(nums[0]), yes)
    main_file = (os.environ.get("SAFESHELL_HISTFILE") or os.environ.get("HISTFILE")
                 or os.path.expanduser("~/.bash_history"))
    names = [main_file] + (list(OTHER_HISTORY) if every else [])
    found, seen = [], set()
    for given in names:
        path = os.path.realpath(os.path.expanduser(given))
        if path in seen or not os.path.isfile(path):
            continue
        seen.add(path)
        found.append((given, path, os.path.getsize(path)))
    w = sys.stdout.write
    if not found:
        w("No history file found, nothing to erase.\n")
        sys.exit(0)
    w("This will empty, permanently:\n")
    for given, path, size in found:
        w("  %s  (%d bytes)\n" % (given, size))
    if not yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            sys.stderr.write("safeshell: not a terminal; add --yes to erase without asking.\n"); sys.exit(10)
        if _ask("Type yes to erase it all: ", "").lower() != "yes":
            w("Left unchanged.\n"); sys.exit(10)
    failed = False
    for given, path, size in found:
        try:
            with open(path, "r+b") as f:
                f.truncate(0)
            w("Emptied %s.\n" % given)
        except OSError as e:
            sys.stderr.write("safeshell: could not empty %s: %s\n" % (given, e.strerror)); failed = True
    if not failed:
        w("Other open terminals keep their own copy in memory: run `history -c` in each one.\n")
    sys.exit(1 if failed else 0)

VERSION = "7.11"

# ---------- live settings: pick up a changed level / names without restarting ----------
WATCH_FILES = (POSTURE_FILE, CONFIG, ALLOW_FILE, SHOW_DOMAINS_FILE)

def _stamp():
    out_ = []
    for p in WATCH_FILES:
        try:
            st = os.stat(p); out_.append((st.st_mtime_ns, st.st_size))
        except OSError:
            out_.append(None)
    return tuple(out_)

def reload_settings():
    """Re-read the level and the name lists. True if applied. On any doubt (a half-written
    file) keep the CURRENT settings and let the caller try again a moment later."""
    global KNOWN, USER_ALLOW
    try:
        p = load_posture()
        if p is None and os.path.exists(POSTURE_FILE):
            return False                      # file empty or mid-write: do not fall back to MEDIUM
        KNOWN = load_known_values()
        USER_ALLOW = load_allow_patterns()
        configure(p or "medium")
        return True
    except Exception:
        return False

def _inside():
    """True only when this shell is really running under safeshell's filter.
    safeshell records the terminal it created in SAFESHELL_TTY. A window that merely inherited
    the other variables (a terminal, tmux or file manager launched from a protected shell) is on
    a different terminal, so it is NOT protected and must not be told that it is."""
    want = os.environ.get("SAFESHELL_TTY")
    if not want:
        return False
    for fd in (0, 1, 2):
        try:
            if os.ttyname(fd) == want:
                return True
        except OSError:
            pass
    return False
USAGE = "usage: safeshell [option]   (safeshell --help lists every option)\n"
HELP = """SafeShell %s - auto-redacting terminal wrapper

START AND STOP
  safeshell                     start a protected shell
  exit                          leave safeshell (type it inside)
  cmd | unredact                show one command's output raw (inside)
  secret NAME                   enter a secret with echo off; never shown

SETTINGS
  safeshell --setup             choose how careful, and which names to hide
  safeshell --status            show posture, known values, history setting

HISTORY
  safeshell --history [on|off|status]
                                history ON/OFF in safeshell (no arg: toggle)
  safeshell --delete [--dry-run] [--yes] [--strict] [FILE...]
                                find secret-looking lines in history, show
                                them, ask, then remove them
  safeshell --historyerase [N] [--all] [--yes]
                                empty ALL history (asks first), or only the
                                last N lines; --all adds python, mysql, psql,
                                node, sqlite, less (not with N)

TERMINAL
  safeshell --scroll [N]        raise scrollback to N lines (100-1000000);
                                no N: show terminal and current limit

HELP
  safeshell --help              this list
  safeshell --version           show the version

Examples:
  safeshell --history off
  safeshell --delete --dry-run
  safeshell --historyerase 5
  safeshell --scroll 50000
""" % VERSION

def main():
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help", "help"):
        sys.stdout.write(HELP); sys.exit(0)
    if args and args[0] in ("--version", "-V", "version"):
        sys.stdout.write("safeshell %s\n" % VERSION); sys.exit(0)
    if args and args[0] in ("--status", "status"):
        p = load_posture()
        sys.stdout.write("safeshell posture: %s%s\n" % (LABELS[p or "medium"], "" if p else " (default; setup has not run yet)"))
        sys.stdout.write("known values: %d (file: %s)\n" % (len(KNOWN), CONFIG))
        sys.stdout.write("history: %s\n" % load_history_setting().upper())
        sys.stdout.write("allowed patterns: %d (file: %s)\n" % (len(USER_ALLOW), ALLOW_FILE))
        if _inside():
            run = os.environ.get("SAFESHELL_POSTURE", "")
            sys.stdout.write("running now: %s\n" % LABELS.get(run, run or "unknown"))
        sys.exit(0)
    if args and args[0] in ("--history", "history"):
        cmd_history(args[1:])
    if args and args[0] in ("--delete", "delete"):
        cmd_delete(args[1:])
    if args and args[0] in ("--scroll", "scroll"):
        cmd_scroll(args[1:])
    if args and args[0] in ("--historyerase", "historyerase"):
        cmd_historyerase(args[1:])
    if args and args[0] in ("--setup", "setup"):
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            sys.exit("setup needs a terminal")
        try:
            run_setup()
        except KeyboardInterrupt:
            sys.exit("\nsetup cancelled; nothing changed")
        if _inside():
            sys.stdout.write("Applied to this session now (the prompt follows at the next prompt).\n"
                             "If the level does not change, run the v7.11 installer, then `exit` and `safeshell` once.\n")
        sys.exit(0)
    if args:
        sys.stderr.write(USAGE); sys.exit(2)
    if _inside():
        sys.exit("already inside safeshell")
    posture = load_posture()
    if posture is None and sys.stdin.isatty() and sys.stdout.isatty():
        try:
            posture = run_setup()
        except KeyboardInterrupt:
            sys.exit("\nsetup cancelled; nothing saved. Run safeshell again to start.")
    configure(posture or "medium")
    watch_stamp, last_watch = _stamp(), 0.0
    history_state = load_history_setting()
    shell = os.environ.get("SHELL", "/bin/bash")
    bindir = os.path.dirname(os.path.abspath(__file__))
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["PATH"] = bindir + os.pathsep + os.environ.get("PATH", "")
        # Drop anything inherited from an older protected session, then describe THIS one.
        for stale in ("SAFESHELL_PROMPT_MASKED", "SAFESHELL_ORIG_PS1"):
            os.environ.pop(stale, None)
        try:
            os.environ["SAFESHELL_TTY"] = os.ttyname(0)
        except OSError:
            os.environ.pop("SAFESHELL_TTY", None)
        os.environ["SAFESHELL"] = "1"
        os.environ["SAFESHELL_POSTURE"] = POSTURE
        os.environ["SAFESHELL_HISTORY"] = history_state
        if history_state == "off":
            os.environ["HISTFILE"] = "/dev/null"   # belt: nothing is saved even if ~/.bashrc is old
        # Mask hostname in the prompt / input line while safeshell is active.
        # The ~/.bashrc prompt-mask block (added by the installer) does the
        # full scrub + restore-on-exit; this is the fallback if it is skipped.
        try:
            import socket as _socket
            os.environ["SAFESHELL_REAL_HOSTNAME"] = _socket.gethostname()
        except OSError:
            pass
        os.environ["SAFESHELL_HOST_MASK"] = "<HOST>"
        # Python starts with SIGPIPE (and SIGXFSZ) ignored, and exec passes that on. Without this, every
        # program in the shell sees "write error: Broken pipe" on `cmd | head`, and pipelines return 1, not 141.
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
        if not os.environ.get("PS1"):
            os.environ["PS1"] = r"\u@<HOST>:\w\$ "
        os.execvp(shell, [shell, "-i"])

    old = None
    try:
        old = termios.tcgetattr(0)
        tty.setraw(0)
    except termios.error:
        pass

    def sync(*_):
        try:
            ws = fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8)
            fcntl.ioctl(fd, termios.TIOCSWINSZ, ws)
        except OSError:
            pass
    signal.signal(signal.SIGWINCH, sync)
    sync()

    out(("[safeshell] %s posture, auto-redaction ON, history %s. Type `exit` to leave, `| unredact` to see one command raw.\r\n" % (LABELS[POSTURE], history_state.upper())).encode())
    out(b"[safeshell] Not covered: screenshots, vim/nano/less, what you type or paste. Eyeball before sharing.\r\n")
    buf = b""
    stdin_open = True
    typing = False      # True while you are mid-line: your own typing is echoed straight back
    alt = False         # True inside a full-screen program (nano, vim, less)
    held_since = None
    swallow = False     # True after a stalled line was shown redacted: hide the rest of it
    try:
        while True:
            now = time.time()
            if now - last_watch >= 0.25:       # settings changed on disk (safeshell --setup)? apply now
                last_watch = now
                st_ = _stamp()
                if st_ != watch_stamp and reload_settings():
                    watch_stamp = st_
            fds = [fd] + ([0] if stdin_open else [])
            try:
                r, _, _ = select.select(fds, [], [], 0.05)
            except InterruptedError:
                continue
            if 0 in r:
                data = os.read(0, 4096)
                if data:
                    typing = (b"\r" not in data and b"\n" not in data)
                    os.write(fd, data)
                else:
                    stdin_open = False
                    os.write(fd, b"\x04")
            if fd in r:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                if any(s in data for s in ALT_ON): alt = True
                if any(s in data for s in ALT_OFF): alt = False
                buf += data
                if swallow:
                    j = buf.find(BP_ON)
                    m = LINE_END.search(buf)
                    if j >= 0 and (not m or j < m.start()):
                        out(buf[j:]); buf = b""; swallow = False   # next prompt: stop hiding
                    elif m:
                        out(buf[m.start():m.end()]); buf = buf[m.end():]; swallow = False
                    else:
                        buf = b""                                    # still the same line: hide it
                while True:
                    m = LINE_END.search(buf)
                    if not m:
                        break
                    line, buf = buf[:m.end()], buf[m.end():]
                    out(redact_line(line))
                if len(buf) > 65536:
                    out(redact_line(buf)); buf = b""
                held_since = time.time() if buf else None
            elif not r and buf:
                # Output with no newline yet. Show it only when it is safe to:
                if typing or alt:
                    out(buf); buf = b""                       # your own typing / full-screen app
                elif BP_ON in buf:
                    i = buf.find(BP_ON)                        # command output + the next prompt
                    out(redact_line(buf[:i])); out(buf[i:]); buf = b""
                elif PROMPT_RE.search(ANSI_NOISE.sub(b"", buf)):
                    out(buf); buf = b""                       # a prompt (python >>>, sudo, mysql>)
                elif held_since is not None and time.time() - held_since >= HOLD_MAX:
                    red = redact_line(buf); out(red)           # stuck unfinished line: show it redacted
                    swallow = (red != buf); buf = b""          # something hidden: hide the rest of the line too
    finally:
        if buf:
            out(buf)
        if old:
            termios.tcsetattr(0, termios.TCSADRAIN, old)
    try:
        _, status = os.waitpid(pid, 0)
        sys.exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1)
    except ChildProcessError:
        pass

try:
    main()
except BrokenPipeError:
    try:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())   # silence the exit-time flush
    except OSError:
        pass
    sys.exit(1)
