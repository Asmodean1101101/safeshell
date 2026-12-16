"""Tests for the level-1 policy, the numbering scheme and the twelve gap fixes.

Level 1 = secrets (passwords, password hashes, API keys, tokens, card numbers, private keys)
plus the hostname of the machine you are on. Nothing else.

Run:  python3 -m unittest discover -s tests -v
Only fake secrets are used; key-shaped strings are assembled from pieces (see fakes.py).
"""
import unittest
from unittest import mock

import fakes
from fakes import rnd

ss = fakes.load_safeshell()
PW = "Zq7!mXr2#vLk9"


def engine(level="secrets", **kw):
    kw.setdefault("hostnames", [])
    kw.setdefault("usernames", [])
    return ss.Engine(level, **kw)


def lines(e, text):
    """Run text through the engine line by line, like the terminal does. Returns a list of lines."""
    return [e.redact_line((ln + "\n").encode()).decode("utf-8", "replace").rstrip("\n") for ln in text.split("\n")]


def red(e, text):
    return "\n".join(lines(e, text))


# ---------------------------------------------------------------------------------------------
class Level1Policy(unittest.TestCase):
    def test_known_names_visible_at_level1_hidden_from_level2(self):
        for lvl, hidden in (("secrets", False), ("standard", True), ("private", True), ("public", True)):
            e = engine(lvl, known=[b"client-acme"])
            self.assertEqual("<KNOWN>" in red(e, "project client-acme ready"), hidden, lvl)

    def test_level1_does_not_hide_network_identity(self):
        e = engine("secrets")
        line = "from 203.0.114.5 mac 08:00:27:4e:66:a1 mail bob@corp.test"
        self.assertEqual(red(e, line), line)

    def test_hostname_hidden_at_every_level(self):
        for lvl in ss.LEVELS:
            self.assertEqual(red(engine(lvl, hostnames=["labbox"]), "welcome to labbox"), "welcome to <HOST>")


# ---------------------------------------------------------------------------------------------
class Numbering(unittest.TestCase):
    TEXT = "\n".join([
        "labbox login alice from 203.0.114.5 and 203.0.114.9 and 203.0.114.5",
        "password=" + PW,
        "client-acme and ClientAcme and client_acme /home/alice/x /home/bob/y",
        "https://shop.mycompany.com:8443/s?q=secret+words card 4111 1111 1111 1111",
        "root:" + "$6$saltsalt$" + "A" * 4 + "b" * 30 + "C" * 20 + "9" * 20 + ":1",
        "postgres://u:pw99887766@db.internal:5432/x user@example.org 123e4567-e89b-12d3-a456-426614174000",
    ])

    def eng(self, **kw):
        kw.setdefault("known", [b"client-acme"])
        kw.setdefault("hostnames", ["labbox"])
        kw.setdefault("usernames", ["alice"])
        return engine("public", aliases=True, ports=True, **kw)

    def test_every_category_is_numbered(self):
        out = red(self.eng(), self.TEXT)
        for kind in ("IP", "USER", "KNOWN", "REDACTED", "CC", "URL_CRED", "INTERNAL_HOST", "EMAIL", "UUID", "DOMAIN", "PORT", "QUERY"):
            self.assertRegex(out, r"<%s-\d+>" % kind, kind)
        self.assertNotRegex(out, r"<[A-Z_]+>(?!\w)(?<!<HOST>)", "an un-numbered placeholder is left: " + out)

    def test_hashes_share_the_global_redacted_counter(self):
        h1 = "$6$saltsalt$" + "A1b2C3d4" * 10
        h2 = "$2b$12$" + "abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
        e = self.eng()
        out = lines(e, "a:%s\nb:%s\nc:%s\nd:%s" % (h1, h2, h1, "password=" + PW))
        self.assertEqual(out, ["a:<REDACTED-1>", "b:<REDACTED-2>", "c:<REDACTED-1>", "d:password=<REDACTED-3>"])
        self.assertNotIn("HASH", "".join(out))
        self.assertEqual(red(engine("secrets"), "a:%s" % h1), "a:<REDACTED>")

    def test_safe_hashes_hide_only_at_level_3_and_up(self):
        sha = "9fceb02d0ae598e95dc970b74767f19372d61af8"
        digest = "sha256:" + "a1b2c3d4e5f6071" * 4 + "abcd"
        layer = "/var/lib/docker/overlay2/" + "7f3a9c1e5b2d84a06c9e1f3b5d7a9c2e4f6b8d0a1c3e5f7a9b2d4c6e8f01a3b5" + "/merged"
        for lvl in ss.LEVELS:
            e = engine(lvl)
            shown = lvl in ("secrets", "standard")
            for text in ("commit " + sha, digest, sha + "  file.tar.gz", layer):
                out = red(e, text)
                if shown:
                    self.assertEqual(out, text, (lvl, text[:20]))
                else:
                    self.assertIn("<REDACTED>", out, (lvl, text[:20]))
                    self.assertNotIn("<HASH>", out)
            # a password hash is a secret: hidden at every level
            self.assertIn("<REDACTED>", red(e, "root:$6$saltsalt$" + "A1b2C3d4" * 10 + ":1"), lvl)

    def test_image_variables_in_an_env_file_hold_safe_hashes(self):
        d = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        for text in ("IMG_NGINX=" + d, 'IMG_GLUETUN="' + d + '"', "export IMG_NGINX=" + d, "IMAGE_ID: " + d,
                     "IMG_NGINX=nginx@sha256:" + d):
            for lvl in ss.LEVELS:
                out = red(engine(lvl), text)
                if lvl in ("secrets", "standard"):
                    self.assertEqual(out, text, (lvl, text[:24]))
                else:
                    self.assertIn("<REDACTED>", out, (lvl, text[:24]))
                    self.assertNotIn(d[:16], out)
        self.assertEqual(red(engine("standard"), "IMG_NGINX=nginx:1.27-alpine"), "IMG_NGINX=nginx:1.27-alpine")

    def test_credential_grade_hashes_are_hidden_even_at_level_1(self):
        h32 = "8846f7eaee8fb117ad06bdd830b7586c"
        cases = [
            "admin::CORP:1122334455667788:" + h32 + ":0101000000000000" + "ab" * 20,           # NetNTLMv2
            "admin::CORP:" + "ab" * 24 + ":" + "cd" * 24 + ":1122334455667788",               # NetNTLMv1
            "$krb5tgs$23$*svc$CORP.LOCAL$spn*$" + "ab12" * 8 + "$" + "cd34" * 40,           # kerberoast
            "$krb5asrep$23$user@CORP.LOCAL:" + "ab12" * 8 + "$" + "cd34" * 40,              # AS-REP roast
            "root | *2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19 | localhost",                 # MySQL
            "app:md5" + h32,                                                                 # PostgreSQL md5
            "SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0$" + "A" * 43 + "=:" + "B" * 43 + "=",       # PostgreSQL SCRAM
            "$DCC2$10240#user#" + h32,                                                       # cached domain logon
            "enable secret 9 $9$abcdefghijklmn$" + "A1b2C3d4E5" * 4 + "abc",                  # Cisco type 9
            "username bob password 7 0822455D0A16",                                          # Cisco type 7
        ]
        for lvl in ss.LEVELS:
            e = engine(lvl)
            for c in cases:
                out = red(e, c)
                self.assertIn("<REDACTED>", out, (lvl, c[:30]))
                self.assertNotIn(h32, out)
                self.assertNotIn("0822455D0A16", out)

    def test_checksum_commands_and_globs_are_not_credential_hashes(self):
        h32 = "8846f7eaee8fb117ad06bdd830b7586c"
        for lvl in ("secrets", "standard"):
            for line in ("md5sum " + h32, "sha256sum " + h32 + "  f", "ls *.txt *.md end", "echo $8$ and $9$ ok", "$krb5tgs$ is the format name", "password 7 days"):
                self.assertEqual(red(engine(lvl), line), line, (lvl, line))

    def test_battery_fixes(self):
        """Found by a randomized accuracy battery: each of these used to leak or be hidden by mistake."""
        pwd = "Zq8vK2mXw9Lp"
        leaks = ["define('DB_PASSWORD', '%s');" % pwd, "$sha1$72342$k99mKEXf$ynoFIxTMlF-mrbLGnbBonujkuw4",
                 "ENV REDIS_PASS %s" % pwd, "2026-12-06T10:11:12Z app[1]: ENV SECRET_KEY_BASE %s" % pwd,
                 "https://x.test/cb?code=" + "a9bb3025756e7fdcf1ae59bc4e582f28" + "&state=1",
                 "password for root is: %s" % pwd, "SMTP_PASS=gjNgiROTllm"]
        for lvl in ss.LEVELS:
            e = engine(lvl)
            for line in leaks:
                out = red(e, line)
                self.assertNotIn(pwd, out, (lvl, line)); self.assertNotIn("a9bb3025756e", out); self.assertNotIn("gjNgiROTllm", out)
                self.assertNotIn("k99mKEXf", out); self.assertIn("<", out, (lvl, line))
        for lvl in ("standard", "private", "public"):
            self.assertRegex(red(engine(lvl), "account_id = 286551525186"), r"<ACCOUNT>|<ACCOUNT-\d+>|account_id = <")
        self.assertNotIn("286551525186", red(engine("standard"), "AWS Account: 286551525186"))

    def test_battery_false_hides_are_gone(self):
        for line in ("password: ${DB_PASSWORD}", "secret: ${DB_SECRET}", "PASSWORD=$(cat /run/secrets/pw)",
                     "export TOKEN=$(vault read -field=token secret/x)", "token_endpoint: https://x.test/oauth/token",
                     "ThisIsAVeryLongClassNameForTesting", "UserAuthenticationServiceFactoryBuilderImpl"):
            for lvl in ss.LEVELS:
                if lvl == "public" and "kubernetes" in line: continue
                self.assertEqual(red(engine(lvl), line), line, (lvl, line))
        u = "12eb2006-ffcd-4d79-bc87-af85aa031853"
        for lvl in ("secrets", "standard", "private"):
            self.assertEqual(red(engine(lvl), "Started session " + u), "Started session " + u, lvl)
        self.assertEqual(red(engine("public"), "Started session " + u), "Started session <UUID>")
        self.assertEqual(red(engine("public"), "kubernetes.io/service-account-token"), "kubernetes.io/service-account-token")
        self.assertEqual(red(engine("public"), "image ghcr.io/org/app:v1.2.3"), "image ghcr.io/org/app:v1.2.3")

    def test_npm_integrity_is_a_safe_hash(self):
        line = 'integrity "sha512-' + "+g3/n8IRK8zR/sC+ixafuM149nC/HT/ukbPYafxhDKKSsKhu89XgeUJt4ZaHMN/mtV8MDKLU/4boS9+eHma0yA" + '=="'
        for lvl in ("secrets", "standard"):
            self.assertEqual(red(engine(lvl), line), line, lvl)
        for lvl in ("private", "public"):
            out = red(engine(lvl), line)
            self.assertNotIn("n8IRK8zR", out); self.assertNotIn("mtV8MDKLU", out); self.assertIn("<REDACTED>", out)

    def test_unlabelled_secret_hex_is_redacted_not_token(self):
        out = red(engine("standard"), "random 7f3a9c1e5b2d84a06c9e1f3b5d7a9c2e4f6b8d0a")
        self.assertEqual(out, "random <REDACTED>")

    def test_current_hostname_is_never_numbered(self):
        out = red(self.eng(), "labbox labbox.local LABBOX1 on labbox")
        self.assertEqual(out, "<HOST> <HOSTNAME>.. <HOST>. on <HOST>")

    def test_same_value_same_number_different_value_different_number(self):
        out = red(self.eng(), "203.0.114.5 203.0.114.9 203.0.114.5")
        self.assertEqual(out, "<IP-1> <IP-2> <IP-1>")
        out = lines(self.eng(), "password=" + PW + "\nsecret=otherSecretValue77\npassword=" + PW)
        self.assertEqual(out, ["password=<REDACTED-1>", "secret=<REDACTED-2>", "password=<REDACTED-1>"])

    def test_each_kind_has_its_own_counter(self):
        out = red(self.eng(), "203.0.114.5 bob@example.org 203.0.114.9 carol@example.org")
        self.assertEqual(out, "<IP-1> <EMAIL-1> <IP-2> <EMAIL-2>")

    def test_secrets_are_case_sensitive_but_names_are_not(self):
        e = self.eng()
        self.assertEqual(lines(e, "secret=AbCdEf123456\nsecret=abcdef123456"), ["secret=<REDACTED-1>", "secret=<REDACTED-2>"])
        self.assertEqual(red(e, "client-acme ClientAcme CLIENT_ACME"), "<KNOWN-1> <KNOWN-1> <KNOWN-1>")

    def test_a_key_block_is_one_value_two_blocks_two_values(self):
        e = engine("secrets", aliases=True)
        out = lines(e, "-----BEGIN PRIVATE KEY-----\n" + "A" * 64 + "\n-----END PRIVATE KEY-----\n"
                       "-----BEGIN PRIVATE KEY-----\n" + "B" * 64 + "\n-----END PRIVATE KEY-----")
        self.assertEqual(out, ["<SSH_KEY-1>"] * 3 + ["<SSH_KEY-2>"] * 3)

    def test_variants_of_one_registered_secret_share_a_number(self):
        import base64
        e = engine("secrets", aliases=True, secrets=[PW.encode()])
        out = red(e, "a %s b %s" % (PW, base64.b64encode(PW.encode()).decode()))
        self.assertEqual(out, "a <REDACTED-1> b <REDACTED-1>")

    def test_off_means_plain_placeholders(self):
        e = engine("public", aliases=False, known=[b"client-acme"], hostnames=["labbox"], usernames=["alice"])
        out = red(e, self.TEXT)
        self.assertNotRegex(out, r"<[A-Z_]+-\d+>")
        self.assertIn("<REDACTED>", out)

    def test_already_numbered_text_is_left_alone(self):
        e = self.eng()
        once = red(e, self.TEXT)
        self.assertEqual(red(self.eng(), once), once)

    def test_long_session_does_not_reuse_numbers(self):
        e = engine("standard", aliases=True)
        seen = set()
        for i in range(60000):
            seen.add(e._ph(b"IP", b"10.0.%d.%d" % (i // 250, i % 250 + 1)))
        self.assertEqual(len(seen), 60000)


# ---------------------------------------------------------------------------------------------
class PasswordGaps(unittest.TestCase):
    """Gap 1-4"""

    def test_1_quoted_passwords_with_spaces(self):
        e = engine()
        cases = {
            "sshpass -p 'my pass word' ssh host": "sshpass -p <REDACTED> ssh host",
            'mytool --password "two words here" --user bob': "mytool --password <REDACTED> --user bob",
            "mysql -u root -p'a b c' db": "mysql -u root -p<REDACTED> db",
            "ssh-keygen -t ed25519 -N 'long pass phrase' -f key": "ssh-keygen -t ed25519 -N <REDACTED> -f key",
            "mytool --token=abcd1234efgh": "mytool --token=<REDACTED>",
        }
        for line, want in cases.items():
            self.assertEqual(red(e, line), want, line)

    def test_1_variable_references_are_not_secrets(self):
        e = engine()
        for line in ("mytool --password $PASSWORD --user bob", 'mytool --token "$TOKEN"', "curl -u bob:$PASS https://x.test"):
            self.assertEqual(red(e, line), line, line)

    def test_2_yaml_block_scalar(self):
        e = engine()
        out = lines(e, "data:\n  password: |\n    multi line\n    secret here\n\n  user: bob")
        self.assertEqual(out, ["data:", "  password: <REDACTED>", "    <REDACTED>", "    <REDACTED>", "", "  user: bob"])

    def test_2_folded_and_list_item_block_scalars(self):
        e = engine()
        out = lines(e, "password: >-\n  folded secret\nnext: line")
        self.assertEqual(out, ["password: <REDACTED>", "  <REDACTED>", "next: line"])
        out = lines(engine(), "- secret: |\n    abc\n    def\n- other: 1")
        self.assertEqual(out, ["- secret: <REDACTED>", "    <REDACTED>", "    <REDACTED>", "- other: 1"])

    def test_2_block_scalar_under_a_harmless_key_is_untouched(self):
        e = engine()
        text = "description: |\n  just some text\n  more text"
        self.assertEqual(red(e, text), text)

    def test_2_kubernetes_name_value_pairs(self):
        e = engine()
        out = lines(e, '- name: DB_PASSWORD\n  value: "pw-in-next-line"\n- name: LOG_LEVEL\n  value: debug')
        self.assertEqual(out, ["- name: DB_PASSWORD", "  value: <REDACTED>", "- name: LOG_LEVEL", "  value: debug"])

    def test_2_json_name_value_pairs_and_inline(self):
        e = engine()
        out = lines(e, '    "name": "DB_PASSWORD",\n    "value": "json-secret-2"')
        self.assertEqual(out, ['    "name": "DB_PASSWORD",', '    "value": <REDACTED>'])
        self.assertEqual(red(engine(), '{"name":"DB_PASSWORD","value":"inline-secret-1"}'), '{"name":"DB_PASSWORD","value":<REDACTED>}')

    def test_2_secret_key_ref_has_no_value_to_hide(self):
        e = engine()
        text = "- name: API_TOKEN\n  valueFrom:\n    secretKeyRef:\n      name: x\n  value: keepme"
        self.assertEqual(red(e, text), text)

    def test_2_task_names_with_spaces_are_not_keys(self):
        e = engine()
        text = "- name: Set password for user\n  value: keepme"
        self.assertEqual(red(e, text), text)

    def test_2_state_is_forgotten_at_a_new_command(self):
        e = engine()
        lines(e, "password: |")
        e.reset_block()
        self.assertEqual(red(e, "    ordinary indented text"), "    ordinary indented text")
        lines(e, "- name: DB_PASSWORD")
        e.reset_block()
        self.assertEqual(red(e, "  value: debug"), "  value: debug")

    def test_3_pgpass(self):
        e = engine()
        self.assertEqual(red(e, "db.internal:5432:appdb:appuser:S3cretPgPass"), "db.internal:5432:appdb:appuser:<REDACTED>")
        self.assertEqual(red(e, "*:*:*:postgres:p\\:ss"), "*:*:*:postgres:<REDACTED>")

    def test_3_passwd_shadow_and_time_lines_are_not_pgpass(self):
        e = engine()
        for line in ("daemon:*:19000:0:99999:7:::", "root:x:0:0:root:/root:/bin/bash", "bin:*:2:2:bin:/bin:/usr/sbin/nologin",
                     "10:30:45:12:00", "name:80:a:b", "tick:1234:a:b:c:d"):
            self.assertEqual(red(e, line), line, line)

    def test_4_other_languages(self):
        e = engine()
        cases = {
            "Passwort: geheim123": "Passwort: <REDACTED>",
            "mot_de_passe=secreto": "mot_de_passe=<REDACTED>",
            "Mot de passe: tres secret": "Mot de passe: <REDACTED>",
            "contraseña: miClave99": "contraseña: <REDACTED>",
            "Passwörter=abc123def": "Passwörter=<REDACTED>",
            "hasło: tajne1234": "hasło: <REDACTED>",
            "Kennwort = xyz987": "Kennwort = <REDACTED>",
        }
        for line, want in cases.items():
            self.assertEqual(red(e, line), want, line)

    def test_4_unrelated_foreign_words_are_untouched(self):
        e = engine()
        for line in ("Contraseña incorrecta", "Passwort vergessen?", "mot de passe oublié", "senha: ****"):
            self.assertEqual(red(e, line), line, line)


# ---------------------------------------------------------------------------------------------
class HashCardTokenGaps(unittest.TestCase):
    """Gap 5-8"""

    def test_5_windows_hash_pair_and_labels(self):
        e = engine()
        self.assertEqual(red(e, "Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::"),
                         "Administrator:500:<REDACTED>:::")
        self.assertEqual(red(engine(), "NTLM: 8846f7eaee8fb117ad06bdd830b7586c"), "NTLM: <REDACTED>")
        self.assertEqual(red(engine(), "nt_hash=8846f7eaee8fb117ad06bdd830b7586c"), "nt_hash=<REDACTED>")
        self.assertEqual(red(engine(), "password_hash: 5f4dcc3b5aa765d61d8327deb882cf99"), "password_hash: <REDACTED>")

    def test_5_commit_ids_and_checksums_stay(self):
        e = engine()
        for line in ("commit 1fa644d35db41d94e5efaf89fc43c5fa52f8b2b1", "5f4dcc3b5aa765d61d8327deb882cf99  file.iso",
                     "sha256:" + "ab" * 32, "Authorization: NTLM"):
            self.assertEqual(red(e, line), line, line)

    def test_6_security_codes_and_card_fields(self):
        e = engine()
        self.assertEqual(red(e, '"cvv": "123"'), '"cvv": "<REDACTED>"')
        self.assertEqual(red(e, "cvc=731"), "cvc=<REDACTED>")
        self.assertEqual(red(e, '"card_number": "9999 9999 9999 9995"'), '"card_number": "<REDACTED>"')

    def test_7_card_numbers_without_the_word_card(self):
        e = engine()
        self.assertEqual(red(e, '"number": "4111111111111111", "exp_month": 12'), '"number": "<CC>", "exp_month": 12')
        self.assertEqual(red(e, "4111111111111111"), "<CC>")                    # right length + Luhn for Visa
        self.assertEqual(red(e, "5500005555555559"), "<CC>")                    # Mastercard
        self.assertEqual(red(e, "378282246310005"), "<CC>")                     # Amex

    def test_7_ordinary_long_numbers_stay(self):
        e = engine()
        for line in ("order id 4111111111111112", "timestamp 1733245500123456 bytes 4294967296",
                     "big 18446744073709551615", "inode 1234567890123456", "uptime 2026120104580412"):
            self.assertEqual(red(e, line), line, line)

    def test_8_more_vendor_formats(self):
        j = lambda *p: "".join(p)
        cases = [j("nt", "n_", rnd(42)), j("li", "n_api_", rnd(40)), j("pat-", "na1-12345678-1234-1234-1234-123456789012"),
                 j("sntr", "ys_", rnd(40)), j("PM", "AK-", "0123456789abcdef01234567-", "0123456789abcdef0123456789abcdef01"),
                 j("da", "pi", "0123456789abcdef0123456789abcdef"), j("sb", "p_", "0123456789abcdef0123456789abcdef01234567"),
                 j("12345678", "90:AA", "EhBOweik6ad9r_QXMENQjcrGbqCr4K1bs"), j("pp", "lx-", rnd(44)), j("r", "8_", rnd(37)),
                 j("0123456789abcdef0123456789abcdef", "-us12"), j("NR", "AK-", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0")]
        e = engine()
        for tok in cases:
            out = red(e, "key %s done" % tok)
            self.assertNotIn(tok[6:], out, tok)

    def test_8_azure_signature_keeps_the_rest_of_the_url(self):
        out = red(engine(), "https://x.blob.core.windows.net/c/f?sv=2022-11-02&sig=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%2BabcDEF%3D&se=2026")
        self.assertEqual(out, "https://x.blob.core.windows.net/c/f?sv=2022-11-02&sig=<KEY>&se=2026")

    def test_hashes_all_formats(self):
        B = ss.string.ascii_letters + ss.string.digits + "./"
        samples = ["$6$rounds=5000$saltsalt$" + rnd(86, B), "$2b$12$" + rnd(53, B), "$y$j9T$abcdefgh$" + rnd(43, B),
                   "$apr1$abcdefgh$" + rnd(22, B), "pbkdf2_sha256$600000$saltsalt$" + rnd(44, B) + "=", "{SSHA}" + rnd(30)]
        for lvl in ss.LEVELS:
            e = engine(lvl)
            for h in samples:
                out = red(e, "user:" + h + ":19000")
                self.assertIn("<REDACTED>", out, (lvl, h[:12]))


# ---------------------------------------------------------------------------------------------
class KeyBlockAndHostnameGaps(unittest.TestCase):
    """Gap 9-12"""

    def test_9_full_block_is_hidden_and_the_next_line_is_normal(self):
        e = engine()
        out = lines(e, "-----BEGIN RSA PRIVATE KEY-----\n" + "A1b2" * 16 + "\n" + "C3d4" * 16 + "\nXy9\n-----END RSA PRIVATE KEY-----\nafter")
        self.assertEqual(out, ["<SSH_KEY>"] * 5 + ["after"])

    def test_9_block_cut_short_does_not_swallow_later_output(self):
        e = engine()
        out = lines(e, "-----BEGIN PRIVATE KEY-----\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" + "\n(head cut the output)\nls -la\ntotal 4")
        self.assertEqual(out, ["<SSH_KEY>", "<SSH_KEY>", "(head cut the output)", "ls -la", "total 4"])

    def test_9_pgp_armor_headers_and_checksum_line(self):
        e = engine()
        out = lines(e, "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\nlQdGBF8abcdefghijklmnop\n=abCD\n-----END PGP PRIVATE KEY BLOCK-----\ntail")
        self.assertEqual(out, ["<SSH_KEY>"] * 6 + ["tail"])

    def test_9_openssh_key_with_short_last_line(self):
        e = engine()
        body = ["b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUx", "NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE", "AAAAC3NzaC1lZDI1NTE5"]
        out = lines(e, "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(body) + "\n-----END OPENSSH PRIVATE KEY-----\nafter")
        self.assertEqual(out, ["<SSH_KEY>"] * 5 + ["after"])

    def test_9_block_state_is_cleared_by_reset(self):
        e = engine()
        lines(e, "-----BEGIN PRIVATE KEY-----")
        e.reset_block()
        self.assertEqual(red(e, "AbCdEfGh12345678AbCdEfGh"), red(engine(), "AbCdEfGh12345678AbCdEfGh"))

    def test_10_hostname_sources(self):
        files = {"/etc/hostname": "labbox\n", "/proc/sys/kernel/hostname": "labbox\n",
                 "/etc/machine-info": 'PRETTY_HOSTNAME="Alice Lab Machine"\n',
                 "/etc/hosts": "127.0.0.1 localhost\n127.0.1.1 labbox labbox.corp.example.com labbox-alias\n::1 ip6-localhost ip6-loopback\n10.0.0.9 otherhost\n"}
        real_open = open

        def fake_open(path, *a, **k):
            if path in files:
                import io
                return io.StringIO(files[path])
            raise OSError(path)
        with mock.patch("builtins.open", fake_open), mock.patch("socket.gethostname", return_value="labbox"), \
                mock.patch.dict("os.environ", {}, clear=False):
            names = ss.system_hostnames()
        for want in ("labbox", "labbox.corp.example.com", "labbox-alias", "Alice Lab Machine"):
            self.assertIn(want, names)
        for bad in ("localhost", "ip6-localhost", "ip6-loopback", "otherhost"):
            self.assertNotIn(bad, names)
        self.assertTrue(real_open)

    def test_11_domain_after_the_hostname_is_hidden(self):
        e = engine(hostnames=["labbox"])
        cases = {"labbox.local": "<HOSTNAME>..", "labbox.corp.example.com": "<HOSTNAME>.............", "ssh admin@labbox.example.com:22": "ssh admin@<HOSTNAME>........:22",
                 "LABBOX2.LAN": "<HOSTNAME>.", "labbox, then": "<HOST>, then", "labbox.": "<HOST>."}
        for line, want in cases.items():
            self.assertEqual(red(e, line), want, line)

    def test_11_file_extensions_and_versions_are_kept(self):
        e = engine(hostnames=["labbox"])
        self.assertEqual(red(e, "/var/log/labbox.log"), "/var/log/<HOST>.log")
        self.assertEqual(red(e, "labbox1.5"), "labbox1.5")
        self.assertEqual(red(engine(hostnames=["ubuntu"]), "base ubuntu22.04 image"), "base ubuntu22.04 image")

    def test_11_someone_elses_domain_keeps_its_suffix(self):
        self.assertEqual(red(engine(hostnames=["labbox"]), "archive.labbox.com"), "archive.<HOST>.com")

    def test_12_trailing_digits(self):
        e = engine(hostnames=["labbox"])
        for line, want in (("labbox1", "<HOST>."), ("labbox01", "<HOST>.."), ("labbox123 up", "<HOST>... up"), ("labbox1x", "labbox1x"), ("labbox1234", "labbox1234")):
            self.assertEqual(red(e, line), want, line)

    def test_12_generic_hostnames_take_no_digits(self):
        e = engine(hostnames=["ubuntu"])
        self.assertEqual(red(e, "ubuntu2204 and ubuntu"), "ubuntu2204 and <HOST>")

    def test_short_hostnames_still_need_context(self):
        e = engine(hostnames=["vm"])
        self.assertEqual(red(e, "vm is a word"), "vm is a word")
        self.assertEqual(red(e, "root@vm:~#"), "root@**:~#")
        self.assertEqual(red(e, "vm1"), "vm1")

    def test_usernames_do_not_get_the_domain_or_digit_rules(self):
        e = engine("private", usernames=["alice"])
        self.assertEqual(red(e, "alice.example.com alice1"), "<USER>.example.com alice1")


# ---------------------------------------------------------------------------------------------
class HostAfterUrlCredentials(unittest.TestCase):
    """v8.1.2: the host after user:password@ in a URL is a domain like any other (level 4).
    It used to stay visible, because an "@" in front was always read as the middle of an email."""

    def test_domain_after_credentials_hidden_at_level4(self):
        e = engine("public")
        for url, want in (
            ("postgres://app:%s@db.acmecorp.io:5432/app" % PW, "postgres://<URL_CRED>@<DOMAIN>:<PORT>/app"),
            ("https://u:%s@api.acmecorp.io/v1" % PW, "https://<URL_CRED>@<DOMAIN>/v1"),
            ("mysql://root:%s@mydb.acmecorp.io" % PW, "mysql://<URL_CRED>@<DOMAIN>"),
            ('DATABASE_URL="postgres://a:%s@db.acmecorp.io:5432/a?sslmode=require"' % PW,
             'DATABASE_URL="postgres://<URL_CRED>@<DOMAIN>:<PORT>/a?sslmode=require"'),
        ):
            self.assertEqual(red(e, url), want)

    def test_numbered_stand_ins_follow(self):
        e = engine("public", aliases=True)
        out = red(e, "postgres://a:%s@db.acmecorp.io/x and postgres://b:%s@db.acmecorp.io/y" % (PW, PW + "2"))
        self.assertEqual(out, "postgres://<URL_CRED-1>@<DOMAIN-1>/x and postgres://<URL_CRED-2>@<DOMAIN-1>/y")

    def test_levels_below_4_leave_the_domain_alone(self):
        for lvl in ("secrets", "standard", "private"):
            self.assertEqual(red(engine(lvl), "postgres://a:%s@db.acmecorp.io:5432/x" % PW),
                             "postgres://<URL_CRED>@db.acmecorp.io:5432/x", lvl)

    def test_emails_and_safe_hosts_unchanged(self):
        e = engine("public")
        self.assertEqual(red(e, "mail bob@acmecorp.io"), "mail <EMAIL>")
        self.assertEqual(red(e, "ssh deploy@git.acmecorp.io"), "ssh <EMAIL>")
        self.assertEqual(red(e, "postgres://a:%s@localhost:5432/x" % PW), "postgres://<URL_CRED>@localhost:5432/x")
        self.assertEqual(red(e, "postgres://a:%s@db.example.com/x" % PW), "postgres://<URL_CRED>@db.example.com/x")
        e2 = engine("public", show_domains=[b"acmecorp.io"])
        self.assertEqual(red(e2, "postgres://a:%s@db.acmecorp.io/x" % PW), "postgres://<URL_CRED>@db.acmecorp.io/x")

    def test_show_domain_list_from_files_works(self):
        """--show-domain stores bytes; at 8.1.1 any domain at level 4 then ended as 'line withheld'."""
        e = engine("public", show_domains=(b"acmecorp.io",))
        self.assertEqual(red(e, "curl https://api.acmecorp.io/v1 https://other.net/x"),
                         "curl https://api.acmecorp.io/v1 https://<DOMAIN>/x")


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------------------------
# End to end, in a real protected shell inside a pseudo-terminal (bash only; the engine tests above
# cover the rest). These prove the terminal layer, not just the engine, behaves the same way.
import test_terminal  # noqa: E402


class InsideARealShell(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not test_terminal.have("/bin/bash"):
            raise unittest.SkipTest("bash not installed")

    def start(self, level="1", aliases=False):
        s = test_terminal.Session("/bin/bash", level=level)
        self.addCleanup(s.close)
        if aliases:
            s.run_cli("--aliases", "on")
            import time
            time.sleep(1.6)
            s.send("\n", 0.5)
        return s

    def test_level1_hides_secret_and_hash_but_shows_names_and_addresses(self):
        s = self.start("1")
        self.assertEqual(s.output_of("echo password=Zq7mXr2vLk9 and 203.0.114.5"), "password=<REDACTED> and 203.0.114.5")
        # a hash you typed is remembered as a secret, so in a live shell it shows as <REDACTED>
        self.assertRegex(s.output_of("echo 'root:$6$saltsalt$%s:1'" % ("A1b2C3d4" * 10)), r"^root:<REDACTED>:1$")

    def test_a_cut_short_key_does_not_hide_the_next_command(self):
        s = self.start("1")
        out = s.output_of("printf '%s\\n' '-----BEGIN PRIVATE KEY-----' 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'")
        self.assertEqual(out, "<SSH_KEY>\n<SSH_KEY>")
        self.assertEqual(s.output_of("echo this is an ordinary line"), "this is an ordinary line")

    def test_numbering_covers_every_kind_and_leaves_the_host_alone(self):
        s = self.start("2", aliases=True)
        self.assertEqual(s.output_of("echo pw=Zq7mXr2vLk9 ip 203.0.114.5"), "pw=<REDACTED-1> ip <IP-1>")
        self.assertEqual(s.output_of("echo pw=Other77Secret ip 203.0.114.6 mail bob@corp.test"), "pw=<REDACTED-2> ip <IP-2> mail <EMAIL-1>")
        self.assertEqual(s.output_of("echo again pw=Zq7mXr2vLk9 ip 203.0.114.5"), "again pw=<REDACTED-1> ip <IP-1>")
        s.send("\n", 0.5)
        screen = s.text()
        import socket
        # the prompt shows a stand-in for the host at the real host's width (<HOST>, <HO>, ** or <HOST>...), never numbered
        self.assertNotIn(socket.gethostname(), screen)
        self.assertRegex(screen, r"\[ss:2\] \S+@(<HOST>\.*|<[A-Z]+>|\*+)")
        self.assertNotIn("<HOST-", screen)
