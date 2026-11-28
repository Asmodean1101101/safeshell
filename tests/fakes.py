"""Shared helpers for the tests. Nothing here is a real secret.

Fake keys are assembled from pieces at run time, so secret scanners (GitHub push
protection, gitleaks...) never see a complete key-shaped string in this repo.
"""
import importlib.machinery
import importlib.util
import os
import random
import string

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROGRAM = os.path.join(ROOT, "bin", "safeshell")
ALNUM = string.ascii_letters + string.digits
_R = random.Random(20261128)


def load_safeshell(name="safeshell_under_test"):
    loader = importlib.machinery.SourceFileLoader(name, PROGRAM)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def rnd(n, alphabet=ALNUM):
    return "".join(_R.choice(alphabet) for _ in range(n))


PASSWORD = "Zq7!mXr2#vLk9"
TOKEN32 = rnd(32)
TOKEN40 = rnd(40)
GITHUB = "gh" + "p_" + rnd(36)
AWS_KEY = "AK" + "IA" + rnd(16, string.ascii_uppercase + "234567")
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcDEF123_-xyz"
