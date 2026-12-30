"""Version comparison for the three package ecosystems.

Read VERSION-RULES.md before you change anything here.

Every compare function returns -1 if a < b, 0 if a == b and 1 if a > b.
"""
from __future__ import annotations

import re


# --------------------------------------------------------------------------- jsreg
def _semver_parts(v: str):
    v = v.strip()
    if v.startswith("v"):
        v = v[1:]
    v = v.split("+", 1)[0]              # build metadata is ignored
    core, sep, pre = v.partition("-")
    numbers = tuple(int(x) for x in core.split("."))
    return numbers, (pre.split(".") if sep else [])


def semver_compare(a: str, b: str) -> int:
    na, pa = _semver_parts(a)
    nb, pb = _semver_parts(b)
    if na != nb:
        return -1 if na < nb else 1
    if not pa and not pb:
        return 0
    if not pa:                          # a is a release, b is a pre-release
        return 1
    if not pb:
        return -1
    for x, y in zip(pa, pb):
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            if int(x) != int(y):
                return -1 if int(x) < int(y) else 1
            continue
        if x.isdigit() and not y.isdigit():
            return -1
        if y.isdigit() and not x.isdigit():
            return 1
        return -1 if x < y else 1
    if len(pa) == len(pb):
        return 0
    return -1 if len(pa) < len(pb) else 1


# --------------------------------------------------------------------------- pyreg (PEP 440 subset)
_PEP440_RE = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?:[-_.]?(?P<pre_l>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n>[0-9]+)?|-(?P<post_n_implicit>[0-9]+))?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+[a-z0-9]+(?:[._-][a-z0-9]+)*)?
    \s*$""",
    re.VERBOSE | re.IGNORECASE,
)


def _pep440_key(v: str):
    m = _PEP440_RE.match(v)
    if not m:
        raise ValueError(f"Invalid PEP 440 version: {v!r}")
    epoch = int(m.group("epoch") or 0)
    release = [int(x) for x in m.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()

    pre_l = m.group("pre_l")
    pre_n = int(m.group("pre_n") or 0)
    if pre_l:
        pl = pre_l.lower()
        if pl in ("a", "alpha"):
            pre = (0, pre_n)
        elif pl in ("b", "beta"):
            pre = (1, pre_n)
        else:  # c, rc, pre, preview
            pre = (2, pre_n)
    else:
        pre = (3, 0)  # no pre-release

    post_l = m.group("post_l")
    post_n_imp = m.group("post_n_implicit")
    if post_l or post_n_imp is not None:
        post = (1, int(m.group("post_n") or post_n_imp or 0))
    else:
        post = (0, 0)

    dev_l = m.group("dev_l")
    if dev_l:
        dev = (0, int(m.group("dev_n") or 0))
    else:
        dev = (1, 0)

    # Order: dev-only < pre+dev < pre < final < post+dev < post
    if not pre_l and not post_l and post_n_imp is None and dev_l:
        pre = (-1, 0)

    return (epoch, tuple(release), pre, post, dev)


def pep440_compare(a: str, b: str) -> int:
    ka, kb = _pep440_key(a), _pep440_key(b)
    if ka < kb:
        return -1
    if ka > kb:
        return 1
    return 0


# --------------------------------------------------------------------------- osdeb (Debian versions)
def _deb_split(v: str):
    v = v.strip()
    if ":" in v:
        epoch_s, rest = v.split(":", 1)
        epoch = int(epoch_s)
    else:
        epoch, rest = 0, v
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, "0"
    return epoch, upstream, revision


def _deb_char_order(c: str) -> int:
    if c == "~":
        return -1
    if c == "":
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _deb_cmp_part(a: str, b: str) -> int:
    i = j = 0
    na, nb = len(a), len(b)
    while i < na or j < nb:
        first_diff = 0
        while (i < na and not a[i].isdigit()) or (j < nb and not b[j].isdigit()):
            ca = _deb_char_order(a[i]) if (i < na and not a[i].isdigit()) else 0
            cb = _deb_char_order(b[j]) if (j < nb and not b[j].isdigit()) else 0
            if ca != cb:
                return -1 if ca < cb else 1
            if i < na and not a[i].isdigit():
                i += 1
            if j < nb and not b[j].isdigit():
                j += 1
        while i < na and a[i] == "0":
            i += 1
        while j < nb and b[j] == "0":
            j += 1
        while i < na and j < nb and a[i].isdigit() and b[j].isdigit():
            if first_diff == 0 and a[i] != b[j]:
                first_diff = -1 if a[i] < b[j] else 1
            i += 1
            j += 1
        if i < na and a[i].isdigit():
            return 1
        if j < nb and b[j].isdigit():
            return -1
        if first_diff != 0:
            return first_diff
    return 0


def deb_compare(a: str, b: str) -> int:
    ea, ua, ra = _deb_split(a)
    eb, ub, rb = _deb_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    cu = _deb_cmp_part(ua, ub)
    if cu != 0:
        return cu
    return _deb_cmp_part(ra, rb)


COMPARATORS = {"jsreg": semver_compare, "pyreg": pep440_compare, "osdeb": deb_compare}


def compare(ecosystem: str, a: str, b: str) -> int:
    try:
        return COMPARATORS[ecosystem](a, b)
    except KeyError:
        raise ValueError(f"unknown ecosystem {ecosystem!r}") from None


def is_prerelease(ecosystem: str, v: str) -> bool:
    if ecosystem == "jsreg":
        return bool(_semver_parts(v)[1])
    if ecosystem == "pyreg":
        m = _PEP440_RE.match(v)
        if not m:
            return False
        return bool(m.group("pre_l") or m.group("dev_l"))
    if ecosystem == "osdeb":
        _, upstream, _ = _deb_split(v)
        return "~" in upstream
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


def normalise_name(ecosystem: str, name: str) -> str:
    n = name.strip().lower()
    if ecosystem == "pyreg":
        n = re.sub(r"[-_.]+", "-", n)
    return n