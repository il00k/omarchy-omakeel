"""Version numbers for the machine scan: strict parsing, comparison, ranges and CVSS scores.

Pure functions, no I/O. A version OmaKeel cannot read exactly is never
guessed at: parse() returns None, and a range it cannot read raises
RangeError, so the caller says "could not tell" instead of raising an alarm.

Versions are semver-like: two or three dot-separated numbers, an optional
leading "v", an optional prerelease after "-", and optional build data after
"+", which never counts. Each number has at most 9 digits, so a hostile
"99999999999999999999" is refused rather than compared.
"""

from __future__ import annotations

import math
import re

MAX_TEXT = 64
MAX_RANGE = 512
MAX_EVENTS = 200
MAX_RANGES = 100
_NUMBER = r"(?:0|[1-9]\d{0,8})"
_IDENT = r"[0-9A-Za-z]{1,32}"
VERSION = re.compile(
    rf"v?({_NUMBER})\.({_NUMBER})(?:\.({_NUMBER}))?"
    rf"(?:-({_IDENT}(?:\.{_IDENT}){{0,7}}))?(?:\+[0-9A-Za-z.-]{{1,32}})?", re.ASCII)
# Kernel release names: "7.3.10-4-omarchy", "6.12.5-arch1-1", "6.13.0-rc1-1-mainline".
KERNEL_RELEASE = re.compile(
    r"(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?(-rc\d{1,3})?(?:[-+_.][A-Za-z0-9._+-]{1,64})?", re.ASCII)
# pacman versions of a kernel package: "1:7.3.10-4", "6.12.5.arch1-1", "6.13rc1-1".
KERNEL_PKGVER = re.compile(r"(?:\d{1,4}:)?(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?(?:[.-]?(rc\d{1,3}))?(?:[.+_-][A-Za-z0-9.+_-]{0,64})?", re.ASCII)


class RangeError(ValueError):
    """A version range OmaKeel cannot read exactly."""


def parse(text):
    """(major, minor, patch, prerelease) for a version, or None when it is not one OmaKeel reads.

    "26.x", "latest", "", a number over 9 digits and anything with a space or a
    control character are all None.
    """
    if not isinstance(text, str) or not 0 < len(text) <= MAX_TEXT:
        return None
    match = VERSION.fullmatch(text)
    if match is None:
        return None
    major, minor, patch, pre = match.groups()
    return int(major), int(minor), int(patch or 0), tuple(pre.split(".")) if pre else ()


def key(parsed):
    """A sort key for a parsed version: a prerelease sorts before its release, as in semver."""
    major, minor, patch, pre = parsed
    if not pre:
        return major, minor, patch, (1,)
    idents = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre)
    return major, minor, patch, (0,) + idents


def compare(left, right):
    """-1, 0 or 1 for two version strings. Raises ValueError when either cannot be read."""
    a, b = parse(left), parse(right)
    if a is None or b is None:
        raise ValueError("not a version OmaKeel reads")
    ka, kb = key(a), key(b)
    return (ka > kb) - (ka < kb)


def text(parsed):
    """The canonical text of a parsed version: three numbers, then the prerelease."""
    major, minor, patch, pre = parsed
    return f"{major}.{minor}.{patch}" + (f"-{'.'.join(pre)}" if pre else "")


def is_prerelease(version):
    parsed = parse(version)
    return parsed is not None and bool(parsed[3])


# ---- Linux kernel release names


def kernel_upstream(release):
    """The upstream version of a kernel release name, or None.

    "7.3.10-4-omarchy" is "7.3.10", "6.12.5-arch1-1" is "6.12.5", and
    "6.13.0-rc1-1-mainline" is "6.13.0-rc1". Anything else is None.
    """
    if not isinstance(release, str) or not 0 < len(release) <= 100:
        return None
    match = KERNEL_RELEASE.fullmatch(release)
    if match is None:
        return None
    major, minor, patch, rc = match.groups()
    return f"{int(major)}.{int(minor)}.{int(patch or 0)}" + (rc or "")


def kernel_package_upstream(version):
    """The upstream version in a kernel package's pacman version, or None.

    The epoch ("1:") and the package release ("-4") are dropped, so
    "1:7.3.10-4" is "7.3.10" and "6.12.5.arch1-1" is "6.12.5".
    """
    if not isinstance(version, str) or not 0 < len(version) <= 100:
        return None
    match = KERNEL_PKGVER.fullmatch(version)
    if match is None:
        return None
    major, minor, patch, rc = match.groups()
    return f"{int(major)}.{int(minor)}.{int(patch or 0)}" + (f"-{rc}" if rc else "")


# ---- npm-style ranges, as the Node.js security list writes them

_PART = r"(0|[1-9]\d{0,8}|[xX*])"
COMPARATOR = re.compile(
    rf"(<=|>=|<|>|=|\^|~)?v?{_PART}(?:\.{_PART})?(?:\.{_PART})?(?:-({_IDENT}(?:\.{_IDENT}){{0,7}}))?", re.ASCII)
HYPHEN = re.compile(r"(\S+)\s+-\s+(\S+)", re.ASCII)
LOWEST = (0, 0, 0, (0,))


def _bump(numbers, index):
    """The lowest version above every version that starts with numbers[:index + 1]."""
    out = list(numbers[:index + 1]) + [0] * (2 - index)
    out[index] += 1
    return tuple(out) + ((0,),)


def _bounds(op, parts, pre):
    """[(lower key or None, lower inclusive), (upper key or None)] for one comparator."""
    given = []
    for part in parts:
        if part is None or part in ("x", "X", "*"):
            break
        given.append(int(part))
    if any(part not in (None, "x", "X", "*") for part in parts[len(given):]):
        raise RangeError("a number after a wildcard")
    count = len(given)
    if pre and count < 3:
        raise RangeError("a prerelease on a partial version")
    full = tuple(given + [0] * (3 - count))
    exact = key(full + (tuple(pre.split(".")) if pre else (),))
    if count == 0:
        if op in ("<", ">"):
            return (LOWEST, False), (LOWEST, )  # matches nothing
        return (None, True), (None,)
    if op in (None, "="):
        if count == 3:
            return (exact, True), (exact, "eq")
        return (exact, True), (_bump(full, count - 1),)
    if op == ">=":
        return (exact, True), (None,)
    if op == ">":
        if count == 3:
            return (exact, False), (None,)
        return (_bump(full, count - 1), True), (None,)
    if op == "<":
        return (None, True), (exact if count == 3 else full + ((0,),),)
    if op == "<=":
        if count == 3:
            return (None, True), (exact, "le")
        return (None, True), (_bump(full, count - 1),)
    if op == "~":
        index = 1 if count >= 2 else 0
        return (exact, True), (_bump(full, index),)
    # "^": the left-most non-zero number may not change.
    index = next((i for i, number in enumerate(full[:count]) if number != 0), count - 1)
    return (exact, True), (_bump(full, index),)


def _comparator(word):
    match = COMPARATOR.fullmatch(word)
    if match is None:
        raise RangeError(f"not a comparator: {word[:40]!r}")
    op, major, minor, patch, pre = match.groups()
    return _bounds(op, (major, minor, patch), pre)


def _in(version_key, bounds):
    (lower, inclusive), upper = bounds
    if lower is not None and (version_key < lower or (version_key == lower and not inclusive)):
        return False
    if upper[0] is None:
        return True
    if len(upper) == 2:
        return version_key == upper[0] if upper[1] == "eq" else version_key <= upper[0]
    return version_key < upper[0]


def _comparator_set(text_set):
    words = [word for word in re.split(r"[ \t]+", text_set) if word]
    if not words:
        raise RangeError("an empty part of a range")
    hyphen = HYPHEN.fullmatch(text_set.strip(" \t"))
    if hyphen:
        low = _comparator(">=" + hyphen.group(1).lstrip("v"))
        high = _comparator("<=" + hyphen.group(2).lstrip("v"))
        return [low, high]
    # node-semver also accepts ">= 1.2.3" with a space after the operator.
    joined, pending = [], ""
    for word in words:
        if word in ("<", "<=", ">", ">=", "=", "^", "~"):
            pending = word
            continue
        joined.append(pending + word)
        pending = ""
    if pending:
        raise RangeError("an operator with no version")
    return [_comparator(word) for word in joined]


def parse_range(text_range):
    """A parsed range (a list of comparator sets). Raises RangeError when any part cannot be read."""
    if (not isinstance(text_range, str) or len(text_range) > MAX_RANGE or not text_range.isascii()
            or any(ord(c) < 32 and c != "\t" for c in text_range)):
        raise RangeError("not a range OmaKeel reads")
    sets = [_comparator_set(part.strip()) for part in text_range.split("||")]
    if not sets:
        raise RangeError("an empty range")
    return sets


def satisfies(version, parsed_range):
    """True when version is inside a range from parse_range. Raises ValueError for a version it cannot read."""
    parsed = parse(version)
    if parsed is None:
        raise ValueError("not a version OmaKeel reads")
    version_key = key(parsed)
    return any(all(_in(version_key, bounds) for bounds in comparators) for comparators in parsed_range)


def lowest_in(parsed_range, major):
    """The lowest version a range allows within one major line, as text, or None.

    Used for the fix a Node.js advisory lists: "^22.23.4 || ^26.12.1" gives
    "26.12.1" for major 26.
    """
    found = []
    for comparators in parsed_range:
        lowers = [bounds[0][0] for bounds in comparators if bounds[0][0] is not None]
        if not lowers:
            continue
        low = max(lowers)
        if low[0] == major and low[3] == (1,):
            found.append(low)
    if not found:
        return None
    low = min(found)
    return f"{low[0]}.{low[1]}.{low[2]}"


def lowest_above(parsed_range, major):
    """The lowest release fix a range allows on any line newer than major, as text, or None.

    For a line that gets no more fixes: "^20.18.2 || ^22.12.1" gives "20.18.2" for major 18.
    """
    found = []
    for comparators in parsed_range:
        lowers = [bounds[0][0] for bounds in comparators if bounds[0][0] is not None]
        low = max(lowers) if lowers else None
        if low is not None and low[0] > major and low[3] == (1,):
            found.append(low)
    if not found:
        return None
    low = min(found)
    return f"{low[0]}.{low[1]}.{low[2]}"


# ---- OSV affected ranges


def _event_key(value):
    if value == "0":
        return LOWEST
    parsed = parse(value) if isinstance(value, str) else None
    if parsed is None:
        raise RangeError("an event version OmaKeel cannot read")
    return key(parsed)


def _range_state(version_key, events):
    """(affected, fixed text or None) for one OSV range. Raises RangeError on an unreadable event."""
    if not isinstance(events, list) or not events or len(events) > MAX_EVENTS:
        raise RangeError("no events")
    ordered, limits = [], []
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            raise RangeError("an event OmaKeel cannot read")
        (kind, value), = event.items()
        if kind not in ("introduced", "fixed", "last_affected", "limit"):
            raise RangeError("an event OmaKeel cannot read")
        if kind == "limit":
            # The OSV schema: no version at or past a limit is affected, and "*" means no limit at all.
            if value != "*":
                limits.append(_event_key(value))
            continue
        ordered.append((_event_key(value), {"introduced": 0, "last_affected": 1, "fixed": 2}[kind], kind, value))
    ordered.sort()
    if any(limit <= version_key for limit in limits):
        return False, None
    affected = False
    for event_key, _, kind, _ in ordered:
        if kind == "introduced" and event_key <= version_key:
            affected = True
        elif kind == "fixed" and event_key <= version_key:
            affected = False
        elif kind == "last_affected" and event_key < version_key:
            affected = False
    if not affected:
        return False, None
    fixed = next((value for event_key, _, kind, value in ordered if kind == "fixed" and event_key > version_key), None)
    return True, fixed


def osv_affected(version, affected, ecosystem, name):
    """(state, fixed) for one version against an OSV record's affected list.

    state is True (the version is affected), False (it is not), or None when
    OmaKeel cannot tell: no entry for this package, or only ranges it cannot
    read (such as git commits). fixed is the first fixed version above it in
    the range that matched, or None when that range lists no fix.
    """
    parsed = parse(version)
    if parsed is None or not isinstance(affected, list):
        return None, None
    version_key = key(parsed)
    unknown = False
    found = False
    listed_hit = False
    for entry in affected[:MAX_RANGES]:
        if not isinstance(entry, dict):
            continue
        package = entry.get("package")
        if not isinstance(package, dict) or package.get("ecosystem") != ecosystem or package.get("name") != name:
            continue
        found = True
        listed = entry.get("versions")
        # A listed version is affected; its ranges are still read for the fixed version.
        if isinstance(listed, list) and version in listed[:5000]:
            listed_hit = True
        ranges = entry.get("ranges")
        readable = False
        for item in ranges[:MAX_RANGES] if isinstance(ranges, list) else []:
            if not isinstance(item, dict) or item.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            try:
                hit, fixed = _range_state(version_key, item.get("events"))
            except RangeError:
                unknown = True
                continue
            readable = True
            if hit:
                return True, fixed
        if not readable and not (isinstance(listed, list) and listed):
            unknown = True
    if listed_hit:
        return True, None
    if not found or unknown:
        return None, None
    return False, None


# ---- CVSS v3 base scores, from the vector OSV lists

_CVSS3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": "U", "C": "C"},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
CVSS3_VECTOR = re.compile(r"CVSS:3\.[01](?:/[A-Za-z]{1,3}:[A-Za-z]){8,30}", re.ASCII)


def _roundup(value):
    whole = round(value * 100000)
    if whole % 10000 == 0:
        return whole / 100000.0
    return (math.floor(whole / 10000) + 1) / 10.0


def cvss3_score(vector):
    """The CVSS 3.0 or 3.1 base score of a vector, or None when it is not one OmaKeel reads."""
    if not isinstance(vector, str) or len(vector) > 200 or CVSS3_VECTOR.fullmatch(vector) is None:
        return None
    metrics = {}
    for part in vector.split("/")[1:]:
        name, _, value = part.partition(":")
        if name in metrics:
            return None
        metrics[name] = value
    try:
        values = {name: _CVSS3[name][metrics[name]] for name in _CVSS3}
    except KeyError:
        return None
    changed = values["S"] == "C"
    privileges = {"N": 0.85, "L": 0.68, "H": 0.5}[metrics["PR"]] if changed else values["PR"]
    iss = 1 - (1 - values["C"]) * (1 - values["I"]) * (1 - values["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = 8.22 * values["AV"] * values["AC"] * privileges * values["UI"]
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return _roundup(min(total, 10))


def severity_of(score):
    """Critical, High, Medium, Low or Unknown for a 0-10 score."""
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 < score <= 10:
        return "Unknown"
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"
