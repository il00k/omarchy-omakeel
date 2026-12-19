"""Parsers for the text OmaKeel reads from the system and from feeds.

Every function takes raw text and returns plain values, or raises ParseError.
Nothing here touches the filesystem or runs a command, so the rules for each
input format can be tested with fixtures.
"""

from __future__ import annotations

import json
import re

MAX_TEXT = 16 * 1024 * 1024
MAX_PORT_SPAN = 256
SEVERITIES = ("Unknown", "Low", "Medium", "High", "Critical")
PACKAGE_NAME = re.compile(r"^[A-Za-z0-9@._+][A-Za-z0-9@._+-]{0,127}$")
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
SS_USERS = re.compile(r'\("([^"]*)",pid=(\d+)')


class ParseError(ValueError):
    """Input does not have the shape OmaKeel expects."""


def _text(value):
    if not isinstance(value, str):
        raise ParseError("expected text")
    if len(value) > MAX_TEXT:
        raise ParseError("input too large")
    return value


def _ip_text(value):
    """Strip brackets and an interface suffix: '[fe80::1]%eth0' -> 'fe80::1'."""
    value = value.split("%", 1)[0].strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    return value


def split_host_port(value):
    """'0.0.0.0:22' -> ('0.0.0.0', 22); '[::]:22' -> ('::', 22); '*:5353' -> ('*', 5353).

    Returns None when there is no numeric port.
    """
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit():
        return None
    return _ip_text(host), int(port)


def _port_spans(spec):
    """'8080' -> [(8080, 8080)]; '8000-8002' -> one span per port.

    A range wider than MAX_PORT_SPAN stays one (first, last) span, so a huge
    publication is one finding instead of thousands. Anything else -> [].
    """
    start, _, end = spec.partition("-")
    if not start.isdigit() or (end and not end.isdigit()):
        return []
    first = int(start)
    last = int(end) if end else first
    if last < first:
        return []
    if last - first + 1 > MAX_PORT_SPAN:
        return [(first, last)]
    return [(port, port) for port in range(first, last + 1)]


def parse_ss(text):
    """Listening sockets from `ss -H -t -u -l -n -p`.

    Returns dicts: proto, address, port, process, pid. The process is the
    first owner ss names, or '' when ss cannot show it.
    """
    listeners = []
    for line in _text(text).splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0].lower() not in ("tcp", "udp"):
            continue
        parsed = split_host_port(fields[4])
        if parsed is None:
            continue
        address, port = parsed
        owner = SS_USERS.search(line)
        listeners.append({
            "proto": fields[0].lower(),
            "address": address,
            "port": port,
            "process": owner.group(1) if owner else "",
            "pid": int(owner.group(2)) if owner else None,
            "line": line.strip()[:240],
        })
    return listeners


def parse_docker_ps(text):
    """Published ports from `docker ps --format`, as name, a tab, then ports.

    Only mappings with a host side count ('0.0.0.0:8080->80/tcp'). Unpublished
    ports ('5432/tcp') are skipped. Returns dicts: container, proto, address,
    port, and last (equal to port unless this is a wide range).
    """
    published = []
    for line in _text(text).splitlines():
        if not line.strip():
            continue
        name, _, ports = line.partition("\t")
        for mapping in ports.split(","):
            host_side, arrow, container_side = mapping.strip().partition("->")
            if not arrow:
                continue
            proto = container_side.rpartition("/")[2].lower()
            if proto not in ("tcp", "udp"):
                continue
            host, sep, spec = host_side.rpartition(":")
            if not sep:
                continue
            address = _ip_text(host)
            for port, last in _port_spans(spec):
                published.append({
                    "container": name.strip(), "proto": proto, "address": address, "port": port, "last": last,
                    "mapping": mapping.strip()[:120],
                })
    return published


def parse_arch_audit(text):
    """Advisories from `arch-audit --json`.

    arch-audit prints a list of {name, packages, status, type, severity, fixed,
    issues}. It already drops advisories that do not touch this system. Entries
    with no usable package names are skipped. A missing type is 'unknown'.
    """
    data = json.loads(_text(text))
    if not isinstance(data, list):
        raise ParseError("expected a JSON list")
    advisories = []
    for item in data:
        if not isinstance(item, dict):
            continue
        packages = [p for p in item.get("packages") or [] if isinstance(p, str) and PACKAGE_NAME.match(p)]
        if not packages:
            continue
        severity = item.get("severity")
        fixed = item.get("fixed")
        advisory_type = item.get("type")
        advisories.append({
            "name": item.get("name") if isinstance(item.get("name"), str) else "",
            "packages": sorted(set(packages)),
            "type": advisory_type.strip()[:80] if isinstance(advisory_type, str) and advisory_type.strip() else "unknown",
            "status": item.get("status") if isinstance(item.get("status"), str) else "Unknown",
            "severity": severity if severity in SEVERITIES else "Unknown",
            "fixed": fixed if isinstance(fixed, str) and fixed else None,
            "issues": sorted({c for c in item.get("issues") or [] if isinstance(c, str) and CVE_ID.match(c)}),
        })
    return advisories


def parse_pacman_q(text):
    """`pacman -Q` output ('name version' per line) as {name: version}."""
    installed = {}
    for line in _text(text).splitlines():
        name, _, version = line.strip().partition(" ")
        if PACKAGE_NAME.match(name) and version:
            installed[name] = version.strip()
    return installed


def parse_pacman_si(text):
    """Versions in the sync database from `pacman -Si`, as {name: version}.

    Each package is a block that starts with a Name line and has a Version line.
    Continuation lines of wrapped fields never start with those keys.
    """
    versions = {}
    name = None
    for line in _text(text).splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key == "Name":
            name = value if PACKAGE_NAME.match(value) else None
        elif key == "Version" and name and value:
            versions[name] = value
    return versions


def parse_pacman_ql(text):
    """`pacman -Ql` output ('name path' per line) as {name: [paths]}. Directories are dropped."""
    files = {}
    for line in _text(text).splitlines():
        name, _, path = line.partition(" ")
        if not PACKAGE_NAME.match(name) or not path or path.endswith("/"):
            continue
        files.setdefault(name, []).append(path)
    return files


def config_line(text, key):
    """The first KEY=value line of a config file, exactly as written, or None.

    Comments and blank lines are skipped. The line is returned trimmed, so a
    proof snippet can quote what the file says.
    """
    for line in _text(text).splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or "=" not in stripped:
            continue
        if stripped.partition("=")[0].strip() == key:
            return stripped[:200]
    return None


def strip_deleted(path):
    """A path the kernel marks as replaced: '/usr/lib/x.so (deleted)' -> '/usr/lib/x.so'."""
    return path[:-10] if path.endswith(" (deleted)") else path


def parse_maps_path(line):
    """The file path on a /proc/<pid>/maps line, or None for anonymous memory."""
    parts = line.split(None, 5)
    if len(parts) != 6 or not parts[5].startswith("/"):
        return None
    return strip_deleted(parts[5].strip())


def parse_ufw_value(text, key):
    """A KEY=value line from ufw's config files, with quotes removed."""
    for line in _text(text).splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or "=" not in stripped:
            continue
        name, _, value = stripped.partition("=")
        if name.strip() == key:
            return value.strip().strip('"').strip("'")
    return None


def vercmp(left, right):
    """Compare two version strings the way pacman and rpm do: -1, 0 or 1.

    Tokens are digit runs and letter runs. Digit runs compare by value, a
    digit run beats a letter run, and a longer version beats its prefix.
    """
    left_tokens = [(t.isdigit(), t) for t in re.findall(r"\d+|[A-Za-z]+", left)]
    right_tokens = [(t.isdigit(), t) for t in re.findall(r"\d+|[A-Za-z]+", right)]
    for (l_digit, l_text), (r_digit, r_text) in zip(left_tokens, right_tokens):
        if l_digit != r_digit:
            return 1 if l_digit else -1
        if l_digit:
            l_text, r_text = l_text.lstrip("0"), r_text.lstrip("0")
            if len(l_text) != len(r_text):
                return 1 if len(l_text) > len(r_text) else -1
        if l_text != r_text:
            return 1 if l_text > r_text else -1
    if len(left_tokens) != len(right_tokens):
        return 1 if len(left_tokens) > len(right_tokens) else -1
    return 0


def parse_kev(text):
    """The CVE IDs in CISA's Known Exploited Vulnerabilities feed, as a frozenset."""
    data = json.loads(_text(text))
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ParseError("not a KEV catalog")
    cves = set()
    for item in data["vulnerabilities"]:
        cve = item.get("cveID") if isinstance(item, dict) else None
        if isinstance(cve, str) and CVE_ID.match(cve):
            cves.add(cve)
    if not cves:
        raise ParseError("KEV catalog has no CVE IDs")
    return frozenset(cves)

