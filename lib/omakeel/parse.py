"""Parsers for the text OmaKeel reads from the system and from feeds.

Every function takes raw text and returns plain values, or raises ParseError.
Nothing here touches the filesystem or runs a command, so the rules for each
input format can be tested with fixtures.
"""

from __future__ import annotations

import datetime
import json
import re

MAX_TEXT = 16 * 1024 * 1024
MAX_PORT_SPAN = 256
SEVERITIES = ("Unknown", "Low", "Medium", "High", "Critical")
PACKAGE_NAME = re.compile(r"^[A-Za-z0-9@._+][A-Za-z0-9@._+-]{0,127}$")
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
SS_USERS = re.compile(r'\("([^"]*)",pid=(\d+)')
# Docker's own shapes. Anything else from the docker CLI never reaches a
# finding: a name or id raises ParseError, and an image reference or Compose
# project in another shape is dropped. None of them can hold a space, a quote
# or a shell character.
DOCKER_ID = re.compile(r"(?:sha256:)?[0-9a-f]{64}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
CONTAINER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
IMAGE_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:-]{0,254}(?:@sha256:[0-9a-f]{64})?")
COMPOSE_PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
# A Compose folder is shown, copied, and opened in a terminal, so it may hold
# only letters, digits, spaces and . / _ + @ % , : = ~ -, never a character a
# shell acts on ($ ` ; | & < > ( ) { } * ? ! # quotes or a backslash).
COMPOSE_FOLDER = re.compile(r"/[\w ./+@%,:=~-]{0,4095}")
DOCKER_TIME = re.compile(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d{1,9})?(Z|[+-]\d\d:\d\d)")


class ParseError(ValueError):
    """Input does not have the shape OmaKeel expects."""


def load_json(text):
    """json.loads, with input nested too deeply to read raised as ParseError like any other bad shape.

    A few hundred KB of nested brackets makes json.loads raise RecursionError,
    which no caller catches. Every reader of outside JSON goes through here.
    """
    try:
        return json.loads(text)
    except RecursionError:
        raise ParseError("JSON is nested too deeply") from None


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
    for line in lines(text):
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


def parse_docker_ids(text):
    """Container or image ids from a `--quiet --no-trunc` listing, in order, each once.

    A line that is not a full id (64 hex digits, with or without "sha256:")
    raises ParseError: Docker never prints one, so the output is not Docker's.
    """
    ids = []
    for line in lines(text):
        line = line.strip()
        if not line:
            continue
        if not DOCKER_ID.fullmatch(line):
            raise ParseError("not a Docker id")
        if line not in ids:
            ids.append(line)
    return ids


def lines(text):
    """The records of a command's output. Only "\n" ends one, with a trailing "\r" dropped.

    str.splitlines() also breaks on U+2028, U+0085, \x0b, \x0c, \x1c and
    others, which Docker's json and a version string can hold, so it could
    split one record into two. Every new reader of command output uses this.
    """
    return [line.removesuffix("\r") for line in _text(text).split("\n")]


def _each_line(text, read):
    """read(line) for every non-empty line, skipping a line it cannot read.

    One odd line (one container or image) must never hide the rest. Only
    output with no readable line at all raises ParseError.
    """
    records = [line for line in lines(text) if line.strip()]
    out = []
    for line in records:
        try:
            out.append(read(line))
        except ValueError:
            continue
    if records and not out:
        raise ParseError("no readable line")
    return out


def _container(line):
    fields = load_json(line)
    if not isinstance(fields, list) or len(fields) != 7:
        raise ParseError("unexpected container line")
    cid, name, image_id, reference, running, project, folder = fields
    project, folder = project or "", folder or ""
    if not all(isinstance(value, str) for value in (cid, name, image_id, reference, project, folder)):
        raise ParseError("unexpected container field")
    name = name[1:] if name.startswith("/") else name
    if (not DOCKER_ID.fullmatch(cid) or not CONTAINER_NAME.fullmatch(name)
            or not IMAGE_ID.fullmatch(image_id) or not isinstance(running, bool)):
        raise ParseError("unexpected container field")
    return {
        "id": cid, "name": name, "imageId": image_id,
        "reference": reference if IMAGE_REFERENCE.fullmatch(reference) else None,
        "running": running,
        "project": project if COMPOSE_PROJECT.fullmatch(project) else None,
        "folder": folder if COMPOSE_FOLDER.fullmatch(folder) else None,
    }


def parse_docker_containers(text):
    """Containers from `docker container inspect` with docker.CONTAINER_FORMAT.

    One JSON array per line: id, /name, image id, the image reference it was
    started from, running (true or false), and the Docker Compose project and
    folder labels (null when not set). Docker writes each value as JSON, so a
    tab or newline inside a label can never split a line or add one. A line
    with an id, name or running flag in another shape is skipped, and only
    that container is left out. A reference, project or folder in another
    shape becomes None, so nothing unexpected ever reaches a finding.
    """
    return _each_line(text, _container)


def docker_time(value):
    """Seconds since the epoch for a Docker timestamp such as 2024-01-03T04:05:06.123456789Z, or None."""
    match = DOCKER_TIME.fullmatch(value)
    if not match:
        return None
    year, month, day, hour, minute, second, zone = match.groups()
    try:
        moment = datetime.datetime(int(year), int(month), int(day), int(hour), int(minute), int(second),
                                   tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    if zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        moment -= sign * datetime.timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
    return int(moment.timestamp())


def parse_docker_images(text):
    """{image id: {created, size, tags, digests}} from `docker image inspect` with docker.IMAGE_FORMAT.

    created is seconds since the epoch, or None when Docker gives no usable
    date. tags and digests keep only entries in the shape of an image
    reference; "<none>:<none>" and anything else are dropped. A line that
    cannot be read is skipped, and only that image is left out.
    """
    return dict(_each_line(text, _image))


def _image(line):
    fields = line.split("\t")
    if len(fields) != 5:
        raise ParseError("unexpected image line")
    image_id, created, size, tags, digests = fields
    if not IMAGE_ID.fullmatch(image_id) or not size.isdigit():
        raise ParseError("unexpected image field")
    try:
        tags, digests = load_json(tags), load_json(digests)
    except json.JSONDecodeError:
        raise ParseError("unexpected image tags") from None
    return image_id, {
        "created": docker_time(created),
        "size": int(size),
        "tags": _references(tags),
        "digests": _references(digests),
    }


def _references(value):
    if value is None:
        return []
    if not isinstance(value, list):
        raise ParseError("unexpected image tags")
    return [item for item in value if isinstance(item, str) and IMAGE_REFERENCE.fullmatch(item)]


def parse_arch_audit(text):
    """Advisories from `arch-audit --json`.

    arch-audit prints a list of {name, packages, status, type, severity, fixed,
    issues}. It already drops advisories that do not touch this system. Entries
    with no usable package names are skipped. A missing type is 'unknown'.
    """
    data = load_json(_text(text))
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
    for line in lines(text):
        name, _, version = line.strip().partition(" ")
        if PACKAGE_NAME.match(name) and version:
            installed[name] = version.strip()
    return installed


def parse_checkupdates(text):
    """Pending updates from `checkupdates --nocolor` ('name old -> new' per line), as {name: new}."""
    updates = {}
    for line in _text(text).splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] == "->" and PACKAGE_NAME.match(parts[0]):
            updates[parts[0]] = parts[3]
    return updates


def parse_names(text):
    """Package names, one per line, as from `pacman -Qmq`. Invalid names are dropped."""
    return {line.strip() for line in _text(text).splitlines() if PACKAGE_NAME.match(line.strip())}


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


def _rpmvercmp(left, right):
    """pacman's rpmvercmp on one part (epoch, version or release): -1, 0 or 1."""
    if left == right:
        return 0
    one = two = 0
    while one < len(left) and two < len(right):
        start_one, start_two = one, two
        while one < len(left) and not left[one].isalnum():
            one += 1
        while two < len(right) and not right[two].isalnum():
            two += 1
        if one == len(left) or two == len(right):
            break
        if one - start_one != two - start_two:
            return -1 if one - start_one < two - start_two else 1
        numeric = left[one].isdigit()
        same_kind = str.isdigit if numeric else str.isalpha
        end_one, end_two = one, two
        while end_one < len(left) and same_kind(left[end_one]):
            end_one += 1
        while end_two < len(right) and same_kind(right[end_two]):
            end_two += 1
        if end_two == two:
            return 1 if numeric else -1
        seg_one, seg_two = left[one:end_one], right[two:end_two]
        if numeric:
            seg_one, seg_two = seg_one.lstrip("0"), seg_two.lstrip("0")
            if len(seg_one) != len(seg_two):
                return 1 if len(seg_one) > len(seg_two) else -1
        if seg_one != seg_two:
            return 1 if seg_one > seg_two else -1
        one, two = end_one, end_two
    if one == len(left) and two == len(right):
        return 0
    if (one == len(left) and not right[two:two + 1].isalpha()) or left[one:one + 1].isalpha():
        return -1
    return 1


def _evr(version):
    epoch, sep, rest = version.partition(":")
    if not sep or not (epoch == "" or epoch.isdigit()):
        epoch, rest = "0", version
    ver, sep, rel = rest.rpartition("-")
    return (epoch or "0", ver, rel) if sep else (epoch or "0", rest, None)


def vercmp(left, right):
    """Compare two package versions exactly as pacman's `vercmp` does: -1, 0 or 1.

    Epoch first, then version, then release, each with rpmvercmp. A release
    is compared only when both sides have one. tests/test_parse.py checks
    this against the stock `vercmp` binary when it is installed.
    """
    if left == right:
        return 0
    (e1, v1, r1), (e2, v2, r2) = _evr(left), _evr(right)
    result = _rpmvercmp(e1, e2) or _rpmvercmp(v1, v2)
    if result == 0 and r1 is not None and r2 is not None:
        result = _rpmvercmp(r1, r2)
    return result


def parse_kev(text):
    """The CVE IDs in CISA's Known Exploited Vulnerabilities feed, as a frozenset."""
    data = load_json(_text(text))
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

