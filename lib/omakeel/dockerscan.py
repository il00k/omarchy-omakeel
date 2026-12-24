"""The opt-in deep Docker security scan (switch `docker_deep`, off by default).

One pass, two halves, both read-only and without sudo:

- Risky settings on running containers, from `docker container inspect` with
  docker.HOST_FORMAT: privileged mode, host networking, and Docker's control
  socket (docker.sock) shared into a container. It needs no other tool.
- Images on this computer, read by Trivy from Docker's own copy
  (`--image-src docker`, so nothing is ever downloaded from a registry): known
  security holes (CVEs, High and Critical only), files that look like they
  hold a password or key, and risky build settings such as running as root.
  Never license scanning. Results are cached per image id for 24 hours, and
  Trivy's vulnerability data is refreshed at most once a day.

Secrets are read by allowlist: only the file path inside the image, Trivy's
rule id and category, and the severity are kept. The matched text, the code
lines around it and everything else Trivy prints are dropped as the JSON is
parsed, so they never reach the cache, the document, a log or an error.

Every Trivy argv is fixed. The only value in it is an image id that passed
parse.IMAGE_ID, given after "--". With the switch off, gather() runs nothing.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import subprocess

from . import agents, docker, kev, parse, state

CACHE_FILE = "docker-deep.json"
# 2: reports carry counts over every hole, and every CVE id. An older cache is read as empty.
CACHE_SCHEMA = 2
DAY = 86400
# How long one image's scan stays good, and how often Trivy's data is refreshed.
TTL_SECONDS = DAY
# The whole pass may take this long. An image that does not fit waits for the
# next scan, and the cache keeps what is done, so a big first scan finishes
# over a few passes instead of holding the scanner for an hour.
BUDGET_SECONDS = 6 * 60
IMAGE_TIMEOUT = 4 * 60
DB_TIMEOUT = 4 * 60
VERSION_TIMEOUT = 15
# Less than this left in the budget, and the next image waits.
MIN_IMAGE_SECONDS = 30
# Failures kept for a day like a result, so one image that always fails does not take every scan's budget.
# A busy cache is gone by the next scan, so it is never kept.
KEPT_FAILURES = ("error", "space", "unreadable", "too-much-output", "timed-out")
# The most Trivy may print for one image. A real report with only High and
# Critical, and without the full package list, is well under this.
MAX_TRIVY_OUTPUT = 16 * 1024 * 1024
MAX_IMAGES = 40
MAX_VULNS = 150
# Every CVE id of an image is kept for the KEV match and the fingerprint, with no cap: the report itself is
# capped at MAX_TRIVY_OUTPUT. A card lists at most MAX_SHOWN_CVES, KEV ones first.
MAX_SHOWN_CVES = 300
MAX_SECRETS = 30
MAX_MISCONFIGS = 30
MAX_MOUNTS = 200
MAX_PROOF = 6

VULN_PREFIX = "docker:vuln:"
SECRET_PREFIX = "docker:secret:"
ROOT_PREFIX = "docker:root:"
MISCONFIG_PREFIX = "docker:misconfig:"
PRIVILEGED_PREFIX = "docker:privileged:"
SOCKET_PREFIX = "docker:socket:"
HOSTNET_PREFIX = "docker:hostnet:"
IMAGE_PREFIXES = (VULN_PREFIX, SECRET_PREFIX, ROOT_PREFIX, MISCONFIG_PREFIX)
HOST_PREFIXES = (PRIVILEGED_PREFIX, SOCKET_PREFIX, HOSTNET_PREFIX)
TRIVY_ID = "tool:trivy-missing"
DB_ID = "tool:trivy-db"
SCAN_FAILED_PREFIX = "tool:docker-scan:"
PENDING_ID = "tool:docker-scan-pending"
HOST_FAILED_ID = "tool:docker-host-failed"
HOST_PARTIAL_ID = "tool:docker-host-partial"
OVER_ID = "tool:docker-scan-over"
KEV_ID = "tool:docker-kev"
BLOCKED_ID = "tool:docker-deep"
UNREAD_IMAGES_ID = "tool:docker-images-unread"
# Every notice id (NOTICE_IDS, below). None is a prefix of another, so a settled id never settles a different one.
# Docker answered, but refused or failed: the deep scan could not run, which is a gap, never an all clear.
# Docker not installed or not running is not: no container runs and no image can be used.
BLOCKED_STATES = ("denied", "failed")
NOTICE_IDS = (TRIVY_ID, DB_ID, PENDING_ID, HOST_FAILED_ID, HOST_PARTIAL_ID, OVER_ID, KEV_ID, BLOCKED_ID,
              UNREAD_IMAGES_ID)

# Trivy's id for "the image runs as root". Its other build checks share one card.
ROOT_CHECKS = ("DS-0002", "DS002", "AVD-DS-0002")
SEVERITIES = {"CRITICAL": "Critical", "HIGH": "High"}
SEVERITY_RANK = {"High": 1, "Critical": 2}
INSTALL_COMMAND = "sudo pacman -Syu --needed trivy"
# Java archives. Trivy needs its separate Java data, a much larger download than
# the vulnerability list, to read them, and without it the whole image fails.
# OmaKeel never downloads it: unless it is already there, these files are
# skipped and the rest of the image is still read.
JAVA_FILES = ("**/*.jar", "**/*.war", "**/*.ear", "**/*.par")
# Docker's control socket. Anything that can reach it can start a container with full access to the computer.
SOCKET_NAME = "docker.sock"
SOCKET_DIRS = ("/", "/run", "/var/run")

VULN_ID = re.compile(r"[A-Za-z][A-Za-z0-9._:-]{2,63}")
PACKAGE = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@._+/:~-]{0,199}")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:~-]{0,99}")
FIXED = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:~, -]{0,199}")
RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CATEGORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}")
CHECK_ID = re.compile(r"[A-Z]{2,8}(?:-[A-Z]{2,8})?-?[0-9]{1,5}")
CHECK_TITLE = re.compile(r"[\w][\w ',./:()-]{0,159}")
# A path that is safe to show as text. Anything else is counted, never shown.
SHOWN_PATH = re.compile(r"/?[\w ./+@%,:=~-]{1,300}")
NETWORK_MODE = re.compile(r"[\w.:/-]{0,200}")


def _reject_constant(name):
    raise ValueError(f"{name} is not JSON")


def load_strict(text):
    """json.loads that refuses NaN and Infinity, with deep nesting raised as ParseError."""
    try:
        return json.loads(text, parse_constant=_reject_constant)
    except RecursionError:
        raise parse.ParseError("JSON is nested too deeply") from None


def short(image_id):
    return image_id.split(":", 1)[-1][:12]


# ---- commands


class Refused(ValueError):
    """A Trivy target that is not a full image id."""


def _common(timeout):
    # A stray trivy.yaml in the working folder must not add scanners or a server.
    return ["--config", "/dev/null", "--no-progress", "--quiet", "--skip-version-check", "--disable-telemetry",
            "--timeout", f"{max(10, int(timeout) - 5)}s"]


def scan_command(image_id, timeout, java=False):
    """The argv that scans one local image. Raises Refused for anything but a full image id.

    Only Docker's own copy is read, nothing is fetched (no database, check
    or Java index update, no lookups), and licenses are never scanned. Without
    Trivy's Java data on disk (java false), Java archives are skipped.
    """
    if not isinstance(image_id, str) or not parse.IMAGE_ID.fullmatch(image_id):
        raise Refused("only a full image id may be scanned")
    skip = [] if java else [word for pattern in JAVA_FILES for word in ("--skip-files", pattern)]
    return ["trivy", "image", *_common(timeout), "--image-src", "docker", "--format", "json",
            "--scanners", "vuln,secret,misconfig", "--image-config-scanners", "misconfig,secret",
            "--severity", "HIGH,CRITICAL", "--list-all-pkgs=false",
            "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--offline-scan",
            # An ignore file or a secret rules file in the working folder (the home folder, for the timer) must not
            # hide a finding: an empty value turns each off.
            "--ignorefile=", "--secret-config=",
            *skip, "--", image_id]


def db_command(timeout):
    """The argv that downloads Trivy's vulnerability data, and nothing else."""
    return ["trivy", "image", *_common(timeout), "--download-db-only"]


# --config /dev/null here too: a trivy.yaml in the working folder could point at another cache, so the age of the
# data read here would not be the age of the data the scan uses.
VERSION_COMMAND = ["trivy", "version", "--config", "/dev/null", "--format", "json"]
# Every Trivy command OmaKeel runs. Each one carries --config /dev/null (tests/test_dockerscan.py checks).
TRIVY_COMMANDS = ("scan_command", "db_command", "VERSION_COMMAND")


def _run(run, argv, timeout):
    """(ok, reason, stdout) for one Trivy command. Never raises for a failed command."""
    try:
        code, out, err = run(argv, timeout)
    except FileNotFoundError:
        return False, "missing", ""
    except subprocess.TimeoutExpired:
        return False, "timed-out", ""
    except OSError:
        # collect.OutputTooLarge is an OSError too.
        return False, "error", ""
    if len(out) > MAX_TRIVY_OUTPUT:
        return False, "too-much-output", ""
    if code != 0:
        # Another Trivy run (yours, or another tool's) holds Trivy's cache. Only the reason is kept, never the text.
        if "in use by another process" in err:
            return False, "busy", ""
        # Trivy's own --timeout, set just inside OmaKeel's, ends it first with this.
        if "context deadline exceeded" in err:
            return False, "timed-out", ""
        # Trivy copies big files to its temporary folder, which on Omarchy is a small one in memory.
        if "disk quota exceeded" in err or "no space left on device" in err:
            return False, "space", ""
        return False, "error", ""
    return True, "", out


# ---- parsers


def parse_db(text):
    """{'downloadedAt', 'updatedAt', 'java'} from `trivy version --format json`.

    The times are epoch seconds or None. java is whether Trivy's separate Java data is on disk.
    """
    try:
        data = load_strict(text)
    except ValueError:
        data = None
    data = data if isinstance(data, dict) else {}

    def when(section, key):
        value = section.get(key) if isinstance(section, dict) else None
        return parse.docker_time(value) if isinstance(value, str) and len(value) <= 64 else None
    db = data.get("VulnerabilityDB")
    return {"downloadedAt": when(db, "DownloadedAt"), "updatedAt": when(db, "UpdatedAt"),
            "java": when(data.get("JavaDB"), "DownloadedAt") is not None}


def _match(pattern, value):
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _vuln(raw):
    severity = SEVERITIES.get(raw.get("Severity")) if isinstance(raw.get("Severity"), str) else None
    vuln_id = _match(VULN_ID, raw.get("VulnerabilityID"))
    if not severity or not vuln_id:
        return None
    fixed = raw.get("FixedVersion")
    return {
        "id": vuln_id,
        "pkg": _match(PACKAGE, raw.get("PkgName")) or "",
        "installed": _match(VERSION, raw.get("InstalledVersion")) or "",
        "fixed": (_match(FIXED, fixed.strip()) or "") if isinstance(fixed, str) else "",
        "severity": severity,
    }


def _shown_path(target):
    if not isinstance(target, str) or not SHOWN_PATH.fullmatch(target):
        return ""
    text = agents.redact(target)
    return text if text == target else ""


def _secret(target, raw):
    """Only the path, the rule, its category and the severity. Never Match, Code, Lines or anything else."""
    severity = SEVERITIES.get(raw.get("Severity")) if isinstance(raw.get("Severity"), str) else None
    if not severity:
        return None
    return {
        "path": _shown_path(target),
        "rule": _match(RULE, raw.get("RuleID")) or "",
        "category": _match(CATEGORY, raw.get("Category")) or "",
        "severity": severity,
    }


def _misconfig(raw):
    severity = SEVERITIES.get(raw.get("Severity")) if isinstance(raw.get("Severity"), str) else None
    check = _match(CHECK_ID, raw.get("ID"))
    if not severity or not check or raw.get("Status") not in (None, "FAIL"):
        return None
    return {"id": check, "title": _match(CHECK_TITLE, raw.get("Title")) or "", "severity": severity}


def _rank(vuln):
    return (-SEVERITY_RANK[vuln["severity"]], vuln["fixed"] == "", vuln["id"], vuln["pkg"])


# ---- the exact shape of a Trivy 0.77 report, as captured from real images (docs/intel.md)
#
# OmaKeel asks only for High and Critical, so every row's Severity is HIGH or CRITICAL, spelled so. A report is
# for one image (ArtifactType container_image), and always has exactly one image-config entry (Class config,
# Target the image id), from --image-config-scanners. Other entries are os-pkgs, lang-pkgs, an in-image file's
# config, or secret (with no Secrets key when every hit in the file was below High). An empty list is left out,
# never null. Anything else is "could not check", never clean.
REPORT_SEVERITIES = ("HIGH", "CRITICAL")
RESULT_CLASSES = ("os-pkgs", "lang-pkgs", "config", "secret")
RESULT_KEYS = frozenset(("Target", "Class", "Type", "Vulnerabilities", "Misconfigurations", "MisconfSummary",
                         "Secrets"))
# Trivy's own vulnerability statuses. A misconfiguration is listed only when it fails.
VULN_STATUSES = ("unknown", "not_affected", "affected", "fixed", "under_investigation", "will_not_fix",
                 "fix_deferred", "end_of_life")


def _refuse(why):
    raise parse.ParseError(why)


def _text_field(row, key, required=True):
    value = row.get(key)
    if value is None and not required and key not in row:
        return None
    if not isinstance(value, str):
        _refuse(f"{key} is not text")
    return value


def _entries(result, key):
    """A result's list for key: absent is none. Null, an empty list, or anything but a list of objects is refused."""
    if key not in result:
        return []
    value = result[key]
    if not isinstance(value, list) or not value or not all(isinstance(entry, dict) for entry in value):
        _refuse(f"Trivy's {key} are not a list of objects")
    return value


def _row_severity(row):
    severity = row.get("Severity")
    if severity not in REPORT_SEVERITIES:
        _refuse("a row with a severity OmaKeel did not ask for")
    return severity


def _trivy_vuln(raw):
    _row_severity(raw)
    for key in ("VulnerabilityID", "PkgName", "InstalledVersion"):
        _text_field(raw, key)
    fixed = _text_field(raw, "FixedVersion", required=False)
    if raw.get("Status") not in VULN_STATUSES:
        _refuse("a hole with a status Trivy does not write")
    # Trivy leaves FixedVersion out when there is no fix, and a "fixed" hole always names its version.
    if (fixed is not None and not fixed.strip()) or (raw["Status"] == "fixed" and not fixed):
        _refuse("a hole whose fixed version does not match its status")
    vuln = _vuln(raw)
    if vuln is None:
        _refuse("a hole OmaKeel cannot read")
    if fixed and fixed.strip() and not vuln["fixed"]:
        # A fix exists but its version cannot be shown safely: it still counts as a fix.
        vuln["fixed"] = "newer version"
    return vuln


def _trivy_secret(target, raw):
    _row_severity(raw)
    for key in ("RuleID", "Category", "Title"):
        _text_field(raw, key)
    secret = _secret(target, raw)
    if secret is None or not secret["rule"]:
        _refuse("a secret OmaKeel cannot read")
    return secret


def _trivy_misconfig(raw):
    _row_severity(raw)
    for key in ("ID", "Title", "Type"):
        _text_field(raw, key)
    if raw.get("Status") != "FAIL":
        _refuse("a misconfiguration with a status Trivy does not write here")
    found = _misconfig(raw)
    if found is None:
        _refuse("a misconfiguration OmaKeel cannot read")
    return found


def parse_report(text, image_id):
    """The allowlisted findings of one Trivy JSON report. Raises ParseError for anything that is not one.

    The report must have exactly the shape real Trivy 0.77 writes (above):
    any other shape, row, severity or status means "could not check".
    Only Results are read: Metadata holds the image's own settings,
    environment variables included, and is never looked at. Misconfigurations
    are kept only for the image's build settings (the target is the image id),
    not for example files that happen to ship inside it.
    """
    if not isinstance(text, str) or len(text) > MAX_TRIVY_OUTPUT:
        _refuse("Trivy printed more than expected")
    try:
        data = load_strict(text)
    except ValueError:
        _refuse("Trivy did not print JSON")
    if not isinstance(data, dict):
        _refuse("Trivy's report is not an object")
    metadata = data.get("Metadata") if isinstance(data.get("Metadata"), dict) else {}
    if (data.get("SchemaVersion") != 2 or data.get("ArtifactType") != "container_image"
            or image_id not in (data.get("ArtifactName"), metadata.get("ImageID"))):
        _refuse("not Trivy's report for this image")
    results = data.get("Results")
    if not isinstance(results, list) or not results:
        _refuse("Trivy's report has no results")
    image_configs = 0
    vulns, secrets, misconfigs, seen = [], [], [], set()
    total_vulns = total_secrets = 0
    for result in results:
        if not isinstance(result, dict) or not set(result) <= RESULT_KEYS:
            _refuse("a Trivy result that is not an object of the known fields")
        target = _text_field(result, "Target")
        if result.get("Class") not in RESULT_CLASSES or _text_field(result, "Type", required=False) == "":
            _refuse("a Trivy result of a class OmaKeel did not ask for")
        if "MisconfSummary" in result and not isinstance(result["MisconfSummary"], dict):
            _refuse("Trivy's MisconfSummary is not an object")
        own = result["Class"] == "config" and target == image_id
        image_configs += own
        for raw in _entries(result, "Vulnerabilities"):
            vuln = _trivy_vuln(raw)
            if (vuln["id"], vuln["pkg"]) not in seen:
                seen.add((vuln["id"], vuln["pkg"]))
                vulns.append(vuln)
                total_vulns += 1
        # A secret entry with no Secrets key is real: Trivy keeps the entry for a file whose only hits were below
        # High, after --severity removed them. It means no serious secret in that file. Null or [] is still refused.
        for raw in _entries(result, "Secrets"):
            secret = _trivy_secret(target, raw)
            total_secrets += 1
            if len(secrets) < MAX_SECRETS:
                secrets.append(secret)
        for raw in _entries(result, "Misconfigurations"):
            found = _trivy_misconfig(raw)
            if own and found["id"] not in {m["id"] for m in misconfigs} and len(misconfigs) < MAX_MISCONFIGS:
                misconfigs.append(found)
    if image_configs != 1:
        _refuse("Trivy's report lacks the image's own settings")
    vulns.sort(key=_rank)
    # Every fact a level is scored on is counted over every hole, before the list is cut for the card.
    cves = sorted({v["id"] for v in vulns if parse.CVE_ID.match(v["id"])})
    # The fingerprint of every hole: a fixed version or severity changing on one past the listed ones still wakes.
    every = "\n".join(sorted(f"{v['id']}\t{v['pkg']}\t{v['fixed']}\t{v['severity']}" for v in vulns))
    return {"vulns": vulns[:MAX_VULNS], "vulnCount": total_vulns, "cves": cves,
            "holes": hashlib.sha256(every.encode("utf-8")).hexdigest()[:16],
            "critical": sum(v["severity"] == "Critical" for v in vulns), "fixable": sum(bool(v["fixed"]) for v in vulns),
            "secrets": secrets, "secretCount": total_secrets, "misconfigs": sorted(misconfigs, key=lambda m: m["id"])}


def _report_from_cache(raw):
    """A cached report, or None. A cache file is never trusted: every row is checked again, and an entry whose
    counts, rows and ids do not agree with each other, as parse_report would have written them, is a miss.
    """
    if not isinstance(raw, dict):
        return None
    lists = [raw.get(key) for key in ("vulns", "secrets", "misconfigs", "cves")]
    counts = [raw.get(key) for key in ("vulnCount", "secretCount", "critical", "fixable")]
    holes = raw.get("holes")
    if (not all(isinstance(item, list) for item in lists) or not isinstance(holes, str)
            or not re.fullmatch(r"[0-9a-f]{16}", holes)
            or not all(isinstance(c, int) and not isinstance(c, bool) and c >= 0 for c in counts)):
        return None
    total, secret_total, critical, fixable = counts
    rows, secret_rows, misconfig_rows, ids = lists

    def again(entries, read):
        out = [read(x) if isinstance(x, dict) else None for x in entries]
        return None if None in out else out
    vulns = again(rows, lambda x: _vuln({"VulnerabilityID": x.get("id"), "PkgName": x.get("pkg"),
                                          "InstalledVersion": x.get("installed"), "FixedVersion": x.get("fixed"),
                                          "Severity": str(x.get("severity", "")).upper()}))
    secrets = again(secret_rows, lambda x: _secret(x.get("path"), {
        "RuleID": x.get("rule"), "Category": x.get("category"), "Severity": str(x.get("severity", "")).upper()}))
    misconfigs = again(misconfig_rows, lambda x: _misconfig({
        "ID": x.get("id"), "Title": x.get("title"), "Severity": str(x.get("severity", "")).upper()}))
    if vulns is None or secrets is None or misconfigs is None or len(misconfigs) > MAX_MISCONFIGS:
        return None
    if not all(isinstance(c, str) and parse.CVE_ID.match(c) for c in ids) or ids != sorted(set(ids)):
        return None
    listed = {v["id"] for v in vulns if parse.CVE_ID.match(v["id"])}
    consistent = (
        len(vulns) == min(total, MAX_VULNS) and len(secrets) == min(secret_total, MAX_SECRETS)
        and critical <= total and fixable <= total
        and critical >= sum(v["severity"] == "Critical" for v in vulns)
        and fixable >= sum(bool(v["fixed"]) for v in vulns)
        and listed <= set(ids) and len(ids) <= total
        # With every hole listed, the ids, the critical count and the fixable count are exactly the rows'.
        and (total > MAX_VULNS or (set(ids) == listed and critical == sum(v["severity"] == "Critical" for v in vulns)
                                    and fixable == sum(bool(v["fixed"]) for v in vulns)))
    )
    if not consistent:
        return None
    return {"vulns": vulns, "vulnCount": total, "cves": ids, "holes": holes, "critical": critical,
            "fixable": fixable, "secrets": secrets, "secretCount": secret_total, "misconfigs": misconfigs}


def _host_line(line):
    fields = load_strict(line)
    if not isinstance(fields, list) or len(fields) != 6:
        raise parse.ParseError("unexpected container line")
    cid, name, reference, privileged, network, mounts = fields
    if not isinstance(cid, str) or not parse.DOCKER_ID.fullmatch(cid) or not isinstance(name, str):
        raise parse.ParseError("unexpected container field")
    name = name[1:] if name.startswith("/") else name
    if not parse.CONTAINER_NAME.fullmatch(name) or not isinstance(privileged, bool) or not isinstance(network, str):
        raise parse.ParseError("unexpected container field")
    if not isinstance(mounts, list) or len(mounts) > MAX_MOUNTS:
        raise parse.ParseError("unexpected mounts")
    paths = []
    for mount in mounts:
        # Fails closed: a mount OmaKeel cannot read could be docker.sock, so the whole container counts as not read.
        if not (isinstance(mount, list) and len(mount) == 2
                and all(isinstance(p, str) and len(p) <= 4096 for p in mount)):
            raise parse.ParseError("unexpected mount")
        paths.append(mount)
    return {
        "id": cid, "name": name,
        "image": reference if isinstance(reference, str) and parse.IMAGE_REFERENCE.fullmatch(reference) else None,
        "privileged": privileged,
        "hostNetwork": isinstance(network, str) and network == "host",
        "network": network if isinstance(network, str) and NETWORK_MODE.fullmatch(network) else "",
        "socket": _socket_mount(paths),
    }


def _socket_mount(paths):
    """The first mount that shares Docker's control socket, as {'source', 'target'} shown safely, or None."""
    for source, target in paths:
        src, dst = posixpath.normpath(source) if source else "", posixpath.normpath(target) if target else ""
        if posixpath.basename(src) == SOCKET_NAME or posixpath.basename(dst) == SOCKET_NAME or src in SOCKET_DIRS:
            return {"source": _shown_path(src), "target": _shown_path(dst)}
    return None


def parse_host(text):
    """Running containers' risky settings from `docker container inspect` with docker.HOST_FORMAT.

    Records end only at "\\n" (parse.lines), never at what
    str.splitlines() would also break on. One unreadable line leaves only
    that container out.
    """
    lines = [line for line in parse.lines(text) if line.strip()]
    out = []
    for line in lines:
        try:
            out.append(_host_line(line))
        except ValueError:
            continue
    if lines and not out:
        raise parse.ParseError("no readable line")
    return out


# ---- the cache


def _read_cache(path, now):
    raw = state.read_json_bounded(path, None)
    if not isinstance(raw, dict) or raw.get("schema") != CACHE_SCHEMA:
        return {"dbAttemptAt": None, "java": False, "db": None, "dbUpdatedAt": None, "images": {}}
    attempt = raw.get("dbAttemptAt")
    images = {}
    for image_id, entry in (raw.get("images") if isinstance(raw.get("images"), dict) else {}).items():
        if not isinstance(image_id, str) or not parse.IMAGE_ID.fullmatch(image_id) or not isinstance(entry, dict):
            continue
        scanned = entry.get("scannedAt")
        if not isinstance(scanned, int) or isinstance(scanned, bool) or not 0 <= now - scanned < TTL_SECONDS:
            continue
        if entry.get("failed") in KEPT_FAILURES:
            images[image_id] = {"scannedAt": scanned, "failed": entry["failed"]}
            continue
        report = _report_from_cache(entry.get("report"))
        if report is not None:
            images[image_id] = {"scannedAt": scanned, "report": report, "java": entry.get("java") is True}
    good_attempt = isinstance(attempt, int) and not isinstance(attempt, bool) and attempt <= now
    updated = raw.get("dbUpdatedAt")
    return {"dbAttemptAt": attempt if good_attempt else None, "java": raw.get("java") is True,
            # What the cached reports were read with, so a scan served from the cache still says "older data".
            "db": raw.get("db") if raw.get("db") in ("fresh", "stale") else None,
            "dbUpdatedAt": updated if isinstance(updated, int) and not isinstance(updated, bool) else None,
            "images": images}


def _write_cache(path, cache):
    """Write the cache, dropping the oldest reports until it fits what _read_cache will read."""
    images = dict(cache["images"])
    while True:
        data = {"schema": CACHE_SCHEMA, "dbAttemptAt": cache["dbAttemptAt"], "java": cache["java"], "db": cache["db"],
                "dbUpdatedAt": cache["dbUpdatedAt"], "images": dict(sorted(images.items()))}
        if len(state.encode_json(data)) <= state.MAX_LATEST_BYTES or not images:
            break
        # The biggest report goes first, so one huge image is read again rather than every other one.
        del images[max(images, key=lambda i: (len(state.encode_json(images[i])), -images[i]["scannedAt"]))]
    try:
        state.write_json(path, data)
    except OSError:
        pass


# ---- gathering


def off(state_name="off"):
    return {"state": state_name, "scannedAt": None,
            "host": {"state": "off", "complete": False, "containers": []},
            "trivy": {"state": "off", "db": "off", "dbUpdatedAt": None, "java": False},
            "images": [], "complete": False, "pending": 0, "over": 0, "kev": [], "kevStatus": "off"}


def _targets(posture):
    """[{'id', 'name', 'tag', 'containers', 'local', 'pinned'}] for every image to scan: running containers' images first.

    tag is the name to download again: the one the first running container
    started from, else the image's first tag. pinned is true when a running
    container is set to one exact copy (@sha256), which a download never changes.
    """
    images = posture.get("images") or {}
    running = {}
    for container in sorted(posture.get("containers") or [], key=lambda c: c["name"]):
        running.setdefault(container["imageId"], []).append(container)
    out = []
    for image_id in sorted(images, key=lambda i: (i not in running, (images[i]["tags"] or [i])[0])):
        image = images[image_id]
        users = running.get(image_id, [])
        started = next((c["image"] for c in users if c.get("image")), None)
        out.append({
            "id": image_id,
            # The image's own name, the same whichever container runs it; the pull uses the started reference.
            "name": image["tags"][0] if image["tags"] else f"image {short(image_id)}",
            "tag": started if users else (image["tags"][0] if image["tags"] else None),
            "containers": [c["name"] for c in users],
            # Never pulled from a registry: built on this computer, so a pull cannot fix it.
            "local": not image["digests"],
            "pinned": any(c.get("pinned") for c in users),
        })
    return out


def _host(run, posture):
    """The risky settings of every running container posture could read.

    unchecked counts the running containers Docker listed whose settings were
    not read: a name or line posture could not read, past its cap, more than
    MAX_MOUNTS mounts, or gone. Any of them makes the check incomplete.
    """
    ids = [c["id"] for c in posture.get("containers") or [] if c.get("id")]
    listed = max(posture.get("running", 0), len(ids))
    found = []
    if ids:
        state_name, reason, found, whole = docker.inspect(run, "container", docker.HOST_FORMAT, parse_host, ids)
        if state_name != "ok":
            return {"state": "failed", "reason": reason or state_name, "complete": False, "unchecked": listed,
                    "containers": []}
    unchecked = max(0, listed - len(found))
    # Every running container Docker listed is counted here, so stopped containers or images past their caps
    # (which make the posture check incomplete) never make this one look incomplete.
    return {"state": "ok", "complete": unchecked == 0, "unchecked": unchecked,
            "containers": sorted(found, key=lambda c: c["name"])}


def _database(run, cache, now, left):
    """(db state, updated at, Java data on disk). Downloads Trivy's data at most once a day, or when there is none."""
    ok, _, out = _run(run, VERSION_COMMAND, min(VERSION_TIMEOUT, left()))
    db = parse_db(out if ok else "")
    have = db["downloadedAt"] is not None
    fresh = have and 0 <= now - db["downloadedAt"] < TTL_SECONDS
    tried = cache["dbAttemptAt"] is not None and 0 <= now - cache["dbAttemptAt"] < TTL_SECONDS
    if fresh or (have and tried):
        return ("fresh" if fresh else "stale"), db["updatedAt"], db["java"]
    cache["dbAttemptAt"] = now
    ok, _, _ = _run(run, db_command(min(DB_TIMEOUT, left())), min(DB_TIMEOUT, left()))
    if ok:
        return "fresh", now, db["java"]
    return ("stale" if have else "failed"), db["updatedAt"], db["java"]


def gather(config, posture, cache_path, now, which, run, clock, kev_cves):
    """Every fact for the deep scan. Runs nothing while the switch is off or Docker cannot be read.

    clock is a monotonic clock for the time budget. kev_cves is the KEV list
    OmaKeel already keeps. Never raises for a failed command.
    """
    if not config.get("docker_deep"):
        return off()
    if not config.get("docker", True):
        return off("no-docker")
    if posture.get("state") in BLOCKED_STATES:
        return off("blocked")
    if posture.get("state") != "ok":
        return off("no-docker")
    deadline = clock() + BUDGET_SECONDS

    def left():
        return max(0.0, deadline - clock())

    facts = off("ok")
    facts["scannedAt"] = now
    facts["host"] = _host(run, posture)
    targets = _targets(posture)
    facts["complete"] = bool(posture.get("complete")) and len(targets) <= MAX_IMAGES
    cache = _read_cache(cache_path, now)
    # A pass served wholly from the cache writes nothing.
    changed = False
    trivy = {"state": "missing", "db": "off", "dbUpdatedAt": None, "java": False}
    if which("trivy") is not None:
        trivy["state"] = "ok"
        if any(t["id"] not in cache["images"] for t in targets[:MAX_IMAGES]):
            trivy["db"], trivy["dbUpdatedAt"], cache["java"] = _database(run, cache, now, left)
            if trivy["db"] in ("fresh", "stale"):
                cache["db"], cache["dbUpdatedAt"] = trivy["db"], trivy["dbUpdatedAt"]
            changed = True
        else:
            # Served wholly from the cache: say what those reports were read with.
            trivy["db"], trivy["dbUpdatedAt"] = cache["db"] or "cached", cache["dbUpdatedAt"]
        trivy["java"] = cache["java"]
    facts["trivy"] = trivy
    usable = trivy["state"] == "ok" and trivy["db"] in ("fresh", "stale")
    images, pending = [], 0
    for target in targets[:MAX_IMAGES]:
        image = dict(target, state="waiting", reason="", scannedAt=None, cached=False, report=None, java=False)
        cached = cache["images"].get(target["id"])
        if cached and cached.get("failed"):
            image.update(state="failed", reason=cached["failed"], cached=True)
        elif cached:
            image.update(state="ok", scannedAt=cached["scannedAt"], cached=True, report=cached["report"],
                         java=cached.get("java", False))
        elif not usable:
            image["state"] = "unscanned"
        elif left() < MIN_IMAGE_SECONDS:
            pending += 1
        else:
            timeout = min(IMAGE_TIMEOUT, left())
            ok, reason, out = _run(run, scan_command(target["id"], timeout, trivy["java"]), timeout)
            report = None
            if ok:
                try:
                    report = parse_report(out, target["id"])
                except ValueError:
                    reason = "unreadable"
            # Given less than a full IMAGE_TIMEOUT because this scan's budget was running out.
            shortened = timeout < IMAGE_TIMEOUT
            if report is None and reason == "timed-out" and shortened:
                # Cut short by the budget, not too slow on its own: it waits for the next scan.
                pending += 1
                image["state"] = "waiting"
            elif report is None:
                image.update(state="failed", reason=reason or "error")
                # Only a failure with the full time is kept for a day; a shortened run proves nothing about the image.
                if image["reason"] in KEPT_FAILURES and not shortened:
                    cache["images"][target["id"]] = {"scannedAt": now, "failed": image["reason"]}
            else:
                image.update(state="ok", scannedAt=now, report=report)
                cache["images"][target["id"]] = {"scannedAt": now, "report": report, "java": trivy["java"]}
                image["java"] = trivy["java"]
        images.append(image)
    facts["images"] = images
    facts["pending"] = pending
    # Past MAX_IMAGES (images no container runs, by the order above), never read: said on the card.
    facts["over"] = max(0, len(targets) - MAX_IMAGES)
    facts["imagesUnread"] = posture.get("unreadImages", 0)
    if changed:
        _write_cache(cache_path, cache)
    wanted = {cve for image in images if image["report"] for cve in image["report"]["cves"]}
    kev_status, kev_list = kev_cves if isinstance(kev_cves, tuple) else ("fresh", kev_cves)
    facts["kev"] = sorted(wanted & set(kev_list or ()))
    facts["kevStatus"] = kev_status
    return facts


def load_kev(facts, paths, now, fetch):
    """(status, CVE ids) of the KEV list the scan already has, or OmaKeel's own KEV cache when the host CVE check is off."""
    known = (facts.get("kev") or {}).get("status")
    if known and known != "off":
        return known, facts["kev"]["cves"]
    feed = kev.load(paths.kev_cache, now, fetch)
    return feed.status, sorted(feed.cves)


# ---- findings


def _safe(value):
    if isinstance(value, str):
        return agents.redact(value)
    if isinstance(value, list):
        return [_safe(item) for item in value]
    return value


def _spec(finding_id, kind, params=None, fix=None, reach="none", candidates=(), proof=(), **extra):
    spec = {
        "id": _safe(finding_id), "category": "docker", "kind": kind,
        "params": {key: _safe(value) for key, value in (params or {}).items()},
        # Offered whole or not at all, as in docker.py.
        "fix": fix if fix == _safe(fix) else None, "reach": reach, "installed": None, "fixed": None,
        "candidates": list(candidates), "proof": [_safe(line) for line in proof][:MAX_PROOF],
    }
    if extra:
        spec["fields"] = extra
    return spec


def _pull(image):
    # A pinned container downloads the same copy again, so no pull is offered: the fix is to change the pin.
    if (image["local"] or image["pinned"] or not image["tag"] or "@" in image["tag"]
            or not parse.IMAGE_REFERENCE.fullmatch(image["tag"])):
        return None
    return f"docker pull {image['tag']}"


def _image_params(image):
    # Only what belongs to the image itself: a container starting or stopping never changes these.
    return {"image": image["name"], "imageId": short(image["id"]), "local": image["local"]}


def _used_by(image):
    if image["containers"]:
        return f"Used by running containers: {', '.join(image['containers'][:8])}"
    return "No running container uses this image."


def _vuln_findings(image, kev_set, folders):
    report = image["report"]
    vulns = report["vulns"]
    if not vulns:
        return []
    kev_hits = [cve for cve in report["cves"] if cve in kev_set]
    cves = kev_hits + [cve for cve in report["cves"] if cve not in kev_set][:max(0, MAX_SHOWN_CVES - len(kev_hits))]
    critical, fixable = report["critical"], report["fixable"]
    details, listed = [], set()
    for v in vulns:
        if v["id"] in listed or not parse.CVE_ID.match(v["id"]):
            continue
        listed.add(v["id"])
        details.append({"id": v["id"], "type": "unknown", "advisory": " ".join(x for x in (v["pkg"], v["installed"]) if x),
                        "fixed": v["fixed"] or None, "status": v["severity"]})
    # A known-exploited CVE past the detail cap still gets its row, with what is known of it.
    details = [{"id": cve, "type": "unknown", "advisory": "", "fixed": None, "status": ""}
               for cve in kev_hits if cve not in listed] + details
    proof = [f"Trivy, {image['name']} ({short(image['id'])}): {report['vulnCount']} known security holes, "
             f"{critical} critical, {fixable} with a fix", _used_by(image)]
    # Known-exploited first, then by severity and fix, as parse_report sorted them.
    shown = sorted(vulns, key=lambda v: v["id"] not in kev_set)[:4]
    proof += [f"{v['id']} in {v['pkg']} {v['installed']}" + (f", fixed in {v['fixed']}" if v["fixed"] else ", no fix yet")
              for v in shown]
    # The fingerprint sees every hole, not only the ones listed, so a changed hole past the list wakes a dismissal.
    cve_set = report["holes"]
    params = dict(_image_params(image), critical=critical, high=report["vulnCount"] - critical, fixable=fixable, cveSet=cve_set,
                  total=report["vulnCount"], kevCount=len(kev_hits))
    return [_spec(f"{VULN_PREFIX}{short(image['id'])}", "docker-image-vulns", params,
                  _pull(image) if fixable else None, "container" if image["containers"] else "image",
                  folders, proof, severity="Critical" if critical else "High", cves=cves, kev=kev_hits,
                  loaded=bool(image["containers"]), fixable=fixable > 0, cveDetails=details)]


def _secret_findings(image, folders):
    report = image["report"]
    secrets = report["secrets"]
    if not secrets:
        return []
    lines = []
    for s in secrets:
        what = " ".join(x for x in (s["category"], s["rule"]) if x) or "a key or password"
        lines.append(f"Trivy: {s['path'] or 'a file OmaKeel will not name'} looks like it holds {what} ({s['severity']})")
    files = sorted({s["path"] or "?" for s in secrets})
    params = dict(_image_params(image), count=report["secretCount"],
                  rules=sorted({s["rule"] for s in secrets if s["rule"]})[:20])
    proof = [f"Trivy, {image['name']} ({short(image['id'])}): {report['secretCount']} possible keys or passwords",
             _used_by(image)] + lines
    critical = any(s["severity"] == "Critical" for s in secrets)
    return [_spec(f"{SECRET_PREFIX}{short(image['id'])}", "docker-image-secret", dict(params, files=files[:20]),
                  None, "container" if image["containers"] else "image", folders, proof,
                  severity="Critical" if critical else "High", loaded=bool(image["containers"]))]


def _misconfig_findings(image, folders):
    out = []
    checks = image["report"]["misconfigs"]
    root = [m for m in checks if m["id"] in ROOT_CHECKS]
    rest = [m for m in checks if m["id"] not in ROOT_CHECKS]
    reach = "container" if image["containers"] else "image"
    if root:
        out.append(_spec(f"{ROOT_PREFIX}{short(image['id'])}", "docker-image-root", _image_params(image), None, reach,
                         folders, [f"Trivy, {image['name']} ({short(image['id'])}): {root[0]['id']} "
                                   f"{root[0]['title'] or 'runs as root'}", _used_by(image)]))
    if rest:
        proof = [f"Trivy, {image['name']} ({short(image['id'])}): {len(rest)} risky build settings", _used_by(image)]
        proof += [f"{m['id']}: {m['title'] or 'a risky setting'} ({m['severity']})" for m in rest]
        out.append(_spec(f"{MISCONFIG_PREFIX}{short(image['id'])}", "docker-image-misconfig",
                         dict(_image_params(image), checks=[m["id"] for m in rest][:20]), None, reach, folders, proof))
    return out


def _host_findings(host, folders):
    out = []
    for c in host["containers"]:
        name = c["name"]
        image = c["image"] or "an image with no name"
        params = {"container": name, "image": image}
        where = folders.get(name, [])
        head = f"docker container inspect: {name} runs {image}"
        if c["privileged"]:
            out.append(_spec(f"{PRIVILEGED_PREFIX}{name}", "docker-privileged", params, None, "container", where,
                             [head, "HostConfig.Privileged: true"]))
        if c["socket"]:
            source = c["socket"]["source"] or "a path OmaKeel will not show"
            target = c["socket"]["target"] or "a path OmaKeel will not show"
            out.append(_spec(f"{SOCKET_PREFIX}{name}", "docker-socket", params, None, "container", where,
                             [head, f"Mounts: {source} on this computer is shared at {target} in the container"]))
        if c["hostNetwork"]:
            out.append(_spec(f"{HOSTNET_PREFIX}{name}", "docker-host-network", params, None, "container", where,
                             [head, "HostConfig.NetworkMode: host"]))
    return out


def findings(facts, posture, kev_notice=False):
    """Finding specs for model.py to wrap: notices, risky settings, then each image."""
    if facts["state"] == "blocked":
        return [_spec(BLOCKED_ID, "tool-docker-deep-blocked",
                      proof=["Docker refused or failed, so the deep scan did not run on this scan."])]
    if facts["state"] != "ok":
        return []
    folders = {c["name"]: [c["composeDir"]] for c in posture.get("containers") or [] if c.get("composeDir")}
    out = []
    host = facts["host"]
    if host["state"] == "failed":
        out.append(_spec(HOST_FAILED_ID, "tool-docker-host-failed", {"reason": host.get("reason", "")},
                         proof=[f"docker container inspect: {host.get('reason') or 'error'}"]))
    elif not host["complete"]:
        # Fails closed: a running container whose settings were not read is never an all clear.
        out.append(_spec(HOST_PARTIAL_ID, "tool-docker-host-partial", {"count": host.get("unchecked", 0)},
                         proof=[f"{host.get('unchecked', 0)} running containers listed by Docker were not read."]))
    trivy = facts["trivy"]
    if trivy["state"] == "missing":
        out.append(_spec(TRIVY_ID, "tool-trivy-missing", fix=INSTALL_COMMAND,
                         proof=["trivy is not on PATH, so no image was read."]))
    elif trivy["db"] == "failed":
        out.append(_spec(DB_ID, "tool-trivy-db-failed", proof=["trivy image --download-db-only did not finish."]))
    elif trivy["db"] == "stale":
        out.append(_spec(DB_ID, "tool-trivy-db-stale", proof=["Trivy could not download today's vulnerability data, "
                                                               "so it used the copy it already has."]))
    if facts.get("imagesUnread"):
        out.append(_spec(UNREAD_IMAGES_ID, "tool-docker-images-unread", {"count": facts["imagesUnread"]},
                         proof=[f"docker image inspect: {facts['imagesUnread']} listed images were not described."]))
    if facts.get("over"):
        out.append(_spec(OVER_ID, "tool-docker-scan-over", {"count": facts["over"], "max": MAX_IMAGES},
                         proof=[f"{facts['over']} images past the first {MAX_IMAGES} were not read."]))
    if kev_notice and facts.get("kevStatus") == "unavailable":
        # With Host CVEs off, nothing else says the exploited list is missing, and no image card can be Urgent.
        out.append(_spec(KEV_ID, "tool-docker-kev-unavailable",
                         proof=["CISA's exploited list could not be read, and there is no saved copy."]))
    if facts["pending"]:
        out.append(_spec(PENDING_ID, "tool-docker-scan-pending", {"count": facts["pending"]},
                         proof=[f"{facts['pending']} images did not fit in this scan's time and wait for the next one."]))
    out += _host_findings(host, folders)
    kev_set = set(facts.get("kev") or ())
    for image in facts["images"]:
        image_folders = sorted({f for name in image["containers"] for f in folders.get(name, [])})
        cards = []
        if image["state"] == "failed":
            cards.append(_spec(f"{SCAN_FAILED_PREFIX}{short(image['id'])}", "tool-docker-scan-failed",
                               dict(_image_params(image), reason=image["reason"]), None, "image", image_folders,
                               [f"trivy image {short(image['id'])}: {image['reason']}", _used_by(image)]))
        if image["state"] == "ok":
            cards += _vuln_findings(image, kev_set, image_folders)
            cards += _secret_findings(image, image_folders)
            cards += _misconfig_findings(image, image_folders)
        for card in cards:
            # Whether a running container is pinned changes as containers start and stop, so it is kept outside
            # params, where it never changes the fingerprint or wakes a snooze on an unchanged image.
            card.setdefault("fields", {})["pinned"] = image["pinned"]
        out += cards
    return out


def unproven(finding_id, settled):
    """True for a deep scan card or notice whose absence this scan did not prove, so drift must not call it resolved.

    A card is proven gone when its image or container was read. A notice
    that one image could not be read is gone for good only once that image
    is read; one about the containers' settings, once they were all read.
    """
    def proven(card_id):
        return card_id.startswith(tuple(settled))
    if finding_id.startswith(IMAGE_PREFIXES + HOST_PREFIXES):
        return not proven(finding_id)
    if finding_id.startswith(SCAN_FAILED_PREFIX):
        return not proven(VULN_PREFIX + finding_id[len(SCAN_FAILED_PREFIX):])
    # Every other notice is proven gone only when this scan settled its own id (see settled_prefixes).
    if finding_id in NOTICE_IDS:
        return finding_id not in settled
    return False


def settled_prefixes(facts):
    """Finding-id prefixes whose absence this scan proves. An image not read this scan proves nothing."""
    if facts["state"] != "ok":
        return []
    out = [TRIVY_ID, PENDING_ID, BLOCKED_ID]
    # "Could not be checked" is gone once the inspect ran; "not all checked" once every container was read.
    if facts["host"]["state"] == "ok":
        out.append(HOST_FAILED_ID)
        if facts["host"]["complete"]:
            out.append(HOST_PARTIAL_ID)
    # Trivy's data was checked only when Trivy was there to check it.
    if facts["trivy"]["state"] == "ok":
        out.append(DB_ID)
    if not facts.get("imagesUnread"):
        out.append(UNREAD_IMAGES_ID)
    # Nothing past the cap only when the image list was whole; the exploited list only when it was read.
    if facts["complete"]:
        out.append(OVER_ID)
    if facts.get("kevStatus") in ("fresh", "stale"):
        out.append(KEV_ID)
    if facts["host"]["state"] == "ok" and facts["host"]["complete"]:
        out += list(HOST_PREFIXES)
    read = [image for image in facts["images"] if image["state"] == "ok"]
    # A "could not check" notice is gone only once its image was read (or, with the whole list read, removed).
    if facts["complete"] and len(read) == len(facts["images"]) and not facts["pending"]:
        out += list(IMAGE_PREFIXES) + [SCAN_FAILED_PREFIX]
    else:
        out += [prefix + short(image["id"]) for image in read for prefix in IMAGE_PREFIXES + (SCAN_FAILED_PREFIX,)]
    return out


def view(facts):
    """document["dockerDeep"]: what the board's Deep Docker security scan card says. No finding detail."""
    images = facts.get("images") or []
    host = facts.get("host") or {}
    trivy = facts.get("trivy") or {}
    reports = [image["report"] for image in images if image.get("report")]
    return {
        "state": facts.get("state", "off"),
        "scannedAt": facts.get("scannedAt"),
        "trivy": trivy.get("state", "off"),
        "db": trivy.get("db", "off"),
        "dbUpdatedAt": trivy.get("dbUpdatedAt"),
        # Whether Trivy's Java data was there when images were last read. Without it Java archives are skipped.
        # Read with Trivy's Java data only when every report in use was; one read without it means Java was skipped.
        "java": all(image.get("java") for image in images if image.get("report")) if reports else trivy.get("java", False),
        "images": len(images),
        "read": len(reports),
        "pending": facts.get("pending", 0),
        "failed": sum(image.get("state") == "failed" for image in images),
        "lastRead": max([image["scannedAt"] for image in images if image.get("scannedAt")] or [None],
                        key=lambda x: x or 0),
        "withVulns": sum(bool(r["vulns"]) for r in reports),
        "withSecrets": sum(bool(r["secrets"]) for r in reports),
        "kev": len(facts.get("kev") or []),
        "containers": len(host.get("containers") or []),
        # Power over the computer (Warnings). Host networking is Quiet, so it is counted on its own.
        "risky": sum(bool(c["privileged"] or c["socket"]) for c in host.get("containers") or []),
        "hostNetwork": sum(bool(c["hostNetwork"]) for c in host.get("containers") or []),
        "host": host.get("state", "off"),
        # False when a running container was skipped: the card then never says all clear.
        "hostComplete": bool(host.get("complete")),
        "hostUnchecked": host.get("unchecked", 0),
        "over": facts.get("over", 0),
        "imagesUnread": facts.get("imagesUnread", 0),
        "kevStatus": facts.get("kevStatus", "off"),
    }
