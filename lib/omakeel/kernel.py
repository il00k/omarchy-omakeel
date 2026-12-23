"""The kernel security check (switch `kernel_cves`, on by default).

It reads the running kernel's version, asks OSV which known Linux kernel
issues affect that exact upstream version, and says for each serious one
whether this computer is exposed right now. Issues already listed by the
Arch advisory check are left to it. See docs/scoring.md for the levels.

Read only. The version comes from /proc/sys/kernel/osrelease, the loaded
parts of the kernel from /proc/modules and the built-in ones from
modules.builtin, each read with a size cap and split on "\\n" only. The one
command is `pacman -Q` on the kernel packages, through runtimes.command.

Each finding has exactly one exposure state, kept in its `reach`:
  exposure-active      the part of the kernel the flaw lives in is loaded or built in
  exposure-not-loaded  that part is not loaded right now (Linux can still load it on demand)
  exposure-reboot      a kernel with the fix is installed; restarting finishes the update
  exposure-unknown     OmaKeel does not know which part it lives in, or could not read /proc/modules
Only flaws in EXPOSURE_BY_CVE or EXPOSURE_BY_SUBSYSTEM can be active or not loaded.
"""

from __future__ import annotations

import os
import re

from . import agents, parse, runtimes, upstream, versions

ECOSYSTEM = "Linux"
PACKAGE = "Kernel"
PREFIX = "kernel-cve:"
MAX_RECORDS = 25
MAX_FILE = 1024 * 1024
MAX_MODULES = 8192
MODULE = re.compile(r"[A-Za-z0-9_]{1,64}", re.ASCII)
BUILTIN = re.compile(r"kernel/[A-Za-z0-9_+./-]{1,240}\.ko", re.ASCII)
CVE_NUMBER = re.compile(r"CVE-(\d{4})-(\d{4,})", re.ASCII)
SEVERE = runtimes.SEVERE

# The kernel module a flaw needs, by CVE id first, then by the subsystem its
# summary starts with. Small on purpose: a flaw not listed is "exposure unknown".
EXPOSURE_BY_CVE = {
    "CVE-2026-145930": ("tls",),  # "Dirty Wrap", kernel TLS
}
EXPOSURE_BY_SUBSYSTEM = (
    ("net/tls:", ("tls",)),
    ("tls:", ("tls",)),
    ("netfilter: nf_tables:", ("nf_tables",)),
    ("ksmbd:", ("ksmbd",)),
    ("smb: server:", ("ksmbd",)),
    ("smb: client:", ("cifs",)),
    ("sctp:", ("sctp",)),
    ("bluetooth:", ("bluetooth",)),
    ("nfsd:", ("nfsd",)),
    ("tipc:", ("tipc",)),
    ("rds:", ("rds",)),
)


def read_bounded(path):
    """The text of a small system file, or None when it is missing, unreadable or over 1 MiB."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(MAX_FILE + 1)
    except OSError:
        return None
    return None if len(text) > MAX_FILE else text


def running_release(proc_dir, fallback):
    """The running kernel's release name, from /proc/sys/kernel/osrelease, else fallback."""
    text = read_bounded(os.path.join(proc_dir, "sys", "kernel", "osrelease"))
    line = runtimes.first_line(text).strip() if text else ""
    return line or fallback


def parse_modules(text):
    """The names in /proc/modules, or None when any line is not the shape the kernel writes."""
    if not isinstance(text, str):
        return None
    names = set()
    for line in parse.lines(text):
        if not line:
            continue
        name = line.split(" ", 1)[0]
        if not MODULE.fullmatch(name) or len(names) >= MAX_MODULES:
            return None
        names.add(name)
    return names


def parse_builtin(text):
    """The module names built into the kernel, from modules.builtin, or None when it cannot be read.

    pacman removes the running kernel's /usr/lib/modules folder once a newer
    kernel is installed, so a missing file says nothing about what is built in.
    """
    if not isinstance(text, str):
        return None
    names = set()
    for line in parse.lines(text):
        if BUILTIN.fullmatch(line) and len(names) < MAX_MODULES:
            names.add(os.path.basename(line)[:-3].replace("-", "_"))
    return names


def installed_kernel(run, home, release, running, entries):
    """(newest installed upstream version above the running one, where it was seen) or (None, None).

    Only kernels of the running kind count: the package named by the running
    kernel's pkgbase, asked with `pacman -Q`, and /usr/lib/modules folders
    with that same pkgbase. When the running kernel's folder is gone, the kind
    is known only if exactly one kernel package is installed; with more, a
    newer kernel of another kind is never mistaken for a pending update.
    """
    found = []
    state, out = runtimes.run_tool(run, home, "pacman", "-Q", *runtimes.KERNEL_PACKAGES)
    packages = parse.parse_pacman_q(out) if state in ("ok", "exit") else {}
    pkgbase = entries.get(release)
    if not pkgbase and len(packages) == 1:
        pkgbase = next(iter(packages))
    if not pkgbase:
        return None, None
    if pkgbase in packages:
        version = versions.kernel_package_upstream(packages[pkgbase])
        if version:
            found.append((version, f"pacman -Q: {pkgbase} {packages[pkgbase]} is installed"))
    for name, base in entries.items():
        version = versions.kernel_upstream(name) if base == pkgbase else None
        if version:
            found.append((version, f"/usr/lib/modules: {name} is installed"))
    newer = [(v, w) for v, w in found if versions.compare(v, running) > 0]
    if not newer:
        return None, None
    return max(newer, key=lambda item: versions.key(versions.parse(item[0])))


def _modules_for(cve, summary):
    if cve in EXPOSURE_BY_CVE:
        return EXPOSURE_BY_CVE[cve]
    lowered = (summary or "").lower()
    for prefix, modules in EXPOSURE_BY_SUBSYSTEM:
        if lowered.startswith(prefix):
            return modules
    return ()


def exposure(modules, loaded, builtin, reboot):
    """(state, {module: loaded | built-in | not-loaded}) for one flaw. See the module docstring for the states."""
    if reboot:
        return "reboot", {}
    if not modules or loaded is None:
        return "unknown", {}
    seen = {m: "built-in" if builtin and m in builtin else "loaded" if m in loaded else "not-loaded" for m in modules}
    if all(v == "not-loaded" for v in seen.values()):
        # Not loaded, but with no modules.builtin to read it may still be built in.
        return ("not-loaded", seen) if builtin is not None else ("unknown", {})
    return "active", seen


def _newest_first(vid):
    match = CVE_NUMBER.fullmatch(vid)
    return (0, -int(match.group(1)), -int(match.group(2)), vid) if match else (1, 0, 0, vid)


def candidates(ids, kev_cves):
    """The ids worth reading, at most MAX_RECORDS: known exposure first, then known exploited, then newest."""
    kev = set(kev_cves or [])
    return sorted(ids, key=lambda vid: (vid not in EXPOSURE_BY_CVE, vid not in kev, _newest_first(vid)))[:MAX_RECORDS]


def gather(release, sources, run, home, entries, feeds, arch_cves, kev_cves):
    """The kernel_cves fact for this scan. Never raises for a failed read, command or lookup."""
    running = versions.kernel_upstream(release)
    fact = off("ok")
    fact.update(release=upstream.clean_text(release, 100), upstream=running,
                dir=os.path.join(sources.modules_dir, release) if running else None)
    if running is None:
        fact["state"] = "unknown-version"
        return fact
    installed, installed_from = installed_kernel(run, home, release, running, entries)
    fact.update(installed=installed, installedFrom=installed_from)
    loaded = parse_modules(read_bounded(os.path.join(sources.proc_dir, "modules")))
    builtin = parse_builtin(read_bounded(os.path.join(sources.modules_dir, release, "modules.builtin")))
    fact["modules"] = "ok" if loaded is not None else "unreadable"
    answer = feeds.osv_paged_ids(ECOSYSTEM, PACKAGE, running)
    if answer is None:
        fact["complete"] = False
        return fact
    picked = candidates(answer["ids"], kev_cves)
    fact.update(listed=len(answer["ids"]), checked=len(picked))
    complete = not answer["more"] and len(picked) == len(answer["ids"])
    for vid in picked:
        found, record = feeds.osv_record(vid, ECOSYSTEM, PACKAGE)
        if not found:
            complete = False
            continue
        if record is None or record["withdrawn"]:
            continue
        affected, fixed = versions.osv_affected(running, record["affected"], ECOSYSTEM, PACKAGE)
        if affected is None:
            fact["unreadable"] += 1
            continue
        if not affected:
            continue
        cve = (record["aliases"] or [vid])[0]
        if cve in arch_cves:
            continue
        severity, score, source = upstream.severity(record, feeds)
        if severity not in SEVERE:
            fact["other"] += 1
            continue
        reboot = installed is not None and versions.osv_affected(installed, record["affected"], ECOSYSTEM, PACKAGE)[0] is False
        state, modules = exposure(_modules_for(cve, record["summary"]), loaded, builtin, reboot)
        fact["hits"].append({"id": vid, "cve": cve, "severity": severity, "score": score, "source": source or "OSV",
                             "fixed": fixed, "summary": record["summary"], "exposure": state, "modules": modules})
    fact["complete"] = complete and feeds.complete()
    return fact


def off(state="off"):
    return {"state": state, "release": None, "upstream": None, "installed": None, "installedFrom": None,
            "modules": "unreadable", "hits": [], "listed": 0, "checked": 0, "other": 0, "unreadable": 0,
            "complete": False, "dir": None}


def _module_line(modules):
    words = {"loaded": "is loaded right now", "built-in": "is built into the kernel", "not-loaded": "is not loaded right now"}
    return "/proc/modules: " + "; ".join(f"{name} {words[state]}" for name, state in sorted(modules.items()))


def findings(fact, kev_cves):
    """Finding specs for model.py: one per serious kernel flaw that affects the running version."""
    kev = set(kev_cves or [])
    out = []
    for hit in sorted(fact["hits"], key=lambda h: h["cve"]):
        score = f" (CVSS {hit['score']}, from {hit['source']})" if hit["score"] is not None else f" (from {hit['source']})"
        proof = [f"/proc/sys/kernel/osrelease: {fact['release']} (upstream Linux {fact['upstream']})",
                 f"OSV (Linux kernel): {hit['id']} affects {fact['upstream']}, "
                 + (f"fixed in {hit['fixed']}" if hit["fixed"] else "no fixed version listed yet"),
                 f"Severity: {hit['severity']}{score}"]
        if hit["summary"]:
            proof.append(agents.redact(f"OSV summary: {hit['summary']}"))
        if hit["modules"]:
            proof.append(_module_line(hit["modules"]))
        if hit["exposure"] == "reboot":
            proof.append(agents.redact(f"{fact['installedFrom']}, not running yet ({fact['installed']})"))
        fix = "systemctl reboot" if hit["exposure"] == "reboot" else ("omarchy update" if hit["fixed"] else None)
        cve = hit["cve"]
        out.append({
            "id": f"{PREFIX}{cve}", "category": "kernel", "kind": "kernel-cve",
            "params": {"cve": cve, "severity": hit["severity"], "running": fact["upstream"], "fixed": hit["fixed"],
                       "modules": sorted(hit["modules"]), "installed": fact["installed"] if hit["exposure"] == "reboot" else None},
            "fix": fix, "reach": f"exposure-{hit['exposure']}", "installed": fact["upstream"], "fixed": hit["fixed"],
            "candidates": [fact["dir"]], "proof": proof,
            "fields": {"severity": hit["severity"], "cves": [cve], "kev": [cve] if cve in kev else [],
                       "loaded": hit["exposure"] == "active", "fixable": hit["fixed"] is not None,
                       "cveDetails": [{"id": cve, "type": "upstream", "advisory": "", "fixed": hit["fixed"],
                                       "status": "Vulnerable"}]},
        })
    return out


def summary(fact):
    """What the board's Machine scan card says about the kernel."""
    return {"state": fact["state"], "release": fact["release"], "upstream": fact["upstream"],
            "installed": fact["installed"], "listed": fact["listed"], "checked": fact["checked"],
            "flagged": len(fact["hits"]), "other": fact["other"], "unreadable": fact["unreadable"],
            "complete": fact["complete"]}


def settled_prefixes(fact):
    return [PREFIX] if fact["state"] == "ok" and fact["complete"] else []
