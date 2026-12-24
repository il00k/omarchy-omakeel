"""The Docker posture check (switch `docker`, on by default).

It finds running containers that use an old copy of their software, or an
older copy than the one already downloaded, and unused images piling up on
disk. See docs/scoring.md for the levels and docs/architecture.md for the data.

Read only. command() builds every docker argv OmaKeel runs, the ports check's
`docker ps` included, and refuses any subcommand, flag, format or argument
that is not on READ_ONLY. So nothing here can pull, run, start, stop, kill,
remove, prune, build, log in or change anything. The formats ask only for
ids, names, image references, build dates, sizes and two Docker Compose
labels: never environment variables, command lines, mounts or other labels.
The one exception is HOST_FORMAT, used only by the opt-in deep scan
(dockerscan.py): it adds the privileged flag, the network mode and the two
paths of each mount, and nothing else.

Docker not installed, or its daemon not running, is a silent skip: there is
nothing to check. Permission denied, a timeout or output OmaKeel cannot read
is one quiet notice. Nothing here raises for a failed command.
"""

from __future__ import annotations

import datetime
import re
import subprocess

from . import agents, parse

TIMEOUT = 8
# The most a docker command may print before OmaKeel stops reading it.
MAX_OUTPUT = 4 * 1024 * 1024
MAX_CONTAINERS = 200
MAX_IMAGES = 500
DAY = 86400
OLD_DAYS = 180
VERY_OLD_DAYS = 365
# Some images are built with a fixed placeholder date (1970-01-01, or year 1)
# so that two builds are byte-for-byte the same. A date before Docker existed
# says nothing about age, so such an image is never called old.
EARLIEST_BUILD = 1356998400  # 2013-01-01
DANGLING_MIN_BYTES = 1024 ** 3
GB_STEPS = (1, 2, 5, 10, 20, 50, 100, 200, 500)
HUB_REGISTRIES = ("docker.io", "index.docker.io", "registry-1.docker.io")

IMAGE_PREFIX = "docker:image:"
UPDATE_PREFIX = "docker:update:"
DANGLING_ID = "docker:dangling"
TOOL_ID = "tool:docker-cli"
HUB_TOOL_ID = "tool:docker-hub"

# Real tabs, so the output does not depend on docker expanding a typed \t.
PORTS_FORMAT = "{{.Names}}\t{{.Ports}}"
# One JSON array per container, each value written by Docker's own json, so a
# tab or newline inside a label can never split the line or forge another.
CONTAINER_FORMAT = "[" + ",".join((
    "{{json .Id}}", "{{json .Name}}", "{{json .Image}}", "{{json .Config.Image}}", "{{json .State.Running}}",
    '{{json (index .Config.Labels "com.docker.compose.project")}}',
    '{{json (index .Config.Labels "com.docker.compose.project.working_dir")}}',
)) + "]"
IMAGE_FORMAT = "\t".join(("{{.Id}}", "{{.Created}}", "{{.Size}}", "{{json .RepoTags}}", "{{json .RepoDigests}}"))
# The opt-in deep scan's risky-settings check (dockerscan.py). One JSON array
# per container: its id, name and image, whether it is privileged, its network
# mode, and each mount's two paths. Nothing else of HostConfig or Mounts, and
# never the environment or the command line.
HOST_FORMAT = "[" + ",".join((
    "{{json .Id}}", "{{json .Name}}", "{{json .Config.Image}}",
    "{{json .HostConfig.Privileged}}", "{{json .HostConfig.NetworkMode}}",
    "[{{range $i, $m := .Mounts}}{{if $i}},{{end}}[{{json $m.Source}},{{json $m.Destination}}]{{end}}]",
)) + "]"

# The only docker commands OmaKeel runs, each with the flags it may carry.
# Every one of them only reads.
READ_ONLY = {
    ("ps",): ("--format",),
    ("container", "ls"): ("--all", "--quiet", "--no-trunc"),
    ("container", "inspect"): ("--format",),
    ("image", "ls"): ("--quiet", "--no-trunc", "--filter"),
    ("image", "inspect"): ("--format",),
}
# The formats each command may carry: a command with a format must use one of these.
FORMATS = {("ps",): (PORTS_FORMAT,), ("container", "inspect"): (CONTAINER_FORMAT, HOST_FORMAT),
           ("image", "inspect"): (IMAGE_FORMAT,)}
FILTERS = ("dangling=true",)
SHORT_ID = re.compile(r"[0-9a-f]{12,64}")


class Refused(ValueError):
    """A docker command that is not on the read-only list."""


def command(*words):
    """The argv for one read-only docker command. Raises Refused for anything else.

    After the subcommand come only its own flags, the one format OmaKeel
    wrote for it, the dangling filter, and full container or image ids. A
    command with a format must carry it: without one, inspect prints
    everything Docker knows, environment variables included.
    """
    if not all(isinstance(word, str) for word in words):
        raise Refused("every word of a docker command must be text")
    key = next((key for key in READ_ONLY if tuple(words[:len(key)]) == key), None)
    if key is None:
        raise Refused(f"docker {' '.join(words[:2])} is not a read-only command OmaKeel runs")
    rest = list(words[len(key):])
    if key in FORMATS and "--format" not in rest:
        raise Refused(f"docker {' '.join(key)} must carry OmaKeel's own format")
    while rest:
        word = rest.pop(0)
        if not word.startswith("-"):
            if not parse.DOCKER_ID.fullmatch(word):
                raise Refused("only a full container or image id may follow the flags")
            continue
        if word not in READ_ONLY[key]:
            raise Refused(f"docker {' '.join(key)} may not carry {word}")
        if word == "--format" and (not rest or rest.pop(0) not in FORMATS[key]):
            raise Refused("only OmaKeel's own format may be used")
        if word == "--filter" and (not rest or rest.pop(0) not in FILTERS):
            raise Refused("only the dangling filter may be used")
    return ["docker", *words]


def run_read_only(run, *words):
    """(state, reason, stdout) for one read-only docker command, through the injected runner.

    state is ok, missing (no docker binary), stopped (no daemon to talk to),
    denied (the daemon refused this user), partial (inspect named an id that
    is gone, the rest printed), or failed.
    """
    argv = command(*words)
    try:
        code, out, err = run(argv, TIMEOUT)
    except FileNotFoundError:
        return "missing", "", ""
    except subprocess.TimeoutExpired:
        return "failed", "timed-out", ""
    except OSError:
        return "failed", "error", ""
    if len(out) > MAX_OUTPUT or len(err) > MAX_OUTPUT:
        return "failed", "too-much-output", ""
    if code == 0:
        return "ok", "", out
    said = err.lower()
    if "permission denied" in said:
        return "denied", "", ""
    if "cannot connect to the docker daemon" in said or "is the docker daemon running" in said:
        return "stopped", "", ""
    if words[1:2] == ("inspect",) and "no such" in said:
        return "partial", "", out
    return "failed", "error", ""


def off(state="off", reason=""):
    return {"state": state, "reason": reason, "complete": False, "containers": [], "dangling": {"count": 0, "bytes": 0},
            "images": {}, "running": 0, "unreadImages": 0, "hub": {"state": "off", "complete": False, "latest": {}}}


def split_reference(reference):
    """{'registry', 'path', 'repo', 'tag', 'digest'} for an image reference, or None when it is only an image id.

    repo is the full name Docker resolves, registry and path joined, so
    "nginx" and "docker.io/library/nginx" are the same repo. With neither a tag nor a
    digest, the tag is "latest", as Docker reads it.
    """
    if not reference or SHORT_ID.fullmatch(reference) or parse.IMAGE_ID.fullmatch(reference):
        return None
    name, _, digest = reference.partition("@")
    tag = None
    if name.rfind(":") > name.rfind("/"):
        name, tag = name[:name.rfind(":")], name[name.rfind(":") + 1:]
    first, slash, rest = name.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        registry, path = first.lower(), rest
    else:
        registry, path = "docker.io", name
    if registry in HUB_REGISTRIES:
        registry = "docker.io"
        if "/" not in path:
            path = "library/" + path
    if not tag and not digest:
        tag = "latest"
    return {"registry": registry, "path": path, "repo": f"{registry}/{path}", "tag": tag, "digest": digest or None}


def _tag_key(split):
    return f"{split['repo']}:{split['tag']}" if split and split["tag"] else None


def hub_key(split):
    """namespace/name:tag for a Docker Hub image followed by its tag, else None."""
    if not split or split["digest"] or split["registry"] != "docker.io" or split["path"].count("/") != 1:
        return None
    return f"{split['path']}:{split['tag']}"


def _image_ids(words):
    return [word if word.startswith("sha256:") else "sha256:" + word for word in words]


def _age_days(created, now):
    if created is None or not EARLIEST_BUILD <= created <= now + DAY:
        return None
    return max(0, (now - created) // DAY)


def _built(created, age):
    if age is None:
        return None
    return datetime.datetime.fromtimestamp(created, datetime.timezone.utc).strftime("%Y-%m-%d")


def _container_fact(container, images, by_tag, now):
    image = images.get(container["imageId"]) or {}
    split = split_reference(container["reference"])
    age = _age_days(image.get("created"), now)
    pinned = bool(split and split["digest"])
    current = by_tag.get(_tag_key(split)) if split and not pinned else None
    if current == container["imageId"]:
        current = None
    # The tag may have been moved to any image. It is a newer copy only when both
    # build dates are real and the tag's image was built later.
    current_age = _age_days((images.get(current) or {}).get("created"), now) if current else None
    newer = current and age is not None and current_age is not None and \
        images[current]["created"] > image["created"]
    digests = []
    for entry in image.get("digests") or []:
        name, _, digest = entry.partition("@")
        found = split_reference(name)
        if split and found and found["repo"] == split["repo"] and parse.IMAGE_ID.fullmatch(digest):
            digests.append(digest)
    return {
        "id": container["id"],
        "name": container["name"],
        # A container started from an image id has no name to download again.
        "image": container["reference"] if split else None,
        "imageId": container["imageId"],
        "ageDays": age,
        "built": _built(image.get("created"), age),
        "newerLocal": current if newer else None,
        "movedLocal": current if current and not newer else None,
        "pinned": pinned,
        "digests": sorted(set(digests)),
        "hubKey": hub_key(split) if not pinned else None,
        "compose": container["project"],
        "composeDir": container["folder"] if container["project"] else None,
    }


def inspect(run, kind, fmt, fmt_parse, ids):
    """(state, reason, parsed, complete) for one inspect over ids with the format fmt."""
    if not ids:
        return "ok", "", fmt_parse(""), True
    state, reason, out = run_read_only(run, kind, "inspect", "--format", fmt, *ids)
    if state not in ("ok", "partial"):
        return state, reason, None, False
    try:
        parsed = fmt_parse(out)
    except parse.ParseError:
        return "failed", "unreadable", None, False
    # A container or image that was gone, or whose line could not be read, is left out: the listing proves nothing.
    return "ok", "", parsed, state == "ok" and len(parsed) == len(ids)


def gather(run, now):
    """Every Docker fact for this scan, from read-only commands only. Never raises for a failed command."""
    listings = []
    # Running containers first, so stopped ones never take a running one's place under the cap.
    for extra in ((), ("--all",)):
        state, reason, out = run_read_only(run, "container", "ls", *extra, "--quiet", "--no-trunc")
        if state != "ok":
            return off(state, reason)
        try:
            listings.append(parse.parse_docker_ids(out))
        except parse.ParseError:
            return off("failed", "unreadable")
    ids = list(dict.fromkeys(listings[0] + listings[1]))
    # Every running container Docker listed, also one whose details are later left out.
    running = len(listings[0])
    complete = len(ids) <= MAX_CONTAINERS
    state, reason, containers, whole = inspect(run, "container", CONTAINER_FORMAT, parse.parse_docker_containers, ids[:MAX_CONTAINERS])
    if state != "ok":
        return off(state, reason)
    complete = complete and whole
    listings = []
    for extra in ((), ("--filter", "dangling=true")):
        state, reason, out = run_read_only(run, "image", "ls", "--quiet", "--no-trunc", *extra)
        if state != "ok":
            return off(state, reason)
        try:
            listings.append(_image_ids(parse.parse_docker_ids(out)))
        except parse.ParseError:
            return off("failed", "unreadable")
    tagged, dangling = listings
    used = {container["imageId"] for container in containers}
    wanted = list(dict.fromkeys(sorted(used) + tagged + dangling))
    complete = complete and len(wanted) <= MAX_IMAGES
    state, reason, images, whole = inspect(run, "image", IMAGE_FORMAT, parse.parse_docker_images, wanted[:MAX_IMAGES])
    if state != "ok":
        return off(state, reason)
    complete = complete and whole
    # Images in the deep scan's scope (used, or named) that Docker listed but did not describe: past the cap,
    # or a line not read. A leftover with no name that no container uses is never read, so it is not counted.
    leftovers = set(dangling) - used
    unread_images = sum(1 for image_id in dict.fromkeys(wanted) if image_id not in images and image_id not in leftovers)
    by_tag = {}
    for image_id, image in images.items():
        for tag in image["tags"]:
            key = _tag_key(split_reference(tag))
            if key:
                by_tag[key] = image_id
    unused = [image_id for image_id in dict.fromkeys(dangling) if image_id not in used]
    facts = off("ok")
    facts["complete"] = complete
    facts["containers"] = sorted(
        (_container_fact(c, images, by_tag, now) for c in containers if c["running"]), key=lambda c: c["name"])
    facts["dangling"] = {"count": len(unused), "bytes": sum((images.get(i) or {}).get("size", 0) for i in unused)}
    # The images the opt-in deep scan may read: every one a container uses or a name points at.
    facts["images"] = {image_id: {"tags": image["tags"], "digests": image["digests"]}
                       for image_id, image in images.items() if image["tags"] or image_id in used}
    facts["running"] = running
    facts["unreadImages"] = unread_images
    return facts


def hub_targets(facts):
    """The Docker Hub keys worth asking about: running containers that follow a tag and know their digest."""
    return sorted({c["hubKey"] for c in facts["containers"]
                   if c["hubKey"] and c["digests"] and not c["newerLocal"]})


# ---- findings


def _age_bucket(days):
    if days is None or days < OLD_DAYS:
        return ""
    return "very-old" if days >= VERY_OLD_DAYS else "old"


def _gb_step(size):
    gb = size / 1024 ** 3
    return max([step for step in GB_STEPS if step <= gb] or [GB_STEPS[0]])


def _short(image_id):
    return image_id.split(":", 1)[-1][:12] if image_id else ""


def _safe(value):
    """A string for a finding, with anything shaped like a key removed. Every value is already Docker-shaped."""
    return agents.redact(value) if isinstance(value, str) else value


def _spec(finding_id, kind, params=None, fix=None, reach="none", candidates=(), proof=()):
    return {
        "id": _safe(finding_id), "category": "docker", "kind": kind,
        "params": {key: _safe(value) for key, value in (params or {}).items()},
        # A command is offered whole or not at all: "[redacted]" in a shell is a
        # pattern that can match a file name, so a half-hidden command could act
        # on the wrong project or image.
        "fix": fix if fix == _safe(fix) else None, "reach": reach, "installed": None, "fixed": None,
        "candidates": list(candidates), "proof": [_safe(line) for line in proof],
    }


def _fix(container, kind):
    # A pinned image downloads the same old copy again, with or without Compose: the fix is to change the pin.
    # A tag moved to another image that is not newer could switch the container to it on a restart or pull.
    if container["pinned"] or container["movedLocal"]:
        return None
    if container["compose"]:
        # The project name, so a stack started with `-p` is the one started again, not a new one named after the folder.
        project = f"docker compose -p {container['compose']}"
        return f"{project} up -d" if kind == "docker-image-replaced" else f"{project} pull && {project} up -d"
    if kind == "docker-image-replaced" or not container["image"]:
        return None
    return f"docker pull {container['image']}"


def _container_findings(container, hub):
    name = container["name"]
    image = container["image"] or f"image {_short(container['imageId'])}"
    age = _age_bucket(container["ageDays"])
    latest = hub.get(container["hubKey"]) if container["hubKey"] else None
    hub_newer = bool(latest) and latest not in container["digests"] and not container["newerLocal"]
    # The image id comes first: proof lines are cut at 240 characters, and the moved-image fix points at this id.
    proof = [f"docker container inspect: image {_short(container['imageId'])} runs in {name} as {image}"]
    if container["built"]:
        proof.append(f"docker image inspect: built {container['built']}, {container['ageDays']} days ago")
    if container["pinned"]:
        proof.append("The image is pinned to one exact copy (@sha256).")
    if container["movedLocal"]:
        proof.append(f"docker image inspect: {image} now points at a different image ({_short(container['movedLocal'])}), "
                     "not a newer one, which this container does not use")
    if container["newerLocal"]:
        proof.append(f"docker image inspect: {image} now points at image {_short(container['newerLocal'])}, "
                     "already downloaded, which this container does not use")
    if hub_newer:
        proof.append(f"Docker Hub: {container['hubKey']} has a newer copy ({_short(latest)})")
    if container["compose"]:
        proof.append(f"Docker Compose project {container['compose']}")
    params = {
        "container": name, "image": image, "built": container["built"] or "", "age": age,
        "imageId": _short(container["imageId"]), "newer": _short(container["newerLocal"]),
        "compose": bool(container["compose"]), "pinned": container["pinned"],
        "moved": bool(container["movedLocal"]),
    }
    candidates = [container["composeDir"]]
    if container["newerLocal"]:
        kind = "docker-image-replaced"
    elif age:
        kind = "docker-image-old"
    elif hub_newer:
        # A newer copy online is its own finding, apart from the local one, so
        # Docker Hub being unreachable never changes or wakes a local finding.
        return [_spec(f"{UPDATE_PREFIX}{name}", "docker-image-update", params, _fix(container, "docker-image-update"),
                      "container", candidates, proof)]
    else:
        return []
    return [_spec(f"{IMAGE_PREFIX}{name}", kind, params, _fix(container, kind), "container", candidates, proof)]


def findings(facts):
    """Finding specs for model.py to wrap: notices, containers, then unused images."""
    state = facts["state"]
    if state == "denied":
        return [_spec(TOOL_ID, "tool-docker-denied", proof=["docker: permission denied"])]
    if state == "failed":
        return [_spec(TOOL_ID, "tool-docker-failed", {"reason": facts["reason"]},
                      proof=[f"docker: {facts['reason'] or 'error'}"])]
    if state != "ok":
        return []
    hub = facts["hub"]
    out = []
    for container in facts["containers"]:
        out += _container_findings(container, hub["latest"])
    dangling = facts["dangling"]
    if dangling["bytes"] >= DANGLING_MIN_BYTES:
        size = f"{dangling['bytes'] / 1024 ** 3:.1f} GB"
        out.append(_spec(DANGLING_ID, "docker-dangling-images", {"gb": _gb_step(dangling["bytes"])},
                         "docker image prune", "disk",
                         proof=[f"docker image ls: {dangling['count']} unused images with no name, {size} in total",
                                "Images share parts, so deleting them may free less than that."]))
    if hub["state"] == "failed":
        out.append(_spec(HUB_TOOL_ID, "tool-docker-hub-unavailable", proof=[f"Docker Hub: {hub.get('error') or 'unavailable'}"]))
    return out


def settled_prefixes(facts, updates_on):
    """Finding-id prefixes whose absence this scan proves. A failed or cut-short check proves nothing."""
    out = [TOOL_ID] + ([HUB_TOOL_ID] if updates_on else [])
    if facts["state"] == "missing" or (facts["state"] == "ok" and facts["complete"]):
        out += [IMAGE_PREFIX, DANGLING_ID]
        hub = facts["hub"]
        if facts["state"] == "missing" or (updates_on and hub["state"] == "ok" and hub["complete"]):
            out.append(UPDATE_PREFIX)
    return out
