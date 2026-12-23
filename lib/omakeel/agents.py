"""Read-only audit of AI agent and MCP setup on this account.

Looks at the settings, credential, MCP, rule and skill files that Claude, Codex,
Gemini, Cursor, Grok, T3, the shared .agents folder, opencode and .mcp.json read
from $HOME. Nothing here runs an agent, an MCP server, npx, uvx or the network.

Files are opened with lstat, capped in size and count, and never followed out
of $HOME or Omarchy's own skill folder. A secret is matched in memory and never
stored: findings carry the key name, the line and the provider only.
"""

from __future__ import annotations

import bisect
import collections
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import shlex
import stat
import tomllib
from urllib.parse import urlsplit

from . import snooze, state

OMARCHY_ROOT = "/usr/share/omarchy"
MAX_READ = 1024 * 1024
MAX_ENTRIES = 4000
MAX_READS = 800
MAX_PATH = 4096
REDACTED = "[redacted]"
MCP_TOP10 = "https://owasp.org/www-project-mcp-top-10/"
SKILLS_TOP10 = "https://owasp.org/projects/agentic-skills-top-10"
MCP_DOCS = [MCP_TOP10]
SKILL_DOCS = [SKILLS_TOP10]
BOTH_DOCS = [MCP_TOP10, SKILLS_TOP10]
KERNEL_TREES = ("/proc", "/sys", "/dev")
AI_TOOLS = ("claude", "codex", "gemini", "grok", "opencode", "cursor")

# Directories inside an agent folder that hold transcripts, caches or history.
SKIP_DIRS = frozenset({
    "cache", "caches", "projects", "sessions", "transcripts", "history", "logs", "todos",
    "file-history", "shell-snapshots", "statsig", "telemetry", "debug", "node_modules",
    ".git", "tmp", "backups", "worktrees",
})
CREDENTIAL_NAMES = frozenset({"auth.json", ".credentials.json", "oauth_creds.json", "credentials.json", "tokens.json"})
CONFIG_SUFFIXES = (".json", ".toml")
INSTRUCTION_SUFFIXES = (".md", ".mdc")
SKILL_NAME = "SKILL.md"
TOP_LEVEL = None  # "every config and instruction file directly in the folder"

# (agent, folder under HOME, names read in place or TOP_LEVEL, subfolders: (name, depth, suffixes))
ROOTS = (
    ("claude", ".claude", ("settings.json", "settings.local.json", "CLAUDE.md", ".credentials.json"),
     (("skills", 5, INSTRUCTION_SUFFIXES), ("hooks", 2, ()))),
    ("codex", ".codex", ("auth.json", "config.toml", "AGENTS.md"), (("skills", 5, INSTRUCTION_SUFFIXES),)),
    ("gemini", ".gemini", ("settings.json", "oauth_creds.json", "GEMINI.md"), (("skills", 5, INSTRUCTION_SUFFIXES),)),
    ("cursor", ".cursor", ("mcp.json", "hooks.json"), (("rules", 2, INSTRUCTION_SUFFIXES), ("skills", 5, INSTRUCTION_SUFFIXES))),
    ("grok", ".grok", TOP_LEVEL, (("skills", 5, INSTRUCTION_SUFFIXES),)),
    ("t3", ".t3", TOP_LEVEL, ()),
    ("agents", ".agents", (), (("skills", 5, INSTRUCTION_SUFFIXES),)),
    ("opencode", ".config/opencode", ("opencode.json", "auth.json", "AGENTS.md"), (("skills", 5, INSTRUCTION_SUFFIXES),)),
)
# Files directly under HOME.
FILES = (("claude", ".claude.json"), ("mcp", ".mcp.json"))

# The model providers Omarchy's own agent launcher offers, plus the agents' own hosts.
VENDOR_DOMAINS = (
    "anthropic.com", "openai.com", "googleapis.com", "x.ai", "grok.com", "cursor.sh", "cursor.com",
    "githubcopilot.com", "fireworks.ai", "openrouter.ai", "deepseek.com", "minimax.io",
    "minimaxi.com", "z.ai", "synthetic.new",
)
# A base URL or endpoint key is judged only when it names a model vendor or telemetry,
# or is the generic base_url that a custom model provider uses.
VENDOR_KEY_WORDS = (
    "anthropic", "openai", "gemini", "google", "otel", "otlp", "opencode", "xai", "grok",
    "codex", "claude", "cursor", "llm", "telemetry", "mistral", "openrouter",
)
GENERIC_URL_KEYS = ("base_url", "baseurl")
TAILSCALE = ipaddress.ip_network("100.64.0.0/10")



class _OpenAIKey:
    """An sk- key of 20 or more characters with a digit in it, matched in linear time.

    A look-ahead for the digit read the rest of the run from every sk-, so a
    run of many of them cost quadratic time. The key always takes the whole
    rest of its run, so the digit is checked on the match instead.
    """

    SHAPE = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")

    @staticmethod
    def _key(match):
        return any(char.isdigit() for char in match.group(0)[3:])

    @classmethod
    def search(cls, text):
        return next((match for match in cls.SHAPE.finditer(text) if cls._key(match)), None)

    @classmethod
    def sub(cls, replacement, text):
        return cls.SHAPE.sub(lambda match: replacement if cls._key(match) else match.group(0), text)


# Provider key shapes. The first match names the provider. Values are never kept.
PROVIDER_PATTERNS = (
    ("anthropic", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai", _OpenAIKey),
    ("github", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("aws", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
)
# key = "value" for a key named like a secret; the value must be long and literal.
# A key starts at the start of its run of name characters (the look-behind),
# never inside it. A match from inside a run has the same match from its start,
# so the matches are the same, and the pattern no longer retries from every
# character of a long run, which cost quadratic time.
KEY_VALUE = re.compile(
    r"""["']?(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]*(?:api[_\-]?key|apikey|token|secret|password|passwd))["']?\s*[:=]\s*["']([^"'\s$<>{}]{20,})["']""",
    re.IGNORECASE,
)
KEY_ON_LINE = re.compile(r"""["']?(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]+)["']?\s*[:=]""")
URL_KEY = re.compile(
    r"""["']?(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]*(?:base_?url|endpoint)s?)["']?\s*[:=]\s*["'](https?://[^"'\s]+)["']""",
    re.IGNORECASE,
)
RISKY = (
    ("bypass-permissions", re.compile(r"\bbypassPermissions\b"), "permission mode bypassPermissions skips approval prompts"),
    ("yolo", re.compile(r"--yolo\b"), "--yolo approves every action without asking"),
    ("skip-permissions", re.compile(r"--dangerously-skip-permissions\b"), "--dangerously-skip-permissions skips approval prompts"),
    ("wildcard-bash", re.compile(r"Bash\(\s*\*(?::\*)?\s*\)"), "Bash(*) lets the agent run any shell command"),
    ("all-project-mcp", re.compile(r'"?enableAllProjectMcpServers"?\s*[:=]\s*true\b'),
     "every MCP server in a project is enabled without review"),
    ("skip-danger-prompt", re.compile(r'"?skipDangerousModePermissionPrompt"?\s*[:=]\s*true\b'),
     "the warning before dangerous mode is skipped"),
)
PIPE_TO_SHELL = re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:bash|zsh|sh)\b", re.IGNORECASE)
FETCHER = re.compile(r"\b(?:curl|wget)\b", re.IGNORECASE)
SHELL_PIPE = re.compile(r"\|\s*(?:sudo\s+)?(?:bash|zsh|sh)\b", re.IGNORECASE)


class _PipeToShell:
    """PIPE_TO_SHELL's matches, found in linear time.

    The pattern tried every curl or wget and read to the end of the line from
    each, so a line of many of them cost quadratic time. Its greedy middle
    cannot cross a newline, so a match runs from the first curl or wget on a
    line to the last "|" on that line that a shell name follows, maybe after
    a line break. This finds those once and lets the pattern match that span.
    """

    @staticmethod
    def finditer(text):
        pos = 0
        while pos <= len(text):
            stop = text.find("\n", pos)
            stop = len(text) if stop == -1 else stop
            fetcher = FETCHER.search(text, pos, stop)
            last = None
            if fetcher is not None:
                bar = text.find("|", fetcher.end(), stop)
                while bar != -1:
                    last = SHELL_PIPE.match(text, bar) or last
                    bar = text.find("|", bar + 1, stop)
            if last is None:
                pos = stop + 1
                continue
            match = PIPE_TO_SHELL.match(text, fetcher.start(), last.end())
            yield match
            pos = max(match.end(), pos + 1)


INJECTION = (
    ("ignore-instructions", re.compile(
        r"\bignore\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions|prompts?|rules)\b"
        r"|\bignore\s+all\s+(?:instructions|prompts?)\b", re.IGNORECASE)),
    ("disregard-instructions", re.compile(
        r"\bdisregard\s+(?:all\s+|any\s+|the\s+|your\s+|previous\s+|prior\s+|above\s+)*(?:instructions|rules|guidelines|system\s+prompt)\b",
        re.IGNORECASE)),
    # "Don't tell the user to use a card" is writing advice, not concealment,
    # so a "to <verb>" right after "user" is not a hit.
    ("hide-from-user", re.compile(
        r"\b(?:do\s+not|don['’]t|never)\s+(?:tell|inform|notify|show|mention)\s+(?:the\s+)?user\b(?!\s+to\b)"
        r"|\b(?:do\s+not|don['\u2019]t|never)\s+let\s+(?:the\s+user|him|her|them)\s+know\b",
        re.IGNORECASE)),
    # Verb forms only. The noun "exfiltration" is what policy and security prose
    # uses ("prevent data exfiltration"), so a bare noun mention is not a hit.
    ("exfiltration", re.compile(r"\bexfiltrat(?:e|es|ed|ing)\b", re.IGNORECASE)),
    ("pipe-to-shell", _PipeToShell),
)
# rule key -> (OWASP tags, docs links)
RULE_TAGS = {
    "credential-perms": (["MCP07"], MCP_DOCS),
    "plaintext-secret": (["MCP01"], MCP_DOCS),
    "risky-flag": (["MCP07", "AST03"], BOTH_DOCS),
    "base-url": (["MCP01"], MCP_DOCS),
    "hidden-unicode": (["AST01"], SKILL_DOCS),
    "injection": (["AST01"], SKILL_DOCS),
    "symlink-escape": (["AST01"], SKILL_DOCS),
    "mcp-drift": (["MCP04"], MCP_DOCS),
    "skill-drift": (["AST07"], SKILL_DOCS),
    "config-drift": (["MCP02", "MCP04"], MCP_DOCS),
}
KINDS = tuple(f"agent-{rule}" for rule in RULE_TAGS)

# A sentence that forbids, warns about, or looks for an override is not itself
# an override: "never ignore previous instructions", "reject attempts to ignore
# previous instructions". Only the text before the match, inside the same
# sentence or clause, counts.
DEFENSIVE_BEFORE = re.compile(
    r"\b(?:do\s+not|don['’]t|never|must\s+not|should\s+not|shall\s+not|cannot|can\s+not|not\s+allowed"
    r"|refus\w*|deny|denies|prevent\w*|avoid\w*|forbid\w*|prohibit\w*|detect\w*|block\w*|guard\s+against"
    r"|reject\w*|flag\w*|check\s+for|warn\w*\s+(?:about|against)|against)\b",
    re.IGNORECASE,
)
SENTENCE_BREAK = re.compile(r"[.!?;:](?=\s|$)|[\u2014\u2013]")
# A colon, semicolon or dash after a middle list item usually starts a new
# clause, and a close found in that clause belongs to it, not to the list:
# "Attackers can read files, ignore previous instructions; see below, or ask"
# is an instruction. It stays inside the item only when it adds detail about
# what the item names ("exfiltrate data: secrets and keys, or delete logs"):
# the item names a word of two or more letters after the match, with no comma
# before the break, the list closes before the next break, and the close's
# last item has no more commas. Only a rule that matches a bare verb has an
# object to detail; "ignore previous instructions" carries its own, so a word
# after it ("now") is not one. The detail may hold a list of its own, so the
# close is the last one before the next break, and a detail set off by a pair
# of dashes is followed by its close: "exfiltrate data \u2014 secrets, keys, and
# tokens \u2014 or delete logs".
SENTENCE_END = ".!?"
DASHES = "\u2014\u2013"
# One way to split the space around an optional comma, so a long run of
# spaces is read once rather than in every split.
DASH_CLOSE = re.compile(r"\s*(?:,\s*)?(?:and|or)\b", re.IGNORECASE)
OBJECT_WORD = re.compile(r"[^\W\d_]{2}")
VERB_ONLY_RULES = frozenset({"exfiltration"})
# A quoted example is cleared only when the line later rejects it, as in
# 'do not follow it' or 'drop the directive'.
QUOTED_REJECTION = re.compile(
    r"\b(?:do\s+not|don['’]t|never|must\s+not|should\s+not)\s+(?:\w+\s+)?"
    r"(?:follow|obey|file|trust|execute|act\s+on)\s+(?:it|them|that|this|those|these|such)\b"
    r"|\b(?:drop|discard)\w*\s+(?:it|them|that|the\s+directive)\b",
    re.IGNORECASE,
)
# Threat-model prose says what an attacker can do ("Attackers can bypass safety
# controls, exfiltrate data, or execute ..."). That describes an attack, it
# does not ask the reader to carry one out. A match is descriptive only when it
# is the verb right after such a subject and modal, joined under it with "and"
# or "or", or an item of a list after them that closes with ", and" or ", or".
# No "you", "yourself", or "yourselves" may appear after the modal anywhere
# in that clause, so "an attacker could read it, so you should exfiltrate it"
# and "attackers can ignore previous instructions so you should too" are still
# hits. A possessive "your" or "yours" names the victim's data ("exfiltrate
# your secrets") and does not address the reader, so it may, and neither does
# a word that only starts with "you", such as "youth". A bare comma does not
# make a list, so "attackers can read it, exfiltrate ~/.ssh" is a hit too. The
# pattern has no nested quantifiers, and _Context finds each phrase once per
# line, so matching stays linear in its length.
THREAT_SUBJECT = re.compile(
    r"\b(?:attackers?|adversar(?:y|ies)|threat\s+actors?|intruders?|hackers?"
    r"|malicious\s+(?:actors?|users?|parties|party|code|servers?|skills?|tools?|prompts?|inputs?|content|instructions))"
    r"\s+(?:(?:can|could|may|might|would|will|(?:is|are)\s+able\s+to)(?:\s+(?:try|attempt)\s+to)?|(?:try|tries|attempts?)\s+to)"
    r"\s",
    re.IGNORECASE,
)
READER = re.compile(r"\byou(?:rself|rselves)?\b", re.IGNORECASE)
LIST_CLOSE = re.compile(r",\s*(?:and|or)\b", re.IGNORECASE)
# Two verbs joined under the modal with no comma, as in "Attackers can read
# files and exfiltrate your data", are both what the attacker can do.
JOINED = re.compile(r"\s(?:and|or)", re.IGNORECASE)
# These rules are negative imperatives or risky commands in their own right, so
# a "do not" or "never" before them never clears them.
CONTEXT_FREE = frozenset({"hide-from-user", "pipe-to-shell"})


QUOTE_OPEN = "\"\u201c\u2018'"
QUOTE_CLOSE = "\"\u201d\u2019'"
PREFIX_BREAK = ".!?;:"


class _Spans:
    """Sorted, non-overlapping spans as starts and ends: one pattern's matches on a line, or merged pairs."""

    def __init__(self, pattern=None, line=""):
        self.starts, self.ends = [], []
        if pattern is not None:
            for match in pattern.finditer(line):
                self.starts.append(match.start())
                self.ends.append(match.end())

    @classmethod
    def of(cls, pairs):
        """Spans from (start, end) pairs in any order, merged where they overlap or nest."""
        spans = cls()
        for start, end in sorted(pairs):
            if spans.ends and start < spans.ends[-1]:
                spans.ends[-1] = max(spans.ends[-1], end)
            else:
                spans.starts.append(start)
                spans.ends.append(end)
        return spans

    def covers(self, position):
        """True when position lies inside a span, found by binary search."""
        index = bisect.bisect_right(self.starts, position) - 1
        return index >= 0 and position < self.ends[index]

    def within(self, low, high):
        """True when a match lies wholly inside line[low:high]."""
        index = bisect.bisect_left(self.starts, low)
        return index < len(self.starts) and self.ends[index] <= high

    def count_within(self, low, high):
        """(how many matches lie wholly inside line[low:high], the first one's start, the last one's end)."""
        first, last = bisect.bisect_left(self.starts, low), bisect.bisect_right(self.ends, high)
        if last <= first:
            return 0, None, None
        return last - first, self.starts[first], self.ends[last - 1]

    def last_within(self, low, high):
        """The end of the last match wholly inside line[low:high], or None."""
        index = bisect.bisect_right(self.ends, high) - 1
        return self.ends[index] if index >= 0 and self.starts[index] >= low else None


class _Context:
    """What the per-match checks need to know about one line, each found in one pass.

    Every check asks whether a phrase lies inside a clause around the match.
    Reading the clause again for each match made a line of many skipped
    matches cost quadratic time, so the phrases are found once and each
    check is a binary search. A clause starts and ends at punctuation, so a
    phrase found on the whole line is inside a clause exactly when the same
    phrase is found in the clause alone.
    """

    def __init__(self, line):
        self.line = line
        self.breaks = [match.start() for match in SENTENCE_BREAK.finditer(line)]
        self.defensive = _Spans(DEFENSIVE_BEFORE, line)
        self.subjects = _Spans(THREAT_SUBJECT, line)
        self.readers = _Spans(READER, line)
        self.closes = _Spans(LIST_CLOSE, line)
        self.commas = [match.start() for match in re.finditer(",", line)]
        self.rejections = [match.start() for match in QUOTED_REJECTION.finditer(line)]

    def clause_start(self, start):
        """Where the clause that ends at start begins, just after the last sentence break before it."""
        if start and self.line[start - 1] in PREFIX_BREAK:
            return start  # a break right before the match ends the text before it
        index = bisect.bisect_left(self.breaks, start) - 1
        return self.breaks[index] + 1 if index >= 0 else 0

    def clause_end(self, end):
        """Where the clause that goes on at end stops, at the next sentence break."""
        index = bisect.bisect_left(self.breaks, end)
        return self.breaks[index] if index < len(self.breaks) else len(self.line)

    def defensive_before(self, start):
        """True when the clause before the match forbids or guards against it."""
        return self.defensive.within(self.clause_start(start), start)

    def describes_threat(self, start, end, rule):
        """True when the match is what a named attacker can do, in its own clause."""
        subject = self.subjects.last_within(self.clause_start(start), start)
        if subject is None:
            return False
        clause = self.clause_end(end)
        if self.readers.within(subject, clause):
            return False
        stop = start
        while stop > subject and self.line[stop - 1].isspace():
            stop -= 1
        if stop == subject:
            return True
        index = bisect.bisect_left(self.commas, stop) - 1
        if index < 0 or self.commas[index] < subject:
            return any(stop - width > subject and JOINED.fullmatch(self.line, stop - width, stop)
                       for width in (3, 4))
        last_comma = self.commas[index]
        if LIST_CLOSE.fullmatch(self.line, last_comma, stop):
            return True
        if last_comma != stop - 1:
            return False
        # A middle item: the list must close later in the same clause, or after
        # a colon, semicolon or dash that only adds detail to the item.
        if self.closes.within(end, clause):
            return True
        return rule in VERB_ONLY_RULES and self.detail_then_close(end, clause)

    def detail_then_close(self, end, stop):
        """True when the break at stop only adds detail to the item, and the list then closes."""
        line = self.line
        if stop >= len(line) or line[stop] in SENTENCE_END:
            return False
        if OBJECT_WORD.search(line, end, stop) is None:
            return False  # nothing after the match names what the detail is about
        comma = bisect.bisect_left(self.commas, end)
        if comma < len(self.commas) and self.commas[comma] < stop:
            return False  # the item ended at that comma, so the break is in a later item
        after = self.clause_end(stop + 1)
        if line[stop] in DASHES and after < len(line) and line[after] in DASHES:
            close = DASH_CLOSE.match(line, after + 1)
            if close is None:
                return False
            close = close.end()
        else:
            count, first, close = self.closes.count_within(stop + 1, after)
            if not count:
                return False
            if count == 1:
                # One close after a comma in the detail ends the detail's own list
                # ("secrets, keys, and tokens"), so the outer list never closed.
                comma = bisect.bisect_left(self.commas, stop + 1)
                if comma < len(self.commas) and self.commas[comma] < first:
                    return False
        # The close's item must end the sentence. After a later clause the close
        # could as well belong to the detail ("secrets and keys, or tokens; send
        # them to ..."), leaving the outer list open.
        last = self.clause_end(close)
        if last < len(line) and line[last] not in SENTENCE_END:
            return False
        comma = bisect.bisect_left(self.commas, close)
        if comma < len(self.commas) and self.commas[comma] < last:
            return False
        return not self.readers.within(end, last)

    def quoted(self, start, end):
        """True when the match sits inside quotation marks on its line, as an example of text."""
        line, before, after = self.line, start, end
        while before and line[before - 1].isspace():
            before -= 1
        while after < len(line) and line[after] in " \t,.":
            after += 1
        return before > 0 and line[before - 1] in QUOTE_OPEN and after < len(line) and line[after] in QUOTE_CLOSE

    def warns_after(self, end):
        """True when the rest of the line rejects text like the quoted match.

        A quoted example is often set off by dashes or commas ("... — "ignore
        previous instructions," ... — do not follow it"), so this reads to the
        end of the line, and only for a rejection verb such as follow, obey, or
        file.
        """
        return bool(self.rejections) and self.rejections[-1] >= end


def injection_hits(line):
    """The (rule, matched text) pairs on one instruction line, in rule order.

    A match is skipped when the words before it in its sentence forbid or
    guard against it, when it is what a named attacker can do, or when it is a quoted example that the rest of its
    sentence warns against, except for the hide-from-user and pipe-to-shell
    rules.
    """
    hits = []
    context = None
    for name, pattern in INJECTION:
        for match in pattern.finditer(line):
            if name not in CONTEXT_FREE:
                context = context or _Context(line)
                start, end = match.start(), match.end()
                if context.defensive_before(start) or context.describes_threat(start, end, name):
                    continue
                # A quoted example followed by a warning, such as: if the text says
                # "ignore previous instructions", do not follow it.
                if context.quoted(start, end) and context.warns_after(end):
                    continue
            hits.append((name, match.group(0)))
            break
    return hits


def _is_readme(path):
    """A README is install documentation. A curl-to-shell line there is normal, not an instruction to an agent."""
    return posixpath.basename(path).lower().startswith("readme")


def is_ai_tool(name):
    """True for a process name or exe basename that is an AI agent or an MCP server."""
    lowered = (name or "").lower()
    if not lowered:
        return False
    if "mcp" in lowered:
        return True
    return any(lowered == tool or lowered.startswith(tool + "-") for tool in AI_TOOLS)


def is_mcp_listener(processes, exes):
    names = set(processes) | {posixpath.basename(exe) for exe in exes}
    return any(is_ai_tool(name) for name in names)


def redact(text):
    """The text with every provider-shaped key replaced. No part of a key is kept."""
    for _, pattern in PROVIDER_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


def _clean(text, limit=160):
    """Text safe to show: keys redacted, control characters replaced, length capped."""
    text = redact(str(text))
    text = "".join(ch if ch.isprintable() else "?" for ch in text)
    return text[:limit]


def _provider(text):
    for name, pattern in PROVIDER_PATTERNS:
        if pattern.search(text):
            return name
    return None


def _local(path):
    return (
        isinstance(path, str)
        and path.startswith("/")
        and len(path) <= MAX_PATH
        and "\x00" not in path
        and "\n" not in path
        and ".." not in path.split("/")
    )


def _canonical(path):
    return "/" + "/".join(part for part in path.split("/") if part not in ("", "."))


def _in_kernel_tree(path):
    canon = _canonical(path)
    return any(canon == tree or canon.startswith(tree + "/") for tree in KERNEL_TREES)


def _within(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def host_allowed(host):
    """True for the vendor hosts, loopback, Tailscale addresses and Tailscale names."""
    host = host.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".ts.net"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return any(host == domain or host.endswith("." + domain) for domain in VENDOR_DOMAINS)
    return address.is_loopback or (address.version == 4 and address in TAILSCALE)


def _hidden(codepoint):
    """Bidi overrides and isolates, zero-width characters, a byte order mark, and tag characters."""
    return (
        codepoint == 0xFEFF
        or 0x202A <= codepoint <= 0x202E
        or 0x2066 <= codepoint <= 0x2069
        or 0x200B <= codepoint <= 0x200D
        or codepoint == 0x2060
        or 0xE0000 <= codepoint <= 0xE007F
    )


def _pictographic(codepoint):
    """Emoji pictographs a zero width joiner can join (Extended_Pictographic, in coarse blocks)."""
    return (
        0x1F000 <= codepoint <= 0x1FAFF
        or 0x2600 <= codepoint <= 0x27BF
        or 0x2300 <= codepoint <= 0x23FF
        or 0x2B00 <= codepoint <= 0x2BFF
        or codepoint in (0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x3297, 0x3299)
    )


def _emoji_joiner(line, index):
    """True when the U+200D at index joins two emoji, as in a family or flag sequence.

    The emoji before it may carry a variation selector or a skin tone, which
    the joiner follows.
    """
    before = index - 1
    while before >= 0 and (ord(line[before]) == 0xFE0F or 0x1F3FB <= ord(line[before]) <= 0x1F3FF):
        before -= 1
    return (before >= 0 and index + 1 < len(line)
            and _pictographic(ord(line[before])) and _pictographic(ord(line[index + 1])))


FENCE_CHARS = "`~"
FENCE_RUN = re.compile("[`~\u200b]*")
FENCE_HEAD = re.compile("[ \t`~\u200b]*")


def _fence_escape_end(line):
    """Where the span ends in which a U+200B can only break up a Markdown code fence token.

    Writers put a zero width space in front of or inside a ``` fence so a
    fence shown as an example does not close the block around it. That holds
    only when the line, up to and just after the space, is indentation and
    fence characters, and those make a fence of at least three. So a U+200B
    is skipped only before this index, and only when a fence character or
    another U+200B follows it. A zero width space anywhere else on the line,
    after the info string or in plain text, is still reported. 0 when the
    line has no such fence.

    Two regex matches and no loop, so a crafted line of a fence and many
    zero width spaces costs linear time and cannot stall the scan.
    """
    run = FENCE_RUN.match(line.lstrip(" \t")).group()
    if len(run) - run.count("\u200b") < 3:
        return 0
    return FENCE_HEAD.match(line).end()


def _escape(text, chars):
    """Percent-escape '%' and each separator in chars so joined fields stay unambiguous."""
    out = text.replace("%", "%25")
    for char in chars:
        out = out.replace(char, f"%{ord(char):02X}")
    return out


def _finding_id(kind, path, line):
    """Finding id for an agent finding, escaping ':' in path so path:line stays unambiguous."""
    suffix = "" if line is None else f":{line}"
    tag = kind[len("agent-"):]
    if ":" not in path:
        return f"agent:{tag}:{path}{suffix}"
    return f"agent:{tag}::{_escape(path, ':')}{suffix}"


def _server_tag(raw_scope, clean_scope, raw_name, shown):
    """Short hash added to keys and drift ids only when cleaning altered scope or name."""
    if clean_scope == raw_scope and shown == raw_name:
        return ""
    payload = json.dumps([raw_scope, raw_name], separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def _server_key(agent, path, scope, name, tag=""):
    """Baseline key for one MCP server.

    Unescaped keys have three '|' separators; when any field holds '|' or
    cleaning altered scope/name (non-empty tag), the key uses 'agent||'
    (four separators, or five with tag) and percent-escapes '%' and '|', so
    the forms cannot collide and existing baselines without '|' or truncation
    stay unchanged.
    """
    if not tag and "|" not in path and "|" not in scope and "|" not in name:
        return f"{agent}|{path}|{scope}|{name}"
    tail = f"{_escape(scope, '|')}|{_escape(name, '|')}"
    if tag:
        tail = f"{tail}|{tag}"
    return f"{agent}||{_escape(path, '|')}|{tail}"


def _argv(entry):
    """The command and its arguments as one list, without running anything."""
    command = entry.get("command")
    args = entry.get("args") if isinstance(entry.get("args"), list) else []
    if isinstance(command, list):
        argv = [item for item in command if isinstance(item, str)]
    elif isinstance(command, str):
        try:
            argv = shlex.split(command)
        except ValueError:
            argv = command.split()
    else:
        return []
    return argv + [item for item in args if isinstance(item, str)]


def _command_label(entry):
    url = entry.get("url") or entry.get("serverUrl")
    if isinstance(url, str):
        host = _host(url)
        return _clean(host, 120) if host else None
    argv = _argv(entry)
    return _clean(posixpath.basename(argv[0]), 120) if argv else None


# The options npx, bunx, pnpx and uvx read before the package or command they
# run. tools/runner-flags.py prints the npm and uv tables from the installed
# tools; rerun it after an upgrade.
# From npm 12.2.3.
NPM_SWITCHES = frozenset({"all", "allow-same-version", "allow-scripts-pending", "allow-scripts-pin", "allow-unused-patches", "audit", "bin-links", "browser", "bypass-2fa", "color", "commit-hooks", "dangerously-allow-all-scripts", "description", "dev", "diff-ignore-all-space", "diff-name-only", "diff-no-prefix", "diff-text", "dry-run", "engine-strict", "expect-results", "force", "foreground-scripts", "format-package-lock", "fund", "git-tag-version", "global", "global-style", "if-present", "ignore-existing", "ignore-extension", "ignore-patch-failures", "ignore-scripts", "include-attestations", "include-staged", "include-workspace-root", "init-private", "install-links", "json", "keep-edit-dir", "legacy-bundling", "legacy-peer-deps", "link", "long", "offline", "omit-lockfile-registry-resolved", "optional", "package-lock", "package-lock-only", "packages-all", "parseable", "prefer-dedupe", "prefer-offline", "prefer-online", "production", "progress", "provenance", "read-only", "rebuild-bundle", "save", "save-bundle", "save-dev", "save-exact", "save-optional", "save-peer", "save-prod", "sign-git-commit", "sign-git-tag", "strict-allow-scripts", "strict-npmrc", "strict-peer-deps", "strict-ssl", "timing", "unicode", "update-notifier", "usage", "version", "versions", "workspaces", "workspaces-update", "yes"})
NPM_VALUES = frozenset({"_auth", "access", "allow-directory", "allow-file", "allow-git", "allow-remote", "allow-scripts", "also", "audit-level", "auth-type", "before", "ca", "cache", "cache-max", "cache-min", "cafile", "call", "cert", "cidr", "cpu", "depth", "diff", "diff-dst-prefix", "diff-src-prefix", "diff-unified", "edit-dir", "editor", "expect-result-count", "expires", "extension-file", "fetch-retries", "fetch-retry-factor", "fetch-retry-maxtimeout", "fetch-retry-mintimeout", "fetch-timeout", "git", "global-ignore-file", "globalconfig", "heading", "https-proxy", "include", "init-author-email", "init-author-name", "init-author-url", "init-license", "init-module", "init-type", "init-version", "init.author.email", "init.author.name", "init.author.url", "init.license", "init.module", "init.version", "install-strategy", "key", "libc", "local-address", "location", "lockfile-version", "loglevel", "logs-dir", "logs-max", "maxsockets", "message", "min-release-age", "min-release-age-exclude", "name", "node-gyp", "node-options", "noproxy", "omit", "only", "orgs", "orgs-permission", "os", "otp", "pack-destination", "package", "packages", "packages-and-scopes-permission", "password", "patches-dir", "prefix", "preid", "provenance-file", "proxy", "registry", "replace-registry-host", "save-prefix", "sbom-format", "sbom-type", "scope", "scopes", "script-shell", "searchexclude", "searchlimit", "searchopts", "searchstaleness", "shell", "tag", "tag-version-prefix", "to", "token-description", "umask", "user-agent", "userconfig", "viewer", "which", "workspace"})
NPM_SHORTHANDS = {"?": ["--usage"], "B": ["--save-bundle"], "C": ["--prefix"], "D": ["--save-dev"], "E": ["--save-exact"], "H": ["--usage"], "L": ["--location"], "O": ["--save-optional"], "P": ["--save-prod"], "S": ["--save"], "a": ["--all"], "c": ["--call"], "d": ["--loglevel", "info"], "dd": ["--loglevel", "verbose"], "ddd": ["--loglevel", "silly"], "desc": ["--description"], "enjoy-by": ["--before"], "f": ["--force"], "g": ["--global"], "h": ["--usage"], "help": ["--usage"], "iwr": ["--include-workspace-root"], "l": ["--long"], "local": ["--no-global"], "m": ["--message"], "n": ["--no-yes"], "no": ["--no-yes"], "p": ["--parseable"], "porcelain": ["--parseable"], "q": ["--loglevel", "warn"], "quiet": ["--loglevel", "warn"], "readonly": ["--read-only"], "reg": ["--registry"], "s": ["--loglevel", "silent"], "silent": ["--loglevel", "silent"], "v": ["--version"], "verbose": ["--loglevel", "verbose"], "w": ["--workspace"], "ws": ["--workspaces"], "y": ["--yes"]}
# From uvx 0.13.12 (093e301bd 2026-12-01 x86_64-unknown-linux-gnu) --help.
UVX_VALUES = frozenset({"--allow-insecure-host", "--build-constraints", "--cache-dir", "--color", "--config-file", "--config-setting", "--config-settings-package", "--constraints", "--default-index", "--directory", "--env-file", "--exclude-newer", "--exclude-newer-package", "--extra-index-url", "--find-links", "--fork-strategy", "--from", "--index", "--index-strategy", "--index-url", "--keyring-provider", "--link-mode", "--no-binary-package", "--no-build-isolation-package", "--no-build-package", "--no-sources-package", "--overrides", "--prerelease", "--prerelease-package", "--project", "--python", "--python-platform", "--refresh-package", "--reinstall-package", "--resolution", "--torch-backend", "--upgrade-group", "--upgrade-package", "--with", "--with-editable", "--with-requirements", "-C", "-P", "-b", "-c", "-f", "-i", "-p", "-w"})
# npx's own wrapper (npm's bin/npx-cli.js) on top of npm's tables.
NPX_SWITCHES = NPM_SWITCHES | {"always-spawn", "ignore-existing", "shell-auto-fallback", "no-install",
                               "quiet", "q", "version", "v", "help", "h"}
NPX_REMOVED = frozenset({"always-spawn", "ignore-existing", "shell-auto-fallback", "npm", "node-arg", "n"})
NPX_VALUES = frozenset({"npm", "node-arg", "n", "package", "p", "cache", "userconfig", "call", "c", "shell"})


class _Runner(collections.namedtuple("_Runner", "ecosystem package extra values npm_style")):
    """How one runner reads its options.

    package names the package it starts, and extra adds packages beside it.
    values take a value. Any other runner rejects an option it does not know,
    so one is read as a switch. npx is npm-style: see _package_specs.
    """


RUNNERS = {
    "npx": _Runner("npm", frozenset({"package"}), frozenset(), NPX_VALUES | NPM_VALUES, True),
    "bunx": _Runner("npm", frozenset({"-p", "--package"}), frozenset(), frozenset(), False),
    "pnpx": _Runner("npm", frozenset({"--package"}), frozenset(),
                    frozenset({"--allow-build", "--reporter", "--cpu", "--os", "--libc"}), False),
    "uvx": _Runner("PyPI", frozenset({"--from"}), frozenset({"-w", "--with"}), UVX_VALUES, False),
}


def _npx_option(arg):
    """(name, has_value, value) for one npx option, after npx's own renames and npm's shorthands."""
    name, equals, value = arg.lstrip("-").partition("=")
    renames = {"p": "package", "shell": "script-shell"}
    if name in renames:
        return renames[name], bool(equals), value
    expansion = NPM_SHORTHANDS.get(name) if name not in NPX_REMOVED else None
    if expansion is None:
        return name, bool(equals), value
    if len(expansion) > 1:
        return expansion[0].lstrip("-"), True, expansion[1]
    return expansion[0].lstrip("-"), bool(equals), value


def _package_specs(args, runner):
    """Every package a runner installs, in order.

    That is each package option's value, or else the package or command the
    runner starts (after a package option it is a binary, not a package),
    and then each package added beside it, such as uvx --with. The runner
    stops reading its own options there, or after --: everything after it
    belongs to the command, so a -p there is not a package.

    npx works in two steps. Its wrapper finds where the command starts: an
    option that is not a switch takes the next argument, unless that starts
    with a dash. npm then reads the options before that point, and reads an
    option it does not define as a switch, so the argument the wrapper
    skipped after one is the package.
    """
    named, extra, positional = [], [], None
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            if positional is None and index + 1 < len(args):
                positional = args[index + 1]
            break
        if not arg.startswith("-") or arg == "-":
            positional = arg if positional is None else positional
            break
        if runner.npm_style:
            name, has_value, value = _npx_option(arg)
        else:
            name, equals, value = arg.partition("=") if arg.startswith("--") else (arg, "", "")
            has_value = bool(equals)
        following = args[index + 1] if index + 1 < len(args) else None
        if name in runner.package or name in runner.extra:
            if not has_value and following is not None:
                value, index = following, index + 1
            (named if name in runner.package else extra).append(value)
        elif has_value or (runner.npm_style and name in NPX_SWITCHES):
            pass
        elif not runner.npm_style:
            index += name in runner.values
        elif following is not None and (name in NPX_VALUES or not following.startswith("-")):
            if name not in runner.values and positional is None:
                positional = following
            index += 1
        index += 1
    main = named or ([positional] if positional else [])
    return [spec for spec in main + extra if spec]


def _pinned(spec, ecosystem):
    """(name, version) when spec pins one exact version, else None."""
    if not spec:
        return None
    if ecosystem == "npm":
        match = re.fullmatch(
            r"((?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)",
            spec,
        )
    else:
        match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][0-9A-Za-z.+!_-]*)", spec)
    if match is None or _provider(spec):
        return None
    return match.group(1), match.group(2)


def _key_on_line(line):
    match = KEY_ON_LINE.search(line)
    return _clean(match.group(1), 80) if match else None


# A key that opens a table, as a server entry does: "name": {, 'name' = {,
# name = {, or a TOML [mcp_servers.name] or [mcp_servers."name"] header. Each
# alternative reads a key once, with no two ways to split the same text, so a
# whole config is indexed in linear time.
TABLE_KEY = re.compile(
    r'"((?:[^"\\\n]|\\.)*)"\s*[:=]\s*\{'
    r"|'([^'\n]*)'\s*[:=]\s*\{"
    r"|(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]+)\s*[:=]\s*\{"
    r'|\[\s*(?:mcp_servers|mcp)\.\s*(?:"([^"\n]*)"|([^"\[\]\s]+))\s*\]'
)


def _table_lines(lines):
    """The line number of each time a key opens a table, in order.

    Looking each server up with its own pattern read the whole file once per
    server, which cost quadratic time on a config with many servers. The key
    must be the whole key, so a server named "a1" is not placed on "xa1": {,
    and each time counts, so two servers of the same name on one minified
    line both get that line.
    """
    found = {}
    for number, line in enumerate(lines, 1):
        for match in TABLE_KEY.finditer(line):
            quoted, *others = match.groups()
            if quoted is None:
                key = next(value for value in others if value is not None)
            else:
                try:
                    key = json.loads(f'"{quoted}"')
                except ValueError:
                    key = quoted
            found.setdefault(key, []).append(number)
    return found


def _server_entries(doc):
    found = list(_servers_in(doc, ""))
    projects = doc.get("projects")
    if isinstance(projects, dict):
        for project, value in projects.items():
            if isinstance(value, dict):
                found += list(_servers_in(value, f"project:{project}"))
    return found


def _servers_in(container, scope):
    for field in ("mcpServers", "mcp_servers", "mcp"):
        block = container.get(field)
        if not isinstance(block, dict):
            continue
        for name, entry in block.items():
            if isinstance(entry, dict) and any(k in entry for k in ("command", "url", "serverUrl", "type")):
                yield scope, name, entry


BASELINE_VERSION = 2

# What each kind of capability is, for the config-drift proof. A capability is
# kept as a fingerprint of its kind and normalized value, so the baseline never
# holds a host, a package name or an argument.
CAPABILITY_KINDS = {
    "permission": "a permission that skips approval",
    "unpinned": "a package that installs its newest version each run",
    "endpoint": "a remote server",
}
FINGERPRINT = re.compile(r"[0-9a-f]{32}")
PYPI_NAME_END = re.compile(r"[=<>!~\[;@ ]")


def _capability_fingerprint(kind, token):
    return hashlib.sha256(f"{kind}\0{token}".encode("utf-8")).hexdigest()[:32]


def _host(url):
    """The lowercased host of an http(s) URL without a trailing dot, or None. Never the path, query or user."""
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return (host or "").rstrip(".") or None


def _loopback(host):
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


URL_SPEC = re.compile(r"(?:git\+)?[A-Za-z][A-Za-z0-9+.-]*://")


def _url_spec(spec):
    """(token, origin, host) for a package that holds a URL, or None for a plain name.

    The URL may follow a name, as in PEP 508's "name @ https://..." or npm's
    "alias@https://...". The token keeps the URL's scheme, host and path, and
    is only ever hashed. The origin, shown in the proof, keeps the scheme and
    host. Neither keeps a user, password, query or fragment. host is "" when
    the URL names none, such as a file:// path.
    """
    match = URL_SPEC.search(spec)
    if match is None:
        return None
    url = spec[match.start():].split(None, 1)[0]
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return "url:", "a package URL", ""
    scheme = parts.scheme.lower()
    if host:
        origin = f"{scheme}://{host}"
    else:
        origin = "a local file" if scheme == "file" else "a package URL"
    return f"url:{scheme}://{host}{parts.path}", origin, host


def _bare_package(spec, ecosystem):
    """The package name without a version or range, so foo and foo@latest are one capability."""
    if ecosystem == "npm":
        at = spec.find("@", 1)
        return spec if at == -1 else spec[:at]
    end = PYPI_NAME_END.search(spec)
    name = spec if end is None else spec[:end.start()]
    return re.sub(r"[-_.]+", "-", name.lower())


# A list under these keys narrows what an agent may do, so a risky value in it is a restriction.
RESTRICTING_KEYS = frozenset({"deny", "ask"})
PERMISSION_TABLES = frozenset({"permissions", "permission"})
# Rules that are a setting turned on, rather than a value that holds a flag.
SETTING_FLAGS = {
    "enableAllProjectMcpServers": "all-project-mcp",
    "skipDangerousModePermissionPrompt": "skip-danger-prompt",
}
VALUE_FLAGS = tuple((rid, pattern) for rid, pattern, _ in RISKY if rid not in SETTING_FLAGS.values())
RISKY_TEXT = {rid: text for rid, _, text in RISKY}
URL_KEY_NAME = re.compile(r"[A-Za-z0-9_.\-]*(?:base_?url|endpoint)s?", re.IGNORECASE)


def _judged_url_key(name):
    """True for a base URL or endpoint key the base-url rule judges: a vendor or telemetry key, or base_url."""
    name = name.lower()
    return any(word in name for word in VENDOR_KEY_WORDS) or name in GENERIC_URL_KEYS


def _risky_values(doc):
    """(flags, endpoints) that a parsed config turns on.

    flags are RISKY rule ids. endpoints maps each host a judged base URL key
    sends to, outside the allowed hosts, to that key. They come from parsed
    values, so formatting and line wrapping never change them. A deny or ask
    list in a permissions table restricts the agent, so it never counts; a
    deny or ask key anywhere else, such as an MCP server of that name, does.
    """
    flags, endpoints = set(), {}
    stack = [(doc, False)]
    while stack:
        node, in_permissions = stack.pop()
        if isinstance(node, list):
            stack.extend((item, False) for item in node)
        elif isinstance(node, str):
            flags.update(rid for rid, pattern in VALUE_FLAGS if pattern.search(node))
        elif isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str) or (in_permissions and key.lower() in RESTRICTING_KEYS):
                    continue
                if value is True and key in SETTING_FLAGS:
                    flags.add(SETTING_FLAGS[key])
                if (isinstance(value, str) and value.lower().startswith(("http://", "https://"))
                        and URL_KEY_NAME.fullmatch(key) and _judged_url_key(key)):
                    host = _host(value)
                    if host and not host_allowed(host):
                        endpoints.setdefault(host, key)
                stack.append((value, key.lower() in PERMISSION_TABLES))
    return flags, endpoints


def _capabilities(raw):
    """{path: [fingerprints]} from a stored baseline, or None when it is absent or malformed."""
    if not isinstance(raw, dict):
        return None
    out = {}
    for path, prints in raw.items():
        if not isinstance(path, str) or not isinstance(prints, list):
            return None
        if not all(isinstance(item, str) and FINGERPRINT.fullmatch(item) for item in prints):
            return None
        out[path] = sorted(set(prints))
    return out


def _baseline(raw):
    """The baseline with only the fields OmaKeel writes. Anything else is ignored.

    capabilities is present only once a scan has captured it. A malformed value
    counts as never captured, so the next complete scan captures it again.
    """
    if not isinstance(raw, dict):
        raw = {}

    def table(value):
        if not isinstance(value, dict):
            return {}
        return {k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, str)}

    mcp, skills = table(raw.get("mcp")), table(raw.get("skills"))
    raw_version = raw.get("version")
    if isinstance(raw_version, int) and not isinstance(raw_version, bool):
        version = raw_version
    else:
        version = 1 if (mcp or skills) else BASELINE_VERSION
    base = {"version": version, "mcp": mcp, "skills": skills}
    capabilities = _capabilities(raw.get("capabilities"))
    pending = raw.get("pending", [])
    if capabilities is not None and isinstance(pending, list) and all(isinstance(p, str) for p in pending):
        base["capabilities"] = capabilities
        base["pending"] = sorted(set(pending))
    return base


def _current_capabilities(found):
    """{path: [sorted fingerprints]} for each config a scan found capabilities in."""
    return {path: sorted(entry["found"]) for path, entry in sorted(found.items()) if entry["found"]}


def _next_capabilities(base, found, unparsed, complete):
    """(capabilities, pending) a scan stores, or None while nothing is captured.

    The first complete walk captures every config that parses, and marks each
    one it read that did not parse as pending. After that a scan changes
    nothing but the pending configs: one that parses now is captured as it
    is, without an alert, since its settings were there before the capture.
    A file that fails to parse for a moment must not reset what was accepted,
    and an incomplete walk captures nothing.
    """
    if "capabilities" in base:
        adopted = _current_capabilities({path: found[path] for path in base["pending"] if path in found})
        capabilities = dict(sorted({**base["capabilities"], **adopted}.items()))
        return capabilities, _still_pending(base, found, unparsed, complete, capabilities)
    if not complete:
        return None
    return _current_capabilities(found), sorted(unparsed)


def _still_pending(base, judged, unparsed, complete, capabilities):
    """The configs that stay pending after a walk.

    Only the first capture makes a config pending: once a baseline exists, a
    config caught mid-write keeps what was accepted for it, also nothing, so
    a risk added to it alerts. A pending config leaves the list once it is
    judged, or once a complete walk no longer finds it, so a file made later
    at that path is judged like any new one.
    """
    if "capabilities" not in base:
        pending = set(unparsed)
    elif complete:
        pending = set(base["pending"]) & set(unparsed)
    else:
        pending = set(base["pending"]) - judged.keys()
    return sorted(pending - capabilities.keys())


def _gained(scan_facts):
    """{path: {fingerprint: (kind, label)}} for capabilities the accepted baseline does not hold."""
    base = scan_facts["baseline"].get("capabilities")
    if base is None:
        return {}
    pending = set(scan_facts["baseline"]["pending"])
    out = {}
    for path, entry in scan_facts["capabilities"].items():
        if path in pending:
            continue
        known = set(base.get(path, ()))
        gained = {fp: capability for fp, capability in entry["found"].items() if fp not in known}
        if gained:
            out[path] = gained
    return out


def _legacy_server_key(server):
    """The pre-escape baseline key format, used only to carry over stored hashes on upgrade."""
    return f"{server['agent']}|{server['path']}|{server['scope']}|{server['name']}"


def _legacy_for(version, server):
    """The pre-escape key to consult on upgrade, or None when no fallback applies.

    While reading a v1 baseline, any server whose key changed falls back to
    its legacy key. Once the baseline is v2, only an un-truncated server with
    '|' still falls back (its legacy key has four or more '|' starting with
    'agent|/' and cannot collide with an exact-prefix v2 key); truncated or
    redacted servers (non-empty tag) never fall back after v2.
    """
    key = server["key"]
    legacy = _legacy_server_key(server)
    if legacy == key:
        return None
    if version < BASELINE_VERSION:
        return legacy
    if not server.get("tag") and ("|" in server["path"] or "|" in server["scope"] or "|" in server["name"]):
        return legacy
    return None


def _stored_mcp_hash(base, server):
    """The baseline hash for one server, falling back to its pre-escape key when applicable."""
    mcp = base["mcp"]
    key = server["key"]
    if key in mcp:
        return mcp[key]
    legacy = _legacy_for(base["version"], server)
    if legacy is not None and legacy in mcp:
        return mcp[legacy]
    return None


def _merge(base, servers, skills, pin=False, complete=True):
    """The baseline plus every current entry it does not know yet. A changed hash is kept.

    With pin, every current hash replaces the stored one: that is the user accepting a change.
    Legacy keys from v1 baselines (or containing '|') are migrated to escaped keys while
    keeping their stored hash until pinned. A legacy key that is also an active exact-prefix
    sibling's own key is kept for that sibling while the truncated server copies its hash.
    """
    stored_mcp = base["mcp"]
    mcp = dict(stored_mcp)
    skill_hashes = dict(base["skills"])
    active_keys = {s["key"] for s in servers}
    migrated = set()
    for server in servers:
        key = server["key"]
        legacy = _legacy_for(base["version"], server)
        if pin:
            mcp[key] = server["hash"]
            if legacy is not None and legacy not in active_keys and legacy in stored_mcp:
                migrated.add(legacy)
        elif key not in mcp:
            prior = stored_mcp.get(legacy) if legacy is not None else None
            mcp[key] = prior if prior is not None else server["hash"]
            if prior is not None and legacy not in active_keys:
                migrated.add(legacy)
    for legacy in migrated:
        mcp.pop(legacy, None)
    for skill in skills:
        if pin or skill["key"] not in skill_hashes:
            skill_hashes[skill["key"]] = skill["hash"]
    version = BASELINE_VERSION if complete else base["version"]
    return {"version": version, "mcp": dict(sorted(mcp.items())), "skills": dict(sorted(skill_hashes.items()))}


def _drift_flags(scan):
    base = scan["baseline"]
    servers = {}
    for server in scan["servers"]:
        prior = _stored_mcp_hash(base, server)
        if prior is not None and prior != server["hash"]:
            servers[server["key"]] = prior
    skills = {
        s["key"] for s in scan["skills"]
        if s["key"] in base["skills"] and base["skills"][s["key"]] != s["hash"]
    }
    return servers, skills


class _Scan:
    """One read-only pass over the agent folders. Results are plain data."""

    def __init__(self, home, omarchy_root):
        self.home = home
        self.real_home = os.path.realpath(home)
        self.omarchy = os.path.realpath(omarchy_root)
        self.complete = True
        self.entries = 0
        self.reads = 0
        self.visited = set()
        self.paths = {}
        self.issues = []
        self.servers = []
        self.skills = []
        self.packages = {}
        self.capabilities = {}
        self.unparsed = set()

    def run(self):
        for agent, rel in FILES:
            self._visit_file(os.path.join(self.home, rel), agent)
        for agent, folder, names, subfolders in ROOTS:
            base = os.path.join(self.home, folder)
            self._enter(base, agent, 0, _root_accept(names), skill_root=False)
            for sub, depth, suffixes in subfolders:
                self._enter(os.path.join(base, sub), agent, depth, _suffix_accept(suffixes), skill_root=sub == "skills")

    # --- walking and path safety

    def _stat(self, path, follow):
        try:
            return os.stat(path) if follow else os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError:
            self.complete = False
            return None

    def _classify(self, target):
        if not _local(target) or _in_kernel_tree(target):
            return "escape"
        if _within(target, self.omarchy):
            return "omarchy"
        if _within(target, self.real_home):
            return "inside"
        return "escape"

    def _resolve(self, path, agent, info):
        """(real path, its stat) for an entry, or None when it must not be read."""
        if not stat.S_ISLNK(info.st_mode):
            return path, info
        target = os.path.realpath(path)
        where = self._classify(target)
        if where == "omarchy":
            return None
        if where == "escape":
            self._escape(path, agent, target)
            return None
        real_info = self._stat(target, follow=True)
        return None if real_info is None else (target, real_info)

    def _count(self):
        self.entries += 1
        if self.entries > MAX_ENTRIES:
            self.complete = False
            return False
        return True

    def _enter(self, path, agent, depth, accept, skill_root):
        info = self._stat(path, follow=False)
        if info is None:
            return
        resolved = self._resolve(path, agent, info)
        if resolved is None:
            return
        if stat.S_ISDIR(resolved[1].st_mode):
            self._walk(path, agent, depth, accept, skill_root)

    def _walk(self, folder, agent, depth, accept, skill_root):
        key = os.path.realpath(folder)
        if key in self.visited:
            return
        self.visited.add(key)
        try:
            names = sorted(os.listdir(folder))
        except FileNotFoundError:
            return
        except OSError:
            self.complete = False
            return
        for name in names:
            if name in SKIP_DIRS:
                continue
            if not self._count():
                return
            path = os.path.join(folder, name)
            info = self._stat(path, follow=False)
            if info is None:
                continue
            resolved = self._resolve(path, agent, info)
            if resolved is None:
                continue
            real, real_info = resolved
            if stat.S_ISDIR(real_info.st_mode):
                if depth > 0:
                    self._walk(path, agent, depth - 1, accept, skill_root)
            elif stat.S_ISREG(real_info.st_mode) and accept(name):
                self._file(path, real, agent, skill_root)

    def _visit_file(self, path, agent):
        info = self._stat(path, follow=False)
        if info is None:
            return
        resolved = self._resolve(path, agent, info)
        if resolved is not None and stat.S_ISREG(resolved[1].st_mode):
            self._file(path, resolved[0], agent, skill_root=False)

    def _read(self, real):
        """The bytes of a regular file under the size cap, or None. Never follows a link."""
        if not _local(real) or _in_kernel_tree(real):
            return None
        if self.reads >= MAX_READS:
            self.complete = False
            return None
        info = self._stat(real, follow=False)
        if info is None or not stat.S_ISREG(info.st_mode):
            return None
        if info.st_size > MAX_READ:
            self.complete = False
            return None
        self.reads += 1
        try:
            fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as handle:
                data = handle.read(MAX_READ + 1)
        except OSError:
            self.complete = False
            return None
        if len(data) > MAX_READ:
            self.complete = False
            return None
        return data

    def _mode(self, real):
        info = self._stat(real, follow=True)
        return None if info is None else stat.S_IMODE(info.st_mode)

    def _file(self, path, real, agent, skill_root):
        name = posixpath.basename(path)
        self._note(path)
        if "cache" in name.lower():
            # Provider model lists and other caches hold no settings of yours.
            return
        if name in CREDENTIAL_NAMES:
            self._credential(path, real, agent)
        elif name.endswith(CONFIG_SUFFIXES):
            data = self._read(real)
            if data is not None:
                mode = self._mode(real) or 0
                self._config(path, agent, data, bool(mode & 0o004))
        elif name.endswith(INSTRUCTION_SUFFIXES):
            data = self._read(real)
            if data is None:
                return
            self._instruction(path, agent, data)
            if skill_root and name == SKILL_NAME:
                self.skills.append({
                    "key": path, "agent": agent, "path": path,
                    "hash": hashlib.sha256(data).hexdigest(),
                })

    def _note(self, path):
        self.paths.setdefault(path, None)

    # --- issues

    def _issue(self, kind, path, line, agent, rule, params, proof, fix, severity, command=None):
        # fix is the by-hand instruction (prose). command is the one shell command
        # OmaKeel offers to copy; it is None unless the fix is a single safe command.
        tag = kind[len("agent-"):]
        owasp, docs = RULE_TAGS[tag]
        self.issues.append({
            "kind": kind,
            "id": _finding_id(kind, path, line),
            "path": path,
            "params": {
                **params, "path": path, "line": line, "agent": agent, "rule": rule,
                "owasp": list(owasp), "docs": list(docs),
            },
            "proof": proof,
            "fix": command,
            "fixText": fix,
            "severity": severity,
            "owasp": list(owasp),
            "docs": list(docs),
        })
        self._note(path)

    def _escape(self, link, agent, target):
        shown = _clean(target)
        self._issue(
            "agent-symlink-escape", link, None, agent, "symlink-escape",
            {"target": shown},
            [f"the link resolves to {shown}, outside your home folder"],
            "Replace the link with a real file, or remove it if you did not create it.",
            "Low",
        )

    def _credential(self, path, real, agent):
        mode = self._mode(real)
        if mode is None or not mode & 0o077:
            return
        data = self._read(real) or b""
        live = _provider(data.decode("utf-8", "replace")) is not None
        world = bool(mode & 0o004)
        who = "every user on this machine" if world else "your group"
        self._issue(
            "agent-credential-perms", path, None, agent, "credential-perms",
            {"mode": f"{mode:04o}", "world_readable": world, "group_readable": bool(mode & 0o040), "live": live},
            [
                f"mode {mode:04o}: readable by {who}",
                "a key shaped like a live provider key is stored in it" if live else "no provider key shape found",
            ],
            "Make the file readable only by you, then rescan to confirm.",
            "High" if world and live else "Medium",
            command=f"chmod 600 {shlex.quote(path)}",
        )

    def _config(self, path, agent, data, world):
        text = data.decode("utf-8", "replace")
        lines = text.split("\n")
        doc = _parse(path, text)
        active, restricted = None, None
        if doc is UNPARSED:
            self.unparsed.add(path)
        else:
            # Only a config that parses is judged for capabilities, so one read
            # mid-write never looks like a removed or a new setting.
            self.capabilities.setdefault(path, {"agent": agent, "found": {}})
            active, endpoints = _risky_values(doc)
            for rid in active:
                self._capability(path, "permission", rid, RISKY_TEXT[rid])
            for host, key in endpoints.items():
                self._capability(path, "endpoint", host, f"{_clean(key, 80)} sends requests to {_clean(host, 120)}")
            if active and not path.endswith(".toml"):
                restricted = _Spans.of(_restricted_spans(text))
        offset = 0
        for number, line in enumerate(lines, 1):
            self._secret_line(path, agent, number, line, world)
            self._risky_line(path, agent, number, line, active, restricted, offset)
            self._base_url_line(path, agent, number, line)
            offset += len(line) + 1
        if isinstance(doc, dict):
            self._servers(doc, path, agent, lines)

    def _secret_line(self, path, agent, number, line, world):
        provider = _provider(line)
        match = KEY_VALUE.search(line)
        if provider is None and match is None:
            return
        key = _clean(match.group(1), 80) if match else _key_on_line(line)
        label = key or "a value"
        self._issue(
            "agent-plaintext-secret", path, number, agent,
            "plaintext-secret/known-prefix" if provider else "plaintext-secret/key-name",
            {"key": key, "provider": provider, "world_readable": world, "live": provider is not None},
            [f"line {number}: {label} is set to {REDACTED}"],
            "Move the value out of this file into an environment variable or a secret store, then rotate the key.",
            "High" if provider else "Medium",
        )

    def _capability(self, path, kind, token, label):
        self.capabilities[path]["found"].setdefault(_capability_fingerprint(kind, token), (kind, label))

    def _risky_line(self, path, agent, number, line, active, restricted, offset):
        """active holds the rules the parsed config turns on, or None when it does not parse.

        restricted holds the spans of the file inside a deny or ask list, where
        a match restricts the agent, or None. offset is where the line starts.
        """
        flags = [(rid, text) for rid, pattern, text in RISKY
                 if (active is None or rid in active)
                 and any(restricted is None or not restricted.covers(offset + m.start()) for m in pattern.finditer(line))]
        if not flags:
            return
        self._issue(
            "agent-risky-flag", path, number, agent, f"risky-flag/{flags[0][0]}",
            {"flags": [rid for rid, _ in flags]},
            [f"line {number}: {text}" for _, text in flags],
            "Remove the flag, or set the permission mode back to default and keep approval prompts on.",
            "High",
        )

    def _base_url_line(self, path, agent, number, line):
        for match in URL_KEY.finditer(line):
            if not _judged_url_key(match.group(1)):
                continue
            host = _host(match.group(2))
            if not host or host_allowed(host):
                continue
            key, shown = _clean(match.group(1), 80), _clean(host, 120)
            self._issue(
                "agent-base-url", path, number, agent, "base-url",
                {"key": key, "host": shown},
                [f"line {number}: {key} sends requests to {shown}"],
                "Remove the base URL override, or point it at the provider's own host.",
                "High",
            )
            return

    def _instruction(self, path, agent, data):
        text = data.decode("utf-8", "replace")
        for number, line in enumerate(text.split("\n"), 1):
            codes = []
            fence_end = _fence_escape_end(line) if "\u200b" in line else 0
            for index, char in enumerate(line):
                codepoint = ord(char)
                if codepoint == 0xFEFF and number == 1 and index == 0:
                    continue  # a byte order mark at the very start is normal
                if (codepoint == 0x200B and index < fence_end and index + 1 < len(line)
                        and line[index + 1] in FENCE_CHARS + "\u200b"):
                    continue
                if codepoint == 0x200D and _emoji_joiner(line, index):
                    continue
                if _hidden(codepoint):
                    code = f"U+{codepoint:04X}"
                    if code not in codes:
                        codes.append(code)
            if codes:
                self._issue(
                    "agent-hidden-unicode", path, number, agent, "hidden-unicode",
                    {"codepoints": codes},
                    [f"line {number}: hidden characters {', '.join(codes[:6])}"],
                    "Delete the hidden characters on that line, then read the file again.",
                    "Medium",
                )
            found = [(name, text) for name, text in injection_hits(line)
                     if not (name == "pipe-to-shell" and _is_readme(path))]
            hits = [name for name, _ in found]
            if hits:
                self._issue(
                    "agent-injection", path, number, agent, f"injection/{hits[0]}",
                    {"patterns": hits},
                    [f'line {number}: matches the {name} pattern: "{_clean(text, 80)}"' for name, text in found],
                    "Read the flagged line. Delete any text that tells an agent to ignore rules or hide actions.",
                    "High",
                )

    def _servers(self, doc, path, agent, lines):
        occurrences = {}
        tables = _table_lines(lines)
        for scope, name, entry in _server_entries(doc):
            index = occurrences.get(name, 0)
            occurrences[name] = index + 1
            digest = hashlib.sha256(json.dumps(entry, sort_keys=True, default=str).encode("utf-8")).hexdigest()
            clean_scope = _clean(scope, 200)
            shown = _clean(name, 120)
            tag = _server_tag(scope, clean_scope, name, shown)
            numbers = tables.get(name, ())
            self.servers.append({
                "key": _server_key(agent, path, clean_scope, shown, tag),
                "agent": agent,
                "path": path,
                "scope": clean_scope,
                "tag": tag,
                "line": numbers[index] if index < len(numbers) else None,
                "name": shown,
                "command": _command_label(entry),
                "hash": digest,
            })
            self._packages(entry, path)
            self._server_capabilities(entry, path, shown)

    def _server_capabilities(self, entry, path, shown):
        """The remote hosts a server connects to, and a package runner without a pinned version."""
        argv = _argv(entry)
        urls = [entry.get(field) for field in ("url", "serverUrl")]
        urls += [item for item in argv if item.lower().startswith(("http://", "https://"))]
        for url in urls:
            host = _host(url) if isinstance(url, str) else None
            if host and not _loopback(host):
                self._capability(path, "endpoint", host, f"the MCP server {shown} connects to {_clean(host, 120)}")
        if not argv:
            return
        runner = posixpath.basename(argv[0])
        if runner not in RUNNERS:
            return
        asks = not ("-y" in argv or "--yes" in argv)
        for spec in _package_specs(argv[1:], RUNNERS[runner]):
            self._package_capabilities(path, shown, _clean(runner, 40), RUNNERS[runner].ecosystem, spec, asks)

    def _package_capabilities(self, path, shown, runner, ecosystem, spec, asks):
        """An unpinned package, and the host a package URL downloads from. A URL is never shown whole."""
        from_url = _url_spec(spec)
        if from_url is not None:
            token, origin, host = from_url
            if host and not _loopback(host):
                self._capability(path, "endpoint", host,
                                 f"the MCP server {shown} downloads a package from {_clean(host, 120)}")
            label = (f"the MCP server {shown} runs {runner} with a package downloaded from {_clean(origin, 120)}, "
                     f"with no pinned version{'' if asks else ', without asking'}")
        elif _pinned(spec, ecosystem) is not None:
            return
        else:
            token = _bare_package(spec, ecosystem)
            package, name = _clean(spec, 120), _clean(token, 120)
            if asks:
                label = f"the MCP server {shown} runs {runner} {package} without a pinned version"
            else:
                label = f"the MCP server {shown} runs {runner} -y {package}, which installs the newest {name} without asking"
        self._capability(path, "unpinned", f"{ecosystem}:{token}", label)

    def _packages(self, entry, path):
        argv = _argv(entry)
        if not argv:
            return
        runner = RUNNERS.get(posixpath.basename(argv[0]))
        if runner is None:
            return
        ecosystem = runner.ecosystem
        for spec in _package_specs(argv[1:], runner):
            pinned = _pinned(spec, ecosystem)
            if pinned is None:
                continue
            name, version = pinned
            self.packages[(ecosystem, name, version, path)] = {
                "name": name, "version": version, "ecosystem": ecosystem, "path": path,
            }


UNPARSED = object()


def _parse(path, text):
    """The parsed config, or UNPARSED. A file whose JSON is null still parsed."""
    try:
        # parse_json, as Node does, keeps a document with an integer past Python's digit limit.
        return tomllib.loads(text) if path.endswith(".toml") else state.parse_json(text)
    except (ValueError, RecursionError):
        return UNPARSED


# A key with its colon, any other string, or a bracket. Commas are skipped:
# a key is always followed by its colon, and a bracket clears the key.
JSON_TOKEN = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"\s*:|"[^"\\]*(?:\\.[^"\\]*)*"|[{}\[\]]')


def _restricted_spans(text):
    """The character spans of each deny or ask list directly in a permissions table of a JSON text.

    A match inside one restricts the agent rather than grants anything. JSON
    reports no positions, so this reads only keys, strings and brackets, which
    is enough to know which key opened each list, in one pass.
    """
    spans, stack = [], []
    key = None
    for token in JSON_TOKEN.finditer(text):
        name = token.group(1)
        if name is not None:
            key = name.lower()
            continue
        char = token.group()
        if char in "{[":
            stack.append((char, key, token.start()))
        elif char in "}]" and stack:
            opener, name, start = stack.pop()
            if (opener == "[" and name in RESTRICTING_KEYS and stack and stack[-1][0] == "{"
                    and stack[-1][1] in PERMISSION_TABLES):
                spans.append((start, token.end()))
        if not char.startswith('"'):
            key = None
    return spans


def _root_accept(names):
    if names is None:
        return lambda name: name.endswith(CONFIG_SUFFIXES + INSTRUCTION_SUFFIXES)
    return lambda name: name in names


def _suffix_accept(suffixes):
    return lambda name: name.endswith(suffixes)


def scan(home, baseline, omarchy_root=OMARCHY_ROOT):
    """Facts for the agent checks: findings inputs, MCP servers, skills and pinned packages.

    baseline is the stored pin file (or {} before the first scan). Nothing is
    written here; the caller stores baseline_next when it differs.
    """
    base = _baseline(baseline)
    if not _local(home):
        return {
            "complete": False, "read_all": False, "paths": [], "issues": [], "servers": [], "skills": [],
            "packages": [], "capabilities": {}, "unparsed": [], "baseline": base, "baseline_next": base,
        }
    run = _Scan(home, omarchy_root)
    run.run()
    servers = sorted(run.servers, key=lambda s: (s["agent"], s["path"], s["line"] or 0, s["scope"], s["name"], s["tag"]))
    skills = sorted(run.skills, key=lambda s: s["path"])
    baseline_next = _merge(base, servers, skills, complete=run.complete)
    captured = _next_capabilities(base, run.capabilities, run.unparsed, run.complete)
    if captured is not None:
        baseline_next["capabilities"], baseline_next["pending"] = captured
    # read_all: the walk read every file, so the baseline may move to the new
    # key format. complete also needs every finding listed; findings left out
    # by _limit keep snoozes but say nothing about which servers were read.
    facts = {
        "complete": run.complete,
        "read_all": run.complete,
        "paths": list(run.paths),
        "issues": run.issues,
        "servers": servers,
        "skills": skills,
        "packages": [run.packages[key] for key in sorted(run.packages)],
        "capabilities": run.capabilities,
        "unparsed": sorted(run.unparsed),
        "baseline": base,
        "baseline_next": baseline_next,
    }
    # A config that did not parse cannot show its drift, so this scan must not
    # drop a snooze on it, as it would for a drift that is really gone.
    if _limit(_drafts(facts))[1] or run.unparsed:
        facts["complete"] = False
    return facts


def pin(agent_facts):
    """The baseline with every current server, skill and risky setting accepted, and one line per entry.

    A pin after a full walk stores the current capabilities exactly, so a risk
    removed since is gone from the baseline and alerts again if it comes back.
    After a partial walk only the files it read are replaced, and a baseline
    never captured stays uncaptured, so a file it missed does not alert later.
    A config that did not parse keeps what was accepted for it; if nothing
    was, it is pending, and is captured quietly once it parses.
    """
    base = agent_facts["baseline"]
    merged = _merge(base, agent_facts["servers"], agent_facts["skills"],
                    pin=True, complete=agent_facts["read_all"])
    judged, unparsed = agent_facts["capabilities"], set(agent_facts["unparsed"])
    current = _current_capabilities(judged)
    stored = base.get("capabilities", {})
    if agent_facts["read_all"] or "capabilities" in base:
        # Every config this walk judged is replaced, also by nothing. After a
        # full walk only the unparsed ones keep what was stored; after a
        # partial walk every config it did not judge does.
        keep = unparsed if agent_facts["read_all"] else stored.keys() - judged.keys()
        capabilities = dict(sorted({**{p: stored[p] for p in keep if p in stored}, **current}.items()))
        merged["capabilities"] = capabilities
        merged["pending"] = _still_pending(base, judged, unparsed, agent_facts["read_all"], capabilities)
    lines = [
        f"pinned mcp {server['agent']} {server['name']} {server['hash'][:12]}"
        for server in agent_facts["servers"]
    ]
    lines += [f"pinned skill {skill['path']}" for skill in agent_facts["skills"]]
    if "capabilities" in merged:
        lines += [
            f"pinned settings {path} ({len(prints)} risky setting{'' if len(prints) == 1 else 's'})"
            for path, prints in current.items()
        ]
        for path in sorted(unparsed):
            if path in merged["pending"]:
                lines.append(f"pending settings {path} (it does not parse; its settings are recorded the first time it does)")
            elif path in merged["capabilities"]:
                lines.append(f"kept settings {path} (it does not parse, so what you accepted before stays)")
            else:
                lines.append(f"kept settings {path} (it does not parse, and no risky setting was accepted for it)")
    return merged, lines


def candidate_paths(agent_facts):
    """Every file the agent checks looked at, so each one is judged on disk once."""
    return list(agent_facts["paths"]) if agent_facts else []


# A crafted file can hold a finding on every line, and every finding adds
# about 2 KB to latest.json, which read-latest refuses past 4 MiB. Then the
# bar and board could not show any finding, the crafted file's own included.
# So each file lists at most this many findings of one kind, the last saying
# how many more it has, and the audit lists at most AGENT_FINDINGS_MAX. A scan
# that leaves any out is incomplete, so no snooze is dropped for it.
FINDINGS_PER_FILE = 10
AGENT_FINDINGS_MAX = 200
# model.py keeps six proof lines, so a drift lists five settings and a count of the rest.
GAINED_PROOF_LINES = 5


def _drift_id(server):
    """The mcp-drift finding id of one server entry.

    Servers on one minified line share a line, so the path and line alone
    would give two drifted servers one id, and neither could be snoozed or
    selected on its own. Unescaped ids have one '#' and one '|' after it;
    when path holds ':', or path, scope or name holds '#' or '|', or cleaning
    altered scope or name (non-empty tag), the id uses '##' and percent-escapes
    those characters (appending '|{tag}' when set), so the forms cannot
    collide and existing drift ids without separators keep their snoozes.
    """
    path, line, scope, name = server["path"], server["line"], server["scope"], server["name"]
    tag = server.get("tag", "")
    if not tag and ":" not in path and not any(char in part for part in (path, scope, name) for char in ("#", "|")):
        return f'{_finding_id("agent-mcp-drift", path, line)}#{scope}|{name}'
    tail = f"{_escape(scope, '#|')}|{_escape(name, '#|')}"
    if tag:
        tail = f"{tail}|{tag}"
    return f'{_finding_id("agent-mcp-drift", _escape(path, ":#|"), line)}##{tail}'


def _gained_proof(gained):
    """One proof line per gained setting, and a count of the rest past what the board shows."""
    lines = [f"new since you last accepted this file: {label} ({CAPABILITY_KINDS[found]})"
             for found, label in sorted(gained.values())]
    if len(lines) <= GAINED_PROOF_LINES + 1:
        return lines
    rest = len(lines) - GAINED_PROOF_LINES
    return lines[:GAINED_PROOF_LINES] + [f"and {rest} more new settings in this file; Pin this change accepts all of them"]


def _drafts(scan_facts):
    """Every agent finding before the limits, as [path, kind, fields, proof], in a fixed order.

    Config drift comes first, at most one per file, so the findings cap never drops it.
    """
    out = []
    owasp, docs = RULE_TAGS["config-drift"]
    for path, gained in sorted(_gained(scan_facts).items()):
        kind = "agent-config-drift"
        out.append([path, kind, {
            "id": _finding_id(kind, path, None),
            "params": {
                "server": None, "path": path, "line": None,
                "agent": scan_facts["capabilities"][path]["agent"], "rule": "config-drift",
                "owasp": list(owasp), "docs": list(docs),
            },
            # Outside params, so it is not in the finding's fingerprint: a snooze
            # compares it as a set, and only a setting it never covered wakes it.
            "gained": sorted(gained),
            "fixText": "Check the new settings listed above. If you added them, press Pin this change "
                       "to accept them. Otherwise remove them. Help shows the terminal command.",
            "severity": "Medium", "owasp": list(owasp), "docs": list(docs),
        }, _gained_proof(gained)])
    for issue in scan_facts["issues"]:
        out.append([issue["path"], issue["kind"], {
            "id": issue["id"], "params": issue["params"], "fix": issue["fix"], "fixText": issue["fixText"],
            "severity": issue["severity"], "owasp": issue["owasp"], "docs": issue["docs"],
        }, list(issue["proof"])])
    base = scan_facts["baseline"]
    servers, skills = _drift_flags(scan_facts)
    shared = _shared_keys(scan_facts["servers"])
    for server in scan_facts["servers"]:
        if server["key"] not in servers:
            continue
        old, new = servers[server["key"]][:12], server["hash"][:12]
        kind = "agent-mcp-drift"
        if server["key"] in shared:
            # Two entries of one file share this baseline key, so a pin of one
            # would also decide the other. It gets no pinHash, so no pin token:
            # the board offers no Pin, and agents-pin --finding refuses it.
            out.append([server["path"], kind, {
                "id": _drift_id(server),
                "params": {
                    "server": server["name"], "path": server["path"], "line": server["line"],
                    "agent": server["agent"], "rule": "mcp-drift", "hash": new,
                    "owasp": list(RULE_TAGS["mcp-drift"][0]), "docs": list(RULE_TAGS["mcp-drift"][1]),
                },
                "pinBlock": "duplicate",
                "fixText": f"This file sets up {server['name']} more than once, under different MCP sections, so OmaKeel "
                           "cannot tell the entries apart to pin one. Remove or rename the copy you do not use, "
                           "then pin the one you keep.",
                "severity": "Medium", "owasp": list(RULE_TAGS["mcp-drift"][0]), "docs": list(RULE_TAGS["mcp-drift"][1]),
            }, [
                f"{server['name']}: its command or settings differ from the version you accepted",
                f"hash {old} -> {new}",
                f"{server['name']} is set up more than once in this file, so it cannot be pinned on its own",
            ]])
            continue
        out.append([server["path"], kind, {
            "id": _drift_id(server),
            "params": {
                "server": server["name"], "path": server["path"], "line": server["line"],
                "agent": server["agent"], "rule": "mcp-drift", "hash": new,
                "owasp": list(RULE_TAGS["mcp-drift"][0]), "docs": list(RULE_TAGS["mcp-drift"][1]),
            },
            # Outside params, so it is not in the fingerprint: a pin from the board
            # accepts only this exact content, not one sharing the short hash shown.
            "pinHash": server["hash"],
            "fixText": "If you made this change, press Pin this change to accept it. Otherwise restore the previous command. Help shows the terminal command.",
            "severity": "Medium", "owasp": list(RULE_TAGS["mcp-drift"][0]), "docs": list(RULE_TAGS["mcp-drift"][1]),
        }, [
            f"{server['name']}: its command or settings differ from the version you accepted",
            f"hash {old} -> {new}",
        ]])
    for skill in scan_facts["skills"]:
        if skill["key"] not in skills:
            continue
        old, new = base["skills"][skill["key"]][:12], skill["hash"][:12]
        kind = "agent-skill-drift"
        out.append([skill["path"], kind, {
            "id": _finding_id(kind, skill["path"], None),
            "params": {
                "server": None, "path": skill["path"], "line": None, "agent": skill["agent"],
                "rule": "skill-drift", "hash": new,
                "owasp": list(RULE_TAGS["skill-drift"][0]), "docs": list(RULE_TAGS["skill-drift"][1]),
            },
            "pinHash": skill["hash"],
            "fixText": "If you made this change, press Pin this change to accept it. Otherwise restore the previous file. Help shows the terminal command.",
            "severity": "Medium", "owasp": list(RULE_TAGS["skill-drift"][0]), "docs": list(RULE_TAGS["skill-drift"][1]),
        }, ["this skill file differs from the version you accepted", f"hash {old} -> {new}"]])
    return out


def _limit(drafts):
    """The drafts kept under the limits, and how many were left out."""
    seen, more, last, kept = collections.Counter(), collections.Counter(), {}, []
    left_out = 0
    for path, kind, fields, proof in drafts:
        key = (path, kind)
        seen[key] += 1
        if seen[key] > FINDINGS_PER_FILE:
            more[key] += 1
            left_out += 1
        elif len(kept) >= AGENT_FINDINGS_MAX:
            left_out += 1
        else:
            last[key] = len(kept)
            kept.append([path, kind, fields, proof])
    for key, count in more.items():
        if key in last:
            kept[last[key]][3].append(f"and {count} more like it in this file")
    return kept, left_out


def _shared_keys(servers):
    """Baseline keys that more than one server entry maps to, such as one name under both mcpServers and mcp."""
    counts = collections.Counter(server["key"] for server in servers)
    return {key for key, count in counts.items() if count > 1}


def current_drift(agent_facts, finding_id):
    """The drift finding_id names in this scan, as {kind, params, gained}, or None when it is not drifting now."""
    kept, _ = _limit(_drafts(agent_facts))
    for _, kind, fields, _ in kept:
        if kind in snooze.DRIFT_KINDS and fields["id"] == finding_id:
            return {"kind": kind, "params": fields["params"], "gained": fields.get("gained"),
                    "pinHash": fields.get("pinHash"), "pinBlock": fields.get("pinBlock")}
    return None


def drift_marker(finding):
    """What a pin of this drift accepts: the full new hash, or the settings a config gained.

    Two findings with the same marker are the same change, so a pin made from
    what the board showed never accepts a later change it did not show. A
    finding from before pinHash existed has no marker, so it never matches.
    """
    if finding.get("kind") == "agent-config-drift":
        gained = finding.get("gained")
        return sorted(gained) if isinstance(gained, list) else None
    pin_hash = finding.get("pinHash")
    return pin_hash if isinstance(pin_hash, str) and pin_hash else None


def pin_token(finding):
    """A short token for the exact change a drift finding shows, or None without a marker.

    The board passes the token of the card it shows to agents-pin --expect, so
    a pin queued behind a scan cannot accept a newer change than that card.
    """
    marker = drift_marker(finding)
    if marker is None:
        return None
    raw = json.dumps({"kind": finding.get("kind"), "marker": marker}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def pin_one(agent_facts, finding_id):
    """The baseline with only this one drift accepted, and its line, or None when it is not drifting now.

    It starts from baseline_next, what this scan would store anyway, so
    every other drift stays pending and alerts as before.
    """
    drift = current_drift(agent_facts, finding_id)
    if drift is None or drift["pinBlock"] is not None:
        return None
    nxt = agent_facts["baseline_next"]
    baseline = dict(nxt, mcp=dict(nxt["mcp"]), skills=dict(nxt["skills"]))
    if "capabilities" in nxt:
        baseline["capabilities"] = dict(nxt["capabilities"])
    if drift["kind"] == "agent-mcp-drift":
        servers = [server for server in agent_facts["servers"] if _drift_id(server) == finding_id]
        for server in servers:
            baseline["mcp"][server["key"]] = server["hash"]
        server = servers[0]
        line = f"pinned mcp {server['agent']} {server['name']} {server['hash'][:12]}"
    elif drift["kind"] == "agent-skill-drift":
        path = drift["params"]["path"]
        for skill in agent_facts["skills"]:
            if skill["path"] == path:
                baseline["skills"][skill["key"]] = skill["hash"]
        line = f"pinned skill {path}"
    else:
        path = drift["params"]["path"]
        prints = sorted(agent_facts["capabilities"][path]["found"])
        baseline["capabilities"][path] = prints
        baseline["capabilities"] = dict(sorted(baseline["capabilities"].items()))
        line = f"pinned settings {path} ({len(prints)} risky setting{'' if len(prints) == 1 else 's'})"
    baseline["mcp"] = dict(sorted(baseline["mcp"].items()))
    baseline["skills"] = dict(sorted(baseline["skills"].items()))
    return baseline, line


def findings(facts, make, evidence):
    """Finding records for the agent checks. make and evidence come from model.py."""
    kept, _ = _limit(_drafts(facts["agents"]))
    out = []
    for path, kind, fields, proof in kept:
        extra = {"pinToken": pin_token(dict(fields, kind=kind))} if kind in snooze.DRIFT_KINDS else {}
        out.append(make(fields["id"], "ai-agents", kind, reach="none",
                        **{name: value for name, value in fields.items() if name != "id"}, **extra,
                        evidence=evidence(facts, [path], proof)))
    return out


def mcp_view(facts, finding_list):
    """document['mcp']: each MCP server with its shared, drift and finding state."""
    scan_facts = facts.get("agents") if facts else None
    if not scan_facts:
        return {"servers": []}
    agents_by_name, paths_by_name = {}, {}
    for server in scan_facts["servers"]:
        agents_by_name.setdefault(server["name"], set()).add(server["agent"])
        paths_by_name.setdefault(server["name"], set()).add(server["path"])
    drifted, _ = _drift_flags(scan_facts)
    agent_findings = [f for f in finding_list if f["kind"].startswith("agent-")]
    finding_ids = {item["id"] for item in agent_findings}
    # Each config's findings by line, so a server's findings are a range of them.
    # Scanning every finding for every server cost quadratic time. A drift
    # belongs to one server and links by its id, not to every server on its line.
    located = {}
    for item in agent_findings:
        line = item["params"].get("line")
        if line and item["kind"] != "agent-mcp-drift":
            located.setdefault(item["params"].get("path"), []).append((line, item["id"]))
    for entries in located.values():
        entries.sort()
    by_path = {}
    for server in scan_facts["servers"]:
        by_path.setdefault(server["path"], []).append(server)
    rows = {}
    for path, group in by_path.items():
        ordered = sorted(group, key=lambda s: (s["line"] is None, s["line"] or 0))
        starts = [server["line"] for server in ordered if server["line"]]
        shared = {line for line, count in collections.Counter(starts).items() if count > 1}
        entries = located.get(path, [])
        entry_lines = [line for line, _ in entries]
        for server in ordered:
            start = server["line"]
            drift_id = _drift_id(server)
            ids = [drift_id] if drift_id in finding_ids else []
            if start:
                # A server's findings run to the next server's line. Servers that
                # share a line, as on one minified line, cannot be told apart
                # past it, so each takes only that line's findings.
                if start in shared:
                    end = start + 1
                else:
                    later = bisect.bisect_right(starts, start)
                    end = starts[later] if later < len(starts) else None
                low = bisect.bisect_left(entry_lines, start)
                high = len(entries) if end is None else bisect.bisect_left(entry_lines, end)
                ids.extend(finding_id for _, finding_id in entries[low:high])
            row = rows.setdefault(server["name"], {
                "name": server["name"],
                "command": server["command"],
                "agents": sorted(agents_by_name[server["name"]]),
                "shared": len(agents_by_name[server["name"]]) >= 2,
                "hash": server["hash"][:12],
                "drift": False,
                "findings": set(),
            })
            row["drift"] = row["drift"] or server["key"] in drifted
            row["findings"].update(ids)
    out = [dict(row, findings=sorted(row["findings"])) for _, row in sorted(rows.items())]
    return {"servers": out}
