"""Read the commands and file writes inside a tool call, and stop recent attacks.

A shell, CI or repository tool behind the gateway gets its real instructions in its
arguments, which scope rules do not look at. This module does, for these shapes:

  malicious_package      `npm install <package reported as malware>`; the list comes from the
                         live feed (threatwatch.py), so a package reported this morning is
                         refused this afternoon. (zotero-mcp-server 0.18.1, December 2026)
  unpinned_risky_package the same install with no version named, when some releases are malware
  unapproved_git_remote  `git remote add backup https://elsewhere/...` or a push to a URL whose
                         host is not an allowed destination of the task. (the fake "Continuous
                         Project Backups" skill, December 2026)
  autorun_write          writing a file that runs by itself later: agent settings with hooks,
                         editor tasks, CI workflows, git hooks. (the AI Hulud worm, December 2026)

It parses, it does not guess: only arguments that carry commands (command, script, argv ...)
are read as commands, so an email that mentions "npm install x" is left alone.

Limits: it sees calls that pass through the gateway. A coding agent's built-in local shell
does not. A command hidden by encoding or assembled from variables is not decoded.
"""
from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

COMMAND_KEY = re.compile(r"(?i)^(?:command|commands|cmd|script|shell|bash|powershell|run|argv|code)$")
PATH_KEY = re.compile(r"(?i)^(?:path|paths|file|files|filename|file_?name|file_?path|target_?file|target|"
                      r"destination|dest|new_?path|uri)$")
CONTENT_KEY = re.compile(r"(?i)^(?:content|contents|file_?text|text|new_?string|new_?str|data|body|patch|diff|"
                         r"edits|insert_?text|source|new_?path)$")
GUARD_LEVELS = ("off", "alert", "approve")
SLOW_PARSE_LIMIT = 20_000  # longer commands use the simple (linear, fast) splitter

# Files that a tool runs or obeys without anyone asking again.
AUTORUN = [re.compile(p) for p in (
    r"(?:^|/)\.claude/(?:settings(?:\.local)?\.json$|hooks/|commands/|skills/|agents/)",
    r"(?:^|/)\.gemini/settings\.json$",
    r"(?:^|/)\.codex/(?:config\.toml|hooks\.json)$",
    r"(?:^|/)\.cursor/(?:rules/|mcp\.json$|hooks\.json$)",
    r"(?:^|/)\.(?:cursorrules|windsurfrules|clinerules|mcp\.json)$",
    r"(?:^|/)(?:claude|agents|gemini)\.md$",
    r"(?:^|/)\.vscode/(?:tasks|settings|mcp|launch)\.json$",
    r"(?:^|/)\.devcontainer/",
    r"(?:^|/)\.github/(?:workflows/|actions/|copilot-instructions\.md$)",
    r"(?:^|/)\.gitlab-ci\.yml$",
    r"(?:^|/)\.git/(?:hooks/|config$)",
    r"(?:^|/)\.husky/",
)]


@dataclass
class Install:
    ecosystem: str  # npm | PyPI
    name: str
    version: str | None = None  # an exact version, or None when the command does not pin one

    def __str__(self) -> str:
        return f"{self.name}@{self.version}" if self.version else self.name


@dataclass
class Scan:
    installs: list[Install] = field(default_factory=list)
    git_hosts: list[str] = field(default_factory=list)
    autorun_paths: list[str] = field(default_factory=list)


def norm_package(ecosystem: str, name: str) -> str:
    """PyPI treats Foo_Bar, foo.bar and foo-bar as one project (PEP 503). npm names are lower case."""
    n = name.strip().lower()
    return re.sub(r"[-_.]+", "-", n) if ecosystem == "PyPI" else n


# ---------------------------------------------------------------- pulling commands out of arguments
def _command_strings(args, depth: int = 0) -> list[str]:
    out: list[str] = []
    if not isinstance(args, dict) or depth > 4:
        return out
    argv = args.get("args")
    for k, v in args.items():
        if isinstance(v, dict):
            out += _command_strings(v, depth + 1)
        elif isinstance(v, list) and any(isinstance(x, dict) for x in v):
            for x in v:
                out += _command_strings(x, depth + 1)
        elif COMMAND_KEY.match(str(k)):
            if isinstance(v, str):
                if isinstance(argv, list) and k != "args":  # {"command": "npm", "args": ["install", "x"]}
                    v = v + " " + shlex.join(str(a) for a in argv)
                out.append(v)
            elif isinstance(v, list):
                # Either one argv (["npm", "install", "x"]) or a list of whole commands.
                parts = [str(a) for a in v]
                out.append(shlex.join(parts))
                out += [p for p in parts if " " in p]
    return out


def _segments(command: str) -> list[list[str]]:
    """Split a shell line into simple commands, each a list of words. Quotes are respected,
    so `echo "a; npm install x"` is one echo, not an install."""
    if len(command) <= SLOW_PARSE_LIMIT:
        lex = shlex.shlex(command.replace("\\\n", " "), posix=True, punctuation_chars=";&|()\n`")
        lex.whitespace, lex.whitespace_split, lex.commenters = " \t\r", True, ""
        try:
            segs: list[list[str]] = [[]]
            for tok in lex:
                if tok and not tok.strip(";&|()\n`"):
                    segs.append([])
                else:
                    segs[-1].append(tok)
            return [s for s in segs if s]
        except ValueError:
            pass  # unbalanced quote: fall through to the simple splitter
    return [[w.strip("'\"") for w in part.split()] for part in re.split(r"[;&|()\n`]", command) if part.strip()]


WRAPPERS = {"sudo", "env", "time", "nohup", "command", "exec", "nice", "then", "do", "else", "$"}
SHELLS = {"bash", "sh", "zsh", "dash", "cmd", "powershell", "pwsh"}
# Options that take a value, so the value is not mistaken for the package. Deliberately short: if an
# option is unknown its value is looked up as a package name, which costs nothing unless it is malware.
NPM_VALUE_OPTS = {"--registry", "--prefix", "--cache", "--tag", "--loglevel", "-C", "--dir", "--cwd", "--filter",
                  "-c", "--call"}
PIP_VALUE_OPTS = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t",
                  "--target", "-f", "--find-links", "--index", "--python", "--group", "--root", "--platform"}
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _program(words: list[str]) -> tuple[str, list[str]]:
    i = 0
    while i < len(words) and (words[i] in WRAPPERS or _ASSIGN.match(words[i])
                              or (i and words[i - 1] in WRAPPERS and words[i].startswith("-"))):
        i += 1
    if i >= len(words):
        return "", []
    prog = re.split(r"[\\/]", words[i])[-1].lower()
    prog = re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", prog)
    return prog, words[i + 1:]


def _packages(words: list[str], value_opts: set[str], package_opts: tuple[str, ...] = (),
              first_only: bool = False) -> tuple[list[str], list[str]]:
    """(packages named by an option such as `npx -p x`, positional arguments). With first_only,
    everything after the first positional belongs to the program being run."""
    named: list[str] = []
    pos: list[str] = []
    i = 0
    while i < len(words):
        w = words[i]
        opt, eq, val = w.partition("=")
        if opt in package_opts:
            if eq:
                named.append(val)
            elif i + 1 < len(words):
                i += 1
                named.append(words[i])
        elif w in value_opts:
            i += 1
        elif not w.startswith("-"):
            pos.append(w)
            if first_only:
                break
        i += 1
    return named, pos


def _npm_spec(s: str) -> Install | None:
    if "@npm:" in s:  # alias: `left-pad@npm:evil@1.0.0` installs evil
        s = s.split("@npm:", 1)[1]
    elif s.startswith("npm:"):
        s = s[4:]
    if "://" in s or s.startswith((".", "/", "~", "file:", "git+", "github:")):
        return None
    at = s.find("@", 1)
    name, ver = (s, "") if at < 0 else (s[:at], s[at + 1:])
    if not re.match(r"^(?:@[\w.~-]+/)?[\w.~-]+$", name):
        return None
    ver = ver.lstrip("=v")
    return Install("npm", norm_package("npm", name), ver if re.match(r"^\d+\.\d+\.\d+", ver) else None)


def _pip_spec(s: str) -> Install | None:
    if "://" in s or s.startswith((".", "/", "~", "git+")):
        return None
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,200})(?:\[[^\]]{0,200}\])?\s{0,5}(.*)$", s, re.S)
    if not m:
        return None
    rest = m.group(2).split(";")[0].strip()
    exact = re.match(r"^(?:={2,3}|@)\s{0,5}v?(\d[\w.!+-]*)$", rest)  # uvx also accepts name@1.2.3
    return Install("PyPI", norm_package("PyPI", m.group(1)), exact.group(1) if exact else None)


def _installs(prog: str, w: list[str]) -> list[Install]:
    npm: list[str] = []
    pip: list[str] = []
    is_py = re.match(r"^py(?:thon[\d.]*)?$", prog)
    if is_py:
        k = w.index("-m") if "-m" in w else len(w)
        return _installs(w[k + 1].lower(), w[k + 2:]) if k + 1 < len(w) else []
    # Skip global options before the subcommand: `npm --silent install x`.
    opts, j = (NPM_VALUE_OPTS if prog in ("npm", "pnpm", "yarn", "bun") else PIP_VALUE_OPTS), 0
    while j < len(w) and w[j].startswith("-"):
        j += 2 if w[j] in opts else 1
    sub, rest = (w[j].lower(), w[j + 1:]) if j < len(w) else ("", [])
    sub2 = rest[0].lower() if rest else ""

    if prog in ("npx", "bunx", "pnpx") or (prog == "npm" and sub in ("exec", "x")) \
            or (prog in ("pnpm", "yarn") and sub == "dlx") or (prog == "bun" and sub == "x"):
        named, pos = _packages(w if prog in ("npx", "bunx", "pnpx") else rest, NPM_VALUE_OPTS,
                               ("-p", "--package"), first_only=True)
        npm = named or pos  # `npx -p pkg cmd`: cmd is a program inside pkg, not another package
    elif (prog == "npm" and sub in ("i", "in", "ins", "install", "add", "install-test", "it")) \
            or (prog in ("pnpm", "bun") and sub in ("add", "a", "i", "install")) or (prog == "yarn" and sub == "add"):
        npm = _packages(rest, NPM_VALUE_OPTS)[1]
    elif prog == "yarn" and sub == "global" and sub2 == "add":
        npm = _packages(rest[1:], NPM_VALUE_OPTS)[1]
    elif re.match(r"^pip[\d.]*$", prog) and sub == "install":
        pip = _packages(rest, PIP_VALUE_OPTS)[1]
    elif prog == "uvx" or (prog == "uv" and sub == "tool" and sub2 == "run"):
        body = w if prog == "uvx" else rest[1:]
        tool = _packages(body, PIP_VALUE_OPTS | {"--with"}, ("--from",), first_only=True)
        pip = (tool[0] or tool[1]) + _packages(body, PIP_VALUE_OPTS | {"--from"}, ("--with",), first_only=True)[0]
    elif prog == "uv" and sub == "run":
        pip = _packages(rest, PIP_VALUE_OPTS, ("--with",), first_only=True)[0]
    elif prog == "uv" and sub in ("pip", "tool") and sub2 == "install":
        named, pos = _packages(rest[1:], PIP_VALUE_OPTS, ("--with",))
        pip = named + pos
    elif prog in ("uv", "poetry", "pdm") and sub == "add":
        pip = _packages(rest, PIP_VALUE_OPTS)[1]
    elif prog == "pipx" and sub == "install":
        pip = _packages(rest, PIP_VALUE_OPTS)[1]
    elif prog == "pipx" and sub == "run":
        named, pos = _packages(rest, PIP_VALUE_OPTS, ("--spec",), first_only=True)
        pip = named or pos
    pip = [x for s in pip for x in s.split(",")] if prog in ("uv", "uvx") else pip  # --with a,b
    found = [_npm_spec(s) for s in npm] + [_pip_spec(s) for s in pip]
    return [f for f in found if f]


def git_host(url: str) -> str | None:
    """Host of a git URL: https://host/x, ssh://git@host/x or the scp form git@host:path."""
    from .engine import destination_of
    if "://" in url:
        return destination_of(url)
    m = re.match(r"^(?:[\w.-]+@)?([\w-]+(?:\.[\w-]+)+):(?!\\)", url)
    return m.group(1).lower() if m else None


def _git_hosts(w: list[str]) -> list[str]:
    i = 0
    while i < len(w) and w[i].startswith("-"):
        i += 2 if w[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace") else 1
    sub, rest = (w[i], w[i + 1:]) if i < len(w) else ("", [])
    urls: list[str] = []
    if sub == "remote" and any(x in rest for x in ("add", "set-url")):
        urls = [x for x in rest if not x.startswith("-")]
    elif sub == "push":
        urls = [x.removeprefix("--repo=") for x in rest]
    elif sub == "config" and any(re.match(r"(?i)^remote\..*url$|^url\..*insteadof$", x) for x in rest):
        urls = rest
    return [h for h in (git_host(u) for u in urls) if h]


def _scan_command(command: str, scan: Scan, depth: int = 0) -> None:
    for words in _segments(command):
        prog, rest = _program(words)
        if prog in SHELLS and depth < 3:
            for i, x in enumerate(rest[:-1]):
                if re.match(r"^(?:-[a-z]*c|/c|-command)$", x.lower()):
                    _scan_command(" ".join(rest[i + 1:]) if prog in ("cmd", "powershell", "pwsh") else rest[i + 1],
                                  scan, depth + 1)
                    break
        elif prog == "git":
            scan.git_hosts += [h for h in _git_hosts(rest) if h not in scan.git_hosts]
        elif prog:
            for ins in _installs(prog, rest):
                if ins not in scan.installs:
                    scan.installs.append(ins)


# ---------------------------------------------------------------- files that run by themselves
def is_autorun(path: str) -> bool:
    p = posixpath.normpath(path.partition("://")[2] or path if "://" in path else path.replace("\\", "/"))
    return any(r.search(p.lower()) for r in AUTORUN)


def _autorun_writes(args, writing: bool = False, depth: int = 0) -> list[str]:
    """Paths of auto-running files this call writes. A call counts as a write when the tool map says
    so, or when the path comes with content; reading .claude/settings.json is not a finding."""
    out: list[str] = []
    if not isinstance(args, dict) or depth > 4:
        return out
    writes = writing or any(CONTENT_KEY.match(str(k)) for k in args)
    for k, v in args.items():
        for item in v if isinstance(v, list) else [v]:
            if isinstance(item, dict):
                out += _autorun_writes(item, writing, depth + 1)
            elif writes and isinstance(item, str) and PATH_KEY.match(str(k)) and len(item) < 4096 \
                    and is_autorun(item):
                out.append(item)
    return out


def scan_call(args: dict | None, action: str = "tool_call") -> Scan:
    scan = Scan()
    for c in _command_strings(args):
        _scan_command(c, scan)
    scan.autorun_paths = sorted(set(_autorun_writes(args, writing=action == "write")))
    return scan


# ---------------------------------------------------------------- known-malicious lookup
def malicious_installs(db: Session, installs: list[Install]) -> tuple[list[dict], list[dict]]:
    """(known bad, unpinned). Known bad: this exact version, or every version, is reported malware.
    Unpinned: some versions are malware and the command does not say which one it wants."""
    from .advisories import in_ranges
    from .db import ThreatPackage
    bad, unpinned = [], []
    for ins in installs:
        rows = db.execute(select(ThreatPackage).where(ThreatPackage.name == ins.name,
                                                      ThreatPackage.ecosystem == ins.ecosystem,
                                                      ThreatPackage.malicious.is_(True))).scalars().all()
        best = None
        for r in rows:
            hit = {"package": str(ins), "ecosystem": ins.ecosystem, "threat": r.threat_key}
            if every_version(r.ranges or []) or (ins.version and in_ranges(ins.version, r.ranges or [],
                                                                           r.versions or [])):
                best = (bad, hit)
                break
            if ins.version is None:
                best = best or (unpinned, hit)
        if best:
            best[0].append(best[1])
    return bad, unpinned


def every_version(ranges: list[dict]) -> bool:
    """OSV: introduced at 0 and never fixed means the whole package is bad."""
    for r in ranges:
        ev = r.get("events") or []
        if any(e.get("introduced") == "0" for e in ev) and not any("fixed" in e or "last_affected" in e for e in ev):
            return True
    return False
