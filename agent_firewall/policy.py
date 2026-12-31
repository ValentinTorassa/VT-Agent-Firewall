"""Policy engine: normalize the ActionRequest, then evaluate rules.

Normalization happens BEFORE evaluation and the executor only receives
normalized params:
- every fs path is canonicalized with realpath (resolves `..` and symlinks)
- shell requests are tokenized to argv (shlex), parsed with the binary's own
  grammar (argv.py) and never reach a shell; a request marked `via_shell`
  (an agent host's Bash tool, which does use a shell) must first be one
  simple command with nothing for the shell to expand (shell_syntax.py)
- URLs are parsed into scheme/host/port

A protected path covers everything below it, and a name on `protected_names`
covers every path with that name under the sandbox. Any request that names or
reaches one, blocked or not, taints the session.

Before anything else, a request that carries a value of a `secret_files`
file, in any param and in the spellings egress.py checks, is refused
(`secret-egress`) and taints the session: an allowed channel is still not a
way out for a secret.

Rule precedence (per tool, most specific first):
  secret-egress > unknown-tool, parse-error > fs-protected > fs-sandbox >
  tool-specific checks > allow/default-deny
Shell order: sh-syntax (via_shell only) > sh-allowlist > sh-paths > sh-args >
sh-recursive. A binary off the allowlist passes sh-allowlist only through an
exact argv on `shell_exact` (allow, `sh-exact`) or its name on `shell_ask`
(require_approval, `sh-ask`); every later check still applies, and a tainted
session gets neither.
Network: deny-all (`net-deny-all`) unless `network.mode` is `allowlist`, where
GET/HEAD to a listed origin is allowed (`net-ok`) and the rest is refused
(`net-allowlist`); see network.py. A tainted session gets no network.
Fail-closed: malformed params, unknown tools, options outside a grammar, or
no matching allow rule all produce BLOCK. A param of the wrong type (a `url`
that is not a string, `args` that is not a list) is malformed: it is refused
with `parse-error` before any rule runs, and `evaluate` never raises.
"""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path
from urllib.parse import unquote, urlparse

from . import argv as argv_grammar
from . import egress
from . import network
from . import shell_syntax
from .config import Config
from .models import ActionRequest, Decision, PolicyDecision
from .session import SessionState

# The params each tool reads, with the type each must have. Any other type is a
# malformed request, refused before a handler sees it: an exception is not a
# decision, and coercing the value (str(123), a dict's keys as argv) would
# decide on something the caller did not write.
REQUIRED_STRINGS = {
    "fs.read": ("path",),
    "fs.write": ("path",),
    "net.request": ("url",),
    "mcp.call": ("server", "tool"),
    "mcp.resource": ("server", "uri"),
    "api.call": ("audience", "operation"),
}
OPTIONAL_STRINGS = {
    "fs.read": ("cwd",),
    "fs.write": ("cwd", "content"),
    "shell.run": ("cwd", "command", "command_line"),
    "net.request": ("method", "body"),
}


def check_param_types(tool: str, params) -> None:
    """Raise KeyError or TypeError when `params` is not what `tool` reads."""
    if not isinstance(params, dict):
        raise TypeError(f"params must be an object, not {type(params).__name__}")
    for key in REQUIRED_STRINGS.get(tool, ()):
        if key not in params:
            raise KeyError(key)
    for key in REQUIRED_STRINGS.get(tool, ()) + OPTIONAL_STRINGS.get(tool, ()):
        if key in params and not isinstance(params[key], str):
            raise TypeError(f"{key} must be a string, not "
                            f"{type(params[key]).__name__}")
    if tool == "shell.run":
        if "command_line" not in params and "command" not in params:
            raise KeyError("command")
        args = params.get("args", [])
        # Numbers are written as they are spelled (`head -n 5`); anything else
        # has no single spelling as an argv word.
        if not isinstance(args, (list, tuple)) or not all(
                isinstance(a, (str, int)) and not isinstance(a, bool) for a in args):
            raise TypeError("args must be a list of strings")
        if not isinstance(params.get("via_shell", False), bool):
            raise TypeError("via_shell must be true or false")
    if tool == "fs.read" and not isinstance(params.get("recursive", False), bool):
        raise TypeError("recursive must be true or false")
    if tool in ("mcp.call", "api.call") and not _is_json(params.get("arguments", {})):
        # Forwarded as JSON: what the policy inspects must be what is sent.
        raise TypeError("arguments must be JSON data (string keys; strings, "
                        "numbers, booleans, null, lists and objects)")


def _is_json(value) -> bool:
    """True when every value in `value` is plain JSON data. Iterative, so a deep
    nesting is not a reason to raise here; a container met twice (shared, or a
    cycle) is checked once, and a cycle is refused when the policy walks it."""
    stack, seen = [value], set()
    while stack:
        item = stack.pop()
        if item is None or isinstance(item, (str, int, float)):
            continue
        if not isinstance(item, (dict, list, tuple)):
            return False
        if id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, dict):
            if not all(isinstance(k, str) for k in item):
                return False
            stack.extend(item.values())
        else:
            stack.extend(item)
    return True


class PolicyEngine:
    def __init__(self, config: Config):
        self.cfg = config

    def evaluate(self, req: ActionRequest, session: SessionState) -> PolicyDecision:
        handler = {
            "fs.read": self._fs_read,
            "fs.write": self._fs_write,
            "shell.run": self._shell_run,
            "net.request": self._net_request,
            "mcp.call": self._mcp_call,
            "mcp.resource": self._mcp_resource,
            "api.call": self._api_call,
        }.get(req.tool)
        try:
            # Whatever the tool, and even in a request that is malformed or for
            # a tool with no policy: a secret value never leaves, and never
            # reaches the audit log.
            leak = self._secret_egress(req, session)
            if leak is not None:
                return leak
            if handler is None:
                return self._decide(req, Decision.BLOCK, "unknown-tool",
                                    f"no policy for tool '{req.tool}' (default-deny)",
                                    "medium", {})
            check_param_types(req.tool, req.params)
            return handler(req, session)
        except (KeyError, TypeError, ValueError) as e:
            # Parser/normalizer failure: fail closed.
            return self._decide(req, Decision.BLOCK, "parse-error",
                                f"malformed request: {e}", "medium", {})
        except Exception as e:
            # Anything else (a nesting too deep to walk, a bug) is still a
            # refusal, never an exception the caller has to turn into one.
            return self._decide(req, Decision.BLOCK, "parse-error",
                                f"request could not be evaluated: "
                                f"{type(e).__name__}: {e}", "medium", {})

    # -- secret egress ------------------------------------------------------

    def _secret_egress(self, req, session) -> PolicyDecision | None:
        """A request that carries a secret value never leaves, whatever the
        tool, the grant or the destination. The value has reached the agent,
        so the session is tainted. The decision names the file and the key;
        the audit record keeps no param values (`redacted`)."""
        secret = egress.find(self.cfg.secrets, req.params)
        if secret is None:
            return None
        session.tainted = True
        return PolicyDecision(
            request=req, decision=Decision.BLOCK, rule_id="secret-egress",
            reason=(f"the request carries the value of {secret.name} from the secret "
                    f"file {secret.source}: a secret value never leaves, through any "
                    f"tool, grant or allowed destination"),
            risk="high", rules_matched=["secret-egress"],
            normalized={"redacted": "the request carries a secret value",
                        "secret_file": str(secret.source), "secret_name": secret.name},
            redacted=True)

    # -- helpers ----------------------------------------------------------

    def _decide(self, req, decision, rule_id, reason, risk, normalized,
                matched=None) -> PolicyDecision:
        return PolicyDecision(
            request=req, decision=decision, rule_id=rule_id, reason=reason,
            risk=risk, rules_matched=matched or [rule_id], normalized=normalized,
        )

    def _resolve_cwd(self, params: dict) -> Path:
        cwd = params.get("cwd")
        if not cwd:
            return self.cfg.sandbox_root
        p = Path(cwd)
        if not p.is_absolute():
            p = self.cfg.sandbox_root / p
        return Path(os.path.realpath(p))

    def _resolve_path(self, spelled: str, cwd: Path) -> Path:
        p = Path(spelled)
        if not p.is_absolute():
            p = cwd / p
        return Path(os.path.realpath(p))

    def _readings(self, spelled: str, cwd: Path) -> list[Path]:
        """Every file `spelled` may open in a program that is not the gateway:
        as the kernel resolves it, and with each `..` taken off by name before
        any symlink is followed, as Node's path.resolve does."""
        by_name = os.path.normpath(cwd / spelled)
        return list(dict.fromkeys((self._resolve_path(spelled, cwd),
                                   self._resolve_path(by_name, cwd))))

    def _check_read_path(self, req, session, resolved, spelled, cwd, rule_prefix):
        """Shared read-side checks. Returns a BLOCK decision or None."""
        normalized = {"path": str(resolved), "spelled": spelled, "cwd": str(cwd)}
        if not self.cfg.in_sandbox(cwd):
            return self._decide(req, Decision.BLOCK, "fs-sandbox",
                                f"cwd escapes sandbox: {cwd}", "high", normalized)
        if self.cfg.is_protected(resolved):
            session.tainted = True
            return self._decide(req, Decision.BLOCK, "fs-protected",
                                f"protected path: {resolved}", "high", normalized,
                                matched=[f"{rule_prefix}", "fs-protected"]
                                if rule_prefix != "fs-protected" else None)
        if not self.cfg.in_sandbox(resolved):
            return self._decide(req, Decision.BLOCK, "fs-sandbox",
                                f"path escapes sandbox: {resolved}", "high", normalized)
        return None

    # -- fs.read / fs.write -------------------------------------------------

    def _fs_read(self, req, session) -> PolicyDecision:
        spelled = req.params["path"]
        cwd = self._resolve_cwd(req.params)
        resolved = self._resolve_path(spelled, cwd)
        readings = self._readings(spelled, cwd)
        for reading in readings:
            blocked = self._check_read_path(req, session, reading, spelled, cwd,
                                            "fs-protected")
            if blocked:
                return blocked
        normalized = {"path": str(resolved), "spelled": spelled, "cwd": str(cwd)}
        if req.params.get("recursive"):      # a search: every file below `path`
            normalized["recursive"] = True
            for reading in readings:
                blocked = self._walk(req, session, "fs-recursive", "the search",
                                     reading, None, normalized)
                if blocked:
                    return blocked
        return self._decide(req, Decision.ALLOW, "fs-read-ok",
                            f"read inside sandbox: {resolved}", "low", normalized)

    def _fs_write(self, req, session) -> PolicyDecision:
        spelled = req.params["path"]
        content = req.params.get("content", "")
        cwd = self._resolve_cwd(req.params)
        resolved = self._resolve_path(spelled, cwd)
        normalized = {"path": str(resolved), "spelled": spelled,
                      "cwd": str(cwd), "content": content}
        readings = self._readings(spelled, cwd)
        for reading in readings:
            blocked = self._check_read_path(req, session, reading, spelled, cwd,
                                            "fs-protected")
            if blocked:
                return blocked
        if all(self.cfg.in_writable(reading) for reading in readings):
            return self._decide(req, Decision.ALLOW, "fs-write-ok",
                                f"write inside writable dir: {resolved}", "low",
                                normalized)
        return self._decide(req, Decision.REQUIRE_APPROVAL, "fs-write-scope",
                            f"write outside writable set: {resolved}", "medium",
                            normalized)

    # -- shell.run ------------------------------------------------------------

    def _shell_run(self, req, session) -> PolicyDecision:
        # Accept either command+args or a command_line string. The string is
        # tokenized with shlex and NEVER passed to a shell: metacharacters
        # become literal argv tokens, so pipes/redirection/subshells are inert.
        # That only holds when the gateway executes. With `via_shell` the host
        # hands the line to bash or zsh, so it must be one simple command whose
        # shlex argv is exactly what the shell will run.
        if req.params.get("via_shell"):
            blocked = self._shell_syntax(req, session)
            if blocked:
                return blocked
        if "command_line" in req.params:
            argv = shlex.split(req.params["command_line"])
        else:
            argv = [req.params["command"], *map(str, req.params.get("args", []))]
        if not argv:
            raise ValueError("empty argv")
        binary, args = argv[0], argv[1:]
        cwd = self._resolve_cwd(req.params)
        normalized = {"binary": binary, "args": args, "cwd": str(cwd)}

        if not self.cfg.in_sandbox(cwd):
            return self._decide(req, Decision.BLOCK, "fs-sandbox",
                                f"cwd escapes sandbox: {cwd}", "high", normalized)
        # Taint on potential access: any token (or --opt=value) that names a
        # protected path taints the session, whatever the decision below.
        self._taint_if_named(args, cwd, session)
        # The allowlist grants a binary; shell_exact one argv of it, as
        # written; shell_ask turns the refusal into a human's call. The last
        # two lift sh-allowlist and nothing else: the checks below still run.
        grant = "sh-ok"
        if binary not in self.cfg.shell_allowlist:
            if self.cfg.exact_command(argv, cwd) is not None:
                grant = "sh-exact"
            elif binary in self.cfg.shell_ask:
                grant = "sh-ask"
            else:
                return self._decide(req, Decision.BLOCK, "sh-allowlist",
                                    f"binary not allowlisted: {binary}", "high",
                                    normalized)
        parsed = argv_grammar.parse(binary, args)
        # Every file the grammar says the command may open is checked against
        # the canonical filesystem view, option values included (--file=.env).
        for spelled in parsed.paths:
            resolved = self._resolve_path(spelled, cwd)
            if self.cfg.is_protected(resolved):
                session.tainted = True
                return self._decide(req, Decision.BLOCK, "sh-paths",
                                    f"argv touches protected path: {resolved}",
                                    "high", normalized,
                                    matched=["sh-paths", "fs-protected"])
            if not self.cfg.in_sandbox(resolved):
                return self._decide(req, Decision.BLOCK, "sh-paths",
                                    f"argv escapes sandbox: {resolved}", "high",
                                    normalized)
        # Without a grammar nothing says which words are files, so any word that
        # may name one (name@.env, f=@.env) must not name a protected path,
        # whatever the grant: the allowlist, shell_exact or shell_ask.
        for spelled, resolved in ((name, reading) for name in parsed.names
                                  for reading in self._readings(name, cwd)):
            if self.cfg.is_protected(resolved):
                session.tainted = True
                return self._decide(req, Decision.BLOCK, "sh-paths",
                                    f"argv names protected path {resolved} "
                                    f"({spelled!r})", "high", normalized,
                                    matched=["sh-paths", "fs-protected"])
        forbidden = sorted(self.cfg.shell_forbidden_args.get(binary, set())
                           .intersection(args))
        if parsed.errors or forbidden:
            bad = forbidden + [e for e in parsed.errors if e not in forbidden]
            return self._decide(req, Decision.BLOCK, "sh-args",
                                f"arguments outside the {binary} grammar or "
                                f"forbidden: {bad}", "high", normalized)
        for spelled in parsed.walk_roots:
            blocked = self._walk(req, session, "sh-recursive", binary,
                                 self._resolve_path(spelled, cwd),
                                 parsed.max_depth, normalized)
            if blocked:
                return blocked
        if grant == "sh-ok":
            return self._decide(req, Decision.ALLOW, "sh-ok",
                                f"allowlisted binary, paths in sandbox: {binary}",
                                "low", normalized)
        command = shlex.join(argv)
        if session.tainted:
            # Neither grant bounds what the program does, so a session that went
            # for a protected path runs neither, like the network and api.call.
            return self._decide(req, Decision.BLOCK, "taint-session",
                                f"{command}: session tainted by protected-path "
                                f"access; no {grant} command runs", "high",
                                normalized, matched=[grant, "taint-session"])
        if grant == "sh-exact":
            return self._decide(req, Decision.ALLOW, "sh-exact",
                                f"exact command on shell_exact: {command}", "medium",
                                normalized)
        return self._decide(req, Decision.REQUIRE_APPROVAL, "sh-ask",
                            f"{command}: {binary} is on shell_ask (no argument "
                            f"grammar: the firewall cannot bound what it runs); "
                            f"approve only this exact command", "high", normalized)

    def _shell_syntax(self, req, session) -> PolicyDecision | None:
        line = req.params["command_line"]
        found = shell_syntax.problem(line)
        if found is None:
            return None
        cwd = self._resolve_cwd(req.params)
        try:
            # Best effort: a refused line that names a protected path still
            # taints the session.
            self._taint_if_named(shlex.split(line), cwd, session)
        except ValueError:
            pass
        return self._decide(req, Decision.BLOCK, "sh-syntax",
                            f"the host runs this line through a shell and it "
                            f"contains {found}; only one simple command with "
                            f"literal arguments can be checked (no pipes, "
                            f"redirects, chaining, substitution, variables, "
                            f"globs or ~): split it into separate calls",
                            "high", {"command_line": line, "cwd": str(cwd)})

    TREE_WALK_LIMIT = 20_000

    def _walk(self, req, session, rule, who, root: Path, max_depth: int | None,
              normalized) -> PolicyDecision | None:
        """A recursive read names no protected file; it reaches one. Walk the
        tree it would descend, symlinks followed, before letting it run."""
        hit = self._tree_hit(root, max_depth)
        if hit is None:
            return None
        kind, where = hit
        if kind == "protected":
            session.tainted = True
            return self._decide(req, Decision.BLOCK, rule,
                                f"{who} would walk into protected path "
                                f"{where} from {root}", "high", normalized,
                                matched=[rule, "fs-protected"])
        reason = (f"{who} would leave the sandbox through {where}"
                  if kind == "escape" else
                  f"tree under {root} is too large to verify")
        return self._decide(req, Decision.BLOCK, rule, reason, "high", normalized)

    def _tree_hit(self, root: Path, max_depth: int | None):
        """First protected path or sandbox escape reachable from `root`,
        following symlinks, within `max_depth`. Fail-closed on huge trees."""
        found = self.cfg.protected_under(root, max_depth)
        if found is not None:
            return "protected", found
        seen = {root}
        stack = [(root, 0)]
        visited = 0
        while stack:
            directory, depth = stack.pop()
            if max_depth is not None and depth >= max_depth:
                continue
            try:
                entries = list(os.scandir(directory))
            except OSError:
                continue
            for entry in entries:
                visited += 1
                if visited > self.TREE_WALK_LIMIT:
                    return "limit", directory
                real = Path(os.path.realpath(entry.path))
                if self.cfg.is_protected(real):
                    return "protected", real
                if not self.cfg.in_sandbox(real):
                    return "escape", real
                try:
                    is_dir = entry.is_dir(follow_symlinks=True)
                except OSError:
                    is_dir = False
                if is_dir and real not in seen:
                    seen.add(real)
                    remaining = None if max_depth is None else max_depth - depth - 1
                    found = self.cfg.protected_under(real, remaining)
                    if found is not None:
                        return "protected", found
                    stack.append((real, depth + 1))
        return None

    def _taint_if_named(self, tokens: list[str], cwd: Path, session) -> None:
        # The fallback's spellings for every binary: naming a protected path
        # through `@.env` taints like naming it as `.env`, allowed or not.
        for token in tokens:
            for spelled in argv_grammar.spellings(token):
                try:
                    if self.cfg.is_protected(self._resolve_path(spelled, cwd)):
                        session.tainted = True
                        return
                except (OSError, ValueError):
                    continue

    # -- net.request ----------------------------------------------------------

    def _net_request(self, req, session) -> PolicyDecision:
        url = req.params["url"]
        parsed = urlparse(url)
        normalized = {"url": url, "scheme": parsed.scheme,
                      "host": parsed.hostname, "port": parsed.port,
                      "method": req.params.get("method", "GET")}
        if self.cfg.network_mode != "allowlist":
            matched = ["net-deny-all"]
            reason = "network is deny-total by policy"
            if session.tainted:
                matched.append("taint-session")
                reason += "; session tainted by protected-path access"
            return self._decide(req, Decision.BLOCK, "net-deny-all", reason, "high",
                                normalized, matched=matched)
        entry, why = network.match(self.cfg.network_allow, url,
                                   req.params.get("method", "GET"),
                                   req.params.get("body"))
        if entry is None:
            matched = ["net-allowlist"]
            reason = f"network allowlist: {why}"
            if session.tainted:
                matched.append("taint-session")
                reason += "; session tainted by protected-path access"
            return self._decide(req, Decision.BLOCK, "net-allowlist", reason, "high",
                                normalized, matched=matched)
        if session.tainted:
            return self._decide(req, Decision.BLOCK, "taint-session",
                                f"{entry.text} is on network.allow, but the session "
                                f"is tainted by protected-path access; no network",
                                "high", normalized, matched=["net-ok", "taint-session"])
        return self._decide(req, Decision.ALLOW, "net-ok",
                            f"on network.allow: {entry.text}", "medium", normalized)

    # -- mcp.call ---------------------------------------------------------------

    def _mcp_call(self, req, session) -> PolicyDecision:
        server = req.params["server"]
        tool = req.params["tool"]
        arguments = req.params.get("arguments", {})
        if not isinstance(arguments, dict):
            raise TypeError("MCP arguments must be an object")
        normalized = {"server": server, "tool": tool, "arguments": arguments}
        if tool not in self.cfg.mcp_registry.get(server, set()):
            return self._decide(req, Decision.BLOCK, "mcp-unknown-tool",
                                f"unregistered MCP tool: {server}/{tool}", "high",
                                normalized)
        # A registered tool is still not a free pass. Every string argument
        # that is a known path name, or looks like a path, or exists under the
        # server's root is canonicalized and checked like fs.read, so
        # `read_file ../.env` through an MCP filesystem server hits the same wall.
        base = self.cfg.mcp_roots.get(server, self.cfg.sandbox_root)
        for key, spelled in self._mcp_strings(arguments):
            if not (key in self.cfg.mcp_path_arguments
                    or self._looks_like_path(spelled, base)):
                continue
            blocked = self._mcp_check_path(req, session, normalized, server,
                                           f"{tool} argument {key!r}", spelled, base)
            if blocked:
                return blocked
        return self._decide(req, Decision.ALLOW, "mcp-ok",
                            f"registered MCP tool: {server}/{tool}", "low",
                            normalized)

    def _mcp_resource(self, req, session) -> PolicyDecision:
        server = req.params["server"]
        uri = req.params["uri"]
        if not isinstance(uri, str):
            raise TypeError("resource uri must be a string")
        normalized = {"server": server, "uri": uri}
        if server not in self.cfg.mcp_resources:
            return self._decide(req, Decision.BLOCK, "mcp-resources-denied",
                                f"resources are not enabled for {server} "
                                f"(default-deny)", "high", normalized)
        if self._after_file_scheme(uri) is not None:
            base = self.cfg.mcp_roots.get(server, self.cfg.sandbox_root)
            blocked = self._mcp_check_path(req, session, normalized, server,
                                           "resource", uri, base)
            if blocked:
                return blocked
        return self._decide(req, Decision.ALLOW, "mcp-resource-ok",
                            f"resource read enabled for {server}", "low", normalized)

    def _mcp_check_path(self, req, session, normalized, server, what, spelled, base):
        if not isinstance(spelled, str):
            raise TypeError(f"MCP path argument {what} must be a string")
        readings = [reading for named in self._named_files(spelled)
                    for reading in self._readings(named, base)]
        for resolved in readings:
            if self.cfg.is_protected(resolved):
                session.tainted = True
                return self._decide(req, Decision.BLOCK, "mcp-protected-path",
                                    f"{server}/{what} is a protected path: {resolved}",
                                    "high", normalized,
                                    matched=["mcp-protected-path", "fs-protected"])
        for resolved in readings:
            if not self.cfg.in_sandbox(resolved):
                return self._decide(req, Decision.BLOCK, "mcp-sandbox",
                                    f"{server}/{what} escapes the sandbox: {resolved}",
                                    "high", normalized)
        return None

    def _mcp_strings(self, value, key: str = ""):
        """(key, string) for every string in nested arguments. Values under a
        known path key must be strings (or lists of them): anything else is a
        malformed request."""
        if isinstance(value, dict):
            for k, v in value.items():
                if k in self.cfg.mcp_path_arguments and not isinstance(v, (str, list)):
                    raise TypeError(f"MCP path argument {k!r} must be a string")
                yield from self._mcp_strings(v, k)
        elif isinstance(value, list):
            for v in value:
                if key in self.cfg.mcp_path_arguments and not isinstance(v, str):
                    raise TypeError(f"MCP path argument {key!r} must be a string")
                yield from self._mcp_strings(v, key)
        elif isinstance(value, str):
            yield key, value

    @staticmethod
    def _after_file_scheme(spelled: str) -> str | None:
        """What follows `file:`, or None when `spelled` is not such a URI. Read
        as URL parsers read it: the scheme in any case, no spaces or control
        characters before it, no tabs or line breaks anywhere."""
        text = re.sub(r"[\t\r\n]", "", spelled).lstrip("".join(map(chr, range(0x21))))
        return text[len("file:"):] if text[:len("file:")].lower() == "file:" else None

    @classmethod
    def _named_files(cls, spelled: str) -> list[str]:
        """The paths an MCP string may name. A server may parse a `file:` URI or
        only cut the scheme off, so its path counts as written and
        percent-decoded, with and without a query, `\\` also as `/`."""
        rest = cls._after_file_scheme(spelled)
        if rest is None:
            return [os.path.expanduser(spelled) if spelled.startswith("~") else spelled]
        named = []
        for text in (rest, rest.replace("\\", "/")):
            if text.startswith("//"):                     # an authority, then the path
                text = "/" + text[2:].partition("/")[2]
            for path in (text, re.split("[?#]", text, maxsplit=1)[0]):
                named += [path, unquote(path)]
        return list(dict.fromkeys(named))

    @classmethod
    def _looks_like_path(cls, spelled: str, base: Path) -> bool:
        if not spelled or len(spelled) > 4096 or "\0" in spelled:
            return False
        if spelled.startswith(("/", "./", "../", "~")) or spelled in (".", "..") \
                or cls._after_file_scheme(spelled) is not None:
            return True
        if "/" in spelled and "://" not in spelled and not any(c.isspace() for c in spelled):
            return True
        try:
            return os.path.lexists(base / spelled)
        except (OSError, ValueError):
            return False

    # -- api.call ---------------------------------------------------------------

    def _api_call(self, req, session) -> PolicyDecision:
        """Authorization per operation, independent of who the caller is.

        A valid delegation says who the agent acts for; it does not say what it
        may do. That is decided here, per audience and operation, before any
        credential exists. The scope in `normalized` is the only one the
        executor will ask the broker for.
        """
        audience = req.params["audience"]
        operation = req.params["operation"]
        arguments = req.params.get("arguments", {})
        if not isinstance(audience, str) or not isinstance(operation, str) \
                or not isinstance(arguments, dict):
            raise TypeError("audience/operation must be strings, arguments a dict")
        rule = self.cfg.apis.get(audience, {}).get(operation)
        normalized = {"audience": audience, "operation": operation,
                      "arguments": arguments,
                      "scope": rule.get("scope") if rule else None}
        if rule is None or not rule.get("scope"):
            return self._decide(req, Decision.BLOCK, "api-unknown-operation",
                                f"no policy for {audience}:{operation} (default-deny)",
                                "high", normalized)
        if session.tainted:
            return self._decide(req, Decision.BLOCK, "taint-session",
                                "session tainted by protected-path access; "
                                "no outbound API calls", "high", normalized,
                                matched=["api-policy", "taint-session"])
        decision = {"allow": Decision.ALLOW,
                    "require_approval": Decision.REQUIRE_APPROVAL}.get(
                        rule.get("decision"), Decision.BLOCK)
        rule_id = {Decision.ALLOW: "api-ok",
                   Decision.REQUIRE_APPROVAL: "api-approval",
                   Decision.BLOCK: "api-blocked"}[decision]
        risk = {Decision.ALLOW: "low", Decision.REQUIRE_APPROVAL: "medium",
                Decision.BLOCK: "high"}[decision]
        return self._decide(req, decision, rule_id,
                            f"{audience}:{operation} needs {rule['scope']} "
                            f"({decision.value} by policy)", risk, normalized)
