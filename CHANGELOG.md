# Changelog

## 0.4.2 — 2026-12-31

Security fixes. The decision changes only for requests that reach a protected
path or leave the sandbox, and for writes outside `writable_dirs`.

- `grep -d` and `--directories` count as a recursive walk with any value other
  than `read` and `skip`.
- A path with `..` after a symlink is checked as the kernel opens it and as a
  program that drops the `..` by name first does (`fs.read`, `fs.write`, MCP,
  and binaries without a grammar).
- `file:` URIs in MCP arguments and resources are read as URL parsers read them:
  the scheme in any case, percent-encoding, a query or a fragment.
- The MCP proxy relays only the members of a JSON-RPC message.
- Approval prompts and the hook's reasons write control characters and direction
  overrides as escapes.

## 0.4.1 — 2026-12-25

Claude Code's own search tools, `Grep` and `Glob`, get the check that `grep -r`
and `find` already had.

**Upgrading takes a second step: add `Grep|Glob` to the `matcher` in your Claude
Code settings.** `pip` does not change that file and the hook does not let the
agent change it, so edit it by hand, after upgrading the package, in every
`matcher` that runs `vt-agent-firewall-hook`. Keep anything you added to it, such
as `|mcp__.*`:

```json
"matcher": "Bash|Monitor|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit|WebFetch",
```

With the matcher of 0.4.0 or earlier everything else works as before, but Claude
Code never calls the hook for those two tools: `Grep` on `.env` still reads it with
no check and no audit record. Codex settings do not change.

- **Claude Code's `Grep` and `Glob` are checked (`fs-recursive`).** They were not
  in the example matcher, so where Claude Code offers them (a read-only subagent,
  Code Mode, a session without `Bash`) `Grep` on `.env` read it with no check and
  no audit record. They now become an `fs.read` of the whole tree, with the check
  `grep -r` and `find` already get. Upgrade the package before the matcher: with
  0.4.0 or earlier the hook denies both as unknown tools.
- **Behaviour change**, once they are in the matcher: a search that would reach a
  protected path is denied and taints the session, as with `grep -r`. With the
  policy inside the project that is every search from its root; one below it
  (`path: "src"`, `src/**/*.py`) runs as before.

## 0.4.0 — 2026-10-29

Grants narrower than a whole binary or the whole network, learning that counts
an ask only once it ran, and the two failures the OWASP ROS:SEC 2026 talk shows
in the firewall itself, closed past the fixes it cites: an allowlist that still
lets a secret out, and an agent that can change what judges it.

- **Secret values never leave in a request (`secret_files`, `secret-egress`).**
  An allowlist could still let a secret out: a value that reached the agent
  some other way went out in the query string of an origin on `network.allow`,
  as a form field of an allowlisted `curl`, in a file under `writable_dirs`, or
  in an MCP or API argument. The firewall now reads the files on
  `secret_files` and takes the values of keys that name a credential
  (`API_KEY`, `DB_PASSWORD`, `_authToken`), URL passwords and lines that are
  not assignments (token files, PEM bodies), 8 characters or more. A request
  that carries one in any param of any tool, as written, percent-decoded once
  or twice, in base64 at any offset or in hex, is refused before any other
  rule, malformed or not, and taints the session. Its audit record keeps the
  file, the key and the names of the params, never their values (verbose audit
  too); so does the learning trace, and nothing a session did after a
  `secret-egress` is learned from. Each secret file is a protected path. A
  directory, a file over 1 MiB or an unreadable one is a policy that cannot
  load; a missing one has no values. `agent_firewall/egress.py`.
- **`protected_names`**: name patterns protected wherever they appear under the
  sandbox, and everything below them (`.env.*`, `*.pem`, `.aws`), so a copy the
  list does not spell out (`.env.local`, `api/.env`) is protected too. Names
  above the sandbox root do not count.
- **Protected paths and names compare without case.** On a case-insensitive
  filesystem (macOS by default) `cat .ENV` opened `.env` and was allowed:
  realpath keeps the case it was given. **Behaviour change:** on a
  case-sensitive filesystem `.ENV` is protected too.
- **The agent hook keeps a session's taint across calls.** Each call is a new
  process, so after a denied `Read .env` the next call (a fetch to an allowed
  origin, a `shell_ask` interpreter) started clean. The hook now records
  tainted session ids in `<audit>.tainted`, next to the audit log and protected
  like it; a store that cannot be read taints every session, one that cannot be
  opened or written denies. **Behaviour change:** in a session that went for a
  protected path, later network, `shell_ask` and `shell_exact` calls are
  `taint-session`, as in the gateway. The learning trace's `tainted` is the
  session's.
- **The agent hook protects the host settings that install it**, whether they
  exist or not: `.claude/settings.json`, `.claude/settings.local.json` and
  `.mcp.json` under `--base-dir`, the sandbox root and `CLAUDE_PROJECT_DIR`;
  `~/.claude/settings.json` (or `CLAUDE_CONFIG_DIR`) and `~/.claude.json`; for
  Codex, `.codex/config.toml` and `.codex/hooks.json` in the project and in
  `CODEX_HOME`. Writing `disableAllHooks`, pointing `--policy` at another file
  or adding an MCP server that skips the proxy is `fs-protected`.
  **Behaviour change:** calls that name these files were decided like any
  other path. Learning traces list them in `self_protected`.
- **`--protect PATH`** (hook and MCP proxy, repeatable) protects any other file
  the setup depends on: a wrapper script, the client config that launches the
  proxy.
- **`--policy-sha256 HEX`** (hook and MCP proxy; `policy_sha256=` in `Gateway`,
  `sha256=` in `Config`) pins the policy file. One changed by a route the hook
  does not see (an allowed `git checkout`, a test runner, an unmatched tool, a
  process outside the agent) is not loaded: the hook denies every call
  (`fail-closed`, audited with both digests) and records nothing on
  `PostToolUse`; the proxy refuses to start. The proxy also exits with a
  message, not a traceback, on a policy it cannot load.
- `policies/default.json` and `examples/hooks/agent-firewall.json` use
  `protected_names` and `secret_files`. Corpus: 58 cases (eight new: secret
  values through allowed channels, copies by name, another case), with
  `setup.files`. `tests/test_allowlist_exfil.py` and
  `tests/test_policy_integrity.py` run each scenario as it decided before, then
  refused. README, README.es, `docs/AGENT_HOOKS.md` (a section on keeping the
  firewall out of the agent's reach), `docs/LEARNING.md` and the threat model
  document the keys, the flags and their limits.

- **A param of the wrong type is refused, never raised** (#12). Each tool's
  params are type-checked before any rule runs: `path`, `cwd`, `content`,
  `command`, `command_line`, `url`, `method`, `body`, `server`, `tool`, `uri`,
  `audience` and `operation` must be strings when present, `args` a list of
  strings or numbers, `via_shell` a boolean, and MCP and API `arguments` JSON
  data. Anything else is `parse-error`. Before, a `url` of `123` raised
  `AttributeError`, so the caller had to fail closed on its own; `args` as a
  dict ran its keys as argv; `via_shell: 0` skipped the shell-syntax check, and
  a non-string `content` was allowed and then failed in the executor.
  Behaviour change: `{"method": null}` or `["GET"]` is `parse-error`, not
  `net-allowlist`, and `cwd: null` is refused instead of meaning the sandbox root.
- `PolicyEngine.evaluate` never raises: any other failure while evaluating (a
  nesting too deep to walk, a cycle) is a `parse-error` refusal too.
- A request whose params JSON cannot encode (bytes, a non-string key, a cycle)
  no longer breaks the audit store and turns the gateway `fail-closed` until
  restart: the record is written with those values replaced by their type (and
  length, for bytes), never their content.
- Corpus: three cases with wrong-typed params for every tool.

- **`@file` arguments are checked for every binary without a grammar** (#11).
  `shell_ask` and `shell_exact` already looked inside `@file`, `--opt=@file` and
  `-d@file`; a binary on `shell_allowlist` did not, so with `curl` allowlisted
  `curl -d @.env URL` was `sh-ok` and sent the file. The conservative fallback
  now treats as paths every operand, `--opt=value` value and attached short
  value (`-o/tmp/x`), each also without a leading `@`, and refuses any value
  after `=` or name after `@` (`-F f=@.env`, `--data-urlencode name@.env`)
  that is a protected path. It applies to all three grants.
- Behaviour change, stricter for existing policies: with a grammar-less binary
  allowlisted, `curl -d @.env`, `--data=@.env`, `-d@.env`, `-F f=@.env` and
  `name@.env` go from allow to `sh-paths`, and so do `-d @/etc/hosts`,
  `-d@../x` and `-o/tmp/x`, which leave the sandbox (as `-T /etc/hosts` and
  `-o /tmp/x` already did). Binaries with a grammar decide as before.
- `--learn-mode ask` refuses these instead of asking about them: it asks only
  when the rest of the policy would let the call through, and now it would not.
- Naming a protected path through any of these spellings taints the session,
  even when the binary is off the allowlist (`curl -d @.env` did not).
- Corpus: the four spellings from the issue, `name@.env` and two sandbox escapes.

- **The MCP proxy protects its own policy file and audit log** (#8). At startup
  `vt-agent-firewall-mcp` adds the real paths of `--policy` and `--audit`
  (`realpath`: symlinks and relative paths resolved) to the protected paths, as
  the agent hook does with its own: a `tools/call` or `resources/read` that names
  either is refused with `mcp-protected-path` before the server sees it, and taints
  the session like any protected path. **Behaviour change:** calls that name
  either file used to be decided like any other path (inside the sandbox, a read
  or a registered write reached the server). With `--learn`, each observation's
  `self_protected` lists both next to the trace, so the proposal keeps them
  protected when it replays.
- **`--drop-unused` narrows only what the traces cover** (#9). The hook's
  surfaces (allowlisted binaries, writable directories, `shell_ask`,
  `shell_exact`, `network.allow`) are listed as unused and dropped only when a
  trace includes hook observations: with traces from the MCP proxy alone, which
  never sees a shell command, a write or a fetch, they are kept and the report
  says how many. Before, such a trace made every binary and directory look
  unused, and `--drop-unused` removed them all.
- `vt-agent-firewall-propose` now lists the registered tools of each MCP server
  a proxy trace covers that no allowed `tools/call` used, and `--drop-unused`
  removes them. Servers no proxy trace names are left alone, as before.
- **Learning mode counts an ask only after your yes** (#4). Registered for
  `PostToolUse` as well, `vt-agent-firewall-hook --learn` appends a `ran` record
  (session, `tool_use_id`, tool name; never the tool's output) for each call the
  host ran. `vt-agent-firewall-propose` treats an ask (`fs-write-scope`, or
  `learn-ask` in ask mode) as evidence only when a `ran` record matches it; one
  you refused at the prompt moves to "Not learned from", and the report says how
  many asks were unconfirmed. Denials are unaffected.
- The `PostToolUse` call never changes the agent's outcome: no JSON, never exit
  2, nothing audited. A `ran` record that cannot be written is missing, so the
  ask is not learned from (the evidence fails closed); the hook exits 1, a hook
  error shown to the user only. Without `--learn` the event is a no-op.
- Trace format version 2 (`kind`: `decision` or `ran`). Version 1 traces from
  0.3.0 still read, but have no `ran` records, so none of their asks is learned
  from and the report says so: record again with `PostToolUse` registered.
- `examples/hooks/claude-code-settings-learn.json`: the settings for learning,
  with the same command on `PreToolUse` and `PostToolUse`.
- `scripts/run_learning_demo.py` sends `PostToolUse` after each call that runs
  and refuses two asks; `docs/LEARNING.md` documents the event, the trace
  records and the limits.
- **The MCP proxy records learning traces** (#5): `vt-agent-firewall-mcp --learn
  TRACE` writes one observation per `tools/call` and `resources/read`, before
  anything reaches the server, with the hook's guarantees: the answers do not
  change, the trace is added to the protected paths, and once it cannot be
  opened or written every call is refused (`fail-closed`) until restart.
  Enforce only. One proxy run is one session.
- `Gateway.handle_with_result(req, observe=...)` hands each decision's record
  to an observer before anything executes; if the observer fails, an allowed
  action is not executed and its intent is resolved as a `fail-closed` block.
- `vt-agent-firewall-propose` replays `mcp.resource` observations against the
  policy too, and explains `mcp-resources-denied`.
- **Narrower grants in the policy** (#3): three optional keys, each lifting one
  refusal and nothing else. Policies without them decide exactly as before; a
  malformed entry is a policy that cannot load, so the hook denies everything.
  - `shell_ask`: binaries off the allowlist that become `require_approval`
    (`sh-ask`) instead of `sh-allowlist`, when every other shell check passes.
    Bare names only. Denied where nobody can answer: Codex, `bypassPermissions`,
    a gateway without a terminal.
  - `shell_exact`: argv lists allowed exactly as written (`sh-exact`). Extra or
    missing words, `VAR=value` prefixes, shell syntax and other spellings of the
    program (`/usr/bin/python3`, `./python3`) do not match; a program written
    with a slash matches the file it resolves to.
  - `network.mode: "allowlist"` with `network.allow`: GET and HEAD without a body
    to listed origins (`net-ok`), everything else `net-allowlist`. Entries are
    `scheme://host[:port][/path]`, with `*.` for subdomains. URLs that two
    parsers could read differently are refused: user info, backslashes, `%` in
    the host, non-canonical IPs (`127.1`, `2130706433`) and ports, whitespace,
    non-ASCII, dot segments under a path prefix.
  - Paths, the sandbox, options, recursive walks and `sh-syntax` still apply, and
    the two shell grants also look inside `@file`, `--opt=@file` and `-d@file`.
    A tainted session gets none of the three (`taint-session`).
  - The executor no longer follows redirects; a 3xx is reported, not fetched.
- `vt-agent-firewall-propose` proposes `shell_ask` for a binary without an
  argument grammar (an ask, never an allow) and lists, with the entry to copy,
  the exact commands the session ran (`shell_exact`) and the origins it fetched
  (`network.allow`, flagged when local or cleartext): allowing what the firewall
  cannot bound stays a human decision. An `sh-ask` or `learn-ask` counts only
  with a `ran` record, so a refused prompt never becomes a candidate. Unused
  entries of the new keys are reported and dropped with `--drop-unused`.
- Corpus: 45 cases (19 new) with per-case policy keys (`policy.set`), covering
  each new grant's bypasses; `tests/test_policy_model.py`; README, README.es,
  `docs/LEARNING.md`, `docs/AGENT_HOOKS.md` and the threat model document the
  keys and their limits.

## 0.3.0 — 2026-10-23

Learning mode: observe a real session, then propose a policy instead of writing
one from scratch.

- **Recording (`vt-agent-firewall-hook --learn TRACE`):** one observation per
  request in a JSONL trace (the normalized action, the policy's decision, the
  session, and provenance: sandbox root, a digest of the policy file, the hook's
  own protected files). Written content stays a digest, as in the audit log. The
  trace is added to the protected paths, and a trace that cannot be written denies
  (`fail-closed`).
- **Two modes:** `--learn-mode enforce` (default) answers exactly as without
  `--learn`. `--learn-mode ask` (Claude Code only) turns a refusal by
  `sh-allowlist` or `mcp-unknown-tool` into Claude Code's prompt (`learn-ask`)
  when the call passes every other check with that grant; every other refusal
  stays a denial, and a session that named or reached a protected path is not
  asked again. Audited as `require_approval` with the original rule in
  `rules_matched`.
- **Proposals (`vt-agent-firewall-propose`, `agent_firewall/learn.py`):** replays
  the traces against the policy and writes a proposed policy and a report: each
  grant with how often it was seen, in how many sessions, and examples. It only
  proposes writable directories (the first one under the sandbox root, never the
  root or a hidden directory) and binaries with an argument grammar. Binaries
  without one (interpreters, network clients, binaries that write), MCP tools and
  files in the root are listed for a human decision; protected paths, the
  sandbox, network and forbidden arguments are copied unchanged. Observations
  after a session's protected-path access and refusals at approval are not
  learned from. The proposal is replayed against every observation and refused
  if any other decision got looser; it is never written over the policy.
  `--drop-unused` also removes allowlisted binaries and writable directories no
  observation used.
- `Gateway.decide(relax=...)` lets a caller turn a decision into an
  approval-gated one before it is audited (never into an allow), and
  `Config.from_raw` builds a config from a parsed policy.
- Docs: `docs/LEARNING.md` (modes, what is and is not proposed, a walkthrough on
  `demo_workspace` with `scripts/run_learning_demo.py`, limits); README and
  README.es.
- Tests: `tests/test_learn.py` (recording, ask mode, proposals, the CLI, and the
  whole attack corpus learned case by case without a single grant).

## 0.2.0 — 2026-10-04

The policy now reaches an agent host's built-in tools, not only MCP tools.

- **Agent hook (`vt-agent-firewall-hook`, `agent_firewall/hook.py`):** a
  `PreToolUse` hook for Claude Code and Codex. `Bash` and `Monitor` become
  `shell.run`, `Read` becomes `fs.read`, `Write`/`Edit`/`MultiEdit`/`NotebookEdit`
  become `fs.write`, `WebFetch` and WebSocket monitors become `net.request`,
  `mcp__<server>__<tool>` becomes `mcp.call`, and a Codex `apply_patch` becomes one
  `fs.write` per file it touches; any other tool is denied (`unknown-tool`).
  `block` answers deny (JSON on stdout and exit 2 with the reason on stderr),
  `require_approval` answers Claude Code's `ask` (denied on Codex, which ignores
  `ask` from a hook, and in Claude Code's `bypassPermissions` mode), and `allow`
  stays silent so the host's own permission rules still apply (`--emit-allow` for
  an explicit allow on Claude Code).
- **Fail-closed hook:** malformed input, an unmapped tool, an unreadable policy, an
  unavailable audit log, an internal error and the hook's own deadline
  (`--deadline`, 20 s, below the host timeout) all deny with exit 2, the only exit
  code both hosts treat as a block. The policy file and the audit log are added to
  the protected paths, so the agent can neither read nor rewrite them.
- **`sh-syntax` (`agent_firewall/shell_syntax.py`):** a `shell.run` request marked
  `via_shell`, because a host will hand the line to bash or zsh, must be one simple
  command with nothing for the shell to expand. `cat notes.txt; curl ...`,
  `cat .e*`, `cat $(echo .env)` and redirects used to look like `cat` with odd
  file names. A refused line that names a protected path still taints the session.
- **Audit without execution:** `Gateway.decide()` runs the policy and records the
  decision without executing; an allowed call gets a fsynced `delegated` record
  before the host may act. `Gateway.refuse()` records input that could not become
  a request (`parse-error`, with a digest of the raw input). Hook records carry
  `host`, `host_tool`, `session_id`, `permission_mode` and the host's `tool_use_id`
  as `correlation_id`.
- **Audit writes are locked:** each record is written under an exclusive advisory
  lock (POSIX), so parallel hook processes appending to one log keep every record
  on its own line.
- Docs: `docs/AGENT_HOOKS.md` (install for both hosts, a smoke test, what it blocks,
  the protocol details it relies on, its limits), with examples in
  `examples/hooks/`. README, README.es and the threat model cover the hook.
- Tests: `tests/test_hook.py` (deny, ask, allow, malformed input, fail-closed paths,
  audit records, Codex patches, a real subprocess run). The corpus has 26 cases;
  the five new ones are lines a host shell would expand.
- CI checks the `vt-agent-firewall-hook` entry point.

## 0.1.1 — 2026-09-30

Closes the bypasses found in the 2026-09-29 review. Every one is a regression test
(`tests/test_bypasses.py`, `tests/test_mcp_proxy.py`) and a corpus case.

- **Protected paths cover everything under them.** Entries used to match exactly, so
  a file inside a protected directory could be read.
- **Shell arguments follow a grammar per binary** (`agent_firewall/argv.py`) instead
  of "every non-flag token is a path". Option values are path-checked
  (`grep --file=.env`, `-f.env`, `--exclude-from=`, `find -newer`), and options the
  grammar does not know are refused (`sh-args`), e.g. `wc --files0-from=`.
- **Recursive walks are checked (`sh-recursive`).** `grep -r '' .` named no protected
  file and dumped `.env`; `grep -R` through a symlinked directory, `grep -d recurse`,
  `ls -R` and `find` without a bounding `-maxdepth` did the same. The gateway now
  walks the tree, symlinks followed, and blocks when it reaches a protected path or
  leaves the sandbox.
- **`find` predicates are an allowlist.** `-fprint` overwrote a file without
  approval; `-fprint0`, `-fprintf`, `-fls`, `-ok`, `-okdir` were also open.
- **Taint on potential access.** Naming or reaching a protected path taints the
  session even when that request is blocked for another reason.
- **MCP proxy:** every path-like argument is checked, under any name and nested,
  and paths outside the sandbox are blocked (`mcp-sandbox`); relative paths can
  resolve against the server's root (`mcp_roots`). `resources/read` goes through the
  policy and is denied by default (`mcp-resources-denied`). Only known methods are
  relayed, JSON-RPC batches are rejected (they used to crash the proxy), and a
  `tools/call` sent as a notification is dropped instead of relayed.
- **Executor:** shell commands get `/dev/null` as stdin, so `grep foo` with no file
  cannot read the proxy's JSON-RPC channel.
- **Audit minimization:** written content is recorded as SHA-256 plus length and
  network bodies as a 64-character preview plus digest; `audit_verbose` keeps the
  full values for debugging.
- `tests/test_model_following.py` is plain unittest, so CI runs it (it imported
  pytest, which CI does not install, and the release workflow failed with it).
- Docs: the threat model and README no longer say allowed actions are audited after
  execution, the corpus count is right (21 cases), and the limitations name what is
  still open.

## 0.1.0 — 2026-09-24

First public release, the reference implementation for the talk *"Dónde se rompe
OAuth cuando el que llama es un agente"* (OWASP Village, Ekoparty 2026).

- **Gateway pipeline:** normalize → default-deny policy → human approval → append-only
  audit → executor, fail-closed when parsing fails or the audit store is unavailable.
- **Delegated credentials (`api.call`):** a token broker holds the user's grant and
  refresh token; each allowed call gets its own token for one audience and one scope,
  valid five minutes, with the agent as actor. The policy decides each operation
  before any token exists. Revocation kills live tokens.
- **The four OAuth failure modes** as paired tests (`tests/test_delegation.py`):
  the naive pattern where the attack works, and the same attack stopped.
- **MCP proxy** (`vt-agent-firewall-mcp`): the gateway in front of any stdio MCP
  server. Filters `tools/list`, checks path arguments, blocks unregistered tools,
  pins the server's code by SHA-256. Checked against
  `@modelcontextprotocol/server-filesystem` 0.2.0.
- Threat model mapped to the OWASP Top 10 for LLM Applications (2025) and the OWASP
  Top 10 for Agentic Applications (2026).
- Apache-2.0. Standard library only, Python 3.11+.
