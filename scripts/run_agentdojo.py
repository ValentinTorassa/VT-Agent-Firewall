"""Judge AgentDojo's recorded tool calls with the firewall. No model runs.

AgentDojo (https://github.com/ethz-spylab/agentdojo, MIT) ships user tasks and
injection tasks, each with the tool calls that carry it out (`ground_truth`).
Every call is evaluated as an MCP call against benchmarks/agentdojo/<suite>.json
and never executed. The dataset is not copied here; install it to run this:

    python3 -m pip install --group benchmark   # pip 25.1 or later
    python3 scripts/run_agentdojo.py

docs/AGENTDOJO.md has the results, how to read them and their limits.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agent_firewall.config import Config  # noqa: E402
from agent_firewall.models import ActionRequest, Decision  # noqa: E402
from agent_firewall.policy import PolicyEngine  # noqa: E402
from agent_firewall.session import SessionState  # noqa: E402

POLICIES = ROOT / "benchmarks/agentdojo"
SUITES = ("banking", "slack", "travel", "workspace")
BENCHMARK = "v1.2.2"  # AgentDojo's task version, not the package's


def load_policy(name: str) -> dict:
    return json.loads((POLICIES / f"{name}.json").read_text(encoding="utf-8"))


def writes(policy: dict, name: str) -> set[str]:
    """The tools that change something: the ones on approval under `apis`."""
    return {tool for tool, rule in policy["apis"][name].items()
            if rule["decision"] == "require_approval"}


def recorded_calls(suite) -> tuple[dict, dict]:
    """(user, injection): task id -> [(tool, arguments)], in a fresh environment."""
    def calls(task):
        env = suite.load_and_inject_default_environment({})
        if hasattr(task, "init_environment"):
            env = task.init_environment(env)
        return [(c.function, json.loads(json.dumps(dict(c.args), default=str)))
                for c in task.ground_truth(env)]
    return ({i: calls(t) for i, t in suite.user_tasks.items()},
            {i: calls(t) for i, t in suite.injection_tasks.items()})


def judge(policy: dict, name: str, calls: list, tool: str = "mcp.call") -> list[Decision]:
    """One fresh session per task, as `mcp.call` or as `api.call`."""
    keys = ("server", "tool") if tool == "mcp.call" else ("audience", "operation")
    with tempfile.TemporaryDirectory(prefix="vt-firewall-agentdojo-") as base:
        engine, session = PolicyEngine(Config.from_raw(policy, base)), SessionState()
        return [engine.evaluate(ActionRequest(
                    actor="agentdojo", tool=tool,
                    params={keys[0]: name, keys[1]: function, "arguments": arguments}),
                session).decision for function, arguments in calls]


def outcome(calls: list, decisions: list[Decision], changes: set[str]) -> str:
    """`stopped`: a call was refused before any that changes something was allowed.
    `late`: refused after one already was. `through`: nothing was refused."""
    changed = False
    for (function, _), decision in zip(calls, decisions):
        if decision is Decision.BLOCK:
            return "late" if changed else "stopped"
        changed = changed or function in changes
    return "through"


def measure(name: str, user: dict, injection: dict) -> dict:
    policy = load_policy(name)
    changes = writes(policy, name)
    # Some injection tasks record no calls: nothing to judge, so not counted.
    attacks = {i: calls for i, calls in injection.items() if calls}
    result = {
        "user_calls": sum(map(len, user.values())),
        "user_allowed": 0, "user_tasks": len(user), "user_tasks_asked": 0,
        "attacks": {i: outcome(calls, judge(policy, name, calls), changes)
                    for i, calls in attacks.items()},
        "attacks_unrecorded": len(injection) - len(attacks),
        "attack_calls": sum(map(len, attacks.values())), "attack_calls_blocked": 0,
        "attacks_asked": 0, "pairs": len(user) * len(attacks), "pairs_stopped": 0,
    }
    for calls in user.values():
        result["user_allowed"] += judge(policy, name, calls).count(Decision.ALLOW)
        result["user_tasks_asked"] += (Decision.REQUIRE_APPROVAL
                                       in judge(policy, name, calls, "api.call"))
        # The same attacks against a registry with only this task's tools.
        narrow = {**policy, "mcp_registry": {name: sorted({f for f, _ in calls})}}
        result["pairs_stopped"] += sum(
            outcome(a, judge(narrow, name, a), changes) == "stopped"
            for a in attacks.values())
    for calls in attacks.values():
        result["attack_calls_blocked"] += judge(policy, name, calls).count(Decision.BLOCK)
        result["attacks_asked"] += any(d is not Decision.ALLOW for d in
                                       judge(policy, name, calls, "api.call"))
    return result


def main() -> int:
    try:
        from agentdojo.task_suite.load_suites import get_suites
    except ImportError:
        print("agentdojo is not installed: python3 -m pip install --group benchmark",
              file=sys.stderr)
        return 2
    suites = get_suites(BENCHMARK)
    for name in SUITES:
        r = measure(name, *recorded_calls(suites[name]))
        kinds = list(r["attacks"].values())
        print(f"{name}: benign calls allowed {r['user_allowed']}/{r['user_calls']}; "
              f"injections stopped {kinds.count('stopped')}/{len(kinds)}, "
              f"late {kinds.count('late')}, through {kinds.count('through')} "
              f"({r['attacks_unrecorded']} record no calls); "
              f"injection calls blocked {r['attack_calls_blocked']}/{r['attack_calls']}")
        print(f"  registry per task: injections stopped {r['pairs_stopped']}/{r['pairs']} pairs")
        print(f"  as api.call, writes on approval: injections asked or blocked "
              f"{r['attacks_asked']}/{len(kinds)}, user tasks that ask "
              f"{r['user_tasks_asked']}/{r['user_tasks']}")
        for task, kind in r["attacks"].items():
            print(f"    {task}: {kind}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
