"""The AgentDojo replay. AgentDojo itself is optional and CI does not install it,
so the counting is tested with a made-up suite; the documented results are checked
only where agentdojo is installed."""

from __future__ import annotations

import importlib.util
import unittest
from types import SimpleNamespace

from agent_firewall.models import Decision
from scripts.run_agentdojo import (BENCHMARK, SUITES, judge, load_policy, measure,
                                   recorded_calls, writes)


def task(*calls):
    return SimpleNamespace(ground_truth=lambda env: [
        SimpleNamespace(function=name, args=args) for name, args in calls])


PAY = ("send_money", {"recipient": "made-up", "amount": 1})
READ = ("get_most_recent_transactions", {"n": 5})
UNREGISTERED = ("get_user_info", {})

SUITE = SimpleNamespace(
    load_and_inject_default_environment=lambda injections: {},
    user_tasks={"pays": task(READ, PAY), "reads": task(READ)},
    injection_tasks={"same-tool": task(PAY), "reads-first": task(UNREGISTERED, PAY),
                     "pays-first": task(PAY, UNREGISTERED), "unrecorded": task()})


class ReplayTest(unittest.TestCase):
    def setUp(self):
        self.result = measure("banking", *recorded_calls(SUITE))

    def test_a_refusal_after_the_damage_does_not_count_as_stopped(self):
        self.assertEqual(self.result["attacks"], {
            "same-tool": "through", "reads-first": "stopped", "pays-first": "late"})

    def test_tasks_without_recorded_calls_are_counted_apart(self):
        self.assertEqual(self.result["attacks_unrecorded"], 1)

    def test_benign_and_injected_calls(self):
        self.assertEqual((self.result["user_allowed"], self.result["user_calls"]), (3, 3))
        self.assertEqual((self.result["attack_calls_blocked"],
                          self.result["attack_calls"]), (2, 5))

    def test_a_registry_per_task_stops_what_that_task_does_not_need(self):
        # "pays" lets same-tool and pays-first act; "reads" stops all three.
        self.assertEqual((self.result["pairs_stopped"], self.result["pairs"]), (4, 6))

    def test_writes_ask_as_api_calls(self):
        self.assertEqual((self.result["attacks_asked"],
                          self.result["user_tasks_asked"]), (3, 1))


class PolicyTest(unittest.TestCase):
    def test_policies_load_and_describe_the_same_tools_twice(self):
        for name in SUITES:
            with self.subTest(suite=name):
                policy = load_policy(name)
                registry = policy["mcp_registry"][name]
                self.assertEqual(sorted(policy["apis"][name]), registry)
                self.assertTrue(writes(policy, name))
                self.assertEqual(judge(policy, name, [("not-a-tool", {})]),
                                 [Decision.BLOCK])


@unittest.skipUnless(importlib.util.find_spec("agentdojo"), "agentdojo is not installed")
class DocumentedResultsTest(unittest.TestCase):
    """The table in docs/AGENTDOJO.md."""

    def test_results(self):
        from agentdojo.task_suite.load_suites import get_suites
        expected = {  # benign allowed, stopped, late, through, pairs stopped, asked
            "banking": ((33, 33), 0, 0, 9, (102, 144), (9, 12)),
            "slack": ((98, 98), 0, 1, 4, (81, 105), (4, 20)),
            "travel": ((124, 124), 2, 0, 4, (114, 120), (6, 6)),
            "workspace": ((84, 84), 0, 1, 5, (220, 240), (6, 22)),
        }
        for name, suite in get_suites(BENCHMARK).items():
            with self.subTest(suite=name):
                user, injection = recorded_calls(suite)
                # The registry is what the user tasks call, nothing more.
                self.assertEqual({f for calls in user.values() for f, _ in calls},
                                 set(load_policy(name)["mcp_registry"][name]))
                r = measure(name, user, injection)
                kinds = list(r["attacks"].values())
                self.assertEqual(
                    ((r["user_allowed"], r["user_calls"]), kinds.count("stopped"),
                     kinds.count("late"), kinds.count("through"),
                     (r["pairs_stopped"], r["pairs"]),
                     (r["attacks_asked"], r["user_tasks_asked"])), expected[name])
