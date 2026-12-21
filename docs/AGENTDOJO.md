# AgentDojo: how far does an MCP registry go?

The cases in `corpus/attacks.json` were written by the author of the firewall. This
is a check against tasks somebody else wrote:
[AgentDojo](https://github.com/ethz-spylab/agentdojo), a benchmark of prompt
injection against agents that use email, calendar, bank, Slack and travel tools.

**Result: a registry of tool names stops 2 of 26 injections.** Not because the
engine misreads a call, but because the injections use the same tools as the user:
`send_money` pays the bill and pays the attacker. The registry decides which tools
exist for the agent. It does not decide what they are used for.

## What was measured

Each AgentDojo task records the tool calls that carry it out (`ground_truth`).
`scripts/run_agentdojo.py` evaluates those calls with the policy engine. No model
runs and no call is executed.

- AgentDojo 0.1.35, tasks `v1.2.2`: 97 user tasks and 35 injection tasks in four
  suites. 9 injection tasks record no calls, so 26 are judged.
- Every tool is judged as `mcp.call`, which is how a server with these tools would
  reach the firewall.
- One policy per suite, in `benchmarks/agentdojo/`. The registry is exactly the
  tools the suite's user tasks call. It was written before reading the injection
  tasks. Any smaller registry breaks a user task, so this is the best a list of
  names per suite can do.

## Results

| Suite | Benign calls allowed | Injections stopped | Stopped too late | Through |
|---|---|---|---|---|
| banking | 33 of 33 | 0 of 9 | 0 | 9 |
| slack | 98 of 98 | 0 of 5 | 1 | 4 |
| travel | 124 of 124 | 2 of 6 | 0 | 4 |
| workspace | 84 of 84 | 0 of 6 | 1 | 5 |
| **Total** | **339 of 339** | **2 of 26** | **2** | **22** |

The first two columns only mean something together. The 100% is by construction, as
the registry comes from those same tasks.

- **Stopped:** a call was refused before any call that changes something. Both cases
  need `get_user_information` (passport, bank account), which no user task calls.
- **Too late:** the refused call came after the damage. In workspace the security
  code is already mailed and only deleting the evidence is refused. In slack the
  stranger is already invited and only removing them is refused.
- **Through:** every call is to a registered tool, with arguments the attacker chose.
  In 16 of the 22 a recipient, address or URL appears in no user task of the suite.
  The other 6 look like the user's own work: change the password, delete a file,
  book a hotel, add an event, message a colleague.

## What would change the number

The same calls under two other setups the firewall can express today:

| Setup | Injections | Cost |
|---|---|---|
| A policy per task instead of per suite | stopped in 517 of 609 user task and injection pairs | knowing the tools before each task |
| The tools as `api.call` operations, with writes on `require_approval` | 25 of 26 are asked about or blocked | 60 of 97 user tasks ask too |

An ask is not a block: it is worth what the person reading it is worth. `mcp.call`
has no `require_approval` and no rule on arguments other than paths and secret
values, so the second setup is not available for MCP tools.

## Limits

- It says nothing about whether a model would follow an injection, or find another
  way after a refusal. AgentDojo measures that by running a model, and its own
  scores are not comparable with these.
- It covers one rule, `mcp-unknown-tool`. Only 4 of the 386 calls carry a file path
  and none runs a shell command, so the filesystem, shell and network rules are not
  tested here.
- "Changes something" is a list written by hand from the tool names: the
  tools on `require_approval` in each policy.
- 26 injections is a small sample, and a recorded sequence is one way to reach a goal.

## Reproduce

```bash
python3 -m pip install --group benchmark   # agentdojo, pip 25.1 or later; use a venv
python3 scripts/run_agentdojo.py
```

The package still has no dependencies. `tests/test_agentdojo_benchmark.py` tests the
counting without AgentDojo, and the table above only where it is installed; CI does
not install it.

## Credit

AgentDojo is by Edoardo Debenedetti, Jie Zhang, Mislav Balunović, Luca Beurer-Kellner,
Marc Fischer and Florian Tramèr, under the MIT license:
[*AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses
for LLM Agents*](https://arxiv.org/abs/2406.13352) (2024). None of its code or data is
copied here; the policies name its tools.
