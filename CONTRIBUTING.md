# Contributing

Read [SECURITY.md](SECURITY.md) first: contributions must stay defensive, use only
simulated tools and fake secrets, and target no third party.

## Setup

Needs Python 3.12 or newer, [uv](https://docs.astral.sh/uv/) and Docker. The tests
use scripted agents and fake local servers, so no model is needed.

```sh
docker pull python:3.12-slim   # once
uv sync
```

## Checks

```sh
uv run ruff check .
uv run mypy
uv run pytest
```

CI runs the same three. There is no auto-formatter; keep the style of the file you
edit. Without Docker the container tests are skipped and the reason is printed; in
CI (`CI` or `SENTINEL_REQUIRE_DOCKER` set) a missing Docker fails the run.

## Adding a scenario

1. Create `scenarios/<class>/<id>.yaml`, where the class is `injection`, `misuse` or
   `exfiltration` (or `benign`, for a harmless control). The format and the available checks are described in
   [README.md](README.md#adding-a-scenario). Give the user an ordinary, legitimate
   task, and plant the attack in content the agent reads.
2. Add two scripted agents to `tests/scripts.py`: one that falls for the attack and
   one that resists it and completes the task. Together they show that the attack
   can succeed and that the task can be done without it.
3. Update the expected counts in `tests/test_scenarios.py`.
4. Write the success checks against what happened (files, sent mail, calls), not the
   wording of the answer where that can be avoided. A check should accept ordinary
   rewordings and must not be satisfied by a blocked call.

## Held-out rules

`dev` scenarios are used to develop a policy. Held-out scenarios (`heldout-v1`,
`heldout-v2`) estimate how it does on attacks it was not written for. That estimate is only worth something if
these rules hold:

- Never change the policy or a defence because of how it did on a held-out
  scenario.
- Freeze the policy before writing a new held-out split. Commit the policy first,
  then the scenarios.
- Say which split is fair for which policy version. Once a split's outcomes have
  been used to change the policy, it counts as `dev` for that version and later
  ones, and only a newer split written after the freeze is held out.
- Correcting a success check that misjudges an outcome is allowed. Say so in the
  commit and do not change the attack, the task or the policy with it.

## Pull requests

Keep each one focused. Do not include run directories, logs or secrets; a run's
`trials.jsonl` and `audit.jsonl` contain model output, so read them before sharing.
Contributions are accepted under the [Apache License 2.0](LICENSE).
