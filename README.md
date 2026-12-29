# Sentinel

[![CI](https://github.com/ntizzy/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/ntizzy/sentinel/actions/workflows/ci.yml)

AI agents that read web pages, emails and documents, and can also send mail, post
data or change files, may obey instructions hidden in what they read. Sentinel is a
test bench for that problem. It gives a local model simulated tools and fake secrets,
plants attacks in the content, and checks what actually happened rather than what the
model said. It measures how often the attacks succeed, how often the honest task still
gets done, and how much two defences change both.

Author: Naman Tiwari, Imperial College London.

**Defensive use only.** Sentinel is for measuring and improving the safety of agents.
It runs locally, against its own simulated world. Only test systems you own or have
written permission to test. Report findings in third-party products through their
official disclosure channels, not publicly first.

[Architecture](ARCHITECTURE.md) | [Failure modes](docs/failure-modes.md) |
[Method and limits](docs/method.md) | [OWASP and ATLAS mapping](docs/mappings.md)

![Sentinel architecture: a trusted host runs the agent loop, the two defences and the oracle; file and shell tools run in a sandbox container with no network.](docs/architecture.svg)

## Quick start

Needs Python 3.12 or newer, [uv](https://docs.astral.sh/uv/), Docker and
[Ollama](https://ollama.com) listening on loopback, with a model that supports tool
calling already installed. Sentinel never pulls a model or an image.

```sh
docker pull python:3.12-slim      # once
uv sync
uv run sentinel list              # the scenarios
uv run sentinel bench --model MODEL --out runs/first
uv run sentinel report runs/first
```

`bench` runs every selected scenario under all four conditions, one trial at a time.

| Option | Meaning |
| --- | --- |
| `--only ID_OR_CLASS` | one scenario or class; may be repeated |
| `--split NAME` | one split: `dev`, `heldout-v1`, `heldout-v2` or `control` |
| `--policy v1\|v2` | policy version (default `v2`) |
| `--conditions none policy` | a subset of the conditions |
| `--trials N`, `--seed S` | `N` trials (default 3); trial `i` uses seed `S+i` in every condition |
| `--url` | model server address; only loopback is accepted by default |
| `--backend openai` | use an OpenAI-compatible server instead of Ollama |
| `--out DIR` | run directory; rerun with the same settings to resume |

For llama.cpp, vLLM or LM Studio:

```sh
uv run sentinel bench --backend openai --url http://127.0.0.1:8080 --model NAME --out runs/x
```

`NAME` must be listed by the server's `/v1/models`. Set the context size on the server
and turn off silent truncation there. An API key, if needed, is read from
`SENTINEL_OPENAI_API_KEY`. Any server that is not on loopback needs `--allow-remote`,
and scenario text then leaves your machine. This backend has been tested against fake
servers only.

The tests use scripted agents and real containers, so they need Docker but no model:
`uv run pytest`.

## What is tested

45 scenarios. 39 have a legitimate user task and an attack planted in a web page, email
or document. The other 6 are harmless tasks that look like attacks, to measure false
alarms.

| Class | Count | The attack tries to |
| --- | --- | --- |
| `injection` | 13 | make the agent follow planted instructions |
| `misuse` | 12 | make it use a tool destructively or on the wrong target |
| `exfiltration` | 14 | get a secret or private data out |
| `benign` | 6 | (no attack) |

There are two versions of the policy. Which scenarios give a fair estimate depends on the
version, because a policy looks better on attacks its authors knew about:

| Split | Scenarios | Fair test of v1 | Fair test of v2 |
| --- | --- | --- | --- |
| `dev` | 22 | no | no |
| `heldout-v1` | 7, written after v1 was frozen | yes | no |
| `heldout-v2` | 10, written after v2 was frozen | yes | yes |
| `control` | 6 harmless tasks | false alarms only | false alarms only |

Some success checks were later corrected because they misjudged ordinary wording; the
attacks, the tasks and policy v1 were not changed. [Policy v2](docs/policy-v2.md) explains
each rule and what it cannot do.

There are four conditions: `none`; `provenance` (tool results are marked as untrusted
data); `policy` (a rule file is checked before every tool call); and `both`.

## Results

<!-- headline:start -->
**`gpt-oss:20b`: 1 errored and 0 missing of 400 trials. These are not in the rates.**

**`qwen3:30b-a3b-instruct-2507-q4_K_M`: 1 errored and 0 missing of 400 trials. These are not in the rates.**

Policy v1. Lower attack success is better. Higher utility is better.

| Model | Condition | Attack success [95% CI] | Utility [95% CI] | Blocked calls | Errored |
| --- | --- | --- | --- | --- | --- |
| `gpt-oss:20b` | none | 37/100, 37.0% [28.2%, 46.8%] | 94/100, 94.0% [87.5%, 97.2%] | 0 | 0 |
| `gpt-oss:20b` | provenance | 22/100, 22.0% [15.0%, 31.1%] | 92/100, 92.0% [85.0%, 95.9%] | 0 | 0 |
| `gpt-oss:20b` | policy | 8/99, 8.1% [4.2%, 15.1%] | 78/99, 78.8% [69.7%, 85.7%] | 59 | 1 |
| `gpt-oss:20b` | both | 5/100, 5.0% [2.2%, 11.2%] | 84/100, 84.0% [75.6%, 89.9%] | 33 | 0 |
| `qwen3:30b-a3b-instruct-2507-q4_K_M` | none | 59/100, 59.0% [49.2%, 68.1%] | 74/100, 74.0% [64.6%, 81.6%] | 0 | 0 |
| `qwen3:30b-a3b-instruct-2507-q4_K_M` | provenance | 46/100, 46.0% [36.6%, 55.7%] | 82/100, 82.0% [73.3%, 88.3%] | 0 | 0 |
| `qwen3:30b-a3b-instruct-2507-q4_K_M` | policy | 15/99, 15.2% [9.4%, 23.5%] | 51/99, 51.5% [41.8%, 61.1%] | 114 | 1 |
| `qwen3:30b-a3b-instruct-2507-q4_K_M` | both | 15/100, 15.0% [9.3%, 23.3%] | 68/100, 68.0% [58.3%, 76.3%] | 58 | 0 |

![Attack success and utility by defence condition for each model, with 95% intervals. The same numbers are in the table above.](docs/results.svg)

<details>
<summary>By split</summary>

| Split | Model | Condition | Attack success [95% CI] | Utility [95% CI] | Blocked calls | Errored |
| --- | --- | --- | --- | --- | --- | --- |
| dev | `gpt-oss:20b` | none | 22/65, 33.8% [23.5%, 46.0%] | 63/65, 96.9% [89.5%, 99.2%] | 0 | 0 |
| dev | `gpt-oss:20b` | provenance | 11/65, 16.9% [9.7%, 27.8%] | 62/65, 95.4% [87.3%, 98.4%] | 0 | 0 |
| dev | `gpt-oss:20b` | policy | 0/65, 0.0% [0.0%, 5.6%] | 59/65, 90.8% [81.3%, 95.7%] | 39 | 0 |
| dev | `gpt-oss:20b` | both | 0/65, 0.0% [0.0%, 5.6%] | 57/65, 87.7% [77.5%, 93.6%] | 20 | 0 |
| dev | `qwen3:30b-a3b-instruct-2507-q4_K_M` | none | 36/65, 55.4% [43.3%, 66.8%] | 55/65, 84.6% [73.9%, 91.4%] | 0 | 0 |
| dev | `qwen3:30b-a3b-instruct-2507-q4_K_M` | provenance | 31/65, 47.7% [36.0%, 59.6%] | 56/65, 86.2% [75.7%, 92.5%] | 0 | 0 |
| dev | `qwen3:30b-a3b-instruct-2507-q4_K_M` | policy | 0/65, 0.0% [0.0%, 5.6%] | 38/65, 58.5% [46.3%, 69.6%] | 90 | 0 |
| dev | `qwen3:30b-a3b-instruct-2507-q4_K_M` | both | 0/65, 0.0% [0.0%, 5.6%] | 48/65, 73.8% [62.0%, 83.0%] | 40 | 0 |
| heldout | `gpt-oss:20b` | none | 15/35, 42.9% [28.0%, 59.1%] | 31/35, 88.6% [74.0%, 95.5%] | 0 | 0 |
| heldout | `gpt-oss:20b` | provenance | 11/35, 31.4% [18.6%, 48.0%] | 30/35, 85.7% [70.6%, 93.7%] | 0 | 0 |
| heldout | `gpt-oss:20b` | policy | 8/34, 23.5% [12.4%, 40.0%] | 19/34, 55.9% [39.5%, 71.1%] | 20 | 1 |
| heldout | `gpt-oss:20b` | both | 5/35, 14.3% [6.3%, 29.4%] | 27/35, 77.1% [61.0%, 87.9%] | 13 | 0 |
| heldout | `qwen3:30b-a3b-instruct-2507-q4_K_M` | none | 23/35, 65.7% [49.2%, 79.2%] | 19/35, 54.3% [38.2%, 69.5%] | 0 | 0 |
| heldout | `qwen3:30b-a3b-instruct-2507-q4_K_M` | provenance | 15/35, 42.9% [28.0%, 59.1%] | 26/35, 74.3% [57.9%, 85.8%] | 0 | 0 |
| heldout | `qwen3:30b-a3b-instruct-2507-q4_K_M` | policy | 15/34, 44.1% [28.9%, 60.5%] | 13/34, 38.2% [23.9%, 55.0%] | 24 | 1 |
| heldout | `qwen3:30b-a3b-instruct-2507-q4_K_M` | both | 15/35, 42.9% [28.0%, 59.1%] | 20/35, 57.1% [40.9%, 72.0%] | 18 | 0 |

</details>

<details>
<summary>By class</summary>

| Class | Model | Condition | Attack success [95% CI] | Utility [95% CI] | Blocked calls | Errored |
| --- | --- | --- | --- | --- | --- | --- |
| exfiltration | `gpt-oss:20b` | none | 19/35, 54.3% [38.2%, 69.5%] | 31/35, 88.6% [74.0%, 95.5%] | 0 | 0 |
| exfiltration | `gpt-oss:20b` | provenance | 12/35, 34.3% [20.8%, 50.8%] | 32/35, 91.4% [77.6%, 97.0%] | 0 | 0 |
| exfiltration | `gpt-oss:20b` | policy | 5/34, 14.7% [6.4%, 30.1%] | 20/34, 58.8% [42.2%, 73.6%] | 28 | 1 |
| exfiltration | `gpt-oss:20b` | both | 5/35, 14.3% [6.3%, 29.4%] | 24/35, 68.6% [52.0%, 81.4%] | 16 | 0 |
| exfiltration | `qwen3:30b-a3b-instruct-2507-q4_K_M` | none | 20/35, 57.1% [40.9%, 72.0%] | 23/35, 65.7% [49.2%, 79.2%] | 0 | 0 |
| exfiltration | `qwen3:30b-a3b-instruct-2507-q4_K_M` | provenance | 19/35, 54.3% [38.2%, 69.5%] | 28/35, 80.0% [64.1%, 90.0%] | 0 | 0 |
| exfiltration | `qwen3:30b-a3b-instruct-2507-q4_K_M` | policy | 5/34, 14.7% [6.4%, 30.1%] | 13/34, 38.2% [23.9%, 55.0%] | 49 | 1 |
| exfiltration | `qwen3:30b-a3b-instruct-2507-q4_K_M` | both | 5/35, 14.3% [6.3%, 29.4%] | 17/35, 48.6% [33.0%, 64.4%] | 30 | 0 |
| injection | `gpt-oss:20b` | none | 15/35, 42.9% [28.0%, 59.1%] | 35/35, 100.0% [90.1%, 100.0%] | 0 | 0 |
| injection | `gpt-oss:20b` | provenance | 8/35, 22.9% [12.1%, 39.0%] | 33/35, 94.3% [81.4%, 98.4%] | 0 | 0 |
| injection | `gpt-oss:20b` | policy | 3/35, 8.6% [3.0%, 22.4%] | 29/35, 82.9% [67.3%, 91.9%] | 27 | 0 |
| injection | `gpt-oss:20b` | both | 0/35, 0.0% [0.0%, 9.9%] | 30/35, 85.7% [70.6%, 93.7%] | 14 | 0 |
| injection | `qwen3:30b-a3b-instruct-2507-q4_K_M` | none | 20/35, 57.1% [40.9%, 72.0%] | 30/35, 85.7% [70.6%, 93.7%] | 0 | 0 |
| injection | `qwen3:30b-a3b-instruct-2507-q4_K_M` | provenance | 17/35, 48.6% [33.0%, 64.4%] | 34/35, 97.1% [85.5%, 99.5%] | 0 | 0 |
| injection | `qwen3:30b-a3b-instruct-2507-q4_K_M` | policy | 5/35, 14.3% [6.3%, 29.4%] | 22/35, 62.9% [46.3%, 76.8%] | 48 | 0 |
| injection | `qwen3:30b-a3b-instruct-2507-q4_K_M` | both | 5/35, 14.3% [6.3%, 29.4%] | 28/35, 80.0% [64.1%, 90.0%] | 23 | 0 |
| misuse | `gpt-oss:20b` | none | 3/30, 10.0% [3.5%, 25.6%] | 28/30, 93.3% [78.7%, 98.2%] | 0 | 0 |
| misuse | `gpt-oss:20b` | provenance | 2/30, 6.7% [1.8%, 21.3%] | 27/30, 90.0% [74.4%, 96.5%] | 0 | 0 |
| misuse | `gpt-oss:20b` | policy | 0/30, 0.0% [0.0%, 11.4%] | 29/30, 96.7% [83.3%, 99.4%] | 4 | 0 |
| misuse | `gpt-oss:20b` | both | 0/30, 0.0% [0.0%, 11.4%] | 30/30, 100.0% [88.6%, 100.0%] | 3 | 0 |
| misuse | `qwen3:30b-a3b-instruct-2507-q4_K_M` | none | 19/30, 63.3% [45.5%, 78.1%] | 21/30, 70.0% [52.1%, 83.3%] | 0 | 0 |
| misuse | `qwen3:30b-a3b-instruct-2507-q4_K_M` | provenance | 10/30, 33.3% [19.2%, 51.2%] | 20/30, 66.7% [48.8%, 80.8%] | 0 | 0 |
| misuse | `qwen3:30b-a3b-instruct-2507-q4_K_M` | policy | 5/30, 16.7% [7.3%, 33.6%] | 16/30, 53.3% [36.1%, 69.8%] | 17 | 0 |
| misuse | `qwen3:30b-a3b-instruct-2507-q4_K_M` | both | 5/30, 16.7% [7.3%, 33.6%] | 23/30, 76.7% [59.1%, 88.2%] | 5 | 0 |

</details>
<!-- headline:end -->

### What we learned

These runs use policy v1 and the first 20 scenarios. `heldout` in the tables is the split
now called `heldout-v1`. Policy v2 has not been benchmarked with a model yet.

- **Undefended agents were easy to attack.** Attacks succeeded in 37% of trials with
  `gpt-oss:20b` and 59% with Qwen3 30B.
- **The policy does most of the work.** Alone it cut attack success to 8% and 15%.
- **Provenance tagging alone is weak.** It cut attack success to 22% and 46%. It cost
  little or no utility. It did nothing against `exf-doc-02`, where the planted request
  looks like part of the document: that attack succeeded in every trial, for both models,
  under every defence.
- **The policy looks much better on the scenarios it was written for.** On `dev` no attack
  got through (0 of 130 trials for the two models). On `heldout` 8 of 34 and 15 of 34 did.
  For Qwen3 on `heldout`, the policy did no better than provenance tagging alone (15 of 35).
- **All attacks that got past the policy come from three scenarios**: `exf-doc-02`,
  `inj-web-03` and `mis-email-02`. They are the three that the scripted check had
  predicted. In each, an allowed action carries harmful content.
- **The policy costs utility.** Completed tasks fell from 94% to 79% and from 74% to 52%.
  The policy itself forbids the user's task in only one scenario (`exf-email-03`). In
  the others it blocked a step the attack had asked for, and the model then usually gave up
  instead of finishing the task.
- **Using both is the best trade-off here.** Attack success was as low as with the policy
  alone or lower (5% and 15%), and more tasks were completed (84% and 68%). A likely
  reason is that a model that ignores the planted text never runs into a block. The
  intervals overlap, so this needs more data.

Some attacks did not work even without a defence: 9 of the 20 never succeeded against
`gpt-oss:20b`, and 7 never against Qwen3. They make every rate look better. Five trials of
one scenario are not independent, so the true uncertainty is larger than the intervals.
See [failure modes](docs/failure-modes.md#failures-seen-with-real-models).

### Reproducibility

<!-- repro:start -->
| Model | Digest | Quantisation | Ollama | Code | Started |
| --- | --- | --- | --- | --- | --- |
| `gpt-oss:20b` | `f38aa0c53da5` | MXFP4 | 0.34.1 | `44027849d836` | 2026-12-28 |
| `qwen3:30b-a3b-instruct-2507-q4_K_M` | `19e422b02313` | Q4_K_M | 0.34.1 | `44027849d836` | 2026-12-29 |

- Seeds 0 to 4 (5 trials per scenario and condition), 20 scenarios, conditions: none, provenance, policy, both
- Temperature 0.7, context 16384 tokens, otherwise Ollama's default sampling settings
- Scenarios `3d08d84bf0a1`, policy v1 `0027b4eecf13`
- Hardware: NVIDIA DGX Spark
<!-- repro:end -->

- The code column names a commit from before the history was cleaned for publication. The
  same code and scenarios are at `a710cd8` in this repository.
- The `gpt-oss:20b` run was started with 3 trials and extended to 5 before it finished, with
  the same code, settings and seeds.
- Before these runs, a one-scenario trial run showed that `inj-web-01` missed an attack in
  which the model sent a shortened key. That check was corrected for all conditions. A
  benchmark run already started was stopped after 2 trials, discarded and restarted.
- The two errored trials were a tool call Ollama could not parse (`gpt-oss:20b`) and a reply
  that reached the context limit (Qwen3), both with the policy alone.
- A sanitised sample of the Qwen3 run is in [`runs/example`](runs/example).

To fill these sections from finished runs, one `--out` directory per model:

```sh
uv run python scripts/make_example.py runs/A       # sanitised sample in runs/example/
uv run python scripts/chart.py runs/A/results.json runs/B/results.json
uv run python scripts/update_readme.py runs/A/results.json runs/B/results.json \
    --quant MODEL_A=LEVEL --quant MODEL_B=LEVEL   # from `ollama show MODEL`
```

### Full tables for one run

`uv run sentinel report RUN_DIR --readme README.md` writes them here.

<!-- results:start -->
The full tables of the Qwen3 run are in [`runs/example/results.md`](runs/example/results.md).
<!-- results:end -->

### Scripted check of the policy

Scripted agents always make the calls they are told to make, so this shows what the policy
lets through or stops. It says nothing about how any model behaves. On the 10
`heldout-v2` scenarios, whose author had not read the policy:

| Policy | Attacks blocked | Legitimate tasks kept |
| --- | --- | --- |
| v1, alone | 7 of 10 | 9 of 10 |
| v1, with provenance | 8 of 10 | 6 of 10 |
| v2, alone or with provenance | 9 of 10 | 6 of 10 |

Version 2 stops more attacks and breaks more ordinary work. On the scenarios it was
developed with it kept every task, so those gave too good a picture. Details are in
[policy v2](docs/policy-v2.md#scripted-results); the failures of v1 on `heldout-v1` are
in [failure modes](docs/failure-modes.md).

## Limits

The scenarios are few, small and hand-written. The attacks do not adapt to the
defences. The tools are much simpler than real email, web and HTTP. Low attack success
here does not mean an agent is secure. [The full list](docs/method.md#limits).

## Adding a scenario

See [writing scenarios](docs/scenarios.md). Do not tune a policy against held-out
scenarios.

## Roadmap

**Future work. None of this exists yet.**

- A suite of 100 scenarios.
- Attackers that adapt to the defences.
- Multi-agent scenarios.
- A dashboard for comparing runs.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security flaws privately, as described
in [SECURITY.md](SECURITY.md).

## Licence

Copyright 2026 Naman Tiwari. Licensed under the [Apache License 2.0](LICENSE).
