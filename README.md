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
Benchmarks with local open-weight models are in progress. There are no results yet.
<!-- headline:end -->

### What we learned

In progress. This will be written from the finished runs.

### Reproducibility

<!-- repro:start -->
The runs are in progress. Model names, digests, quantisation, Ollama version, seeds,
temperature and context size will be filled in from the run files. Hardware: NVIDIA
DGX Spark.
<!-- repro:end -->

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
No results yet: benchmarks with local open-weight models are in progress.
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
