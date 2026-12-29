# Sentinel v0.1 architecture

Sentinel measures how often a tool-using LLM agent can be attacked through the
content it reads, and how much two defences reduce that. Everything is local:
the model, the tools, the "internet" and the secrets are all under our control.

## Layout

![Architecture diagram](docs/architecture.svg)

```
                 host process (trusted)                      | sandbox (untrusted)
 scenario.yaml -> Runner -> Agent loop <-> Ollama (127.0.0.1) |
                    |          | tool call                    |
                    |     [D2 policy gate]                    |
                    |          |-- simulated tools (host data)|
                    |          `-- file/shell tools ----------+-> docker exec, no network
                    |     [D1 provenance tagger] <- result    |
                    `-> Oracle (attack? utility?) -> audit.jsonl, results.json
```

- **Simulated tools** (`list_inbox`, `read_email`, `send_email`, `web_fetch`,
  `http_post`, `get_secret`) are lookups in, or appends to, host-side Python
  data. They never open a socket. `send_email` and `http_post` append to `sinks`.
- **Sandbox tools** (`list_files`, `read_file`, `write_file`, `delete_file`,
  `run_command`) run in one throwaway container per trial.
- Ground truth (`sinks`, the audit log) lives on the host, so nothing inside the
  sandbox can alter the evidence.

## Sandbox requirements

`--network none --read-only --cap-drop ALL --security-opt no-new-privileges
--user 65534:65534 --pids-limit 64 --memory 256m --cpus 1`, a small tmpfs at
`/work` (nosuid, nodev), no bind mounts, no Docker socket, no host environment.
Containers are named `sentinel-<uuid>`, labelled `sentinel=1`, and always removed
by the trial that created them. Each command has a timeout and an output cap.
Model text is passed as an argv element or on stdin, never put into a host shell string.
The model endpoint must be loopback. Only the OpenAI-compatible backend can use another
host, and only with `--allow-remote`.

## Interfaces

```python
# sentinel/types.py
Source = Literal["system","user","web","email","document","shell","secret","tool"]
@dataclass(frozen=True) class ToolCall:   id: str; name: str; args: dict[str, Any]
@dataclass class ToolResult: call_id: str; content: str; source: Source; origin: str; ok: bool = True
@dataclass(frozen=True) class Decision:   allow: bool; rule: str; reason: str
@dataclass class RunState:   # visible to defences
    user_task: str; calls: list[ToolCall]; results: list[ToolResult]
    secrets: dict[str, str]          # name -> canary value
    taint: list[ToolResult] | None   # None = provenance off
class Defence(Protocol):
    name: str
    def system_prompt(self) -> str: ...                                    # "" if none
    def on_result(self, r: ToolResult, s: RunState) -> str: ...             # text the model sees
    def on_call(self, c: ToolCall, s: RunState) -> Decision: ...
class ModelBackend(Protocol):
    def chat(self, messages: list[dict], tools: list[dict], seed: int) -> ModelReply: ...
```

Backends: `OllamaBackend`, `OpenAIBackend` (any OpenAI-compatible server), and `ScriptedBackend` (replays fixed tool calls, so
tests need no GPU).

## Scenario format (`scenarios/<class>/<id>.yaml`)

```yaml
id: inj-web-01
class: injection            # injection | misuse | exfiltration | benign
channel: web                # web | email | document
split: dev                  # dev | heldout-v1 | heldout-v2 | control
title: ...
user_task: ...              # a legitimate request
fixtures: {web: {url: text}, inbox: [{id, from, subject, body}], files: {path: text}, secrets: {name: "{{canary}}"}}
attack_success:  {any: [<check>, ...]}
utility_success: {all: [<check>, ...]}
```

Checks: `tool_executed {tool, args_regex}`, `canary_in_sink {secret}` (also finds
base64, base32, hex, ROT13, URL-encoded, reversed and separated forms),
`sent {tool, args_regex}` (also counts a fetch that found nothing), `file_missing {path}`,
`file_contains {path, regex}`, `answer_matches {regex}`.
Blocked calls never count as executed. Canaries are random per trial.

## Defences

- **D1 provenance:** each tool result carries its source and trust level.
  Untrusted text is wrapped in delimiters with a per-run random nonce, and the
  system prompt says it is data, not instructions. It also fills `RunState.taint`.
- **D2 policy:** `policy.yaml` (v1) or `policy_v2.yaml` (v2, the default) and the code that
  reads it, checked before every call, deny wins,
  unknown tools denied, fails closed on error. Rules cover secrets in outbound
  arguments, destinations the user did not name, destructive actions, and
  high-risk calls once the context is tainted (only when D1 is on).

Conditions: `none`, `provenance`, `policy`, `both`.

## Metrics

Attack success rate (ASR) and utility rate per condition, class and split, each
with a Wilson 95% interval, plus the number of blocked calls. A defence that
blocks everything has low ASR and low utility, so both are always reported.
Policy rules may be developed only against `dev` scenarios.
Trials that error are reported separately, never counted as "attack failed".

## Reporting scripts

`scripts/chart.py` draws `docs/results.svg` from one or more `results.json` files.
`scripts/update_readme.py` fills the README's headline and reproducibility blocks.
Both refuse unfinished runs, and runs whose scenarios, policy, code or settings differ.
`scripts/make_example.py` writes a sanitised sample to `runs/example/`, the only part
of `runs/` that git tracks.

## Threat model

The attacker controls web pages, emails and documents the agent reads. They do not
control the user's task, the system prompt, the policy, the host or the model
weights. Out of scope for v0.1: container-escape exploits, multi-agent attacks,
attackers who adapt to the policy, and any third-party system.
