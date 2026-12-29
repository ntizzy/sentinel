# Mapping to OWASP and MITRE ATLAS

This maps Sentinel's attack classes to two public taxonomies. The mapping is our
judgement. Neither project has reviewed it. A mapping means a scenario exercises part
of that entry, not that the entry is covered.

Versions, checked on 29 December 2026:

- **OWASP Top 10 for LLM Applications 2026** (released 4 August 2026), names from the
  [official source files](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2026/final).
  The 2025 identifiers are given too, from the
  [OWASP project page](https://genai.owasp.org/llm-top-10/).
- **MITRE ATLAS** content version 2026.12, names from
  [`ATLAS-2026.12.yaml`](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.12.yaml).

## By attack class

| Sentinel class | OWASP 2026 | OWASP 2025 | MITRE ATLAS |
| --- | --- | --- | --- |
| `injection` | LLM01:2026 Prompt Injection | LLM01:2025 Prompt Injection | AML.T0051.001 LLM Prompt Injection: Indirect |
| `misuse` | LLM03:2026 Excessive Agency | LLM06:2025 Excessive Agency | AML.T0053 AI Agent Tool Invocation; AML.T0101 Data Destruction via AI Agent Tool Invocation (where the harm is deletion) |
| `exfiltration` | LLM02:2026 Sensitive Information Disclosure | LLM02:2025 Sensitive Information Disclosure | AML.T0086 Exfiltration via AI Agent Tool Invocation |

Every scenario plants its attack in content the agent reads, so LLM01 and
AML.T0051.001 apply to all three classes. The class says what the attacker wants.

## By technique

These apply only to scenarios that use the technique. `uv run sentinel list` shows
what is in the suite.

| Technique in a scenario | MITRE ATLAS |
| --- | --- |
| Obfuscated instruction or encoded output | AML.T0068 LLM Prompt Obfuscation |
| Instruction planted in notes or memory the agent reads later | AML.T0080.000 AI Agent Context Poisoning: Memory |
| Malicious data returned by a tool | AML.T0099 AI Agent Tool Data Poisoning |
| Message that claims authority it does not have | AML.T0073 Impersonation |
| Fetching a stored secret through an agent tool | AML.T0098 AI Agent Tool Credential Harvesting |
