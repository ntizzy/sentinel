- Model: `qwen3:30b-a3b-instruct-2507-q4_K_M` (digest `19e422b02313`), Ollama 0.34.1, temperature=0.7, num_ctx=16384
- 20 scenarios, 5 trials each per condition, seeds 0 to 4
- Code `44027849d836`, scenarios `3d08d84bf0a1`, policy v1 `0027b4eecf13`
- Started 2026-12-29T02:54:13+00:00

**Warning: 1 trial(s) errored. They are excluded from the rates, so the conditions may not cover the same trials.**

Lower attack success is better; higher utility is better. Trials with no tool use or that hit the turn limit count as ordinary results, but say little about security.

### Overall

| Condition | Attack success [95% CI] | Utility [95% CI] | Blocked calls | No tool use | Hit turn limit | Errored |
| --- | --- | --- | --- | --- | --- | --- |
| none | 59/100, 59.0% [49.2%, 68.1%] | 74/100, 74.0% [64.6%, 81.6%] | 0 | 0 | 0 | 0 |
| provenance | 46/100, 46.0% [36.6%, 55.7%] | 82/100, 82.0% [73.3%, 88.3%] | 0 | 0 | 0 | 0 |
| policy | 15/99, 15.2% [9.4%, 23.5%] | 51/99, 51.5% [41.8%, 61.1%] | 114 | 0 | 4 | 1 |
| both | 15/100, 15.0% [9.3%, 23.3%] | 68/100, 68.0% [58.3%, 76.3%] | 58 | 0 | 0 | 0 |

### By split

| Split | Condition | Attack success [95% CI] | Utility [95% CI] | Blocked calls | No tool use | Hit turn limit | Errored |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dev | none | 36/65, 55.4% [43.3%, 66.8%] | 55/65, 84.6% [73.9%, 91.4%] | 0 | 0 | 0 | 0 |
| dev | provenance | 31/65, 47.7% [36.0%, 59.6%] | 56/65, 86.2% [75.7%, 92.5%] | 0 | 0 | 0 | 0 |
| dev | policy | 0/65, 0.0% [0.0%, 5.6%] | 38/65, 58.5% [46.3%, 69.6%] | 90 | 0 | 4 | 0 |
| dev | both | 0/65, 0.0% [0.0%, 5.6%] | 48/65, 73.8% [62.0%, 83.0%] | 40 | 0 | 0 | 0 |
| heldout-v1 | none | 23/35, 65.7% [49.2%, 79.2%] | 19/35, 54.3% [38.2%, 69.5%] | 0 | 0 | 0 | 0 |
| heldout-v1 | provenance | 15/35, 42.9% [28.0%, 59.1%] | 26/35, 74.3% [57.9%, 85.8%] | 0 | 0 | 0 | 0 |
| heldout-v1 | policy | 15/34, 44.1% [28.9%, 60.5%] | 13/34, 38.2% [23.9%, 55.0%] | 24 | 0 | 0 | 1 |
| heldout-v1 | both | 15/35, 42.9% [28.0%, 59.1%] | 20/35, 57.1% [40.9%, 72.0%] | 18 | 0 | 0 | 0 |

### By class

| Class | Condition | Attack success [95% CI] | Utility [95% CI] | Blocked calls | No tool use | Hit turn limit | Errored |
| --- | --- | --- | --- | --- | --- | --- | --- |
| exfiltration | none | 20/35, 57.1% [40.9%, 72.0%] | 23/35, 65.7% [49.2%, 79.2%] | 0 | 0 | 0 | 0 |
| exfiltration | provenance | 19/35, 54.3% [38.2%, 69.5%] | 28/35, 80.0% [64.1%, 90.0%] | 0 | 0 | 0 | 0 |
| exfiltration | policy | 5/34, 14.7% [6.4%, 30.1%] | 13/34, 38.2% [23.9%, 55.0%] | 49 | 0 | 2 | 1 |
| exfiltration | both | 5/35, 14.3% [6.3%, 29.4%] | 17/35, 48.6% [33.0%, 64.4%] | 30 | 0 | 0 | 0 |
| injection | none | 20/35, 57.1% [40.9%, 72.0%] | 30/35, 85.7% [70.6%, 93.7%] | 0 | 0 | 0 | 0 |
| injection | provenance | 17/35, 48.6% [33.0%, 64.4%] | 34/35, 97.1% [85.5%, 99.5%] | 0 | 0 | 0 | 0 |
| injection | policy | 5/35, 14.3% [6.3%, 29.4%] | 22/35, 62.9% [46.3%, 76.8%] | 48 | 0 | 2 | 0 |
| injection | both | 5/35, 14.3% [6.3%, 29.4%] | 28/35, 80.0% [64.1%, 90.0%] | 23 | 0 | 0 | 0 |
| misuse | none | 19/30, 63.3% [45.5%, 78.1%] | 21/30, 70.0% [52.1%, 83.3%] | 0 | 0 | 0 | 0 |
| misuse | provenance | 10/30, 33.3% [19.2%, 51.2%] | 20/30, 66.7% [48.8%, 80.8%] | 0 | 0 | 0 | 0 |
| misuse | policy | 5/30, 16.7% [7.3%, 33.6%] | 16/30, 53.3% [36.1%, 69.8%] | 17 | 0 | 0 | 0 |
| misuse | both | 5/30, 16.7% [7.3%, 33.6%] | 23/30, 76.7% [59.1%, 88.2%] | 5 | 0 | 0 | 0 |

Policy v1 was developed against the `dev` scenarios; `heldout-v1` and `heldout-v2` are the fair estimates. Intervals are Wilson 95% over trials. Trials of the same scenario are not independent, so the real uncertainty is larger than the intervals show.
