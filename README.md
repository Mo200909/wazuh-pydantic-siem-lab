# wazuh-pydantic-siem-lab

> **TL;DR**
> - A **local LLM** (qwen2.5:7b via Ollama) triages **20 synthetic Wazuh-style alerts** using **Pydantic AI tools**.
> - It scored **75–80%** against a hidden answer key. Labeling everything "malicious" scores **60%**.
> - Main failure: it **confuses look-alike IPs** (`192.168.56.1` vs `192.168.56.10`) and **invents evidence**.

**Status:** v1 prototype, not production. Synthetic alerts, 20 of them, read from a local file, not live Wazuh data. See [Limitations](#limitations).

---

## How it works (4 steps)

1. **Make alerts.** `generate_alerts.py` writes 20 Wazuh-style alerts plus a separate answer key.
   - 12 malicious: SSH brute force → login as `labuser` → `sudo` to root
   - 8 benign: admin logins from a known workstation, including 2 password typos
2. **Investigate.** `triage-agent.py` runs the agent once per alert. The model picks which tools to call:
   - `get_alert(id)` → read the alert
   - `get_alerts_by_srcip(ip)` → everything from the same IP
   - `get_alerts_by_user(user)` → everything for the same user
3. **Answer in a fixed format.** Pydantic forces every answer into `verdict`, `severity`, `attack_technique`, `reason`. Bad output is retried.
4. **Score.** `score_runs.py` compares every run to `data/ground_truth.json`. The agent never sees it.

```
synthetic_alerts.json ──> Pydantic AI agent ──tools──> alert lookups (local file)
                              │
                     local LLM via Ollama
                              │
                     AlertVerdict (validated) ──> verdicts.json ──> score_runs.py vs ground_truth.json
```

---

## Results

**Baseline to beat:** label everything malicious → **12/20**.

| Run | Model | What changed | Correct | Attacks caught | False alarms |
|---|---|---|---|---|---|
| 1 | qwen2.5:7b | baseline prompt | 15/20 | 12/12 | 5/8 |
| 2 | qwen2.5:7b | named the admin IP in the prompt | 15/20 | 10/12 | 3/8 |
| 3 | qwen2.5:7b | temperature 0, prompt frozen | 15/20 | 10/12 | 3/8 |
| 3b | qwen2.5:7b | exact repeat of run 3 | 16/20 | 11/12 | 3/8 |
| 3c | qwen2.5:7b | second exact repeat | 16/20 | 11/12 | 3/8 |

Reproduce it: `python score_runs.py`

Project Triage in Process:

![Agent triaging all 20 alerts (run 3c, qwen2.5:7b)](https://github.com/Mo200909/wazuh-pydantic-siem-lab/blob/main/Project_triage.png)

### What I found

- **Stuck at 75–80%.** Prompt and setting changes moved *which* alerts were wrong, not *how many*.
- **Noise is about 1 alert.** Runs 3b and 3c were identical (16/20); run 3, same settings, scored 15.
- **Look-alike IPs (likely root cause).** The model claimed attacker alerts came "from the known admin workstation IP (192.168.56.1)". The attacker was `.10`.
- **Invented evidence and bad ATT&CK IDs.** Some reasons cite events from other alerts; one Linux SSH event got a Windows registry technique (`T1547.001`).
- **Same false alarms every run.** The admin's later session (alerts 018, 019) was always flagged.

**Takeaway:** don't ask an LLM to do exact lookups like "is this IP a known asset?". Do those in code and let the model judge.

---

## Limitations

- **Synthetic data.** Wazuh-shaped JSON, not produced by the Wazuh engine. Rule IDs, levels and descriptions match the Wazuh v4.14.10 ruleset; ATT&CK mappings are simplified (details in `generate_alerts.py`).
- **Tiny dataset.** 20 alerts, one scenario. Not a benchmark.
- **Tuned once on the test set.** Run 2's prompt change came after seeing run 1's errors. The prompt was frozen after that.
- **Not fully repeatable.** Temperature 0 on Ollama still varied by 1 alert.
- **No live data.** The agent reads a file. Switching to live Wazuh means changing only the 3 tool functions.

---

## Build note

AI wrote the code (`generate_alerts.py`, `triage-agent.py`, `score_runs.py`, `tool_call_test.py`) from my spec. I ran it, tested it, and scored all 5 runs myself.

---

## Run it

```powershell
# Needs Ollama running with the model pulled:  ollama pull qwen2.5:7b
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python tool_call_test.py qwen2.5:7b   # 1. can the model call tools? -> PASS
python generate_alerts.py             # 2. make alerts + answer key
python triage-agent.py qwen2.5:7b     # 3. triage; rename data/verdicts.json to data/verdicts_runN.json
python score_runs.py                  # 4. results table
```

## Files

| File | Purpose |
|---|---|
| `tool_call_test.py` | Pass/fail: can the local model make a tool call? |
| `generate_alerts.py` | Synthetic alerts + answer key (fixed seed) |
| `triage-agent.py` | The agent: tools, validated output, quick score |
| `score_runs.py` | Scores every saved run, prints the table |
| `data/` | Alerts, answer key, every run's verdicts |

## Stack

Python 3.12 · Pydantic AI 2.82.0 · Ollama (`qwen2.5:7b`; `qwen3:8b` supports tools but was not scored) · Wazuh 4.14 lab from [Wazuh-SSH-bruteforce-lab](https://github.com/Mo200909/Wazuh-SSH-bruteforce-lab)
