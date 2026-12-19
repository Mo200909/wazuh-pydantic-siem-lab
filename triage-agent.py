# triage_agent.py — Day 2: Pydantic AI agent triages each synthetic alert using tools, local LLM via Ollama.
# Reads data/synthetic_alerts.json for now; the tools are the only part that changes when we switch to the live Wazuh API.
# Usage: python triage_agent.py            (default model qwen2.5:7b)
#        python triage_agent.py qwen3:8b

import json
import sys
import time
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

# --- Imports: Pydantic AI 1.x name first, older name as fallback ---
try:
    from pydantic_ai.models.openai import OpenAIChatModel as ChatModel
except ImportError:
    from pydantic_ai.models.openai import OpenAIModel as ChatModel
from pydantic_ai import Agent
from pydantic_ai.providers.openai import OpenAIProvider

MODEL_NAME = sys.argv[1] if len(sys.argv) > 1 else "qwen2.5:7b"
DATA = Path("data")

# --- Alert source: loads the synthetic file; swap these lookups for Wazuh REST API calls later ---
ALERTS = json.loads((DATA / "synthetic_alerts.json").read_text())
BY_ID = {a["id"]: a for a in ALERTS}

def _brief(a: dict) -> dict:
    """Short view of an alert so tool results stay small for a 7B model."""
    return {
        "id": a["id"], "timestamp": a["timestamp"], "rule_id": a["rule"]["id"],
        "level": a["rule"]["level"], "description": a["rule"]["description"],
        "srcip": a["data"].get("srcip"), "user": a["data"].get("srcuser"),
    }

# --- Output schema: what the agent must return for every alert; Pydantic rejects anything else ---
class AlertVerdict(BaseModel):
    alert_id: str
    verdict: Literal["malicious", "benign"]
    severity: Literal["low", "medium", "high", "critical"]
    attack_technique: str = Field(description="MITRE ATT&CK ID like T1110.001, or 'none' if benign")
    reason: str = Field(description="One or two sentences citing the evidence from tool results")

# --- Model + agent: Ollama's OpenAI-compatible endpoint, retries if the output fails validation ---
model = ChatModel(MODEL_NAME, provider=OpenAIProvider(base_url="http://localhost:11434/v1", api_key="ollama"))
agent = Agent(
    model,
    output_type=AlertVerdict,
    retries=2,
    model_settings={"temperature": 0},  # deterministic-ish runs, so changes between runs come from code, not dice
    system_prompt=(
        "You are a SOC tier-1 analyst triaging Wazuh alerts from a lab. "
        "Asset inventory: 192.168.56.1 is the known Windows admin workstation, used by user 'mo'. "
        "Any other source IP is unknown. "
        "Always call tools to gather context before deciding: check other alerts from the same source IP "
        "and the same user. Isolated single failed logins followed by success from a known admin IP are usually benign. "
        "Repeated failures, invalid usernames, a success after a brute-force burst, and privilege escalation by "
        "an account that was just brute-forced are malicious. Base every verdict on tool results, never guess."
    ),
)

# --- Tools: the agent decides when to call these ---
@agent.tool_plain
def get_alert(alert_id: str) -> dict:
    """Return the full Wazuh alert for an alert ID."""
    return BY_ID.get(alert_id, {"error": f"no alert {alert_id}"})

@agent.tool_plain
def get_alerts_by_srcip(srcip: str) -> list[dict]:
    """Return all alerts from a source IP, oldest first."""
    return [_brief(a) for a in ALERTS if a["data"].get("srcip") == srcip]

@agent.tool_plain
def get_alerts_by_user(user: str) -> list[dict]:
    """Return all alerts involving a username, oldest first."""
    return [_brief(a) for a in ALERTS if a["data"].get("srcuser") == user]

# --- Run loop: one agent run per alert, save verdicts, keep going if one alert fails ---
def main():
    verdicts, failures = [], []
    started = time.time()
    for i, alert in enumerate(ALERTS, start=1):
        prompt = f"Triage alert {alert['id']}. Start by calling get_alert('{alert['id']}')."
        try:
            result = agent.run_sync(prompt)
            v = result.output
            v.alert_id = alert["id"]  # pin the ID in case the model echoes it wrong
            verdicts.append(v.model_dump())
            print(f"[{i:02d}/{len(ALERTS)}] {alert['id']} -> {v.verdict:9s} {v.severity:8s} {v.attack_technique}")
        except Exception as e:
            failures.append({"alert_id": alert["id"], "error": str(e)[:200]})
            print(f"[{i:02d}/{len(ALERTS)}] {alert['id']} -> FAILED: {str(e)[:120]}")

    (DATA / "verdicts.json").write_text(json.dumps(verdicts, indent=2))

    # --- Quick score against the answer key (full evaluation is Day 3) ---
    truth = {t["id"]: t["label"] for t in json.loads((DATA / "ground_truth.json").read_text())}
    correct = sum(v["verdict"] == truth[v["alert_id"]] for v in verdicts)
    print(f"\nModel: {MODEL_NAME} | time: {time.time() - started:.0f}s")
    print(f"Triaged {len(verdicts)}/{len(ALERTS)} | correct {correct}/{len(verdicts)} | failed runs {len(failures)}")
    print("Saved data/verdicts.json")

if __name__ == "__main__":
    main()