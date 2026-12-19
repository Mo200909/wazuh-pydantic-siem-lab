# tool_call_test.py — pass/fail check: can the local Ollama model make a tool call through Pydantic AI?
# Usage: python tool_call_test.py qwen2.5:7b

import sys

# --- Imports: Pydantic AI 1.x name first, older name as fallback ---
try:
    from pydantic_ai.models.openai import OpenAIChatModel as ChatModel
except ImportError:
    from pydantic_ai.models.openai import OpenAIModel as ChatModel
from pydantic_ai import Agent
from pydantic_ai.providers.openai import OpenAIProvider

MODEL_NAME = sys.argv[1] if len(sys.argv) > 1 else "qwen2.5:7b"

# --- Model: point Pydantic AI at Ollama's OpenAI-compatible endpoint ---
model = ChatModel(
    MODEL_NAME,
    provider=OpenAIProvider(base_url="http://localhost:11434/v1", api_key="ollama"),
)
agent = Agent(model, system_prompt="You are a SOC assistant. Use tools to get data; never guess numbers.")

# --- Dummy tool: fake Wazuh lookup; the flag proves the model actually called it ---
tool_was_called = False

@agent.tool_plain
def get_alert_count(agent_id: str) -> int:
    """Return the number of Wazuh alerts for a given agent ID."""
    global tool_was_called
    tool_was_called = True
    print(f"[tool] get_alert_count called with agent_id={agent_id!r}")
    return 7

# --- Run + verdict: pass only if the tool fired AND the answer uses its result ---
result = agent.run_sync("How many alerts does Wazuh agent 001 have?")
print(f"[model] {result.output}")

if tool_was_called and "7" in str(result.output):
    print("PASS: tool call worked -> Plan A (agent) is on")
elif tool_was_called:
    print("PARTIAL: tool fired but answer ignored it -> retry once, else Plan B")
else:
    print("FAIL: no tool call -> run the 30-min diagnosis, then Plan B")