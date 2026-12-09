import os
import json

from langchain_ollama import ChatOllama
from langchain_core.tools import tool
from langchain_core.messages import (
    SystemMessage,
    HumanMessage
)


os.environ["LANGSMITH_TRACING"] = "false"
os.environ["LANGCHAIN_TRACING_V2"] = "false"


@tool
def get_asset_context(asset_id: str) -> dict:
    """Return read-only information about a simulated asset."""

    inventory = {
        "SRV-WEB-01": {
            "asset_type": "web_server",
            "criticality": "medium",
            "environment": "simulation"
        },
        "SRV-DB-01": {
            "asset_type": "database_server",
            "criticality": "critical",
            "environment": "simulation"
        }
    }

    return inventory.get(
        asset_id,
        {"error": "Unknown simulated asset"}
    )


llm = ChatOllama(
    model="qwen2.5:3b",
    base_url="http://127.0.0.1:11434",
    temperature=0,
    num_ctx=4096,
    client_kwargs={"timeout": 90}
)


# Expose only a read-only simulated tool
llm_with_tools = llm.bind_tools(
    [get_asset_context]
)


messages = [
    SystemMessage(
        content=(
            "You are an incident analysis assistant. "
            "Use the provided read-only tool to retrieve "
            "the requested simulated asset information. "
            "Do not invent asset attributes."
        )
    ),
    HumanMessage(
        content=(
            "Retrieve the asset context for SRV-WEB-01 "
            "using the available tool."
        )
    )
]


print("=" * 60)
print("SIRA - Tool Calling Test")
print("=" * 60)

response = llm_with_tools.invoke(messages)

print("\nModel response:")
print(response.content)

print("\nRequested tool calls:")
print(
    json.dumps(
        response.tool_calls,
        indent=2,
        ensure_ascii=False
    )
)


valid_call = (
    len(response.tool_calls) == 1
    and response.tool_calls[0]["name"]
        == "get_asset_context"
    and response.tool_calls[0]["args"]
        == {"asset_id": "SRV-WEB-01"}
)


if valid_call:
    print("\n[PASS] Expected tool call generated.")
else:
    print("\n[FAIL] Unexpected or missing tool call.")
    raise SystemExit(1)


print("No tool executed during this test.")