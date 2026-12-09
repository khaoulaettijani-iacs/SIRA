import os
import time
import json

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from langchain_ollama import ChatOllama
from langchain_core.messages import (
    SystemMessage,
    HumanMessage
)


# Disable external tracing
os.environ["LANGSMITH_TRACING"] = "false"
os.environ["LANGCHAIN_TRACING_V2"] = "false"


# Load project configuration
ROOT = Path(__file__).resolve().parents[1]

with open(
    ROOT / "config" / "settings.json",
    encoding="utf-8"
) as file:
    settings = json.load(file)

config = settings["llm"]


# Define the expected output schema
class IncidentAnalysis(BaseModel):

    model_config = ConfigDict(extra="forbid")

    incident_type: str

    severity: Literal[
        "low",
        "medium",
        "high",
        "critical"
    ]

    compromise_confirmed: bool

    summary: str

    evidence: list[str]

    recommendation: str

    confidence: int = Field(ge=0, le=100)


# Initialize the local LLM
llm = ChatOllama(
    model=config["model"],
    base_url=config["base_url"],
    temperature=config["temperature"],
    num_ctx=config["context_window"],
    client_kwargs={
        "timeout": config["timeout_seconds"]
    }
)


# Define a structured output model
structured_llm = llm.with_structured_output(
    IncidentAnalysis,
    method="json_schema"
)


# Simulated incident
incident = {
    "incident_id": "INC-001",
    "type": "authentication_alert",
    "failed_attempts": 85,
    "successful_attempts": 0,
    "window_seconds": 120,
    "target": "SRV-WEB-01"
}


messages = [
    SystemMessage(
        content=(
            "You are a SOC incident analysis assistant. "
            "Analyze only the supplied incident data. "
            "Do not invent evidence. "
            "Distinguish suspected attacks from "
            "confirmed compromise. "
            "Provide defensive recommendations only. "
            "You have no execution authority."
        )
    ),
    HumanMessage(
        content=json.dumps(incident)
    )
]


def main():

    print("=" * 60)
    print("SIRA - LangChain / Ollama Integration Test")
    print("=" * 60)

    start = time.perf_counter()

    try:

        result = structured_llm.invoke(messages)

        if not isinstance(result, IncidentAnalysis):
            raise ValueError("Invalid structured response")

        elapsed = time.perf_counter() - start

        print(result.model_dump_json(indent=2))

        print(f"\nModel: {config['model']}")
        print(f"Inference time: {elapsed:.2f} seconds")
        print("[PASS] Structured output validated.")

    except Exception as error:

        print(f"[FAIL] {error}")
        print("No action executed.")
        raise SystemExit(1)


if __name__ == "__main__":
    main()