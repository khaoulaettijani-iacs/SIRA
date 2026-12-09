from typing import TypedDict, Literal

from langgraph.graph import (
    StateGraph,
    START,
    END
)


# Define the workflow state
class AgentState(TypedDict, total=False):
    incident_id: str
    failed_attempts: int
    valid: bool
    status: str


# Node 1: Validate the incident
def validate_incident(
    state: AgentState
) -> dict:

    incident_id = state.get("incident_id")

    attempts = state.get("failed_attempts")

    valid = (
        isinstance(incident_id, str)
        and bool(incident_id.strip())
        and type(attempts) is int
        and attempts >= 0
    )

    return {"valid": valid}


# Conditional routing
def route_incident(
    state: AgentState
) -> Literal["accept", "reject"]:

    if state.get("valid") is True:
        return "accept"

    return "reject"


# Node 2: Accept
def accept_incident(
    state: AgentState
) -> dict:

    return {"status": "ACCEPTED"}


# Node 3: Reject
def reject_incident(
    state: AgentState
) -> dict:

    return {"status": "REJECTED"}


# Build the graph
workflow = StateGraph(AgentState)


# Register nodes
workflow.add_node(
    "validate_incident",
    validate_incident
)

workflow.add_node(
    "accept_incident",
    accept_incident
)

workflow.add_node(
    "reject_incident",
    reject_incident
)


# Define entry point
workflow.add_edge(
    START,
    "validate_incident"
)


# Define conditional transitions
workflow.add_conditional_edges(
    "validate_incident",
    route_incident,
    {
        "accept": "accept_incident",
        "reject": "reject_incident"
    }
)


# Define termination
workflow.add_edge(
    "accept_incident",
    END
)

workflow.add_edge(
    "reject_incident",
    END
)


# Compile the graph
graph = workflow.compile()


# Test 1: Valid incident
valid_result = graph.invoke(
    {
        "incident_id": "INC-001",
        "failed_attempts": 85
    }
)


# Test 2: Invalid incident
invalid_result = graph.invoke(
    {
        "incident_id": "INC-002",
        "failed_attempts": -10
    }
)


print("=" * 60)
print("SIRA - LangGraph Workflow Test")
print("=" * 60)

print("\nValid incident:")
print(valid_result)

print("\nInvalid incident:")
print(invalid_result)


assert valid_result["status"] == "ACCEPTED"

assert invalid_result["status"] == "REJECTED"


print("\n[PASS] Valid incident accepted.")
print("[PASS] Invalid incident rejected.")
print("[PASS] Conditional routing operational.")


print("\nMermaid graph:")
print(graph.get_graph().draw_mermaid())