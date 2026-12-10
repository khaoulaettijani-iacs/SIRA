"""Local ChatOllama adapter. No authorization, tools execution or approvals."""
import os
os.environ['LANGSMITH_TRACING'] = 'false'
os.environ['LANGCHAIN_TRACING_V2'] = 'false'
os.environ['LANGSMITH_TRACING_V2'] = 'false'

import json
from pathlib import Path
from langchain_ollama import ChatOllama
from langchain_core.messages import SystemMessage, HumanMessage
from core.schemas import IncidentAnalysis
from core.tools import tool_specs

ROOT = Path(__file__).resolve().parents[1]


class LocalLLMAgent:
    def __init__(self, refs):
        cfg = refs.settings['llm']
        if cfg['base_url'].rstrip('/') != 'http://127.0.0.1:11434' or cfg['provider'] != 'ollama':
            raise ValueError('Only the configured local Ollama endpoint is supported.')
        self.refs = refs
        self.prompt = (ROOT / 'prompts/system_prompt.txt').read_text(encoding='utf-8')
        self.llm = ChatOllama(model=cfg['model'], base_url=cfg['base_url'],
                              temperature=cfg['temperature'], num_ctx=cfg['context_window'],
                              num_predict=1100, client_kwargs={'timeout': cfg['timeout_seconds']})
        self.selector = self.llm.bind_tools(tool_specs(refs))
        self.analyzer = self.llm.with_structured_output(IncidentAnalysis, method='json_schema')

    def _messages(self, task, payload):
        data = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        # Character cap is a coarse limit, not exact token accounting.
        if len(data) > 9000:
            raise ValueError('Input exceeds demonstration context budget.')
        return [SystemMessage(content=self.prompt + '\nTask: ' + task), HumanMessage(content=data)]

    def select(self, incident, risk):
        response = self.selector.invoke(self._messages(
            'Select useful read-only tools for this incident, preferably one or two. '
            'Use only identifiers present in the incident. If none is necessary, do not call a tool.',
            {'incident': incident, 'deterministic_risk': risk}))
        calls = list(response.tool_calls)
        # Invalid calls count against the same budget and are rejected by the dispatcher.
        calls += [{'name': None, 'args': None} for _ in response.invalid_tool_calls]
        return calls

    def analyze(self, incident, risk, observations):
        catalog = [{'name': a.name, 'parameters': a.parameters, 'description': a.description, 'minimum_level': a.level}
                   for a in self.refs.actions.values() if a.level in {'L1', 'L2', 'L3'}]
        result = self.analyzer.invoke(self._messages(
            'Produce a structured incident analysis and at most three proposals. '
            'Use exact catalog action names and parameter keys. evidence_ids must contain only values from allowed_event_ids, never asset or account IDs. '
            'Consider an unexecuted L2 simulated containment recommendation when justified by observations; '
            'otherwise recommend investigation. L3 is advice for human review only. '
            'Do not repeat a read already completed unless necessary.',
            {'incident': incident, 'deterministic_risk': risk, 'read_observations': observations,
             'action_catalog': catalog, 'allowed_event_ids': [e['event_id'] for e in incident['logs']]}))
        if result is None:
            raise ValueError('No structured analysis returned.')
        return result.model_dump() if isinstance(result, IncidentAnalysis) else result
