"""Local, bounded ChatOllama adapter. No execution or authorization authority."""
import os
os.environ['LANGSMITH_TRACING'] = 'false'
os.environ['LANGCHAIN_TRACING_V2'] = 'false'
os.environ['LANGSMITH_TRACING_V2'] = 'false'
from pathlib import Path
from time import perf_counter
from langchain_ollama import ChatOllama
from langchain_core.messages import SystemMessage, HumanMessage
from core.schemas import IncidentAnalysis
from core.tools import tool_specs
from core.context_budget import compact_json, compact_observations, preflight, postflight

ROOT = Path(__file__).resolve().parents[1]


class LocalLLMAgent:
    def __init__(self, refs):
        cfg = refs.settings['llm']
        if cfg['base_url'].rstrip('/') != 'http://127.0.0.1:11434' or cfg['provider'] != 'ollama':
            raise ValueError('Only local Ollama is supported.')
        self.refs = refs
        self.prompt = (ROOT / 'prompts/system_prompt.txt').read_text(encoding='utf-8')
        self.context_window = cfg['context_window']
        self.output_budget = 1100
        self.telemetry = {}
        self.llm = ChatOllama(model=cfg['model'], base_url=cfg['base_url'],
                              temperature=cfg['temperature'], seed=42, num_ctx=self.context_window,
                              num_predict=self.output_budget, client_kwargs={'timeout':cfg['timeout_seconds']})
        # Logs are already in the input. Full asset context includes criticality.
        self.read_specs = [x for x in tool_specs(refs) if x['function']['name'] in
                           {'get_asset_context','get_account_context','get_ioc_reputation'}]
        self.selector = self.llm.bind_tools(self.read_specs)
        self.analyzer = self.llm.with_structured_output(IncidentAnalysis, method='json_schema', include_raw=True)

    def _invoke(self, stage, runnable, task, payload, auxiliary, structured=False):
        self.telemetry[stage] = {'status':'PREFLIGHT'}
        t = perf_counter()
        try:
            system = self.prompt + '\nTask: ' + task
            budget = preflight(system, payload, auxiliary, self.context_window, self.output_budget)
            self.telemetry[stage].update(budget)
            result = runnable.invoke([SystemMessage(content=system), HumanMessage(content=compact_json(payload))])
            raw = result['raw'] if structured else result
            metadata = raw.response_metadata
            # Save observed counts even for a rejected response.
            self.telemetry[stage].update({k:metadata.get(k) for k in ('prompt_eval_count','eval_count','done_reason')})
            self.telemetry[stage].update(postflight(metadata, budget))
            if structured and (result.get('parsing_error') is not None or result.get('parsed') is None):
                raise ValueError('Invalid structured response')
            self.telemetry[stage]['status'] = 'OK'
            return result['parsed'] if structured else result
        except Exception as exc:
            self.telemetry[stage].update(status='REJECTED', error_type=type(exc).__name__)
            raise
        finally:
            self.telemetry[stage]['wall_seconds'] = round(perf_counter()-t, 6)

    def select(self, incident, risk):
        self.telemetry = {}
        response = self._invoke('select_tools', self.selector,
            'Choose up to two useful scoped read tools for missing context, or none. Logs already supplied.',
            {'incident':incident,'deterministic_risk':risk}, self.read_specs)
        calls = list(response.tool_calls)
        calls += [{'name':None,'args':None} for _ in response.invalid_tool_calls]
        return calls

    def analyze(self, incident, risk, observations):
        catalog = [{'name':a.name,'parameters':a.parameters,'level':a.level}
                   for a in self.refs.actions.values() if a.level in {'L1','L2','L3'}]
        result = self._invoke('analyze', self.analyzer,
            'Summarize facts and uncertainty using only provided evidence. At most three justified proposals; final L1 means manual follow-up only. Do not repeat reads already performed. Use exact catalog names and parameters, and existing log event IDs.',
            {'incident':incident,'deterministic_risk':risk,'read_observations':compact_observations(incident,observations),
             'action_catalog':catalog}, IncidentAnalysis.model_json_schema(), structured=True)
        return result.model_dump() if isinstance(result, IncidentAnalysis) else result
