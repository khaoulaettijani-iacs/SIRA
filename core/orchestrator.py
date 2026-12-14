"""Bounded LangGraph workflow. Phase 4 performs only reads and HITL decisions."""
import json
from dataclasses import asdict
from threading import RLock
from typing import TypedDict, Any
from uuid import uuid4

from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import interrupt, Command
from core.schemas import IncidentAnalysis, ActionProposal
from core.reference_data import ReferenceData
from core.policy_engine import PolicyEngine
from core.approval_manager import ApprovalManager, canonical, assert_review_matches, ReviewMismatch
from core.tools import ReadTools, READ_PARAMETERS


class AgentState(TypedDict, total=False):
    incident_id: str
    run_id: str
    initiated_by: str
    incident: dict
    risk: dict
    status: str
    error: str
    llm_calls: int
    tool_attempts: int
    dropped_calls: int
    calls: list[dict]
    observations: list[dict]
    seen_reads: list[str]
    analysis: dict
    decisions: list[dict]
    requests: list[dict]
    approvals: list[dict]
    trace: list[str]


class SIRAAgent:
    def __init__(self, refs=None, model=None, clock=None, checkpointer=None):
        self.refs = refs if refs is not None else ReferenceData()
        self.policy = PolicyEngine(self.refs)
        self.approvals = ApprovalManager(self.policy, clock=clock)
        self.tools = ReadTools(self.refs, self.policy)
        if model is None:
            from core.llm_agent import LocalLLMAgent
            model = LocalLLMAgent(self.refs)
        self.model = model
        self.limits = dict(self.refs.settings['security'])
        # Hard ceilings for this MVP even if configuration is more permissive.
        self.max_llm = min(2, self.limits['max_agent_iterations'])
        self.max_tools = min(5, self.limits['max_tool_calls'])
        self.max_proposals = min(3, self.limits['max_proposals'])
        self._lock = RLock()
        g = StateGraph(AgentState)
        for name, fn in [('validate', self._validate), ('select_tools', self._select),
                         ('read_tools', self._read), ('analyze', self._analyze),
                         ('policy_gate', self._gate), ('prepare_hitl', self._prepare),
                         ('human_review', self._review), ('finish', self._finish)]:
            g.add_node(name, fn)
        g.add_edge(START, 'validate')
        g.add_conditional_edges('validate', lambda s: 'end' if s['status']=='FAILED' else ('select' if self.max_llm >= 2 else 'analyze'),
                                {'end': END, 'select': 'select_tools', 'analyze': 'analyze'})
        g.add_conditional_edges('select_tools', lambda s: 'end' if s['status']=='FAILED' else 'read', {'end': END, 'read': 'read_tools'})
        g.add_edge('read_tools', 'analyze')
        g.add_conditional_edges('analyze', lambda s: 'end' if s['status']=='FAILED' else 'gate', {'end': END, 'gate': 'policy_gate'})
        g.add_edge('policy_gate', 'prepare_hitl')
        g.add_conditional_edges('prepare_hitl', lambda s: 'review' if s['requests'] else 'finish', {'review': 'human_review', 'finish': 'finish'})
        g.add_edge('human_review', 'finish')
        g.add_edge('finish', END)
        self.graph = g.compile(checkpointer=checkpointer if checkpointer is not None else InMemorySaver())

    @staticmethod
    def _trace(s, label):
        return [*s.get('trace', []), label]

    def _validate(self, s):
        try:
            self.refs.validate_security_configuration()
            incident = self.refs.incidents[s['incident_id']]
            self.refs.validate_incident_context(incident)
            return {'incident': incident.model_dump(), 'risk': self.policy.risk.incident_risk(s['incident_id']).to_dict(),
                    'status': 'RUNNING', 'trace': self._trace(s, 'VALIDATED')}
        except Exception:
            return {'status': 'FAILED', 'error': 'Incident or security configuration invalid', 'trace': self._trace(s, 'VALIDATION_FAILED')}

    def _select(self, s):
        try:
            calls = self.model.select(s['incident'], s['risk'])
            if not isinstance(calls, list):
                raise ValueError('Invalid calls')
            # Only store bounded, JSON-safe requests; malformed entries are denied.
            safe = []
            for call in calls[:self.max_tools]:
                if not isinstance(call, dict):
                    safe.append({'name': None, 'args': None}); continue
                name, args = call.get('name'), call.get('args')
                try:
                    if not isinstance(name, str) or len(name)>64 or not isinstance(args, dict) or len(canonical(args))>1000:
                        raise ValueError('Malformed call')
                    safe.append({'name': name, 'args': args})
                except Exception:
                    safe.append({'name': None, 'args': None})
            return {'calls': safe, 'dropped_calls': max(0, len(calls)-self.max_tools), 'llm_calls': s['llm_calls']+1,
                    'trace': self._trace(s, 'TOOLS_SELECTED')}
        except Exception:
            return {'status':'FAILED', 'error':'Tool selection failed', 'llm_calls':s['llm_calls']+1, 'trace':self._trace(s,'LLM_FAILED')}

    def _dispatch(self, incident_id, name, args, attempts, seen, obs):
        if attempts >= self.max_tools:
            return attempts, {'action': str(name)[:64], 'decision': 'DENY', 'reason': 'Read budget exhausted'}
        attempts += 1
        try:
            key = canonical([name, args])
        except Exception:
            key = None
        if key is not None and key in seen:
            result = {'action': str(name)[:64], 'parameters': args, 'decision': 'SKIPPED', 'reason': 'Duplicate read request'}
        elif not isinstance(name, str) or not isinstance(args, dict):
            result = {'action': 'invalid', 'decision': 'DENY', 'reason': 'Malformed read request'}
        else:
            result = self.tools.request(incident_id, name, args)
        if key is not None:
            seen.append(key)
        obs.append(result)
        return attempts, result

    def _read(self, s):
        obs, seen, attempts = list(s['observations']), list(s['seen_reads']), s['tool_attempts']
        for call in s['calls']:
            attempts, _ = self._dispatch(s['incident_id'], call['name'], call['args'], attempts, seen, obs)
        return {'observations': obs, 'seen_reads': seen, 'tool_attempts': attempts, 'trace':self._trace(s,'READS_PROCESSED')}

    def _analyze(self, s):
        if s['llm_calls'] >= self.max_llm:
            return {'status':'FAILED','error':'LLM budget exhausted','trace':self._trace(s,'BUDGET_EXHAUSTED')}
        try:
            raw = self.model.analyze(s['incident'], s['risk'], s['observations'])
            if isinstance(raw, IncidentAnalysis):
                raw = raw.model_dump()
            analysis = IncidentAnalysis.model_validate(raw)
            if len(analysis.proposed_actions)>self.max_proposals:
                raise ValueError('Too many proposals')
            return {'analysis':analysis.model_dump(), 'llm_calls':s['llm_calls']+1, 'trace':self._trace(s,'ANALYSIS_VALIDATED')}
        except Exception:
            return {'status':'FAILED','error':'LLM unavailable or invalid structured analysis', 'llm_calls':s['llm_calls']+1, 'trace':self._trace(s,'ANALYSIS_FAILED')}

    def _gate(self, s):
        decisions, seen_proposals = [], set()
        obs, seen, attempts = list(s['observations']), list(s['seen_reads']), s['tool_attempts']
        dropped = s['dropped_calls']
        for raw in s['analysis']['proposed_actions']:
            proposal = ActionProposal.model_validate(raw)
            decision = self.policy.evaluate(s['incident_id'], proposal)
            item = {'proposal':raw, **decision.to_dict()}
            key = canonical([proposal.action_name, proposal.parameters])
            if key in seen_proposals:
                item.update(disposition='DUPLICATE_SKIPPED')
            elif decision.decision == 'ALLOW' and decision.level == 'L1':
                # The final synthesis cannot consume new observations. Keep
                # permitted L1 recommendations as explicit analyst follow-up.
                item.update(disposition='FOLLOWUP_NOT_EXECUTED')
            elif decision.decision == 'REQUIRE_APPROVAL' and decision.level == 'L2':
                item.update(disposition='NEEDS_HITL')
            elif decision.decision == 'HUMAN_ONLY':
                item.update(disposition='ESCALATED_NO_EXECUTION')
            else:
                item.update(disposition='BLOCKED')
            seen_proposals.add(key)
            decisions.append(item)
        return {'decisions': decisions, 'observations':obs, 'seen_reads':seen, 'tool_attempts':attempts,
                'dropped_calls':dropped, 'trace':self._trace(s,'POLICIES_APPLIED')}

    def _prepare(self, s):
        requests, decisions = [], []
        for item in s['decisions']:
            item = dict(item)
            if item['disposition']=='NEEDS_HITL':
                try:
                    record = self.approvals.request(s['incident_id'], item['proposal'])
                    requests.append({'request_id':record.request_id, 'proposal':item['proposal'],
                                     'binding':record.binding, 'expires_in_seconds':self.limits['approval_timeout_seconds'],
                                     'action_risk':item['action_risk']})
                    item.update(disposition='PENDING_APPROVAL', request_id=record.request_id)
                except Exception:
                    item.update(disposition='REQUEST_DENIED')
            decisions.append(item)
        return {'requests':requests,'decisions':decisions,'status':'WAITING_HUMAN' if requests else 'RUNNING', 'trace':self._trace(s,'HITL_PREPARED')}

    def _review(self, s):
        # Interrupt node has no side effects before interrupt; on resume it starts again.
        # The resume payload is deliberately ignored as an authorization source.
        interrupt({'incident_id':s['incident_id'], 'requests':s['requests'], 'note':'Simulated actions only; no execution in Phase 4'})
        results = []
        for req in s['requests']:
            try:
                record = self.approvals.get(req['request_id'])
                assert_review_matches(record, {**req, 'incident_id':s['incident_id']})
                status = record.status
                results.append({'request_id':record.request_id, 'status':status,
                                'approver_id':record.approver_id, 'justification':record.justification, 'binding':record.binding,
                                'disposition':'APPROVED_NOT_EXECUTED' if status=='APPROVED' else 'NOT_AUTHORIZED'})
            except Exception:
                results.append({'request_id':req['request_id'],'status':'UNAVAILABLE','disposition':'NOT_AUTHORIZED'})
        return {'approvals':results, 'trace':self._trace(s,'HITL_RESOLVED')}

    def _finish(self, s):
        return {'status':'COMPLETED', 'trace':self._trace(s,'FINISHED_NO_MUTATION')}

    @staticmethod
    def config(thread_id):
        return {'configurable':{'thread_id':thread_id}, 'recursion_limit':20}

    def start(self, incident_id, *, operator=None):
        thread_id = str(uuid4())
        state = {'incident_id':incident_id,'run_id':thread_id,'status':'NEW','llm_calls':0,'tool_attempts':0,'dropped_calls':0,
                 'calls':[],'observations':[],'seen_reads':[],'decisions':[],'requests':[],'approvals':[],'trace':[]}
        # Attribution metadata comes from the trusted service, never the model.
        if operator is not None:
            state['initiated_by'] = operator
        with self._lock:
            return thread_id, self.graph.invoke(state, config=self.config(thread_id))

    def resume(self, thread_id, decisions, *, actor_id='analyst-demo', operator=None):
        """Trusted UI/CLI entry point. Actor identity is demo-only, never from LLM."""
        with self._lock:
            cfg = self.config(thread_id)
            snap = self.graph.get_state(cfg)
            if 'human_review' not in snap.next:
                raise PermissionError('No pending human review for this thread')
            if actor_id != 'analyst-demo':
                raise PermissionError('Only the demo analyst can resume HITL')
            requests = snap.values['requests']
            expected = {r['request_id'] for r in requests}
            if not isinstance(decisions, dict) or set(decisions)!=expected:
                raise ValueError('A decision for every request in this thread is required')
            # The console must send the binding of the rendered review. The
            # older trusted CLI/test entry points may omit it, but still compare
            # the checkpoint with the record. No model output authorizes actions.
            by_id = {r['request_id']:r for r in requests}
            reviewed = {}
            for rid, d in decisions.items():
                keys = {'decision','justification','binding'}
                allowed = (keys,) if operator is not None else (keys, keys-{'binding'})
                if (not isinstance(d, dict) or set(d) not in allowed or d['decision'] not in {'approve','reject'}
                    or not isinstance(d['justification'],str) or not 1<=len(d['justification'].strip())<=500):
                    raise ValueError('Invalid human decision or missing reviewed binding')
                req = by_id[rid]
                if d.get('binding', req['binding']) != req['binding']:
                    raise ReviewMismatch('Review changed. Refresh and inspect again.')
                reviewed[rid] = {**req, 'incident_id':snap.values['incident_id'], 'explicit_binding':'binding' in d}
                assert_review_matches(self.approvals.get(rid), reviewed[rid])
            for rid, d in decisions.items():
                record = self.approvals.get(rid)
                if record.status != 'PENDING':
                    continue
                fn = self.approvals.approve if d['decision']=='approve' else self.approvals.reject
                try:
                    kwargs = {'reviewed':reviewed[rid]}
                    if operator is not None:
                        kwargs['operator'] = operator
                    fn(rid, actor_id, d['justification'], **kwargs)
                except ReviewMismatch:
                    # Do not silently close a review with inconsistent content.
                    raise
                except (PermissionError, ValueError):
                    continue
            return self.graph.invoke(Command(resume='review-recorded'), config=cfg)
