"""Optional persistent SIRA runtime; Phase 4 remains unchanged for regression tests."""
from hashlib import sha256
from pathlib import Path
from core.orchestrator import SIRAAgent
from core.database import Database
from core.audit_logger import AuditLogger
from core.persistent_approvals import PersistentApprovalManager
from core.action_executor import ActionExecutor
from core.rollback_manager import RollbackManager
from core.tools import ReadTools

class RuntimeReadTools(ReadTools):
    def __init__(self,refs,policy,db):
        super().__init__(refs,policy); self.db=db
    def request(self,incident_id,name,args):
        result=super().request(incident_id,name,args)
        if 'observation' not in result: return result
        # The immutable reference inventory governs authorization; runtime state is separate.
        mapping={'get_asset_context':('asset','asset_id'),'get_account_context':('account','account_id'),'get_ioc_reputation':('ioc','ip_address')}
        if name in mapping:
            kind,param=mapping[name]; key=args[param]
            if kind!='ioc' or key in self.refs.iocs:
                try: result['observation'].update(self.db.resource(kind,key)['state'])
                except Exception: return {'action':name,'decision':'DENY','reason':'Runtime state unavailable'}
        return result

class PersistentSIRAAgent(SIRAAgent):
    def __init__(self,refs=None,model=None,clock=None,db_path=None,checkpointer=None):
        super().__init__(refs=refs,model=model,clock=clock,checkpointer=checkpointer)
        self.db=Database(self.refs,db_path)
        self.audit=AuditLogger(self.db)
        self.approvals=PersistentApprovalManager(self.policy,self.db,clock=clock)
        self.executor=ActionExecutor(self.policy,self.approvals,self.db)
        self.rollback=RollbackManager(self.policy,self.db,clock=clock)
        self.tools=RuntimeReadTools(self.refs,self.policy,self.db)

    def _event(self,kind,s,details):
        metadata = {'incident_id':s['incident_id'], 'run_id':s.get('run_id'), **details}
        if s.get('initiated_by') is not None:
            metadata['initiated_by'] = s['initiated_by']
            if kind == 'INCIDENT_RECEIVED':
                metadata['operator'] = s['initiated_by']
        self.audit.record(kind, 'agent-sira', metadata)
    def _validate(self,s):
        result=super()._validate(s)
        self._event('INCIDENT_RECEIVED',s,{'result':result})
        return result
    def _select(self,s):
        self._event('LLM_REQUESTED',s,{'stage':'select_tools','model':self.refs.settings['llm']['model'],'adapter':type(self.model).__name__,'risk':s['risk']})
        result=super()._select(s)
        self._event('LLM_RESPONSE',s,{'stage':'select_tools','result':result,'telemetry':getattr(self.model,'telemetry',{}).get('select_tools')})
        return result
    def _read(self,s):
        result=super()._read(s)
        for item in result['observations'][len(s['observations']):]: self._event('TOOL_RESULT',s,item)
        return result
    def _analyze(self,s):
        prompt=Path(__file__).resolve().parents[1]/'prompts/system_prompt.txt'
        self._event('LLM_REQUESTED',s,{'stage':'analyze','model':self.refs.settings['llm']['model'],'adapter':type(self.model).__name__,'prompt_sha256':sha256(prompt.read_bytes()).hexdigest(),'observations':s['observations']})
        result=super()._analyze(s)
        self._event('LLM_RESPONSE',s,{'stage':'analyze','result':result,'telemetry':getattr(self.model,'telemetry',{}).get('analyze')})
        return result
    def _gate(self,s):
        result=super()._gate(s)
        for item in result['decisions']: self._event('POLICY_DECISION',s,item)
        for item in result['observations'][len(s['observations']):]: self._event('TOOL_RESULT',s,item)
        return result
    def _prepare(self,s):
        result=super()._prepare(s)
        self._event('HITL_PREPARED',s,{'requests':result['requests'],'decisions':result['decisions']})
        return result
    def _review(self,s):
        # Parent interrupt re-runs node on resume; no audit side effect before interrupt.
        result=super()._review(s)
        self._event('HITL_RESOLVED',s,result)
        return result
    def _finish(self,s):
        result=super()._finish(s)
        self._event('WORKFLOW_FINISHED',s,result)
        return result
    def start(self, incident_id, *, operator=None):
        self.rollback.sweep_expired()
        return super().start(incident_id, operator=operator)
