"""Single local console, persistent incident registry and checkpointed review.
All operations call the existing SQLite-only backend. No real system connectors.
"""
import json
import sqlite3
from pathlib import Path
from threading import RLock
from core.reference_data import ReferenceData
from core.schemas import Incident
from core.approval_manager import canonical, assert_review_matches, ReviewMismatch
from core.audit_logger import AuditLogger
from core.phase5_agent import PersistentSIRAAgent
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command
from ui.dashboard_data import read_snapshot,effective_status
from ui.console_auth import AuthStore

REVIEW_SECONDS=600
MAX_UPLOAD=8192
ALL=('SOC_ANALYST','SECURITY_ADMIN','AUDITOR')

class ConsoleService:
    def __init__(self,root,model=None):
        self.root=Path(root); self.auth=AuthStore(self.root/'storage/console_auth.db')
        self.lock=RLock()
        self.refs=ReferenceData()
        self.refs.settings['security']['approval_timeout_seconds']=REVIEW_SECONDS
        db=self.root/'storage/sira_console.db'; db.parent.mkdir(parents=True,exist_ok=True)
        self.checkpoint_conn=sqlite3.connect(self.root/'storage/sira_console_checkpoints.db',check_same_thread=False,timeout=10)
        self.saver=SqliteSaver(self.checkpoint_conn)
        self.agent=PersistentSIRAAgent(refs=self.refs,model=model,db_path=db,checkpointer=self.saver)
        self.base_ids=set(self.refs.incidents)
        self._reload_imports()

    def _reload_imports(self):
        # Audited, append-only incident content is the durable source of truth.
        with self.agent.db.connect() as c:
            AuditLogger.require_valid(c)
            for row in c.execute('SELECT event FROM audit ORDER BY seq'):
                event=json.loads(row['event'])
                if event['type']!='INCIDENT_IMPORTED': continue
                inc=Incident.model_validate(event['details']['incident'])
                self.refs.validate_incident_context(inc)
                if inc.incident_id in self.base_ids: raise RuntimeError('Imported ID collides with original registry.')
                prior=self.refs.incidents.get(inc.incident_id)
                if prior is not None and prior.model_dump()!=inc.model_dump(): raise RuntimeError('Conflicting incident history.')
                self.refs.incidents[inc.incident_id]=inc

    def import_incident(self,p,raw):
        actor=self.auth.require(p,'SOC_ANALYST')
        if not isinstance(raw,bytes) or not 1<=len(raw)<=MAX_UPLOAD: raise ValueError('Fichier JSON de 8 Kio maximum.')
        def unique_pairs(pairs):
            out={}
            for k,v in pairs:
                if k in out: raise ValueError('Clé JSON dupliquée.')
                out[k]=v
            return out
        def invalid_constant(value): raise ValueError('Nombre JSON non valide.')
        inc=Incident.model_validate(json.loads(raw.decode('utf-8-sig'),object_pairs_hook=unique_pairs,parse_constant=invalid_constant))
        self.refs.validate_incident_context(inc)
        # Bounded input for the local model; preserve original schema and scope.
        if len(canonical(inc.model_dump()))>3000: raise ValueError('Incident trop volumineux pour le contexte du modèle.')
        with self.lock:
            actor=self.auth.require(p,'SOC_ANALYST')
            self._reload_imports()
            if inc.incident_id in self.refs.incidents: raise ValueError('Identifiant incident déjà enregistré.')
            self.agent.audit.record('INCIDENT_IMPORTED',actor,{'incident_id':inc.incident_id,'incident':inc.model_dump(),'operator':p.username})
            self.refs.incidents[inc.incident_id]=inc
        return inc.incident_id

    def snapshot(self,p,anchor=None):
        self.auth.require(p,*ALL)
        with self.lock: return read_snapshot(self.agent.db.path,anchor,refs=self.refs)

    def runs(self,p):
        snap=self.snapshot(p)
        return [{'id':e['details']['run_id'],'incident_id':e['details']['incident_id'],'timestamp':e['timestamp']} for e in reversed(snap['events']) if e['type']=='INCIDENT_RECEIVED' and e['details'].get('run_id')]

    def run_state(self,p,thread):
        self.auth.require(p,*ALL)
        if thread not in {r['id'] for r in self.runs(p)}: raise PermissionError('Analyse inconnue.')
        with self.lock:
            snap=self.agent.graph.get_state(self.agent.config(thread))
            return dict(snap.values or {})

    def start(self,p,iid):
        with self.lock:
            self.auth.require(p,'SOC_ANALYST')
            self._reload_imports()
            if iid not in self.refs.incidents: raise ValueError('Incident inconnu.')
            return self.agent.start(iid,operator=p.username)

    def review_items(self,p,thread):
        """Read authoritative proposals, with no approval or mutation side effects."""
        with self.lock:
            self.auth.require(p,'SOC_ANALYST')
            state = self.run_state(p,thread)
            snap = self.snapshot(p)
            if not snap['integrity']['valid'] or not snap['operational']['valid']:
                raise PermissionError('Journal non valide.')
            records = {r['request_id']:r for r in snap['approvals']}
            items = []
            for req in state.get('requests',[]):
                rec = records.get(req['request_id'])
                if rec is None:
                    raise ReviewMismatch('Demande indisponible.')
                assert_review_matches(rec, {**req,'incident_id':state['incident_id']})
                proposal = json.loads(rec['proposal_json'])
                risk = self.agent.policy.evaluate(rec['incident_id'],proposal,rec['requester_id']).action_risk
                items.append({**rec, 'proposal':proposal, 'action_risk':risk})
            return items

    def review(self,p,thread,decisions):
        with self.lock:
            actor=self.auth.require(p,'SOC_ANALYST')
            self._reload_imports()
            state=self.run_state(p,thread)
            expected={r['request_id'] for r in state.get('requests',[])}
            if state.get('status')!='WAITING_HUMAN' or set(decisions)!=expected: raise ValueError('Revue non applicable.')
            items = {r['request_id']:r for r in self.review_items(p,thread)}
            for rid,d in decisions.items():
                if (not isinstance(d,dict) or set(d)!={'decision','justification','binding'}
                        or d['binding'] != items[rid]['binding']):
                    raise ReviewMismatch('La proposition examinée a changé ou son empreinte manque. Actualisez la revue.')
            self.auth.require(p,'SOC_ANALYST')
            self.agent.audit.record('HITL_REVIEW_REQUESTED',actor,{'operator':p.username,'incident_id':state['incident_id'],'run_id':thread,'request_ids':sorted(expected),'reviewed_bindings':{rid:d['binding'] for rid,d in decisions.items()}})
            return self.agent.resume(thread,decisions,actor_id=actor,operator=p.username)

    def settle_expired(self,p,thread):
        with self.lock:
            actor=self.auth.require(p,'SOC_ANALYST')
            state=self.run_state(p,thread)
            if state.get('status')!='WAITING_HUMAN' or not state.get('requests'): raise ValueError('Aucune revue en attente.')
            records=[self.agent.approvals.get(r['request_id']) for r in state['requests']]
            if any(r.status=='PENDING' for r in records): raise PermissionError('Des décisions humaines restent nécessaires.')
            self.auth.require(p,'SOC_ANALYST')
            self.agent.audit.record('HITL_SETTLEMENT_REQUESTED',actor,{'operator':p.username,'incident_id':state['incident_id'],'run_id':thread})
            return self.agent.graph.invoke(Command(resume='records-refreshed'),config=self.agent.config(thread))

    def execute(self,p,thread,rid):
        with self.lock:
            self.auth.require(p,'SOC_ANALYST')
            self._reload_imports()
            state=self.run_state(p,thread)
            if state.get('status')!='COMPLETED' or not any(a['request_id']==rid and a['status']=='APPROVED' for a in state.get('approvals',[])):
                raise PermissionError('Aucune revue approuvée pour cette demande.')
            self.auth.require(p,'SOC_ANALYST')
            req = next((r for r in state.get('requests',[]) if r['request_id']==rid),None)
            if req is None:
                raise ReviewMismatch('Référence de revue absente.')
            grant = next(a for a in state['approvals'] if a['request_id']==rid and a['status']=='APPROVED')
            if grant.get('binding', req['binding']) != req['binding']:
                raise ReviewMismatch('Empreinte de revue discordante.')
            return self.agent.executor.execute(rid,operator=p.username,reviewed={**req,'incident_id':state['incident_id']})

    def restore(self,p,eid,reason):
        with self.lock:
            actor=self.auth.require(p,'SOC_ANALYST')
            return self.agent.rollback.rollback(eid,actor,reason,operator=p.username)

    def sweep(self,p):
        with self.lock:
            self.auth.require(p,'SOC_ANALYST')
            return self.agent.rollback.sweep_expired(operator=p.username)
