"""Phase 5 tests: only temporary SQLite databases and fictional resources."""
import json
from concurrent.futures import ThreadPoolExecutor
import pytest
from core.reference_data import ReferenceData
from core.policy_engine import PolicyEngine
from core.database import Database
from core.audit_logger import AuditLogger
from core.persistent_approvals import PersistentApprovalManager
from core.action_executor import ActionExecutor
from core.rollback_manager import RollbackManager


def proposal(name='block_ip_temporarily',params=None):
    return {'action_name':name,'parameters':params if params is not None else {'ip_address':'198.51.100.45','duration_minutes':10},'rationale':'Review simulated evidence.','evidence_ids':['E001']}

@pytest.fixture
def svc(tmp_path):
    policy=PolicyEngine(ReferenceData()); db=Database(policy.refs,tmp_path/'test.db'); now=[1000.0]
    approvals=PersistentApprovalManager(policy,db,clock=lambda:now[0]); executor=ActionExecutor(policy,approvals,db)
    rollback=RollbackManager(policy,db,clock=lambda:now[0]); audit=AuditLogger(db)
    return policy,db,approvals,executor,rollback,audit,now

def approved(svc,incident='INC-001',p=None):
    a=svc[2]; r=a.request(incident,proposal() if p is None else p)
    return a.approve(r.request_id,'analyst-demo','Reviewed simulated evidence.')

@pytest.mark.parametrize('incident,name,params,kind,key,field,old,new',[
    ('INC-001','block_ip_temporarily',{'ip_address':'198.51.100.45','duration_minutes':10},'ioc','198.51.100.45','blocked',False,True),
    ('INC-003','isolate_host',{'asset_id':'WS-01'},'asset','WS-01','connected',True,False),
    ('INC-001','disable_account',{'account_id':'USR-001'},'account','USR-001','enabled',True,False),
])
def test_execution_and_rollback(svc,incident,name,params,kind,key,field,old,new):
    _,db,a,e,r,log,_=svc; req=approved(svc,incident,proposal(name,params)); before=db.resource(kind,key)
    assert before['state'][field] is old
    result=e.execute(req.request_id)
    assert db.resource(kind,key)=={'state':{field:new},'version':before['version']+1}
    assert a.get(req.request_id).status=='CONSUMED'
    assert result['before_state']==before['state']
    restored=r.rollback(result['execution_id'],'analyst-demo','False positive in simulation.')
    assert restored['status']=='ROLLED_BACK'
    assert db.resource(kind,key)=={'state':before['state'],'version':before['version']+2}
    assert log.verify()['valid']
    types=[event['type'] for event in log.events()]
    assert all(x in types for x in ['APPROVAL_GRANTED','APPROVAL_CONSUMED','ACTION_EXECUTED','ROLLBACK_EXECUTED'])

@pytest.mark.parametrize('status',['pending','rejected','expired'])
def test_invalid_grants(svc,status):
    _,db,a,e,_,_,now=svc; req=a.request('INC-001',proposal())
    if status=='rejected': a.reject(req.request_id,'analyst-demo','Not justified')
    if status=='expired':
        a.approve(req.request_id,'analyst-demo','Reviewed'); now[0]=req.expires_at
    with pytest.raises(PermissionError): e.execute(req.request_id)
    assert db.resource('ioc','198.51.100.45')['state']['blocked'] is False

@pytest.mark.parametrize('name,params',[('isolate_host',{'asset_id':'SRV-AD-01'}),('disable_account',{'account_id':'ADM-001'}),('stop_critical_service',{'asset_id':'SRV-AD-01'})])
def test_l3_no_grant(svc,name,params):
    with pytest.raises(PermissionError): svc[2].request('INC-004',proposal(name,params))

def test_replay(svc):
    req=approved(svc); svc[3].execute(req.request_id)
    with pytest.raises(PermissionError): svc[3].execute(req.request_id)

def test_wrong_executor(svc):
    req=approved(svc)
    with pytest.raises(PermissionError): svc[3].execute(req.request_id,executor_id='agent-sira')
    assert svc[2].get(req.request_id).status=='APPROVED'

def test_standalone_consume_forbidden(svc):
    req=approved(svc)
    with pytest.raises(PermissionError): svc[2].consume(req.request_id,'INC-001',proposal(),'executor-sira')
    assert svc[2].get(req.request_id).status=='APPROVED'

def test_policy_change(svc):
    req=approved(svc); svc[0].refs.policies['version']='changed'
    with pytest.raises(PermissionError): svc[3].execute(req.request_id)
    assert svc[1].resource('ioc','198.51.100.45')['state']['blocked'] is False

def test_atomic_audit_failure(svc,monkeypatch):
    req=approved(svc); original=AuditLogger.append
    def fail(conn,event,actor,details):
        if event=='ACTION_EXECUTED': raise RuntimeError('Injected audit storage failure')
        return original(conn,event,actor,details)
    monkeypatch.setattr(AuditLogger,'append',staticmethod(fail))
    with pytest.raises(RuntimeError): svc[3].execute(req.request_id)
    assert svc[2].get(req.request_id).status=='APPROVED'
    assert svc[1].resource('ioc','198.51.100.45')=={'state':{'blocked':False},'version':0}
    with svc[1].connect() as conn: assert conn.execute('SELECT count(*) FROM executions').fetchone()[0]==0
    assert svc[5].verify()['valid']

def test_rollback_audit_failure(svc,monkeypatch):
    result=svc[3].execute(approved(svc).request_id); original=AuditLogger.append
    def fail(conn,event,actor,details):
        if event=='ROLLBACK_EXECUTED': raise RuntimeError('Injected audit failure')
        return original(conn,event,actor,details)
    monkeypatch.setattr(AuditLogger,'append',staticmethod(fail))
    with pytest.raises(RuntimeError): svc[4].rollback(result['execution_id'],'analyst-demo','Review')
    assert svc[1].resource('ioc','198.51.100.45')['state']['blocked'] is True
    assert svc[1].execution(result['execution_id'])['status']=='EXECUTED'

def test_persistence(svc):
    policy,db,a,e,_,_,now=svc; req=approved(svc)
    reopened=Database(policy.refs,db.path); new=PersistentApprovalManager(policy,reopened,clock=lambda:now[0])
    assert new.get(req.request_id).status=='APPROVED'
    result=ActionExecutor(policy,new,reopened).execute(req.request_id)
    again=Database(policy.refs,db.path)
    assert again.resource('ioc','198.51.100.45')['state']['blocked'] is True
    assert again.execution(result['execution_id'])['status']=='EXECUTED'
    assert PersistentApprovalManager(policy,again,clock=lambda:now[0]).get(req.request_id).status=='CONSUMED'

def test_concurrent_replay(svc):
    req=approved(svc)
    def attempt(_):
        try: svc[3].execute(req.request_id); return True
        except PermissionError: return False
    with ThreadPoolExecutor(max_workers=2) as pool: results=list(pool.map(attempt,range(2)))
    assert sorted(results)==[False,True]
    assert svc[1].resource('ioc','198.51.100.45')['version']==1

def test_rollback_conflict(svc):
    result=svc[3].execute(approved(svc).request_id)
    # Simulated independent change of version to demonstrate conflict detection.
    with svc[1].transaction() as conn:
        conn.execute("UPDATE resources SET version=version+1 WHERE kind='ioc' AND resource_id='198.51.100.45'")
    # F-05: unexplained divergence must be refused before a rollback transaction.
    from core.operational_integrity import OperationalIntegrityError
    with pytest.raises(OperationalIntegrityError):
        svc[4].rollback(result['execution_id'],'analyst-demo','Review')
    assert svc[1].execution(result['execution_id'])['status']=='EXECUTED'
    assert svc[1].resource('ioc','198.51.100.45')['state']['blocked'] is True

def test_rollback_role(svc):
    result=svc[3].execute(approved(svc).request_id)
    with pytest.raises(PermissionError): svc[4].rollback(result['execution_id'],'agent-sira','Not authorized')

def test_rollback_replay(svc):
    result=svc[3].execute(approved(svc).request_id); r=svc[4]
    r.rollback(result['execution_id'],'analyst-demo','Review')
    with pytest.raises(PermissionError): r.rollback(result['execution_id'],'analyst-demo','Review again')

def test_temporary_expiration(svc):
    result=svc[3].execute(approved(svc).request_id); r=svc[4]; now=svc[6]
    assert r.sweep_expired()==[]
    now[0]=result['expires_at']; assert r.sweep_expired()[0]['status']=='EXPIRED'
    assert svc[1].resource('ioc','198.51.100.45')['state']['blocked'] is False
    assert r.sweep_expired()==[]

def test_audit_append_only(svc):
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        with svc[1].transaction() as conn: conn.execute("UPDATE audit SET event='{}' WHERE seq=1")
    with pytest.raises(sqlite3.IntegrityError):
        with svc[1].transaction() as conn: conn.execute('DELETE FROM audit WHERE seq=1')
    assert svc[5].verify()['valid']

def test_audit_detects_tampering(svc):
    # Isolated temporary DB; simulate privileged storage corruption.
    req=approved(svc)
    with svc[1].transaction() as conn:
        conn.execute('DROP TRIGGER audit_no_update'); conn.execute("UPDATE audit SET event='{}' WHERE seq=1")
    assert not svc[5].verify()['valid']
    with pytest.raises(RuntimeError): svc[3].execute(req.request_id)
    assert svc[1].resource('ioc','198.51.100.45')['state']['blocked'] is False

def test_anchor_detects_truncation(svc):
    approved(svc); log=svc[5]; anchor=log.verify()
    with svc[1].transaction() as conn:
        conn.execute('DROP TRIGGER audit_no_delete'); conn.execute('DELETE FROM audit WHERE seq=?',(anchor['count'],))
    assert log.verify()['valid']  # prefix still self-consistent
    assert not log.verify(anchor)['valid']

def test_agent_integration(tmp_path):
    from core.phase5_agent import PersistentSIRAAgent
    from scripts.validate_phase5 import DemoModel
    agent=PersistentSIRAAgent(model=DemoModel(),db_path=tmp_path/'agent.db')
    thread,state=agent.start('INC-001')
    assert state['status']=='WAITING_HUMAN'
    rid=state['requests'][0]['request_id']
    final=agent.resume(thread,{rid:{'decision':'approve','justification':'Reviewed simulated evidence.'}})
    assert final['approvals'][0]['status']=='APPROVED'
    assert agent.db.resource('ioc','198.51.100.45')['state']['blocked'] is False
    result=agent.executor.execute(rid)
    assert result['status']=='EXECUTED'
    read=agent.tools.request('INC-001','get_ioc_reputation',{'ip_address':'198.51.100.45'})
    assert read['observation']['blocked'] is True
    assert agent.audit.verify()['valid']
    types={x['type'] for x in agent.audit.events()}
    assert {'LLM_REQUESTED','LLM_RESPONSE','POLICY_DECISION','HITL_RESOLVED','ACTION_EXECUTED'}<=types
