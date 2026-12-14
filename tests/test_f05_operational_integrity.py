"""Defensive integration tests; all data and databases are isolated fictional fixtures."""
import json
import sqlite3
import pytest
from core.approval_manager import canonical
from core.audit_logger import AuditLogger
from core.database import Database, SCHEMA
from core.operational_integrity import OperationalIntegrityError, baseline_rows, verify_projection
from core.reference_data import ReferenceData
from core.policy_engine import PolicyEngine
from core.persistent_approvals import PersistentApprovalManager
from core.action_executor import ActionExecutor
from core.rollback_manager import RollbackManager
from ui.dashboard_data import read_snapshot

@pytest.fixture
def lab(tmp_path):
    refs=ReferenceData(); policy=PolicyEngine(refs); db=Database(refs,tmp_path/'fictional.db'); now=[1000.0]
    a=PersistentApprovalManager(policy,db,clock=lambda:now[0]); e=ActionExecutor(policy,a,db)
    r=RollbackManager(policy,db,clock=lambda:now[0]); return db,a,e,r,now


def grant(a):
    req=a.request('INC-001',{'action_name':'block_ip_temporarily','parameters':{'ip_address':'198.51.100.45','duration_minutes':10},'rationale':'Review fictional evidence.','evidence_ids':['E001']})
    return a.approve(req.request_id,'analyst-demo','Reviewed fictional evidence.')


def report(db):
    return read_snapshot(db.path,refs=db.refs)


def test_f05_nominal_and_reopen(lab):
    db,a,e,r,now=lab
    assert report(db)['operational']['valid']
    req=grant(a); ex=e.execute(req.request_id)
    assert report(db)['operational']['valid']
    r.rollback(ex['execution_id'],'analyst-demo','Restore fictional resource.')
    snap=report(Database(db.refs,db.path))
    assert snap['integrity']['valid'] and snap['operational']['valid']
    assert snap['operational']['checked']['executions']==1
    assert snap['executions'][0]['status']=='ROLLED_BACK'


def test_f05_expiry_projection(lab):
    db,a,e,r,now=lab; ex=e.execute(grant(a).request_id)
    now[0]=ex['expires_at']; assert r.sweep_expired()[0]['status']=='EXPIRED'
    assert report(db)['operational']['valid']


@pytest.mark.parametrize('table',['approvals','resources','executions'])
def test_f05_inconsistent_fixture_blocks_mutation(lab,table):
    db,a,e,r,now=lab; req=grant(a); ex=None
    # Deliberately inconsistent local fixture; no changes to an actual application database.
    if table=='executions': ex=e.execute(req.request_id)
    with db.transaction() as c:
        if table=='approvals':
            rec=json.loads(c.execute('SELECT record FROM approvals WHERE request_id=?',(req.request_id,)).fetchone()[0]); rec['justification']='Inconsistent fixture.'
            c.execute('UPDATE approvals SET record=? WHERE request_id=?',(canonical(rec),req.request_id))
        elif table=='resources':
            c.execute('UPDATE resources SET version=version+1 WHERE kind=? AND resource_id=?',('ioc','198.51.100.45'))
        else:
            c.execute('UPDATE executions SET status=? WHERE execution_id=?',('ROLLED_BACK',ex['execution_id']))
    snap=report(db)
    assert snap['integrity']['valid'] and not snap['operational']['valid']
    assert table in snap['operational']['tables']
    with pytest.raises(OperationalIntegrityError): e.execute(req.request_id)
    with pytest.raises(OperationalIntegrityError): r.sweep_expired()
    with pytest.raises(OperationalIntegrityError): a.get(req.request_id)
    after=report(db)
    assert after['resources']==snap['resources'] and after['approvals']==snap['approvals'] and after['executions']==snap['executions']
    assert after['events']==snap['events']


def test_f05_missing_execution_event_rolls_back(lab,monkeypatch):
    db,a,e,r,now=lab; req=grant(a); before=report(db)
    original=AuditLogger.append
    def incomplete(conn,event,actor,details):
        if event=='ACTION_EXECUTED': return None
        return original(conn,event,actor,details)
    monkeypatch.setattr(AuditLogger,'append',staticmethod(incomplete))
    with pytest.raises(OperationalIntegrityError): e.execute(req.request_id)
    after=report(db)
    assert after['operational']['valid']
    for name in ('resources','approvals','executions'): assert after[name]==before[name]
    assert not any(x['type']=='APPROVAL_CONSUMED' for x in after['events'])


def test_f05_legacy_initialization_preserves_anchor(tmp_path):
    refs=ReferenceData(); path=tmp_path/'legacy.db'
    with sqlite3.connect(path) as c:
        c.row_factory=sqlite3.Row; c.executescript(SCHEMA)
        for row in baseline_rows(refs):
            c.execute('INSERT INTO resources VALUES (?,?,?,?)',(row['kind'],row['resource_id'],canonical(row['state']),row['version']))
        AuditLogger.append(c,'SIMULATOR_INITIALIZED','system',{'mode':'simulation'})
        anchor=AuditLogger.verify_connection(c)
    db=Database(refs,path); snap=read_snapshot(path,anchor,refs=refs)
    assert snap['integrity']['anchor_match'] and snap['operational']['valid']
    assert snap['operational']['legacy_baseline'] is True
    assert AuditLogger(db).verify()==anchor


def test_f05_missing_inventory_refuses_reopen(lab):
    db,a,e,r,now=lab
    with db.transaction() as c: c.execute('DELETE FROM resources')
    assert not report(db)['operational']['valid']
    with pytest.raises(OperationalIntegrityError): Database(db.refs,db.path)
    with db.connect() as c: assert c.execute('SELECT COUNT(*) FROM resources').fetchone()[0]==0


def test_f05_missing_grant_event_rolls_back(lab,monkeypatch):
    db,a,e,r,now=lab
    req=a.request('INC-001',{'action_name':'block_ip_temporarily','parameters':{'ip_address':'198.51.100.45','duration_minutes':10},'rationale':'Review fictional evidence.','evidence_ids':['E001']})
    before=report(db)
    original=AuditLogger.append
    def incomplete(conn,event,actor,details):
        if event=='APPROVAL_GRANTED': return None
        return original(conn,event,actor,details)
    monkeypatch.setattr(AuditLogger,'append',staticmethod(incomplete))
    with pytest.raises(OperationalIntegrityError):
        a.approve(req.request_id,'analyst-demo','Reviewed fictional evidence.')
    after=report(db)
    assert after['operational']['valid'] and after['approvals']==before['approvals']
    assert after['events']==before['events'] and after['executions']==[]
