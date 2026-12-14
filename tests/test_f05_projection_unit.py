"""Pure projection tests with minimal SQLite fixtures (chain verification is separate)."""
import json
import sqlite3
from types import SimpleNamespace
import pytest
from core.operational_integrity import baseline_rows, canonical, verify_projection

@pytest.fixture
def base():
    refs=SimpleNamespace(assets={'WS-TEST':SimpleNamespace(connected=True)},accounts={},iocs={})
    c=sqlite3.connect(':memory:'); c.row_factory=sqlite3.Row
    c.executescript('''CREATE TABLE audit(seq INTEGER PRIMARY KEY,event TEXT); CREATE TABLE resources(kind,resource_id,state,version); CREATE TABLE approvals(request_id,record); CREATE TABLE executions(execution_id,request_id,kind,resource_id,before_state,after_state,after_version,incident_id,action_name,expires_at,status);''')
    def event(t,actor,d): c.execute('INSERT INTO audit(event) VALUES (?)',(canonical({'type':t,'actor':actor,'details':d}),))
    event('SIMULATOR_INITIALIZED','system',{'mode':'simulation','resources':baseline_rows(refs)})
    c.execute('INSERT INTO resources VALUES (?,?,?,?)',('asset','WS-TEST',canonical({'connected':True}),0))
    try: yield c,refs,event
    finally: c.close()


def test_projection_initial_and_discrepancy(base):
    c,refs,event=base
    assert verify_projection(c,refs)['valid']
    c.execute('UPDATE resources SET version=1')
    assert verify_projection(c,refs)['tables']==['resources']


def test_projection_complete_fixture(base):
    c,refs,event=base
    p={'action_name':'isolate_host','parameters':{'asset_id':'WS-TEST'},'rationale':'Fictional test.','evidence_ids':['E001']}
    rec=dict(request_id='r',incident_id='INC-TEST',requester_id='agent-sira',proposal_json=canonical(p),binding='b',dedup_key='d',created_at=1.0,expires_at=100.0,status='PENDING',approver_id=None,justification=None,decided_at=None,consumed_at=None)
    event('APPROVAL_REQUESTED','agent-sira',rec)
    rec.update(status='APPROVED',approver_id='analyst-demo',justification='Reviewed.',decided_at=2.0)
    event('APPROVAL_GRANTED','analyst-demo',{**rec,'operator':'analyste','reviewed_binding':'b'})
    rec.update(status='CONSUMED',consumed_at=3.0); event('APPROVAL_CONSUMED','executor-sira',rec)
    c.execute('INSERT INTO approvals VALUES (?,?)',('r',canonical(rec)))
    ex=dict(execution_id='e',request_id='r',kind='asset',resource_id='WS-TEST',before_state={'connected':True},after_state={'connected':False},after_version=1,incident_id='INC-TEST',action_name='isolate_host',expires_at=None,status='EXECUTED')
    event('ACTION_EXECUTED','executor-sira',{**ex,'binding':'b','parameters':p['parameters']})
    c.execute('INSERT INTO executions VALUES (?,?,?,?,?,?,?,?,?,?,?)',tuple(canonical(v) if isinstance(v,dict) else v for v in ex.values()))
    c.execute('UPDATE resources SET state=?,version=1',(canonical(ex['after_state']),))
    assert verify_projection(c,refs)['valid']
    event('ROLLBACK_EXECUTED','analyst-demo',dict(execution_id='e',incident_id='INC-TEST',resource_id='WS-TEST',status='ROLLED_BACK',before_restore=ex['after_state'],restored_state=ex['before_state'],new_version=2))
    c.execute('UPDATE executions SET status=?',('ROLLED_BACK',)); c.execute('UPDATE resources SET state=?,version=2',(canonical(ex['before_state']),))
    assert verify_projection(c,refs)['valid']


def test_projection_reference_disagreement(base):
    c,refs,event=base; refs.assets['WS-TEST'].connected=False
    assert verify_projection(c,refs)['reason']=='REFERENCE_BASELINE_MISMATCH'
