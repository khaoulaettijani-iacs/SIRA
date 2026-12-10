"""Presentation layer: read-only snapshots and live counters, no external systems."""
import sqlite3
import time
import pytest
from core.phase5_agent import PersistentSIRAAgent
from scripts.validate_phase5 import DemoModel
from ui.dashboard_data import read_snapshot, summarize, effective_status


def test_dashboard_missing_db_not_created(tmp_path):
    p=tmp_path/'absent.db'
    with pytest.raises(sqlite3.OperationalError): read_snapshot(p)
    assert not p.exists()


def test_dashboard_snapshot_read_only_and_anchor(tmp_path):
    agent=PersistentSIRAAgent(model=DemoModel(),db_path=tmp_path/'lab.db')
    before=agent.audit.verify()
    anchor={'count':before['count'],'head':before['head']}
    snap=read_snapshot(agent.db.path,anchor)
    assert snap['integrity']['valid'] and snap['integrity']['anchor_match']
    assert len(snap['resources'])==15
    assert agent.audit.verify()==before
    assert read_snapshot(agent.db.path,{'count':anchor['count'],'head':'f'*64})['integrity']['anchor_match'] is False


def test_dashboard_expired_status_no_mutation():
    assert effective_status({'status':'APPROVED','expires_at':100},100)=='EXPIRED (not yet persisted)'
    assert effective_status({'status':'PENDING','expires_at':100},99)=='PENDING'
    assert effective_status({'status':'CONSUMED','expires_at':100},101)=='CONSUMED'


def test_dashboard_counts_follow_backend(tmp_path):
    agent=PersistentSIRAAgent(model=DemoModel(),db_path=tmp_path/'lab.db')
    thread,state=agent.start('INC-001')
    assert state['status']=='WAITING_HUMAN'
    assert summarize(read_snapshot(agent.db.path))['pending']==1
    rid=state['requests'][0]['request_id']
    final=agent.resume(thread,{rid:{'decision':'approve','justification':'Reviewed fictional scenario.'}},actor_id='analyst-demo')
    assert final['approvals'][0]['status']=='APPROVED'
    assert summarize(read_snapshot(agent.db.path))['executed']==0
    result=agent.executor.execute(rid)
    assert summarize(read_snapshot(agent.db.path))['executed']==1
    agent.rollback.rollback(result['execution_id'],'analyst-demo','Restore fictional state.')
    final_snapshot=read_snapshot(agent.db.path)
    assert summarize(final_snapshot)['restored']==1
    assert final_snapshot['integrity']['valid']
    assert final_snapshot['executions'][0]['status']=='ROLLED_BACK'
