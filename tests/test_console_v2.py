"""Tests for the local GUI service with an explicit deterministic test model."""
import json
import pytest
from scripts.validate_phase5 import DemoModel
from ui.console_auth import AuthStore,ROLES
from ui.console_service import ConsoleService,REVIEW_SECONDS
from ui.overview import fresh_incident_id

@pytest.fixture
def setup(tmp_path):
    a=AuthStore(tmp_path/'storage/console_auth.db')
    pw={u:'Test-only-long-'+u for u in ROLES}; a.initialize(pw)
    principals={u:a.login(u,pw[u]) for u in ROLES}
    s=ConsoleService(tmp_path,model=DemoModel())
    yield s,principals,tmp_path
    s.checkpoint_conn.close()

def test_roles_are_checked_at_service_boundary(setup):
    s,p,_=setup
    for user in ('auditeur','admin-securite'):
        assert s.snapshot(p[user])['integrity']['valid']
        for fn,args in [(s.start,('INC-001',)),(s.import_incident,(b'{}',)),(s.review,('fake',{})),(s.execute,('fake','fake')),(s.restore,('fake','reason')),(s.sweep,())]:
            with pytest.raises(PermissionError): fn(p[user],*args)

def test_import_persists_and_duplicate_refused(setup):
    s,p,path=setup; a=p['analyste']; inc=s.refs.incidents['INC-001'].model_dump()
    iid=fresh_incident_id(s.refs.incidents); inc['incident_id']=iid
    raw=json.dumps(inc).encode(); assert s.import_incident(a,raw)==iid
    with pytest.raises(ValueError): s.import_incident(a,raw)
    thread,state=s.start(a,iid)
    assert state['incident_id']==iid and state['status']=='COMPLETED'
    assert state['analysis']['suspected_incident_type']==inc['incident_type']
    reopened=ConsoleService(path,model=DemoModel())
    try: assert reopened.refs.incidents[iid].model_dump()==inc
    finally: reopened.checkpoint_conn.close()

def test_invalid_import_never_registered(setup):
    s,p,_=setup; a=p['analyste']; inc=s.refs.incidents['INC-001'].model_dump(); inc['incident_id']='INC-INVALID'; inc['asset_ids']=['UNKNOWN-ASSET']
    before=s.snapshot(a)['integrity']['count']
    for raw in (b'{"incident_id":"A","incident_id":"B"}',json.dumps(inc).encode(),b'x'*8193):
        with pytest.raises((ValueError,KeyError)): s.import_incident(a,raw)
    assert 'INC-INVALID' not in s.refs.incidents
    assert s.snapshot(a)['integrity']['count']==before

def test_checkpoint_reopen_review_execute_restore(setup):
    s,p,path=setup; a=p['analyste']; thread,state=s.start(a,'INC-001')
    assert state['status']=='WAITING_HUMAN'
    rid=state['requests'][0]['request_id']; assert state['requests'][0]['expires_in_seconds']==REVIEW_SECONDS
    before=s.snapshot(a); assert before['executions']==[]
    with pytest.raises(PermissionError): s.execute(a,thread,rid)
    reopened=ConsoleService(path,model=DemoModel())
    try:
        assert reopened.run_state(a,thread)['status']=='WAITING_HUMAN'
        final=reopened.review(a,thread,{rid:{'decision':'approve','justification':'Reviewed test fixture.','binding':state['requests'][0]['binding']}})
        assert final['approvals'][0]['status']=='APPROVED'
        assert reopened.snapshot(a)['executions']==[]
        result=reopened.execute(a,thread,rid)
        assert result['after_state']=={'blocked':True}
        restored=reopened.restore(a,result['execution_id'],'Restore original test state.')
        assert restored['restored_state']=={'blocked':False}
        assert reopened.snapshot(a)['integrity']['valid']
    finally: reopened.checkpoint_conn.close()


def test_expired_review_closes_without_grant(setup):
    s,p,_=setup; a=p['analyste']; thread,state=s.start(a,'INC-001')
    rid=state['requests'][0]['request_id']
    rec=s.agent.approvals.get(rid)
    s.agent.approvals.clock=lambda: rec.expires_at+1
    final=s.settle_expired(a,thread)
    assert final['approvals'][0]['status']=='EXPIRED'
    with pytest.raises(PermissionError): s.execute(a,thread,rid)
    assert s.snapshot(a)['executions']==[]
