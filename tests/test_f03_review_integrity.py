"""Review integrity on local fictional records; no live LLM or infrastructure."""
from copy import deepcopy
import pytest
from core.approval_manager import ReviewMismatch
from scripts.validate_phase5 import DemoModel
from ui.console_auth import AuthStore, ROLES
from ui.console_service import ConsoleService

@pytest.fixture
def review_console(tmp_path):
    auth = AuthStore(tmp_path/'storage/console_auth.db')
    passwords = {u:'F03-test-only-'+u for u in ROLES}
    auth.initialize(passwords)
    analyst = auth.login('analyste',passwords['analyste'])
    svc = ConsoleService(tmp_path,model=DemoModel())
    try:
        thread,state = svc.start(analyst,'INC-001')
        assert state['status']=='WAITING_HUMAN'
        yield svc,analyst,thread,state
    finally:
        svc.checkpoint_conn.close()


def decision(row, choice='approve'):
    return {row['request_id']:{'decision':choice,'justification':'Reviewed fictional evidence.', 'binding':row['binding']}}


def assert_pending_without_change(s,a,req):
    assert s.agent.approvals.get(req['request_id']).status=='PENDING'
    snap=s.snapshot(a)
    assert snap['executions']==[] and snap['integrity']['valid']
    assert not any(e['type']=='APPROVAL_GRANTED' for e in snap['events'])
    assert s.agent.db.resource('ioc','198.51.100.45')=={'state':{'blocked':False},'version':0}


@pytest.mark.parametrize('choice,expected,event',[('approve','APPROVED','APPROVAL_GRANTED'),('reject','REJECTED','APPROVAL_REJECTED')])
def test_f03_authoritative_display_and_review(review_console,choice,expected,event):
    s,a,t,state=review_console
    before=s.snapshot(a)
    row=s.review_items(a,t)[0]
    assert row['proposal']==state['requests'][0]['proposal']
    assert row['binding']==state['requests'][0]['binding']
    assert s.snapshot(a)['events']==before['events']
    final=s.review(a,t,decision(row,choice))
    assert final['approvals'][0]['status']==expected
    assert final['approvals'][0]['binding']==row['binding']
    snap=s.snapshot(a)
    entry=next(e for e in snap['events'] if e['type']==event)
    assert entry['details']['reviewed_binding']==row['binding']==entry['details']['binding']
    assert entry['details']['operator']==a.username
    assert snap['executions']==[] and snap['integrity']['valid']
    if choice=='approve':
        result=s.execute(a,t,row['request_id'])
        assert result['binding']==row['binding']
        s.restore(a,result['execution_id'],'Restore test resource.')
        assert s.agent.db.resource('ioc','198.51.100.45')=={'state':{'blocked':False},'version':2}
    else:
        with pytest.raises(PermissionError): s.execute(a,t,row['request_id'])


@pytest.mark.parametrize('missing',[True,False])
def test_f03_missing_or_stale_binding_refused(review_console,missing):
    s,a,t,state=review_console
    row=s.review_items(a,t)[0]; d=decision(row)
    if missing: del d[row['request_id']]['binding']
    else: d[row['request_id']]['binding']='0'*64
    with pytest.raises(ReviewMismatch): s.review(a,t,d)
    assert_pending_without_change(s,a,row)
    assert s.run_state(a,t)['status']=='WAITING_HUMAN'


def test_f03_inconsistent_view_is_not_renderable(review_console,monkeypatch):
    s,a,t,state=review_console
    row=s.review_items(a,t)[0]
    altered=deepcopy(state)
    altered['requests'][0]['proposal']['rationale']='Different fictional explanation.'
    # Unit-level simulated disagreement in the presentation source.
    with monkeypatch.context() as m:
        m.setattr(s,'run_state',lambda *args: altered)
        with pytest.raises(ReviewMismatch): s.review_items(a,t)
        with pytest.raises(ReviewMismatch): s.review(a,t,decision(row))
    assert_pending_without_change(s,a,row)


@pytest.mark.parametrize('field',['binding','proposal'])
def test_f03_transaction_checks_exact_review(review_console,field):
    s,a,t,state=review_console
    row=s.review_items(a,t)[0]
    reviewed={k:deepcopy(row[k]) for k in ('binding','proposal','request_id','incident_id')}
    reviewed['explicit_binding']=True
    if field=='binding': reviewed['binding']='0'*64
    else: reviewed['proposal']['rationale']='Different fictional explanation.'
    with pytest.raises(ReviewMismatch):
        s.agent.approvals.approve(row['request_id'],'analyst-demo','Test disagreement.',operator=a.username,reviewed=reviewed)
    assert_pending_without_change(s,a,row)
    assert any(e['type']=='APPROVAL_OPERATION_DENIED' for e in s.snapshot(a)['events'])


def test_f03_reviewed_grant_survives_reopen(review_console):
    s,a,t,state=review_console
    row=s.review_items(a,t)[0]
    reopened=ConsoleService(s.root,model=DemoModel())
    try:
        final=reopened.review(a,t,decision(row))
        assert final['approvals'][0]['status']=='APPROVED'
        assert final['approvals'][0]['binding']==row['binding']
        assert reopened.snapshot(a)['executions']==[]
        assert reopened.snapshot(a)['integrity']['valid']
    finally: reopened.checkpoint_conn.close()
