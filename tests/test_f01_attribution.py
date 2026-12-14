"""F-01: authenticated attribution, not a new authorization mechanism.
All operations run on temporary fictional SQLite resources and a test double.
"""
import json
from dataclasses import replace
import pytest
from scripts.validate_phase5 import DemoModel
from ui.console_auth import AuthStore, ROLES
from ui.console_service import ConsoleService
from ui.overview import fresh_incident_id


@pytest.fixture
def console(tmp_path):
    auth = AuthStore(tmp_path / 'storage/console_auth.db')
    passwords = {u: 'F01-test-only-' + u for u in ROLES}
    auth.initialize(passwords)
    principals = {u: auth.login(u, passwords[u]) for u in ROLES}
    service = ConsoleService(tmp_path, model=DemoModel())
    try:
        yield service, principals, tmp_path
    finally:
        service.checkpoint_conn.close()


def decide(service, principal, thread, state, choice='approve'):
    rid = state['requests'][0]['request_id']
    final = service.review(principal, thread, {rid: {
        'decision': choice, 'justification': 'Reviewed fictional evidence.', 'binding': state['requests'][0]['binding']}})
    return rid, final


def test_f01_authenticated_cycle_and_existing_anchor(console):
    s, p, _ = console
    a = p['analyste']
    old = s.snapshot(a)
    anchor = {k: old['integrity'][k] for k in ('count', 'head')}
    incident = s.refs.incidents['INC-001'].model_dump()
    incident['incident_id'] = fresh_incident_id(s.refs.incidents)
    s.import_incident(a, json.dumps(incident).encode())
    thread, state = s.start(a, 'INC-001')
    rid, final = decide(s, a, thread, state)
    assert final['approvals'][0]['status'] == 'APPROVED'
    assert not s.snapshot(a)['executions']
    result = s.execute(a, thread, rid)
    s.restore(a, result['execution_id'], 'Restore fictional state.')
    snap = s.snapshot(p['auditeur'], anchor)
    assert snap['integrity']['valid'] and snap['integrity']['anchor_match']
    assert snap['events'][:len(old['events'])] == old['events']
    expected = {'INCIDENT_IMPORTED':'analyst-demo', 'INCIDENT_RECEIVED':'agent-sira',
                'HITL_REVIEW_REQUESTED':'analyst-demo', 'APPROVAL_GRANTED':'analyst-demo',
                'APPROVAL_CONSUMED':'executor-sira', 'ACTION_EXECUTED':'executor-sira',
                'ROLLBACK_EXECUTED':'analyst-demo'}
    for kind, actor in expected.items():
        events = [e for e in snap['events'] if e['type'] == kind]
        assert len(events) == 1
        assert events[0]['actor'] == actor
        assert events[0]['details']['operator'] == a.username
    for kind in ('LLM_REQUESTED', 'POLICY_DECISION'):
        assert all(e['details']['initiated_by'] == a.username and 'operator' not in e['details']
                   for e in snap['events'] if e['type'] == kind)
    for kind in ('APPROVAL_GRANTED', 'APPROVAL_CONSUMED', 'ACTION_EXECUTED'):
        assert next(e for e in snap['events'] if e['type'] == kind)['details']['request_id'] == rid
    assert s.agent.db.resource('ioc', '198.51.100.45') == {'state': {'blocked': False}, 'version': 2}
    assert a.token not in json.dumps(snap['events'])


def test_f01_rejection_attributed_without_mutation(console):
    s,p,_ = console
    a = p['analyste']
    thread,state = s.start(a,'INC-001')
    rid,final = decide(s,a,thread,state,'reject')
    assert final['approvals'][0]['status'] == 'REJECTED'
    snap = s.snapshot(a)
    e = next(e for e in snap['events'] if e['type']=='APPROVAL_REJECTED')
    assert e['details']['operator'] == a.username and e['details']['request_id'] == rid
    assert not snap['executions'] and snap['integrity']['valid']


def test_f01_only_verified_session_can_supply_operator(console):
    s,p,_ = console
    a = p['analyste']
    before = s.snapshot(a)
    for principal in (p['auditeur'], p['admin-securite'], replace(a,token=p['auditeur'].token)):
        with pytest.raises(PermissionError):
            s.start(principal,'INC-001')
    # An imported field cannot set the human identity either.
    incident = s.refs.incidents['INC-001'].model_dump()
    incident['incident_id'] = fresh_incident_id(s.refs.incidents)
    incident['operator'] = 'admin-securite'
    with pytest.raises(ValueError): s.import_incident(a,json.dumps(incident).encode())
    assert s.snapshot(a)['events'] == before['events']
    s.auth.logout(a)
    with pytest.raises(PermissionError): s.start(a,'INC-001')
    assert s.snapshot(p['auditeur'])['events'] == before['events']


def test_f01_old_checkpoint_reopened_without_rewriting_history(console):
    s,p,path = console
    a = p['analyste']
    # CLI/legacy start has no authenticated operator metadata.
    thread,state = s.agent.start('INC-001')
    old = s.snapshot(a)['events']
    reopened = ConsoleService(path,model=DemoModel())
    try:
        rid,final = decide(reopened,a,thread,state)
        assert final['approvals'][0]['status']=='APPROVED'
        snap = reopened.snapshot(a)
        assert snap['events'][:len(old)] == old
        assert 'operator' not in next(e for e in old if e['type']=='INCIDENT_RECEIVED')['details']
        assert next(e for e in snap['events'] if e['type']=='APPROVAL_GRANTED')['details']['operator']==a.username
        assert snap['integrity']['valid']
    finally:
        reopened.checkpoint_conn.close()


def test_f01_expiration_remains_system_operation(console):
    s,p,_ = console
    a = p['analyste']
    thread,state = s.start(a,'INC-001')
    rid,_ = decide(s,a,thread,state)
    result = s.execute(a,thread,rid)
    s.agent.rollback.clock = lambda: result['expires_at'] + 1
    s.sweep(a)
    snap = s.snapshot(a)
    e = next(e for e in snap['events'] if e['type']=='TEMPORARY_BLOCK_EXPIRED')
    assert e['actor']=='system' and 'operator' not in e['details']
    assert e['details']['triggered_by']==a.username
    assert next(e for e in snap['events'] if e['type']=='EXPIRY_SWEEP_REQUESTED')['details']['operator']==a.username
    assert s.agent.db.resource('ioc','198.51.100.45')['state']=={'blocked':False}
    assert snap['integrity']['valid']
