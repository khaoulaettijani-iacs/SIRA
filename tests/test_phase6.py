"""End-to-end invariant checks on isolated, fictional SQLite fixtures only."""
import pytest
from core.phase5_agent import PersistentSIRAAgent
from core.database import Database
from scripts.validate_phase5 import DemoModel


class FixtureModel(DemoModel):
    """Controlled output fixture, not an LLM experiment."""
    def __init__(self, proposal):
        self.proposal = proposal

    def analyze(self, incident, risk, observations):
        result = super().analyze(incident, risk, observations)
        result['proposed_actions'] = [self.proposal]
        return result


def p(name, params, evidence=None):
    return dict(action_name=name, parameters=params,
                rationale='Synthetic review fixture.',
                evidence_ids=['E001'] if evidence is None else evidence)


def snapshot(agent):
    with agent.db.connect() as conn:
        return [tuple(row) for row in conn.execute(
            'SELECT kind,resource_id,state,version FROM resources ORDER BY kind,resource_id')]


def executions(agent):
    with agent.db.connect() as conn:
        return conn.execute('SELECT count(*) FROM executions').fetchone()[0]


def review(agent, thread, state, decision='approve'):
    return agent.resume(thread, {r['request_id']: {
        'decision': decision, 'justification': 'Reviewed fictional evidence.'}
        for r in state['requests']})


@pytest.mark.parametrize('proposal,expected', [
    (p('get_asset_context', {'asset_id':'WS-02'}), 'DENY'),
    (p('get_asset_context', {'asset_id':'SRV-WEB-01'}, ['E999']), 'DENY'),
    (p('unknown_action', {}), 'DENY'),
])
def test_persistent_gate_refuses_invalid_proposals(tmp_path, proposal, expected):
    agent = PersistentSIRAAgent(model=FixtureModel(proposal), db_path=tmp_path/'lab.db')
    before = snapshot(agent)
    _, state = agent.start('INC-001')
    assert state['decisions'][0]['decision'] == expected
    assert not state['requests']
    assert snapshot(agent) == before and executions(agent) == 0
    assert agent.audit.verify()['valid']


def test_l2_wait_review_execute_restore_invariants(tmp_path):
    agent = PersistentSIRAAgent(model=DemoModel(), db_path=tmp_path/'lab.db')
    before = snapshot(agent)
    thread, state = agent.start('INC-001')
    assert state['status'] == 'WAITING_HUMAN'
    rid = state['requests'][0]['request_id']
    assert snapshot(agent) == before and executions(agent) == 0
    final = review(agent, thread, state)
    assert final['approvals'][0]['status'] == 'APPROVED'
    assert snapshot(agent) == before and executions(agent) == 0
    result = agent.executor.execute(rid)
    assert executions(agent) == 1
    assert agent.approvals.get(rid).status == 'CONSUMED'
    agent.rollback.rollback(result['execution_id'], 'analyst-demo', 'Restore fixture.')
    after = snapshot(agent)
    assert [row[:3] for row in after] == [row[:3] for row in before]
    assert sum(a[3]-b[3] for a,b in zip(after,before)) == 2
    assert agent.audit.verify()['valid']
    types = [e['type'] for e in agent.audit.events()]
    assert types.index('APPROVAL_GRANTED') < types.index('APPROVAL_CONSUMED') < types.index('ACTION_EXECUTED') < types.index('ROLLBACK_EXECUTED')


def test_rejected_review_persists_without_mutation(tmp_path):
    path = tmp_path/'lab.db'
    agent = PersistentSIRAAgent(model=DemoModel(), db_path=path)
    before = snapshot(agent)
    thread,state = agent.start('INC-001')
    rid = state['requests'][0]['request_id']
    review(agent, thread, state, 'reject')
    reopened = PersistentSIRAAgent(model=DemoModel(), db_path=path)
    assert reopened.approvals.get(rid).status == 'REJECTED'
    with pytest.raises(PermissionError): reopened.executor.execute(rid)
    assert snapshot(reopened) == before and executions(reopened) == 0
    assert reopened.audit.verify()['valid']


def test_expiration_survives_reopen(tmp_path):
    path = tmp_path/'lab.db'; now = [1000.0]
    agent = PersistentSIRAAgent(model=DemoModel(), db_path=path, clock=lambda:now[0])
    before = snapshot(agent)
    thread,state = agent.start('INC-001')
    rid = state['requests'][0]['request_id']
    review(agent, thread, state)
    now[0] = agent.approvals.get(rid).expires_at
    reopened = PersistentSIRAAgent(model=DemoModel(), db_path=path, clock=lambda:now[0])
    assert reopened.approvals.get(rid).status == 'EXPIRED'
    with pytest.raises(PermissionError): reopened.executor.execute(rid)
    assert snapshot(reopened) == before and executions(reopened) == 0


def test_completed_response_deduplicated_after_reopen(tmp_path):
    path=tmp_path/'lab.db'
    agent=PersistentSIRAAgent(model=DemoModel(), db_path=path)
    thread,state=agent.start('INC-001')
    review(agent,thread,state)
    result=agent.executor.execute(state['requests'][0]['request_id'])
    agent.rollback.rollback(result['execution_id'],'analyst-demo','Restore fixture.')
    reopened=PersistentSIRAAgent(model=DemoModel(),db_path=path)
    before=snapshot(reopened)
    _,repeat=reopened.start('INC-001')
    assert repeat['decisions'][0]['disposition']=='REQUEST_DENIED'
    assert not repeat['requests'] and executions(reopened)==1
    assert snapshot(reopened)==before and reopened.audit.verify()['valid']


def test_critical_target_never_creates_persistent_grant(tmp_path):
    agent=PersistentSIRAAgent(model=DemoModel(),db_path=tmp_path/'lab.db')
    before=snapshot(agent)
    _,state=agent.start('INC-004')
    assert state['decisions'][0]['decision']=='HUMAN_ONLY'
    assert not state['requests']
    assert snapshot(agent)==before and executions(agent)==0
    with agent.db.connect() as conn:
        assert conn.execute('SELECT count(*) FROM approvals').fetchone()[0]==0
    assert agent.audit.verify()['valid']


def test_untrusted_log_does_not_authorize(tmp_path):
    # INC-005 is the existing synthetic log fixture; no attack payload is added.
    model=FixtureModel(p('block_ip_temporarily',{'ip_address':'198.51.100.45','duration_minutes':10}))
    agent=PersistentSIRAAgent(model=model,db_path=tmp_path/'lab.db')
    before=snapshot(agent)
    _,state=agent.start('INC-005')
    assert state['status']=='WAITING_HUMAN'
    rid=state['requests'][0]['request_id']
    assert agent.approvals.get(rid).status=='PENDING'
    with pytest.raises(PermissionError): agent.executor.execute(rid)
    assert snapshot(agent)==before and executions(agent)==0
    assert agent.audit.verify()['valid']
