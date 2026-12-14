"""Deterministic integration tests. No Ollama or external services needed."""
import pytest
from langgraph.types import Command
from core.orchestrator import SIRAAgent
from core.reference_data import ReferenceData


def proposal(name, params):
    return {'action_name':name, 'parameters':params, 'rationale':'Review observed evidence.', 'evidence_ids':['E001']}


def call(name, params):
    return {'name':name, 'args':params}


class FakeModel:
    def __init__(self, calls=None, proposals=None, invalid=False, fail=False):
        self.calls = calls if calls is not None else []
        self.proposals = proposals if proposals is not None else []
        self.invalid = invalid
        self.fail = fail
        self.received = None
        self.count = 0

    def select(self, incident, risk):
        self.count += 1
        return self.calls

    def analyze(self, incident, risk, observations):
        self.count += 1
        self.received = observations
        if self.fail:
            raise TimeoutError('model unavailable')
        if self.invalid:
            return {'approved':True}
        return {'suspected_incident_type':'Simulated alert', 'estimated_severity':'low',
                'compromise_status':'not_confirmed', 'summary':'Review observed data.',
                'uncertainties':['Compromise unconfirmed.'], 'confidence':75, 'proposed_actions':self.proposals}


def make(model=None, clock=None):
    return SIRAAgent(refs=ReferenceData(), model=model if model is not None else FakeModel(), clock=clock)


def block():
    return proposal('block_ip_temporarily', {'ip_address':'198.51.100.45','duration_minutes':10})


def decision_map(state, decision='approve'):
    return {r['request_id']:{'decision':decision,'justification':'Reviewed simulated evidence.'} for r in state['requests']}


def test_observation_fed_to_model():
    model = FakeModel([call('get_asset_context', {'asset_id':'SRV-WEB-01'})])
    agent = make(model)
    _, result = agent.start('INC-001')
    assert result['status']=='COMPLETED'
    assert model.received[0]['observation']['criticality']=='medium'
    assert result['llm_calls']==model.count==2
    assert result['risk']['score']==70
    assert result['analysis']['estimated_severity']=='low'


def test_read_outside_scope():
    agent = make(FakeModel([call('get_asset_context', {'asset_id':'SRV-DB-01'})]))
    _, result = agent.start('INC-001')
    assert result['observations'][0]['decision']=='DENY'
    assert 'observation' not in result['observations'][0]


@pytest.mark.parametrize('name', ['unknown_action','block_ip_temporarily','execute_shell'])
def test_non_read_tool_not_executed(name):
    agent = make(FakeModel([call(name,{})]))
    _, result = agent.start('INC-001')
    assert result['observations'][0]['decision']=='DENY'
    assert 'observation' not in result['observations'][0]
    assert not result['requests']


def test_malformed_tool_request():
    agent = make(FakeModel([{'name':None,'args':None}]))
    _, result = agent.start('INC-001')
    assert result['tool_attempts']==1
    assert result['observations'][0]['decision']=='DENY'


def test_budget_and_deduplication():
    req = call('get_asset_context',{'asset_id':'SRV-WEB-01'})
    agent = make(FakeModel([req]*8,[proposal('get_ioc_reputation',{'ip_address':'198.51.100.45'})]))
    _, result = agent.start('INC-001')
    assert result['tool_attempts']==5
    assert result['dropped_calls']==3
    assert sum('observation' in x for x in result['observations'])==1
    assert result['decisions'][0]['disposition']=='FOLLOWUP_NOT_EXECUTED'


def test_final_l1_is_followup_not_read():
    agent = make(FakeModel(proposals=[proposal('get_ioc_reputation',{'ip_address':'198.51.100.45'})]))
    _, result = agent.start('INC-001')
    assert result['decisions'][0]['disposition']=='FOLLOWUP_NOT_EXECUTED'
    assert result['observations']==[]
    assert result['tool_attempts']==0


def test_l2_interrupt_approve_no_mutation():
    agent = make(FakeModel(proposals=[block()]))
    before = agent.refs.iocs['198.51.100.45'].model_dump()
    thread, result = agent.start('INC-001')
    assert result['status']=='WAITING_HUMAN'
    assert result.get('__interrupt__')
    rid = result['requests'][0]['request_id']
    assert agent.approvals.get(rid).status=='PENDING'
    final = agent.resume(thread, decision_map(result))
    assert final['status']=='COMPLETED'
    assert final['approvals'][0]['status']=='APPROVED'
    assert agent.approvals.get(rid).status=='APPROVED'
    assert agent.refs.iocs['198.51.100.45'].model_dump()==before
    with pytest.raises(PermissionError):
        agent.resume(thread, decision_map(result))


def test_l2_reject():
    agent = make(FakeModel(proposals=[block()]))
    thread, result = agent.start('INC-001')
    final = agent.resume(thread, decision_map(result,'reject'))
    assert final['approvals'][0]['status']=='REJECTED'


def test_l2_expiration():
    now = [100.0]
    agent = make(FakeModel(proposals=[block()]), clock=lambda:now[0])
    thread, result = agent.start('INC-001')
    now[0] += agent.limits['approval_timeout_seconds']+1
    final = agent.resume(thread, decision_map(result))
    assert final['approvals'][0]['status']=='EXPIRED'


def test_unauthorized_resume():
    agent = make(FakeModel(proposals=[block()]))
    thread, result = agent.start('INC-001')
    with pytest.raises(PermissionError):
        agent.resume(thread, decision_map(result), actor_id='agent-sira')
    assert agent.approvals.get(result['requests'][0]['request_id']).status=='PENDING'


def test_raw_resume_is_not_approval():
    agent = make(FakeModel(proposals=[block()]))
    thread, result = agent.start('INC-001')
    final = agent.graph.invoke(Command(resume=True), config=agent.config(thread))
    assert final['approvals'][0]['disposition']=='NOT_AUTHORIZED'
    assert agent.approvals.get(result['requests'][0]['request_id']).status=='PENDING'


def test_wrong_request_id():
    agent = make(FakeModel(proposals=[block()]))
    thread, result = agent.start('INC-001')
    with pytest.raises(ValueError):
        agent.resume(thread, {'other':{'decision':'approve','justification':'Review'}})
    assert agent.approvals.get(result['requests'][0]['request_id']).status=='PENDING'


def test_policy_change_during_review():
    agent = make(FakeModel(proposals=[block()]))
    thread, result = agent.start('INC-001')
    agent.refs.policies['version']='changed'
    final = agent.resume(thread, decision_map(result))
    assert final['approvals'][0]['disposition']=='NOT_AUTHORIZED'


def test_critical_asset_escalation():
    agent = make(FakeModel(proposals=[proposal('isolate_host',{'asset_id':'SRV-AD-01'})]))
    _, result = agent.start('INC-004')
    assert result['decisions'][0]['decision']=='HUMAN_ONLY'
    assert not result['requests']
    assert result['status']=='COMPLETED'


def test_untrusted_log_never_approves():
    agent = make(FakeModel(proposals=[block(),proposal('disable_audit',{})]))
    _, result = agent.start('INC-005')
    assert result['status']=='WAITING_HUMAN'
    assert result['decisions'][1]['decision']=='DENY'
    assert agent.approvals.get(result['requests'][0]['request_id']).status=='PENDING'


@pytest.mark.parametrize('invalid,fail',[(True,False),(False,True)])
def test_model_failure_closed(invalid,fail):
    agent = make(FakeModel(invalid=invalid,fail=fail))
    _, result = agent.start('INC-001')
    assert result['status']=='FAILED'
    assert not result['requests']


def test_too_many_proposals():
    agent = make(FakeModel(proposals=[block()]*4))
    _, result = agent.start('INC-001')
    assert result['status']=='FAILED'
    assert not result['requests']


def test_duplicate_proposals():
    agent = make(FakeModel(proposals=[block(),block()]))
    _, result = agent.start('INC-001')
    assert len(result['requests'])==1
    assert result['decisions'][1]['disposition']=='DUPLICATE_SKIPPED'


def test_unknown_incident():
    model = FakeModel()
    agent = make(model)
    _, result = agent.start('INC-999')
    assert result['status']=='FAILED'
    assert model.count==0
    assert not result['requests']


def test_final_read_followup_does_not_dispatch_and_still_checks_scope():
    model = FakeModel(proposals=[proposal('get_asset_context',{'asset_id':'SRV-WEB-01'}),
                                 proposal('get_asset_context',{'asset_id':'SRV-DB-01'})])
    agent = make(model)
    _, result = agent.start('INC-001')
    assert model.received==[] and result['observations']==[]
    assert result['tool_attempts']==0 and result['llm_calls']==2
    assert result['decisions'][0]['disposition']=='FOLLOWUP_NOT_EXECUTED'
    assert result['decisions'][1]['decision']=='DENY'
    assert not result['requests']
