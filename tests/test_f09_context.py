import pytest
from core.context_budget import compact_observations, preflight, postflight, ContextBudgetError


def test_identical_log_copy_removed_but_not_evidence():
    incident={'logs':[{'event_id':'E001','message':'sample'}]}
    observations=[{'action':'read_incident_logs','observation':incident['logs']},
                  {'action':'get_asset_context','observation':{'criticality':'medium'}}]
    result=compact_observations(incident,observations)
    assert 'observation' not in result[0] and result[1]==observations[1]
    assert observations[0]['observation']==incident['logs']


def test_nonidentical_log_not_removed():
    obs=[{'action':'read_incident_logs','observation':[{'message':'different'}]}]
    assert compact_observations({'logs':[]},obs)==obs


def test_preflight_includes_auxiliary_and_unicode():
    a=preflight('prompt',{'x':'abc'},[],4096,1100)
    b=preflight('prompt',{'x':'ééé'},[{'schema':'a'*100}],4096,1100)
    assert b['estimated_input_tokens']>a['estimated_input_tokens']
    with pytest.raises(ContextBudgetError): preflight('prompt',{'x':'é'*4000},[],4096,1100)


@pytest.mark.parametrize('meta', [{}, {'prompt_eval_count':True,'eval_count':10,'done_reason':'stop'},
    {'prompt_eval_count':3100,'eval_count':10,'done_reason':'stop'},
    {'prompt_eval_count':100,'eval_count':1100,'done_reason':'length'}])
def test_postflight_rejects_bad_telemetry(meta):
    with pytest.raises(ContextBudgetError): postflight(meta,{'context_window':4096,'output_budget':1100})


def test_postflight_accepts_measured_budget():
    m=postflight({'prompt_eval_count':1800,'eval_count':200,'done_reason':'stop'}, {'context_window':4096,'output_budget':1100})
    assert m['prompt_eval_count']==1800 and m['eval_count']==200
