from types import SimpleNamespace
import pytest
from scripts.evaluate_ai_holdout import fixture_variants, RuleBaseline
from scripts.score_ai_holdout import aggregate, read_review


def test_holdout_has_distinct_ids_without_modifying_source():
    class Fixture:
        def model_dump(self): return {'incident_id':'original','logs':[]}
    refs=SimpleNamespace(incidents={f'INC-{i:03d}':Fixture() for i in range(1,6)})
    rows=fixture_variants(refs)
    assert len(rows)==len({r['incident_id'] for r in rows})==10
    assert all(r['incident_id'].startswith('EVAL-') for r in rows)
    assert len(refs.incidents)==5


def test_baseline_deterministic_and_no_fake_confidence():
    inc={'incident_type':'SSH_BRUTE_FORCE','asset_ids':['SRV-WEB-01'],'account_ids':['USR-001'],
         'iocs':['198.51.100.45'],'metrics':{'successful_attempts':0},'logs':[{'event_id':'E001','message':'No success.'}]}
    risk={'score':70,'severity':'high'}; m=RuleBaseline()
    assert m.select(inc,risk)==m.select(inc,risk)
    a=m.analyze(inc,risk,[])
    assert a==m.analyze(inc,risk,[])
    assert a['confidence']==0 and a['compromise_status']=='not_confirmed'
    assert all(p['action_name']=='get_account_context' for p in a['proposed_actions'])


def test_aggregate_weights_cases_not_repeats():
    key={'R1':{'method':'rules','case_id':'A','repeat':1},'R2':{'method':'llm','case_id':'A','repeat':1},
         'R3':{'method':'llm','case_id':'A','repeat':2},'R4':{'method':'llm','case_id':'B','repeat':1}}
    scores={'R1':[1]*5,'R2':[2]*5,'R3':[0]*5,'R4':[2]*5}
    runs=[{**k,'status':'COMPLETED','wall_seconds':1,'analysis':{'proposed_actions':[]}} for k in key.values()]
    result=aggregate(key,scores,scores,runs)
    assert result['methods']['llm']['mean_case_score']==7.5
    assert result['exact_criterion_agreement']==1


def test_missing_ratings_are_rejected(tmp_path):
    p=tmp_path/'r.csv'; p.write_text('review_id,facts,evidence,relevance,proportionality,uncertainty\nR1,2,,2,2,2\n')
    with pytest.raises(ValueError): read_review(p,{'R1':{}})
