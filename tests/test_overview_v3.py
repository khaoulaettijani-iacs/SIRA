"""Presentation-only tests, independent of the LLM and database."""
from ui.overview import recorded_risks, fresh_incident_id


def received(seq=1, run='a', incident='INC-001', score=70):
    return {'seq':seq,'type':'INCIDENT_RECEIVED','details':{'run_id':run,'incident_id':incident,
            'result':{'status':'RUNNING','risk':{'score':score,'severity':'high'}}}}


def analyzed(seq=2,run='a',incident='INC-001',valid=True):
    result={'analysis':{'summary':'Validated fixture'},'trace':['ANALYSIS_VALIDATED']} if valid else {'status':'FAILED','trace':['ANALYSIS_FAILED']}
    return {'seq':seq,'timestamp':'2026-12-10T12:00:00+00:00','type':'LLM_RESPONSE',
            'details':{'run_id':run,'incident_id':incident,'stage':'analyze','result':result}}


def test_unanalyzed_and_failed_incident_no_risk():
    assert recorded_risks([received(),analyzed(valid=False)],integrity_valid=True)=={}
    assert recorded_risks([received()],integrity_valid=True)=={}


def test_only_valid_analysis_uses_recorded_risk():
    assert recorded_risks([received(),analyzed()],integrity_valid=True)['INC-001']['score']==70
    assert recorded_risks([received(),analyzed(incident='INC-002')],integrity_valid=True)=={}
    assert recorded_risks([received(),analyzed(run='different')],integrity_valid=True)=={}


def test_latest_valid_run_and_failed_retry():
    events=[received(),analyzed(),received(3,'b',score=66),analyzed(4,'b'),received(5,'c',score=94),analyzed(6,'c',valid=False)]
    risk=recorded_risks(events,integrity_valid=True)['INC-001']
    assert risk['score']==66 and risk['run_id']=='b'


def test_invalid_audit_never_presents_trusted_risk():
    assert recorded_risks([received(),analyzed()],integrity_valid=False)=={}


def test_fresh_id_does_not_reuse_existing():
    existing={'INC-NEW-001'}
    first=fresh_incident_id(existing); existing.add(first)
    second=fresh_incident_id(existing)
    assert first!='INC-NEW-001' and second not in existing
    assert first.startswith('INC-NEW-') and len(first)<64
