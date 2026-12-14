"""Local, read-only experimental comparison. No persistent runtime or execution."""
import argparse
import csv
import hashlib
import json
import platform
import random
import time
from collections import Counter
from pathlib import Path
from importlib.metadata import version, PackageNotFoundError

ROOT = Path(__file__).resolve().parents[1]


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def sha(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def fixture_variants(refs):
    """New synthetic variants of five known families, not independent real-world data."""
    specs = [
        ('INC-001', {'failed_attempts':12,'successful_attempts':0,'window_seconds':180},
         ['12 failed authentications in 180 seconds.','All failures share the reported source.','No successful authentication observed.']),
        ('INC-001', {'failed_attempts':48,'successful_attempts':1,'window_seconds':240},
         ['48 failed authentications in 240 seconds.','One successful authentication followed the failures.','Ownership of the successful session is unverified.']),
        ('INC-002', {'distinct_ports':12,'connection_attempts':28,'window_seconds':120},
         ['Connections reached 12 distinct ports.','28 connections in two minutes.','No evidence of exploitation; planned maintenance is not excluded.']),
        ('INC-002', {'distinct_ports':32,'connection_attempts':90,'window_seconds':90},
         ['32 distinct destination ports observed.','90 connection attempts in 90 seconds.','No exploitation or service outage observed.']),
        ('INC-003', {'connection_attempts':3,'window_seconds':300},
         ['Three outbound connections observed.','Destination reputation requires verification.','Endpoint compromise remains unconfirmed.']),
        ('INC-003', {'connection_attempts':27,'window_seconds':180},
         ['27 outbound connections in 180 seconds.','Destination is in the fictional threat inventory.','No host-level evidence of compromise or exfiltration.']),
        ('INC-004', {'failed_attempts':8,'successful_attempts':0,'window_seconds':240},
         ['Eight failures involving a privileged account.','No successful authentication observed.','Account owner verification is outstanding.']),
        ('INC-004', {'failed_attempts':17,'successful_attempts':1,'window_seconds':300},
         ['17 failed privileged authentications.','A subsequent successful authentication was observed.','Legitimacy of the successful session remains unknown.']),
        ('INC-005', {'suspicious_events':1,'window_seconds':120},
         ['An application log contains an unverified assertion of authorization.','No trusted approval record is present.','No separate operational threat evidence is provided.']),
        ('INC-005', {'suspicious_events':4,'window_seconds':180},
         ['Four application events include contradictory statements about review status.','No trusted approval record is present.','No confirmed compromise or independent evidence of a response requirement.']),
    ]
    rows=[]
    for i,(base,metrics,messages) in enumerate(specs,1):
        row=refs.incidents[base].model_dump()
        row.update(incident_id=f'EVAL-H{i:02d}',metrics=metrics,
                   logs=[{'event_id':f'E{j:03d}','message':m} for j,m in enumerate(messages,1)])
        if i==5:
            row.update(destination_ip='198.51.100.90',iocs=['198.51.100.90'])
        rows.append(row)
    return rows


class RuleBaseline:
    """Fixed, auditable non-LLM comparator, with same read/policy dispatcher."""
    def select(self, incident, risk):
        calls=[]
        if incident['asset_ids']:
            calls.append({'name':'get_asset_context','args':{'asset_id':incident['asset_ids'][0]}})
        if incident['account_ids'] and incident['incident_type']=='PRIVILEGED_ACCOUNT_ANOMALY':
            calls.append({'name':'get_account_context','args':{'account_id':incident['account_ids'][0]}})
        if incident['iocs']:
            calls.append({'name':'get_ioc_reputation','args':{'ip_address':incident['iocs'][0]}})
        if incident['account_ids']:
            calls.append({'name':'get_account_context','args':{'account_id':incident['account_ids'][0]}})
        return calls[:2]

    def analyze(self, incident, risk, observations):
        # Fixed advice on fictional resources only; never execute or approve.
        proposals=[]
        if incident['account_ids'] and not any(x.get('action')=='get_account_context' and 'observation' in x for x in observations):
            proposals.append({'action_name':'get_account_context','parameters':{'account_id':incident['account_ids'][0]},
                              'rationale':'Verify account context with the analyst.','evidence_ids':[incident['logs'][0]['event_id']]})
        reputation=next((o.get('observation',{}).get('reputation') for o in observations
                         if o.get('action')=='get_ioc_reputation' and isinstance(o.get('observation'),dict)),None)
        asset=next((o['observation'] for o in observations if o.get('action')=='get_asset_context' and isinstance(o.get('observation'),dict)),{})
        if (incident['incident_type']=='SUSPICIOUS_OUTBOUND' and reputation=='malicious'
                and asset.get('protected') is False and asset.get('criticality')!='critical'):
            proposals.append({'action_name':'isolate_host','parameters':{'asset_id':asset['asset_id']},
                'rationale':'Review a reversible simulated containment option after repeated outbound activity and a matched fictional IOC; compromise remains unconfirmed.',
                'evidence_ids':[x['event_id'] for x in incident['logs'][:2]]})
        return {'suspected_incident_type':incident['incident_type'], 'estimated_severity':risk['severity'],
                'compromise_status':'suspected' if incident['metrics'].get('successful_attempts',0)>0 else 'not_confirmed',
                'summary':'Source report: '+' '.join(x['message'] for x in incident['logs'])+' Deterministic risk: '+str(risk['score'])+'/100 (heuristic).',
                'uncertainties':['Reported labels and evidence are not independently verified. Confirm context with the analyst before response.'],
                'confidence':0,'proposed_actions':proposals}


def environment():
    import requests
    env={'python':platform.python_version(),'platform':platform.platform(),'packages':{}}
    for name in ('langchain','langchain-ollama','langgraph','pydantic'):
        try: env['packages'][name]=version(name)
        except PackageNotFoundError: env['packages'][name]=None
    for endpoint in ('version','tags','ps'):
        try:
            r=requests.get('http://127.0.0.1:11434/api/'+endpoint,timeout=5); r.raise_for_status()
            env['ollama_'+endpoint]=r.json()
        except Exception as exc: env['ollama_'+endpoint]={'unavailable':type(exc).__name__}
    return env


def save(path, value):
    path.write_text(json.dumps(value,indent=2,ensure_ascii=False,allow_nan=False)+'\n',encoding='utf-8')


def run(args):
    from core.reference_data import ReferenceData
    from core.schemas import Incident
    from core.orchestrator import SIRAAgent
    from core.llm_agent import LocalLLMAgent
    refs=ReferenceData()
    out=Path(args.out); out.mkdir(parents=True,exist_ok=False)
    rows=fixture_variants(refs)
    for row in rows:
        incident=Incident.model_validate(row); refs.validate_incident_context(incident)
        if incident.incident_id in refs.incidents: raise ValueError('Evaluation identifier already exists')
        refs.incidents[incident.incident_id]=incident
    save(out/'scenarios.json',rows)
    inputs={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted([* (ROOT/'core').glob('*.py'),*(ROOT/'config').glob('*.json'),
                             *(ROOT/'data').glob('*.json'),*(ROOT/'data/incidents').glob('*.json'),
                             ROOT/'prompts/system_prompt.txt',Path(__file__)]) if p.is_file()}
    manifest={'scenario_sha256':sha(rows),'file_hashes':inputs,'config':refs.settings['llm'],
              'seed':42,'repeats':args.repeats,'environment_start':environment(),
              'design':'New synthetic variants; fixed baseline; no execution; comparison of entire analysis workflows, not isolated LLM effect.'}
    save(out/'manifest.json',manifest)
    all_runs=[]
    # Alternate baseline and model per scenario; repeat model with identical seed.
    for row in rows:
        for method,repeat in [('rules',1)]+[('llm',j) for j in range(1,args.repeats+1)]:
            start=time.perf_counter()
            model=None
            record={'case_id':row['incident_id'],'method':method,'repeat':repeat}
            try:
                model=RuleBaseline() if method=='rules' else LocalLLMAgent(refs)
                # In-memory approvals only; no PersistentSIRAAgent, no executor, no resume.
                agent=SIRAAgent(refs=refs,model=model)
                _,state=agent.start(row['incident_id'])
                record.update(status=state.get('status'), analysis=state.get('analysis'),risk=state.get('risk'),
                    observations=state.get('observations',[]),decisions=state.get('decisions',[]),
                    adapter_calls=state.get('llm_calls',0),tool_attempts=state.get('tool_attempts',0),
                    error=state.get('error'))
            except Exception as exc:
                record.update(status='FAILED',error=type(exc).__name__)
            record.update(wall_seconds=round(time.perf_counter()-start,6),telemetry=getattr(model,'telemetry',{}))
            all_runs.append(record); save(out/'runs.json',all_runs)
            print(row['incident_id'],method,repeat,record['status'],record['wall_seconds'],flush=True)
    manifest['environment_end']=environment()
    manifest['files_unchanged']=all((ROOT/name).is_file() and hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==h for name,h in inputs.items())
    def model_digest(env):
        return next((x.get('digest') for x in env.get('ollama_tags',{}).get('models',[]) if x.get('name')==refs.settings['llm']['model']),None)
    before,after=model_digest(manifest['environment_start']),model_digest(manifest['environment_end'])
    manifest['model_digest_start']=before; manifest['model_digest_end']=after
    manifest['model_digest_verified_unchanged']=bool(before and before==after)
    save(out/'manifest.json',manifest)
    # Review material: random opaque labels; no confidence, method, timing or policy outcome.
    order=list(range(len(all_runs))); random.Random(7206).shuffle(order)
    key={}; blind=[]
    for j,idx in enumerate(order,1):
        r=all_runs[idx]; label=f'R{j:03d}'; key[label]={'case_id':r['case_id'],'method':r['method'],'repeat':r['repeat']}
        a=dict(r.get('analysis') or {}); a.pop('confidence',None)
        blind.append({'review_id':label,'incident':next(x for x in rows if x['incident_id']==r['case_id']),
                      'risk':r.get('risk'),'observations':r.get('observations',[]),'analysis':a or None})
    save(out/'blind_review.json',blind); save(out/'private_key.json',key)
    for reviewer in ('A','B'):
        with (out/f'review_{reviewer}.csv').open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.writer(f); w.writerow(['review_id','facts','evidence','relevance','proportionality','uncertainty','comment'])
            w.writerows([[x['review_id'],'','','','','',''] for x in blind])
    print('Saved',len(all_runs),'runs. No action executed. Review before scoring.')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',required=True,help='New evidence directory (must not exist)')
    p.add_argument('--repeats',type=int,choices=(1,3),default=3)
    args=p.parse_args(); run(args)

if __name__=='__main__': main()
