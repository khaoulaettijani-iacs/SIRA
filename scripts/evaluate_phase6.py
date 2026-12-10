"""Read-only review of SIRA's fictional audit database and optional Pytest JUnit XML."""
import argparse
import json
import sqlite3
from collections import Counter
from pathlib import Path
from xml.etree import ElementTree as ET
from core.audit_logger import AuditLogger, GENESIS


def review_db(path, anchor_path=None):
    path=Path(path).resolve(strict=True)
    conn=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)
    conn.row_factory=sqlite3.Row
    try:
        conn.execute('BEGIN')
        integrity=AuditLogger.verify_connection(conn)
        if anchor_path:
            anchor=json.loads(Path(anchor_path).read_text(encoding='utf-8-sig'))
            n=anchor['count']; row=conn.execute('SELECT hash FROM audit WHERE seq=?',(n,)).fetchone()
            match=(anchor['head']==GENESIS if n==0 else row is not None and row['hash']==anchor['head'])
            integrity['anchor_match']=bool(match)
            integrity['valid']=integrity['valid'] and bool(match)
        if not integrity['valid']:
            return {'integrity':integrity,'error':'Audit integrity failed; no event metrics trusted.'}
        events=[{'seq':r['seq'],**json.loads(r['event'])} for r in conn.execute('SELECT seq,event FROM audit ORDER BY seq')]
        counts=Counter(e['type'] for e in events)
        decisions=Counter(); dispositions=Counter(); runs={}; granted=set(); consumed=set(); recorded=set(); anomalies=[]
        for e in events:
            d=e['details']; kind=e['type']; seq=e['seq']; rid=d.get('request_id')
            run=d.get('run_id')
            if run:
                info=runs.setdefault(run,{'incident_id':d.get('incident_id'),'decisions':{},'adapter':None,'status':None})
                if kind=='LLM_REQUESTED': info['adapter']=d.get('adapter')
                if kind=='WORKFLOW_FINISHED': info['status']=d.get('result',d).get('status')
            if kind=='POLICY_DECISION':
                key=str(d.get('decision','UNKNOWN')); decisions[key]+=1
                dispositions[str(d.get('disposition','UNKNOWN'))]+=1
                if run: info['decisions'][key]=info['decisions'].get(key,0)+1
            if kind=='APPROVAL_GRANTED': granted.add(rid)
            if kind=='APPROVAL_CONSUMED':
                if rid not in granted or rid in consumed: anomalies.append({'seq':seq,'issue':'Consumption without prior unique grant in log'})
                consumed.add(rid)
            if kind=='ACTION_EXECUTED':
                if rid not in consumed or rid in recorded: anomalies.append({'seq':seq,'issue':'Execution without prior unique consumption in log'})
                recorded.add(rid)
        rows=[dict(r) for r in conn.execute('SELECT execution_id,request_id,incident_id,action_name,resource_id,status FROM executions ORDER BY execution_id')]
        for row in rows:
            if row['request_id'] not in recorded: anomalies.append({'execution_id':row['execution_id'],'issue':'Persisted execution missing audit event'})
        if recorded != {r['request_id'] for r in rows}:
            anomalies.append({'issue':'Execution records and audit request IDs differ'})
        return {'integrity':integrity,'event_counts':dict(counts),'policy_decisions':dict(decisions),'policy_dispositions':dict(dispositions),'runs':list(runs.values()),'executions':rows,'trace_consistency_issues':anomalies,
                'approval_denials':[{'seq':e['seq'],**e['details']} for e in events if e['type']=='APPROVAL_OPERATION_DENIED'],
                'note':'Read-only review of observed records, not proof of authenticity or universal safety.'}
    finally: conn.close()


def review_tests(path):
    root=ET.parse(path).getroot(); groups={}
    for case in root.iter('testcase'):
        group=case.get('classname','unknown').split('.')[-1]
        count=groups.setdefault(group,{'passed':0,'failed':0,'errors':0,'skipped':0})
        status='failed' if case.find('failure') is not None else 'errors' if case.find('error') is not None else 'skipped' if case.find('skipped') is not None else 'passed'
        count[status]+=1
    totals={key:sum(x[key] for x in groups.values()) for key in ('passed','failed','errors','skipped')}
    denom=totals['passed']+totals['failed']+totals['errors']
    return {'groups':groups,'totals':totals,'pass_rate_excluding_skipped':round(100*totals['passed']/denom,2) if denom else None}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',required=True)
    parser.add_argument('--anchor')
    parser.add_argument('--junit')
    parser.add_argument('--out',default='results/phase6_review.json')
    args=parser.parse_args()
    report={'database':str(args.db),'audit_review':review_db(args.db,args.anchor)}
    if args.junit: report['pytest']=review_tests(args.junit)
    out=Path(args.out)
    protected=[Path(p).resolve() for p in (args.db,args.anchor,args.junit) if p]
    if out.resolve() in protected: raise ValueError('Output cannot overwrite source evidence')
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8')
    print(json.dumps(report,indent=2,ensure_ascii=False))
    print('Report:',out)
    if not report['audit_review']['integrity']['valid'] or report['audit_review'].get('trace_consistency_issues'): raise SystemExit(1)


if __name__=='__main__': main()
