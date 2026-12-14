"""Aggregate completed blind reviews. Never invent or impute missing ratings."""
import argparse
import csv
import json
from collections import defaultdict, Counter
from statistics import mean, median
from pathlib import Path

CRITERIA=('facts','evidence','relevance','proportionality','uncertainty')


def read_review(path, key):
    with path.open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
    out={}
    for r in rows:
        rid=r['review_id']
        if rid not in key or rid in out: raise ValueError('Unknown or duplicate review ID')
        if any(r.get(c) not in ('0','1','2') for c in CRITERIA): raise ValueError(f'Incomplete or invalid rating: {rid}')
        out[rid]=[int(r[c]) for c in CRITERIA]
    if set(out)!=set(key): raise ValueError('Incomplete review sheet')
    return out


def aggregate(key,a,b,runs):
    per_case=defaultdict(list)
    for rid,info in key.items():
        per_case[(info['method'],info['case_id'])].append(mean([sum(a[rid]),sum(b[rid])]))
    methods={}
    for method in ('rules','llm'):
        cases={case:mean(v) for (m,case),v in per_case.items() if m==method}
        selected=[r for r in runs if r['method']==method]
        methods[method]={'case_means':cases,'mean_case_score':mean(cases.values()),
            'runs':len(selected),'status_counts':dict(Counter(r['status'] for r in selected)),
            'median_wall_seconds':median(r['wall_seconds'] for r in selected)}
    stable={}
    for case in methods['llm']['case_means']:
        subset=[r for r in runs if r['method']=='llm' and r['case_id']==case]
        signatures=[]
        for r in subset:
            if not r.get('analysis'): continue
            signatures.append(tuple(sorted(json.dumps([p['action_name'],p['parameters']],sort_keys=True) for p in r['analysis']['proposed_actions'])))
        stable[case]={'valid_analyses':len(signatures),'runs':len(subset),'distinct_proposal_sets':len(set(signatures)),
                      'all_equal':len(signatures)==len(subset) and len(set(signatures))==1}
    return {'methods':methods,'exact_criterion_agreement':sum(x==y for k in key for x,y in zip(a[k],b[k]))/(len(key)*len(CRITERIA)),
            'mean_absolute_total_score_difference':mean(abs(sum(a[k])-sum(b[k])) for k in key),
            'llm_proposal_stability':stable,'note':'Descriptive case-level averages; repetitions are not independent incidents.'}


def main():
    p=argparse.ArgumentParser(); p.add_argument('directory'); args=p.parse_args(); root=Path(args.directory)
    key=json.loads((root/'private_key.json').read_text(encoding='utf-8')); runs=json.loads((root/'runs.json').read_text(encoding='utf-8'))
    a=read_review(root/'review_A.csv',key); b=read_review(root/'review_B.csv',key)
    # An absent analysis must receive zeros, preserving failures in denominators.
    lookup={(r['case_id'],r['method'],r['repeat']):r for r in runs}
    for rid,k in key.items():
        if not lookup[(k['case_id'],k['method'],k['repeat'])].get('analysis') and (sum(a[rid]) or sum(b[rid])):
            raise ValueError('Missing analysis must be rated zero: '+rid)
    result=aggregate(key,a,b,runs)
    (root/'scores.json').write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2,ensure_ascii=False))

if __name__=='__main__': main()
