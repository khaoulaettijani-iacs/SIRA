"""Offline sensitivity study for SIRA's deterministic incident-risk heuristic.
No LLM, network, database or operational actions. Does not modify the model.
"""
import argparse
import json
from fractions import Fraction as F
from itertools import product, combinations
from pathlib import Path

NOMINAL = (F(4,10), F(3,10), F(3,10))
THRESHOLDS = (30,60,85)
FACTORS = ('severity','criticality','evidence')
# Previously observed outputs, not an independent re-execution of RiskAssessment.
RECORDED = {
    'INC-001': (80,50,75,70),
    'INC-002': (55,50,65,56),
    'INC-003': (85,20,85,66),
    'INC-004': (95,100,85,94),
    'INC-005': (55,50,60,55),
}

def band(score, thresholds=THRESHOLDS):
    return ('critical' if score >= thresholds[2] else 'high' if score >= thresholds[1]
            else 'medium' if score >= thresholds[0] else 'low')

def weight_grid():
    weights = set()
    for multipliers in product((F(9,10), F(1), F(11,10)), repeat=3):
        raw = tuple(w*m for w,m in zip(NOMINAL,multipliers))
        weights.add(tuple(w/sum(raw) for w in raw))
    return sorted(weights)

def score(factors, weights=NOMINAL):
    return round(sum((F(v)*w for v,w in zip(factors,weights)), F(0)))

def load_project():
    from core.reference_data import ReferenceData
    from core.risk_assessment import RiskAssessment
    refs = ReferenceData()
    risk = RiskAssessment(refs)
    rows = {}
    for incident_id in sorted(RECORDED):
        r = risk.incident_risk(incident_id)
        rows[incident_id] = (*[r.factors[k] for k in FACTORS], r.score)
        if r.severity != band(r.score):
            raise ValueError(f'{incident_id}: production band differs from study')
    return rows

def study(rows):
    weights = weight_grid()
    ids = sorted(rows)
    nominal = {i:score(rows[i][:3]) for i in ids}
    for i in ids:
        if nominal[i] != rows[i][3]:
            raise ValueError(f'{i}: nominal score differs from supplied model output; review study assumptions')
    results = {i:[] for i in ids}
    runs = []
    reversals = ties_created = 0
    for w in weights:
        scores = {i:score(rows[i][:3],w) for i in ids}
        rev = tie = 0
        for a,b in combinations(ids,2):
            old, new = nominal[a]-nominal[b], scores[a]-scores[b]
            rev += old*new < 0
            tie += old != 0 and new == 0
        reversals += bool(rev)
        ties_created += bool(tie)
        for i in ids: results[i].append(scores[i])
        runs.append({'weights':[str(x) for x in w], 'scores':scores,
                     'rank_reversal_pairs':rev,'new_tie_pairs':tie})
    threshold_grid = [tuple(t+d for t,d in zip(THRESHOLDS,ds))
                      for ds in product((-5,0,5),repeat=3)]
    summary = []
    for i in ids:
        base = nominal[i]
        base_band = band(base)
        summary.append({'incident_id':i,'factors':dict(zip(FACTORS,rows[i][:3])),
                        'nominal':base,'nominal_band':base_band,
                        'min':min(results[i]),'max':max(results[i]),
                        'weight_band_changes':sum(band(x)!=base_band for x in results[i]),
                        'threshold_band_changes':sum(band(base,t)!=base_band for t in threshold_grid)})
    return {'weight_variants':len(weights),'threshold_variants':len(threshold_grid),
            'weight_variants_with_rank_reversal':reversals,'weight_variants_with_new_tie':ties_created,
            'incidents':summary,'weight_runs':runs,
            'threshold_runs':[{'thresholds':list(t),'bands':{i:band(nominal[i],t) for i in ids}} for t in threshold_grid]}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--recorded',action='store_true',help='Use the five previously observed factor sets instead of the installed project')
    parser.add_argument('--output',default='results/risk_sensitivity.json')
    args = parser.parse_args()
    result = study(RECORDED if args.recorded else load_project())
    result['source'] = 'previously observed factors' if args.recorded else 'installed RiskAssessment and reference data'
    result['method'] = 'Relative weight perturbations -10%, 0%, +10%, then normalization and deduplication; separate threshold perturbations -5, 0, +5; exact rational arithmetic with half-even rounding.'
    result['limitations'] = 'Deterministic local sensitivity only; not empirical calibration, statistical confidence, model accuracy or a test of changed policy. Action-risk weights remain unchanged.'
    out = Path(args.output); out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('SIRA | INCIDENT RISK SENSITIVITY |',result['source'])
    print('Unique weight variants:',result['weight_variants'],'| Threshold variants:',result['threshold_variants'])
    print('Incident     Score Band       Min Max  Weight band changes  Threshold band changes')
    for r in result['incidents']:
        print(f"{r['incident_id']:12} {r['nominal']:5} {r['nominal_band']:9} {r['min']:3} {r['max']:3} {r['weight_band_changes']:19} {r['threshold_band_changes']:23}")
    print('Weight variants with strict rank reversal:',result['weight_variants_with_rank_reversal'])
    print('Weight variants creating a new tie:',result['weight_variants_with_new_tie'])
    print('Evidence:',out)

if __name__ == '__main__':
    main()
