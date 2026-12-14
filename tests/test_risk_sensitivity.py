from fractions import Fraction
from scripts.evaluate_risk_sensitivity import RECORDED, NOMINAL, weight_grid, score, study, band


def test_weight_grid_normalized_unique():
    grid = weight_grid()
    assert len(grid) == len(set(grid))
    assert NOMINAL in grid
    assert all(sum(w) == Fraction(1) and all(x > 0 for x in w) for w in grid)


def test_recorded_nominal_scores():
    assert all(score(v[:3]) == v[3] for v in RECORDED.values())
    assert [band(RECORDED[i][3]) for i in sorted(RECORDED)] == ['high','medium','high','critical','medium']


def test_study_ranges_and_counts():
    r = study(RECORDED)
    assert r['threshold_variants'] == 27
    assert len(r['weight_runs']) == r['weight_variants']
    for v in r['incidents']:
        assert v['min'] <= v['nominal'] <= v['max']
        assert 0 <= v['weight_band_changes'] <= r['weight_variants']
        assert 0 <= v['threshold_band_changes'] <= r['threshold_variants']
