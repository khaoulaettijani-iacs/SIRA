"""Conservative heuristic preflight + measured postflight, not an exact tokenizer."""
import json
from math import ceil


class ContextBudgetError(ValueError):
    pass


def compact_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def compact_observations(incident, observations):
    """Remove only exact redundant log copies; preserve all other evidence."""
    out = []
    for obs in observations:
        item = dict(obs)
        if (item.get('action') == 'read_incident_logs'
                and item.get('observation') == incident.get('logs')):
            item.pop('observation')
            item['observation_reference'] = 'incident.logs (identical content)'
        out.append(item)
    return out


def preflight(system, payload, auxiliary, context_window, output_budget, reserve=512):
    # Bytes / 2 deliberately pessimistic for ordinary English JSON; not a hard
    # upper bound for every tokenizer/template. Include tool or schema overhead.
    sizes = [len(x.encode('utf-8')) for x in (system, compact_json(payload), compact_json(auxiliary))]
    estimated = ceil(sum(sizes) / 2) + reserve
    report = {'input_utf8_bytes': sum(sizes), 'estimated_input_tokens': estimated,
              'template_reserve_tokens': reserve, 'context_window': context_window,
              'output_budget': output_budget, 'estimate_method': 'ceil(UTF8 bytes / 2) + reserve'}
    if estimated + output_budget > context_window:
        raise ContextBudgetError('Estimated context budget exceeded; no truncation performed by SIRA.')
    return report


def postflight(metadata, budget):
    """Reject missing/invalid metrics, length stops, or insufficient observed headroom."""
    p, e = metadata.get('prompt_eval_count'), metadata.get('eval_count')
    if type(p) is not int or type(e) is not int or p <= 0 or e < 0:
        raise ContextBudgetError('Missing or invalid Ollama token telemetry.')
    if (metadata.get('done_reason') != 'stop' or e >= budget['output_budget']
            or p + budget['output_budget'] > budget['context_window']):
        raise ContextBudgetError('Output or observed context budget exceeded.')
    return {'prompt_eval_count': p, 'eval_count': e,
            'done_reason': metadata['done_reason'], 'model_reported': metadata.get('model_name', metadata.get('model')),
            **{k:metadata[k] for k in ('total_duration','load_duration','prompt_eval_duration','eval_duration') if type(metadata.get(k)) is int}}
