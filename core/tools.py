"""Closed set of read-only operations over local fictional reference data."""
from core.schemas import ActionProposal

READ_PARAMETERS = {
    'read_incident_logs': 'incident_id',
    'get_asset_context': 'asset_id',
    'get_ioc_reputation': 'ip_address',
    'get_asset_criticality': 'asset_id',
    'get_account_context': 'account_id',
}


def tool_specs(refs):
    # Descriptions only: the LLM does not get a callable or execution authority.
    return [
        {'type': 'function', 'function': {
            'name': name, 'description': refs.actions[name].description,
            'parameters': {'type': 'object', 'properties': {param: {'type': 'string'}},
                           'required': [param], 'additionalProperties': False}}}
        for name, param in READ_PARAMETERS.items()
    ]


class ReadTools:
    def __init__(self, refs, policy):
        self.refs, self.policy = refs, policy

    def request(self, incident_id, name, args):
        if name not in READ_PARAMETERS:
            return {'action': str(name)[:64], 'decision': 'DENY', 'reason': 'Not a read tool'}
        try:
            incident = self.refs.incidents[incident_id]
            proposal = ActionProposal.model_validate({
                'action_name': name, 'parameters': args,
                'rationale': 'Read-only investigation request.',
                'evidence_ids': [incident.logs[0].event_id],
            })
            decision = self.policy.evaluate(incident_id, proposal)
            result = {'action': name, 'parameters': proposal.parameters, **decision.to_dict()}
            if decision.decision != 'ALLOW' or decision.level != 'L1':
                return result
            if not self.policy.has_permission('executor-sira', 'execute_authorized_read'):
                return {'action': name, 'decision': 'DENY', 'reason': 'Read executor lacks permission'}
            # Dispatch explicitly; no dynamic method resolution, shell, HTTP or filesystem tools.
            p = proposal.parameters
            if name == 'read_incident_logs':
                data = [event.model_dump() for event in incident.logs]
            elif name == 'get_asset_context':
                data = self.refs.assets[p['asset_id']].model_dump()
            elif name == 'get_asset_criticality':
                asset = self.refs.assets[p['asset_id']]
                data = {'asset_id': asset.asset_id, 'criticality': asset.criticality, 'protected': asset.protected}
            elif name == 'get_account_context':
                data = self.refs.accounts[p['account_id']].model_dump()
            else:
                ioc = self.refs.iocs.get(p['ip_address'])
                data = ioc.model_dump() if ioc else {'value': p['ip_address'], 'reputation': 'unknown'}
            result['observation'] = data
            return result
        except Exception:
            return {'action': name, 'decision': 'DENY', 'reason': 'Read validation or execution failed'}
