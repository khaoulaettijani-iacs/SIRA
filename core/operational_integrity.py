"""F-05: read-only reconciliation of fictional SQLite state and audited events.

The caller must verify the hash chain on the SAME connection/snapshot first.
Historical initial states are taken from the trusted reference inventory.
No recovery, mutation, real response action or external access is provided here.
"""
import json
import math
import sqlite3

APPROVAL_FIELDS = ('request_id','incident_id','requester_id','proposal_json','binding',
                   'dedup_key','created_at','expires_at','status','approver_id',
                   'justification','decided_at','consumed_at')
EXECUTION_FIELDS = ('execution_id','request_id','kind','resource_id','before_state',
                    'after_state','after_version','incident_id','action_name','expires_at','status')
APPROVAL_EVENTS = {'APPROVAL_REQUESTED':'PENDING','APPROVAL_GRANTED':'APPROVED',
                   'APPROVAL_REJECTED':'REJECTED','APPROVAL_EXPIRED':'EXPIRED',
                   'APPROVAL_CONSUMED':'CONSUMED'}
RESTORE_EVENTS = {'ROLLBACK_EXECUTED':'ROLLED_BACK','TEMPORARY_BLOCK_EXPIRED':'EXPIRED',
                  'ROLLBACK_CONFLICT':'CONFLICT'}
ACTIONS = {'block_ip_temporarily':('ioc','ip_address','blocked',True),
           'isolate_host':('asset','asset_id','connected',False),
           'disable_account':('account','account_id','enabled',False)}


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)


def same(a,b):
    return canonical(a)==canonical(b)


def baseline(refs):
    return {(kind,key):{'state':{field:getattr(obj,field)},'version':0}
            for kind,items,field in [('asset',refs.assets,'connected'),
                                     ('account',refs.accounts,'enabled'),('ioc',refs.iocs,'blocked')]
            for key,obj in items.items()}


def baseline_rows(refs):
    return [{'kind':kind,'resource_id':key,**value} for (kind,key),value in sorted(baseline(refs).items())]


class OperationalIntegrityError(RuntimeError):
    """The operational projection does not match the verified journal."""


class _Mismatch(ValueError):
    pass


def check(condition, code):
    if not condition:
        raise _Mismatch(code)


def verify_projection(conn, refs):
    """Compare every row, including versions and snapshots, without writing.

    Preconditions: trusted reference inventory and a verified audit chain;
    caller owns a consistent read or write transaction. Only the current
    application event schema is supported. Historical initialization events
    lack snapshots, so their baseline is conditional on unchanged inventory.
    """
    seq = None
    legacy = None
    try:
        resources = baseline(refs)
        check(bool(resources),'EMPTY_REFERENCE_INVENTORY')
        approvals, executions, consumed = {}, {}, set()
        initialized = False
        for row in conn.execute('SELECT seq,event FROM audit ORDER BY seq'):
            seq = row['seq']; event = json.loads(row['event']); kind = event['type']; d = event['details']
            if kind == 'SIMULATOR_INITIALIZED':
                check(not initialized and seq == 1 and event['actor']=='system' and d['mode']=='simulation','INVALID_INITIALIZATION')
                legacy = 'resources' not in d
                if not legacy:
                    check(same(d['resources'],baseline_rows(refs)),'REFERENCE_BASELINE_MISMATCH')
                initialized = True
                continue
            check(initialized,'MISSING_INITIALIZATION')
            if kind in APPROVAL_EVENTS:
                rec = {k:d[k] for k in APPROVAL_FIELDS}
                rid, status = rec['request_id'], rec['status']
                check(status==APPROVAL_EVENTS[kind],'APPROVAL_EVENT_STATUS')
                old = approvals.get(rid)
                if status == 'PENDING':
                    check(old is None and event['actor']==rec['requester_id'],'APPROVAL_REQUEST_SEQUENCE')
                    check(all(rec[k] is None for k in ('approver_id','justification','decided_at','consumed_at')),'APPROVAL_INITIAL_FIELDS')
                else:
                    allowed = {'APPROVED':{'PENDING'},'REJECTED':{'PENDING'},
                               'EXPIRED':{'PENDING','APPROVED'},'CONSUMED':{'APPROVED'}}
                    check(old is not None and old['status'] in allowed[status],'APPROVAL_TRANSITION')
                    changes = {'status'}
                    if status in {'APPROVED','REJECTED'}:
                        changes |= {'approver_id','justification','decided_at'}
                        check(event['actor']==rec['approver_id']=='analyst-demo','APPROVAL_ACTOR')
                        check(isinstance(rec['justification'],str) and bool(rec['justification'].strip())
                              and rec['created_at']<=rec['decided_at']<rec['expires_at'],'APPROVAL_DECISION_FIELDS')
                        if 'reviewed_binding' in d:
                            check(d['reviewed_binding']==rec['binding'],'REVIEWED_BINDING_MISMATCH')
                    if status == 'CONSUMED':
                        changes.add('consumed_at')
                        check(event['actor']=='executor-sira' and rec['decided_at']<=rec['consumed_at']<rec['expires_at'],'APPROVAL_CONSUMPTION_FIELDS')
                        consumed.add(rid)
                    if status == 'EXPIRED':
                        check(event['actor']=='system','APPROVAL_EXPIRATION_ACTOR')
                    check(all(same(old[k],rec[k]) for k in APPROVAL_FIELDS if k not in changes),'APPROVAL_IMMUTABLE_FIELDS')
                approvals[rid] = rec
            elif kind == 'ACTION_EXECUTED':
                ex = {k:d[k] for k in EXECUTION_FIELDS}; eid,rid = ex['execution_id'],ex['request_id']
                check(eid not in executions and rid in consumed,'EXECUTION_WITHOUT_UNIQUE_CONSUMPTION')
                rec = approvals[rid]; proposal = json.loads(rec['proposal_json'])
                check(rec['status']=='CONSUMED' and d['binding']==rec['binding'] and ex['incident_id']==rec['incident_id']
                      and ex['action_name']==proposal['action_name'] and same(d['parameters'],proposal['parameters']),'EXECUTION_APPROVAL_MISMATCH')
                check(event['actor']=='executor-sira' and ex['status']=='EXECUTED','EXECUTION_ACTOR_STATUS')
                resource_kind,parameter,field,target = ACTIONS[ex['action_name']]
                key = (ex['kind'],ex['resource_id']); prior=resources[key]
                check(key==(resource_kind,proposal['parameters'][parameter]),'EXECUTION_TARGET_MISMATCH')
                check(type(prior['state'][field]) is bool and prior['state'][field] is not target
                      and same(ex['before_state'],prior['state']) and same(ex['after_state'],{**prior['state'],field:target})
                      and type(ex['after_version']) is int and ex['after_version']==prior['version']+1,'EXECUTION_STATE_TRANSITION')
                if ex['action_name']=='block_ip_temporarily':
                    check(type(ex['expires_at']) in (int,float) and math.isfinite(ex['expires_at']),'EXECUTION_EXPIRATION')
                else:
                    check(ex['expires_at'] is None,'UNEXPECTED_EXPIRATION')
                resources[key]={'state':ex['after_state'],'version':ex['after_version']}
                executions[eid]=ex
                consumed.remove(rid)
            elif kind in RESTORE_EVENTS:
                ex=executions[d['execution_id']]; key=(ex['kind'],ex['resource_id']); current=resources[key]
                check(ex['status']=='EXECUTED' and d['incident_id']==ex['incident_id'] and d['resource_id']==ex['resource_id'],'RESTORE_SEQUENCE')
                matches=same(current,{'state':ex['after_state'],'version':ex['after_version']})
                status=RESTORE_EVENTS[kind]
                if status=='CONFLICT':
                    check(not matches,'UNEXPLAINED_ROLLBACK_CONFLICT')
                else:
                    check(matches and d['status']==status and same(d['before_restore'],current['state'])
                          and same(d['restored_state'],ex['before_state']) and type(d['new_version']) is int
                          and d['new_version']==current['version']+1,'RESTORE_STATE_TRANSITION')
                    if status=='EXPIRED':
                        check(event['actor']=='system' and ex['action_name']=='block_ip_temporarily','RESTORE_EXPIRATION')
                    else:
                        check(event['actor']=='analyst-demo','RESTORE_ACTOR')
                    resources[key]={'state':d['restored_state'],'version':d['new_version']}
                ex['status']=status
        check(initialized,'MISSING_INITIALIZATION')
        check(not consumed,'CONSUMPTION_WITHOUT_EXECUTION')
        seq=None
        actual_resources={(r['kind'],r['resource_id']):{'state':json.loads(r['state']),'version':r['version']} for r in conn.execute('SELECT * FROM resources')}
        actual_approvals={r['request_id']:json.loads(r['record']) for r in conn.execute('SELECT * FROM approvals')}
        actual_executions={}
        for r in conn.execute('SELECT * FROM executions'):
            ex=dict(r)
            for k in ('before_state','after_state'): ex[k]=json.loads(ex[k])
            actual_executions[ex['execution_id']]=ex
        discrepancies=[]
        for name,expected,actual in [('resources',resources,actual_resources),('approvals',approvals,actual_approvals),('executions',executions,actual_executions)]:
            if expected.keys()!=actual.keys() or any(not same(expected[k],actual[k]) for k in expected.keys() & actual.keys()):
                discrepancies.append(name)
        return {'valid':not discrepancies,'reason':'TABLE_MISMATCH' if discrepancies else 'OK',
                'tables':discrepancies,'bad_seq':None,'legacy_baseline':legacy,
                'checked':{'resources':len(resources),'approvals':len(approvals),'executions':len(executions)}}
    except _Mismatch as exc:
        return {'valid':False,'reason':str(exc),'tables':[],'bad_seq':seq,'legacy_baseline':legacy}
    except (KeyError,TypeError,ValueError,AttributeError,sqlite3.Error,OverflowError):
        return {'valid':False,'reason':'INVALID_OPERATIONAL_DATA','tables':[],'bad_seq':seq,'legacy_baseline':legacy}
