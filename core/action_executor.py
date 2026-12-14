"""PEP for SQLite-only simulated state. No system, firewall, IAM or network commands."""
import json
from uuid import uuid4
from core.approval_manager import canonical, assert_review_matches
from core.audit_logger import AuditLogger
from core.policy_engine import DEMO_ROLES


class ActionExecutor:
    def __init__(self, policy, approvals, db):
        if approvals.db is not db or approvals.policy is not policy:
            raise ValueError('Inconsistent service context')
        self.policy,self.approvals,self.db=policy,approvals,db
        self.audit=AuditLogger(db)

    def execute(self, request_id, *, executor_id='executor-sira', operator=None, reviewed=None):
        """Use the exact stored proposal; grant consumption and mutation commit together."""
        try:
            with self.db.transaction() as conn:
                self.db.require_consistent(conn)
                self.policy.refs.validate_security_configuration()
                if DEMO_ROLES.get(executor_id)!='ACTION_EXECUTOR' or not self.policy.has_permission(executor_id,'execute_authorized_mutation'):
                    raise PermissionError('Unauthorized executor')
                manager=self.approvals._load(conn); before_records=dict(manager._records)
                record=manager.get(request_id)
                if reviewed is not None:
                    assert_review_matches(record, reviewed)
                proposal=json.loads(record.proposal_json)
                # Tested Phase 3 checks: exact binding, current policy, role, expiry, replay.
                manager.consume(request_id,record.incident_id,proposal,executor_id)
                action,p=proposal['action_name'],proposal['parameters']
                expires_at=None
                if action=='block_ip_temporarily':
                    kind,key,field,target='ioc',p['ip_address'],'blocked',True
                    expires_at=self.approvals.clock()+p['duration_minutes']*60
                elif action=='isolate_host':
                    kind,key,field,target='asset',p['asset_id'],'connected',False
                elif action=='disable_account':
                    kind,key,field,target='account',p['account_id'],'enabled',False
                else:
                    raise PermissionError('No simulated mutation handler')
                prior=self.db.load_resource(conn,kind,key)
                if type(prior['state'].get(field)) is not bool: raise ValueError('Invalid stored state')
                if prior['state'][field]==target: raise PermissionError('Already in requested state; no change')
                after={**prior['state'],field:target}
                version=prior['version']+1; eid=str(uuid4())
                # Check deadline again immediately before the transaction writes.
                if self.approvals.clock()>=record.expires_at: raise PermissionError('Approval expired')
                self.approvals._save(conn,manager,before_records,operator=operator)
                changed=conn.execute('UPDATE resources SET state=?,version=? WHERE kind=? AND resource_id=? AND version=?',
                                     (canonical(after),version,kind,key,prior['version']))
                if changed.rowcount!=1: raise RuntimeError('Resource version changed')
                conn.execute('INSERT INTO executions VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                             (eid,request_id,kind,key,canonical(prior['state']),canonical(after),version,record.incident_id,action,expires_at,'EXECUTED'))
                result={'execution_id':eid,'request_id':request_id,'incident_id':record.incident_id,'action_name':action,
                        'parameters':p,'kind':kind,'resource_id':key,'before_state':prior['state'],'after_state':after,
                        'after_version':version,'expires_at':expires_at,'status':'EXECUTED','binding':record.binding}
                details = {**result, **({'operator':operator} if operator is not None else {})}
                AuditLogger.append(conn,'ACTION_EXECUTED',executor_id,details)
                self.db.require_consistent(conn)
                return result
        except Exception as exc:
            # A failed transaction never consumes the persistent grant or changes state.
            # Audit failure itself cannot be guaranteed recordable on the same storage.
            try: self.audit.record('ACTION_FAILED',executor_id,{'request_id':str(request_id)[:64],'reason':type(exc).__name__, **({'operator':operator} if operator is not None else {})})
            except Exception: pass
            raise
