"""Compensating operations on fictional SQLite resources, with conflict detection."""
import json
import time
from core.approval_manager import canonical
from core.audit_logger import AuditLogger
from core.policy_engine import DEMO_ROLES

class RollbackManager:
    def __init__(self, policy, db, clock=None):
        self.policy,self.db=policy,db
        self.clock=clock if clock is not None else time.time
        self.audit=AuditLogger(db)

    def _restore(self,conn,row,actor,reason,automatic=False,*,operator=None):
        if row['status']!='EXECUTED': raise PermissionError('Execution is not eligible for restoration')
        current=self.db.load_resource(conn,row['kind'],row['resource_id'])
        after=json.loads(row['after_state']); before=json.loads(row['before_state'])
        info={'execution_id':row['execution_id'],'incident_id':row['incident_id'],'resource_id':row['resource_id'],'reason':reason}
        attribution = ({'triggered_by':operator} if automatic else {'operator':operator}) if operator is not None else {}
        if current['version']!=row['after_version'] or current['state']!=after:
            conn.execute("UPDATE executions SET status='CONFLICT' WHERE execution_id=?",(row['execution_id'],))
            AuditLogger.append(conn,'ROLLBACK_CONFLICT',actor,{**info, **attribution})
            return {**info,'status':'CONFLICT'}
        changed=conn.execute('UPDATE resources SET state=?,version=? WHERE kind=? AND resource_id=? AND version=?',
                             (canonical(before),current['version']+1,row['kind'],row['resource_id'],current['version']))
        if changed.rowcount!=1: raise RuntimeError('Resource version changed')
        status='EXPIRED' if automatic else 'ROLLED_BACK'
        conn.execute('UPDATE executions SET status=? WHERE execution_id=?',(status,row['execution_id']))
        info.update(status=status,before_restore=current['state'],restored_state=before,new_version=current['version']+1)
        AuditLogger.append(conn,'TEMPORARY_BLOCK_EXPIRED' if automatic else 'ROLLBACK_EXECUTED',actor,{**info, **attribution})
        return info

    def rollback(self,execution_id,actor_id,justification,*,operator=None):
        try:
            with self.db.transaction() as conn:
                self.db.require_consistent(conn); self.policy.refs.validate_security_configuration()
                if DEMO_ROLES.get(actor_id)!='SOC_ANALYST' or not self.policy.has_permission(actor_id,'request_rollback') or not self.policy.has_permission('executor-sira','execute_authorized_rollback'):
                    raise PermissionError('Rollback not authorized')
                if not isinstance(justification,str) or not 1<=len(justification.strip())<=500: raise ValueError('Justification required')
                row=conn.execute('SELECT * FROM executions WHERE execution_id=?',(execution_id,)).fetchone()
                if row is None: raise KeyError('Unknown execution')
                result=self._restore(conn,row,actor_id,justification.strip(),operator=operator)
                self.db.require_consistent(conn)
                return result
        except Exception as exc:
            try: self.audit.record('ROLLBACK_DENIED',actor_id,{'execution_id':str(execution_id)[:64],'reason':type(exc).__name__, **({'operator':operator} if operator is not None else {})})
            except Exception: pass
            raise

    def sweep_expired(self,*,operator=None):
        """Trusted application maintenance, not an LLM tool. Call at startup and refresh.
        No background scheduler: expiry is applied on the next successful sweep.
        """
        with self.db.transaction() as conn:
            self.db.require_consistent(conn); self.policy.refs.validate_security_configuration()
            if not self.policy.has_permission('executor-sira','execute_authorized_rollback'):
                raise PermissionError('Expiry restoration permission missing')
            if operator is not None:
                AuditLogger.append(conn,'EXPIRY_SWEEP_REQUESTED','system',{'operator':operator})
            rows=conn.execute("SELECT * FROM executions WHERE status='EXECUTED' AND action_name='block_ip_temporarily' AND expires_at<=? ORDER BY expires_at",(self.clock(),)).fetchall()
            results=[self._restore(conn,row,'system','Configured simulated block duration elapsed',True,operator=operator) for row in rows]
            self.db.require_consistent(conn)
            return results
