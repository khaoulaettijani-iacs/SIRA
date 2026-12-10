"""Persistent adapter reusing tested Phase 3 authorization logic."""
import json
import time
from dataclasses import asdict
from core.approval_manager import ApprovalManager, ApprovalRecord, canonical
from core.audit_logger import AuditLogger

class PersistentApprovalManager:
    def __init__(self, policy, db, clock=None):
        self.policy,self.db=policy,db
        # Unix timestamps are persistent across processes; trusted system clock assumed.
        self.clock=clock if clock is not None else time.time
        self.audit=AuditLogger(db)

    def _load(self, conn):
        manager=ApprovalManager(self.policy,clock=self.clock)
        manager._records={row['request_id']:ApprovalRecord(**json.loads(row['record'])) for row in conn.execute('SELECT * FROM approvals')}
        return manager

    @staticmethod
    def _save(conn, manager, before):
        for rid,record in manager._records.items():
            if before.get(rid)==record: continue
            conn.execute('INSERT INTO approvals VALUES (?,?) ON CONFLICT(request_id) DO UPDATE SET record=excluded.record',(rid,canonical(asdict(record))))
            event={'PENDING':'APPROVAL_REQUESTED','APPROVED':'APPROVAL_GRANTED','REJECTED':'APPROVAL_REJECTED','EXPIRED':'APPROVAL_EXPIRED','CONSUMED':'APPROVAL_CONSUMED'}[record.status]
            actor=record.approver_id if record.status in {'APPROVED','REJECTED'} else ('executor-sira' if record.status=='CONSUMED' else (record.requester_id if record.status=='PENDING' else 'system'))
            AuditLogger.append(conn,event,actor,asdict(record))

    def _run(self, method, *args):
        try:
            with self.db.transaction() as conn:
                AuditLogger.require_valid(conn)
                self.policy.refs.validate_security_configuration()
                manager=self._load(conn); before=dict(manager._records)
                # Refresh expired records before operations, including rejected attempts.
                for rid in before: manager.get(rid)
                try:
                    result=getattr(manager,method)(*args)
                except (PermissionError,ValueError,KeyError) as exc:
                    self._save(conn,manager,before)
                    AuditLogger.append(conn,'APPROVAL_OPERATION_DENIED','backend',{'operation':method,'reason':type(exc).__name__, 'incident_id':args[0] if method=='request' else None, 'request_id':args[0] if method!='request' else None, 'actor_id':args[1] if method in {'approve','reject'} else (args[2] if method=='request' else None)})
                    error=exc
                else:
                    self._save(conn,manager,before); error=None
            if error is not None: raise error
            return result
        except Exception:
            raise

    def request(self, incident_id, proposal, requester_id='agent-sira'):
        return self._run('request',incident_id,proposal,requester_id)
    def get(self, request_id): return self._run('get',request_id)
    def approve(self,request_id,actor_id,justification): return self._run('approve',request_id,actor_id,justification)
    def reject(self,request_id,actor_id,justification): return self._run('reject',request_id,actor_id,justification)
    def consume(self,*args,**kwargs): raise PermissionError('Persistent grants can only be consumed inside the simulator transaction')
