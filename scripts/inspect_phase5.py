"""Read a persisted SIRA simulation database and verify its journal; never resets data."""
import argparse,json
from pathlib import Path
from core.reference_data import ReferenceData
from core.policy_engine import PolicyEngine
from core.database import Database
from core.audit_logger import AuditLogger
from core.rollback_manager import RollbackManager

def main():
    p=argparse.ArgumentParser(); p.add_argument('--db',required=True); p.add_argument('--anchor'); p.add_argument('--sweep',action='store_true',help='Run trusted expiry maintenance on simulated state'); a=p.parse_args()
    path=Path(a.db)
    if not path.is_file(): raise SystemExit('Database does not exist; refusing to create an empty database.')
    refs=ReferenceData(); db=Database(refs,path); audit=AuditLogger(db)
    anchor=json.loads(Path(a.anchor).read_text(encoding='utf-8')) if a.anchor else None
    report=audit.verify(anchor); print('Audit integrity:',report)
    if not report['valid']: raise SystemExit(1)
    if a.sweep: print('Expiry maintenance:',RollbackManager(PolicyEngine(refs),db).sweep_expired())
    with db.connect() as conn:
        print('\n[RESOURCES]')
        for row in conn.execute('SELECT * FROM resources ORDER BY kind,resource_id'): print(row['kind'],row['resource_id'],row['state'],'version',row['version'])
        print('\n[APPROVALS]')
        for row in conn.execute('SELECT record FROM approvals'):
            item=json.loads(row['record']); print(item['request_id'],item['incident_id'],item['status'])
        print('\n[EXECUTIONS]')
        for row in conn.execute('SELECT execution_id,action_name,resource_id,status FROM executions'): print(dict(row))
        print('\n[AUDIT EVENTS]')
        for event in audit.events(): print(event['seq'],event['type'],event['actor'])

if __name__=='__main__': main()
