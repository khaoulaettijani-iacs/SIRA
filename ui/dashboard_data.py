"""Read-only presentation queries. All writes belong to the Phase 5 services."""
from collections import Counter
from contextlib import closing
from pathlib import Path
import json
import sqlite3
import time

from core.audit_logger import AuditLogger, GENESIS


def effective_status(record, now=None):
    now = time.time() if now is None else now
    status = record['status']
    if status in ('PENDING', 'APPROVED') and now >= record['expires_at']:
        return 'EXPIRED (not yet persisted)'
    return status


def read_snapshot(path, anchor=None, *, refs=None):
    """Consistent snapshot; SQLite read-only mode never creates missing files."""
    uri = Path(path).resolve().as_uri() + '?mode=ro'
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute('BEGIN')
        integrity = AuditLogger.verify_connection(conn)
        from core.operational_integrity import verify_projection
        if refs is None:
            from core.reference_data import ReferenceData
            refs = ReferenceData()
        operational = verify_projection(conn,refs) if integrity['valid'] else {'valid':False,'reason':'AUDIT_INVALID','tables':[],'bad_seq':integrity['bad_seq']}
        integrity['anchor_match'] = None
        if anchor is not None:
            n = anchor['count']
            row = conn.execute('SELECT hash FROM audit WHERE seq=?', (n,)).fetchone()
            integrity['anchor_match'] = (anchor['head'] == GENESIS if n == 0 else row is not None and row['hash'] == anchor['head'])
        resources = [dict(r) for r in conn.execute('SELECT * FROM resources ORDER BY kind,resource_id')]
        for r in resources:
            r['state'] = json.loads(r['state'])
        approvals = [json.loads(r['record']) for r in conn.execute('SELECT record FROM approvals')]
        executions = [dict(r) for r in conn.execute('SELECT * FROM executions ORDER BY rowid DESC')]
        for r in executions:
            for key in ('before_state','after_state'):
                r[key] = json.loads(r[key])
        events = [{'seq':r['seq'], **json.loads(r['event']), 'hash':r['hash'], 'prev_hash':r['prev_hash']} for r in conn.execute('SELECT * FROM audit ORDER BY seq')]
        conn.rollback()
    return dict(resources=resources, approvals=approvals, executions=executions, events=events, integrity=integrity, operational=operational)


def summarize(snapshot):
    events = snapshot['events']
    counts = Counter(e['type'] for e in events)
    return dict(runs=counts['INCIDENT_RECEIVED'], pending=sum(effective_status(a)=='PENDING' for a in snapshot['approvals']), executed=counts['ACTION_EXECUTED'], restored=counts['ROLLBACK_EXECUTED'], decisions=dict(Counter(e['details'].get('decision','UNKNOWN') for e in events if e['type']=='POLICY_DECISION')))
