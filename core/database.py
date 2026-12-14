"""SQLite storage for fictional resources only; no network or OS actions."""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from core.approval_manager import canonical

ROOT = Path(__file__).resolve().parents[1]

SCHEMA = '''
CREATE TABLE IF NOT EXISTS resources (
 kind TEXT NOT NULL, resource_id TEXT NOT NULL, state TEXT NOT NULL,
 version INTEGER NOT NULL CHECK(version>=0), PRIMARY KEY(kind,resource_id));
CREATE TABLE IF NOT EXISTS approvals (
 request_id TEXT PRIMARY KEY, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS executions (
 execution_id TEXT PRIMARY KEY, request_id TEXT UNIQUE NOT NULL REFERENCES approvals(request_id),
 kind TEXT NOT NULL, resource_id TEXT NOT NULL, before_state TEXT NOT NULL,
 after_state TEXT NOT NULL, after_version INTEGER NOT NULL,
 incident_id TEXT NOT NULL, action_name TEXT NOT NULL, expires_at REAL,
 status TEXT NOT NULL CHECK(status IN ('EXECUTED','ROLLED_BACK','EXPIRED','CONFLICT')),
 FOREIGN KEY(kind,resource_id) REFERENCES resources(kind,resource_id));
CREATE TABLE IF NOT EXISTS audit (
 seq INTEGER PRIMARY KEY, event TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
 BEGIN SELECT RAISE(ABORT,'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
 BEGIN SELECT RAISE(ABORT,'audit is append-only'); END;
'''

class Database:
    def __init__(self, refs, path=None):
        from core.audit_logger import AuditLogger
        self.refs = refs
        self.path = Path(path) if path is not None else ROOT / refs.settings['audit']['database_path']
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(SCHEMA)
        with self.transaction() as conn:
            AuditLogger.require_valid(conn)
            if conn.execute('SELECT COUNT(*) FROM audit').fetchone()[0] == 0:
                if any(conn.execute('SELECT COUNT(*) FROM '+table).fetchone()[0] for table in ('resources','approvals','executions')):
                    raise RuntimeError('Missing audit initialization; existing state not reset')
                for kind, items, field in [('asset',refs.assets,'connected'),('account',refs.accounts,'enabled'),('ioc',refs.iocs,'blocked')]:
                    for key, obj in items.items():
                        conn.execute('INSERT INTO resources VALUES (?,?,?,0)', (kind,key,canonical({field:getattr(obj,field)})))
                from core.operational_integrity import baseline_rows
                AuditLogger.append(conn,'SIMULATOR_INITIALIZED','system',{'mode':'simulation','resources':baseline_rows(refs)})
            self.require_consistent(conn)

    def require_consistent(self, conn):
        from core.audit_logger import AuditLogger
        from core.operational_integrity import verify_projection, OperationalIntegrityError
        AuditLogger.require_valid(conn)
        report = verify_projection(conn, self.refs)
        if not report['valid']:
            raise OperationalIntegrityError('Operational reconciliation failed: '+report['reason'])
        return report

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys=ON')
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self):
        with self.connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    @staticmethod
    def load_resource(conn, kind, key):
        row = conn.execute('SELECT state,version FROM resources WHERE kind=? AND resource_id=?',(kind,key)).fetchone()
        if row is None:
            raise KeyError('Unknown simulated resource')
        return {'state':json.loads(row['state']), 'version':row['version']}

    def resource(self, kind, key):
        with self.connect() as conn:
            return self.load_resource(conn,kind,key)

    def execution(self, execution_id):
        with self.connect() as conn:
            row=conn.execute('SELECT * FROM executions WHERE execution_id=?',(execution_id,)).fetchone()
            if row is None: raise KeyError('Unknown execution')
            result=dict(row)
            for key in ('before_state','after_state'): result[key]=json.loads(result[key])
            return result
