"""Tamper-evident, application-level append-only event log."""
import json
from datetime import datetime, timezone
from core.approval_manager import canonical, digest

GENESIS = '0'*64

class AuditLogger:
    def __init__(self, db): self.db=db

    @staticmethod
    def verify_connection(conn):
        prev, expected = GENESIS, 1
        for row in conn.execute('SELECT seq,event,prev_hash,hash FROM audit ORDER BY seq'):
            try:
                event=json.loads(row['event'])
                valid=(row['seq']==expected and row['prev_hash']==prev and row['event']==canonical(event)
                       and row['hash']==digest({'seq':expected,'prev_hash':prev,'event':event}))
            except (TypeError,ValueError): valid=False
            if not valid: return {'valid':False,'count':expected-1,'head':prev,'bad_seq':row['seq']}
            prev=row['hash']; expected+=1
        return {'valid':True,'count':expected-1,'head':prev,'bad_seq':None}

    @staticmethod
    def require_valid(conn):
        if not AuditLogger.verify_connection(conn)['valid']:
            raise RuntimeError('Audit integrity check failed; no mutation permitted')

    @staticmethod
    def append(conn, event_type, actor, details):
        # Caller owns transaction. Never call from a separate connection during a mutation.
        row=conn.execute('SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        seq,prev=(row['seq']+1,row['hash']) if row else (1,GENESIS)
        event={'timestamp':datetime.now(timezone.utc).isoformat(),'type':event_type,'actor':actor,'details':details}
        h=digest({'seq':seq,'prev_hash':prev,'event':event})
        conn.execute('INSERT INTO audit VALUES (?,?,?,?)',(seq,canonical(event),prev,h))
        return h

    def record(self, event_type, actor, details):
        with self.db.transaction() as conn:
            self.db.require_consistent(conn)
            return self.append(conn,event_type,actor,details)

    def verify(self, anchor=None):
        with self.db.transaction() as conn:
            result=self.verify_connection(conn)
            if anchor is not None and result['valid']:
                n=anchor['count']; row=conn.execute('SELECT hash FROM audit WHERE seq=?',(n,)).fetchone()
                if n==0: match=anchor['head']==GENESIS
                else: match=row is not None and row['hash']==anchor['head']
                if not match: result.update(valid=False,anchor_mismatch=True)
            return result

    def events(self):
        with self.db.connect() as conn:
            return [{'seq':r['seq'],**json.loads(r['event']),'prev_hash':r['prev_hash'],'hash':r['hash']} for r in conn.execute('SELECT * FROM audit ORDER BY seq')]
