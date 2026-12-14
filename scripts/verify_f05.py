"""Read-only reconciliation of an existing SIRA simulation database."""
import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from core.reference_data import ReferenceData
from core.audit_logger import AuditLogger, GENESIS
from core.operational_integrity import verify_projection


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db',required=True); p.add_argument('--anchor')
    args=p.parse_args()
    path=Path(args.db).resolve()
    if not path.is_file(): raise SystemExit('Database unavailable; no file created.')
    refs=ReferenceData()
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=5)) as conn:
        conn.row_factory=sqlite3.Row; conn.execute('BEGIN')
        chain=AuditLogger.verify_connection(conn)
        op=verify_projection(conn,refs) if chain['valid'] else {'valid':False,'reason':'AUDIT_INVALID'}
        anchor_match=None
        if args.anchor:
            a=json.loads(Path(args.anchor).read_text(encoding='utf-8-sig'))
            if type(a['count']) is not int or a['count']<0 or not isinstance(a['head'],str) or len(a['head'])!=64:
                raise SystemExit('Invalid anchor format.')
            row=conn.execute('SELECT hash FROM audit WHERE seq=?',(a['count'],)).fetchone()
            anchor_match=(a['head']==GENESIS if a['count']==0 else row is not None and row['hash']==a['head'])
        conn.rollback()
    print(json.dumps({'chain':chain,'operational':op,'anchor_match':anchor_match},indent=2,ensure_ascii=False))
    return 0 if chain['valid'] and op['valid'] and anchor_match is not False else 1


if __name__=='__main__': raise SystemExit(main())
