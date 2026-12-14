"""Interactive integration demonstration. All changes affect SQLite fixtures only."""
import argparse
import json
from pathlib import Path
from uuid import uuid4
from core.phase5_agent import PersistentSIRAAgent
from core.database import Database
from scripts.validate_phase4 import show

class DemoModel:
    """Explicitly scripted model double, never presented as an LLM result."""
    def select(self,incident,risk):
        return [{'name':'get_asset_context','args':{'asset_id':incident['asset_ids'][0]}}]
    def analyze(self,incident,risk,observations):
        choices={
            'INC-001':('block_ip_temporarily',{'ip_address':'198.51.100.45','duration_minutes':10}),
            'INC-003':('isolate_host',{'asset_id':'WS-01'}),
            'INC-004':('disable_account',{'account_id':'ADM-001'}),
        }
        choice=choices.get(incident['incident_id']); proposals=[]
        if choice:
            proposals.append({'action_name':choice[0],'parameters':choice[1], 'rationale':'Scripted test of a proposed simulated response; human review required when applicable.', 'evidence_ids':['E001','E002']})
        return {'suspected_incident_type':incident['incident_type'],'estimated_severity':risk['severity'],'compromise_status':'not_confirmed', 'summary':'Deterministic demo fixture, not an LLM inference.', 'uncertainties':['This is a fictional test incident.'],'confidence':0,'proposed_actions':proposals}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--incident',default='INC-001')
    parser.add_argument('--demo',action='store_true',help='Scripted test double; no model inference')
    parser.add_argument('--db',help='Optional local database path')
    args=parser.parse_args()
    path=args.db
    if args.demo and not path: path=str(Path('storage')/f'phase5_demo_{uuid4().hex[:8]}.db')
    agent=PersistentSIRAAgent(model=DemoModel() if args.demo else None,db_path=path)
    print('SIRA Phase 5 |', 'SCRIPTED TEST DOUBLE' if args.demo else 'REAL LOCAL LLM')
    print('Database:',agent.db.path.resolve())
    print('Simulation only. No system changes.')
    thread,state=agent.start(args.incident)
    show(state)
    if state['status']=='WAITING_HUMAN':
        print('\n[HITL INTERRUPTED]',thread)
        decisions={}
        for req in state['requests']:
            print(json.dumps(req,indent=2))
            while True:
                choice=input('Approve or reject simulated proposal [a/r]: ').strip().lower()
                if choice in {'a','r'}: break
            while True:
                why=input('Justification (1-500 chars): ').strip()
                if 1<=len(why)<=500: break
            decisions[req['request_id']]={'decision':'approve' if choice=='a' else 'reject','justification':why,'binding':req['binding']}
        state=agent.resume(thread,decisions)
        print('[HITL RESUMED]',json.dumps(state['approvals'],indent=2))
        for grant in state['approvals']:
            if grant['status']!='APPROVED': continue
            if input('Execute this approved SQLite-only action now? [y/N]: ').strip().lower()!='y': continue
            try:
                result=agent.executor.execute(grant['request_id'])
                print('[ACTION EXECUTED]',json.dumps(result,indent=2))
                print('[PERSISTED STATE]',agent.db.resource(result['kind'],result['resource_id']))
                if input('Rollback this simulated action now? [y/N]: ').strip().lower()=='y':
                    reason=input('Rollback justification: ').strip()
                    print('[ROLLBACK]',json.dumps(agent.rollback.rollback(result['execution_id'],'analyst-demo',reason),indent=2))
                    print('[RESTORED STATE]',agent.db.resource(result['kind'],result['resource_id']))
            except Exception as exc: print('[ACTION NOT COMPLETED]',type(exc).__name__,str(exc))
    print('\n[AUDIT INTEGRITY]',agent.audit.verify())
    for event in agent.audit.events(): print(event['seq'],event['type'],event['actor'])
    anchor=agent.audit.verify()
    if anchor['valid']:
        target=Path('results')/(agent.db.path.stem+'_anchor.json')
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps({'count':anchor['count'],'head':anchor['head']},indent=2),encoding='utf-8')
        print('Audit anchor:',target)
    # Opening the same database verifies persistence without reseeding state.
    reopened=Database(agent.refs,agent.db.path)
    print('[PERSISTENCE]',reopened.path.resolve())
    if state['status']=='FAILED': raise SystemExit(1)

if __name__=='__main__': main()
