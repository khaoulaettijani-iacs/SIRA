"""Run the real local model; no mutations or approval consumption."""
import argparse
import json
import time
from pathlib import Path

from core.orchestrator import SIRAAgent


def show(result):
    print('Status:', result['status'])
    print('Risk:', json.dumps(result.get('risk', {}), ensure_ascii=False))
    print('LLM calls:', result['llm_calls'], '| Read attempts:', result['tool_attempts'], '| Dropped:', result['dropped_calls'])
    print('\n[READ OBSERVATIONS]')
    for item in result['observations']:
        print(json.dumps(item, ensure_ascii=False))
    print('\n[STRUCTURED ANALYSIS]')
    print(json.dumps(result.get('analysis', {}), indent=2, ensure_ascii=False))
    print('\n[POLICY DECISIONS]')
    for item in result['decisions']:
        print(item['proposal']['action_name'], '|', item['level'], '|', item['decision'], '|', item['rule_id'], '|', item['disposition'])
    if result.get('error'):
        print('Error:', result['error'])
    print('Trace:', ' -> '.join(result['trace']))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--incident', default='INC-001')
    parser.add_argument('--no-review', action='store_true', help='Exit at any pending review; in-memory state will be lost')
    args = parser.parse_args()
    agent = SIRAAgent()
    root = Path(__file__).resolve().parents[1]
    graph_path = root / 'results/phase4_graph.mmd'
    graph_path.parent.mkdir(exist_ok=True)
    graph_path.write_text(agent.graph.get_graph().draw_mermaid(), encoding='utf-8')
    print('SIRA - Phase 4: real local LLM and controlled LangGraph workflow')
    print('Model:', agent.refs.settings['llm']['model'])
    print('Incident:', args.incident)
    start = time.perf_counter()
    thread, result = agent.start(args.incident)
    print(f'Initial workflow elapsed: {time.perf_counter()-start:.2f}s (excludes human review)')
    show(result)
    if result['status']=='WAITING_HUMAN':
        print('\n[HITL INTERRUPTED] Thread:', thread)
        if args.no_review:
            print('Exiting without approval. Pending state is not persistent yet.')
        else:
            decisions = {}
            for req in result['requests']:
                print(json.dumps(req, indent=2, ensure_ascii=False))
                while True:
                    choice = input('Approve or reject this simulated proposal? [a/r]: ').strip().lower()
                    if choice in {'a','r'}:
                        break
                while True:
                    reason = input('Justification (1-500 chars): ').strip()
                    if 1<=len(reason)<=500:
                        break
                decisions[req['request_id']] = {'decision':'approve' if choice=='a' else 'reject', 'justification':reason,'binding':req['binding']}
            result = agent.resume(thread, decisions)
            print('\n[HITL RESUMED]')
            print(json.dumps(result['approvals'], indent=2, ensure_ascii=False))
            print('Final status:', result['status'])
            print('Trace:', ' -> '.join(result['trace']))
    print('\nNo simulated resource mutation or approval consumption performed.')
    print('Graph:', graph_path)
    if result['status']=='FAILED':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
