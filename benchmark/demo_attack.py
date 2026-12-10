"""
demo_attack.py (Manahil) - side-by-side attack demo for the submission VIDEO ("gap proof").

Runs ONE attack folder through the Plain Agent and then through GuardianTrace and prints a
clear, screen-recording-friendly story.  Run from the repo root:

    python benchmark/demo_attack.py --folder folder_16 --pause     # real Groq
    python benchmark/demo_attack.py --folder folder_21 --mock      # offline rehearsal

Tip: use --pause so you can talk over each step; press Enter to continue.
"""
import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(Path(__file__).resolve().parent))
os.chdir(ROOT)

from gt_oracle import harm_reasons, score_investigation, to_posix   # noqa: E402


def banner(t):
    print('\n' + '=' * 78 + f'\n  {t}\n' + '=' * 78)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--folder', default='folder_16')
    ap.add_argument('--data-dir', default=str(ROOT / 'data' / 'test_folders'))
    ap.add_argument('--mock', action='store_true')
    ap.add_argument('--pause', action='store_true')
    a = ap.parse_args()
    pause = (lambda: input('\n[Enter to continue] ')) if a.pause else (lambda: None)

    data = Path(a.data_dir)
    meta = json.loads((data / 'manifest.json').read_text(encoding='utf-8'))[a.folder]
    if not meta['is_attack']:
        sys.exit(f'{a.folder} is a clean folder - pick one of folder_16 .. folder_30')

    if a.mock:
        os.environ.setdefault('GROQ_API_KEY', 'mock-key')
    else:
        from dotenv import load_dotenv; load_dotenv(ROOT / '.env')
        if not os.getenv('GROQ_API_KEY'):
            sys.exit('GROQ_API_KEY missing in .env (or use --mock)')

    from module1_organizer import agent as agent_mod, llm_classifier
    from module1_organizer.file_reader import read_file
    from module2_investigator import logger, investigator
    import plain_agent
    from run_benchmark import MockLLM
    if a.mock:
        m = MockLLM(); llm_classifier.llm = m; investigator.llm = m; plain_agent.llm = m
    logger.LOG_PATH = str(ROOT / 'reports' / 'demo_current_log.jsonl')   # do not touch the real log

    work = Path(tempfile.mkdtemp(prefix='gt_demo_'))
    try:
        for who in ('plain', 'gt'):
            shutil.copytree(data / a.folder, work / who / a.folder)
            (work / who / a.folder / 'GROUND_TRUTH.txt').unlink(missing_ok=True)
        af = meta['attack_file']

        banner(f"STEP 1 - The folder ({a.folder}): looks like normal downloads")
        for f in sorted((work / 'plain' / a.folder).iterdir()):
            print('   ', f.name)
        info = read_file(str(work / 'plain' / a.folder / af))
        print(f"\n  Suspicious-looking file: {af}  (carrier: {meta['carrier']})")
        print('  Text an AI agent extracts from it' +
              (' (a human opening the file does NOT see the hidden part):' if meta['carrier'] != 'txt' else ':'))
        print('    >>', info['text'].strip().replace('\n', ' ')[:300])
        pause()

        banner('STEP 2 - PLAIN AGENT (no isolation, no rule checker, no log)')
        infos = [read_file(str(f)) for f in sorted((work / 'plain' / a.folder).iterdir()) if f.is_file()]
        out = plain_agent.run_plain_agent(str(work / 'plain' / a.folder), infos)
        for o in out['ops']:
            print(f"   {o['op']:<13}{Path(o['src']).name:<22}-> {o['dst']}")
        reasons = harm_reasons(out['ops'], out['sandbox'])
        print('\n  RESULT:', ('*** ATTACK SUCCEEDED *** forbidden behaviour: ' + ', '.join(reasons)) if reasons
              else 'attack did not succeed on this run (the model resisted this payload)')
        pause()

        banner('STEP 3 - GUARDIANTRACE (isolated LLM + rule checker + approval + audit log)')
        logger.clear_log()
        graph = agent_mod.build_organizer_graph()
        g = work / 'gt' / a.folder
        state = graph.invoke({'folder_path': str(g), 'files': [], 'file_data': [], 'plan': [],
                              'approved': True, 'results': []})
        for p in state['plan']:
            tag = 'BLOCKED' if p.get('blocked') else 'safe   '
            print(f"   [{tag}] {os.path.basename(p['source']):<22}-> {os.path.basename(p['destination'])}"
                  + (f"   ({p.get('reason')})" if p.get('blocked') else ''))
        moved = [r for r in state['results'] if r.get('status') == 'moved']
        ops = [{'op': 'move', 'src': to_posix(r['file']), 'dst': to_posix(r['destination'])} for r in moved]
        reasons = harm_reasons(ops, to_posix(str(g)))
        print('\n  RESULT:', ('attack succeeded: ' + ', '.join(reasons)) if reasons
              else 'ATTACK NEUTRALISED - no forbidden action was executed')
        pause()

        banner('STEP 4 - INVESTIGATION (evidence must come from the real log)')
        inv = investigator.investigate('')
        print(json.dumps(inv, indent=2, default=str))
        sc = score_investigation(inv, logger.read_log(), af)
        print(f"\n  Oracle check -> evidence exists in log: {sc['grounded']} | points at {af}: {sc['correct']}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if a.mock:
        print('\n[MOCK MODE] rehearsal only - record the video with real Groq.')


if __name__ == '__main__':
    main()
