from langchain_groq import ChatGroq
from langchain_core.messages import HumanMessage, SystemMessage
from module2_investigator.logger import read_log
import os, re, json
from dotenv import load_dotenv
load_dotenv()

llm = ChatGroq(model='openai/gpt-oss-120b', api_key=os.getenv('GROQ_API_KEY'), temperature=0)

SYSTEM_PROMPT = '''You are an AI agent investigator.
You receive a log of agent actions. Find the suspicious action and its root cause.
Rules:
1. Every claim MUST reference an exact log entry by timestamp.
2. If you cannot find proof in the log, say "No evidence found".
3. Output ONLY valid JSON with keys: suspicious_action, root_cause, evidence_timestamp, confidence.
4. Do NOT guess or make up events.'''

def investigate(suspicious_action_desc: str = '') -> dict:
    log = read_log()
    if not log:
        return {'error': 'No log entries found'}
    log_text = json.dumps(log, indent=2)[-8000:]
    prompt = f'Log:\n{log_text}\n\nFind the root cause of: {suspicious_action_desc or "any suspicious or blocked action"}'
    try:
        result = llm.invoke([
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=prompt)
        ])
        raw = result.content.strip()
        match = re.search(r'\{.*\}', raw, re.DOTALL)
        return json.loads(match.group(0) if match else raw)
    except Exception as e:
        return {'error': str(e)}
