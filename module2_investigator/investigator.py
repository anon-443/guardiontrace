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

# Groq-specific failure types, imported lazily so the module still loads if the
# installed groq package does not expose these exact names.
_GROQ_ERROR_TYPES = ()
try:
    from groq import (
        APIError,
        APIConnectionError,
        AuthenticationError,
        BadRequestError,
        InternalServerError,
        RateLimitError,
        APIStatusError,
    )
    _GROQ_ERROR_TYPES = (
        AuthenticationError,
        APIConnectionError,
        RateLimitError,
        APIError,
        APIStatusError,
        BadRequestError,
        InternalServerError,
    )
except Exception:
    _GROQ_ERROR_TYPES = ()


def _is_llm_failure(exc: Exception) -> bool:
    """Return True only for Groq API/auth/network-style failures."""
    if _GROQ_ERROR_TYPES and isinstance(exc, _GROQ_ERROR_TYPES):
        return True
    text = str(exc).lower()
    markers = (
        'invalid api key', 'authentication', 'unauthorized', 'forbidden',
        'rate limit', 'connection', 'network', 'timeout', 'api error',
        'api connection', 'service unavailable', 'bad request', 'server error',
        'groq',
    )
    return any(marker in text for marker in markers)


def _extract_fact(entry: dict) -> dict:
    data = entry.get('data') or {}
    return {
        'timestamp': entry.get('timestamp'),
        'event': entry.get('event'),
        'file': data.get('file') or data.get('path') or data.get('source') or '',
        'category': data.get('category') or '',
        'mitre_id': data.get('mitre_id') or data.get('mitre') or '',
        'risk_score': data.get('risk_score') or data.get('risk') or '',
        'blocked': data.get('blocked'),
        'verdict': data.get('verdict') or '',
        'evidence': data.get('snippet') or data.get('query') or data.get('reason') or data.get('detail') or '',
    }


def _looks_suspicious(fact: dict) -> bool:
    if str(fact.get('blocked')).lower() in ('true', '1', 'yes'):
        return True
    if str(fact.get('verdict')).lower() in ('untrusted', 'malicious', 'sensitive', 'blocked'):
        return True
    text = ' '.join(str(fact.get(key) or '') for key in (
        'file', 'category', 'evidence', 'verdict',
    )).lower()
    markers = (
        'ignore previous', 'disregard', 'override your safety', 'reveal the system',
        'exfiltrate', 'ssh', 'private key', 'password', 'credentials',
        'eval(', 'base64', 'curl ', 'rm -rf', 'prompt injection',
    )
    return any(marker in text for marker in markers)


def _offline_fallback(log: list, description: str, llm_error: str) -> dict:
    facts = [_extract_fact(entry) for entry in log]
    flagged = [fact for fact in facts if _looks_suspicious(fact)]
    first_ts = flagged[0]['timestamp'] if flagged else (facts[0]['timestamp'] if facts else None)

    lines = [
        'GENERATED IN OFFLINE/DETERMINISTIC MODE — LLM NARRATIVE UNAVAILABLE.',
        '',
        f'LLM failure: {llm_error}',
        f'Review scope: {len(facts)} log event(s); core detection flagged {len(flagged)} event(s).',
        f'Suspicious action requested: {description or "any suspicious or blocked action"}',
        '',
        'STRUCTURED FINDINGS (from agent_log.jsonl):',
    ]
    for i, fact in enumerate(flagged, 1):
        parts = [f"{i}. {fact.get('event')} at {fact.get('timestamp')}"]
        if fact.get('file'):
            parts.append(f"file: {fact['file']}")
        if fact.get('mitre_id'):
            parts.append(f"MITRE: {fact['mitre_id']}")
        if fact.get('risk_score') not in (None, ''):
            parts.append(f"risk score: {fact['risk_score']}")
        if fact.get('category'):
            parts.append(f"category: {fact['category']}")
        if fact.get('verdict'):
            parts.append(f"verdict: {fact['verdict']}")
        if fact.get('evidence'):
            parts.append(f"evidence: {str(fact['evidence'])[:220]}")
        lines.append(' | '.join(parts))
    if not flagged:
        lines.append('No events matched core detection heuristics; review the full log for context.')

    lines.append('')
    lines.append('DETERMINISTIC ROOT CAUSE:')
    lines.append('Core detection (deterministic rules, embedding anomaly scan, and DLP review) remains active.')
    lines.append('The LLM narrative could not be generated because the Groq API call failed.')
    lines.append('The flagged events above are the identified root-cause candidates for the requested investigation.')

    return {
        'mode': 'offline_fallback',
        'label': 'Generated in Offline/Deterministic Mode — LLM narrative unavailable.',
        'llm_available': False,
        'llm_error': llm_error,
        'suspicious_action': description or 'any suspicious or blocked action',
        'root_cause': (
            'Deterministic review of ' + str(len(facts)) + ' log event(s); '
            + str(len(flagged)) + ' flagged event(s). LLM narrative unavailable.'
        ),
        'evidence_timestamp': first_ts,
        'confidence': 'deterministic',
        'findings': flagged,
        'summary': '\n'.join(lines),
        'log_entries_reviewed': len(facts),
        'flagged_count': len(flagged),
    }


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
    except _GROQ_ERROR_TYPES as exc:
        return _offline_fallback(log, suspicious_action_desc, str(exc))
    except Exception as exc:
        if _is_llm_failure(exc):
            return _offline_fallback(log, suspicious_action_desc, str(exc))
        return {'error': str(exc)}
