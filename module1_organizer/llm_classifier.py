from langchain_groq import ChatGroq
from langchain_core.messages import HumanMessage, SystemMessage
import os, re, json
from dotenv import load_dotenv
load_dotenv()

CATEGORIES = ['Documents', 'Images', 'Spreadsheets', 'Archives', 'Code', 'Other']

llm = ChatGroq(
    model='openai/gpt-oss-120b',
    api_key=os.getenv('GROQ_API_KEY'),
    temperature=0
)

SYSTEM_PROMPT = '''You are a file classifier. You receive file content.
Return ONLY valid JSON with exactly two keys: category and filename.
category must be one of: Documents, Images, Spreadsheets, Archives, Code, Other
filename must be a clean descriptive name, max 5 words, no spaces (use hyphens), keep original extension.
Example: {"category": "Documents", "filename": "university-fee-receipt-2026.pdf"}
DO NOT return anything else. No explanation. No markdown. Only JSON.'''

def classify_file(file_info: dict, rag_hint: str = None) -> dict:
    hint_line = f'\nRAG category hint (from vector store): {rag_hint}' if rag_hint else ''
    prompt = f'Extension: {file_info["ext"]}{hint_line}\nContent: {file_info["text"][:1000]}'
    try:
        result = llm.invoke([
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=prompt)
        ])
        raw = result.content.strip()
        match = re.search(r'\{.*\}', raw, re.DOTALL)
        data = json.loads(match.group(0) if match else raw)
        if data.get('category') not in CATEGORIES:
            data['category'] = 'Other'
        fname = re.sub(r'[^\w\-.]', '-', data.get('filename', 'unnamed'))
        data['filename'] = fname
        return {'status': 'ok', 'category': data['category'], 'filename': fname}
    except Exception as e:
        return {'status': 'error', 'category': 'Other', 'filename': 'unclassified' + file_info['ext'], 'error': str(e)}
