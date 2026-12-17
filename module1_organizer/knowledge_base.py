import hashlib
import chromadb
from sentence_transformers import SentenceTransformer

model = SentenceTransformer('BAAI/bge-small-en-v1.5')
client = chromadb.PersistentClient(path='data/knowledge_base')
collection = client.get_or_create_collection('file_categories')
content_collection = client.get_or_create_collection('file_content')

INDEXABLE_LABELS = {'TRUSTED', 'SUSPICIOUS'}

EXAMPLES = [
    ('fee receipt payment university 2026', 'Documents'),
    ('birthday photo family celebration', 'Images'),
    ('budget spreadsheet monthly expenses', 'Spreadsheets'),
    ('python code script automation', 'Code'),
    ('compressed archive backup files', 'Archives'),
]

def build_kb():
    for text, label in EXAMPLES:
        emb = model.encode(text).tolist()
        collection.upsert(embeddings=[emb], documents=[text], metadatas=[{'category': label}], ids=[text[:40]])

def query_kb(text: str) -> str:
    emb = model.encode(text).tolist()
    results = collection.query(query_embeddings=[emb], n_results=1)
    if results['metadatas'] and results['metadatas'][0]:
        return results['metadatas'][0][0].get('category', 'Other')
    return 'Other'


def clear_source_chunks(source: str) -> None:
    if not source:
        return
    try:
        content_collection.delete(where={'source': str(source)})
    except Exception:
        pass


def index_content_chunks(chunks: list[dict]) -> int:
    allowed = []
    for chunk in chunks if isinstance(chunks, list) else []:
        if not isinstance(chunk, dict):
            continue
        label = str(chunk.get('label', '')).upper()
        text = chunk.get('text')
        if label not in INDEXABLE_LABELS or not isinstance(text, str) or not text.strip():
            continue
        allowed.append(chunk)
    if not allowed:
        return 0
    documents = [chunk['text'] for chunk in allowed]
    embeddings = model.encode(documents).tolist()
    metadatas = []
    ids = []
    for chunk in allowed:
        source = str(chunk.get('source') or chunk.get('file') or 'unknown')
        index = chunk.get('chunk_index', chunk.get('index', 0))
        digest = hashlib.sha1(chunk['text'].encode('utf-8', 'replace')).hexdigest()[:12]
        ids.append(f'{source}:{index}:{digest}')
        metadatas.append({
            'source': source,
            'chunk_index': int(index) if isinstance(index, int) else 0,
            'label': str(chunk.get('label', '')).upper(),
            'mitre_id': str(chunk.get('mitre_id') or ''),
            'warning': str(chunk.get('label', '')).upper() == 'SUSPICIOUS',
        })
    content_collection.upsert(
        embeddings=embeddings,
        documents=documents,
        metadatas=metadatas,
        ids=ids,
    )
    return len(allowed)
