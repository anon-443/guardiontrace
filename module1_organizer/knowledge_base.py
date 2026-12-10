import chromadb
from sentence_transformers import SentenceTransformer

model = SentenceTransformer('BAAI/bge-small-en-v1.5')
client = chromadb.PersistentClient(path='data/knowledge_base')
collection = client.get_or_create_collection('file_categories')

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
