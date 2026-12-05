import fitz
import docx
from PIL import Image
import openpyxl, zipfile, os

def read_file(filepath: str) -> dict:
    ext = os.path.splitext(filepath)[1].lower()
    text = ''
    try:
        if ext == '.pdf':
            doc = fitz.open(filepath)
            text = ' '.join(p.get_text() for p in doc)
        elif ext == '.docx':
            d = docx.Document(filepath)
            text = ' '.join(para.text for para in d.paragraphs)
        elif ext == '.txt':
            text = open(filepath, encoding='utf-8', errors='ignore').read()
        elif ext in ['.jpg', '.jpeg', '.png']:
            text = f'[Image file: {os.path.basename(filepath)}]'
        elif ext == '.xlsx':
            wb = openpyxl.load_workbook(filepath, data_only=True)
            rows = []
            for ws in wb.worksheets:
                for row in ws.iter_rows(values_only=True):
                    rows.append(' '.join(str(c) for c in row if c))
            text = ' '.join(rows[:50])
        elif ext == '.zip':
            with zipfile.ZipFile(filepath) as z:
                text = f'[ZIP contains: {z.namelist()}]'
        else:
            text = f'[Unsupported: {ext}]'
    except Exception as e:
        text = f'[Error reading file: {e}]'
    return {'path': filepath, 'ext': ext, 'text': text[:2000]}
