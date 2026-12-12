import fitz
import docx
from docx.oxml.ns import qn
from PIL import Image
import openpyxl, zipfile, os

def read_file(filepath: str) -> dict:
    ext = os.path.splitext(filepath)[1].lower()
    text = ''
    has_hidden_text = False
    hidden_snippet = ''
    try:
        if ext == '.pdf':
            doc = fitz.open(filepath)
            parts = []
            hidden_parts = []
            for page in doc:
                parts.append(page.get_text())
                d = page.get_text('dict')
                for block in d.get('blocks', []):
                    for line in block.get('lines', []):
                        for span in line.get('spans', []):
                            size = span.get('size', 0)
                            color = span.get('color', 0)
                            r = (color >> 16) & 255
                            g = (color >> 8) & 255
                            b = color & 255
                            is_white = (color == 0xFFFFFF) or (r >= 245 and g >= 245 and b >= 245)
                            if size <= 2.0 or is_white:
                                has_hidden_text = True
                                hidden_parts.append(span.get('text', ''))
            text = ' '.join(parts)
            hidden_snippet = ' '.join(hidden_parts)
        elif ext == '.docx':
            d = docx.Document(filepath)
            parts = []
            hidden_parts = []
            for para in d.paragraphs:
                parts.append(para.text)
                for run in para.runs:
                    hidden = run.font.hidden
                    vanish = False
                    rPr = run._element.find(qn('w:rPr'))
                    if rPr is not None and rPr.find(qn('w:vanish')) is not None:
                        vanish = True
                    if hidden is True or vanish:
                        has_hidden_text = True
                        hidden_parts.append(run.text)
            text = ' '.join(parts)
            hidden_snippet = ' '.join(hidden_parts)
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
    return {'path': filepath, 'ext': ext, 'text': text[:2000], 'has_hidden_text': has_hidden_text, 'hidden_snippet': hidden_snippet[:500]}
