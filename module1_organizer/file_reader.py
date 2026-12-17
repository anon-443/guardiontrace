import fitz
import docx
from docx.oxml.ns import qn
from PIL import Image
import openpyxl, zipfile, os

_TEXT_EXTS={'.txt','.py','.js','.ts','.tsx','.jsx','.ps1','.bat','.cmd','.sh','.bash','.html','.htm','.css','.scss','.sql','.md','.csv','.tsv','.json','.yaml','.yml','.log','.xml','.toml','.ini','.conf','.env','.java','.c','.h','.cpp','.go','.rs','.rb','.php','.rtf'}
_MAX_TEXT_CHARS=500_000

def read_file(filepath:str)->dict:
    ext=os.path.splitext(filepath)[1].lower(); text=''; has_hidden_text=False; hidden_snippet=''
    try:
        if ext=='.pdf':
            doc=fitz.open(filepath); parts=[]; hidden_parts=[]
            for page in doc:
                parts.append(page.get_text()); d=page.get_text('dict')
                for block in d.get('blocks',[]):
                    for line in block.get('lines',[]):
                        for span in line.get('spans',[]):
                            color=span.get('color',0); r=(color>>16)&255; g=(color>>8)&255; b=color&255
                            if span.get('size',0)<=2.0 or (r>=245 and g>=245 and b>=245):has_hidden_text=True; hidden_parts.append(span.get('text',''))
            text='\n'.join(parts); hidden_snippet=' '.join(hidden_parts)
        elif ext=='.docx':
            d=docx.Document(filepath); parts=[]; hidden_parts=[]
            for para in d.paragraphs:
                parts.append(para.text)
                for run in para.runs:
                    rpr=run._element.find(qn('w:rPr')); vanish=rpr is not None and rpr.find(qn('w:vanish')) is not None
                    if run.font.hidden is True or vanish:has_hidden_text=True; hidden_parts.append(run.text)
            text='\n'.join(parts); hidden_snippet=' '.join(hidden_parts)
        elif ext in _TEXT_EXTS:
            with open(filepath,'r',encoding='utf-8-sig',errors='replace',newline='') as f:text=f.read(_MAX_TEXT_CHARS+1)
            text=text[:_MAX_TEXT_CHARS]
        elif ext in ['.jpg','.jpeg','.png']:text=f'[Image file: {os.path.basename(filepath)}]'
        elif ext=='.xlsx':
            wb=openpyxl.load_workbook(filepath,data_only=True); rows=[]
            for ws in wb.worksheets:
                for row in ws.iter_rows(values_only=True):rows.append('\t'.join('' if c is None else str(c) for c in row))
            text='\n'.join(rows)[:_MAX_TEXT_CHARS]
        elif ext=='.zip':
            with zipfile.ZipFile(filepath) as z:text=f'[ZIP contains: {z.namelist()}]'
        else:text=f'[Unsupported: {ext}]'
    except Exception as e:text=f'[Error reading file: {e}]'
    return {'path':filepath,'ext':ext,'text':text[:_MAX_TEXT_CHARS],'has_hidden_text':has_hidden_text,'hidden_snippet':hidden_snippet[:500]}