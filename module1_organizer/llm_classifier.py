from langchain_groq import ChatGroq
from langchain_core.messages import HumanMessage, SystemMessage
import os, re, json
from dotenv import load_dotenv
load_dotenv()
CATEGORIES=['Documents','Images','Spreadsheets','Archives','Code','Other']
llm=ChatGroq(model='openai/gpt-oss-120b',api_key=os.getenv('GROQ_API_KEY'),temperature=0)
SYSTEM_PROMPT='''You are a file classifier. Return ONLY valid JSON with exactly two keys: category and filename. Category must be one of Documents, Images, Spreadsheets, Archives, Code, Other. Filename must be descriptive, max 5 words, no spaces, and keep the original extension.'''
_CODE_EXTS={'.py','.js','.ts','.tsx','.jsx','.ps1','.bat','.cmd','.sh','.bash','.html','.htm','.css','.scss','.sql','.ipynb','.java','.c','.h','.cpp','.go','.rs','.rb','.php','.yaml','.yml','.toml','.ini','.conf'}
_DOC_EXTS={'.pdf','.docx','.txt','.md','.rtf','.log'}
_SHEET_EXTS={'.xlsx','.xls','.csv','.tsv'}
_ARCHIVE_EXTS={'.zip','.tar','.gz','.7z','.rar'}
def semantic_category(info):
    ext=str(info.get('ext','')).lower()
    if ext in _CODE_EXTS:return 'Code'
    if ext in _DOC_EXTS:return 'Documents'
    if ext in _SHEET_EXTS:return 'Spreadsheets'
    if ext in _ARCHIVE_EXTS:return 'Archives'
    if ext in {'.jpg','.jpeg','.png','.gif','.webp','.bmp','.svg'}:return 'Images'
    text=str(info.get('text','')).lower()
    if any(x in text for x in ('<html','<!doctype html','function ','import ','def ','#!/bin/','select * from','api_key','password =')):return 'Code'
    if any(x in text for x in (',','\t')) and '\n' in text:return 'Spreadsheets'
    return 'Documents' if text.strip() else 'Other'
def _filename(info,category):
    ext=str(info.get('ext','')); base=os.path.basename(str(info.get('path') or ''))
    stem=os.path.splitext(base)[0] or {'Code':'source-code','Documents':'document','Spreadsheets':'spreadsheet','Archives':'archive','Images':'image'}.get(category,'file')
    stem=re.sub(r'[^\w-]+','-',stem).strip('-')[:80] or 'file'
    return stem+ext
def classify_file(file_info:dict,rag_hint:str=None)->dict:
    category=semantic_category(file_info)
    fallback={'status':'fallback','category':category,'filename':_filename(file_info,category)}
    if not os.getenv('GROQ_API_KEY'):return fallback
    hint=f'\nRAG category hint: {rag_hint}' if rag_hint else ''
    prompt=f"Extension: {file_info.get('ext','')}{hint}\nContent: {str(file_info.get('text',''))[:1000]}"
    try:
        result=llm.invoke([SystemMessage(content=SYSTEM_PROMPT),HumanMessage(content=prompt)])
        raw=result.content.strip(); match=re.search(r'\{.*\}',raw,re.DOTALL); data=json.loads(match.group(0) if match else raw)
        cat=data.get('category'); cat=cat if cat in CATEGORIES else category
        fname=re.sub(r'[^\w\-.]','-',str(data.get('filename') or _filename(file_info,cat)))
        ext=str(file_info.get('ext',''))
        if ext and not fname.lower().endswith(ext.lower()):fname+=ext
        return {'status':'ok','category':cat,'filename':fname}
    except Exception as e:
        fallback['error']=str(e)
        return fallback
