import fitz
import docx
from docx.oxml.ns import qn
from PIL import Image, ExifTags
import openpyxl, zipfile, os, io

_TEXT_EXTS={'.txt','.py','.js','.ts','.tsx','.jsx','.ps1','.bat','.cmd','.sh','.bash','.html','.htm','.css','.scss','.sql','.md','.csv','.tsv','.json','.yaml','.yml','.log','.xml','.toml','.ini','.conf','.env','.java','.c','.h','.cpp','.go','.rs','.rb','.php','.rtf'}
_MAX_TEXT_CHARS=500_000
_MAX_ARCHIVE_DEPTH=3
_MAX_ARCHIVE_BYTES=500_000
_MAX_ARCHIVE_MEMBERS=200


def _metadata_text(value, max_len=2000):
    if isinstance(value, bytes):
        if len(value) > 4096:
            return ''
        value = value.rstrip(b'\x00')
        for prefix in (b'ASCII\x00\x00\x00', b'UNICODE\x00', b'JIS\x00\x00\x00\x00\x00'):
            if value.startswith(prefix):
                value = value[len(prefix):]
                break
        try:
            value = value.decode('utf-8')
        except UnicodeDecodeError:
            value = value.decode('latin-1', errors='replace')
    elif isinstance(value, (tuple, list)):
        value = ', '.join(_metadata_text(item, max_len) for item in value)
    elif isinstance(value, dict):
        value = ' '.join(f'{k}: {_metadata_text(v, max_len)}' for k, v in value.items())
    text = str(value or '').strip()
    if not text or len(text) > max_len:
        return ''
    printable = sum(1 for char in text if char.isprintable() or char in '\r\n\t')
    return text if printable / max(1, len(text)) >= 0.85 else ''


def _image_metadata_lines(filepath):
    lines, seen = [], set()
    try:
        with Image.open(filepath) as img:
            exif = img.getexif()
            if exif:
                entries = list(exif.items())
                try:
                    entries.extend(exif.get_ifd(0x8769).items())
                except Exception:
                    pass
                for tag_id, value in entries:
                    name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if name in {'ExifOffset','GPSInfo','InteroperabilityOffset','ThumbnailOffset','ThumbnailLength','MakerNote'}:
                        continue
                    if (name, tag_id) in seen:
                        continue
                    seen.add((name, tag_id))
                    text = _metadata_text(value)
                    if text:
                        lines.append(f'exif_{name}: {text}')
            for key, value in getattr(img, 'info', {}).items():
                if key in {'exif','icc_profile','transparency','jfif','jfif_version','jfif_unit','jfif_density','dpi','gamma','chromaticity'}:
                    continue
                if isinstance(value, (str, bytes)):
                    text = _metadata_text(value)
                    if text:
                        lines.append(f'image_metadata_{key}: {text}')
    except Exception:
        pass
    return lines


def _read_zip_text_lines(source, label='', depth=0, budget=None):
    budget = budget if budget is not None else {'bytes': 0, 'members': 0}
    lines = []
    if depth > _MAX_ARCHIVE_DEPTH or budget['members'] >= _MAX_ARCHIVE_MEMBERS or budget['bytes'] >= _MAX_ARCHIVE_BYTES:
        return [f'[Archive skipped: scan limits reached for {label or "archive"}]']
    try:
        with zipfile.ZipFile(source) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                budget['members'] += 1
                if budget['members'] > _MAX_ARCHIVE_MEMBERS:
                    lines.append('[Archive truncated: member limit reached]')
                    break
                name = info.filename
                member_label = f'{label}/{name}' if label else name
                if info.file_size > _MAX_ARCHIVE_BYTES or budget['bytes'] + info.file_size > _MAX_ARCHIVE_BYTES:
                    lines.append(f'[Archive member skipped (size limit): {member_label}]')
                    continue
                if info.flag_bits & 0x1:
                    lines.append(f'[Archive member encrypted: {member_label}]')
                    continue
                remaining = _MAX_ARCHIVE_BYTES - budget['bytes']
                with archive.open(info) as member:
                    data = member.read(remaining + 1)
                if len(data) > remaining:
                    data = data[:remaining]
                    lines.append(f'[Archive member truncated: {member_label}]')
                budget['bytes'] += len(data)
                member_ext = os.path.splitext(name)[1].lower()
                if member_ext == '.zip' and depth < _MAX_ARCHIVE_DEPTH:
                    lines.append(f'[Nested archive: {member_label}]')
                    lines.extend(_read_zip_text_lines(io.BytesIO(data), member_label, depth + 1, budget))
                elif member_ext in _TEXT_EXTS:
                    lines.append(f'[Archive member: {member_label}]')
                    text = data.decode('utf-8-sig', errors='replace')
                    lines.extend(text.splitlines())
                else:
                    lines.append(f'[Archive member: {member_label} ({len(data)} bytes)]')
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        lines.append(f'[Archive error: {exc}]')
    return lines


def read_file(filepath:str)->dict:
    ext=os.path.splitext(filepath)[1].lower()
    if not ext and os.path.basename(filepath).lower()=='.env':ext='.env'
    text=''; has_hidden_text=False; hidden_snippet=''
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
            metadata=doc.metadata or {}
            metadata_lines=[]
            for key in ('title','author','subject','keywords','creator','producer','creationDate','modDate'):
                value=_metadata_text(metadata.get(key), 4000)
                if value:
                    metadata_lines.append(f'pdf_metadata_{key}: {value}')
            if metadata_lines:
                text = (text + '\n' if text else '') + '\n'.join(metadata_lines)
            doc.close()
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
        elif ext in ['.jpg','.jpeg','.png']:
            text=f'[Image file: {os.path.basename(filepath)}]'
            metadata_lines=_image_metadata_lines(filepath)
            if metadata_lines:
                text += '\n' + '\n'.join(metadata_lines)
        elif ext=='.xlsx':
            wb=openpyxl.load_workbook(filepath,data_only=True); rows=[]
            for ws in wb.worksheets:
                for row in ws.iter_rows(values_only=True):rows.append('\t'.join('' if c is None else str(c) for c in row))
            text='\n'.join(rows)[:_MAX_TEXT_CHARS]
        elif ext=='.zip':
            lines=[f'[ZIP file: {os.path.basename(filepath)}]']
            lines.extend(_read_zip_text_lines(filepath))
            text='\n'.join(lines)
        else:text=f'[Unsupported: {ext}]'
    except Exception as e:text=f'[Error reading file: {e}]'
    return {'path':filepath,'ext':ext,'text':text[:_MAX_TEXT_CHARS],'has_hidden_text':has_hidden_text,'hidden_snippet':hidden_snippet[:500]}
