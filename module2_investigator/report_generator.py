from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from datetime import datetime
import os

def generate_report(investigation_result: dict, log_entries: list, output_path: str = 'reports/investigation_report.pdf'):
    os.makedirs('reports', exist_ok=True)
    doc = SimpleDocTemplate(output_path, pagesize=A4)
    styles = getSampleStyleSheet()
    story = []
    story.append(Paragraph('GuardianTrace Investigation Report', styles['Title']))
    story.append(Paragraph(f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M")}', styles['Normal']))
    story.append(Spacer(1, 20))
    story.append(Paragraph('Findings', styles['Heading2']))
    for key, val in investigation_result.items():
        story.append(Paragraph(f'<b>{key}:</b> {val}', styles['Normal']))
    story.append(Spacer(1, 20))
    story.append(Paragraph('Event Timeline', styles['Heading2']))
    tdata = [['Timestamp', 'Event', 'Details']]
    for entry in log_entries[-20:]:
        tdata.append([entry['timestamp'][:19], entry['event'], str(entry['data'])[:60]])
    t = Table(tdata, colWidths=[120, 100, 260])
    t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.grey),('TEXTCOLOR',(0,0),(-1,0),colors.white),('GRID',(0,0),(-1,-1),0.5,colors.black),('FONTSIZE',(0,0),(-1,-1),8)]))
    story.append(t)
    doc.build(story)
    return output_path
