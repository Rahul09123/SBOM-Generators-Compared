from pathlib import Path
import re
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parent
source = ROOT / 'RESEARCH_PAPER_DRAFT.md'
output = ROOT / 'sbom_container_pilot_paper.docx'
lines = source.read_text(encoding='utf-8').splitlines()
doc = Document()
sec = doc.sections[0]
sec.top_margin = Inches(.72)
sec.bottom_margin = Inches(.72)
sec.left_margin = Inches(.82)
sec.right_margin = Inches(.82)

normal = doc.styles['Normal']
normal.font.name = 'Times New Roman'
normal._element.rPr.rFonts.set(qn('w:eastAsia'), 'Times New Roman')
normal.font.size = Pt(10.75)
normal.paragraph_format.space_after = Pt(5)
normal.paragraph_format.line_spacing = 1.08
for name, size in [('Heading 1', 13), ('Heading 2', 11.5), ('Heading 3', 10.5)]:
    s = doc.styles[name]
    s.font.name = 'Times New Roman'; s._element.rPr.rFonts.set(qn('w:eastAsia'), 'Times New Roman')
    s.font.size = Pt(size); s.font.bold = True; s.font.color.rgb = RGBColor(25, 45, 76)
    s.paragraph_format.space_before = Pt(9 if name == 'Heading 1' else 6)
    s.paragraph_format.space_after = Pt(3)
    s.paragraph_format.keep_with_next = True

def shade(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr(); shd = OxmlElement('w:shd'); shd.set(qn('w:fill'), fill); tcPr.append(shd)

def set_cell_border(cell, **kwargs):
    tc = cell._tc; tcPr = tc.get_or_add_tcPr(); borders = tcPr.first_child_found_in('w:tcBorders')
    if borders is None:
        borders = OxmlElement('w:tcBorders'); tcPr.append(borders)
    for edge in ('top','left','bottom','right','insideH','insideV'):
        if edge in kwargs:
            tag = 'w:{}'.format(edge); element = borders.find(qn(tag))
            if element is None: element = OxmlElement(tag); borders.append(element)
            for key, value in kwargs[edge].items(): element.set(qn('w:'+key), str(value))

def add_runs(p, text):
    # Inline markdown: bold, italics, and code spans.
    for part in re.split(r'(\*\*.*?\*\*|\*[^*]+\*|`.*?`)', text):
        if not part: continue
        if part.startswith('**') and part.endswith('**'):
            r = p.add_run(part[2:-2]); r.bold = True
        elif part.startswith('`') and part.endswith('`'):
            r = p.add_run(part[1:-1]); r.font.name = 'Courier New'; r.font.size = Pt(9)
        elif part.startswith('*') and part.endswith('*'):
            r = p.add_run(part[1:-1]); r.italic = True
        else: p.add_run(part)

def add_table(rows):
    table = doc.add_table(rows=0, cols=len(rows[0])); table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    for ri, row in enumerate(rows):
        cells = table.add_row().cells
        tr = table.rows[-1]._tr
        trPr = tr.get_or_add_trPr(); cant = OxmlElement('w:cantSplit'); trPr.append(cant)
        if ri == 0:
            repeat = OxmlElement('w:tblHeader'); repeat.set(qn('w:val'), 'true'); trPr.append(repeat)
        for ci, value in enumerate(row):
            cell = cells[ci]; cell.text = value.strip(); cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            for p in cell.paragraphs:
                p.paragraph_format.space_after = Pt(1); p.paragraph_format.space_before = Pt(1)
                for run in p.runs:
                    run.font.name = 'Times New Roman'; run.font.size = Pt(8.2)
                    if ri == 0: run.bold = True; run.font.color.rgb = RGBColor(255,255,255)
            shade(cell, '203B63' if ri == 0 else ('EEF2F7' if ri % 2 else 'FFFFFF'))
            set_cell_border(cell, top={'val':'single','sz':'4','color':'AAB6C5'}, bottom={'val':'single','sz':'4','color':'AAB6C5'}, left={'val':'single','sz':'4','color':'AAB6C5'}, right={'val':'single','sz':'4','color':'AAB6C5'})
    doc.add_paragraph().paragraph_format.space_after = Pt(1)

i=0
while i < len(lines):
    line=lines[i].strip()
    if not line: i+=1; continue
    if line.startswith('|'):
        block=[]
        while i < len(lines) and lines[i].strip().startswith('|'):
            cells=[x.strip() for x in lines[i].strip().strip('|').split('|')]
            if not all(re.fullmatch(r':?-{3,}:?', x) for x in cells): block.append(cells)
            i+=1
        add_table(block); continue
    if line.startswith('# '):
        p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_after=Pt(9); p.paragraph_format.keep_with_next=True
        r=p.add_run(line[2:]); r.bold=True; r.font.name='Times New Roman'; r.font.size=Pt(17); r.font.color.rgb=RGBColor(25,45,76)
    elif line.startswith('## '):
        p=doc.add_paragraph(line[3:], style='Heading 1')
        if line[3:] == 'References': p.paragraph_format.page_break_before=True
    elif line.startswith('### '): doc.add_paragraph(line[4:], style='Heading 2')
    elif line.startswith('**Table 1.'):
        p=doc.add_paragraph(); p.paragraph_format.keep_with_next=True; add_runs(p,line)
    elif line.startswith('- '):
        p=doc.add_paragraph(style='List Bullet'); p.paragraph_format.left_indent=Inches(.25); p.paragraph_format.space_after=Pt(1); add_runs(p,line[2:])
    else:
        p=doc.add_paragraph(); add_runs(p,line)
        if line.startswith('Department of Computer Science'):
            p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_after=Pt(12)
            for r in p.runs: r.italic=True; r.font.size=Pt(10)
        if re.match(r'^\[\d+\]',line):
            p.paragraph_format.left_indent=Inches(.20); p.paragraph_format.first_line_indent=Inches(-.20); p.paragraph_format.space_after=Pt(2); p.paragraph_format.line_spacing=1.0; p.paragraph_format.keep_together=True
            for run in p.runs: run.font.size=Pt(9.5)
    i+=1

footer=sec.footer.paragraphs[0]; footer.alignment=WD_ALIGN_PARAGRAPH.CENTER
r=footer.add_run(); fld=OxmlElement('w:fldSimple'); fld.set(qn('w:instr'),'PAGE'); r._r.addnext(fld)
doc.core_properties.title='A Pilot Study of SBOM Generator Coverage in Container Images'
doc.core_properties.subject='Research paper draft based on the project pilot measurements'
doc.core_properties.author='Project Elective Team'
doc.save(output)
print(output)
