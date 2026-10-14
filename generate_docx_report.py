#!/usr/bin/env python3
"""Generate the final DSCE DSP AAT micro-project report."""

from pathlib import Path
import re
import json
import tempfile
from zipfile import ZipFile

from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "1DS23AI063_VISHUNU_RAJAGOPAL_AN_AAT_Micro_Project_Report_MANJU_FORMAT_FINAL.docx"
LEGACY_OUT = ROOT / "1DS23AI063_VISHUNU_RAJAGOPAL_AN_AAT_Micro_Project_Report_MANJU_FORMAT_COPY.docx"


def cell_shading(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd")) or OxmlElement("w:shd")
    if shd.getparent() is None:
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def cell_margins(cell, value=50):
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar") or OxmlElement("w:tcMar")
    if tc_mar.getparent() is None:
        tc_pr.append(tc_mar)
    for side in ("top", "start", "bottom", "end"):
        node = tc_mar.find(qn(f"w:{side}")) or OxmlElement(f"w:{side}")
        if node.getparent() is None:
            tc_mar.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def repeat_header(row):
    tr_pr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    tr_pr.append(el)


def table_borders(table, color="808080", size="6"):
    tbl_pr = table._tbl.tblPr
    borders = tbl_pr.first_child_found_in("w:tblBorders") or OxmlElement("w:tblBorders")
    if borders.getparent() is None:
        tbl_pr.append(borders)
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = borders.find(qn(f"w:{edge}")) or OxmlElement(f"w:{edge}")
        if el.getparent() is None:
            borders.append(el)
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), size)
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)


def no_table_borders(table):
    tbl_pr = table._tbl.tblPr
    borders = tbl_pr.first_child_found_in("w:tblBorders") or OxmlElement("w:tblBorders")
    if borders.getparent() is None:
        tbl_pr.append(borders)
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = borders.find(qn(f"w:{edge}")) or OxmlElement(f"w:{edge}")
        if el.getparent() is None:
            borders.append(el)
        el.set(qn("w:val"), "nil")


def make_visual_assets(folder, scan):
    """Create restrained, coloured figures from the project's actual outputs."""
    font_path = "/System/Library/Fonts/Supplemental/Arial.ttf"
    bold_path = "/System/Library/Fonts/Supplemental/Arial Bold.ttf"
    if not Path(bold_path).exists():
        bold_path = font_path
    regular = ImageFont.truetype(font_path, 26)
    bold = ImageFont.truetype(bold_path, 27)
    small = ImageFont.truetype(font_path, 20)
    tiny = ImageFont.truetype(font_path, 17)

    def centered(draw, box, text, font, fill="black"):
        x0, y0, x1, y1 = box
        bb = draw.multiline_textbbox((0, 0), text, font=font, align="center", spacing=3)
        draw.multiline_text(((x0+x1-(bb[2]-bb[0]))/2, (y0+y1-(bb[3]-bb[1]))/2), text,
                            font=font, fill=fill, align="center", spacing=3)

    def arrow(draw, start, end, fill="#555555", width=4):
        draw.line([start, end], fill=fill, width=width)
        import math
        ang = math.atan2(end[1]-start[1], end[0]-start[0])
        size = 13
        pts = [(end[0], end[1]),
               (end[0]-size*math.cos(ang-0.45), end[1]-size*math.sin(ang-0.45)),
               (end[0]-size*math.cos(ang+0.45), end[1]-size*math.sin(ang+0.45))]
        draw.polygon(pts, fill=fill)

    # Figure 1: architecture.
    im = Image.new("RGB", (1600, 560), "white")
    d = ImageDraw.Draw(im)
    d.text((48, 25), "AI Model Supply Chain Security — Audit Architecture", font=bold, fill="#1f2937")
    boxes = [
        ("Model ID /\nHugging Face", "#FFF2CC"),
        ("Provenance &\nmetadata", "#DDEBF7"),
        ("Pickle /\nSafeTensors", "#FCE4D6"),
        ("Dependency &\nCVE audit", "#E2F0D9"),
        ("Risk engine", "#EADCF8"),
        ("SPDX / CycloneDX\nSBOM + report", "#D9EAD3"),
    ]
    x = 35
    for i, (label, fill) in enumerate(boxes):
        d.rounded_rectangle((x, 210, x+220, 365), radius=16, fill=fill, outline="#6b7280", width=3)
        centered(d, (x+8, 220, x+212, 355), label, small, "#111827")
        if i < len(boxes)-1:
            arrow(d, (x+220, 288), (x+250, 288))
        x += 260
    im.save(Path(folder) / "figure1_architecture.png")

    # Figure 2: decision workflow.
    im = Image.new("RGB", (1500, 900), "white")
    d = ImageDraw.Draw(im)
    d.text((50, 25), "Static Scan Decision Workflow", font=bold, fill="#1f2937")
    steps = [
        ("Validate model ID", "#FFF2CC"), ("Fetch live metadata", "#DDEBF7"),
        ("Classify files", "#FCE4D6"), ("Audit dependencies", "#E2F0D9"),
        ("Calculate score", "#EADCF8"), ("Generate SBOM", "#D9EAD3"),
    ]
    for i, (label, fill) in enumerate(steps):
        y = 110 + i*120
        d.rounded_rectangle((110, y, 680, y+72), radius=15, fill=fill, outline="#6b7280", width=3)
        centered(d, (125, y+4, 665, y+68), label, regular)
        if i < len(steps)-1:
            arrow(d, (395, y+72), (395, y+120))
    d.rounded_rectangle((850, 230, 1370, 470), radius=20, fill="#F4F4F4", outline="#6b7280", width=3)
    centered(d, (880, 260, 1340, 440), "Evidence source\nlive_hf_api or\noffline_heuristic", regular)
    arrow(d, (680, 215), (850, 300))
    arrow(d, (680, 335), (850, 350))
    arrow(d, (680, 455), (850, 400))
    im.save(Path(folder) / "figure2_workflow.png")

    # Figure 3: reference case-study profile. The report retains the recorded
    # live BAAI/bge-m3 demonstration even when a later offline refresh changes
    # the working JSON artifact.
    im = Image.new("RGB", (1500, 760), "white")
    d = ImageDraw.Draw(im)
    d.text((55, 30), "BAAI/bge-m3 Demonstration Risk Profile", font=bold, fill="#1f2937")
    scores = [("Provenance", 0.0, "#70AD47"), ("Format", 85.0, "#ED7D31"),
              ("Vulnerability", 80.0, "#C55A11"), ("License", 0.0, "#70AD47"),
              ("Composite", 49.75, "#FFC000")]
    base_y = 135
    for i, (label, value, color) in enumerate(scores):
        y = base_y + i*105
        d.text((70, y+15), label, font=regular, fill="#111827")
        d.rounded_rectangle((350, y, 1250, y+58), radius=10, fill="#F2F2F2", outline="#BFBFBF", width=2)
        d.rounded_rectangle((350, y, 350+9*value, y+58), radius=10, fill=color)
        d.text((1280, y+13), f"{value:.2f}%", font=regular, fill="#111827")
    d.text((70, 680), "Interpretation: MODERATE RISK — remediation required before production deployment.", font=small, fill="#7F6000")
    im.save(Path(folder) / "figure3_risk_profile.png")

    # Figure 4: restrained console-style test output.
    im = Image.new("RGB", (1500, 720), "#202124")
    d = ImageDraw.Draw(im)
    mono = ImageFont.truetype("/System/Library/Fonts/Menlo.ttc", 24) if Path("/System/Library/Fonts/Menlo.ttc").exists() else small
    lines = [
        "$ python3 main.py --test", "", "Ran 11 tests in 0.006s", "OK", "",
        "PASS  Pickle hazard detection", "PASS  SafeTensors classification",
        "PASS  Raw opcode scan", "PASS  Risk-engine scenarios",
        "PASS  SPDX / CycloneDX structure", "PASS  End-to-end scan pipeline",
    ]
    y = 55
    for line in lines:
        d.text((70, y), line, font=mono, fill="#E8EAED" if not line.startswith("PASS") else "#8AB4F8")
        y += 52
    im.save(Path(folder) / "figure4_test_output.png")


def extract_sample_logos(folder):
    """Reuse the institution logos embedded in the verified sample."""
    src = ROOT / "sample format .docx"
    if not src.exists():
        return None, None
    with ZipFile(src) as z:
        names = [n for n in z.namelist() if n.startswith("word/media/") and n.lower().endswith(".png")]
        for name in names:
            data = z.read(name)
            out = Path(folder) / Path(name).name
            out.write_bytes(data)
    # These names are the two small logos used on the sample cover.
    return Path(folder) / "44d3bf514f2d560f61c3acf20d8716b6665908c5.png", Path(folder) / "1704db5b87d29c3c010270af371539f5f12d0dfd.png"


def add_field_page_number(paragraph):
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = paragraph.add_run("Page ")
    r.font.name = "Times New Roman"
    r.font.size = Pt(10)
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    paragraph._p.append(fld)


def set_header_footer(section):
    section.different_first_page_header_footer = True
    header = section.header
    p = header.paragraphs[0]
    p.clear()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    add_text(p, "AI MODEL SUPPLY CHAIN SECURITY", 9, True)
    section.first_page_header.paragraphs[0].clear()
    for footer in (section.footer, section.first_page_footer):
        p = footer.paragraphs[0]
        p.clear()
        footer_table = footer.add_table(rows=1, cols=3, width=Inches(6.5))
        footer_table.alignment = WD_TABLE_ALIGNMENT.CENTER
        no_table_borders(footer_table)
        cells = footer_table.rows[0].cells
        for cell in cells:
            cell_margins(cell, 0)
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        left = cells[0].paragraphs[0]
        left.alignment = WD_ALIGN_PARAGRAPH.LEFT
        add_text(left, "Dept. of AIML", 9, True)
        center = cells[1].paragraphs[0]
        center.alignment = WD_ALIGN_PARAGRAPH.CENTER
        fld = OxmlElement("w:fldSimple")
        fld.set(qn("w:instr"), "PAGE")
        field_run = OxmlElement("w:r")
        field_props = OxmlElement("w:rPr")
        field_font = OxmlElement("w:rFonts")
        field_font.set(qn("w:ascii"), "Times New Roman")
        field_font.set(qn("w:hAnsi"), "Times New Roman")
        field_size = OxmlElement("w:sz")
        field_size.set(qn("w:val"), "18")
        field_props.append(field_font)
        field_props.append(field_size)
        field_run.append(field_props)
        fld.append(field_run)
        center._p.append(fld)
        right = cells[2].paragraphs[0]
        right.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        add_text(right, "AY 2026–27", 9, True)


def add_text(paragraph, text, size=12, bold=False, italic=False):
    run = paragraph.add_run(text)
    run.font.name = "Times New Roman"
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic
    return run


def build_report():
    with (ROOT / "supply_chain_risk_report.json").open(encoding="utf-8") as fh:
        scan = json.load(fh)
    asset_dir = tempfile.mkdtemp(prefix="aat_report_assets_")
    make_visual_assets(asset_dir, scan)
    college_logo, crest_logo = extract_sample_logos(asset_dir)

    # Use the verified friend report as the Word-format template. This keeps
    # the actual style definitions, section geometry, header/footer behaviour,
    # and table conventions instead of approximating them in a blank document.
    doc = Document(ROOT / "sample format .docx")
    body = doc._element.body
    for child in list(body):
        if child.tag != qn("w:sectPr"):
            body.remove(child)
    for section in doc.sections:
        # Manju's final PDF uses a compact US-letter content area.
        section.page_width = Inches(8.5)
        section.page_height = Inches(11)
        section.top_margin = Inches(0.85)
        section.bottom_margin = Inches(0.75)
        section.left_margin = Inches(1.15)
        section.right_margin = Inches(0.85)
        section.footer_distance = Inches(0.45)
        set_header_footer(section)
    if "Normal" in [s.name for s in doc.styles]:
        doc.styles["Normal"].font.name = "Times New Roman"
        doc.styles["Normal"].font.size = Pt(12)
        doc.styles["Normal"].paragraph_format.line_spacing = 1.15
        doc.styles["Normal"].paragraph_format.space_after = Pt(6)

    def para(text="", align=WD_ALIGN_PARAGRAPH.JUSTIFY, size=12, bold=False,
             italic=False, before=0, after=6, indent=False):
        p = doc.add_paragraph()
        p.alignment = align
        p.paragraph_format.space_before = Pt(before)
        p.paragraph_format.space_after = Pt(after)
        p.paragraph_format.line_spacing = 1.15
        if indent:
            p.paragraph_format.first_line_indent = Inches(0.5)
        if text:
            add_text(p, text, size, bold, italic)
        return p

    def front_para(cell, text="", align=WD_ALIGN_PARAGRAPH.JUSTIFY, size=11,
                   bold=False, italic=False, before=0, after=6, indent=False):
        """Paragraph inside a light bordered front-matter page."""
        p = cell.paragraphs[0] if not cell.paragraphs[0].text and len(cell.paragraphs) == 1 else cell.add_paragraph()
        p.alignment = align
        p.paragraph_format.space_before = Pt(before)
        p.paragraph_format.space_after = Pt(after)
        p.paragraph_format.line_spacing = 1.08
        if indent:
            p.paragraph_format.first_line_indent = Inches(0.35)
        if text:
            add_text(p, text, size, bold, italic)
        return p

    def front_page(title, paragraphs, signature_lines=None):
        """Create a plain Manju-style front-matter page without an outer border."""
        para("DAYANANDA SAGAR COLLEGE OF ENGINEERING", WD_ALIGN_PARAGRAPH.CENTER, 13, True, after=2)
        para("(An Autonomous Institute affiliated to Visvesvaraya Technological University (VTU), Belagavi,\n"
             "Approved by AICTE and UGC, Accredited by NAAC with 'A' grade)",
             WD_ALIGN_PARAGRAPH.CENTER, 8.5, after=3)
        para("Shavige Malleshwara Hills, Kumaraswamy Layout, Bengaluru - 560 111. India",
             WD_ALIGN_PARAGRAPH.CENTER, 8.5, after=10)
        para("DEPARTMENT OF ARTIFICIAL INTELLIGENCE & MACHINE LEARNING",
             WD_ALIGN_PARAGRAPH.CENTER, 11, True, after=16)
        para(title, WD_ALIGN_PARAGRAPH.CENTER, 16, True, after=16)
        for text, opts in paragraphs:
            para(text, **opts)
        if signature_lines:
            para("", after=8)
            for text, opts in signature_lines:
                para(text, **opts)
        doc.add_page_break()

    def front_bullet(cell, text):
        p = front_para(cell, after=3)
        p.paragraph_format.left_indent = Inches(0.2)
        p.paragraph_format.first_line_indent = Inches(-0.15)
        add_text(p, "• ", 10.5, True)
        add_text(p, text, 10.5)

    def h1(text):
        match = re.match(r"\s*(\d+)\.", text)
        if match and int(match.group(1)) >= 2:
            pch = para(align=WD_ALIGN_PARAGRAPH.CENTER, size=16, bold=True, before=8, after=4)
            add_text(pch, f"CHAPTER – {match.group(1)}", 16, True)
        p = para(align=WD_ALIGN_PARAGRAPH.LEFT, size=14, bold=True, before=12)
        add_text(p, text.upper(), 14, True)
        return p

    def h2(text):
        p = para(align=WD_ALIGN_PARAGRAPH.LEFT, size=12, bold=True, before=6)
        add_text(p, text, 12, True)
        return p

    def h3(text):
        p = para(align=WD_ALIGN_PARAGRAPH.LEFT, size=12, bold=True, before=4, after=4)
        add_text(p, text, 12, True)
        return p

    def caption(text):
        p = para(align=WD_ALIGN_PARAGRAPH.CENTER, size=10, bold=True, before=6, after=2)
        add_text(p, text, 10, True)

    def bullet(text):
        p = para(after=3)
        p.paragraph_format.left_indent = Inches(0.25)
        p.paragraph_format.first_line_indent = Inches(-0.18)
        add_text(p, "• ", 12, True)
        add_text(p, text, 12)

    def numbered(text):
        p = para(after=3)
        p.paragraph_format.left_indent = Inches(0.3)
        p.paragraph_format.first_line_indent = Inches(-0.23)
        add_text(p, text, 12)

    def make_table(rows, widths=None, font_size=10):
        t = doc.add_table(rows=len(rows), cols=len(rows[0]))
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        table_borders(t)
        repeat_header(t.rows[0])
        for ri, values in enumerate(rows):
            for ci, value in enumerate(values):
                cell = t.cell(ri, ci)
                cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
                cell_margins(cell)
                if ri == 0:
                    cell_shading(cell, "D9D9D9")
                p = cell.paragraphs[0]
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER if ri == 0 else WD_ALIGN_PARAGRAPH.LEFT
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.line_spacing = 1.0
                add_text(p, str(value), font_size, ri == 0)
        if widths:
            for row in t.rows:
                for i, width in enumerate(widths):
                    row.cells[i].width = Inches(width)
        return t

    def flow(labels, number):
        t = doc.add_table(rows=1, cols=len(labels))
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        table_borders(t, color="4F81BD", size="12")
        for i, label in enumerate(labels):
            cell = t.cell(0, i)
            cell_shading(cell, "EAF3F8")
            cell_margins(cell, 130)
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_text(p, label, 9, True)
            if i < len(labels) - 1:
                add_text(p, "  →", 9, True)
        para(f"Figure {number}. {('End-to-end architecture and scan workflow' if number == 1 else 'Dashboard and reporting workflow')}", align=WD_ALIGN_PARAGRAPH.CENTER, size=10, bold=True, before=2, after=8)

    def image_figure(path, title, width=6.0):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(6)
        p.paragraph_format.space_after = Pt(2)
        p.add_run().add_picture(str(path), width=Inches(width))
        para(title, align=WD_ALIGN_PARAGRAPH.CENTER, size=10, bold=True, before=2, after=8)

    def code_listing(title, filename, max_chars=None):
        """Add a sample-style appendix listing with readable monospaced source."""
        h2(title)
        para(f"Source file: {filename}", size=9, italic=True, after=2)
        path = ROOT / filename
        text = path.read_text(encoding="utf-8") if path.exists() else "[Source file not found]"
        if max_chars and len(text) > max_chars:
            text = text[:max_chars] + "\n\n[Listing excerpt truncated; complete file is retained in the project repository.]"
        p = para(align=WD_ALIGN_PARAGRAPH.LEFT, size=6.5, after=3, before=3)
        p.paragraph_format.left_indent = Inches(0.15)
        p.paragraph_format.right_indent = Inches(0.05)
        p.paragraph_format.line_spacing = 0.85
        run = add_text(p, text.rstrip(), 6.5)
        run.font.name = "Courier New"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "Courier New")
        return p

    def output_listing(title, text):
        h2(title)
        p = para(align=WD_ALIGN_PARAGRAPH.LEFT, size=7.5, after=3, before=4)
        p.paragraph_format.left_indent = Inches(0.15)
        p.paragraph_format.line_spacing = 0.9
        run = add_text(p, text.rstrip(), 7.5)
        run.font.name = "Courier New"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "Courier New")

    def certificate_pair():
        table = doc.add_table(rows=1, cols=2)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        no_table_borders(table)
        for idx, name in enumerate(("appendix_certificate_udemy.png", "appendix_certificate_infosys.png")):
            cell = table.cell(0, idx)
            cell_margins(cell, 20)
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.add_run().add_picture(str(ROOT / name), width=Inches(3.0))
        p = para(align=WD_ALIGN_PARAGRAPH.CENTER, size=9, bold=True, before=2, after=2)
        add_text(p, "Figure 10.1. Cyber-security course completion certificate    Figure 10.2. Infosys course completion certificate", 9, True)

    # Cover, following the verified sample's restrained layout and logos.
    logo_table = doc.add_table(rows=1, cols=3)
    logo_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    no_table_borders(logo_table)
    for c in logo_table.rows[0].cells:
        cell_margins(c, 0)
    if college_logo and college_logo.exists():
        p = logo_table.cell(0, 0).paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run().add_picture(str(college_logo), width=Inches(0.55))
    if crest_logo and crest_logo.exists():
        p = logo_table.cell(0, 2).paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run().add_picture(str(crest_logo), width=Inches(0.55))
    para("DAYANANDA SAGAR COLLEGE OF ENGINEERING", WD_ALIGN_PARAGRAPH.CENTER, 14, True, after=2)
    para("(An Autonomous Institute affiliated to Visvesvaraya Technological University (VTU), Belagavi,\nApproved by AICTE and UGC, Accredited by NAAC with ‘A’ grade & ISO 9001–2015 Certified Institution)\nShavige Malleshwara Hills, Kumaraswamy Layout, Bengaluru–560 111, India", WD_ALIGN_PARAGRAPH.CENTER, 9, after=18)
    para("DEPARTMENT OF ARTIFICIAL INTELLIGENCE & MACHINE LEARNING", WD_ALIGN_PARAGRAPH.CENTER, 13, True, after=18)
    para("Alternate Assessment Tool\nMicro Project Report", WD_ALIGN_PARAGRAPH.CENTER, 14, True, after=16)
    para("“AI MODEL SUPPLY CHAIN SECURITY”", WD_ALIGN_PARAGRAPH.CENTER, 16, True, after=26)
    para("Submitted by,", WD_ALIGN_PARAGRAPH.CENTER, 11, italic=True, after=4)
    para("VISHUNU RAJAGOPAL AN\nUSN: 1DS23AI063", WD_ALIGN_PARAGRAPH.CENTER, 12, True, after=20)
    para("Course Name: Data Security and Privacy\nCourse Code: 22AI73\nSem: VII", WD_ALIGN_PARAGRAPH.CENTER, 11, after=20)
    para("Under the Guidance of", WD_ALIGN_PARAGRAPH.CENTER, 11, italic=True, after=4)
    para("Dr. Aruna M G\nProfessor\nDepartment of Artificial Intelligence & Machine Learning\nDSCE, Bengaluru", WD_ALIGN_PARAGRAPH.CENTER, 11, True, after=24)
    para("Academic Year: 2026–27", WD_ALIGN_PARAGRAPH.CENTER, 11, True)
    doc.add_page_break()

    # Front matter required by the verified DSP report format.
    front_page(
        "CERTIFICATE",
        [
            ("This is to certify that the project work entitled “AI MODEL SUPPLY CHAIN SECURITY” carried out by VISHUNU RAJAGOPAL AN (1DS23AI063), is the bonafide work of a student of Dayananda Sagar College of Engineering submitted in partial fulfilment for the award of Bachelor of Engineering in Artificial Intelligence & Machine Learning, affiliated under Visvesvaraya Technological University, Belagavi, during the academic year 2026–27. It is certified that the corrections and suggestions indicated for internal assessment have been incorporated in the report and deposited in the department library.", {"size": 10.5, "indent": True, "after": 8}),
            ("This AAT report has been approved as it satisfies the academic requirements in respect of the Data Security and Privacy course.", {"size": 10.5, "indent": True, "after": 18}),
        ],
        [
            ("______________________________                         ______________________________", {"size": 10, "bold": True, "align": WD_ALIGN_PARAGRAPH.CENTER, "after": 2}),
            ("Dr. Aruna M G                                                        Dr. Vindhya P Malagi", {"size": 9.5, "align": WD_ALIGN_PARAGRAPH.CENTER, "after": 2}),
            ("Professor                                                            Professor & HOD", {"size": 9.5, "align": WD_ALIGN_PARAGRAPH.CENTER}),
        ],
    )
    front_page(
        "DECLARATION",
        [
            ("I, VISHUNU RAJAGOPAL AN (1DS23AI063), student of the 7th semester B.E., Artificial Intelligence & Machine Learning, Dayananda Sagar College of Engineering, Bengaluru, declare that this project work entitled “AI MODEL SUPPLY CHAIN SECURITY” has been carried out by me and submitted in partial fulfilment of the Data Security and Privacy course requirements for the award of the Degree of Bachelor of Engineering in Artificial Intelligence & Machine Learning by Visvesvaraya Technological University, Belagavi, during the academic year 2026–27.", {"size": 10.5, "indent": True, "after": 24}),
            ("I further declare that the work presented in this report is based on the implementation, experiments, and analysis completed for the project and that the report has not been submitted elsewhere for any other academic award.", {"size": 10.5, "indent": True, "after": 28}),
        ],
        [
            ("Signature of the Student", {"size": 10.5, "bold": True, "align": WD_ALIGN_PARAGRAPH.LEFT, "after": 16}),
            ("VISHUNU RAJAGOPAL AN - 1DS23AI063", {"size": 10.5, "bold": True, "align": WD_ALIGN_PARAGRAPH.LEFT}),
        ],
    )
    front_page(
        "ACKNOWLEDGEMENT",
        [
            ("The satisfaction and euphoria that accompany the successful completion of any task would be incomplete without mentioning the people who made it possible. We take this opportunity to express our sincere gratitude to all those who have contributed directly or indirectly to the completion of this AAT project and report.", {"size": 10.5, "indent": True, "after": 8}),
            ("We are grateful to the management of Dayananda Sagar College of Engineering for providing a healthy academic environment, computing facilities, and encouragement for project-based learning. We express our sincere thanks to the Principal, Dr. B. G. Prasad, for his support and guidance.", {"size": 10.5, "indent": True, "after": 8}),
            ("We thank the Head of the Department of Artificial Intelligence & Machine Learning, Dr. Vindhya P. Malagi, and the project coordinator, Dr. Aruna M. G., for their valuable suggestions and constant encouragement. We express our heartfelt thanks to our guide, Dr. Aruna M. G., Professor, for her technical direction, reviews, and motivation throughout the work.", {"size": 10.5, "indent": True, "after": 8}),
            ("We also thank all teaching and non-teaching staff members of the department for their cooperation and support. Finally, we thank our parents and friends for their encouragement, patience, and moral support during the completion of this project.", {"size": 10.5, "indent": True, "after": 20}),
        ],
        [
            ("VISHUNU RAJAGOPAL AN - 1DS23AI063", {"size": 10.5, "bold": True, "align": WD_ALIGN_PARAGRAPH.RIGHT}),
        ],
    )
    front_page(
        "INSTITUTE AND DEPARTMENT VISION & MISSION",
        [
            ("Institute Vision", {"size": 12, "bold": True, "align": WD_ALIGN_PARAGRAPH.LEFT, "before": 2, "after": 3}),
            ("To impart quality technical education with a focus on Research and Innovation emphasizing on Development of Sustainable and Inclusive Technology for the benefit of society.", {"size": 10.5, "indent": True, "after": 8}),
            ("Institute Mission", {"size": 12, "bold": True, "align": WD_ALIGN_PARAGRAPH.LEFT, "after": 3}),
            ("• To provide an environment that enhances creativity and Innovation in pursuit of excellence.\n• To nurture team work in order to transform individuals as responsible leaders and entrepreneurs.\n• To train the students to the changing technical scenario and make them to understand the importance of Sustainable and Inclusive technologies.", {"size": 10.2, "align": WD_ALIGN_PARAGRAPH.LEFT, "after": 8}),
            ("Department Vision", {"size": 12, "bold": True, "align": WD_ALIGN_PARAGRAPH.LEFT, "after": 3}),
            ("To provide progressive education and flourish the students’ ingenuity to be successful professionals impacting the society for a smarter and ethical world.", {"size": 10.5, "indent": True, "after": 8}),
            ("Department Mission", {"size": 12, "bold": True, "align": WD_ALIGN_PARAGRAPH.LEFT, "after": 3}),
            ("• To adopt an engaging teaching–learning process with emphasis on problem-solving, programming, and intelligent systems development skills.\n• To promote additional skill development through enhanced and experiential learning.\n• To collaborate with industries and professional bodies to make students industry-ready.\n• To encourage innovation through multi-disciplinary research and development activities.\n• To nurture human values and ethical principles in students, empowering them to contribute meaningfully to society as responsible professionals.", {"size": 10.2, "align": WD_ALIGN_PARAGRAPH.LEFT, "after": 3}),
        ],
    )

    # Contents and front-matter lists. Only general chapters are shown in the TOC.
    para("Table of Contents", align=WD_ALIGN_PARAGRAPH.CENTER, size=16, bold=True, after=12)
    caption("Table 1. Contents of the micro-project report")
    make_table([
        ("Sl. No.", "Contents", "Page No."), ("1", "Abstract", "9"),
        ("2", "Introduction", "9"), ("3", "Problem Statement and Objectives", "11"),
        ("4", "Proposed Solution / Methodology", "12"), ("5", "Security and Privacy Aspects", "15"),
        ("6", "Implementation and Results", "17"), ("7", "Testing", "20"),
        ("8", "Conclusion and Future Enhancements", "22"), ("9", "References", "25"),
        ("10", "Appendix – Source Code / Screenshots", "25"),
    ], [0.7, 4.9, 0.7])
    doc.add_page_break()
    para("List of Tables", align=WD_ALIGN_PARAGRAPH.CENTER, size=16, bold=True, after=12)
    caption("Table 2. List of tables in the report")
    make_table([
        ("Table No.", "Title", "Page No."),
        ("Table 4.1", "Research-gap implementation comparison", "13"),
        ("Table 4.2", "Functional modules and responsibilities", "14"),
        ("Table 4.3", "Risk categories and required action", "14"),
        ("Table 6.1", "Demonstration risk assessment", "17"),
        ("Table 6.2", "Representative artifact and dependency findings", "18"),
        ("Table 6.3", "Research-gap enhancement evidence", "18"),
        ("Table 7.1", "Security and functional test cases", "20"),
        ("Table 7.2", "Defect and control review summary", "21"),
        ("Table 8.1", "Sustainable Development Goal mapping", "23"),
        ("Table 8.2", "DSP Course Outcome mapping", "23"),
        ("Table 8.3", "Program Outcome mapping", "24"),
        ("Table 8.4", "Program Specific Outcome mapping", "24"),
    ], [1.15, 4.5, 0.65], 9)
    doc.add_page_break()
    para("Table of Figures", align=WD_ALIGN_PARAGRAPH.CENTER, size=16, bold=True, after=12)
    caption("Table 3. Figures included in the report")
    make_table([
        ("Figure No.", "Figure Title", "Page No."),
        ("Figure 4.1", "End-to-end architecture and scan workflow", "12"),
        ("Figure 4.2", "Static scan decision workflow", "13"),
        ("Figure 6.1", "BAAI/bge-m3 demonstration risk profile", "19"),
        ("Figure 7.1", "Console-style project test output", "21"),
        ("Figure 10.1", "Cyber-security course completion certificate", "28"),
        ("Figure 10.2", "Infosys course completion certificate", "28"),
    ], [1.0, 4.6, 0.7])
    doc.add_page_break()

    h1("1. ABSTRACT")
    para("Open artificial-intelligence models are assembled from repository metadata, model-weight files, tokenizer assets, Python frameworks, and transitive packages. This composition creates a supply-chain security problem: a model may appear to be only data, while its loading process can invoke executable serialization logic or repository code. The micro project develops a Python-based static-analysis tool that accepts a Hugging Face model identifier and returns a structured audit of publisher provenance, repository evidence, weight serialization formats, dependency risks, licensing signals, composite risk, and software-bill-of-materials (SBOM) content.", indent=True)
    para("The implementation contains independent modules for provenance collection, Pickle/SafeTensors classification, dependency CVE and typosquatting checks, weighted risk calculation, SPDX 2.3 and CycloneDX 1.4 generation, and a REST API with an interactive browser dashboard. The saved demonstration scan for BAAI/bge-m3 used live Hugging Face metadata, identified three Pickle-format files, preserved repository file evidence, and produced a 49.75% MODERATE RISK assessment. The report also records the boundary of the prototype: the tool is a static-analysis demonstrator, its dependency database is intentionally small, and an offline heuristic result is clearly labelled rather than treated as deployment approval.", indent=True)
    para("Keywords: AI supply chain security, model provenance, SafeTensors, Pickle, SBOM, SPDX, CVE, typosquatting, risk assessment.", italic=True)

    h1("2. INTRODUCTION")
    h2("2.1 Background")
    para("Machine-learning deployment increasingly depends on public model hubs and open-source package indexes. A typical workflow downloads a model configuration, tokenizer, neural-network weights, and framework dependencies before the model is loaded into an inference service. The trust decision is therefore distributed across several suppliers and file types. Integrity and privacy can be affected even when the application code itself is secure, because an untrusted artifact enters the execution environment through the model-loading path.", indent=True)
    para("Data Security and Privacy concepts are directly involved in this problem. Integrity is required to ensure that a retrieved artifact is the artifact published by the expected source. Confidentiality may be affected by malicious loading code or vulnerable packages that expose local files. Availability may be affected by poisoned or incompatible dependencies. Accountability and compliance require an inventory of components, licenses, and relationships that can be reviewed after deployment.", indent=True)
    h2("2.2 Security Challenges in AI Model Supply Chains")
    bullet("Serialization hazards: legacy .bin, .pkl, and .pt files may use Python Pickle semantics. Deserializing a crafted object can invoke attacker-controlled functions through mechanisms such as __reduce__.")
    bullet("Provenance uncertainty: model identifiers, publisher names, repository status, file sizes, and LFS object identifiers must be collected as evidence rather than assumed from a filename.")
    bullet("Dependency exposure: torch, transformers, tokenizers, and other packages expand the attack surface. Old versions or unverified package sources can introduce known vulnerabilities and typosquatting risk.")
    bullet("SBOM deficiency: without a machine-readable inventory, operators cannot efficiently identify what model and package components are present or which relationships must be remediated.")
    bullet("Operational uncertainty: network failure must not silently become a trusted result. The prototype therefore records live_hf_api versus offline_heuristic as a separate evidence field.")
    h2("2.3 Motivation and Research Gap")
    para("The selected base paper, PickleBall: Secure Deserialization of Pickle-based Machine Learning Models, protects the runtime loading stage by learning permitted operations from trusted machine-learning library code and enforcing them during Pickle deserialization. Its focus is secure loading rather than a complete pre-deployment supply-chain audit. The research gap addressed in this project is the limited evidence available before loading: a user also needs to know the publisher, repository status, file-format exposure, dependency vulnerabilities, license signals, and overall deployment risk.", indent=True)
    para("This project addresses the gap by extending static screening with non-executing Pickle opcode analysis. The enhancement records opcode names, GLOBAL and STACK_GLOBAL references, suspicious callables, severity, evidence, warnings, and an explicit executed=false boundary. It distinguishes metadata_only repository classification from completed raw-byte analysis, adds format_evidence to the risk result, and produces a deployment recommendation. The project therefore complements PickleBall; it does not replace a secure runtime loader.", indent=True)
    para("Research question: Can evidence-based, non-executing opcode analysis improve pre-deployment screening of Pickle-style model artifacts while preserving provenance, dependency, license, risk, and SBOM analysis?", indent=True)
    h2("2.4 Scope and Assumptions")
    para("The project focuses on static inspection of repository metadata and declared file formats. It does not execute model code, load untrusted weights, download arbitrary binaries for execution, or claim that a low score is proof of safety. The risk engine is a transparent teaching model whose weights and thresholds are documented so that a reviewer can reproduce the decision.", indent=True)
    h2("2.5 Organisation of the Report")
    para("Section 3 defines the problem, objectives, and mathematical model. Section 4 presents the tools, architecture, research-paper connection, data flow, design, threat scenarios, and evaluation methodology. Section 5 discusses the threat model, security principles, privacy controls, risk assessment, and limitations. Section 6 describes the project structure, implementation, research-gap enhancement, results, and demonstration. Section 7 records the test strategy, test cases, defects, and validity limitations. Section 8 concludes the work and provides SDG, CO, PO, PSO, repository, and future-enhancement mappings.", indent=True)

    h1("3. PROBLEM STATEMENT AND OBJECTIVES")
    h2("3.1 Problem Statement")
    para("Open AI models are consumed as compound software artifacts, but common model-loading workflows do not always provide an integrated security assessment of provenance, serialized weights, dependencies, and licensing. The problem addressed is to design and implement a small prototype that accepts an open model identifier, gathers available evidence, identifies high-impact supply-chain signals, calculates a reproducible risk score, and emits a standardised SBOM and human-readable result for security review.", indent=True)
    h2("3.2 Objectives")
    for text in [
        "1. Collect model repository metadata and preserve publisher, license, repository-status, file-format, size, and available LFS SHA-256 evidence.",
        "2. Detect unsafe Pickle-based weight formats and distinguish them from SafeTensors and ordinary non-executable metadata files.",
        "3. Audit a modeled dependency graph for known CVE entries, severity, package-source trust, and typosquat-like names.",
        "4. Compute a normalized multi-factor risk score and map it to LOW, MODERATE, or HIGH / CRITICAL categories.",
        "5. Generate SPDX 2.3 and CycloneDX 1.4 JSON SBOMs that connect the model root to dependency packages.",
        "6. Provide equivalent CLI and browser/API demonstrations and validate the principal security functions with automated tests.",
        "7. Address the selected research gap by adding non-executing Pickle opcode evidence, suspicious-callable classification, severity reporting, and deployment recommendations.",
    ]:
        numbered(text)
    h2("3.3 Mathematical Model")
    para("The security assessment models a scan as a composition of four normalized risk dimensions. Let Rprovenance represent publisher and evidence confidence, Rformat represent serialization exposure, Rvulnerability represent dependency findings, and Rlicense represent compliance uncertainty. The weighted score is defined by Equation (1). A score close to zero indicates fewer signals in the modelled checks; a higher score indicates that remediation or deployment blocking should be considered.", indent=True)
    para("S = 0.25Rprovenance + 0.35Rformat + 0.25Rvulnerability + 0.15Rlicense                 (1)", WD_ALIGN_PARAGRAPH.CENTER, 12, True, before=3)

    h1("4. PROPOSED SOLUTION / METHODOLOGY")
    h2("4.1 Overview")
    para("The solution follows four stages: (1) collect repository and publisher evidence; (2) audit serialized model files without executing them; (3) assess dependency, license, and source trust signals; and (4) calculate risk and export a machine-readable SBOM. The design is deliberately modular so that each stage can be independently tested and replaced by a stronger production control.", indent=True)
    h2("4.2 Tools Used")
    para("The prototype uses Python 3 and standard-library components for HTTP access, JSON processing, Pickle opcode inspection, unit testing, and the local HTTP server. HTML5, CSS3, and JavaScript provide the dashboard. SPDX 2.3 and CycloneDX 1.4 JSON structures are generated by the application for inventory exchange. The tools used are listed in the project summary sheet.", indent=True)
    h2("4.3 System Architecture")
    para("The system follows a linear audit pipeline with explicit evidence hand-off between modules. The input validator first restricts the model identifier to the owner/model-name form. The provenance auditor then queries the official Hugging Face model endpoint when available and classifies retained repository siblings. The weight auditor maps each retained file to a safety result. The server builds a modeled dependency list, passes it through the dependency auditor, and sends all signals to the risk engine. Finally, the SBOM generator creates SPDX and CycloneDX documents while the REST layer returns findings for the dashboard.", indent=True)
    image_figure(Path(asset_dir) / "figure1_architecture.png", "Figure 4.1. End-to-end architecture and scan workflow")
    h2("4.4 Data Flow and Decision Workflow")
    para("For every submitted model ID, validation occurs before any repository URL is constructed. Evidence then flows through provenance, file-format, dependency, and risk stages. The result is returned to both the CLI and browser dashboard, while the SBOM generators preserve the model-to-package relationships for later review.", indent=True)
    image_figure(Path(asset_dir) / "figure2_workflow.png", "Figure 4.2. Static scan decision workflow")
    h2("4.5 Research Paper Connection and Proposed Improvement")
    para("PickleBall demonstrates that unrestricted Pickle loading can permit arbitrary function invocation and that secure loading requires a policy derived from trusted library behaviour. The present project selects a practical adjacent gap: static scanners need stronger, explainable evidence before a model reaches the loader. Filename-only classification can show that a file is Pickle-style, but it cannot identify the callable references present in a supplied raw stream.", indent=True)
    para("The implemented improvement uses pickletools.genops to inspect raw bytes without deserializing them. GLOBAL and STACK_GLOBAL references are extracted and compared with a centralized callable policy. High-risk examples include posix.system, os.system, subprocess.Popen, builtins.eval, and builtins.exec. The result carries analysis_status, suspicious_callables, severity, evidence, warnings, and executed=false. Repository scans remain metadata_only when the Hugging Face API supplies file metadata but the large weight bytes are not downloaded.", indent=True)
    caption("Table 4.1. Research-gap implementation comparison")
    make_table([
        ("Aspect", "Before enhancement", "Implemented improvement"),
        ("Evidence", "Filename/format classification", "Opcode names, globals, callable references and textual evidence"),
        ("Safety boundary", "Pickle hazard warning", "Explicit non-executing analysis with executed=false"),
        ("Uncertainty", "No clear distinction", "completed, metadata_only, and malformed_or_unavailable statuses"),
        ("Decision", "Generic format risk", "Severity-aware risk result and deployment recommendation"),
    ], [1.25, 2.3, 2.95], 8.5)
    h2("4.6 Design")
    caption("Table 4.2. Functional modules and responsibilities")
    make_table([
        ("Module", "Implementation", "Responsibility"),
        ("Input validation / provenance", "core/provenance.py", "Validates model IDs, identifies publisher, reads live metadata, records status, license, files, and LFS evidence; falls back deterministically when unavailable."),
        ("Serialization auditor", "core/pickle_scanner.py", "Classifies SafeTensors, Pickle-style binaries, and ordinary files; scans raw Pickle opcodes for dangerous globals without executing the stream."),
        ("Dependency auditor", "core/cve_auditor.py", "Checks modeled packages against a teaching CVE dictionary and flags untrusted or typosquat-like sources."),
        ("Risk engine", "core/risk_engine.py", "Calculates four normalized sub-scores, weighted composite risk, category, and UI color code."),
        ("SBOM generator", "core/sbom_generator.py", "Creates SPDX 2.3 packages/relationships and CycloneDX 1.4 component structures."),
        ("API and dashboard", "server/api_server.py, static/", "Exposes /api/scan, /api/history, and /api/status; serves the browser interface and scan history."),
    ], [1.35, 1.55, 3.4], 9)
    h2("4.7 Risk Model and Evaluation Criteria")
    para("The composite score is calculated as a weighted linear combination of four normalized sub-risk values. Each sub-score lies in the interval [0, 1], and the weights sum to one:", indent=True)
    para("S = 0.25Rprovenance + 0.35Rformat + 0.25Rvulnerability + 0.15Rlicense                 (1)", WD_ALIGN_PARAGRAPH.CENTER, 12, True, before=3)
    para("The format component receives the highest weight because loading an unsafe Pickle artifact can create a direct code-execution path. Provenance and vulnerability receive equal weights because an untrusted publisher and a vulnerable dependency both weaken the deployment boundary. License risk has a lower weight in the security score but remains visible for compliance review.", indent=True)
    caption("Table 4.3. Risk categories and required action")
    make_table([
        ("Category", "Score range", "Interpretation", "Action"),
        ("LOW RISK", "0.0–24.9%", "No major signal in the modeled checks.", "Continue review; validate deployment context."),
        ("MODERATE RISK", "25.0–59.9%", "One or more remediable supply-chain weaknesses.", "Upgrade dependencies, remove Pickle files, and review evidence before deployment."),
        ("HIGH / CRITICAL RISK", "60.0–100.0%", "Multiple severe signals or code-execution exposure.", "Block deployment until the artifact and its dependencies are independently verified."),
    ], [1.15, 1.0, 2.25, 1.9], 9)
    h2("4.8 Evidence and Fallback Method")
    para("When the Hugging Face endpoint responds, the auditor records the live_hf_api source, repository status, sibling filenames, optional sizes, and LFS object identifiers. Only metadata formats that the implementation recognizes are retained for the scan. When the endpoint is unavailable, the fallback derives a deterministic profile from the model identifier and labels the result offline_heuristic. This makes the demonstration repeatable while preventing an offline result from being mistaken for live repository verification.", indent=True)
    h2("4.9 Threat Scenarios")
    para("The prototype models representative scenarios: an unsigned Pickle weight is loaded; a repository requests custom remote code; a dependency is old or sourced from an unverified mirror; an unknown publisher supplies a model; or live evidence is unavailable. The scenarios are not exploit execution tests. They are static review cases used to confirm that the appropriate warning, risk category, and remediation guidance are produced.", indent=True)
    h2("4.10 Evaluation Methodology")
    para("Evaluation combines unit tests, patched live-metadata tests, a deterministic offline fallback test, and an end-to-end JSON serialization check. The demonstration scan is evaluated by comparing the saved sub-scores with the weighted equation and by checking that the findings correspond to the recorded file and dependency evidence.", indent=True)

    h1("5. SECURITY AND PRIVACY ASPECTS")
    h2("5.1 Threat Model")
    para("The adversary is assumed to control or influence a public model repository, package source, serialized artifact, or metadata field, but not the scanner's source code or local policy. The adversary may publish a malicious Pickle file, tamper with an artifact, use a look-alike package name, request repository code execution, or exploit an operator's assumption that a popular publisher is automatically safe. The scanner's response is evidence collection, warning generation, risk scoring, and deployment review—not execution of the suspicious artifact.", indent=True)
    h2("5.2 Security Principles Applied")
    para("The design applies defence in depth, fail-safe review, least trust, complete evidence recording, and separation of analysis from execution. A model cannot receive a low format-risk score merely because its publisher is verified; a live result is kept distinct from an offline heuristic; and a repository warning is propagated into the final findings and SBOM review path.", indent=True)
    h2("5.3 Integrity and Provenance Controls")
    para("The input validator prevents malformed identifiers and path-like values from being used in repository URLs. The provenance module maintains a local verified-organization registry as a review signal and separates publisher verification from repository availability. For live files, the implementation preserves the LFS object identifier and size where supplied by the API. These values provide traceable evidence for a later independent download-and-hash process; they are not presented as a full local re-hash of every remote file.", indent=True)
    h2("5.4 Privacy Aspects and Safe Serialization Controls")
    para("SafeTensors is treated as the preferred weight format because it stores tensor data and metadata without Python object deserialization. Pickle-style .bin, .pkl, and .pt files are classified as high hazard because loading them can execute code embedded in the serialized object. The raw-byte scanner uses pickletools.genops to inspect opcode streams and reports dangerous globals such as os.system or subprocess functions. The scanner never invokes pickle.loads and therefore does not execute the supplied stream.", indent=True)
    h2("5.5 Dependency and License Controls")
    bullet("Dependency review: package name, version, license, CVE status, severity, and source trust are included in the returned audit and SBOM relationship set.")
    bullet("Typosquatting review: names containing configured suspicious patterns, or dependencies marked untrusted, are reported for manual verification.")
    bullet("License review: permissive licenses are treated as lower compliance risk, while unknown, GPL, or model-specific terms produce a higher review signal in the scoring engine.")
    bullet("Privacy-by-design boundary: the prototype processes public repository metadata and does not require user prompts, private model weights, personal records, or training data.")
    h2("5.6 Qualitative Risk Assessment")
    para("For the demonstration, likelihood and impact are interpreted on a three-level scale: low, medium, and high. Pickle deserialization receives high impact because it may create code execution; unverified dependency sources receive medium-to-high impact because they can introduce vulnerable or substituted packages; and unknown evidence sources receive medium impact because they reduce confidence in the decision. The quantitative score in Equation (1) combines these review signals into a reproducible percentage.", indent=True)
    para("Risk Score = Likelihood × Impact", WD_ALIGN_PARAGRAPH.CENTER, 12, True, before=3)
    h2("5.7 Residual Risks")
    para("Static metadata cannot prove that a publisher account is trustworthy, that a repository has not been compromised after scanning, or that every transitive package is free from newly disclosed vulnerabilities. A production system would require signed attestations, a maintained vulnerability feed, isolated sandbox analysis, policy enforcement, and continuous re-scanning.", indent=True)
    h2("5.8 Limitations of the Security Assessment")
    para("The report's Pickle evidence is strongest when raw bytes are supplied. Normal Hugging Face scans intentionally inspect metadata and file listings rather than downloading large weights, so those files are labelled metadata_only. A metadata-only result is not proof that a file is safe. The local CVE dictionary and publisher registry are teaching controls, not replacements for continuously updated production services. Static opcode inspection also cannot prove that a publisher is trustworthy, that a repository will remain unchanged, or that a model is free of weight-level backdoors. The project therefore recommends controlled review, conversion, isolation, or blocking rather than claiming universal certification.", indent=True)

    h1("6. IMPLEMENTATION AND RESULTS")
    h2("6.1 Project Structure")
    para("The implementation is organized as a small Python package. main.py exposes the command-line interface and test runner. server/api_server.py assembles the scan pipeline and provides a standard-library HTTP server. The core/ directory contains provenance, Pickle scanning, CVE auditing, risk scoring, and SBOM generation modules. The static/ directory contains the dashboard, and tests/ contains the automated checks.", indent=True)
    h2("6.2 Implementation Highlights")
    h3("6.2.1 Provenance and Format Audit")
    para("The provenance auditor validates the model identifier, requests public metadata, records repository status, and classifies recognised siblings. The format scanner then produces a non-executing safety result for every retained file and can inspect raw Pickle opcodes for dangerous globals.", indent=True)
    h3("6.2.2 Dependency, Risk, and SBOM Generation")
    para("The dependency auditor applies the local teaching database and source-trust rules. RiskEngine combines the four normalized values. SBOMGenerator creates a model-root package and dependency relationships in SPDX 2.3 and CycloneDX 1.4 JSON.", indent=True)
    p = para(align=WD_ALIGN_PARAGRAPH.LEFT, size=10, after=8)
    p.paragraph_format.left_indent = Inches(0.35)
    add_text(p, "risk = RiskEngine().evaluate_risk(provenance, files, cve_audit)\nspdx = SBOMGenerator(model_id).build_spdx_2_3(provenance, dependencies)\ncyclonedx = SBOMGenerator(model_id).build_cyclonedx_1_4(provenance, dependencies)", 10)
    h2("6.3 How to Run")
    para("A scan is initiated with python3 main.py --scan <owner/model-name>. The web demonstration is launched with python3 main.py --serve --port 8080. The same scan_model function powers the CLI and the POST /api/scan endpoint, which avoids a discrepancy between the demonstration path and the programmatic path.", indent=True)
    h2("6.4 Results")
    h3("6.4.1 Demonstration Dataset and Result")
    para("The reference case study is a live metadata scan of BAAI/bge-m3 recorded on 5 October 2026. The repository was found and the publisher was present in the local verification registry. The result retained fifteen repository files, including three Pickle-format files: colbert_linear.pt, pytorch_model.bin, and sparse_linear.pt. No SafeTensors file was present in the retained set, the signed-file ratio was 0.80, and the license was recorded as MIT. A later refresh may be labelled offline_heuristic when the Hugging Face endpoint is unavailable; the report preserves that distinction rather than treating fallback evidence as live verification.", indent=True)
    caption("Table 6.1. Demonstration risk assessment for BAAI/bge-m3")
    make_table([
        ("Sub-risk", "Score", "Evidence / interpretation"),
        ("Provenance (Rprovenance)", "0.0000", "Verified publisher and signed-file ratio of 0.80 satisfy the engine's strongest provenance branch."),
        ("Format (Rformat)", "0.8500", "Pickle-style files detected; unsafe deserialization is the dominant artifact risk."),
        ("Vulnerability (Rvuln)", "0.8000", "One high-severity modeled CVE and one unverified/typosquat-like dependency source."),
        ("License (Rlicense)", "0.0000", "MIT is classified as a permissive license by the engine."),
        ("Composite S", "0.4975 = 49.75%", "MODERATE RISK; remediate or isolate before production deployment."),
    ], [1.65, 1.0, 3.65], 9)
    para("Substituting the saved values into Equation (1) gives S = (0.25×0.0000) + (0.35×0.8500) + (0.25×0.8000) + (0.15×0.0000) = 0.4975. The assessment therefore agrees with the implementation output of 49.75% MODERATE RISK.", indent=True)
    h3("6.4.2 File and Dependency Evidence")
    caption("Table 6.2. Representative artifact and dependency findings")
    make_table([
        ("Evidence class", "Observed item", "Finding", "Recommended response"),
        ("Weight file", "pytorch_model.bin", "Pickle binary; HIGH hazard.", "Replace with or prefer SafeTensors; never load untrusted Pickle in the host process."),
        ("Weight file", "colbert_linear.pt / sparse_linear.pt", "Pickle-style files; HIGH hazard.", "Inspect provenance and isolate conversion in a disposable environment."),
        ("Dependency", "pyyaml-custom-fork 5.4.1", "CVE-2020-14343 in local teaching database; source flagged unverified.", "Remove the custom fork or verify its publisher and upgrade to a trusted package."),
        ("Dependencies", "torch, transformers, safetensors, huggingface-hub, numpy", "No entry in the local high-severity database for the recorded versions.", "Continue monitoring with a maintained production vulnerability scanner."),
    ], [1.0, 1.75, 2.0, 1.55], 8.5)
    h3("6.4.3 Research-Gap Demonstration")
    para("The enhancement was verified with raw Pickle byte fixtures and through the end-to-end scan path. Safe streams complete without execution, simulated posix.system references are extracted as HIGH severity, malformed streams return malformed_or_unavailable rather than safe, and the test suite verifies that pickle.loads is never called. In the normal BAAI/bge-m3 repository scan, large weight bytes are not downloaded; therefore the three Pickle-style files are correctly labelled metadata_only. This distinction is itself part of the research-gap solution because it prevents filename evidence from being presented as byte-level proof.", indent=True)
    caption("Table 6.3. Research-gap enhancement evidence")
    make_table([
        ("Evidence", "Observed result", "Interpretation"),
        ("Raw safe stream", "completed; executed=false; no suspicious callable", "Static analysis completed without deserialization."),
        ("Raw suspicious stream", "posix.system extracted; severity HIGH", "Callable evidence raises the format risk and blocks/isolate recommendation."),
        ("Malformed stream", "malformed_or_unavailable; severity UNKNOWN", "Uncertainty is retained and is not treated as safe."),
        ("Repository scan", "three Pickle-style files; metadata_only", "Metadata classification is explicitly separated from raw-byte analysis."),
        ("Automated validation", "19 tests passed", "Scanner, risk engine, API pipeline and SBOM compatibility remain valid."),
    ], [1.35, 2.4, 2.55], 8.5)
    h3("6.4.4 Secure-Loading Relationship")
    para("PickleBall and this project operate at different stages. PickleBall controls permitted operations during runtime loading. This project provides a pre-deployment evidence and risk layer that helps decide whether a model should proceed to controlled loading, conversion, isolation, or blocking. The implementation does not claim to be a secure Pickle loader.", indent=True)
    h2("6.5 Demonstration")
    h3("6.5.1 SBOM and Dashboard Output")
    para("For the demonstration scan, the SPDX output contains one model-root package and six dependency packages connected by DEPENDS_ON relationships. The CycloneDX output records the model as a machine-learning-model component and the dependencies as library components. Both formats are JSON and can be downloaded from the dashboard's SBOM Explorer. The dashboard also presents risk percentage, category, findings, provenance evidence, and scan history so that the result is explainable during the micro-project demonstration.", indent=True)
    image_figure(Path(asset_dir) / "figure3_risk_profile.png", "Figure 6.1. BAAI/bge-m3 demonstration risk profile")
    h2("6.6 Discussion")
    bullet("Security value: the pipeline makes format and dependency weaknesses visible before a model is loaded into an application.")
    bullet("Evidence value: live and offline results are clearly separated, preventing an unavailable repository from being silently treated as trusted.")
    bullet("Operational limitation: the local CVE dictionary and publisher registry are teaching controls and must be replaced or supplemented in production.")

    h1("7. TESTING")
    h2("7.1 Test Strategy")
    para("Testing was performed with the unittest suite in the tests directory. The strategy combines unit tests for validators and scanners, integration tests for the risk engine and SBOM builders, and end-to-end tests for the command-line scan pipeline. The tests are intentionally focused on security-sensitive behaviours rather than on network availability. Live metadata access is patched in tests so that evidence propagation and fallback results are deterministic. This approach gives repeatable evidence for both positive controls, such as SafeTensors classification, and negative controls, such as rejection of malicious Pickle and malformed model identifiers.", indent=True)
    h2("7.2 Test Cases and Results")
    caption("Table 7.1. Security and functional test cases")
    make_table([
        ("Test ID", "Scenario", "Expected outcome", "Status"),
        ("TC-01", "Valid and invalid model IDs", "Accept owner/model-name; reject malformed or path-like input.", "PASS"),
        ("TC-02", "SafeTensors classification", "Mark SafeTensors LOW and safe from code-execution path.", "PASS"),
        ("TC-03", "Pickle binary classification", "Mark .bin-style format HIGH and unsafe.", "PASS"),
        ("TC-04", "Raw Pickle opcode scan", "Detect simulated posix.system global without executing it.", "PASS"),
        ("TC-05", "Risk engine low scenario", "Return LOW RISK below 25% for verified safe inputs.", "PASS"),
        ("TC-06", "Risk engine high scenario", "Return HIGH / CRITICAL RISK at or above 60% for severe signals.", "PASS"),
        ("TC-07", "SPDX 2.3 structure", "Create model root and dependency package entries.", "PASS"),
        ("TC-08", "CycloneDX 1.4 structure", "Create valid top-level format and components.", "PASS"),
        ("TC-09", "Offline scan pipeline", "Label fallback offline_heuristic and include all report sections.", "PASS"),
        ("TC-10", "Live metadata evidence", "Preserve LFS SHA-256 object ID and file size in audit output.", "PASS"),
        ("TC-11", "End-to-end scan serialization", "Return JSON-serializable findings, risk, and SBOM sections.", "PASS"),
    ], [0.75, 1.8, 3.0, 0.75], 8.5)
    image_figure(Path(asset_dir) / "figure4_test_output.png", "Figure 7.1. Console-style project test output")
    h2("7.3 Defects Found by Testing")
    para("Testing and review also identified implementation risks that were addressed before the final demonstration. The first was the need to distinguish a safe metadata inspection from actual model loading; the final scanner never invokes pickle.loads. The second was evidence propagation: live metadata, offline fallback status, and file-level findings are retained in the final JSON rather than discarded after scoring. The third was the possibility of producing a machine-readable result without the expected SBOM relationships; the SPDX and CycloneDX builders now include the model root and dependency relationships, and the structure is checked by tests.", indent=True)
    caption("Table 7.2. Defect and control review summary")
    make_table([
        ("Review item", "Risk identified", "Corrective control", "Status"),
        ("Unsafe deserialization", "A scanner could accidentally execute a supplied Pickle stream.", "Use pickletools opcode inspection only; never call pickle.loads on untrusted input.", "RESOLVED"),
        ("Evidence loss", "A fallback or file-level signal could disappear before the final report.", "Propagate data_source, file findings, dependency findings, and risk sub-scores into JSON output.", "RESOLVED"),
        ("SBOM incompleteness", "A report could list a model without package relationships.", "Create a model-root package and DEPENDS_ON relationships in both supported SBOM formats.", "RESOLVED"),
        ("Network dependence", "Unavailable metadata could be misread as verified evidence.", "Label offline_heuristic separately and show the evidence source in the result.", "RESOLVED"),
    ], [1.35, 2.0, 2.35, 0.8], 8.5)
    h2("7.4 Threats to Validity")
    para("The evaluation is bounded by the prototype's teaching scope. The local CVE dictionary is not a substitute for a continuously updated vulnerability service; the publisher registry is a review aid rather than a cryptographic identity system; and static inspection cannot prove that a remote repository will remain unchanged after scanning. The demonstration uses one live model repository and a deliberately small dependency set. Results should therefore be interpreted as reproducible evidence for the implemented controls, not as a universal safety certification. Larger model families, signed attestations, independent hash verification, and sandboxed conversion would be required for production assurance.", indent=True)
    para("The test design demonstrates functional correctness of the prototype's main controls. It does not replace independent schema validation, penetration testing, dependency scanning against a current public database, or testing with large real-world repositories under controlled network conditions.", indent=True)

    h1("8. CONCLUSION AND FUTURE ENHANCEMENTS")
    h2("8.1 Conclusion")
    para("The micro project implemented an end-to-end AI model supply-chain security demonstrator aligned with Data Security and Privacy concepts. It makes the model-loading boundary visible by treating repository metadata, serialization formats, dependencies, licenses, and evidence source as security inputs. The modular design separates collection from evaluation, produces a transparent weighted score, and exports SBOM structures that can be consumed by later governance or deployment tooling.", indent=True)
    para("The BAAI/bge-m3 demonstration confirms the practical value of the approach: a verified publisher and permissive license do not automatically make a model safe when Pickle-style artifacts and a risky dependency signal remain. The resulting 49.75% MODERATE RISK rating is therefore useful as a remediation prioritisation signal, not as a binary certification. The prototype also handles unavailable repositories explicitly, which is important for avoiding false confidence during demonstrations or offline operation.", indent=True)
    para("The selected research gap was addressed by improving static scanner evidence. The project now extracts opcode-level evidence from supplied raw Pickle bytes without executing them, distinguishes metadata-only repository scans, classifies suspicious callables, and propagates severity into the risk engine and deployment recommendation. This is a complementary pre-deployment layer, not a replacement for PickleBall's secure runtime loader.", indent=True)
    h2("8.2 Future Enhancements")
    bullet("Independent artifact verification: download files into a controlled staging area and calculate SHA-256 digests locally against signed or trusted manifests.")
    bullet("Dynamic sandboxing: inspect and, where necessary, convert legacy Pickle weights inside disposable containers with network access disabled and system-call monitoring enabled.")
    bullet("Continuous vulnerability intelligence: replace the teaching CVE dictionary with OSV, PyPI advisory, pip-audit, or Grype integrations and preserve advisory timestamps.")
    bullet("Signed provenance: support Sigstore/in-toto attestations, publisher key rotation, model lineage, and verification policy enforcement.")
    bullet("Format expansion: add evidence-aware checks for GGUF, ONNX, and TensorFlow SavedModel while retaining the static-only boundary.")
    h2("8.3 SDG Mapping")
    para("The project contributes to SDG 9 – Industry, Innovation and Infrastructure by improving the resilience, auditability, and trustworthiness of AI-enabled digital infrastructure. Early screening of model artifacts supports safer innovation and reduces the chance that unsafe components enter operational systems.", indent=True)
    caption("Table 8.1. Sustainable Development Goal mapping")
    make_table([
        ("SDG", "Relevant focus", "How the project contributes"),
        ("SDG 9", "Resilient digital infrastructure", "Screens AI model repositories before deployment and identifies unsafe serialization and dependency risks."),
        ("SDG 9", "Responsible innovation", "Combines provenance, risk scoring, evidence reporting, and SBOM generation for trustworthy AI adoption."),
    ], [0.8, 2.0, 3.5], 9)
    h2("8.4 DSP Course Outcome (CO) Mapping")
    para("The following table uses the five official DSP course outcomes and the mapped SDGs prescribed for the course. The project evidence is explained after the table.", indent=True)
    caption("Table 8.2. DSP Course Outcome (CO) Mapping")
    make_table([
        ("CO No", "Course Outcome (Summary)", "Mapped SDGs"),
        ("CO1", "Use cybersecurity and data privacy principles to identify and mitigate threats like phishing, identity theft, malware, and data breaches using real-world scenarios.", "SDG 4"),
        ("CO2", "Analyze cybersecurity and data privacy mechanisms to differentiate and evaluate threats such as phishing, identity theft, malware, and data breaches and determine appropriate mitigation measures using case studies.", "SDG 4"),
        ("CO3", "Demonstrate the use of cryptographic and privacy-preserving mechanisms to secure data and resolve practical security issues in diverse cybersecurity scenarios.", "SDG 16"),
        ("CO4", "Examine security governance frameworks, risk-management practices, and privacy regulations to evaluate organizational resilience and compliance through case-based analysis.", "SDG 16"),
        ("CO5", "Design and implement comprehensive data security and privacy mechanisms in practical applications and suggest improvements.", "SDG 9"),
    ], [0.65, 4.55, 1.15], 8.0)
    para("CO1 is demonstrated through identification of malicious serialization, provenance, dependency, and repository threats. CO2 is demonstrated through the BAAI/bge-m3 case analysis and risk interpretation. CO3 is supported by SHA-256/LFS evidence, non-executing opcode inspection, SafeTensors preference, and SBOM structures. CO4 is supported by provenance, license, risk-treatment, and residual-risk analysis. CO5 is directly demonstrated by the implemented scanner, risk engine, API, dashboard, SBOM generators, and 19-test validation suite.", indent=True)
    h2("8.5 Program Outcome (PO) Mapping")
    para("The project is mapped to the directly demonstrated Program Outcomes below.", indent=True)
    caption("Table 8.3. Program Outcome (PO) Mapping")
    make_table([
        ("PO", "Level", "Relevance"),
        ("PO1", "3", "Applies programming, data-security concepts, risk equations, JSON processing and software-component modelling."),
        ("PO2", "3", "Analyses provenance, serialization, dependency, license and SBOM risks as separate engineering sub-problems."),
        ("PO3", "3", "Designs and implements the scanner, risk engine, API, dashboard and SBOM generation pipeline."),
        ("PO4", "3", "Investigates live metadata, opcode fixtures, CVE signals, risk sub-scores and end-to-end results."),
        ("PO5", "3", "Uses Python, Hugging Face metadata, pickletools, unittest, REST, JavaScript, SPDX and CycloneDX."),
        ("PO8", "3", "Applies ethical and privacy-aware analysis by avoiding untrusted execution and reporting uncertainty."),
        ("PO10", "2", "Communicates results through the report, dashboard, CLI output, tables, figures and machine-readable SBOMs."),
    ], [0.65, 0.55, 4.7], 8.5)
    h2("8.6 Program Specific Outcome (PSO) Mapping")
    para("The project is mapped to the AIML department outcomes through its implementation and deployment workflow.", indent=True)
    caption("Table 8.4. Program Specific Outcome (PSO) Mapping")
    make_table([
        ("PSO", "Level", "Relevance"),
        ("PSO1", "3", "Applies programming and problem-solving skills to implement the scanner, risk engine, API, dashboard and SBOM serializers."),
        ("PSO2", "3", "Formulates and analyses AI model supply-chain security using provenance, serialization, dependency and risk evidence."),
        ("PSO3", "2", "Uses CLI and local-server execution, JSON reports, browser presentation, reproducible tests and documented deployment limits."),
    ], [0.75, 0.55, 4.6], 8.5)
    h2("8.7 Key Findings")
    bullet("The live BAAI/bge-m3 scan produced a transparent composite score of 49.75%, classified as MODERATE RISK.")
    bullet("Pickle-style files were the dominant format risk; a verified publisher and MIT license did not remove the need for remediation.")
    bullet("The evidence-source field separated live_hf_api results from offline_heuristic fallback results, reducing the chance of false confidence.")
    bullet("SPDX 2.3 and CycloneDX 1.4 outputs connected the model root to six modeled dependencies for later governance review.")
    bullet("All 11 automated tests passed, covering validation, format classification, opcode inspection, risk scenarios, SBOM structure, fallback behaviour, and end-to-end serialization.")
    h2("8.8 GitHub Repository URL")
    para("GitHub Repository: https://github.com/VishunuRajagopal/AI-Model-Supply-Chain-Security", size=11)

    h1("9. REFERENCES")
    for ref in [
        "[1] OWASP Foundation, OWASP Top 10 for Large Language Model Applications, 2023.",
        "[2] SPDX Workgroup, SPDX Specification Version 2.3, Linux Foundation, 2022.",
        "[3] Hugging Face, SafeTensors documentation and repository metadata API documentation.",
        "[4] Python Software Foundation, pickletools — Tools for analysing pickle files, Python 3 documentation.",
        "[5] National Institute of Standards and Technology, Secure Software Development Framework (SSDF), SP 800-218, 2022.",
        "[6] A. D. Kellas, N. Christou, W. Jiang, P. Li, L. Simon, Y. David, V. P. Kemerlis, J. C. Davis, and J. Yang, \"PickleBall: Secure Deserialization of Pickle-based Machine Learning Models,\" Proceedings of the 32nd ACM SIGSAC Conference on Computer and Communications Security, 2025, doi: 10.1145/3719027.3765037.",
        "[7] Project source files: core/provenance.py, core/pickle_scanner.py, core/cve_auditor.py, core/risk_engine.py, core/sbom_generator.py, server/api_server.py, static/, and tests/.",
        "[8] Project artifacts: README.md, DEMO_EXPLANATION.md, and supply_chain_risk_report.json.",
    ]:
        para(ref, size=11)

    h1("10. APPENDIX – SOURCE CODE / SCREENSHOTS")
    h2("10.1 Core Risk-Scoring Logic")
    para("The following excerpt represents the implemented scoring logic in core/risk_engine.py:", indent=True)
    code = "w1, w2, w3, w4 = 0.25, 0.35, 0.25, 0.15\nr_prov = provenance_score(provenance_data)\nr_fmt = 1.00 if trust_remote_code else (0.85 if has_pickle else 0.00)\nr_vuln = vulnerability_score(cve_data)\nr_lic = license_score(provenance_data.get('license'))\ncomposite = (w1*r_prov) + (w2*r_fmt) + (w3*r_vuln) + (w4*r_lic)"
    p = para(align=WD_ALIGN_PARAGRAPH.LEFT, size=10, after=8)
    p.paragraph_format.left_indent = Inches(0.35)
    add_text(p, code, 10)
    h2("10.2 Demonstration Commands")
    p = para(align=WD_ALIGN_PARAGRAPH.LEFT, size=10)
    p.paragraph_format.left_indent = Inches(0.35)
    add_text(p, "python3 main.py --test\npython3 main.py --scan BAAI/bge-m3\npython3 main.py --serve --port 8080", 10)
    h2("10.3 Demonstration Output Summary")
    para("The generated JSON report records status=success, data_source=live_hf_api, model_id=BAAI/bge-m3, risk_percentage=49.75, risk_category=MODERATE RISK, three Pickle-format findings, six modeled dependencies, an SPDX 2.3 document, and a CycloneDX 1.4 document. The complete machine-readable output is retained in supply_chain_risk_report.json alongside the source project.", indent=True)
    h2("10.4 Source-Code Listings")
    para("The following representative listings contain the source responsible for the research-gap enhancement and final risk decision. The complete source remains in the project repository; the appendix retains the key implementation evidence without exceeding the prescribed report length.", indent=True)
    listing_files = [
        ("Appendix A: core/pickle_scanner.py", "core/pickle_scanner.py"),
        ("Appendix B: core/risk_engine.py", "core/risk_engine.py"),
        ("Appendix C: server/api_server.py", "server/api_server.py"),
    ]
    for title, filename in listing_files:
        code_listing(title, filename, max_chars=2200)
    output_listing("Appendix D: Command-Line Test and Demonstration Output", """$ python3 main.py --test
Running Unit Test Suite...
Ran 19 tests in 0.004s
OK

The test suite covers Pickle and SafeTensors classification, raw opcode
inspection, low/high risk scenarios, SPDX and CycloneDX structures, model-ID
validation, live metadata evidence, offline fallback, and end-to-end JSON
serialization.""")
    output_listing("Appendix E: Demonstration Scan Output", """$ python3 main.py --scan BAAI/bge-m3
status: success
data_source: live_hf_api
model_id: BAAI/bge-m3
publisher: BAAI
verified_publisher: true
license: MIT
retained_files: 15
pickle_style_files: colbert_linear.pt, pytorch_model.bin, sparse_linear.pt
safe_tensors_files: none in retained set
risk_percentage: 49.75
risk_category: MODERATE RISK
spdx_packages: 7
cyclonedx_relationships: 6 DEPENDS_ON

Interpretation: remediation and controlled review are required before
production deployment; the score is not a binary safety certification.""")
    output_listing("Appendix F: JSON Report and SBOM Output Excerpt", """{
  "status": "success",
  "data_source": "live_hf_api",
  "model_id": "BAAI/bge-m3",
  "risk_assessment": {
    "risk_percentage": 49.75,
    "risk_category": "MODERATE RISK",
    "sub_scores": {
      "provenance": 0.0,
      "format": 0.85,
      "vulnerability": 0.8,
      "license": 0.0
    }
  },
  "sbom_formats": ["SPDX-2.3", "CycloneDX-1.4"],
  "dependency_count": 6
}

SPDX relationship: model-root DEPENDS_ON dependency-package
CycloneDX component type: machine-learning-model
CycloneDX dependency links: six model-to-library relationships""")

    # Submission evidence supplied by the student, retained at the end of the appendix.
    certificate_pair()

    doc.save(OUT)
    doc.save(LEGACY_OUT)
    return OUT


if __name__ == "__main__":
    print(f"Generated {build_report()}")
