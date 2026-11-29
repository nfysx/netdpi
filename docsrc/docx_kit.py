# -*- coding: utf-8 -*-
"""python-docx 排版工具：统一字体、标题、表格、图注、代码块、页眉页脚。"""
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

BODY_CN = "宋体"
BODY_EN = "Times New Roman"
HEAD_CN = "微软雅黑"
MONO = "Consolas"
ACCENT = RGBColor(0x1F, 0x4E, 0x79)
MUTED = RGBColor(0x59, 0x5A, 0x5C)


# ------------------------------------------------------------------ 基础工具
def set_ea(run, cn=BODY_CN, en=BODY_EN):
    """同时设置西文与东亚字体（中文必须设 w:eastAsia，否则会回退）。"""
    run.font.name = en
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:ascii"), en)
    rfonts.set(qn("w:hAnsi"), en)
    rfonts.set(qn("w:eastAsia"), cn)


def shade(element, fill):
    """给单元格/段落加底色。"""
    pr = element._element.get_or_add_tcPr() if hasattr(element, "_element") and hasattr(element._element, "get_or_add_tcPr") else None
    if pr is None:
        pr = element._element.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    pr.append(shd)


def _style_font(style, cn, en, size, bold=False, color=None):
    style.font.name = en
    style.font.size = Pt(size)
    style.font.bold = bold
    if color is not None:
        style.font.color.rgb = color
    rpr = style.element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:ascii"), en)
    rfonts.set(qn("w:hAnsi"), en)
    rfonts.set(qn("w:eastAsia"), cn)


def new_doc(title, header_text):
    doc = Document()
    sec = doc.sections[0]
    sec.page_width = Cm(21.0)
    sec.page_height = Cm(29.7)
    sec.top_margin = Cm(2.4)
    sec.bottom_margin = Cm(2.2)
    sec.left_margin = Cm(2.8)
    sec.right_margin = Cm(2.6)
    sec.header_distance = Cm(1.2)
    sec.footer_distance = Cm(1.0)

    normal = doc.styles["Normal"]
    _style_font(normal, BODY_CN, BODY_EN, 10.5)
    normal.paragraph_format.line_spacing_rule = WD_LINE_SPACING.MULTIPLE
    normal.paragraph_format.line_spacing = 1.35
    normal.paragraph_format.space_after = Pt(3)
    normal.paragraph_format.space_before = Pt(0)

    _style_font(doc.styles["Heading 1"], HEAD_CN, HEAD_CN, 16, True, ACCENT)
    doc.styles["Heading 1"].paragraph_format.space_before = Pt(16)
    doc.styles["Heading 1"].paragraph_format.space_after = Pt(8)
    _style_font(doc.styles["Heading 2"], HEAD_CN, HEAD_CN, 13, True, RGBColor(0x2E, 0x5C, 0x8A))
    doc.styles["Heading 2"].paragraph_format.space_before = Pt(12)
    doc.styles["Heading 2"].paragraph_format.space_after = Pt(5)
    _style_font(doc.styles["Heading 3"], HEAD_CN, HEAD_CN, 11.5, True, RGBColor(0x33, 0x33, 0x33))
    doc.styles["Heading 3"].paragraph_format.space_before = Pt(9)
    doc.styles["Heading 3"].paragraph_format.space_after = Pt(4)

    # 页眉页脚
    hp = sec.header.paragraphs[0]
    hp.text = ""
    hr = hp.add_run(header_text)
    hr.font.size = Pt(9)
    hr.font.color.rgb = MUTED
    set_ea(hr, BODY_CN, BODY_EN)
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT

    fp = sec.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r1 = fp.add_run("第 ")
    r1.font.size = Pt(9)
    set_ea(r1, BODY_CN, BODY_EN)
    _add_field(fp, "PAGE")
    r2 = fp.add_run(" 页")
    r2.font.size = Pt(9)
    set_ea(r2, BODY_CN, BODY_EN)

    doc.core_properties.title = title
    doc.core_properties.author = "NetDPI 项目组"
    doc.core_properties.subject = "Java 程序设计实验 · 网络流量检测与深度包检测"
    return doc


def _add_field(paragraph, code):
    run = paragraph.add_run()
    run.font.size = Pt(9)
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = code
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_end)


# ------------------------------------------------------------------ 文本块
def title_page(doc, title, subtitle, meta):
    for _ in range(4):
        doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(title)
    r.bold = True
    r.font.size = Pt(30)
    r.font.color.rgb = ACCENT
    set_ea(r, HEAD_CN, HEAD_CN)

    p2 = doc.add_paragraph()
    p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r2 = p2.add_run(subtitle)
    r2.font.size = Pt(15)
    r2.font.color.rgb = RGBColor(0x40, 0x40, 0x40)
    set_ea(r2, HEAD_CN, HEAD_CN)

    for _ in range(5):
        doc.add_paragraph()

    t = doc.add_table(rows=0, cols=2)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for k, v in meta:
        cells = t.add_row().cells
        cells[0].width = Cm(4.2)
        cells[1].width = Cm(8.6)
        for cell, text, bold in ((cells[0], k, True), (cells[1], v, False)):
            para = cell.paragraphs[0]
            para.alignment = WD_ALIGN_PARAGRAPH.LEFT
            run = para.add_run(text)
            run.bold = bold
            run.font.size = Pt(11)
            set_ea(run, BODY_CN, BODY_EN)

    doc.add_paragraph()
    p3 = doc.add_paragraph()
    p3.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r3 = p3.add_run("Java 程序设计实验 · 网络流量检测与深度包检测（DPI）")
    r3.font.size = Pt(10)
    r3.font.color.rgb = MUTED
    set_ea(r3, BODY_CN, BODY_EN)
    doc.add_page_break()


def toc(doc, entries, pages=None):
    """目录：entries=[(level,title)]；pages 为 {title: page} 时右侧补页码。"""
    p = doc.add_paragraph()
    r = p.add_run("目  录")
    r.bold = True
    r.font.size = Pt(16)
    set_ea(r, HEAD_CN, HEAD_CN)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    doc.add_paragraph()
    for level, text in entries:
        para = doc.add_paragraph()
        pf = para.paragraph_format
        pf.tab_stops.add_tab_stop(Cm(15.2), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
        pf.left_indent = Cm(0 if level == 1 else 0.8)
        pf.space_after = Pt(1)
        run = para.add_run(text)
        run.font.size = Pt(11 if level == 1 else 10)
        run.bold = level == 1
        set_ea(run, HEAD_CN if level == 1 else BODY_CN, BODY_EN)
        num = ""
        if pages and text in pages and pages[text]:
            num = str(pages[text])
        para.add_run("\t" + num)
    doc.add_page_break()


def h1(doc, text, page_break=True):
    p = doc.add_heading(text, level=1)
    if page_break:
        # 用"段前分页"而不是插入分页符段落：避免上一页刚好排满时多出一张空白页
        p.paragraph_format.page_break_before = True
    for run in p.runs:
        set_ea(run, HEAD_CN, HEAD_CN)
    return p


def h2(doc, text):
    p = doc.add_heading(text, level=2)
    for run in p.runs:
        set_ea(run, HEAD_CN, HEAD_CN)
    return p


def h3(doc, text):
    p = doc.add_heading(text, level=3)
    for run in p.runs:
        set_ea(run, HEAD_CN, HEAD_CN)
    return p


def _rich(paragraph, text, size=10.5, color=None):
    """把 **加粗** 解析成真正的粗体 run（其余为普通文本）。"""
    parts = text.split("**")
    for i, seg in enumerate(parts):
        if not seg:
            continue
        run = paragraph.add_run(seg)
        run.bold = (i % 2 == 1)
        run.font.size = Pt(size)
        if color is not None:
            run.font.color.rgb = color
        set_ea(run, BODY_CN, BODY_EN)


def p(doc, text, indent=True, bold=False, size=10.5, color=None, align=None):
    para = doc.add_paragraph()
    if indent:
        para.paragraph_format.first_line_indent = Pt(21)
    if align is not None:
        para.alignment = align
    if "**" in text and not bold:
        _rich(para, text, size, color)
    else:
        run = para.add_run(text)
        run.bold = bold
        run.font.size = Pt(size)
        if color is not None:
            run.font.color.rgb = color
        set_ea(run, BODY_CN, BODY_EN)
    return para


def mixed(doc, parts, indent=True):
    """parts: [(text, bold, mono)]，用于"术语 + 解释"混排。"""
    para = doc.add_paragraph()
    if indent:
        para.paragraph_format.first_line_indent = Pt(21)
    for text, bold, mono in parts:
        run = para.add_run(text)
        run.bold = bold
        run.font.size = Pt(10.5)
        set_ea(run, MONO if mono else BODY_CN, MONO if mono else BODY_EN)
    return para


def bullets(doc, items, numbered=False):
    style = "List Number" if numbered else "List Bullet"
    for it in items:
        para = doc.add_paragraph(style=style)
        para.paragraph_format.space_after = Pt(2)
        para.paragraph_format.line_spacing = 1.25
        _rich(para, it)


def code(doc, text):
    para = doc.add_paragraph()
    pf = para.paragraph_format
    pf.left_indent = Cm(0.6)
    pf.space_before = Pt(4)
    pf.space_after = Pt(6)
    pf.line_spacing = 1.0
    shade(para, "F4F6F8")
    run = para.add_run(text)
    run.font.size = Pt(8.5)
    set_ea(run, BODY_CN, MONO)
    return para


def callout(doc, text, fill="EEF4FB"):
    para = doc.add_paragraph()
    pf = para.paragraph_format
    pf.left_indent = Cm(0.4)
    pf.space_before = Pt(6)
    pf.space_after = Pt(8)
    pf.line_spacing = 1.2
    shade(para, fill)
    run = para.add_run(text)
    run.font.size = Pt(10)
    set_ea(run, BODY_CN, BODY_EN)
    return para


def caption(doc, text):
    para = doc.add_paragraph()
    para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    para.paragraph_format.space_before = Pt(2)
    para.paragraph_format.space_after = Pt(8)
    run = para.add_run(text)
    run.font.size = Pt(9)
    run.font.color.rgb = MUTED
    set_ea(run, BODY_CN, BODY_EN)
    return para


def figure(doc, path, cap, width_cm=15.0):
    para = doc.add_paragraph()
    para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    para.paragraph_format.space_before = Pt(6)
    para.paragraph_format.space_after = Pt(2)
    para.add_run().add_picture(path, width=Cm(width_cm))
    caption(doc, cap)


def table(doc, headers, rows, widths=None, cap=None, size=9, header_fill="DCE6F1",
          center_cols=None, first_col_bold=False):
    # 中文报告惯例：表题在表上方，且与表体保持同页
    if cap:
        cap_para = doc.add_paragraph()
        cap_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cap_para.paragraph_format.space_before = Pt(8)
        cap_para.paragraph_format.space_after = Pt(3)
        cap_para.paragraph_format.keep_with_next = True
        cap_run = cap_para.add_run(cap)
        cap_run.font.size = Pt(9)
        cap_run.font.color.rgb = MUTED
        set_ea(cap_run, BODY_CN, BODY_EN)

    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    center_cols = center_cols or []

    hdr = t.rows[0]
    tr_pr = hdr._tr.get_or_add_trPr()
    th = OxmlElement("w:tblHeader")
    tr_pr.append(th)
    for i, text in enumerate(headers):
        cell = hdr.cells[i]
        para = cell.paragraphs[0]
        para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        para.paragraph_format.space_after = Pt(1)
        run = para.add_run(text)
        run.bold = True
        run.font.size = Pt(size)
        set_ea(run, HEAD_CN, HEAD_CN)
        shade(cell, header_fill)

    for row in rows:
        tr = t.add_row()
        tr_pr = tr._tr.get_or_add_trPr()
        cant = OxmlElement("w:cantSplit")      # 行内不跨页断开
        tr_pr.append(cant)
        cells = tr.cells
        for i, val in enumerate(row):
            para = cells[i].paragraphs[0]
            para.paragraph_format.space_after = Pt(1)
            para.paragraph_format.line_spacing = 1.05
            if i in center_cols:
                para.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = para.add_run(str(val))
            run.font.size = Pt(size)
            run.bold = first_col_bold and i == 0
            set_ea(run, BODY_CN, BODY_EN)

    if widths:
        tblPr = t._tbl.tblPr
        layout = OxmlElement("w:tblLayout")
        layout.set(qn("w:type"), "fixed")
        tblPr.append(layout)
        for i, w in enumerate(widths):
            t.columns[i].width = Cm(w)
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Cm(w)
    # 注意：表格后不再插入空段落——若表格恰好排满整页，空段落会被挤到下一页造成空白页。
    # 表格与后续内容之间的间距由后续标题/段落的段前间距提供。
    return t
