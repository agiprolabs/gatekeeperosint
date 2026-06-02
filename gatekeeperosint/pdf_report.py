# gatekeeperosint/pdf_report.py
"""PDF report generation utility using ReportLab."""

import os
from datetime import datetime
from typing import Any, Dict

from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    """Canvas subclass to dynamically compute total pages and draw headers/footers."""
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#4B5563"))
        
        # Header (pages 2+)
        if self._pageNumber > 1:
            self.setStrokeColor(colors.HexColor("#E5E7EB"))
            self.setLineWidth(0.5)
            self.line(54, 740, 558, 740)
            self.drawString(54, 745, "GATEKEEPEROSINT CONSOLIDATED INTEL REPORT")
        
        # Footer (all pages)
        self.setStrokeColor(colors.HexColor("#E5E7EB"))
        self.setLineWidth(0.5)
        self.line(54, 55, 558, 55)
        
        page_text = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(558, 40, page_text)
        
        gen_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.drawString(54, 40, f"Generated: {gen_time} | Classification: Confidential / Authorized OSINT Research")
        self.restoreState()

def generate_pdf_report(dossier: Dict[str, Any], output_path: str) -> None:
    """Generate a branded, high-quality PDF report from dossier data."""
    # Setup document: margins of 0.75in (54 points)
    # Target height/top margins adjusted to leave space for headers and footers
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=72,
        bottomMargin=72
    )
    
    styles = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=24,
        leading=28,
        textColor=colors.HexColor("#1E3A8A"),
        spaceAfter=15
    )
    
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#4B5563"),
        spaceAfter=30
    )
    
    h1_style = ParagraphStyle(
        'SectionHeader',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=14,
        leading=18,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=15,
        spaceAfter=8,
        keepWithNext=True
    )
    
    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['BodyText'],
        fontName='Helvetica',
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#1F2937")
    )
    
    code_style = ParagraphStyle(
        'CodeStyle',
        parent=styles['Code'],
        fontName='Courier',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#111827")
    )

    cell_style = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#1F2937")
    )

    cell_bold_style = ParagraphStyle(
        'TableCellBold',
        parent=cell_style,
        fontName='Helvetica-Bold'
    )

    story = []
    
    # --- PAGE 1: HEADER & METADATA ---
    story.append(Spacer(1, 15))
    story.append(Paragraph("GatekeeperOSINT Intel Report", title_style))
    story.append(Paragraph("Unified OSINT Entity Link Graph & Property Dossier Summary", subtitle_style))
    
    # Target Meta Table
    meta_data = [
        [Paragraph("Report Parameters", cell_bold_style), ""],
        [Paragraph("Seed Target:", cell_bold_style), Paragraph(dossier.get("seed", ""), body_style)],
        [Paragraph("Target Type:", cell_bold_style), Paragraph(dossier.get("seed_type", "").upper(), body_style)],
        [Paragraph("Max Scan Depth:", cell_bold_style), Paragraph(str(dossier.get("max_depth", 2)), body_style)],
        [Paragraph("Total Discovered Nodes:", cell_bold_style), Paragraph(str(len(dossier.get("graph", {}).get("entities", []))), body_style)],
        [Paragraph("Total Discovered Links:", cell_bold_style), Paragraph(str(len(dossier.get("graph", {}).get("links", []))), body_style)]
    ]
    
    meta_table = Table(meta_data, colWidths=[150, 354])
    meta_table.setStyle(TableStyle([
        ('SPAN', (0, 0), (1, 0)),
        ('BACKGROUND', (0, 0), (1, 0), colors.HexColor("#E5E7EB")),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#D1D5DB")),
    ]))
    
    story.append(meta_table)
    story.append(Spacer(1, 25))
    
    # --- SECTION 1: RESOLVED ENTITIES ---
    story.append(Paragraph("1. Resolved Entity Inventory", h1_style))
    story.append(Paragraph(
        "The following unique intelligence nodes/identifiers were discovered and cataloged in the fusion database during recursive execution:", 
        body_style
    ))
    story.append(Spacer(1, 8))
    
    entities = dossier.get("graph", {}).get("entities", [])
    
    if not entities:
        story.append(Paragraph("No entities discovered.", body_style))
    else:
        # Entities Table
        ent_headers = [Paragraph("Entity Value / Identifier", cell_bold_style), Paragraph("Type", cell_bold_style), Paragraph("Compliance Scope", cell_bold_style)]
        ent_rows = [ent_headers]
        for e in entities:
            ent_rows.append([
                Paragraph(e.get("value", ""), cell_style),
                Paragraph(e.get("type", "").upper(), cell_style),
                Paragraph(e.get("permitted_use", "general").upper(), cell_style)
            ])
            
        ent_table = Table(ent_rows, colWidths=[280, 110, 114])
        ent_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#F3F4F6")),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#F9FAFB")]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E5E7EB")),
        ]))
        story.append(ent_table)
        
    story.append(PageBreak())
    
    # --- PAGE 2: RELATIONSHIP GRAPH ---
    story.append(Paragraph("2. Threat Graph Relationships", h1_style))
    story.append(Paragraph(
        "The following multi-dimensional correlations and links were mapped between the resolved entity nodes:", 
        body_style
    ))
    story.append(Spacer(1, 8))
    
    links = dossier.get("graph", {}).get("links", [])
    
    if not links:
        story.append(Paragraph("No relationship links discovered.", body_style))
    else:
        # Resolve names for display
        ent_map = {e["id"]: e["value"] for e in entities}
        
        link_headers = [Paragraph("Source Entity", cell_bold_style), Paragraph("Relationship Type", cell_bold_style), Paragraph("Target Entity", cell_bold_style), Paragraph("Source Provider", cell_bold_style)]
        link_rows = [link_headers]
        for l in links:
            src_val = ent_map.get(l.get("source_id"), "Unknown")
            tgt_val = ent_map.get(l.get("target_id"), "Unknown")
            
            link_rows.append([
                Paragraph(src_val, cell_style),
                Paragraph(l.get("type", "").replace("_", " ").title(), cell_style),
                Paragraph(tgt_val, cell_style),
                Paragraph(l.get("provider", ""), cell_style)
            ])
            
        link_table = Table(link_rows, colWidths=[150, 120, 150, 84])
        link_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#F3F4F6")),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#F9FAFB")]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E5E7EB")),
        ]))
        story.append(link_table)
        
    story.append(Spacer(1, 20))
    story.append(Paragraph("3. Executive Intel Briefing", h1_style))
    brief_text = (
        "<b>Investigation Context:</b> A recursive search was executed to identify municipal, corporate, and court "
        "records linking to the seed target. The resulting graph traces properties, owners, and legal proceedings. "
        "Any links resolving to court listener dockets represent active or historic litigation matches which should "
        "be vetted manually via their respective URLs."
    )
    story.append(Paragraph(brief_text, body_style))
    
    # Build document
    doc.build(story, canvasmaker=NumberedCanvas)


def generate_markdown_report(dossier: Dict[str, Any], output_path: str) -> None:
    """Generate a clean markdown report of the dossier."""
    lines = [
        f"# GatekeeperOSINT Intel Report",
        f"**Generated on:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"",
        f"## 1. Parameters Summary",
        f"- **Seed Target:** `{dossier.get('seed')}`",
        f"- **Seed Type:** `{dossier.get('seed_type')}`",
        f"- **Scan Depth:** `{dossier.get('max_depth')}`",
        f"- **Total Nodes:** {len(dossier.get('graph', {}).get('entities', []))}",
        f"- **Total Links:** {len(dossier.get('graph', {}).get('links', []))}",
        f"",
        f"## 2. Discovered Entities",
        f"| Entity Value / Identifier | Type | Compliance Scope |",
        f"| :--- | :--- | :--- |"
    ]
    for e in dossier.get("graph", {}).get("entities", []):
        lines.append(f"| `{e.get('value')}` | {e.get('type').upper()} | {e.get('permitted_use').upper()} |")
        
    lines.extend([
        f"",
        f"## 3. Mapped Relationships",
        f"| Source Entity | Relationship Type | Target Entity | Provider |",
        f"| :--- | :--- | :--- | :--- |"
    ])
    
    entities = dossier.get("graph", {}).get("entities", [])
    ent_map = {e["id"]: e["value"] for e in entities}
    for l in dossier.get("graph", {}).get("links", []):
        src_val = ent_map.get(l.get("source_id"), "Unknown")
        tgt_val = ent_map.get(l.get("target_id"), "Unknown")
        rel_type = l.get("type", "").replace("_", " ").title()
        lines.append(f"| `{src_val}` | {rel_type} | `{tgt_val}` | {l.get('provider')} |")
        
    lines.extend([
        f"",
        f"## 4. Intel Briefing",
        f"This dossier traces properties, owners, and legal proceedings resolved during the recursive search scan. "
        f"Litigation and docket records are sourced from CourtListener and municipal registries."
    ])
    
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
