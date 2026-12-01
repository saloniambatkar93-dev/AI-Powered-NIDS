"""CSV and PDF security reports."""
import io
from datetime import datetime
from typing import Dict, List

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def logs_to_csv(rows: List[Dict]) -> bytes:
    return pd.DataFrame(rows).to_csv(index=False).encode("utf-8")


def _table(data, widths=None):
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                           ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTSIZE", (0, 0), (-1, -1), 8),
                           ("GRID", (0, 0), (-1, -1), 0.25, colors.grey)]))
    return t


def build_pdf(stats: Dict, alerts: List[Dict]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title="NIDS Security Report")
    st = getSampleStyleSheet()
    story = [Paragraph("NIDS Security Report", st["Title"]),
             Paragraph(f"Generated {datetime.now():%Y-%m-%d %H:%M:%S}", st["Normal"]), Spacer(1, 12),
             Paragraph("Summary", st["Heading2"]),
             _table([["Metric", "Value"], ["Total flows analysed", stats["total_flows"]],
                     ["Normal flows", stats["normal_flows"]], ["Malicious flows", stats["malicious_flows"]],
                     ["Attack detection %", stats["attack_detection_percent"]]], [250, 120]), Spacer(1, 12),
             Paragraph("Attacks by category", st["Heading2"]),
             _table([["Category", "Flows"]] + [[k, v] for k, v in stats["by_category"].items()] or [["-", 0]]),
             Spacer(1, 12), Paragraph("Alerts by severity", st["Heading2"]),
             _table([["Severity", "Alerts"]] + [[k, v] for k, v in stats["by_severity"].items()]), Spacer(1, 12),
             Paragraph("Top suspicious source IPs", st["Heading2"]),
             _table([["Source IP", "Alerts"]] + [[t["src_ip"], t["alerts"]] for t in stats["top_sources"]]),
             Spacer(1, 12), Paragraph("Most recent alerts (max 30)", st["Heading2"]),
             _table([["Time", "Source", "Destination", "Category", "Severity"]] +
                    [[a["timestamp"][:19], a["src_ip"], a["dst_ip"], a["attack_category"], a["severity"]]
                     for a in alerts[:30]])]
    doc.build(story)
    return buf.getvalue()
