from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer
from reportlab.lib import colors
from ..service import stats, recent_iocs
from ..clock import now
def weekly_report(conn, tier, path):
    """path may be a file path or a file-like object (BytesIO)."""
    st = getSampleStyleSheet(); s = stats(conn, tier); iocs = recent_iocs(conn, tier, 25)
    window = "last 24 hours" if tier == "free" else "full history"
    el = [Paragraph("ThreatView - Weekly Threat Landscape", st["Title"]),
          Paragraph(f"Generated {now():%Y-%m-%d %H:%M} UTC | Plan: {tier.upper()} | Data window: {window}", st["Normal"]), Spacer(1, 12)]
    def tbl(title, rows, head):
        el.append(Paragraph(title, st["Heading2"]))
        t = Table([head] + rows, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#25294a")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#eef1ff")]), ("GRID", (0, 0), (-1, -1), .3, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
        el.extend([t, Spacer(1, 10)])
    tbl("Top source countries", [[r["k"], r["n"]] for r in s["by_country"]] or [["-", 0]], ["Country", "Count"])
    tbl("Top malware categories", [[r["k"], r["n"]] for r in s["by_category"]] or [["-", 0]], ["Category", "Count"])
    tbl("Top targeted industries", [[r["k"], r["n"]] for r in s["by_industry"]] or [["-", 0]], ["Industry", "Count"])
    tbl("Recent IoCs", [[r["type"], r["value"][:40], r["source"], r["country"] or "-", r["category"] or "-", r["seen_at"]] for r in iocs] or [["-"] * 6],
        ["Type", "Value", "Source", "Country", "Category", "Seen (UTC)"])
    el.append(Paragraph("Note: a feed hit is a signal, not proof of compromise. Review before blocking.", st["Italic"]))
    SimpleDocTemplate(path, pagesize=A4).build(el)
    return path
