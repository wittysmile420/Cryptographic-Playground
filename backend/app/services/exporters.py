from __future__ import annotations

import csv
import io
import json
from typing import Any

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas


def export_payload(format_name: str, payload: dict[str, Any], filename: str) -> dict[str, Any]:
    if format_name == "json":
        data = json.dumps(payload, indent=2).encode("utf-8")
        mime_type = "application/json"
        extension = "json"
    elif format_name == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["key", "value"])
        for key, value in payload.items():
            writer.writerow([key, json.dumps(value)])
        data = buffer.getvalue().encode("utf-8")
        mime_type = "text/csv"
        extension = "csv"
    else:
        pdf_buffer = io.BytesIO()
        pdf = canvas.Canvas(pdf_buffer, pagesize=letter)
        pdf.setFont("Helvetica-Bold", 16)
        pdf.drawString(40, 750, "Cryptographic Playground Report")
        pdf.setFont("Helvetica", 10)
        y = 720
        for key, value in payload.items():
            pdf.drawString(40, y, f"{key}: {json.dumps(value)[:110]}")
            y -= 16
            if y < 60:
                pdf.showPage()
                pdf.setFont("Helvetica", 10)
                y = 750
        pdf.save()
        data = pdf_buffer.getvalue()
        mime_type = "application/pdf"
        extension = "pdf"
    return {
        "filename": f"{filename}.{extension}",
        "mime_type": mime_type,
        "content_base64": json.dumps(list(data)),
        "size": len(data),
    }
