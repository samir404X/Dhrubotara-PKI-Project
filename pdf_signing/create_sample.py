from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from pki.authority import ROOT

out = ROOT / "runtime" / "sample-report.pdf"
out.parent.mkdir(parents=True, exist_ok=True)
c = canvas.Canvas(str(out), pagesize=A4, pageCompression=0)
c.setTitle("Synthetic Diagnostic Report")
c.setFont("Helvetica-Bold", 18)
c.drawString(60, 790, "Dhrubotara Diagnostics — Synthetic Report")
c.setFont("Helvetica", 11)
lines = ["Report ID: SYN-REPORT-0001", "Patient: SYNTHETIC-PATIENT-001", "Test: Complete Blood Count (CBC)",
         "Result: Demonstration data only — not a medical result.", "Approved by: Dr. Demo Pathologist", "This document contains synthetic academic-project data."]
y = 745
for line in lines:
    c.drawString(60, y, line)
    y -= 28
c.save()
print(f"Created {out}")
