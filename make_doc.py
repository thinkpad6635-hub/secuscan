from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches

doc = Document()
title = doc.add_heading("PROJECT DOCUMENTATION ON", level=0)
title.alignment = WD_ALIGN_PARAGRAPH.CENTER
title = doc.add_heading("SECUCAN - WEB APPLICATION VULNERABILITY SCANNER", level=1)
title.alignment = WD_ALIGN_PARAGRAPH.CENTER

p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.add_run("LJ UNIVERSITY\n").bold = True
p.add_run("Department of Computer Applications\n\n")
p.add_run("MASTER OF COMPUTER APPLICATION (INTEGRATED)\n\n")
p.add_run("A Project Report\n\nSubmitted in partial fulfillment of the requirement for the award of\nMaster of Computer Application (Integrated)\n\nBy\n")
p.add_run("Raj Gondaliya (C-12)\n").bold = True
p.add_run("Prathamesh Patil (C-42)\n").bold = True
p.add_run("Abhishek Kava (C-16)\n\n").bold = True
p.add_run("Under the guidance of\n").bold = True
p.add_run("Pankaj Yadav\n").bold = True
p.add_run("Assistant Professor\n\n")
p.add_run("LJ UNIVERSITY\nAhmedabad\n2024-2026")

doc.add_page_break()
doc.add_heading("TABLE OF CONTENTS", level=1)
toc = [
    ("1. INTRODUCTION","1"),
    ("2. REQUIREMENT DETERMINATION & ANALYSIS","6"),
    ("3. SYSTEM DESIGN","7"),
    ("4. DEVELOPMENT & IMPLEMENTATION","11"),
    ("5. TESTING","15"),
    ("6. SECURITY MEASURES","16"),
    ("7. PROPOSED ENHANCEMENTS","17"),
    ("8. CONCLUSION","18"),
    ("9. BIBLIOGRAPHY","19"),
    ("10. APPENDIX","20"),
]
for item,page in toc:
    p=doc.add_paragraph()
    p.add_run(item + "."*(65-len(item)) + page)
doc.add_page_break()

doc.add_heading("1. INTRODUCTION", level=1)
doc.add_paragraph("SecuScan is a web application vulnerability scanner developed as part of UDP. It detects SQL Injection, Reflected XSS, Missing Security Headers/Cookies issues, and Outdated JavaScript Libraries in a non-destructive manner and provides remediation guidance with severity ratings. It includes authentication, role-based access, scan history, admin oversight, and PDF report generation.")
doc.add_heading("1.1 Objectives", level=2)
for o in ["Detect common vulnerabilities safely", "Provide severity ratings and remediation", "Maintain scan history", "Role-based access control", "Generate PDF reports"]:
    doc.add_paragraph(o, style='List Bullet')

doc.add_page_break()
doc.add_heading("3. SYSTEM DESIGN", level=1)
doc.add_heading("3.1 Use Case Diagram", level=2)
doc.add_paragraph("[Screenshot/Diagram: Use Case Diagram - Actors: User, Admin]")
doc.add_heading("3.2 Class Diagram", level=2)
doc.add_paragraph("[Screenshot/Diagram: Class Diagram - User, Scan, Finding, Remediation]")
doc.add_heading("3.3 Activity Diagram", level=2)
doc.add_paragraph("[Screenshot/Diagram: Activity Diagram - Scan flow]")
doc.add_heading("3.4 Data Dictionary", level=2)
# tables as before simplified
t = doc.add_table(rows=1,cols=3); t.style='Table Grid'
h=t.rows[0].cells; h[0].text='Table'; h[1].text='Key Fields'; h[2].text='Notes'
for tbl,kf,n in [('users','user_id, username, email, password_hash, role, is_active','Auth'),('scans','scan_id,user_id,target_url,status,started_at,completed_at','Scan requests'),('findings','finding_id,scan_id,vuln_type,severity,location,description','Results'),('remediations','remediation_id,vuln_type,fix_summary,code_example,reference_link','Fix KB')]:
    r=t.add_row().cells; r[0].text=tbl; r[1].text=kf; r[2].text=n

doc.add_page_break()
doc.add_heading("4. DEVELOPMENT & IMPLEMENTATION", level=1)
doc.add_heading("4.4 Screenshots of the System", level=2)
for fig in ["Figure 4.1 Landing Page", "Figure 4.2 Login/Register", "Figure 4.3 New Scan", "Figure 4.4 Scan Progress", "Figure 4.5 Results with Remediation", "Figure 4.6 History", "Figure 4.7 PDF Report", "Figure 4.8 Admin Dashboard"]:
    doc.add_paragraph(fig, style='Heading 3')
    doc.add_paragraph("[Insert actual screenshot here]")

doc.add_page_break()
doc.add_heading("8. CONCLUSION", level=1)
doc.add_paragraph("SecuScan meets the objectives of providing a safe, educational web vulnerability scanner with detection, remediation, and reporting capabilities. The project demonstrates secure coding practices and practical application security knowledge.")

doc.add_page_break()
doc.add_heading("9. BIBLIOGRAPHY", level=1)
for ref in ["OWASP Top 10 - https://owasp.org/www-project-top-ten/", "PortSwigger Web Security Academy", "Flask Documentation"]:
    doc.add_paragraph(ref, style='List Bullet')

doc.save(r'F:\secuscan\secuscan_documantation_final.docx')
print('done')
