from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
import os

doc2 = Document()

# Add title
title = doc2.add_heading("PROJECT DOCUMENTATION ON", level=0)
title.alignment = WD_ALIGN_PARAGRAPH.CENTER
title = doc2.add_heading("SECUCAN - WEB APPLICATION VULNERABILITY SCANNER", level=1)
title.alignment = WD_ALIGN_PARAGRAPH.CENTER

# University info
p = doc2.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.add_run("[UNIVERSITY NAME]\n").bold = True
p.add_run("Department of Computer Applications\n\n")
p.add_run("MASTER OF COMPUTER APPLICATION (INTEGRATED)\n\n")
p.add_run("A Project Report\n\nSubmitted in partial fulfillment of the requirement for the award of\nMaster of Computer Application (Integrated)\n\nBy\n[STUDENT NAME 1] (Register No: [XXXXXXX])\n[STUDENT NAME 2] (Register No: [XXXXXXX])\n[STUDENT NAME 3] (Register No: [XXXXXXX])\n\nUnder the guidance of\n[INTERNAL GUIDE NAME]\n[Designation]\n\n[COLLEGE NAME]\n[PLACE]\n[MONTH, YEAR]")

doc2.add_page_break()

# Table of Contents
doc2.add_heading("TABLE OF CONTENTS", level=1)
toc_items = [
    ("1. INTRODUCTION", "1"),
    ("   1.1 Existing System", "2"),
    ("   1.2 Need for the New System", "2"),
    ("   1.3 Objective of the New System", "2"),
    ("   1.4 Problem Definition", "3"),
    ("   1.5 Core Components", "3"),
    ("   1.6 Project Profile", "4"),
    ("   1.7 Assumptions and Constraints", "4"),
    ("   1.8 Advantages and Limitations", "4"),
    ("2. PROJECT PLANNING", "5"),
    ("   2.1 Team Details and Roles", "5"),
    ("   2.2 Proposed Timeline (Gantt Chart)", "5"),
    ("3. REQUIREMENT DETERMINATION & ANALYSIS", "6"),
    ("   3.1 Requirement Determination", "6"),
    ("   3.2 Targeted Users", "6"),
    ("4. SYSTEM DESIGN", "7"),
    ("   4.1 Use Case Diagram", "7"),
    ("   4.2 Class Diagram", "7"),
    ("   4.3 Interaction Diagram", "8"),
    ("   4.4 Activity Diagram", "8"),
    ("   4.5 Data Dictionary", "9"),
    ("5. DEVELOPMENT", "10"),
    ("   5.1 Development Approach", "10"),
    ("   5.2 Coding Standards", "10"),
    ("   5.3 GitHub Repository Details", "11"),
    ("   5.4 AI Tools/Libraries/APIs Used", "11"),
    ("   5.5 Screenshots & Implementation Details", "12"),
    ("6. PROPOSED ENHANCEMENTS", "13"),
    ("7. CONCLUSION", "14"),
    ("8. BIBLIOGRAPHY", "15"),
]
for item, page in toc_items:
    p = doc2.add_paragraph()
    p.add_run(item + "." * (60 - len(item)) + page)

doc2.add_page_break()

# 1. INTRODUCTION
doc2.add_heading("1. INTRODUCTION", level=1)
doc2.add_paragraph("In today's digital era, web applications have become an integral part of business operations across all sectors. With the increasing dependency on web-based services, the risk of security vulnerabilities has also grown significantly. Attackers constantly exploit weaknesses such as SQL Injection, Cross-Site Scripting (XSS), missing security headers, and use of outdated libraries to compromise sensitive data and systems. SecuScan is a web-based vulnerability scanner developed as an educational project to identify common security flaws in web applications in a safe, non-destructive manner. The application helps users understand web security vulnerabilities and provides practical remediation guidance.")

doc2.add_heading("1.1 Existing System", level=2)
doc2.add_paragraph("The existing method of web application security testing is largely manual or relies on expensive commercial tools. Manual penetration testing requires specialized expertise, is time-consuming, and may not be feasible for students or small organizations. Commercial scanners such as Burp Suite Professional, Acunetix, or Nessus are powerful but come with high licensing costs, making them inaccessible to learners. Additionally, many of these tools are complex and do not provide beginner-friendly explanations of vulnerabilities and their fixes.")

doc2.add_heading("1.2 Need for the New System", level=2)
doc2.add_paragraph("There is a growing need for an affordable, educational, and user-friendly web vulnerability scanner that can demonstrate common security issues without exploiting them. SecuScan addresses this need by providing a controlled environment to scan authorized URLs, detect vulnerabilities, understand their impact, and learn proper remediation techniques. The system promotes ethical hacking practices by enforcing strict authorization checks and blocking scans of unauthorized or private targets.")

doc2.add_heading("1.3 Objective of the New System", level=2)
obj_list = [
    "To develop a web-based application for scanning authorized web applications for common vulnerabilities.",
    "To detect SQL Injection (Error-based and Boolean-based), Reflected XSS, Security Header/Cookie misconfigurations, and outdated JavaScript libraries.",
    "To implement SSRF protection by blocking private, loopback, and unauthorized targets.",
    "To provide plain-English remediation advice with code examples for each vulnerability.",
    "To generate downloadable PDF reports of scan results.",
    "To implement user authentication, role-based access control (User/Admin), and scan history tracking.",
    "To provide a real-time dashboard showing scan progress and results."
]
for obj in obj_list:
    doc2.add_paragraph(obj, style="List Bullet")

doc2.add_heading("1.4 Problem Definition", level=2)
doc2.add_paragraph("The problem is to design and develop 'SecuScan', a non-destructive web application vulnerability scanner that allows authenticated users to scan only authorized URLs. The system should crawl the target within defined limits, detect four categories of common vulnerabilities, store findings with severity levels, provide remediation guidance, and generate comprehensive PDF reports while ensuring security and ethical usage.")

doc2.add_heading("1.5 Core Components", level=2)
comp = [
    ("Authentication Module", "Handles user registration, login, logout, profile management, and role-based access control."),
    ("SSRF Guard Module", "Validates target URLs, blocks private/loopback addresses, and prevents server-side request forgery."),
    ("Crawler Module", "Performs same-origin crawling with depth-1 limit, request budget (150 requests), timeout (8s), and size restrictions."),
    ("Scanner Engine", "Coordinates SQL Injection, Reflected XSS, Security Headers/Cookies, and Outdated Libraries modules."),
    ("Remediation Module", "Provides fix summaries, code examples, and reference links for each vulnerability type."),
    ("Reports Module", "Generates PDF reports using ReportLab with escaped content."),
    ("Admin Module", "Provides system statistics, user management, and scan oversight for administrators."),
    ("Dashboard/Frontend", "Responsive web interface with real-time scan progress polling.")
]
for name, desc in comp:
    p = doc2.add_paragraph(style="List Bullet")
    p.add_run(name + ": ").bold = True
    p.add_run(desc)

doc2.add_heading("1.6 Project Profile", level=2)
profile = [
    ("Project Title", "SecuScan - Web Application Vulnerability Scanner"),
    ("Project Type", "Web Application (Educational Project)"),
    ("Platform", "Cross-platform (Windows/Linux/macOS)"),
    ("Front End", "HTML5, CSS3, JavaScript (Vanilla)"),
    ("Back End", "Python 3.11+, Flask"),
    ("Database", "SQLite (Default), PostgreSQL (Supported)"),
    ("Tools/Technologies", "Flask-Login, SQLAlchemy, ReportLab, Requests, BeautifulSoup4, lxml"),
    ("Duration", "[Project Duration]"),
    ("Team Size", "3 Members"),
]
table = doc2.add_table(rows=1, cols=2)
table.style = "Light Grid Accent 1"
hdr_cells = table.rows[0].cells
hdr_cells[0].text = "Attribute"
hdr_cells[1].text = "Details"
for attr, detail in profile:
    row_cells = table.add_row().cells
    row_cells[0].text = attr
    row_cells[1].text = detail

doc2.add_heading("1.7 Assumptions and Constraints", level=2)
doc2.add_heading("Assumptions:", level=3)
assumptions = [
    "Users will only scan URLs they own or have permission to test.",
    "The target web applications are accessible over HTTP/HTTPS.",
    "Internet connectivity is available for scanning external authorized targets.",
    "Users have basic knowledge of web application security concepts."
]
for a in assumptions:
    doc2.add_paragraph(a, style="List Bullet")

doc2.add_heading("Constraints:", level=3)
constraints = [
    "Same-origin crawling limited to depth-1 with maximum 15 pages.",
    "Request budget limited to 150 requests per scan with 8-second timeout per request.",
    "Response size capped at 2 MB per request.",
    "Only non-destructive probes are used (no exploitation, brute force, or data extraction).",
    "Private and loopback targets blocked by default for security.",
    "Single-process architecture for in-memory scan progress tracking."
]
for c in constraints:
    doc2.add_paragraph(c, style="List Bullet")

doc2.add_heading("1.8 Advantages and Limitations", level=2)
doc2.add_heading("Advantages:", level=3)
advantages = [
    "Educational tool for learning web application security.",
    "Cost-effective alternative to commercial scanners.",
    "Provides detailed remediation guidance with code examples.",
    "Implements strong security controls (SSRF guard, authentication, CSRF protection).",
    "Generates professional PDF reports.",
    "Non-destructive scanning approach."
]
for adv in advantages:
    doc2.add_paragraph(adv, style="List Bullet")

doc2.add_heading("Limitations:", level=3)
limitations = [
    "Limited to detection of 4 categories of vulnerabilities.",
    "Depth-1 crawling only, may miss vulnerabilities in deeply nested pages.",
    "Uses offline library database, not a real-time CVE feed.",
    "Not designed for comprehensive penetration testing.",
    "Single-process deployment model."
]
for lim in limitations:
    doc2.add_paragraph(lim, style="List Bullet")

doc2.add_page_break()

# 2. PROJECT PLANNING
doc2.add_heading("2. PROJECT PLANNING", level=1)
doc2.add_heading("2.1 Team Details and Roles", level=2)
team = [
    ("[Student Name 1]", "Frontend Developer", "UI design, client-side logic, API integration"),
    ("[Student Name 2]", "Backend Developer", "Server logic, scanner modules, API endpoints"),
    ("[Student Name 3]", "Database Designer & Tester", "Database design, testing, documentation")
]
table = doc2.add_table(rows=1, cols=3)
table.style = "Light Grid Accent 1"
hdr = table.rows[0].cells
hdr[0].text = "Team Member"
hdr[1].text = "Role"
hdr[2].text = "Responsibilities"
for member, role, resp in team:
    row = table.add_row().cells
    row[0].text = member
    row[1].text = role
    row[2].text = resp

doc2.add_heading("2.2 Proposed Timeline (Gantt Chart)", level=2)
timeline = [
    ("Requirement Analysis", "Week 1-2", "Analysis of requirements, study of existing systems"),
    ("System Design", "Week 3-4", "Use case, class diagrams, database design"),
    ("Frontend Development", "Week 5-6", "HTML/CSS/JS implementation"),
    ("Backend Development", "Week 6-7", "Flask APIs, scanner modules, authentication"),
    ("Database Implementation", "Week 7", "Models, migrations, data seeding"),
    ("Integration", "Week 8", "Frontend-backend integration"),
    ("Testing", "Week 9", "Unit testing, integration testing, bug fixes"),
    ("Documentation", "Week 10", "Report preparation, diagrams"),
    ("Final Review & Presentation", "Week 11-12", "Review, corrections, final submission")
]
table = doc2.add_table(rows=1, cols=3)
table.style = "Light Grid Accent 1"
hdr = table.rows[0].cells
hdr[0].text = "Activity"
hdr[1].text = "Duration"
hdr[2].text = "Description"
for act, dur, desc in timeline:
    row = table.add_row().cells
    row[0].text = act
    row[1].text = dur
    row[2].text = desc

doc2.add_page_break()

# 3. REQUIREMENT DETERMINATION & ANALYSIS
doc2.add_heading("3. REQUIREMENT DETERMINATION & ANALYSIS", level=1)
doc2.add_heading("3.1 Requirement Determination", level=2)
doc2.add_paragraph("Requirements for SecuScan were gathered through the following approaches:")
methods = [
    "Study of web application security vulnerabilities (OWASP Top 10)",
    "Analysis of existing vulnerability scanners and their limitations",
    "Review of project requirements and constraints",
    "Discussion among team members to identify core functionalities"
]
for m in methods:
    doc2.add_paragraph(m, style="List Bullet")

doc2.add_heading("Functional Requirements:", level=3)
func_req = [
    "User registration and authentication system",
    "URL submission with authorization confirmation",
    "Automated crawling and vulnerability scanning",
    "Storage and display of scan results with severity levels",
    "Remediation advice for each vulnerability",
    "PDF report generation and download",
    "Admin panel for user and scan management",
    "Scan history for authenticated users"
]
for fr in func_req:
    doc2.add_paragraph(fr, style="List Bullet")

doc2.add_heading("Non-Functional Requirements:", level=3)
nonfunc_req = [
    "Security: SSRF protection, secure authentication, input validation",
    "Performance: Efficient crawling within time and resource limits",
    "Usability: Simple and intuitive user interface",
    "Reliability: Proper error handling and status tracking",
    "Scalability: Support for SQLite and PostgreSQL databases",
    "Maintainability: Modular code structure following MVC pattern"
]
for nfr in nonfunc_req:
    doc2.add_paragraph(nfr, style="List Bullet")

doc2.add_heading("3.2 Targeted Users", level=2)
users = [
    ("Students/Learners", "To understand web application vulnerabilities in a safe learning environment"),
    ("Developers", "To test their own applications for common security flaws before deployment"),
    ("Security Enthusiasts", "To practice ethical web security testing on authorized targets"),
    ("Administrators", "To monitor system usage and manage users")
]
table = doc2.add_table(rows=1, cols=2)
table.style = "Light Grid Accent 1"
hdr = table.rows[0].cells
hdr[0].text = "User Type"
hdr[1].text = "Purpose"
for ut, purpose in users:
    row = table.add_row().cells
    row[0].text = ut
    row[1].text = purpose

doc2.add_page_break()

# 4. SYSTEM DESIGN
doc2.add_heading("4. SYSTEM DESIGN", level=1)
doc2.add_heading("4.1 Use Case Diagram", level=2)
doc2.add_paragraph("The Use Case Diagram illustrates the interactions between actors (User and Admin) and the system functionalities.")
doc2.add_paragraph("Actors:", style="List Bullet")
doc2.add_paragraph("  - User: Can register, login, submit scans, view results, download reports", style="List Bullet")
doc2.add_paragraph("  - Admin: Has all user privileges plus access to admin dashboard, user management, system statistics", style="List Bullet")
doc2.add_paragraph("[Use Case Diagram to be inserted here]")

doc2.add_heading("4.2 Class Diagram", level=2)
doc2.add_paragraph("The Class Diagram shows the structure of the system with classes, attributes, methods, and relationships.")
doc2.add_paragraph("Main Classes:")
classes = [
    "User - Represents system users with authentication details",
    "Scan - Represents a scan request with status and timestamps",
    "Finding - Represents discovered vulnerabilities",
    "Remediation - Stores fix advice for vulnerability types"
]
for c in classes:
    doc2.add_paragraph(c, style="List Bullet")
doc2.add_paragraph("[Class Diagram to be inserted here]")

doc2.add_heading("4.3 Interaction Diagram", level=2)
doc2.add_paragraph("The Sequence Diagram shows the flow of interactions during a scan operation:")
seq = [
    "1. User submits scan request through frontend",
    "2. API validates user, target URL, and applies SSRF guard",
    "3. Scan record created with status 'queued'",
    "4. Background worker picks up scan and sets status to 'running'",
    "5. Crawler fetches target pages within limits",
    "6. Scanner modules analyze and detect vulnerabilities",
    "7. Findings saved to database with status 'completed'",
    "8. Frontend polls for updates and displays results"
]
for s in seq:
    doc2.add_paragraph(s, style="List Bullet")
doc2.add_paragraph("[Sequence Diagram to be inserted here]")

doc2.add_heading("4.4 Activity Diagram", level=2)
doc2.add_paragraph("The Activity Diagram depicts the workflow of the scanning process from user request to report generation.")
doc2.add_paragraph("[Activity Diagram to be inserted here]")

doc2.add_heading("4.5 Data Dictionary", level=2)
doc2.add_paragraph("Detailed database schema as implemented in the system:")

doc2.add_heading("Table: users", level=3)
users_cols = [
    ("user_id", "INTEGER", "PK, Auto Increment"),
    ("username", "VARCHAR(50)", "Unique, Not Null"),
    ("email", "VARCHAR(100)", "Unique, Not Null"),
    ("password_hash", "VARCHAR(255)", "Not Null"),
    ("role", "VARCHAR(20)", "Not Null, Default: user"),
    ("created_at", "DATETIME(TZ)", "Not Null"),
    ("is_active", "BOOLEAN", "Not Null, Default: true")
]
table = doc2.add_table(rows=1, cols=3)
table.style = "Light Grid Accent 1"
hdr = table.rows[0].cells
hdr[0].text = "Field"
hdr[1].text = "Type"
hdr[2].text = "Description"
for field, dtype, desc in users_cols:
    row = table.add_row().cells
    row[0].text = field
    row[1].text = dtype
    row[2].text = desc

doc2.add_heading("Table: scans", level=3)
scans_cols = [
    ("scan_id", "INTEGER", "PK, Auto Increment"),
    ("user_id", "INTEGER", "FK -> users(user_id), Indexed"),
    ("target_url", "VARCHAR(255)", "Not Null"),
    ("status", "VARCHAR(20)", "Not Null, Default: queued, Indexed"),
    ("started_at", "DATETIME(TZ)", "Nullable"),
    ("completed_at", "DATETIME(TZ)", "Nullable")
]
table = doc2.add_table(rows=1, cols=3)
table.style = "Light Grid Accent 1"
hdr = table.rows[0].cells
hdr[0].text = "Field"
hdr[1].text = "Type"
hdr[2].text = "Description"
for field, dtype, desc in scans_cols:
    row = table.add_row().cells
    row[0].text = field
    row[1].text = dtype
    row[2].text = desc

doc2.add_heading("Table: findings", level=3)
findings_cols = [
    ("finding_id", "INTEGER", "PK, Auto Increment"),
    ("scan_id", "INTEGER", "FK -> scans(scan_id) ON DELETE CASCADE"),
    ("vuln_type", "VARCHAR(50)", "Not Null"),
    ("severity", "VARCHAR(20)", "Not Null"),
    ("location", "VARCHAR(255)", "Not Null"),
    ("description", "TEXT", "Not Null")
]
table = doc2.add_table(rows=1, cols=3)
table.style = "Light Grid Accent 1"
hdr = table.rows[0].cells
hdr[0].text = "Field"
hdr[1].text = "Type"
hdr[2].text = "Description"
for field, dtype, desc in findings_cols:
    row = table.add_row().cells
    row[0].text = field
    row[1].text = dtype
    row[2].text = desc

doc2.add_heading("Table: remediations", level=3)
rem_cols = [
    ("remediation_id", "INTEGER", "PK, Auto Increment"),
    ("vuln_type", "VARCHAR(50)", "Unique, Not Null"),
    ("fix_summary", "VARCHAR(255)", "Not Null"),
    ("code_example", "TEXT", "Not Null"),
    ("reference_link", "VARCHAR(255)", "Not Null")
]
table = doc2.add_table(rows=1, cols=3)
table.style = "Light Grid Accent 1"
hdr = table.rows[0].cells
hdr[0].text = "Field"
hdr[1].text = "Type"
hdr[2].text = "Description"
for field, dtype, desc in rem_cols:
    row = table.add_row().cells
    row[0].text = field
    row[1].text = dtype
    row[2].text = desc

doc2.add_page_break()

# 5. DEVELOPMENT
doc2.add_heading("5. DEVELOPMENT", level=1)
doc2.add_heading("5.1 Development Approach", level=2)
doc2.add_paragraph("SecuScan follows the Model-View-Controller (MVC) architectural pattern:")
mvc = [
    ("Model", "SQLAlchemy models (User, Scan, Finding, Remediation) handle data structure and database interactions"),
    ("View", "Frontend HTML/CSS/JavaScript templates provide the user interface"),
    ("Controller", "Flask blueprints (auth, scans, admin, reports) handle business logic and request processing")
]
for m, d in mvc:
    p = doc2.add_paragraph(style="List Bullet")
    p.add_run(m + ": ").bold = True
    p.add_run(d)

doc2.add_heading("5.2 Coding Standards", level=2)
standards = [
    "Follow PEP 8 guidelines for Python code",
    "Use meaningful variable and function names",
    "Implement modular and reusable code components",
    "Add proper error handling and validation",
    "Use type hints where appropriate",
    "Keep functions small and focused on single responsibility",
    "Follow RESTful API design principles",
    "Use secure coding practices (input validation, output escaping)"
]
for s in standards:
    doc2.add_paragraph(s, style="List Bullet")

doc2.add_heading("5.3 GitHub Repository Details", level=2)
repo_info = [
    ("Repository Name", "[GitHub Repository Name]"),
    ("Repository URL", "[https://github.com/username/secuscan]"),
    ("Branch", "main"),
    ("Version Control", "Git")
]
table = doc2.add_table(rows=1, cols=2)
table.style = "Light Grid Accent 1"
hdr = table.rows[0].cells
hdr[0].text = "Details"
hdr[1].text = "Value"
for d, v in repo_info:
    row = table.add_row().cells
    row[0].text = d
    row[1].text = v

doc2.add_heading("5.4 AI Tools/Libraries/APIs Used (if any)", level=2)
libs = [
    ("Flask", "Web framework for building the application"),
    ("Flask-Login", "User session management and authentication"),
    ("SQLAlchemy", "ORM for database operations"),
    ("Werkzeug", "Password hashing and security utilities"),
    ("Requests", "HTTP library for making requests to target URLs"),
    ("BeautifulSoup4 & lxml", "HTML parsing for crawling and analysis"),
    ("ReportLab", "PDF report generation"),
    ("python-dotenv", "Environment variable management")
]
table = doc2.add_table(rows=1, cols=2)
table.style = "Light Grid Accent 1"
hdr = table.rows[0].cells
hdr[0].text = "Library/Tool"
hdr[1].text = "Purpose"
for l, purpose in libs:
    row = table.add_row().cells
    row[0].text = l
    row[1].text = purpose

doc2.add_heading("5.5 Screenshots & Implementation Details", level=2)
screenshots = [
    ("Home/Login Page", "User authentication interface with login and registration forms"),
    ("Dashboard", "Main dashboard showing scan submission form and recent scans"),
    ("Scan Progress", "Real-time scan progress with module status and logs"),
    ("Scan Results", "Detailed findings with severity, location, description, and remediation"),
    ("PDF Report", "Generated PDF report with summary and vulnerability details"),
    ("Admin Dashboard", "System statistics and management interface for administrators")
]
for title, desc in screenshots:
    p = doc2.add_paragraph(style="List Bullet")
    p.add_run(title + ": ").bold = True
    p.add_run(desc)
doc2.add_paragraph("[Screenshots to be inserted here]")

doc2.add_page_break()

# 6. PROPOSED ENHANCEMENTS
doc2.add_heading("6. PROPOSED ENHANCEMENTS", level=1)
enhancements = [
    "Support for authenticated scanning (form-based login sessions)",
    "Addition of more vulnerability checks (CSRF, File Inclusion, Command Injection)",
    "Integration with real-time CVE database for library vulnerabilities",
    "Support for deeper crawling (configurable depth)",
    "Export reports in multiple formats (HTML, JSON, XML)",
    "Scheduled/automated scanning functionality",
    "User notification system for completed scans",
    "API rate limiting improvements and distributed deployment support",
    "Interactive remediation with copy-to-clipboard functionality",
    "Integration with vulnerability databases for enhanced detection"
]
for e in enhancements:
    doc2.add_paragraph(e, style="List Bullet")

doc2.add_page_break()

# 7. CONCLUSION
doc2.add_heading("7. CONCLUSION", level=1)
doc2.add_paragraph("SecuScan successfully demonstrates the implementation of a web-based vulnerability scanner for educational purposes. The project achieves its objectives by providing a safe, non-destructive platform to detect common web security vulnerabilities including SQL Injection, Reflected XSS, security header misconfigurations, and outdated JavaScript libraries. The system incorporates essential security features such as SSRF protection, authentication, role-based access control, and ethical usage enforcement. By providing plain-English remediation guidance with code examples, SecuScan not only identifies vulnerabilities but also educates users on how to fix them. The project has enhanced our understanding of web application security, secure coding practices, and full-stack web development using Flask and modern web technologies. While the scanner has certain limitations, it serves as an excellent foundation for learning and can be extended with additional features in the future.")

doc2.add_page_break()

# 8. BIBLIOGRAPHY
doc2.add_heading("8. BIBLIOGRAPHY", level=1)
refs = [
    "OWASP Foundation. 'OWASP Top Ten Web Application Security Risks.' https://owasp.org/www-project-top-ten/",
    "Flask Documentation. 'Flask: Web Development, One Drop at a Time.' https://flask.palletsprojects.com/",
    "SQLAlchemy Documentation. 'SQLAlchemy - The Database Toolkit for Python.' https://www.sqlalchemy.org/",
    "PortSwigger. 'Web Security Academy.' https://portswigger.net/web-security",
    "Mozilla Developer Network (MDN). 'Web Security.' https://developer.mozilla.org/en-US/docs/Web/Security",
    "Stuttard, Dafydd and Pinto, Marcus. 'The Web Application Hacker's Handbook: Finding and Exploiting Security Flaws', Wiley, 2nd Edition.",
    "ReportLab Documentation. 'ReportLab - PDF Library for Python.' https://www.reportlab.com/docs/reportlab-userguide.pdf"
]
for r in refs:
    doc2.add_paragraph(r, style="List Bullet")

# Save the document
output_path = r"F:\secuscan\SecuScan_Application_Documentation.docx"
doc2.save(output_path)
print("Document saved to: " + output_path)
