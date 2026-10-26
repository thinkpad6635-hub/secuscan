"""Tests for PDF report generation and access control."""

from backend.app.extensions import db
from backend.app.models import Finding, Remediation, Scan, User, utcnow
from backend.app.reports.pdf import build_report


def make_user(username="alice"):
    user = User(username=username, email=f"{username}@example.com", role="user")
    user.set_password("Password1")
    db.session.add(user)
    db.session.commit()
    return user


def make_scan(user, status="completed", findings=None):
    scan = Scan(
        user_id=user.user_id,
        target_url="http://127.0.0.1:5000/",
        status=status,
        started_at=utcnow(),
        completed_at=utcnow() if status == "completed" else None,
    )
    scan.user = user
    for data in findings or []:
        scan.findings.append(Finding(**data))
    db.session.add(scan)
    db.session.commit()
    return scan


def login(client, headers, username="alice"):
    return client.post(
        "/api/auth/login",
        json={"email": f"{username}@example.com", "password": "Password1"},
        headers=headers,
    )


def test_pdf_starts_with_marker(app):
    user = make_user()
    scan = make_scan(user)
    pdf = build_report(scan, [])
    assert pdf.startswith(b"%PDF")


def test_zero_findings_message_is_present(app):
    user = make_user()
    scan = make_scan(user)
    pdf = build_report(scan, [])
    assert b"No issues found" in pdf


def test_special_characters_are_escaped(app):
    user = make_user()
    db.session.add(
        Remediation(
            vuln_type="SQL Injection",
            fix_summary='Use "parameterised" queries & validate <input>.',
            code_example='cursor.execute("SELECT * FROM t WHERE a = ?", (x,))  # < & "',
            reference_link="https://example.com/?a=1&b=2",
        )
    )
    db.session.commit()
    scan = make_scan(
        user,
        findings=[
            {
                "vuln_type": "SQL Injection",
                "severity": "critical",
                "location": "/item?id=<1>&x=\"2\"",
                "description": "Quotes & angle brackets <script> must not break the PDF.",
            }
        ],
    )
    pdf = build_report(scan, scan.findings)
    assert pdf.startswith(b"%PDF")


def test_report_endpoint_returns_pdf(client, app, json_headers):
    user = make_user()
    make_scan(user)
    login(client, json_headers)
    response = client.get("/api/scans/1/report.pdf")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF")
    assert "secuscan-report-1.pdf" in response.headers["Content-Disposition"]


def test_report_for_other_user_is_404(client, app, json_headers):
    make_user("alice")
    make_scan(User.query.filter_by(username="alice").first())
    make_user("bob")
    login(client, json_headers, "bob")
    response = client.get("/api/scans/1/report.pdf")
    assert response.status_code == 404


def test_report_for_incomplete_scan_is_409(client, app, json_headers):
    user = make_user()
    make_scan(user, status="queued")
    login(client, json_headers)
    response = client.get("/api/scans/1/report.pdf")
    assert response.status_code == 409
