"""Fill a local development database with demo accounts and sample scans.

Development only. Refuses to run when FLASK_ENV=production.

Usage:
    python scripts/seed_demo_data.py
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app import create_app  # noqa: E402
from backend.app.extensions import db  # noqa: E402
from backend.app.models import Finding, Scan, User, utcnow  # noqa: E402

DEMO_USERS = [
    {
        "username": "admin",
        "email": "admin@secuscan.dev",
        "password": "Admin@12345",
        "role": "admin",
    },
    {
        "username": "student",
        "email": "user@student.com",
        "password": "Demo@12345",
        "role": "user",
    },
]

SAMPLE_SCANS = [
    {
        "target_url": "http://127.0.0.1:8080/",
        "findings": [
            {
                "vuln_type": "SQL Injection",
                "severity": "critical",
                "location": "http://127.0.0.1:8080/vulnerabilities/sqli/ (parameter: id)",
                "description": "The id parameter looks like it reaches a SQL query.",
            },
            {
                "vuln_type": "Reflected XSS",
                "severity": "high",
                "location": "http://127.0.0.1:8080/vulnerabilities/xss_r/ (parameter: name)",
                "description": "A unique marker was reflected without escaping.",
            },
        ],
    },
    {
        "target_url": "http://127.0.0.1:3000/",
        "findings": [
            {
                "vuln_type": "Missing Content-Security-Policy",
                "severity": "medium",
                "location": "http://127.0.0.1:3000/",
                "description": "No Content-Security-Policy header was sent.",
            },
            {
                "vuln_type": "Outdated Library",
                "severity": "high",
                "location": "http://127.0.0.1:3000/",
                "description": "An outdated JavaScript library version was detected.",
            },
            {
                "vuln_type": "Missing X-Frame-Options",
                "severity": "medium",
                "location": "http://127.0.0.1:3000/",
                "description": "The page can be embedded in a frame on another site.",
            },
        ],
    },
    {
        "target_url": "http://127.0.0.1:5000/",
        "findings": [
            {
                "vuln_type": "Insecure Cookie Flags",
                "severity": "medium",
                "location": "http://127.0.0.1:5000/ (cookie: session)",
                "description": "A cookie was missing HttpOnly or SameSite.",
            }
        ],
    },
]


def ensure_user(spec: dict) -> User:
    user = User.query.filter_by(email=spec["email"]).first()
    if user is not None:
        return user
    user = User(
        username=spec["username"],
        email=spec["email"],
        role=spec["role"],
        is_active=True,
    )
    user.set_password(spec["password"])
    db.session.add(user)
    db.session.commit()
    return user


def ensure_samples(user: User) -> int:
    if user.scans.count() > 0:
        return 0
    created = 0
    for sample in SAMPLE_SCANS:
        scan = Scan(
            user_id=user.user_id,
            target_url=sample["target_url"],
            status="completed",
            started_at=utcnow(),
            completed_at=utcnow(),
        )
        for finding in sample["findings"]:
            scan.findings.append(Finding(**finding))
        db.session.add(scan)
        created += 1
    db.session.commit()
    return created


def main() -> int:
    env = (os.environ.get("FLASK_ENV") or "development").lower()
    if env == "production":
        print("Refusing to seed demo data in production.")
        return 1

    app = create_app()
    with app.app_context():
        demo_user = None
        for spec in DEMO_USERS:
            user = ensure_user(spec)
            if spec["role"] == "user":
                demo_user = user
        samples = ensure_samples(demo_user) if demo_user else 0

    print("=" * 68)
    print("DEMO DATA CREATED - FOR LOCAL USE ONLY")
    print("These credentials are public and must never be used in production.")
    print("  admin@secuscan.dev  / Admin@12345  (admin)")
    print("  user@student.com    / Demo@12345   (user)")
    print(f"Sample scans added: {samples}")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
