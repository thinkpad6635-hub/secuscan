"""Tests for the database models and the remediation knowledge base."""

import pytest
from sqlalchemy.exc import IntegrityError

from backend.app.extensions import db
from backend.app.models import Finding, Remediation, Scan, User
from backend.app.remediation.service import get_remediation, seed_remediations


def make_user(email="student@example.com", username="student"):
    user = User(username=username, email=email, role="user", is_active=True)
    user.set_password("Password1")
    db.session.add(user)
    db.session.commit()
    return user


def test_duplicate_email_rejected(app):
    make_user(email="dup@example.com", username="first")
    db.session.add(User(username="second", email="dup@example.com"))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_duplicate_username_rejected(app):
    make_user(email="one@example.com", username="same")
    db.session.add(User(username="same", email="two@example.com"))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_deleting_scan_cascades_to_findings(app):
    user = make_user()
    scan = Scan(user_id=user.user_id, target_url="http://127.0.0.1:5000/")
    scan.findings.append(
        Finding(
            vuln_type="Reflected XSS",
            severity="high",
            location="/search?q",
            description="Test finding.",
        )
    )
    db.session.add(scan)
    db.session.commit()
    scan_id = scan.scan_id

    db.session.delete(scan)
    db.session.commit()

    assert Finding.query.filter_by(scan_id=scan_id).count() == 0


def test_seeding_twice_is_idempotent(app):
    from backend.app.remediation.seed_data import REMEDIATIONS

    assert seed_remediations() == len(REMEDIATIONS)
    assert seed_remediations() == len(REMEDIATIONS)
    assert Remediation.query.count() == len(REMEDIATIONS)


def test_get_remediation_returns_row(app):
    seed_remediations()
    advice = get_remediation("SQL Injection")
    assert advice.vuln_type == "SQL Injection"
    assert "parameterised" in advice.fix_summary.lower()


def test_get_remediation_fallback_is_never_none(app):
    advice = get_remediation("Something Not In The Database")
    assert advice is not None
    assert advice.fix_summary
    assert advice.reference_link


def test_user_dict_hides_password_hash(app):
    user = make_user()
    data = user.to_dict()
    assert "password_hash" not in data
    assert "password" not in data
    assert data["email"] == user.email
