"""Lookup and seeding for remediation advice.

The database holds the canonical advice. `get_remediation` never returns None:
if a vulnerability type has no row yet, a safe generic fallback is returned so
the API and the PDF report always have something useful to show.
"""

from dataclasses import dataclass

from ..extensions import db
from ..models import Remediation
from .seed_data import REMEDIATIONS


@dataclass(frozen=True)
class RemediationAdvice:
    """A small, immutable object shared by the UI and PDF report."""

    vuln_type: str
    fix_summary: str
    code_example: str
    reference_link: str

    def to_dict(self) -> dict:
        return {
            "vuln_type": self.vuln_type,
            "fix_summary": self.fix_summary,
            "code_example": self.code_example,
            "reference_link": self.reference_link,
        }


FALLBACK = RemediationAdvice(
    vuln_type="General",
    fix_summary=(
        "Review the affected component, apply the vendor's latest security update "
        "and follow the OWASP Top 10 guidance for this issue."
    ),
    code_example="# Check the vendor release notes and upgrade to a patched version.",
    reference_link="https://owasp.org/www-project-top-ten/",
)


def seed_remediations() -> int:
    """Insert or update every built-in remediation. Safe to run many times."""
    for entry in REMEDIATIONS:
        row = db.session.execute(
            db.select(Remediation).where(
                Remediation.vuln_type == entry["vuln_type"]
            )
        ).scalar_one_or_none()
        if row is None:
            row = Remediation(vuln_type=entry["vuln_type"])
            db.session.add(row)
        row.fix_summary = entry["fix_summary"]
        row.code_example = entry["code_example"]
        row.reference_link = entry["reference_link"]
    db.session.commit()
    return len(REMEDIATIONS)


def get_remediation(vuln_type: str) -> RemediationAdvice:
    """Return the stored advice for a vulnerability type, or a generic fallback."""
    row = db.session.execute(
        db.select(Remediation).where(Remediation.vuln_type == vuln_type)
    ).scalar_one_or_none()
    if row is None:
        return FALLBACK
    return RemediationAdvice(
        vuln_type=row.vuln_type,
        fix_summary=row.fix_summary,
        code_example=row.code_example,
        reference_link=row.reference_link,
    )
