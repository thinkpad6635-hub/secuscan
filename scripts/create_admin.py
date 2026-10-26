"""Create an admin user from environment variables.

Usage:
    python scripts/create_admin.py

Reads ADMIN_EMAIL, ADMIN_PASSWORD and optionally ADMIN_USERNAME from the
environment (or .env). Refuses short passwords and refuses to overwrite an
existing account.
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app import create_app  # noqa: E402
from backend.app.extensions import db  # noqa: E402
from backend.app.models import User  # noqa: E402


def main() -> int:
    email = (os.environ.get("ADMIN_EMAIL") or "").strip().lower()
    password = os.environ.get("ADMIN_PASSWORD") or ""
    username = (os.environ.get("ADMIN_USERNAME") or "admin").strip()

    if not email or not password:
        print("Set ADMIN_EMAIL and ADMIN_PASSWORD before running this script.")
        return 1
    if len(password) < 8:
        print("ADMIN_PASSWORD must be at least 8 characters long.")
        return 1

    app = create_app()
    with app.app_context():
        existing = User.query.filter(
            (User.email == email) | (User.username == username)
        ).first()
        if existing is not None:
            print(f"An account already exists for {existing.email}. Nothing changed.")
            return 1

        user = User(username=username, email=email, role="admin", is_active=True)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        print(f"Admin created: {email}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
