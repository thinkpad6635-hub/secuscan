"""Authentication API: register, login, logout and profile updates.

Every state-changing route requires JSON plus the `X-Requested-With: SecuScan`
header. Failed logins are throttled and always return the same generic message
so an attacker cannot tell whether the email or the password was wrong.
"""

from __future__ import annotations

import re

from flask import Blueprint, request
from flask_login import current_user, login_user, logout_user

from ..audit import record_audit
from ..errors import api_error
from ..extensions import db
from ..models import User
from ..security import (
    csrf_header_required,
    json_required,
    login_required_json,
    login_throttle,
)

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_password(password: str) -> str | None:
    """Return an error message, or None when the password is acceptable."""
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if len(password) > 128:
        return "Password must be 128 characters or fewer."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must contain at least one letter and one digit."
    return None


def _normalise_email(value: str) -> str:
    return value.strip().lower()


@bp.post("/register")
@json_required
@csrf_header_required
def register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    email = _normalise_email(str(data.get("email", "")))
    password = str(data.get("password", ""))

    if not USERNAME_RE.match(username):
        return api_error(
            "Username must be 3-50 characters using letters, numbers, dot, dash or underscore.",
            400,
        )
    if not EMAIL_RE.match(email) or len(email) > 100:
        return api_error("Enter a valid email address.", 400)
    password_error = validate_password(password)
    if password_error:
        return api_error(password_error, 400)

    if User.query.filter_by(email=email).first() is not None:
        return api_error("An account with this email already exists.", 409)
    if User.query.filter_by(username=username).first() is not None:
        return api_error("This username is already taken.", 409)

    user = User(username=username, email=email, role="user", is_active=True)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    login_user(user)
    return {"user": user.to_dict()}, 201


@bp.post("/login")
@json_required
@csrf_header_required
def login():
    data = request.get_json(silent=True) or {}
    email = _normalise_email(str(data.get("email", "")))
    password = str(data.get("password", ""))

    if not email or not password:
        return api_error("Email and password are required.", 400)
    if len(password) > 128:
        login_throttle.record_failure(email)
        return api_error("Incorrect email or password.", 401)

    if login_throttle.is_blocked(email):
        return api_error(
            "Too many failed attempts. Try again in about 15 minutes.", 429
        )

    user = User.query.filter_by(email=email).first()
    if user is None or not user.check_password(password) or not user.is_active:
        login_throttle.record_failure(email)
        return api_error("Incorrect email or password.", 401)

    login_throttle.reset(email)
    login_user(user)
    return {"user": user.to_dict()}, 200


@bp.post("/logout")
@json_required
@csrf_header_required
def logout():
    logout_user()
    return "", 204


@bp.get("/me")
def me():
    if not current_user.is_authenticated:
        return api_error("Authentication required.", 401)
    return {"user": current_user.to_dict()}, 200


@bp.patch("/me")
@login_required_json
@json_required
@csrf_header_required
def update_me():
    data = request.get_json(silent=True) or {}
    user: User = current_user

    if "username" in data:
        username = str(data.get("username", "")).strip()
        if not USERNAME_RE.match(username):
            return api_error(
                "Username must be 3-50 characters using letters, numbers, dot, dash or underscore.",
                400,
            )
        other = User.query.filter(
            User.username == username, User.user_id != user.user_id
        ).first()
        if other is not None:
            return api_error("This username is already taken.", 409)
        user.username = username

    if "email" in data:
        email = _normalise_email(str(data.get("email", "")))
        if not EMAIL_RE.match(email) or len(email) > 100:
            return api_error("Enter a valid email address.", 400)
        other = User.query.filter(
            User.email == email, User.user_id != user.user_id
        ).first()
        if other is not None:
            return api_error("An account with this email already exists.", 409)
        user.email = email

    if "new_password" in data:
        new_password = str(data.get("new_password", ""))
        current_password = str(data.get("current_password", ""))
        if not user.check_password(current_password):
            return api_error("Current password is incorrect.", 400)
        password_error = validate_password(new_password)
        if password_error:
            return api_error(password_error, 400)
        user.set_password(new_password)

    db.session.commit()
    return {"user": user.to_dict()}, 200


