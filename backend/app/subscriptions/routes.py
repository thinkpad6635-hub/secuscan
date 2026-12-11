"""Subscription API: read your plan, demo-checkout to Pro, cancel.

No real payment is taken -- there is no payment provider configured in
this student project. Confirming checkout flips the account to the Pro
plan so the heavy-scan entitlement takes effect immediately.
"""

from __future__ import annotations

from flask import Blueprint, request
from flask_login import current_user

from ..errors import api_error
from ..extensions import db
from ..models import utcnow
from ..security import csrf_header_required, json_required, login_required_json
from .service import FREE_PLAN, PRO_PLAN, subscription_state

bp = Blueprint("subscriptions", __name__)


@bp.get("/me")
@login_required_json
def my_subscription():
    db.session.expire_all()
    return {"subscription": subscription_state(current_user)}


@bp.post("/checkout")
@login_required_json
@json_required
@csrf_header_required
def checkout():
    """Demo checkout: upgrade the current account to Pro, effective now."""
    data = request.get_json(silent=True) or {}
    plan = str(data.get("plan", PRO_PLAN)).strip().lower()
    if plan != PRO_PLAN:
        return api_error("Only the Pro plan can be purchased here.", 400)

    already_pro = current_user.plan == PRO_PLAN
    if not already_pro:
        current_user.plan = PRO_PLAN
        current_user.subscription_started_at = utcnow()
        db.session.commit()
    return {
        "subscription": subscription_state(current_user),
        "already_pro": already_pro,
        "demo": True,
    }


@bp.post("/cancel")
@login_required_json
@json_required
@csrf_header_required
def cancel():
    """Drop back to the free plan. Heavy scans already used stay counted."""
    if current_user.role == "admin":
        return api_error("Administrator accounts keep unlimited heavy scans.", 400)
    current_user.plan = FREE_PLAN
    current_user.subscription_started_at = None
    db.session.commit()
    return {"subscription": subscription_state(current_user)}
