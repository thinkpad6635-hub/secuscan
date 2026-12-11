"""Subscription rules: who may run a heavy scan, and how much is left.

Plans
----
free
    Normal scans are unlimited (subject to the usual rate limits). Heavy
    scans -- deeper crawl, larger request budget, extra probes -- are
    included up to ``FREE_HEAVY_LIMIT`` per account.
pro
    Heavy scans are unlimited.

Administrators are operators of the tool itself, so they are treated as
unlimited regardless of plan; that keeps the admin panel and demos usable.

Checkout is intentionally a demo: no card details are collected or stored
and no payment provider is contacted. `routes.py` marks the account Pro
when the demo checkout is confirmed, which is exactly where a real payment
provider webhook would plug in later.
"""

from __future__ import annotations

FREE_HEAVY_LIMIT = 5
PRO_PLAN = "pro"
FREE_PLAN = "free"
VALID_PLANS = {FREE_PLAN, PRO_PLAN}


def is_unlimited(user) -> bool:
    """Pro users and admins never consume the free heavy-scan quota."""
    return bool(user is not None and (user.plan == PRO_PLAN or user.role == "admin"))


def heavy_remaining(user) -> int | None:
    """Free heavy scans left, or None for unlimited users."""
    if is_unlimited(user):
        return None
    used = int(getattr(user, "heavy_scans_used", 0) or 0)
    return max(0, FREE_HEAVY_LIMIT - used)


def can_run_heavy(user) -> bool:
    remaining = heavy_remaining(user)
    return remaining is None or remaining > 0


def subscription_state(user) -> dict:
    """The JSON shape shared by the subscription API and the scan API."""
    used = int(getattr(user, "heavy_scans_used", 0) or 0)
    unlimited = is_unlimited(user)
    return {
        "plan": user.plan or FREE_PLAN,
        "is_pro": user.plan == PRO_PLAN,
        "unlimited_heavy": unlimited,
        "heavy_free_limit": FREE_HEAVY_LIMIT,
        "heavy_scans_used": used,
        "heavy_scans_remaining": None if unlimited else max(0, FREE_HEAVY_LIMIT - used),
        "subscription_started_at": user.subscription_started_at.isoformat()
        if getattr(user, "subscription_started_at", None)
        else None,
    }
