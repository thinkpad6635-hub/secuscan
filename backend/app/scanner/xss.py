"""Reflected XSS check using an inert marker.

We inject a unique marker that contains a quote, an apostrophe and the text
`<x>`. `<x>` is not a real tag, so nothing executes. If the exact marker comes
back unchanged in the response, the application reflected our characters
without escaping them, which is the classic reflected XSS pattern.
"""

from __future__ import annotations

import secrets
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from .base import RawFinding
from .crawler import BudgetExceeded, ScanContext, http_request

SUFFIX = "\"'<x>"


def _set_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qs(parts.query, keep_blank_values=True)
    query[name] = [value]
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path or "/", urlencode(query, doseq=True), "")
    )


def _send(
    ctx: ScanContext,
    kind: str,
    url: str,
    name: str,
    payload: str,
    form=None,
    base_values=None,
):
    if kind == "param":
        target_url = _set_param(url, name, payload)
        return http_request(
            ctx.session, "GET", target_url, budget=ctx.budget, allow_local=ctx.allow_local
        )
    values = dict(base_values or {})
    values[name] = payload
    if form.method == "post":
        return http_request(
            ctx.session,
            "POST",
            form.action,
            data=values,
            budget=ctx.budget,
            allow_local=ctx.allow_local,
        )
    target_url = form.action + ("&" if "?" in form.action else "?") + urlencode(values)
    return http_request(
        ctx.session, "GET", target_url, budget=ctx.budget, allow_local=ctx.allow_local
    )


def check(ctx: ScanContext) -> list[RawFinding]:
    """Inject the marker into every parameter and form field we found."""
    findings: list[RawFinding] = []
    seen: set[tuple[str, str]] = set()

    def record(location: str) -> None:
        key = ("Reflected XSS", location)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            RawFinding(
                vuln_type="Reflected XSS",
                severity="high",
                location=location,
                description=(
                    "A unique marker containing quotes and angle brackets was sent "
                    "in this input and came back unchanged. An attacker could craft a "
                    "link that runs script in a victim's browser."
                ),
            )
        )

    for param in ctx.params:
        if ctx.budget.remaining < 1:
            break
        token = "secuscan" + secrets.token_hex(4)
        payload = token + SUFFIX
        try:
            response = _send(ctx, "param", param.url, param.name, payload)
        except BudgetExceeded:
            break
        except Exception:  # noqa: BLE001
            continue
        if response is not None and payload in response.text:
            record(f"{param.url} (parameter: {param.name})")

    for form in ctx.forms:
        for field in form.inputs:
            if ctx.budget.remaining < 1:
                break
            token = "secuscan" + secrets.token_hex(4)
            payload = token + SUFFIX
            try:
                response = _send(
                    ctx,
                    "form",
                    form.action,
                    field,
                    payload,
                    form=form,
                    base_values={name: "1" for name in form.inputs},
                )
            except BudgetExceeded:
                return findings
            except Exception:  # noqa: BLE001
                continue
            if response is not None and payload in response.text:
                record(f"{form.action} (form field: {field})")

    return findings
