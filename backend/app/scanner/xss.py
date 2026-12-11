"""Reflected XSS check using an inert marker.

We inject a unique marker that contains a quote, an apostrophe and the text
`<x>`. `<x>` is not a real tag, so nothing executes. If the exact marker comes
back unchanged in the response, the application reflected our characters
without escaping them, which is the classic reflected XSS pattern.

When the marker reflects we also classify *where* it landed (inside a
`<script>` block, inside a tag attribute, or as plain page text) so the
finding description tells the developer exactly what to escape. Heavy scans
additionally try a second marker variant with a space and slash, which
catches reflections that only appear in unquoted contexts.
"""

from __future__ import annotations

import secrets
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from .base import RawFinding
from .crawler import BudgetExceeded, ScanContext, http_request

SUFFIX = "\"'<x>"
# Extra heavy-scan variant: catches unquoted-attribute reflections.
HEAVY_SUFFIX = "\"' <x/>"


def reflection_context(text: str, payload: str) -> str:
    """Describe where in the HTML the reflected marker landed."""
    index = text.find(payload)
    if index < 0:
        return "page output"
    before = text[:index].lower()
    script_open = before.rfind("<script")
    script_close = before.rfind("</script")
    if script_open > script_close:
        return "a <script> block (highest risk: script context needs JS escaping)"
    last_tag_open = before.rfind("<")
    last_tag_close = before.rfind(">")
    if last_tag_open > last_tag_close:
        # Inside a tag. A quote just before the marker means an attribute.
        snippet = before[max(0, index - 40):index]
        if '"' in snippet or "'" in snippet:
            return "a tag attribute (escape attribute values and always quote them)"
        return "inside a tag (escape for HTML context)"
    return "plain page text (escape HTML so <, > and quotes become entities)"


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
    deep = getattr(ctx, "deep", False)
    suffixes = [SUFFIX] + ([HEAVY_SUFFIX] if deep else [])
    findings: list[RawFinding] = []
    seen: set[tuple[str, str]] = set()

    def record(location: str, response_text: str, payload: str) -> None:
        key = ("Reflected XSS", location)
        if key in seen:
            return
        seen.add(key)
        context = reflection_context(response_text, payload)
        findings.append(
            RawFinding(
                vuln_type="Reflected XSS",
                severity="high",
                location=location,
                description=(
                    "A unique marker containing quotes and angle brackets was sent "
                    "in this input and came back unchanged, reflected in "
                    f"{context}. An attacker could craft a link that runs script "
                    "in a victim's browser."
                ),
            )
        )

    def try_payloads(send, location: str) -> bool:
        """Send each marker variant; return True when budget is exhausted."""
        for suffix in suffixes:
            if ctx.budget.remaining < 1:
                return True
            payload = "secuscan" + secrets.token_hex(4) + suffix
            try:
                response = send(payload)
            except BudgetExceeded:
                return True
            except Exception:  # noqa: BLE001
                response = None
            if response is not None and payload in response.text:
                record(location, response.text, payload)
                return False
        return False

    for param in ctx.params:
        if ctx.budget.remaining < 1:
            break
        exhausted = try_payloads(
            lambda payload, p=param: _send(ctx, "param", p.url, p.name, payload),
            f"{param.url} (parameter: {param.name})",
        )
        if exhausted:
            break

    for form in ctx.forms:
        for field in form.inputs:
            if ctx.budget.remaining < 1:
                return findings
            exhausted = try_payloads(
                lambda payload, f=form, name=field: _send(
                    ctx,
                    "form",
                    f.action,
                    name,
                    payload,
                    form=f,
                    base_values={n: "1" for n in f.inputs},
                ),
                f"{form.action} (form field: {field})",
            )
            if exhausted:
                return findings

    return findings
