"""Crawler and HTTP plumbing for the scanner.

The crawler fetches one page, follows same-origin links one level deep, and
collects the forms and query parameters that the other modules will test.
All requests share a budget, a timeout, a size cap and a small delay so the
scan stays polite and predictable.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import parse_qs, urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

from .targets import TargetNotAllowed, validate_target

USER_AGENT = "SecuScan/1.0 (educational scanner)"
MAX_REQUESTS = 150
MAX_PAGES = 15
# Heavy (Pro / free-quota) scans may look deeper, but stay capped and polite.
HEAVY_MAX_REQUESTS = 600
HEAVY_MAX_PAGES = 50
TIMEOUT_SECONDS = 8
MAX_BYTES = 2 * 1024 * 1024
DELAY_SECONDS = 0.1
MAX_REDIRECTS = 5


class BudgetExceeded(Exception):
    """Raised when a scan has used all of its allowed requests."""


class ScanFailed(Exception):
    """Raised when the start page cannot be fetched at all."""


class RequestBudget:
    """Hard cap on how many HTTP requests one scan may make."""

    def __init__(self, max_requests: int = MAX_REQUESTS):
        self.max_requests = max_requests
        self.used = 0

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.used)

    def consume(self) -> None:
        if self.used >= self.max_requests:
            raise BudgetExceeded(
                f"Request budget of {self.max_requests} requests reached."
            )
        self.used += 1


@dataclass
class ResponseData:
    url: str
    status: int
    headers: dict[str, str]
    text: str
    set_cookie: list[str] = field(default_factory=list)


@dataclass
class Page:
    url: str
    status: int
    headers: dict[str, str]
    text: str
    set_cookie: list[str] = field(default_factory=list)


@dataclass
class Form:
    page_url: str
    action: str
    method: str
    inputs: list[str]


@dataclass
class Param:
    url: str
    name: str


@dataclass
class ScanContext:
    base_url: str
    session: requests.Session
    pages: list[Page] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    params: list[Param] = field(default_factory=list)
    budget: RequestBudget = field(default_factory=lambda: RequestBudget())
    allow_local: bool = True
    # True for heavy scans: modules may run their extra, deeper probes.
    deep: bool = False
    max_pages: int = MAX_PAGES

    def log(self, message: str) -> None:
        """Kept for modules that want to add a note; progress owns real logging."""
        return None


def build_session() -> requests.Session:
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": "en",
        }
    )
    return session


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    default_port = 443 if parts.scheme == "https" else 80
    return (parts.scheme, (parts.hostname or "").lower(), parts.port or default_port)


def http_request(
    session: requests.Session,
    method: str,
    url: str,
    *,
    budget: RequestBudget,
    data: dict | None = None,
    allow_local: bool = True,
    same_origin_only: bool = False,
    delay: float = DELAY_SECONDS,
) -> ResponseData | None:
    """Perform one request, following redirects safely.

    Returns None when the request fails at the network level. Raises
    `TargetNotAllowed` for a blocked redirect and `BudgetExceeded` when the
    scan has no requests left.
    """
    start_origin = _origin(url)
    current = url
    method = method.upper()

    for _ in range(MAX_REDIRECTS + 1):
        current = validate_target(current, allow_local=allow_local)
        budget.consume()
        if delay:
            time.sleep(delay)
        try:
            response = session.request(
                method,
                current,
                data=data,
                timeout=TIMEOUT_SECONDS,
                allow_redirects=False,
                stream=True,
            )
        except requests.RequestException:
            return None

        chunks: list[bytes] = []
        size = 0
        try:
            for chunk in response.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                chunks.append(chunk)
                size += len(chunk)
                if size >= MAX_BYTES:
                    break
        except requests.RequestException:
            return None
        finally:
            response.close()

        raw = b"".join(chunks)[:MAX_BYTES]
        encoding = response.encoding or "utf-8"
        try:
            text = raw.decode(encoding, errors="replace")
        except LookupError:
            text = raw.decode("utf-8", errors="replace")

        try:
            set_cookie = response.raw.headers.getlist("Set-Cookie")
        except AttributeError:
            set_cookie = []

        location = response.headers.get("Location")
        if response.status_code in (301, 302, 303, 307, 308) and location:
            target = urljoin(current, location)
            if same_origin_only and _origin(target) != start_origin:
                return None
            if response.status_code == 303:
                method = "GET"
                data = None
            current = target
            continue

        return ResponseData(
            url=current,
            status=response.status_code,
            headers={k.lower(): v for k, v in response.headers.items()},
            text=text,
            set_cookie=set_cookie,
        )

    return None


def _same_origin(url: str, origin: tuple[str, str, int | None]) -> bool:
    return _origin(url) == origin


def _clean_url(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _parse_page(page: Page, base_url: str) -> tuple[list[str], list[Form], list[Param]]:
    """Extract links, forms and query parameters from one HTML page."""
    links: list[str] = []
    forms: list[Form] = []
    params: list[Param] = []

    if "html" not in page.headers.get("content-type", "text/html").lower():
        return links, forms, params

    origin = _origin(base_url)
    soup = BeautifulSoup(page.text, "html.parser")

    for anchor in soup.find_all("a", href=True):
        absolute = urljoin(page.url, anchor["href"])
        if urlsplit(absolute).scheme not in ("http", "https"):
            continue
        if not _same_origin(absolute, origin):
            continue
        links.append(_clean_url(absolute))

    for form in soup.find_all("form"):
        action = urljoin(page.url, form.get("action") or page.url)
        if not _same_origin(action, origin):
            continue
        method = (form.get("method") or "get").lower()
        names = []
        for element in form.find_all(["input", "select", "textarea"]):
            name = element.get("name")
            kind = (element.get("type") or "").lower()
            if name and kind not in ("submit", "button", "reset", "file", "image"):
                names.append(name)
        forms.append(
            Form(page_url=page.url, action=_clean_url(action), method=method, inputs=names)
        )

    for name in parse_qs(urlsplit(page.url).query):
        params.append(Param(url=page.url, name=name))

    return links, forms, params


def crawl(
    base_url: str,
    *,
    allow_local: bool = True,
    budget: RequestBudget | None = None,
    on_progress: Callable[[str, int, str], None] | None = None,
    deep: bool = False,
    max_pages: int = MAX_PAGES,
) -> ScanContext:
    """Fetch the start page and its same-origin links, then collect test inputs."""
    budget = budget or RequestBudget()
    session = build_session()
    ctx = ScanContext(
        base_url=base_url,
        session=session,
        budget=budget,
        allow_local=allow_local,
        deep=deep,
        max_pages=max_pages,
    )

    first = http_request(
        session,
        "GET",
        base_url,
        budget=budget,
        allow_local=allow_local,
        same_origin_only=True,
    )
    if first is None:
        raise ScanFailed(
            f"Could not reach {base_url}. Check the URL and that the site is running."
        )

    pages: list[Page] = [
        Page(
            url=first.url,
            status=first.status,
            headers=first.headers,
            text=first.text,
            set_cookie=first.set_cookie,
        )
    ]

    if on_progress:
        on_progress("crawl", 10, f"Fetched {first.url}")

    links, forms, params = _parse_page(pages[0], base_url)
    ctx.forms.extend(forms)
    ctx.params.extend(params)

    seen = {_clean_url(first.url)}
    queue = [link for link in links if link not in seen]

    while queue and len(pages) < max_pages and budget.remaining > 0:
        next_url = queue.pop(0)
        if next_url in seen:
            continue
        seen.add(next_url)
        try:
            result = http_request(
                session,
                "GET",
                next_url,
                budget=budget,
                allow_local=allow_local,
                same_origin_only=True,
            )
        except BudgetExceeded:
            break
        except TargetNotAllowed:
            continue
        if result is None:
            continue

        page = Page(
            url=result.url,
            status=result.status,
            headers=result.headers,
            text=result.text,
            set_cookie=result.set_cookie,
        )
        pages.append(page)
        more_links, more_forms, more_params = _parse_page(page, base_url)
        ctx.forms.extend(more_forms)
        ctx.params.extend(more_params)
        for link in more_links:
            if link not in seen and link not in queue:
                queue.append(link)
        if on_progress:
            percent = 10 + int(15 * len(pages) / max_pages)
            on_progress("crawl", min(percent, 25), f"Fetched {result.url}")

    ctx.pages = pages
    return ctx
