"""Rate-limited HTTP access to the NVD CVE API 2.0 and the CISA KEV feed.

Scope is deliberately narrow: retrieving raw source payloads. Turning those
payloads into application records is the ingestion layer's job.

Behaviour below was verified against the live services on 2026-10-11 rather than
assumed. The findings that shaped the implementation:

``hasKev`` is valueless
    Documented as "provided without a parameter value". It is sent as a bare
    flag, never as ``hasKev=true``.

``resultsPerPage`` is capped at 2,000
    Documented default and maximum. Requesting 5,000 returns HTTP 404 with an
    *empty body*, so an out-of-range page size is rejected client-side before a
    request is made.

A 404 never means "no results"
    A query matching nothing returns HTTP 200 with ``totalResults: 0`` and an
    empty ``vulnerabilities`` array. HTTP 404 with an empty body instead
    indicates a malformed request -- an invalid ``apiKey`` produces exactly the
    same response. Treating 404 as an empty result set would silently produce an
    empty dataset, so it is raised as an error instead.

The echoed ``resultsPerPage`` is the number of records actually returned
    Requesting 2,000 against 1,739 matches echoed ``resultsPerPage: 1739``.
    Pagination arithmetic therefore uses ``totalResults`` and the length of the
    returned array, never the echoed page size.

The public rate limit is per source IP
    The Terms of Use state that a shared proxy or firewall makes all users appear
    as one IP, and that limits apply to that address. The client throttles to a
    conservative interval regardless.

Transport is injectable
    ``NVDClient`` accepts a ``transport`` callable so pagination, throttling and
    error handling can be tested deterministically without network access.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, Optional

NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

#: Documented default and maximum value for ``resultsPerPage``.
MAX_RESULTS_PER_PAGE = 2000

#: Seconds between requests. 6.0s permits 5 requests per 30 seconds, which is
#: the widely published unauthenticated limit. The figure is deliberately
#: conservative: exceeding it costs availability, while undershooting it costs
#: only a little wall-clock time.
DEFAULT_MIN_INTERVAL_SECONDS = 6.0

DEFAULT_TIMEOUT_SECONDS = 30.0

#: Transient server-side failures worth retrying. 403 and 429 are handled
#: separately because they indicate throttling rather than a broken server.
RETRYABLE_STATUS = frozenset({500, 502, 503, 504})
MAX_ATTEMPTS = 4

_REDACTED = "***redacted***"


class _ValuelessFlag:
    """Sentinel marking a query parameter that takes no value, such as ``?hasKev``.

    A sentinel is used rather than ``None`` because ``None`` is ambiguous. An
    earlier version of this module filtered ``None`` out of the query string,
    which silently dropped the ``hasKev`` flag entirely and turned a KEV-scoped
    download into a full crawl of all 404,000-odd CVEs. Distinguishing "omit
    this parameter" from "emit this parameter with no value" removes that
    failure mode.
    """

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<valueless>"


FLAG = _ValuelessFlag()



class NVDAPIError(RuntimeError):
    """Base class for every failure raised by this module."""


class InvalidRequestError(NVDAPIError):
    """The service rejected the request itself.

    Raised for HTTP 404 with an empty body, which the API returns for a bad
    ``apiKey`` or an out-of-range ``resultsPerPage``. It is never raised for an
    empty result set, which arrives as HTTP 200.
    """


class RateLimitError(NVDAPIError):
    """The service refused the request because the client is going too fast."""


@dataclass(frozen=True)
class TransportResponse:
    """A minimal HTTP response, so tests need not build real ones."""

    status: int
    body: bytes


#: A callable taking (url, timeout) and returning a TransportResponse.
Transport = Callable[[str, float], TransportResponse]


def _urllib_transport(url: str, timeout: float) -> TransportResponse:
    """Default transport built on the standard library.

    urllib is used instead of a third-party HTTP client so that data retrieval
    adds no dependency to the project. ``urllib.error.HTTPError`` is itself a
    response object, so error statuses are surfaced here rather than raised.
    """
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "secureintel-mcp/0.1 (data retrieval)"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return TransportResponse(status=response.status, body=response.read())
    except urllib.error.HTTPError as exc:
        return TransportResponse(status=exc.code, body=exc.read() or b"")
    except urllib.error.URLError as exc:
        raise NVDAPIError(f"network failure contacting the source: {exc.reason}") from exc
    except TimeoutError as exc:
        raise NVDAPIError("request timed out") from exc


def redact(url: str) -> str:
    """Strip any ``apiKey`` value from a URL so it can be safely displayed."""
    parts = urllib.parse.urlsplit(url)
    if not parts.query:
        return url
    query = [
        (k, _REDACTED if k.lower() == "apikey" else v)
        for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


class NVDClient:
    """A minimal, throttled client for NVD and CISA retrieval.

    An API key is optional. When supplied it is passed as the documented
    ``apiKey`` query parameter and is redacted from every message this class
    emits.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        min_interval: float = DEFAULT_MIN_INTERVAL_SECONDS,
        transport: Optional[Transport] = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._api_key = api_key or None
        self._timeout = timeout
        self._min_interval = min_interval
        self._transport = transport or _urllib_transport
        self._sleep = sleep
        self._clock = clock
        self._last_request_at: Optional[float] = None

    @property
    def authenticated(self) -> bool:
        """Whether this client holds an API key.

        Reported so a run summary can state which limit applies, without ever
        revealing the key itself.
        """
        return self._api_key is not None

    def _build_url(self, base: str, params: dict[str, Any]) -> str:
        """Assemble a URL from valued parameters and valueless flags.

        A ``FLAG`` value emits the bare parameter name; anything else is
        URL-encoded. The API key is appended last and is never included in any
        message this module produces.
        """
        parts: list[str] = []
        for key, value in params.items():
            if value is FLAG:
                parts.append(key)
            elif value is not None:
                parts.append(urllib.parse.urlencode({key: value}))
        if self._api_key:
            parts.append(urllib.parse.urlencode({"apiKey": self._api_key}))
        return f"{base}?{'&'.join(parts)}" if parts else base

    def _throttle(self) -> None:
        """Sleep long enough to keep consecutive requests spaced apart."""
        if self._min_interval <= 0:
            return
        if self._last_request_at is not None:
            elapsed = self._clock() - self._last_request_at
            remaining = self._min_interval - elapsed
            if remaining > 0:
                self._sleep(remaining)
        self._last_request_at = self._clock()

    def _get_json(self, url: str) -> dict[str, Any]:
        """Fetch and decode one JSON document, retrying transient failures."""
        safe_url = redact(url)
        last_error: Optional[NVDAPIError] = None

        for attempt in range(1, MAX_ATTEMPTS + 1):
            self._throttle()
            response = self._transport(url, self._timeout)

            if response.status == 200:
                try:
                    return json.loads(response.body)
                except json.JSONDecodeError as exc:
                    raise NVDAPIError(
                        f"{safe_url} returned a body that is not valid JSON"
                    ) from exc

            if response.status in RETRYABLE_STATUS:
                last_error = NVDAPIError(
                    f"{safe_url} returned HTTP {response.status} (attempt "
                    f"{attempt}/{MAX_ATTEMPTS})"
                )
                # Exponential backoff: 2s, 4s, 8s.
                self._sleep(2.0**attempt)
                continue

            if response.status in (403, 429):
                raise RateLimitError(
                    f"{safe_url} returned HTTP {response.status}; the request rate "
                    "was refused. Increase min_interval and retry later."
                )

            if response.status == 404:
                raise InvalidRequestError(
                    f"{safe_url} returned HTTP 404 with an empty body. The API uses "
                    "this for a malformed request -- an invalid apiKey, or a "
                    "resultsPerPage outside 1..2000 -- not for an empty result set."
                )

            raise NVDAPIError(f"{safe_url} returned unexpected HTTP {response.status}")

        raise last_error or NVDAPIError(f"{safe_url} could not be retrieved")

    def fetch_kev_catalog(self) -> dict[str, Any]:
        """Download the complete CISA KEV catalog as a raw JSON document."""
        return self._get_json(CISA_KEV_CATALOG_URL)

    def iter_kev_pages(
        self,
        page_size: int = MAX_RESULTS_PER_PAGE,
        *,
        max_pages: Optional[int] = None,
    ) -> Iterator[dict[str, Any]]:
        """Yield successive pages of NVD records flagged as KEV.

        Paging is driven by ``totalResults`` from the first response, never by
        assuming the result set fits in one page. The loop also stops on an
        empty page so a shrinking result set cannot spin forever.

        ``max_pages`` bounds the crawl. It is a guard, not a feature: a filter
        that fails to reach the service produces a result set covering the whole
        database, and without a ceiling that turns into thousands of throttled
        requests instead of an immediate error.

        Validation happens eagerly rather than on first iteration. As a bare
        generator, an out-of-range ``page_size`` would not raise until the caller
        began iterating, which hides the mistake until the crawl is already
        under way.
        """
        if not 1 <= page_size <= MAX_RESULTS_PER_PAGE:
            raise ValueError(
                f"page_size must be between 1 and {MAX_RESULTS_PER_PAGE}; "
                f"got {page_size}. The API answers an out-of-range value with "
                "HTTP 404, which is indistinguishable from other request errors."
            )
        return self._iter_kev_pages(page_size, max_pages)

    def _iter_kev_pages(
        self, page_size: int, max_pages: Optional[int]
    ) -> Iterator[dict[str, Any]]:
        start_index = 0
        total_results: Optional[int] = None
        pages_served = 0

        while True:
            if max_pages is not None and pages_served >= max_pages:
                raise NVDAPIError(
                    f"stopped after {pages_served} pages with {start_index} records "
                    f"retrieved and totalResults={total_results}. The result set is "
                    "far larger than a KEV-scoped query should return; check that "
                    "the filter is being applied."
                )

            url = self._build_url(
                NVD_CVE_API_URL,
                {
                    # Valueless flag, per the published parameter description.
                    "hasKev": FLAG,
                    "resultsPerPage": page_size,
                    "startIndex": start_index,
                },
            )
            payload = self._get_json(url)
            records = payload.get("vulnerabilities") or []
            pages_served += 1

            yield payload

            if not records:
                return

            start_index += len(records)
            if total_results is None:
                total_results = int(payload.get("totalResults", 0))
            if start_index >= total_results:
                return

    def fetch_kev_records(
        self,
        page_size: int = MAX_RESULTS_PER_PAGE,
        *,
        max_pages: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """Download every NVD record flagged as KEV, following pagination to the end."""
        collected: list[dict[str, Any]] = []
        expected: Optional[int] = None

        for payload in self.iter_kev_pages(page_size, max_pages=max_pages):
            if expected is None:
                expected = int(payload.get("totalResults", 0))
            for item in payload.get("vulnerabilities") or []:
                cve = item.get("cve")
                if isinstance(cve, dict):
                    collected.append(cve)

        if expected is not None and len(collected) != expected:
            raise NVDAPIError(
                f"pagination incomplete: collected {len(collected)} records but "
                f"totalResults reported {expected}"
            )
        return collected
