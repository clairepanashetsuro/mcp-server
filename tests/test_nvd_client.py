"""Deterministic tests for the NVD client.

Every test here runs against an injected transport, so none of them touch the
network. The fake reproduces the API behaviours confirmed on 2026-10-11:

* a query matching nothing returns HTTP 200 with ``totalResults: 0``;
* an invalid ``apiKey`` returns HTTP 404 with an empty body;
* omitting a filter widens the result set to the whole database.

That last behaviour is what makes the ``hasKev`` regression test meaningful:
dropping the flag does not raise, it silently returns 404,000 records instead of
1,739.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any, Optional

import pytest

from secureintel.data.nvd_client import (
    MAX_RESULTS_PER_PAGE,
    FLAG,
    InvalidRequestError,
    NVDClient,
    NVDAPIError,
    RateLimitError,
    TransportResponse,
    redact,
)


def _record(cve_id: str) -> dict[str, Any]:
    return {"id": cve_id, "published": "2021-12-10T10:15:09.143", "descriptions": []}


class ShrinkingTransport:
    """Reports more results than it will ever deliver."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, url: str, timeout: float) -> TransportResponse:
        self.calls += 1
        if self.calls == 1:
            body = json.dumps(
                {
                    "totalResults": 1000,
                    "startIndex": 0,
                    "vulnerabilities": [{"cve": _record("CVE-2024-0001")}],
                }
            ).encode()
        else:
            body = json.dumps(
                {"totalResults": 1000, "startIndex": 1, "vulnerabilities": []}
            ).encode()
        return TransportResponse(status=200, body=body)


class FakeNVD:
    """Serves a synthetic paginated dataset, mirroring real API behaviour."""

    def __init__(
        self,
        kev_records: list[dict[str, Any]],
        all_records: Optional[list[dict[str, Any]]] = None,
    ) -> None:
        self.kev_records = kev_records
        self.all_records = all_records if all_records is not None else kev_records
        self.queries: list[str] = []
        self.responses: list[TransportResponse] = []

    def __call__(self, url: str, timeout: float) -> TransportResponse:
        self.queries.append(urllib.parse.urlsplit(url).query)
        if self.responses:
            return self.responses.pop(0)
        params = dict(urllib.parse.parse_qsl(self.queries[-1], keep_blank_values=True))
        # A missing hasKev flag yields the entire database, exactly as upstream.
        pool = self.kev_records if "hasKev" in params else self.all_records
        start = int(params.get("startIndex", 0))
        per_page = min(int(params.get("resultsPerPage", 20)), MAX_RESULTS_PER_PAGE)
        window = pool[start : start + per_page]
        body = json.dumps(
            {
                "totalResults": len(pool),
                "startIndex": start,
                "resultsPerPage": len(window),
                "vulnerabilities": [{"cve": r} for r in window],
            }
        ).encode()
        return TransportResponse(status=200, body=body)

    def params_for(self, index: int) -> dict[str, str]:
        return dict(
            urllib.parse.parse_qsl(self.queries[index], keep_blank_values=True)
        )


def _client(fake: FakeNVD, **kwargs: Any) -> NVDClient:
    options: dict[str, Any] = {"transport": fake, "min_interval": 0, "sleep": lambda _s: None}
    options.update(kwargs)
    return NVDClient(**options)


class TestUrlConstruction:
    def test_has_kev_is_sent_as_a_valueless_flag(self) -> None:
        """Regression: None was filtered out, so the flag was silently dropped.

        The request then returned all ~404,000 CVEs instead of the KEV subset,
        and the crawl ran for hours rather than failing.
        """
        fake = FakeNVD([_record("CVE-2002-0367")])
        client = _client(fake)

        list(client.iter_kev_pages(200))

        query = fake.queries[0]
        assert "hasKev" in fake.params_for(0), f"hasKev missing from {query!r}"
        # Must be bare, never valued: the API documents it as taking no value.
        assert "hasKev=" not in query, f"hasKev must be valueless, got {query!r}"
        assert "hasKev=None" not in query

    def test_flag_precedes_other_parameters(self) -> None:
        fake = FakeNVD([_record("CVE-2002-0367")])

        list(_client(fake).iter_kev_pages(200))

        assert fake.queries[0].startswith("hasKev&")

    def test_page_size_and_start_index_are_sent(self) -> None:
        fake = FakeNVD([_record("CVE-2002-0367")] * 300)

        list(_client(fake).iter_kev_pages(200))

        params = fake.params_for(0)
        assert params["resultsPerPage"] == "200"
        assert params["startIndex"] == "0"

    def test_api_key_is_optional(self) -> None:
        fake = FakeNVD([_record("CVE-2002-0367")])

        list(_client(fake).iter_kev_pages(200))

        assert "apiKey" not in fake.params_for(0)
        assert _client(fake).authenticated is False

    def test_api_key_is_included_when_supplied(self) -> None:
        fake = FakeNVD([_record("CVE-2002-0367")])

        list(_client(fake, api_key="secret-value").iter_kev_pages(200))

        assert fake.params_for(0)["apiKey"] == "secret-value"
        assert _client(fake, api_key="secret-value").authenticated is True


class TestSecretHandling:
    def test_api_key_is_redacted_from_urls(self) -> None:
        url = "https://example.test/x?hasKev&apiKey=super-secret&startIndex=0"

        redacted = redact(url)

        assert "super-secret" not in redacted
        assert "redacted" in redacted
        assert "hasKev" in redacted

    def test_api_key_never_appears_in_error_messages(self) -> None:
        """The NVD request URL carries the key, so the message must not."""

        class Failing:
            def __call__(self, url: str, timeout: float) -> TransportResponse:
                return TransportResponse(status=404, body=b"")

        client = NVDClient(
            api_key="top-secret-key",
            transport=Failing(),
            min_interval=0,
            sleep=lambda _s: None,
        )

        with pytest.raises(InvalidRequestError) as excinfo:
            client.fetch_kev_records()

        message = str(excinfo.value)
        assert "top-secret-key" not in message
        assert "redacted" in message

    def test_cisa_fetch_error_carries_no_key(self) -> None:
        """The CISA URL never takes a key, so nothing needs redacting."""

        class Failing:
            def __call__(self, url: str, timeout: float) -> TransportResponse:
                return TransportResponse(status=500, body=b"")

        client = NVDClient(
            api_key="top-secret-key",
            transport=Failing(),
            min_interval=0,
            sleep=lambda _s: None,
        )

        with pytest.raises(NVDAPIError) as excinfo:
            client.fetch_kev_catalog()

        assert "top-secret-key" not in str(excinfo.value)


class TestErrorHandling:
    @pytest.mark.parametrize("status", [500, 502, 503, 504])
    def test_server_errors_are_retried_then_succeed(self, status: int) -> None:
        fake = FakeNVD([_record("CVE-2002-0367")])
        fake.responses = [TransportResponse(status=status, body=b"")]
        sleeps: list[float] = []

        client = NVDClient(
            transport=fake,
            min_interval=0,
            sleep=sleeps.append,
        )
        records = client.fetch_kev_records()

        assert len(records) == 1
        assert sleeps, "a retry must wait before trying again"

    def test_persistent_server_errors_eventually_raise(self) -> None:
        fake = FakeNVD([_record("CVE-2002-0367")])
        fake.responses = [TransportResponse(status=503, body=b"")] * 10

        with pytest.raises(NVDAPIError, match="503"):
            _client(fake).fetch_kev_records()

    @pytest.mark.parametrize("status", [403, 429])
    def test_throttling_status_raises_rate_limit_error(self, status: int) -> None:
        fake = FakeNVD([_record("CVE-2002-0367")])
        fake.responses = [TransportResponse(status=status, body=b"")]

        with pytest.raises(RateLimitError):
            _client(fake).fetch_kev_records()

    def test_404_is_an_invalid_request_not_an_empty_result(self) -> None:
        """A bare 404 means a malformed request, never 'no results'."""
        fake = FakeNVD([])
        fake.responses = [TransportResponse(status=404, body=b"")]

        with pytest.raises(InvalidRequestError, match="malformed request"):
            _client(fake).fetch_kev_records()

    def test_empty_result_set_is_a_normal_success(self) -> None:
        """Confirmed against the live API: no matches yields HTTP 200 and zero results."""
        fake = FakeNVD([])

        assert _client(fake).fetch_kev_records() == []

    def test_non_json_body_raises(self) -> None:
        fake = FakeNVD([])
        fake.responses = [TransportResponse(status=200, body=b"<html>gateway error</html>")]

        with pytest.raises(NVDAPIError, match="not valid JSON"):
            _client(fake).fetch_kev_records()

    def test_unexpected_status_raises(self) -> None:
        fake = FakeNVD([])
        fake.responses = [TransportResponse(status=418, body=b"")]

        with pytest.raises(NVDAPIError, match="418"):
            _client(fake).fetch_kev_records()


class TestPagination:
    def test_walks_every_page(self) -> None:
        records = [_record(f"CVE-2024-{i:04d}") for i in range(250)]

        collected = _client(FakeNVD(records)).fetch_kev_records(page_size=100)

        assert len(collected) == 250
        assert [r["id"] for r in collected] == [r["id"] for r in records]

    def test_start_index_advances_by_records_returned(self) -> None:
        fake = FakeNVD([_record(f"CVE-2024-{i:04d}") for i in range(250)])

        _client(fake).fetch_kev_records(page_size=100)

        seen = [
            int(dict(urllib.parse.parse_qsl(q, keep_blank_values=True))["startIndex"])
            for q in fake.queries
        ]
        assert seen == [0, 100, 200]

    def test_stops_when_total_results_reached(self) -> None:
        """Exactly divisible page counts must not trigger an extra request."""
        fake = FakeNVD([_record(f"CVE-2024-{i:04d}") for i in range(200)])

        collected = _client(fake).fetch_kev_records(page_size=100)

        assert len(collected) == 200
        assert len(fake.queries) == 2, "must not request a third, empty page"

    def test_single_page_when_result_set_fits(self) -> None:
        fake = FakeNVD([_record(f"CVE-2024-{i:04d}") for i in range(50)])

        collected = _client(fake).fetch_kev_records(page_size=MAX_RESULTS_PER_PAGE)

        assert len(collected) == 50
        assert len(fake.queries) == 1

    def test_stops_on_empty_page_despite_stale_total(self) -> None:
        """A shrinking result set must terminate rather than loop forever.

        The crawl stops, and because it stopped early the completeness check
        reports the shortfall rather than passing the short page off as complete.
        """
        shrinking = ShrinkingTransport()

        with pytest.raises(NVDAPIError, match="pagination incomplete"):
            _client(shrinking).fetch_kev_records(page_size=10)

        assert shrinking.calls == 2, "must stop after the empty page"

    def test_incomplete_pagination_is_reported(self) -> None:
        """A short page that still claims more results must not pass silently."""

        class Lying:
            def __init__(self) -> None:
                self.calls = 0

            def __call__(self, url: str, timeout: float) -> TransportResponse:
                self.calls += 1
                if self.calls == 1:
                    return TransportResponse(
                        status=200,
                        body=json.dumps(
                            {
                                "totalResults": 5,
                                "startIndex": 0,
                                "vulnerabilities": [{"cve": _record("CVE-2024-0001")}],
                            }
                        ).encode(),
                    )
                return TransportResponse(
                    status=200,
                    body=json.dumps(
                        {"totalResults": 5, "startIndex": 1, "vulnerabilities": []}
                    ).encode(),
                )

        with pytest.raises(NVDAPIError, match="pagination incomplete"):
            _client(Lying()).fetch_kev_records(page_size=10)

    @pytest.mark.parametrize("page_size", [0, -1, MAX_RESULTS_PER_PAGE + 1, 100000])
    def test_invalid_page_size_is_rejected_before_any_request(self, page_size: int) -> None:
        """Out-of-range values make the API answer 404, so they are caught locally."""
        fake = FakeNVD([_record("CVE-2002-0367")])

        with pytest.raises(ValueError, match="page_size"):
            _client(fake).iter_kev_pages(page_size)

        assert fake.queries == [], "no request should have been attempted"

    def test_max_pages_guard_stops_a_runaway_crawl(self) -> None:
        """Without a ceiling, a dropped filter becomes hours of throttled requests."""
        huge = [_record(f"CVE-2024-{i:04d}") for i in range(5000)]

        with pytest.raises(NVDAPIError, match="far larger than a KEV-scoped query"):
            _client(FakeNVD(huge)).fetch_kev_records(page_size=100, max_pages=3)


class TestThrottling:
    def test_minimum_interval_is_enforced_between_requests(self) -> None:
        sleeps: list[float] = []
        clock_value = [0.0]

        def clock() -> float:
            return clock_value[0]

        def sleep(seconds: float) -> None:
            sleeps.append(seconds)
            clock_value[0] += seconds

        fake = FakeNVD([_record(f"CVE-2024-{i:04d}") for i in range(300)])
        client = NVDClient(
            transport=fake, min_interval=6.0, sleep=sleep, clock=clock
        )
        client.fetch_kev_records(page_size=100)

        assert len(sleeps) == 2, "two gaps between three requests"
        assert all(6.0 <= s <= 6.0 for s in sleeps)

    def test_zero_interval_disables_sleeping(self) -> None:
        sleeps: list[float] = []
        fake = FakeNVD([_record(f"CVE-2024-{i:04d}") for i in range(300)])

        NVDClient(transport=fake, min_interval=0, sleep=sleeps.append).fetch_kev_records(
            page_size=100
        )

        assert sleeps == []
