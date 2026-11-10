"""Tests for the reusable MCP input validation layer.

These tests exercise :mod:`secureintel.security.validation` directly. The module
is the single place that decides whether a caller-supplied tool argument is
well-formed; keeping it separate from the store and the handlers means the rules
can be asserted without a dataset, a server, or a network call.
"""

from __future__ import annotations

from datetime import date, datetime

import pytest

from secureintel.data.store import HEADLINE_VERSION, MAX_PAGE_SIZE, SUPPORTED_SCORE_VERSIONS
from secureintel.models import RansomwareCampaignUse, Severity
from secureintel.security.validation import (
    DEFAULT_CVSS_VERSION,
    DEFAULT_LIMIT,
    DEFAULT_OFFSET,
    DEFAULT_TOP_VENDORS,
    FIND_EXPLOITED_ALLOWED_ARGS,
    GET_STATISTICS_ALLOWED_ARGS,
    GET_VULNERABILITY_ALLOWED_ARGS,
    SEARCH_ALLOWED_ARGS,
    InputValidationError,
    reject_unexpected_args,
    validate_cve_id,
    validate_cvss_version,
    validate_due_before,
    validate_find_exploited_arguments,
    validate_get_security_statistics_arguments,
    validate_get_vulnerability_arguments,
    validate_limit,
    validate_offset,
    validate_overdue,
    validate_ransomware_use,
    validate_score,
    validate_score_range,
    validate_search_arguments,
    validate_severity,
    validate_top_vendors,
)


# ---------------------------------------------------------------------------
# CVE identifiers
# ---------------------------------------------------------------------------


class TestCveId:
    def test_accepts_and_normalizes_canonical_form(self) -> None:
        assert validate_cve_id("CVE-2021-44228") == "CVE-2021-44228"

    def test_trims_and_uppercases(self) -> None:
        assert validate_cve_id("  cve-2021-44228  ") == "CVE-2021-44228"

    @pytest.mark.parametrize(
        "value",
        ["NOT-A-CVE", "CVE-21-1234", "CVE-2021-12", "CVE-2021-" + "1" * 20],
    )
    def test_rejects_malformed_identifiers(self, value: str) -> None:
        with pytest.raises(InputValidationError, match="not a valid CVE ID"):
            validate_cve_id(value)

    @pytest.mark.parametrize("value", ["", "   "])
    def test_rejects_empty_identifiers(self, value: str) -> None:
        with pytest.raises(InputValidationError, match="cve_id must not be empty"):
            validate_cve_id(value)

    @pytest.mark.parametrize("value", [None, 123, ["CVE-2021-44228"]])
    def test_rejects_wrong_types(self, value) -> None:
        with pytest.raises(InputValidationError):
            validate_cve_id(value)

    def test_missing_required_cve_id(self) -> None:
        with pytest.raises(InputValidationError, match="cve_id is required"):
            validate_get_vulnerability_arguments({})

    def test_rejects_non_string_even_if_coercible(self) -> None:
        # A bare int that happens to look nothing like a CVE must not be coerced.
        with pytest.raises(InputValidationError):
            validate_cve_id(202144228)


# ---------------------------------------------------------------------------
# Enumerations and selectors
# ---------------------------------------------------------------------------


class TestSeverity:
    @pytest.mark.parametrize("value", ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
    def test_accepts_canonical_values(self, value: str) -> None:
        assert validate_severity(value) is Severity(value)

    def test_accepts_enum_member(self) -> None:
        assert validate_severity(Severity.HIGH) is Severity.HIGH

    @pytest.mark.parametrize("value", ["critical", "High", "UNKNOWN", "", "SEVERE"])
    def test_rejects_invalid_or_wrong_case_values(self, value: str) -> None:
        with pytest.raises(InputValidationError, match="not a valid severity"):
            validate_severity(value)

    @pytest.mark.parametrize("value", [None, 1, True, ["HIGH"]])
    def test_rejects_wrong_types(self, value) -> None:
        with pytest.raises(InputValidationError):
            validate_severity(value)


class TestRansomwareUse:
    @pytest.mark.parametrize("value", ["Known", "Unknown"])
    def test_accepts_canonical_values(self, value: str) -> None:
        assert validate_ransomware_use(value) is RansomwareCampaignUse(value)

    @pytest.mark.parametrize("value", ["known", "KNOWN", "yes", "no", ""])
    def test_rejects_invalid_values(self, value: str) -> None:
        with pytest.raises(InputValidationError):
            validate_ransomware_use(value)

    @pytest.mark.parametrize("value", [None, True, 0])
    def test_rejects_wrong_types(self, value) -> None:
        with pytest.raises(InputValidationError):
            validate_ransomware_use(value)


class TestCvssVersion:
    @pytest.mark.parametrize("value", list(SUPPORTED_SCORE_VERSIONS))
    def test_accepts_supported_versions(self, value: str) -> None:
        assert validate_cvss_version(value) == value

    def test_headline_is_supported(self) -> None:
        assert validate_cvss_version(HEADLINE_VERSION) == "headline"

    @pytest.mark.parametrize("value", ["3.2", "v3.1", "2", "4", "V4.0", "", "latest"])
    def test_rejects_unsupported_versions(self, value: str) -> None:
        with pytest.raises(InputValidationError, match="unsupported cvss_version"):
            validate_cvss_version(value)

    @pytest.mark.parametrize("value", [None, 3.1, 4.0, ["3.1"]])
    def test_rejects_wrong_types(self, value) -> None:
        with pytest.raises(InputValidationError):
            validate_cvss_version(value)


# ---------------------------------------------------------------------------
# Scores and ranges
# ---------------------------------------------------------------------------


class TestScores:
    @pytest.mark.parametrize("value,expected", [(0, 0.0), (0.0, 0.0), (10, 10.0), (10.0, 10.0), (7.5, 7.5)])
    def test_accepts_boundary_and_mid_values(self, value, expected: float) -> None:
        assert validate_score(value) == expected

    @pytest.mark.parametrize("value", [-0.1, -1, 10.1, 11, 999])
    def test_rejects_out_of_range(self, value) -> None:
        with pytest.raises(InputValidationError, match="between 0 and 10"):
            validate_score(value)

    @pytest.mark.parametrize("value", ["7.5", "10", None, True, False, [7.5], float("nan"), float("inf")])
    def test_rejects_wrong_types_and_non_finite(self, value) -> None:
        with pytest.raises(InputValidationError):
            validate_score(value)

    def test_range_accepts_equal_bounds(self) -> None:
        assert validate_score_range(5.0, 5.0) == (5.0, 5.0)

    def test_range_accepts_open_ended(self) -> None:
        assert validate_score_range(7.0, None) == (7.0, None)
        assert validate_score_range(None, 4.0) == (None, 4.0)
        assert validate_score_range(None, None) == (None, None)

    def test_rejects_inverted_range(self) -> None:
        with pytest.raises(InputValidationError, match="cannot be greater than"):
            validate_score_range(9.0, 5.0)

    def test_range_validates_each_bound(self) -> None:
        with pytest.raises(InputValidationError):
            validate_score_range(-1, 5.0)
        with pytest.raises(InputValidationError):
            validate_score_range(5.0, 11.0)


# ---------------------------------------------------------------------------
# Pagination and limits
# ---------------------------------------------------------------------------


class TestPagination:
    def test_limit_boundaries(self) -> None:
        assert validate_limit(1) == 1
        assert validate_limit(MAX_PAGE_SIZE) == MAX_PAGE_SIZE

    def test_limit_default(self) -> None:
        assert validate_limit(None) == DEFAULT_LIMIT

    @pytest.mark.parametrize("value", [0, -1, MAX_PAGE_SIZE + 1, 10_000])
    def test_limit_rejects_out_of_range(self, value: int) -> None:
        with pytest.raises(InputValidationError, match="limit must be between 1"):
            validate_limit(value)

    @pytest.mark.parametrize("value", [1.5, "20", True, False, [20]])
    def test_limit_rejects_wrong_types(self, value) -> None:
        with pytest.raises(InputValidationError, match="limit must be an integer"):
            validate_limit(value)

    def test_offset_boundaries_and_default(self) -> None:
        assert validate_offset(0) == 0
        assert validate_offset(10) == 10
        assert validate_offset(None) == DEFAULT_OFFSET

    @pytest.mark.parametrize("value", [-1, -100])
    def test_offset_rejects_negative(self, value: int) -> None:
        with pytest.raises(InputValidationError, match="offset"):
            validate_offset(value)

    @pytest.mark.parametrize("value", [1.0, "0", True, False])
    def test_offset_rejects_wrong_types(self, value) -> None:
        with pytest.raises(InputValidationError, match="offset must be an integer"):
            validate_offset(value)

    def test_top_vendors_boundaries_and_default(self) -> None:
        assert validate_top_vendors(1) == 1
        assert validate_top_vendors(MAX_PAGE_SIZE) == MAX_PAGE_SIZE
        assert validate_top_vendors(None) == DEFAULT_TOP_VENDORS

    @pytest.mark.parametrize("value", [0, -1, MAX_PAGE_SIZE + 1])
    def test_top_vendors_rejects_out_of_range(self, value: int) -> None:
        with pytest.raises(InputValidationError, match="top_vendors must be between 1"):
            validate_top_vendors(value)

    @pytest.mark.parametrize("value", [1.5, "10", True])
    def test_top_vendors_rejects_wrong_types(self, value) -> None:
        with pytest.raises(InputValidationError, match="top_vendors must be an integer"):
            validate_top_vendors(value)


# ---------------------------------------------------------------------------
# Dates and booleans
# ---------------------------------------------------------------------------


class TestDatesAndBooleans:
    def test_due_before_accepts_date(self) -> None:
        assert validate_due_before(date(2026, 1, 15)) == date(2026, 1, 15)

    def test_due_before_accepts_iso_string(self) -> None:
        assert validate_due_before("2026-01-15") == date(2026, 1, 15)

    @pytest.mark.parametrize("value", ["2026-13-01", "2026-02-30", "15-01-2026", "2026/01/15", "not-a-date", ""])
    def test_due_before_rejects_invalid_dates(self, value: str) -> None:
        with pytest.raises(InputValidationError, match="not a valid date|YYYY-MM-DD"):
            validate_due_before(value)

    @pytest.mark.parametrize("value", [None, 20260115, datetime(2026, 1, 15, 12, 0), True])
    def test_due_before_rejects_wrong_types(self, value) -> None:
        with pytest.raises(InputValidationError):
            validate_due_before(value)

    @pytest.mark.parametrize("value", [True, False])
    def test_overdue_accepts_strict_bool(self, value: bool) -> None:
        assert validate_overdue(value) is value

    @pytest.mark.parametrize("value", [1, 0, "true", "false", "yes"])
    def test_overdue_rejects_non_bool(self, value) -> None:
        # bool is checked strictly: 1/0 are ints, not booleans, and must not be
        # silently coerced.
        with pytest.raises(InputValidationError, match="overdue must be a boolean"):
            validate_overdue(value)

    def test_overdue_rejects_none(self) -> None:
        with pytest.raises(InputValidationError, match="overdue is required"):
            validate_overdue(None)


# ---------------------------------------------------------------------------
# Unexpected arguments
# ---------------------------------------------------------------------------


class TestUnexpectedArguments:
    def test_rejects_unknown_argument(self) -> None:
        with pytest.raises(InputValidationError, match="unexpected argument 'bogus'"):
            reject_unexpected_args({"keyword", "bogus"}, SEARCH_ALLOWED_ARGS, tool_name="search_vulnerabilities")

    def test_accepts_known_arguments(self) -> None:
        reject_unexpected_args(SEARCH_ALLOWED_ARGS, SEARCH_ALLOWED_ARGS, tool_name="search_vulnerabilities")

    def test_each_tool_has_expected_allowed_set(self) -> None:
        assert "keyword" in SEARCH_ALLOWED_ARGS and "cve_id" not in SEARCH_ALLOWED_ARGS
        assert GET_VULNERABILITY_ALLOWED_ARGS == {"cve_id"}
        assert "known_ransomware_campaign_use" in FIND_EXPLOITED_ALLOWED_ARGS
        assert GET_STATISTICS_ALLOWED_ARGS == {"top_vendors"}

    @pytest.mark.parametrize(
        "validator,extra",
        [
            (lambda: validate_search_arguments({"keyword": "x", "unknown": 1}), "unknown"),
            (lambda: validate_get_vulnerability_arguments({"cve_id": "CVE-2021-44228", "extra": 1}), "extra"),
            (lambda: validate_find_exploited_arguments({"vendor": "a", "nope": True}), "nope"),
            (lambda: validate_get_security_statistics_arguments({"top_vendors": 5, "x": 1}), "x"),
        ],
    )
    def test_per_tool_validators_reject_unexpected_args(self, validator, extra: str) -> None:
        with pytest.raises(InputValidationError, match=f"unexpected argument '{extra}'"):
            validator()


# ---------------------------------------------------------------------------
# Per-tool argument validators (end-to-end for the validation layer)
# ---------------------------------------------------------------------------


class TestSearchArguments:
    def test_defaults_applied(self) -> None:
        out = validate_search_arguments({})
        assert out == {
            "keyword": None,
            "vendor": None,
            "product": None,
            "severity": None,
            "min_score": None,
            "max_score": None,
            "cvss_version": DEFAULT_CVSS_VERSION,
            "limit": DEFAULT_LIMIT,
            "offset": DEFAULT_OFFSET,
        }

    def test_accepts_valid_full_argument_set(self) -> None:
        out = validate_search_arguments(
            {
                "keyword": "exchange",
                "vendor": "Microsoft",
                "product": "Exchange",
                "severity": "CRITICAL",
                "min_score": 9.0,
                "max_score": 10.0,
                "cvss_version": "3.1",
                "limit": 50,
                "offset": 10,
            }
        )
        assert out["keyword"] == "exchange"
        assert out["severity"] is Severity.CRITICAL
        assert out["min_score"] == 9.0 and out["max_score"] == 10.0
        assert out["cvss_version"] == "3.1"
        assert out["limit"] == 50 and out["offset"] == 10

    def test_rejects_inverted_score_range(self) -> None:
        with pytest.raises(InputValidationError, match="cannot be greater than"):
            validate_search_arguments({"min_score": 8.0, "max_score": 3.0})

    def test_rejects_invalid_severity(self) -> None:
        with pytest.raises(InputValidationError):
            validate_search_arguments({"severity": "critical"})


class TestGetVulnerabilityArguments:
    def test_normalizes_cve_id(self) -> None:
        assert validate_get_vulnerability_arguments({"cve_id": "  cve-2021-44228 "}) == {
            "cve_id": "CVE-2021-44228"
        }

    def test_requires_cve_id(self) -> None:
        with pytest.raises(InputValidationError, match="cve_id is required"):
            validate_get_vulnerability_arguments({})


class TestFindExploitedArguments:
    def test_defaults_applied(self) -> None:
        out = validate_find_exploited_arguments({})
        assert out["vendor"] is None
        assert out["product"] is None
        assert out["known_ransomware_campaign_use"] is None
        assert out["overdue"] is None
        assert out["due_before"] is None
        assert out["limit"] == DEFAULT_LIMIT
        assert out["offset"] == DEFAULT_OFFSET

    def test_accepts_valid_filters(self) -> None:
        out = validate_find_exploited_arguments(
            {
                "vendor": "Microsoft",
                "known_ransomware_campaign_use": "Known",
                "overdue": True,
                "due_before": "2026-01-01",
                "limit": 5,
                "offset": 0,
            }
        )
        assert out["known_ransomware_campaign_use"] is RansomwareCampaignUse.KNOWN
        assert out["overdue"] is True
        assert out["due_before"] == date(2026, 1, 1)

    def test_rejects_invalid_boolean(self) -> None:
        with pytest.raises(InputValidationError, match="overdue must be a boolean"):
            validate_find_exploited_arguments({"overdue": "true"})

    def test_rejects_invalid_date(self) -> None:
        with pytest.raises(InputValidationError):
            validate_find_exploited_arguments({"due_before": "01-01-2026"})


class TestStatisticsArguments:
    def test_default(self) -> None:
        assert validate_get_security_statistics_arguments({}) == {"top_vendors": DEFAULT_TOP_VENDORS}

    def test_accepts_boundary(self) -> None:
        assert validate_get_security_statistics_arguments({"top_vendors": 1}) == {"top_vendors": 1}
        assert validate_get_security_statistics_arguments({"top_vendors": MAX_PAGE_SIZE}) == {
            "top_vendors": MAX_PAGE_SIZE
        }

    def test_rejects_invalid(self) -> None:
        with pytest.raises(InputValidationError):
            validate_get_security_statistics_arguments({"top_vendors": 0})


# ---------------------------------------------------------------------------
# Safety of error messages
# ---------------------------------------------------------------------------


class TestErrorSafety:
    """Validation failures must be safe to show to a caller."""

    @pytest.mark.parametrize(
        "fn",
        [
            lambda: validate_cve_id("NOT-A-CVE"),
            lambda: validate_cvss_version("9.9"),
            lambda: validate_score(99),
            lambda: validate_limit(0),
            lambda: reject_unexpected_args({"x"}, {"y"}, tool_name="t"),
            lambda: validate_due_before("bad"),
        ],
    )
    def test_messages_are_plain_and_bounded(self, fn) -> None:
        with pytest.raises(InputValidationError) as excinfo:
            fn()
        msg = str(excinfo.value)
        # No stack traces / code locations / local filesystem paths.
        assert "Traceback" not in msg
        assert "/home/" not in msg and "C:\\" not in msg
        assert ".py" not in msg or "unexpected" in msg  # no file refs
        # Reasonable length for a user-facing error.
        assert 0 < len(msg) < 300
