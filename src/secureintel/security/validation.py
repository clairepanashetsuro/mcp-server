"""Reusable input validation for the MCP tool arguments.

This module validates and normalizes caller-supplied inputs *before* they reach
business logic or the data store. It is deliberately separate from both: the
store filters records, the tools orchestrate, and this layer answers only "is
this a well-formed request?".

Design notes:

* Validation is explicit. Invalid values are rejected with a clear, safe message;
  they are never silently coerced into something else. A string where a number is
  required is an error, not a parsed number; ``True`` is not accepted as the
  integer ``1``.
* Existing model validation is reused rather than duplicated. CVE identifiers are
  normalized through the same canonical validator the :mod:`secureintel.models`
  types use, so the rule lives in one place.
* Failures raise :class:`InputValidationError`, a :class:`ValueError` subclass
  that carries only the human-readable reason. Callers at the tool boundary
  translate it into the protocol's error shape; nothing here emits stack traces,
  internal paths, or sensitive material.
* The functions here do not read the dataset and do not perform authorization.
"""

from __future__ import annotations

from datetime import date
from enum import Enum
from typing import Any, Iterable, Mapping, Optional, Type

from pydantic import TypeAdapter, ValidationError as PydanticValidationError

from secureintel.data.store import (
    HEADLINE_VERSION,
    MAX_PAGE_SIZE,
    SUPPORTED_SCORE_VERSIONS,
)
from secureintel.models import CVEId, RansomwareCampaignUse, Severity

#: Score bounds mandated by the CVSS specification (all revisions).
SCORE_MIN = 0.0
SCORE_MAX = 10.0

#: Defaults that mirror the tool contracts. Kept here so a caller validating a
#: full argument set can reproduce the same behaviour without importing the tools.
DEFAULT_LIMIT = 20
DEFAULT_OFFSET = 0
DEFAULT_TOP_VENDORS = 10
DEFAULT_CVSS_VERSION = HEADLINE_VERSION

#: The argument names each tool accepts. Used for strict rejection of unexpected
#: parameters where a tool contract requires it.
SEARCH_ALLOWED_ARGS = frozenset(
    {
        "keyword",
        "vendor",
        "product",
        "severity",
        "min_score",
        "max_score",
        "cvss_version",
        "limit",
        "offset",
    }
)
GET_VULNERABILITY_ALLOWED_ARGS = frozenset({"cve_id"})
FIND_EXPLOITED_ALLOWED_ARGS = frozenset(
    {
        "vendor",
        "product",
        "known_ransomware_campaign_use",
        "overdue",
        "due_before",
        "limit",
        "offset",
    }
)
GET_STATISTICS_ALLOWED_ARGS = frozenset({"top_vendors"})

_CVE_ADAPTER: TypeAdapter[str] = TypeAdapter(CVEId)


class InputValidationError(ValueError):
    """A caller-supplied argument failed validation.

    The message is safe to surface to a client: it describes what was wrong with
    the input, never an internal state, a path, or a credential.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


# ---------------------------------------------------------------------------
# primitives
# ---------------------------------------------------------------------------


def _is_bool(value: Any) -> bool:
    # ``bool`` is a subclass of ``int`` in Python; treat it as its own type so
    # ``True`` is not accepted where an integer/float is required and vice versa.
    return isinstance(value, bool)


def _require_str(value: Any, field: str) -> str:
    if value is None:
        raise InputValidationError(f"{field} is required.")
    if not isinstance(value, str):
        raise InputValidationError(f"{field} must be a string.")
    return value


def validate_cve_id(value: Any) -> str:
    """Validate and normalize a CVE identifier.

    Returns the canonical upper-case form (e.g. ``CVE-2021-44228``). Delegates to
    the model's canonical validator so the format rule is defined in one place.
    """
    text = _require_str(value, "cve_id")
    stripped = text.strip()
    if not stripped:
        raise InputValidationError("cve_id must not be empty.")
    try:
        return _CVE_ADAPTER.validate_python(text)
    except PydanticValidationError:
        # Re-raise with the model's message, which states the expected form, but
        # never include internal context beyond that.
        normalized = stripped.upper()
        raise InputValidationError(
            f"{normalized!r} is not a valid CVE ID; expected the form "
            "CVE-YYYY-NNNN with 4 to 19 digits in the sequence, "
            "for example CVE-2021-44228."
        ) from None


def _validate_enum(value: Any, enum_cls: Type[Enum], field: str) -> Enum:
    if value is None:
        raise InputValidationError(f"{field} is required.")
    if isinstance(value, enum_cls):
        return value
    if not isinstance(value, str):
        raise InputValidationError(
            f"{field} must be one of {', '.join(e.value for e in enum_cls)}."
        )
    for member in enum_cls:
        if value == member.value:
            return member
    raise InputValidationError(
        f"{value!r} is not a valid {field}; expected one of "
        f"{', '.join(e.value for e in enum_cls)}."
    )


def validate_severity(value: Any) -> Severity:
    """Validate a CVSS severity rating."""
    return _validate_enum(value, Severity, "severity")  # type: ignore[return-value]


def validate_ransomware_use(value: Any) -> RansomwareCampaignUse:
    """Validate the CISA ransomware-campaign-use filter."""
    return _validate_enum(
        value, RansomwareCampaignUse, "known_ransomware_campaign_use"
    )  # type: ignore[return-value]


def validate_cvss_version(value: Any) -> str:
    """Validate the CVSS revision selector used for score filtering."""
    if value is None:
        raise InputValidationError("cvss_version is required.")
    if not isinstance(value, str):
        raise InputValidationError(
            f"cvss_version must be one of {', '.join(SUPPORTED_SCORE_VERSIONS)}."
        )
    if value not in SUPPORTED_SCORE_VERSIONS:
        raise InputValidationError(
            f"unsupported cvss_version {value!r}; expected one of "
            f"{', '.join(SUPPORTED_SCORE_VERSIONS)}."
        )
    return value


def validate_score(value: Any, field: str = "score") -> float:
    """Validate a CVSS base score (0.0–10.0 inclusive).

    Booleans are rejected even though ``bool`` is a numeric type in Python.
    """
    if value is None:
        raise InputValidationError(f"{field} is required.")
    if _is_bool(value) or not isinstance(value, (int, float)):
        raise InputValidationError(f"{field} must be a number between {SCORE_MIN:g} and {SCORE_MAX:g}.")
    score = float(value)
    if score != score:  # NaN
        raise InputValidationError(f"{field} must be a number between {SCORE_MIN:g} and {SCORE_MAX:g}.")
    if score < SCORE_MIN or score > SCORE_MAX:
        raise InputValidationError(
            f"{field} must be between {SCORE_MIN:g} and {SCORE_MAX:g}."
        )
    return score


def validate_score_range(
    min_score: Optional[Any], max_score: Optional[Any]
) -> tuple[Optional[float], Optional[float]]:
    """Validate an optional inclusive score range.

    Returns the validated ``(min_score, max_score)`` pair. Rejects inverted
    ranges, so callers never query the store with an impossible window.
    """
    lo = validate_score(min_score, "min_score") if min_score is not None else None
    hi = validate_score(max_score, "max_score") if max_score is not None else None
    if lo is not None and hi is not None and lo > hi:
        raise InputValidationError(
            f"min_score ({lo:g}) cannot be greater than max_score ({hi:g})."
        )
    return lo, hi


def _validate_non_negative_int(value: Any, field: str) -> int:
    if value is None:
        raise InputValidationError(f"{field} is required.")
    if _is_bool(value) or not isinstance(value, int):
        raise InputValidationError(f"{field} must be an integer.")
    if value < 0:
        raise InputValidationError(f"{field} must be greater than or equal to 0.")
    return value


def validate_offset(value: Any) -> int:
    """Validate a pagination offset (>= 0)."""
    if value is None:
        return DEFAULT_OFFSET
    return _validate_non_negative_int(value, "offset")


def validate_limit(value: Any, *, default: int = DEFAULT_LIMIT) -> int:
    """Validate a page size (1..MAX_PAGE_SIZE inclusive)."""
    if value is None:
        return default
    if _is_bool(value) or not isinstance(value, int):
        raise InputValidationError("limit must be an integer.")
    if value < 1 or value > MAX_PAGE_SIZE:
        raise InputValidationError(
            f"limit must be between 1 and {MAX_PAGE_SIZE}."
        )
    return value


def validate_top_vendors(value: Any) -> int:
    """Validate the ``top_vendors`` argument for statistics (1..MAX_PAGE_SIZE)."""
    if value is None:
        return DEFAULT_TOP_VENDORS
    if _is_bool(value) or not isinstance(value, int):
        raise InputValidationError("top_vendors must be an integer.")
    if value < 1 or value > MAX_PAGE_SIZE:
        raise InputValidationError(
            f"top_vendors must be between 1 and {MAX_PAGE_SIZE}."
        )
    return value


def validate_due_before(value: Any) -> date:
    """Validate a remediation-deadline cutoff.

    Accepts a :class:`datetime.date` (but not a :class:`datetime.datetime`, which
    carries time/zone semantics that are not part of the contract) or an ISO 8601
    calendar date string (``YYYY-MM-DD``).
    """
    if value is None:
        raise InputValidationError("due_before is required.")
    # datetime is a subclass of date; reject it explicitly.
    if isinstance(value, date) and not hasattr(value, "hour"):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value)
        except ValueError:
            raise InputValidationError(
                f"{value!r} is not a valid date; expected YYYY-MM-DD."
            ) from None
    raise InputValidationError("due_before must be a date in YYYY-MM-DD format.")


def validate_overdue(value: Any) -> bool:
    """Validate the remediation-overdue filter (strict boolean)."""
    if value is None:
        raise InputValidationError("overdue is required.")
    if not isinstance(value, bool):
        raise InputValidationError("overdue must be a boolean.")
    return value


def validate_optional_str(value: Any, field: str) -> Optional[str]:
    """Validate an optional free-text filter.

    ``None`` passes through. Non-string values are rejected; strings are returned
    as-is (filtering is case-insensitive by the store, so casing is not coerced
    here).
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise InputValidationError(f"{field} must be a string.")
    return value


def reject_unexpected_args(
    provided: Iterable[str], allowed: Iterable[str], *, tool_name: str
) -> None:
    """Reject arguments not declared by a tool contract.

    This is used where the tool contract requires strict rejection of unknown
    parameters. The error names the offending argument but nothing else.
    """
    allowed_set = set(allowed)
    extra = sorted(set(provided) - allowed_set)
    if extra:
        unknown = extra[0]
        raise InputValidationError(
            f"unexpected argument {unknown!r} for {tool_name}."
        )


# ---------------------------------------------------------------------------
# per-tool argument validators
# ---------------------------------------------------------------------------


def validate_search_arguments(args: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> dict[str, Any]:
    """Validate arguments for ``search_vulnerabilities``.

    Accepts either a mapping or keyword arguments. Returns a new dict containing
    the validated (and, where the contract defines it, defaulted/normalized)
    values. Rejects unexpected arguments.
    """
    provided = dict(args or {})
    provided.update(kwargs)
    reject_unexpected_args(provided.keys(), SEARCH_ALLOWED_ARGS, tool_name="search_vulnerabilities")

    out: dict[str, Any] = {}
    out["keyword"] = validate_optional_str(provided.get("keyword"), "keyword")
    out["vendor"] = validate_optional_str(provided.get("vendor"), "vendor")
    out["product"] = validate_optional_str(provided.get("product"), "product")

    severity = provided.get("severity")
    out["severity"] = validate_severity(severity) if severity is not None else None

    min_s = provided.get("min_score")
    max_s = provided.get("max_score")
    lo, hi = validate_score_range(min_s, max_s)
    out["min_score"] = lo
    out["max_score"] = hi

    cvss_version = provided.get("cvss_version", DEFAULT_CVSS_VERSION)
    out["cvss_version"] = validate_cvss_version(cvss_version)

    out["limit"] = validate_limit(provided.get("limit", DEFAULT_LIMIT))
    out["offset"] = validate_offset(provided.get("offset", DEFAULT_OFFSET))
    return out


def validate_get_vulnerability_arguments(
    args: Optional[Mapping[str, Any]] = None, **kwargs: Any
) -> dict[str, Any]:
    """Validate arguments for ``get_vulnerability``.

    ``cve_id`` is required. Returns ``{'cve_id': <normalized id>}``.
    """
    provided = dict(args or {})
    provided.update(kwargs)
    reject_unexpected_args(
        provided.keys(), GET_VULNERABILITY_ALLOWED_ARGS, tool_name="get_vulnerability"
    )
    if "cve_id" not in provided:
        raise InputValidationError("cve_id is required.")
    return {"cve_id": validate_cve_id(provided["cve_id"])}


def validate_find_exploited_arguments(
    args: Optional[Mapping[str, Any]] = None, **kwargs: Any
) -> dict[str, Any]:
    """Validate arguments for ``find_exploited_vulnerabilities``."""
    provided = dict(args or {})
    provided.update(kwargs)
    reject_unexpected_args(
        provided.keys(), FIND_EXPLOITED_ALLOWED_ARGS, tool_name="find_exploited_vulnerabilities"
    )

    out: dict[str, Any] = {}
    out["vendor"] = validate_optional_str(provided.get("vendor"), "vendor")
    out["product"] = validate_optional_str(provided.get("product"), "product")

    ransomware = provided.get("known_ransomware_campaign_use")
    out["known_ransomware_campaign_use"] = (
        validate_ransomware_use(ransomware) if ransomware is not None else None
    )

    overdue = provided.get("overdue")
    out["overdue"] = validate_overdue(overdue) if overdue is not None else None

    due_before = provided.get("due_before")
    out["due_before"] = validate_due_before(due_before) if due_before is not None else None

    out["limit"] = validate_limit(provided.get("limit", DEFAULT_LIMIT))
    out["offset"] = validate_offset(provided.get("offset", DEFAULT_OFFSET))
    return out


def validate_get_security_statistics_arguments(
    args: Optional[Mapping[str, Any]] = None, **kwargs: Any
) -> dict[str, Any]:
    """Validate arguments for ``get_security_statistics``."""
    provided = dict(args or {})
    provided.update(kwargs)
    reject_unexpected_args(
        provided.keys(), GET_STATISTICS_ALLOWED_ARGS, tool_name="get_security_statistics"
    )
    return {"top_vendors": validate_top_vendors(provided.get("top_vendors", DEFAULT_TOP_VENDORS))}
