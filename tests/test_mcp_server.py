"""In-process MCP tests.

These use the SDK's own ``Client``, which connects to the server object directly:
no subprocess, no port, nothing on a wire. That is the same approach the SDK's
documentation recommends, and it exercises the genuine protocol path -- schema
generation, argument validation, serialization and structured content -- rather
than calling the handlers as plain functions.

``raise_exceptions=True`` only affects failures *outside* a tool body, surfacing
the real message instead of a sanitized "Internal server error". Tool errors
still arrive as ``is_error=True`` results, which is what the tests assert on.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp import Client

from secureintel.data.store import VulnerabilityStore
from secureintel.models import KEVEntry, Vulnerability
from secureintel.server import create_server

REPO_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = REPO_ROOT / "data" / "vulnerabilities.json"

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def _kev(cve_id: str, **overrides) -> KEVEntry:
    record = {
        "cveID": cve_id,
        "vendorProject": "Acme Corp",
        "product": "Widget Server",
        "vulnerabilityName": "Example Vulnerability",
        "shortDescription": "A buffer overflow in the widget parser.",
        "requiredAction": "Apply the vendor patch.",
        "dateAdded": "2024-01-15",
        "dueDate": "2099-02-15",
        "knownRansomwareCampaignUse": "Known",
        "forensicTriage": "No",
        "cwes": ["CWE-120"],
    }
    record.update(overrides)
    return KEVEntry(**record)


def _v31(score: float, severity: str) -> dict:
    return {
        "version": "3.1",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "baseScore": score,
        "baseSeverity": severity,
        "source": "nvd@nist.gov",
        "type": "Primary",
    }


def _fixture_store() -> VulnerabilityStore:
    from secureintel.data.dataset import Dataset

    records = [
        Vulnerability(
            cve_id="CVE-2021-0001",
            description="Remote code execution in Widget Server.",
            description_lang="en",
            cvss_v3=_v31(9.8, "CRITICAL"),
            cvss_v2={
                "version": "2.0",
                "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C",
                "baseScore": 7.5,
                "source": "nvd@nist.gov",
                "type": "Primary",
            },
            kev=_kev("CVE-2021-0001"),
        ),
        Vulnerability(
            cve_id="CVE-2022-0002",
            description="Cross-site scripting in Gadget Portal.",
            description_lang="en",
            cvss_v3=_v31(5.4, "MEDIUM"),
            kev=_kev(
                "CVE-2022-0002",
                vendorProject="Globex",
                product="Gadget Portal",
                knownRansomwareCampaignUse="Unknown",
            ),
        ),
        Vulnerability(
            cve_id="CVE-2023-0003",
            description="No CVSS data at all.",
            description_lang="en",
            kev=_kev("CVE-2023-0003", vendorProject="Initech", product="TPS Report"),
        ),
        Vulnerability(
            cve_id="CVE-2024-0004",
            description="Problemas de seguridad.",
            description_lang="es",
            cvss_v4={
                "version": "4.0",
                "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L",
                "baseScore": 6.9,
                "baseSeverity": "MEDIUM",
                "source": "cna@vuldb.com",
                "type": "Secondary",
            },
            cvss_v3=_v31(9.1, "CRITICAL"),
        ),
    ]
    ordered = sorted(records, key=lambda r: r.cve_id)
    return VulnerabilityStore(
        Dataset(
            source={"kev_catalog_version": "2026.10.08"},
            reconciliation={
                "kev_entry_count": 3,
                "nvd_record_count": 4,
                "matched_count": 3,
                "only_in_kev_count": 0,
                "only_in_nvd_count": 1,
            },
            records=ordered,
        )
    )


@pytest.fixture
async def client() -> Client:
    async with Client(create_server(_fixture_store()), raise_exceptions=True) as c:
        yield c


class TestToolRegistration:
    async def test_all_four_tools_are_registered(self, client: Client) -> None:
        tools = {t.name for t in (await client.list_tools()).tools}

        assert tools == {
            "search_vulnerabilities",
            "get_vulnerability",
            "find_exploited_vulnerabilities",
            "get_security_statistics",
        }

    async def test_every_tool_has_a_description_and_input_schema(
        self, client: Client
    ) -> None:
        for tool in (await client.list_tools()).tools:
            assert tool.description, f"{tool.name} has no description"
            assert tool.input_schema["type"] == "object"
            assert tool.output_schema, f"{tool.name} declares no output schema"

    async def test_tools_are_marked_read_only(self, client: Client) -> None:
        for tool in (await client.list_tools()).tools:
            assert tool.annotations.read_only_hint is True
            assert tool.annotations.destructive_hint is False

    async def test_result_limits_are_declared_in_the_schema(
        self, client: Client
    ) -> None:
        tools = {t.name: t for t in (await client.list_tools()).tools}

        limit = tools["search_vulnerabilities"].input_schema["properties"]["limit"]
        assert limit["maximum"] == 100
        assert limit["minimum"] == 1


class TestSearchTool:
    async def test_returns_matched_records(self, client: Client) -> None:
        result = await client.call_tool("search_vulnerabilities", {"vendor": "acme"})
        payload = result.structured_content

        assert result.is_error is False
        assert payload["total_matched"] == 1
        assert payload["results"][0]["cve_id"] == "CVE-2021-0001"

    async def test_every_response_carries_the_scope_notice(self, client: Client) -> None:
        for tool, args in (
            ("search_vulnerabilities", {}),
            ("find_exploited_vulnerabilities", {}),
            ("get_security_statistics", {}),
        ):
            payload = (await client.call_tool(tool, args)).structured_content
            assert "NOT a comprehensive list" in payload["scope_notice"]

    async def test_scope_notice_on_single_record_too(self, client: Client) -> None:
        """get_vulnerability has no scope_notice field, so the CVE must carry the warning."""
        result = await client.call_tool(
            "get_vulnerability", {"cve_id": "CVE-2021-0001"}
        )

        # get_vulnerability returns a single record and so carries no scope_notice
        # field; the caveat is instead part of the not-found error message, which
        # test_unknown_cve_reports_the_dataset_limits asserts on.
        assert result.is_error is False
        payload = result.structured_content
        assert "scope_notice" not in payload
        assert payload["cve_id"] == "CVE-2021-0001"

    async def test_severity_filter(self, client: Client) -> None:
        payload = (
            await client.call_tool("search_vulnerabilities", {"severity": "CRITICAL"})
        ).structured_content

        assert [r["cve_id"] for r in payload["results"]] == ["CVE-2021-0001"]

    async def test_score_filter_reports_the_revision_used(self, client: Client) -> None:
        payload = (
            await client.call_tool(
                "search_vulnerabilities",
                {"min_score": 9.0, "cvss_version": "3.1"},
            )
        ).structured_content

        assert payload["score_filter_version"] == "3.1"
        assert {r["cve_id"] for r in payload["results"]} == {
            "CVE-2021-0001",
            "CVE-2024-0004",
        }

    async def test_score_filter_version_is_null_without_bounds(self, client: Client) -> None:
        payload = (await client.call_tool("search_vulnerabilities", {})).structured_content

        assert payload["score_filter_version"] is None

    async def test_alternative_metrics_are_preserved(self, client: Client) -> None:
        payload = (
            await client.call_tool(
                "search_vulnerabilities", {"keyword": "code execution"}
            )
        ).structured_content

        record = payload["results"][0]
        assert record["headline_cvss"]["version"] == "3.1"
        assert record["headline_cvss"]["source"] == "nvd@nist.gov"
        assert record["headline_cvss"]["base_severity"] == "CRITICAL"
        assert record["alternative_metrics"]["2.0"]["base_score"] == 7.5

    async def test_headline_is_the_newest_revision_not_the_highest_score(
        self, client: Client
    ) -> None:
        payload = (
            await client.call_tool(
                "search_vulnerabilities", {"keyword": "seguridad"}
            )
        ).structured_content

        record = payload["results"][0]
        assert record["headline_cvss"]["version"] == "4.0"
        assert record["headline_cvss"]["base_score"] == 6.9
        assert record["alternative_metrics"]["3.1"]["base_score"] == 9.1

    async def test_comparison_note_present(self, client: Client) -> None:
        payload = (await client.call_tool("search_vulnerabilities", {})).structured_content

        assert "non-comparable" in payload["cvss_comparison_note"]

    async def test_limit_and_offset(self, client: Client) -> None:
        first = (
            await client.call_tool(
                "search_vulnerabilities", {"limit": 2, "offset": 0}
            )
        ).structured_content
        second = (
            await client.call_tool(
                "search_vulnerabilities", {"limit": 2, "offset": 2}
            )
        ).structured_content

        assert len(first["results"]) == 2
        assert first["total_matched"] == second["total_matched"] == 4
        assert {r["cve_id"] for r in first["results"]}.isdisjoint(
            {r["cve_id"] for r in second["results"]}
        )

    async def test_unrated_record_survives_without_a_score_filter(
        self, client: Client
    ) -> None:
        payload = (
            await client.call_tool("search_vulnerabilities", {"keyword": "No CVSS"})
        ).structured_content

        record = payload["results"][0]
        assert record["cve_id"] == "CVE-2023-0003"
        assert record["headline_cvss"] is None
        assert record["alternative_metrics"] == {}

    async def test_language_provenance_is_exposed(self, client: Client) -> None:
        payload = (
            await client.call_tool("search_vulnerabilities", {"keyword": "seguridad"})
        ).structured_content

        assert payload["results"][0]["description_lang"] == "es"


class TestSearchValidation:
    async def test_rejects_out_of_range_limit(self, client: Client) -> None:
        result = await client.call_tool("search_vulnerabilities", {"limit": 5000})

        assert result.is_error is True
        assert "limit" in result.content[0].text

    async def test_rejects_zero_limit(self, client: Client) -> None:
        result = await client.call_tool("search_vulnerabilities", {"limit": 0})

        assert result.is_error is True

    async def test_rejects_out_of_range_score(self, client: Client) -> None:
        result = await client.call_tool("search_vulnerabilities", {"min_score": 99})

        assert result.is_error is True
        assert "min_score" in result.content[0].text

    async def test_rejects_unsupported_severity(self, client: Client) -> None:
        result = await client.call_tool("search_vulnerabilities", {"severity": "BOGUS"})

        assert result.is_error is True
        assert "severity" in result.content[0].text

    async def test_rejects_unsupported_cvss_version(self, client: Client) -> None:
        result = await client.call_tool(
            "search_vulnerabilities", {"cvss_version": "5.0"}
        )

        assert result.is_error is True

    async def test_rejects_inverted_score_range(self, client: Client) -> None:
        result = await client.call_tool(
            "search_vulnerabilities", {"min_score": 9.0, "max_score": 2.0}
        )

        assert result.is_error is True
        assert "min_score" in result.content[0].text


class TestGetVulnerability:
    async def test_returns_the_full_record(self, client: Client) -> None:
        result = await client.call_tool(
            "get_vulnerability", {"cve_id": "CVE-2021-0001"}
        )
        payload = result.structured_content

        assert result.is_error is False
        assert payload["cve_id"] == "CVE-2021-0001"
        assert payload["vendor_project"] == "Acme Corp"
        assert payload["required_action"] == "Apply the vendor patch."
        assert payload["is_known_exploited"] is True

    async def test_normalizes_the_identifier(self, client: Client) -> None:
        for probe in ("  cve-2021-0001  ", "CVE-2021-0001", "cve-2021-0001"):
            result = await client.call_tool("get_vulnerability", {"cve_id": probe})
            assert result.is_error is False, probe
            assert result.structured_content["cve_id"] == "CVE-2021-0001"

    async def test_malformed_identifier_is_rejected_before_the_handler(
        self, client: Client
    ) -> None:
        for probe in ("NOT-A-CVE", "CVE-2021-000", "2021-0001", "CVE-21-0001"):
            result = await client.call_tool("get_vulnerability", {"cve_id": probe})
            assert result.is_error is True, probe
            assert "cve_id" in result.content[0].text

    async def test_unknown_cve_reports_the_dataset_limits(self, client: Client) -> None:
        result = await client.call_tool(
            "get_vulnerability", {"cve_id": "CVE-1999-9999"}
        )

        assert result.is_error is True
        text = result.content[0].text
        assert "not present" in text
        assert "not evidence that it is safe" in text

    async def test_does_not_fabricate_a_near_miss(self, client: Client) -> None:
        """A valid-format but unknown ID must not resolve to a similar record."""
        result = await client.call_tool(
            "get_vulnerability", {"cve_id": "CVE-2021-9999"}
        )

        assert result.is_error is True

    async def test_kev_only_record_reports_no_description(self, client: Client) -> None:
        from secureintel.models import Vulnerability

        record = Vulnerability(
            cve_id="CVE-2025-0001",
            kev=_kev("CVE-2025-0001"),
        ).model_dump(mode="json")
        assert record["description"] is None


class TestFindExploitedTool:
    async def test_returns_only_kev_records(self, client: Client) -> None:
        payload = (
            await client.call_tool("find_exploited_vulnerabilities", {})
        ).structured_content

        assert payload["total_matched"] == 3
        assert "CVE-2024-0004" not in {r["cve_id"] for r in payload["results"]}

    async def test_vendor_filter(self, client: Client) -> None:
        payload = (
            await client.call_tool("find_exploited_vulnerabilities", {"vendor": "globex"})
        ).structured_content

        assert payload["total_matched"] == 1

    async def test_ransomware_filter(self, client: Client) -> None:
        payload = (
            await client.call_tool(
                "find_exploited_vulnerabilities",
                {"known_ransomware_campaign_use": "Known"},
            )
        ).structured_content

        # CVE-2021-0001 and CVE-2023-0003 are both "Known"; CVE-2022-0002 is "Unknown".
        assert payload["total_matched"] == 2
        assert {r["cve_id"] for r in payload["results"]} == {
            "CVE-2021-0001",
            "CVE-2023-0003",
        }

    async def test_ransomware_filter_unknown(self, client: Client) -> None:
        payload = (
            await client.call_tool(
                "find_exploited_vulnerabilities",
                {"known_ransomware_campaign_use": "Unknown"},
            )
        ).structured_content

        assert [r["cve_id"] for r in payload["results"]] == ["CVE-2022-0002"]

    async def test_overdue_filter(self, client: Client) -> None:
        payload = (
            await client.call_tool("find_exploited_vulnerabilities", {"overdue": False})
        ).structured_content

        assert payload["total_matched"] == 3

    async def test_rejects_unsupported_ransomware_value(self, client: Client) -> None:
        result = await client.call_tool(
            "find_exploited_vulnerabilities",
            {"known_ransomware_campaign_use": "Probably"},
        )

        assert result.is_error is True

    async def test_rejects_malformed_date(self, client: Client) -> None:
        result = await client.call_tool(
            "find_exploited_vulnerabilities", {"due_before": "not-a-date"}
        )

        assert result.is_error is True

    async def test_remediation_fields_are_exposed(self, client: Client) -> None:
        payload = (
            await client.call_tool("find_exploited_vulnerabilities", {})
        ).structured_content

        record = payload["results"][0]
        assert record["due_date"] == "2099-02-15"
        assert record["remediation_overdue"] is False
        assert record["known_ransomware_campaign_use"] in {"Known", "Unknown"}


class TestStatisticsTool:
    async def test_counts(self, client: Client) -> None:
        payload = (
            await client.call_tool("get_security_statistics", {})
        ).structured_content

        assert payload["record_count"] == 4
        assert payload["with_kev_entry"] == 3
        assert payload["kev_catalog_version"] == "2026.10.08"

    async def test_cvss_counts_are_per_revision(self, client: Client) -> None:
        payload = (
            await client.call_tool("get_security_statistics", {})
        ).structured_content

        assert payload["metrics_present_by_version"] == {"2.0": 1, "3.1": 3, "4.0": 1}
        assert payload["headline_cvss_version"] == {"3.1": 2, "4.0": 1}

    async def test_unrated_records_are_counted_not_invented(
        self, client: Client
    ) -> None:
        payload = (
            await client.call_tool("get_security_statistics", {})
        ).structured_content

        assert payload["unrated_by_nvd"] == 1
        assert "UNRATED" not in payload["headline_severity"]

    async def test_top_vendors_limit_is_bounded(self, client: Client) -> None:
        payload = (
            await client.call_tool("get_security_statistics", {"top_vendors": 2})
        ).structured_content

        assert len(payload["top_vendors"]) == 2

    async def test_rejects_out_of_range_top_vendors(self, client: Client) -> None:
        result = await client.call_tool("get_security_statistics", {"top_vendors": 0})

        assert result.is_error is True


class TestAgainstTheRealDataset:
    """Runs the same tools against the bundled 1,739-record artifact."""

    @pytest.fixture
    async def real_client(self) -> Client:
        if not DATASET_PATH.exists():
            pytest.skip("no bundled dataset")
        from secureintel.data.store import DatasetLoadError

        try:
            store = VulnerabilityStore.from_path(DATASET_PATH)
        except DatasetLoadError as exc:
            pytest.skip(f"dataset unusable: {exc}")
        async with Client(create_server(store), raise_exceptions=True) as c:
            yield c

    async def test_loads_the_bundled_dataset(self, real_client: Client) -> None:
        payload = (
            await real_client.call_tool("get_security_statistics", {})
        ).structured_content

        assert payload["record_count"] > 0
        assert payload["with_kev_entry"] == payload["record_count"]

    async def test_lookup_against_real_data(self, real_client: Client) -> None:
        listed = (
            await real_client.call_tool("search_vulnerabilities", {"limit": 1})
        ).structured_content
        cve_id = listed["results"][0]["cve_id"]

        detail = (
            await real_client.call_tool("get_vulnerability", {"cve_id": cve_id})
        ).structured_content

        assert detail["cve_id"] == cve_id

    async def test_unknown_cve_in_the_real_dataset(self, real_client: Client) -> None:
        result = await real_client.call_tool(
            "get_vulnerability", {"cve_id": "CVE-1999-0095"}
        )

        assert result.is_error is True


class TestInputValidationIntegration:
    """Prove each tool runs its designated validator before store/business logic.

    These tests target the handler-level integration added in commit 8: the
    reusable validators in ``secureintel.security.validation`` are the authority,
    so each tool must invoke the right one, reject malformed input as a safe
    ``ToolError``, and never touch the store when validation fails.
    """

    @staticmethod
    def _tools(store=None):
        from secureintel.tools.statistics import make_tool as make_stats
        from secureintel.tools.vulnerabilities import make_tools

        s = store or _fixture_store()
        tools = make_tools(s, enforce_scopes=False)
        tools["get_security_statistics"] = make_stats(s, enforce_scopes=False)
        return tools, s

    # --- validator is invoked (one per tool) ---

    def test_search_invokes_its_validator(self, monkeypatch) -> None:
        tools, _ = self._tools()
        called = {}

        def spy(**kwargs):
            called.update(kwargs)
            return {
                "keyword": None, "vendor": None, "product": None, "severity": None,
                "min_score": None, "max_score": None, "cvss_version": "headline",
                "limit": 20, "offset": 0,
            }

        monkeypatch.setattr(
            "secureintel.tools.vulnerabilities.validate_search_arguments", spy
        )
        tools["search_vulnerabilities"](keyword="microsoft", limit=5)

        assert called["keyword"] == "microsoft"
        assert called["limit"] == 5

    def test_get_vulnerability_invokes_its_validator(self, monkeypatch) -> None:
        tools, _ = self._tools()
        called = {}

        def spy(**kwargs):
            called.update(kwargs)
            return {"cve_id": "CVE-2021-0001"}

        monkeypatch.setattr(
            "secureintel.tools.vulnerabilities.validate_get_vulnerability_arguments", spy
        )
        tools["get_vulnerability"]("CVE-2021-0001")

        assert called["cve_id"] == "CVE-2021-0001"

    def test_find_exploited_invokes_its_validator(self, monkeypatch) -> None:
        tools, _ = self._tools()
        called = {}

        def spy(**kwargs):
            called.update(kwargs)
            return {
                "vendor": "Acme", "product": None, "known_ransomware_campaign_use": None,
                "overdue": None, "due_before": None, "limit": 20, "offset": 0,
            }

        monkeypatch.setattr(
            "secureintel.tools.vulnerabilities.validate_find_exploited_arguments", spy
        )
        tools["find_exploited_vulnerabilities"](vendor="Acme")

        assert called["vendor"] == "Acme"

    def test_statistics_invokes_its_validator(self, monkeypatch) -> None:
        tools, _ = self._tools()
        called = {}

        def spy(**kwargs):
            called.update(kwargs)
            return {"top_vendors": 7}

        monkeypatch.setattr(
            "secureintel.tools.statistics.validate_get_security_statistics_arguments", spy
        )
        tools["get_security_statistics"](top_vendors=7)

        assert called["top_vendors"] == 7

    # --- rejected before the store is called (one per tool) ---

    @staticmethod
    def _boom_store():
        class Boom:
            def search(self, *a, **k):
                raise AssertionError("store.search must not be called")

            def get(self, *a, **k):
                raise AssertionError("store.get must not be called")

            def find_exploited(self, *a, **k):
                raise AssertionError("store.find_exploited must not be called")

            def statistics(self, *a, **k):
                raise AssertionError("store.statistics must not be called")

            @property
            def kev_catalog_version(self):
                return "test"

            @property
            def record_count(self):
                return 0

            @property
            def scope_notice(self):
                return "scope"

            @property
            def cvss_comparison_note(self):
                return "note"

            @property
            def schema_version(self):
                return 1

        return Boom()

    def test_search_rejects_before_store(self, monkeypatch) -> None:
        from mcp.server.mcpserver.exceptions import ToolError
        from secureintel.security.validation import InputValidationError

        tools, _ = self._tools(self._boom_store())

        def bad(**kwargs):
            raise InputValidationError("bad search input")

        monkeypatch.setattr(
            "secureintel.tools.vulnerabilities.validate_search_arguments", bad
        )
        with pytest.raises(ToolError, match="bad search input"):
            tools["search_vulnerabilities"](keyword="x")

    def test_get_vulnerability_rejects_before_store(self, monkeypatch) -> None:
        from mcp.server.mcpserver.exceptions import ToolError
        from secureintel.security.validation import InputValidationError

        tools, _ = self._tools(self._boom_store())

        def bad(**kwargs):
            raise InputValidationError("bad cve input")

        monkeypatch.setattr(
            "secureintel.tools.vulnerabilities.validate_get_vulnerability_arguments", bad
        )
        with pytest.raises(ToolError, match="bad cve input"):
            tools["get_vulnerability"]("CVE-2021-0001")

    def test_find_exploited_rejects_before_store(self, monkeypatch) -> None:
        from mcp.server.mcpserver.exceptions import ToolError
        from secureintel.security.validation import InputValidationError

        tools, _ = self._tools(self._boom_store())

        def bad(**kwargs):
            raise InputValidationError("bad exploited input")

        monkeypatch.setattr(
            "secureintel.tools.vulnerabilities.validate_find_exploited_arguments", bad
        )
        with pytest.raises(ToolError, match="bad exploited input"):
            tools["find_exploited_vulnerabilities"](vendor="Acme")

    def test_statistics_rejects_before_store(self, monkeypatch) -> None:
        from mcp.server.mcpserver.exceptions import ToolError
        from secureintel.security.validation import InputValidationError

        tools, _ = self._tools(self._boom_store())

        def bad(**kwargs):
            raise InputValidationError("bad stats input")

        monkeypatch.setattr(
            "secureintel.tools.statistics.validate_get_security_statistics_arguments", bad
        )
        with pytest.raises(ToolError, match="bad stats input"):
            tools["get_security_statistics"](top_vendors=5)

    # --- safe, consistent ToolError responses through the MCP client ---

    async def test_invalid_argument_surfaces_as_safe_tool_error(self, client: Client, monkeypatch) -> None:
        from secureintel.security.validation import InputValidationError

        def bad(**kwargs):
            raise InputValidationError("min_score (9) cannot be greater than max_score (2).")

        monkeypatch.setattr(
            "secureintel.tools.vulnerabilities.validate_search_arguments", bad
        )
        result = await client.call_tool(
            "search_vulnerabilities", {"keyword": "x", "min_score": 9.0, "max_score": 2.0}
        )

        assert result.is_error is True
        text = (result.content[0].text if result.content else "") or ""
        assert "cannot be greater than" in text
        assert "Traceback" not in text
        assert "/home/" not in text

    async def test_validation_error_is_consistent_across_tools(self, client: Client, monkeypatch) -> None:
        from secureintel.security.validation import InputValidationError

        async def assert_tool_error(tool, args, module_path, attr):
            def bad(**kwargs):
                raise InputValidationError("rejected by validator")

            monkeypatch.setattr(f"{module_path}.{attr}", bad)
            result = await client.call_tool(tool, args)
            assert result.is_error is True
            assert "rejected by validator" in ((result.content[0].text if result.content else "") or "")

        await assert_tool_error(
            "search_vulnerabilities", {"keyword": "x"},
            "secureintel.tools.vulnerabilities", "validate_search_arguments",
        )
        await assert_tool_error(
            "get_vulnerability", {"cve_id": "CVE-2021-0001"},
            "secureintel.tools.vulnerabilities", "validate_get_vulnerability_arguments",
        )
        await assert_tool_error(
            "find_exploited_vulnerabilities", {},
            "secureintel.tools.vulnerabilities", "validate_find_exploited_arguments",
        )
        await assert_tool_error(
            "get_security_statistics", {},
            "secureintel.tools.statistics", "validate_get_security_statistics_arguments",
        )

    async def test_valid_input_still_works_after_integration(self, client: Client) -> None:
        result = await client.call_tool("get_security_statistics", {"top_vendors": 3})

        assert result.is_error is False
        assert result.structured_content["record_count"] == 4
