"""Foundation smoke tests.

These tests are deliberately tiny. Their only job is to fail loudly and early
if the project scaffolding is wired up incorrectly: a broken editable install,
a misconfigured src-layout, or a missing subpackage should surface on the very
first `pytest` run rather than halfway through the ingestion pipeline.

Real behaviour tests (models, ingestion, tools, auth) belong in their own files
and are written in later tickets.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import sys

# Subpackages that must be importable before any feature code is written.
SUBPACKAGES = (
    "secureintel",
    "secureintel.data",
    "secureintel.security",
    "secureintel.tools",
)


def test_package_imports() -> None:
    """The top-level package must import without side effects or errors."""
    module = importlib.import_module("secureintel")

    assert module is not None
    assert module.__name__ == "secureintel"


def test_installed_in_editable_mode() -> None:
    """`secureintel.__file__` must resolve back into ./src, not into site-packages.

    If this fails, the package was copied into the virtualenv instead of being
    linked to the working tree, so local edits would have no effect.
    """
    module = importlib.import_module("secureintel")
    location = module.__file__

    assert location is not None, "package has no __file__, so it is a namespace package"
    assert "site-packages" not in location, f"expected an editable link, got {location}"
    assert location.endswith("src/secureintel/__init__.py"), (
        f"expected the src-layout checkout, got {location}"
    )


def test_all_subpackages_importable() -> None:
    """Every declared subpackage must be importable by its dotted name."""
    for name in SUBPACKAGES:
        module = importlib.import_module(name)
        assert module.__name__ == name


def test_distribution_metadata_is_readable() -> None:
    """The installed distribution must expose correct metadata from pyproject.toml.

    Reading metadata is how tools discover the package version, so it is worth
    asserting separately from a plain import.
    """
    distribution = importlib.metadata.distribution("secureintel-mcp")

    assert distribution.version == "0.1.0"
    assert distribution.metadata["Name"] == "secureintel-mcp"


def test_interpreter_meets_declared_requirement() -> None:
    """The running interpreter must satisfy `requires-python = ">=3.10"`."""
    assert sys.version_info >= (3, 10), (
        f"pyproject requires >=3.10, running {sys.version_info.major}.{sys.version_info.minor}"
    )
