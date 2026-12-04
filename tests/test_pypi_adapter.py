"""PyPI adapter: requirement parsing (PEP 508)."""

import pytest
from packaging.requirements import InvalidRequirement


@pytest.mark.parametrize(
    "req,name",
    [
        ("acme-yaml>=1.2", "acme-yaml"),
        ("acme-yaml[fast]>=1.2", "acme-yaml"),  # extras
        ('acme-http==2.0.0; python_version >= "3.12"', "acme-http"),  # marker
        ("acme-report @ https://example.invalid/acme_report-3.1.0-py3-none-any.whl", "acme-report"),
        ("Acme_Yaml", "acme-yaml"),  # PEP 503 normalization
        ("  acme.crypto-lite  ", "acme-crypto-lite"),  # whitespace, dots
    ],
)
def test_requirement_name(adapter, req, name):
    assert adapter.requirement_name(req) == name


@pytest.mark.parametrize("req", ["-r base.in", "acme-yaml>=", "foo-"])
def test_requirement_name_rejects_invalid(adapter, req):
    with pytest.raises(InvalidRequirement):
        adapter.requirement_name(req)
