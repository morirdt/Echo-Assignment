from pathlib import Path

from rich.console import Console

from libfix.ecosystems.pypi import PyPIAdapter
from src.libfix.ecosystems.base import EcosystemAdapter
from src.libfix.models import Advisory

OUT = Path("out")
FIXTURES = Path("fixtures")
console = Console()


def is_affected(version: str, advisory: Advisory, adapter: EcosystemAdapter) -> bool:
    """TODO(you): OSV ECOSYSTEM range semantics. See https://ossf.github.io/osv-schema/#affectedranges

    - `advisory.ranges` is a list of ranges; each range is a list of events, like
      [{"introduced": "0"}, {"fixed": "1.2.3"}] or [{"introduced": "0"}, {"last_affected": "0.9.1"}].
    - Sort a range's events by version (adapter.parse_version); "0" means "from the beginning".
    - affected  <=>  >= an `introduced` and (< the following `fixed` or <= the following `last_affected`).
      If there is no `fixed` or `last_affected`, the range is open-ended.
    - If an `introduced` is followed by a `fixed` or `last_affected`, the range is closed.
    - If an `introduced` is not followed by a `fixed` or `last_affected`, the range is open-ended.
    - If a range is open-ended, it means the vulnerability is still present.
    - An `introduced` with nothing after it means "still affected".
    - Also affected if `version` is in `advisory.versions`.
    - Compare via adapter.parse_version only; no packaging imports here.
    """

    print(advisory.ranges)


def make_adapter() -> PyPIAdapter:
    return PyPIAdapter(
        index_dirs=[OUT / "index" / "upstream", OUT / "echo-index"],
        cache_dir=OUT / "uv-cache",
    )


if __name__ == "__main__":
    adapter = make_adapter()
    adv = Advisory(
        id="OSV-2023-1234",
        aliases=["CVE-2023-1234"],
        package="example",
        ranges=[[{"introduced": "0"}, {"fixed": "1.2.3"}]],
        versions=["1.2.0", "1.2.1"],
        fix_patch=None,
        exploit_test=None,
    )

    print(is_affected("1.2.0", adv, adapter))  # Should be True
    print(is_affected("1.2.3", adv, adapter))  # Should be False
    print(is_affected("1.2.4", adv, adapter))  # Should be False
