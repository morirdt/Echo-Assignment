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

    try:
        parsed_version = adapter.parse_version(version)
    except Exception as e:
        console.print(f"[red]Error parsing version {version}: {e}[/red]")
        return False

    for range_events in advisory.ranges:
        if not range_events:
            continue
        range_events = sorted(range_events, key=lambda e: adapter.parse_version(e.get("introduced", "0")))
        introduced = range_events[0].get("introduced", "0")
        fixed = range_events[1].get("fixed", None) if len(range_events) > 1 else None
        last_affected = range_events[1].get("last_affected", None) if len(range_events) > 1 else None

        try:
            parsed_introduced = adapter.parse_version(introduced)
        except Exception as e:
            console.print(f"[red]Error parsing introduced version {introduced}: {e}[/red]")
            return False

        if parsed_version >= parsed_introduced:
            if fixed is not None:
                try:
                    parsed_fixed = adapter.parse_version(fixed)
                except Exception as e:
                    console.print(f"[red]Error parsing fixed version {fixed}: {e}[/red]")
                    return False
                if parsed_version < parsed_fixed:
                    return True
            elif last_affected is not None:
                try:
                    parsed_last_affected = adapter.parse_version(last_affected)
                except Exception as e:
                    console.print(f"[red]Error parsing last_affected version {last_affected}: {e}[/red]")
                    return False
                if parsed_version <= parsed_last_affected:
                    return True
            else:
                return True

    return False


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
        ranges=[[{"fixed": "1.2.3"}, {"introduced": "0"}]],
        versions=["1.2.0", "1.2.1"],
        fix_patch=None,
        exploit_test=None,
    )

    print(is_affected("1.2.0", adv, adapter))  # Should be True
    print(is_affected("1.2.3", adv, adapter))  # Should be False
    print(is_affected("1.2.4", adv, adapter))  # Should be False
