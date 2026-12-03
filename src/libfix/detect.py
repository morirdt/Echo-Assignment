"""Detection: lock x advisories -> findings. Runs on the lock (what's installed), not the intent."""
from __future__ import annotations

from libfix.ecosystems.base import EcosystemAdapter
from libfix.models import Advisory, Finding


def detect(lock: dict[str, str], intent: list[str], advisories: list[Advisory],
           adapter: EcosystemAdapter) -> list[Finding]:
    """TODO(you): one Finding per vulnerable locked package, carrying ALL of its open advisories.

    - lock: normalized name -> pinned version (adapter.read_lock)
    - intent: raw requirement strings (adapter.read_intent); `direct` = the package is named there.
      Hint: you need the name out of "acme-yaml>=1.2" without importing packaging. Either a small
      regex or a new adapter method (e.g. `requirement_name`). Which is cleaner for the core?
    - Use advisories.is_affected.
    - Later (Checkpoint D): consult the catalog/VEX, so Echo artifacts show as fixed_by_echo.
    """
    raise NotImplementedError
