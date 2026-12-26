from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime

_FLAKY_TICK: int = 0


class FlakyClockApp:
    """Fixture emitting non-deterministic timestamps, IDs, key order, and file logs."""

    _ping_count: int

    def __init__(self) -> None:
        self._ping_count = 0

    def ping(self) -> str:
        """Return a JSON payload with varying dict key order, UUID, and timestamps."""
        tx_id = str(uuid.uuid4())
        ts = time.time()
        iso = datetime.now(UTC).isoformat()
        status = "200_OK"

        # Alternate insertion order across calls to verify JSON key-order normalization.
        if self._ping_count % 2 == 0:
            payload: dict[str, str | float] = {
                "tx_id": tx_id,
                "ts": ts,
                "iso": iso,
                "status": status,
            }
        else:
            payload = {
                "status": status,
                "iso": iso,
                "ts": ts,
                "tx_id": tx_id,
            }
        self._ping_count += 1
        return json.dumps(payload)

    def slow_op(self) -> str:
        """Sleep for 60 seconds unless quarantine virtualizes time.sleep."""
        time.sleep(60)
        return "200_SLOW_DONE"

    def flaky_race(self) -> str:
        """Fail deterministically on every 10th call via a reset-surviving counter."""
        global _FLAKY_TICK
        _FLAKY_TICK += 1
        if _FLAKY_TICK % 10 == 0:
            return "503_RACE_FAIL"
        return "200_OK"

    def write_audit(self) -> str:
        """Append an ISO-8601 timestamped entry to flaky_app.log."""
        stamp = datetime.now(UTC).isoformat()
        with open("flaky_app.log", "a", encoding="utf-8") as log_file:
            log_file.write(f"{stamp} audit\n")
        return "200_WRITTEN"
