"""Read-only live telemetry source: one HTTP GET returning a TelemetryBundle."""

from __future__ import annotations

from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from recoverops.exceptions import DataSourceError
from recoverops.models.incidents import TelemetryBundle
from recoverops.tools.data_source import InMemoryTelemetrySource

_MAX_BYTES = 2_000_000


class HttpTelemetrySource(InMemoryTelemetrySource):
    """Takes a snapshot of `<base_url>/telemetry`. Only ever issues GET."""

    def __init__(self, base_url: str, timeout: float = 5.0) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"}:
            raise DataSourceError("Live telemetry URL must start with http:// or https://")
        clean = base_url.rstrip("/")
        url = clean if parsed.path.rstrip("/").endswith("/telemetry") else f"{clean}/telemetry"
        try:
            with urlopen(Request(url, method="GET"), timeout=timeout) as resp:
                body = resp.read(_MAX_BYTES + 1)
            if len(body) > _MAX_BYTES:
                raise DataSourceError("Live telemetry response is too large.")
            bundle = TelemetryBundle.model_validate_json(body)
        except (URLError, OSError, ValueError) as exc:
            raise DataSourceError(f"Could not read live telemetry from {url}: {exc}") from exc
        super().__init__(bundle)
