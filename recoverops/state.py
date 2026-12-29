"""Local persistence for incident bundles and human decisions (never touches monitored systems)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from recoverops.models import ApprovalRecord, TelemetryBundle

STATE_DIR = Path(__file__).resolve().parent.parent / "output" / "state"


def safe_name(incident_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", incident_id)[:80] or "incident"


def save_bundle(bundle: TelemetryBundle, root: Path = STATE_DIR) -> None:
    folder = root / "bundles"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{safe_name(bundle.incident_id)}.json").write_text(bundle.model_dump_json(), encoding="utf-8")


def load_bundles(root: Path = STATE_DIR) -> list[TelemetryBundle]:
    found = []
    for path in sorted((root / "bundles").glob("*.json")):
        try:
            found.append(TelemetryBundle.model_validate_json(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return found


def load_approvals(root: Path = STATE_DIR) -> dict[str, ApprovalRecord]:
    try:
        raw = json.loads((root / "approvals.json").read_text(encoding="utf-8"))
        return {key: ApprovalRecord.model_validate(value) for key, value in raw.items()}
    except (OSError, ValueError):
        return {}


def save_approval(record: ApprovalRecord, root: Path = STATE_DIR) -> None:
    records = load_approvals(root)
    records[record.incident_id] = record
    root.mkdir(parents=True, exist_ok=True)
    payload = {key: value.model_dump(mode="json") for key, value in records.items()}
    (root / "approvals.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


def merge_bundles(base: TelemetryBundle, extra: TelemetryBundle) -> TelemetryBundle:
    """Add new telemetry to an incident without duplicating records already held."""
    if base.incident_id != extra.incident_id:
        raise ValueError(f"Extra telemetry is for {extra.incident_id}, not {base.incident_id}.")
    update = {}
    for field in ("logs", "metrics", "deployments", "configs", "dependencies"):
        merged = list(getattr(base, field))
        merged += [item for item in getattr(extra, field) if item not in merged]
        update[field] = merged
    return base.model_copy(update=update)
