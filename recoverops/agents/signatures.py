"""Specific failure signatures that sharpen a broad domain diagnosis."""

from __future__ import annotations

import re
from dataclasses import dataclass

from recoverops.models.common import EvidenceSource
from recoverops.models.evidence import EvidenceItem

_CERT = re.compile(r"(certificate|x509|cert)\b[^\n]{0,40}\bexpired", re.I)
_SIGNATURE = re.compile(r"signature (mismatch|verification failed)|invalid token signature|unverified jwt", re.I)
_KEY_CHANGE = re.compile(r"jwt_\w*key\w*|signing_key\w*|\bkid\b", re.I)


@dataclass(frozen=True)
class SpecificCause:
    summary: str
    service: str
    evidence_ids: list[str]
    action_title: str
    action: str
    check: str


def find_specific_cause(items: list[EvidenceItem]) -> SpecificCause | None:
    # Injected text must never be able to choose the diagnosis.
    clean = [e for e in items if not e.injection_detected]
    logs = [e for e in clean if e.source == EvidenceSource.LOGS]

    certs = [e for e in logs if _CERT.search(e.raw_content)]
    if certs:
        first = min(certs, key=lambda e: e.timestamp)
        return SpecificCause(
            summary=f"Expired TLS certificate: {first.summary}",
            service=first.service,
            evidence_ids=[e.evidence_id for e in certs[:3]],
            action_title="Renew the expired TLS certificate",
            action="Issue and install a valid certificate on the endpoint named in the cited log, then reload its TLS listener. Do not disable certificate verification.",
            check="TLS handshake succeeds and the served certificate expiry date is in the future.",
        )

    exhausted = [e for e in logs if "pool exhausted" in e.raw_content.lower()]
    for change in (e for e in clean if e.source == EvidenceSource.CONFIG):
        for item in change.metadata.get("changes") or []:
            key, old, new = str(item.get("key", "")), str(item.get("old_value")), str(item.get("new_value"))
            affected = [e for e in exhausted if e.service == change.service]
            if affected and "pool" in key and old.isdigit() and new.isdigit() and int(new) < int(old):
                return SpecificCause(
                    summary=f"Connection pool reduced on {change.service}: {key} {old} -> {new}",
                    service=change.service,
                    evidence_ids=[change.evidence_id] + [e.evidence_id for e in affected[:3]],
                    action_title=f"Restore {key} to {old}",
                    action=f"Set {key} back to {old} on {change.service} after checking why it was lowered.",
                    check="Pool exhaustion errors stop and error_rate returns to baseline.",
                )

    mismatches = [e for e in logs if _SIGNATURE.search(e.raw_content)]
    changes = [e for e in clean if e.source == EvidenceSource.CONFIG and _KEY_CHANGE.search(e.raw_content)]
    if mismatches and changes:
        change = min(changes, key=lambda e: e.timestamp)
        return SpecificCause(
            summary=f"Signing key change broke token verification: {change.summary}",
            service=change.service,
            evidence_ids=[change.evidence_id] + [e.evidence_id for e in mismatches[:3]],
            action_title="Restore a grace period for the previous signing key",
            action="Accept the previous signing key for verification alongside the new one until old tokens expire. Skip this if the old key was rotated because it was compromised.",
            check="Signature mismatch errors stop and 401/403 rates return to baseline.",
        )
    return None
