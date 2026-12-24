"""Custom exception hierarchy for RecoverOps-AI."""


class RecoverOpsError(Exception):
    """Base exception for all RecoverOps-AI errors."""


class ReadOnlyViolationError(RecoverOpsError):
    """Raised whenever code attempts a mutating operation in read-only mode."""


class DataSourceError(RecoverOpsError):
    """Raised when a read-only telemetry data source cannot be loaded or queried."""


class EvidenceIntegrityError(RecoverOpsError):
    """Raised when a diagnosis cites unknown, missing, or fabricated evidence IDs."""


class ExecutionBlockedError(RecoverOpsError):
    """Raised if any caller attempts to execute remediation recommendations."""


class AgentError(RecoverOpsError):
    """Raised when an agent encounters an unrecoverable processing error."""
