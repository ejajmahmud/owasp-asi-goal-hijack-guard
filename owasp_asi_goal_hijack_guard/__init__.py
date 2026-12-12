"""OWASP ASI Goal Hijack Guard: ASI01 indirect prompt-injection detector."""
from .core import (
    ActionPolicy,
    GoalHijackFinding,
    GoalHijackGuard,
    GoalHijackValidationError,
    ScanResult,
    Severity,
    ThreatCategory,
    scan_untrusted_text,
)

__version__ = "0.1.0"
__all__ = [
    "ActionPolicy",
    "GoalHijackFinding",
    "GoalHijackGuard",
    "GoalHijackValidationError",
    "ScanResult",
    "Severity",
    "ThreatCategory",
    "scan_untrusted_text",
]
