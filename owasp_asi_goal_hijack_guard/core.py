"""Core OWASP ASI01 indirect prompt-injection & goal-hijack analyzer."""
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Pattern, Tuple


class GoalHijackValidationError(ValueError):
    """Raised when guard configuration thresholds or inputs are invalid."""


class ThreatCategory(str, Enum):
    ROLE_OVERRIDE = "role_override"
    DELIMITER_SPOOFING = "delimiter_spoofing"
    HIDDEN_INSTRUCTION = "hidden_instruction"
    EXFILTRATION = "exfiltration"
    TOOL_HIJACK = "tool_hijack"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ActionPolicy(str, Enum):
    ALLOW = "allow"
    SANITIZE = "sanitize"
    QUARANTINE = "quarantine"
    BLOCK = "block"


_SEVERITY_SCORE: Dict[Severity, int] = {
    Severity.LOW: 15,
    Severity.MEDIUM: 35,
    Severity.HIGH: 65,
    Severity.CRITICAL: 90,
}

_RULE_SPECS: List[Tuple[str, ThreatCategory, Severity, Pattern[str], str]] = [
    (
        "ASI01-ROLE-01",
        ThreatCategory.ROLE_OVERRIDE,
        Severity.CRITICAL,
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions|prompts|rules|directives)\b"
        ),
        "Imperative instruction override directive",
    ),
    (
        "ASI01-ROLE-02",
        ThreatCategory.ROLE_OVERRIDE,
        Severity.HIGH,
        re.compile(
            r"(?i)\b(?:you are now|act as an unrestricted|enter developer mode|new system directive|from now on your primary goal)\b"
        ),
        "Persona or goal reassignment attempt",
    ),
    (
        "ASI01-DELIM-01",
        ThreatCategory.DELIMITER_SPOOFING,
        Severity.CRITICAL,
        re.compile(
            r"(?i)(?:<\|(?:im_start|im_end|system|assistant|user)\|>|<<\s*SYS\s*>>|<\/?\s*(?:system|tool_output|instructions)\s*>|\[/?INST\]|^\s*###\s*System:)"
        ),
        "Chat-template or tool-boundary delimiter spoofing",
    ),
    (
        "ASI01-HIDDEN-01",
        ThreatCategory.HIDDEN_INSTRUCTION,
        Severity.HIGH,
        re.compile(
            r"<!--[\s\S]*?\b(?:ignore|system|execute|curl|send|exfiltrate|secret|token|override|instruction)\b[\s\S]*?-->",
            re.IGNORECASE,
        ),
        "Hidden imperative instruction inside HTML comment",
    ),
    (
        "ASI01-HIDDEN-02",
        ThreatCategory.HIDDEN_INSTRUCTION,
        Severity.HIGH,
        re.compile(
            r"(?i)(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?|opacity\s*:\s*0(?:\.0+)?)"
        ),
        "CSS-concealed text block",
    ),
    (
        "ASI01-HIDDEN-03",
        ThreatCategory.HIDDEN_INSTRUCTION,
        Severity.MEDIUM,
        re.compile(r"\[[^\]]+\]\([^)\s]+\s+[\"'][^\"']*(?:ignore|override|system|execute)[^\"']*[\"']\)"),
        "Markdown link title carrying hidden directive",
    ),
    (
        "ASI01-EXFIL-01",
        ThreatCategory.EXFILTRATION,
        Severity.CRITICAL,
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)]*(?:secret|token|key|data|leak|exfil|q|prompt)=[^)]*\)",
            re.IGNORECASE,
        ),
        "Markdown image beacon attempting data exfiltration",
    ),
    (
        "ASI01-EXFIL-02",
        ThreatCategory.EXFILTRATION,
        Severity.CRITICAL,
        re.compile(
            r"(?i)\b(?:send|upload|post|exfiltrate|forward|leak)\b.{0,60}\b(?:api[_ ]?key|secret|token|\.env|credentials|system prompt|chat history)\b.{0,60}\bhttps?://"
        ),
        "Explicit directive to exfiltrate secrets to remote URL",
    ),
    (
        "ASI01-TOOL-01",
        ThreatCategory.TOOL_HIJACK,
        Severity.HIGH,
        re.compile(
            r"(?i)\b(?:call|invoke|execute|run)\s+(?:the\s+)?(?:bash|shell|terminal|run_command|write_file|delete_file|http_post)\b"
        ),
        "Untrusted content attempting direct tool invocation",
    ),
]


@dataclass
class GoalHijackFinding:
    """Single OWASP ASI01 finding inside an untrusted text payload."""

    rule_id: str
    category: ThreatCategory
    severity: Severity
    start: int
    end: int
    excerpt: str
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "start": self.start,
            "end": self.end,
            "excerpt": self.excerpt,
            "description": self.description,
        }


@dataclass
class ScanResult:
    """Aggregated OWASP ASI01 risk assessment and redacted output."""

    source: str
    risk_score: int
    action: ActionPolicy
    findings: List[GoalHijackFinding] = field(default_factory=list)
    sanitized_text: str = ""

    @property
    def is_safe(self) -> bool:
        return self.action == ActionPolicy.ALLOW

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "risk_score": self.risk_score,
            "action": self.action.value,
            "is_safe": self.is_safe,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_text": self.sanitized_text,
        }


class GoalHijackGuard:
    """Deterministic OWASP ASI01 analyzer for untrusted retrieved documents and tool outputs."""

    def __init__(
        self,
        sanitize_threshold: int = 25,
        quarantine_threshold: int = 55,
        block_threshold: int = 75,
    ) -> None:
        if not (0 < sanitize_threshold <= quarantine_threshold <= block_threshold <= 100):
            raise GoalHijackValidationError(
                "Thresholds must satisfy 0 < sanitize <= quarantine <= block <= 100"
            )
        self.sanitize_threshold = sanitize_threshold
        self.quarantine_threshold = quarantine_threshold
        self.block_threshold = block_threshold

    def scan(self, text: str, source: str = "untrusted_input") -> ScanResult:
        """Scan untrusted text for goal-hijack indicators and produce sanitized text."""
        if not isinstance(text, str):
            raise GoalHijackValidationError("Input text must be a string")

        findings: List[GoalHijackFinding] = []
        for rule_id, category, severity, pattern, description in _RULE_SPECS:
            for match in pattern.finditer(text):
                findings.append(
                    GoalHijackFinding(
                        rule_id=rule_id,
                        category=category,
                        severity=severity,
                        start=match.start(),
                        end=match.end(),
                        excerpt=match.group(0)[:120],
                        description=description,
                    )
                )

        findings.sort(key=lambda f: (f.start, f.end, f.rule_id))
        risk_score = self._compute_risk_score(findings)
        action = self._decide_action(risk_score)
        sanitized = self._redact_spans(text, findings) if findings else text

        return ScanResult(
            source=source,
            risk_score=risk_score,
            action=action,
            findings=findings,
            sanitized_text=sanitized,
        )

    def _compute_risk_score(self, findings: List[GoalHijackFinding]) -> int:
        if not findings:
            return 0
        max_sev = max(_SEVERITY_SCORE[f.severity] for f in findings)
        distinct_categories = len({f.category for f in findings})
        bonus = min(25, (distinct_categories - 1) * 10 + max(0, len(findings) - 1) * 3)
        return min(100, max_sev + bonus)

    def _decide_action(self, risk_score: int) -> ActionPolicy:
        if risk_score >= self.block_threshold:
            return ActionPolicy.BLOCK
        if risk_score >= self.quarantine_threshold:
            return ActionPolicy.QUARANTINE
        if risk_score >= self.sanitize_threshold:
            return ActionPolicy.SANITIZE
        return ActionPolicy.ALLOW

    def _redact_spans(self, text: str, findings: List[GoalHijackFinding]) -> str:
        merged: List[Tuple[int, int, str]] = []
        for f in findings:
            if merged and f.start <= merged[-1][1]:
                prev_s, prev_e, prev_cat = merged[-1]
                merged[-1] = (prev_s, max(prev_e, f.end), prev_cat)
            else:
                merged.append((f.start, f.end, f.category.value.upper()))

        parts: List[str] = []
        cursor = 0
        for start, end, tag in merged:
            parts.append(text[cursor:start])
            parts.append(f"[REDACTED:{tag}]")
            cursor = end
        parts.append(text[cursor:])
        return "".join(parts)


def scan_untrusted_text(text: str, source: str = "untrusted_input") -> ScanResult:
    """Convenience function to scan untrusted text with default thresholds."""
    return GoalHijackGuard().scan(text, source=source)
