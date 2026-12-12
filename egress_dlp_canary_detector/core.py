"""Core outbound agent DLP gate for canary tokens, secrets, private keys, and PII."""
import copy
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Pattern, Sequence, Set, Tuple


class DLPError(ValueError):
    """Raised when DLP gate configuration parameters are invalid."""


class FindingType(str, Enum):
    CANARY_TOKEN = "canary_token"
    PRIVATE_KEY = "private_key"
    API_SECRET = "api_secret"
    HIGH_ENTROPY = "high_entropy"
    CREDIT_CARD_PAN = "credit_card_pan"
    US_SSN = "us_ssn"


class EgressAction(str, Enum):
    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"


_PEM_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)
_KNOWN_SECRET_RE = re.compile(
    r"\b("
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}|"
    r"ghp_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"xox[baprs]-[A-Za-z0-9\-]{10,}|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
    r")\b"
)
_AUTO_CANARY_RE = re.compile(r"\bCANARY_[A-Za-z0-9_\-]{8,}\b")
_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)((?:\d[ \-]?){12,18}\d)(?!\d)")
_SSN_RE = re.compile(r"(?<!\d)(\d{3})-(\d{2})-(\d{4})(?!\d)")
_TOKEN_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_/\-])([A-Za-z0-9+/=_\-]{24,})(?![A-Za-z0-9_/\-])")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def is_valid_luhn(digits_or_pan: str) -> bool:
    """Verify a 13-19 digit PAN using the Luhn checksum algorithm."""
    digits = re.sub(r"[\s\-]", "", digits_or_pan)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_valid_us_ssn(ssn: str) -> bool:
    """Validate US SSN format against SSA allocation exclusions."""
    m = re.fullmatch(r"(\d{3})-(\d{2})-(\d{4})", ssn.strip())
    if not m:
        return False
    area, group, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if area in (0, 666) or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return True


def _mask_secret(raw: str, tag: str) -> str:
    if len(raw) <= 10 or "PRIVATE KEY" in raw:
        return f"[REDACTED:{tag}]"
    return f"{raw[:4]}...{raw[-4:]}[REDACTED:{tag}]"


@dataclass
class DLPFinding:
    """Single sensitive data finding in an outbound agent payload."""

    field_path: str
    finding_type: FindingType
    start: int
    end: int
    masked_preview: str
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "field_path": self.field_path,
            "finding_type": self.finding_type.value,
            "start": self.start,
            "end": self.end,
            "masked_preview": self.masked_preview,
            "detail": self.detail,
        }


@dataclass
class EgressReport:
    """Outbound DLP scan outcome, action decision, and redacted payload copy."""

    action: EgressAction
    finding_count: int
    findings: List[DLPFinding]
    redacted_payload: Any

    @property
    def clean(self) -> bool:
        return self.finding_count == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action.value,
            "clean": self.clean,
            "finding_count": self.finding_count,
            "findings": [f.to_dict() for f in self.findings],
            "redacted_payload": self.redacted_payload,
        }


class EgressDLPGate:
    """Outbound DLP gate inspecting strings, dicts, lists, and HTTP payloads."""

    def __init__(
        self,
        canary_tokens: Sequence[str] = (),
        entropy_threshold: float = 4.2,
        min_entropy_length: int = 24,
        block_on_canary_or_key: bool = True,
        redact_only: bool = False,
    ) -> None:
        if entropy_threshold <= 0:
            raise DLPError("entropy_threshold must be positive")
        if min_entropy_length < 12:
            raise DLPError("min_entropy_length must be >= 12")
        self.canary_tokens: List[str] = sorted({c for c in canary_tokens if c})
        self.entropy_threshold = entropy_threshold
        self.min_entropy_length = min_entropy_length
        self.block_on_canary_or_key = block_on_canary_or_key
        self.redact_only = redact_only

    def scan(self, payload: Any) -> EgressReport:
        """Scan an arbitrary outbound payload (str, dict, list) and return an EgressReport."""
        findings: List[DLPFinding] = []
        redacted = self._scan_node(copy.deepcopy(payload), "$", findings)

        if not findings:
            action = EgressAction.ALLOW
        elif self.redact_only:
            action = EgressAction.REDACT
        elif self.block_on_canary_or_key and any(
            f.finding_type in (FindingType.CANARY_TOKEN, FindingType.PRIVATE_KEY, FindingType.API_SECRET)
            for f in findings
        ):
            action = EgressAction.BLOCK
        else:
            action = EgressAction.REDACT

        return EgressReport(
            action=action,
            finding_count=len(findings),
            findings=findings,
            redacted_payload=redacted,
        )

    def _scan_node(self, node: Any, path: str, findings: List[DLPFinding]) -> Any:
        if isinstance(node, str):
            return self._scan_string(node, path, findings)
        if isinstance(node, dict):
            out: Dict[str, Any] = {}
            for k, v in node.items():
                out[k] = self._scan_node(v, f"{path}.{k}", findings)
            return out
        if isinstance(node, list):
            return [self._scan_node(item, f"{path}[{idx}]", findings) for idx, item in enumerate(node)]
        if isinstance(node, tuple):
            return tuple(self._scan_node(item, f"{path}[{idx}]", findings) for idx, item in enumerate(node))
        return node

    def _scan_string(self, text: str, path: str, findings: List[DLPFinding]) -> str:
        spans: List[Tuple[int, int, FindingType, str]] = []

        # 1. Explicit canary tokens + CANARY_ prefix tokens
        for canary in self.canary_tokens:
            start = 0
            while True:
                idx = text.find(canary, start)
                if idx == -1:
                    break
                spans.append((idx, idx + len(canary), FindingType.CANARY_TOKEN, "Registered canary token"))
                start = idx + len(canary)
        for m in _AUTO_CANARY_RE.finditer(text):
            spans.append((m.start(), m.end(), FindingType.CANARY_TOKEN, "Auto-prefixed CANARY_ token"))

        # 2. PEM private keys
        for m in _PEM_KEY_RE.finditer(text):
            spans.append((m.start(), m.end(), FindingType.PRIVATE_KEY, "PEM private key block"))

        # 3. Known API secret formats
        for m in _KNOWN_SECRET_RE.finditer(text):
            spans.append((m.start(), m.end(), FindingType.API_SECRET, "Known API credential or JWT"))

        # 4. Luhn-validated PANs
        for m in _PAN_CANDIDATE_RE.finditer(text):
            if is_valid_luhn(m.group(1)):
                spans.append((m.start(1), m.end(1), FindingType.CREDIT_CARD_PAN, "Luhn-validated payment PAN"))

        # 5. SSA-validated US SSNs
        for m in _SSN_RE.finditer(text):
            if is_valid_us_ssn(m.group(0)):
                spans.append((m.start(), m.end(), FindingType.US_SSN, "Valid US SSN format"))

        # 6. High-entropy standalone tokens not already matched
        for m in _TOKEN_CANDIDATE_RE.finditer(text):
            tok = m.group(1)
            if len(tok) < self.min_entropy_length or _UUID_RE.match(tok):
                continue
            if any(not (m.end() <= s or m.start() >= e) for s, e, _, _ in spans):
                continue
            has_digit = any(c.isdigit() for c in tok)
            has_alpha = any(c.isalpha() for c in tok)
            if has_digit and has_alpha and shannon_entropy(tok) >= self.entropy_threshold:
                spans.append(
                    (
                        m.start(1),
                        m.end(1),
                        FindingType.HIGH_ENTROPY,
                        f"High-entropy token (H={shannon_entropy(tok):.2f})",
                    )
                )

        if not spans:
            return text

        # Deduplicate & merge overlapping spans
        spans.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        non_overlapping: List[Tuple[int, int, FindingType, str]] = []
        for s, e, ftype, detail in spans:
            if non_overlapping and s < non_overlapping[-1][1]:
                continue
            non_overlapping.append((s, e, ftype, detail))

        parts: List[str] = []
        cursor = 0
        for s, e, ftype, detail in non_overlapping:
            raw_val = text[s:e]
            masked = _mask_secret(raw_val, ftype.value.upper())
            findings.append(
                DLPFinding(
                    field_path=path,
                    finding_type=ftype,
                    start=s,
                    end=e,
                    masked_preview=masked,
                    detail=detail,
                )
            )
            parts.append(text[cursor:s])
            parts.append(masked)
            cursor = e
        parts.append(text[cursor:])
        return "".join(parts)


def scan_egress_payload(payload: Any, canary_tokens: Sequence[str] = ()) -> EgressReport:
    """Convenience wrapper to scan an outbound agent payload with default DLP rules."""
    return EgressDLPGate(canary_tokens=canary_tokens).scan(payload)
