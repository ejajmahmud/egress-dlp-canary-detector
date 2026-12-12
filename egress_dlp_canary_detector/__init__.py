"""Egress DLP Canary Detector: outbound agent secret, canary & PII DLP gate."""
from .core import (
    DLPError,
    DLPFinding,
    EgressAction,
    EgressDLPGate,
    EgressReport,
    FindingType,
    is_valid_luhn,
    is_valid_us_ssn,
    scan_egress_payload,
    shannon_entropy,
)

__version__ = "0.1.0"
__all__ = [
    "DLPError",
    "DLPFinding",
    "EgressAction",
    "EgressDLPGate",
    "EgressReport",
    "FindingType",
    "is_valid_luhn",
    "is_valid_us_ssn",
    "scan_egress_payload",
    "shannon_entropy",
]
