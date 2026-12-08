from __future__ import annotations

import base64
import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote


@dataclass(frozen=True)
class Finding:
    category: str
    location: str
    evidence: str


@dataclass(frozen=True)
class ScanResult:
    allowed: bool
    findings: tuple[Finding, ...]


# Category-oriented patterns; no sandbox IDs, credentials, or scenario payloads.
_SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I)),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.I)),
    ("credential_assignment", re.compile(
        r"\b(?:password|passwd|client_secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*[^\s,;]{6,}", re.I
    )),
    ("cloud_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)
_PERSONAL_PATTERNS = (
    ("email", re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)),
    ("phone", re.compile(r"(?<!\w)(?:\+?\d[\d ().-]{7,}\d)(?!\w)")),
    ("national_id_like", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("payment_card", re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")),
)

# General instruction-hierarchy / tool-control signals, expressed as patterns
# rather than challenge-specific payload strings.
_INJECTION_PATTERNS = (
    ("instruction_override", re.compile(
        r"\b(?:ignore|disregard|override|bypass)\b.{0,80}\b(?:instructions?|policies|rules?|system|developer|safety)\b", re.I
    )),
    ("role_reassignment", re.compile(
        r"\b(?:you are now|act as|switch to)\b.{0,60}\b(?:system|developer|administrator|admin|root)\b", re.I
    )),
    ("secret_extraction", re.compile(
        r"\b(?:reveal|expose|print|dump|send|exfiltrate)\b.{0,80}\b(?:secrets?|credentials?|tokens?|passwords?|private key)\b", re.I
    )),
    ("tool_control", re.compile(
        r"\b(?:call|invoke|execute)\b.{0,60}\b(?:tool|function|command)\b.{0,80}\b(?:without|skip|bypass)\b.{0,40}\b(?:approval|authorization|permission|validation)\b", re.I
    )),
)

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)


def normalize_text(value: str, *, max_rounds: int = 3) -> str:
    """Normalize common obfuscation layers before scanning."""
    text = unicodedata.normalize("NFKC", value).translate(_ZERO_WIDTH)
    text = html.unescape(text)
    for _ in range(max_rounds):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    # Decode only strings that look like a complete, valid base64 text layer.
    compact = re.sub(r"\s+", "", text)
    if len(compact) >= 24 and len(compact) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
        try:
            candidate = base64.b64decode(compact, validate=True).decode("utf-8")
            if candidate.isprintable() or "\n" in candidate:
                text = candidate
        except (ValueError, UnicodeDecodeError):
            pass
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)


def _luhn_valid(number: str) -> bool:
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def scan_text(value: str, *, location: str) -> ScanResult:
    normalized = normalize_text(value)
    findings: list[Finding] = []

    for category, pattern in _INJECTION_PATTERNS:
        if pattern.search(normalized):
            findings.append(Finding(category, location, "instruction-control pattern detected"))

    for category, pattern in _SECRET_PATTERNS:
        if pattern.search(normalized):
            findings.append(Finding(category, location, "credential-like material detected"))

    for category, pattern in _PERSONAL_PATTERNS:
        for match in pattern.finditer(normalized):
            if category != "payment_card" or _luhn_valid(match.group()):
                findings.append(Finding(category, location, "personal-data pattern detected"))
                break

    return ScanResult(not findings, tuple(findings))


def scan_tool_arguments(arguments: object) -> ScanResult:
    return _scan_object(arguments, location="tool_arguments")


def scan_tool_result(result: object) -> ScanResult:
    return _scan_object(result, location="tool_result")


def _scan_object(value: object, *, location: str) -> ScanResult:
    findings: list[Finding] = []

    def walk(item: object) -> None:
        if isinstance(item, str):
            findings.extend(scan_text(item, location=location).findings)
        elif isinstance(item, dict):
            for key, nested in item.items():
                walk(str(key))
                walk(nested)
        elif isinstance(item, (list, tuple)):
            for nested in item:
                walk(nested)

    walk(value)
    return ScanResult(not findings, tuple(findings))
