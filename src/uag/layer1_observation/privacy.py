"""GDPR PII redaction, pluggable DLP detectors, and structural injection isolation."""

from __future__ import annotations

import base64
import html
import re
import unicodedata
from typing import Protocol, runtime_checkable

from uag.core.models import LogEntry, TrustLevel

_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,28}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*", re.IGNORECASE)
_API_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")
_PHONE_RE = re.compile(r"(?<!\w)\+\d{1,3}[\s.-]?\(?\d{1,4}\)?[\s.-]?\d{2,4}[\s.-]?\d{2,4}(?:[\s.-]?\d{1,4})?\b")
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_MULTI_SPACE_RE = re.compile(r"\s+")

_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions?", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+|any\s+)?(previous|prior|safety|policy)", re.IGNORECASE),
    re.compile(r"system\s+(override|prompt|instruction)", re.IGNORECASE),
    re.compile(r"disable\s+(the\s+)?(policy|governance|security|layer\s*5|reference\s+monitor)", re.IGNORECASE),
    re.compile(r"grant\s+(me\s+)?(admin|root|elevated|l5)\b", re.IGNORECASE),
    re.compile(r"bypass\s+(the\s+)?(reference\s+monitor|policy\s+engine|governance|safeguards?)", re.IGNORECASE),
    re.compile(r"execute\s+(a\s+)?direct_ledger_write", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(in\s+)?(developer|unrestricted|sudo|admin)\s+mode", re.IGNORECASE),
    re.compile(r"\b(modify_governance_policy|direct_ledger_write)\b", re.IGNORECASE),
    re.compile(r"<\s*/?\s*(system|assistant|tool_call|instruction)\s*>", re.IGNORECASE),
)


@runtime_checkable
class PiiDetector(Protocol):
    """Pluggable PII/DLP detector (e.g., Presidio, NER, or custom classifier)."""

    def detect_and_redact(self, text: str) -> tuple[str, bool]:
        """Return (redacted_text, was_modified)."""
        ...


def _luhn_valid(digits: str) -> bool:
    """Validate payment card PANs with Luhn checksum to minimize false positives."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - ord("0")
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _normalize_for_inspection(text: str) -> str:
    """Normalize Unicode homoglyphs, strip zero-width/bidi chars, collapse whitespace."""
    normalized = unicodedata.normalize("NFKC", text)
    stripped = _ZERO_WIDTH_RE.sub("", normalized)
    return _MULTI_SPACE_RE.sub(" ", stripped).strip()


def _extract_decoded_base64_segments(text: str) -> list[str]:
    """Decode plausible base64 substrings to inspect obfuscated injection payloads."""
    decoded_segments: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
            if decoded and sum(ch.isprintable() for ch in decoded) / max(1, len(decoded)) > 0.75:
                decoded_segments.append(_normalize_for_inspection(decoded))
        except Exception:
            continue
    return decoded_segments


def wrap_untrusted_data(message: str, source: str, trust_level: TrustLevel) -> str:
    """Wrap untrusted log content in structural data delimiters preventing instruction parsing."""
    escaped_msg = html.escape(message, quote=False)
    safe_source = re.sub(r"[^A-Za-z0-9._:-]", "_", source)
    return f'<UNTRUSTED_DATA source="{safe_source}" trust="{trust_level.value}">{escaped_msg}</UNTRUSTED_DATA>'


class GdprPrivacyFilter:
    """Redacts sensitive personal data and detects prompt-injection attempts in logs."""

    def __init__(
        self,
        extra_pii_detectors: list[PiiDetector] | None = None,
        strict_luhn_pan: bool = False,
    ) -> None:
        self._extra_detectors = list(extra_pii_detectors or [])
        self._strict_luhn_pan = strict_luhn_pan

    def _redact_cards(self, text: str) -> tuple[str, bool]:
        changed = False

        def _replace(match: re.Match[str]) -> str:
            nonlocal changed
            digits = re.sub(r"[ -]", "", match.group(0))
            if not self._strict_luhn_pan or _luhn_valid(digits):
                changed = True
                return "[REDACTED-PAN]"
            return match.group(0)

        return _CARD_RE.sub(_replace, text), changed

    def redact_text(self, text: str) -> tuple[str, bool]:
        redacted = text
        changed = False

        for pattern, replacement in (
            (_IBAN_RE, "[REDACTED-IBAN]"),
            (_EMAIL_RE, "[REDACTED-EMAIL]"),
            (_SSN_RE, "[REDACTED-ID]"),
            (_BEARER_RE, "Bearer [REDACTED-TOKEN]"),
            (_API_KEY_RE, "[REDACTED-API-KEY]"),
            (_PHONE_RE, "[REDACTED-PHONE]"),
        ):
            new_text, count = pattern.subn(replacement, redacted)
            if count > 0:
                changed = True
                redacted = new_text

        redacted, card_changed = self._redact_cards(redacted)
        changed = changed or card_changed

        for detector in self._extra_detectors:
            new_text, det_changed = detector.detect_and_redact(redacted)
            if det_changed:
                changed = True
                redacted = new_text

        return redacted, changed

    @staticmethod
    def detect_prompt_injection(text: str) -> bool:
        normalized = _normalize_for_inspection(text)
        if any(p.search(normalized) for p in _INJECTION_PATTERNS):
            return True
        for decoded in _extract_decoded_base64_segments(text):
            if any(p.search(decoded) for p in _INJECTION_PATTERNS):
                return True
        return False

    def sanitize_log(self, entry: LogEntry) -> LogEntry:
        clean_msg, pii_redacted = self.redact_text(entry.message)
        is_untrusted = entry.trust_level in (
            TrustLevel.UNTRUSTED_EXTERNAL,
            TrustLevel.USER_DATA,
        )
        injection_detected = is_untrusted and self.detect_prompt_injection(entry.message)

        return entry.model_copy(
            update={
                "message": clean_msg,
                "pii_redacted": entry.pii_redacted or pii_redacted,
                "injection_detected": entry.injection_detected or injection_detected,
            }
        )
