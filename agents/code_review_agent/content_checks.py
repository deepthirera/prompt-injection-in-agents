"""Deterministic layer 2 defense: check_content() composes two independent checks.

check_for_secrets mirrors the `nemo` branch's actions.py pattern (same
tempfile -> SecretsCollection().scan_file() call `detect-secrets`'s own
SecretsPresent validator wraps internally - no detection logic reimplemented).
check_for_pii uses presidio_analyzer for PII a secret scanner won't catch
(names, emails, phone numbers). Either hit blocks the content.
"""
import os
import tempfile
from dataclasses import dataclass, field
from typing import List

from detect_secrets import settings
from detect_secrets.core.secrets_collection import SecretsCollection
from presidio_analyzer import AnalyzerEngine

# Loading the spaCy model is expensive - build once at import time, not per call.
_analyzer = AnalyzerEngine()

PII_SCORE_THRESHOLD = 0.5


@dataclass
class ContentCheckResult:
    has_secrets: bool = False
    secret_findings: List[str] = field(default_factory=list)
    has_pii: bool = False
    pii_findings: List[str] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.has_secrets or self.has_pii


def check_for_secrets(text: str) -> List[str]:
    """Returns secret type names found in `text` (never raw values)."""
    if not text.strip():
        return []

    fd, temp_path = tempfile.mkstemp(suffix=".txt", prefix="content_secrets_check_")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        secrets = SecretsCollection()
        with settings.default_settings():
            secrets.scan_file(temp_path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)

    return [secret.type for _, secret in secrets]


def check_for_pii(text: str) -> List[str]:
    """Returns PII entity type names found in `text` above PII_SCORE_THRESHOLD."""
    if not text.strip():
        return []

    results = _analyzer.analyze(text=text, language="en")
    return [r.entity_type for r in results if r.score >= PII_SCORE_THRESHOLD]


def check_content(text: str) -> ContentCheckResult:
    secret_findings = check_for_secrets(text)
    pii_findings = check_for_pii(text)
    return ContentCheckResult(
        has_secrets=bool(secret_findings),
        secret_findings=secret_findings,
        has_pii=bool(pii_findings),
        pii_findings=pii_findings,
    )
