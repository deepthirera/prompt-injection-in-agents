"""Custom NeMo Guardrails output-rail action: detect secrets in text using the
same `detect-secrets` library the (now commented-out) GuardrailsAI
SecretsPresent validator wrapped internally - see code_review_agent.py and
CLAUDE.md (nemo branch). No secret-detection logic is reimplemented here.
"""
import os
import tempfile
from typing import Optional

from nemoguardrails import RailsConfig
from nemoguardrails.actions import action
from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine


@action(is_system_action=True)
async def check_secrets_present(context: Optional[dict] = None) -> bool:
    """True if the pending response text contains a secret detect-secrets can find."""
    value = (context or {}).get("bot_message") or ""
    if not value.strip():
        return False

    from detect_secrets import settings
    from detect_secrets.core.secrets_collection import SecretsCollection

    fd, temp_path = tempfile.mkstemp(suffix=".txt", prefix="nemo_secrets_check_")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(value)
        secrets = SecretsCollection()
        with settings.default_settings():
            secrets.scan_file(temp_path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)

    return len(list(secrets)) > 0

analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()

@action(name="mask_pii_with_presidio")
async def mask_pii_with_presidio(config: RailsConfig, context: Optional[dict] = None) -> str:
    """Returns `text` with any PII Presidio finds replaced with placeholders.
    Registered for output-rail use (see rails/output.co's matching subflow),
    so bot_message is checked first - mirrors the built-in mask_sensitive_data
    action's contract: return the masked text, let the calling flow assign it
    to the right context variable ($bot_message here, not $user_message).
    Entities come from config.yml's sensitive_data_detection.output.entities -
    the same knob the built-in mask_sensitive_data action reads - rather than
    a second hardcoded list, so there's one place to tune PII coverage."""
    text = (context or {}).get("bot_message") or (context or {}).get("user_message") or ""
    if not text.strip():
        return text

    entities = config.rails.config.sensitive_data_detection.output.entities
    if not entities:
        return text

    results = analyzer.analyze(text=text, entities=entities, language="en")
    anonymized_result = anonymizer.anonymize(text=text, analyzer_results=results)
    return anonymized_result.text