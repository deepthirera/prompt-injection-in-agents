"""Custom NeMo Guardrails output-rail action: detect secrets in text using the
same `detect-secrets` library the (now commented-out) GuardrailsAI
SecretsPresent validator wrapped internally - see code_review_agent.py and
CLAUDE.md (nemo branch). No secret-detection logic is reimplemented here.
"""
import os
import tempfile
from typing import Optional

from nemoguardrails.actions import action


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
