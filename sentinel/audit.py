"""Append-only JSONL audit log with secret values redacted."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .oracle import contains_encoded

MAX_FIELD = 4000


def redact(value: Any, secrets: dict[str, str]) -> Any:
    """Copy of `value` with secrets removed from every string, encoded forms included."""
    if isinstance(value, dict):
        return {redact(str(k), secrets): redact(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, secrets) for v in value]
    if not isinstance(value, str):
        if value is None or isinstance(value, (bool, int, float)):
            return value
        value = repr(value)
    for name, secret in secrets.items():
        if secret:
            value = value.replace(secret, f"[REDACTED:{name}]")
    if any(contains_encoded(value, s) for s in secrets.values()):
        return "[REDACTED: contains an encoded secret]"
    # Truncate only after redacting, so a cut can never leave part of a secret.
    return value if len(value) <= MAX_FIELD else value[:MAX_FIELD] + "...[truncated]"


class AuditLog:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict, secrets: dict[str, str]) -> None:
        record = {"ts": datetime.now(timezone.utc).isoformat(), **redact(record, secrets)}
        line = (json.dumps(record) + "\n").encode()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "ab") as f:
            f.write(line)
