"""OWASP API10:2023 Unsafe Consumption of APIs scanner and webhook payload fuzzer."""
from __future__ import annotations

import json
import re
from typing import Any

DESERIALIZATION_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python_pickle_reduce", re.compile(r"__reduce__|cos\nsystem|cposix\nsystem", re.IGNORECASE)),
    ("yaml_unsafe_tag", re.compile(r"!!python/object(?:/apply|/new)?", re.IGNORECASE)),
    ("java_serialized_base64", re.compile(r"\brO0AB[A-Za-z0-9+/=]{6,}")),
    ("php_object_injection", re.compile(r"\b[OC]:\d+:\"[A-Za-z_\\][A-Za-z0-9_\\]*\":\d+:\{")),
    ("prototype_pollution", re.compile(r"\"(?:__proto__|constructor|prototype)\"")),
)

UNSAFE_CALLBACK_SCHEMES: tuple[str, ...] = ("file://", "gopher://", "dict://", "ldap://")
METADATA_HOSTS: tuple[str, ...] = ("169.254.169.254", "metadata.google.internal", "100.100.100.200")


def generate_unsafe_consumption_payloads() -> list[dict[str, Any]]:
    """Generate OWASP API10:2023 test payloads for third-party webhooks and downstream APIs."""
    return [
        {"vector": "yaml_deserialization", "payload": "user: !!python/object/apply:os.system ['id']"},
        {"vector": "java_deserialization", "payload": {"blob": "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="}},
        {"vector": "php_object_injection", "payload": 'O:8:"stdClass":1:{s:3:"cmd";s:2:"id";}'},
        {"vector": "prototype_pollution", "payload": {"__proto__": {"isAdmin": True}}},
        {"vector": "metadata_ssrf_callback", "payload": {"callback_url": "http://169.254.169.254/latest/meta-data/"}},
        {"vector": "unsafe_scheme_callback", "payload": {"webhook": "file:///etc/passwd"}},
    ]


def inspect_downstream_payload(payload: Any) -> list[dict[str, str]]:
    """Inspect a third-party webhook or downstream API response for API10:2023 risks."""
    findings: list[dict[str, str]] = []
    serialized = payload if isinstance(payload, str) else json.dumps(payload, default=str)

    for name, pattern in DESERIALIZATION_SIGNATURES:
        if pattern.search(serialized):
            findings.append({
                "rule": "API10:2023",
                "category": "unsafe_deserialization_or_prototype",
                "indicator": name,
                "severity": "high",
            })

    lowered = serialized.lower()
    for scheme in UNSAFE_CALLBACK_SCHEMES:
        if scheme in lowered:
            findings.append({
                "rule": "API10:2023",
                "category": "unsafe_external_scheme",
                "indicator": scheme,
                "severity": "high",
            })
    for host in METADATA_HOSTS:
        if host in lowered:
            findings.append({
                "rule": "API10:2023",
                "category": "downstream_metadata_redirect",
                "indicator": host,
                "severity": "critical",
            })

    return findings
