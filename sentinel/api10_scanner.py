"""OWASP API10:2023 Unsafe Consumption of APIs Scanner & Regression Auditor."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


@dataclass(frozen=True)
class Api10Finding:
    """Represents a single OWASP API10:2023 security finding."""

    rule_id: str
    severity: str
    message: str
    evidence: str


@dataclass
class Api10AuditResult:
    """Aggregated audit report for a third-party API integration."""

    target_url: str
    passed: bool
    findings: List[Api10Finding] = field(default_factory=list)


_PRIVATE_HOST_LITERALS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "169.254.169.254"}
_DANGEROUS_KEYS = {"__proto__", "constructor", "prototype"}
_DEFAULT_MAX_PAYLOAD_BYTES = 1_048_576  # 1 MiB


def _is_private_or_metadata_host(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return True
    if host in _PRIVATE_HOST_LITERALS or host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def audit_third_party_api_call(
    url: str,
    *,
    verify_tls: bool = True,
    allow_redirects: bool = False,
    timeout_seconds: Optional[float] = 10.0,
    max_payload_bytes: int = _DEFAULT_MAX_PAYLOAD_BYTES,
    response_bytes: Optional[int] = None,
    response_payload: Optional[Dict[str, Any]] = None,
    expected_fields: Optional[List[str]] = None,
) -> Api10AuditResult:
    """
    Audits an outbound third-party API configuration and response against
    OWASP API10:2023 (Unsafe Consumption of APIs).
    """
    findings: List[Api10Finding] = []
    parsed = urlparse(url.strip())

    # 1. Transport security (HTTPS enforcement & TLS verification)
    if parsed.scheme.lower() != "https":
        findings.append(
            Api10Finding(
                rule_id="API10-TLS-001",
                severity="HIGH",
                message="Third-party API integration must enforce HTTPS transport.",
                evidence=f"scheme={parsed.scheme or 'missing'}",
            )
        )

    if not verify_tls:
        findings.append(
            Api10Finding(
                rule_id="API10-TLS-002",
                severity="CRITICAL",
                message="TLS certificate verification is disabled for upstream API call.",
                evidence="verify_tls=False",
            )
        )

    # 2. SSRF / internal metadata endpoint guard
    hostname = parsed.hostname or ""
    if _is_private_or_metadata_host(hostname):
        findings.append(
            Api10Finding(
                rule_id="API10-SSRF-003",
                severity="CRITICAL",
                message="Upstream API target resolves to loopback, private, or cloud metadata address.",
                evidence=f"hostname={hostname or 'empty'}",
            )
        )

    # 3. Redirect following check (open redirect / SSRF pivot)
    if allow_redirects:
        findings.append(
            Api10Finding(
                rule_id="API10-REDIR-004",
                severity="MEDIUM",
                message="Automatic HTTP redirects enabled; third-party 30x can pivot to internal hosts.",
                evidence="allow_redirects=True",
            )
        )

    # 4. Timeout & unbounded payload DoS protection
    if timeout_seconds is None or timeout_seconds <= 0 or timeout_seconds > 30:
        findings.append(
            Api10Finding(
                rule_id="API10-TIMEOUT-005",
                severity="MEDIUM",
                message="Missing or excessive upstream request timeout (must be 0 < t <= 30s).",
                evidence=f"timeout_seconds={timeout_seconds}",
            )
        )

    if response_bytes is not None and response_bytes > max_payload_bytes:
        findings.append(
            Api10Finding(
                rule_id="API10-SIZE-006",
                severity="HIGH",
                message="Upstream response size exceeds safe memory ceiling.",
                evidence=f"response_bytes={response_bytes} > max={max_payload_bytes}",
            )
        )

    # 5. Untrusted JSON payload schema & prototype-pollution key validation
    if response_payload is not None:
        bad_keys = _find_dangerous_keys(response_payload)
        if bad_keys:
            findings.append(
                Api10Finding(
                    rule_id="API10-SCHEMA-007",
                    severity="HIGH",
                    message="Untrusted API payload contains dangerous object keys.",
                    evidence=f"keys={','.join(sorted(bad_keys))}",
                )
            )
        if expected_fields:
            missing = [f for f in expected_fields if f not in response_payload]
            if missing:
                findings.append(
                    Api10Finding(
                        rule_id="API10-SCHEMA-008",
                        severity="MEDIUM",
                        message="Upstream response failed strict schema validation (missing fields).",
                        evidence=f"missing={','.join(missing)}",
                    )
                )

    return Api10AuditResult(
        target_url=url,
        passed=len(findings) == 0,
        findings=findings,
    )


def _find_dangerous_keys(obj: Any, found: Optional[set[str]] = None) -> set[str]:
    if found is None:
        found = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k) in _DANGEROUS_KEYS or re.search(r"^\$", str(k)):
                found.add(str(k))
            _find_dangerous_keys(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _find_dangerous_keys(item, found)
    return found
