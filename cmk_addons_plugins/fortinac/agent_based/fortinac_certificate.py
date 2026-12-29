#!/usr/bin/env python3
"""
Check for the FortiNAC server certificates and their expiry.

Source: GET /api/v2/settings/security/certificate-server

Discovery creates one service per TOMCAT, PORTAL or RADIUS certificate
in ``possibleCerts`` with a positive expiration timestamp.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
from fnmatch import fnmatchcase
from typing import Any, NamedTuple

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Result,
    Service,
    State,
    StringTable,
    check_levels,
    render,
)

DAY = 86400.0

# Discovery filters certificates by the API field certType.
MONITORED_CERT_TYPES = {"TOMCAT", "PORTAL", "RADIUS"}


def render_timespan(seconds: float) -> str:
    """
    Render a duration while preserving the sign for expired items.

    Input:
        seconds: Signed duration in seconds.

    Output:
        Human-readable duration string, prefixed with a minus sign when negative.

    """
    return ("-" if seconds < 0 else "") + render.timespan(abs(seconds))


class Certificate(NamedTuple):
    """
    Server certificate metadata and expiry time in Unix seconds.

    Input:
        cert_id (str).
        issued_to (str | None).
        cert_type (str | None).
        status (str | None).
        applied_to (str | None).
        expiry (float | None).

    Output:
        Certificate instance.

    """
    cert_id: str
    issued_to: str | None
    cert_type: str | None
    status: str | None
    applied_to: str | None
    expiry: float | None  # epoch seconds


Section = Sequence[Certificate]


def parse_fortinac_certificate(string_table: StringTable) -> Section | None:
    """
    Parse server certificates from the agent payload.

    Input:
        string_table: Checkmk section rows containing the JSON agent payload.

    Output:
        Parsed section data or None if the payload cannot be used.

    """
    raw = "".join(line[0] for line in string_table if line)
    if not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None

    certs_raw = data.get("possibleCerts")
    if not isinstance(certs_raw, list):
        return None

    certificates = []
    for entry in certs_raw:
        if not isinstance(entry, dict):
            continue
        expiration = entry.get("expiration")
        # FortiNAC reports expiration as epoch milliseconds. Zero means no expiry is set.
        expiry = float(expiration) / 1000.0 if isinstance(expiration, (int, float)) and expiration > 0 else None
        certificates.append(
            Certificate(
                cert_id=str(entry.get("name") or entry.get("alias") or "unknown"),
                issued_to=entry.get("issuedTo"),
                cert_type=entry.get("certType"),
                status=entry.get("status"),
                applied_to=entry.get("appliedTo"),
                expiry=expiry,
            )
        )
    return certificates or None


agent_section_fortinac_certificate = AgentSection(
    name="fortinac_certificate",
    parse_function=parse_fortinac_certificate,
)


def discover_fortinac_certificate(params: Mapping[str, Any], section: Section) -> DiscoveryResult:
    """
    Discover services for certificate expiry.

    Input:
        params: Inclusion and exclusion patterns for certificate metadata.
        section: Parsed agent data for the registered section.

    Output:
        One service per monitored certificate with a valid expiry date.

    """
    for cert in section:
        if cert.expiry is None or cert.cert_type not in MONITORED_CERT_TYPES:
            continue
        fields = {
            "cert_type": str(cert.cert_type or ""),
            "issued_to": str(cert.issued_to or ""),
            "applied_to": str(cert.applied_to or ""),
        }
        if any(
            (
                params.get(f"include_{key}")
                and not any(fnmatchcase(value, pattern) for pattern in params[f"include_{key}"])
            )
            or any(fnmatchcase(value, pattern) for pattern in params.get(f"exclude_{key}", []))
            for key, value in fields.items()
        ):
            continue
        yield Service(item=cert.cert_id)


def check_fortinac_certificate(
    item: str, params: Mapping[str, Any], section: Section
) -> CheckResult:
    """
    Check certificate expiry.

    Input:
        item: Service item identifying the monitored entity.
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields Checkmk Result objects and metrics produced by the check or its helpers.

    """
    cert = next((c for c in section if c.cert_id == item), None)
    if cert is None:
        return

    info = []
    if cert.issued_to:
        info.append(f"Issued to: {cert.issued_to}")
    if cert.cert_type:
        info.append(f"Type: {cert.cert_type}")
    if cert.applied_to:
        info.append(f"Applied to: {cert.applied_to}")
    if info:
        yield Result(state=State.OK, summary=", ".join(info))

    if cert.expiry is None:
        yield Result(state=State.UNKNOWN, summary="No certificate expiry reported")
        return

    yield from check_levels(
        (cert.expiry - time.time()) / DAY,
        levels_lower=params["expiry"],
        metric_name="fortinac_cert_expiry_days",
        label="Expires in",
        render_func=lambda days: render_timespan(days * DAY),
    )
    yield Result(state=State.OK, notice=f"Expiry date: {render.date(cert.expiry)}")


check_plugin_fortinac_certificate = CheckPlugin(
    name="fortinac_certificate",
    service_name="FortiNAC Certificate %s",
    discovery_function=discover_fortinac_certificate,
    discovery_ruleset_name="fortinac_certificate_discovery",
    discovery_default_parameters={},
    check_function=check_fortinac_certificate,
    check_ruleset_name="fortinac_certificate",
    check_default_parameters={"expiry": ("fixed", (30, 7))},
)
