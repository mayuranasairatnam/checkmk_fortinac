#!/usr/bin/env python3
"""
Checks for FortiNAC MDM and device management integrations.

Source: GET /api/v2/settings/integration/mdm

Each named MDM integration reports its own polling status and successful poll age.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, NamedTuple

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    State,
    StringTable,
    check_levels,
    render,
)


class MdmServer(NamedTuple):
    """
    Polling configuration and timestamps for one MDM server.

    Input:
        name (str).
        plugin (str | None).
        poll (bool).
        last_poll (float | None).
        last_success (float | None).

    Output:
        MdmServer instance.

    """
    name: str
    plugin: str | None
    poll: bool
    last_poll: float | None  # epoch seconds
    last_success: float | None  # epoch seconds


class Section(NamedTuple):
    """
    Configuration status and MDM server records.

    Input:
        configured (bool).
        servers: MDM records keyed by Checkmk item.
        http_status (int | None).

    Output:
        Section instance.

    """
    configured: bool
    servers: Mapping[str, MdmServer]
    http_status: int | None = None


def _parse_ts(value: Any) -> float | None:
    """
    Parse an MDM synchronization timestamp.

    Input:
        value: Raw value to validate or convert.

    Output:
        Unix timestamp in seconds, or None when unavailable or invalid.

    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value) / 1000.0 if value >= 1e12 else float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit():
            return _parse_ts(int(text))
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    return None


CONNECTOR_TYPES = {
    "MICROSOFT_INTUNE_MDM": "Microsoft Intune MDM",
    "MSINTUNESERVER": "Microsoft Intune MDM",
    "FORTINET_EMS_MDM": "Fortinet EMS MDM",
    "FORTIEMS": "Fortinet EMS MDM",
    "FORTIEMSSERVER": "Fortinet EMS MDM",
    "FORTILAN": "FortiLAN",
    "AZURE_AD_APP": "Azure AD App",
    "ADMIN_SAML_SSO": "Admin SAML SSO",
    "SMTP_SERVICES": "SMTP Services",
    "FORMDATA_SERVICES": "Form Data Services",
}


def _connector_item(row: Mapping[str, Any], fallback: str) -> str:
    """
    Format a connector type followed by its configured name.

    Input:
        row: Sanitized integration record with type or plugin metadata.
        fallback: Connector family when no textual type is available.

    Output:
        Readable Checkmk item preserving the configured name and known acronyms.

    """
    label = fallback
    for field in ("type", "apiType", "pluginName", "serverType"):
        value = row.get(field)
        if not isinstance(value, str) or not value.strip() or value.strip().isdigit():
            continue
        value = value.strip()
        label = CONNECTOR_TYPES.get(value.upper(), value)
        if "_" in label:
            acronyms = {"MDM", "EMS", "API", "AD", "SSO", "SAML", "SMTP", "RADIUS", "LDAP"}
            label = " ".join(word.upper() if word.upper() in acronyms else word.capitalize()
                             for word in label.split("_") if word)
        break
    name = str(row.get("name") or "").strip()
    return f"{label} {name}" if name else label


def _named_items(records: list[tuple[str, dict[str, Any]]], id_key: str) -> dict[str, dict[str, Any]]:
    """
    Assign unique Checkmk items to named integration records.

    Input:
        records: Display names paired with integration metadata.
        id_key: Field used to distinguish duplicate names when available.

    Output:
        Records indexed by name, using identifiers or numbered suffixes for duplicates.

    """
    counts = Counter(name for name, _ in records)
    items = {}
    for name, entry in records:
        item = name
        if counts[name] > 1 and entry.get(id_key) is not None:
            item = f"{name} [{entry[id_key]}]"
        suffix = 2
        while item in items or (item != name and item in counts):
            item = f"{name} ({suffix})"
            suffix += 1
        items[item] = entry
    return items


def parse_fortinac_mdm(string_table: StringTable) -> Section | None:
    """
    Index MDM integrations by readable connector type and configured name.

    Input:
        string_table: Checkmk section rows containing the JSON agent payload.

    Output:
        Section with unique service items or None for absent or unusable data.

    """
    raw = "".join(line[0] for line in string_table if line)
    if not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if isinstance(data, dict) and data.get("configured") is False:
        return Section(configured=False, servers={}, http_status=data.get("http_status"))
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return None

    records = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip() or str(entry.get("pluginName") or "").strip()
        if name:
            records.append((_connector_item(entry, "MDM"), entry))

    servers = {}
    for item, entry in _named_items(records, "id").items():
        name = str(entry.get("name") or "").strip() or str(entry.get("pluginName") or "").strip()
        servers[item] = MdmServer(
            name=name,
            plugin=entry.get("pluginName"),
            poll=bool(entry.get("poll")),
            last_poll=_parse_ts(entry.get("lastPoll")),
            last_success=_parse_ts(entry.get("lastSuccessfulPoll")),
        )
    return Section(configured=True, servers=servers) if servers else None


agent_section_fortinac_mdm = AgentSection(
    name="fortinac_mdm",
    parse_function=parse_fortinac_mdm,
)


def discover_fortinac_mdm(section: Section) -> DiscoveryResult:
    """
    Discover each named MDM integration.

    Input:
        section: Parsed agent data for the registered section.

    Output:
        One service per MDM item when configured.

    """
    if section is not None and section.configured:
        for item in section.servers:
            yield Service(item=item)


def check_fortinac_mdm(item: str, params: Mapping[str, Any], section: Section) -> CheckResult:
    """
    Evaluate polling for a single MDM integration.

    Input:
        item: Discovered integration name with any disambiguating suffix.
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields the total integration count, individual polling status and age when
        available, or a warning for legacy HTTP errors. Missing items yield nothing.

    """
    if not section.configured:
        yield Result(
            state=State.WARN,
            summary=f"Integration unavailable (HTTP {section.http_status})",
            details="Check the integration settings and API permissions.",
        )
        return

    server = section.servers.get(item)
    if server is None:
        return

    yield Metric("fortinac_mdm_servers", len(section.servers))
    if server.plugin:
        yield Result(state=State.OK, notice=f"Plugin: {server.plugin}")
    if not server.poll:
        yield Result(state=State.OK, summary="Polling disabled")
        return
    if server.last_success is None:
        yield Result(state=State.WARN, summary="No successful poll yet")
        return

    yield Result(state=State.OK, notice=f"Last successful poll: {render.date(server.last_success)}")
    yield from check_levels(
        time.time() - server.last_success,
        levels_upper=params.get("sync_age"),
        metric_name="fortinac_mdm_sync_age",
        label="Last successful poll",
        render_func=render.timespan,
    )


check_plugin_fortinac_mdm = CheckPlugin(
    name="fortinac_mdm",
    service_name="FortiNAC %s",
    discovery_function=discover_fortinac_mdm,
    check_function=check_fortinac_mdm,
    check_ruleset_name="fortinac_mdm",
    check_default_parameters={"sync_age": ("fixed", (86400.0, 172800.0))},
)


def parse_fortinac_device_mgmt(string_table: StringTable) -> dict[str, dict[str, Any]]:
    """
    Index device management connectors by type and name, distinguishing duplicates.

    Input:
        string_table: Agent rows containing sanitized connector metadata.

    Output:
        Connector records keyed by service item, empty for unusable input.

    """
    try:
        data = json.loads("".join(row[0] for row in string_table if row))
    except ValueError:
        return {}
    rows = data.get("results") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return {}
    records = [(_connector_item(row, "Device Management"), row) for row in rows
               if isinstance(row, dict) and isinstance(row.get("name"), str) and row["name"].strip()]
    return _named_items(records, "dbid")


def discover_fortinac_device_mgmt(section: Mapping[str, Any]) -> DiscoveryResult:
    """
    Discover named device management connectors, including disabled ones.

    Input:
        section: Connector records keyed by service item.

    Output:
        One service per connector.

    """
    for item in section:
        yield Service(item=item)


def check_fortinac_device_mgmt(item: str, section: Mapping[str, Any]) -> CheckResult:
    """
    Evaluate enabled state and successful poll age for one connector.

    Input:
        item: Discovered connector item.
        section: Connector records keyed by service item.

    Output:
        Connector metadata as details, visible warnings and successful poll age in seconds.

    """
    row = section.get(item)
    if row is None:
        return
    networks = [part.strip() for part in str(row.get("networks") or "").split(",") if part.strip()]
    interval = row.get("pollInterval")
    last = _parse_ts(row.get("lastPoll"))
    success = _parse_ts(row.get("lastSuccessfulPoll"))
    enabled = row.get("enabled")
    status = "Enabled" if enabled is True else "Disabled" if enabled is False else "Unknown enabled state"
    valid_interval = type(interval) in (int, float) and interval > 0
    details = [
        f"Connector: {row['name']}",
        f"Status: {status}",
        f"Networks: {len(networks)}",
        f"API type: {row.get('apiType', 'unknown')}",
        f"API version: {row.get('apiVersion', 'unknown')}",
        f"Authentication: {row.get('authType', 'unknown')}",
        f"Network names: {', '.join(networks) or 'none reported'}",
        f"Polling interval: {render.timespan(interval) if valid_interval else 'unknown'}",
        f"Last poll: {render.date(last) if last else 'not reported'}",
        f"Last successful poll: {render.date(success) if success else 'not reported'}",
    ]
    if enabled is not True:
        yield Result(state=State.WARN, summary=status, details="\n".join(details))
        return
    yield Result(state=State.OK, notice=status, details="\n".join(details))
    if not success or success < 0:
        yield Result(state=State.WARN, summary="No successful poll reported")
        return
    if last and last > success:
        yield Result(state=State.WARN, summary="Latest poll has no confirmed success")
    if not valid_interval:
        yield Result(state=State.WARN, summary="Missing or invalid polling interval")
    yield from check_levels(
        max(0.0, time.time() - success),
        levels_upper=("fixed", (2.0 * interval, 3.0 * interval)) if valid_interval else None,
        metric_name="fortinac_device_mgmt_age",
        label="Last successful poll",
        render_func=render.timespan,
    )


agent_section_fortinac_device_mgmt = AgentSection(
    name="fortinac_device_mgmt",
    parse_function=parse_fortinac_device_mgmt,
)

check_plugin_fortinac_device_mgmt = CheckPlugin(
    name="fortinac_device_mgmt",
    service_name="FortiNAC %s",
    discovery_function=discover_fortinac_device_mgmt,
    check_function=check_fortinac_device_mgmt,
)
