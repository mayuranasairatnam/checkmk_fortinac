#!/usr/bin/env python3
"""
Check for the FortiNAC MDM integrations.

Source: GET /api/v2/settings/integration/mdm

One service counts all MDM servers. For servers with polling enabled, it
checks the longest time since a successful poll and warns if a server has
never reported a successful poll.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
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
        servers (Sequence[MdmServer]).
        http_status (int | None).

    Output:
        Section instance.

    """
    configured: bool
    servers: Sequence[MdmServer]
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


def parse_fortinac_mdm(string_table: StringTable) -> Section | None:
    """
    Parse MDM server records from the agent payload.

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
    if isinstance(data, dict) and data.get("configured") is False:
        return Section(configured=False, servers=(), http_status=data.get("http_status"))
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return None

    servers = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        servers.append(
            MdmServer(
                name=str(entry.get("name") or "unknown"),
                plugin=entry.get("pluginName"),
                poll=bool(entry.get("poll")),
                last_poll=_parse_ts(entry.get("lastPoll")),
                last_success=_parse_ts(entry.get("lastSuccessfulPoll")),
            )
        )
    return Section(configured=True, servers=servers) if servers else None


agent_section_fortinac_mdm = AgentSection(
    name="fortinac_mdm",
    parse_function=parse_fortinac_mdm,
)


def discover_fortinac_mdm(section: Section) -> DiscoveryResult:
    """
    Discover the MDM polling service.

    Input:
        section: Parsed agent data for the registered section.

    Output:
        One service for all MDM servers or the reported configuration status.

    """
    if section is not None:
        yield Service()


def check_fortinac_mdm(params: Mapping[str, Any], section: Section) -> CheckResult:
    """
    Check MDM polling status and the time since the last successful poll.

    Input:
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields Checkmk Result objects and metrics produced by the check or its helpers.

    """
    if not section.configured:
        yield Result(
            state=State.WARN,
            summary=f"Not configured on FortiNAC (HTTP {section.http_status} for /actions/settings/integration/mdm)",
            details=(
                "Configure an MDM integration on the FortiNAC appliance, or disable "
                "the 'mdm' section in the special agent rule."
            ),
        )
        return

    servers = section.servers
    yield Result(state=State.OK, summary=f"MDM servers: {len(servers)}")
    yield Metric("fortinac_mdm_servers", len(servers))

    now = time.time()
    ages = []
    for server in servers:
        plugin = f" ({server.plugin})" if server.plugin else ""
        if not server.poll:
            yield Result(state=State.OK, notice=f"{server.name}{plugin}: polling disabled")
            continue
        if server.last_success is None:
            yield Result(state=State.WARN, summary=f"{server.name}{plugin}: no successful poll yet")
            continue
        ages.append(server.last_success)
        yield Result(
            state=State.OK,
            notice=f"{server.name}{plugin}: last success {render.date(server.last_success)}",
        )

    if not ages:
        return

    oldest = min(ages)
    yield Result(state=State.OK, notice=f"Oldest successful poll: {render.date(oldest)}")
    yield from check_levels(
        now - oldest,
        levels_upper=params.get("sync_age"),
        metric_name="fortinac_mdm_sync_age",
        label="Last successful poll",
        render_func=render.timespan,
    )


check_plugin_fortinac_mdm = CheckPlugin(
    name="fortinac_mdm",
    service_name="FortiNAC MDM",
    discovery_function=discover_fortinac_mdm,
    check_function=check_fortinac_mdm,
    check_ruleset_name="fortinac_mdm",
    check_default_parameters={"sync_age": ("fixed", (86400.0, 172800.0))},
)
