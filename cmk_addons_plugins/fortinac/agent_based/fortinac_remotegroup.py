#!/usr/bin/env python3
"""
Check for the FortiNAC Microsoft Entra ID remote groups.

Source: GET /api/v2/system/remote-group

One service counts Microsoft Entra ID groups (``type == 1``), reports each
group's status and checks the longest time since a reported group sync.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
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

DAY = 86400.0

# sourceStatus (0 Synced; 1 Disconnected; 2 Unavailable) -> monitoring state.
STATUS_STATE = {
    0: State.OK,
    1: State.CRIT,
    2: State.WARN,
}
STATUS_TEXT = {
    0: "Synced",
    1: "Disconnected",
    2: "Unavailable",
}

# type == 1 identifies Microsoft Entra ID remote groups (0 == LDAP).
ENTRA_ID_TYPE = 1


class RemoteGroup(NamedTuple):
    """
    Membership and synchronization details for one Microsoft Entra ID group.

    Input:
        name (str).
        status (int | None).
        status_text (str).
        last_sync (float | None).
        members (int | None).

    Output:
        RemoteGroup instance.

    """
    name: str
    status: int | None
    status_text: str
    last_sync: float | None  # epoch seconds
    members: int | None


class Section(NamedTuple):
    """
    Configuration status and Microsoft Entra ID group records.

    Input:
        configured (bool).
        groups (Sequence[RemoteGroup]).
        http_status (int | None).

    Output:
        Section instance.

    """
    configured: bool
    groups: Sequence[RemoteGroup]
    http_status: int | None = None


def parse_fortinac_entra_id(string_table: StringTable) -> Section | None:
    """
    Parse Microsoft Entra ID groups from the agent payload.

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
        return Section(configured=False, groups=(), http_status=data.get("http_status"))
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return None

    groups = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") != ENTRA_ID_TYPE:
            continue
        status = entry.get("sourceStatus")
        last_sync_ms = entry.get("lastSyncTime")
        last_sync = (
            float(last_sync_ms) / 1000.0
            if isinstance(last_sync_ms, (int, float)) and last_sync_ms > 0
            else None
        )
        sub = entry.get("countOfSubGroupMember") or 0
        non = entry.get("countOfNonGroupMember") or 0
        groups.append(
            RemoteGroup(
                name=str(entry.get("name") or "unknown"),
                status=status if isinstance(status, int) else None,
                status_text=str(entry.get("sourceStatusString") or STATUS_TEXT.get(status, "Unknown")),
                last_sync=last_sync,
                members=int(sub) + int(non),
            )
        )
    return Section(configured=True, groups=groups) if groups else None


agent_section_fortinac_entra_id = AgentSection(
    name="fortinac_entra_id",
    parse_function=parse_fortinac_entra_id,
)


def discover_fortinac_entra_id(section: Section) -> DiscoveryResult:
    """
    Discover services for Microsoft Entra ID synchronization.

    Input:
        section: Parsed agent data for the registered section.

    Output:
        One service for all Entra ID groups or the reported configuration status.

    """
    if section is not None:
        yield Service()


def check_fortinac_entra_id(params: Mapping[str, Any], section: Section) -> CheckResult:
    """
    Check Microsoft Entra ID synchronization.

    Input:
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields Checkmk Result objects and metrics produced by the check or its helpers.

    """
    if not section.configured:
        yield Result(
            state=State.WARN,
            summary=f"Not configured on FortiNAC (HTTP {section.http_status} for /api/v2/system/remote-group)",
            details=(
                "Configure Microsoft Entra ID remote groups on the FortiNAC appliance, "
                "or disable the 'entra_id' section in the special agent rule."
            ),
        )
        return

    groups = section.groups
    yield Result(state=State.OK, summary=f"Remote groups: {len(groups)}")
    yield Metric("fortinac_entra_id_groups", len(groups))

    for group in groups:
        state = STATUS_STATE.get(group.status, State.UNKNOWN) if group.status is not None else State.UNKNOWN
        yield Result(state=state, notice=f"{group.name}: {group.status_text}")

    not_synced = sum(1 for g in groups if g.status not in (0, None))
    if not_synced:
        worst = max(
            (STATUS_STATE.get(g.status, State.UNKNOWN) for g in groups if g.status not in (0, None)),
            key=lambda s: int(s),
        )
        yield Result(state=worst, summary=f"{not_synced} group(s) not synced")
    else:
        yield Result(state=State.OK, summary="All groups synced")

    last_syncs = [g.last_sync for g in groups if g.last_sync is not None]
    if last_syncs:
        oldest = min(last_syncs)
        yield Result(state=State.OK, notice=f"Oldest sync: {render.date(oldest)}")
        yield from check_levels(
            time.time() - oldest,
            levels_upper=params.get("sync_age"),
            metric_name="fortinac_entra_id_sync_age",
            label="Last sync",
            render_func=render.timespan,
        )


check_plugin_fortinac_entra_id = CheckPlugin(
    name="fortinac_entra_id",
    service_name="FortiNAC Microsoft Entra ID",
    discovery_function=discover_fortinac_entra_id,
    check_function=check_fortinac_entra_id,
    check_ruleset_name="fortinac_entra_id",
    check_default_parameters={"sync_age": ("fixed", (86400.0, 172800.0))},
)
