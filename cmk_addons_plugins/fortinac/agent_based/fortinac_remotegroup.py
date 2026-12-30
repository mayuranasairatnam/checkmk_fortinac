#!/usr/bin/env python3
"""
Check for the FortiNAC Microsoft Entra ID remote groups.

Source: GET /api/v2/system/remote-group

One service reports linked Entra ID groups by status and checks their oldest
sync. Groups without a source are listed separately for information.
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
        orphaned: Names of groups without a source.

    Output:
        Section instance.

    """
    configured: bool
    groups: Sequence[RemoteGroup]
    http_status: int | None = None
    orphaned: Sequence[str] = ()


def parse_fortinac_entra_id(string_table: StringTable) -> Section | None:
    """
    Separate linked Microsoft Entra ID groups from records without a source.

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
    orphaned = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") != ENTRA_ID_TYPE:
            continue
        source = entry.get("groupSource")
        if not isinstance(source, dict) or not (source.get("id") or source.get("name")):
            orphaned.append(str(entry.get("name") or "unknown"))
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
    if not groups and not orphaned:
        return None
    return Section(configured=True, groups=groups, orphaned=orphaned)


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
        One service for all Entra ID groups when configured.

    """
    if section is not None and section.configured:
        yield Service()


def check_fortinac_entra_id(params: Mapping[str, Any], section: Section) -> CheckResult:
    """
    Check linked groups and their oldest sync, listing orphaned groups for information.

    Input:
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields status counts with per-group details, group and age metrics when available,
        or a warning for legacy HTTP errors.

    """
    if not section.configured:
        yield Result(
            state=State.WARN,
            summary=f"Integration unavailable (HTTP {section.http_status})",
            details="Check the integration settings and API permissions.",
        )
        return

    groups = section.groups
    yield Result(state=State.OK, summary=f"Remote groups: {len(groups)}")
    yield Metric("fortinac_entra_id_groups", len(groups))

    by_status: dict[int | None, list[str]] = {}
    for group in groups:
        status = group.status if group.status in STATUS_TEXT else None
        synced = render.date(group.last_sync) if group.last_sync is not None else "not reported"
        by_status.setdefault(status, []).append(f"  {group.name} — last sync: {synced}")

    for status in (*STATUS_TEXT, None):
        lines = by_status.get(status)
        if not lines:
            continue
        label = STATUS_TEXT.get(status, "Unknown") if status is not None else "Unknown"
        yield Result(
            state=STATUS_STATE[status] if status is not None else State.UNKNOWN,
            summary=f"{label}: {len(lines)}",
            details="\n".join([f"{label} ({len(lines)})", *lines]),
        )

    if section.orphaned:
        count = len(section.orphaned)
        yield Result(
            state=State.OK,
            summary=f"Orphaned: {count}",
            details="\n".join([f"Orphaned ({count})", *section.orphaned]),
        )

    last_syncs = [g.last_sync for g in groups if g.last_sync is not None]
    if last_syncs:
        oldest = min(last_syncs)
        yield Result(state=State.OK, notice=f"Oldest sync: {render.date(oldest)}")
        yield from check_levels(
            time.time() - oldest,
            levels_upper=params.get("sync_age"),
            metric_name="fortinac_entra_id_sync_age",
            label="Oldest sync",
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
