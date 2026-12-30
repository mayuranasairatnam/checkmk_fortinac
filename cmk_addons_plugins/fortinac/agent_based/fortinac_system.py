#!/usr/bin/env python3
"""
Checks for FortiNAC hardware usage, software information and licensing.

Sources:
    GET /api/v2/host/device-identity
    GET /api/v2/system/local-properties/hardware
    GET /api/v2/system/local-properties/software-details
    GET /api/v2/system/local-properties/license
    GET /api/v2/system/license-management

CPU utilization and Memory usage each have one service. Each monitored
mount point has its own Disk usage service. Systeminfo reports the
FortiNAC software version.

License Usage reports concurrent license usage. License Expiry is discovered
when contracts are available. License Summary lists the entitlements of all
licensed servers in a single service.
"""

import json
import re
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, NamedTuple

from cmk.agent_based.v2 import (
    AgentSection,
    HostLabel,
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

# (label, JSON key); order matters: the first entry present is the primary
# server and is reported without a label prefix, any further server is
# prefixed with its label to keep item names unique.
SERVERS: tuple[tuple[str, str], ...] = (
    ("Control Server", "controlServer"),
    ("Application Server", "applicationServer"),
)

_SIZE_UNITS = {"B": 1.0, "KB": 1024.0, "MB": 1024.0**2, "GB": 1024.0**3, "TB": 1024.0**4}
_SIZE_RE = re.compile(r"^([\d.]+)\s*([A-Za-z]+)?$")


class Disk(NamedTuple):
    """
    Disk capacity and free space in bytes, with usage as a percentage.

    Input:
        name (str).
        free (float | None).
        total (float | None).
        usage (float | None).

    Output:
        Disk instance.

    """
    name: str
    free: float | None  # bytes
    total: float | None  # bytes
    usage: float | None  # percent


class Server(NamedTuple):
    """
    Resource usage and disks for one FortiNAC server.

    Input:
        label (str).
        cpu_usage (float | None).
        mem_usage (float | None).
        mem_total (str | None).
        mem_free (str | None).
        disks (Sequence[Disk]).

    Output:
        Server instance.

    """
    label: str
    cpu_usage: float | None  # percent
    mem_usage: float | None  # percent
    mem_total: str | None
    mem_free: str | None
    disks: Sequence[Disk]


HardwareSection = Sequence[Server]
SoftwareSection = Mapping[str, Any]


def _parse_size(value: Any) -> float | None:
    """
    Convert a reported size to bytes.

    Input:
        value: Raw value to validate or convert.

    Output:
        Size as a float in bytes, or None for missing or unparseable input.

    """
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    match = _SIZE_RE.match(str(value).strip())
    if not match:
        return None
    number, unit = match.groups()
    try:
        return float(number) * _SIZE_UNITS.get((unit or "B").upper(), 1.0)
    except ValueError:
        return None


def _parse_percent(value: Any) -> float | None:
    """
    Convert a reported percentage to a numeric value.

    Input:
        value: Raw value to validate or convert.

    Output:
        Float percentage, or None for booleans, missing or invalid values.

    """
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_fortinac_hardware(string_table: StringTable) -> HardwareSection | None:
    """
    Parse server resource usage and disk statistics from the agent payload.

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

    servers = []
    for label, key in SERVERS:
        entry = data.get(key)
        if not isinstance(entry, dict):
            continue
        disks = []
        for disk in entry.get("diskUsage") or []:
            if not isinstance(disk, dict):
                continue
            disks.append(
                Disk(
                    name=str(disk.get("name") or "unknown"),
                    free=_parse_size(disk.get("free")),
                    total=_parse_size(disk.get("total")),
                    usage=_parse_percent(disk.get("usage")),
                )
            )
        servers.append(
            Server(
                label=label,
                cpu_usage=_parse_percent(entry.get("cpuUsage")),
                mem_usage=_parse_percent(entry.get("memUsage")),
                mem_total=entry.get("memTotal"),
                mem_free=entry.get("memFree"),
                disks=disks,
            )
        )
    return servers or None


agent_section_fortinac_hardware = AgentSection(
    name="fortinac_hardware",
    parse_function=parse_fortinac_hardware,
)


# Server resources


def _server_items(hardware: HardwareSection | None, properties: Mapping[str, Any] | None) -> dict[str, Server]:
    """
    Identify local server roles by the reporting node's host name.

    Input:
        hardware: Hardware measurements for the local servers.
        properties: Software details containing the node name.

    Output:
        Servers indexed by node and role, or an empty mapping without a node name.

    """
    host = (properties or {}).get("hostName")
    if not isinstance(host, str) or not host.strip():
        return {}
    return {f"{host.strip()} / {server.label}": server for server in hardware or ()}


def discover_fortinac_server(
    section_fortinac_hardware: HardwareSection | None,
    section_fortinac_localproperties: SoftwareSection | None,
) -> DiscoveryResult:
    """
    Discover combined resource services for application servers.

    Input:
        section_fortinac_hardware: Hardware statistics for the local servers.
        section_fortinac_localproperties: Software details for the reporting node.

    Output:
        Yields a service for each application server reporting CPU or memory usage.

    """
    servers = _server_items(section_fortinac_hardware, section_fortinac_localproperties)
    for item, server in servers.items():
        if server.label == "Control Server":
            continue
        if server.cpu_usage is not None or server.mem_usage is not None:
            yield Service(item=item)


def check_fortinac_server(
    item: str,
    params: Mapping[str, Any],
    section_fortinac_hardware: HardwareSection | None,
    section_fortinac_localproperties: SoftwareSection | None,
) -> CheckResult:
    """
    Report CPU and memory usage independently for one server.

    Input:
        item: Node name and server role selected during discovery.
        params: CPU and memory thresholds for the server.
        section_fortinac_hardware: Hardware statistics for the local servers.
        section_fortinac_localproperties: Software details for the reporting node.

    Output:
        Utilization metrics and UNKNOWN results for missing measurements.

    """
    server = _server_items(section_fortinac_hardware, section_fortinac_localproperties).get(item)
    if server is None:
        yield Result(state=State.UNKNOWN, summary="Server unavailable")
        return
    if server.cpu_usage is None:
        yield Result(state=State.UNKNOWN, summary="CPU utilization unavailable")
    else:
        yield from check_fortinac_cpu({"levels": params["cpu"]}, [server])
    if server.mem_usage is None:
        yield Result(state=State.UNKNOWN, summary="Memory usage unavailable")
    else:
        yield from check_fortinac_memory({"levels": params["memory"]}, [server])


check_plugin_fortinac_server = CheckPlugin(
    name="fortinac_server",
    sections=["fortinac_hardware", "fortinac_localproperties"],
    service_name="FortiNAC Server %s",
    discovery_function=discover_fortinac_server,
    check_function=check_fortinac_server,
    check_ruleset_name="fortinac_server",
    check_default_parameters={"cpu": ("fixed", (80.0, 90.0)), "memory": ("fixed", (85.0, 95.0))},
)


# CPU utilization


def discover_fortinac_cpu(section: HardwareSection) -> DiscoveryResult:
    """
    Discover services for CPU utilization across reporting servers.

    Input:
        section: Parsed agent data for the registered section.

    Output:
        One service if any server reports CPU utilization.

    """
    if any(server.cpu_usage is not None for server in section):
        yield Service()


def check_fortinac_cpu(params: Mapping[str, Any], section: HardwareSection) -> CheckResult:
    """
    Check CPU utilization across reporting servers.

    Input:
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields Checkmk Result objects and metrics produced by the check or its helpers.

    """
    if not section:
        return
    primary, *others = section
    if primary.cpu_usage is not None:
        yield from check_levels(
            primary.cpu_usage,
            levels_upper=params["levels"],
            metric_name="fortinac_cpu_usage",
            label="CPU utilization",
            render_func=render.percent,
            boundaries=(0, 100.0),
        )
    for other in others:
        if other.cpu_usage is not None:
            yield Result(
                state=State.OK, notice=f"{other.label}: {render.percent(other.cpu_usage)}"
            )


check_plugin_fortinac_cpu = CheckPlugin(
    name="fortinac_cpu",
    sections=["fortinac_hardware"],
    service_name="FortiNAC CPU utilization",
    discovery_function=discover_fortinac_cpu,
    check_function=check_fortinac_cpu,
    check_ruleset_name="fortinac_cpu",
    check_default_parameters={"levels": ("fixed", (80.0, 90.0))},
)


# Memory usage


def discover_fortinac_memory(section: HardwareSection) -> DiscoveryResult:
    """
    Discover services for memory usage across reporting servers.

    Input:
        section: Parsed agent data for the registered section.

    Output:
        One service if any server reports memory usage.

    """
    if any(server.mem_usage is not None for server in section):
        yield Service()


def check_fortinac_memory(params: Mapping[str, Any], section: HardwareSection) -> CheckResult:
    """
    Check memory usage across reporting servers.

    Input:
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields Checkmk Result objects and metrics produced by the check or its helpers.

    """
    if not section:
        return
    primary, *others = section
    if primary.mem_usage is not None:
        yield from check_levels(
            primary.mem_usage,
            levels_upper=params["levels"],
            metric_name="fortinac_mem_usage_percent",
            label="Memory usage",
            render_func=render.percent,
            boundaries=(0, 100.0),
        )
    if primary.mem_total:
        yield Result(
            state=State.OK,
            notice=f"Total: {primary.mem_total}, Free: {primary.mem_free or 'unknown'}",
        )
    for other in others:
        if other.mem_usage is not None:
            yield Result(
                state=State.OK, notice=f"{other.label}: {render.percent(other.mem_usage)}"
            )


check_plugin_fortinac_memory = CheckPlugin(
    name="fortinac_memory",
    sections=["fortinac_hardware"],
    service_name="FortiNAC Memory usage",
    discovery_function=discover_fortinac_memory,
    check_function=check_fortinac_memory,
    check_ruleset_name="fortinac_memory",
    check_default_parameters={"levels": ("fixed", (85.0, 95.0))},
)


# Disk usage


def _disk_item(section: HardwareSection, server: Server, disk: Disk) -> str:
    """
    Build a unique disk service item across reporting servers.

    Input:
        section: Parsed agent data for the registered section.
        server: Parsed server record containing its label and disks.
        disk: Parsed disk record.

    Output:
        Mount point with a server prefix when required to distinguish servers.

    """
    return disk.name if server is section[0] else f"{server.label} {disk.name}"


def _find_disk(section: HardwareSection, item: str) -> Disk | None:
    """
    Find a disk by its discovered service item.

    Input:
        section: Parsed agent data for the registered section.
        item: Service item identifying the monitored entity.

    Output:
        Matching Disk record, or None if the item is absent.

    """
    for server in section:
        for disk in server.disks:
            if _disk_item(section, server, disk) == item:
                return disk
    return None


def discover_fortinac_disk(section: HardwareSection) -> DiscoveryResult:
    """
    Discover services for disk usage by mount point.

    Input:
        section: Parsed agent data for the registered section.

    Output:
        One service per mount point with a usage percentage.

    """
    for server in section:
        for disk in server.disks:
            if disk.usage is not None:
                yield Service(item=_disk_item(section, server, disk))


def check_fortinac_disk(item: str, params: Mapping[str, Any], section: HardwareSection) -> CheckResult:
    """
    Check disk usage by mount point.

    Input:
        item: Service item identifying the monitored entity.
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields Checkmk Result objects and metrics produced by the check or its helpers.

    """
    disk = _find_disk(section, item)
    if disk is None or disk.usage is None:
        return
    yield from check_levels(
        disk.usage,
        levels_upper=params["levels"],
        metric_name="fortinac_disk_usage_percent",
        label="Used",
        render_func=render.percent,
        boundaries=(0, 100.0),
    )
    if disk.total is not None:
        used = disk.total - (disk.free or 0.0)
        free_text = f", {render.bytes(disk.free)} free" if disk.free is not None else ""
        yield Result(
            state=State.OK,
            notice=f"Used: {render.bytes(used)} of {render.bytes(disk.total)}{free_text}",
        )


check_plugin_fortinac_disk = CheckPlugin(
    name="fortinac_disk",
    sections=["fortinac_hardware"],
    service_name="FortiNAC Disk usage %s",
    discovery_function=discover_fortinac_disk,
    check_function=check_fortinac_disk,
    check_ruleset_name="fortinac_disk",
    check_default_parameters={"levels": ("fixed", (85.0, 95.0))},
)


def parse_fortinac_localproperties(string_table: StringTable) -> SoftwareSection | None:
    """
    Parse FortiNAC software details from the agent payload.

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
    return data if isinstance(data, dict) and data else None


def _platform_properties(section: SoftwareSection) -> dict[str, str]:
    """
    Normalize platform information for both host labels and the system summary.

    Input:
        section: Local software and cluster properties.

    Output:
        Recognized model, deployment and HA mode values keyed by label suffix.

    """
    platform = {}
    appliance = str(section.get("appliance") or "").strip().upper()
    if re.fullmatch(r"FNC-(?:(?:CA|CAX|M|MX|C|A)-)?VM", appliance):
        platform["model"] = appliance
        platform["deployment"] = "virtual"
    elif appliance.startswith(("FNVX", "FNVM")):
        platform["model"] = "FNC-CAX-VM" if appliance == "FNVXCA" else "FNC-VM"
        platform["deployment"] = "virtual"
    else:
        model = re.fullmatch(r"FN(?:C-)?(?:(CA|M)-?)?(\d{3,4}[A-Z])", appliance)
        if model:
            role, number = model.groups()
            if role is None:
                if number in ("500C", "600C", "700C", "500F", "600F", "700F"):
                    role = "CA"
                elif number in ("550C", "550F"):
                    role = "M"
            platform["model"] = "-".join(part for part in ("FNC", role, number) if part)
            platform["deployment"] = "hardware"
    mode = section.get("haMode")
    modes = {"standalone": "standalone", "a-p": "active-passive", "a-a": "active-active",
             "active-passive": "active-passive", "active-active": "active-active"}
    normalized = str(mode).strip().lower().replace(" ", "-")
    if normalized in modes:
        platform["ha_mode"] = modes[normalized]
    return platform


def host_labels_fortinac(section):
    """
    Identify FortiNAC model, deployment and HA mode from local cluster properties.

    Input:
        section: Parsed fortinac_localproperties agent section.

    Output:
        Yields model, deployment, HA mode and version labels when available.

    """
    yield HostLabel("cmk/vendor", "fortinet")
    yield HostLabel("fortinet/product", "fortinac")
    for key, value in _platform_properties(section).items():
        yield HostLabel(f"fortinet/{key}", value)
    version = section.get("productVersion")
    match = re.match(r"[vV]?(\d+(?:\.\d+){1,2})", version.strip()) if isinstance(version, str) else None
    if match:
        yield HostLabel("fortinet/version", match.group(1))


agent_section_fortinac_localproperties = AgentSection(
    host_label_function=host_labels_fortinac,
    name="fortinac_localproperties",
    parse_function=parse_fortinac_localproperties,
)


def discover_fortinac_version(section: SoftwareSection) -> DiscoveryResult:
    """
    Discover the independent FortiNAC software version service.

    Input:
        section: Local FortiNAC software properties.

    Output:
        Yields one service when a software version is reported.

    """
    if section.get("productVersion"):
        yield Service()


def check_fortinac_version(section: SoftwareSection) -> CheckResult:
    """
    Report the FortiNAC software version and optional build label.

    Input:
        section: Local FortiNAC software properties.

    Output:
        Yields the version or UNKNOWN when the version is missing.

    """
    version = str(section.get("productVersion") or "").strip()
    if version.lower() in ("", "unknown", "none", "n/a", "-"):
        yield Result(state=State.UNKNOWN, summary="No software version reported")
        return
    build = section.get("productBuildLabel")
    yield Result(state=State.OK, summary=f"Version: {version}" + (f" {build}" if build else ""))


check_plugin_fortinac_version = CheckPlugin(
    name="fortinac_version",
    sections=["fortinac_localproperties"],
    service_name="FortiNAC System Version",
    discovery_function=discover_fortinac_version,
    check_function=check_fortinac_version,
)


def _summary_fields(section: SoftwareSection) -> dict[str, str]:
    """
    Select available appliance identity and HA fields reported by FortiNAC.

    Input:
        section: Local FortiNAC properties enriched with matched cluster data.

    Output:
        Ordered summary labels and values without unavailable fields.

    """
    platform = _platform_properties(section)
    modes = {"standalone": "Stand Alone", "active-passive": "Active-Passive", "active-active": "Active-Active"}
    fields = (
        ("Hostname", section.get("hostName")),
        ("Platform Model", platform.get("model") or section.get("appliance")),
        ("SN", section.get("serialNumber") or section.get("serial")),
        ("HA", modes.get(platform.get("ha_mode", ""), section.get("haMode"))),
        ("HA SN", section.get("haPeerSerial")),
    )
    return {key: value.strip() for key, value in fields
            if isinstance(value, str) and value.strip().lower() not in ("", "unknown", "none", "n/a", "-")}


def discover_fortinac_software(section: SoftwareSection) -> DiscoveryResult:
    """
    Discover the FortiNAC system summary independently of software version.

    Input:
        section: Local FortiNAC properties and optional cluster data.

    Output:
        Yields one service when identity or HA information is available.

    """
    if _summary_fields(section):
        yield Service()


def check_fortinac_software(section: SoftwareSection) -> CheckResult:
    """
    Summarize the FortiNAC system identity and HA configuration.

    Input:
        section: Local FortiNAC properties and optional cluster data.

    Output:
        Yields the identity summary and details or UNKNOWN if all identity fields are missing.

    """
    fields = _summary_fields(section)
    if not fields:
        yield Result(state=State.UNKNOWN, summary="System information unavailable")
        return
    platform = _platform_properties(section)
    labels = {"SN": "Serial Number", "HA": "HA Mode", "HA SN": "HA peer serial number"}
    summary = [f"{key}: {value}" for key, value in fields.items()]
    details = [f"{labels.get(key, key)}: {value}" for key, value in fields.items()]
    for key, value in (
        ("Deployment", platform.get("deployment")),
        ("Node type", section.get("nodeType")),
        ("Product", section.get("productName")),
        ("OS", section.get("os")),
        ("API version", section.get("apiVersion")),
    ):
        if value:
            details.append(f"{key}: {value}")
    yield Result(state=State.OK, summary=", ".join(summary), details="\n".join(details))


check_plugin_fortinac_software = CheckPlugin(
    name="fortinac_software",
    sections=["fortinac_localproperties"],
    service_name="FortiNAC System Summary",
    discovery_function=discover_fortinac_software,
    check_function=check_fortinac_software,
)


DAY = 86400.0


def render_timespan(seconds: float) -> str:
    """
    Render a duration while preserving the sign for expired items.

    Input:
        seconds: Signed duration in seconds.

    Output:
        Human-readable duration string, prefixed with a minus sign when negative.

    """
    return ("-" if seconds < 0 else "") + render.timespan(abs(seconds))

LicenseSection = Mapping[str, Any]


class Contract(NamedTuple):
    """
    Support contract details and expiry time in Unix seconds.

    Input:
        code (str).
        description (str).
        support (str | None).
        expiry (float | None).

    Output:
        Contract instance.

    """
    code: str
    description: str
    support: str | None
    expiry: float | None  # epoch seconds


def _parse_date(value: Any) -> float | None:
    """
    Parse a supported license date as UTC.

    Input:
        value: Raw value to validate or convert.

    Output:
        Unix timestamp in seconds, or None for an unsupported or invalid date.

    """
    if not isinstance(value, str) or not value.strip():
        return None
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%y", "%m/%d/%Y"):
        try:
            return datetime.strptime(value.strip(), fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def _get_int(data: Mapping[str, Any], key: str) -> int | None:
    """
    Read an integer from an API mapping.

    Input:
        data: Payload to process.
        key: Mapping key to look up.

    Output:
        Converted integer, or None when the field is missing or invalid.

    """
    value = data.get(key)
    if value is None:
        return None
    try:
        return int(float(value))
    except (ValueError, TypeError):
        return None


def parse_fortinac_license(string_table: StringTable) -> LicenseSection | None:
    """
    Parse license counts and support contracts from the agent payload.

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

    total = _get_int(data, "totalCount")
    used = _get_int(data, "inUseCount")
    if total is None or used is None or total <= 0:
        return None

    section: dict[str, Any] = {
        "total": total,
        "used": used,
        "avail": _get_int(data, "availCount"),
        "used_percent": _get_int(data, "usedPercent"),
    }

    rtr_total = _get_int(data, "rtrTotalCount")
    if rtr_total:
        section["rtr_total"] = rtr_total
        section["rtr_used"] = _get_int(data, "rtrInUseCount")
        section["rtr_avail"] = _get_int(data, "rtrAvailCount")

    contracts_raw = data.get("contracts")
    if isinstance(contracts_raw, list):
        contracts = [
            Contract(
                code=str(c.get("code") or ""),
                description=str(c.get("description") or c.get("code") or "Contract"),
                support=c.get("supportDescription"),
                # FortiNAC misspells the key as "expration".
                expiry=_parse_date(c.get("expration") or c.get("expiration")),
            )
            for c in contracts_raw
            if isinstance(c, dict)
        ]
        if contracts:
            section["contracts"] = contracts

    return section


agent_section_fortinac_license = AgentSection(
    name="fortinac_license",
    parse_function=parse_fortinac_license,
)


def discover_fortinac_license(section: LicenseSection) -> DiscoveryResult:
    """
    Discover services for concurrent license usage.

    Input:
        section: Parsed agent data for the registered section.

    Output:
        One License Usage service for the parsed license counts.

    """
    yield Service()


def check_fortinac_license(params: Mapping[str, Any], section: LicenseSection) -> CheckResult:
    """
    Check concurrent license usage.

    Input:
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields Checkmk Result objects and metrics produced by the check or its helpers.

    """
    total = section["total"]
    used = section["used"]
    percent = used / total * 100.0

    yield from check_levels(
        percent,
        levels_upper=params["levels"],
        metric_name="license_usage_perc",
        render_func=render.percent,
        label="Percentage used",
        boundaries=(0, 100.0),
    )
    yield Result(state=State.OK, summary=f"Count used: {used} of {total} licenses")
    yield Metric("fortinac_licenses", used, boundaries=(0, total))

    if section.get("rtr_total"):
        yield Result(
            state=State.OK,
            notice=f"RTR licenses used: {section.get('rtr_used')} of {section['rtr_total']}",
        )


check_plugin_fortinac_license = CheckPlugin(
    name="fortinac_license",
    service_name="FortiNAC License Usage",
    discovery_function=discover_fortinac_license,
    check_function=check_fortinac_license,
    check_ruleset_name="fortinac_license",
    check_default_parameters={"levels": ("fixed", (80.0, 90.0))},
)


def discover_fortinac_license_expiry(section: LicenseSection) -> DiscoveryResult:
    """
    Discover services for support contract expiry.

    Input:
        section: Parsed agent data for the registered section.

    Output:
        One License Expiry service if the section contains contracts.

    """
    if section.get("contracts"):
        yield Service()


def check_fortinac_license_expiry(params: Mapping[str, Any], section: LicenseSection) -> CheckResult:
    """
    Check support contract expiry.

    Input:
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields Checkmk Result objects and metrics produced by the check or its helpers.

    """
    contracts: Sequence[Contract] = section.get("contracts", [])
    if not contracts:
        return

    now = time.time()
    with_expiry = [c for c in contracts if c.expiry is not None]

    if with_expiry:
        soonest = min(with_expiry, key=lambda c: c.expiry or 0.0)
        yield Result(state=State.OK, summary=f"Earliest expiry: {render.date(soonest.expiry or 0.0)}")
        yield from check_levels(
            ((soonest.expiry or 0.0) - now) / DAY,
            levels_lower=params["expiry"],
            metric_name="fortinac_license_contract_expiry_days",
            label="Expires in",
            render_func=lambda days: render_timespan(days * DAY),
        )

    for contract in contracts:
        if contract.expiry is None:
            date_text = "no expiry date"
        else:
            date_text = render.date(contract.expiry)
        support = f" [{contract.support}]" if contract.support else ""
        yield Result(state=State.OK, notice=f"{contract.description}{support}: {date_text}")


check_plugin_fortinac_license_expiry = CheckPlugin(
    name="fortinac_license_expiry",
    sections=["fortinac_license"],
    service_name="FortiNAC License Expiry",
    discovery_function=discover_fortinac_license_expiry,
    check_function=check_fortinac_license_expiry,
    check_ruleset_name="fortinac_license_expiry",
    check_default_parameters={"expiry": ("fixed", (60, 30))},
)


# Each pair maps a feature label to its field in the license response.
FEATURE_FIELDS: tuple[tuple[str, str], ...] = (
    ("High Availability", "highAvail"),
    ("Remote RADIUS", "remoteRadius"),
    ("Device Profiler", "deviceProfiler"),
    ("Guest Manager", "guestManager"),
    ("Wireless Only", "wirelessOnly"),
    ("Integration Suite", "integrationSuite"),
    ("Endpoint Compliance", "endpointCompliance"),
)


class LicensedServer(NamedTuple):
    """
    License counts, features and expiry for one FortiNAC server.

    Input:
        name (str).
        ip (str | None).
        serial (str | None).
        mac (str | None).
        server_type (str | None).
        license_name (str | None).
        concurrent (int | None).
        rtr (int | None).
        exp_date (float | None).
        enabled (list[str]).
        disabled (list[str]).

    Output:
        LicensedServer instance.

    """
    name: str
    ip: str | None
    serial: str | None
    mac: str | None
    server_type: str | None
    license_name: str | None
    concurrent: int | None
    rtr: int | None
    exp_date: float | None
    enabled: list[str]
    disabled: list[str]


LicenseManagementSection = Sequence[LicensedServer]


def _to_epoch(value: Any) -> float | None:
    """
    Normalize numeric or ISO date values to Unix seconds.

    Input:
        value: Raw value to validate or convert.

    Output:
        Unix timestamp in seconds, or None when the value cannot be parsed.

    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value) / 1000.0 if value >= 1e12 else float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text or text.lower() in ("null", "none"):
            return None
        if text.isdigit():
            return _to_epoch(int(text))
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


def _to_int(value: Any) -> int | None:
    """
    Convert a reported numeric value to an integer.

    Input:
        value: Raw value to validate or convert.

    Output:
        Integer, or None when conversion fails or the value is missing.

    """
    if value is None:
        return None
    try:
        return int(float(value))
    except (ValueError, TypeError):
        return None


def parse_fortinac_license_management(string_table: StringTable) -> LicenseManagementSection | None:
    """
    Parse per-server license entitlements from the agent payload.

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

    result = data.get("result")
    servers_raw = result.get("servers") if isinstance(result, dict) else None
    if not isinstance(servers_raw, list):
        return None

    servers = []
    for entry in servers_raw:
        if not isinstance(entry, dict):
            continue
        enabled = [label for label, key in FEATURE_FIELDS if str(entry.get(key)).lower() == "enabled"]
        disabled = [label for label, key in FEATURE_FIELDS if str(entry.get(key)).lower() == "disabled"]
        servers.append(
            LicensedServer(
                name=str(entry.get("name") or entry.get("serverType") or "FortiNAC"),
                ip=entry.get("ip"),
                serial=entry.get("serial"),
                mac=entry.get("mac"),
                server_type=entry.get("serverType"),
                license_name=entry.get("licenseName"),
                concurrent=_to_int(entry.get("concurrentLicenses")),
                rtr=_to_int(entry.get("rtrLicenses")),
                exp_date=_to_epoch(entry.get("expDate")),
                enabled=enabled,
                disabled=disabled,
            )
        )
    return servers or None


agent_section_fortinac_license_management = AgentSection(
    name="fortinac_license_management",
    parse_function=parse_fortinac_license_management,
)


def discover_fortinac_license_management(section: LicenseManagementSection) -> DiscoveryResult:
    """
    Discover services for server entitlements and the earliest license expiry.

    Input:
        section: Parsed agent data for the registered section.

    Output:
        One License Summary service if any licensed servers are present.

    """
    if section:
        yield Service()


def check_fortinac_license_management(
    params: Mapping[str, Any], section: LicenseManagementSection
) -> CheckResult:
    """
    Check server entitlements and the earliest license expiry.

    Input:
        params: Checkmk rule parameters, including the configured thresholds.
        section: Parsed agent data for the registered section.

    Output:
        Yields Checkmk Result objects and metrics produced by the check or its helpers.

    """
    first = section[0]
    summary_parts = []
    if first.license_name:
        summary_parts.append(first.license_name)
    if first.concurrent is not None:
        summary_parts.append(f"{first.concurrent} concurrent licenses")
    if len(section) > 1:
        summary_parts.append(f"{len(section)} servers")
    yield Result(
        state=State.OK,
        summary=", ".join(summary_parts) if summary_parts else f"{len(section)} server(s)",
    )

    now = time.time()
    for server in section:
        details = [f"Server: {server.name}"]
        if server.serial:
            details.append(f"Serial: {server.serial}")
        if server.server_type:
            details.append(f"Type: {server.server_type}")
        if server.ip:
            details.append(f"IP: {server.ip}")
        if server.concurrent is not None:
            details.append(f"Concurrent licenses: {server.concurrent}")
        if server.rtr is not None:
            details.append(f"RTR licenses: {server.rtr}")
        if server.enabled:
            details.append(f"Enabled: {', '.join(server.enabled)}")
        if server.disabled:
            details.append(f"Disabled: {', '.join(server.disabled)}")
        if server.exp_date is not None:
            details.append(f"Expires: {render.date(server.exp_date)}")
        else:
            details.append("Expiry: no expiry date")
        yield Result(state=State.OK, notice="\n".join(details))

    with_expiry = [s.exp_date for s in section if s.exp_date is not None]
    if not with_expiry:
        return

    soonest = min(with_expiry)
    yield from check_levels(
        (soonest - now) / DAY,
        levels_lower=params["expiry"],
        metric_name="fortinac_license_expiry_days",
        label="Earliest expiry",
        render_func=lambda days: render_timespan(days * DAY),
    )


check_plugin_fortinac_license_management = CheckPlugin(
    name="fortinac_license_management",
    service_name="FortiNAC License Summary",
    discovery_function=discover_fortinac_license_management,
    check_function=check_fortinac_license_management,
    check_ruleset_name="fortinac_license_management",
    check_default_parameters={"expiry": ("fixed", (30, 7))},
)


def parse_fortinac_devices(string_table: StringTable) -> dict:
    """
    Read aggregate device counts from the special agent.

    Input:
        string_table: JSON rows containing registered and rogue counts.

    Output:
        Device counts or an empty dictionary for malformed data.

    """
    try:
        data = json.loads("".join(row[0] for row in string_table if row))
    except (ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def discover_fortinac_devices(section: dict) -> DiscoveryResult:
    """
    Discover one service for both FortiNAC device counts.

    Input:
        section: Parsed device counts or collection error.

    Output:
        Yields a single service, including when both counts are zero.

    """
    yield Service()


def check_fortinac_devices(section: dict) -> CheckResult:
    """
    Report the registered and rogue device totals together.

    Input:
        section: Device counts from the identity endpoint or collection error.

    Output:
        Yields a summary and two count metrics, or UNKNOWN for unavailable totals.

    """
    if "http_status" in section:
        yield Result(state=State.UNKNOWN, summary=f"Device identity request failed (HTTP {section['http_status']})")
        return
    registered = section.get("registered")
    rogues = section.get("rogues")
    if any(type(value) is not int or value < 0 for value in (registered, rogues)):
        yield Result(state=State.UNKNOWN, summary="Registered or rogue device total unavailable")
        return
    yield Result(state=State.OK, summary=f"Registered devices: {registered}, Rogue devices: {rogues}")
    yield Metric("fortinac_registered_devices", registered, boundaries=(0, None))
    yield Metric("fortinac_rogue_devices", rogues, boundaries=(0, None))


agent_section_fortinac_devices = AgentSection(
    name="fortinac_devices",
    parse_function=parse_fortinac_devices,
)

check_plugin_fortinac_devices = CheckPlugin(
    name="fortinac_devices",
    service_name="FortiNAC Registered and Rogue Devices",
    discovery_function=discover_fortinac_devices,
    check_function=check_fortinac_devices,
)
