#!/usr/bin/env python3
"""
Metric and perf-o-meter definitions for the FortiNAC plugin.
"""

from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Graph
from cmk.graphing.v1.metrics import (
    Color,
    DecimalNotation,
    Metric,
    StrictPrecision,
    TimeNotation,
    Unit,
)
from cmk.graphing.v1.perfometers import Closed, FocusRange, Open, Perfometer

UNIT_PERCENTAGE = Unit(DecimalNotation("%"), StrictPrecision(2))
UNIT_COUNT = Unit(DecimalNotation(""), StrictPrecision(0))
UNIT_DAYS = Unit(DecimalNotation("days"), StrictPrecision(1))
UNIT_TIME = Unit(TimeNotation())

metric_license_usage_perc = Metric(
    name="license_usage_perc",
    title=Title("License usage"),
    unit=UNIT_PERCENTAGE,
    color=Color.PURPLE,
)

metric_licenses = Metric(
    name="fortinac_licenses",
    title=Title("Used licenses"),
    unit=UNIT_COUNT,
    color=Color.DARK_PURPLE,
)

metric_fortinac_cert_expiry_days = Metric(
    name="fortinac_cert_expiry_days",
    title=Title("Remaining certificate lifetime"),
    unit=UNIT_DAYS,
    color=Color.ORANGE,
)

metric_fortinac_license_expiry_days = Metric(
    name="fortinac_license_expiry_days",
    title=Title("Remaining license entitlement lifetime"),
    unit=UNIT_DAYS,
    color=Color.CYAN,
)

metric_fortinac_license_contract_expiry_days = Metric(
    name="fortinac_license_contract_expiry_days",
    title=Title("Remaining license/support contract lifetime"),
    unit=UNIT_DAYS,
    color=Color.LIGHT_BLUE,
)

metric_fortinac_entra_id_groups = Metric(
    name="fortinac_entra_id_groups",
    title=Title("Microsoft Entra ID remote groups"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)

metric_fortinac_entra_id_sync_age = Metric(
    name="fortinac_entra_id_sync_age",
    title=Title("Age of last Entra ID sync"),
    unit=UNIT_TIME,
    color=Color.GREEN,
)

metric_fortinac_mdm_servers = Metric(
    name="fortinac_mdm_servers",
    title=Title("MDM integrations"),
    unit=UNIT_COUNT,
    color=Color.DARK_BLUE,
)

metric_fortinac_mdm_sync_age = Metric(
    name="fortinac_mdm_sync_age",
    title=Title("Age of last MDM successful poll"),
    unit=UNIT_TIME,
    color=Color.DARK_GREEN,
)

metric_fortinac_cpu_usage = Metric(
    name="fortinac_cpu_usage",
    title=Title("CPU utilization"),
    unit=UNIT_PERCENTAGE,
    color=Color.ORANGE,
)

metric_fortinac_mem_usage_percent = Metric(
    name="fortinac_mem_usage_percent",
    title=Title("Memory usage"),
    unit=UNIT_PERCENTAGE,
    color=Color.BLUE,
)

metric_fortinac_disk_usage_percent = Metric(
    name="fortinac_disk_usage_percent",
    title=Title("Disk usage"),
    unit=UNIT_PERCENTAGE,
    color=Color.PURPLE,
)

perfometer_license_usage_perc = Perfometer(
    name="license_usage_perc",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["license_usage_perc"],
)

perfometer_fortinac_cpu_usage = Perfometer(
    name="fortinac_cpu_usage",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fortinac_cpu_usage"],
)

perfometer_fortinac_mem_usage_percent = Perfometer(
    name="fortinac_mem_usage_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fortinac_mem_usage_percent"],
)

perfometer_fortinac_disk_usage_percent = Perfometer(
    name="fortinac_disk_usage_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fortinac_disk_usage_percent"],
)

perfometer_fortinac_cert_expiry_days = Perfometer(
    name="fortinac_cert_expiry_days",
    focus_range=FocusRange(Closed(0), Open(365)),
    segments=["fortinac_cert_expiry_days"],
)

perfometer_fortinac_license_expiry_days = Perfometer(
    name="fortinac_license_expiry_days",
    focus_range=FocusRange(Closed(0), Open(365)),
    segments=["fortinac_license_expiry_days"],
)

perfometer_fortinac_license_contract_expiry_days = Perfometer(
    name="fortinac_license_contract_expiry_days",
    focus_range=FocusRange(Closed(0), Open(1095)),
    segments=["fortinac_license_contract_expiry_days"],
)

metric_fortinac_registered_devices = Metric(
    name="fortinac_registered_devices",
    title=Title("Registered devices"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)

metric_fortinac_rogue_devices = Metric(
    name="fortinac_rogue_devices",
    title=Title("Rogue devices"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)

graph_fortinac_devices = Graph(
    name="fortinac_devices",
    title=Title("FortiNAC Registered and Rogue Devices"),
    simple_lines=["fortinac_registered_devices", "fortinac_rogue_devices"],
)

perfometer_fortinac_entra_id_sync_age = Perfometer(
    name="fortinac_entra_id_sync_age", focus_range=FocusRange(Closed(0), Open(3600)), segments=["fortinac_entra_id_sync_age"],
)
perfometer_fortinac_mdm_sync_age = Perfometer(
    name="fortinac_mdm_sync_age", focus_range=FocusRange(Closed(0), Open(3600)), segments=["fortinac_mdm_sync_age"],
)
perfometer_fortinac_registered_devices = Perfometer(
    name="fortinac_registered_devices", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortinac_registered_devices"],
)
perfometer_fortinac_rogue_devices = Perfometer(
    name="fortinac_rogue_devices", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortinac_rogue_devices"],
)
perfometer_fortinac_entra_id_groups = Perfometer(
    name="fortinac_entra_id_groups", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortinac_entra_id_groups"],
)
perfometer_fortinac_mdm_servers = Perfometer(
    name="fortinac_mdm_servers", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortinac_mdm_servers"],
)


metric_fortinac_device_mgmt_age = Metric(
    name="fortinac_device_mgmt_age",
    title=Title("Age of last successful device management poll"),
    unit=UNIT_TIME,
    color=Color.DARK_GREEN,
)


perfometer_fortinac_device_mgmt_age = Perfometer(
    name="fortinac_device_mgmt_age",
    focus_range=FocusRange(Closed(0), Open(3600)),
    segments=["fortinac_device_mgmt_age"],
)
