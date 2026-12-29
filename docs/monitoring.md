# Services, metrics and thresholds

[← README](../README.md) · [Installation](installation.md) · [Authentication](authentication.md) · [Development](development.md)

## Deployment and feature support

The FortiNAC special agent queries the REST API v2. The default sections
cover license usage, entitlements, software, hardware, device totals and certificates.
Enable Microsoft Entra ID and MDM separately for configured integrations.

## Host labels

When software details are enabled, the agent also requests
`/api/v2/system/local-properties/cluster?nacServers=true&ncmServers=false`.
The local node's `appliance` field identifies virtual models such as FNVXCA.
A single primary with both HA flags false and no failover addresses is
treated as standalone. A secondary or failover indication means active-passive.
Missing cluster data leaves software monitoring and version labels intact.

## Monitoring scope and services

| Service | Measurements and status |
| --- | --- |
| FortiNAC Registered and Rogue Devices | Registered and rogue device totals |
| FortiNAC System Summary | FortiNAC software information |
| FortiNAC CPU utilization | CPU usage across the reported servers |
| FortiNAC Memory usage | Memory usage across the reported servers |
| FortiNAC Disk usage &lt;disk&gt; | Disk space utilization per discovered disk |
| FortiNAC License Usage | Concurrent license utilization |
| FortiNAC License Expiry | Contract expiry |
| FortiNAC License Summary | License entitlements and expiry |
| FortiNAC Certificate &lt;certificate&gt; | Certificate expiry |
| FortiNAC Microsoft Entra ID | Remote-group integration and synchronization age |
| FortiNAC MDM | Integration and synchronization age |

**FortiNAC Registered and Rogue Devices** reads `totals.registered.total` and `totals.rogues.total`
from the device identity response. Only the counts are forwarded.
One history graph shows registered devices in green and rogue devices in orange. Valid counts
are informational, including zero. Missing totals produce UNKNOWN. For an
existing explicit section selection, enable **Registered and rogue devices**.

## Rules and defaults

| Service | WARN | CRIT |
| --- | ---: | ---: |
| FortiNAC CPU utilization | 80% | 90% |
| FortiNAC Memory usage and FortiNAC Disk usage | 85% | 95% |
| FortiNAC License Usage | 80% | 90% |
| FortiNAC License Expiry (contract) | Below 60 days | Below 30 days |
| FortiNAC License Summary (entitlements) | Below 30 days | Below 7 days |
| FortiNAC Certificate | Below 30 days | Below 7 days |
| FortiNAC Microsoft Entra ID and FortiNAC MDM synchronization age | 24 hours | 48 hours |

Utilization and synchronization age use upper levels. Expiry checks use
lower levels for the remaining lifetime. Use the corresponding FortiNAC
check parameter rules to override these defaults.

### Server resources and certificate discovery

**FortiNAC Server** reports combined CPU and memory readings for the
Application Server. Discovery requires hardware data and a node name from
`software-details`. The Control Server remains covered by **CPU utilization**
and **Memory usage**. The combined service defaults to 80/90% for CPU and
85/95% for memory.

**FortiNAC certificate discovery** filters TOMCAT, PORTAL and RADIUS
certificates with a valid expiration by type, recipient and assigned system.
Patterns are case-sensitive and support `*` and `?`. Each configured inclusion
field must match. Any exclusion takes precedence.

## Metric units

CPU, memory, disk and license utilization use percentages. Used licenses,
remote groups and MDM integrations are counts. Remaining lifetime is measured
in days. Synchronization age is recorded in seconds.

## Graphs

Checkmk can graph the individual numeric metrics. The plug-in provides
perfometers for CPU, memory, disk and license utilization, certificate
lifetime and both license expiry measurements. It defines no combined graphs.

## Perf-O-Meters

Service views include Perf-O-Meters for Entra ID and MDM sync age, group and server counts, and registered and rogue device counts.
Checkmk selects a matching display from the metrics reported by each service.
The focus range controls the scale and does not change alert thresholds.

## Troubleshooting

If services are missing, verify the selected API sections, activate changes
and run service discovery. For Entra ID or MDM, an HTTP error can appear as
an unconfigured integration. Check the [API permissions](authentication.md#troubleshooting)
and HTTP status before changing the integration. For stale synchronization,
compare the last successful synchronization or poll with the configured levels.
