# Services, metrics and thresholds

[← README](../README.md) · [Installation](installation.md) · [Authentication](authentication.md) · [Development](development.md)

## Deployment and feature support

The FortiNAC special agent queries the REST API v2. The default sections
cover license usage, entitlements, software, hardware, device totals and certificates.
The agent always queries Microsoft Entra ID, MDM and device management connectors. Discovery requires at least
one remote group with numeric `type` equal to `1` for Entra ID or one server
with a name or plugin name for MDM. Each integration is evaluated independently.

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
| FortiNAC System Summary | FortiNAC hostname, platform model, serial number, HA mode and optional peer serial number |
| FortiNAC System Version | Software version and build label |
| FortiNAC CPU utilization | CPU usage across the reported servers |
| FortiNAC Memory usage | Memory usage across the reported servers |
| FortiNAC Disk usage &lt;disk&gt; | Disk space utilization per discovered disk |
| FortiNAC License Usage | Concurrent license utilization |
| FortiNAC License Expiry | Contract expiry |
| FortiNAC License Summary | License entitlements and expiry |
| FortiNAC Certificate &lt;certificate&gt; | Certificate expiry |
| FortiNAC Microsoft Entra ID | Remote-group integration and synchronization age |
| FortiNAC <code>&lt;MDM type&gt; &lt;name&gt;</code> | Polling status and last successful poll age per integration |

**FortiNAC Registered and Rogue Devices** reads `totals.registered.total` and `totals.rogues.total`
from the device identity response. Only the counts are forwarded.
One history graph shows registered devices in green and rogue devices in orange. Valid counts
are informational, including zero. Missing totals produce UNKNOWN. For an
existing explicit section selection, enable **Registered and rogue devices**.

### System summary

The summary uses FortiNAC's `hostName`, falling back to the hostname or name
of the matched FortiNAC cluster node. The Checkmk address only selects the node.
If neither source provides a name, the hostname is omitted. A matching primary
and secondary pair can also supply the HA peer serial number.
The summary omits missing fields and uses the same model and HA normalization as the
host labels. Details include deployment, node type, product, OS and API version
when reported. The separate **FortiNAC System Version** service requires only
`productVersion` and includes `productBuildLabel` when available.

### Synchronization timestamps

The agent reads all reported pages of `/api/v2/system/remote-group` before
filtering for Entra ID. It skips the section if a page is missing or repeats
a group ID. **Remote groups** and the group count metric include only groups
whose `groupSource` contains an ID or name. A disconnected linked group
triggers CRIT. **Orphaned** lists groups without a usable source separately
in the details. These records affect neither severity nor synchronization age.

**Oldest sync** uses the earliest positive `lastSyncTime` in Unix milliseconds
among linked groups, including disconnected ones. Expand the service details
to identify the group. If only orphaned records remain, the service reports
zero linked groups and omits the age metric.

### MDM services

MDM and device management services use `FortiNAC <type> <name>`. The check
uses the reported type, then the API type, plugin or server type, and finally
the connector family. It preserves the configured name even when a word repeats.
An Intune server named `MDM Intune` becomes
**FortiNAC Microsoft Intune MDM MDM Intune**. A blank name leaves only the type.
A FortiEMS Cloud connection named `FortiEMSCloud Test` becomes
**FortiNAC Fortinet EMS MDM FortiEMSCloud Test**. The agent reads all pages of the MDM endpoint.
It accepts direct server records and nested `FORTINET_EMS_MDM` or
`MICROSOFT_INTUNE_MDM` records. For nested records it reads
`details.lastSuccessfulPoll` and assumes polling is active unless explicitly
disabled. The connector overview is not queried separately.

Duplicate names use the server ID when available or a numeric suffix otherwise.
Use unique names to keep service identities stable. Each service reports the
total number of MDM integrations through the `fortinac_mdm_servers` metric.

**Last successful poll** uses only that server's `lastSuccessfulPoll` when
polling is enabled. The agent reads both polling timestamps from
`/api/v2/settings/integration/mdm`. The check ignores `lastPoll` when calculating
age and warns if a polling server has never reported a successful poll.

### Device management connectors

Each named connector creates a service such as **FortiNAC FortiLAN FortiEdge Cloud**.
The summary shows the age of the last successful poll and any warnings.
Details include the enabled state, network count and names, API type and version, authentication type,
polling interval and both poll timestamps. Disabled connectors report WARN
without age evaluation. An enabled connector reports WARN if no successful
poll is recorded, the latest attempt is newer than the last success, or the
polling interval is unavailable. Age uses the last confirmed success in seconds.
For an hourly interval the thresholds are two and three hours.

## Rules and defaults

| Service | WARN | CRIT |
| --- | ---: | ---: |
| FortiNAC CPU utilization | 80% | 90% |
| FortiNAC Memory usage and FortiNAC Disk usage | 85% | 95% |
| FortiNAC License Usage | 80% | 90% |
| FortiNAC License Expiry (contract) | Below 60 days | Below 30 days |
| FortiNAC License Summary (entitlements) | Below 30 days | Below 7 days |
| FortiNAC Certificate | Below 30 days | Below 7 days |
| Device management successful poll age | 2 × polling interval | 3 × polling interval |
| FortiNAC Microsoft Entra ID and individual MDM synchronization age | 24 hours | 48 hours |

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

As the Checkmk site user, replace `HOSTNAME` with the monitored host and list
the integration section headers without printing group or server details.

```sh
cmk -d HOSTNAME | grep -E '^<<<fortinac_(entra_id|mdm|device_mgmt):'
```

An absent header means the agent returned no section for that integration.
If the header is present, run service discovery and review undecided services.

If services are missing, verify the selected API sections, activate changes
and run service discovery. Empty results, HTTP errors and timeouts suppress the affected
integration section. Check [API permissions](authentication.md#troubleshooting)
before removing an existing service marked as vanished. For stale synchronization,
compare the last successful synchronization or poll with the configured levels.
