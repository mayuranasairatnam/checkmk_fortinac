# API-based Checkmk Plugin for FortiNAC

[<img src="docs/assets/octicons/download-16.svg" width="16" height="16" alt=""> Download MKP](https://github.com/mayuranasairatnam/checkmk_fortinac/releases/latest) · [<img src="docs/assets/octicons/book-16.svg" width="16" height="16" alt=""> Installation](#installation)

[<img src="docs/assets/octicons/bug-16.svg" width="16" height="16" alt=""> Report a Bug](https://github.com/mayuranasairatnam/checkmk_fortinac/issues/new?title=Bug%3A%20) · [<img src="docs/assets/octicons/light-bulb-16.svg" width="16" height="16" alt=""> Request a Feature](https://github.com/mayuranasairatnam/checkmk_fortinac/issues/new?title=Feature%3A%20) · [<img src="docs/assets/octicons/git-pull-request-16.svg" width="16" height="16" alt=""> Contribute](CONTRIBUTING.md)

---

Author: **Mayuran Asairatnam** · Package: **check_fortinac** · Version: **1.0.1**

Monitor FortiNAC with a native Checkmk special agent.
The agent runs on the Checkmk server and queries the FortiNAC REST API over HTTPS.

## Monitoring scope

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
| FortiNAC <code>&lt;MDM type&gt; &lt;name&gt;</code> | Polling status and last successful poll age for each MDM integration, including FortiEMS Cloud and Intune |

The agent automatically queries Microsoft Entra ID, MDM and device management
connectors. Each named device management connector gets its own service, such
as **FortiNAC FortiLAN FortiEdge Cloud**. See [endpoint availability](docs/authentication.md#api-endpoints).
See [discovery requirements](docs/monitoring.md#deployment-and-feature-support).

## Authentication methods

Generate a bearer token for a FortiNAC administrator with API access to the selected sections. Select the token from the Checkmk password store in the **FortiNAC** rule.

## Installation

1. Build the MKP or obtain it from the release.
2. Add and enable it under **Setup → Maintenance → Extension packages**.
3. Configure the host for API integrations and create a **FortiNAC** special-agent rule.
4. Enter the API token, select additional sections, activate changes and run service discovery.

See [installation](docs/installation.md) for upgrading from the previous package, connection defaults and credential handling.

## Compatibility and validation

- **Checkmk:** 2.4 and 2.5
- **Requirements:** Python 3 and `requests`.
- **Compatibility:** The agent uses FortiNAC REST API v2 and requires a bearer token with access to the selected sections.
- **Validation:** The plugin includes automated offline tests. The maintainer verified it in Checkmk using a real device or live service.

## Tested environments

| Component | Tested versions |
| --- | --- |
| FortiNAC | 7.6.7, 7.6.8 |
| Checkmk | 2.4, 2.5 |

## Documentation

| Guide | Contents |
| --- | --- |
| [Installation](docs/installation.md) | MKP migration, API access, TLS and service discovery |
| [Authentication](docs/authentication.md) | Bearer tokens, API permissions and endpoint errors |
| [Monitoring](docs/monitoring.md) | Services, default thresholds and metric units |
| [Development](docs/development.md) | Source layout, tests, reproducible builds and releases |

## Contributing and license

This project is independently developed and maintained. It is not affiliated with, sponsored by, or endorsed by the vendors of the products it integrates with.

See the [Contributing Guidelines](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md).

Licensed under [GPL-2.0-or-later](LICENSE). Copyright (C) 2026 Mayuran Asairatnam.
The MKP includes the license text. Device and service subscriptions are separate.
This software is provided without warranty.

[GitHub Octicons](https://github.com/primer/octicons) are licensed under [MIT](docs/assets/octicons/LICENSE).
