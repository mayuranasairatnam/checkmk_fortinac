# Authentication and API access

[← README](../README.md) · [Installation](installation.md) · [Monitoring](monitoring.md) · [Development](development.md)

## Required account and permissions

In FortiNAC **System → Admin Users**, select a dedicated administrator
with API access. Grant read permissions for the selected sections and
generate a bearer token. Grant read access to the Entra ID, MDM and device management endpoints for configured integrations.

## Authentication methods

Select the token from the Checkmk password store in the **FortiNAC** rule.
The agent sends `Authorization: Bearer <token>` on each HTTPS request.

## Connection and authentication

The agent uses the Checkmk host address. The default port is 8443 and the
request timeout is 30 seconds. TLS verification is enabled by default.
Configure a trusted certificate matching the host address.

## API endpoints

The agent uses GET for the selected paths.

| Section | Path |
| --- | --- |
| License usage | `/api/v2/system/local-properties/license` |
| Entitlements | `/api/v2/system/license-management` |
| Software and resources | `/api/v2/system/local-properties/software-details` |
| Registered and rogue devices | `/api/v2/host/device-identity` |
| Hardware | `/api/v2/system/local-properties/hardware` |
| Certificates | `/api/v2/settings/security/certificate-server` |
| Microsoft Entra ID | `/api/v2/system/remote-group` |
| MDM, including FortiEMS Cloud and Intune when returned | `/api/v2/settings/integration/mdm` |
| Device management connectors | `/api/v2/settings/integration/device-mgmt-api` |

The device management REST path is provisional. Verify bearer access on the
target appliance. The GUI route under `/actions/` uses a browser session.
The agent forwards only connector identity, API type and version, authentication
type, network names, enabled state and polling metadata.

## Error handling and credential protection

Checkmk passes a secret reference to the agent. For a standalone check,
use `--token-stdin`. A failed token lookup stops collection. Outside debug
mode, errors on standard sections are written to stderr and cause exit
code 1 after the remaining selected sections have been attempted.

## Troubleshooting

For HTTP 401 or 403, check the token and the administrator's permissions.
The agent always queries Entra ID, MDM and device management connectors. In normal mode, HTTP errors and
timeouts omit the affected section without failing the other checks. Use
`--debug` to investigate missing integration data.
